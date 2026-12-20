//! Windows dynamic disk (Logical Disk Manager) database parsing.
//!
//! Converting a disk to a dynamic disk makes Windows write a 1 MiB private
//! region at the end of it. That region holds the LDM database: a PRIVHEAD
//! describing the disk and pointing at the database, a TOCBLOCK naming the
//! "config" and "log" areas, and the config area itself, a VMDB header followed
//! by VBLK records for every disk group, disk, partition, component and
//! volume.
//!
//! A volume is assembled from its extent map: [`Ldm::read_volume`] from one
//! disk image, [`Ldm::read_volume_across`] and
//! [`Ldm::read_volume_across_at`] from one image per disk of the set.
//!
//! The layout follows the public documentation of the format and the
//! implementations that read it (libldm, the Linux `ldm` partition parser and
//! FreeBSD's `g_part_ldm`):
//!
//! - The PRIVHEAD is at sector 6 of an MBR disk and at database sectors 1856
//!   and 2047 (the last sector); the private-region copy at [`PRIVHEAD_OFFSET`]
//!   is accepted too.
//! - The TOCBLOCK sits at database offset [`TOCBLOCK_OFFSET`] (sector 2); the
//!   copies named by the PRIVHEAD are tried as well.
//! - The VMDB starts at the "config" offset named by the TOCBLOCK
//!   (conventionally [`VMDB_OFFSET`]), and the first VBLK follows it at the
//!   VMDB's `vblk_first_offset`.
//!
//! All numbers in the database are big-endian, and variable-width fields carry
//! a one-byte length prefix. Every offset and length is checked against the
//! image and every object count is capped, so truncated or hostile metadata
//! yields an [`LdmError`] instead of a panic.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;

/// Native LBA unit of LDM volume and partition records: 512-byte sectors,
/// whatever the physical sector size of the disk.
pub const LDM_SECTOR_SIZE: usize = 512;

/// Size of the LDM private region: 2048 native sectors, 1 MiB.
pub const LDM_DATABASE_SIZE: usize = 1024 * 1024;

/// Offset of a PRIVHEAD copy inside the private region, in bytes.
pub const PRIVHEAD_OFFSET: usize = 0x200;

/// Offset of the primary TOCBLOCK from the start of the private region.
pub const TOCBLOCK_OFFSET: usize = 0x400;

/// Conventional offset of the VMDB from the start of the private region.
pub const VMDB_OFFSET: usize = 0x600;

const PRIVHEAD_MAGIC: &[u8; 8] = b"PRIVHEAD";
const TOCBLOCK_MAGIC: &[u8; 8] = b"TOCBLOCK";
const VMDB_MAGIC: &[u8; 4] = b"VMDB";
const VBLK_MAGIC: &[u8; 4] = b"VBLK";

const PRIVHEAD_SIZE: usize = 512;
const TOCBLOCK_SIZE: usize = 512;
const VMDB_MIN_SIZE: usize = 0x18;
const TOCBLOCK_MIN_SIZE: usize = 0x68;

const PRIVHEAD_VERSION: usize = 0x0C;
const PRIVHEAD_DISK_GUID: usize = 0x30;
const PRIVHEAD_HOST_GUID: usize = 0x70;
const PRIVHEAD_DISK_GROUP_GUID: usize = 0xB0;
const PRIVHEAD_DISK_GROUP_NAME: usize = 0xF0;
const PRIVHEAD_BYTES_PER_SECTOR: usize = 0x10F;
const PRIVHEAD_PUBLIC_START: usize = 0x11B;
const PRIVHEAD_PUBLIC_SIZE: usize = 0x123;
const PRIVHEAD_PRIVATE_START: usize = 0x12B;
const PRIVHEAD_PRIVATE_SIZE: usize = 0x133;
const PRIVHEAD_TOC1: usize = 0x13B;
const PRIVHEAD_TOC2: usize = 0x143;

const TOC_REGION: usize = 0x24;
const TOC_REGION_SIZE: usize = 34;
const TOC_REGION_START: usize = 0x0A;
const TOC_REGION_LENGTH: usize = 0x12;

const VMDB_LAST_SEQ: usize = 0x04;
const VMDB_VBLK_SIZE: usize = 0x08;
const VMDB_VBLK_FIRST: usize = 0x0C;

const VBLK_SEQ: usize = 0x04;
const VBLK_GROUP: usize = 0x08;
const VBLK_INDEX: usize = 0x0C;
const VBLK_COUNT: usize = 0x0E;
const VBLK_HEADER_SIZE: usize = 16;

const RECORD_FLAGS: usize = 2;
const RECORD_TYPE: usize = 3;
const RECORD_LENGTH: usize = 4;
const RECORD_HEADER_SIZE: usize = 8;

const VBLK_KIND_VOLUME: u8 = 0x1;
const VBLK_KIND_COMPONENT: u8 = 0x2;
const VBLK_KIND_PARTITION: u8 = 0x3;
const VBLK_KIND_DISK: u8 = 0x4;
const VBLK_KIND_DISK_GROUP: u8 = 0x5;

/// Largest VBLK entry accepted; real entries are 128 bytes.
const MAX_VBLK_SIZE: usize = 64 * 1024;

/// Most VBLK entries read from one database.
const MAX_VBLK_ENTRIES: usize = 1 << 16;

/// Most VBLK records (objects or fragment sets) kept.
const MAX_OBJECTS: usize = 4096;

/// Most fragments one VBLK record may span.
const MAX_FRAGMENTS: usize = 1024;

/// Most bytes one reassembled VBLK record may take.
const MAX_RECORD_BYTES: usize = 1 << 20;

/// A failure while reading the LDM database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LdmError {
    /// The sector size passed to the parser is zero.
    ZeroSectorSize,
    /// No PRIVHEAD signature was found at any known location.
    NoPrivateHeader,
    /// A PRIVHEAD was found but the image ends inside it.
    TruncatedPrivateHeader,
    /// The TOCBLOCK is missing or malformed.
    BadTocBlock,
    /// A TOCBLOCK region offset or size lies outside the private region.
    BadTocRegion,
    /// The VMDB header or the VBLK area is cut off by the image.
    TruncatedVmdb,
    /// The VMDB header is malformed.
    BadVmdb,
    /// A VBLK entry or record is malformed.
    BadVblk,
    /// A VBLK entry count or record length is absurd.
    AbsurdObjectLength,
    /// The database holds more records than [`MAX_OBJECTS`].
    TooManyObjects,
    /// A partition references a disk that is not in the database.
    MissingDisk(u64),
    /// A component or volume references a partition that is missing.
    MissingPartition(u64),
    /// A volume references a component that is missing.
    MissingComponent(u64),
}

impl fmt::Display for LdmError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LdmError::ZeroSectorSize => write!(formatter, "the sector size is zero"),
            LdmError::NoPrivateHeader => {
                write!(formatter, "no LDM PRIVHEAD signature was found")
            }
            LdmError::TruncatedPrivateHeader => {
                write!(formatter, "the LDM private header is truncated")
            }
            LdmError::BadTocBlock => write!(formatter, "the LDM TOCBLOCK is missing or malformed"),
            LdmError::BadTocRegion => {
                write!(
                    formatter,
                    "a TOCBLOCK region lies outside the LDM private region"
                )
            }
            LdmError::TruncatedVmdb => write!(formatter, "the LDM VMDB header is truncated"),
            LdmError::BadVmdb => write!(formatter, "the LDM VMDB header is malformed"),
            LdmError::BadVblk => write!(formatter, "an LDM VBLK record is malformed"),
            LdmError::AbsurdObjectLength => {
                write!(formatter, "an LDM VBLK object has an absurd length")
            }
            LdmError::TooManyObjects => {
                write!(formatter, "the LDM database holds too many objects")
            }
            LdmError::MissingDisk(id) => {
                write!(formatter, "a partition references unknown disk {id}")
            }
            LdmError::MissingPartition(id) => {
                write!(formatter, "object {id} references a missing partition")
            }
            LdmError::MissingComponent(id) => {
                write!(formatter, "volume {id} references a missing component")
            }
        }
    }
}

impl std::error::Error for LdmError {}

/// The parts of the PRIVHEAD this module reads.
///
/// LBAs are in units of the sector size the database was parsed with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateHeader {
    /// Major version, 2 for Windows 2000/XP and later.
    pub version_major: u16,
    /// Minor version, 11 for Windows 2000/XP and 12 for Vista and later.
    pub version_minor: u16,
    /// GUID of the disk this database lives on, as text.
    pub disk_guid: String,
    /// GUID of the host that created the disk group, as text.
    pub host_guid: String,
    /// GUID of the disk group (the configuration), as text.
    pub disk_group_guid: String,
    /// Windows name of the disk group.
    pub disk_group_name: String,
    /// Sector size recorded in the header.
    pub bytes_per_sector: u32,
    /// First sector of the public (data) region.
    pub public_start: u64,
    /// Sectors in the public region.
    pub public_size: u64,
    /// First sector of the private (metadata) region.
    pub private_start: u64,
    /// Sectors in the private region.
    pub private_size: u64,
    /// LBA of the first TOCBLOCK copy, relative to the private region.
    pub toc1: u64,
    /// LBA of the second TOCBLOCK copy, relative to the private region.
    pub toc2: u64,
}

/// One LDM disk object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LdmDisk {
    /// Object id, the transaction id that created the object.
    pub id: u64,
    /// Windows name such as `disk1`.
    pub name: String,
    /// Disk GUID as canonical text.
    pub guid: String,
}

/// One LDM partition object: a run of sectors on a disk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LdmPartition {
    /// Object id.
    pub id: u64,
    /// Windows name such as `part1`.
    pub name: String,
    /// Id of the disk object the partition lives on.
    pub disk_id: u64,
    /// Index of that disk in [`Ldm::disks`].
    pub disk_index: usize,
    /// First sector on the disk: the public region start plus the record's
    /// disk offset.
    pub start_sector: u64,
    /// Sectors in the partition.
    pub sector_count: u64,
    /// Offset of this partition's data inside its volume, in sectors.
    pub volume_offset: u64,
    /// Id of the parent component object.
    pub component_id: u64,
    /// Column index for striped and RAID sets.
    pub column_index: Option<u32>,
}

/// One LDM component object: the partitions that make up part of a volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LdmComponent {
    /// Object id.
    pub id: u64,
    /// Windows name such as `vol1-01`.
    pub name: String,
    /// Component state such as `ACTIVE`.
    pub state: String,
    /// Layout: 1 striped, 2 concatenated, 3 RAID-5.
    pub layout: u8,
    /// Partitions the component record declares.
    pub partition_count: u32,
    /// Id of the volume object the component belongs to.
    pub volume_id: u64,
}

impl LdmComponent {
    /// Layout name derived from the layout code and partition count.
    pub fn layout_name(&self) -> &'static str {
        match self.layout {
            1 => "striped",
            2 if self.partition_count <= 1 => "simple",
            2 => "spanned",
            3 => "raid5",
            _ => "unknown",
        }
    }
}

/// One extent of a volume: a partition and where its bytes belong.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LdmExtent {
    /// Index of the disk in [`Ldm::disks`].
    pub disk_index: usize,
    /// First sector of the extent on that disk.
    pub start_sector: u64,
    /// Sectors in the extent.
    pub sector_count: u64,
    /// Offset of the extent's bytes inside the assembled volume, in sectors.
    pub volume_offset: u64,
}

impl LdmExtent {
    /// Last sector of the extent, exclusive.
    pub fn end_sector(&self) -> Option<u64> {
        self.start_sector.checked_add(self.sector_count)
    }

    /// Last volume sector covered, exclusive.
    pub fn volume_end(&self) -> Option<u64> {
        self.volume_offset.checked_add(self.sector_count)
    }
}

/// One LDM volume object with the extents assembled from its components.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LdmVolume {
    /// Object id.
    pub id: u64,
    /// Windows name such as `vol1`.
    pub name: String,
    /// Volume size in sectors, as stored in the volume record.
    pub size: u64,
    /// Volume state such as `ACTIVE`.
    pub state: String,
    /// Derived layout: `simple`, `spanned`, `striped`, `mirrored` or `raid5`.
    pub volume_type: String,
    /// Raw record type string, `gen` or `raid5`.
    pub record_type: String,
    /// Volume GUID as canonical text.
    pub guid: String,
    /// Number of components the volume record declares.
    pub component_count: u32,
    /// Extents in volume-offset order.
    pub extents: Vec<LdmExtent>,
}

/// A parsed LDM database.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ldm {
    sector_size: usize,
    private: PrivateHeader,
    disks: Vec<LdmDisk>,
    partitions: Vec<LdmPartition>,
    components: Vec<LdmComponent>,
    volumes: Vec<LdmVolume>,
}

impl Ldm {
    /// Parse the LDM database of `image`, whose sectors are `sector_size` bytes.
    ///
    /// The private region is taken from the PRIVHEAD when it points inside the
    /// image and from the last MiB of the image otherwise, so both whole-disk
    /// images and standalone metadata partitions work.
    pub fn parse(image: &[u8], sector_size: usize) -> Result<Ldm, LdmError> {
        if sector_size == 0 {
            return Err(LdmError::ZeroSectorSize);
        }
        let (_, private) = find_private_header(image, sector_size)?;
        let (region_start, region_end) = private_region(image, sector_size, &private);
        let toc_offset = find_toc(image, sector_size, region_start, region_end, &private)?;
        let toc_end = toc_offset
            .checked_add(TOCBLOCK_SIZE)
            .ok_or(LdmError::BadTocBlock)?;
        let toc = image
            .get(toc_offset..toc_end)
            .ok_or(LdmError::BadTocBlock)?;
        let (config_start, config_size) = toc_config(toc)?;
        if config_size == 0 {
            return Err(LdmError::BadTocRegion);
        }
        let config_offset = sector_bytes(config_start, sector_size)
            .and_then(|offset| region_start.checked_add(offset))
            .ok_or(LdmError::BadTocRegion)?;
        let config_len = sector_bytes(config_size, sector_size).ok_or(LdmError::BadTocRegion)?;
        let config_end = config_offset
            .checked_add(config_len)
            .ok_or(LdmError::BadTocRegion)?;
        if config_offset < region_start
            || config_offset >= region_end
            || config_end > region_end
            || config_end > image.len()
        {
            return Err(LdmError::BadTocRegion);
        }

        let vmdb = image
            .get(config_offset..config_end)
            .ok_or(LdmError::TruncatedVmdb)?;
        if vmdb.len() < VMDB_MIN_SIZE {
            return Err(LdmError::TruncatedVmdb);
        }
        if vmdb.get(..VMDB_MAGIC.len()) != Some(&VMDB_MAGIC[..]) {
            return Err(LdmError::BadVmdb);
        }
        let vblk_size =
            usize::try_from(be_u32(vmdb, VMDB_VBLK_SIZE).ok_or(LdmError::TruncatedVmdb)?)
                .map_err(|_| LdmError::BadVmdb)?;
        if !(VBLK_HEADER_SIZE + RECORD_HEADER_SIZE..=MAX_VBLK_SIZE).contains(&vblk_size) {
            return Err(LdmError::BadVmdb);
        }
        let vblk_first =
            usize::try_from(be_u32(vmdb, VMDB_VBLK_FIRST).ok_or(LdmError::TruncatedVmdb)?)
                .map_err(|_| LdmError::BadVmdb)?;
        let last_seq = be_u32(vmdb, VMDB_LAST_SEQ).ok_or(LdmError::TruncatedVmdb)?;
        let vblk_start = config_offset
            .checked_add(vblk_first)
            .ok_or(LdmError::TruncatedVmdb)?;
        if vblk_start
            .checked_add(vblk_size)
            .is_none_or(|end| end > image.len())
        {
            return Err(LdmError::TruncatedVmdb);
        }

        let mut database = RawDatabase::default();
        for record in parse_vblk_stream(image, vblk_start, vblk_size, last_seq)? {
            parse_record(&record, &mut database)?;
        }
        build(database, private, sector_size)
    }

    /// Sector size the database was parsed with.
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// The PRIVHEAD of this database.
    pub fn private_header(&self) -> &PrivateHeader {
        &self.private
    }

    /// Disk objects in database order.
    pub fn disks(&self) -> &[LdmDisk] {
        &self.disks
    }

    /// Partition objects in database order.
    pub fn partitions(&self) -> &[LdmPartition] {
        &self.partitions
    }

    /// Component objects in database order.
    pub fn components(&self) -> &[LdmComponent] {
        &self.components
    }

    /// Volumes with their extent maps.
    pub fn volumes(&self) -> Vec<LdmVolume> {
        self.volumes.clone()
    }

    /// The volume called `name`.
    pub fn volume(&self, name: &str) -> Option<&LdmVolume> {
        self.volumes.iter().find(|volume| volume.name == name)
    }

    /// Assemble the bytes of `volume` from `image`.
    ///
    /// Each extent is copied to its volume offset, zero-filling anything the
    /// extents do not cover. Extents reaching past the end of the image are
    /// clipped, so a volume spanning a disk that is not in the image still
    /// reads as far as the image goes. `None` is returned for a volume with no
    /// extents or one whose size does not fit in the image.
    pub fn read_volume(&self, image: &[u8], volume: &LdmVolume) -> Option<Vec<u8>> {
        if volume.extents.is_empty() {
            return None;
        }
        let extent_end = volume.extents.iter().try_fold(0u64, |end, extent| {
            extent.volume_end().map(|extent_end| end.max(extent_end))
        })?;
        let sectors = if volume.size > 0 {
            volume.size
        } else {
            extent_end
        };
        let bytes = usize::try_from(sectors.checked_mul(self.sector_size as u64)?).ok()?;
        // One image can hold at most its own length of data; this rejects
        // hostile volume sizes before anything is allocated.
        if bytes > image.len() {
            return None;
        }
        let mut out = vec![0u8; bytes];
        for extent in &volume.extents {
            let source =
                usize::try_from(extent.start_sector.checked_mul(self.sector_size as u64)?).ok()?;
            let target =
                usize::try_from(extent.volume_offset.checked_mul(self.sector_size as u64)?).ok()?;
            let length =
                usize::try_from(extent.sector_count.checked_mul(self.sector_size as u64)?).ok()?;
            let target_end = target.checked_add(length)?;
            if target_end > out.len() {
                return None;
            }
            let available = image.len().saturating_sub(source).min(length);
            if available > 0 {
                let data = image.get(source..source.checked_add(available)?)?;
                out.get_mut(target..target.checked_add(available)?)?
                    .copy_from_slice(data);
            }
        }
        Some(out)
    }

    /// Assemble the bytes of `volume` from one image per LDM disk.
    ///
    /// `images` is indexed like [`Ldm::disks`], so `images[extent.disk_index]`
    /// is the image of the disk the extent lives on, and each disk's public
    /// region is assumed to start at the database's `public_start`. Use
    /// [`Ldm::read_volume_across_at`] when the disks differ. Extents on a disk
    /// with no image are zero-filled and extents reaching past the end of an
    /// image are clipped, as in [`Ldm::read_volume`].
    pub fn read_volume_across(&self, images: &[&[u8]], volume: &LdmVolume) -> Option<Vec<u8>> {
        let disks: Vec<(&[u8], u64)> = images
            .iter()
            .map(|image| (*image, self.private.public_start))
            .collect();
        self.assemble_volume(volume, &disks)
    }

    /// Assemble the bytes of `volume` from disk images with their own public
    /// region starts.
    ///
    /// Each `(image, public_start)` pair is one disk, indexed like
    /// [`Ldm::disks`]; `public_start` is the first sector of that disk's
    /// public region inside the image, in sectors (0 when the image is the
    /// public region itself). Extents on a disk with no image are zero-filled
    /// and extents reaching past the end of an image are clipped.
    pub fn read_volume_across_at(
        &self,
        disks: &[(&[u8], u64)],
        volume: &LdmVolume,
    ) -> Option<Vec<u8>> {
        self.assemble_volume(volume, disks)
    }

    /// Copy every extent of `volume` from the disk image that holds it.
    fn assemble_volume(&self, volume: &LdmVolume, disks: &[(&[u8], u64)]) -> Option<Vec<u8>> {
        if volume.extents.is_empty() {
            return None;
        }
        let extent_end = volume.extents.iter().try_fold(0u64, |end, extent| {
            extent.volume_end().map(|extent_end| end.max(extent_end))
        })?;
        let sectors = if volume.size > 0 {
            volume.size
        } else {
            extent_end
        };
        let bytes = usize::try_from(sectors.checked_mul(self.sector_size as u64)?).ok()?;
        // The images together can hold at most their total length; this
        // rejects hostile volume sizes before anything is allocated.
        let capacity = disks
            .iter()
            .try_fold(0usize, |sum, (image, _)| sum.checked_add(image.len()))?;
        if bytes > capacity {
            return None;
        }
        let mut out = vec![0u8; bytes];
        for extent in &volume.extents {
            let Some((image, public_start)) = disks.get(extent.disk_index) else {
                continue;
            };
            let disk_offset = extent.start_sector.checked_sub(self.private.public_start)?;
            let start_sector = public_start.checked_add(disk_offset)?;
            let source =
                usize::try_from(start_sector.checked_mul(self.sector_size as u64)?).ok()?;
            let target =
                usize::try_from(extent.volume_offset.checked_mul(self.sector_size as u64)?).ok()?;
            let length =
                usize::try_from(extent.sector_count.checked_mul(self.sector_size as u64)?).ok()?;
            let target_end = target.checked_add(length)?;
            if target_end > out.len() {
                return None;
            }
            let available = image.len().saturating_sub(source).min(length);
            if available > 0 {
                let data = image.get(source..source.checked_add(available)?)?;
                out.get_mut(target..target.checked_add(available)?)?
                    .copy_from_slice(data);
            }
        }
        Some(out)
    }
}

/// Locate and parse the first readable PRIVHEAD copy.
fn find_private_header(
    image: &[u8],
    sector_size: usize,
) -> Result<(usize, PrivateHeader), LdmError> {
    let region_start = image.len().saturating_sub(LDM_DATABASE_SIZE);
    let mut candidates = Vec::with_capacity(5);
    candidates.push(region_start.checked_add(PRIVHEAD_OFFSET));
    candidates.push(sector_bytes(6, sector_size));
    for lba in [1856, 2047] {
        candidates.push(
            sector_bytes(lba, sector_size).and_then(|offset| region_start.checked_add(offset)),
        );
    }
    candidates.push(Some(image.len().saturating_sub(LDM_SECTOR_SIZE)));

    for offset in candidates.into_iter().flatten() {
        let magic_end = offset.checked_add(PRIVHEAD_MAGIC.len());
        if magic_end.is_none_or(|end| end > image.len()) {
            continue;
        }
        if image.get(offset..offset + PRIVHEAD_MAGIC.len()) == Some(&PRIVHEAD_MAGIC[..]) {
            return parse_private_header(image, offset).map(|header| (offset, header));
        }
    }
    Err(LdmError::NoPrivateHeader)
}

fn parse_private_header(image: &[u8], offset: usize) -> Result<PrivateHeader, LdmError> {
    let end = offset
        .checked_add(PRIVHEAD_SIZE)
        .ok_or(LdmError::TruncatedPrivateHeader)?;
    let data = image
        .get(offset..end)
        .ok_or(LdmError::TruncatedPrivateHeader)?;
    if data.get(..PRIVHEAD_MAGIC.len()) != Some(&PRIVHEAD_MAGIC[..]) {
        return Err(LdmError::NoPrivateHeader);
    }
    let read_u16 = |field: usize| be_u16(data, field).ok_or(LdmError::TruncatedPrivateHeader);
    let read_u32 = |field: usize| be_u32(data, field).ok_or(LdmError::TruncatedPrivateHeader);
    let read_u64 = |field: usize| be_u64(data, field).ok_or(LdmError::TruncatedPrivateHeader);
    Ok(PrivateHeader {
        version_major: read_u16(PRIVHEAD_VERSION)?,
        version_minor: read_u16(PRIVHEAD_VERSION + 2)?,
        disk_guid: fixed_string(data, PRIVHEAD_DISK_GUID, 64),
        host_guid: fixed_string(data, PRIVHEAD_HOST_GUID, 64),
        disk_group_guid: fixed_string(data, PRIVHEAD_DISK_GROUP_GUID, 64),
        disk_group_name: fixed_string(data, PRIVHEAD_DISK_GROUP_NAME, 32),
        bytes_per_sector: read_u32(PRIVHEAD_BYTES_PER_SECTOR)?,
        public_start: read_u64(PRIVHEAD_PUBLIC_START)?,
        public_size: read_u64(PRIVHEAD_PUBLIC_SIZE)?,
        private_start: read_u64(PRIVHEAD_PRIVATE_START)?,
        private_size: read_u64(PRIVHEAD_PRIVATE_SIZE)?,
        toc1: read_u64(PRIVHEAD_TOC1)?,
        toc2: read_u64(PRIVHEAD_TOC2)?,
    })
}

/// The private region the database lives in, as byte offsets into `image`.
fn private_region(image: &[u8], sector_size: usize, private: &PrivateHeader) -> (usize, usize) {
    let fallback = image.len().saturating_sub(LDM_DATABASE_SIZE);
    let start = sector_bytes(private.private_start, sector_size)
        .filter(|&offset| offset < image.len())
        .unwrap_or(fallback);
    let end = if private.private_size == 0 {
        image.len()
    } else {
        sector_bytes(private.private_size, sector_size)
            .and_then(|size| start.checked_add(size))
            .unwrap_or(image.len())
            .clamp(start, image.len())
    };
    (start, end)
}

/// Find the TOCBLOCK: the fixed offset first, then the copies PRIVHEAD names.
fn find_toc(
    image: &[u8],
    sector_size: usize,
    region_start: usize,
    region_end: usize,
    private: &PrivateHeader,
) -> Result<usize, LdmError> {
    let mut candidates = Vec::with_capacity(3);
    candidates.push(region_start.checked_add(TOCBLOCK_OFFSET));
    for lba in [private.toc1, private.toc2] {
        if lba == 0 {
            continue;
        }
        candidates.push(
            sector_bytes(lba, sector_size).and_then(|offset| region_start.checked_add(offset)),
        );
    }
    for offset in candidates.into_iter().flatten() {
        let Some(needed) = offset.checked_add(TOCBLOCK_MIN_SIZE) else {
            continue;
        };
        if needed > region_end || needed > image.len() {
            continue;
        }
        if image.get(offset..offset + TOCBLOCK_MAGIC.len()) == Some(&TOCBLOCK_MAGIC[..]) {
            return Ok(offset);
        }
    }
    Err(LdmError::BadTocBlock)
}

/// The start and size, in sectors, of the "config" region of a TOCBLOCK.
fn toc_config(toc: &[u8]) -> Result<(u64, u64), LdmError> {
    for index in 0..2 {
        let base = TOC_REGION + index * TOC_REGION_SIZE;
        let name = toc.get(base..base + 8).ok_or(LdmError::BadTocBlock)?;
        if region_name(name) != "config" {
            continue;
        }
        let start = be_u64(toc, base + TOC_REGION_START).ok_or(LdmError::BadTocBlock)?;
        let size = be_u64(toc, base + TOC_REGION_LENGTH).ok_or(LdmError::BadTocBlock)?;
        return Ok((start, size));
    }
    Err(LdmError::BadTocBlock)
}

/// A NUL-padded region name.
fn region_name(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

/// One VBLK record being reassembled from its fragments.
struct FragmentRecord {
    total: u16,
    data: Vec<u8>,
    received: Vec<bool>,
    found: u16,
}

/// Reassemble the VBLK records of the database starting at `start`.
fn parse_vblk_stream(
    image: &[u8],
    start: usize,
    vblk_size: usize,
    last_seq: u32,
) -> Result<Vec<Vec<u8>>, LdmError> {
    let data_size = vblk_size - VBLK_HEADER_SIZE;
    let max_entries = if last_seq == 0 {
        MAX_VBLK_ENTRIES
    } else {
        MAX_VBLK_ENTRIES.min(last_seq as usize + 1)
    };
    let mut records: Vec<FragmentRecord> = Vec::new();
    let mut by_group: BTreeMap<u32, usize> = BTreeMap::new();
    let mut position = start;
    for _ in 0..max_entries {
        let Some(entry) = position
            .checked_add(vblk_size)
            .and_then(|end| image.get(position..end))
        else {
            break;
        };
        position += vblk_size;
        if entry.get(..VBLK_MAGIC.len()) != Some(&VBLK_MAGIC[..]) {
            break;
        }
        let sequence = be_u32(entry, VBLK_SEQ).ok_or(LdmError::BadVblk)?;
        let group = be_u32(entry, VBLK_GROUP).ok_or(LdmError::BadVblk)?;
        let index = be_u16(entry, VBLK_INDEX).ok_or(LdmError::BadVblk)?;
        let total = be_u16(entry, VBLK_COUNT).ok_or(LdmError::BadVblk)?;
        // Empty slots keep the magic but carry no group.
        if sequence == 0 && group == 0 {
            continue;
        }
        if total == 0 || total as usize > MAX_FRAGMENTS || index >= total {
            return Err(LdmError::BadVblk);
        }
        let slot = match by_group.get(&group) {
            Some(&slot) => slot,
            None => {
                if records.len() >= MAX_OBJECTS {
                    return Err(LdmError::TooManyObjects);
                }
                let bytes = (total as usize)
                    .checked_mul(data_size)
                    .ok_or(LdmError::AbsurdObjectLength)?;
                if bytes > MAX_RECORD_BYTES {
                    return Err(LdmError::AbsurdObjectLength);
                }
                records.push(FragmentRecord {
                    total,
                    data: vec![0u8; bytes],
                    received: vec![false; total as usize],
                    found: 0,
                });
                by_group.insert(group, records.len() - 1);
                records.len() - 1
            }
        };
        let record = &mut records[slot];
        if record.total != total {
            return Err(LdmError::BadVblk);
        }
        let index = index as usize;
        if record.received[index] {
            return Err(LdmError::BadVblk);
        }
        record.received[index] = true;
        record.found += 1;
        let source = entry.get(VBLK_HEADER_SIZE..).ok_or(LdmError::BadVblk)?;
        let target_start = index
            .checked_mul(data_size)
            .ok_or(LdmError::AbsurdObjectLength)?;
        let target = record
            .data
            .get_mut(target_start..target_start + data_size)
            .ok_or(LdmError::AbsurdObjectLength)?;
        target.copy_from_slice(source);
    }

    let mut out = Vec::with_capacity(records.len());
    for record in records {
        if record.found != record.total {
            return Err(LdmError::BadVblk);
        }
        out.push(record.data);
    }
    Ok(out)
}

/// The objects read from VBLK records, before cross-referencing.
#[derive(Default)]
struct RawDatabase {
    disks: Vec<LdmDisk>,
    partitions: Vec<RawPartition>,
    components: Vec<RawComponent>,
    volumes: Vec<RawVolume>,
}

struct RawPartition {
    id: u64,
    name: String,
    disk_id: u64,
    disk_offset: u64,
    volume_offset: u64,
    sector_count: u64,
    component_id: u64,
    column_index: Option<u32>,
}

struct RawComponent {
    id: u64,
    name: String,
    state: String,
    volume_id: u64,
    layout: u8,
    partition_count: u32,
}

struct RawVolume {
    id: u64,
    name: String,
    size: u64,
    state: String,
    record_type: String,
    guid: String,
    component_count: u32,
}

/// Parse one reassembled VBLK record into `database`.
fn parse_record(data: &[u8], database: &mut RawDatabase) -> Result<(), LdmError> {
    if data.len() < RECORD_HEADER_SIZE {
        return Err(LdmError::BadVblk);
    }
    let flags = data[RECORD_FLAGS];
    let type_byte = data[RECORD_TYPE];
    let kind = type_byte & 0x0F;
    let revision = type_byte >> 4;
    let length = usize::try_from(be_u32(data, RECORD_LENGTH).ok_or(LdmError::BadVblk)?)
        .map_err(|_| LdmError::AbsurdObjectLength)?;
    let end = RECORD_HEADER_SIZE
        .checked_add(length)
        .ok_or(LdmError::AbsurdObjectLength)?;
    if end > data.len() {
        return Err(LdmError::AbsurdObjectLength);
    }
    let mut cursor = Cursor::new(data, RECORD_HEADER_SIZE);
    match kind {
        VBLK_KIND_VOLUME => parse_volume(&mut cursor, flags, revision, database),
        VBLK_KIND_COMPONENT => parse_component(&mut cursor, flags, revision, database),
        VBLK_KIND_PARTITION => parse_partition(&mut cursor, flags, revision, database),
        VBLK_KIND_DISK => parse_disk(&mut cursor, revision, database),
        VBLK_KIND_DISK_GROUP => parse_disk_group(&mut cursor),
        _ => Ok(()),
    }
}

fn parse_disk(
    cursor: &mut Cursor<'_>,
    revision: u8,
    database: &mut RawDatabase,
) -> Result<(), LdmError> {
    let id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let name = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let guid = match revision {
        3 => decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?),
        4 => format_guid(cursor.take(16).ok_or(LdmError::BadVblk)?),
        _ => String::new(),
    };
    database.disks.push(LdmDisk { id, name, guid });
    Ok(())
}

fn parse_partition(
    cursor: &mut Cursor<'_>,
    flags: u8,
    revision: u8,
    database: &mut RawDatabase,
) -> Result<(), LdmError> {
    if revision != 3 {
        return Ok(());
    }
    let id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let name = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let _partition_flags = cursor.be_u32().ok_or(LdmError::BadVblk)?;
    let _commit_id = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let disk_offset = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let volume_offset = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let sector_count = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let component_id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let disk_id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let column_index = if flags & 0x08 != 0 {
        Some(
            u32::try_from(cursor.var_uint(4).ok_or(LdmError::BadVblk)?)
                .map_err(|_| LdmError::BadVblk)?,
        )
    } else {
        None
    };
    if flags & 0x20 != 0 {
        cursor.be_u64().ok_or(LdmError::BadVblk)?;
    }
    if flags & 0x40 != 0 {
        cursor.var_uint(4).ok_or(LdmError::BadVblk)?;
    }
    if flags & 0x02 != 0 {
        cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    }
    database.partitions.push(RawPartition {
        id,
        name,
        disk_id,
        disk_offset,
        volume_offset,
        sector_count,
        component_id,
        column_index,
    });
    Ok(())
}

fn parse_component(
    cursor: &mut Cursor<'_>,
    flags: u8,
    revision: u8,
    database: &mut RawDatabase,
) -> Result<(), LdmError> {
    if revision != 3 {
        return Ok(());
    }
    let id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let name = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let state = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let layout = cursor.u8().ok_or(LdmError::BadVblk)?;
    let _component_flags = cursor.be_u32().ok_or(LdmError::BadVblk)?;
    let partition_count = u32::try_from(cursor.var_uint(4).ok_or(LdmError::BadVblk)?)
        .map_err(|_| LdmError::BadVblk)?;
    let _commit_id = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let _zeros = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let volume_id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let _log_id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    if flags & 0x10 != 0 {
        cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
        cursor.var_uint(4).ok_or(LdmError::BadVblk)?;
    }
    database.components.push(RawComponent {
        id,
        name,
        state,
        volume_id,
        layout,
        partition_count,
    });
    Ok(())
}

fn parse_volume(
    cursor: &mut Cursor<'_>,
    flags: u8,
    revision: u8,
    database: &mut RawDatabase,
) -> Result<(), LdmError> {
    if revision != 5 {
        return Ok(());
    }
    let id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let name = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let record_type = decode_name(cursor.var_bytes().ok_or(LdmError::BadVblk)?);
    let _driver_letter = cursor.var_bytes().ok_or(LdmError::BadVblk)?;
    let state = decode_name(cursor.take(14).ok_or(LdmError::BadVblk)?);
    let _read_policy = cursor.u8().ok_or(LdmError::BadVblk)?;
    let _volume_number = cursor.var_uint(4).ok_or(LdmError::BadVblk)?;
    let _volume_flags = cursor.be_u32().ok_or(LdmError::BadVblk)?;
    let component_count = u32::try_from(cursor.var_uint(4).ok_or(LdmError::BadVblk)?)
        .map_err(|_| LdmError::BadVblk)?;
    let _commit_id = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let _unknown_id = cursor.be_u64().ok_or(LdmError::BadVblk)?;
    let size = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let _zeros = cursor.be_u32().ok_or(LdmError::BadVblk)?;
    let _partition_type = cursor.u8().ok_or(LdmError::BadVblk)?;
    let guid = format_guid(cursor.take(16).ok_or(LdmError::BadVblk)?);
    if flags & 0x08 != 0 {
        cursor.skip_var().ok_or(LdmError::BadVblk)?;
    }
    if flags & 0x20 != 0 {
        cursor.skip_var().ok_or(LdmError::BadVblk)?;
    }
    if flags & 0x80 != 0 {
        cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    }
    if flags & 0x02 != 0 {
        cursor.skip_var().ok_or(LdmError::BadVblk)?;
    }
    database.volumes.push(RawVolume {
        id,
        name,
        size,
        state,
        record_type,
        guid,
        component_count,
    });
    Ok(())
}

fn parse_disk_group(cursor: &mut Cursor<'_>) -> Result<(), LdmError> {
    let _id = cursor.var_uint(8).ok_or(LdmError::BadVblk)?;
    let _name = cursor.var_bytes().ok_or(LdmError::BadVblk)?;
    Ok(())
}

/// Cross-reference the raw objects into the public model.
fn build(raw: RawDatabase, private: PrivateHeader, sector_size: usize) -> Result<Ldm, LdmError> {
    let disk_index: BTreeMap<u64, usize> = raw
        .disks
        .iter()
        .enumerate()
        .map(|(index, disk)| (disk.id, index))
        .collect();

    let mut partitions = Vec::with_capacity(raw.partitions.len());
    for part in &raw.partitions {
        let &index = disk_index
            .get(&part.disk_id)
            .ok_or(LdmError::MissingDisk(part.disk_id))?;
        partitions.push(LdmPartition {
            id: part.id,
            name: part.name.clone(),
            disk_id: part.disk_id,
            disk_index: index,
            start_sector: private
                .public_start
                .checked_add(part.disk_offset)
                .ok_or(LdmError::AbsurdObjectLength)?,
            sector_count: part.sector_count,
            volume_offset: part.volume_offset,
            component_id: part.component_id,
            column_index: part.column_index,
        });
    }

    for component in &raw.components {
        let found = partitions
            .iter()
            .filter(|part| part.component_id == component.id)
            .count();
        if found != component.partition_count as usize {
            return Err(LdmError::MissingPartition(component.id));
        }
    }

    let mut volumes = Vec::with_capacity(raw.volumes.len());
    for volume in &raw.volumes {
        let components: Vec<&RawComponent> = raw
            .components
            .iter()
            .filter(|component| component.volume_id == volume.id)
            .collect();
        if components.len() != volume.component_count as usize {
            return Err(LdmError::MissingComponent(volume.id));
        }
        let mut extents = Vec::new();
        for component in &components {
            for part in partitions
                .iter()
                .filter(|part| part.component_id == component.id)
            {
                extents.push(LdmExtent {
                    disk_index: part.disk_index,
                    start_sector: part.start_sector,
                    sector_count: part.sector_count,
                    volume_offset: part.volume_offset,
                });
            }
        }
        extents.sort_by_key(|extent| (extent.volume_offset, extent.start_sector));
        let volume_type = volume_type(volume, &components);
        volumes.push(LdmVolume {
            id: volume.id,
            name: volume.name.clone(),
            size: volume.size,
            state: volume.state.clone(),
            volume_type,
            record_type: volume.record_type.clone(),
            guid: volume.guid.clone(),
            component_count: volume.component_count,
            extents,
        });
    }

    let components = raw
        .components
        .iter()
        .map(|component| LdmComponent {
            id: component.id,
            name: component.name.clone(),
            state: component.state.clone(),
            layout: component.layout,
            partition_count: component.partition_count,
            volume_id: component.volume_id,
        })
        .collect();
    Ok(Ldm {
        sector_size,
        private,
        disks: raw.disks,
        partitions,
        components,
        volumes,
    })
}

/// The layout name of a volume from its components.
fn volume_type(volume: &RawVolume, components: &[&RawComponent]) -> String {
    if components.len() > 1 {
        return "mirrored".to_string();
    }
    let Some(component) = components.first() else {
        return volume.record_type.clone();
    };
    match component.layout {
        1 => "striped",
        2 if component.partition_count <= 1 => "simple",
        2 => "spanned",
        3 => "raid5",
        _ => "unknown",
    }
    .to_string()
}

/// A bounds-checked reader over one record's fields.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(*self.take(1)?.first()?)
    }

    fn be_u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn be_u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    /// A length-prefixed big-endian integer of at most `max` bytes.
    fn var_uint(&mut self, max: usize) -> Option<u64> {
        let len = self.u8()? as usize;
        if len > max || len > 8 {
            return None;
        }
        let bytes = self.take(len)?;
        Some(
            bytes
                .iter()
                .fold(0u64, |value, &byte| (value << 8) | u64::from(byte)),
        )
    }

    /// A length-prefixed byte string.
    fn var_bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    /// Skip a length-prefixed field of any kind.
    fn skip_var(&mut self) -> Option<()> {
        self.var_bytes().map(|_| ())
    }
}

/// Decode a NUL-terminated LDM string.
///
/// LDM writes single-byte names, but a UTF-16LE name is decoded as such when
/// its bytes have the characteristic zero high bytes.
fn decode_name(bytes: &[u8]) -> String {
    if looks_utf16le(bytes) {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Whether `bytes` look like UTF-16LE text rather than a byte string.
fn looks_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let units = bytes.len() / 2;
    let ascii_units = bytes
        .chunks_exact(2)
        .filter(|pair| pair[1] == 0 && pair[0] != 0)
        .count();
    ascii_units * 2 >= units
}

/// Format 16 GUID bytes in canonical text order.
fn format_guid(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A NUL-padded text field of `len` bytes.
fn fixed_string(data: &[u8], offset: usize, len: usize) -> String {
    let Some(end) = offset.checked_add(len) else {
        return String::new();
    };
    let Some(field) = data.get(offset..end) else {
        return String::new();
    };
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// `count` sectors of `sector_size` bytes, rejecting overflow.
fn sector_bytes(count: u64, sector_size: usize) -> Option<usize> {
    usize::try_from(count.checked_mul(sector_size as u64)?).ok()
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_be_bytes(bytes.get(offset..end)?.try_into().ok()?))
}
