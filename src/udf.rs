//! UDF (ECMA-167, OSTA UDF) reader.
//!
//! The reader follows the volume recognition sequence, the anchor volume
//! descriptor pointer, the volume descriptor sequence, the file set descriptor
//! and then walks the directory tree of an image held in memory. Paths are
//! relative to the volume root and use `/` as separator; [`Udf::entries`]
//! returns the tree flattened depth-first, each entry carrying its full path.
//!
//! File entries are read in both the File Entry and Extended File Entry forms,
//! directly or through indirect entries, with short, long and extended
//! allocation descriptors, allocation extent descriptor chains, embedded data
//! and hole extents. Extended attributes, OSTA compressed Unicode names
//! (including UTF-16) and both UDF 1.02 and 2.60 descriptor versions are
//! handled; a metadata partition map is resolved through its metadata file.
//!
//! The reader is read-only. Type 1 (physical) partition maps are resolved
//! directly, metadata maps through their metadata file, virtual maps through
//! the virtual allocation table of UDF 2.01/2.50 rewritable media (found at
//! the end of the physical partition), and sparable maps through their
//! sparing table. The logical volume integrity sequence is followed into
//! [`VolumeInfo::integrity`], the file set descriptor sequence into
//! [`VolumeInfo::file_sets`], and named alternate data streams of extended
//! file entries are exposed through [`Entry::streams`] and
//! [`Udf::read_stream`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Sector holding the volume recognition sequence.
const VRS_SECTOR: u64 = 16;
/// Sector holding the anchor volume descriptor pointer.
const ANCHOR_SECTOR: u64 = 256;
/// Volume structure descriptors a recognition sequence may hold.
const MAX_VRS_DESCRIPTORS: usize = 8;
/// Descriptors read from one volume descriptor sequence extent.
const MAX_SEQUENCE_DESCRIPTORS: usize = 128;
/// Volume descriptor pointers a sequence may chain through.
const MAX_SEQUENCE_INDIRECTIONS: usize = 8;
/// Partition maps a logical volume may declare.
const MAX_PARTITION_MAPS: usize = 64;
/// Directory nesting limit, guarding against loops in malformed images.
const MAX_TREE_DEPTH: usize = 32;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Allocation descriptors one file may span.
const MAX_EXTENTS: usize = 1024;
/// Allocation extent descriptors a descriptor chain may follow.
const MAX_EXTENT_CHAIN: usize = 64;
/// Indirect entries one ICB reference may chain through.
const MAX_ICB_CHAIN: usize = 8;
/// Partition mappings one block address may pass through.
const MAX_MAP_DEPTH: usize = 4;
/// Largest file this reader will assemble, in bytes.
const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
/// Largest directory this reader will assemble, in bytes.
const MAX_DIRECTORY_SIZE: u64 = 16 * 1024 * 1024;
/// Extent length bits, without the type in the top two.
const EXTENT_LENGTH_MASK: u32 = 0x3FFF_FFFF;
/// Extended attributes kept per file entry.
const MAX_EXTENDED_ATTRIBUTES: usize = 16;
/// Extended attribute payload bytes kept per file entry.
const MAX_EXTENDED_ATTRIBUTE_BYTES: usize = 1024;
/// Virtual allocation table entries a virtual partition may hold.
const MAX_VAT_ENTRIES: usize = 1_000_000;
/// Blocks searched at the end of a partition for the VAT file entry.
const VAT_SEARCH_BLOCKS: u32 = 8;
/// Sparing table entries kept per partition.
const MAX_SPARING_ENTRIES: usize = 4096;
/// Logical volume integrity descriptors one sequence may chain through.
const MAX_INTEGRITY_DESCRIPTORS: usize = 16;
/// File set descriptors one file set sequence may chain through.
const MAX_FILE_SETS: usize = 8;
/// Named streams attached to one file entry.
const MAX_STREAMS: usize = 64;
/// Stream directory nesting, guarding against ICB cycles.
const MAX_STREAM_DEPTH: usize = 4;

const TAG_PVD: u16 = 1;
const TAG_AVDP: u16 = 2;
const TAG_VDP: u16 = 3;
const TAG_PD: u16 = 5;
const TAG_LVD: u16 = 6;
const TAG_USD: u16 = 7;
const TAG_TD: u16 = 8;
const TAG_LVID: u16 = 9;
const TAG_FSD: u16 = 0x0100;
const TAG_FID: u16 = 0x0101;
const TAG_AED: u16 = 0x0102;
const TAG_IE: u16 = 0x0103;
const TAG_TE: u16 = 0x0104;
const TAG_FE: u16 = 0x0105;
const TAG_EAHD: u16 = 0x0106;
const TAG_EFE: u16 = 0x010A;

const FID_DELETED: u8 = 0x04;
const FID_PARENT: u8 = 0x08;

const ICB_FILE_TYPE_DIRECTORY: u8 = 4;
const ICB_FILE_TYPE_STREAM_DIRECTORY: u8 = 0x0D;
const ICB_FILE_TYPE_VAT: u8 = 0xF8;
const ICB_AD_MASK: u16 = 0x0007;
const ICB_AD_SHORT: u16 = 0x0000;
const ICB_AD_LONG: u16 = 0x0001;
const ICB_AD_EXTENDED: u16 = 0x0002;
const ICB_AD_IN_ICB: u16 = 0x0003;

/// Extended attribute type UDF uses for file times.
const EA_FILE_TIMES: u32 = 5;
/// ECMA-167's own file times attribute type.
const EA_FILE_TIMES_ECMA: u32 = 3;

/// A failure while locating or reading the volume structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdfError {
    /// The image ends before the volume recognition sequence.
    TooShort,
    /// No NSR02 or NSR03 descriptor was found at sector 16.
    MissingVolumeRecognition,
    /// No anchor volume descriptor pointer was found.
    MissingAnchor,
    /// A descriptor tag, checksum or CRC is invalid.
    InvalidDescriptor,
    /// The logical block size is unusable or disagrees with the caller's.
    InvalidBlockSize,
    /// The volume descriptor sequence has no primary volume descriptor.
    MissingPrimaryVolumeDescriptor,
    /// The volume descriptor sequence has no logical volume descriptor.
    MissingLogicalVolumeDescriptor,
    /// The logical volume does not point at a readable file set descriptor.
    MissingFileSet,
}

impl fmt::Display for UdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UdfError::TooShort => write!(f, "the image is too short for a UDF volume"),
            UdfError::MissingVolumeRecognition => {
                write!(f, "no NSR02/NSR03 volume recognition descriptor")
            }
            UdfError::MissingAnchor => write!(f, "no anchor volume descriptor pointer"),
            UdfError::InvalidDescriptor => write!(f, "invalid descriptor tag"),
            UdfError::InvalidBlockSize => write!(f, "invalid logical block size"),
            UdfError::MissingPrimaryVolumeDescriptor => {
                write!(f, "no primary volume descriptor found")
            }
            UdfError::MissingLogicalVolumeDescriptor => {
                write!(f, "no logical volume descriptor found")
            }
            UdfError::MissingFileSet => write!(f, "no file set descriptor found"),
        }
    }
}

impl std::error::Error for UdfError {}

/// A date and time as recorded by ECMA-167.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdfTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub centiseconds: u8,
    /// Offset from UTC in minutes, when the timestamp records local time.
    pub gmt_offset: i16,
}

impl fmt::Display for UdfTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )?;
        if self.gmt_offset != 0 {
            let sign = if self.gmt_offset < 0 { '-' } else { '+' };
            let minutes = self.gmt_offset.abs();
            write!(f, " {sign}{:02}:{:02}", minutes / 60, minutes % 60)?;
        }
        Ok(())
    }
}

/// A logical block inside a partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockAddress {
    pub block: u32,
    pub partition: u16,
}

/// The four timestamps a file entry can carry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamps {
    pub creation: Option<UdfTime>,
    pub access: Option<UdfTime>,
    pub modification: Option<UdfTime>,
    pub attribute: Option<UdfTime>,
}

/// One extended attribute of a file entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedAttribute {
    /// ECMA-167 attribute type: 1 character set, 2 alternate permissions,
    /// 3 file times, 5 implementation use, and so on.
    pub attr_type: u32,
    /// Attribute payload after the 12-byte header.
    pub data: Vec<u8>,
}

/// One named alternate data stream of a file entry, reached through its
/// stream directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedStream {
    pub name: String,
    pub size: u64,
    extents: Vec<Extent>,
    embedded: Option<Vec<u8>>,
}

/// One partition map of the logical volume descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionMap {
    /// 1 for a physical partition, 2 for virtual, sparable or metadata.
    pub map_type: u8,
    /// Entry length in the map table.
    pub length: u8,
    /// Partition number this map refers to.
    pub partition: u16,
    /// Volume sequence number, when the map records one.
    pub volume_sequence: Option<u16>,
    /// Type 2 map identifier, e.g. `*UDF Metadata Partition`.
    pub identifier: Option<String>,
    /// Metadata file location of a metadata map.
    pub metadata_file: Option<u32>,
    /// Packet length of a sparable map.
    pub packet_length: Option<u16>,
    /// Sparing table locations of a sparable map, in partition blocks.
    pub sparing_tables: Vec<u32>,
    /// Size in bytes of one sparing table.
    pub sparing_table_size: u32,
}

/// The volume information of the parsed UDF volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Volume identifier from the primary volume descriptor.
    pub volume_id: String,
    /// Logical volume identifier from the logical volume descriptor.
    pub logical_volume_id: String,
    /// Unique id at the start of the volume set identifier.
    pub uuid: String,
    /// Logical sector size the image was parsed with.
    pub block_size: usize,
    /// Number of blocks in the image.
    pub block_count: u64,
    /// UDF revision in BCD (`0x0201` is 2.01), from the integrity descriptor
    /// or the domain identifier.
    pub revision: u16,
    pub partition_maps: Vec<PartitionMap>,
    /// Free extents listed by the unallocated space descriptor.
    pub unallocated_space: Vec<SpaceExtent>,
    /// The logical volume integrity sequence, in descriptor order.
    pub integrity: Vec<IntegrityInfo>,
    /// The file set descriptors of the file set sequence.
    pub file_sets: Vec<FileSetInfo>,
}

/// One logical volume integrity descriptor of the integrity sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntegrityInfo {
    /// 1 while the volume is open for writing, 4 when it is closed.
    pub integrity_type: u32,
    /// Free space per partition, in logical blocks.
    pub free_space: Vec<u32>,
    /// Partition size per partition, in logical blocks.
    pub size_table: Vec<u32>,
    pub files: u32,
    pub directories: u32,
    pub min_read_revision: u16,
    pub min_write_revision: u16,
    pub max_write_revision: u16,
    /// Text of the implementation identifier.
    pub implementation_id: String,
    /// The next integrity descriptor in the sequence.
    pub next_extent: Option<SpaceExtent>,
}

/// One file set descriptor of the file set sequence.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileSetInfo {
    pub number: u32,
    pub descriptor_number: u32,
    /// File set identifier.
    pub identifier: String,
    /// Root directory ICB of the file set.
    pub root: BlockAddress,
}

/// One free extent of the unallocated space descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceExtent {
    pub location: u32,
    pub length: u32,
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the volume root, `/`-separated (`SUB/INNER.BIN`).
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    /// Information length recorded by the file entry.
    pub size: u64,
    pub timestamps: Timestamps,
    /// First extent's location, or block 0 for an embedded file.
    pub extent: BlockAddress,
    /// Parent directory ICB from the ICB tag.
    pub parent: BlockAddress,
    pub uid: u32,
    pub gid: u32,
    pub permissions: u32,
    pub link_count: u16,
    /// ICB file type: 4 directory, 5 regular file, 12 symlink, ...
    pub file_type: u8,
    pub icb_flags: u16,
    /// The file identifier used a character set this reader cannot decode;
    /// `name` holds a Latin-1 fallback.
    pub unsupported_charset: bool,
    /// Extended attributes of the file entry, in order and size-capped.
    pub extended_attributes: Vec<ExtendedAttribute>,
    /// Unique id of the file entry; entries sharing it are hard links.
    pub unique_id: u64,
    /// Named alternate data streams of the file entry.
    pub streams: Vec<NamedStream>,
    extents: Vec<Extent>,
    embedded: Option<Vec<u8>>,
}

/// A parsed UDF volume.
pub struct Udf<'a> {
    image: &'a [u8],
    sector_size: usize,
    volume: VolumeInfo,
    partitions: Vec<Partition>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Udf<'a> {
    /// Locate the volume structures and walk the directory tree.
    pub fn parse(bytes: &'a [u8], sector_size: usize) -> Result<Self, UdfError> {
        if sector_size < 512 || !sector_size.is_power_of_two() {
            return Err(UdfError::InvalidBlockSize);
        }
        let mut udf = Self {
            image: bytes,
            sector_size,
            volume: VolumeInfo {
                block_size: sector_size,
                block_count: (bytes.len() / sector_size) as u64,
                ..VolumeInfo::default()
            },
            partitions: Vec::new(),
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        udf.load()?;
        Ok(udf)
    }

    /// The parsed volume information.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// Every file and directory below the root, depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let path = path.trim_matches('/');
        self.index
            .get(path)
            .and_then(|index| self.entries.get(*index))
    }

    /// The bytes of a file, bounded by the image. Directories, files whose
    /// extents run past the image and files larger than the cap yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        self.assemble(entry.size, &entry.extents, entry.embedded.as_deref())
    }

    /// The bytes of one named stream of an entry.
    pub fn read_stream(&self, entry: &Entry, name: &str) -> Option<Vec<u8>> {
        let stream = entry.streams.iter().find(|stream| stream.name == name)?;
        self.assemble(stream.size, &stream.extents, stream.embedded.as_deref())
    }

    /// The logical volume integrity sequence.
    pub fn integrity(&self) -> &[IntegrityInfo] {
        &self.volume.integrity
    }

    /// The file set descriptors of the file set sequence.
    pub fn file_sets(&self) -> &[FileSetInfo] {
        &self.volume.file_sets
    }

    fn load(&mut self) -> Result<(), UdfError> {
        let nsr = self.volume_recognition()?;
        let (main, reserve) = self.find_anchor()?;

        let mut set = DescriptorSet::default();
        self.scan_sequence(main, &mut set);
        if set.pvd().is_none() || set.lvd().is_none() {
            let mut reserve_set = DescriptorSet::default();
            self.scan_sequence(reserve, &mut reserve_set);
            if reserve_set.pvd().is_some() && reserve_set.lvd().is_some() {
                set = reserve_set;
            }
        }

        let Some(pvd) = set.pvd() else {
            return Err(if set.invalid_tag {
                UdfError::InvalidDescriptor
            } else {
                UdfError::MissingPrimaryVolumeDescriptor
            });
        };
        let Some(lvd) = set.lvd() else {
            return Err(UdfError::MissingLogicalVolumeDescriptor);
        };

        self.volume.volume_id = decode_dstring(field(pvd, 24, 32)).0;
        let volume_set_id = decode_dstring(field(pvd, 72, 128)).0;
        self.volume.uuid = unique_id(&volume_set_id);
        self.volume.logical_volume_id = decode_dstring(field(lvd, 84, 128)).0;

        let block_size = le32(lvd, 212).ok_or(UdfError::InvalidDescriptor)? as usize;
        if block_size != self.sector_size {
            return Err(UdfError::InvalidBlockSize);
        }

        let maps = self.parse_partition_maps(lvd)?;
        let file_set = long_ad(lvd, 248).ok_or(UdfError::InvalidDescriptor)?;
        let integrity = extent_ad(lvd, 432);

        let mut descriptors = BTreeMap::new();
        for block in &set.partitions {
            if let Some(partition) = parse_partition_descriptor(block) {
                descriptors.insert(partition.number, partition);
            }
        }
        self.build_partitions(&maps, &descriptors);

        // The domain identifier suffix carries the UDF revision the volume was
        // written to; the integrity descriptor and the NSR version are
        // fallbacks.
        if let Some(revision) = le16(field(lvd, 216, 32), 24)
            && revision != 0
        {
            self.volume.revision = revision;
        }
        if let Some(integrity) = integrity {
            self.volume.integrity = self.read_integrity_sequence(integrity);
        }
        if let Some(first) = self.volume.integrity.first() {
            self.volume.revision = first.min_read_revision;
        }
        if self.volume.revision == 0 {
            self.volume.revision = match nsr {
                Nsr::Nsr02 => 0x0102,
                Nsr::Nsr03 => 0x0200,
            };
        }
        self.volume.partition_maps = maps;
        if let Some(usd) = set.usd() {
            self.volume.unallocated_space = parse_unallocated_space(usd);
        }

        // A file set sequence may chain several file set descriptors, each
        // with its own root; hard links across them share an ICB.
        let mut location = file_set;
        let mut roots = BTreeSet::new();
        for index in 0..MAX_FILE_SETS {
            let Some(block) = self.read_descriptor(location, TAG_FSD) else {
                if index == 0 {
                    return Err(UdfError::MissingFileSet);
                }
                break;
            };
            let root = long_ad(block, 400).ok_or(UdfError::MissingFileSet)?;
            self.volume.file_sets.push(FileSetInfo {
                number: le32(block, 40).unwrap_or(0),
                descriptor_number: le32(block, 44).unwrap_or(0),
                identifier: decode_dstring(field(block, 304, 32)).0,
                root: BlockAddress {
                    block: root.block,
                    partition: root.partition,
                },
            });
            self.walk_tree(root, &mut roots);
            let next = long_ad(block, 448).unwrap_or_default();
            if next.block == 0 && next.partition == 0 {
                break;
            }
            location = next;
        }
        Ok(())
    }

    /// Follow a logical volume integrity sequence from its first extent.
    fn read_integrity_sequence(&self, first: ExtentAd) -> Vec<IntegrityInfo> {
        let mut sequence = Vec::new();
        let mut location = u64::from(first.location);
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_INTEGRITY_DESCRIPTORS {
            if !seen.insert(location) {
                break;
            }
            let Some(block) = self.sector(location) else {
                break;
            };
            match check_tag(block) {
                Ok(TAG_LVID) => {}
                Ok(TAG_TD) | Err(_) => break,
                Ok(_) => break,
            }
            let Some(info) = parse_integrity(block) else {
                break;
            };
            let next = info.next_extent;
            sequence.push(info);
            match next {
                Some(extent) if extent.length > 0 => location = u64::from(extent.location),
                _ => break,
            }
        }
        sequence
    }

    /// One sector of the image, every offset checked.
    fn sector(&self, index: u64) -> Option<&'a [u8]> {
        let start = usize::try_from(index).ok()?.checked_mul(self.sector_size)?;
        let end = start.checked_add(self.sector_size)?;
        self.image.get(start..end)
    }

    /// The BEA01/NSR02/NSR03/TEA01 sequence at sector 16.
    fn volume_recognition(&self) -> Result<Nsr, UdfError> {
        let mut nsr = None;
        for offset in 0..MAX_VRS_DESCRIPTORS {
            let sector = VRS_SECTOR
                .checked_add(offset as u64)
                .ok_or(UdfError::TooShort)?;
            let Some(block) = self.sector(sector) else {
                if offset == 0 {
                    return Err(UdfError::TooShort);
                }
                break;
            };
            let Some(header) = block.get(..7) else { break };
            if header[0] != 0 {
                break;
            }
            match &header[1..6] {
                b"BEA01" | b"BOOT2" | b"CD001" | b"CDW02" => {}
                b"NSR02" => nsr = Some(Nsr::Nsr02),
                b"NSR03" => nsr = Some(Nsr::Nsr03),
                b"TEA01" => break,
                _ => break,
            }
        }
        nsr.ok_or(UdfError::MissingVolumeRecognition)
    }

    /// The first AVDP, at sector 256 or near the last sector.
    fn find_anchor(&self) -> Result<(ExtentAd, ExtentAd), UdfError> {
        let sectors = (self.image.len() / self.sector_size) as u64;
        let last = sectors.saturating_sub(1);
        let mut candidates = vec![ANCHOR_SECTOR];
        for delta in [0u64, 1, 2, 150, 152, 255, 256] {
            if let Some(sector) = last.checked_sub(delta) {
                candidates.push(sector);
            }
        }
        if let Some(sector) = last.checked_add(1) {
            candidates.push(sector);
        }
        for sector in candidates {
            let Some(block) = self.sector(sector) else {
                continue;
            };
            if check_tag(block) != Ok(TAG_AVDP) {
                continue;
            }
            let main = extent_ad(block, 16).unwrap_or_default();
            let reserve = extent_ad(block, 24).unwrap_or_default();
            return Ok((main, reserve));
        }
        Err(UdfError::MissingAnchor)
    }

    /// Read one volume descriptor sequence extent into `set`.
    fn scan_sequence(&self, extent: ExtentAd, set: &mut DescriptorSet<'a>) {
        if extent.length == 0 {
            return;
        }
        let mut location = u64::from(extent.location);
        let mut end = location.saturating_add(
            ((extent.length as usize) / self.sector_size).min(MAX_SEQUENCE_DESCRIPTORS) as u64,
        );
        let mut indirections = 0usize;
        while location < end {
            let Some(block) = self.sector(location) else {
                break;
            };
            let Ok(ident) = check_tag(block) else {
                set.invalid_tag = true;
                break;
            };
            match ident {
                TAG_TD => return,
                TAG_VDP => {
                    indirections += 1;
                    if indirections > MAX_SEQUENCE_INDIRECTIONS {
                        return;
                    }
                    let Some(next) = extent_ad(block, 20) else {
                        return;
                    };
                    if next.length == 0 {
                        return;
                    }
                    location = u64::from(next.location);
                    end = location.saturating_add(
                        ((next.length as usize) / self.sector_size).min(MAX_SEQUENCE_DESCRIPTORS)
                            as u64,
                    );
                    continue;
                }
                TAG_PVD => record(&mut set.pvd, block),
                TAG_LVD => record(&mut set.lvd, block),
                TAG_USD => record(&mut set.usd, block),
                TAG_PD => set.partitions.push(block),
                _ => {}
            }
            location += 1;
        }
    }

    /// The partition map table of the logical volume descriptor.
    fn parse_partition_maps(&self, lvd: &[u8]) -> Result<Vec<PartitionMap>, UdfError> {
        let table_length = le32(lvd, 264).ok_or(UdfError::InvalidDescriptor)? as usize;
        let count = le32(lvd, 268).ok_or(UdfError::InvalidDescriptor)? as usize;
        if count > MAX_PARTITION_MAPS {
            return Err(UdfError::InvalidDescriptor);
        }
        let table = lvd
            .get(
                440..440usize
                    .checked_add(table_length)
                    .ok_or(UdfError::InvalidDescriptor)?,
            )
            .ok_or(UdfError::InvalidDescriptor)?;
        let mut maps = Vec::with_capacity(count);
        let mut offset = 0usize;
        for _ in 0..count {
            let header = table
                .get(offset..offset.checked_add(2).ok_or(UdfError::InvalidDescriptor)?)
                .ok_or(UdfError::InvalidDescriptor)?;
            let map_type = header[0];
            let length = usize::from(header[1]);
            if length < 2 {
                return Err(UdfError::InvalidDescriptor);
            }
            let map = table
                .get(
                    offset
                        ..offset
                            .checked_add(length)
                            .ok_or(UdfError::InvalidDescriptor)?,
                )
                .ok_or(UdfError::InvalidDescriptor)?;
            maps.push(parse_partition_map(map_type, map)?);
            offset += length;
        }
        Ok(maps)
    }

    /// Resolve every partition map to something blocks can be read through.
    fn build_partitions(
        &mut self,
        maps: &[PartitionMap],
        descriptors: &BTreeMap<u16, PartitionDescriptor>,
    ) {
        self.partitions = Vec::with_capacity(maps.len());
        for map in maps {
            match (map.map_type, descriptors.get(&map.partition)) {
                (1, Some(descriptor)) => self.partitions.push(Partition {
                    kind: PartitionKind::Physical,
                    start: descriptor.start,
                    length: descriptor.length,
                }),
                _ => self.partitions.push(Partition::unsupported()),
            }
        }
        for (index, map) in maps.iter().enumerate() {
            if map.map_type != 2 {
                continue;
            }
            let Some(descriptor) = descriptors.get(&map.partition) else {
                continue;
            };
            let Some(base) = maps
                .iter()
                .position(|other| other.map_type == 1 && other.partition == map.partition)
            else {
                continue;
            };
            let identifier = map.identifier.as_deref().unwrap_or("");
            let kind = if identifier.starts_with("*UDF Metadata Partition") {
                let Some(location) = map.metadata_file else {
                    continue;
                };
                let icb = LongAd {
                    block: location,
                    partition: base as u16,
                };
                let Some(file) = self.read_icb(icb) else {
                    continue;
                };
                PartitionKind::Metadata {
                    extents: file.extents,
                }
            } else if identifier.starts_with("*UDF Virtual Partition") {
                let vat = self.load_vat(base as u16, descriptor);
                if vat.is_empty() {
                    continue;
                }
                PartitionKind::Virtual {
                    vat,
                    physical: base as u16,
                }
            } else if identifier.starts_with("*UDF Sparable Partition") {
                let Some(packet_length) = map.packet_length else {
                    continue;
                };
                let sparing =
                    self.load_sparing_map(descriptor, &map.sparing_tables, map.sparing_table_size);
                PartitionKind::Sparable {
                    packet_length,
                    sparing,
                }
            } else {
                continue;
            };
            self.partitions[index] = Partition {
                kind,
                start: descriptor.start,
                length: descriptor.length,
            };
        }
    }

    /// The block mapping of a virtual allocation table. Its file entry is the
    /// last recorded block of the underlying physical partition.
    fn load_vat(&self, physical: u16, descriptor: &PartitionDescriptor) -> Vec<u32> {
        let Some(last) = descriptor.length.checked_sub(1) else {
            return Vec::new();
        };
        for back in 0..VAT_SEARCH_BLOCKS {
            let Some(block) = last.checked_sub(back) else {
                break;
            };
            let Some(icb) = self.read_icb(LongAd {
                block,
                partition: physical,
            }) else {
                continue;
            };
            if icb.file_type != ICB_FILE_TYPE_VAT {
                continue;
            }
            let Some(data) = self.assemble(icb.size, &icb.extents, icb.embedded.as_deref()) else {
                continue;
            };
            return parse_vat_entries(&data);
        }
        Vec::new()
    }

    /// The reallocation entries of a sparable partition's sparing tables.
    fn load_sparing_map(
        &self,
        descriptor: &PartitionDescriptor,
        tables: &[u32],
        table_size: u32,
    ) -> Vec<(u32, u32)> {
        let mut sparing = Vec::new();
        if table_size as usize > self.sector_size {
            return sparing;
        }
        for &location in tables {
            let Some(sector) = descriptor.start.checked_add(location) else {
                continue;
            };
            let Some(block) = self.sector(u64::from(sector)) else {
                continue;
            };
            if check_tag(block).ok() != Some(0)
                || !regid_text(block, 16).starts_with("*UDF Sparing Table")
            {
                continue;
            }
            let count = le16(block, 48).map(usize::from).unwrap_or(0);
            for index in 0..count.min(MAX_SPARING_ENTRIES) {
                let at = 56 + index * 8;
                let (Some(original), Some(mapped)) = (le32(block, at), le32(block, at + 4)) else {
                    break;
                };
                // 0xFFFFFFFF marks the end of the reallocation table.
                if original >= 0xFFFF_FFF0 {
                    break;
                }
                sparing.push((original, mapped));
            }
            if !sparing.is_empty() {
                break;
            }
        }
        sparing
    }

    /// Map a logical block of a partition to an image sector.
    fn map_block(&self, partition: u16, block: u32) -> Option<u64> {
        self.map_block_depth(partition, block, 0)
    }

    fn map_block_depth(&self, partition: u16, block: u32, depth: usize) -> Option<u64> {
        if depth > MAX_MAP_DEPTH {
            return None;
        }
        let map = self.partitions.get(usize::from(partition))?;
        match &map.kind {
            PartitionKind::Physical => {
                if block >= map.length {
                    return None;
                }
                u64::from(map.start).checked_add(u64::from(block))
            }
            PartitionKind::Metadata { extents } => {
                let mut remaining = u64::from(block);
                for extent in extents {
                    let length = u64::from(extent.length);
                    if remaining < length {
                        if extent.kind != ExtentKind::Recorded {
                            return None;
                        }
                        let offset = u32::try_from(remaining).ok()?;
                        return self.map_block_depth(
                            extent.partition,
                            extent.block.checked_add(offset)?,
                            depth + 1,
                        );
                    }
                    remaining -= length;
                }
                None
            }
            PartitionKind::Virtual { vat, physical } => {
                let mapped = *vat.get(usize::try_from(block).ok()?)?;
                self.map_block_depth(*physical, mapped, depth + 1)
            }
            PartitionKind::Sparable {
                packet_length,
                sparing,
            } => {
                let packet_length = u32::from(*packet_length);
                if packet_length == 0 {
                    return None;
                }
                let packet = block / packet_length;
                let within = block % packet_length;
                let mapped = sparing
                    .iter()
                    .find(|(original, _)| *original == packet)
                    .map(|&(_, mapped)| mapped)
                    .unwrap_or(packet);
                let physical = mapped.checked_mul(packet_length)?.checked_add(within)?;
                if physical >= map.length {
                    return None;
                }
                u64::from(map.start).checked_add(u64::from(physical))
            }
            PartitionKind::Unsupported => None,
        }
    }

    /// Read a descriptor at a long allocation address and check its tag.
    fn read_descriptor(&self, location: LongAd, expected: u16) -> Option<&'a [u8]> {
        let sector = self.map_block(location.partition, location.block)?;
        let block = self.sector(sector)?;
        (check_tag(block) == Ok(expected)).then_some(block)
    }

    /// Read a file entry, following indirect entries.
    fn read_icb(&self, location: LongAd) -> Option<Icb> {
        self.read_icb_depth(location, 0)
    }

    fn read_icb_depth(&self, location: LongAd, depth: usize) -> Option<Icb> {
        let mut location = location;
        for _ in 0..MAX_ICB_CHAIN {
            let sector = self.map_block(location.partition, location.block)?;
            let block = self.sector(sector)?;
            match check_tag(block).ok()? {
                TAG_FE | TAG_EFE => {
                    return self.parse_file_entry(block, location.partition, depth);
                }
                TAG_IE => {
                    location = long_ad(block, 36)?;
                }
                TAG_TE => return None,
                _ => return None,
            }
        }
        None
    }

    /// The named streams listed by a stream directory ICB.
    fn read_stream_directory(&self, location: LongAd, depth: usize) -> Option<Vec<NamedStream>> {
        let directory = self.read_icb_depth(location, depth)?;
        if directory.file_type != ICB_FILE_TYPE_STREAM_DIRECTORY
            && directory.file_type != ICB_FILE_TYPE_DIRECTORY
        {
            return None;
        }
        if directory.size > MAX_DIRECTORY_SIZE {
            return None;
        }
        let data = self.assemble(
            directory.size,
            &directory.extents,
            directory.embedded.as_deref(),
        )?;
        let mut streams = Vec::new();
        let mut position = 0usize;
        while streams.len() < MAX_STREAMS {
            let Some(fid) = next_fid(&data, &mut position) else {
                break;
            };
            if fid.characteristics & (FID_DELETED | FID_PARENT) != 0 {
                continue;
            }
            let name = fid.name.replace('/', "_");
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let Some(child) = self.read_icb_depth(fid.icb, depth + 1) else {
                continue;
            };
            streams.push(NamedStream {
                name,
                size: child.size,
                extents: child.extents,
                embedded: child.embedded,
            });
        }
        Some(streams)
    }

    /// Parse the fields of a file entry or extended file entry.
    fn parse_file_entry(&self, block: &'a [u8], partition: u16, depth: usize) -> Option<Icb> {
        let ident = le16(block, 0)?;
        let extended = ident == TAG_EFE;
        let file_type = *block.get(16 + 11)?;
        let flags = le16(block, 16 + 18)?;

        let (ea_field, ad_field, ea_start) = if extended {
            (208usize, 212usize, 216usize)
        } else {
            (168usize, 172usize, 176usize)
        };
        let ea_length = le32(block, ea_field)? as usize;
        let ad_length = le32(block, ad_field)? as usize;

        let size = le64(block, 56)?;
        let mut creation = if extended {
            timestamp(block, 104)
        } else {
            None
        };
        let access = timestamp(block, if extended { 80 } else { 72 });
        let modification = timestamp(block, if extended { 92 } else { 84 });
        let attribute = timestamp(block, if extended { 116 } else { 96 });

        let ea_end = ea_start.saturating_add(ea_length).min(block.len());
        let extended_attributes = parse_extended_attributes(block, ea_start, ea_end);
        creation = creation.or_else(|| file_times_creation(&extended_attributes));

        let ad_start = ea_start.saturating_add(ea_length);
        let ad_type = flags & ICB_AD_MASK;
        let (extents, embedded) = if ad_type == ICB_AD_IN_ICB {
            let data = block.get(ad_start..ad_start.checked_add(ad_length)?)?;
            let length = usize::try_from(size).ok()?.min(data.len());
            (Vec::new(), Some(data[..length].to_vec()))
        } else if ad_type == ICB_AD_SHORT || ad_type == ICB_AD_LONG || ad_type == ICB_AD_EXTENDED {
            let region = block.get(ad_start..ad_start.saturating_add(ad_length))?;
            (self.parse_extents(region, ad_type, partition), None)
        } else {
            (Vec::new(), None)
        };

        // Extended file entries can carry a stream directory of named
        // alternate data streams; its ICB sits after the extended attribute ICB.
        let streams = if extended
            && depth < MAX_STREAM_DEPTH
            && le32(block, 152).is_some_and(|length| length != 0)
        {
            long_ad(block, 152)
                .and_then(|location| self.read_stream_directory(location, depth + 1))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Some(Icb {
            file_type,
            flags,
            uid: le32(block, 36)?,
            gid: le32(block, 40)?,
            permissions: le32(block, 44)?,
            link_count: le16(block, 48)?,
            size,
            creation,
            access,
            modification,
            attribute,
            extents,
            embedded,
            extended_attributes,
            unique_id: le64(block, if extended { 200 } else { 160 })?,
            streams,
            partition,
            parent: BlockAddress {
                block: le32(block, 28)?,
                partition: le16(block, 32)?,
            },
        })
    }

    /// Parse a run of short, long or extended allocation descriptors.
    fn parse_extents(
        &self,
        mut region: &'a [u8],
        ad_type: u16,
        default_partition: u16,
    ) -> Vec<Extent> {
        let entry_size = match ad_type {
            ICB_AD_SHORT => 8,
            ICB_AD_LONG => 16,
            _ => 20,
        };
        let mut extents = Vec::new();
        let mut chain = 0usize;
        loop {
            let mut position = 0usize;
            let mut next = None;
            while position + entry_size <= region.len() && extents.len() < MAX_EXTENTS {
                let Some(raw) = le32(region, position) else {
                    break;
                };
                if raw == 0 {
                    break;
                }
                let kind = raw >> 30;
                let length = raw & EXTENT_LENGTH_MASK;
                let (block, partition, recorded, information) = match ad_type {
                    ICB_AD_SHORT => (
                        le32(region, position + 4).unwrap_or(0),
                        default_partition,
                        length,
                        length,
                    ),
                    ICB_AD_LONG => (
                        le32(region, position + 4).unwrap_or(0),
                        le16(region, position + 8).unwrap_or(default_partition),
                        length,
                        length,
                    ),
                    _ => (
                        le32(region, position + 12).unwrap_or(0),
                        le16(region, position + 16).unwrap_or(default_partition),
                        le32(region, position + 4).unwrap_or(length),
                        le32(region, position + 8).unwrap_or(length),
                    ),
                };
                position += entry_size;
                match kind {
                    0 => {
                        if recorded > 0 {
                            extents.push(Extent {
                                kind: ExtentKind::Recorded,
                                block,
                                partition,
                                length: recorded,
                            });
                        }
                        if information > recorded {
                            extents.push(Extent {
                                kind: ExtentKind::Hole,
                                block: 0,
                                partition,
                                length: information - recorded,
                            });
                        }
                    }
                    1 | 2 => {
                        let hole = information.max(length);
                        if hole > 0 {
                            extents.push(Extent {
                                kind: ExtentKind::Hole,
                                block: 0,
                                partition,
                                length: hole,
                            });
                        }
                    }
                    _ => {
                        next = Some((block, partition));
                        break;
                    }
                }
            }
            let Some((block, partition)) = next else {
                break;
            };
            chain += 1;
            if chain > MAX_EXTENT_CHAIN {
                break;
            }
            let Some(sector) = self.map_block(partition, block) else {
                break;
            };
            let Some(aed) = self.sector(sector) else {
                break;
            };
            if check_tag(aed) != Ok(TAG_AED) {
                break;
            }
            let length = le32(aed, 20).unwrap_or(0) as usize;
            let Some(data) = aed.get(24..).and_then(|data| data.get(..length)) else {
                break;
            };
            region = data;
        }
        extents
    }

    /// Assemble the data of a file from its extents or embedded bytes.
    fn assemble(&self, size: u64, extents: &[Extent], embedded: Option<&[u8]>) -> Option<Vec<u8>> {
        if size > MAX_FILE_SIZE {
            return None;
        }
        let size = usize::try_from(size).ok()?;
        if let Some(data) = embedded {
            let take = size.min(data.len());
            return Some(data[..take].to_vec());
        }
        let mut out = Vec::new();
        for extent in extents {
            let remaining = size.saturating_sub(out.len());
            if remaining == 0 {
                break;
            }
            // Allocation descriptor lengths count logical blocks.
            let length = (extent.length as usize)
                .saturating_mul(self.sector_size)
                .min(remaining);
            match extent.kind {
                ExtentKind::Recorded => {
                    let sector = self.map_block(extent.partition, extent.block)?;
                    let start = usize::try_from(sector)
                        .ok()?
                        .checked_mul(self.sector_size)?;
                    let end = start.checked_add(length)?;
                    out.extend_from_slice(self.image.get(start..end)?);
                }
                ExtentKind::Hole => out.resize(out.len() + length, 0),
            }
        }
        (out.len() >= size).then_some(out)
    }

    fn walk_tree(&mut self, root: LongAd, visited: &mut BTreeSet<(u16, u32)>) {
        if !visited.insert((root.partition, root.block)) {
            return;
        }
        let Some(icb) = self.read_icb(root) else {
            return;
        };
        if icb.file_type != ICB_FILE_TYPE_DIRECTORY {
            return;
        }
        self.walk_directory(&icb, "", 0, visited);
    }

    fn walk_directory(
        &mut self,
        icb: &Icb,
        parent: &str,
        depth: usize,
        visited: &mut BTreeSet<(u16, u32)>,
    ) {
        if depth > MAX_TREE_DEPTH {
            return;
        }
        if icb.size > MAX_DIRECTORY_SIZE {
            return;
        }
        let Some(data) = self.assemble(icb.size, &icb.extents, icb.embedded.as_deref()) else {
            return;
        };
        let mut position = 0usize;
        while let Some(fid) = next_fid(&data, &mut position) {
            if self.entries.len() >= MAX_ENTRIES {
                break;
            }
            if fid.characteristics & (FID_DELETED | FID_PARENT) != 0 {
                continue;
            }
            let name = fid.name.replace('/', "_");
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let Some(child) = self.read_icb(fid.icb) else {
                continue;
            };
            let path = join_path(parent, &name);
            if self.index.contains_key(&path) {
                continue;
            }
            let is_dir = child.file_type == ICB_FILE_TYPE_DIRECTORY;
            let first = child
                .extents
                .iter()
                .find(|extent| extent.kind == ExtentKind::Recorded);
            let entry = Entry {
                path: path.clone(),
                name,
                is_dir,
                size: child.size,
                timestamps: Timestamps {
                    creation: child.creation,
                    access: child.access,
                    modification: child.modification,
                    attribute: child.attribute,
                },
                extent: first
                    .map(|extent| BlockAddress {
                        block: extent.block,
                        partition: extent.partition,
                    })
                    .unwrap_or(BlockAddress {
                        block: 0,
                        partition: child.partition,
                    }),
                parent: child.parent,
                uid: child.uid,
                gid: child.gid,
                permissions: child.permissions,
                link_count: child.link_count,
                file_type: child.file_type,
                icb_flags: child.flags,
                unsupported_charset: fid.unsupported,
                extended_attributes: child.extended_attributes.clone(),
                unique_id: child.unique_id,
                streams: child.streams.clone(),
                extents: child.extents.clone(),
                embedded: child.embedded.clone(),
            };
            let index = self.entries.len();
            self.index.insert(path.clone(), index);
            self.entries.push(entry);

            if is_dir
                && depth < MAX_TREE_DEPTH
                && visited.insert((fid.icb.partition, fid.icb.block))
            {
                self.walk_directory(&child, &path, depth + 1, visited);
            }
        }
    }
}

/// One file identifier descriptor of a directory.
struct Fid {
    name: String,
    unsupported: bool,
    characteristics: u8,
    icb: LongAd,
}

/// Parse the FID at `position`, advancing past it; `None` ends the directory.
fn next_fid(data: &[u8], position: &mut usize) -> Option<Fid> {
    let block = data.get(*position..)?;
    if le16(block, 0)? != TAG_FID {
        return None;
    }
    let name_length = usize::from(*block.get(19)?);
    let use_length = usize::from(le16(block, 36)?);
    let length = align4(38usize.checked_add(use_length)?.checked_add(name_length)?)?;
    let end = position.checked_add(length)?;
    if length < 38 || end > data.len() {
        return None;
    }
    let fid = &data[*position..end];
    *position = end;
    if check_tag(fid) != Ok(TAG_FID) {
        return None;
    }
    let icb = long_ad(fid, 20)?;
    let name_bytes = fid.get(38 + use_length..38 + use_length + name_length)?;
    let (name, unsupported) = decode_dstring(name_bytes);
    Some(Fid {
        name,
        unsupported,
        characteristics: fid[18],
        icb,
    })
}

/// Parse one logical volume integrity descriptor.
fn parse_integrity(block: &[u8]) -> Option<IntegrityInfo> {
    let integrity_type = le32(block, 28)?;
    let next_extent = extent_ad(block, 32).map(|extent| SpaceExtent {
        location: extent.location,
        length: extent.length,
    });
    let partitions = le32(block, 72)? as usize;
    if partitions > MAX_PARTITION_MAPS {
        return None;
    }
    let use_length = le32(block, 76)? as usize;
    let mut free_space = Vec::with_capacity(partitions);
    let mut size_table = Vec::with_capacity(partitions);
    for index in 0..partitions {
        free_space.push(le32(block, 80 + index * 4)?);
        size_table.push(le32(block, 80 + partitions * 4 + index * 4)?);
    }
    let implementation = 80usize.checked_add(partitions.checked_mul(8)?)?;
    let mut info = IntegrityInfo {
        integrity_type,
        free_space,
        size_table,
        next_extent,
        ..IntegrityInfo::default()
    };
    // The implementation use starts with a 32-byte entity id, file and
    // directory counts, and the read/write revisions. Older writers stop
    // before the last revisions, so each field is read only when it fits.
    info.implementation_id = regid_text(block, implementation);
    if use_length >= 40 {
        info.files = le32(block, implementation + 32)?;
        info.directories = le32(block, implementation + 36)?;
    }
    if use_length >= 42 {
        info.min_read_revision = le16(block, implementation + 40)?;
    }
    if use_length >= 44 {
        info.min_write_revision = le16(block, implementation + 42)?;
    }
    if use_length >= 46 {
        info.max_write_revision = le16(block, implementation + 44)?;
    }
    Some(info)
}

/// The partition descriptor fields the reader needs.
#[derive(Clone, Copy, Debug)]
struct PartitionDescriptor {
    number: u16,
    start: u32,
    length: u32,
}

fn parse_partition_descriptor(block: &[u8]) -> Option<PartitionDescriptor> {
    if check_tag(block).ok()? != TAG_PD {
        return None;
    }
    Some(PartitionDescriptor {
        number: le16(block, 22)?,
        start: le32(block, 188)?,
        length: le32(block, 192)?,
    })
}

/// The free extents of an unallocated space descriptor.
fn parse_unallocated_space(block: &[u8]) -> Vec<SpaceExtent> {
    let count = le32(block, 16).unwrap_or(0) as usize;
    let mut extents = Vec::new();
    for index in 0..count.min(1024) {
        let at = 20 + index * 8;
        let (Some(length), Some(location)) = (le32(block, at), le32(block, at + 4)) else {
            break;
        };
        extents.push(SpaceExtent { location, length });
    }
    extents
}

/// The block mapping of a virtual allocation table: little-endian 32-bit
/// entries after the header length recorded in its first field.
fn parse_vat_entries(data: &[u8]) -> Vec<u32> {
    let header = le16(data, 0).map(usize::from).unwrap_or(0);
    let start = if header >= 4 && header <= data.len() {
        header
    } else {
        0
    };
    let count = data.len().saturating_sub(start) / 4;
    let mut entries = Vec::with_capacity(count.min(MAX_VAT_ENTRIES));
    for index in 0..count.min(MAX_VAT_ENTRIES) {
        let Some(entry) = le32(data, start + index * 4) else {
            break;
        };
        entries.push(entry);
    }
    entries
}

fn parse_partition_map(map_type: u8, map: &[u8]) -> Result<PartitionMap, UdfError> {
    match map_type {
        1 => {
            if map.len() < 6 {
                return Err(UdfError::InvalidDescriptor);
            }
            Ok(PartitionMap {
                map_type,
                length: map[1],
                partition: le16(map, 4).unwrap_or(0),
                volume_sequence: le16(map, 2),
                identifier: None,
                metadata_file: None,
                packet_length: None,
                sparing_tables: Vec::new(),
                sparing_table_size: 0,
            })
        }
        2 => {
            if map.len() < 64 {
                return Err(UdfError::InvalidDescriptor);
            }
            let identifier = regid_text(map, 4);
            let metadata = identifier.starts_with("*UDF Metadata Partition");
            let sparable = identifier.starts_with("*UDF Sparable Partition");
            let mut sparing_tables = Vec::new();
            if sparable {
                let count = usize::from(map[42]).min(4);
                for index in 0..count {
                    if let Some(location) = le32(map, 48 + index * 4) {
                        sparing_tables.push(location);
                    }
                }
            }
            Ok(PartitionMap {
                map_type,
                length: map[1],
                partition: le16(map, 38).unwrap_or(0),
                volume_sequence: le16(map, 36),
                identifier: Some(identifier),
                metadata_file: if metadata { le32(map, 40) } else { None },
                packet_length: if sparable { le16(map, 40) } else { None },
                sparing_tables,
                sparing_table_size: if sparable {
                    le32(map, 44).unwrap_or(0)
                } else {
                    0
                },
            })
        }
        _ => Ok(PartitionMap {
            map_type,
            length: map[1],
            partition: 0,
            volume_sequence: None,
            identifier: None,
            metadata_file: None,
            packet_length: None,
            sparing_tables: Vec::new(),
            sparing_table_size: 0,
        }),
    }
}

/// The text of an entity identifier at `at`, trailing NULs removed.
fn regid_text(bytes: &[u8], at: usize) -> String {
    let ident = bytes.get(at + 1..at + 24).unwrap_or(&[]);
    let end = ident
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(ident.len());
    String::from_utf8_lossy(&ident[..end]).to_string()
}

fn unique_id(volume_set_id: &str) -> String {
    let first = volume_set_id.split(':').next().unwrap_or("").trim();
    let hex: String = first
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex.len() >= 32 {
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    } else {
        first.to_string()
    }
}

/// Decode an OSTA compressed Unicode (CS0) dstring.
///
/// Returns the text and whether the compression id named a character set this
/// reader cannot decode; the text is then a Latin-1 fallback.
fn decode_dstring(bytes: &[u8]) -> (String, bool) {
    let Some((&compression, rest)) = bytes.split_first() else {
        return (String::new(), false);
    };
    match compression {
        0 => (String::new(), false),
        8 => {
            let text = rest
                .iter()
                .take_while(|&&byte| byte != 0)
                .map(|&byte| byte as char)
                .collect();
            (text, false)
        }
        16 => {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .take_while(|pair| pair.iter().any(|&byte| byte != 0))
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            (String::from_utf16_lossy(&units), false)
        }
        _ => (rest.iter().map(|&byte| byte as char).collect(), true),
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// Round up to the four-byte alignment descriptors use.
fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|value| value & !3)
}

/// Parse the extended attribute area of a file entry, bounded by `end` and by
/// the per-entry caps.
fn parse_extended_attributes(block: &[u8], start: usize, end: usize) -> Vec<ExtendedAttribute> {
    let mut attributes = Vec::new();
    if start >= end {
        return attributes;
    }
    let mut position = start;
    // The area may begin with its own header descriptor.
    if end.saturating_sub(position) >= 24 && le16(block, position) == Some(TAG_EAHD) {
        position += 24;
    }
    let end = end.min(block.len());
    let mut kept = 0usize;
    while attributes.len() < MAX_EXTENDED_ATTRIBUTES
        && position
            .checked_add(12)
            .is_some_and(|header_end| header_end <= end)
    {
        let (Some(attr_type), Some(attr_length)) =
            (le32(block, position), le32(block, position + 8))
        else {
            break;
        };
        let Ok(attr_length) = usize::try_from(attr_length) else {
            break;
        };
        let data_start = position + 12;
        let Some(data_end) = data_start.checked_add(attr_length) else {
            break;
        };
        if data_end > end || kept.saturating_add(attr_length) > MAX_EXTENDED_ATTRIBUTE_BYTES {
            break;
        }
        kept += attr_length;
        let Some(data) = block.get(data_start..data_end) else {
            break;
        };
        attributes.push(ExtendedAttribute {
            attr_type,
            data: data.to_vec(),
        });
        let Some(next) = align4(data_end) else {
            break;
        };
        position = next;
    }
    attributes
}

/// Creation time from the file times extended attribute, if present.
fn file_times_creation(attributes: &[ExtendedAttribute]) -> Option<UdfTime> {
    attributes.iter().find_map(|attribute| {
        if attribute.attr_type != EA_FILE_TIMES && attribute.attr_type != EA_FILE_TIMES_ECMA {
            return None;
        }
        let existence = le32(&attribute.data, 4)?;
        if existence & 1 == 0 {
            return None;
        }
        timestamp(&attribute.data, 8)
    })
}

fn field(bytes: &[u8], start: usize, length: usize) -> &[u8] {
    bytes
        .get(start..start.saturating_add(length))
        .unwrap_or(&[])
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// An extent address: byte length and starting logical sector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ExtentAd {
    length: u32,
    location: u32,
}

fn extent_ad(bytes: &[u8], at: usize) -> Option<ExtentAd> {
    Some(ExtentAd {
        length: le32(bytes, at)?,
        location: le32(bytes, at + 4)?,
    })
}

/// A long allocation descriptor: partition-relative block and partition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LongAd {
    block: u32,
    partition: u16,
}

fn long_ad(bytes: &[u8], at: usize) -> Option<LongAd> {
    Some(LongAd {
        block: le32(bytes, at + 4)?,
        partition: le16(bytes, at + 8)?,
    })
}

/// Validate a descriptor tag: identifier, version, checksum and, when it fits,
/// the CRC of the covered bytes.
fn check_tag(data: &[u8]) -> Result<u16, UdfError> {
    let header = data.get(..16).ok_or(UdfError::InvalidDescriptor)?;
    let ident = u16::from_le_bytes([header[0], header[1]]);
    let version = u16::from_le_bytes([header[2], header[3]]);
    if version != 2 && version != 3 {
        return Err(UdfError::InvalidDescriptor);
    }
    let checksum = header
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != 4)
        .fold(0u8, |sum, (_, &byte)| sum.wrapping_add(byte));
    if checksum != header[4] {
        return Err(UdfError::InvalidDescriptor);
    }
    let stored_crc = u16::from_le_bytes([header[8], header[9]]);
    let crc_length = usize::from(u16::from_le_bytes([header[10], header[11]]));
    if crc_length != 0
        && crc_length + 16 <= data.len()
        && crc16(&data[16..16 + crc_length]) != stored_crc
    {
        return Err(UdfError::InvalidDescriptor);
    }
    Ok(ident)
}

/// CRC-16/CCITT as ECMA-167 uses it: polynomial 0x1021, initial value 0.
fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Decode one ECMA-167 timestamp.
fn timestamp(bytes: &[u8], at: usize) -> Option<UdfTime> {
    let field = bytes.get(at..at.checked_add(12)?)?;
    let type_and_zone = u16::from_le_bytes([field[0], field[1]]);
    let year = u16::from_le_bytes([field[2], field[3]]);
    let month = field[4];
    let day = field[5];
    let hour = field[6];
    let minute = field[7];
    let second = field[8];
    if year == 0 && month == 0 && day == 0 && hour == 0 && minute == 0 && second == 0 {
        return None;
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let raw = (type_and_zone & 0x0FFF) as i16;
    let offset = if raw & 0x0800 != 0 { raw - 0x1000 } else { raw };
    let kind = type_and_zone >> 12;
    Some(UdfTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        centiseconds: field[9],
        gmt_offset: if kind == 1 { offset } else { 0 },
    })
}

/// The version named by the volume recognition sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nsr {
    Nsr02,
    Nsr03,
}

/// Descriptors collected from one volume descriptor sequence.
#[derive(Default)]
struct DescriptorSet<'a> {
    pvd: Option<(u32, &'a [u8])>,
    lvd: Option<(u32, &'a [u8])>,
    usd: Option<(u32, &'a [u8])>,
    partitions: Vec<&'a [u8]>,
    invalid_tag: bool,
}

impl<'a> DescriptorSet<'a> {
    fn pvd(&self) -> Option<&'a [u8]> {
        self.pvd.map(|(_, block)| block)
    }

    fn lvd(&self) -> Option<&'a [u8]> {
        self.lvd.map(|(_, block)| block)
    }

    fn usd(&self) -> Option<&'a [u8]> {
        self.usd.map(|(_, block)| block)
    }
}

/// Keep the descriptor with the highest volume descriptor sequence number.
fn record<'d>(slot: &mut Option<(u32, &'d [u8])>, block: &'d [u8]) {
    let number = le32(block, 16).unwrap_or(0);
    if slot.as_ref().is_none_or(|(current, _)| number >= *current) {
        *slot = Some((number, block));
    }
}

/// One file or directory section, as a block range plus its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    kind: ExtentKind,
    block: u32,
    partition: u16,
    length: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtentKind {
    Recorded,
    Hole,
}

/// A partition as addressed through one partition map.
#[derive(Clone, Debug)]
struct Partition {
    kind: PartitionKind,
    start: u32,
    length: u32,
}

impl Partition {
    fn unsupported() -> Self {
        Self {
            kind: PartitionKind::Unsupported,
            start: 0,
            length: 0,
        }
    }
}

#[derive(Clone, Debug)]
enum PartitionKind {
    Physical,
    Metadata {
        extents: Vec<Extent>,
    },
    /// Virtual partition: a VAT mapping into the physical partition.
    Virtual {
        vat: Vec<u32>,
        physical: u16,
    },
    /// Sparable partition: packet reallocation over the partition blocks.
    Sparable {
        packet_length: u16,
        sparing: Vec<(u32, u32)>,
    },
    Unsupported,
}

/// The fields of a file entry the reader keeps.
#[derive(Clone, Debug)]
struct Icb {
    file_type: u8,
    flags: u16,
    uid: u32,
    gid: u32,
    permissions: u32,
    link_count: u16,
    size: u64,
    creation: Option<UdfTime>,
    access: Option<UdfTime>,
    modification: Option<UdfTime>,
    attribute: Option<UdfTime>,
    extents: Vec<Extent>,
    embedded: Option<Vec<u8>>,
    extended_attributes: Vec<ExtendedAttribute>,
    unique_id: u64,
    streams: Vec<NamedStream>,
    partition: u16,
    parent: BlockAddress,
}
