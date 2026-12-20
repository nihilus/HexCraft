//! ISO 9660 (ECMA-119) reader, with Joliet and Rock Ridge names.
//!
//! The reader walks the directory tree of an image held in memory. Paths are
//! relative to the volume root and use `/` as separator; [`Iso9660::entries`]
//! returns the tree flattened depth-first, each entry carrying its full path.
//! The El Torito boot catalog of a bootable image is validated, parsed into
//! [`Iso9660::boot_catalog`], and its boot images are read with
//! [`Iso9660::read_boot_image`].
//!
//! Rock Ridge is read in full: SUSP skip from the `SP` entry, continuation
//! areas (`CE`) chained across blocks, and relocated directories through
//! `CL`, `PL` and `RE`. Multi-session images have every session's tree
//! walked: [`Iso9660::entries`] and [`Iso9660::by_path`] use the last
//! session (as operating systems mount it), while
//! [`Iso9660::session_entries`] and [`Iso9660::by_path_in_session`] reach
//! the earlier sessions, whose entries carry their session index. A later
//! session's descriptor set is located by scanning sector-aligned sets
//! after the previous terminator and validating them strictly (both-endian
//! fields must agree and the root, path table and volume size must use
//! absolute addressing past the set), because ISO 9660 stores no pointer
//! to the next session -- a drive's table of contents normally supplies
//! it. The older High Sierra format (`CDROM` descriptors) is detected and
//! walked as a single session.

use crate::encoding::TextEncoding;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Sector holding the first volume descriptor.
const DESCRIPTOR_SECTOR: usize = 16;
/// Volume descriptors are always recorded in 2048-byte sectors.
const DESCRIPTOR_SIZE: usize = 2048;
/// Upper bound on the descriptor set, in case the terminator is missing.
const MAX_DESCRIPTORS: usize = 64;
/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Extents a single multi-extent file may span.
const MAX_EXTENTS: usize = 1024;
/// Continuation areas a single Rock Ridge record may chain through.
const MAX_CONTINUATIONS: usize = 16;
/// Boot catalog sections a catalog may chain through.
const MAX_BOOT_SECTIONS: usize = 32;
/// Boot entries a catalog may list; a catalog may span several sectors.
const MAX_BOOT_ENTRIES: usize = 1024;
/// Size of one El Torito catalog entry.
const BOOT_ENTRY_SIZE: usize = 32;
/// The El Torito sector count is in 512-byte virtual sectors.
const BOOT_SECTOR_SIZE: usize = 512;
/// Descriptor sets (sessions) a multi-session image may chain through.
const MAX_SESSIONS: usize = 8;
/// Continuation areas queued for one Rock Ridge record.
const MAX_QUEUED_CONTINUATIONS: usize = 256;

const FLAG_HIDDEN: u8 = 0x01;
const FLAG_DIRECTORY: u8 = 0x02;
const FLAG_ASSOCIATED: u8 = 0x04;
const FLAG_MULTI_EXTENT: u8 = 0x80;

/// A failure while locating or reading the volume descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoError {
    /// The image ends before the first volume descriptor.
    TooShort,
    /// No primary volume descriptor (type 1) was found.
    MissingPrimaryVolumeDescriptor,
    /// A descriptor has a bad `CD001` identifier, version or fields.
    InvalidVolumeDescriptor,
    /// The declared logical block size is unusable.
    InvalidBlockSize,
    /// A boot record points at a catalog that is out of bounds, fails
    /// validation, or is truncated mid-section.
    InvalidBootCatalog,
}

impl fmt::Display for IsoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsoError::TooShort => write!(f, "the image is too short for a volume descriptor"),
            IsoError::MissingPrimaryVolumeDescriptor => {
                write!(f, "no primary volume descriptor found")
            }
            IsoError::InvalidVolumeDescriptor => write!(f, "invalid volume descriptor"),
            IsoError::InvalidBlockSize => write!(f, "invalid logical block size"),
            IsoError::InvalidBootCatalog => write!(f, "invalid El Torito boot catalog"),
        }
    }
}

impl std::error::Error for IsoError {}

/// The on-disc format of the volume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IsoFormat {
    /// ECMA-119 / ISO 9660, with Joliet and Rock Ridge extensions.
    #[default]
    Iso9660,
    /// The High Sierra format ("CDROM" descriptors) ISO 9660 grew out of.
    HighSierra,
}

/// A date and time as recorded by ISO 9660.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// Offset from UTC in 15-minute units, as stored on disc.
    pub gmt_offset: i8,
}

impl IsoDate {
    /// The 17-byte descriptor form: `YYYYMMDDHHMMSS` hundredths and offset.
    fn from_long(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 17 || bytes[..16].iter().all(|&byte| byte == b'0' || byte == 0) {
            return None;
        }
        let number = |range: std::ops::Range<usize>| -> Option<u32> {
            bytes.get(range)?.iter().try_fold(0u32, |value, &byte| {
                if !byte.is_ascii_digit() {
                    return None;
                }
                value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))
            })
        };
        let date = Self {
            year: u16::try_from(number(0..4)?).ok()?,
            month: u8::try_from(number(4..6)?).ok()?,
            day: u8::try_from(number(6..8)?).ok()?,
            hour: u8::try_from(number(8..10)?).ok()?,
            minute: u8::try_from(number(10..12)?).ok()?,
            second: u8::try_from(number(12..14)?).ok()?,
            gmt_offset: normalize_offset(bytes[16] as i8),
        };
        date.is_plausible().then_some(date)
    }

    /// The 7-byte directory record form: years since 1900 and a signed offset.
    fn from_short(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 7 || bytes[..6].iter().all(|&byte| byte == 0) {
            return None;
        }
        let date = Self {
            year: 1900 + u16::from(bytes[0]),
            month: bytes[1],
            day: bytes[2],
            hour: bytes[3],
            minute: bytes[4],
            second: bytes[5],
            gmt_offset: normalize_offset(bytes[6] as i8),
        };
        date.is_plausible().then_some(date)
    }

    /// The 6-byte High Sierra directory record form: years since 1900, no
    /// GMT offset.
    fn from_high_sierra(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 6 || bytes[..6].iter().all(|&byte| byte == 0) {
            return None;
        }
        let date = Self {
            year: 1900 + u16::from(bytes[0]),
            month: bytes[1],
            day: bytes[2],
            hour: bytes[3],
            minute: bytes[4],
            second: bytes[5],
            gmt_offset: 0,
        };
        date.is_plausible().then_some(date)
    }

    fn is_plausible(&self) -> bool {
        (1..=12).contains(&self.month)
            && (1..=31).contains(&self.day)
            && self.hour <= 23
            && self.minute <= 59
            && self.second <= 60
    }
}

fn normalize_offset(offset: i8) -> i8 {
    // -128 is the "unspecified" marker in both date formats.
    if offset == -128 { 0 } else { offset }
}

impl fmt::Display for IsoDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )?;
        if self.gmt_offset != 0 {
            let minutes = i16::from(self.gmt_offset) * 15;
            let sign = if minutes < 0 { '-' } else { '+' };
            let minutes = minutes.abs();
            write!(f, " {sign}{:02}:{:02}", minutes / 60, minutes % 60)?;
        }
        Ok(())
    }
}

/// The volume information of one volume descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeInfo {
    pub system_identifier: String,
    pub volume_identifier: String,
    /// Volume size in logical blocks.
    pub volume_space_size: u32,
    pub logical_block_size: u16,
    pub volume_set_size: u16,
    pub volume_sequence: u16,
    pub path_table_size: u32,
    pub path_table_location: u32,
    pub root_extent: u32,
    pub root_size: u32,
    pub root_extended_attribute_length: u8,
    pub creation: Option<IsoDate>,
    pub modification: Option<IsoDate>,
    /// `%/@`, `%/C` or `%/E` on a Joliet supplementary descriptor.
    pub escape_sequence: Option<[u8; 3]>,
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the volume root, `/`-separated (`SUB/INNER.BIN`).
    pub path: String,
    /// Display name: Joliet, then Rock Ridge, then the ISO identifier.
    pub name: String,
    /// Index of the session whose tree holds this entry, 0 for the oldest.
    pub session: usize,
    pub is_dir: bool,
    /// First extent's logical block address.
    pub extent: u32,
    /// Total data length, summed over the extents of a multi-extent file.
    pub size: u64,
    pub timestamp: Option<IsoDate>,
    /// The Rock Ridge `NM` name, when the primary tree is used and it has one.
    pub rock_ridge_name: Option<String>,
    /// Rock Ridge `SL` target.
    pub symlink: Option<String>,
    /// Rock Ridge `PX` permission and type bits.
    pub mode: Option<u32>,
    /// Rock Ridge `PL` parent link of a relocated directory, as an extent.
    pub parent_link: Option<u32>,
    pub hidden: bool,
    pub associated: bool,
    pub file_unit_size: u8,
    pub interleave_gap: u8,
    pub volume_sequence: u16,
    pub extended_attribute_length: u8,
    extents: Vec<Extent>,
    multi_extent: bool,
}

/// A file section: where it starts and how many bytes it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    location: u32,
    length: u32,
    xar_len: u8,
}

/// One bootable image listed in the El Torito boot catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootEntry {
    /// Platform id of the containing catalog or section: 0 x86, 1 PowerPC,
    /// 2 Mac, 0xEF EFI.
    pub platform: u8,
    /// Whether the entry is marked bootable (`0x88`).
    pub bootable: bool,
    /// Media type: 0 no emulation, 1 1.2 MB, 2 1.44 MB, 3 2.88 MB, 4 hard disk.
    pub media_type: u8,
    /// Load segment of the boot image.
    pub load_segment: u16,
    /// System type byte (0 for a plain x86 image).
    pub system_type: u8,
    /// Number of 512-byte virtual sectors to load.
    pub sector_count: u16,
    /// Logical block address of the boot image, in 2048-byte blocks.
    pub load_address: u32,
}

/// One section of the El Torito boot catalog: the default entry, or the
/// entries following one section header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootSection {
    /// Platform id of the section: 0 x86, 1 PowerPC, 2 Mac, 0xEF EFI. The
    /// default section carries the validation entry's platform.
    pub platform: u8,
    /// Identifier string of the section header; empty for the default
    /// section, which has no header.
    pub id: String,
    /// Whether this is the default (initial) section.
    pub default: bool,
    /// Index of this section's first entry in [`BootCatalog::entries`].
    pub first_entry: usize,
    /// Number of entries this section contributed.
    pub entry_count: usize,
}

/// The El Torito boot catalog of an ISO 9660 image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootCatalog {
    /// Platform id of the validation entry.
    pub platform: u8,
    /// Manufacturer id of the validation entry.
    pub id: String,
    /// The default entry, when present, followed by every section entry.
    pub entries: Vec<BootEntry>,
    /// The default section when it contributed an entry, then one section
    /// per section header, in catalog order.
    pub sections: Vec<BootSection>,
}

/// One walked session: its volume descriptors and directory tree.
struct SessionTree {
    primary: VolumeInfo,
    supplementary: Option<VolumeInfo>,
    joliet: bool,
    block_size: usize,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    multi_extent_data: BTreeMap<String, Vec<u8>>,
}

impl SessionTree {
    fn by_path(&self, path: &str) -> Option<&Entry> {
        self.index
            .get(path)
            .and_then(|index| self.entries.get(*index))
    }
}

/// A parsed ISO 9660 volume.
pub struct Iso9660<'a> {
    image: &'a [u8],
    /// The primary descriptor of the last session.
    pub primary: VolumeInfo,
    /// The Joliet supplementary descriptor of the last session, if any.
    pub supplementary: Option<VolumeInfo>,
    primary_volumes: Vec<VolumeInfo>,
    supplementary_volumes: Vec<VolumeInfo>,
    trees: Vec<SessionTree>,
    format: IsoFormat,
    boot: Option<BootCatalog>,
    boot_error: Option<IsoError>,
    session_error: Option<IsoError>,
}

impl<'a> Iso9660<'a> {
    /// Locate the volume descriptors and walk every session's tree.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, IsoError> {
        let descriptors = scan_descriptors(bytes)?;
        let format = descriptors.format;
        let session_error = descriptors.error;

        let mut trees = Vec::with_capacity(descriptors.sets.len());
        let mut primary_volumes = Vec::new();
        let mut supplementary_volumes = Vec::new();
        for (session, set) in descriptors.sets.iter().enumerate() {
            for &sector in &set.primaries {
                if let Ok(block) = descriptor(bytes, sector)
                    && let Ok(info) = parse_volume_descriptor(block, format, false)
                {
                    primary_volumes.push(info);
                }
            }
            for &sector in &set.supplementary {
                if let Ok(block) = descriptor(bytes, sector)
                    && let Ok(info) = parse_volume_info(block, true)
                {
                    supplementary_volumes.push(info);
                }
            }
            // A supplementary descriptor only describes its session when it
            // follows that session's primary descriptor.
            let primary_sector = *set
                .primaries
                .last()
                .ok_or(IsoError::MissingPrimaryVolumeDescriptor)?;
            let primary =
                parse_volume_descriptor(descriptor(bytes, primary_sector)?, format, false)?;
            let supplementary = set
                .supplementary
                .last()
                .copied()
                .filter(|&sector| sector > primary_sector)
                .and_then(|sector| descriptor(bytes, sector).ok())
                .and_then(|block| parse_volume_info(block, true).ok());
            trees.push(build_session_tree(
                bytes,
                format,
                session,
                &primary,
                &supplementary,
            ));
        }

        let primary = trees
            .last()
            .map(|tree| tree.primary.clone())
            .ok_or(IsoError::MissingPrimaryVolumeDescriptor)?;
        let supplementary = trees.last().and_then(|tree| tree.supplementary.clone());

        // The last session carrying a boot record supplies the catalog; a
        // malformed catalog is a typed error, not a silent absence.
        let (boot, boot_error) = match descriptors
            .sets
            .iter()
            .rev()
            .find_map(|set| set.boot)
            .and_then(|sector| descriptor(bytes, sector).ok())
            .and_then(|block| array_at(block, 71))
        {
            Some(bytes_at) => {
                let catalog = usize::try_from(u32::from_le_bytes(bytes_at)).unwrap_or(usize::MAX);
                match parse_boot_catalog(bytes, catalog) {
                    Ok(catalog) => (Some(catalog), None),
                    Err(error) => (None, Some(error)),
                }
            }
            None => (None, None),
        };

        Ok(Self {
            image: bytes,
            primary,
            supplementary,
            primary_volumes,
            supplementary_volumes,
            trees,
            format,
            boot,
            boot_error,
            session_error,
        })
    }

    /// The on-disc format: ISO 9660 or High Sierra.
    pub fn format(&self) -> IsoFormat {
        self.format
    }

    /// Whether the volume is in the High Sierra format.
    pub fn high_sierra(&self) -> bool {
        self.format == IsoFormat::HighSierra
    }

    /// Number of sessions found; more than one means a multi-session
    /// image. Every session's tree is walked.
    pub fn session_count(&self) -> usize {
        self.trees.len()
    }

    /// The first [`IsoError`] from a rejected later-session descriptor
    /// set, when a candidate set after an earlier session failed strict
    /// validation. The earlier sessions still parsed.
    pub fn session_scan_error(&self) -> Option<IsoError> {
        self.session_error
    }

    /// Every primary volume descriptor, oldest session first.
    pub fn primary_volumes(&self) -> &[VolumeInfo] {
        &self.primary_volumes
    }

    /// Every Joliet supplementary volume descriptor, oldest session first.
    pub fn supplementary_volumes(&self) -> &[VolumeInfo] {
        &self.supplementary_volumes
    }

    /// Every file and directory below the root of the last session,
    /// depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.trees
            .last()
            .map(|tree| tree.entries.clone())
            .unwrap_or_default()
    }

    /// The entries of one session (0 is the oldest), depth-first.
    pub fn session_entries(&self, session: usize) -> Option<&[Entry]> {
        self.trees.get(session).map(|tree| tree.entries.as_slice())
    }

    /// Look an entry up by path in the last session, with or without a
    /// leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let path = normalize_path(path);
        self.trees.last()?.by_path(&path)
    }

    /// Look an entry up by path in one session (0 is the oldest).
    pub fn by_path_in_session(&self, path: &str, session: usize) -> Option<&Entry> {
        let path = normalize_path(path);
        self.trees.get(session)?.by_path(&path)
    }

    /// The bytes of a file, bounded by the image, from the session the
    /// entry came from. Directories, interleaved files and files split
    /// over non-readable extents yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<&[u8]> {
        if entry.is_dir || entry.file_unit_size != 0 {
            return None;
        }
        let tree = self.trees.get(entry.session)?;
        if entry.multi_extent {
            if let Some(data) = tree.multi_extent_data.get(&entry.path) {
                return Some(data.as_slice());
            }
            // A multi-extent file whose later extents are unreadable, or a
            // lone extent still flagged as multi-extent, is only readable
            // when it has exactly one extent.
            if entry.extents.len() != 1 {
                return None;
            }
        }
        let extent = entry.extents.first()?;
        image_slice(
            self.image,
            tree.block_size,
            extent.location,
            extent.xar_len,
            extent.length,
        )
    }

    /// The descriptor whose names the last session's tree uses.
    pub fn volume(&self) -> &VolumeInfo {
        match self.trees.last() {
            Some(tree) if tree.joliet => tree.supplementary.as_ref().unwrap_or(&tree.primary),
            Some(tree) => &tree.primary,
            None => &self.primary,
        }
    }

    /// Whether the last session's tree was read from its Joliet
    /// supplementary descriptor.
    pub fn joliet(&self) -> bool {
        self.trees.last().is_some_and(|tree| tree.joliet)
    }

    /// The El Torito boot catalog, when the image carries a valid one.
    pub fn boot_catalog(&self) -> Option<&BootCatalog> {
        self.boot.as_ref()
    }

    /// Why a present boot catalog could not be read: out of bounds,
    /// failed validation, or truncated mid-section. `None` when the
    /// catalog parsed or no boot record is present.
    pub fn boot_catalog_error(&self) -> Option<IsoError> {
        self.boot_error
    }

    /// The boot image bytes of one catalog entry, bounded by the image.
    pub fn read_boot_image(&self, entry: &BootEntry) -> Option<&[u8]> {
        let start = usize::try_from(entry.load_address)
            .ok()?
            .checked_mul(DESCRIPTOR_SIZE)?;
        let length = usize::from(entry.sector_count).checked_mul(BOOT_SECTOR_SIZE)?;
        let end = start.checked_add(length)?;
        self.image.get(start..end)
    }
}

/// Walk one session: its Joliet tree when that reads, else its primary.
fn build_session_tree(
    image: &[u8],
    format: IsoFormat,
    session: usize,
    primary: &VolumeInfo,
    supplementary: &Option<VolumeInfo>,
) -> SessionTree {
    let block_size = usize::from(primary.logical_block_size);
    let mut joliet = false;
    let mut tree = match supplementary {
        Some(supplementary) if supplementary.logical_block_size == primary.logical_block_size => {
            let mut tree = TreeBuilder::new(image, block_size, TreeFormat::Joliet, session);
            if tree.run(
                supplementary.root_extent,
                supplementary.root_extended_attribute_length,
                supplementary.root_size,
            ) {
                joliet = true;
                tree
            } else {
                primary_tree(image, block_size, primary, format, session)
            }
        }
        _ => primary_tree(image, block_size, primary, format, session),
    };
    SessionTree {
        primary: primary.clone(),
        supplementary: supplementary.clone(),
        joliet,
        block_size,
        entries: std::mem::take(&mut tree.entries),
        index: std::mem::take(&mut tree.index),
        multi_extent_data: std::mem::take(&mut tree.multi_extent_data),
    }
}

fn primary_tree<'a>(
    image: &'a [u8],
    block_size: usize,
    primary: &VolumeInfo,
    format: IsoFormat,
    session: usize,
) -> TreeBuilder<'a> {
    let tree_format = match format {
        IsoFormat::HighSierra => TreeFormat::HighSierra,
        IsoFormat::Iso9660 => TreeFormat::Iso,
    };
    let mut tree = TreeBuilder::new(image, block_size, tree_format, session);
    tree.run(
        primary.root_extent,
        primary.root_extended_attribute_length,
        primary.root_size,
    );
    tree
}

/// Read one directory record.
#[derive(Clone, Copy)]
struct Record<'r> {
    ext_attr_len: u8,
    extent: u32,
    data_length: u32,
    timestamp: Option<IsoDate>,
    flags: u8,
    file_unit: u8,
    gap: u8,
    volume_sequence: u16,
    name: &'r [u8],
    system_use: &'r [u8],
}

impl<'r> Record<'r> {
    fn parse(bytes: &'r [u8]) -> Option<Self> {
        Self::parse_with(bytes, false)
    }

    /// A High Sierra directory record: the date is 6 bytes and an extra
    /// reserved byte follows the flags, so only those two fields move.
    fn parse_high_sierra(bytes: &'r [u8]) -> Option<Self> {
        Self::parse_with(bytes, true)
    }

    fn parse_with(bytes: &'r [u8], high_sierra: bool) -> Option<Self> {
        let length = usize::from(*bytes.first()?);
        if length < 34 || length > bytes.len() {
            return None;
        }
        let record = &bytes[..length];
        let name_len = usize::from(record[32]);
        let name_end = 33usize.checked_add(name_len)?;
        if name_end > record.len() {
            return None;
        }
        let padding = if name_len % 2 == 0 { 1 } else { 0 };
        let system_use_start = name_end.checked_add(padding)?;
        let (timestamp, flags) = if high_sierra {
            (IsoDate::from_high_sierra(record.get(18..24)?), record[24])
        } else {
            (IsoDate::from_short(record.get(18..25)?), record[25])
        };
        Some(Self {
            ext_attr_len: record[1],
            extent: both_u32(record, 2)?,
            data_length: both_u32(record, 10)?,
            timestamp,
            flags,
            file_unit: record[26],
            gap: record[27],
            volume_sequence: both_u16(record, 28)?,
            name: &record[33..name_end],
            system_use: record.get(system_use_start..).unwrap_or(&[]),
        })
    }
}

/// Rock Ridge fields collected from a record's system use area.
#[derive(Clone, Debug, Default)]
struct RockRidge {
    name: Option<String>,
    symlink: Option<String>,
    mode: Option<u32>,
    timestamp: Option<IsoDate>,
    child_link: Option<u32>,
    parent_link: Option<u32>,
    relocated: bool,
    sp_skip: Option<usize>,
}

fn parse_rock_ridge(image: &[u8], block_size: usize, system_use: &[u8], skip: usize) -> RockRidge {
    let mut rr = RockRidge::default();
    let mut continuations: VecDeque<(usize, usize)> = VecDeque::new();
    let start = skip.min(system_use.len());
    parse_susp(
        system_use.get(start..).unwrap_or(&[]),
        &mut rr,
        &mut continuations,
        block_size,
    );
    let mut followed = 0;
    while let Some((offset, length)) = continuations.pop_front() {
        if followed >= MAX_CONTINUATIONS {
            break;
        }
        followed += 1;
        let Some(end) = offset.checked_add(length) else {
            break;
        };
        let Some(data) = image.get(offset..end) else {
            break;
        };
        parse_susp(data, &mut rr, &mut continuations, block_size);
    }
    rr
}

fn parse_susp(
    data: &[u8],
    rr: &mut RockRidge,
    continuations: &mut VecDeque<(usize, usize)>,
    block_size: usize,
) {
    let mut position = 0usize;
    while position + 4 <= data.len() {
        let signature = &data[position..position + 2];
        let length = usize::from(data[position + 2]);
        if length < 4 || position + length > data.len() {
            break;
        }
        let payload = &data[position + 4..position + length];
        match signature {
            b"SP" => {
                if payload.len() >= 3 && payload[0] == 0xBE && payload[1] == 0xEF {
                    rr.sp_skip = Some(usize::from(payload[2]));
                }
            }
            b"NM" => parse_nm(payload, rr),
            b"PX" => rr.mode = both_u32(payload, 0),
            b"SL" => parse_sl(payload, rr),
            b"TF" => parse_tf(payload, rr),
            b"CE" => {
                if let (Some(block), Some(offset), Some(length)) = (
                    both_u32(payload, 0),
                    both_u32(payload, 8),
                    both_u32(payload, 16),
                ) {
                    let start = usize::try_from(block)
                        .ok()
                        .and_then(|block| block.checked_mul(block_size))
                        .and_then(|start| start.checked_add(usize::try_from(offset).ok()?));
                    if let Some(start) = start
                        && continuations.len() < MAX_QUEUED_CONTINUATIONS
                    {
                        continuations.push_back((start, usize::try_from(length).unwrap_or(0)));
                    }
                }
            }
            b"CL" => rr.child_link = both_u32(payload, 0),
            b"PL" => rr.parent_link = both_u32(payload, 0),
            b"RE" => rr.relocated = true,
            b"ST" => break,
            _ => {}
        }
        position += length;
    }
}

fn parse_nm(payload: &[u8], rr: &mut RockRidge) {
    let Some((&flags, name)) = payload.split_first() else {
        return;
    };
    if flags & 0x02 != 0 {
        rr.name.get_or_insert_with(String::new).push('.');
    } else if flags & 0x04 != 0 {
        rr.name.get_or_insert_with(String::new).push_str("..");
    } else {
        rr.name
            .get_or_insert_with(String::new)
            .push_str(&String::from_utf8_lossy(name));
    }
}

fn parse_sl(payload: &[u8], rr: &mut RockRidge) {
    let Some((_flags, mut rest)) = payload.split_first() else {
        return;
    };
    let target = rr.symlink.get_or_insert_with(String::new);
    let mut pending = String::new();
    while rest.len() >= 2 {
        let flags = rest[0];
        let length = usize::from(rest[1]);
        rest = &rest[2..];
        let Some(component) = rest.get(..length) else {
            break;
        };
        rest = &rest[length..];
        pending.push_str(&String::from_utf8_lossy(component));
        // A component with the continuation flag is completed by the next one.
        if flags & 0x01 != 0 {
            continue;
        }
        let text = std::mem::take(&mut pending);
        if flags & 0x08 != 0 {
            target.clear();
            target.push('/');
            target.push_str(&text);
        } else if flags & 0x04 != 0 {
            append_sl_component(target, "..");
        } else if flags & 0x02 == 0 {
            append_sl_component(target, &text);
        }
    }
}

fn append_sl_component(target: &mut String, component: &str) {
    if !target.is_empty() && !target.ends_with('/') {
        target.push('/');
    }
    target.push_str(component);
}

fn parse_tf(payload: &[u8], rr: &mut RockRidge) {
    let Some(&flags) = payload.first() else {
        return;
    };
    let long = flags & 0x80 != 0;
    let size = if long { 17 } else { 7 };
    let mut position = 1usize;
    let mut creation = None;
    let mut modification = None;
    for bit in 0..7 {
        if flags & (1 << bit) == 0 {
            continue;
        }
        let Some(field) = payload.get(position..position + size) else {
            break;
        };
        let date = if long {
            IsoDate::from_long(field)
        } else {
            IsoDate::from_short(field)
        };
        match bit {
            0 => creation = date,
            1 => modification = date,
            _ => {}
        }
        position += size;
    }
    rr.timestamp = modification.or(creation);
}

/// Which directory tree a walker reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TreeFormat {
    Iso,
    Joliet,
    HighSierra,
}

impl TreeFormat {
    fn is_joliet(self) -> bool {
        self == TreeFormat::Joliet
    }

    fn is_high_sierra(self) -> bool {
        self == TreeFormat::HighSierra
    }

    fn uses_rock_ridge(self) -> bool {
        self == TreeFormat::Iso
    }
}

/// Walks one directory tree, collecting entries and multi-extent data.
struct TreeBuilder<'a> {
    image: &'a [u8],
    block_size: usize,
    format: TreeFormat,
    session: usize,
    susp_skip: usize,
    visited: BTreeSet<u32>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    multi_extent_data: BTreeMap<String, Vec<u8>>,
}

impl<'a> TreeBuilder<'a> {
    fn new(image: &'a [u8], block_size: usize, format: TreeFormat, session: usize) -> Self {
        Self {
            image,
            block_size,
            format,
            session,
            susp_skip: 0,
            visited: BTreeSet::new(),
            entries: Vec::new(),
            index: BTreeMap::new(),
            multi_extent_data: BTreeMap::new(),
        }
    }

    fn parse_record<'r>(&self, bytes: &'r [u8]) -> Option<Record<'r>> {
        if self.format.is_high_sierra() {
            Record::parse_high_sierra(bytes)
        } else {
            Record::parse(bytes)
        }
    }

    /// Walk from the root record; true when its directory could be read.
    fn run(&mut self, extent: u32, xar_len: u8, length: u32) -> bool {
        self.walk_directory(extent, xar_len, length, "", 0)
    }

    fn walk_directory(
        &mut self,
        extent: u32,
        xar_len: u8,
        length: u32,
        parent: &str,
        depth: usize,
    ) -> bool {
        if depth > MAX_DEPTH || !self.visited.insert(extent) {
            return false;
        }
        let Some(data) = image_slice(self.image, self.block_size, extent, xar_len, length) else {
            return false;
        };
        let block = self.block_size;
        let mut position = 0usize;
        let mut pending: Option<Entry> = None;
        while position < data.len() {
            if self.entries.len() >= MAX_ENTRIES {
                break;
            }
            let record_length = usize::from(data[position]);
            if record_length == 0 {
                // Records never cross a sector; zero padding runs to its end.
                let next = (position / block + 1).saturating_mul(block);
                if next <= position {
                    break;
                }
                position = next;
                continue;
            }
            let Some(bytes) = data.get(position..position.saturating_add(record_length)) else {
                break;
            };
            position += record_length;
            let Some(record) = self.parse_record(bytes) else {
                continue;
            };
            if record.name.len() == 1 && (record.name[0] == 0 || record.name[0] == 1) {
                if self.format.uses_rock_ridge() {
                    let rr = parse_rock_ridge(self.image, block, record.system_use, self.susp_skip);
                    if let Some(skip) = rr.sp_skip {
                        self.susp_skip = skip;
                    }
                }
                continue;
            }

            let decoded = if self.format.is_joliet() {
                decode_ucs2(record.name)
            } else {
                TextEncoding::Latin1.decode(record.name)
            };
            let iso_name = strip_version(&decoded);
            if iso_name.is_empty() {
                continue;
            }

            let rr = if self.format.uses_rock_ridge() {
                parse_rock_ridge(self.image, block, record.system_use, self.susp_skip)
            } else {
                RockRidge::default()
            };
            if let Some(skip) = rr.sp_skip {
                self.susp_skip = skip;
            }
            if rr.relocated {
                continue;
            }
            let name = if self.format.is_joliet() {
                iso_name
            } else {
                rr.name.clone().unwrap_or(iso_name)
            };
            if name.is_empty() {
                continue;
            }
            let path = join_path(parent, &name);
            let is_dir = record.flags & FLAG_DIRECTORY != 0;

            if !is_dir {
                let multi = record.flags & FLAG_MULTI_EXTENT != 0;
                if multi || pending.is_some() {
                    let same = pending.as_ref().is_some_and(|entry| entry.path == path);
                    if same {
                        let done = {
                            let entry = pending.as_mut().expect("pending record");
                            entry.extents.push(Extent {
                                location: record.extent,
                                length: record.data_length,
                                xar_len: record.ext_attr_len,
                            });
                            entry.size = entry.size.saturating_add(u64::from(record.data_length));
                            entry.extents.len() >= MAX_EXTENTS || !multi
                        };
                        if done {
                            let entry = pending.take().expect("pending record");
                            self.finish_multi(entry);
                        }
                        continue;
                    }
                    if let Some(entry) = pending.take() {
                        self.finish_multi(entry);
                    }
                    if multi {
                        let mut entry = self.make_entry(
                            path,
                            name,
                            &record,
                            &rr,
                            record.extent,
                            record.ext_attr_len,
                            record.data_length,
                            false,
                        );
                        entry.multi_extent = true;
                        pending = Some(entry);
                        continue;
                    }
                }
                let entry = self.make_entry(
                    path,
                    name,
                    &record,
                    &rr,
                    record.extent,
                    record.ext_attr_len,
                    record.data_length,
                    false,
                );
                self.push_entry(entry);
                continue;
            }

            let (target_extent, target_xar, target_length) = match rr.child_link {
                Some(linked) => {
                    let (linked_length, linked_xar) = self
                        .probe_directory(linked)
                        .unwrap_or((record.data_length, record.ext_attr_len));
                    (linked, linked_xar, linked_length)
                }
                None => (record.extent, record.ext_attr_len, record.data_length),
            };
            let entry = self.make_entry(
                path.clone(),
                name,
                &record,
                &rr,
                target_extent,
                target_xar,
                target_length,
                true,
            );
            self.push_entry(entry);
            if depth < MAX_DEPTH {
                self.walk_directory(target_extent, target_xar, target_length, &path, depth + 1);
            }
        }
        if let Some(entry) = pending {
            self.finish_multi(entry);
        }
        true
    }

    /// Read a directory's own `.` record for its extent length and xattr size.
    fn probe_directory(&self, extent: u32) -> Option<(u32, u8)> {
        let start = usize::try_from(extent).ok()?.checked_mul(self.block_size)?;
        let end = start.checked_add(self.block_size)?;
        let record = self.parse_record(self.image.get(start..end)?)?;
        (record.name.first() == Some(&0)).then_some((record.data_length, record.ext_attr_len))
    }

    #[allow(clippy::too_many_arguments)]
    fn make_entry(
        &self,
        path: String,
        name: String,
        record: &Record,
        rr: &RockRidge,
        extent: u32,
        xar_len: u8,
        length: u32,
        is_dir: bool,
    ) -> Entry {
        Entry {
            path,
            name,
            session: self.session,
            is_dir,
            extent,
            size: u64::from(length),
            timestamp: rr.timestamp.or(record.timestamp),
            rock_ridge_name: if self.format.is_joliet() {
                None
            } else {
                rr.name.clone()
            },
            symlink: rr.symlink.clone(),
            mode: rr.mode,
            parent_link: rr.parent_link,
            hidden: record.flags & FLAG_HIDDEN != 0,
            associated: record.flags & FLAG_ASSOCIATED != 0,
            file_unit_size: record.file_unit,
            interleave_gap: record.gap,
            volume_sequence: record.volume_sequence,
            extended_attribute_length: xar_len,
            extents: vec![Extent {
                location: extent,
                length,
                xar_len,
            }],
            multi_extent: false,
        }
    }

    fn finish_multi(&mut self, mut entry: Entry) {
        if let Some(first) = entry.extents.first() {
            entry.extent = first.location;
        }
        if entry.multi_extent && entry.extents.len() > 1 && entry.file_unit_size == 0 {
            let total: u64 = entry.extents.iter().map(|e| u64::from(e.length)).sum();
            // Concatenating costs memory; never let a corrupt image claim more
            // data than the image itself could hold.
            if total <= self.image.len() as u64 {
                let mut data = Vec::with_capacity(total as usize);
                let mut complete = true;
                for extent in &entry.extents {
                    match image_slice(
                        self.image,
                        self.block_size,
                        extent.location,
                        extent.xar_len,
                        extent.length,
                    ) {
                        Some(part) => data.extend_from_slice(part),
                        None => {
                            complete = false;
                            break;
                        }
                    }
                }
                if complete {
                    self.multi_extent_data.insert(entry.path.clone(), data);
                }
            }
        }
        self.push_entry(entry);
    }

    fn push_entry(&mut self, entry: Entry) {
        if self.entries.len() >= MAX_ENTRIES {
            return;
        }
        let index = self.entries.len();
        self.index.insert(entry.path.clone(), index);
        self.entries.push(entry);
    }
}

/// A slice of the image for one file section, every offset checked.
fn image_slice(
    image: &[u8],
    block_size: usize,
    location: u32,
    xar_len: u8,
    length: u32,
) -> Option<&[u8]> {
    let start = usize::try_from(location)
        .ok()?
        .checked_mul(block_size)?
        .checked_add(usize::from(xar_len).checked_mul(block_size)?)?;
    let end = start.checked_add(usize::try_from(length).ok()?)?;
    image.get(start..end)
}

fn descriptor(image: &[u8], sector: usize) -> Result<&[u8], IsoError> {
    let start = sector
        .checked_mul(DESCRIPTOR_SIZE)
        .ok_or(IsoError::TooShort)?;
    let end = start
        .checked_add(DESCRIPTOR_SIZE)
        .ok_or(IsoError::TooShort)?;
    image.get(start..end).ok_or(IsoError::TooShort)
}

/// The Joliet escape sequence of a supplementary descriptor, if it is one.
fn joliet_escape(block: &[u8]) -> Option<[u8; 3]> {
    let escape: [u8; 3] = block.get(88..91)?.try_into().ok()?;
    if escape == *b"%/@" || escape == *b"%/C" || escape == *b"%/E" {
        Some(escape)
    } else {
        None
    }
}

/// Descriptor sectors of one session's descriptor set.
#[derive(Default)]
struct DescriptorSet {
    primaries: Vec<usize>,
    supplementary: Vec<usize>,
    boot: Option<usize>,
}

/// Descriptor sectors collected from the image, one set per session.
#[derive(Default)]
struct DescriptorScan {
    sets: Vec<DescriptorSet>,
    format: IsoFormat,
    /// First validation failure of a candidate later-session set.
    error: Option<IsoError>,
}

/// One descriptor set as read by [`read_descriptor_set`].
struct ReadSet {
    set: DescriptorSet,
    /// Sector after this set's last descriptor.
    after: usize,
    terminated: bool,
}

/// Find every descriptor set, honouring the terminator and continuing into a
/// following session when one starts within a bounded gap.
fn scan_descriptors(image: &[u8]) -> Result<DescriptorScan, IsoError> {
    let first = descriptor(image, DESCRIPTOR_SECTOR)?;
    // ISO CDs can match the High Sierra id as well, so ISO is checked first.
    if &first[1..6] == b"CD001" {
        scan_iso_descriptors(image)
    } else if &first[9..14] == b"CDROM" {
        scan_high_sierra_descriptors(image)
    } else {
        Err(IsoError::MissingPrimaryVolumeDescriptor)
    }
}

fn scan_iso_descriptors(image: &[u8]) -> Result<DescriptorScan, IsoError> {
    let mut scan = DescriptorScan {
        format: IsoFormat::Iso9660,
        ..DescriptorScan::default()
    };
    let Some(first) = read_descriptor_set(image, DESCRIPTOR_SECTOR, false)? else {
        return Err(IsoError::MissingPrimaryVolumeDescriptor);
    };
    let terminated = first.terminated;
    let after = first.after;
    scan.sets.push(first.set);
    if !terminated {
        return finish_scan(scan);
    }
    // A later session's set starts at its track, past the earlier
    // session's data; scan for the next strictly valid set.
    let mut from = after;
    while scan.sets.len() < MAX_SESSIONS {
        let Some(next) = find_next_session(image, from, &mut scan.error) else {
            break;
        };
        from = next.after;
        let terminated = next.terminated;
        scan.sets.push(next.set);
        if !terminated {
            break;
        }
    }
    finish_scan(scan)
}

fn finish_scan(scan: DescriptorScan) -> Result<DescriptorScan, IsoError> {
    if scan.sets.iter().all(|set| set.primaries.is_empty()) {
        return Err(IsoError::MissingPrimaryVolumeDescriptor);
    }
    Ok(scan)
}

/// The next session's descriptor set at or after `from`, if one validates.
fn find_next_session(image: &[u8], from: usize, error: &mut Option<IsoError>) -> Option<ReadSet> {
    let sectors = image.len() / DESCRIPTOR_SIZE;
    for sector in from..sectors {
        let Some(block) = descriptor(image, sector).ok() else {
            break;
        };
        // A session set opens with its primary descriptor.
        if &block[1..6] != b"CD001" || block[6] != 1 || block[0] != 1 {
            continue;
        }
        match read_descriptor_set(image, sector, true) {
            Ok(Some(set)) => return Some(set),
            Ok(None) => {}
            Err(found) => {
                if error.is_none() {
                    *error = Some(found);
                }
            }
        }
    }
    None
}

/// Read the descriptor set starting at `start`.
///
/// Strict sets (later sessions, found by scanning) must open with a
/// primary descriptor and validate absolutely; see
/// [`validate_session_set`]. The first set keeps the lenient reading: a
/// missing terminator or unknown descriptor types are tolerated, a bad
/// version is not.
fn read_descriptor_set(
    image: &[u8],
    start: usize,
    strict: bool,
) -> Result<Option<ReadSet>, IsoError> {
    let mut set = DescriptorSet::default();
    let mut terminated = false;
    let mut count = 0usize;
    while count < MAX_DESCRIPTORS {
        let sector = start + count;
        let Some(block) = descriptor(image, sector).ok() else {
            break;
        };
        if &block[1..6] != b"CD001" {
            break;
        }
        if block[6] != 1 {
            return Err(IsoError::InvalidVolumeDescriptor);
        }
        count += 1;
        match block[0] {
            0 if set.boot.is_none() => set.boot = Some(sector),
            1 => set.primaries.push(sector),
            2 if joliet_escape(block).is_some() => set.supplementary.push(sector),
            3 => {}
            255 => {
                terminated = true;
                break;
            }
            _ if strict => return Err(IsoError::InvalidVolumeDescriptor),
            _ => {}
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if strict {
        // A set cut short by damage or truncation still counts when its
        // primary validates; `terminated` then only stops the scan.
        validate_session_set(image, start, &set)?;
    }
    Ok(Some(ReadSet {
        set,
        after: start + count,
        terminated,
    }))
}

/// A scanned later-session set must describe this image in absolute
/// terms: both-endian fields agreeing, and the root directory, path
/// table and volume extent all lying past the set itself. A nested
/// image's descriptors, addressed from its own start, fail this.
fn validate_session_set(image: &[u8], start: usize, set: &DescriptorSet) -> Result<(), IsoError> {
    let primary_sector = *set
        .primaries
        .last()
        .ok_or(IsoError::InvalidVolumeDescriptor)?;
    let block = descriptor(image, primary_sector)?;
    let primary = parse_volume_info(block, false)?;
    for (at, wide) in [
        (80usize, true),
        (120, false),
        (124, false),
        (128, false),
        (132, true),
    ] {
        if !both_endian_agree(block, at, wide) {
            return Err(IsoError::InvalidVolumeDescriptor);
        }
    }
    // The root record at 156: a "." record whose extent and length agree
    // in both byte orders.
    if block.get(188) != Some(&1) || block.get(189) != Some(&0) {
        return Err(IsoError::InvalidVolumeDescriptor);
    }
    if !both_endian_agree(block, 158, true) || !both_endian_agree(block, 166, true) {
        return Err(IsoError::InvalidVolumeDescriptor);
    }
    let set_start = u64::try_from(start)
        .ok()
        .and_then(|sector| sector.checked_mul(DESCRIPTOR_SIZE as u64))
        .ok_or(IsoError::InvalidVolumeDescriptor)?;
    let block_size = u64::from(primary.logical_block_size);
    let past_set = |logical: u32| -> bool {
        u64::from(logical)
            .checked_mul(block_size)
            .is_some_and(|byte| byte > set_start)
    };
    if !past_set(primary.root_extent)
        || !past_set(primary.path_table_location)
        || !past_set(primary.volume_space_size)
    {
        return Err(IsoError::InvalidVolumeDescriptor);
    }
    Ok(())
}

fn both_endian_agree(bytes: &[u8], at: usize, wide: bool) -> bool {
    if wide {
        match (array_at::<4>(bytes, at), array_at::<4>(bytes, at + 4)) {
            (Some(little), Some(big)) => u32::from_le_bytes(little) == u32::from_be_bytes(big),
            _ => false,
        }
    } else {
        match (array_at::<2>(bytes, at), array_at::<2>(bytes, at + 2)) {
            (Some(little), Some(big)) => u16::from_le_bytes(little) == u16::from_be_bytes(big),
            _ => false,
        }
    }
}

fn scan_high_sierra_descriptors(image: &[u8]) -> Result<DescriptorScan, IsoError> {
    let mut set = DescriptorSet::default();
    for offset in 0..MAX_DESCRIPTORS {
        let Some(block) = descriptor(image, DESCRIPTOR_SECTOR + offset).ok() else {
            break;
        };
        if &block[9..14] != b"CDROM" {
            break;
        }
        if block[14] != 1 {
            return Err(IsoError::InvalidVolumeDescriptor);
        }
        match block[8] {
            1 => set.primaries.push(DESCRIPTOR_SECTOR + offset),
            255 => break,
            _ => {}
        }
    }
    if set.primaries.is_empty() {
        return Err(IsoError::MissingPrimaryVolumeDescriptor);
    }
    Ok(DescriptorScan {
        sets: vec![set],
        format: IsoFormat::HighSierra,
        error: None,
    })
}

/// Parse the El Torito boot catalog at a 2048-byte catalog sector.
///
/// A catalog is a stream of 32-byte entries and may span several
/// sectors; it ends at the final section header (0x91), at zero padding
/// where a header is expected, or at the end of the image. Entries a
/// header promises but the image does not hold are an error, as is a
/// failed validation entry. A section entry may be followed by extension
/// entries (0x44), which are skipped without counting toward the
/// header's entry count.
fn parse_boot_catalog(image: &[u8], sector: usize) -> Result<BootCatalog, IsoError> {
    let start = sector
        .checked_mul(DESCRIPTOR_SIZE)
        .ok_or(IsoError::InvalidBootCatalog)?;
    let entry_at = |position: usize| -> Result<&[u8], IsoError> {
        image
            .get(position..position.saturating_add(BOOT_ENTRY_SIZE))
            .ok_or(IsoError::InvalidBootCatalog)
    };
    let validation = entry_at(start)?;
    if !valid_validation_entry(validation) {
        return Err(IsoError::InvalidBootCatalog);
    }
    let platform = validation[1];
    let id = TextEncoding::Latin1
        .decode(&validation[4..28])
        .trim_end_matches(['\0', ' '])
        .to_string();
    let mut entries = Vec::new();
    let mut sections = Vec::new();
    let default = parse_boot_entry(entry_at(start + BOOT_ENTRY_SIZE)?, platform);
    // A blank default entry means there is no default boot image.
    if default
        .as_ref()
        .is_some_and(|entry| entry.bootable || entry.sector_count != 0 || entry.load_address != 0)
    {
        entries.push(default.expect("checked above"));
        sections.push(BootSection {
            platform,
            id: String::new(),
            default: true,
            first_entry: 0,
            entry_count: 1,
        });
    }
    let mut position = start + 2 * BOOT_ENTRY_SIZE;
    let mut headers = 0usize;
    while headers < MAX_BOOT_SECTIONS && entries.len() < MAX_BOOT_ENTRIES {
        let Some(header) = image.get(position..position.saturating_add(BOOT_ENTRY_SIZE)) else {
            break;
        };
        let indicator = header[0];
        if indicator != 0x90 && indicator != 0x91 {
            break;
        }
        headers += 1;
        let section_platform = header[1];
        let count = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let section_id = TextEncoding::Latin1
            .decode(&header[4..32])
            .trim_end_matches(['\0', ' '])
            .to_string();
        position += BOOT_ENTRY_SIZE;
        let first_entry = entries.len();
        let mut consumed = 0usize;
        while consumed < count && entries.len() < MAX_BOOT_ENTRIES {
            let bytes = entry_at(position)?;
            position += BOOT_ENTRY_SIZE;
            if bytes[0] == 0x44 {
                continue;
            }
            consumed += 1;
            if let Some(entry) = parse_boot_entry(bytes, section_platform) {
                entries.push(entry);
            }
        }
        // Extension entries trailing the section's last entry belong to
        // it, not to the next header.
        while let Some(bytes) = image.get(position..position.saturating_add(BOOT_ENTRY_SIZE)) {
            if bytes[0] != 0x44 {
                break;
            }
            position += BOOT_ENTRY_SIZE;
        }
        sections.push(BootSection {
            platform: section_platform,
            id: section_id,
            default: false,
            first_entry,
            entry_count: entries.len() - first_entry,
        });
        if indicator == 0x91 || consumed < count {
            break;
        }
    }
    Ok(BootCatalog {
        platform,
        id,
        entries,
        sections,
    })
}

/// A validation entry is valid when its id, key and 16-bit checksum all hold:
/// the words of the entry sum to zero.
fn valid_validation_entry(entry: &[u8]) -> bool {
    let Some(entry) = entry.get(..BOOT_ENTRY_SIZE) else {
        return false;
    };
    if entry[0] != 1 || entry[30] != 0x55 || entry[31] != 0xAA {
        return false;
    }
    entry.chunks_exact(2).fold(0u16, |sum, pair| {
        sum.wrapping_add(u16::from_le_bytes([pair[0], pair[1]]))
    }) == 0
}

fn parse_boot_entry(bytes: &[u8], platform: u8) -> Option<BootEntry> {
    let entry = bytes.get(..BOOT_ENTRY_SIZE)?;
    // Only 0x88 (bootable) and 0 (not bootable) are valid indicators, and the
    // media type is one of the five El Torito kinds.
    let bootable = match entry[0] {
        0x88 => true,
        0 => false,
        _ => return None,
    };
    let media_type = entry[1];
    if media_type > 4 {
        return None;
    }
    Some(BootEntry {
        platform,
        bootable,
        media_type,
        load_segment: u16::from_le_bytes([entry[2], entry[3]]),
        system_type: entry[4],
        sector_count: u16::from_le_bytes([entry[6], entry[7]]),
        load_address: u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]),
    })
}

fn parse_volume_descriptor(
    block: &[u8],
    format: IsoFormat,
    joliet: bool,
) -> Result<VolumeInfo, IsoError> {
    match format {
        IsoFormat::HighSierra => parse_high_sierra_volume_info(block),
        IsoFormat::Iso9660 => parse_volume_info(block, joliet),
    }
}

/// The High Sierra primary descriptor: its fields sit eight bytes later than
/// ISO 9660's, and the root record runs from offset 180.
fn parse_high_sierra_volume_info(block: &[u8]) -> Result<VolumeInfo, IsoError> {
    let root = Record::parse_high_sierra(
        block
            .get(180..214)
            .ok_or(IsoError::InvalidVolumeDescriptor)?,
    )
    .ok_or(IsoError::InvalidVolumeDescriptor)?;
    let block_size = both_u16(block, 136).ok_or(IsoError::InvalidVolumeDescriptor)?;
    if block_size < 512 || !block_size.is_power_of_two() {
        return Err(IsoError::InvalidBlockSize);
    }
    let text = |bytes: &[u8]| {
        TextEncoding::Latin1
            .decode(bytes)
            .trim_end_matches(['\0', ' '])
            .to_string()
    };
    Ok(VolumeInfo {
        system_identifier: text(field(block, 16, 32)),
        volume_identifier: text(field(block, 48, 32)),
        volume_space_size: both_u32(block, 88).unwrap_or(0),
        logical_block_size: block_size,
        volume_set_size: both_u16(block, 128).unwrap_or(1),
        volume_sequence: both_u16(block, 132).unwrap_or(1),
        path_table_size: both_u32(block, 140).unwrap_or(0),
        path_table_location: array_at(block, 148).map(u32::from_le_bytes).unwrap_or(0),
        root_extent: root.extent,
        root_size: root.data_length,
        root_extended_attribute_length: root.ext_attr_len,
        creation: IsoDate::from_long(field(block, 837, 17)),
        modification: IsoDate::from_long(field(block, 854, 17)),
        escape_sequence: None,
    })
}

fn parse_volume_info(block: &[u8], joliet: bool) -> Result<VolumeInfo, IsoError> {
    let root = Record::parse(
        block
            .get(156..190)
            .ok_or(IsoError::InvalidVolumeDescriptor)?,
    )
    .ok_or(IsoError::InvalidVolumeDescriptor)?;
    let block_size = both_u16(block, 128).ok_or(IsoError::InvalidVolumeDescriptor)?;
    if block_size < 512 || !block_size.is_power_of_two() {
        return Err(IsoError::InvalidBlockSize);
    }
    let escape_sequence = if joliet {
        Some(joliet_escape(block).ok_or(IsoError::InvalidVolumeDescriptor)?)
    } else {
        None
    };
    let text = |bytes: &[u8]| {
        if joliet {
            decode_ucs2(bytes)
        } else {
            TextEncoding::Latin1
                .decode(bytes)
                .trim_end_matches(['\0', ' '])
                .to_string()
        }
    };
    Ok(VolumeInfo {
        system_identifier: text(field(block, 8, 32)),
        volume_identifier: text(field(block, 40, 32)),
        volume_space_size: both_u32(block, 80).unwrap_or(0),
        logical_block_size: block_size,
        volume_set_size: both_u16(block, 120).unwrap_or(1),
        volume_sequence: both_u16(block, 124).unwrap_or(1),
        path_table_size: both_u32(block, 132).unwrap_or(0),
        path_table_location: array_at(block, 140).map(u32::from_le_bytes).unwrap_or(0),
        root_extent: root.extent,
        root_size: root.data_length,
        root_extended_attribute_length: root.ext_attr_len,
        creation: IsoDate::from_long(field(block, 813, 17)),
        modification: IsoDate::from_long(field(block, 830, 17)),
        escape_sequence,
    })
}

fn field(bytes: &[u8], start: usize, length: usize) -> &[u8] {
    bytes
        .get(start..start.saturating_add(length))
        .unwrap_or(&[])
}

fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// Little-endian half of a both-endian field; the big-endian copy is checked
/// for presence but a disagreeing pair is read from the little-endian side,
/// as most tools do.
fn both_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let little = u16::from_le_bytes(array_at(bytes, at)?);
    let _big = u16::from_be_bytes(array_at(bytes, at + 2)?);
    Some(little)
}

fn both_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let little = u32::from_le_bytes(array_at(bytes, at)?);
    let _big = u32::from_be_bytes(array_at(bytes, at + 4)?);
    Some(little)
}

/// UCS-2BE text, trailing field padding removed.
fn decode_ucs2(bytes: &[u8]) -> String {
    TextEncoding::Utf16Be
        .decode(bytes)
        .trim_end_matches(['\0', ' '])
        .to_string()
}

/// Drop the `;N` version suffix of an ISO 9660 file identifier.
fn strip_version(name: &str) -> String {
    match name.rfind(';') {
        Some(index)
            if index + 1 < name.len() && name[index + 1..].chars().all(|c| c.is_ascii_digit()) =>
        {
            name[..index].to_string()
        }
        _ => name.to_string(),
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn normalize_path(path: &str) -> String {
    path.trim_matches('/').to_string()
}
