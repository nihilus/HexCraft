//! Microsoft Compound File Binary (OLE2/CFB) parsing, following MS-CFB,
//! together with the document metadata that Office files carry.
//!
//! A compound file is a small file system in one file: a 512-byte header
//! points at the FAT (sector allocation table), the directory (a tree of
//! storages and streams), and the mini FAT for streams under 4096 bytes,
//! whose data lives in the root entry's mini stream. Every sector index and
//! size is bounds-checked and every chain is checked for loops, so a
//! truncated or hostile file yields an [`OleError`] instead of a panic.
//!
//! On top of the container, [`PropertySets`] decodes the OLE property sets
//! (MS-OLEPS) that SummaryInformation and DocumentSummaryInformation streams
//! hold; [`OfficeMetadata`] recognizes ZIP-based OOXML and OpenDocument
//! packages; [`RtfInfo`] reads an RTF info group; and [`HtmlMetadata`] reads
//! HTML head tags. Each of those is bounded and best-effort on hostile input.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::encoding::{TextEncoding, base64_decode};
use crate::luks::{Aes, HashAlgorithm, hmac};
use crate::zip::{ZipArchive, ZipError};

/// The eight-byte compound file signature.
pub const SIGNATURE: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
/// The fixed header at the start of every compound file.
pub const HEADER_SIZE: usize = 512;
/// Directory entries are 128 bytes each.
pub const DIR_ENTRY_SIZE: usize = 128;
/// The mini sector size is fixed by the format.
pub const MINI_SECTOR_SIZE: usize = 64;
/// Streams smaller than this live in the mini stream.
pub const MINI_STREAM_CUTOFF: u32 = 4096;
/// No more directory entries than this are followed when building paths.
const MAX_STORAGE_DEPTH: usize = 64;

/// A free sector, also an unused FAT or DIFAT slot.
pub const FREESECT: u32 = 0xFFFF_FFFF;
/// The end of a sector chain.
pub const ENDOFCHAIN: u32 = 0xFFFF_FFFE;
/// A sector that holds part of the FAT itself.
pub const FATSECT: u32 = 0xFFFF_FFFD;
/// A sector that holds part of the DIFAT.
pub const DIFSECT: u32 = 0xFFFF_FFFC;
/// The largest value that is a real sector number.
pub const MAXREGSECT: u32 = 0xFFFF_FFFA;
/// The "no sibling" directory ID.
pub const NOSTREAM: u32 = 0xFFFF_FFFF;

/// The header holds this many FAT sector numbers before the DIFAT chain.
const DIFAT_ENTRIES: usize = 109;
const DIFAT_OFFSET: usize = 0x4C;
const BYTE_ORDER_MARKER: u16 = 0xFFFE;
const VERSION_3_SECTOR_SHIFT: u16 = 9;
const VERSION_4_SECTOR_SHIFT: u16 = 12;
const MINI_SECTOR_SHIFT: u16 = 6;

/// What a directory entry describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryType {
    /// An unallocated or unrecognised entry.
    Unknown,
    /// A storage: a directory that holds other entries.
    Storage,
    /// A stream: a named byte sequence.
    Stream,
    /// The root storage, entry 0.
    Root,
}

impl EntryType {
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Storage,
            2 => Self::Stream,
            5 => Self::Root,
            _ => Self::Unknown,
        }
    }

    /// A human-readable label for the entry kind.
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unallocated",
            Self::Storage => "storage",
            Self::Stream => "stream",
            Self::Root => "root storage",
        }
    }
}

/// One 128-byte directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// The UTF-16LE name, without its terminator.
    pub name: String,
    pub entry_type: EntryType,
    /// 0 for red, 1 for black in the red-black sibling tree.
    pub color: u8,
    pub left_sibling: u32,
    pub right_sibling: u32,
    pub child: u32,
    pub clsid: [u8; 16],
    pub state_bits: u32,
    /// Creation time as a Windows FILETIME (100 ns ticks since 1601).
    pub created: u64,
    /// Last modified time as a Windows FILETIME.
    pub modified: u64,
    pub start_sector: u32,
    /// Stream size in bytes; for the root entry, the mini stream size.
    pub size: u64,
    /// The path in the storage tree, such as `/Root Entry/WordDocument`.
    pub path: Option<String>,
    data: Vec<u8>,
}

impl DirEntry {
    /// The stream contents (empty for storages).
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn is_stream(&self) -> bool {
        self.entry_type == EntryType::Stream
    }

    pub fn is_storage(&self) -> bool {
        matches!(self.entry_type, EntryType::Storage | EntryType::Root)
    }

    /// The path in the storage tree, if the entry is reachable.
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
}

/// The fields of the 512-byte header, as stored on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub clsid: [u8; 16],
    pub minor_version: u16,
    pub major_version: u16,
    pub byte_order: u16,
    pub sector_shift: u16,
    pub mini_sector_shift: u16,
    /// Number of directory sectors; only meaningful in version 4.
    pub directory_sector_count: u32,
    pub fat_sector_count: u32,
    pub first_directory_sector: u32,
    pub transaction_signature: u32,
    pub mini_stream_cutoff: u32,
    pub first_mini_fat_sector: u32,
    pub mini_fat_sector_count: u32,
    pub first_difat_sector: u32,
    pub difat_sector_count: u32,
    /// The first 109 FAT sector numbers; the rest are in the DIFAT chain.
    pub difat: [u32; DIFAT_ENTRIES],
}

impl Header {
    /// The sector size implied by the sector shift (512 or 4096).
    pub fn sector_size(&self) -> usize {
        1usize
            .checked_shl(u32::from(self.sector_shift))
            .unwrap_or(0)
    }

    /// The mini sector size implied by the mini sector shift (always 64).
    pub fn mini_sector_size(&self) -> usize {
        1usize
            .checked_shl(u32::from(self.mini_sector_shift))
            .unwrap_or(0)
    }
}

/// File-level metadata: the root entry's CLSID and timestamps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Metadata {
    pub clsid: [u8; 16],
    pub created: u64,
    pub modified: u64,
}

/// Errors returned for malformed, truncated or hostile compound files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OleError {
    /// The input ended before a field could be read.
    TooShort { len: usize, needed: usize },
    /// The signature is not `D0 CF 11 E0 A1 B1 1A E1`.
    BadMagic,
    /// The byte order marker is not `FFFE`.
    BadByteOrder(u16),
    /// The major version is neither 3 nor 4.
    UnsupportedVersion(u16),
    /// The sector shift does not match the major version.
    BadSectorShift(u16),
    /// The mini sector shift is not 6.
    BadMiniSectorShift(u16),
    /// A sector index points past the end of the file.
    SectorOutOfBounds(u32),
    /// A mini sector index points past the end of the mini stream.
    MiniSectorOutOfBounds(u32),
    /// A chain contains a marker such as `FREESECT` where a sector belongs.
    InvalidSector(u32),
    /// A sector chain loops back on itself.
    ChainCycle { sector: u32 },
    /// The DIFAT chain loops back on itself.
    DifatCycle { sector: u32 },
    /// A chain references a FAT slot that does not exist.
    FatIndexOutOfBounds(u32),
    /// The directory has no root entry at index 0.
    MissingRoot,
    /// A stream claims more bytes than its chain (or the file) holds.
    StreamSizeExceedsChain {
        name: String,
        size: u64,
        available: u64,
    },
    /// The directory entries together claim more data than is reasonable.
    TooMuchStreamData,
    /// A property-set stream's byte order marker is not `FFFE`.
    BadPropertyByteOrder(u16),
    /// A property-set section starts outside its stream.
    SectionOutOfBounds { offset: u32, stream_len: usize },
    /// A property value starts outside its section.
    PropertyOutOfBounds {
        id: u32,
        offset: u32,
        section_size: u32,
    },
    /// A property value ended before its declared data.
    PropertyTruncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// A property-set stream declares more sections, properties or vector
    /// elements than the parser accepts.
    PropertyLimitExceeded { context: &'static str, count: u32 },
}

impl fmt::Display for OleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, needed } => {
                write!(f, "input is {len} bytes, need at least {needed}")
            }
            Self::BadMagic => write!(f, "not a compound file: bad signature"),
            Self::BadByteOrder(value) => write!(f, "unsupported byte order {value:#06X}"),
            Self::UnsupportedVersion(value) => write!(f, "unsupported major version {value}"),
            Self::BadSectorShift(value) => write!(f, "unsupported sector shift {value}"),
            Self::BadMiniSectorShift(value) => {
                write!(f, "unsupported mini sector shift {value}")
            }
            Self::SectorOutOfBounds(index) => {
                write!(f, "sector {index} lies outside the file")
            }
            Self::MiniSectorOutOfBounds(index) => {
                write!(f, "mini sector {index} lies outside the mini stream")
            }
            Self::InvalidSector(index) => {
                write!(f, "invalid sector marker {index:#010X} in a chain")
            }
            Self::ChainCycle { sector } => {
                write!(f, "sector chain loops at sector {sector}")
            }
            Self::DifatCycle { sector } => {
                write!(f, "DIFAT chain loops at sector {sector}")
            }
            Self::FatIndexOutOfBounds(index) => {
                write!(f, "no FAT entry for sector {index}")
            }
            Self::MissingRoot => write!(f, "the directory has no root entry"),
            Self::StreamSizeExceedsChain {
                name,
                size,
                available,
            } => write!(
                f,
                "stream {name:?} claims {size} bytes but only {available} are available"
            ),
            Self::TooMuchStreamData => {
                write!(
                    f,
                    "directory streams claim more data than the file can hold"
                )
            }
            Self::BadPropertyByteOrder(value) => {
                write!(f, "unsupported property-set byte order {value:#06X}")
            }
            Self::SectionOutOfBounds { offset, stream_len } => write!(
                f,
                "property set section at {offset} lies outside the {stream_len}-byte stream"
            ),
            Self::PropertyOutOfBounds {
                id,
                offset,
                section_size,
            } => write!(
                f,
                "property {id:#06X} at {offset} lies outside its {section_size}-byte section"
            ),
            Self::PropertyTruncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "property data is truncated ({context}): need {needed} bytes, {available} available"
            ),
            Self::PropertyLimitExceeded { context, count } => {
                write!(f, "too many {context}: {count}")
            }
        }
    }
}

impl std::error::Error for OleError {}

/// A parsed compound file with its directory and stream contents.
#[derive(Clone, Debug)]
pub struct CompoundFile {
    header: Header,
    entries: Vec<DirEntry>,
}

impl CompoundFile {
    /// Parse a complete compound file, validating every sector reference.
    pub fn parse(bytes: &[u8]) -> Result<CompoundFile, OleError> {
        Parser::new(bytes)?.parse()
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// All directory entries, indexed by their on-disk ID.
    pub fn entries(&self) -> &[DirEntry] {
        &self.entries
    }

    /// Paths of every entry reachable from the root, such as
    /// `/Root Entry/WordDocument`.
    pub fn paths(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter_map(|entry| entry.path.clone())
            .collect()
    }

    /// The root storage, entry 0.
    pub fn root(&self) -> &DirEntry {
        &self.entries[0]
    }

    pub fn metadata(&self) -> Metadata {
        let root = self.root();
        Metadata {
            clsid: root.clsid,
            created: root.created,
            modified: root.modified,
        }
    }

    pub fn sector_size(&self) -> usize {
        self.header.sector_size()
    }

    /// Whether the entry is a stream stored in the mini stream.
    pub fn is_mini(&self, entry: &DirEntry) -> bool {
        entry.is_stream() && entry.size < u64::from(self.header.mini_stream_cutoff)
    }

    /// Look a stream up by full path (leading slash optional) or by name.
    pub fn stream(&self, name_or_path: &str) -> Option<&[u8]> {
        let key = name_or_path.trim_matches('/');
        let by_path = self.entries.iter().find(|entry| {
            entry.is_stream()
                && entry
                    .path
                    .as_deref()
                    .is_some_and(|path| path.trim_matches('/').eq_ignore_ascii_case(key))
        });
        by_path
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|entry| entry.is_stream() && entry.name.eq_ignore_ascii_case(key))
            })
            .map(DirEntry::data)
    }

    /// Write every reachable stream below `dir`, mirroring the storage tree.
    /// Returns the files written.
    pub fn extract_all(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        fs::create_dir_all(dir)?;
        let root_component = self
            .entries
            .first()
            .map(|entry| sanitize_component(&entry.name))
            .unwrap_or_default();
        let mut used = HashSet::new();
        let mut written = Vec::new();
        for entry in &self.entries {
            let Some(path) = entry.path.as_deref() else {
                continue;
            };
            let mut components: Vec<String> = path
                .trim_start_matches('/')
                .split('/')
                .filter(|part| !part.is_empty())
                .map(sanitize_component)
                .collect();
            if components.first().is_some_and(|c| *c == root_component) {
                components.remove(0);
            }
            if components.is_empty() {
                continue;
            }
            let target = components
                .iter()
                .fold(dir.to_path_buf(), |path, component| path.join(component));
            match entry.entry_type {
                EntryType::Storage | EntryType::Root => {
                    fs::create_dir_all(&target)?;
                }
                EntryType::Stream => {
                    let target = unique_path(target, &mut used);
                    if let Some(parent) = target.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::write(&target, &entry.data)?;
                    used.insert(target.clone());
                    written.push(target);
                }
                EntryType::Unknown => {}
            }
        }
        Ok(written)
    }
}

/// A path component that is safe to create on the host file system.
fn sanitize_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    let trimmed = out.trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "_".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A target path that neither collides with an earlier stream nor with an
/// existing file.
fn unique_path(path: PathBuf, used: &mut HashSet<PathBuf>) -> PathBuf {
    if !used.contains(&path) && !path.exists() {
        return path;
    }
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "stream".to_string());
    let extension = path
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned());
    let mut counter = 1u64;
    loop {
        let name = match &extension {
            Some(extension) => format!("{stem}-{counter}.{extension}"),
            None => format!("{stem}-{counter}"),
        };
        let candidate = parent.join(name);
        if !used.contains(&candidate) && !candidate.exists() {
            return candidate;
        }
        counter += 1;
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn parse_header(bytes: &[u8]) -> Result<Header, OleError> {
    if bytes.len() < HEADER_SIZE {
        return Err(OleError::TooShort {
            len: bytes.len(),
            needed: HEADER_SIZE,
        });
    }
    let mut signature = [0u8; 8];
    signature.copy_from_slice(&bytes[..8]);
    if signature != SIGNATURE {
        return Err(OleError::BadMagic);
    }
    let mut clsid = [0u8; 16];
    clsid.copy_from_slice(&bytes[8..24]);
    let minor_version = u16_at(bytes, 0x18);
    let major_version = u16_at(bytes, 0x1A);
    let byte_order = u16_at(bytes, 0x1C);
    let sector_shift = u16_at(bytes, 0x1E);
    let mini_sector_shift = u16_at(bytes, 0x20);
    if major_version != 3 && major_version != 4 {
        return Err(OleError::UnsupportedVersion(major_version));
    }
    if byte_order != BYTE_ORDER_MARKER {
        return Err(OleError::BadByteOrder(byte_order));
    }
    let expected_shift = if major_version == 3 {
        VERSION_3_SECTOR_SHIFT
    } else {
        VERSION_4_SECTOR_SHIFT
    };
    if sector_shift != expected_shift {
        return Err(OleError::BadSectorShift(sector_shift));
    }
    if mini_sector_shift != MINI_SECTOR_SHIFT {
        return Err(OleError::BadMiniSectorShift(mini_sector_shift));
    }
    let mut difat = [FREESECT; DIFAT_ENTRIES];
    for (index, slot) in difat.iter_mut().enumerate() {
        *slot = u32_at(bytes, DIFAT_OFFSET + index * 4);
    }
    Ok(Header {
        clsid,
        minor_version,
        major_version,
        byte_order,
        sector_shift,
        mini_sector_shift,
        directory_sector_count: u32_at(bytes, 0x28),
        fat_sector_count: u32_at(bytes, 0x2C),
        first_directory_sector: u32_at(bytes, 0x30),
        transaction_signature: u32_at(bytes, 0x34),
        mini_stream_cutoff: u32_at(bytes, 0x38),
        first_mini_fat_sector: u32_at(bytes, 0x3C),
        mini_fat_sector_count: u32_at(bytes, 0x40),
        first_difat_sector: u32_at(bytes, 0x44),
        difat_sector_count: u32_at(bytes, 0x48),
        difat,
    })
}

/// The parsing state: the input, the header, and the allocation tables.
struct Parser<'a> {
    bytes: &'a [u8],
    header: Header,
    sector_size: usize,
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    mini_stream: Vec<u8>,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, OleError> {
        let header = parse_header(bytes)?;
        let sector_size = header.sector_size();
        Ok(Self {
            bytes,
            header,
            sector_size,
            fat: Vec::new(),
            mini_fat: Vec::new(),
            mini_stream: Vec::new(),
        })
    }

    /// How many whole sectors follow the header.
    fn sector_count(&self) -> usize {
        (self.bytes.len() / self.sector_size).saturating_sub(1)
    }

    /// The bytes of one sector, bounds-checked.
    fn sector(&self, index: u32) -> Result<&'a [u8], OleError> {
        if index >= MAXREGSECT {
            return Err(OleError::InvalidSector(index));
        }
        let start = (u64::from(index) + 1) * self.sector_size as u64;
        let end = start + self.sector_size as u64;
        let start = usize::try_from(start).map_err(|_| OleError::SectorOutOfBounds(index))?;
        let end = usize::try_from(end).map_err(|_| OleError::SectorOutOfBounds(index))?;
        self.bytes
            .get(start..end)
            .ok_or(OleError::SectorOutOfBounds(index))
    }

    /// Follow a FAT chain, rejecting loops, bad markers and out-of-range
    /// sectors. A start of `ENDOFCHAIN` is an empty chain.
    fn walk_chain(&self, start: u32) -> Result<Vec<u32>, OleError> {
        let mut chain = Vec::new();
        let mut sector = start;
        let mut seen = HashSet::new();
        while sector != ENDOFCHAIN {
            if sector >= MAXREGSECT {
                return Err(OleError::InvalidSector(sector));
            }
            if !seen.insert(sector) {
                return Err(OleError::ChainCycle { sector });
            }
            self.sector(sector)?;
            let next = *self
                .fat
                .get(sector as usize)
                .ok_or(OleError::FatIndexOutOfBounds(sector))?;
            chain.push(sector);
            sector = next;
        }
        Ok(chain)
    }

    /// Build the FAT from the header's DIFAT slots and the DIFAT chain.
    fn build_fat(&self) -> Result<Vec<u32>, OleError> {
        // A FAT sector occupies a sector, so the file bounds the count even
        // when the header lies.
        let wanted = (self.header.fat_sector_count as usize).min(self.sector_count());
        let mut fat_sectors = Vec::new();
        for &sector in &self.header.difat {
            if fat_sectors.len() >= wanted {
                break;
            }
            if sector != FREESECT {
                fat_sectors.push(sector);
            }
        }
        let mut difat = self.header.first_difat_sector;
        let mut remaining = self.header.difat_sector_count as usize;
        let mut seen = HashSet::new();
        while fat_sectors.len() < wanted && remaining > 0 && difat != ENDOFCHAIN {
            if difat >= MAXREGSECT {
                break;
            }
            if !seen.insert(difat) {
                return Err(OleError::DifatCycle { sector: difat });
            }
            let sector = self.sector(difat)?;
            let per_sector = self.sector_size / 4;
            for chunk in sector.chunks_exact(4).take(per_sector - 1) {
                if fat_sectors.len() >= wanted {
                    break;
                }
                let value = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if value != FREESECT {
                    fat_sectors.push(value);
                }
            }
            difat = u32::from_le_bytes(
                sector[sector.len() - 4..]
                    .try_into()
                    .expect("the last four bytes are the next DIFAT sector"),
            );
            remaining -= 1;
        }
        let per_sector = self.sector_size / 4;
        let mut fat = Vec::with_capacity(fat_sectors.len() * per_sector);
        for sector in fat_sectors {
            for chunk in self.sector(sector)?.chunks_exact(4) {
                fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        Ok(fat)
    }

    /// Read the mini FAT chain, if the header has one.
    fn build_mini_fat(&self) -> Result<Vec<u32>, OleError> {
        if self.header.mini_fat_sector_count == 0 {
            return Ok(Vec::new());
        }
        let chain = self.walk_chain(self.header.first_mini_fat_sector)?;
        let mut mini_fat = Vec::with_capacity(chain.len() * (self.sector_size / 4));
        for sector in chain {
            for chunk in self.sector(sector)?.chunks_exact(4) {
                mini_fat.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
        }
        Ok(mini_fat)
    }

    /// Read and decode every directory entry in the directory chain.
    fn read_directory(&self) -> Result<Vec<DirEntry>, OleError> {
        let chain = self.walk_chain(self.header.first_directory_sector)?;
        let mut entries = Vec::new();
        for sector in chain {
            for chunk in self.sector(sector)?.chunks_exact(DIR_ENTRY_SIZE) {
                entries.push(self.parse_dir_entry(chunk));
            }
        }
        Ok(entries)
    }

    fn parse_dir_entry(&self, raw: &[u8]) -> DirEntry {
        // The name length includes the UTF-16 terminator and is capped at 64
        // bytes by the format; anything longer is truncated.
        let name_len = usize::from(u16_at(raw, 0x40)).min(64) & !1;
        let name: String = char::decode_utf16(
            raw[..name_len]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|&unit| unit != 0),
        )
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
        let mut clsid = [0u8; 16];
        clsid.copy_from_slice(&raw[0x50..0x60]);
        let mut size = u64_at(raw, 0x78);
        if self.header.major_version == 3 {
            // Version 3 stores a 32-bit size; some writers leave junk above it.
            size &= 0xFFFF_FFFF;
        }
        DirEntry {
            name,
            entry_type: EntryType::from_raw(raw[0x42]),
            color: raw[0x43],
            left_sibling: u32_at(raw, 0x44),
            right_sibling: u32_at(raw, 0x48),
            child: u32_at(raw, 0x4C),
            clsid,
            state_bits: u32_at(raw, 0x60),
            created: u64_at(raw, 0x64),
            modified: u64_at(raw, 0x6C),
            start_sector: u32_at(raw, 0x74),
            size,
            path: None,
            data: Vec::new(),
        }
    }

    /// Read `size` bytes from a regular FAT chain.
    fn read_regular(&self, start: u32, size: u64, name: &str) -> Result<Vec<u8>, OleError> {
        if size == 0 {
            return Ok(Vec::new());
        }
        if size > self.bytes.len() as u64 {
            return Err(OleError::StreamSizeExceedsChain {
                name: name.to_string(),
                size,
                available: self.bytes.len() as u64,
            });
        }
        let size = size as usize;
        let mut data = Vec::with_capacity(size);
        let mut sector = start;
        let mut seen = HashSet::new();
        while data.len() < size {
            if sector == ENDOFCHAIN {
                return Err(OleError::StreamSizeExceedsChain {
                    name: name.to_string(),
                    size: size as u64,
                    available: data.len() as u64,
                });
            }
            if sector >= MAXREGSECT {
                return Err(OleError::InvalidSector(sector));
            }
            if !seen.insert(sector) {
                return Err(OleError::ChainCycle { sector });
            }
            let bytes = self.sector(sector)?;
            let take = (size - data.len()).min(bytes.len());
            data.extend_from_slice(&bytes[..take]);
            sector = *self
                .fat
                .get(sector as usize)
                .ok_or(OleError::FatIndexOutOfBounds(sector))?;
        }
        Ok(data)
    }

    /// Read `size` bytes from the mini stream through the mini FAT.
    fn read_mini(&self, start: u32, size: u64, name: &str) -> Result<Vec<u8>, OleError> {
        if size == 0 {
            return Ok(Vec::new());
        }
        if size > self.mini_stream.len() as u64 {
            return Err(OleError::StreamSizeExceedsChain {
                name: name.to_string(),
                size,
                available: self.mini_stream.len() as u64,
            });
        }
        let size = size as usize;
        let mut data = Vec::with_capacity(size);
        let mut sector = start;
        let mut seen = HashSet::new();
        while data.len() < size {
            if sector == ENDOFCHAIN {
                return Err(OleError::StreamSizeExceedsChain {
                    name: name.to_string(),
                    size: size as u64,
                    available: data.len() as u64,
                });
            }
            if sector >= MAXREGSECT {
                return Err(OleError::InvalidSector(sector));
            }
            if !seen.insert(sector) {
                return Err(OleError::ChainCycle { sector });
            }
            let offset = (sector as usize)
                .checked_mul(MINI_SECTOR_SIZE)
                .ok_or(OleError::MiniSectorOutOfBounds(sector))?;
            let end = offset
                .checked_add(MINI_SECTOR_SIZE)
                .ok_or(OleError::MiniSectorOutOfBounds(sector))?;
            let mini = self
                .mini_stream
                .get(offset..end)
                .ok_or(OleError::MiniSectorOutOfBounds(sector))?;
            let take = (size - data.len()).min(MINI_SECTOR_SIZE);
            data.extend_from_slice(&mini[..take]);
            sector = *self
                .mini_fat
                .get(sector as usize)
                .ok_or(OleError::FatIndexOutOfBounds(sector))?;
        }
        Ok(data)
    }

    fn parse(mut self) -> Result<CompoundFile, OleError> {
        self.fat = self.build_fat()?;
        let mut entries = self.read_directory()?;
        if entries.first().map(|entry| entry.entry_type) != Some(EntryType::Root) {
            return Err(OleError::MissingRoot);
        }
        self.mini_fat = self.build_mini_fat()?;
        self.mini_stream =
            self.read_regular(entries[0].start_sector, entries[0].size, &entries[0].name)?;
        // Overlapping or aliased streams must not make memory use unbounded;
        // a valid file's streams fit comfortably in this budget.
        let mut budget = self.bytes.len().saturating_mul(2).saturating_add(1 << 20);
        for entry in entries
            .iter_mut()
            .filter(|entry| entry.entry_type == EntryType::Stream)
        {
            if entry.size == 0 {
                continue;
            }
            let data = if entry.size < u64::from(self.header.mini_stream_cutoff) {
                self.read_mini(entry.start_sector, entry.size, &entry.name)?
            } else {
                self.read_regular(entry.start_sector, entry.size, &entry.name)?
            };
            budget = budget
                .checked_sub(data.len())
                .ok_or(OleError::TooMuchStreamData)?;
            entry.data = data;
        }
        assign_paths(&mut entries);
        Ok(CompoundFile {
            header: self.header,
            entries,
        })
    }
}

/// Fill in each reachable entry's path by walking the red-black sibling
/// trees. A directory ID is visited at most once, so cycles terminate.
fn assign_paths(entries: &mut [DirEntry]) {
    let Some(root) = entries.first() else {
        return;
    };
    let root_path = format!("/{}", root.name);
    entries[0].path = Some(root_path.clone());
    let child = entries[0].child;
    let mut visited = HashSet::new();
    visited.insert(0);
    walk_siblings(entries, child, &root_path, &mut visited, 0);
}

fn walk_siblings(
    entries: &mut [DirEntry],
    start: u32,
    parent: &str,
    visited: &mut HashSet<u32>,
    depth: usize,
) {
    if depth > MAX_STORAGE_DEPTH {
        return;
    }
    let mut stack = Vec::new();
    let mut current = start;
    loop {
        while current != NOSTREAM {
            let index = current as usize;
            if index >= entries.len() || !visited.insert(current) {
                break;
            }
            stack.push(current);
            current = entries[index].left_sibling;
        }
        let Some(id) = stack.pop() else {
            break;
        };
        let path = format!("{parent}/{}", entries[id as usize].name);
        entries[id as usize].path = Some(path.clone());
        if entries[id as usize].is_storage() {
            let child = entries[id as usize].child;
            walk_siblings(entries, child, &path, visited, depth + 1);
        }
        current = entries[id as usize].right_sibling;
    }
}

// ---------------------------------------------------------------------------
// OLE property sets (MS-OLEPS)
// ---------------------------------------------------------------------------

/// The most property-set sections read from one stream.
pub const MAX_PROPERTY_SECTIONS: usize = 8;
/// The most properties decoded from one section.
pub const MAX_SECTION_PROPERTIES: usize = 4096;
/// The most elements kept from a vector property.
pub const MAX_VECTOR_ITEMS: usize = 1024;
/// Longest text kept from one property value, in bytes.
pub const MAX_PROPERTY_TEXT_BYTES: usize = 64 * 1024;
/// Longest binary value kept from one property, in bytes.
pub const MAX_PROPERTY_BLOB_BYTES: usize = 1024 * 1024;

/// The SummaryInformation format ID,
/// `{F29F85E0-4FF9-1068-AB91-08002B27B3D9}`.
pub const FMTID_SUMMARY_INFORMATION: [u8; 16] = [
    0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9,
];
/// The DocumentSummaryInformation format ID,
/// `{D5CDD502-2E9C-101B-9397-08002B2CF9AE}`.
pub const FMTID_DOCUMENT_SUMMARY_INFORMATION: [u8; 16] = [
    0x02, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];
/// The user-defined section that may follow DocumentSummaryInformation,
/// `{D5CDD505-2E9C-101B-9397-08002B2CF9AE}`.
pub const FMTID_USER_DEFINED_PROPERTIES: [u8; 16] = [
    0x05, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];

/// Property IDs of the SummaryInformation set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SummaryProperty {
    Codepage = 0x01,
    Title = 0x02,
    Subject = 0x03,
    Author = 0x04,
    Keywords = 0x05,
    Comments = 0x06,
    Template = 0x07,
    LastSavedBy = 0x08,
    RevisionNumber = 0x09,
    TotalEditingTime = 0x0A,
    LastPrinted = 0x0B,
    CreateTime = 0x0C,
    SaveTime = 0x0D,
    PageCount = 0x0E,
    WordCount = 0x0F,
    CharacterCount = 0x10,
    Thumbnail = 0x11,
    ApplicationName = 0x12,
    Security = 0x13,
}

impl SummaryProperty {
    /// The property ID as stored in the section.
    pub fn id(self) -> u32 {
        self as u32
    }
}

/// Property IDs of the DocumentSummaryInformation set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum DocumentSummaryProperty {
    Codepage = 0x01,
    Category = 0x02,
    PresentationFormat = 0x03,
    ByteCount = 0x04,
    LineCount = 0x05,
    ParagraphCount = 0x06,
    SlideCount = 0x07,
    NoteCount = 0x08,
    HiddenSlideCount = 0x09,
    MultimediaClipCount = 0x0A,
    Scale = 0x0B,
    HeadingPairs = 0x0C,
    TitlesOfParts = 0x0D,
    Manager = 0x0E,
    Company = 0x0F,
    LinksDirty = 0x10,
}

impl DocumentSummaryProperty {
    /// The property ID as stored in the section.
    pub fn id(self) -> u32 {
        self as u32
    }
}

/// One decoded property value, following MS-OLEPS 2.15.
#[derive(Clone, Debug, PartialEq)]
pub enum PropertyValue {
    /// VT_EMPTY: no value.
    Empty,
    /// VT_NULL: a null value.
    Null,
    /// VT_BOOL.
    Bool(bool),
    /// VT_I1.
    I1(i8),
    /// VT_UI1.
    U1(u8),
    /// VT_I2.
    I2(i16),
    /// VT_UI2.
    U2(u16),
    /// VT_I4.
    I4(i32),
    /// VT_UI4.
    U4(u32),
    /// VT_I8.
    I8(i64),
    /// VT_UI8.
    U8(u64),
    /// VT_R4.
    F32(f32),
    /// VT_R8.
    F64(f64),
    /// VT_LPSTR: an ANSI string in the section's code page.
    Lpstr(String),
    /// VT_LPWSTR: a UTF-16LE string.
    Lpwstr(String),
    /// VT_BSTR: a byte-length-prefixed UTF-16LE string.
    Bstr(String),
    /// VT_FILETIME: 100 ns ticks since 1601-01-01.
    FileTime(u64),
    /// VT_BLOB or VT_CF: raw bytes.
    Blob(Vec<u8>),
    /// VT_CLSID.
    Clsid([u8; 16]),
    /// VT_VECTOR: the decoded elements.
    Vector(Vec<PropertyValue>),
    /// A type the decoder does not interpret, with its bytes.
    Unsupported {
        /// The variant type code.
        vt: u32,
        /// The value's bytes, capped.
        data: Vec<u8>,
    },
}

impl PropertyValue {
    /// The MS-OLEPS variant type code of the value.
    pub fn vt(&self) -> u32 {
        match self {
            Self::Empty => VT_EMPTY,
            Self::Null => VT_NULL,
            Self::Bool(_) => VT_BOOL,
            Self::I1(_) => VT_I1,
            Self::U1(_) => VT_UI1,
            Self::I2(_) => VT_I2,
            Self::U2(_) => VT_UI2,
            Self::I4(_) => VT_I4,
            Self::U4(_) => VT_UI4,
            Self::I8(_) => VT_I8,
            Self::U8(_) => VT_UI8,
            Self::F32(_) => VT_R4,
            Self::F64(_) => VT_R8,
            Self::Lpstr(_) => VT_LPSTR,
            Self::Lpwstr(_) => VT_LPWSTR,
            Self::Bstr(_) => VT_BSTR,
            Self::FileTime(_) => VT_FILETIME,
            Self::Blob(_) => VT_BLOB,
            Self::Clsid(_) => VT_CLSID,
            Self::Vector(_) => VT_VECTOR,
            Self::Unsupported { vt, .. } => *vt,
        }
    }

    /// The text of a string value.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Lpstr(text) | Self::Lpwstr(text) | Self::Bstr(text) => Some(text),
            _ => None,
        }
    }

    /// The value of a boolean, when it is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// An integer value widened to `i64`, when it fits.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I1(value) => Some(i64::from(*value)),
            Self::U1(value) => Some(i64::from(*value)),
            Self::I2(value) => Some(i64::from(*value)),
            Self::U2(value) => Some(i64::from(*value)),
            Self::I4(value) => Some(i64::from(*value)),
            Self::U4(value) => Some(i64::from(*value)),
            Self::I8(value) => Some(*value),
            Self::U8(value) => i64::try_from(*value).ok(),
            _ => None,
        }
    }

    /// A non-negative integer value widened to `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::I1(value) => u64::try_from(*value).ok(),
            Self::U1(value) => Some(u64::from(*value)),
            Self::I2(value) => u64::try_from(*value).ok(),
            Self::U2(value) => Some(u64::from(*value)),
            Self::I4(value) => u64::try_from(*value).ok(),
            Self::U4(value) => Some(u64::from(*value)),
            Self::I8(value) => u64::try_from(*value).ok(),
            Self::U8(value) => Some(*value),
            _ => None,
        }
    }

    /// A FILETIME value in 100 ns ticks since 1601-01-01.
    pub fn as_filetime(&self) -> Option<u64> {
        match self {
            Self::FileTime(value) => Some(*value),
            _ => None,
        }
    }
}

/// One property from a property-set section.
#[derive(Clone, Debug, PartialEq)]
pub struct Property {
    /// The property ID, such as [`SummaryProperty::Title`]'s `0x02`.
    pub id: u32,
    /// The typed value.
    pub value: PropertyValue,
}

/// One section of a property-set stream, with its format ID.
#[derive(Clone, Debug, PartialEq)]
pub struct PropertySet {
    /// The FMTID naming the set, such as [`FMTID_SUMMARY_INFORMATION`].
    pub format_id: [u8; 16],
    /// The code page used to decode ANSI strings in this section.
    pub codepage: u16,
    /// The decoded properties in stream order.
    pub properties: Vec<Property>,
}

impl PropertySet {
    /// The value of a property by ID.
    pub fn get(&self, id: u32) -> Option<&PropertyValue> {
        self.properties
            .iter()
            .find(|property| property.id == id)
            .map(|property| &property.value)
    }

    /// The text of a string property by ID.
    pub fn text(&self, id: u32) -> Option<&str> {
        self.get(id)?.as_text()
    }
}

/// A decoded property-set stream, such as `\x05SummaryInformation`.
#[derive(Clone, Debug, PartialEq)]
pub struct PropertySets {
    /// The CLSID from the stream header.
    pub clsid: [u8; 16],
    /// The sections in the order the header lists them.
    pub sections: Vec<PropertySet>,
}

impl PropertySets {
    /// Parse a complete property-set stream, bounds-checking every offset.
    pub fn parse(bytes: &[u8]) -> Result<PropertySets, OleError> {
        if bytes.len() < PROPERTY_SET_HEADER_BYTES {
            return Err(OleError::TooShort {
                len: bytes.len(),
                needed: PROPERTY_SET_HEADER_BYTES,
            });
        }
        let byte_order = u16_at(bytes, 0);
        if byte_order != PROPERTY_BYTE_ORDER {
            return Err(OleError::BadPropertyByteOrder(byte_order));
        }
        let mut clsid = [0u8; 16];
        clsid.copy_from_slice(&bytes[8..24]);
        let count = u32_at(bytes, 24);
        if count as usize > MAX_PROPERTY_SECTIONS {
            return Err(OleError::PropertyLimitExceeded {
                context: "property set sections",
                count,
            });
        }
        let descriptors_end =
            PROPERTY_SET_HEADER_BYTES + count as usize * PROPERTY_SECTION_DESCRIPTOR_BYTES;
        if bytes.len() < descriptors_end {
            return Err(OleError::TooShort {
                len: bytes.len(),
                needed: descriptors_end,
            });
        }
        let mut sections = Vec::with_capacity(count as usize);
        for index in 0..count as usize {
            let base = PROPERTY_SET_HEADER_BYTES + index * PROPERTY_SECTION_DESCRIPTOR_BYTES;
            let mut format_id = [0u8; 16];
            format_id.copy_from_slice(&bytes[base..base + 16]);
            let offset = u32_at(bytes, base + 16);
            let start = offset as usize;
            if start >= bytes.len() {
                return Err(OleError::SectionOutOfBounds {
                    offset,
                    stream_len: bytes.len(),
                });
            }
            sections.push(parse_property_section(bytes, start, format_id)?);
        }
        Ok(PropertySets { clsid, sections })
    }

    /// The section with a given format ID.
    pub fn section(&self, format_id: [u8; 16]) -> Option<&PropertySet> {
        self.sections
            .iter()
            .find(|section| section.format_id == format_id)
    }

    /// The first value with a given property ID across the sections.
    pub fn value(&self, id: u32) -> Option<&PropertyValue> {
        self.sections.iter().find_map(|section| section.get(id))
    }

    /// The first text with a given property ID across the sections.
    pub fn text(&self, id: u32) -> Option<&str> {
        self.value(id)?.as_text()
    }

    /// A SummaryInformation property.
    pub fn summary(&self, property: SummaryProperty) -> Option<&PropertyValue> {
        self.section(FMTID_SUMMARY_INFORMATION)?.get(property.id())
    }

    /// The text of a SummaryInformation property.
    pub fn summary_text(&self, property: SummaryProperty) -> Option<&str> {
        self.summary(property)?.as_text()
    }

    /// A DocumentSummaryInformation property.
    pub fn document_summary(&self, property: DocumentSummaryProperty) -> Option<&PropertyValue> {
        self.section(FMTID_DOCUMENT_SUMMARY_INFORMATION)?
            .get(property.id())
    }

    /// The text of a DocumentSummaryInformation property.
    pub fn document_summary_text(&self, property: DocumentSummaryProperty) -> Option<&str> {
        self.document_summary(property)?.as_text()
    }
}

/// Property-set stream accessors for Office compound files.
impl CompoundFile {
    /// Decode a property-set stream by name (the leading `\x05` is optional),
    /// preferring the stream closest to the root.
    pub fn property_sets(&self, name: &str) -> Result<Option<PropertySets>, OleError> {
        let Some(entry) = self.find_property_stream(name) else {
            return Ok(None);
        };
        PropertySets::parse(entry.data()).map(Some)
    }

    /// The SummaryInformation property sets, when the stream is present.
    pub fn summary_information(&self) -> Result<Option<PropertySets>, OleError> {
        self.property_sets("SummaryInformation")
    }

    /// The DocumentSummaryInformation property sets, when the stream is
    /// present.
    pub fn document_summary_information(&self) -> Result<Option<PropertySets>, OleError> {
        self.property_sets("DocumentSummaryInformation")
    }

    fn find_property_stream(&self, name: &str) -> Option<&DirEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.is_stream())
            .filter(|entry| {
                entry
                    .name
                    .trim_start_matches('\u{5}')
                    .eq_ignore_ascii_case(name)
            })
            .min_by_key(|entry| {
                entry
                    .path
                    .as_deref()
                    .map_or(usize::MAX, |path| path.matches('/').count())
            })
    }
}

fn parse_property_section(
    bytes: &[u8],
    start: usize,
    format_id: [u8; 16],
) -> Result<PropertySet, OleError> {
    let header = bytes
        .get(start..start + PROPERTY_SECTION_HEADER_BYTES)
        .ok_or(OleError::PropertyTruncated {
            context: "property set section header",
            needed: PROPERTY_SECTION_HEADER_BYTES,
            available: bytes.len().saturating_sub(start),
        })?;
    let size = u32_at(header, 0);
    let count = u32_at(header, 4);
    if count as usize > MAX_SECTION_PROPERTIES {
        return Err(OleError::PropertyLimitExceeded {
            context: "section properties",
            count,
        });
    }
    let end = start
        .checked_add(size as usize)
        .filter(|&end| end <= bytes.len())
        .ok_or(OleError::SectionOutOfBounds {
            offset: start as u32,
            stream_len: bytes.len(),
        })?;
    let section = &bytes[start..end];
    let entries_end = PROPERTY_SECTION_HEADER_BYTES + count as usize * PROPERTY_ENTRY_BYTES;
    if entries_end > section.len() {
        return Err(OleError::PropertyTruncated {
            context: "property list",
            needed: entries_end,
            available: section.len(),
        });
    }
    // The code page governs ANSI string decoding, so read it before values.
    let mut codepage = 0u16;
    for index in 0..count as usize {
        let base = PROPERTY_SECTION_HEADER_BYTES + index * PROPERTY_ENTRY_BYTES;
        if u32_at(section, base) != SummaryProperty::Codepage.id() {
            continue;
        }
        let offset = u32_at(section, base + 4) as usize;
        if offset >= entries_end && offset + 6 <= section.len() && u32_at(section, offset) == VT_I2
        {
            codepage = u16_at(section, offset + 4);
        }
    }
    let mut properties = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let base = PROPERTY_SECTION_HEADER_BYTES + index * PROPERTY_ENTRY_BYTES;
        let id = u32_at(section, base);
        let offset = u32_at(section, base + 4);
        let value_start = offset as usize;
        if value_start < entries_end || value_start >= section.len() {
            return Err(OleError::PropertyOutOfBounds {
                id,
                offset,
                section_size: size,
            });
        }
        let mut reader = ValueReader::new(&section[value_start..], codepage);
        let value = decode_value(&mut reader, id, 0)?;
        properties.push(Property { id, value });
    }
    Ok(PropertySet {
        format_id,
        codepage,
        properties,
    })
}

/// A bounds-checked cursor over one property value.
struct ValueReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    codepage: u16,
}

impl<'a> ValueReader<'a> {
    fn new(bytes: &'a [u8], codepage: u16) -> Self {
        Self {
            bytes,
            pos: 0,
            codepage,
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, count: usize, context: &'static str) -> Result<&'a [u8], OleError> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(OleError::PropertyTruncated {
                context,
                needed: count,
                available: self.remaining(),
            })?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(OleError::PropertyTruncated {
                context,
                needed: count,
                available: self.remaining(),
            })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, context: &'static str) -> Result<u8, OleError> {
        Ok(self.take(1, context)?[0])
    }

    fn u16(&mut self, context: &'static str) -> Result<u16, OleError> {
        let bytes = self.take(2, context)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self, context: &'static str) -> Result<u32, OleError> {
        let bytes = self.take(4, context)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self, context: &'static str) -> Result<u64, OleError> {
        let bytes = self.take(8, context)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(array))
    }

    fn align4(&mut self) {
        let aligned = self.pos.saturating_add(3) & !3;
        self.pos = aligned.min(self.bytes.len());
    }

    fn rest(&self) -> &'a [u8] {
        let bytes: &'a [u8] = self.bytes;
        &bytes[self.pos..]
    }
}

fn decode_value(
    reader: &mut ValueReader,
    id: u32,
    depth: usize,
) -> Result<PropertyValue, OleError> {
    let vt = reader.u32("variant type")?;
    decode_typed(reader, vt, id, depth)
}

fn decode_typed(
    reader: &mut ValueReader,
    vt: u32,
    id: u32,
    depth: usize,
) -> Result<PropertyValue, OleError> {
    if depth > MAX_VALUE_DEPTH {
        return Err(OleError::PropertyLimitExceeded {
            context: "value nesting",
            count: depth as u32,
        });
    }
    if vt & VT_VECTOR != 0 {
        let element = vt & !VT_VECTOR;
        let count = reader.u32("vector count")?;
        if count as usize > MAX_VECTOR_ITEMS {
            return Err(OleError::PropertyLimitExceeded {
                context: "vector items",
                count,
            });
        }
        let mut items = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let item = if element == VT_VARIANT {
                decode_value(reader, id, depth + 1)?
            } else {
                decode_typed(reader, element, id, depth + 1)?
            };
            items.push(item);
            reader.align4();
        }
        return Ok(PropertyValue::Vector(items));
    }
    match vt {
        VT_EMPTY => Ok(PropertyValue::Empty),
        VT_NULL => Ok(PropertyValue::Null),
        VT_BOOL => Ok(PropertyValue::Bool(reader.u16("boolean value")? != 0)),
        VT_I1 => Ok(PropertyValue::I1(reader.u8("integer value")? as i8)),
        VT_UI1 => Ok(PropertyValue::U1(reader.u8("integer value")?)),
        VT_I2 => Ok(PropertyValue::I2(reader.u16("integer value")? as i16)),
        VT_UI2 => Ok(PropertyValue::U2(reader.u16("integer value")?)),
        VT_I4 | VT_INT => Ok(PropertyValue::I4(reader.u32("integer value")? as i32)),
        VT_UI4 | VT_UINT => Ok(PropertyValue::U4(reader.u32("integer value")?)),
        VT_I8 => Ok(PropertyValue::I8(reader.u64("integer value")? as i64)),
        VT_UI8 => Ok(PropertyValue::U8(reader.u64("integer value")?)),
        VT_R4 => Ok(PropertyValue::F32(f32::from_bits(
            reader.u32("float value")?,
        ))),
        VT_R8 => Ok(PropertyValue::F64(f64::from_bits(
            reader.u64("float value")?,
        ))),
        VT_LPSTR => {
            let codepage = reader.codepage;
            let length = reader.u32("string length")? as usize;
            let data = reader.take(length, "string data")?;
            Ok(PropertyValue::Lpstr(decode_ansi(data, codepage)))
        }
        VT_LPWSTR => {
            let length = reader.u32("string length")? as usize;
            let bytes = length.checked_mul(2).ok_or(OleError::PropertyTruncated {
                context: "string data",
                needed: usize::MAX,
                available: reader.remaining(),
            })?;
            let data = reader.take(bytes, "string data")?;
            Ok(PropertyValue::Lpwstr(decode_utf16(data)))
        }
        VT_BSTR => {
            let length = reader.u32("string length")? as usize;
            let data = reader.take(length, "string data")?;
            Ok(PropertyValue::Bstr(decode_utf16(data)))
        }
        VT_FILETIME => Ok(PropertyValue::FileTime(reader.u64("FILETIME")?)),
        VT_BLOB | VT_CF => {
            let length = reader.u32("blob length")? as usize;
            let data = reader.take(length, "blob data")?;
            let kept = data.len().min(MAX_PROPERTY_BLOB_BYTES);
            Ok(PropertyValue::Blob(data[..kept].to_vec()))
        }
        VT_CLSID => {
            let data = reader.take(16, "CLSID")?;
            let mut clsid = [0u8; 16];
            clsid.copy_from_slice(data);
            Ok(PropertyValue::Clsid(clsid))
        }
        VT_VARIANT => decode_value(reader, id, depth + 1),
        other => {
            let data = reader.rest();
            let kept = data.len().min(MAX_PROPERTY_BLOB_BYTES);
            Ok(PropertyValue::Unsupported {
                vt: other,
                data: data[..kept].to_vec(),
            })
        }
    }
}

fn decode_ansi(data: &[u8], codepage: u16) -> String {
    let data = trim_trailing_nuls(data);
    let data = &data[..data.len().min(MAX_PROPERTY_TEXT_BYTES * 4)];
    let encoding = match codepage {
        65001 => TextEncoding::Utf8,
        1200 => TextEncoding::Utf16Le,
        _ => TextEncoding::Windows1252,
    };
    let text = encoding.decode(data);
    cap_text(
        text.trim_end_matches('\0').to_string(),
        MAX_PROPERTY_TEXT_BYTES,
    )
}

fn decode_utf16(data: &[u8]) -> String {
    let data = &data[..data.len().min(MAX_PROPERTY_TEXT_BYTES * 2)];
    let text = TextEncoding::Utf16Le.decode(data);
    cap_text(
        text.trim_end_matches('\0').to_string(),
        MAX_PROPERTY_TEXT_BYTES,
    )
}

fn trim_trailing_nuls(data: &[u8]) -> &[u8] {
    let end = data
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    &data[..end]
}

/// Truncate `text` to `max` bytes on a character boundary.
fn cap_text(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

const PROPERTY_SET_HEADER_BYTES: usize = 28;
const PROPERTY_SECTION_DESCRIPTOR_BYTES: usize = 20;
const PROPERTY_SECTION_HEADER_BYTES: usize = 8;
const PROPERTY_ENTRY_BYTES: usize = 8;
const PROPERTY_BYTE_ORDER: u16 = 0xFFFE;
const MAX_VALUE_DEPTH: usize = 4;

const VT_EMPTY: u32 = 0x0000;
const VT_NULL: u32 = 0x0001;
const VT_I2: u32 = 0x0002;
const VT_I4: u32 = 0x0003;
const VT_R4: u32 = 0x0004;
const VT_R8: u32 = 0x0005;
const VT_BSTR: u32 = 0x0008;
const VT_BOOL: u32 = 0x000B;
const VT_VARIANT: u32 = 0x000C;
const VT_I1: u32 = 0x0010;
const VT_UI1: u32 = 0x0011;
const VT_UI2: u32 = 0x0012;
const VT_UI4: u32 = 0x0013;
const VT_I8: u32 = 0x0014;
const VT_UI8: u32 = 0x0015;
const VT_INT: u32 = 0x0016;
const VT_UINT: u32 = 0x0017;
const VT_LPSTR: u32 = 0x001E;
const VT_LPWSTR: u32 = 0x001F;
const VT_FILETIME: u32 = 0x0040;
const VT_BLOB: u32 = 0x0041;
const VT_CF: u32 = 0x0047;
const VT_CLSID: u32 = 0x0048;
const VT_VECTOR: u32 = 0x1000;

// ---------------------------------------------------------------------------
// OOXML and OpenDocument packages
// ---------------------------------------------------------------------------

/// The most metadata properties listed from one Office package.
pub const MAX_OFFICE_PROPERTIES: usize = 256;
/// The largest metadata XML part read from a package, in bytes.
pub const MAX_OFFICE_XML_BYTES: u64 = 4 * 1024 * 1024;

const MAX_XML_VALUE_BYTES: usize = 4096;
const MAX_XML_NAME_BYTES: usize = 128;
const MAX_XML_DEPTH: usize = 64;
const MAX_ODF_MIMETYPE_BYTES: u64 = 256;
const ODF_MIMETYPE_PREFIX: &str = "application/vnd.oasis.opendocument.";
const ODF_METADATA_PARTS: &[&str] = &["meta.xml"];
const OOXML_METADATA_PARTS: &[&str] = &["docProps/core.xml", "docProps/app.xml"];

/// A ZIP-based Office or OpenDocument container.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OfficeFormat {
    /// WordprocessingML (`.docx`, `.docm`).
    Docx,
    /// SpreadsheetML (`.xlsx`, `.xlsm`).
    Xlsx,
    /// PresentationML (`.pptx`, `.pptm`).
    Pptx,
    /// Another OOXML package with document properties but no known main part.
    Ooxml,
    /// OpenDocument text (`.odt`).
    OdfText,
    /// OpenDocument spreadsheet (`.ods`).
    OdfSpreadsheet,
    /// OpenDocument presentation (`.odp`).
    OdfPresentation,
    /// OpenDocument graphics (`.odg`).
    OdfGraphics,
    /// OpenDocument formula (`.odf`).
    OdfFormula,
    /// Another OpenDocument package.
    Odf,
}

impl OfficeFormat {
    /// Short display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Docx => "Word document",
            Self::Xlsx => "Excel spreadsheet",
            Self::Pptx => "PowerPoint presentation",
            Self::Ooxml => "Office Open XML package",
            Self::OdfText => "OpenDocument text",
            Self::OdfSpreadsheet => "OpenDocument spreadsheet",
            Self::OdfPresentation => "OpenDocument presentation",
            Self::OdfGraphics => "OpenDocument graphics",
            Self::OdfFormula => "OpenDocument formula",
            Self::Odf => "OpenDocument package",
        }
    }

    /// Lower-case file extension without the leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Ooxml => "ooxml",
            Self::OdfText => "odt",
            Self::OdfSpreadsheet => "ods",
            Self::OdfPresentation => "odp",
            Self::OdfGraphics => "odg",
            Self::OdfFormula => "odf",
            Self::Odf => "zip",
        }
    }

    /// Whether the package is an OpenDocument container.
    pub fn is_odf(self) -> bool {
        matches!(
            self,
            Self::OdfText
                | Self::OdfSpreadsheet
                | Self::OdfPresentation
                | Self::OdfGraphics
                | Self::OdfFormula
                | Self::Odf
        )
    }
}

impl fmt::Display for OfficeFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Metadata read from a ZIP-based Office or OpenDocument package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfficeMetadata {
    /// The container flavour.
    pub format: OfficeFormat,
    /// Metadata as `(name, value)` pairs in document order. Names keep the
    /// XML namespace prefix, such as `dc:title` or `meta:page-count`.
    pub properties: Vec<(String, String)>,
}

impl OfficeMetadata {
    /// Recognize a ZIP-based Office or OpenDocument container and read its
    /// metadata parts (`docProps/core.xml`, `docProps/app.xml`, ODF
    /// `meta.xml`).
    ///
    /// Returns `Ok(None)` when the bytes are not a ZIP archive or are a ZIP
    /// that is neither OOXML nor OpenDocument. Metadata parts that are
    /// missing, too large or unreadable are skipped; a damaged archive itself
    /// returns the [`ZipError`].
    ///
    /// A password-protected OOXML document is an OLE compound file, not a
    /// ZIP: decrypt it first with [`CompoundFile::decrypt_office`].
    pub fn parse(bytes: &[u8]) -> Result<Option<OfficeMetadata>, ZipError> {
        if !bytes.starts_with(b"PK\x03\x04") && !bytes.starts_with(b"PK\x05\x06") {
            return Ok(None);
        }
        let archive = ZipArchive::parse(bytes)?;
        let mimetype = read_office_part(&archive, "mimetype", MAX_ODF_MIMETYPE_BYTES)
            .map(|data| String::from_utf8_lossy(&data).trim().to_string());
        let format = mimetype
            .as_deref()
            .and_then(odf_format)
            .or_else(|| looks_like_odf(&archive).then_some(OfficeFormat::Odf));
        let (format, parts) = if let Some(format) = format {
            (format, ODF_METADATA_PARTS)
        } else if let Some(format) = ooxml_format(&archive) {
            (format, OOXML_METADATA_PARTS)
        } else {
            return Ok(None);
        };
        let mut properties = Vec::new();
        for part in parts {
            if let Some(data) = read_office_part(&archive, part, MAX_OFFICE_XML_BYTES) {
                extract_xml_properties(&data, &mut properties);
            }
        }
        Ok(Some(OfficeMetadata { format, properties }))
    }

    /// The first property with a name, ignoring ASCII case.
    pub fn property(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// The bytes of a package part, when it is present, within `limit` and
/// readable; a damaged part is skipped rather than failing the package.
fn read_office_part(archive: &ZipArchive, name: &str, limit: u64) -> Option<Vec<u8>> {
    let entry = archive.entry_by_name(name)?;
    if entry.uncompressed_size > limit {
        return None;
    }
    archive.read_recovered(entry).ok()
}

/// The OpenDocument flavour named by the package's `mimetype` entry.
fn odf_format(mimetype: &str) -> Option<OfficeFormat> {
    let kind = mimetype.trim().strip_prefix(ODF_MIMETYPE_PREFIX)?;
    Some(match kind {
        "text" => OfficeFormat::OdfText,
        "spreadsheet" => OfficeFormat::OdfSpreadsheet,
        "presentation" => OfficeFormat::OdfPresentation,
        "graphics" => OfficeFormat::OdfGraphics,
        "formula" => OfficeFormat::OdfFormula,
        _ => OfficeFormat::Odf,
    })
}

/// A package with no usable `mimetype` entry is still ODF when it carries the
/// ODF structure.
fn looks_like_odf(archive: &ZipArchive) -> bool {
    archive.entry_by_name("meta.xml").is_some()
        && (archive.entry_by_name("META-INF/manifest.xml").is_some()
            || archive.entry_by_name("content.xml").is_some())
}

fn ooxml_format(archive: &ZipArchive) -> Option<OfficeFormat> {
    for (part, format) in [
        ("word/document.xml", OfficeFormat::Docx),
        ("xl/workbook.xml", OfficeFormat::Xlsx),
        ("ppt/presentation.xml", OfficeFormat::Pptx),
    ] {
        if archive.entry_by_name(part).is_some() {
            return Some(format);
        }
    }
    if archive.entry_by_name("docProps/core.xml").is_some()
        || archive.entry_by_name("docProps/app.xml").is_some()
    {
        return Some(OfficeFormat::Ooxml);
    }
    None
}

/// One open XML element while scanning a metadata part.
struct XmlElement {
    name: String,
    text: String,
}

/// Collect element text and self-closing element attributes from an XML
/// metadata part, bounded by [`MAX_OFFICE_PROPERTIES`] and
/// [`MAX_XML_VALUE_BYTES`].
fn extract_xml_properties(xml: &[u8], out: &mut Vec<(String, String)>) {
    let mut stack: Vec<XmlElement> = Vec::new();
    let mut pos = 0;
    while pos < xml.len() && out.len() < MAX_OFFICE_PROPERTIES {
        let Some(open) = find_byte(xml, pos, b'<') else {
            append_xml_text(&mut stack, &xml[pos..]);
            break;
        };
        append_xml_text(&mut stack, &xml[pos..open]);
        if xml[open..].starts_with(b"<!--") {
            pos = find_subslice(xml, open + 4, b"-->").map_or(xml.len(), |end| end + 3);
            continue;
        }
        if xml[open..].starts_with(b"<![CDATA[") {
            let end = find_subslice(xml, open + 9, b"]]>").unwrap_or(xml.len());
            append_xml_text(&mut stack, &xml[open + 9..end]);
            pos = end.saturating_add(3).min(xml.len());
            continue;
        }
        if xml[open..].starts_with(b"<?") {
            pos = find_subslice(xml, open + 2, b"?>").map_or(xml.len(), |end| end + 2);
            continue;
        }
        if xml[open..].starts_with(b"<!") {
            pos = find_byte(xml, open, b'>').map_or(xml.len(), |end| end + 1);
            continue;
        }
        if xml[open..].starts_with(b"</") {
            let end = find_byte(xml, open, b'>').unwrap_or(xml.len());
            pos = end.saturating_add(1).min(xml.len());
            if let Some(element) = stack.pop() {
                let text = collapse_whitespace(&decode_entities(&element.text));
                if !text.is_empty() && out.len() < MAX_OFFICE_PROPERTIES {
                    out.push((element.name, cap_text(text, MAX_XML_VALUE_BYTES)));
                }
            }
            continue;
        }
        let (tag, after) = parse_xml_tag(xml, open + 1);
        pos = after;
        if tag.name.is_empty() {
            continue;
        }
        if tag.self_closing {
            for (name, value) in tag.attributes {
                if is_ignorable_xml_attribute(&name) {
                    continue;
                }
                if out.len() >= MAX_OFFICE_PROPERTIES {
                    break;
                }
                out.push((name, value));
            }
            continue;
        }
        if stack.len() >= MAX_XML_DEPTH {
            break;
        }
        stack.push(XmlElement {
            name: tag.name,
            text: String::new(),
        });
    }
}

fn append_xml_text(stack: &mut [XmlElement], bytes: &[u8]) {
    let Some(element) = stack.last_mut() else {
        return;
    };
    let remaining = MAX_XML_VALUE_BYTES.saturating_sub(element.text.len());
    if remaining == 0 {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut end = text.len().min(remaining);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    element.text.push_str(&text[..end]);
}

fn is_ignorable_xml_attribute(name: &str) -> bool {
    name.starts_with("xmlns") || name.starts_with("xml:")
}

/// A parsed XML start tag.
struct XmlTag {
    name: String,
    attributes: Vec<(String, String)>,
    self_closing: bool,
}

/// Parse the start tag beginning at `start`, returning it and the offset just
/// past its `>`.
fn parse_xml_tag(xml: &[u8], start: usize) -> (XmlTag, usize) {
    let mut pos = start;
    let name_start = pos;
    while pos < xml.len() && is_xml_name_byte(xml[pos]) {
        pos += 1;
    }
    let name = cap_text(
        String::from_utf8_lossy(&xml[name_start..pos]).into_owned(),
        MAX_XML_NAME_BYTES,
    );
    let mut attributes = Vec::new();
    let mut self_closing = false;
    loop {
        while pos < xml.len() && xml[pos].is_ascii_whitespace() {
            pos += 1;
        }
        match xml.get(pos) {
            None => break,
            Some(b'>') => {
                pos += 1;
                break;
            }
            Some(b'/') => {
                self_closing = true;
                pos += 1;
            }
            Some(_) => {
                let key_start = pos;
                while pos < xml.len()
                    && !xml[pos].is_ascii_whitespace()
                    && !matches!(xml[pos], b'=' | b'>' | b'/')
                {
                    pos += 1;
                }
                let key = cap_text(
                    String::from_utf8_lossy(&xml[key_start..pos]).into_owned(),
                    MAX_XML_NAME_BYTES,
                );
                while pos < xml.len() && xml[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                let mut value = String::new();
                if xml.get(pos) == Some(&b'=') {
                    pos += 1;
                    while pos < xml.len() && xml[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    match xml.get(pos) {
                        Some(&quote) if quote == b'"' || quote == b'\'' => {
                            pos += 1;
                            let value_start = pos;
                            while pos < xml.len() && xml[pos] != quote {
                                pos += 1;
                            }
                            value = decode_xml_text(&xml[value_start..pos]);
                            if pos < xml.len() {
                                pos += 1;
                            }
                        }
                        _ => {
                            let value_start = pos;
                            while pos < xml.len()
                                && !xml[pos].is_ascii_whitespace()
                                && !matches!(xml[pos], b'>' | b'/')
                            {
                                pos += 1;
                            }
                            value = decode_xml_text(&xml[value_start..pos]);
                        }
                    }
                }
                if !key.is_empty() && attributes.len() < MAX_OFFICE_PROPERTIES {
                    attributes.push((key, cap_text(value, MAX_XML_VALUE_BYTES)));
                }
            }
        }
    }
    (
        XmlTag {
            name,
            attributes,
            self_closing,
        },
        pos,
    )
}

fn is_xml_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'.' | b'-') || byte >= 0x80
}

fn decode_xml_text(bytes: &[u8]) -> String {
    let raw = String::from_utf8_lossy(bytes);
    decode_entities(&raw)
}

// ---------------------------------------------------------------------------
// RTF
// ---------------------------------------------------------------------------

/// Longest prefix of an RTF document scanned for its info group.
pub const MAX_RTF_SCAN_BYTES: usize = 256 * 1024;
/// Longest text kept for one RTF info field, in bytes.
pub const MAX_RTF_TEXT_BYTES: usize = 4096;

const MAX_RTF_DEPTH: usize = 64;
const RTF_INFO_OPEN: &[u8] = b"{\\info";

/// A timestamp from an RTF `\creatim` group.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtfTimestamp {
    pub year: Option<i32>,
    pub month: Option<u8>,
    pub day: Option<u8>,
    pub hour: Option<u8>,
    pub minute: Option<u8>,
}

/// Metadata from the RTF info group (`{\info ...}`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RtfInfo {
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub keywords: Option<String>,
    pub comment: Option<String>,
    /// The `\operator` field, the last person to save the document.
    pub operator: Option<String>,
    /// The `\creatim` timestamp.
    pub created: Option<RtfTimestamp>,
}

impl RtfInfo {
    /// Extract the info-group metadata from an RTF document.
    ///
    /// Only the first [`MAX_RTF_SCAN_BYTES`] are scanned and each field is
    /// capped at [`MAX_RTF_TEXT_BYTES`]; malformed or unbalanced groups end
    /// the scan, so hostile input yields a partial result instead of a panic.
    pub fn parse(bytes: &[u8]) -> RtfInfo {
        let scan = &bytes[..bytes.len().min(MAX_RTF_SCAN_BYTES)];
        let Some(start) = find_info_group(scan) else {
            return RtfInfo::default();
        };
        let end = rtf_group_end(scan, start).unwrap_or(scan.len());
        let body_start = (start + RTF_INFO_OPEN.len()).min(end);
        let mut buffers = InfoBuffers::default();
        buffers.scan(&scan[body_start..end]);
        buffers.finish()
    }

    /// Whether no field was found.
    pub fn is_empty(&self) -> bool {
        self.title.is_none()
            && self.author.is_none()
            && self.subject.is_none()
            && self.keywords.is_none()
            && self.comment.is_none()
            && self.operator.is_none()
            && self.created.is_none()
    }
}

fn find_info_group(bytes: &[u8]) -> Option<usize> {
    let mut search = 0;
    while let Some(found) = find_ascii_ci(bytes, search, RTF_INFO_OPEN) {
        let next = bytes.get(found + RTF_INFO_OPEN.len());
        if next.is_none_or(|byte| !byte.is_ascii_alphanumeric()) {
            return Some(found);
        }
        search = found + 1;
    }
    None
}

/// The index of the `}` that closes the group starting at `start`.
fn rtf_group_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut pos = start;
    while pos < bytes.len() {
        match bytes[pos] {
            b'{' => {
                depth += 1;
                if depth > MAX_RTF_DEPTH {
                    return None;
                }
                pos += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                pos += 1;
                if depth == 0 {
                    return Some(pos - 1);
                }
            }
            b'\\' => {
                pos += 1;
                match bytes.get(pos) {
                    Some(b'\'') => pos += 3,
                    Some(_) => pos += 1,
                    None => break,
                }
            }
            _ => pos += 1,
        }
    }
    None
}

/// One destination inside the info group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InfoField {
    Title,
    Author,
    Subject,
    Keywords,
    Comment,
    Operator,
    Created,
}

impl InfoField {
    /// The text slot of the field; the timestamp has none.
    fn text_index(self) -> Option<usize> {
        match self {
            Self::Title => Some(0),
            Self::Author => Some(1),
            Self::Subject => Some(2),
            Self::Keywords => Some(3),
            Self::Comment => Some(4),
            Self::Operator => Some(5),
            Self::Created => None,
        }
    }
}

/// Raw bytes of one text field, decoded once the scan is over so that
/// multi-byte sequences are not split.
#[derive(Default)]
struct RtfText {
    text: String,
    pending: Vec<u8>,
}

impl RtfText {
    fn push_byte(&mut self, byte: u8) {
        if self.text.len() + self.pending.len() < MAX_RTF_TEXT_BYTES {
            self.pending.push(byte);
        }
    }

    fn push_char(&mut self, c: char, codepage: u16) {
        self.flush(codepage);
        if self.text.len() + c.len_utf8() <= MAX_RTF_TEXT_BYTES {
            self.text.push(c);
        }
    }

    fn flush(&mut self, codepage: u16) {
        if self.pending.is_empty() {
            return;
        }
        let decoded = decode_rtf_text(&self.pending, codepage);
        self.pending.clear();
        let remaining = MAX_RTF_TEXT_BYTES.saturating_sub(self.text.len());
        let mut end = decoded.len().min(remaining);
        while end > 0 && !decoded.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&decoded[..end]);
    }

    fn finish(mut self, codepage: u16) -> Option<String> {
        self.flush(codepage);
        let text = self.text.trim().to_string();
        (!text.is_empty()).then_some(text)
    }
}

/// The fields collected while scanning the info group.
struct InfoBuffers {
    text: [RtfText; 6],
    created: Option<RtfTimestamp>,
    codepage: u16,
}

impl Default for InfoBuffers {
    fn default() -> Self {
        Self {
            text: std::array::from_fn(|_| RtfText::default()),
            created: None,
            codepage: 1252,
        }
    }
}

impl InfoBuffers {
    fn scan(&mut self, body: &[u8]) {
        let mut stack: Vec<Option<InfoField>> = Vec::new();
        let mut current: Option<InfoField> = None;
        let mut pos = 0;
        while pos < body.len() {
            match body[pos] {
                b'{' => {
                    if stack.len() >= MAX_RTF_DEPTH {
                        return;
                    }
                    stack.push(current);
                    pos += 1;
                }
                b'}' => {
                    current = stack.pop().flatten();
                    pos += 1;
                }
                b'\\' => {
                    pos += 1;
                    let Some(&escaped) = body.get(pos) else {
                        break;
                    };
                    match escaped {
                        b'\'' => {
                            let (Some(high), Some(low)) = (body.get(pos + 1), body.get(pos + 2))
                            else {
                                break;
                            };
                            if let Some(value) = hex_pair(*high, *low) {
                                self.push_byte(current, value);
                            }
                            pos += 3;
                        }
                        b'u' => {
                            let (value, next) = rtf_number(body, pos + 1);
                            pos = next;
                            if let Some(value) = value {
                                let code = if value < 0 { value + 65536 } else { value };
                                if let Ok(code) = u32::try_from(code)
                                    && let Some(c) = char::from_u32(code)
                                {
                                    self.push_char(current, c);
                                }
                            }
                            // Skip the ANSI fallback written for old readers.
                            if body.get(pos) == Some(&b'\\') && body.get(pos + 1) == Some(&b'\'') {
                                pos = (pos + 4).min(body.len());
                            } else if body.get(pos) == Some(&b'?') {
                                pos += 1;
                            }
                        }
                        b'\\' | b'{' | b'}' => {
                            self.push_byte(current, escaped);
                            pos += 1;
                        }
                        b'~' => {
                            self.push_byte(current, b' ');
                            pos += 1;
                        }
                        b'-' | b'_' | b'*' | b'\n' | b'\r' => pos += 1,
                        _ if escaped.is_ascii_alphabetic() => {
                            let word_start = pos;
                            let mut end = pos;
                            while end < body.len() && body[end].is_ascii_alphabetic() {
                                end += 1;
                            }
                            let word = &body[word_start..end];
                            let (number, after) = rtf_number(body, end);
                            pos = after;
                            // A space after a control word is its delimiter.
                            if body.get(pos) == Some(&b' ') {
                                pos += 1;
                            }
                            self.handle_word(word, number, &mut current);
                        }
                        _ => pos += 1,
                    }
                }
                byte => {
                    self.push_byte(current, byte);
                    pos += 1;
                }
            }
        }
    }

    fn handle_word(&mut self, word: &[u8], number: Option<i64>, current: &mut Option<InfoField>) {
        match word.to_ascii_lowercase().as_slice() {
            b"title" => *current = Some(InfoField::Title),
            b"author" => *current = Some(InfoField::Author),
            b"subject" => *current = Some(InfoField::Subject),
            b"keywords" => *current = Some(InfoField::Keywords),
            b"comment" => *current = Some(InfoField::Comment),
            b"operator" => *current = Some(InfoField::Operator),
            b"creatim" => {
                *current = Some(InfoField::Created);
                self.created.get_or_insert_with(RtfTimestamp::default);
            }
            b"yr" => self.set_created(number, |stamp, value| {
                stamp.year = Some(value.clamp(0, 9999) as i32);
            }),
            b"mo" => self.set_created(number, |stamp, value| {
                stamp.month = Some(clamp_u8(value, 12));
            }),
            b"dy" => self.set_created(number, |stamp, value| {
                stamp.day = Some(clamp_u8(value, 31));
            }),
            b"hr" => self.set_created(number, |stamp, value| {
                stamp.hour = Some(clamp_u8(value, 23));
            }),
            b"min" => self.set_created(number, |stamp, value| {
                stamp.minute = Some(clamp_u8(value, 59));
            }),
            b"ansicpg" => {
                if let Some(value) = number {
                    self.codepage = u16::try_from(value).unwrap_or(1252);
                }
            }
            _ => {}
        }
    }

    fn set_created(&mut self, number: Option<i64>, set: impl FnOnce(&mut RtfTimestamp, i64)) {
        if let Some(number) = number {
            let stamp = self.created.get_or_insert_with(RtfTimestamp::default);
            set(stamp, number);
        }
    }

    fn push_byte(&mut self, field: Option<InfoField>, byte: u8) {
        let Some(index) = field.and_then(InfoField::text_index) else {
            return;
        };
        self.text[index].push_byte(byte);
    }

    fn push_char(&mut self, field: Option<InfoField>, c: char) {
        let Some(index) = field.and_then(InfoField::text_index) else {
            return;
        };
        self.text[index].push_char(c, self.codepage);
    }

    fn finish(mut self) -> RtfInfo {
        let codepage = self.codepage;
        let title = std::mem::take(&mut self.text[0]).finish(codepage);
        let author = std::mem::take(&mut self.text[1]).finish(codepage);
        let subject = std::mem::take(&mut self.text[2]).finish(codepage);
        let keywords = std::mem::take(&mut self.text[3]).finish(codepage);
        let comment = std::mem::take(&mut self.text[4]).finish(codepage);
        let operator = std::mem::take(&mut self.text[5]).finish(codepage);
        RtfInfo {
            title,
            author,
            subject,
            keywords,
            comment,
            operator,
            created: self.created,
        }
    }
}

fn clamp_u8(value: i64, max: u8) -> u8 {
    value.clamp(0, i64::from(max)) as u8
}

/// Parse an optional signed number at `start`, consuming one delimiter space.
fn rtf_number(bytes: &[u8], start: usize) -> (Option<i64>, usize) {
    let mut pos = start;
    let mut negative = false;
    if bytes.get(pos) == Some(&b'-') {
        negative = true;
        pos += 1;
    }
    let digits_start = pos;
    let mut value: i64 = 0;
    while let Some(&digit) = bytes.get(pos) {
        if !digit.is_ascii_digit() {
            break;
        }
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(digit - b'0'));
        pos += 1;
    }
    if pos == digits_start {
        return (None, start);
    }
    if bytes.get(pos) == Some(&b' ') {
        pos += 1;
    }
    (Some(if negative { -value } else { value }), pos)
}

fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let high = (high as char).to_digit(16)?;
    let low = (low as char).to_digit(16)?;
    Some((high * 16 + low) as u8)
}

fn decode_rtf_text(bytes: &[u8], codepage: u16) -> String {
    if codepage == 65001 || std::str::from_utf8(bytes).is_ok() {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        TextEncoding::Windows1252.decode(bytes)
    }
}

// ---------------------------------------------------------------------------
// HTML
// ---------------------------------------------------------------------------

/// Longest prefix of an HTML document scanned for metadata.
pub const MAX_HTML_SCAN_BYTES: usize = 256 * 1024;
/// The most `<meta>` pairs kept.
pub const MAX_HTML_META: usize = 128;
/// Longest HTML metadata value kept, in bytes.
pub const MAX_HTML_VALUE_BYTES: usize = 1024;

/// Metadata from an HTML document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HtmlMetadata {
    /// The first `<title>` text.
    pub title: Option<String>,
    /// The declared charset, lowercased, from `<meta charset>` or an
    /// `http-equiv="Content-Type"` meta.
    pub charset: Option<String>,
    /// `<meta name="..." content="...">` pairs in document order.
    pub meta: Vec<(String, String)>,
}

impl HtmlMetadata {
    /// Extract the title, meta pairs and charset from an HTML document.
    ///
    /// Only the first [`MAX_HTML_SCAN_BYTES`] are read, comments and
    /// malformed tags are skipped, and every value is capped: hostile input
    /// yields a partial result instead of a panic.
    pub fn parse(bytes: &[u8]) -> HtmlMetadata {
        let html = &bytes[..bytes.len().min(MAX_HTML_SCAN_BYTES)];
        let mut metadata = HtmlMetadata::default();
        let mut pos = 0;
        while pos < html.len() {
            let Some(open) = find_byte(html, pos, b'<') else {
                break;
            };
            let mut cursor = open + 1;
            if html[cursor..].starts_with(b"!--") {
                pos = find_subslice(html, cursor + 3, b"-->").map_or(html.len(), |end| end + 3);
                continue;
            }
            if matches!(html.get(cursor), Some(b'!') | Some(b'?')) {
                pos = find_byte(html, cursor, b'>').map_or(html.len(), |end| end + 1);
                continue;
            }
            let closing = html.get(cursor) == Some(&b'/');
            if closing {
                cursor += 1;
            }
            let name_start = cursor;
            while cursor < html.len()
                && (html[cursor].is_ascii_alphanumeric()
                    || matches!(html[cursor], b'-' | b':' | b'_'))
            {
                cursor += 1;
            }
            let name = String::from_utf8_lossy(&html[name_start..cursor]).to_ascii_lowercase();
            let Some(tag_end) = html_tag_end(html, cursor) else {
                break;
            };
            let tag = &html[cursor..tag_end];
            pos = tag_end + 1;
            if closing {
                continue;
            }
            match name.as_str() {
                "title" => {
                    if metadata.title.is_none()
                        && let Some(close) = find_ascii_ci(html, pos, b"</title")
                    {
                        let text = decode_entities(&String::from_utf8_lossy(&html[pos..close]));
                        let text = collapse_whitespace(&text);
                        if !text.is_empty() {
                            metadata.title = Some(cap_text(text, MAX_HTML_VALUE_BYTES));
                        }
                        pos = close;
                    }
                }
                "meta" => {
                    html_meta(tag, &mut metadata);
                }
                "script" | "style" => {
                    // Skip raw text that may contain tag-like strings.
                    let close = format!("</{name}");
                    if let Some(end) = find_ascii_ci(html, pos, close.as_bytes()) {
                        pos = end;
                    }
                }
                _ => {}
            }
        }
        metadata
    }

    /// The content of the first meta tag with a name, ignoring ASCII case.
    pub fn meta_value(&self, name: &str) -> Option<&str> {
        self.meta
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn html_meta(tag: &[u8], metadata: &mut HtmlMetadata) {
    let mut name: Option<String> = None;
    let mut content: Option<String> = None;
    let mut http_equiv: Option<String> = None;
    let mut charset: Option<String> = None;
    for (key, value) in html_attributes(tag) {
        match key.as_str() {
            "name" => name = Some(value),
            "content" => content = Some(value),
            "http-equiv" => http_equiv = Some(value),
            "charset" => charset = Some(value),
            _ => {}
        }
    }
    if let Some(charset) = charset {
        set_charset(&mut metadata.charset, &charset);
    }
    if http_equiv
        .as_deref()
        .is_some_and(|equiv| equiv.eq_ignore_ascii_case("content-type"))
        && let Some(charset) = content.as_deref().and_then(charset_from_content)
    {
        set_charset(&mut metadata.charset, &charset);
    }
    if let (Some(name), Some(content)) = (name, content)
        && metadata.meta.len() < MAX_HTML_META
    {
        metadata.meta.push((name, content));
    }
}

fn set_charset(target: &mut Option<String>, value: &str) {
    let value = value
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    if !value.is_empty() && target.is_none() {
        *target = Some(cap_text(value, MAX_HTML_VALUE_BYTES));
    }
}

fn charset_from_content(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let start = lower.find("charset")? + "charset".len();
    let rest = content.get(start..)?;
    let rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    let value: String = rest
        .chars()
        .take_while(|&c| !c.is_whitespace() && c != ';' && c != '"' && c != '\'')
        .collect();
    (!value.is_empty()).then_some(value)
}

/// The index of the `>` that ends a tag, skipping quoted attribute values.
fn html_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut quote: Option<u8> = None;
    while pos < bytes.len() {
        let byte = bytes[pos];
        match quote {
            Some(q) => {
                if byte == q {
                    quote = None;
                }
            }
            None => match byte {
                b'"' | b'\'' => quote = Some(byte),
                b'>' => return Some(pos),
                _ => {}
            },
        }
        pos += 1;
    }
    None
}

/// Parse `key=value` pairs from a tag's attributes, lowercasing keys.
fn html_attributes(tag: &[u8]) -> Vec<(String, String)> {
    let mut attributes = Vec::new();
    let mut pos = 0;
    while pos < tag.len() && attributes.len() < MAX_HTML_META * 4 {
        while pos < tag.len() && tag[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= tag.len() || tag[pos] == b'/' {
            break;
        }
        let key_start = pos;
        while pos < tag.len()
            && !tag[pos].is_ascii_whitespace()
            && !matches!(tag[pos], b'=' | b'/' | b'>')
        {
            pos += 1;
        }
        let key = String::from_utf8_lossy(&tag[key_start..pos]).to_ascii_lowercase();
        while pos < tag.len() && tag[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let mut value = String::new();
        if tag.get(pos) == Some(&b'=') {
            pos += 1;
            while pos < tag.len() && tag[pos].is_ascii_whitespace() {
                pos += 1;
            }
            match tag.get(pos) {
                Some(&quote) if quote == b'"' || quote == b'\'' => {
                    pos += 1;
                    let value_start = pos;
                    while pos < tag.len() && tag[pos] != quote {
                        pos += 1;
                    }
                    value = decode_entities(&String::from_utf8_lossy(&tag[value_start..pos]));
                    if pos < tag.len() {
                        pos += 1;
                    }
                }
                _ => {
                    let value_start = pos;
                    while pos < tag.len() && !tag[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    value = decode_entities(&String::from_utf8_lossy(&tag[value_start..pos]));
                }
            }
        }
        if !key.is_empty() {
            attributes.push((key, cap_text(value, MAX_HTML_VALUE_BYTES)));
        }
    }
    attributes
}

// ---------------------------------------------------------------------------
// Shared scanning helpers
// ---------------------------------------------------------------------------

fn find_byte(bytes: &[u8], start: usize, needle: u8) -> Option<usize> {
    bytes
        .get(start..)?
        .iter()
        .position(|&byte| byte == needle)
        .map(|offset| start + offset)
}

fn find_subslice(bytes: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    let haystack = bytes.get(start..)?;
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| start + offset)
}

fn find_ascii_ci(bytes: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(start);
    }
    let haystack = bytes.get(start..)?;
    haystack
        .windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
        .map(|offset| start + offset)
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode the XML/HTML entities used in metadata text, leaving unknown ones
/// as they are.
fn decode_entities(raw: &str) -> String {
    /// The longest entity name looked for, so a hostile run of `&` stays linear.
    const MAX_ENTITY_NAME_BYTES: usize = 11;
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let semi = rest
            .get(1..)
            .and_then(|tail| tail.get(..tail.len().min(MAX_ENTITY_NAME_BYTES)))
            .and_then(|window| window.find(';'));
        let Some(semi) = semi else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..=semi];
        if let Some(c) = entity_char(entity) {
            out.push(c);
            rest = &rest[semi + 2..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

fn entity_char(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "copy" => Some('\u{A9}'),
        "reg" => Some('\u{AE}'),
        "trade" => Some('\u{2122}'),
        "mdash" => Some('\u{2014}'),
        "ndash" => Some('\u{2013}'),
        "hellip" => Some('\u{2026}'),
        _ => {
            let code = entity.strip_prefix('#')?;
            let value = if let Some(hex) = code.strip_prefix('x').or_else(|| code.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                code.parse().ok()?
            };
            char::from_u32(value)
        }
    }
}

// ---------------------------------------------------------------------------
// Encrypted Office documents (MS-OFFCRYPTO)
// ---------------------------------------------------------------------------

/// The most password-hash iterations accepted, the MS-OFFCRYPTO limit.
pub const MAX_SPIN_COUNT: u32 = 10_000_000;
/// The largest decrypted Office package returned, in bytes.
pub const MAX_OFFICE_PACKAGE_BYTES: u64 = 1 << 30;
/// The largest `EncryptionInfo` stream parsed, in bytes.
pub const MAX_ENCRYPTION_INFO_BYTES: usize = 4 * 1024 * 1024;
/// The largest Agile XML descriptor parsed, in bytes.
pub const MAX_AGILE_XML_BYTES: usize = 1024 * 1024;

const ENCRYPTION_INFO_STREAM: &str = "EncryptionInfo";
const ENCRYPTED_PACKAGE_STREAM: &str = "EncryptedPackage";
const AES_BLOCK_BYTES: usize = 16;
const STANDARD_SPIN_COUNT: u32 = 50_000;
const STANDARD_VERIFIER_HASH_BYTES: u32 = 20;
const AGILE_SEGMENT_BYTES: usize = 4096;
const MAX_AGILE_XML_ELEMENTS: usize = 256;
const CALG_AES_128: u32 = 0x660E;
const CALG_AES_192: u32 = 0x660F;
const CALG_AES_256: u32 = 0x6610;
const FLAG_AES: u32 = 0x20;
const ALG_ID_HASH_SHA1: u32 = 0x8004;

// Block keys from MS-OFFCRYPTO 2.3.4.13 and 2.3.4.14.
const BLOCK_KEY_VERIFIER_INPUT: [u8; 8] = [0xFE, 0xA7, 0xD2, 0x76, 0x3B, 0x4B, 0x9E, 0x79];
const BLOCK_KEY_VERIFIER_HASH: [u8; 8] = [0xD7, 0xAA, 0x0F, 0x6D, 0x30, 0x61, 0x34, 0x4E];
const BLOCK_KEY_INTERMEDIATE: [u8; 8] = [0x14, 0x6E, 0x0B, 0xE7, 0xAB, 0xAC, 0xD0, 0xD6];
const BLOCK_KEY_HMAC_KEY: [u8; 8] = [0x5F, 0xB2, 0xAD, 0x01, 0x0C, 0xB9, 0xE1, 0xF6];
const BLOCK_KEY_HMAC_VALUE: [u8; 8] = [0xA0, 0x67, 0x7F, 0x02, 0xB2, 0x2C, 0x84, 0x33];

/// The encryption scheme of a password-protected Office document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfficeEncryptionKind {
    /// ECMA-376 Standard Encryption: AES-ECB, SHA-1 key derivation.
    Standard,
    /// ECMA-376 Agile Encryption: AES-CBC with per-segment IVs, HMAC
    /// integrity.
    Agile,
}

impl OfficeEncryptionKind {
    /// Short display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Agile => "Agile",
        }
    }
}

/// The hash algorithms Office encryption uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfficeHash {
    /// SHA-1, the Standard Encryption hash.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512, the Agile hash Word writes.
    Sha512,
}

impl OfficeHash {
    /// Name as written in the Agile XML descriptor.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    fn algorithm(self) -> HashAlgorithm {
        match self {
            Self::Sha1 => HashAlgorithm::Sha1,
            Self::Sha256 => HashAlgorithm::Sha256,
            Self::Sha384 => HashAlgorithm::Sha384,
            Self::Sha512 => HashAlgorithm::Sha512,
        }
    }

    /// Parse a hash name, ignoring case, hyphens and underscores.
    fn parse(name: &str) -> Result<Self, OfficeCryptoError> {
        let normalized: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match normalized.as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA384" => Ok(Self::Sha384),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(OfficeCryptoError::UnsupportedAlgorithm("hash algorithm")),
        }
    }
}

/// What the `EncryptionInfo` stream says about an encrypted Office document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfficeEncryptionInfo {
    /// Standard or Agile Encryption.
    pub kind: OfficeEncryptionKind,
    pub version_major: u16,
    pub version_minor: u16,
    /// The AES key size in bits.
    pub key_bits: u32,
    /// The hash used for key derivation and password verification.
    pub hash: OfficeHash,
    /// The password-hash iteration count (50000 for Standard Encryption).
    pub spin_count: u32,
}

/// Errors from decrypting password-protected Office documents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfficeCryptoError {
    /// The compound file itself could not be parsed.
    Ole(OleError),
    /// The compound file has no `EncryptionInfo` or `EncryptedPackage`
    /// stream.
    MissingStream(&'static str),
    /// A field runs past the end of its stream.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
    /// The `EncryptionInfo` version is not supported.
    UnsupportedVersion { major: u16, minor: u16 },
    /// The cipher, hash or encryption scheme is not supported.
    UnsupportedAlgorithm(&'static str),
    /// A field has a value the format does not allow.
    InvalidField(&'static str),
    /// The password-hash spin count is above [`MAX_SPIN_COUNT`].
    SpinCountTooLarge(u32),
    /// The declared plaintext package is above [`MAX_OFFICE_PACKAGE_BYTES`].
    PackageTooLarge(u64),
    /// The `EncryptedPackage` stream is shorter than the declared plaintext
    /// size.
    PackageTruncated { size: u64, available: u64 },
    /// The password verifier did not match.
    WrongPassword,
    /// The Agile HMAC over the encrypted package did not match.
    IntegrityCheckFailed,
    /// The Agile XML descriptor is malformed.
    MalformedXml(&'static str),
}

impl fmt::Display for OfficeCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ole(error) => write!(f, "compound file: {error}"),
            Self::MissingStream(name) => {
                write!(f, "the compound file has no {name} stream")
            }
            Self::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "{context} is truncated: need {needed} bytes, {available} available"
            ),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported EncryptionInfo version {major}.{minor}")
            }
            Self::UnsupportedAlgorithm(what) => write!(f, "unsupported {what}"),
            Self::InvalidField(field) => write!(f, "invalid {field}"),
            Self::SpinCountTooLarge(count) => {
                write!(
                    f,
                    "spin count {count} is above the {MAX_SPIN_COUNT} maximum"
                )
            }
            Self::PackageTooLarge(size) => write!(
                f,
                "encrypted package of {size} bytes is above the {MAX_OFFICE_PACKAGE_BYTES} maximum"
            ),
            Self::PackageTruncated { size, available } => write!(
                f,
                "encrypted package declares {size} bytes but only {available} decrypt"
            ),
            Self::WrongPassword => write!(f, "the password does not match the document"),
            Self::IntegrityCheckFailed => {
                write!(f, "the encrypted package fails its integrity check")
            }
            Self::MalformedXml(what) => write!(f, "malformed EncryptionInfo XML: {what}"),
        }
    }
}

impl std::error::Error for OfficeCryptoError {}

impl From<OleError> for OfficeCryptoError {
    fn from(error: OleError) -> Self {
        Self::Ole(error)
    }
}

/// A bounds-checked little-endian reader over a stream.
struct FieldReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> FieldReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn take(&mut self, count: usize, context: &'static str) -> Result<&'a [u8], OfficeCryptoError> {
        let available = self.remaining();
        let end = self
            .offset
            .checked_add(count)
            .ok_or(OfficeCryptoError::Truncated {
                context,
                needed: count,
                available,
            })?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(OfficeCryptoError::Truncated {
                context,
                needed: count,
                available,
            })?;
        self.offset = end;
        Ok(slice)
    }

    fn u16(&mut self, context: &'static str) -> Result<u16, OfficeCryptoError> {
        let bytes = self.take(2, context)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self, context: &'static str) -> Result<u32, OfficeCryptoError> {
        let bytes = self.take(4, context)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self, context: &'static str) -> Result<u64, OfficeCryptoError> {
        let bytes = self.take(8, context)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// The Standard Encryption parameters needed to decrypt.
#[derive(Clone, Debug)]
struct StandardEncryption {
    key_bytes: usize,
    salt: Vec<u8>,
    encrypted_verifier: [u8; AES_BLOCK_BYTES],
    verifier_hash_size: usize,
    encrypted_verifier_hash: Vec<u8>,
}

/// One Agile cipher's parameters.
#[derive(Clone, Debug)]
struct AgileCipher {
    salt: Vec<u8>,
    key_bytes: usize,
    hash: OfficeHash,
}

/// The Agile Encryption parameters needed to decrypt.
#[derive(Clone, Debug)]
struct AgileEncryption {
    key_data: AgileCipher,
    password: AgileCipher,
    spin_count: u32,
    encrypted_verifier_hash_input: Vec<u8>,
    encrypted_verifier_hash_value: Vec<u8>,
    encrypted_key_value: Vec<u8>,
    integrity: Option<(Vec<u8>, Vec<u8>)>,
}

/// What decryption needs, after the `EncryptionInfo` stream was parsed.
enum SchemeParameters {
    Standard(StandardEncryption),
    Agile(AgileEncryption),
}

/// A parsed `EncryptionInfo` stream: its summary and its parameters.
struct OfficeScheme {
    info: OfficeEncryptionInfo,
    parameters: SchemeParameters,
}

impl CompoundFile {
    /// The encryption parameters of a password-protected Office document,
    /// or `None` when the file has no `EncryptionInfo` stream.
    pub fn office_encryption_info(
        &self,
    ) -> Result<Option<OfficeEncryptionInfo>, OfficeCryptoError> {
        let Some(info) = self.stream(ENCRYPTION_INFO_STREAM) else {
            return Ok(None);
        };
        Ok(Some(parse_office_scheme(info)?.info))
    }

    /// Decrypt the `EncryptedPackage` stream of a password-protected Office
    /// document, returning the OOXML package bytes.
    ///
    /// The password verifier is checked first, so a wrong password is
    /// reported as [`OfficeCryptoError::WrongPassword`] instead of returning
    /// garbage. The result can be read with [`OfficeMetadata::parse`].
    pub fn decrypt_office(&self, password: &str) -> Result<Vec<u8>, OfficeCryptoError> {
        let info = self
            .stream(ENCRYPTION_INFO_STREAM)
            .ok_or(OfficeCryptoError::MissingStream(ENCRYPTION_INFO_STREAM))?;
        let package = self
            .stream(ENCRYPTED_PACKAGE_STREAM)
            .ok_or(OfficeCryptoError::MissingStream(ENCRYPTED_PACKAGE_STREAM))?;
        let scheme = parse_office_scheme(info)?;
        decrypt_office_package(&scheme.parameters, package, password)
    }
}

/// Decrypt a password-protected Office document held in a compound file,
/// returning the OOXML package bytes.
pub fn decrypt_office_document(bytes: &[u8], password: &str) -> Result<Vec<u8>, OfficeCryptoError> {
    CompoundFile::parse(bytes)?.decrypt_office(password)
}

/// Parse the `EncryptionInfo` stream of a Standard or Agile encrypted
/// document.
fn parse_office_scheme(info: &[u8]) -> Result<OfficeScheme, OfficeCryptoError> {
    if info.len() > MAX_ENCRYPTION_INFO_BYTES {
        return Err(OfficeCryptoError::InvalidField(
            "EncryptionInfo stream size",
        ));
    }
    let mut reader = FieldReader::new(info);
    let major = reader.u16("EncryptionInfo version")?;
    let minor = reader.u16("EncryptionInfo version")?;
    match (major, minor) {
        (4, 4) => {
            let agile = parse_agile(&mut reader)?;
            Ok(OfficeScheme {
                info: OfficeEncryptionInfo {
                    kind: OfficeEncryptionKind::Agile,
                    version_major: major,
                    version_minor: minor,
                    key_bits: agile.password.key_bytes as u32 * 8,
                    hash: agile.password.hash,
                    spin_count: agile.spin_count,
                },
                parameters: SchemeParameters::Agile(agile),
            })
        }
        (2..=4, 2) => {
            let standard = parse_standard(&mut reader)?;
            Ok(OfficeScheme {
                info: OfficeEncryptionInfo {
                    kind: OfficeEncryptionKind::Standard,
                    version_major: major,
                    version_minor: minor,
                    key_bits: standard.key_bytes as u32 * 8,
                    hash: OfficeHash::Sha1,
                    spin_count: STANDARD_SPIN_COUNT,
                },
                parameters: SchemeParameters::Standard(standard),
            })
        }
        _ => Err(OfficeCryptoError::UnsupportedVersion { major, minor }),
    }
}

/// Parse the Standard Encryption header and verifier that follow the
/// version fields.
fn parse_standard(reader: &mut FieldReader<'_>) -> Result<StandardEncryption, OfficeCryptoError> {
    let flags = reader.u32("EncryptionHeader flags")?;
    let header_size = reader.u32("EncryptionHeader size")? as usize;
    let header = reader.take(header_size, "EncryptionHeader")?;
    let mut header_reader = FieldReader::new(header);
    let header_flags = header_reader.u32("EncryptionHeader.Flags")?;
    let _size_extra = header_reader.u32("EncryptionHeader.SizeExtra")?;
    let algorithm_id = header_reader.u32("EncryptionHeader.AlgID")?;
    let hash_id = header_reader.u32("EncryptionHeader.AlgIDHash")?;
    let key_size = header_reader.u32("EncryptionHeader.KeySize")?;
    let _provider_type = header_reader.u32("EncryptionHeader.ProviderType")?;
    let _reserved1 = header_reader.u32("EncryptionHeader.Reserved1")?;
    let _reserved2 = header_reader.u32("EncryptionHeader.Reserved2")?;

    let aes_algorithm = matches!(algorithm_id, CALG_AES_128 | CALG_AES_192 | CALG_AES_256);
    if (flags | header_flags) & FLAG_AES == 0 && !aes_algorithm {
        return Err(OfficeCryptoError::UnsupportedAlgorithm(
            "RC4 CryptoAPI encryption",
        ));
    }
    if hash_id != 0 && hash_id != ALG_ID_HASH_SHA1 {
        return Err(OfficeCryptoError::UnsupportedAlgorithm(
            "EncryptionHeader hash algorithm",
        ));
    }
    let key_bytes = match key_size {
        128 => 16,
        192 => 24,
        256 => 32,
        0 => match algorithm_id {
            CALG_AES_192 => 24,
            CALG_AES_256 => 32,
            _ => 16,
        },
        _ => return Err(OfficeCryptoError::InvalidField("EncryptionHeader.KeySize")),
    };

    let salt_size = reader.u32("EncryptionVerifier.SaltSize")?;
    if salt_size != 16 {
        return Err(OfficeCryptoError::InvalidField(
            "EncryptionVerifier.SaltSize",
        ));
    }
    let salt = reader
        .take(salt_size as usize, "EncryptionVerifier.Salt")?
        .to_vec();
    let verifier = reader.take(AES_BLOCK_BYTES, "EncryptionVerifier.EncryptedVerifier")?;
    let mut encrypted_verifier = [0u8; AES_BLOCK_BYTES];
    encrypted_verifier.copy_from_slice(verifier);
    let verifier_hash_size = reader.u32("EncryptionVerifier.VerifierHashSize")?;
    if verifier_hash_size != STANDARD_VERIFIER_HASH_BYTES {
        return Err(OfficeCryptoError::InvalidField(
            "EncryptionVerifier.VerifierHashSize",
        ));
    }
    let encrypted_verifier_hash = reader
        .take(32, "EncryptionVerifier.EncryptedVerifierHash")?
        .to_vec();
    Ok(StandardEncryption {
        key_bytes,
        salt,
        encrypted_verifier,
        verifier_hash_size: verifier_hash_size as usize,
        encrypted_verifier_hash,
    })
}

/// Parse the Agile XML descriptor that follows the version and reserved
/// fields.
fn parse_agile(reader: &mut FieldReader<'_>) -> Result<AgileEncryption, OfficeCryptoError> {
    let _reserved = reader.u32("Agile reserved")?;
    let xml_size = reader.remaining();
    if xml_size > MAX_AGILE_XML_BYTES {
        return Err(OfficeCryptoError::InvalidField("Agile XML size"));
    }
    let xml = reader.take(xml_size, "Agile XML descriptor")?;
    let elements = scan_xml_elements(xml);

    let key_data = find_element(&elements, "keyData")
        .ok_or(OfficeCryptoError::MalformedXml("no keyData element"))?;
    let password_key = elements
        .iter()
        .find(|(name, attributes)| {
            local_name(name) == "encryptedKey"
                && attribute(attributes, "encryptedVerifierHashInput").is_some()
        })
        .map(|(_, attributes)| attributes.as_slice())
        .ok_or(OfficeCryptoError::MalformedXml(
            "no password encryptedKey element",
        ))?;

    let key_data_cipher = parse_agile_cipher(key_data)?;
    let password_cipher = parse_agile_cipher(password_key)?;
    let spin_count = attribute_u32(password_key, "spinCount")?;
    if spin_count > MAX_SPIN_COUNT {
        return Err(OfficeCryptoError::SpinCountTooLarge(spin_count));
    }
    let encrypted_verifier_hash_input =
        attribute_base64(password_key, "encryptedVerifierHashInput")?;
    let encrypted_verifier_hash_value =
        attribute_base64(password_key, "encryptedVerifierHashValue")?;
    let encrypted_key_value = attribute_base64(password_key, "encryptedKeyValue")?;
    for (name, value) in [
        ("encryptedVerifierHashInput", &encrypted_verifier_hash_input),
        ("encryptedVerifierHashValue", &encrypted_verifier_hash_value),
        ("encryptedKeyValue", &encrypted_key_value),
    ] {
        if value.is_empty() || value.len() % AES_BLOCK_BYTES != 0 {
            return Err(OfficeCryptoError::InvalidField(name));
        }
    }

    let integrity = match find_element(&elements, "dataIntegrity") {
        Some(attributes) => Some((
            attribute_base64(attributes, "encryptedHmacKey")?,
            attribute_base64(attributes, "encryptedHmacValue")?,
        )),
        None => None,
    };

    let parameters = AgileEncryption {
        key_data: key_data_cipher,
        password: password_cipher,
        spin_count,
        encrypted_verifier_hash_input,
        encrypted_verifier_hash_value,
        encrypted_key_value,
        integrity,
    };
    Ok(parameters)
}

/// Parse the attributes shared by `keyData` and the password
/// `encryptedKey` element.
fn parse_agile_cipher(attributes: &[(String, String)]) -> Result<AgileCipher, OfficeCryptoError> {
    let cipher = required_attribute(attributes, "cipherAlgorithm")?;
    if !cipher.eq_ignore_ascii_case("AES") {
        return Err(OfficeCryptoError::UnsupportedAlgorithm("cipher algorithm"));
    }
    let chaining = required_attribute(attributes, "cipherChaining")?;
    if !chaining.eq_ignore_ascii_case("ChainingModeCBC") {
        return Err(OfficeCryptoError::UnsupportedAlgorithm("cipher chaining"));
    }
    let hash = OfficeHash::parse(required_attribute(attributes, "hashAlgorithm")?)?;
    let block_size = attribute_u32(attributes, "blockSize")? as usize;
    if block_size != AES_BLOCK_BYTES {
        return Err(OfficeCryptoError::InvalidField("blockSize"));
    }
    let key_bytes = match attribute_u32(attributes, "keyBits")? {
        128 => 16,
        192 => 24,
        256 => 32,
        _ => return Err(OfficeCryptoError::InvalidField("keyBits")),
    };
    let salt_size = attribute_u32(attributes, "saltSize")? as usize;
    let salt = attribute_base64(attributes, "saltValue")?;
    if salt.is_empty() || salt.len() != salt_size {
        return Err(OfficeCryptoError::InvalidField("saltValue"));
    }
    Ok(AgileCipher {
        salt,
        key_bytes,
        hash,
    })
}

/// Scan an Agile XML descriptor into `(element name, attributes)` pairs,
/// bounded by [`MAX_AGILE_XML_ELEMENTS`].
fn scan_xml_elements(xml: &[u8]) -> Vec<(String, Vec<(String, String)>)> {
    let mut elements = Vec::new();
    let mut position = 0;
    while position < xml.len() && elements.len() < MAX_AGILE_XML_ELEMENTS {
        let Some(open) = find_byte(xml, position, b'<') else {
            break;
        };
        if xml[open..].starts_with(b"<!--") {
            position = find_subslice(xml, open + 4, b"-->").map_or(xml.len(), |end| end + 3);
            continue;
        }
        if xml[open..].starts_with(b"<?")
            || xml[open..].starts_with(b"<!")
            || xml[open..].starts_with(b"</")
        {
            position = find_byte(xml, open, b'>').map_or(xml.len(), |end| end + 1);
            continue;
        }
        let (tag, after) = parse_xml_tag(xml, open + 1);
        position = after.max(open + 1);
        if !tag.name.is_empty() {
            elements.push((tag.name, tag.attributes));
        }
    }
    elements
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn find_element<'a>(
    elements: &'a [(String, Vec<(String, String)>)],
    name: &str,
) -> Option<&'a [(String, String)]> {
    elements
        .iter()
        .find(|(element, _)| local_name(element) == name)
        .map(|(_, attributes)| attributes.as_slice())
}

fn attribute<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn required_attribute<'a>(
    attributes: &'a [(String, String)],
    name: &'static str,
) -> Result<&'a str, OfficeCryptoError> {
    attribute(attributes, name).ok_or(OfficeCryptoError::InvalidField(name))
}

fn attribute_u32(
    attributes: &[(String, String)],
    name: &'static str,
) -> Result<u32, OfficeCryptoError> {
    required_attribute(attributes, name)?
        .parse()
        .map_err(|_| OfficeCryptoError::InvalidField(name))
}

fn attribute_base64(
    attributes: &[(String, String)],
    name: &'static str,
) -> Result<Vec<u8>, OfficeCryptoError> {
    let text = required_attribute(attributes, name)?;
    base64_decode(text).map_err(|_| OfficeCryptoError::InvalidField(name))
}

/// The password as UTF-16LE, the form Office hashes.
fn password_bytes(password: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// The ECMA-376 Standard Encryption key: 50000 SHA-1 iterations over
/// `iterator + hash`, a final hash with block number 0, then the
/// `0x36`/`0x5C` key derivation (MS-OFFCRYPTO 2.3.4.7).
fn standard_key(password: &str, salt: &[u8], key_bytes: usize) -> Vec<u8> {
    let password = password_bytes(password);
    let mut input = Vec::with_capacity(salt.len() + password.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(&password);
    let mut hash = HashAlgorithm::Sha1.digest(&input);

    let mut buffer = [0u8; 24];
    for index in 0..STANDARD_SPIN_COUNT {
        buffer[..4].copy_from_slice(&index.to_le_bytes());
        buffer[4..].copy_from_slice(&hash);
        hash = HashAlgorithm::Sha1.digest(&buffer);
    }
    let mut final_input = hash;
    final_input.extend_from_slice(&0u32.to_le_bytes());
    let final_hash = HashAlgorithm::Sha1.digest(&final_input);

    let mut inner = [0x36u8; 64];
    let mut outer = [0x5Cu8; 64];
    for (byte, hash_byte) in inner.iter_mut().zip(&final_hash) {
        *byte ^= hash_byte;
    }
    for (byte, hash_byte) in outer.iter_mut().zip(&final_hash) {
        *byte ^= hash_byte;
    }
    let mut key = HashAlgorithm::Sha1.digest(&inner);
    key.extend_from_slice(&HashAlgorithm::Sha1.digest(&outer));
    key.truncate(key_bytes);
    key
}

/// The iterated password hash of Agile Encryption (MS-OFFCRYPTO 2.3.4.11).
fn agile_iterated_hash(password: &str, salt: &[u8], hash: OfficeHash, spin_count: u32) -> Vec<u8> {
    let algorithm = hash.algorithm();
    let password = password_bytes(password);
    let mut input = Vec::with_capacity(salt.len() + password.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(&password);
    let mut value = algorithm.digest(&input);

    let mut buffer = vec![0u8; 4 + value.len()];
    for index in 0..spin_count {
        buffer[..4].copy_from_slice(&index.to_le_bytes());
        buffer[4..].copy_from_slice(&value);
        value = algorithm.digest(&buffer);
    }
    value
}

/// Finish an Agile key derivation with a block key, padding a short hash with
/// `0x36` and truncating a long one (MS-OFFCRYPTO 2.3.4.11).
fn agile_derived_key(
    iterated: &[u8],
    block_key: &[u8],
    hash: OfficeHash,
    key_bytes: usize,
) -> Vec<u8> {
    let mut input = Vec::with_capacity(iterated.len() + block_key.len());
    input.extend_from_slice(iterated);
    input.extend_from_slice(block_key);
    let mut key = hash.algorithm().digest(&input);
    key.resize(key_bytes, 0x36);
    key
}

/// An Agile initialization vector: the salt, or the hash of the salt and a
/// block key, padded with `0x36` or truncated to the AES block size
/// (MS-OFFCRYPTO 2.3.4.12).
fn agile_iv(salt: &[u8], block_key: Option<&[u8]>, hash: OfficeHash) -> [u8; AES_BLOCK_BYTES] {
    let mut iv = match block_key {
        Some(block_key) => {
            let mut input = Vec::with_capacity(salt.len() + block_key.len());
            input.extend_from_slice(salt);
            input.extend_from_slice(block_key);
            hash.algorithm().digest(&input)
        }
        None => salt.to_vec(),
    };
    iv.resize(AES_BLOCK_BYTES, 0x36);
    let mut out = [0u8; AES_BLOCK_BYTES];
    out.copy_from_slice(&iv[..AES_BLOCK_BYTES]);
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

fn aes_ecb_decrypt(key: &[u8], data: &mut [u8]) -> Result<(), OfficeCryptoError> {
    let cipher = Aes::new(key).map_err(|_| OfficeCryptoError::InvalidField("AES key length"))?;
    for block in data.chunks_exact_mut(AES_BLOCK_BYTES) {
        let block: &mut [u8; AES_BLOCK_BYTES] = block.try_into().expect("16-byte chunk");
        cipher.decrypt_block(block);
    }
    Ok(())
}

fn aes_cbc_decrypt(
    key: &[u8],
    iv: &[u8; AES_BLOCK_BYTES],
    data: &[u8],
) -> Result<Vec<u8>, OfficeCryptoError> {
    if data.is_empty() || !data.len().is_multiple_of(AES_BLOCK_BYTES) {
        return Err(OfficeCryptoError::InvalidField("AES-CBC data length"));
    }
    let cipher = Aes::new(key).map_err(|_| OfficeCryptoError::InvalidField("AES key length"))?;
    let mut output = data.to_vec();
    cipher
        .decrypt_cbc(iv, &mut output)
        .map_err(|_| OfficeCryptoError::InvalidField("AES-CBC data length"))?;
    Ok(output)
}

fn decrypt_office_package(
    parameters: &SchemeParameters,
    package: &[u8],
    password: &str,
) -> Result<Vec<u8>, OfficeCryptoError> {
    match parameters {
        SchemeParameters::Standard(standard) => decrypt_standard(standard, package, password),
        SchemeParameters::Agile(agile) => decrypt_agile(agile, package, password),
    }
}

fn decrypt_standard(
    parameters: &StandardEncryption,
    package: &[u8],
    password: &str,
) -> Result<Vec<u8>, OfficeCryptoError> {
    let key = standard_key(password, &parameters.salt, parameters.key_bytes);
    let cipher = Aes::new(&key).map_err(|_| OfficeCryptoError::InvalidField("AES key length"))?;

    let mut verifier = parameters.encrypted_verifier;
    cipher.decrypt_block(&mut verifier);
    let expected = HashAlgorithm::Sha1.digest(&verifier);
    let mut verifier_hash = parameters.encrypted_verifier_hash.clone();
    for block in verifier_hash.chunks_exact_mut(AES_BLOCK_BYTES) {
        let block: &mut [u8; AES_BLOCK_BYTES] = block.try_into().expect("16-byte chunk");
        cipher.decrypt_block(block);
    }
    let size = parameters.verifier_hash_size.min(verifier_hash.len());
    if !constant_time_eq(&expected, &verifier_hash[..size]) {
        return Err(OfficeCryptoError::WrongPassword);
    }

    decrypt_standard_package(&key, package)
}

fn decrypt_standard_package(key: &[u8], package: &[u8]) -> Result<Vec<u8>, OfficeCryptoError> {
    let mut reader = FieldReader::new(package);
    let size = reader.u64("EncryptedPackage size")?;
    if size > MAX_OFFICE_PACKAGE_BYTES {
        return Err(OfficeCryptoError::PackageTooLarge(size));
    }
    let ciphertext = &package[8..];
    let usable = ciphertext.len() / AES_BLOCK_BYTES * AES_BLOCK_BYTES;
    if size > usable as u64 {
        return Err(OfficeCryptoError::PackageTruncated {
            size,
            available: usable as u64,
        });
    }
    let size = usize::try_from(size).map_err(|_| OfficeCryptoError::PackageTooLarge(size))?;
    let needed = size.div_ceil(AES_BLOCK_BYTES) * AES_BLOCK_BYTES;
    let mut plaintext = ciphertext[..needed].to_vec();
    aes_ecb_decrypt(key, &mut plaintext)?;
    plaintext.truncate(size);
    Ok(plaintext)
}

fn decrypt_agile(
    parameters: &AgileEncryption,
    package: &[u8],
    password: &str,
) -> Result<Vec<u8>, OfficeCryptoError> {
    let password_cipher = &parameters.password;
    let iterated = agile_iterated_hash(
        password,
        &password_cipher.salt,
        password_cipher.hash,
        parameters.spin_count,
    );
    let iv = agile_iv(&password_cipher.salt, None, password_cipher.hash);

    let verifier_input_key = agile_derived_key(
        &iterated,
        &BLOCK_KEY_VERIFIER_INPUT,
        password_cipher.hash,
        password_cipher.key_bytes,
    );
    let verifier_hash_key = agile_derived_key(
        &iterated,
        &BLOCK_KEY_VERIFIER_HASH,
        password_cipher.hash,
        password_cipher.key_bytes,
    );
    let intermediate_key = agile_derived_key(
        &iterated,
        &BLOCK_KEY_INTERMEDIATE,
        password_cipher.hash,
        password_cipher.key_bytes,
    );

    let verifier_input = aes_cbc_decrypt(
        &verifier_input_key,
        &iv,
        &parameters.encrypted_verifier_hash_input,
    )?;
    let verifier_hash = aes_cbc_decrypt(
        &verifier_hash_key,
        &iv,
        &parameters.encrypted_verifier_hash_value,
    )?;
    let hash_len = password_cipher.hash.algorithm().output_size();
    if verifier_input.len() < password_cipher.salt.len() || verifier_hash.len() < hash_len {
        return Err(OfficeCryptoError::InvalidField("password verifier"));
    }
    let expected = password_cipher
        .hash
        .algorithm()
        .digest(&verifier_input[..password_cipher.salt.len()]);
    if !constant_time_eq(&expected, &verifier_hash[..hash_len]) {
        return Err(OfficeCryptoError::WrongPassword);
    }

    let intermediate = aes_cbc_decrypt(&intermediate_key, &iv, &parameters.encrypted_key_value)?;
    let key_data = &parameters.key_data;
    if intermediate.len() < key_data.key_bytes {
        return Err(OfficeCryptoError::InvalidField("encryptedKeyValue"));
    }
    let data_key = &intermediate[..key_data.key_bytes];

    if let Some((encrypted_hmac_key, encrypted_hmac_value)) = &parameters.integrity {
        verify_agile_integrity(
            key_data,
            data_key,
            package,
            encrypted_hmac_key,
            encrypted_hmac_value,
        )?;
    }

    decrypt_agile_package(key_data, data_key, package)
}

/// Verify the Agile HMAC over the whole `EncryptedPackage` stream, including
/// its size field (MS-OFFCRYPTO 2.3.4.14).
fn verify_agile_integrity(
    key_data: &AgileCipher,
    data_key: &[u8],
    package: &[u8],
    encrypted_hmac_key: &[u8],
    encrypted_hmac_value: &[u8],
) -> Result<(), OfficeCryptoError> {
    let hash = key_data.hash;
    let hmac_key_iv = agile_iv(&key_data.salt, Some(&BLOCK_KEY_HMAC_KEY), hash);
    let hmac_value_iv = agile_iv(&key_data.salt, Some(&BLOCK_KEY_HMAC_VALUE), hash);
    let hmac_key = aes_cbc_decrypt(data_key, &hmac_key_iv, encrypted_hmac_key)?;
    let hmac_value = aes_cbc_decrypt(data_key, &hmac_value_iv, encrypted_hmac_value)?;
    let hash_len = hash.algorithm().output_size();
    if hmac_key.len() < hash_len || hmac_value.len() < hash_len {
        return Err(OfficeCryptoError::InvalidField("dataIntegrity"));
    }
    let actual = hmac(hash.algorithm(), &hmac_key[..hash_len], package);
    if !constant_time_eq(&actual, &hmac_value[..hash_len]) {
        return Err(OfficeCryptoError::IntegrityCheckFailed);
    }
    Ok(())
}

/// Decrypt the `EncryptedPackage` payload in 4096-byte AES-CBC segments,
/// each with its own IV derived from the key salt and segment number
/// (MS-OFFCRYPTO 2.3.4.15).
fn decrypt_agile_package(
    key_data: &AgileCipher,
    data_key: &[u8],
    package: &[u8],
) -> Result<Vec<u8>, OfficeCryptoError> {
    let mut reader = FieldReader::new(package);
    let size = reader.u64("EncryptedPackage size")?;
    if size > MAX_OFFICE_PACKAGE_BYTES {
        return Err(OfficeCryptoError::PackageTooLarge(size));
    }
    if size == 0 {
        return Ok(Vec::new());
    }
    let ciphertext = &package[8..];
    let capacity = ciphertext.len() / AES_BLOCK_BYTES * AES_BLOCK_BYTES;
    if size > capacity as u64 {
        return Err(OfficeCryptoError::PackageTruncated {
            size,
            available: capacity as u64,
        });
    }
    let size = usize::try_from(size).map_err(|_| OfficeCryptoError::PackageTooLarge(size))?;
    let cipher =
        Aes::new(data_key).map_err(|_| OfficeCryptoError::InvalidField("AES key length"))?;
    let mut output = Vec::with_capacity(size);
    let mut remaining = size;
    for (index, segment) in ciphertext.chunks(AGILE_SEGMENT_BYTES).enumerate() {
        if remaining == 0 {
            break;
        }
        let usable = segment.len() / AES_BLOCK_BYTES * AES_BLOCK_BYTES;
        if usable == 0 {
            break;
        }
        let index =
            u32::try_from(index).map_err(|_| OfficeCryptoError::InvalidField("segment index"))?;
        let iv = agile_iv(&key_data.salt, Some(&index.to_le_bytes()), key_data.hash);
        let mut block = segment[..usable].to_vec();
        cipher
            .decrypt_cbc(&iv, &mut block)
            .map_err(|_| OfficeCryptoError::InvalidField("AES-CBC segment length"))?;
        let take = remaining.min(block.len());
        output.extend_from_slice(&block[..take]);
        remaining -= take;
    }
    if remaining != 0 {
        return Err(OfficeCryptoError::PackageTruncated {
            size: size as u64,
            available: (size - remaining) as u64,
        });
    }
    Ok(output)
}
