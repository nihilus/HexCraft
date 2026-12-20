//! Windows Registry hive (regf) parsing.
//!
//! A hive file is a 4 KiB base block followed by hive bins. Each bin holds
//! cells with a signed size field: negative for allocated, positive for free.
//! Key nodes (`nk`) point at subkey lists (`lf`, `lh`, `li` or `ri`
//! indirection) and value lists; values (`vk`) keep their data inline (up to
//! four bytes), in a data cell, or in big-data segments (`db`).
//!
//! Every offset and size is checked against the input before it is used, so a
//! malformed hive yields an error instead of a panic.
//!
//! Unallocated cells keep remnants of deleted records, which
//! [`RegistryHive::recover_deleted`] scans for `nk` and `vk` structures. A
//! hive that was not cleanly flushed can be brought back with its transaction
//! logs ([`RegistryHive::parse_with_logs`]) in the new `HvLE` format written
//! to `.LOG1`/`.LOG2`, whose entries are validated with their Marvin32 hashes.
//!
//! Execution artifacts stored in hives are decoded on top of the parsed tree:
//! Amcache file records ([`parse_amcache`], both the legacy `Root\File` layout
//! and the Windows 10+ `Root\InventoryApplicationFile` one), the Shimcache
//! (`AppCompatCache`, [`parse_shimcache`]) in its Windows 7, 8, 8.1 and 10/11
//! layouts, and the standalone `RecentFileCache.bcf` file
//! ([`parse_recent_file_cache`]). They all map to [`ExecutionArtifact`], with a
//! text rendering from [`summarize_execution_artifacts`]. Every count, length
//! and offset of the binary caches is bounds-checked and capped, like the hive
//! cells themselves.
//!
//! Shellbag history is decoded from the `BagMRU`/`Bags` keys of `NTUSER.DAT`
//! and `UsrClass.dat` by [`shellbags`]: every value is a shell item (PIDL),
//! decoded by [`parse_shell_item`] and resolved to a full path by walking the
//! BagMRU parents into [`ShellbagEntry`] records, with a text rendering from
//! [`summarize_shellbags`].

use std::collections::HashSet;
use std::fmt;

use md5::{Digest, Md5};
use sha2::Sha256;

use crate::encoding::TextEncoding;
use crate::filevault::TripleDes;
use crate::luks::Aes;

/// The base block is 4 KiB; the hive bins start right after it.
const BASE_BLOCK_SIZE: usize = 0x1000;
const BASE_BLOCK_CHECKSUM_OFFSET: usize = 0x1FC;
/// The checksum covers the first 508 bytes of the base block.
const BASE_BLOCK_CHECKSUM_LEN: usize = 508;
const HBIN_HEADER_SIZE: usize = 0x20;
/// Maximum payload of one big-data (`db`) segment.
const BIG_DATA_SEGMENT_SIZE: usize = 16_344;
const MAX_DEPTH: usize = 256;
const MAX_LIST_DEPTH: usize = 16;
const MAX_KEYS: usize = 1_000_000;
const MAX_VALUES: usize = 4_000_000;

/// A transaction log's base block is one sector; log entries start after it.
const LOG_BASE_BLOCK_SIZE: usize = 0x200;
/// `HvLE` entry header: signature, size, flags, sequence, hive size, page
/// count and two hashes.
const LOG_ENTRY_HEADER_SIZE: usize = 0x28;
/// Log entries are stored at sector boundaries.
const LOG_ENTRY_ALIGNMENT: usize = 0x200;
/// Seed of the Marvin32 hashes of transaction log entries.
const LOG_HASH_SEED: u64 = 0x82EF_4D88_7A4E_55C5;
/// Cap on the hive bins data a log entry may describe, and thus on how far a
/// replay may grow the hive.
const MAX_HIVE_BINS_SIZE: usize = 1 << 30;
/// Caps on deleted-record recovery: number of records and total data bytes.
/// Unallocated space is the largest part of a hive, so both are bounded.
const MAX_RECOVERED_ITEMS: usize = 100_000;
const MAX_RECOVERED_DATA: usize = 64 << 20;

/// Caps on execution artifact parsing: entries per source, characters kept
/// per path, and UTF-16 units read from one binary-cache path field.
const MAX_EXECUTION_ARTIFACTS: usize = 100_000;
const MAX_ARTIFACT_PATH_CHARS: usize = 32_768;
const MAX_ARTIFACT_PATH_UNITS: usize = 65_536;
/// Caps on shellbag parsing: entries in total, characters of a path or item
/// name, indices read from one MRU list, and BagMRU nesting depth.
const MAX_SHELLBAG_ENTRIES: usize = 100_000;
const MAX_SHELLBAG_PATH_CHARS: usize = 32_768;
const MAX_SHELLBAG_MRU_ENTRIES: usize = 4_096;
const MAX_SHELLBAG_DEPTH: usize = 64;
/// Binary cache values examined in one hive; a SYSTEM hive has a handful.
const MAX_SHIMCACHE_VALUES: usize = 4_096;
/// Shimcache insertion flag marking an executed file (Windows 7 to 8.1).
const SHIMCACHE_EXECUTED_FLAG: u32 = 0x0000_0002;
/// Shimcache Windows 10+ entry data tag marking an executed file.
const SHIMCACHE_EXECUTED_TAG: u32 = 0x0000_0100;
/// Windows 7 and Windows 8 header sizes (the header holds cache statistics).
const SHIMCACHE_7_HEADER_SIZE: usize = 0x80;
const SHIMCACHE_8_HEADER_SIZE: usize = 0x80;
/// Signature, unknown field and entry data size before a Windows 8+ entry.
const SHIMCACHE_ENTRY_HEADER_SIZE: usize = 12;
/// `RecentFileCache.bcf`: header with signature, version fields and checksum.
const RECENT_FILE_CACHE_HEADER_SIZE: usize = 20;
/// The signature and first version field of `RecentFileCache.bcf`.
const RECENT_FILE_CACHE_SIGNATURE: &[u8; 8] = b"\xFE\xFF\xEE\xFF\x11\x22\x00\x00";

/// A Windows Registry value type (`REG_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryType {
    None,
    Sz,
    ExpandSz,
    Binary,
    Dword,
    DwordBigEndian,
    Link,
    MultiSz,
    ResourceList,
    FullResourceDescriptor,
    ResourceRequirementsList,
    Qword,
    /// A type code without a standard `REG_*` name.
    Other(u32),
}

impl RegistryType {
    pub fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::None,
            1 => Self::Sz,
            2 => Self::ExpandSz,
            3 => Self::Binary,
            4 => Self::Dword,
            5 => Self::DwordBigEndian,
            6 => Self::Link,
            7 => Self::MultiSz,
            8 => Self::ResourceList,
            9 => Self::FullResourceDescriptor,
            10 => Self::ResourceRequirementsList,
            11 => Self::Qword,
            other => Self::Other(other),
        }
    }

    /// The numeric type code as stored in a value cell.
    pub fn raw(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Sz => 1,
            Self::ExpandSz => 2,
            Self::Binary => 3,
            Self::Dword => 4,
            Self::DwordBigEndian => 5,
            Self::Link => 6,
            Self::MultiSz => 7,
            Self::ResourceList => 8,
            Self::FullResourceDescriptor => 9,
            Self::ResourceRequirementsList => 10,
            Self::Qword => 11,
            Self::Other(raw) => raw,
        }
    }

    /// The `REG_*` name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "REG_NONE",
            Self::Sz => "REG_SZ",
            Self::ExpandSz => "REG_EXPAND_SZ",
            Self::Binary => "REG_BINARY",
            Self::Dword => "REG_DWORD",
            Self::DwordBigEndian => "REG_DWORD_BIG_ENDIAN",
            Self::Link => "REG_LINK",
            Self::MultiSz => "REG_MULTI_SZ",
            Self::ResourceList => "REG_RESOURCE_LIST",
            Self::FullResourceDescriptor => "REG_FULL_RESOURCE_DESCRIPTOR",
            Self::ResourceRequirementsList => "REG_RESOURCE_REQUIREMENTS_LIST",
            Self::Qword => "REG_QWORD",
            Self::Other(_) => "REG_UNKNOWN",
        }
    }
}

/// One registry value: its name, type and raw data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub name: String,
    pub value_type: RegistryType,
    pub data: Vec<u8>,
}

impl Value {
    /// The raw data, whatever the type.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// A `REG_DWORD` (little endian) or `REG_DWORD_BIG_ENDIAN` as a number.
    pub fn as_u32(&self) -> Option<u32> {
        match self.data.get(..4) {
            Some(&[a, b, c, d]) => match self.value_type {
                RegistryType::Dword => Some(u32::from_le_bytes([a, b, c, d])),
                RegistryType::DwordBigEndian => Some(u32::from_be_bytes([a, b, c, d])),
                _ => None,
            },
            _ => None,
        }
    }

    /// A `REG_QWORD` as a number.
    pub fn as_u64(&self) -> Option<u64> {
        if self.value_type != RegistryType::Qword {
            return None;
        }
        match self.data.get(..8) {
            Some(&[a, b, c, d, e, f, g, h]) => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
            _ => None,
        }
    }

    /// A `REG_SZ` or `REG_EXPAND_SZ` as text, up to the first NUL.
    pub fn as_string(&self) -> Option<String> {
        match self.value_type {
            RegistryType::Sz | RegistryType::ExpandSz => Some(utf16z(&self.data)),
            _ => None,
        }
    }

    /// A `REG_MULTI_SZ` as its list of strings, without the terminators.
    pub fn as_multi_string(&self) -> Option<Vec<String>> {
        if self.value_type != RegistryType::MultiSz {
            return None;
        }
        let units: Vec<u16> = self
            .data
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let mut strings = Vec::new();
        let mut start = 0;
        for (index, &unit) in units.iter().enumerate() {
            if unit != 0 {
                continue;
            }
            if index == start {
                // An empty string terminates the list.
                return Some(strings);
            }
            strings.push(String::from_utf16_lossy(&units[start..index]));
            start = index + 1;
        }
        if start < units.len() {
            strings.push(String::from_utf16_lossy(&units[start..]));
        }
        Some(strings)
    }

    /// The raw data of a binary value (`REG_BINARY` or `REG_NONE`).
    pub fn as_binary(&self) -> Option<&[u8]> {
        match self.value_type {
            RegistryType::Binary | RegistryType::None => Some(&self.data),
            _ => None,
        }
    }
}

/// One key of the hive's tree, with its full path from the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub path: String,
    pub name: String,
    /// FILETIME: 100 ns units since 1601-01-01 UTC.
    pub last_written: u64,
    pub values: Vec<Value>,
    pub subkeys: Vec<Key>,
}

impl Key {
    /// The value with this name, case-insensitively; `""` is the default value.
    pub fn value(&self, name: &str) -> Option<&Value> {
        self.values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case(name))
    }
}

/// The parsed base block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HiveHeader {
    pub sequence1: u32,
    pub sequence2: u32,
    /// FILETIME: 100 ns units since 1601-01-01 UTC.
    pub last_written: u64,
    pub major_version: u32,
    pub minor_version: u32,
    pub file_type: u32,
    pub format: u32,
    /// Offset of the root key cell, relative to the hive bins data.
    pub root_cell: u32,
    pub hive_bins_size: u32,
    pub clustering_factor: u32,
    pub file_name: String,
    /// The checksum stored in the base block.
    pub checksum: u32,
    /// The XOR checksum computed over the first 508 bytes.
    pub computed_checksum: u32,
}

/// One `hbin` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HiveBin {
    /// Offset of the bin from the start of the hive bins data.
    pub offset: u32,
    /// Size of the bin in bytes, header included.
    pub size: u32,
    /// Cells with a negative size field.
    pub allocated_cells: u32,
    /// Cells with a positive size field.
    pub free_cells: u32,
}

/// A parsed hive: its base block, bins and key tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryHive {
    pub header: HiveHeader,
    pub hbins: Vec<HiveBin>,
    pub root: Key,
    /// Non-fatal problems: checksum mismatch, dirty sequence numbers.
    pub warnings: Vec<String>,
}

impl RegistryHive {
    /// Parse a complete hive file.
    pub fn parse(bytes: &[u8]) -> Result<RegistryHive, RegistryError> {
        let header = parse_header(bytes)?;
        let bins_start = BASE_BLOCK_SIZE;
        let bins_end = bins_start
            .checked_add(header.hive_bins_size as usize)
            .ok_or(RegistryError::TooShort {
                needed: usize::MAX,
                available: bytes.len(),
            })?;
        if bins_end > bytes.len() {
            return Err(RegistryError::TooShort {
                needed: bins_end,
                available: bytes.len(),
            });
        }
        let hbins = parse_hbins(bytes, bins_start, bins_end)?;

        let mut warnings = Vec::new();
        if header.sequence1 != header.sequence2 {
            warnings.push(format!(
                "hive was not cleanly flushed: sequence numbers {} and {} differ",
                header.sequence1, header.sequence2
            ));
        }
        if header.checksum != header.computed_checksum {
            warnings.push(format!(
                "base block checksum mismatch: stored 0x{:08X}, computed 0x{:08X}",
                header.checksum, header.computed_checksum
            ));
        }

        let mut parser = Parser {
            bytes,
            bins_start,
            bins_end,
            keys_parsed: 0,
            values_parsed: 0,
        };
        let mut ancestors = Vec::new();
        let root = parser.parse_key(header.root_cell, "", &mut ancestors, 0)?;
        Ok(RegistryHive {
            header,
            hbins,
            root,
            warnings,
        })
    }

    /// Parse a hive after replaying its transaction logs.
    ///
    /// `logs` holds the `.LOG1`/`.LOG2` contents in any order. Log entries are
    /// applied only when the hive is dirty (its sequence numbers differ or its
    /// checksum is wrong), are merged across the logs, sorted by sequence
    /// number, and applied while they are contiguous after the hive's last
    /// flushed sequence number. Entries whose Marvin32 hashes do not match
    /// their contents are ignored.
    pub fn parse_with_logs(hive: &[u8], logs: &[&[u8]]) -> Result<RegistryHive, RegistryError> {
        match replay_transaction_logs(hive, logs)? {
            Some((recovered, applied)) => {
                let mut parsed = RegistryHive::parse(&recovered)?;
                parsed.warnings.push(format!(
                    "replayed {applied} transaction log entr{}",
                    if applied == 1 { "y" } else { "ies" }
                ));
                Ok(parsed)
            }
            None => RegistryHive::parse(hive),
        }
    }

    /// Scan the hive's unallocated cells for deleted key and value records.
    ///
    /// Unallocated cells are coalesced, so one cell can hold several remnant
    /// records; every `nk`/`vk` structure found in free space is returned in
    /// offset order. Recovery is best effort: records and the total recovered
    /// data are capped, and value data is read only as far as the referenced
    /// cells still hold it.
    pub fn recover_deleted(bytes: &[u8]) -> Result<Vec<RecoveredItem>, RegistryError> {
        let header = parse_header(bytes)?;
        let bins_start = BASE_BLOCK_SIZE;
        let bins_end = bins_start
            .checked_add(header.hive_bins_size as usize)
            .ok_or(RegistryError::TooShort {
                needed: usize::MAX,
                available: bytes.len(),
            })?;
        if bins_end > bytes.len() {
            return Err(RegistryError::TooShort {
                needed: bins_end,
                available: bytes.len(),
            });
        }
        parse_hbins(bytes, bins_start, bins_end)?;
        Ok(recover_from_unallocated(bytes, bins_start, bins_end))
    }

    /// Whether the base block checksum matches the computed one.
    pub fn checksum_ok(&self) -> bool {
        self.header.checksum == self.header.computed_checksum
    }

    /// Find a key by its backslash-separated path. The root name may be
    /// omitted, and matching is case-insensitive.
    pub fn find_key(&self, path: &str) -> Option<&Key> {
        let mut key = &self.root;
        let mut first = true;
        for part in path.split(['\\', '/']).filter(|p| !p.is_empty()) {
            if first && part.eq_ignore_ascii_case(&self.root.name) {
                first = false;
                continue;
            }
            first = false;
            key = key
                .subkeys
                .iter()
                .find(|subkey| subkey.name.eq_ignore_ascii_case(part))?;
        }
        Some(key)
    }

    /// Find a value by key path and value name (`""` is the default value).
    pub fn find_value(&self, key_path: &str, name: &str) -> Option<&Value> {
        self.find_key(key_path)?.value(name)
    }
}

/// A key or value found in the unallocated space of a hive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveredItem {
    Key(RecoveredKey),
    Value(RecoveredValue),
}

impl RecoveredItem {
    /// Offset of the record, relative to the hive bins data.
    pub fn offset(&self) -> u32 {
        match self {
            Self::Key(key) => key.offset,
            Self::Value(value) => value.offset,
        }
    }

    /// The recovered key, when this is one.
    pub fn key(&self) -> Option<&RecoveredKey> {
        match self {
            Self::Key(key) => Some(key),
            Self::Value(_) => None,
        }
    }

    /// The recovered value, when this is one.
    pub fn value(&self) -> Option<&RecoveredValue> {
        match self {
            Self::Value(value) => Some(value),
            Self::Key(_) => None,
        }
    }
}

/// A deleted key node (`nk`) found in an unallocated cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredKey {
    /// Offset of the `nk` record, relative to the hive bins data.
    pub offset: u32,
    pub name: String,
    /// FILETIME: 100 ns units since 1601-01-01 UTC.
    pub last_written: u64,
    /// Parent key offset, as stored in the record.
    pub parent: u32,
    pub subkey_count: u32,
    pub value_count: u32,
}

/// A deleted value (`vk`) found in an unallocated cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredValue {
    /// Offset of the `vk` record, relative to the hive bins data.
    pub offset: u32,
    pub name: String,
    pub value_type: RegistryType,
    /// Data size declared by the value node.
    pub declared_size: u32,
    /// The data that is still readable: inline data, or the bytes still
    /// present in the referenced data cell.
    pub data: Vec<u8>,
}

/// One dirty page of a transaction log entry: `data` replaces the hive bins
/// at `offset` (relative to the start of the hive bins data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirtyPage {
    pub offset: u32,
    pub data: Vec<u8>,
}

/// One `HvLE` transaction log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub flags: u32,
    /// The hive sequence number this entry leads to when applied.
    pub sequence_number: u32,
    /// Hive bins data size at the time the entry was written.
    pub hive_bins_size: u32,
    /// The Marvin32 hashes stored in the entry.
    pub hash1: u64,
    pub hash2: u64,
    /// The hashes recomputed from the entry's contents.
    pub computed_hash1: u64,
    pub computed_hash2: u64,
    pub pages: Vec<DirtyPage>,
}

impl LogEntry {
    /// Whether both stored hashes match the entry's contents.
    pub fn hashes_ok(&self) -> bool {
        self.hash1 as u32 == self.computed_hash1 as u32
            && self.hash2 as u32 == self.computed_hash2 as u32
    }
}

/// A parsed transaction log (`.LOG1`/`.LOG2`, new `HvLE` format).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryLog {
    pub header: HiveHeader,
    pub entries: Vec<LogEntry>,
    /// Non-fatal problems, such as a malformed entry that stopped parsing.
    pub warnings: Vec<String>,
}

impl RegistryLog {
    /// Parse a transaction log file.
    ///
    /// The base block is one 512-byte sector and the `HvLE` entries follow.
    /// Parsing stops at the first malformed entry, as Windows recovery does,
    /// keeping the entries read so far; the reason is recorded in `warnings`.
    pub fn parse(bytes: &[u8]) -> Result<RegistryLog, RegistryError> {
        let base = bytes
            .get(..LOG_BASE_BLOCK_SIZE)
            .ok_or(RegistryError::TooShort {
                needed: LOG_BASE_BLOCK_SIZE,
                available: bytes.len(),
            })?;
        let header = parse_base_block(base)?;
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        let mut position = LOG_BASE_BLOCK_SIZE;
        while position < bytes.len() {
            if bytes.len() - position < LOG_ENTRY_HEADER_SIZE {
                warnings.push(format!("log entry at 0x{position:X} is truncated"));
                break;
            }
            if !bytes[position..].starts_with(b"HvLE") {
                warnings.push(format!("no HvLE signature at 0x{position:X}"));
                break;
            }
            let size = read_u32(bytes, position + 4)? as usize;
            if size < LOG_ENTRY_HEADER_SIZE || !size.is_multiple_of(LOG_ENTRY_ALIGNMENT) {
                warnings.push(format!("log entry at 0x{position:X} has size {size}"));
                break;
            }
            let end = match position.checked_add(size) {
                Some(end) if end <= bytes.len() => end,
                _ => {
                    warnings.push(format!("log entry at 0x{position:X} runs past the input"));
                    break;
                }
            };
            match parse_log_entry(&bytes[position..end]) {
                Ok(entry) => entries.push(entry),
                Err(reason) => {
                    warnings.push(format!("log entry at 0x{position:X}: {reason}"));
                    break;
                }
            }
            position = end;
        }
        Ok(RegistryLog {
            header,
            entries,
            warnings,
        })
    }
}

/// Why a hive could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The input ends before the structure it should contain.
    TooShort { needed: usize, available: usize },
    /// The base block does not start with `regf`.
    BadSignature,
    /// A cell offset points outside the hive bins data.
    BadCellOffset(u32),
    /// A cell's size field is zero or points past the hive bins data.
    BadCellSize { offset: u32, size: i32 },
    /// A structure reference points at a free cell.
    FreeCell(u32),
    /// A cell does not hold the expected structure.
    UnexpectedCell { offset: u32, expected: &'static str },
    /// An `hbin` header, or the cells inside it, are invalid.
    BadHiveBin { offset: usize },
    /// The key tree is nested deeper than the limit.
    DepthLimit,
    /// Too many keys, values or subkeys.
    CountLimit(&'static str),
    /// A subkey list refers back to itself.
    CyclicSubkeyList(u32),
    /// A key is its own ancestor.
    CyclicKey(u32),
    /// A value's declared data size does not match the data stored for it.
    DataSizeMismatch { expected: usize, found: usize },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::TooShort { needed, available } => {
                write!(
                    f,
                    "unexpected end of data: need {needed} bytes, have {available}"
                )
            }
            RegistryError::BadSignature => {
                write!(f, "not a registry hive: missing the regf signature")
            }
            RegistryError::BadCellOffset(offset) => {
                write!(f, "cell offset 0x{offset:X} is outside the hive bins")
            }
            RegistryError::BadCellSize { offset, size } => {
                write!(f, "cell at 0x{offset:X} has an invalid size ({size})")
            }
            RegistryError::FreeCell(offset) => {
                write!(f, "reference to free cell 0x{offset:X}")
            }
            RegistryError::UnexpectedCell { offset, expected } => {
                write!(f, "cell at 0x{offset:X} is not {expected}")
            }
            RegistryError::BadHiveBin { offset } => {
                write!(f, "bad hbin at file offset 0x{offset:X}")
            }
            RegistryError::DepthLimit => write!(f, "key tree is nested too deeply"),
            RegistryError::CountLimit(what) => write!(f, "too many {what}"),
            RegistryError::CyclicSubkeyList(offset) => {
                write!(f, "subkey list at 0x{offset:X} refers back to itself")
            }
            RegistryError::CyclicKey(offset) => {
                write!(f, "key at 0x{offset:X} is its own ancestor")
            }
            RegistryError::DataSizeMismatch { expected, found } => {
                write!(
                    f,
                    "value data size mismatch: declared {expected} bytes, found {found}"
                )
            }
        }
    }
}

impl std::error::Error for RegistryError {}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, RegistryError> {
    let end = offset.checked_add(2).ok_or(RegistryError::TooShort {
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    match bytes.get(offset..end) {
        Some(&[a, b]) => Ok(u16::from_le_bytes([a, b])),
        _ => Err(RegistryError::TooShort {
            needed: end,
            available: bytes.len(),
        }),
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, RegistryError> {
    let end = offset.checked_add(4).ok_or(RegistryError::TooShort {
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    match bytes.get(offset..end) {
        Some(&[a, b, c, d]) => Ok(u32::from_le_bytes([a, b, c, d])),
        _ => Err(RegistryError::TooShort {
            needed: end,
            available: bytes.len(),
        }),
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, RegistryError> {
    let low = read_u32(bytes, offset)?;
    let high_offset = offset.checked_add(4).ok_or(RegistryError::TooShort {
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    let high = read_u32(bytes, high_offset)?;
    Ok(u64::from(low) | u64::from(high) << 32)
}

fn read_bytes(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], RegistryError> {
    let end = offset.checked_add(len).ok_or(RegistryError::TooShort {
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    bytes.get(offset..end).ok_or(RegistryError::TooShort {
        needed: end,
        available: bytes.len(),
    })
}

fn base_block_checksum(base_block: &[u8]) -> u32 {
    base_block
        .get(..BASE_BLOCK_CHECKSUM_LEN)
        .unwrap_or(base_block)
        .chunks_exact(4)
        .fold(0, |checksum, word| {
            checksum ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]])
        })
}

fn parse_header(bytes: &[u8]) -> Result<HiveHeader, RegistryError> {
    let base = bytes
        .get(..BASE_BLOCK_SIZE)
        .ok_or(RegistryError::TooShort {
            needed: BASE_BLOCK_SIZE,
            available: bytes.len(),
        })?;
    parse_base_block(base)
}

/// Parse the fields of a base block; a log file stores only its first sector.
fn parse_base_block(base: &[u8]) -> Result<HiveHeader, RegistryError> {
    if !base.starts_with(b"regf") {
        return Err(RegistryError::BadSignature);
    }
    let file_name_field = read_bytes(base, 0x30, 64)?;
    let name_end = file_name_field
        .chunks_exact(2)
        .position(|pair| pair[0] == 0 && pair[1] == 0)
        .map(|units| units * 2)
        .unwrap_or(file_name_field.len());
    Ok(HiveHeader {
        sequence1: read_u32(base, 0x04)?,
        sequence2: read_u32(base, 0x08)?,
        last_written: read_u64(base, 0x0C)?,
        major_version: read_u32(base, 0x14)?,
        minor_version: read_u32(base, 0x18)?,
        file_type: read_u32(base, 0x1C)?,
        format: read_u32(base, 0x20)?,
        root_cell: read_u32(base, 0x24)?,
        hive_bins_size: read_u32(base, 0x28)?,
        clustering_factor: read_u32(base, 0x2C)?,
        file_name: TextEncoding::Utf16Le
            .decode(file_name_field.get(..name_end).unwrap_or(file_name_field)),
        checksum: read_u32(base, BASE_BLOCK_CHECKSUM_OFFSET)?,
        computed_checksum: base_block_checksum(base),
    })
}

fn parse_hbins(
    bytes: &[u8],
    bins_start: usize,
    bins_end: usize,
) -> Result<Vec<HiveBin>, RegistryError> {
    let mut hbins = Vec::new();
    let mut position = bins_start;
    while position < bins_end {
        let header = read_bytes(bytes, position, HBIN_HEADER_SIZE)
            .map_err(|_| RegistryError::BadHiveBin { offset: position })?;
        if !header.starts_with(b"hbin") {
            return Err(RegistryError::BadHiveBin { offset: position });
        }
        let offset =
            read_u32(header, 4).map_err(|_| RegistryError::BadHiveBin { offset: position })?;
        let size = read_u32(header, 8)
            .map_err(|_| RegistryError::BadHiveBin { offset: position })?
            as usize;
        if size < HBIN_HEADER_SIZE || !size.is_multiple_of(8) {
            return Err(RegistryError::BadHiveBin { offset: position });
        }
        let end = position
            .checked_add(size)
            .ok_or(RegistryError::BadHiveBin { offset: position })?;
        if end > bins_end {
            return Err(RegistryError::BadHiveBin { offset: position });
        }
        let (allocated_cells, free_cells) = count_cells(bytes, position, end, bins_start)?;
        hbins.push(HiveBin {
            offset,
            size: size as u32,
            allocated_cells,
            free_cells,
        });
        position = end;
    }
    Ok(hbins)
}

/// Walk one bin's cells, counting allocated (negative size) and free
/// (positive size) cells and checking that they tile the bin exactly.
fn count_cells(
    bytes: &[u8],
    bin_start: usize,
    bin_end: usize,
    bins_start: usize,
) -> Result<(u32, u32), RegistryError> {
    let mut position = bin_start
        .checked_add(HBIN_HEADER_SIZE)
        .ok_or(RegistryError::BadHiveBin { offset: bin_start })?;
    let mut allocated = 0;
    let mut free = 0;
    while position < bin_end {
        let cell_offset = u32::try_from(position - bins_start).unwrap_or(u32::MAX);
        let raw = read_u32(bytes, position).map_err(|_| RegistryError::BadCellSize {
            offset: cell_offset,
            size: 0,
        })? as i32;
        if raw == 0 {
            return Err(RegistryError::BadCellSize {
                offset: cell_offset,
                size: raw,
            });
        }
        let size = raw.unsigned_abs() as usize;
        if size < 8 || !size.is_multiple_of(8) {
            return Err(RegistryError::BadCellSize {
                offset: cell_offset,
                size: raw,
            });
        }
        let end = position
            .checked_add(size)
            .ok_or(RegistryError::BadCellSize {
                offset: cell_offset,
                size: raw,
            })?;
        if end > bin_end {
            return Err(RegistryError::BadCellSize {
                offset: cell_offset,
                size: raw,
            });
        }
        if raw < 0 {
            allocated += 1;
        } else {
            free += 1;
        }
        position = end;
    }
    Ok((allocated, free))
}

fn decode_name(bytes: &[u8], compressed: bool) -> String {
    if compressed {
        TextEncoding::Latin1.decode(bytes)
    } else {
        TextEncoding::Utf16Le.decode(bytes)
    }
}

/// Decode UTF-16LE up to the first NUL code unit.
fn utf16z(bytes: &[u8]) -> String {
    let end = bytes
        .chunks_exact(2)
        .position(|pair| pair[0] == 0 && pair[1] == 0)
        .map(|units| units * 2)
        .unwrap_or(bytes.len() & !1);
    TextEncoding::Utf16Le.decode(bytes.get(..end).unwrap_or(bytes))
}

fn join_path(parent: &str, name: &str) -> String {
    match (parent.is_empty(), name.is_empty()) {
        (true, _) => name.to_string(),
        (false, true) => parent.to_string(),
        (false, false) => format!("{parent}\\{name}"),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    bins_start: usize,
    bins_end: usize,
    keys_parsed: usize,
    values_parsed: usize,
}

impl<'a> Parser<'a> {
    /// The data of an allocated cell at `offset` (relative to the hive bins).
    fn cell(&self, offset: u32) -> Result<&'a [u8], RegistryError> {
        if offset == 0 || offset == u32::MAX {
            return Err(RegistryError::BadCellOffset(offset));
        }
        let bytes: &'a [u8] = self.bytes;
        let start = self
            .bins_start
            .checked_add(offset as usize)
            .ok_or(RegistryError::BadCellOffset(offset))?;
        let header_end = start
            .checked_add(4)
            .ok_or(RegistryError::BadCellOffset(offset))?;
        if header_end > self.bins_end {
            return Err(RegistryError::BadCellOffset(offset));
        }
        let raw = read_u32(bytes, start)? as i32;
        if raw == 0 {
            return Err(RegistryError::BadCellSize { offset, size: raw });
        }
        let size = raw.unsigned_abs() as usize;
        if size < 8 || !size.is_multiple_of(8) {
            return Err(RegistryError::BadCellSize { offset, size: raw });
        }
        let end = start
            .checked_add(size)
            .ok_or(RegistryError::BadCellSize { offset, size: raw })?;
        if end > self.bins_end {
            return Err(RegistryError::BadCellSize { offset, size: raw });
        }
        if raw > 0 {
            return Err(RegistryError::FreeCell(offset));
        }
        let data_start = start
            .checked_add(4)
            .ok_or(RegistryError::BadCellSize { offset, size: raw })?;
        bytes
            .get(data_start..end)
            .ok_or(RegistryError::BadCellSize { offset, size: raw })
    }

    fn parse_key(
        &mut self,
        offset: u32,
        parent_path: &str,
        ancestors: &mut Vec<u32>,
        depth: usize,
    ) -> Result<Key, RegistryError> {
        if depth >= MAX_DEPTH {
            return Err(RegistryError::DepthLimit);
        }
        if ancestors.contains(&offset) {
            return Err(RegistryError::CyclicKey(offset));
        }
        self.keys_parsed += 1;
        if self.keys_parsed > MAX_KEYS {
            return Err(RegistryError::CountLimit("keys"));
        }

        let cell = self.cell(offset)?;
        if !cell.starts_with(b"nk") {
            return Err(RegistryError::UnexpectedCell {
                offset,
                expected: "a key node (nk)",
            });
        }
        let flags = read_u16(cell, 0x02)?;
        let last_written = read_u64(cell, 0x04)?;
        let subkey_count = read_u32(cell, 0x14)?;
        let subkey_list = read_u32(cell, 0x1C)?;
        let value_count = read_u32(cell, 0x24)?;
        let value_list = read_u32(cell, 0x28)?;
        let name_len = read_u16(cell, 0x48)? as usize;
        let name = decode_name(read_bytes(cell, 0x4C, name_len)?, flags & 0x20 != 0);
        let path = join_path(parent_path, &name);

        let subkey_offsets = if subkey_count == 0 {
            Vec::new()
        } else {
            self.subkey_offsets(subkey_list)?
        };
        let values = if value_count == 0 {
            Vec::new()
        } else {
            self.parse_values(value_list, value_count)?
        };

        ancestors.push(offset);
        let mut subkeys = Vec::new();
        for subkey_offset in subkey_offsets {
            subkeys.push(self.parse_key(subkey_offset, &path, ancestors, depth + 1)?);
        }
        ancestors.pop();

        Ok(Key {
            path,
            name,
            last_written,
            values,
            subkeys,
        })
    }

    fn subkey_offsets(&self, list_offset: u32) -> Result<Vec<u32>, RegistryError> {
        let mut offsets = Vec::new();
        let mut visited = HashSet::new();
        self.collect_subkey_offsets(list_offset, &mut offsets, &mut visited, 0)?;
        Ok(offsets)
    }

    fn collect_subkey_offsets(
        &self,
        list_offset: u32,
        out: &mut Vec<u32>,
        visited: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<(), RegistryError> {
        if depth >= MAX_LIST_DEPTH {
            return Err(RegistryError::DepthLimit);
        }
        if !visited.insert(list_offset) {
            return Err(RegistryError::CyclicSubkeyList(list_offset));
        }
        let cell = self.cell(list_offset)?;
        let count = read_u16(cell, 2)? as usize;
        if cell.starts_with(b"lf") || cell.starts_with(b"lh") {
            let needed = count
                .checked_mul(8)
                .ok_or(RegistryError::CountLimit("subkeys"))?;
            let entries =
                read_bytes(cell, 4, needed).map_err(|_| RegistryError::UnexpectedCell {
                    offset: list_offset,
                    expected: "an lf/lh subkey list",
                })?;
            for entry in entries.chunks_exact(8) {
                push_subkey_offset(
                    out,
                    u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
                )?;
            }
        } else if cell.starts_with(b"li") {
            let needed = count
                .checked_mul(4)
                .ok_or(RegistryError::CountLimit("subkeys"))?;
            let entries =
                read_bytes(cell, 4, needed).map_err(|_| RegistryError::UnexpectedCell {
                    offset: list_offset,
                    expected: "an li subkey list",
                })?;
            for entry in entries.chunks_exact(4) {
                push_subkey_offset(
                    out,
                    u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]),
                )?;
            }
        } else if cell.starts_with(b"ri") {
            let needed = count
                .checked_mul(4)
                .ok_or(RegistryError::CountLimit("subkeys"))?;
            let entries =
                read_bytes(cell, 4, needed).map_err(|_| RegistryError::UnexpectedCell {
                    offset: list_offset,
                    expected: "an ri subkey list",
                })?;
            for entry in entries.chunks_exact(4) {
                let nested = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                self.collect_subkey_offsets(nested, out, visited, depth + 1)?;
            }
        } else {
            return Err(RegistryError::UnexpectedCell {
                offset: list_offset,
                expected: "a subkey list (lf, lh, li or ri)",
            });
        }
        Ok(())
    }

    fn parse_values(&mut self, list_offset: u32, count: u32) -> Result<Vec<Value>, RegistryError> {
        let list = self.cell(list_offset)?;
        let needed = (count as usize)
            .checked_mul(4)
            .ok_or(RegistryError::CountLimit("values"))?;
        let entries = read_bytes(list, 0, needed).map_err(|_| RegistryError::UnexpectedCell {
            offset: list_offset,
            expected: "a value list",
        })?;
        let mut values = Vec::new();
        for entry in entries.chunks_exact(4) {
            self.values_parsed += 1;
            if self.values_parsed > MAX_VALUES {
                return Err(RegistryError::CountLimit("values"));
            }
            let vk_offset = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            values.push(self.parse_value(vk_offset)?);
        }
        Ok(values)
    }

    fn parse_value(&self, offset: u32) -> Result<Value, RegistryError> {
        let cell = self.cell(offset)?;
        if !cell.starts_with(b"vk") {
            return Err(RegistryError::UnexpectedCell {
                offset,
                expected: "a value (vk)",
            });
        }
        let name_len = read_u16(cell, 0x02)? as usize;
        let raw_size = read_u32(cell, 0x04)?;
        let data_offset = read_u32(cell, 0x08)?;
        let raw_type = read_u32(cell, 0x0C)?;
        let flags = read_u16(cell, 0x10)?;
        let name = decode_name(read_bytes(cell, 0x14, name_len)?, flags & 0x0001 != 0);

        let inline = raw_size & 0x8000_0000 != 0;
        let size = (raw_size & 0x7FFF_FFFF) as usize;
        let data = if inline {
            if size > 4 {
                return Err(RegistryError::DataSizeMismatch {
                    expected: 4,
                    found: size,
                });
            }
            data_offset.to_le_bytes()[..size].to_vec()
        } else if size == 0 {
            Vec::new()
        } else {
            self.value_data(data_offset, size)?
        };
        Ok(Value {
            name,
            value_type: RegistryType::from_raw(raw_type),
            data,
        })
    }

    fn value_data(&self, offset: u32, size: usize) -> Result<Vec<u8>, RegistryError> {
        let cell = self.cell(offset)?;
        if size > BIG_DATA_SEGMENT_SIZE && cell.starts_with(b"db") {
            return self.big_data(cell, size);
        }
        let data = cell.get(..size).ok_or(RegistryError::DataSizeMismatch {
            expected: size,
            found: cell.len(),
        })?;
        Ok(data.to_vec())
    }

    fn big_data(&self, cell: &'a [u8], size: usize) -> Result<Vec<u8>, RegistryError> {
        let segments = read_u16(cell, 2)? as usize;
        let list_offset = read_u32(cell, 4)?;
        let list = self.cell(list_offset)?;
        let needed = segments
            .checked_mul(4)
            .ok_or(RegistryError::CountLimit("big data segments"))?;
        let entries = read_bytes(list, 0, needed).map_err(|_| RegistryError::UnexpectedCell {
            offset: list_offset,
            expected: "a big data segment list",
        })?;
        let mut data = Vec::with_capacity(size.min(self.bytes.len()));
        for entry in entries.chunks_exact(4) {
            let segment_offset = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            let segment = self.cell(segment_offset)?;
            let remaining = size - data.len();
            // Segment cells are padded to the cell alignment; only the first
            // BIG_DATA_SEGMENT_SIZE bytes of each are value data.
            let take = remaining.min(segment.len()).min(BIG_DATA_SEGMENT_SIZE);
            data.extend_from_slice(&segment[..take]);
            if data.len() == size {
                break;
            }
        }
        if data.len() != size {
            return Err(RegistryError::DataSizeMismatch {
                expected: size,
                found: data.len(),
            });
        }
        Ok(data)
    }
}

fn push_subkey_offset(out: &mut Vec<u32>, offset: u32) -> Result<(), RegistryError> {
    if offset == 0 || offset == u32::MAX {
        return Err(RegistryError::BadCellOffset(offset));
    }
    out.push(offset);
    if out.len() > MAX_KEYS {
        return Err(RegistryError::CountLimit("subkeys"));
    }
    Ok(())
}

fn marvin_block(p0: &mut u32, p1: &mut u32) {
    let mut a = *p0;
    let mut b = *p1;
    b ^= a;
    a = a.rotate_left(20);
    a = a.wrapping_add(b);
    b = b.rotate_left(9);
    b ^= a;
    a = a.rotate_left(27);
    a = a.wrapping_add(b);
    b = b.rotate_left(19);
    *p0 = a;
    *p1 = b;
}

/// Marvin32, the hash of transaction log entries, with the registry seed.
///
/// It consumes 32-bit words of the little-endian input; a trailing partial
/// word is padded with a `0x80` byte, as in the reference implementation.
fn marvin32(data: &[u8]) -> u32 {
    let mut p0 = LOG_HASH_SEED as u32;
    let mut p1 = (LOG_HASH_SEED >> 32) as u32;
    let mut blocks = data.chunks_exact(8);
    for block in &mut blocks {
        p0 = p0.wrapping_add(u32::from_le_bytes([block[0], block[1], block[2], block[3]]));
        marvin_block(&mut p0, &mut p1);
        p0 = p0.wrapping_add(u32::from_le_bytes([block[4], block[5], block[6], block[7]]));
        marvin_block(&mut p0, &mut p1);
    }
    let count = data.len();
    let consumed = count & !7;
    if count & 4 != 0 {
        p0 = p0.wrapping_add(u32::from_le_bytes([
            data[consumed],
            data[consumed + 1],
            data[consumed + 2],
            data[consumed + 3],
        ]));
        marvin_block(&mut p0, &mut p1);
    }
    let partial = if count < 4 {
        let mut partial = 0x80u32;
        if count & 1 != 0 {
            partial = u32::from(data[count & 2]) | 0x8000;
        }
        if count & 2 != 0 {
            partial <<= 16;
            partial |= u32::from(u16::from_le_bytes([data[0], data[1]]));
        }
        partial
    } else {
        // The last four bytes, shifted so that the 0x80 terminator lands
        // right after the bytes that were not part of a full word.
        let tail = count - 4;
        let mut partial =
            u32::from_le_bytes([data[tail], data[tail + 1], data[tail + 2], data[tail + 3]]);
        partial >>= 8;
        partial |= 0x8000_0000;
        partial >>= (!(count as u32) << 3) & 0x1F;
        partial
    };
    p0 = p0.wrapping_add(partial);
    marvin_block(&mut p0, &mut p1);
    marvin_block(&mut p0, &mut p1);
    p0 ^ p1
}

/// Parse one `HvLE` entry; the error is the reason recorded in a warning.
fn parse_log_entry(bytes: &[u8]) -> Result<LogEntry, &'static str> {
    let flags = read_u32(bytes, 8).map_err(|_| "truncated header")?;
    let sequence_number = read_u32(bytes, 12).map_err(|_| "truncated header")?;
    let hive_bins_size = read_u32(bytes, 16).map_err(|_| "truncated header")?;
    if hive_bins_size == 0 || !(hive_bins_size as usize).is_multiple_of(BASE_BLOCK_SIZE) {
        return Err("hive bins size is not a multiple of 4096");
    }
    let page_count = read_u32(bytes, 20).map_err(|_| "truncated header")? as usize;
    let references_end = page_count
        .checked_mul(8)
        .and_then(|size| size.checked_add(LOG_ENTRY_HEADER_SIZE))
        .ok_or("too many dirty pages")?;
    if references_end > bytes.len() {
        return Err("dirty page references run past the entry");
    }
    let hash1 = read_u64(bytes, 0x18).map_err(|_| "truncated header")?;
    let hash2 = read_u64(bytes, 0x20).map_err(|_| "truncated header")?;
    let mut pages = Vec::new();
    let mut data_position = references_end;
    for index in 0..page_count {
        let reference = LOG_ENTRY_HEADER_SIZE + index * 8;
        let offset = read_u32(bytes, reference).map_err(|_| "truncated page reference")?;
        let size = read_u32(bytes, reference + 4).map_err(|_| "truncated page reference")? as usize;
        let end = (offset as usize)
            .checked_add(size)
            .ok_or("dirty page offset overflows")?;
        if end > hive_bins_size as usize {
            return Err("dirty page is outside the hive bins");
        }
        let data_end = data_position
            .checked_add(size)
            .ok_or("dirty page data overflows")?;
        let data = bytes
            .get(data_position..data_end)
            .ok_or("dirty page data runs past the entry")?;
        pages.push(DirtyPage {
            offset,
            data: data.to_vec(),
        });
        data_position = data_end;
    }
    let computed_hash1 = u64::from(marvin32(&bytes[LOG_ENTRY_HEADER_SIZE..]));
    let computed_hash2 = u64::from(marvin32(&bytes[..32]));
    Ok(LogEntry {
        flags,
        sequence_number,
        hive_bins_size,
        hash1,
        hash2,
        computed_hash1,
        computed_hash2,
        pages,
    })
}

/// Merge the entries of the logs and apply them to a dirty hive.
///
/// Returns the recovered hive image and the number of entries applied, or
/// `None` when the hive is clean or no entry is contiguous with it.
fn replay_transaction_logs(
    hive: &[u8],
    logs: &[&[u8]],
) -> Result<Option<(Vec<u8>, usize)>, RegistryError> {
    let header = parse_header(hive)?;
    let dirty = header.sequence1 != header.sequence2 || header.checksum != header.computed_checksum;
    if !dirty {
        return Ok(None);
    }
    let mut entries = Vec::new();
    for log_bytes in logs {
        let log = RegistryLog::parse(log_bytes)?;
        entries.extend(log.entries.into_iter().filter(LogEntry::hashes_ok));
    }
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort_by_key(|entry| entry.sequence_number);
    entries.dedup_by_key(|entry| entry.sequence_number);

    let mut recovered = hive.to_vec();
    let mut expected = header.sequence2.wrapping_add(1);
    let mut applied = 0usize;
    let mut last = None;
    for entry in entries {
        if entry.sequence_number < expected {
            continue;
        }
        if entry.sequence_number != expected {
            break;
        }
        apply_log_entry(&mut recovered, &entry)?;
        expected = expected.wrapping_add(1);
        applied += 1;
        last = Some(entry);
    }
    let Some(last) = last else {
        return Ok(None);
    };
    mark_hive_recovered(&mut recovered, &last)?;
    Ok(Some((recovered, applied)))
}

fn apply_log_entry(bytes: &mut Vec<u8>, entry: &LogEntry) -> Result<(), RegistryError> {
    let bins_size = entry.hive_bins_size as usize;
    if bins_size > MAX_HIVE_BINS_SIZE {
        return Err(RegistryError::CountLimit("hive bins size"));
    }
    let needed = BASE_BLOCK_SIZE
        .checked_add(bins_size)
        .ok_or(RegistryError::CountLimit("hive bins size"))?;
    if bytes.len() < needed {
        bytes.resize(needed, 0);
    }
    for page in &entry.pages {
        let start = BASE_BLOCK_SIZE
            .checked_add(page.offset as usize)
            .ok_or(RegistryError::BadCellOffset(page.offset))?;
        let end = start
            .checked_add(page.data.len())
            .ok_or(RegistryError::BadCellOffset(page.offset))?;
        let target = bytes
            .get_mut(start..end)
            .ok_or(RegistryError::BadCellOffset(page.offset))?;
        target.copy_from_slice(&page.data);
    }
    Ok(())
}

/// Mark a replayed hive as clean and write the last applied state back into
/// its base block, checksum included.
fn mark_hive_recovered(bytes: &mut [u8], last: &LogEntry) -> Result<(), RegistryError> {
    let available = bytes.len();
    let base = bytes
        .get_mut(..BASE_BLOCK_SIZE)
        .ok_or(RegistryError::TooShort {
            needed: BASE_BLOCK_SIZE,
            available,
        })?;
    base[0x04..0x08].copy_from_slice(&last.sequence_number.to_le_bytes());
    base[0x08..0x0C].copy_from_slice(&last.sequence_number.to_le_bytes());
    base[0x28..0x2C].copy_from_slice(&last.hive_bins_size.to_le_bytes());
    let checksum = base_block_checksum(base);
    base[BASE_BLOCK_CHECKSUM_OFFSET..BASE_BLOCK_CHECKSUM_OFFSET + 4]
        .copy_from_slice(&checksum.to_le_bytes());
    Ok(())
}

/// Records recovered so far, with the remaining data budget.
struct Recovery {
    items: Vec<RecoveredItem>,
    data_budget: usize,
}

impl Recovery {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            data_budget: MAX_RECOVERED_DATA,
        }
    }

    fn full(&self) -> bool {
        self.items.len() >= MAX_RECOVERED_ITEMS || self.data_budget == 0
    }

    fn push_value(&mut self, mut value: RecoveredValue) {
        value.data.truncate(self.data_budget);
        self.data_budget -= value.data.len();
        self.items.push(RecoveredItem::Value(value));
    }
}

/// Walk the cells of every bin and scan the unallocated ones.
fn recover_from_unallocated(
    bytes: &[u8],
    bins_start: usize,
    bins_end: usize,
) -> Vec<RecoveredItem> {
    let mut recovery = Recovery::new();
    let mut position = bins_start;
    while position < bins_end && !recovery.full() {
        let bin_size = match read_u32(bytes, position.saturating_add(8)) {
            Ok(size) => size as usize,
            Err(_) => break,
        };
        let bin_end = match position.checked_add(bin_size) {
            Some(end) if end <= bins_end => end,
            _ => break,
        };
        let mut cell = position.saturating_add(HBIN_HEADER_SIZE);
        while cell < bin_end && !recovery.full() {
            let raw = match read_u32(bytes, cell) {
                Ok(raw) => raw as i32,
                Err(_) => break,
            };
            if raw == 0 {
                break;
            }
            let cell_size = raw.unsigned_abs() as usize;
            if cell_size < 8 {
                break;
            }
            let cell_end = match cell.checked_add(cell_size) {
                Some(end) if end <= bin_end => end,
                _ => break,
            };
            if raw > 0 {
                scan_unallocated(
                    bytes,
                    cell.saturating_add(4),
                    cell_end,
                    bins_start,
                    bins_end,
                    &mut recovery,
                );
            }
            cell = cell_end;
        }
        position = bin_end;
    }
    recovery.items
}

/// Scan one unallocated cell for `nk`/`vk` remnants.
///
/// A coalesced free cell can hold several old records, so the whole payload
/// is searched. Remnants keep their original alignment: cell data starts four
/// bytes into an 8-byte aligned cell.
fn scan_unallocated(
    bytes: &[u8],
    start: usize,
    end: usize,
    bins_start: usize,
    bins_end: usize,
    recovery: &mut Recovery,
) {
    let mut position = start;
    while position + 2 <= end && !recovery.full() {
        if (position - bins_start) % 8 == 4 {
            let signature = &bytes[position..position + 2];
            if signature == b"nk" {
                if let Some(key) = parse_recovered_key(bytes, position, end, bins_start) {
                    recovery.items.push(RecoveredItem::Key(key));
                }
            } else if signature == b"vk"
                && let Some(value) =
                    parse_recovered_value(bytes, position, end, bins_start, bins_end)
            {
                recovery.push_value(value);
            }
        }
        position += 1;
    }
}

fn parse_recovered_key(
    bytes: &[u8],
    position: usize,
    end: usize,
    bins_start: usize,
) -> Option<RecoveredKey> {
    let record = bytes.get(position..end)?;
    if record.len() < 0x4C {
        return None;
    }
    let flags = read_u16(record, 0x02).ok()?;
    let last_written = read_u64(record, 0x04).ok()?;
    let parent = read_u32(record, 0x10).ok()?;
    let subkey_count = read_u32(record, 0x14).ok()?;
    let value_count = read_u32(record, 0x24).ok()?;
    if subkey_count as usize > MAX_KEYS || value_count as usize > MAX_VALUES {
        return None;
    }
    let name_len = read_u16(record, 0x48).ok()? as usize;
    if name_len == 0 {
        return None;
    }
    let compressed = flags & 0x20 != 0;
    if !compressed && !name_len.is_multiple_of(2) {
        return None;
    }
    let name_bytes = record.get(0x4C..0x4Cusize.checked_add(name_len)?)?;
    let name = decode_name(name_bytes, compressed);
    if name.is_empty() || name.contains('\0') {
        return None;
    }
    Some(RecoveredKey {
        offset: u32::try_from(position - bins_start).unwrap_or(u32::MAX),
        name,
        last_written,
        parent,
        subkey_count,
        value_count,
    })
}

fn parse_recovered_value(
    bytes: &[u8],
    position: usize,
    end: usize,
    bins_start: usize,
    bins_end: usize,
) -> Option<RecoveredValue> {
    let record = bytes.get(position..end)?;
    if record.len() < 0x14 {
        return None;
    }
    let name_len = read_u16(record, 0x02).ok()? as usize;
    let raw_size = read_u32(record, 0x04).ok()?;
    let data_offset = read_u32(record, 0x08).ok()?;
    let raw_type = read_u32(record, 0x0C).ok()?;
    let flags = read_u16(record, 0x10).ok()?;
    if flags & !0x0003 != 0 {
        return None;
    }
    let compressed = flags & 0x0001 != 0;
    if !compressed && !name_len.is_multiple_of(2) {
        return None;
    }
    let name_bytes = record.get(0x14..0x14usize.checked_add(name_len)?)?;
    let name = decode_name(name_bytes, compressed);
    if name.contains('\0') {
        return None;
    }
    let inline = raw_size & 0x8000_0000 != 0;
    let size = (raw_size & 0x7FFF_FFFF) as usize;
    let data = recover_value_data(bytes, bins_start, bins_end, data_offset, size, inline);
    Some(RecoveredValue {
        offset: u32::try_from(position - bins_start).unwrap_or(u32::MAX),
        name,
        value_type: RegistryType::from_raw(raw_type),
        declared_size: size as u32,
        data,
    })
}

fn recover_value_data(
    bytes: &[u8],
    bins_start: usize,
    bins_end: usize,
    offset: u32,
    size: usize,
    inline: bool,
) -> Vec<u8> {
    if inline {
        if size > 4 {
            return Vec::new();
        }
        return offset.to_le_bytes()[..size].to_vec();
    }
    if size == 0 || offset == u32::MAX {
        return Vec::new();
    }
    let Some(cell) = raw_cell(bytes, bins_start, bins_end, offset) else {
        return Vec::new();
    };
    if size > BIG_DATA_SEGMENT_SIZE && cell.starts_with(b"db") {
        return recover_big_data(bytes, bins_start, bins_end, cell, size);
    }
    let readable = size.min(cell.len());
    cell.get(..readable).unwrap_or_default().to_vec()
}

fn recover_big_data(
    bytes: &[u8],
    bins_start: usize,
    bins_end: usize,
    cell: &[u8],
    size: usize,
) -> Vec<u8> {
    let mut data = Vec::new();
    let (Ok(segment_count), Ok(list_offset)) = (read_u16(cell, 2), read_u32(cell, 4)) else {
        return data;
    };
    let Some(list) = raw_cell(bytes, bins_start, bins_end, list_offset) else {
        return data;
    };
    for index in 0..segment_count as usize {
        if data.len() >= size {
            break;
        }
        let entry_offset = index * 4;
        let Some(entry) = list.get(entry_offset..entry_offset + 4) else {
            break;
        };
        let segment_offset = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let Some(segment) = raw_cell(bytes, bins_start, bins_end, segment_offset) else {
            break;
        };
        let take = (size - data.len())
            .min(segment.len())
            .min(BIG_DATA_SEGMENT_SIZE);
        data.extend_from_slice(&segment[..take]);
    }
    data
}

/// The data of a cell, allocated or not, for recovery.
fn raw_cell(bytes: &[u8], bins_start: usize, bins_end: usize, offset: u32) -> Option<&[u8]> {
    if offset == 0 || offset == u32::MAX {
        return None;
    }
    let start = bins_start.checked_add(offset as usize)?;
    if start.checked_add(4)? > bins_end {
        return None;
    }
    let raw = read_u32(bytes, start).ok()? as i32;
    let size = raw.unsigned_abs() as usize;
    if size < 8 {
        return None;
    }
    let end = start.checked_add(size)?;
    if end > bins_end {
        return None;
    }
    bytes.get(start + 4..end)
}

// ---------------------------------------------------------------------------
// Execution artifacts: Amcache, Shimcache and RecentFileCache.

/// Where an execution artifact was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionArtifactKind {
    /// A file record of an Amcache hive.
    Amcache,
    /// An entry of the Application Compatibility Cache (Shimcache).
    Shimcache,
    /// An entry of a `RecentFileCache.bcf` file.
    RecentFileCache,
}

impl ExecutionArtifactKind {
    /// A short name for summaries.
    pub fn label(self) -> &'static str {
        match self {
            Self::Amcache => "amcache",
            Self::Shimcache => "shimcache",
            Self::RecentFileCache => "recentfilecache",
        }
    }
}

/// One file path recorded by an execution artifact, with what its source
/// knows about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionArtifact {
    pub kind: ExecutionArtifactKind,
    /// Full path of the file.
    pub path: String,
    /// FILETIME (100 ns units since 1601-01-01 UTC) recorded for the file.
    pub timestamp: Option<u64>,
    /// Whether the source marks the file as executed; `None` when the format
    /// has no execution flag.
    pub executed: Option<bool>,
    /// SHA-1 of the file as lowercase hex, when the source records one.
    pub digest: Option<String>,
}

impl ExecutionArtifact {
    /// One text line describing the artifact, with the fields that are
    /// present only.
    pub fn summary(&self) -> String {
        let mut line = format!("{} {}", self.kind.label(), self.path);
        if let Some(timestamp) = self.timestamp {
            line.push_str(&format!(" time={timestamp}"));
        }
        match self.executed {
            Some(true) => line.push_str(" executed=yes"),
            Some(false) => line.push_str(" executed=no"),
            None => {}
        }
        if let Some(digest) = &self.digest {
            line.push_str(&format!(" sha1={digest}"));
        }
        line
    }
}

/// One file record of an Amcache hive, from either layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmcacheEntry {
    /// Full path of the file: value `15` of the legacy layout,
    /// `LowerCaseLongPath` of the Windows 10+ one.
    pub path: String,
    /// SHA-1 as lowercase hex: value `101`, or `FileId` without its `0000`
    /// prefix.
    pub digest: Option<String>,
    /// File size in bytes: value `6`, or `Size`.
    pub size: Option<u64>,
    /// FILETIME of the file's last modification: value `11`, or `17`.
    pub last_modified: Option<u64>,
    /// FILETIME of the file's creation: value `12`.
    pub created: Option<u64>,
    /// FILETIME the entry key was last written.
    pub key_last_written: u64,
    /// Path of the entry key in the hive.
    pub key_path: String,
}

impl AmcacheEntry {
    /// The unified artifact for this entry.
    pub fn artifact(&self) -> ExecutionArtifact {
        ExecutionArtifact {
            kind: ExecutionArtifactKind::Amcache,
            path: self.path.clone(),
            timestamp: self
                .last_modified
                .or(self.created)
                .or((self.key_last_written != 0).then_some(self.key_last_written)),
            executed: None,
            digest: self.digest.clone(),
        }
    }
}

/// Why an execution artifact could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionArtifactError {
    /// The input ends before the structure it should contain.
    TooShort {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// The header does not start with the artifact's signature.
    BadSignature,
    /// The header magic is a format this parser does not read.
    UnsupportedFormat(u32),
    /// A count or length exceeds the parser's cap.
    TooLarge { what: &'static str, value: u64 },
    /// An entry's fields are inconsistent with the data around it.
    BadEntry { index: usize, reason: &'static str },
}

impl fmt::Display for ExecutionArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort {
                offset,
                needed,
                available,
            } => write!(
                f,
                "unexpected end of data at offset 0x{offset:X}: need {needed} bytes, have {available}"
            ),
            Self::BadSignature => write!(f, "not a RecentFileCache.bcf file: bad signature"),
            Self::UnsupportedFormat(magic) => {
                write!(f, "unsupported execution artifact format 0x{magic:08X}")
            }
            Self::TooLarge { what, value } => write!(f, "too many {what}: {value}"),
            Self::BadEntry { index, reason } => {
                write!(f, "entry {index} is malformed: {reason}")
            }
        }
    }
}

impl std::error::Error for ExecutionArtifactError {}

fn artifact_bytes(
    bytes: &[u8],
    offset: usize,
    len: usize,
) -> Result<&[u8], ExecutionArtifactError> {
    let end = offset
        .checked_add(len)
        .ok_or(ExecutionArtifactError::TooShort {
            offset,
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    bytes
        .get(offset..end)
        .ok_or(ExecutionArtifactError::TooShort {
            offset,
            needed: end,
            available: bytes.len(),
        })
}

fn artifact_u16(bytes: &[u8], offset: usize) -> Result<u16, ExecutionArtifactError> {
    let raw = artifact_bytes(bytes, offset, 2)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn artifact_u32(bytes: &[u8], offset: usize) -> Result<u32, ExecutionArtifactError> {
    let raw = artifact_bytes(bytes, offset, 4)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn artifact_u64(bytes: &[u8], offset: usize) -> Result<u64, ExecutionArtifactError> {
    let raw = artifact_bytes(bytes, offset, 8)?;
    let mut value = [0u8; 8];
    value.copy_from_slice(raw);
    Ok(u64::from_le_bytes(value))
}

/// Trim NUL padding, drop empty strings, replace control characters and cap
/// the length, so a hostile hive cannot produce unbounded or multi-line text.
fn clean_artifact_path(text: &str) -> Option<String> {
    let text = text.trim_end_matches('\0');
    if text.is_empty() {
        return None;
    }
    Some(
        text.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .take(MAX_ARTIFACT_PATH_CHARS)
            .collect(),
    )
}

/// Decode a UTF-16LE path at `offset` of `data`, at most `size` bytes long.
fn shimcache_path(data: &[u8], offset: usize, size: usize) -> Option<String> {
    if size == 0 || !size.is_multiple_of(2) {
        return None;
    }
    let bytes = data.get(offset..offset.checked_add(size)?)?;
    let read = bytes.len().min(MAX_ARTIFACT_PATH_UNITS * 2);
    let text = TextEncoding::Utf16Le.decode(&bytes[..read]);
    clean_artifact_path(&text)
}

/// A numeric registry value: a DWORD, a QWORD, or 4/8 raw bytes.
fn value_number(value: &Value) -> Option<u64> {
    if let Some(number) = value.as_u32() {
        return Some(u64::from(number));
    }
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    match *value.data.as_slice() {
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([a, b, c, d]))),
        [a, b, c, d, e, f, g, h] => Some(u64::from_le_bytes([a, b, c, d, e, f, g, h])),
        _ => None,
    }
}

/// A FILETIME stored as a QWORD (or raw 8 bytes); zero is "no time".
fn value_filetime(value: &Value) -> Option<u64> {
    if !matches!(
        value.value_type,
        RegistryType::Qword | RegistryType::Binary | RegistryType::None
    ) {
        return None;
    }
    let raw = value.data.get(..8)?;
    let mut time = [0u8; 8];
    time.copy_from_slice(raw);
    let time = u64::from_le_bytes(time);
    (time != 0).then_some(time)
}

/// A SHA-1 stored as 40 hex digits, optionally behind the `0000` prefix
/// Amcache uses, as lowercase hex.
fn normalize_sha1(text: &str) -> Option<String> {
    let text = text.trim();
    let hex = match text.len() {
        44 if text
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0000")) =>
        {
            text.get(4..)?
        }
        40 => text,
        _ => return None,
    };
    if hex.len() == 40 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parse the file records of an Amcache hive, in both layouts.
///
/// The legacy layout is `Root\File\<volume>\<id>` with numbered values (`15`
/// path, `101` SHA-1, `6` size, `11`/`12` timestamps); the Windows 10+ layout
/// is `Root\InventoryApplicationFile\<id>` with named values. Entries without
/// a path are skipped.
pub fn parse_amcache(hive: &RegistryHive) -> Vec<AmcacheEntry> {
    let mut entries = Vec::new();
    if let Some(file_key) = hive.find_key("Root\\File") {
        for volume in &file_key.subkeys {
            let items: &[Key] = if volume.subkeys.is_empty() {
                std::slice::from_ref(volume)
            } else {
                &volume.subkeys
            };
            for item in items {
                if entries.len() >= MAX_EXECUTION_ARTIFACTS {
                    return entries;
                }
                if let Some(entry) = amcache_file_entry(item) {
                    entries.push(entry);
                }
            }
        }
    }
    if let Some(inventory) = hive.find_key("Root\\InventoryApplicationFile") {
        for item in &inventory.subkeys {
            if entries.len() >= MAX_EXECUTION_ARTIFACTS {
                break;
            }
            if let Some(entry) = amcache_inventory_entry(item) {
                entries.push(entry);
            }
        }
    }
    entries
}

fn amcache_file_entry(key: &Key) -> Option<AmcacheEntry> {
    let path = key
        .value("15")
        .and_then(Value::as_string)
        .and_then(|text| clean_artifact_path(&text))?;
    Some(AmcacheEntry {
        path,
        digest: key
            .value("101")
            .and_then(Value::as_string)
            .and_then(|text| normalize_sha1(&text)),
        size: key.value("6").and_then(value_number),
        last_modified: key
            .value("11")
            .and_then(value_filetime)
            .or_else(|| key.value("17").and_then(value_filetime)),
        created: key.value("12").and_then(value_filetime),
        key_last_written: key.last_written,
        key_path: key.path.clone(),
    })
}

fn amcache_inventory_entry(key: &Key) -> Option<AmcacheEntry> {
    let path = key
        .value("LowerCaseLongPath")
        .and_then(Value::as_string)
        .and_then(|text| clean_artifact_path(&text))?;
    Some(AmcacheEntry {
        path,
        digest: key
            .value("FileId")
            .and_then(Value::as_string)
            .and_then(|text| normalize_sha1(&text)),
        size: key.value("Size").and_then(value_number),
        last_modified: None,
        created: None,
        key_last_written: key.last_written,
        key_path: key.path.clone(),
    })
}

/// The unified artifacts of an Amcache hive.
pub fn amcache_artifacts(hive: &RegistryHive) -> Vec<ExecutionArtifact> {
    parse_amcache(hive)
        .iter()
        .map(AmcacheEntry::artifact)
        .collect()
}

/// Parse a Shimcache (`AppCompatCache`) value.
///
/// The Windows 7, 8, 8.1 and 10/11 layouts are recognized by their header.
/// Entries are read while they fit and are well formed; parsing stops at the
/// first malformed entry, keeping the entries read before it.
pub fn parse_shimcache(data: &[u8]) -> Result<Vec<ExecutionArtifact>, ExecutionArtifactError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match artifact_u32(data, 0)? {
        0xBADC_0FEE => parse_shimcache_7(data),
        0x0000_0080 => parse_shimcache_8(data),
        0x30 | 0x34 | 0x35 | 0x36 => parse_shimcache_10(data),
        other => Err(ExecutionArtifactError::UnsupportedFormat(other)),
    }
}

/// Windows 7/2008 R2: a 0x80-byte header, then fixed 32-bit (32 bytes) or
/// 64-bit (48 bytes) entries whose paths live elsewhere in the value.
fn parse_shimcache_7(data: &[u8]) -> Result<Vec<ExecutionArtifact>, ExecutionArtifactError> {
    let count = artifact_u32(data, 4)? as usize;
    if data.len() < SHIMCACHE_7_HEADER_SIZE + 8 {
        return Ok(Vec::new());
    }
    // A zero DWORD after the path sizes marks the 64-bit entry layout.
    let wide = artifact_u32(data, SHIMCACHE_7_HEADER_SIZE + 4)? == 0;
    let entry_size = if wide { 48 } else { 32 };
    let available = (data.len() - SHIMCACHE_7_HEADER_SIZE) / entry_size;
    let count = count.min(available).min(MAX_EXECUTION_ARTIFACTS);
    let mut artifacts = Vec::new();
    for index in 0..count {
        let at = SHIMCACHE_7_HEADER_SIZE + index * entry_size;
        let path_size = artifact_u16(data, at)? as usize;
        let (path_offset, time_at, flags_at) = if wide {
            (artifact_u64(data, at + 8)? as usize, at + 16, at + 24)
        } else {
            (artifact_u32(data, at + 4)? as usize, at + 8, at + 16)
        };
        let timestamp = artifact_u64(data, time_at)?;
        let insert_flags = artifact_u32(data, flags_at)?;
        let Some(path) = shimcache_path(data, path_offset, path_size) else {
            continue;
        };
        artifacts.push(ExecutionArtifact {
            kind: ExecutionArtifactKind::Shimcache,
            path,
            timestamp: (timestamp != 0).then_some(timestamp),
            executed: Some(insert_flags & SHIMCACHE_EXECUTED_FLAG != 0),
            digest: None,
        });
    }
    Ok(artifacts)
}

/// Windows 8 (`00ts`) and 8.1 (`10ts`): a 0x80-byte header, then
/// variable-length entries that carry the path inside them.
fn parse_shimcache_8(data: &[u8]) -> Result<Vec<ExecutionArtifact>, ExecutionArtifactError> {
    let mut artifacts = Vec::new();
    let mut position = SHIMCACHE_8_HEADER_SIZE;
    while artifacts.len() < MAX_EXECUTION_ARTIFACTS {
        let Some(signature) = data.get(position..position.saturating_add(4)) else {
            break;
        };
        let windows_8 = signature == b"00ts";
        let windows_81 = signature == b"10ts";
        if !windows_8 && !windows_81 {
            break;
        }
        let Ok(size) = artifact_u32(data, position + 8) else {
            break;
        };
        let Some(next) = position
            .checked_add(SHIMCACHE_ENTRY_HEADER_SIZE)
            .and_then(|start| start.checked_add(size as usize))
        else {
            break;
        };
        if next > data.len() {
            break;
        }
        if let Some(artifact) = shimcache_entry_8(&data[position..next], windows_81) {
            artifacts.push(artifact);
        }
        position = next;
    }
    Ok(artifacts)
}

fn shimcache_entry_8(entry: &[u8], windows_81: bool) -> Option<ExecutionArtifact> {
    let path_size = artifact_u16(entry, SHIMCACHE_ENTRY_HEADER_SIZE).ok()? as usize;
    let path_start = SHIMCACHE_ENTRY_HEADER_SIZE + 2;
    let path = shimcache_path(entry, path_start, path_size)?;
    let mut position = path_start.checked_add(path_size)?;
    let insert_flags = artifact_u32(entry, position).ok()?;
    position += 4;
    // The shim flags are not part of the artifact.
    let _shim_flags = artifact_u32(entry, position).ok()?;
    position += 4;
    if windows_81 {
        let _unknown = artifact_u16(entry, position).ok()?;
        position += 2;
    }
    let timestamp = artifact_u64(entry, position).ok()?;
    Some(ExecutionArtifact {
        kind: ExecutionArtifactKind::Shimcache,
        path,
        timestamp: (timestamp != 0).then_some(timestamp),
        executed: Some(insert_flags & SHIMCACHE_EXECUTED_FLAG != 0),
        digest: None,
    })
}

/// Windows 10/11: the first DWORD is the offset of the first `10ts` entry;
/// entries are variable-length and carry the path inside them.
fn parse_shimcache_10(data: &[u8]) -> Result<Vec<ExecutionArtifact>, ExecutionArtifactError> {
    let mut position = artifact_u32(data, 0)? as usize;
    if position < 4 || position > data.len() {
        return Err(ExecutionArtifactError::BadEntry {
            index: 0,
            reason: "the first entry offset is outside the cache",
        });
    }
    let mut artifacts = Vec::new();
    while artifacts.len() < MAX_EXECUTION_ARTIFACTS {
        let Some(signature) = data.get(position..position.saturating_add(4)) else {
            break;
        };
        if signature != b"10ts" {
            break;
        }
        let Ok(size) = artifact_u32(data, position + 8) else {
            break;
        };
        let Some(next) = position
            .checked_add(SHIMCACHE_ENTRY_HEADER_SIZE)
            .and_then(|start| start.checked_add(size as usize))
        else {
            break;
        };
        if next > data.len() {
            break;
        }
        if let Some(artifact) = shimcache_entry_10(&data[position..next]) {
            artifacts.push(artifact);
        }
        position = next;
    }
    Ok(artifacts)
}

fn shimcache_entry_10(entry: &[u8]) -> Option<ExecutionArtifact> {
    let path_size = artifact_u16(entry, SHIMCACHE_ENTRY_HEADER_SIZE).ok()? as usize;
    let path_start = SHIMCACHE_ENTRY_HEADER_SIZE + 2;
    let path = shimcache_path(entry, path_start, path_size)?;
    let time_at = path_start.checked_add(path_size)?;
    let timestamp = artifact_u64(entry, time_at).ok()?;
    let data_size = artifact_u32(entry, time_at + 8).ok()? as usize;
    let data_start = time_at + 12;
    let data = entry
        .get(data_start..data_start.checked_add(data_size)?)
        .unwrap_or_default();
    // Windows 10/11 have no insert flag; a data slot with the executed tag is
    // the only execution marker, and its absence proves nothing.
    let executed = data
        .chunks_exact(12)
        .any(|slot| {
            u32::from_le_bytes([slot[0], slot[1], slot[2], slot[3]]) == SHIMCACHE_EXECUTED_TAG
        })
        .then_some(true);
    Some(ExecutionArtifact {
        kind: ExecutionArtifactKind::Shimcache,
        path,
        timestamp: (timestamp != 0).then_some(timestamp),
        executed,
        digest: None,
    })
}

/// Extract every Shimcache entry from a SYSTEM hive.
///
/// The binary values of every `...\Session Manager\AppCompatCache` key (and
/// the XP `AppCompatibility` key) are parsed; values that do not hold a known
/// format are skipped.
pub fn shimcache_artifacts(hive: &RegistryHive) -> Vec<ExecutionArtifact> {
    let mut artifacts = Vec::new();
    let mut values = 0usize;
    let mut stack = vec![&hive.root];
    while let Some(key) = stack.pop() {
        if artifacts.len() >= MAX_EXECUTION_ARTIFACTS || values >= MAX_SHIMCACHE_VALUES {
            break;
        }
        if key.name.eq_ignore_ascii_case("AppCompatCache")
            || key.name.eq_ignore_ascii_case("AppCompatibility")
        {
            for value in &key.values {
                if values >= MAX_SHIMCACHE_VALUES {
                    break;
                }
                if value.as_binary().is_none() {
                    continue;
                }
                values += 1;
                if let Ok(mut parsed) = parse_shimcache(&value.data) {
                    artifacts.append(&mut parsed);
                    artifacts.truncate(MAX_EXECUTION_ARTIFACTS);
                }
            }
        }
        stack.extend(key.subkeys.iter().rev());
    }
    artifacts
}

/// Parse a `RecentFileCache.bcf` file, the Windows 7 application
/// compatibility cache of recently run programs.
///
/// The file is not a hive: a 20-byte header (signature, version fields and a
/// checksum) followed by length-prefixed UTF-16LE paths. The stored checksum
/// is not verified; every length is bounds-checked and capped.
pub fn parse_recent_file_cache(
    bytes: &[u8],
) -> Result<Vec<ExecutionArtifact>, ExecutionArtifactError> {
    let header = artifact_bytes(bytes, 0, RECENT_FILE_CACHE_HEADER_SIZE)?;
    if !header.starts_with(RECENT_FILE_CACHE_SIGNATURE) {
        return Err(ExecutionArtifactError::BadSignature);
    }
    let mut artifacts = Vec::new();
    let mut position = RECENT_FILE_CACHE_HEADER_SIZE;
    while position < bytes.len() && artifacts.len() < MAX_EXECUTION_ARTIFACTS {
        let length = artifact_u32(bytes, position)? as usize;
        let start = position + 4;
        let declared = length
            .checked_mul(2)
            .ok_or(ExecutionArtifactError::TooLarge {
                what: "RecentFileCache characters",
                value: length as u64,
            })?;
        // The whole declared string must be in the input before it is read.
        artifact_bytes(bytes, start, declared)?;
        let read = declared.min(MAX_ARTIFACT_PATH_UNITS * 2);
        let text = TextEncoding::Utf16Le.decode(&bytes[start..start + read]);
        if let Some(path) = clean_artifact_path(&text) {
            artifacts.push(ExecutionArtifact {
                kind: ExecutionArtifactKind::RecentFileCache,
                path,
                timestamp: None,
                executed: None,
                digest: None,
            });
        }
        position = start + declared;
        // Some writers count the string terminator in the length, some do not.
        if !text.ends_with('\0') && artifact_u16(bytes, position) == Ok(0) {
            position += 2;
        }
    }
    Ok(artifacts)
}

/// Every execution artifact recorded in a hive: Amcache entries and Shimcache
/// entries. `RecentFileCache.bcf` is a separate file; see
/// [`parse_recent_file_cache`].
pub fn execution_artifacts(hive: &RegistryHive) -> Vec<ExecutionArtifact> {
    let mut artifacts = amcache_artifacts(hive);
    if artifacts.len() < MAX_EXECUTION_ARTIFACTS {
        artifacts.extend(shimcache_artifacts(hive));
        artifacts.truncate(MAX_EXECUTION_ARTIFACTS);
    }
    artifacts
}

/// A text summary: a line with the counts per kind, then one line per
/// artifact (see [`ExecutionArtifact::summary`]).
pub fn summarize_execution_artifacts(artifacts: &[ExecutionArtifact]) -> String {
    let mut lines = Vec::new();
    let mut header = format!("execution artifacts: {}", artifacts.len());
    let mut any_kind = false;
    for kind in [
        ExecutionArtifactKind::Amcache,
        ExecutionArtifactKind::Shimcache,
        ExecutionArtifactKind::RecentFileCache,
    ] {
        let count = artifacts
            .iter()
            .filter(|artifact| artifact.kind == kind)
            .count();
        if count == 0 {
            continue;
        }
        header.push_str(if any_kind { ", " } else { " (" });
        any_kind = true;
        header.push_str(&format!("{} {count}", kind.label()));
    }
    if any_kind {
        header.push(')');
    }
    lines.push(header);
    lines.extend(artifacts.iter().map(ExecutionArtifact::summary));
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Shellbags

/// What kind of shell item a shellbag entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShellItemType {
    /// A namespace root or GUID folder (`0x1F`).
    Root,
    /// A file system folder (`0x31`).
    Folder,
    /// A file system file (`0x32`).
    File,
    /// A drive or volume (`0x2F`).
    Drive,
    /// A network location (`0x41`, `0x42`, `0x43`).
    Network,
    /// A compressed folder or `.zip` archive.
    Zip,
    /// Any other shell item type, with its type byte.
    Unknown(u8),
}

impl ShellItemType {
    /// A short name for summaries.
    pub fn label(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Folder => "folder",
            Self::File => "file",
            Self::Drive => "drive",
            Self::Network => "network",
            Self::Zip => "zip",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// One shell item decoded from a PIDL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellItem {
    /// Display name of the item.
    pub name: String,
    /// What kind of item it is.
    pub item_type: ShellItemType,
}

/// Why a shell item could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellbagError {
    /// The data ends before the item's declared size.
    TooShort {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// The size field cannot hold even the item header.
    BadItemSize { size: u16, available: usize },
}

impl fmt::Display for ShellbagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort {
                offset,
                needed,
                available,
            } => write!(
                f,
                "unexpected end of shell item data at offset 0x{offset:X}: need {needed} bytes, have {available}"
            ),
            Self::BadItemSize { size, available } => {
                write!(
                    f,
                    "shell item size {size} is invalid for {available} bytes of data"
                )
            }
        }
    }
}

impl std::error::Error for ShellbagError {}

/// GUIDs of common shell namespace roots, as displayed.
const KNOWN_SHELL_GUIDS: &[(&str, &str)] = &[
    ("00021400-0000-0000-C000-000000000046", "Desktop"),
    ("20D04FE0-3AEA-1069-A2D8-08002B30309D", "My Computer"),
    ("208D2C60-3AEA-1069-A2D7-08002B30309D", "My Network Places"),
    ("21EC2020-3AEA-1069-A2DD-08002B30309D", "Control Panel"),
    ("450D8FBA-AD25-11D0-98A8-0800361B1103", "My Documents"),
    ("59031A47-3F72-44A7-89C5-5595FE6B30EE", "User Profile"),
    ("645FF040-5081-101B-9F08-00AA002F954E", "Recycle Bin"),
    ("871C5380-42A0-1069-A2EA-08002B30309D", "Internet Explorer"),
    ("F02C1A0D-BE21-4350-88B0-7367FC96EF3C", "Network"),
];

/// The root GUIDs that stand for network locations.
const NETWORK_SHELL_GUIDS: &[&str] = &[
    "208D2C60-3AEA-1069-A2D7-08002B30309D",
    "F02C1A0D-BE21-4350-88B0-7367FC96EF3C",
];

/// Decode the first shell item of a PIDL.
///
/// The item starts with its total size (a `u16`, header included) and a type
/// byte. The common types are decoded to a display name: namespace roots and
/// GUID folders, drives and volumes, file system folders and files, network
/// locations, and `.zip` archives. Unknown types keep their type byte. Every
/// read is bounds-checked against the item's declared size.
pub fn parse_shell_item(data: &[u8]) -> Result<ShellItem, ShellbagError> {
    let size = match data.get(..2) {
        Some(&[a, b]) => u16::from_le_bytes([a, b]) as usize,
        _ => {
            return Err(ShellbagError::TooShort {
                offset: 0,
                needed: 2,
                available: data.len(),
            });
        }
    };
    let Some(&type_byte) = data.get(2) else {
        return Err(ShellbagError::TooShort {
            offset: 2,
            needed: 3,
            available: data.len(),
        });
    };
    if size < 3 {
        return Err(ShellbagError::BadItemSize {
            size: size as u16,
            available: data.len(),
        });
    }
    let Some(item) = data.get(..size) else {
        return Err(ShellbagError::TooShort {
            offset: 0,
            needed: size,
            available: data.len(),
        });
    };
    let (name, mut item_type) = match type_byte {
        0x1F => root_shell_item(item),
        0x2F => volume_shell_item(item),
        0x31 | 0x32 => file_entry_shell_item(item, type_byte),
        0x41..=0x43 => network_shell_item(item),
        other => (format!("[0x{other:02X}]"), ShellItemType::Unknown(other)),
    };
    if matches!(item_type, ShellItemType::Folder | ShellItemType::File)
        && name.to_ascii_lowercase().ends_with(".zip")
    {
        item_type = ShellItemType::Zip;
    }
    Ok(ShellItem { name, item_type })
}

/// A root folder item: a GUID namespace folder or a named root.
fn root_shell_item(item: &[u8]) -> (String, ShellItemType) {
    if item.get(4) == Some(&0x50)
        && let Some(guid) = item.get(6..22).and_then(format_guid)
    {
        let name = known_shell_guid(&guid)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{{{guid}}}"));
        let item_type = if NETWORK_SHELL_GUIDS.contains(&guid.as_str()) {
            ShellItemType::Network
        } else {
            ShellItemType::Root
        };
        return (name, item_type);
    }
    let name = utf16_name(item, 14)
        .or_else(|| ascii_name(item, 4))
        .unwrap_or_else(|| "Desktop".to_string());
    (name, ShellItemType::Root)
}

/// A drive or volume item. Newer items keep a UTF-16 name at offset 14;
/// older ones an ASCII path right after the type byte.
fn volume_shell_item(item: &[u8]) -> (String, ShellItemType) {
    let ascii = ascii_name(item, 3);
    let name = match ascii {
        Some(name) if name.chars().count() > 1 => Some(name),
        other => utf16_name(item, 14).or(other),
    };
    (
        name.unwrap_or_else(|| "Drive".to_string()),
        ShellItemType::Drive,
    )
}

/// A file system entry: 14-byte header, the ASCII short name, then the
/// UTF-16 long name.
fn file_entry_shell_item(item: &[u8], type_byte: u8) -> (String, ShellItemType) {
    let short = ascii_name(item, 14);
    let long_start = short
        .as_ref()
        .map_or(14, |name| 14 + name.chars().count() + 1);
    let name = utf16_name(item, long_start)
        .or(short)
        .unwrap_or_else(|| "[file]".to_string());
    let item_type = if type_byte == 0x31 {
        ShellItemType::Folder
    } else {
        ShellItemType::File
    };
    (name, item_type)
}

/// A network location item: its UTF-16 name follows the 5-byte header.
fn network_shell_item(item: &[u8]) -> (String, ShellItemType) {
    let name = utf16_name(item, 5)
        .or_else(|| utf16_name(item, 14))
        .or_else(|| ascii_name(item, 5))
        .unwrap_or_else(|| "Network".to_string());
    (name, ShellItemType::Network)
}

/// A NUL-terminated single-byte name at `offset`, read as Latin-1.
fn ascii_name(item: &[u8], offset: usize) -> Option<String> {
    let bytes = item.get(offset..)?;
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let text: String = bytes.get(..end)?.iter().map(|&byte| byte as char).collect();
    clean_shell_name(&text)
}

/// A NUL-terminated UTF-16LE name at `offset`, or the first
/// [`MAX_SHELLBAG_PATH_CHARS`] units of an unterminated one.
fn utf16_name(item: &[u8], offset: usize) -> Option<String> {
    let bytes = item.get(offset..)?;
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return clean_shell_name(&String::from_utf16_lossy(&units));
        }
        if units.len() >= MAX_SHELLBAG_PATH_CHARS {
            return clean_shell_name(&String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }
    None
}

/// Trim NUL padding, drop empty strings, reject control characters and
/// undecodable units, and cap the length, so a hostile hive cannot produce
/// unbounded or multi-line text.
fn clean_shell_name(text: &str) -> Option<String> {
    let text = text.trim_end_matches('\0');
    if text.is_empty() || text.chars().any(|c| c.is_control() || c == '\u{FFFD}') {
        return None;
    }
    Some(text.chars().take(MAX_SHELLBAG_PATH_CHARS).collect())
}

/// A GUID as displayed, from the mixed-endian bytes of a shell item.
fn format_guid(bytes: &[u8]) -> Option<String> {
    let bytes = bytes.get(..16)?;
    let data1 = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?);
    let data2 = u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?);
    let data3 = u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?);
    let tail: [u8; 8] = bytes.get(8..16)?.try_into().ok()?;
    Some(format!(
        "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7]
    ))
}

fn known_shell_guid(guid: &str) -> Option<&'static str> {
    KNOWN_SHELL_GUIDS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(guid))
        .map(|&(_, name)| name)
}

/// One shellbag entry: a shell item with its place in the BagMRU tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellbagEntry {
    /// Resolved path: the names of the BagMRU ancestors and this item.
    pub path: String,
    /// Name of this shell item.
    pub name: String,
    pub item_type: ShellItemType,
    /// Position in the parent key's MRU order; 0 is the most recent.
    pub mru: u32,
    /// FILETIME (100 ns units since 1601-01-01 UTC) of the item's key.
    pub last_write: u64,
    /// Source hive, inferred from the key path: `NTUSER.DAT` or `UsrClass.dat`.
    pub hive: String,
}

impl ShellbagEntry {
    /// One text line describing the entry, with the timestamp if present.
    pub fn summary(&self) -> String {
        let mut line = format!("{} {} mru={}", self.hive, self.item_type.label(), self.mru);
        if self.last_write != 0 {
            line.push_str(&format!(" time={}", self.last_write));
        }
        line.push(' ');
        line.push_str(&self.path);
        line
    }
}

/// Every shellbag entry in a hive.
///
/// `BagMRU` keys are walked as a tree: the numbered values of a key are shell
/// items (PIDLs), its numbered subkeys continue the path of the matching item,
/// and `MRUListEx` gives the MRU order. The path is the chain of item names
/// from the root. `Bags` keys are scanned for binary values holding a known
/// shell item; those have no parent chain, so their own name is their path.
/// Entries, path length, MRU indices and depth are capped; values that do not
/// decode are skipped.
pub fn shellbags(hive: &RegistryHive) -> Vec<ShellbagEntry> {
    let mut entries = Vec::new();
    let mut stack = vec![&hive.root];
    while let Some(key) = stack.pop() {
        if entries.len() >= MAX_SHELLBAG_ENTRIES {
            break;
        }
        if key.name.eq_ignore_ascii_case("BagMRU") {
            let hive_name = shellbag_hive_name(&key.path);
            collect_bagmru(key, "", hive_name, 0, &mut entries);
        } else if key.name.eq_ignore_ascii_case("Bags") {
            let hive_name = shellbag_hive_name(&key.path);
            collect_bags(key, hive_name, 0, &mut entries);
        }
        stack.extend(key.subkeys.iter().rev());
    }
    entries
}

fn collect_bagmru(
    key: &Key,
    parent_path: &str,
    hive: &'static str,
    depth: usize,
    entries: &mut Vec<ShellbagEntry>,
) {
    if depth >= MAX_SHELLBAG_DEPTH || entries.len() >= MAX_SHELLBAG_ENTRIES {
        return;
    }
    for (rank, index) in shellbag_indices(key).into_iter().enumerate() {
        if entries.len() >= MAX_SHELLBAG_ENTRIES {
            return;
        }
        let Some(value) = numbered_value(key, index) else {
            continue;
        };
        let Ok(item) = parse_shell_item(&value.data) else {
            continue;
        };
        let path = cap_shellbag_path(shellbag_join(parent_path, &item.name));
        let subkey = numbered_subkey(key, index);
        entries.push(ShellbagEntry {
            path: path.clone(),
            name: item.name,
            item_type: item.item_type,
            mru: rank.min(u32::MAX as usize) as u32,
            last_write: subkey.map_or(key.last_written, |subkey| subkey.last_written),
            hive: hive.to_string(),
        });
        if let Some(subkey) = subkey {
            collect_bagmru(subkey, &path, hive, depth + 1, entries);
        }
    }
}

fn collect_bags(key: &Key, hive: &'static str, depth: usize, entries: &mut Vec<ShellbagEntry>) {
    if depth >= MAX_SHELLBAG_DEPTH || entries.len() >= MAX_SHELLBAG_ENTRIES {
        return;
    }
    for (rank, index) in shellbag_indices(key).into_iter().enumerate() {
        if entries.len() >= MAX_SHELLBAG_ENTRIES {
            return;
        }
        let Some(value) = numbered_value(key, index) else {
            continue;
        };
        if value.as_binary().is_none() {
            continue;
        }
        let Ok(item) = parse_shell_item(&value.data) else {
            continue;
        };
        if matches!(item.item_type, ShellItemType::Unknown(_)) {
            continue;
        }
        entries.push(ShellbagEntry {
            path: cap_shellbag_path(item.name.clone()),
            name: item.name,
            item_type: item.item_type,
            mru: rank.min(u32::MAX as usize) as u32,
            last_write: key.last_written,
            hive: hive.to_string(),
        });
    }
    for subkey in &key.subkeys {
        collect_bags(subkey, hive, depth + 1, entries);
    }
}

/// The numbered child indices of a shellbag key: the MRU list order first,
/// then every remaining numbered value or subkey in ascending order.
fn shellbag_indices(key: &Key) -> Vec<u32> {
    let mut indices = shellbag_mru_order(key);
    let seen: HashSet<u32> = indices.iter().copied().collect();
    let mut rest: Vec<u32> = key
        .values
        .iter()
        .filter_map(|value| value.name.parse::<u32>().ok())
        .chain(
            key.subkeys
                .iter()
                .filter_map(|subkey| subkey.name.parse::<u32>().ok()),
        )
        .filter(|index| !seen.contains(index))
        .collect();
    rest.sort_unstable();
    rest.dedup();
    indices.extend(rest);
    indices
}

/// The `MRUListEx` order of a key, without repeats, up to the terminator
/// (`0xFFFFFFFF`) or the cap.
fn shellbag_mru_order(key: &Key) -> Vec<u32> {
    let Some(value) = key.value("MRUListEx") else {
        return Vec::new();
    };
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    for chunk in value.data.chunks_exact(4) {
        if order.len() >= MAX_SHELLBAG_MRU_ENTRIES {
            break;
        }
        let index = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if index == u32::MAX {
            break;
        }
        if seen.insert(index) {
            order.push(index);
        }
    }
    order
}

fn numbered_value(key: &Key, index: u32) -> Option<&Value> {
    key.values
        .iter()
        .find(|value| value.name.parse::<u32>().ok() == Some(index))
}

fn numbered_subkey(key: &Key, index: u32) -> Option<&Key> {
    key.subkeys
        .iter()
        .find(|subkey| subkey.name.parse::<u32>().ok() == Some(index))
}

/// The hive a BagMRU/Bags key came from: `UsrClass.dat` keeps its keys under
/// `Local Settings`, `NTUSER.DAT` does not.
fn shellbag_hive_name(key_path: &str) -> &'static str {
    let usrclass = key_path
        .split(['\\', '/'])
        .any(|part| part.eq_ignore_ascii_case("Local Settings"));
    if usrclass {
        "UsrClass.dat"
    } else {
        "NTUSER.DAT"
    }
}

fn cap_shellbag_path(path: String) -> String {
    if path.len() <= MAX_SHELLBAG_PATH_CHARS {
        return path;
    }
    path.chars().take(MAX_SHELLBAG_PATH_CHARS).collect()
}

/// Join a shellbag path without doubling the separator: drive names end with
/// a backslash (`C:\`) and network names start with one (`\\server`).
fn shellbag_join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        return name.to_string();
    }
    if name.is_empty() {
        return parent.to_string();
    }
    if parent.ends_with('\\') || name.starts_with('\\') {
        format!("{parent}{name}")
    } else {
        format!("{parent}\\{name}")
    }
}

/// A text summary: a line with the count per item type, then one line per
/// entry (see [`ShellbagEntry::summary`]).
pub fn summarize_shellbags(entries: &[ShellbagEntry]) -> String {
    let mut lines = Vec::new();
    let mut header = format!("shellbags: {}", entries.len());
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for entry in entries {
        let label = entry.item_type.label();
        match counts.iter_mut().find(|(name, _)| *name == label) {
            Some((_, count)) => *count += 1,
            None => counts.push((label, 1)),
        }
    }
    for (position, (label, count)) in counts.iter().enumerate() {
        header.push_str(if position == 0 { " (" } else { ", " });
        header.push_str(&format!("{label} {count}"));
    }
    if !counts.is_empty() {
        header.push(')');
    }
    lines.push(header);
    lines.extend(entries.iter().map(ShellbagEntry::summary));
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Credential stores: boot key, SAM accounts and LSA secrets.
// ---------------------------------------------------------------------------

/// Cap on the accounts extracted from one SAM hive.
pub const MAX_SAM_ACCOUNTS: usize = 100_000;
/// Cap on the secrets (current and old values) extracted from one SECURITY
/// hive.
pub const MAX_LSA_SECRETS: usize = 100_000;
/// Cap on the decrypted data kept for one LSA secret.
pub const MAX_SECRET_DATA: usize = 1 << 20;
/// Cap on characters kept for one account or secret text.
const MAX_SECRET_TEXT: usize = 32_768;
/// Cap on the LSA keys read from one key stream.
const MAX_LSA_KEYS: usize = 64;
/// The header of a user's `V` value; its variable data offsets start here.
const USER_V_DATA_OFFSET: usize = 0xCC;
/// Rounds of the SHA-256 key derivation of LSA key material.
const LSA_HASH_ROUNDS: usize = 1000;

/// The permutation that descrambles the boot key: with the class names of
/// `JD`, `Skew1`, `GBG` and `Data` concatenated, descrambled byte `i` is
/// scrambled byte `BOOT_KEY_PERMUTATION[i]` (Moyix, "SysKey and the SAM";
/// impacket).
const BOOT_KEY_PERMUTATION: [usize; 16] = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];

/// Constants mixed with the boot key and the SAM salt to derive the hashed
/// boot key and the hash RC4 keys. The NUL terminators are part of them.
const SAM_HBKEY_QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const SAM_HBKEY_DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
const SAM_NT_PASSWORD: &[u8] = b"NTPASSWORD\0";
const SAM_LM_PASSWORD: &[u8] = b"LMPASSWORD\0";

/// One local account of a SAM hive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamAccount {
    /// Relative identifier, from the type of the `Users\Names\<user>` value.
    pub rid: u32,
    /// Account name from the `V` value, or the `Names` subkey name.
    pub name: String,
    /// Full name from the `V` value.
    pub full_name: String,
    /// Comment from the `V` value.
    pub comment: String,
    /// LM hash, decrypted when the boot key is available.
    pub lm_hash: Option<[u8; 16]>,
    /// NT hash, decrypted when the boot key is available.
    pub nt_hash: Option<[u8; 16]>,
    /// `USER_ACCOUNT_*` control flags from the `F` value.
    pub flags: u32,
    /// FILETIME (100 ns units since 1601-01-01 UTC) of the last logon.
    pub last_login: Option<u64>,
    /// FILETIME of the last password change.
    pub password_set: Option<u64>,
}

impl SamAccount {
    /// Whether the account is disabled (`USER_ACCOUNT_DISABLED`).
    pub fn is_disabled(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    /// The LM hash as lowercase hex.
    pub fn lm_hash_hex(&self) -> Option<String> {
        self.lm_hash.as_ref().map(|hash| hex_string(hash))
    }

    /// The NT hash as lowercase hex.
    pub fn nt_hash_hex(&self) -> Option<String> {
        self.nt_hash.as_ref().map(|hash| hex_string(hash))
    }

    /// One text line; hashes are `<redacted>` unless `reveal` is set.
    pub fn summary(&self, reveal: bool) -> String {
        let state = if self.is_disabled() {
            "disabled"
        } else {
            "enabled"
        };
        let mut line = format!(
            "{} (RID {}) flags=0x{:04X} {state}",
            self.name, self.rid, self.flags,
        );
        if let Some(time) = self.last_login {
            line.push_str(&format!(" last_login={time}"));
        }
        if let Some(time) = self.password_set {
            line.push_str(&format!(" password_set={time}"));
        }
        line.push_str(&format!(
            " LM={} NT={}",
            hash_text(self.lm_hash.as_ref(), reveal),
            hash_text(self.nt_hash.as_ref(), reveal)
        ));
        line
    }
}

/// One LSA secret of a SECURITY hive, decrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsaSecret {
    /// Name of the secret key under `Policy\Secrets`.
    pub name: String,
    /// Whether this is the `OldVal` history copy.
    pub history: bool,
    /// Decrypted secret bytes, capped to [`MAX_SECRET_DATA`].
    pub data: Vec<u8>,
}

impl LsaSecret {
    /// The secret as UTF-16LE text when it is printable text.
    pub fn text(&self) -> Option<String> {
        if self.data.len() < 2 || !self.data.len().is_multiple_of(2) {
            return None;
        }
        let text = TextEncoding::Utf16Le.decode(&self.data);
        let text = text.trim_end_matches('\0');
        if text.is_empty() || text.chars().any(|c| c.is_control() || c == '\u{FFFD}') {
            return None;
        }
        Some(text.chars().take(MAX_SECRET_TEXT).collect())
    }

    /// The secret bytes as lowercase hex.
    pub fn hex(&self) -> String {
        hex_string(&self.data)
    }

    /// One text line: the name, then the text or hex form of the value.
    pub fn summary(&self) -> String {
        let history = if self.history { " (history)" } else { "" };
        match self.text() {
            Some(text) => format!("{}{history}: text: {text}", self.name),
            None => format!("{}{history}: hex: {}", self.name, self.hex()),
        }
    }
}

/// Why the boot key could not be derived from a hive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// A key the derivation needs is not in the hive.
    MissingKey(&'static str),
    /// A value the derivation needs is not in its key.
    MissingValue {
        key: &'static str,
        name: &'static str,
    },
    /// A value is too short for its structure.
    TooShort {
        name: &'static str,
        needed: usize,
        available: usize,
    },
    /// A value does not have the expected shape.
    BadValue {
        name: &'static str,
        reason: &'static str,
    },
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey(key) => write!(f, "missing registry key: {key}"),
            Self::MissingValue { key, name } => write!(f, "missing value {name} in {key}"),
            Self::TooShort {
                name,
                needed,
                available,
            } => write!(
                f,
                "{name} is too short: need {needed} bytes, have {available}"
            ),
            Self::BadValue { name, reason } => write!(f, "{name} is invalid: {reason}"),
        }
    }
}

impl std::error::Error for SecretError {}

/// Derive the Windows boot key (syskey) from a SYSTEM hive.
///
/// The boot key lives in the class names of the `JD`, `Skew1`, `GBG` and
/// `Data` subkeys of `ControlSetXXX\Control\Lsa`, as UTF-16 hex strings; this
/// parser does not expose key class names, so the same-named values of the
/// `Lsa` key are read instead. Their hex digits are concatenated and
/// descrambled with the documented permutation. `ControlSetXXX` is the set
/// named by `Select\Current` (or `Select\Default`), falling back to the first
/// `ControlSet` subkey.
///
/// The boot key decrypts SAM hashes and LSA secrets.
pub fn boot_key(hive: &RegistryHive) -> Result<[u8; 16], SecretError> {
    let control_set = control_set_name(hive)?;
    let lsa_path = format!("{control_set}\\Control\\Lsa");
    let lsa = hive
        .find_key(&lsa_path)
        .ok_or(SecretError::MissingKey("ControlSet\\Control\\Lsa"))?;
    let mut scrambled = Vec::with_capacity(16);
    for name in ["JD", "Skew1", "GBG", "Data"] {
        let value = lsa.value(name).ok_or(SecretError::MissingValue {
            key: "Control\\Lsa",
            name,
        })?;
        scrambled.extend_from_slice(&value_hex(value, "boot key")?);
    }
    if scrambled.len() != 16 {
        return Err(SecretError::BadValue {
            name: "boot key",
            reason: "expected 32 hex digits",
        });
    }
    let mut key = [0u8; 16];
    for (index, source) in BOOT_KEY_PERMUTATION.iter().enumerate() {
        key[index] = scrambled[*source];
    }
    Ok(key)
}

/// The accounts of a SAM hive.
///
/// The boot key is taken from the same hive when it holds a SYSTEM control
/// set (a merged hive); without one the account metadata is still returned,
/// with `lm_hash` and `nt_hash` unset. Use [`sam_accounts_with_boot_key`]
/// when the SYSTEM and SAM hives are separate files.
pub fn sam_accounts(hive: &RegistryHive) -> Vec<SamAccount> {
    let hashed = boot_key(hive)
        .ok()
        .and_then(|boot_key| sam_hashed_boot_key(hive, &boot_key));
    collect_sam_accounts(hive, hashed.as_ref())
}

/// The accounts of a SAM hive, with the boot key of its SYSTEM hive.
pub fn sam_accounts_with_boot_key(hive: &RegistryHive, boot_key: &[u8; 16]) -> Vec<SamAccount> {
    let hashed = sam_hashed_boot_key(hive, boot_key);
    collect_sam_accounts(hive, hashed.as_ref())
}

/// The LSA secrets of a SECURITY hive.
///
/// The boot key is taken from the same hive when it holds a SYSTEM control
/// set (a merged hive); without one nothing can be decrypted and the result
/// is empty. Use [`lsa_secrets_with_boot_key`] when the SYSTEM and SECURITY
/// hives are separate files.
pub fn lsa_secrets(hive: &RegistryHive) -> Vec<LsaSecret> {
    match boot_key(hive) {
        Ok(boot_key) => lsa_secrets_with_boot_key(hive, &boot_key),
        Err(_) => Vec::new(),
    }
}

/// The LSA secrets of a SECURITY hive, with the boot key of its SYSTEM hive.
///
/// Every `Policy\Secrets\<name>` key contributes its `CurrVal` and, when
/// present, its `OldVal` (marked as history). The LSA key is read from
/// `Policy\PolEKList` when present (Vista and later) or from
/// `Policy\PolSecretEncryptionKey` (older systems).
pub fn lsa_secrets_with_boot_key(hive: &RegistryHive, boot_key: &[u8; 16]) -> Vec<LsaSecret> {
    let Some(keys) = lsa_key_set(hive, boot_key) else {
        return Vec::new();
    };
    let Some(secrets) = hive.find_key("Policy\\Secrets") else {
        return Vec::new();
    };
    let mut extracted = Vec::new();
    for secret_key in &secrets.subkeys {
        for (value_name, history) in [("CurrVal", false), ("OldVal", true)] {
            if extracted.len() >= MAX_LSA_SECRETS {
                return extracted;
            }
            let Some(value_key) = secret_key
                .subkeys
                .iter()
                .find(|subkey| subkey.name.eq_ignore_ascii_case(value_name))
            else {
                continue;
            };
            let Some(value) = value_key.value("") else {
                continue;
            };
            if value.data.is_empty() {
                continue;
            }
            let Some(mut data) = decrypt_lsa_secret(&value.data, &keys) else {
                continue;
            };
            data.truncate(MAX_SECRET_DATA);
            extracted.push(LsaSecret {
                name: secret_key.name.clone(),
                history,
                data,
            });
        }
    }
    extracted
}

/// A text summary of SAM accounts and LSA secrets.
///
/// The first line counts them; then one line per account (see
/// [`SamAccount::summary`]) and one per secret. Hashes and secret values are
/// printed as `<redacted>` unless `reveal` is set.
pub fn hash_summary(accounts: &[SamAccount], secrets: &[LsaSecret], reveal: bool) -> String {
    let mut lines = vec![format!(
        "secrets: {} ({} SAM accounts, {} LSA secrets)",
        accounts.len() + secrets.len(),
        accounts.len(),
        secrets.len()
    )];
    lines.extend(accounts.iter().map(|account| account.summary(reveal)));
    for secret in secrets {
        let history = if secret.history { " (history)" } else { "" };
        if reveal {
            lines.push(secret.summary());
        } else {
            lines.push(format!("{}{history}: <redacted>", secret.name));
        }
    }
    lines.join("\n")
}

fn hash_text(hash: Option<&[u8; 16]>, reveal: bool) -> String {
    match hash {
        Some(hash) if reveal => hex_string(hash),
        Some(_) => "<redacted>".to_string(),
        None => "-".to_string(),
    }
}

fn hex_string(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(data.len() * 2);
    for byte in data {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The control set named by `Select\Current` (or `Select\Default`), or the
/// first `ControlSet` subkey.
fn control_set_name(hive: &RegistryHive) -> Result<String, SecretError> {
    let selected = hive
        .find_value("Select", "Current")
        .and_then(Value::as_u32)
        .or_else(|| hive.find_value("Select", "Default").and_then(Value::as_u32));
    if let Some(current) = selected {
        let name = format!("ControlSet{current:03}");
        if hive.find_key(&name).is_some() {
            return Ok(name);
        }
    }
    hive.root
        .subkeys
        .iter()
        .map(|key| key.name.as_str())
        .find(|name| is_control_set_name(name))
        .map(str::to_string)
        .ok_or(SecretError::MissingKey("ControlSet"))
}

fn is_control_set_name(name: &str) -> bool {
    match (name.get(..10), name.get(10..)) {
        (Some(prefix), Some(digits)) => {
            prefix.eq_ignore_ascii_case("ControlSet")
                && !digits.is_empty()
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// A value as text: strings are decoded as UTF-16, other types from their raw
/// bytes (UTF-16 when they look like it, Latin-1 otherwise), trimmed.
fn value_text(value: &Value) -> String {
    let text = match value.value_type {
        RegistryType::Sz | RegistryType::ExpandSz => utf16z(&value.data),
        _ => raw_text(&value.data),
    };
    text.trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_string()
}

fn raw_text(data: &[u8]) -> String {
    if data.len() >= 2
        && data.len().is_multiple_of(2)
        && data.chunks_exact(2).all(|pair| pair[1] == 0)
    {
        TextEncoding::Utf16Le.decode(data)
    } else {
        TextEncoding::Latin1.decode(data)
    }
}

/// The hex digits of a value as bytes.
fn value_hex(value: &Value, name: &'static str) -> Result<Vec<u8>, SecretError> {
    let text = value_text(value);
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if digits.is_empty()
        || !digits.len().is_multiple_of(2)
        || !digits.iter().all(u8::is_ascii_hexdigit)
    {
        return Err(SecretError::BadValue {
            name,
            reason: "not a hex string",
        });
    }
    Ok(digits
        .chunks_exact(2)
        .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
        .collect())
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => byte - b'A' + 10,
    }
}

fn collect_sam_accounts(
    hive: &RegistryHive,
    hashed_boot_key: Option<&[u8; 32]>,
) -> Vec<SamAccount> {
    let Some(names) = hive.find_key("SAM\\Domains\\Account\\Users\\Names") else {
        return Vec::new();
    };
    let Some(users) = hive.find_key("SAM\\Domains\\Account\\Users") else {
        return Vec::new();
    };
    let mut accounts = Vec::new();
    for name_key in &names.subkeys {
        if accounts.len() >= MAX_SAM_ACCOUNTS {
            break;
        }
        let Some(rid) = name_key.value("").and_then(names_value_rid) else {
            continue;
        };
        if accounts
            .iter()
            .any(|account: &SamAccount| account.rid == rid)
        {
            continue;
        }
        let Some(user_key) = users
            .subkeys
            .iter()
            .find(|key| u32::from_str_radix(&key.name, 16).ok() == Some(rid))
        else {
            continue;
        };
        if let Some(account) = sam_account(user_key, rid, &name_key.name, hashed_boot_key) {
            accounts.push(account);
        }
    }
    accounts
}

/// The RID of a `Users\Names\<user>` default value: its type code, as Windows
/// stores it, or its first four data bytes.
fn names_value_rid(value: &Value) -> Option<u32> {
    match value.value_type {
        RegistryType::Other(raw) if raw != 0 => Some(raw),
        _ => {
            let rid = read_u32(&value.data, 0).ok()?;
            (rid != 0).then_some(rid)
        }
    }
}

fn sam_account(
    key: &Key,
    rid: u32,
    names_name: &str,
    hashed_boot_key: Option<&[u8; 32]>,
) -> Option<SamAccount> {
    let f = &key.value("F")?.data;
    let v = &key.value("V")?.data;
    let name = v_text(v, 0x0C)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| names_name.to_string());
    Some(SamAccount {
        rid,
        name,
        full_name: v_text(v, 0x18).unwrap_or_default(),
        comment: v_text(v, 0x24).unwrap_or_default(),
        lm_hash: hashed_boot_key.and_then(|key| sam_hash(v, 0x9C, key, rid, SAM_LM_PASSWORD)),
        nt_hash: hashed_boot_key.and_then(|key| sam_hash(v, 0xA8, key, rid, SAM_NT_PASSWORD)),
        flags: read_u32(f, 0x38).unwrap_or(0),
        last_login: read_u64(f, 0x08).ok().filter(|time| *time != 0),
        password_set: read_u64(f, 0x18).ok().filter(|time| *time != 0),
    })
}

/// A UTF-16 string of a `V` value: descriptor `offset, length` at
/// `descriptor`, data at `USER_V_DATA_OFFSET + offset`.
fn v_text(v: &[u8], descriptor: usize) -> Option<String> {
    let offset = read_u32(v, descriptor).ok()? as usize;
    let length = read_u32(v, descriptor + 4).ok()? as usize;
    if length == 0 {
        return None;
    }
    let start = USER_V_DATA_OFFSET.checked_add(offset)?;
    let end = start
        .checked_add(length)?
        .min(v.len())
        .min(start.saturating_add(MAX_SECRET_TEXT * 2));
    let data = v.get(start..end)?;
    let text = TextEncoding::Utf16Le.decode(data);
    let text = text.trim_end_matches('\0');
    if text.is_empty() {
        return None;
    }
    Some(text.chars().take(MAX_SECRET_TEXT).collect())
}

/// Decrypt one SAM hash field: RC4 with a key from the hashed boot key, the
/// RID and the hash's password constant (or AES-CBC for new-style hashes),
/// then DES-ECB with the two keys derived from the RID ([MS-SAMR] 2.2.11.1).
fn sam_hash(
    v: &[u8],
    descriptor: usize,
    hashed_boot_key: &[u8; 32],
    rid: u32,
    constant: &[u8],
) -> Option<[u8; 16]> {
    let offset = read_u32(v, descriptor).ok()? as usize;
    let length = read_u32(v, descriptor + 4).ok()? as usize;
    if offset == 0 || length == 0 {
        return None;
    }
    let start = USER_V_DATA_OFFSET.checked_add(offset)?;
    let end = start.checked_add(length)?.min(v.len());
    let blob = v.get(start..end)?;
    let revision = read_u16(blob, 2).ok()?;
    let key = match revision {
        1 => {
            let encrypted = read_bytes(blob, 4, 16).ok()?;
            let mut material = Vec::with_capacity(16 + 4 + constant.len());
            material.extend_from_slice(&hashed_boot_key[..16]);
            material.extend_from_slice(&rid.to_le_bytes());
            material.extend_from_slice(constant);
            rc4(&md5(&material), encrypted)
        }
        2 => {
            let salt: [u8; 16] = read_bytes(blob, 8, 16).ok()?.try_into().ok()?;
            let mut data = blob.get(24..)?.to_vec();
            data.truncate(data.len() / 16 * 16);
            if data.is_empty() {
                return None;
            }
            aes_cbc_decrypt(&hashed_boot_key[..16], &salt, &mut data)?;
            data.truncate(16);
            data
        }
        _ => return None,
    };
    let (key1, key2) = rid_des_keys(rid);
    let cipher1 = DesEcb::new(&key1)?;
    let cipher2 = DesEcb::new(&key2)?;
    let mut block1: [u8; 8] = key.get(..8)?.try_into().ok()?;
    let mut block2: [u8; 8] = key.get(8..16)?.try_into().ok()?;
    cipher1.decrypt(&mut block1);
    cipher2.decrypt(&mut block2);
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&block1);
    plain[8..].copy_from_slice(&block2);
    Some(plain)
}

/// The 32-byte hashed boot key of a SAM hive's `Domains\Account\F` value.
fn sam_hashed_boot_key(hive: &RegistryHive, boot_key: &[u8; 16]) -> Option<[u8; 32]> {
    let f = &hive.find_value("SAM\\Domains\\Account", "F")?.data;
    match read_u32(f, 0x68).ok()? {
        1 => {
            let salt = f.get(0x70..0x80)?;
            let encrypted = f.get(0x80..0xA0)?;
            let mut material =
                Vec::with_capacity(16 + SAM_HBKEY_QWERTY.len() + 16 + SAM_HBKEY_DIGITS.len());
            material.extend_from_slice(salt);
            material.extend_from_slice(SAM_HBKEY_QWERTY);
            material.extend_from_slice(boot_key);
            material.extend_from_slice(SAM_HBKEY_DIGITS);
            let plain = rc4(&md5(&material), encrypted);
            let hashed: [u8; 32] = plain.get(..32)?.try_into().ok()?;
            let mut check = Vec::with_capacity(64);
            check.extend_from_slice(&hashed[..16]);
            check.extend_from_slice(SAM_HBKEY_DIGITS);
            check.extend_from_slice(&hashed[..16]);
            check.extend_from_slice(SAM_HBKEY_QWERTY);
            (hashed[16..] == md5(&check)[..]).then_some(hashed)
        }
        2 => {
            let data_len = read_u32(f, 0x74).ok()? as usize;
            let salt: [u8; 16] = f.get(0x78..0x88)?.try_into().ok()?;
            let data_end = 0x88usize.checked_add(data_len)?;
            let mut data = f.get(0x88..data_end)?.to_vec();
            data.truncate(data.len() / 16 * 16);
            if data.is_empty() {
                return None;
            }
            aes_cbc_decrypt(boot_key, &salt, &mut data)?;
            let mut hashed = [0u8; 32];
            let kept = data.len().min(hashed.len());
            hashed[..kept].copy_from_slice(&data[..kept]);
            Some(hashed)
        }
        _ => None,
    }
}

/// The two DES keys of a RID ([MS-SAMR] 2.2.11.1.3), expanded from 7 to 8
/// bytes.
fn rid_des_keys(rid: u32) -> ([u8; 8], [u8; 8]) {
    let bytes = rid.to_le_bytes();
    let first = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1], bytes[2],
    ];
    let second = [
        bytes[3], bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1],
    ];
    (transform_key(&first), transform_key(&second))
}

/// Expand a 7-byte DES key material to 8 bytes, as pwdump does; the parity
/// bits are dropped by the key schedule anyway.
fn transform_key(input: &[u8; 7]) -> [u8; 8] {
    let mut key = [
        input[0] >> 1,
        ((input[0] & 0x01) << 6) | (input[1] >> 2),
        ((input[1] & 0x03) << 5) | (input[2] >> 3),
        ((input[2] & 0x07) << 4) | (input[3] >> 4),
        ((input[3] & 0x0F) << 3) | (input[4] >> 5),
        ((input[4] & 0x1F) << 2) | (input[5] >> 6),
        ((input[5] & 0x3F) << 1) | (input[6] >> 7),
        input[6] & 0x7F,
    ];
    for byte in &mut key {
        *byte <<= 1;
    }
    key
}

/// The LSA key material of a SECURITY hive: a key stream (Vista and later)
/// or one legacy key.
enum LsaKeySet {
    Nt6 {
        current: [u8; 16],
        keys: Vec<([u8; 16], Vec<u8>)>,
    },
    Nt5([u8; 16]),
}

/// The LSA key set: `Policy\PolEKList` when present, else
/// `Policy\PolSecretEncryptionKey`.
fn lsa_key_set(hive: &RegistryHive, boot_key: &[u8; 16]) -> Option<LsaKeySet> {
    if let Some(value) = hive.find_value("Policy\\PolEKList", "") {
        let (_, secret) = nt6_decrypt(&value.data, boot_key)?;
        // NT6_SYSTEM_KEYS: type, current key id, type, count, then keys of
        // `KeyId, KeyType, KeySize, Key`.
        let current: [u8; 16] = secret.get(4..20)?.try_into().ok()?;
        let count = read_u32(&secret, 24).ok()? as usize;
        let mut keys = Vec::new();
        let mut offset = 28usize;
        for _ in 0..count.min(MAX_LSA_KEYS) {
            let key_id: [u8; 16] = secret
                .get(offset..offset.checked_add(16)?)?
                .try_into()
                .ok()?;
            let size = read_u32(&secret, offset + 20).ok()? as usize;
            let start = offset.checked_add(24)?;
            let end = start.checked_add(size)?;
            keys.push((key_id, secret.get(start..end)?.to_vec()));
            offset = end;
        }
        if keys.is_empty() {
            return None;
        }
        return Some(LsaKeySet::Nt6 { current, keys });
    }
    let value = hive.find_value("Policy\\PolSecretEncryptionKey", "")?;
    let data = &value.data;
    // NT5_SYSTEM_KEYS: three keys, then the 16-byte lazy IV at offset 60.
    let lazy_iv = data.get(60..76)?;
    let digest = md5_repeated(boot_key, lazy_iv, LSA_HASH_ROUNDS);
    let plain = rc4(&digest, data.get(12..60)?);
    let key: [u8; 16] = plain.get(16..32)?.try_into().ok()?;
    Some(LsaKeySet::Nt5(key))
}

/// Decrypt one `NT6_HARD_SECRET` value with `key` (the boot key or an LSA
/// key). The AES key is SHA-256 over the key and the 32-byte IV, repeated a
/// thousand times; the payload is AES-256 in ECB mode ([MS-LSAD] 5.1.2).
/// Returns the key id of the blob and its clear secret.
fn nt6_decrypt(value: &[u8], key: &[u8]) -> Option<([u8; 16], Vec<u8>)> {
    let key_id: [u8; 16] = value.get(4..20)?.try_into().ok()?;
    let iv = value.get(28..60)?;
    let digest = sha256_repeated(key, iv, LSA_HASH_ROUNDS);
    let mut encrypted = value.get(60..)?.to_vec();
    encrypted.truncate(encrypted.len() / 16 * 16);
    if encrypted.is_empty() {
        return None;
    }
    aes_ecb_decrypt(&digest, &mut encrypted)?;
    // NT6_CLEAR_SECRET: size, twelve unknown bytes, then the secret.
    let secret_size = read_u32(&encrypted, 0).ok()? as usize;
    let available = encrypted.len().saturating_sub(16);
    let secret = encrypted.get(16..16 + secret_size.min(available))?;
    Some((key_id, secret.to_vec()))
}

fn decrypt_lsa_secret(value: &[u8], keys: &LsaKeySet) -> Option<Vec<u8>> {
    match keys {
        LsaKeySet::Nt6 { current, keys } => {
            let key_id: [u8; 16] = value.get(4..20)?.try_into().ok()?;
            let (_, material) = keys
                .iter()
                .find(|(id, _)| id == &key_id)
                .or_else(|| keys.iter().find(|(id, _)| id == current))
                .or_else(|| keys.first())?;
            let (_, secret) = nt6_decrypt(value, material)?;
            Some(secret)
        }
        LsaKeySet::Nt5(key) => {
            // NT5_HARD_SECRET: encrypted size, two unknown words, then the
            // encrypted data at the end of the value.
            let size = read_u32(value, 0).ok()? as usize;
            if size == 0 || size > value.len() {
                return None;
            }
            let plain = des_decrypt_with_key(key, value.get(value.len() - size..)?);
            // LSA_SECRET_XP: length, version, then the secret.
            let length = read_u32(&plain, 0).ok()? as usize;
            let secret = plain.get(8..8usize.checked_add(length)?)?;
            Some(secret.to_vec())
        }
    }
}

/// DES-ECB decryption of `data` with `key`, advancing the 16-byte key by
/// seven bytes per block and wrapping as the LSA implementation does.
fn des_decrypt_with_key(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(data.len());
    let mut key0: &[u8] = key;
    for block in data.chunks_exact(8) {
        let mut seven = [0u8; 7];
        for (index, byte) in seven.iter_mut().enumerate() {
            *byte = key0.get(index).copied().unwrap_or(0);
        }
        let Some(cipher) = DesEcb::new(&transform_key(&seven)) else {
            break;
        };
        let mut block: [u8; 8] = match block.try_into() {
            Ok(block) => block,
            Err(_) => break,
        };
        cipher.decrypt(&mut block);
        plain.extend_from_slice(&block);
        key0 = key0.get(7..).unwrap_or(&[]);
        if key0.len() < 7 {
            key0 = key.get(key0.len()..).unwrap_or(&[]);
        }
    }
    plain
}

// ---------------------------------------------------------------------------
// Crypto primitives used by the credential stores.
// ---------------------------------------------------------------------------

fn md5(data: &[u8]) -> [u8; 16] {
    let digest = Md5::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn md5_repeated(key: &[u8], repeated: &[u8], rounds: usize) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(key);
    for _ in 0..rounds {
        hasher.update(repeated);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn sha256_repeated(key: &[u8], repeated: &[u8], rounds: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    for _ in 0..rounds {
        hasher.update(repeated);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// RC4; the same operation encrypts and decrypts.
fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return Vec::new();
    }
    let mut state = [0u8; 256];
    for (index, byte) in state.iter_mut().enumerate() {
        *byte = index as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xFF;
        state.swap(i, j);
    }
    let mut output = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0usize, 0usize);
    for &byte in data {
        i = (i + 1) & 0xFF;
        j = (j + state[i] as usize) & 0xFF;
        state.swap(i, j);
        output.push(byte ^ state[(state[i] as usize + state[j] as usize) & 0xFF]);
    }
    output
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &mut [u8]) -> Option<()> {
    let cipher = Aes::new(key).ok()?;
    cipher.decrypt_cbc(iv, data).ok()
}

fn aes_ecb_decrypt(key: &[u8], data: &mut [u8]) -> Option<()> {
    let cipher = Aes::new(key).ok()?;
    for block in data.chunks_exact_mut(16) {
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        cipher.decrypt_block(&mut state);
        block.copy_from_slice(&state);
    }
    Some(())
}

/// Single DES-ECB, through the public 3DES-EDE primitive of `filevault`:
/// EDE with three equal keys is plain DES.
struct DesEcb {
    cipher: TripleDes,
}

impl DesEcb {
    fn new(key: &[u8; 8]) -> Option<Self> {
        let mut doubled = [0u8; 16];
        doubled[..8].copy_from_slice(key);
        doubled[8..].copy_from_slice(key);
        Some(Self {
            cipher: TripleDes::new(&doubled)?,
        })
    }

    fn decrypt(&self, block: &mut [u8; 8]) {
        self.cipher.decrypt_block(block);
    }
}
