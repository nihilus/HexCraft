//! The NTFS USN change journal ($UsnJrnl:$J).
//!
//! $J is a sparse stream of 8-byte-aligned, variable-length USN records:
//! USN_RECORD_V2 (64-bit file references), USN_RECORD_V3 (128-bit file
//! references) and USN_RECORD_V4 (range-tracking extents that follow a V3
//! record). Zero-filled stretches are sparse holes, not records. Every length
//! and offset in the stream is untrusted: a record is bounds-checked before it
//! is read, the record and extent counts are capped, and a corrupt length only
//! moves on to the next plausible record, so parsing always terminates.

use std::fmt;

/// Data was overwritten in the file or stream.
pub const REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
/// Data was appended to the file or stream.
pub const REASON_DATA_EXTEND: u32 = 0x0000_0002;
/// Data was truncated from the file or stream.
pub const REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
pub const REASON_NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
pub const REASON_NAMED_DATA_EXTEND: u32 = 0x0000_0020;
pub const REASON_NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
/// The file or directory was created.
pub const REASON_FILE_CREATE: u32 = 0x0000_0100;
/// The file or directory was deleted.
pub const REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const REASON_EA_CHANGE: u32 = 0x0000_0400;
pub const REASON_SECURITY_CHANGE: u32 = 0x0000_0800;
/// The name before a rename.
pub const REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
/// The name after a rename.
pub const REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
pub const REASON_INDEXABLE_CHANGE: u32 = 0x0000_4000;
pub const REASON_BASIC_INFO_CHANGE: u32 = 0x0000_8000;
pub const REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
pub const REASON_COMPRESSION_CHANGE: u32 = 0x0002_0000;
pub const REASON_ENCRYPTION_CHANGE: u32 = 0x0004_0000;
pub const REASON_OBJECT_ID_CHANGE: u32 = 0x0008_0000;
pub const REASON_REPARSE_POINT_CHANGE: u32 = 0x0010_0000;
pub const REASON_STREAM_CHANGE: u32 = 0x0020_0000;
pub const REASON_TRANSACTED_CHANGE: u32 = 0x0040_0000;
pub const REASON_INTEGRITY_CHANGE: u32 = 0x0080_0000;
/// The desired storage class of the file changed.
pub const REASON_DESIRED_STORAGE_CLASS_CHANGE: u32 = 0x0100_0000;
/// The file handle was closed; usually set together with another reason.
pub const REASON_CLOSE: u32 = 0x8000_0000;

/// The change came from data management, such as defragmentation.
pub const SOURCE_DATA_MANAGEMENT: u32 = 0x0000_0001;
/// The change came from an auxiliary data source, such as backup.
pub const SOURCE_AUXILIARY_DATA: u32 = 0x0000_0002;
pub const SOURCE_REPLICATION_MANAGEMENT: u32 = 0x0000_0004;
pub const SOURCE_CLIENT_REPLICATION_MANAGEMENT: u32 = 0x0000_0008;

/// A version 2 record: 64-bit file references and a file name.
pub const MAJOR_VERSION_V2: u16 = 2;
/// A version 3 record: 128-bit file references and a file name.
pub const MAJOR_VERSION_V3: u16 = 3;
/// A version 4 record: 128-bit file references and changed extents, no name.
pub const MAJOR_VERSION_V4: u16 = 4;

const REASON_NAMES: &[(u32, &str)] = &[
    (REASON_DATA_OVERWRITE, "DATA_OVERWRITE"),
    (REASON_DATA_EXTEND, "DATA_EXTEND"),
    (REASON_DATA_TRUNCATION, "DATA_TRUNCATION"),
    (REASON_NAMED_DATA_OVERWRITE, "NAMED_DATA_OVERWRITE"),
    (REASON_NAMED_DATA_EXTEND, "NAMED_DATA_EXTEND"),
    (REASON_NAMED_DATA_TRUNCATION, "NAMED_DATA_TRUNCATION"),
    (REASON_FILE_CREATE, "FILE_CREATE"),
    (REASON_FILE_DELETE, "FILE_DELETE"),
    (REASON_EA_CHANGE, "EA_CHANGE"),
    (REASON_SECURITY_CHANGE, "SECURITY_CHANGE"),
    (REASON_RENAME_OLD_NAME, "RENAME_OLD_NAME"),
    (REASON_RENAME_NEW_NAME, "RENAME_NEW_NAME"),
    (REASON_INDEXABLE_CHANGE, "INDEXABLE_CHANGE"),
    (REASON_BASIC_INFO_CHANGE, "BASIC_INFO_CHANGE"),
    (REASON_HARD_LINK_CHANGE, "HARD_LINK_CHANGE"),
    (REASON_COMPRESSION_CHANGE, "COMPRESSION_CHANGE"),
    (REASON_ENCRYPTION_CHANGE, "ENCRYPTION_CHANGE"),
    (REASON_OBJECT_ID_CHANGE, "OBJECT_ID_CHANGE"),
    (REASON_REPARSE_POINT_CHANGE, "REPARSE_POINT_CHANGE"),
    (REASON_STREAM_CHANGE, "STREAM_CHANGE"),
    (REASON_TRANSACTED_CHANGE, "TRANSACTED_CHANGE"),
    (REASON_INTEGRITY_CHANGE, "INTEGRITY_CHANGE"),
    (
        REASON_DESIRED_STORAGE_CLASS_CHANGE,
        "DESIRED_STORAGE_CLASS_CHANGE",
    ),
    (REASON_CLOSE, "CLOSE"),
];

const SOURCE_NAMES: &[(u32, &str)] = &[
    (SOURCE_DATA_MANAGEMENT, "DATA_MANAGEMENT"),
    (SOURCE_AUXILIARY_DATA, "AUXILIARY_DATA"),
    (SOURCE_REPLICATION_MANAGEMENT, "REPLICATION_MANAGEMENT"),
    (
        SOURCE_CLIENT_REPLICATION_MANAGEMENT,
        "CLIENT_REPLICATION_MANAGEMENT",
    ),
];

const NAME_UNKNOWN: &str = "UNKNOWN";

/// Fixed fields of a version 2 record, up to the file name offset.
const RECORD_HEADER_SIZE_V2: usize = 60;
/// Fixed fields of a version 3 record, up to the file name offset.
const RECORD_HEADER_SIZE_V3: usize = 76;
/// Fixed fields of a version 4 record, up to the extents.
const RECORD_HEADER_SIZE_V4: usize = 64;
/// One USN_RECORD_EXTENT: an extent offset and length.
const EXTENT_SIZE: usize = 16;
/// Records start, and resynchronize, on 8-byte boundaries.
const ALIGNMENT: usize = 8;
const MFT_ENTRY_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
const MAX_RECORDS: usize = 100_000;
/// The most extents kept from one V4 record.
pub const MAX_EXTENTS: usize = 256;
const MAX_WARNINGS: usize = 1024;

/// 100 ns ticks per second in a FILETIME.
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: i128 = 11_644_473_600;

/// A USN file identifier: the low 64 bits in a V2 record, all 128 bits in a
/// V3 or V4 record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileId {
    pub low: u64,
    pub high: u64,
}

impl FileId {
    /// The low 64 bits, in the V2 file reference layout.
    pub fn reference(&self) -> u64 {
        self.low
    }

    /// Low 48 bits of the reference: the MFT record number.
    pub fn mft_entry(&self) -> u64 {
        self.low & MFT_ENTRY_MASK
    }

    /// High 16 bits of the reference: the sequence number.
    pub fn sequence(&self) -> u16 {
        (self.low >> 48) as u16
    }

    pub fn is_zero(&self) -> bool {
        self.low == 0 && self.high == 0
    }
}

/// A byte range of a file changed by a version 4 record (USN_RECORD_EXTENT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsnExtent {
    /// Byte offset of the extent in the file.
    pub offset: i64,
    /// Length of the extent in bytes.
    pub length: i64,
}

/// One USN record from the $J stream.
///
/// V2, V3 and V4 share the fields up to the update sequence number; the name
/// and timestamps are present in V2/V3, the extents in V4. Fields a version
/// does not carry are zero or empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnRecord {
    /// Byte offset of the record in the $J stream.
    pub offset: u64,
    pub major: u16,
    pub minor: u16,
    /// The full 64-bit file reference of a V2 record: MFT entry in the low 48
    /// bits, sequence number in the high 16.
    pub file_reference: u64,
    /// The parent directory's file reference, in the same layout.
    pub parent_reference: u64,
    /// The full file identifier: 64 bits in V2, 128 bits in V3/V4.
    pub file_id: FileId,
    /// The parent directory's full identifier.
    pub parent_file_id: FileId,
    /// Low 48 bits of the reference: the MFT record number.
    pub mft_entry: u64,
    /// High 16 bits of the reference: the sequence number.
    pub sequence: u16,
    /// The journal's update sequence number for this change.
    pub usn: i64,
    /// Change time as Unix seconds; zero for a V4 range record.
    pub timestamp: i64,
    pub reason_bits: u32,
    pub source_bits: u32,
    pub security_id: u32,
    pub attributes: u32,
    /// The file name, decoded from UTF-16LE; empty for a V4 range record.
    pub name: String,
    /// Changed extents of a V4 range record, capped at [`MAX_EXTENTS`].
    pub extents: Vec<UsnExtent>,
    /// Extents the V4 record says are still to come in later records.
    pub remaining_extents: u32,
}

impl UsnRecord {
    /// The names of the reason bits that are set, in bit order.
    pub fn reason_names(&self) -> Vec<&'static str> {
        bit_names(self.reason_bits, REASON_NAMES)
    }

    /// The names of the source bits that are set, in bit order.
    pub fn source_names(&self) -> Vec<&'static str> {
        bit_names(self.source_bits, SOURCE_NAMES)
    }

    /// Whether the record reports a deletion.
    pub fn is_deleted(&self) -> bool {
        self.reason_bits & REASON_FILE_DELETE != 0
    }

    /// Whether the record reports a creation.
    pub fn is_created(&self) -> bool {
        self.reason_bits & REASON_FILE_CREATE != 0
    }

    /// Whether the record reports the new name of a rename.
    pub fn is_renamed(&self) -> bool {
        self.reason_bits & REASON_RENAME_NEW_NAME != 0
    }

    /// Whether the record reports a closed handle.
    pub fn is_closed(&self) -> bool {
        self.reason_bits & REASON_CLOSE != 0
    }

    /// Whether the record carries a 128-bit file identifier.
    pub fn has_128_bit_id(&self) -> bool {
        self.major >= MAJOR_VERSION_V3
    }
}

/// Why a USN record could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsnError {
    /// The declared length is smaller than the smallest header.
    RecordTooSmall { length: usize, minimum: usize },
    /// The declared length runs past the end of the stream.
    RecordPastEnd { length: usize, remaining: usize },
    /// The major version is not 2, 3 or 4.
    UnsupportedVersion { major: u16, minor: u16 },
    /// The record is shorter than its version's fixed header.
    ShortRecord { length: usize, header: usize },
    /// The file name offset and length lie outside the record.
    NameOutsideRecord { offset: usize, length: usize },
    /// A V4 record declares an unusable extent stride.
    BadExtentSize { size: usize },
    /// A V4 extent lies outside the record.
    ExtentOutsideRecord { index: usize },
}

impl fmt::Display for UsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UsnError::RecordTooSmall { length, minimum } => {
                write!(f, "record length {length} is too small (minimum {minimum})")
            }
            UsnError::RecordPastEnd { length, remaining } => {
                write!(
                    f,
                    "record length {length} runs past the end of the journal ({remaining} bytes left)"
                )
            }
            UsnError::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported USN record version {major}.{minor}")
            }
            UsnError::ShortRecord { length, header } => {
                write!(f, "short record: {length} bytes for a {header}-byte header")
            }
            UsnError::NameOutsideRecord { offset, length } => {
                write!(
                    f,
                    "file name outside the record (offset {offset:#x}, {length} bytes)"
                )
            }
            UsnError::BadExtentSize { size } => {
                write!(f, "bad USN extent size {size}")
            }
            UsnError::ExtentOutsideRecord { index } => {
                write!(f, "USN extent {index} outside the record")
            }
        }
    }
}

impl std::error::Error for UsnError {}

/// A typed problem found at a byte offset in the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsnIssue {
    pub offset: u64,
    pub error: UsnError,
}

/// A parsed $J stream: the records that could be read, and a note per skipped
/// or corrupt region.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsnJournal {
    records: Vec<UsnRecord>,
    warnings: Vec<String>,
    issues: Vec<UsnIssue>,
}

impl UsnJournal {
    /// Parse a $J stream. Sparse holes are skipped, corrupt records are dropped
    /// with a warning, and parsing stops at the record cap.
    pub fn parse(bytes: &[u8]) -> Self {
        Self::parse_at(bytes, 0)
    }

    /// Parse one window of a $J stream whose bytes start at stream offset
    /// `base_offset`, so record and issue offsets stay stream-absolute.
    /// Merge windows read in order with [`UsnJournal::append`]; a record
    /// straddling a window boundary is lost to the per-window resync.
    pub fn parse_at(bytes: &[u8], base_offset: u64) -> Self {
        let base = usize::try_from(base_offset).unwrap_or(usize::MAX);
        let shown = |offset: usize| base.saturating_add(offset);
        let mut journal = UsnJournal::default();
        let mut offset = 0usize;
        while offset < bytes.len() {
            if journal.records.len() >= MAX_RECORDS {
                journal.warn(shown(offset), "record limit reached");
                break;
            }
            let remaining = &bytes[offset..];
            if remaining.len() < ALIGNMENT {
                if remaining.iter().any(|&byte| byte != 0) {
                    journal.warn(shown(offset), "trailing bytes too short for a record");
                }
                break;
            }
            let length = le_u32(remaining, 0).unwrap_or(0) as usize;
            if length == 0 {
                if is_zero_block(remaining) {
                    offset = skip_zero_blocks(bytes, offset);
                } else {
                    journal.warn(shown(offset), "zero record length");
                    offset = offset.saturating_add(ALIGNMENT);
                }
                continue;
            }
            let major = le_u16(remaining, 4).unwrap_or(0);
            let minimum = header_size(major).unwrap_or(ALIGNMENT);
            if length < minimum {
                journal.issue(shown(offset), UsnError::RecordTooSmall { length, minimum });
                offset = match resync(bytes, offset.saturating_add(ALIGNMENT)) {
                    Some(next) => next,
                    None => break,
                };
                continue;
            }
            if length > remaining.len() {
                journal.issue(
                    shown(offset),
                    UsnError::RecordPastEnd {
                        length,
                        remaining: remaining.len(),
                    },
                );
                offset = match resync(bytes, offset.saturating_add(ALIGNMENT)) {
                    Some(next) => next,
                    None => break,
                };
                continue;
            }
            match parse_record(&bytes[offset..offset + length], offset) {
                Ok(mut record) => {
                    record.offset = record.offset.saturating_add(base_offset);
                    journal.records.push(record);
                    offset += length;
                }
                Err(error) => {
                    journal.issue(shown(offset), error);
                    offset += length;
                }
            }
        }
        journal
    }

    /// Append the records, warnings and issues of a journal parsed from a
    /// later window (see [`UsnJournal::parse_at`]), keeping the record and
    /// warning caps across the merged journal.
    pub fn append(&mut self, other: UsnJournal) {
        for record in other.records {
            if self.records.len() >= MAX_RECORDS {
                let offset = usize::try_from(record.offset).unwrap_or(usize::MAX);
                self.warn(offset, "record limit reached");
                break;
            }
            self.records.push(record);
        }
        for warning in other.warnings {
            if self.warnings.len() < MAX_WARNINGS {
                self.warnings.push(warning);
            }
        }
        for issue in other.issues {
            if self.issues.len() < MAX_WARNINGS {
                self.issues.push(issue);
            }
        }
    }

    pub fn records(&self) -> &[UsnRecord] {
        &self.records
    }

    /// The skipped or corrupt regions found while parsing.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The same skipped or corrupt regions as typed errors.
    pub fn issues(&self) -> &[UsnIssue] {
        &self.issues
    }

    /// Records with any of the given reason bits set.
    pub fn by_reason(&self, bits: u32) -> Vec<&UsnRecord> {
        self.records
            .iter()
            .filter(|record| record.reason_bits & bits != 0)
            .collect()
    }

    /// Records whose file name contains `substring`, ignoring ASCII case.
    pub fn by_name(&self, substring: &str) -> Vec<&UsnRecord> {
        let needle = substring.to_ascii_lowercase();
        self.records
            .iter()
            .filter(|record| record.name.to_ascii_lowercase().contains(&needle))
            .collect()
    }

    /// Records whose timestamp lies in `from..=to` (Unix seconds).
    pub fn between(&self, from: i64, to: i64) -> Vec<&UsnRecord> {
        self.records
            .iter()
            .filter(|record| from <= record.timestamp && record.timestamp <= to)
            .collect()
    }

    /// Records that report a file deletion.
    pub fn deleted_files(&self) -> Vec<&UsnRecord> {
        self.records
            .iter()
            .filter(|record| record.is_deleted())
            .collect()
    }

    /// Records for the given MFT record number.
    pub fn by_mft(&self, entry: u64) -> Vec<&UsnRecord> {
        self.records
            .iter()
            .filter(|record| record.mft_entry == entry)
            .collect()
    }

    /// Records with any of the given source bits set.
    pub fn by_source(&self, bits: u32) -> Vec<&UsnRecord> {
        self.records
            .iter()
            .filter(|record| record.source_bits & bits != 0)
            .collect()
    }

    fn warn(&mut self, offset: usize, message: impl Into<String>) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        self.warnings
            .push(format!("offset {offset:#x}: {}", message.into()));
    }

    fn issue(&mut self, offset: usize, error: UsnError) {
        self.warn(offset, error.to_string());
        if self.issues.len() >= MAX_WARNINGS {
            return;
        }
        self.issues.push(UsnIssue {
            offset: offset as u64,
            error,
        });
    }
}

fn parse_record(raw: &[u8], offset: usize) -> Result<UsnRecord, UsnError> {
    let major = le_u16(raw, 4).ok_or(UsnError::ShortRecord {
        length: raw.len(),
        header: ALIGNMENT,
    })?;
    let minor = le_u16(raw, 6).unwrap_or(0);
    match major {
        MAJOR_VERSION_V2 => parse_record_v2(raw, offset),
        MAJOR_VERSION_V3 => parse_record_v3(raw, offset),
        MAJOR_VERSION_V4 => parse_record_v4(raw, offset),
        _ => Err(UsnError::UnsupportedVersion { major, minor }),
    }
}

fn parse_record_v2(raw: &[u8], offset: usize) -> Result<UsnRecord, UsnError> {
    let header = RECORD_HEADER_SIZE_V2;
    if raw.len() < header {
        return Err(UsnError::ShortRecord {
            length: raw.len(),
            header,
        });
    }
    let short = || UsnError::ShortRecord {
        length: raw.len(),
        header,
    };
    let file_reference = le_u64(raw, 8).ok_or_else(short)?;
    let parent_reference = le_u64(raw, 16).ok_or_else(short)?;
    let usn = le_i64(raw, 24).ok_or_else(short)?;
    let filetime = le_i64(raw, 32).ok_or_else(short)?;
    let reason_bits = le_u32(raw, 40).ok_or_else(short)?;
    let source_bits = le_u32(raw, 44).ok_or_else(short)?;
    let security_id = le_u32(raw, 48).ok_or_else(short)?;
    let attributes = le_u32(raw, 52).ok_or_else(short)?;
    let (name, _) = record_name(raw, 56, 58, header)?;
    let file_id = FileId {
        low: file_reference,
        high: 0,
    };
    let parent_file_id = FileId {
        low: parent_reference,
        high: 0,
    };

    Ok(UsnRecord {
        offset: offset as u64,
        major: MAJOR_VERSION_V2,
        minor: le_u16(raw, 6).unwrap_or(0),
        file_reference,
        parent_reference,
        file_id,
        parent_file_id,
        mft_entry: file_id.mft_entry(),
        sequence: file_id.sequence(),
        usn,
        timestamp: filetime_to_unix(filetime),
        reason_bits,
        source_bits,
        security_id,
        attributes,
        name,
        extents: Vec::new(),
        remaining_extents: 0,
    })
}

fn parse_record_v3(raw: &[u8], offset: usize) -> Result<UsnRecord, UsnError> {
    let header = RECORD_HEADER_SIZE_V3;
    if raw.len() < header {
        return Err(UsnError::ShortRecord {
            length: raw.len(),
            header,
        });
    }
    let short = || UsnError::ShortRecord {
        length: raw.len(),
        header,
    };
    let file_id = read_file_id(raw, 8)?;
    let parent_file_id = read_file_id(raw, 24)?;
    let usn = le_i64(raw, 40).ok_or_else(short)?;
    let filetime = le_i64(raw, 48).ok_or_else(short)?;
    let reason_bits = le_u32(raw, 56).ok_or_else(short)?;
    let source_bits = le_u32(raw, 60).ok_or_else(short)?;
    let security_id = le_u32(raw, 64).ok_or_else(short)?;
    let attributes = le_u32(raw, 68).ok_or_else(short)?;
    let (name, _) = record_name(raw, 72, 74, header)?;

    Ok(UsnRecord {
        offset: offset as u64,
        major: MAJOR_VERSION_V3,
        minor: le_u16(raw, 6).unwrap_or(0),
        file_reference: file_id.low,
        parent_reference: parent_file_id.low,
        file_id,
        parent_file_id,
        mft_entry: file_id.mft_entry(),
        sequence: file_id.sequence(),
        usn,
        timestamp: filetime_to_unix(filetime),
        reason_bits,
        source_bits,
        security_id,
        attributes,
        name,
        extents: Vec::new(),
        remaining_extents: 0,
    })
}

fn parse_record_v4(raw: &[u8], offset: usize) -> Result<UsnRecord, UsnError> {
    let header = RECORD_HEADER_SIZE_V4;
    if raw.len() < header {
        return Err(UsnError::ShortRecord {
            length: raw.len(),
            header,
        });
    }
    let short = || UsnError::ShortRecord {
        length: raw.len(),
        header,
    };
    let file_id = read_file_id(raw, 8)?;
    let parent_file_id = read_file_id(raw, 24)?;
    let usn = le_i64(raw, 40).ok_or_else(short)?;
    let reason_bits = le_u32(raw, 48).ok_or_else(short)?;
    let source_bits = le_u32(raw, 52).ok_or_else(short)?;
    let remaining_extents = le_u32(raw, 56).ok_or_else(short)?;
    let number_of_extents = usize::from(le_u16(raw, 60).ok_or_else(short)?);
    let extent_size = usize::from(le_u16(raw, 62).ok_or_else(short)?);

    let mut extents = Vec::new();
    if number_of_extents > 0 {
        if extent_size < EXTENT_SIZE || extent_size % ALIGNMENT != 0 {
            return Err(UsnError::BadExtentSize { size: extent_size });
        }
        for index in 0..number_of_extents.min(MAX_EXTENTS) {
            let start = header
                .checked_add(
                    index
                        .checked_mul(extent_size)
                        .ok_or(UsnError::ExtentOutsideRecord { index })?,
                )
                .ok_or(UsnError::ExtentOutsideRecord { index })?;
            let end = start
                .checked_add(EXTENT_SIZE)
                .ok_or(UsnError::ExtentOutsideRecord { index })?;
            let extent = raw
                .get(start..end)
                .ok_or(UsnError::ExtentOutsideRecord { index })?;
            extents.push(UsnExtent {
                offset: le_i64(extent, 0).unwrap_or(0),
                length: le_i64(extent, 8).unwrap_or(0),
            });
        }
    }

    Ok(UsnRecord {
        offset: offset as u64,
        major: MAJOR_VERSION_V4,
        minor: le_u16(raw, 6).unwrap_or(0),
        file_reference: file_id.low,
        parent_reference: parent_file_id.low,
        file_id,
        parent_file_id,
        mft_entry: file_id.mft_entry(),
        sequence: file_id.sequence(),
        usn,
        timestamp: 0,
        reason_bits,
        source_bits,
        security_id: 0,
        attributes: 0,
        name: String::new(),
        extents,
        remaining_extents,
    })
}

fn read_file_id(raw: &[u8], offset: usize) -> Result<FileId, UsnError> {
    let header = offset.saturating_add(16);
    let short = || UsnError::ShortRecord {
        length: raw.len(),
        header,
    };
    Ok(FileId {
        low: le_u64(raw, offset).ok_or_else(short)?,
        high: le_u64(raw, offset + 8).ok_or_else(short)?,
    })
}

fn record_name(
    raw: &[u8],
    length_offset: usize,
    offset_offset: usize,
    header: usize,
) -> Result<(String, usize), UsnError> {
    let short = || UsnError::ShortRecord {
        length: raw.len(),
        header,
    };
    let name_length = usize::from(le_u16(raw, length_offset).ok_or_else(short)?);
    let name_offset = usize::from(le_u16(raw, offset_offset).ok_or_else(short)?);
    if name_length == 0 {
        return Ok((String::new(), name_offset));
    }
    let outside = || UsnError::NameOutsideRecord {
        offset: name_offset,
        length: name_length,
    };
    if name_offset < header {
        return Err(outside());
    }
    let end = name_offset.checked_add(name_length).ok_or_else(outside)?;
    let name_bytes = raw.get(name_offset..end).ok_or_else(outside)?;
    Ok((utf16_lossy(name_bytes), end))
}

fn header_size(major: u16) -> Option<usize> {
    match major {
        MAJOR_VERSION_V2 => Some(RECORD_HEADER_SIZE_V2),
        MAJOR_VERSION_V3 => Some(RECORD_HEADER_SIZE_V3),
        MAJOR_VERSION_V4 => Some(RECORD_HEADER_SIZE_V4),
        _ => None,
    }
}

/// Whether a plausible record starts at `offset`, used to resynchronize after
/// a bad length.
fn plausible_record(bytes: &[u8], offset: usize) -> bool {
    let Some(raw) = bytes.get(offset..) else {
        return false;
    };
    if raw.len() < ALIGNMENT {
        return false;
    }
    let length = le_u32(raw, 0).unwrap_or(0) as usize;
    let major = le_u16(raw, 4).unwrap_or(0);
    let Some(header) = header_size(major) else {
        return false;
    };
    if length < header || length > raw.len() || !length.is_multiple_of(ALIGNMENT) {
        return false;
    }
    match major {
        MAJOR_VERSION_V2 => name_fits(raw, length, 56, 58, header),
        MAJOR_VERSION_V3 => name_fits(raw, length, 72, 74, header),
        _ => true,
    }
}

fn name_fits(
    raw: &[u8],
    length: usize,
    length_offset: usize,
    offset_offset: usize,
    header: usize,
) -> bool {
    let name_length = usize::from(le_u16(raw, length_offset).unwrap_or(0));
    let name_offset = usize::from(le_u16(raw, offset_offset).unwrap_or(0));
    name_length == 0
        || (name_offset >= header
            && name_offset
                .checked_add(name_length)
                .is_some_and(|end| end <= length))
}

/// Find the next 8-byte-aligned plausible record at or after `from`.
fn resync(bytes: &[u8], from: usize) -> Option<usize> {
    let mut offset = from;
    while offset.checked_add(ALIGNMENT)? <= bytes.len() {
        if is_zero_block(&bytes[offset..]) {
            offset = skip_zero_blocks(bytes, offset);
            continue;
        }
        if plausible_record(bytes, offset) {
            return Some(offset);
        }
        offset += ALIGNMENT;
    }
    None
}

/// FILETIME (100 ns ticks since 1601-01-01) to Unix seconds, saturating.
fn filetime_to_unix(filetime: i64) -> i64 {
    let seconds = i128::from(filetime).div_euclid(FILETIME_TICKS_PER_SECOND) - FILETIME_UNIX_EPOCH;
    seconds.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn is_zero_block(bytes: &[u8]) -> bool {
    bytes.len() >= ALIGNMENT && bytes[..ALIGNMENT].iter().all(|&byte| byte == 0)
}

fn skip_zero_blocks(bytes: &[u8], mut offset: usize) -> usize {
    while offset + ALIGNMENT <= bytes.len() {
        if bytes[offset..offset + ALIGNMENT]
            .iter()
            .any(|&byte| byte != 0)
        {
            break;
        }
        offset += ALIGNMENT;
    }
    if offset + ALIGNMENT > bytes.len() && bytes[offset..].iter().all(|&byte| byte == 0) {
        offset = bytes.len();
    }
    offset
}

fn bit_names(bits: u32, table: &[(u32, &'static str)]) -> Vec<&'static str> {
    let mut names = Vec::new();
    let mut leftover = bits;
    for &(bit, name) in table {
        if bits & bit != 0 {
            names.push(name);
            leftover &= !bit;
        }
    }
    if leftover != 0 {
        names.push(NAME_UNKNOWN);
    }
    names
}

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn le_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    le_u64(bytes, offset).map(|value| value as i64)
}

fn utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}
