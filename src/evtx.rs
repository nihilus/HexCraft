//! Windows Event Log parsing: the XML EVTX format and the legacy EVT format.
//!
//! An EVTX file is a 4 KiB file header followed by 64 KiB chunks. Each chunk
//! starts with a header holding the record range, the name and template
//! tables and two CRC-32 checksums, and is filled with event records from
//! offset 0x200: a 24-byte record header around a BinXML payload.
//!
//! BinXML is a token stream that rebuilds the XML of one event: elements,
//! attributes, text values, CDATA, character references, processing
//! instructions, and template instances whose definition holds placeholders
//! filled from a substitution array. Names and template definitions live in
//! the chunk, and every offset inside BinXML is relative to the chunk start.
//!
//! Every offset, size and count is treated as untrusted: it is bounds-checked
//! and capped before use, so a truncated or hostile file gives an error or a
//! warning, never a panic or an unbounded allocation.
//!
//! Legacy (pre-Vista) `.evt` logs are a 48-byte `LfLe` header followed by a
//! ring buffer of event records and an end-of-file marker. Each record has a
//! fixed header, then UTF-16 source and computer names, an optional user SID,
//! strings and binary data, and a trailing copy of its size. [`EvtLog`] reads
//! them with the same bounds-checked approach and reassembles a record that
//! was split across the wrap.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;

use crate::encoding::{TextEncoding, format_hex};
use crate::inspector::format_unix_time;

const FILE_MAGIC: &[u8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8] = b"ElfChnk\0";
/// The checksum covers the first 120 bytes of the file header.
const FILE_HEADER_CHECKSUM_LEN: usize = 0x78;
const FILE_VERSION_MAJOR: u16 = 3;

const CHUNK_SIZE: usize = 0x10000;
/// The chunk header, including the name and template tables; records follow.
const CHUNK_HEADER_SIZE: usize = 0x200;
const CHUNK_HEADER_CHECKSUM_FIRST: usize = 0x78;
const CHUNK_HEADER_CHECKSUM_SECOND: usize = 0x80;
const CHUNK_HEADER_CHECKSUM_END: usize = 0x200;
const CHUNK_NAME_TABLE_OFFSET: usize = 0x80;
const CHUNK_NAME_TABLE_COUNT: usize = 64;
const CHUNK_TEMPLATE_TABLE_OFFSET: usize = 0x180;
const CHUNK_TEMPLATE_TABLE_COUNT: usize = 32;

/// Set on a token when more content or, on an element start, a list of
/// attributes follows.
const TOKEN_HAS_MORE: u8 = 0x40;
const VALUE_TYPE_ARRAY: u8 = 0x80;
/// Offset of the next template definition, GUID and data size.
const TEMPLATE_HEADER_SIZE: usize = 24;

const RECORD_SIGNATURE: u32 = 0x0000_2A2A;
const RECORD_HEADER_SIZE: usize = 24;
/// Header, at least one byte of BinXML and the trailing size.
const RECORD_MIN_SIZE: usize = RECORD_HEADER_SIZE + 4;

const FILE_FLAG_DIRTY: u32 = 0x0000_0001;
const FILE_FLAG_FULL: u32 = 0x0000_0002;

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// 1601-01-01 to 1970-01-01 in seconds.
const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;

const MAX_RECORDS: usize = 1_000_000;
const MAX_DEPTH: usize = 128;
const MAX_TOKENS: usize = 4_000_000;
const MAX_NODES: usize = 1_000_000;
const MAX_SUBSTITUTIONS: usize = 4_096;
const MAX_STRING_CHARS: usize = 1 << 20;
const MAX_BINARY_BYTES: usize = 1 << 20;
/// Template definitions read from one chunk. They do not overlap, so a sound
/// chunk stays below its own size.
const MAX_DEFINITION_BYTES: usize = 2 * CHUNK_SIZE;
/// What the template instances of one chunk may expand to.
const MAX_EXPANDED_BYTES: usize = 16 << 20;
/// Template definitions kept across chunks, keyed by GUID.
const MAX_TEMPLATE_CACHE: usize = 1024;
/// Template definition bytes the cache may hold, so a hostile log cannot
/// multiply definitions across chunks without bound.
const MAX_TEMPLATE_CACHE_BYTES: usize = 8 << 20;
/// Records one recovery pass may recover from slack or a dirty chunk.
const MAX_RECOVERED_RECORDS: usize = 100_000;
/// The used part of the file header; the bytes after it are slack.
const FILE_HEADER_USED_SIZE: usize = 0x80;
/// The record magic as it appears in the file.
const RECORD_MAGIC: [u8; 4] = RECORD_SIGNATURE.to_le_bytes();

/// Why an EVTX file could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvtxError {
    /// The input ends before the structure it should contain.
    TooShort { needed: usize, available: usize },
    /// The file does not start with `ElfFile\0`.
    BadSignature,
    /// The file header declares a version this parser does not know.
    UnsupportedVersion { major: u16, minor: u16 },
    /// A file header field is structurally invalid.
    BadHeader(&'static str),
    /// An event record's header is inconsistent.
    BadRecord { offset: usize, reason: &'static str },
    /// A BinXML token stream is malformed.
    BadBinXml { offset: usize, reason: &'static str },
    /// A count, size or table exceeds the parser's cap.
    TooLarge { what: &'static str, value: u64 },
    /// BinXML or templates are nested deeper than the limit.
    DepthLimit,
    /// Offset arithmetic overflowed on a hostile value.
    Overflow,
}

impl fmt::Display for EvtxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvtxError::TooShort { needed, available } => {
                write!(
                    f,
                    "unexpected end of data: need {needed} bytes, have {available}"
                )
            }
            EvtxError::BadSignature => {
                write!(f, "not a Windows Event Log: missing the ElfFile signature")
            }
            EvtxError::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported EVTX version {major}.{minor}")
            }
            EvtxError::BadHeader(reason) => write!(f, "bad file header: {reason}"),
            EvtxError::BadRecord { offset, reason } => {
                write!(f, "bad event record at 0x{offset:X}: {reason}")
            }
            EvtxError::BadBinXml { offset, reason } => {
                write!(f, "bad BinXML at 0x{offset:X}: {reason}")
            }
            EvtxError::TooLarge { what, value } => write!(f, "{what} is too large: {value}"),
            EvtxError::DepthLimit => write!(f, "BinXML is nested too deeply"),
            EvtxError::Overflow => write!(f, "offset arithmetic overflow"),
        }
    }
}

impl std::error::Error for EvtxError {}

// ---------------------------------------------------------------------------
// Legacy Windows EVT (.evt) parser
// ---------------------------------------------------------------------------

/// Legacy EVT file header magic "LfLe".
pub const EVT_HEADER_MAGIC: u32 = 0x654c_664c;
/// Legacy EVT record magic "LfLe".
pub const EVT_RECORD_MAGIC: u32 = 0x654c_664c;
/// First signature of the end-of-file record.
pub const EVT_EOF_MAGIC: u32 = 0x1111_1111;
/// The four signatures at the start of an end-of-file record.
pub const EVT_EOF_SIGNATURES: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];

/// The fixed legacy EVT file header (`ELF_LOGFILE_HEADER`).
const EVT_LEGACY_HEADER_SIZE: usize = 48;
/// The fixed event record header (`EVENTLOGRECORD`).
const EVT_LEGACY_RECORD_HEADER_SIZE: usize = 56;
/// The end-of-file marker record (`ELF_EOF_RECORD`).
const EVT_EOF_RECORD_SIZE: usize = 40;
/// Record header and the trailing copy of the record size.
const EVT_LEGACY_RECORD_MIN_SIZE: usize = EVT_LEGACY_RECORD_HEADER_SIZE + 4;
/// Unused space in a log is filled with this byte.
const EVT_PADDING_BYTE: u8 = 0x27;

/// The file was not cleanly closed.
const EVT_FLAG_DIRTY: u32 = 0x0000_0001;
/// The log has wrapped at least once.
const EVT_FLAG_WRAPPED: u32 = 0x0000_0002;

/// Cap on the records kept from one file.
const MAX_EVT_RECORDS: usize = 1_000_000;
/// Cap on the strings of one record.
const MAX_EVT_STRINGS: usize = 4_096;
/// Cap on the user SID or binary data of one record.
const MAX_EVT_RECORD_DATA: usize = 1 << 20;
/// Cap on one UTF-16 string, in code units.
const MAX_EVT_STRING_UNITS: usize = 32 * 1024;

/// Parsed legacy EVT file header (48 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvtHeader {
    pub size: u32,
    pub signature: u32,
    pub major_version: u32,
    pub minor_version: u32,
    pub start_offset: u32,
    pub end_offset: u32,
    pub current_record_number: u32,
    pub oldest_record_number: u32,
    pub max_size: u32,
    pub flags: u32,
    pub retention: u32,
    pub end_header_size: u32,
}

impl EvtHeader {
    /// Whether the file was not cleanly closed.
    pub fn is_dirty(&self) -> bool {
        self.flags & EVT_FLAG_DIRTY != 0
    }

    /// Whether the log has wrapped at least once.
    pub fn has_wrapped(&self) -> bool {
        self.flags & EVT_FLAG_WRAPPED != 0
    }

    /// Whether the trailing copy of the header size matches the leading one.
    pub fn size_consistent(&self) -> bool {
        self.size == self.end_header_size
    }
}

/// The end-of-file marker record (`ELF_EOF_RECORD`): a second copy of the
/// header's ring pointers, written at the end of the used data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvtEofRecord {
    pub size: u32,
    pub start_offset: u32,
    pub end_offset: u32,
    pub current_record_number: u32,
    pub oldest_record_number: u32,
    pub end_size: u32,
}

impl EvtEofRecord {
    /// Whether the trailing copy of the size matches the leading one.
    pub fn size_consistent(&self) -> bool {
        self.size == self.end_size
    }
}

/// A parsed legacy EVT event record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvtRecord {
    pub offset: usize,
    pub length: u32,
    pub record_number: u32,
    pub time_generated: u32,
    pub time_written: u32,
    pub event_id: u32,
    pub event_type: u16,
    pub num_strings: u16,
    pub event_category: u16,
    pub source_name: String,
    pub computer_name: String,
    pub user_sid: Option<Vec<u8>>,
    pub strings: Vec<String>,
    pub data: Vec<u8>,
}

impl EvtRecord {
    /// The user SID as `S-1-5-...` text, or `None` when the record has none.
    pub fn user_sid_string(&self) -> Option<String> {
        self.user_sid.as_deref().map(format_sid)
    }
}

/// A parsed legacy EVT log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvtLog {
    pub header: EvtHeader,
    /// The end-of-file marker record, when it could be read.
    pub eof: Option<EvtEofRecord>,
    pub records: Vec<EvtRecord>,
    /// Non-fatal problems: stale offsets, damaged records, ignored fields.
    pub warnings: Vec<String>,
}

impl EvtLog {
    /// The end-of-file marker record, when it could be read.
    pub fn eof_record(&self) -> Option<&EvtEofRecord> {
        self.eof.as_ref()
    }

    /// Non-fatal problems found while parsing.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

fn evt_u16(data: &[u8], off: usize) -> Result<u16, EvtxError> {
    let end = off.checked_add(2).ok_or(EvtxError::Overflow)?;
    let b = data.get(off..end).ok_or(EvtxError::TooShort {
        needed: end,
        available: data.len(),
    })?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}
fn evt_u32(data: &[u8], off: usize) -> Result<u32, EvtxError> {
    let end = off.checked_add(4).ok_or(EvtxError::Overflow)?;
    let b = data.get(off..end).ok_or(EvtxError::TooShort {
        needed: end,
        available: data.len(),
    })?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_nul_utf16le(data: &[u8], off: usize, limit: usize) -> (String, usize) {
    let mut units: Vec<u16> = Vec::new();
    let mut pos = off;
    let end = data.len().min(off.saturating_add(limit));
    while pos + 1 < end {
        let u = u16::from_le_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        if u == 0 {
            break;
        }
        units.push(u);
        if units.len() >= MAX_EVT_STRING_UNITS {
            break;
        }
    }
    (String::from_utf16_lossy(&units), pos)
}

/// Parse a legacy Windows EVT log.
///
/// The file is a ring buffer: records run from the header's start offset to
/// the end of the file and, when the log has wrapped, continue after the
/// header up to the end offset. A record split across that boundary is
/// reassembled. Damaged records are skipped and reported in
/// [`EvtLog::warnings`] instead of failing the parse.
///
/// # Errors
///
/// [`EvtxError`] when the input is shorter than the 48-byte header or does
/// not start with the `LfLe` signature.
pub fn parse_evt(data: &[u8]) -> Result<EvtLog, EvtxError> {
    if data.len() < EVT_LEGACY_HEADER_SIZE {
        return Err(EvtxError::TooShort {
            needed: EVT_LEGACY_HEADER_SIZE,
            available: data.len(),
        });
    }
    let size = evt_u32(data, 0)?;
    let signature = evt_u32(data, 4)?;
    if signature != EVT_HEADER_MAGIC {
        return Err(EvtxError::BadSignature);
    }
    let header = EvtHeader {
        size,
        signature,
        major_version: evt_u32(data, 8)?,
        minor_version: evt_u32(data, 12)?,
        start_offset: evt_u32(data, 16)?,
        end_offset: evt_u32(data, 20)?,
        current_record_number: evt_u32(data, 24)?,
        oldest_record_number: evt_u32(data, 28)?,
        max_size: evt_u32(data, 32)?,
        flags: evt_u32(data, 36)?,
        retention: evt_u32(data, 40)?,
        end_header_size: evt_u32(data, 44)?,
    };

    let mut warnings = Vec::new();
    if !header.size_consistent() {
        warnings.push(format!(
            "file header size mismatch: {} at the start, {} at the end",
            header.size, header.end_header_size
        ));
    }
    if header.is_dirty() {
        warnings.push("file was not cleanly closed (dirty flag set)".to_string());
    }
    if header.major_version != 1 {
        warnings.push(format!(
            "unexpected EVT version {}.{}",
            header.major_version, header.minor_version
        ));
    }

    let file_len = data.len();
    let ring_start =
        if header.size as usize >= EVT_LEGACY_HEADER_SIZE && header.size as usize <= file_len {
            header.size as usize
        } else {
            warnings.push(format!(
                "header size {} is outside the file, records start at {EVT_LEGACY_HEADER_SIZE}",
                header.size
            ));
            EVT_LEGACY_HEADER_SIZE
        };

    let mut start = header.start_offset as usize;
    let mut end = header.end_offset as usize;
    let mut offsets_trusted = true;
    if start < ring_start || start > file_len {
        warnings.push(format!(
            "oldest record offset 0x{start:X} is outside the file"
        ));
        offsets_trusted = false;
    }
    if end < ring_start || end > file_len {
        warnings.push(format!(
            "end of file record offset 0x{end:X} is outside the file"
        ));
        offsets_trusted = false;
    }
    if !offsets_trusted {
        start = ring_start;
        end = file_len;
    }

    let eof = match parse_evt_eof(data, header.end_offset as usize) {
        Ok(record) => {
            if record.start_offset != header.start_offset
                || record.end_offset != header.end_offset
                || record.current_record_number != header.current_record_number
                || record.oldest_record_number != header.oldest_record_number
            {
                warnings.push(
                    "end of file record disagrees with the file header (stale header?)".to_string(),
                );
            }
            Some(record)
        }
        Err(error) => {
            warnings.push(format!(
                "end of file record at 0x{:X}: {error}",
                header.end_offset
            ));
            None
        }
    };

    let mut records = Vec::new();
    walk_evt(data, ring_start, start, end, &mut records, &mut warnings);
    Ok(EvtLog {
        header,
        eof,
        records,
        warnings,
    })
}

/// Parse the end-of-file marker record at `offset`.
fn parse_evt_eof(data: &[u8], offset: usize) -> Result<EvtEofRecord, EvtxError> {
    let end = offset
        .checked_add(EVT_EOF_RECORD_SIZE)
        .ok_or(EvtxError::Overflow)?;
    let record = data.get(offset..end).ok_or(EvtxError::TooShort {
        needed: end,
        available: data.len(),
    })?;
    if evt_u32(record, 0)? != EVT_EOF_RECORD_SIZE as u32 {
        return Err(EvtxError::BadRecord {
            offset,
            reason: "end-of-file record has the wrong size",
        });
    }
    for (index, expected) in EVT_EOF_SIGNATURES.into_iter().enumerate() {
        if evt_u32(record, 4 + index * 4)? != expected {
            return Err(EvtxError::BadRecord {
                offset,
                reason: "end-of-file record has the wrong signature",
            });
        }
    }
    Ok(EvtEofRecord {
        size: EVT_EOF_RECORD_SIZE as u32,
        start_offset: evt_u32(record, 20)?,
        end_offset: evt_u32(record, 24)?,
        current_record_number: evt_u32(record, 28)?,
        oldest_record_number: evt_u32(record, 32)?,
        end_size: evt_u32(record, 36)?,
    })
}

/// Where the record walk continues after one step.
enum EvtStep {
    /// Continue in the current segment at this offset.
    At(usize),
    /// The segment is finished; continue with the next one.
    Next,
    /// A record was finished across the wrap; continue in the next segment
    /// at this offset.
    NextAt(usize),
}

/// Walk the ring segments and append every record they yield.
///
/// A wrapped log is read as two segments, `[start, end of file)` and then
/// `[header size, end offset)`, which is the order records were written in.
fn walk_evt(
    data: &[u8],
    ring_start: usize,
    start: usize,
    end: usize,
    records: &mut Vec<EvtRecord>,
    warnings: &mut Vec<String>,
) {
    let wrapped = end <= start;
    let segments: [(usize, usize); 2] = if wrapped {
        [(start, data.len()), (ring_start, end)]
    } else {
        [(start, end), (0, 0)]
    };
    let segment_count = if wrapped { 2 } else { 1 };
    let mut segment = 0;
    let mut pos = segments[0].0;
    while segment < segment_count {
        if records.len() >= MAX_EVT_RECORDS {
            warnings.push(format!(
                "record limit of {MAX_EVT_RECORDS} reached, the remaining records are ignored"
            ));
            return;
        }
        let segment_end = segments[segment].1;
        let next = (segment + 1 < segment_count).then(|| segments[segment + 1]);
        match walk_evt_step(data, pos, segment_end, next, records, warnings) {
            EvtStep::At(next_pos) => pos = next_pos,
            EvtStep::Next => {
                segment += 1;
                if segment < segment_count {
                    pos = segments[segment].0;
                }
            }
            EvtStep::NextAt(next_pos) => {
                segment += 1;
                pos = next_pos;
            }
        }
    }
}

/// Read the record at `pos`, or skip to the next one.
fn walk_evt_step(
    data: &[u8],
    pos: usize,
    segment_end: usize,
    next_segment: Option<(usize, usize)>,
    records: &mut Vec<EvtRecord>,
    warnings: &mut Vec<String>,
) -> EvtStep {
    let Some(header_end) = pos.checked_add(8) else {
        return EvtStep::Next;
    };
    if header_end > segment_end {
        return EvtStep::Next;
    }
    let Ok(size_value) = evt_u32(data, pos) else {
        return EvtStep::Next;
    };
    let Ok(signature) = evt_u32(data, pos + 4) else {
        return EvtStep::Next;
    };
    if signature == EVT_EOF_MAGIC {
        // The end-of-file marker can sit in the middle of a file that has
        // wrapped or whose header is stale; skip it and keep reading.
        let next = pos.saturating_add(EVT_EOF_RECORD_SIZE);
        return if next < segment_end {
            EvtStep::At(next)
        } else {
            EvtStep::Next
        };
    }
    if signature != EVT_RECORD_MAGIC {
        return resync_evt(data, pos, segment_end, signature, warnings);
    }
    let size = size_value as usize;
    if size < EVT_LEGACY_RECORD_MIN_SIZE || size > data.len() {
        warnings.push(format!("record at 0x{pos:X}: invalid size {size}"));
        return resync_evt(data, pos, segment_end, signature, warnings);
    }
    let Some(record_end) = pos.checked_add(size) else {
        warnings.push(format!("record at 0x{pos:X}: size {size} overflows"));
        return resync_evt(data, pos, segment_end, signature, warnings);
    };
    if record_end <= segment_end {
        return match parse_evt_record(&data[pos..record_end], pos, warnings) {
            Some(record) => {
                records.push(record);
                EvtStep::At(record_end)
            }
            None => resync_evt(data, pos, segment_end, signature, warnings),
        };
    }
    // The record crosses the end of the file and continues after the header.
    let Some((next_start, next_end)) = next_segment else {
        warnings.push(format!(
            "record at 0x{pos:X}: size {size} extends past the log data"
        ));
        return EvtStep::Next;
    };
    let first_length = segment_end - pos;
    let remaining = size - first_length;
    if remaining > next_end.saturating_sub(next_start) {
        warnings.push(format!(
            "record at 0x{pos:X}: size {size} does not fit in the log"
        ));
        return EvtStep::Next;
    }
    let mut buffer = Vec::with_capacity(size);
    buffer.extend_from_slice(&data[pos..segment_end]);
    buffer.extend_from_slice(&data[next_start..next_start + remaining]);
    if let Some(record) = parse_evt_record(&buffer, pos, warnings) {
        records.push(record);
    }
    EvtStep::NextAt(next_start + remaining)
}

/// Skip a damaged record: find the next record signature, or finish the
/// segment. Padding and zeroed space are skipped without a warning.
fn resync_evt(
    data: &[u8],
    pos: usize,
    segment_end: usize,
    signature: u32,
    warnings: &mut Vec<String>,
) -> EvtStep {
    let empty_tail = is_evt_empty_tail(data, pos, segment_end);
    match find_evt_signature(data, pos.saturating_add(8), segment_end) {
        Some(next) => {
            if !empty_tail {
                warnings.push(format!(
                    "record at 0x{pos:X}: unexpected signature 0x{signature:08X}, resynchronized at 0x{next:X}"
                ));
            }
            EvtStep::At(next)
        }
        None => {
            if !empty_tail {
                warnings.push(format!(
                    "record at 0x{pos:X}: unexpected signature 0x{signature:08X}, no further records"
                ));
            }
            EvtStep::Next
        }
    }
}

/// Find the next `LfLe` record signature in `[from, end)` and return the
/// offset of the record it starts.
fn find_evt_signature(data: &[u8], from: usize, end: usize) -> Option<usize> {
    let end = end.min(data.len());
    if from >= end {
        return None;
    }
    let window = data.get(from..end)?;
    let needle = EVT_RECORD_MAGIC.to_le_bytes();
    window
        .windows(needle.len())
        .position(|candidate| candidate == needle)
        .and_then(|index| from.checked_add(index))
        .and_then(|signature| signature.checked_sub(4))
}

/// Whether the rest of the segment is unused space: zero bytes or the 0x27
/// padding pattern.
fn is_evt_empty_tail(data: &[u8], start: usize, end: usize) -> bool {
    data.get(start..end).is_some_and(|tail| {
        tail.iter()
            .all(|&byte| byte == 0 || byte == EVT_PADDING_BYTE)
    })
}

/// The byte range of a record member, if it lies inside the record body.
fn evt_record_range(
    record_length: usize,
    offset: usize,
    length: usize,
) -> Option<std::ops::Range<usize>> {
    if length == 0 || offset < EVT_LEGACY_RECORD_HEADER_SIZE {
        return None;
    }
    let end = offset.checked_add(length)?;
    let body_end = record_length.checked_sub(4)?;
    if end > body_end {
        return None;
    }
    Some(offset..end)
}

/// Copy a SID or data member, validating its offset and size against the
/// record instead of trusting them.
fn read_evt_member(
    record: &[u8],
    offset: usize,
    length: usize,
    what: &str,
    record_offset: usize,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    if length == 0 {
        return None;
    }
    if length > MAX_EVT_RECORD_DATA {
        warnings.push(format!(
            "record at 0x{record_offset:X}: {what} of {length} bytes is too large, ignored"
        ));
        return None;
    }
    let Some(range) = evt_record_range(record.len(), offset, length) else {
        warnings.push(format!(
            "record at 0x{record_offset:X}: {what} (offset 0x{offset:X}, size {length}) is outside the record"
        ));
        return None;
    };
    Some(record[range].to_vec())
}

/// Parse one complete record. `offset` is where it starts in the file, for
/// reporting; every offset inside the record is validated against the
/// record's own length.
fn parse_evt_record(record: &[u8], offset: usize, warnings: &mut Vec<String>) -> Option<EvtRecord> {
    let record_length = record.len();
    if record_length < EVT_LEGACY_RECORD_MIN_SIZE {
        return None;
    }
    let length = evt_u32(record, 0).ok()?;
    if length as usize != record_length {
        warnings.push(format!(
            "record at 0x{offset:X}: size {length} does not match its length {record_length}"
        ));
    }
    if evt_u32(record, 4).ok()? != EVT_RECORD_MAGIC {
        return None;
    }
    let record_number = evt_u32(record, 8).ok()?;
    let time_generated = evt_u32(record, 12).ok()?;
    let time_written = evt_u32(record, 16).ok()?;
    let event_id = evt_u32(record, 20).ok()?;
    let event_type = evt_u16(record, 24).ok()?;
    let num_strings = evt_u16(record, 26).ok()?;
    let event_category = evt_u16(record, 28).ok()?;
    // Reserved flags at 30 and the closing record number at 32 are not
    // exposed.
    let string_offset = evt_u32(record, 36).ok()? as usize;
    let user_sid_length = evt_u32(record, 40).ok()? as usize;
    let user_sid_offset = evt_u32(record, 44).ok()? as usize;
    let data_length = evt_u32(record, 48).ok()? as usize;
    let data_offset = evt_u32(record, 52).ok()? as usize;

    let body_end = record_length - 4;
    let size_copy = evt_u32(record, body_end).ok()?;
    if size_copy != length {
        warnings.push(format!(
            "record at 0x{offset:X}: trailing size {size_copy} does not match {length}"
        ));
    }

    let mut pos = EVT_LEGACY_RECORD_HEADER_SIZE;
    let (source_name, next) = read_nul_utf16le(record, pos, body_end.saturating_sub(pos));
    pos = next;
    let (computer_name, _) = read_nul_utf16le(record, pos, body_end.saturating_sub(pos));

    let mut strings = Vec::new();
    if num_strings > 0 {
        if evt_record_range(record_length, string_offset, 1).is_some() {
            let count = usize::from(num_strings).min(MAX_EVT_STRINGS);
            if usize::from(num_strings) > MAX_EVT_STRINGS {
                warnings.push(format!(
                    "record at 0x{offset:X}: {num_strings} strings, only {MAX_EVT_STRINGS} are read"
                ));
            }
            let mut position = string_offset;
            for _ in 0..count {
                if position >= body_end {
                    warnings.push(format!("record at 0x{offset:X}: string data is truncated"));
                    break;
                }
                let (text, next) = read_nul_utf16le(record, position, body_end - position);
                strings.push(text);
                if next <= position {
                    break;
                }
                position = next;
            }
        } else {
            warnings.push(format!(
                "record at 0x{offset:X}: strings offset 0x{string_offset:X} is outside the record"
            ));
        }
    }

    let user_sid = read_evt_member(
        record,
        user_sid_offset,
        user_sid_length,
        "user SID",
        offset,
        warnings,
    );
    let event_data = read_evt_member(
        record,
        data_offset,
        data_length,
        "event data",
        offset,
        warnings,
    )
    .unwrap_or_default();

    Some(EvtRecord {
        offset,
        length,
        record_number,
        time_generated,
        time_written,
        event_id,
        event_type,
        num_strings,
        event_category,
        source_name,
        computer_name,
        user_sid,
        strings,
        data: event_data,
    })
}
/// The 4 KiB file header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvtxHeader {
    pub first_chunk: u64,
    pub last_chunk: u64,
    pub next_record_id: u64,
    pub header_size: u32,
    pub minor_version: u16,
    pub major_version: u16,
    pub header_block_size: u16,
    pub chunk_count: u16,
    pub flags: u32,
    pub checksum: u32,
    /// CRC-32 of the first 120 header bytes.
    pub computed_checksum: u32,
}

impl EvtxHeader {
    /// Whether the header checksum matches the data.
    pub fn checksum_ok(&self) -> bool {
        self.checksum == self.computed_checksum
    }

    /// Whether the file was open when it was copied: logs are written with
    /// the dirty flag set and cleared on a clean close.
    pub fn is_dirty(&self) -> bool {
        self.flags & FILE_FLAG_DIRTY != 0
    }

    /// Whether the log reached its configured size.
    pub fn is_full(&self) -> bool {
        self.flags & FILE_FLAG_FULL != 0
    }

    fn parse(bytes: &[u8]) -> Result<Self, EvtxError> {
        if slice_at(bytes, 0, FILE_MAGIC.len())? != FILE_MAGIC {
            return Err(EvtxError::BadSignature);
        }
        let minor_version = u16_at(bytes, 0x24)?;
        let major_version = u16_at(bytes, 0x26)?;
        if major_version != FILE_VERSION_MAJOR {
            return Err(EvtxError::UnsupportedVersion {
                major: major_version,
                minor: minor_version,
            });
        }
        let header_block_size = u16_at(bytes, 0x28)?;
        if (header_block_size as usize) < FILE_HEADER_CHECKSUM_LEN {
            return Err(EvtxError::BadHeader(
                "header block size is smaller than the header checksum area",
            ));
        }
        Ok(EvtxHeader {
            first_chunk: u64_at(bytes, 0x08)?,
            last_chunk: u64_at(bytes, 0x10)?,
            next_record_id: u64_at(bytes, 0x18)?,
            header_size: u32_at(bytes, 0x20)?,
            minor_version,
            major_version,
            header_block_size,
            chunk_count: u16_at(bytes, 0x2A)?,
            flags: u32_at(bytes, 0x78)?,
            checksum: u32_at(bytes, 0x7C)?,
            computed_checksum: crc32fast::hash(slice_at(bytes, 0, FILE_HEADER_CHECKSUM_LEN)?),
        })
    }
}

/// One 64 KiB chunk's header and tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub first_record_number: u64,
    pub last_record_number: u64,
    pub first_record_id: u64,
    pub last_record_id: u64,
    /// Offset of the last record, relative to the chunk start.
    pub last_record_offset: u32,
    /// Offset where the used record data ends, relative to the chunk start.
    pub free_space_offset: u32,
    pub event_records_checksum: u32,
    pub event_records_checksum_computed: u32,
    /// Chunk flags; bit 0 is set in the chunks Windows writes.
    pub flags: u32,
    pub header_checksum: u32,
    pub header_checksum_computed: u32,
    /// Non-zero offsets of the name string table.
    pub name_string_offsets: Vec<u32>,
    /// Non-zero offsets of the template table.
    pub template_offsets: Vec<u32>,
    /// Event records recovered from this chunk.
    pub record_count: usize,
}

impl Chunk {
    pub fn header_checksum_ok(&self) -> bool {
        self.header_checksum == self.header_checksum_computed
    }

    pub fn event_records_checksum_ok(&self) -> bool {
        self.event_records_checksum == self.event_records_checksum_computed
    }
}

/// One event record: its identity, the System fields pulled out for the
/// record list, and the reconstructed XML document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRecord {
    /// Record number from the record header.
    pub record_id: u64,
    /// Record timestamp in unix seconds, from the record header.
    pub timestamp: Option<u64>,
    /// `System/EventID`.
    pub event_id: Option<u32>,
    /// `System/Provider@Name`.
    pub provider: Option<String>,
    /// `System/Level`.
    pub level: Option<u32>,
    /// `System/Computer`.
    pub computer: Option<String>,
    /// `System/Channel`.
    pub channel: Option<String>,
    /// The content of the `UserData` element as XML text.
    pub user_data: Option<String>,
    /// Whether the record was recovered from slack or from a chunk of a dirty
    /// log rather than from the chunk's record table.
    pub recovered: bool,
    /// Non-fatal problems found while parsing this record.
    pub warnings: Vec<String>,
    document: XmlElement,
}

impl EventRecord {
    /// A field of the `System` element by element name, e.g. `EventID`,
    /// `Computer` or `TimeCreated`. Elements with no text fall back to their
    /// `Name`, `SystemTime` or first attribute, so `Provider` gives the
    /// provider name and `TimeCreated` the creation time.
    pub fn field(&self, name: &str) -> Option<String> {
        let system = self.system()?;
        let element = system.children.iter().find_map(|node| match node {
            XmlNode::Element(element) if element.name == name => Some(element),
            _ => None,
        })?;
        if let Some(text) = element.text() {
            return Some(text);
        }
        element
            .attribute("Name")
            .or_else(|| element.attribute("SystemTime"))
            .or_else(|| element.attributes.first().map(XmlAttribute::text))
    }

    /// The record as XML text.
    pub fn xml(&self) -> String {
        let mut out = String::new();
        for child in &self.document.children {
            write_node(child, &mut out);
        }
        out
    }

    fn fill_summary(&mut self) {
        self.event_id = self
            .field("EventID")
            .and_then(|text| text.trim().parse().ok());
        self.level = self
            .field("Level")
            .and_then(|text| text.trim().parse().ok());
        self.provider = self.field("Provider");
        self.computer = self.field("Computer");
        self.channel = self.field("Channel");
        self.user_data = self.user_data_text();
    }

    fn system(&self) -> Option<&XmlElement> {
        find_element(&self.document.children, "System")
    }

    fn user_data_text(&self) -> Option<String> {
        let user_data = find_element(&self.document.children, "UserData")?;
        let mut out = String::new();
        for child in &user_data.children {
            write_node(child, &mut out);
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

/// The record as XML text.
pub fn record_xml(record: &EventRecord) -> String {
    record.xml()
}

/// A parsed EVTX file: header, chunks, records and non-fatal problems.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evtx {
    header: EvtxHeader,
    chunks: Vec<Chunk>,
    records: Vec<EventRecord>,
    warnings: Vec<String>,
    template_cache: TemplateCacheStats,
}

/// What one recovery pass found, with the template cache counters and every
/// non-fatal problem of the parse.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Records the normal record walks do not reach, recovered from chunk
    /// slack, file header slack or the rest of a dirty chunk. Each one has
    /// [`EventRecord::recovered`] set.
    pub recovered_records: Vec<EventRecord>,
    /// Counters of the template cache shared by the chunks.
    pub templates: TemplateCacheStats,
    /// The parse warnings, including the recovery ones.
    pub warnings: Vec<String>,
}

impl Evtx {
    /// Parse a complete EVTX file.
    ///
    /// # Errors
    ///
    /// [`EvtxError`] when the signature or version is unknown, the file or a
    /// declared chunk is truncated, or a BinXML structure cannot be read.
    /// Checksum mismatches, a dirty file, a chunk without a signature and
    /// damaged records are reported in [`Evtx::warnings`] instead.
    pub fn parse(bytes: &[u8]) -> Result<Evtx, EvtxError> {
        Self::parse_internal(bytes, false)
    }

    /// Parse a complete EVTX file and recover the records the normal parse
    /// leaves out: complete event records in the unused space of each chunk
    /// and of the file header and, when the file was not closed cleanly,
    /// records beyond the last written one of every chunk. [`Evtx::parse`]
    /// itself is unchanged.
    ///
    /// Every recovered record is bounds-checked like a normal one and carries
    /// [`EventRecord::recovered`]. The number of records and templates is
    /// capped, and the problems found are in [`RecoveryReport::warnings`].
    ///
    /// # Errors
    ///
    /// The errors of [`Evtx::parse`].
    pub fn recover(bytes: &[u8]) -> Result<RecoveryReport, EvtxError> {
        let evtx = Self::parse_internal(bytes, true)?;
        Ok(RecoveryReport {
            recovered_records: evtx
                .records
                .iter()
                .filter(|record| record.recovered)
                .cloned()
                .collect(),
            templates: evtx.template_cache,
            warnings: evtx.warnings.clone(),
        })
    }

    fn parse_internal(bytes: &[u8], recover: bool) -> Result<Evtx, EvtxError> {
        let header = EvtxHeader::parse(bytes)?;
        let mut warnings = Vec::new();
        if !header.checksum_ok() {
            warnings.push(format!(
                "file header checksum mismatch: stored 0x{:08X}, computed 0x{:08X}",
                header.checksum, header.computed_checksum
            ));
        }
        if header.is_dirty() {
            warnings.push("file was not cleanly closed (dirty flag set)".to_string());
        }

        let chunks_start = header.header_block_size as usize;
        let chunks_size = (header.chunk_count as usize)
            .checked_mul(CHUNK_SIZE)
            .ok_or(EvtxError::Overflow)?;
        let needed = chunks_start
            .checked_add(chunks_size)
            .ok_or(EvtxError::Overflow)?;
        if bytes.len() < needed {
            return Err(EvtxError::TooShort {
                needed,
                available: bytes.len(),
            });
        }

        let mut chunks = Vec::new();
        let mut records = Vec::new();
        let mut template_cache = TemplateCache::default();
        let mut recovery = recover.then(RecoveryContext::default);
        let declared = header.chunk_count as usize;
        let mut undeclared = 0;
        for (index, chunk_bytes) in bytes[chunks_start..].chunks_exact(CHUNK_SIZE).enumerate() {
            // The header of a file that was not closed cleanly can count too
            // few chunks.
            if index >= declared {
                if !chunk_bytes.starts_with(CHUNK_MAGIC) {
                    continue;
                }
                undeclared += 1;
            }
            if let Some(chunk) = parse_chunk(
                chunk_bytes,
                index,
                &mut records,
                &mut warnings,
                &mut template_cache,
                recovery.as_mut(),
                header.is_dirty(),
            )? {
                chunks.push(chunk);
            }
        }
        if undeclared > 0 {
            warnings.push(format!(
                "{undeclared} chunk(s) follow the {declared} the file header counts"
            ));
        }
        if let Some(context) = recovery.as_mut() {
            recover_header_slack(bytes, &header, &mut records, &mut warnings, context);
        }
        Ok(Evtx {
            header,
            chunks,
            records,
            warnings,
            template_cache: template_cache.stats,
        })
    }

    pub fn header(&self) -> &EvtxHeader {
        &self.header
    }

    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// Every recovered event record.
    pub fn records(&self) -> Vec<EventRecord> {
        self.records.clone()
    }

    /// Non-fatal problems: checksum mismatches, a dirty file, skipped
    /// chunks and damaged records.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Counters of the template cache shared by the chunks of the file.
    pub fn template_cache_stats(&self) -> TemplateCacheStats {
        self.template_cache
    }
}

/// Parse one chunk and append its records.
fn parse_chunk(
    bytes: &[u8],
    index: usize,
    records: &mut Vec<EventRecord>,
    warnings: &mut Vec<String>,
    cache: &mut TemplateCache,
    mut recovery: Option<&mut RecoveryContext>,
    dirty: bool,
) -> Result<Option<Chunk>, EvtxError> {
    if slice_at(bytes, 0, CHUNK_MAGIC.len())? != CHUNK_MAGIC {
        warnings.push(format!(
            "chunk {index}: missing ElfChnk signature, chunk skipped"
        ));
        return Ok(None);
    }
    let first_record_number = u64_at(bytes, 0x08)?;
    let last_record_number = u64_at(bytes, 0x10)?;
    let first_record_id = u64_at(bytes, 0x18)?;
    let last_record_id = u64_at(bytes, 0x20)?;
    let last_record_offset = u32_at(bytes, 0x2C)?;
    let free_space_offset = u32_at(bytes, 0x30)?;
    let event_records_checksum = u32_at(bytes, 0x34)?;
    let flags = u32_at(bytes, 0x78)?;
    let header_checksum = u32_at(bytes, 0x7C)?;

    let free = free_space_offset as usize;
    let free_valid = (CHUNK_HEADER_SIZE..=CHUNK_SIZE).contains(&free);
    if !free_valid {
        warnings.push(format!(
            "chunk {index}: free space offset 0x{free:X} is outside the chunk data, {}",
            if recovery.is_some() {
                "scanning the chunk for records"
            } else {
                "chunk skipped"
            }
        ));
        if recovery.is_none() {
            return Ok(None);
        }
    }
    let used = if free_valid { free } else { CHUNK_HEADER_SIZE };
    if last_record_offset as usize > used
        || (last_record_offset != 0 && (last_record_offset as usize) < CHUNK_HEADER_SIZE)
    {
        warnings.push(format!(
            "chunk {index}: last record offset 0x{last_record_offset:X} is outside the used data (0x200..0x{free:X})"
        ));
    }

    let mut header_hasher = crc32fast::Hasher::new();
    header_hasher.update(slice_at(bytes, 0, CHUNK_HEADER_CHECKSUM_FIRST)?);
    header_hasher.update(slice_at(
        bytes,
        CHUNK_HEADER_CHECKSUM_SECOND,
        CHUNK_HEADER_CHECKSUM_END - CHUNK_HEADER_CHECKSUM_SECOND,
    )?);
    let header_checksum_computed = header_hasher.finalize();
    if header_checksum != header_checksum_computed {
        warnings.push(format!(
            "chunk {index}: header checksum mismatch: stored 0x{header_checksum:08X}, computed 0x{header_checksum_computed:08X}"
        ));
    }
    let event_records_checksum_computed = crc32fast::hash(slice_at(
        bytes,
        CHUNK_HEADER_SIZE,
        used - CHUNK_HEADER_SIZE,
    )?);
    if free_valid && event_records_checksum != event_records_checksum_computed {
        warnings.push(format!(
            "chunk {index}: event records checksum mismatch: stored 0x{event_records_checksum:08X}, computed 0x{event_records_checksum_computed:08X}"
        ));
    }

    let name_string_offsets =
        read_offset_table(bytes, CHUNK_NAME_TABLE_OFFSET, CHUNK_NAME_TABLE_COUNT);
    let template_offsets = read_offset_table(
        bytes,
        CHUNK_TEMPLATE_TABLE_OFFSET,
        CHUNK_TEMPLATE_TABLE_COUNT,
    );

    let mut parser = ChunkParser::new(bytes, cache);
    let mut offset = CHUNK_HEADER_SIZE;
    let mut walk_end = offset;
    while offset + 4 <= used {
        if records.len() >= MAX_RECORDS {
            warnings.push(format!(
                "record limit of {MAX_RECORDS} reached, the remaining records are ignored"
            ));
            break;
        }
        match parser.parse_record(offset, used) {
            Ok(Some((record, size))) => {
                for warning in &record.warnings {
                    warnings.push(format!(
                        "chunk {index}, record {}: {warning}",
                        record.record_id
                    ));
                }
                if let Some(context) = recovery.as_deref_mut() {
                    context.ids.insert(record.record_id);
                }
                records.push(record);
                offset += size;
                walk_end = offset;
            }
            Ok(None) => break,
            Err(error) => {
                warnings.push(format!("chunk {index}, record at 0x{offset:X}: {error}"));
                break;
            }
        }
    }

    if let Some(context) = recovery.as_deref_mut() {
        // Without a trustworthy free space offset, or in a dirty log whose
        // header may lag behind the records, the walk's end is the only
        // boundary known to hold no unread record.
        let scan_start = if dirty || !free_valid { walk_end } else { used };
        let recovered_here = scan_chunk_records(
            bytes,
            index,
            scan_start,
            records,
            warnings,
            &mut parser,
            context,
        );
        if recovered_here > 0 {
            if dirty {
                warnings.push(format!(
                    "chunk {index}: dirty log, recovered {recovered_here} record(s) beyond the last written record"
                ));
            } else {
                warnings.push(format!(
                    "chunk {index}: recovered {recovered_here} record(s) from unused space"
                ));
            }
        }
    }

    Ok(Some(Chunk {
        first_record_number,
        last_record_number,
        first_record_id,
        last_record_id,
        last_record_offset,
        free_space_offset,
        event_records_checksum,
        event_records_checksum_computed,
        flags,
        header_checksum,
        header_checksum_computed,
        name_string_offsets,
        template_offsets,
        record_count: parser.record_count,
    }))
}

/// State of one recovery pass: the cap, whether it was reported, and the
/// record ids already present so a stale copy is not recovered twice.
#[derive(Default)]
struct RecoveryContext {
    recovered: usize,
    limit_warned: bool,
    ids: HashSet<u64>,
}

impl RecoveryContext {
    /// Whether the recovered record cap has been reached, warning once.
    fn at_limit(&mut self, warnings: &mut Vec<String>) -> bool {
        if self.recovered < MAX_RECOVERED_RECORDS {
            return false;
        }
        if !self.limit_warned {
            warnings.push(format!(
                "recovered record limit of {MAX_RECOVERED_RECORDS} reached, the rest are ignored"
            ));
            self.limit_warned = true;
        }
        true
    }
}

/// Scan `[from, CHUNK_SIZE)` for complete records the record walk did not
/// reach and append them. Returns how many were recovered.
fn scan_chunk_records(
    chunk: &[u8],
    index: usize,
    from: usize,
    records: &mut Vec<EventRecord>,
    warnings: &mut Vec<String>,
    parser: &mut ChunkParser<'_>,
    context: &mut RecoveryContext,
) -> usize {
    let mut found = 0;
    let mut pos = from.min(CHUNK_SIZE);
    while pos + RECORD_HEADER_SIZE <= CHUNK_SIZE {
        if context.at_limit(warnings) {
            break;
        }
        let Some(candidate) = find_record_magic(chunk, pos, CHUNK_SIZE) else {
            break;
        };
        let Some(size) = complete_record_size(chunk, candidate, CHUNK_SIZE) else {
            pos = candidate + 1;
            continue;
        };
        let id = u64_at(chunk, candidate + 8).unwrap_or(0);
        if !context.ids.insert(id) {
            pos = candidate + size;
            continue;
        }
        match parser.parse_record(candidate, CHUNK_SIZE) {
            Ok(Some((mut record, _))) => {
                record.recovered = true;
                for warning in &record.warnings {
                    warnings.push(format!(
                        "chunk {index}, recovered record {}: {warning}",
                        record.record_id
                    ));
                }
                context.recovered += 1;
                found += 1;
                records.push(record);
                pos = candidate + size;
            }
            _ => {
                context.ids.remove(&id);
                pos = candidate + 1;
            }
        }
    }
    found
}

/// Recover complete records from the unused part of the file header block.
/// A record there has no chunk around it, so only its header fields are
/// recovered and its BinXML is left undecoded.
fn recover_header_slack(
    bytes: &[u8],
    header: &EvtxHeader,
    records: &mut Vec<EventRecord>,
    warnings: &mut Vec<String>,
    context: &mut RecoveryContext,
) {
    let end = (header.header_block_size as usize).min(bytes.len());
    if end <= FILE_HEADER_USED_SIZE {
        return;
    }
    let declared = header.header_size as usize;
    let start = if (FILE_HEADER_USED_SIZE..=end).contains(&declared) {
        declared
    } else {
        FILE_HEADER_USED_SIZE
    };
    let mut found = 0;
    let mut pos = start;
    while pos + RECORD_HEADER_SIZE <= end {
        if context.at_limit(warnings) {
            break;
        }
        let Some(candidate) = find_record_magic(bytes, pos, end) else {
            break;
        };
        let Some(size) = complete_record_size(bytes, candidate, end) else {
            pos = candidate + 1;
            continue;
        };
        let id = u64_at(bytes, candidate + 8).unwrap_or(0);
        if context.ids.insert(id) {
            let filetime = u64_at(bytes, candidate + 16).unwrap_or(0);
            context.recovered += 1;
            found += 1;
            records.push(EventRecord {
                record_id: id,
                timestamp: (filetime != 0).then(|| filetime_to_unix(filetime)),
                event_id: None,
                provider: None,
                level: None,
                computer: None,
                channel: None,
                user_data: None,
                recovered: true,
                warnings: vec![
                    "recovered from the file header slack, without a chunk to resolve its BinXML"
                        .to_string(),
                ],
                document: XmlElement::default(),
            });
        }
        pos = candidate + size;
    }
    if found > 0 {
        warnings.push(format!(
            "file header: recovered {found} record(s) from header slack"
        ));
    }
}

/// The first offset of the record magic in `[from, end)`.
fn find_record_magic(data: &[u8], from: usize, end: usize) -> Option<usize> {
    let end = end.min(data.len());
    if from >= end {
        return None;
    }
    let window = data.get(from..end)?;
    window
        .windows(RECORD_MAGIC.len())
        .position(|candidate| candidate == RECORD_MAGIC.as_slice())
        .and_then(|index| from.checked_add(index))
}

/// The size of a complete record starting at `offset`, when the bytes there
/// look like one: the record magic, a plausible size that fits before `end`,
/// a matching trailing size and a non-zero record id.
fn complete_record_size(data: &[u8], offset: usize, end: usize) -> Option<usize> {
    if u32_at(data, offset).ok()? != RECORD_SIGNATURE {
        return None;
    }
    let size = u32_at(data, offset.checked_add(4)?).ok()? as usize;
    if size < RECORD_MIN_SIZE {
        return None;
    }
    let record_end = offset.checked_add(size)?;
    if record_end > end {
        return None;
    }
    if u32_at(data, record_end - 4).ok()? as usize != size {
        return None;
    }
    if u64_at(data, offset.checked_add(8)?).ok()? == 0 {
        return None;
    }
    Some(size)
}

fn read_offset_table(bytes: &[u8], start: usize, count: usize) -> Vec<u32> {
    let mut offsets = Vec::new();
    for index in 0..count {
        let entry_start = start + index * 4;
        let Some(entry) = bytes.get(entry_start..entry_start + 4) else {
            break;
        };
        let offset = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        if offset != 0 {
            offsets.push(offset);
        }
    }
    offsets
}

/// Counters of the template cache shared by the chunks of a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TemplateCacheStats {
    /// Template instances whose definition was reused from another chunk.
    pub hits: usize,
    /// Template instances whose definition had to be parsed.
    pub misses: usize,
    /// Definitions currently held in the cache.
    pub definitions: usize,
}

/// One parsed template definition held across chunks.
#[derive(Clone)]
struct CachedTemplate {
    /// Size of the definition fragment.
    size: usize,
    /// CRC-32 of the definition fragment, to reject a reused GUID whose
    /// definition differs.
    checksum: u32,
    nodes: Rc<Vec<XmlNode>>,
}

/// Template definitions shared by every chunk of one file, keyed by the GUID
/// stored in the definition header. The template table is per chunk, so this
/// is what lets a later chunk reuse a definition an earlier one parsed.
#[derive(Default)]
struct TemplateCache {
    entries: HashMap<[u8; 16], CachedTemplate>,
    /// Definition fragment bytes held in `entries`.
    bytes: usize,
    stats: TemplateCacheStats,
}

impl TemplateCache {
    /// The cached definition at `offset`, when its GUID, size and checksum
    /// all match a parsed one.
    fn get(&mut self, chunk: &[u8], offset: usize) -> Result<Option<Rc<Vec<XmlNode>>>, EvtxError> {
        let (guid, size, checksum) = template_identity(chunk, offset)?;
        let Some(entry) = self.entries.get(&guid) else {
            return Ok(None);
        };
        if entry.size != size || entry.checksum != checksum {
            return Ok(None);
        }
        Ok(Some(Rc::clone(&entry.nodes)))
    }

    /// Cache a parsed definition, up to the entry and byte caps.
    fn put(
        &mut self,
        chunk: &[u8],
        offset: usize,
        nodes: Rc<Vec<XmlNode>>,
    ) -> Result<(), EvtxError> {
        if self.entries.len() >= MAX_TEMPLATE_CACHE {
            return Ok(());
        }
        let (guid, size, checksum) = template_identity(chunk, offset)?;
        if self.bytes.saturating_add(size) > MAX_TEMPLATE_CACHE_BYTES {
            return Ok(());
        }
        if let std::collections::hash_map::Entry::Vacant(entry) = self.entries.entry(guid) {
            entry.insert(CachedTemplate {
                size,
                checksum,
                nodes,
            });
            self.bytes += size;
            self.stats.definitions = self.entries.len();
        }
        Ok(())
    }
}

/// The GUID, fragment size and fragment checksum of the template definition
/// at `offset`: the next-definition offset, the GUID and the size precede it.
fn template_identity(chunk: &[u8], offset: usize) -> Result<([u8; 16], usize, u32), EvtxError> {
    let guid_offset = offset.checked_add(4).ok_or(EvtxError::Overflow)?;
    let size_offset = offset
        .checked_add(TEMPLATE_HEADER_SIZE - 4)
        .ok_or(EvtxError::Overflow)?;
    let start = offset
        .checked_add(TEMPLATE_HEADER_SIZE)
        .ok_or(EvtxError::Overflow)?;
    let guid_bytes = slice_at(chunk, guid_offset, 16)?;
    let mut guid = [0u8; 16];
    guid.copy_from_slice(guid_bytes);
    let size = u32_at(chunk, size_offset)? as usize;
    let end = start.checked_add(size).ok_or(EvtxError::Overflow)?;
    let fragment = chunk.get(start..end).ok_or(EvtxError::TooShort {
        needed: end,
        available: chunk.len(),
    })?;
    Ok((guid, size, crc32fast::hash(fragment)))
}

/// Walks one chunk's records and BinXML streams.
struct ChunkParser<'a> {
    chunk: &'a [u8],
    template_cache: &'a mut TemplateCache,
    pos: usize,
    end: usize,
    tokens: usize,
    nodes: usize,
    record_count: usize,
    /// Template definitions by their offset.
    templates: HashMap<usize, Rc<Vec<XmlNode>>>,
    definition_bytes: usize,
    expanded_bytes: usize,
}

impl<'a> ChunkParser<'a> {
    fn new(chunk: &'a [u8], template_cache: &'a mut TemplateCache) -> Self {
        ChunkParser {
            chunk,
            template_cache,
            pos: 0,
            end: 0,
            tokens: 0,
            nodes: 0,
            record_count: 0,
            templates: HashMap::new(),
            definition_bytes: 0,
            expanded_bytes: 0,
        }
    }

    fn parse_record(
        &mut self,
        offset: usize,
        limit: usize,
    ) -> Result<Option<(EventRecord, usize)>, EvtxError> {
        let signature = u32_at(self.chunk, offset)?;
        if signature == 0 || signature == u32::MAX {
            return Ok(None);
        }
        if signature != RECORD_SIGNATURE {
            return Err(EvtxError::BadRecord {
                offset,
                reason: "wrong record signature",
            });
        }
        let size = u32_at(self.chunk, offset + 4)? as usize;
        if size < RECORD_MIN_SIZE {
            return Err(EvtxError::BadRecord {
                offset,
                reason: "record size is smaller than the record header",
            });
        }
        let end = offset.checked_add(size).ok_or(EvtxError::Overflow)?;
        if end > limit {
            return Err(EvtxError::BadRecord {
                offset,
                reason: "record extends past the used chunk data",
            });
        }
        let trailing_size = u32_at(self.chunk, end - 4)? as usize;
        if trailing_size != size {
            return Err(EvtxError::BadRecord {
                offset,
                reason: "trailing size does not match the record size",
            });
        }

        let record_id = u64_at(self.chunk, offset + 8)?;
        let filetime = u64_at(self.chunk, offset + 16)?;
        let mut record = EventRecord {
            record_id,
            timestamp: (filetime != 0).then(|| filetime_to_unix(filetime)),
            event_id: None,
            provider: None,
            level: None,
            computer: None,
            channel: None,
            user_data: None,
            recovered: false,
            warnings: Vec::new(),
            document: XmlElement::default(),
        };

        let payload_start = offset + RECORD_HEADER_SIZE;
        let payload_end = end - 4;
        match self.parse_binxml(payload_start, payload_end) {
            Ok(document) => {
                record.document = document;
                record.fill_summary();
            }
            Err(error) => record.warnings.push(format!("BinXML error: {error}")),
        }
        self.record_count += 1;
        Ok(Some((record, size)))
    }

    /// Parse one record payload into a document container.
    fn parse_binxml(&mut self, start: usize, end: usize) -> Result<XmlElement, EvtxError> {
        self.pos = start;
        self.end = end;
        self.tokens = 0;
        self.nodes = 0;
        let children = self.parse_fragment(0, true)?;
        Ok(XmlElement {
            name: String::new(),
            attributes: Vec::new(),
            children,
        })
    }

    /// Parse BinXML tokens until the end-of-stream token or the fragment end,
    /// returning the top-level nodes. Element starts carry a dependency id,
    /// except in a fragment that is itself a substitution value.
    fn parse_fragment(
        &mut self,
        depth: usize,
        has_dependency_ids: bool,
    ) -> Result<Vec<XmlNode>, EvtxError> {
        if depth > MAX_DEPTH {
            return Err(EvtxError::DepthLimit);
        }
        let mut stack = vec![XmlElement::default()];
        // Whether content belongs to the last attribute of the open element.
        let mut in_attribute = false;
        loop {
            if self.pos >= self.end {
                break;
            }
            let offset = self.pos;
            let token_byte = self.u8()?;
            let token = token_byte & 0x0F;
            let has_more = token_byte & TOKEN_HAS_MORE != 0;
            self.count_token()?;
            if matches!(token, 0x01..=0x04) {
                in_attribute = false;
            }
            match token {
                // End of stream.
                0x00 => break,
                // Fragment header: major and minor version, flags.
                0x0F => {
                    self.bytes(3)?;
                }
                // Element start: dependency id, data size, name and, when the
                // element has attributes, their size.
                0x01 => {
                    if has_dependency_ids {
                        self.u16()?;
                    }
                    self.u32()?;
                    let name = self.read_name()?;
                    if has_more {
                        self.u32()?;
                    }
                    if stack.len() > MAX_DEPTH {
                        return Err(EvtxError::DepthLimit);
                    }
                    stack.push(XmlElement {
                        name,
                        attributes: Vec::new(),
                        children: Vec::new(),
                    });
                }
                // Element start end.
                0x02 => {}
                // Empty element end.
                0x03 => {
                    let element = pop_element(&mut stack, offset)?;
                    self.push_node(&mut stack, XmlNode::Element(element))?;
                }
                // Element end.
                0x04 => {
                    let element = pop_element(&mut stack, offset)?;
                    self.push_node(&mut stack, XmlNode::Element(element))?;
                }
                // Text value.
                0x05 => {
                    let value_type = self.u8()?;
                    if let Some(node) = self.render_inline_value(value_type)? {
                        self.push_content(&mut stack, in_attribute, node)?;
                    }
                }
                // Attribute name; the tokens of its value follow.
                0x06 => {
                    let name = self.read_name()?;
                    if let Some(element) = stack.last_mut() {
                        element.attributes.push(XmlAttribute {
                            name,
                            value: Vec::new(),
                        });
                    }
                    in_attribute = true;
                }
                // CDATA section.
                0x07 => {
                    let text = self.length_prefixed_utf16()?;
                    self.push_node(&mut stack, XmlNode::CData(text))?;
                }
                // Character reference.
                0x08 => {
                    let value = self.u16()?;
                    let character =
                        char::from_u32(u32::from(value)).unwrap_or(char::REPLACEMENT_CHARACTER);
                    let node = XmlNode::Text(character.to_string());
                    self.push_content(&mut stack, in_attribute, node)?;
                }
                // Entity reference.
                0x09 => {
                    let name = self.read_name()?;
                    let node = XmlNode::Text(entity_text(&name));
                    self.push_content(&mut stack, in_attribute, node)?;
                }
                // Processing instruction target.
                0x0A => {
                    let target = self.read_name()?;
                    self.push_node(
                        &mut stack,
                        XmlNode::ProcessingInstruction {
                            target,
                            data: String::new(),
                        },
                    )?;
                }
                // Processing instruction data.
                0x0B => {
                    let data = self.length_prefixed_utf16()?;
                    match stack
                        .last_mut()
                        .and_then(|element| element.children.last_mut())
                    {
                        Some(XmlNode::ProcessingInstruction {
                            data: instruction_data,
                            ..
                        }) => *instruction_data = data,
                        _ => self.push_node(&mut stack, XmlNode::Text(data))?,
                    }
                }
                // Template instance.
                0x0C => {
                    let nodes = self.parse_template_instance(depth)?;
                    for node in nodes {
                        self.push_node(&mut stack, node)?;
                    }
                }
                // Normal or optional substitution placeholder.
                0x0D | 0x0E => {
                    let index = self.u16()?;
                    let _value_type = self.u8()?;
                    let reference = SubstitutionRef {
                        index,
                        optional: token == 0x0E,
                    };
                    let node = XmlNode::Substitution(reference);
                    self.push_content(&mut stack, in_attribute, node)?;
                }
                _ => {
                    return Err(EvtxError::BadBinXml {
                        offset,
                        reason: "unknown BinXML token",
                    });
                }
            }
        }
        // Unbalanced elements are closed rather than rejected: the record is
        // still worth showing.
        while stack.len() > 1 {
            let element = pop_element(&mut stack, self.pos)?;
            self.push_node(&mut stack, XmlNode::Element(element))?;
        }
        Ok(stack.pop().map(|root| root.children).unwrap_or_default())
    }

    /// Parse a template instance: its definition (once) and its substitution
    /// array, then fill the definition's placeholders.
    fn parse_template_instance(&mut self, depth: usize) -> Result<Vec<XmlNode>, EvtxError> {
        if depth >= MAX_DEPTH {
            return Err(EvtxError::DepthLimit);
        }
        let _unknown = self.u8()?;
        let _template_id = self.u32()?;
        let definition_offset = self.u32()? as usize;
        // The first instance holds the definition; later ones point back at it.
        let is_inline = definition_offset == self.pos;
        if is_inline {
            let size = u32_at(self.chunk, definition_offset + TEMPLATE_HEADER_SIZE - 4)?;
            self.bytes(TEMPLATE_HEADER_SIZE)?;
            self.bytes(size as usize)?;
        }
        let definition = match self.templates.get(&definition_offset) {
            Some(definition) => Rc::clone(definition),
            None => {
                let chunk = self.chunk;
                let cached = self.template_cache.get(chunk, definition_offset)?;
                let nodes = match cached {
                    Some(nodes) => {
                        self.template_cache.stats.hits += 1;
                        nodes
                    }
                    None => {
                        self.template_cache.stats.misses += 1;
                        let nodes = Rc::new(self.parse_definition(definition_offset, depth + 1)?);
                        self.template_cache
                            .put(chunk, definition_offset, Rc::clone(&nodes))?;
                        nodes
                    }
                };
                self.templates.insert(definition_offset, Rc::clone(&nodes));
                nodes
            }
        };
        let substitutions = self.read_substitution_array()?;
        self.instantiate(&definition, &substitutions, depth + 1)
    }

    /// Parse the template definition at `offset`: the offset of the next one,
    /// a GUID and the size of the fragment that follows.
    fn parse_definition(&mut self, offset: usize, depth: usize) -> Result<Vec<XmlNode>, EvtxError> {
        let start = offset
            .checked_add(TEMPLATE_HEADER_SIZE)
            .ok_or(EvtxError::Overflow)?;
        let size = u32_at(self.chunk, start - 4)? as usize;
        slice_at(self.chunk, start, size)?;
        self.definition_bytes += size;
        if self.definition_bytes > MAX_DEFINITION_BYTES {
            return Err(EvtxError::TooLarge {
                what: "template definitions",
                value: self.definition_bytes as u64,
            });
        }
        self.parse_fragment_at(start, start + size, depth, true)
    }

    /// The substitution descriptors and their data, following a template
    /// definition.
    fn read_substitution_array(&mut self) -> Result<Vec<SubstitutionValue>, EvtxError> {
        let count = self.u32()? as usize;
        if count > MAX_SUBSTITUTIONS {
            return Err(EvtxError::TooLarge {
                what: "substitution count",
                value: count as u64,
            });
        }
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            let size = self.u16()? as usize;
            let value_type = self.u8()?;
            let _reserved = self.u8()?;
            descriptors.push((size, value_type));
        }
        let mut substitutions = Vec::with_capacity(count);
        for (size, value_type) in descriptors {
            let start = self.pos;
            let data = self.bytes(size)?;
            substitutions.push(match value_type {
                0x00 => SubstitutionValue::Null,
                0x21 => SubstitutionValue::BinXml(start, start + size),
                _ if value_type & VALUE_TYPE_ARRAY != 0 => {
                    SubstitutionValue::Array(array_texts(value_type & !VALUE_TYPE_ARRAY, data))
                }
                _ => SubstitutionValue::Text(substitution_text(value_type, data)),
            });
        }
        Ok(substitutions)
    }

    /// Expand placeholders in a template definition with one instance's
    /// substitution values.
    fn instantiate(
        &mut self,
        nodes: &[XmlNode],
        substitutions: &[SubstitutionValue],
        depth: usize,
    ) -> Result<Vec<XmlNode>, EvtxError> {
        if depth > MAX_DEPTH {
            return Err(EvtxError::DepthLimit);
        }
        let mut out = Vec::new();
        for node in nodes {
            match node {
                XmlNode::Substitution(reference) => match substituted(substitutions, *reference)? {
                    SubstitutionValue::Null => {}
                    SubstitutionValue::Text(text) => {
                        self.count_expansion(text.len())?;
                        out.push(XmlNode::Text(text.clone()));
                    }
                    SubstitutionValue::Array(texts) => {
                        let text = texts.join("\n");
                        self.count_expansion(text.len())?;
                        out.push(XmlNode::Text(text));
                    }
                    SubstitutionValue::BinXml(start, end) => {
                        self.count_expansion(end - start)?;
                        out.extend(self.parse_fragment_at(*start, *end, depth + 1, false)?);
                    }
                },
                XmlNode::Element(element) => {
                    self.instantiate_element(element, substitutions, depth, &mut out)?;
                }
                XmlNode::Text(text) | XmlNode::CData(text) => {
                    self.count_expansion(text.len())?;
                    out.push(node.clone());
                }
                XmlNode::ProcessingInstruction { target, data } => {
                    self.count_expansion(target.len() + data.len())?;
                    out.push(node.clone());
                }
            }
        }
        Ok(out)
    }

    /// Expand one element. It is left out when its only content is an optional
    /// value that is not there, and repeated for every value of an array.
    fn instantiate_element(
        &mut self,
        element: &XmlElement,
        substitutions: &[SubstitutionValue],
        depth: usize,
        out: &mut Vec<XmlNode>,
    ) -> Result<(), EvtxError> {
        let only_value = match element.children.as_slice() {
            [XmlNode::Substitution(reference)] => {
                let value = substituted(substitutions, *reference)?;
                if reference.optional && *value == SubstitutionValue::Null {
                    return Ok(());
                }
                Some(value)
            }
            _ => None,
        };
        self.count_expansion(element.name.len())?;
        let mut attributes = Vec::with_capacity(element.attributes.len());
        for attribute in &element.attributes {
            if let [XmlNode::Substitution(reference)] = attribute.value.as_slice()
                && reference.optional
                && *substituted(substitutions, *reference)? == SubstitutionValue::Null
            {
                continue;
            }
            self.count_expansion(attribute.name.len())?;
            attributes.push(XmlAttribute {
                name: attribute.name.clone(),
                value: self.instantiate(&attribute.value, substitutions, depth + 1)?,
            });
        }
        let expanded = XmlElement {
            name: element.name.clone(),
            attributes,
            children: Vec::new(),
        };
        if let Some(SubstitutionValue::Array(texts)) = only_value
            && !texts.is_empty()
        {
            let repeated_bytes = expanded.name.len()
                + expanded
                    .attributes
                    .iter()
                    .map(|attribute| attribute.name.len() + attribute.text().len())
                    .sum::<usize>();
            for text in texts {
                self.count_expansion(repeated_bytes + text.len())?;
                out.push(XmlNode::Element(XmlElement {
                    children: vec![XmlNode::Text(text.clone())],
                    ..expanded.clone()
                }));
            }
            return Ok(());
        }
        let children = self.instantiate(&element.children, substitutions, depth + 1)?;
        out.push(XmlNode::Element(XmlElement {
            children,
            ..expanded
        }));
        Ok(())
    }

    /// Parse the BinXML fragment at `[start, end)` of the chunk and return to
    /// the current position.
    fn parse_fragment_at(
        &mut self,
        start: usize,
        end: usize,
        depth: usize,
        has_dependency_ids: bool,
    ) -> Result<Vec<XmlNode>, EvtxError> {
        let saved_pos = self.pos;
        let saved_end = self.end;
        self.pos = start;
        self.end = end;
        let result = self.parse_fragment(depth, has_dependency_ids);
        self.pos = saved_pos;
        self.end = saved_end;
        result
    }

    /// Read one inline typed value and render it as text.
    fn render_inline_value(&mut self, value_type: u8) -> Result<Option<XmlNode>, EvtxError> {
        let text = match value_type {
            0x00 => String::new(),
            0x01 => self.length_prefixed_utf16()?,
            0x02 => {
                let length = self.u16()? as usize;
                if length > MAX_STRING_CHARS {
                    return Err(EvtxError::TooLarge {
                        what: "ANSI string",
                        value: length as u64,
                    });
                }
                TextEncoding::Windows1252.decode(self.bytes(length)?)
            }
            0x03 => (self.u8()? as i8).to_string(),
            0x04 => self.u8()?.to_string(),
            0x05 => (self.u16()? as i16).to_string(),
            0x06 => self.u16()?.to_string(),
            0x07 => (self.u32()? as i32).to_string(),
            0x08 => self.u32()?.to_string(),
            0x09 => (self.u64()? as i64).to_string(),
            0x0A => self.u64()?.to_string(),
            0x0B => f32::from_bits(self.u32()?).to_string(),
            0x0C => f64::from_bits(self.u64()?).to_string(),
            0x0D => bool_text(self.bytes(4)?),
            0x0E => {
                let size = self.u32()? as usize;
                if size > MAX_BINARY_BYTES {
                    return Err(EvtxError::TooLarge {
                        what: "binary value",
                        value: size as u64,
                    });
                }
                format_hex(self.bytes(size)?, true, "")
            }
            0x0F => format_guid(self.bytes(16)?),
            // The size of a size type is not encoded in the token; Windows
            // writes it as a 32-bit value inline.
            0x10 => self.u32()?.to_string(),
            0x11 => filetime_iso(self.u64()?),
            0x12 => systemtime_iso(self.bytes(16)?),
            0x13 => {
                let size = self.u32()? as usize;
                if size > MAX_BINARY_BYTES {
                    return Err(EvtxError::TooLarge {
                        what: "SID",
                        value: size as u64,
                    });
                }
                format_sid(self.bytes(size)?)
            }
            0x14 => format!("0x{:x}", self.u32()?),
            0x15 => format!("0x{:x}", self.u64()?),
            _ => {
                return Err(EvtxError::BadBinXml {
                    offset: self.pos,
                    reason: "unsupported value type",
                });
            }
        };
        Ok((!text.is_empty()).then_some(XmlNode::Text(text)))
    }

    /// A u16 character count followed by that many UTF-16 code units.
    fn length_prefixed_utf16(&mut self) -> Result<String, EvtxError> {
        let length = self.u16()? as usize;
        if length > MAX_STRING_CHARS {
            return Err(EvtxError::TooLarge {
                what: "string length",
                value: length as u64,
            });
        }
        let byte_length = length.checked_mul(2).ok_or(EvtxError::Overflow)?;
        Ok(TextEncoding::Utf16Le.decode(self.bytes(byte_length)?))
    }

    /// A u32 name offset: the name is stored in the chunk, either inline
    /// right after the offset or in the string table. An inline name is also
    /// part of the stream and is skipped here.
    fn read_name(&mut self) -> Result<String, EvtxError> {
        let offset = self.u32()? as usize;
        let (name, structure_length) = name_string(self.chunk, offset)?;
        if offset == self.pos {
            self.bytes(structure_length)?;
        }
        Ok(name)
    }

    fn count_token(&mut self) -> Result<(), EvtxError> {
        self.tokens += 1;
        if self.tokens > MAX_TOKENS {
            return Err(EvtxError::TooLarge {
                what: "BinXML tokens",
                value: MAX_TOKENS as u64,
            });
        }
        Ok(())
    }

    fn count_expansion(&mut self, text_bytes: usize) -> Result<(), EvtxError> {
        self.expanded_bytes += std::mem::size_of::<XmlNode>() + text_bytes;
        if self.expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(EvtxError::TooLarge {
                what: "expanded templates",
                value: self.expanded_bytes as u64,
            });
        }
        Ok(())
    }

    /// Add a piece of text to the value of the attribute being read, or to the
    /// content of the open element.
    fn push_content(
        &mut self,
        stack: &mut [XmlElement],
        in_attribute: bool,
        node: XmlNode,
    ) -> Result<(), EvtxError> {
        match stack
            .last_mut()
            .and_then(|element| element.attributes.last_mut())
        {
            Some(attribute) if in_attribute => {
                attribute.value.push(node);
                Ok(())
            }
            _ => self.push_node(stack, node),
        }
    }

    fn push_node(&mut self, stack: &mut [XmlElement], node: XmlNode) -> Result<(), EvtxError> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(EvtxError::TooLarge {
                what: "XML nodes",
                value: MAX_NODES as u64,
            });
        }
        let element = stack.last_mut().ok_or(EvtxError::BadBinXml {
            offset: self.pos,
            reason: "node outside any element",
        })?;
        element.children.push(node);
        Ok(())
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], EvtxError> {
        let end = self.pos.checked_add(length).ok_or(EvtxError::Overflow)?;
        if end > self.end {
            return Err(EvtxError::BadBinXml {
                offset: self.pos,
                reason: "token data runs past the end of the fragment",
            });
        }
        let chunk = self.chunk;
        let slice = chunk.get(self.pos..end).ok_or(EvtxError::TooShort {
            needed: end,
            available: chunk.len(),
        })?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, EvtxError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, EvtxError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, EvtxError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, EvtxError> {
        let bytes = self.bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }
}

/// Pop the innermost open element, which the caller attaches to its parent.
fn pop_element(stack: &mut Vec<XmlElement>, offset: usize) -> Result<XmlElement, EvtxError> {
    if stack.len() <= 1 {
        return Err(EvtxError::BadBinXml {
            offset,
            reason: "element end without a start",
        });
    }
    stack.pop().ok_or(EvtxError::BadBinXml {
        offset,
        reason: "element end without a start",
    })
}

/// What a placeholder stands for in one template instance.
fn substituted(
    substitutions: &[SubstitutionValue],
    reference: SubstitutionRef,
) -> Result<&SubstitutionValue, EvtxError> {
    match substitutions.get(reference.index as usize) {
        Some(value) => Ok(value),
        None if reference.optional => Ok(&SubstitutionValue::Null),
        None => Err(EvtxError::BadBinXml {
            offset: 0,
            reason: "substitution index is out of range",
        }),
    }
}

/// The character an entity reference stands for.
fn entity_text(name: &str) -> String {
    match name {
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "amp" => "&".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        _ => format!("&{name};"),
    }
}

/// A name stored in the chunk: the offset of the next name with the same
/// hash, the hash, a u16 character count, UTF-16 and a NUL.
/// Returns the name and the length of its stored structure.
fn name_string(chunk: &[u8], offset: usize) -> Result<(String, usize), EvtxError> {
    let length_offset = offset.checked_add(6).ok_or(EvtxError::Overflow)?;
    let text_length = u16_at(chunk, length_offset)? as usize * 2;
    let text = slice_at(chunk, length_offset + 2, text_length)?;
    Ok((TextEncoding::Utf16Le.decode(text), text_length + 10))
}

/// Render each value of an array of `value_type`.
fn array_texts(value_type: u8, data: &[u8]) -> Vec<String> {
    let value_size = match value_type {
        0x01 => return utf16_strings(data),
        0x02 => {
            return data
                .strip_suffix(&[0])
                .unwrap_or(data)
                .split(|&byte| byte == 0)
                .map(|text| TextEncoding::Windows1252.decode(text))
                .collect();
        }
        0x03 | 0x04 => 1,
        0x05 | 0x06 => 2,
        0x07 | 0x08 | 0x0B | 0x0D | 0x14 => 4,
        0x09 | 0x0A | 0x0C | 0x11 | 0x15 => 8,
        0x0F | 0x12 => 16,
        _ => return vec![format_hex(data, true, "")],
    };
    data.chunks_exact(value_size)
        .map(|value| substitution_text(value_type, value))
        .collect()
}

/// Render substitution data of one type as text.
fn substitution_text(value_type: u8, data: &[u8]) -> String {
    match value_type {
        0x00 => String::new(),
        0x01 => utf16z(data),
        0x02 => TextEncoding::Windows1252.decode(trim_nul(data)),
        0x03 => (le_u8(data) as i8).to_string(),
        0x04 => le_u8(data).to_string(),
        0x05 => (le_u16(data) as i16).to_string(),
        0x06 => le_u16(data).to_string(),
        0x07 => (le_u32(data) as i32).to_string(),
        0x08 => le_u32(data).to_string(),
        0x09 => (le_u64(data) as i64).to_string(),
        0x0A => le_u64(data).to_string(),
        0x0B => f32::from_bits(le_u32(data)).to_string(),
        0x0C => f64::from_bits(le_u64(data)).to_string(),
        0x0D => bool_text(data),
        0x0E => format_hex(data, true, ""),
        0x0F => format_guid(data),
        0x10 => {
            if data.len() >= 8 {
                le_u64(data).to_string()
            } else {
                le_u32(data).to_string()
            }
        }
        0x11 => filetime_iso(le_u64(data)),
        0x12 => systemtime_iso(data),
        0x13 => format_sid(data),
        0x14 => format!("0x{:x}", le_u32(data)),
        0x15 => format!("0x{:x}", le_u64(data)),
        _ => format_hex(data, true, ""),
    }
}

fn utf16z(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// UTF-16 strings, each NUL-terminated.
fn utf16_strings(data: &[u8]) -> Vec<String> {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    if units.is_empty() {
        return Vec::new();
    }
    units
        .strip_suffix(&[0])
        .unwrap_or(&units)
        .split(|&unit| unit == 0)
        .map(String::from_utf16_lossy)
        .collect()
}

fn trim_nul(data: &[u8]) -> &[u8] {
    match data.iter().position(|&byte| byte == 0) {
        Some(end) => &data[..end],
        None => data,
    }
}

fn bool_text(data: &[u8]) -> String {
    if data.iter().any(|&byte| byte != 0) {
        "true".to_string()
    } else {
        "false".to_string()
    }
}

fn le_u8(data: &[u8]) -> u8 {
    data.first().copied().unwrap_or(0)
}

fn le_u16(data: &[u8]) -> u16 {
    data.get(..2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
        .unwrap_or(0)
}

fn le_u32(data: &[u8]) -> u32 {
    data.get(..4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .unwrap_or(0)
}

fn le_u64(data: &[u8]) -> u64 {
    data.get(..8)
        .map(|bytes| {
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        })
        .unwrap_or(0)
}

fn format_guid(bytes: &[u8]) -> String {
    let Some(data) = bytes.get(..16) else {
        return format_hex(bytes, true, "");
    };
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        u16::from_le_bytes([data[4], data[5]]),
        u16::from_le_bytes([data[6], data[7]]),
        data[8],
        data[9],
        data[10],
        data[11],
        data[12],
        data[13],
        data[14],
        data[15],
    )
}

fn format_sid(bytes: &[u8]) -> String {
    let Some((&revision, rest)) = bytes.split_first() else {
        return String::new();
    };
    let Some((&subauthority_count, rest)) = rest.split_first() else {
        return format_hex(bytes, true, "");
    };
    let Some(authority_bytes) = rest.get(..6) else {
        return format_hex(bytes, true, "");
    };
    let mut authority: u64 = 0;
    for &byte in authority_bytes {
        authority = authority << 8 | u64::from(byte);
    }
    let mut out = format!("S-{revision}-{authority}");
    for index in 0..subauthority_count as usize {
        let start = 6 + index * 4;
        let Some(subauth) = rest.get(start..start + 4) else {
            break;
        };
        let value = u32::from_le_bytes([subauth[0], subauth[1], subauth[2], subauth[3]]);
        out.push_str(&format!("-{value}"));
    }
    out
}

fn filetime_to_unix(filetime: u64) -> u64 {
    (filetime / FILETIME_TICKS_PER_SECOND).saturating_sub(FILETIME_UNIX_EPOCH_SECONDS)
}

fn filetime_iso(filetime: u64) -> String {
    let seconds =
        (filetime / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS as i64;
    unix_iso(seconds, filetime % FILETIME_TICKS_PER_SECOND)
}

/// A SYSTEMTIME: year, month, day of week, day, hour, minute, second and
/// millisecond as u16 values.
fn systemtime_iso(bytes: &[u8]) -> String {
    let Some(data) = bytes.get(..16) else {
        return format_hex(bytes, true, "");
    };
    let field = |offset: usize| u16::from_le_bytes([data[offset], data[offset + 1]]);
    let year = field(0);
    let month = field(2);
    let day = field(6);
    let hour = field(8);
    let minute = field(10);
    let second = field(12);
    let millis = field(14);
    if year == 0 || month == 0 || month > 12 || day == 0 || day > 31 {
        return format_hex(bytes, true, "");
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn unix_iso(seconds: i64, ticks: u64) -> String {
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = seconds_of_day % 3_600 / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ticks:07}Z")
}

/// Days since 1970-01-01 to a civil date, after Howard Hinnant's algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

fn write_node(node: &XmlNode, out: &mut String) {
    match node {
        XmlNode::Element(element) => write_element(element, out),
        XmlNode::Text(text) => escape_text(text, out),
        XmlNode::CData(text) => {
            out.push_str("<![CDATA[");
            out.push_str(text);
            out.push_str("]]>");
        }
        XmlNode::ProcessingInstruction { target, data } => {
            out.push_str("<?");
            out.push_str(target);
            if !data.is_empty() {
                out.push(' ');
                out.push_str(data);
            }
            out.push_str("?>");
        }
        XmlNode::Substitution(_) => {}
    }
}

fn write_element(element: &XmlElement, out: &mut String) {
    out.push('<');
    out.push_str(&element.name);
    for attribute in &element.attributes {
        out.push(' ');
        out.push_str(&attribute.name);
        out.push_str("=\"");
        escape_attribute(&attribute.text(), out);
        out.push('"');
    }
    if element.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for child in &element.children {
        write_node(child, out);
    }
    out.push_str("</");
    out.push_str(&element.name);
    out.push('>');
}

fn escape_text(text: &str, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            character if is_xml_char(character) => out.push(character),
            _ => out.push(char::REPLACEMENT_CHARACTER),
        }
    }
}

fn escape_attribute(text: &str, out: &mut String) {
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            character if is_xml_char(character) => out.push(character),
            _ => out.push(char::REPLACEMENT_CHARACTER),
        }
    }
}

fn is_xml_char(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r')
        || matches!(
            character as u32,
            0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
        )
}

fn slice_at(data: &[u8], offset: usize, length: usize) -> Result<&[u8], EvtxError> {
    let end = offset.checked_add(length).ok_or(EvtxError::Overflow)?;
    data.get(offset..end).ok_or(EvtxError::TooShort {
        needed: end,
        available: data.len(),
    })
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, EvtxError> {
    let bytes = slice_at(data, offset, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, EvtxError> {
    let bytes = slice_at(data, offset, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(data: &[u8], offset: usize) -> Result<u64, EvtxError> {
    let bytes = slice_at(data, offset, 8)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// The reconstructed XML document of one record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct XmlElement {
    name: String,
    attributes: Vec<XmlAttribute>,
    children: Vec<XmlNode>,
}

impl XmlElement {
    fn text(&self) -> Option<String> {
        let mut text = String::new();
        for child in &self.children {
            if let XmlNode::Text(part) = child {
                text.push_str(part);
            }
        }
        if text.is_empty() { None } else { Some(text) }
    }

    fn attribute(&self, name: &str) -> Option<String> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name == name)
            .map(XmlAttribute::text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct XmlAttribute {
    name: String,
    value: Vec<XmlNode>,
}

impl XmlAttribute {
    fn text(&self) -> String {
        nodes_text(&self.value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum XmlNode {
    Element(XmlElement),
    Text(String),
    CData(String),
    ProcessingInstruction {
        target: String,
        data: String,
    },
    /// Filled from a substitution array; never rendered.
    Substitution(SubstitutionRef),
}

/// A placeholder in a template definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SubstitutionRef {
    index: u16,
    optional: bool,
}

/// One value of a substitution array.
#[derive(Clone, Debug, PartialEq, Eq)]
enum SubstitutionValue {
    /// No value.
    Null,
    Text(String),
    Array(Vec<String>),
    /// A BinXML fragment at [start, end) in the chunk.
    BinXml(usize, usize),
}

fn find_element<'a>(nodes: &'a [XmlNode], name: &str) -> Option<&'a XmlElement> {
    for node in nodes {
        if let XmlNode::Element(element) = node {
            if element.name == name {
                return Some(element);
            }
            if let Some(found) = find_element(&element.children, name) {
                return Some(found);
            }
        }
    }
    None
}

fn nodes_text(nodes: &[XmlNode]) -> String {
    let mut text = String::new();
    for node in nodes {
        match node {
            XmlNode::Text(part) | XmlNode::CData(part) => text.push_str(part),
            XmlNode::Element(element) => {
                for child in &element.children {
                    text.push_str(&nodes_text(std::slice::from_ref(child)));
                }
            }
            XmlNode::ProcessingInstruction { .. } | XmlNode::Substitution(_) => {}
        }
    }
    text
}

// ---------------------------------------------------------------------------
// Gaps
// ---------------------------------------------------------------------------

/// The silence between two records that [`find_gaps`] reports by default.
pub const DEFAULT_MIN_TIME_GAP_SECONDS: u64 = 30 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapKind {
    /// Record numbers are missing, as after records were removed.
    RecordId,
    /// A long time without a record.
    Time,
}

/// A gap between two records of one channel that follow each other by number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventGap {
    pub kind: GapKind,
    /// Empty for records without a channel.
    pub channel: String,
    pub after_id: u64,
    pub before_id: u64,
    pub after_time: Option<u64>,
    pub before_time: Option<u64>,
}

impl EventGap {
    /// Record numbers between the two records.
    pub fn missing(&self) -> u64 {
        self.before_id
            .saturating_sub(self.after_id)
            .saturating_sub(1)
    }
}

impl fmt::Display for EventGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The log is hostile input: its channel cannot forge further lines.
        let channel: String = match self.channel.as_str() {
            "" => "(no channel)".to_string(),
            channel => channel
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect(),
        };
        let when = |time: Option<u64>| {
            time.map_or_else(
                || "-".to_string(),
                |seconds| format_unix_time(i64::try_from(seconds).unwrap_or(i64::MAX)),
            )
        };
        match self.kind {
            GapKind::RecordId => write!(f, "{channel}: {} record(s) missing", self.missing())?,
            GapKind::Time => write!(
                f,
                "{channel}: no record for {} s",
                self.before_time
                    .unwrap_or(0)
                    .saturating_sub(self.after_time.unwrap_or(0))
            )?,
        }
        write!(
            f,
            ": {} -> {}, {} to {}",
            self.after_id,
            self.before_id,
            when(self.after_time),
            when(self.before_time)
        )
    }
}

/// Missing record numbers in each channel, and times of at least
/// `min_time_gap_seconds` without a record (0 reports none).
pub fn find_gaps(records: &[EventRecord], min_time_gap_seconds: u64) -> Vec<EventGap> {
    let channel = |record: &EventRecord| record.channel.clone().unwrap_or_default();
    let mut sorted: Vec<(String, u64, Option<u64>)> = records
        .iter()
        .map(|record| (channel(record), record.record_id, record.timestamp))
        .collect();
    sorted.sort();
    let mut gaps = Vec::new();
    for pair in sorted.windows(2) {
        let [
            (channel, after_id, after_time),
            (next_channel, before_id, before_time),
        ] = pair
        else {
            continue;
        };
        if channel != next_channel {
            continue;
        }
        let gap = |kind| EventGap {
            kind,
            channel: channel.clone(),
            after_id: *after_id,
            before_id: *before_id,
            after_time: *after_time,
            before_time: *before_time,
        };
        if *before_id > after_id.saturating_add(1) {
            gaps.push(gap(GapKind::RecordId));
        }
        let silence = before_time
            .zip(*after_time)
            .and_then(|(before, after)| before.checked_sub(after));
        if min_time_gap_seconds > 0 && silence.is_some_and(|s| s >= min_time_gap_seconds) {
            gaps.push(gap(GapKind::Time));
        }
    }
    gaps
}
