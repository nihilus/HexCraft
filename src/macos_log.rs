//! macOS Unified Log (tracev3) parsing.
//!
//! A `.tracev3` file is a sequence of 8-byte-aligned chunks, each a 16-byte
//! preamble (tag, sub-tag, data size) followed by its data. The first chunk is
//! the file header (tag `0x1000`, sub-tag `0x11`, the format version): the
//! Mach timebase, the continuous and wall-clock time the file started at, the
//! time zone, and sub-chunks with the build, hardware model, boot UUID and the
//! `logd` process. Catalog chunks (`0x600b`) describe the processes that
//! logged, their subsystem and category strings, sender images and the chunk
//! sets that follow. Chunk sets (`0x600d`) hold LZ4 blocks (`bv41`, stored as
//! `bv4-`, ended by `bv4$`) around firehose chunks (`0x6001`) with the log
//! entries, plus oversize (`0x6002`), state dump (`0x6003`) and simple dump
//! (`0x6004`) chunks.
//!
//! A firehose tracepoint is a 24-byte header (record and log type, flags, a
//! format string reference, thread, continuous time delta, data size) and a
//! type-dependent body: the sender's program counter, formatter flags, the
//! subsystem identifier, an optional oversize reference, then the data items
//! (integers, strings, private values) and their values. The message is the
//! format string with the items substituted printf-style. Format strings live
//! in the UUID text and shared-cache string files, which [`StringCache`] can
//! hold when they are available; without them an entry still reports its
//! format string identifier and item values.
//!
//! gzip-wrapped files are inflated first. Every offset, size and count is
//! untrusted: it is bounds-checked and capped ([`MAX_CHUNKS`],
//! [`MAX_ENTRIES`], [`MAX_MESSAGE_BYTES`], [`MAX_STRING_BYTES`], ...), so a
//! truncated or hostile file yields an error or a warning, never a panic or an
//! unbounded allocation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use crate::inflate::{self, InflateError};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// The most chunks read from one file.
pub const MAX_CHUNKS: usize = 1_000_000;
/// The most log entries kept from one file.
pub const MAX_ENTRIES: usize = 1_000_000;
/// The most bytes one rendered message keeps.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// The most bytes one catalog or string-cache string keeps.
pub const MAX_STRING_BYTES: usize = 1024 * 1024;
/// The largest chunk data accepted.
pub const MAX_CHUNK_BYTES: usize = 256 * 1024 * 1024;
/// The largest decompressed chunk set accepted.
pub const MAX_CHUNKSET_BYTES: usize = 256 * 1024 * 1024;
/// The most catalog UUIDs accepted.
pub const MAX_CATALOG_UUIDS: usize = 4096;
/// The most catalog process entries accepted.
pub const MAX_CATALOG_PROCESSES: usize = 65_536;
/// The most catalog sub-chunk descriptors accepted.
pub const MAX_CATALOG_SUBCHUNKS: usize = 65_536;
/// The most subsystem entries one process may have.
pub const MAX_SUBSYSTEMS: usize = 65_536;
/// The most data items one tracepoint may have.
pub const MAX_ITEMS: usize = 4096;
/// The most oversize records kept.
pub const MAX_OVERSIZE_RECORDS: usize = 65_536;
/// The most bytes of string-cache data kept across all files.
pub const MAX_STRING_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// The most UUID text and shared-cache files kept.
pub const MAX_STRING_CACHE_FILES: usize = 4096;
/// The most warnings kept.
pub const MAX_WARNINGS: usize = 1024;

// ---------------------------------------------------------------------------
// Chunk tags
// ---------------------------------------------------------------------------

/// The file header chunk, first in every tracev3 file.
const CHUNK_HEADER: u32 = 0x1000;
/// The header chunk's sub-tag: the format version of the header fields.
const HEADER_SUBTAG: u32 = 0x11;

/// The first eight bytes of every tracev3 file: the header chunk's tag
/// (`0x1000`) and sub-tag (`0x11`), little-endian. This is the format's file
/// magic; there is no ASCII signature.
pub const FILE_SIGNATURE: [u8; 8] = [0x00, 0x10, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00];
const CHUNK_FIREHOSE: u32 = 0x6001;
const CHUNK_OVERSIZE: u32 = 0x6002;
const CHUNK_STATE_DUMP: u32 = 0x6003;
const CHUNK_SIMPLE_DUMP: u32 = 0x6004;
const CHUNK_CATALOG: u32 = 0x600b;
const CHUNK_CHUNK_SET: u32 = 0x600d;

const CHUNK_PREAMBLE_SIZE: usize = 16;
const FIREHOSE_ENTRY_HEADER_SIZE: usize = 24;
/// Eight `u16` offsets and counts, then the earliest firehose timestamp.
const CATALOG_HEADER_SIZE: usize = 24;

const CHUNKSET_BLOCK_COMPRESSED: &[u8; 4] = b"bv41";
const CHUNKSET_BLOCK_STORED: &[u8; 4] = b"bv4-";
const CHUNKSET_BLOCK_END: &[u8; 4] = b"bv4$";

const HEADER_SUBCHUNK_CONTINUOUS: u32 = 0x6100;
const HEADER_SUBCHUNK_SYSTEM: u32 = 0x6101;
const HEADER_SUBCHUNK_GENERATION: u32 = 0x6102;
const HEADER_SUBCHUNK_TIME_ZONE: u32 = 0x6103;

const UUIDTEXT_SIGNATURE: u32 = 0x6677_8899;
const DSC_SIGNATURE: &[u8; 4] = b"hcsd";

// Firehose entry flags.
const FLAG_HAS_CURRENT_AID: u16 = 0x0001;
const FLAG_HAS_LARGE_OFFSET: u16 = 0x0020;
const FLAG_HAS_PERSONA: u16 = 0x0040;
const FLAG_HAS_PRIVATE_DATA: u16 = 0x0100;
const FLAG_HAS_SUBSYSTEM: u16 = 0x0200;
const FLAG_HAS_RULES: u16 = 0x0400;
const FLAG_HAS_OVERSIZE: u16 = 0x0800;
const FLAG_HAS_BACKTRACE: u16 = 0x1000;
const FLAG_HAS_NAME: u16 = 0x8000;
/// Bits 1-3 of the flags choose where the format string lives.
const FORMATTER_TYPE_MASK: u16 = 0x000e;
/// The most significant bit of a format reference marks a dynamic `%s`.
const DYNAMIC_FORMAT_FLAG: u32 = 0x8000_0000;

// Firehose record types.
const RECORD_TRACE: u8 = 0x03;
const RECORD_LOG: u8 = 0x04;
const RECORD_SIGNPOST: u8 = 0x06;
const RECORD_LOSS: u8 = 0x07;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a tracev3 file, catalog or string cache could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnifiedLogError {
    /// The input ends before the structure it should contain.
    TooShort { needed: usize, available: usize },
    /// The input is neither a gzip stream nor a tracev3 header chunk.
    BadSignature,
    /// A chunk preamble or body is inconsistent.
    BadChunk { offset: usize, reason: &'static str },
    /// The file has no valid header chunk.
    BadHeader(&'static str),
    /// The header chunk never appeared.
    MissingHeader,
    /// A catalog entry or offset is inconsistent.
    BadCatalog { offset: usize, reason: &'static str },
    /// A firehose entry is inconsistent.
    BadFirehose { offset: usize, reason: &'static str },
    /// A UUID text or shared-cache strings file is malformed.
    BadString { offset: usize, reason: &'static str },
    /// A chunk set block or its compression is not supported.
    ChunkSet(&'static str),
    /// A count, size or offset is past the parser's cap.
    TooLarge { what: &'static str, value: u64 },
    /// Offset arithmetic error is not representable.
    Overflow,
    /// gzip decompression failed.
    Gzip(InflateError),
}

impl fmt::Display for UnifiedLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => {
                write!(
                    f,
                    "unexpected end of data: need {needed} bytes, have {available}"
                )
            }
            Self::BadSignature => {
                f.write_str("not a macOS unified log: missing the tracev3 header chunk")
            }
            Self::BadChunk { offset, reason } => {
                write!(f, "bad chunk at 0x{offset:X}: {reason}")
            }
            Self::BadHeader(reason) => write!(f, "bad tracev3 header: {reason}"),
            Self::MissingHeader => f.write_str("the tracev3 file has no header chunk"),
            Self::BadCatalog { offset, reason } => {
                write!(f, "bad catalog entry at 0x{offset:X}: {reason}")
            }
            Self::BadFirehose { offset, reason } => {
                write!(f, "bad firehose entry at 0x{offset:X}: {reason}")
            }
            Self::BadString { offset, reason } => {
                write!(f, "bad string file at 0x{offset:X}: {reason}")
            }
            Self::ChunkSet(reason) => write!(f, "bad chunk set: {reason}"),
            Self::TooLarge { what, value } => write!(f, "{what} is too large: {value}"),
            Self::Overflow => f.write_str("offset arithmetic overflow"),
            Self::Gzip(error) => write!(f, "gzip decompression failed: {error}"),
        }
    }
}

impl std::error::Error for UnifiedLogError {}

// ---------------------------------------------------------------------------
// Bounded reader
// ---------------------------------------------------------------------------

/// A cursor over untrusted bytes: every read is bounds-checked and returns
/// [`UnifiedLogError::TooShort`] instead of panicking.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    /// Everything not consumed yet.
    fn rest(&self) -> &'a [u8] {
        self.data.get(self.position..).unwrap_or_default()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], UnifiedLogError> {
        let available = self.remaining();
        if count > available {
            return Err(UnifiedLogError::TooShort {
                needed: count,
                available,
            });
        }
        let start = self.position;
        self.position = start + count;
        Ok(self.data.get(start..start + count).unwrap_or_default())
    }

    fn skip(&mut self, count: usize) -> Result<(), UnifiedLogError> {
        self.take(count).map(|_| ())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], UnifiedLogError> {
        let bytes = self.take(N)?;
        let mut array = [0u8; N];
        array.copy_from_slice(bytes);
        Ok(array)
    }

    fn u8(&mut self) -> Result<u8, UnifiedLogError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, UnifiedLogError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, UnifiedLogError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, UnifiedLogError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn i32(&mut self) -> Result<i32, UnifiedLogError> {
        Ok(self.u32()? as i32)
    }

    fn uuid(&mut self) -> Result<[u8; 16], UnifiedLogError> {
        self.array::<16>()
    }

    /// A NUL-terminated string inside a fixed-size field, decoded lossily.
    fn fixed_text(&mut self, size: usize) -> Result<String, UnifiedLogError> {
        let raw = self.take(size)?;
        Ok(text_field(raw))
    }
}

/// The text of a fixed field or C string: up to the first NUL, bytes truncated.
fn text_field(raw: &[u8]) -> String {
    let end = raw
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(raw.len())
        .min(MAX_STRING_BYTES);
    String::from_utf8_lossy(raw.get(..end).unwrap_or_default()).into_owned()
}

/// A C string at `offset` in `data`, bounded by `MAX_STRING_BYTES`.
fn c_string_at(data: &[u8], offset: usize) -> Option<&str> {
    let tail = data.get(offset..)?;
    let end = tail
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(tail.len())
        .min(MAX_STRING_BYTES);
    std::str::from_utf8(tail.get(..end)?).ok()
}

fn align8(value: usize) -> usize {
    value.saturating_add(7) & !7
}

fn padding_size_8(value: usize) -> usize {
    align8(value) - value
}

// ---------------------------------------------------------------------------
// File header
// ---------------------------------------------------------------------------

/// The tracev3 file header: clock conversion, time zone and system identity.
///
/// The header chunk is the first chunk of the file (`0x1000`/`0x11`). Its
/// `continuous_time` is a Mach continuous timestamp and `wallclock_seconds`
/// is the POSIX time it corresponds to, so [`LogHeader::unix_ns`] converts
/// any continuous time in the file to nanoseconds since 1970-01-01.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogHeader {
    /// Format version, the header chunk's sub-tag (observed: `0x11`).
    pub version: u32,
    /// Mach timebase numerator (1 on Intel, 125 on Apple silicon).
    pub timebase_numerator: u32,
    /// Mach timebase denominator (1 on Intel, 3 on Apple silicon).
    pub timebase_denominator: u32,
    /// Mach continuous time at which the file started.
    pub continuous_time: u64,
    /// POSIX seconds corresponding to `continuous_time`.
    pub wallclock_seconds: u32,
    /// Time zone offset from UTC in minutes (positive is west of UTC).
    pub timezone_bias_minutes: i32,
    /// Whether daylight saving time was in effect.
    pub daylight_savings: bool,
    /// Header flags (bit 0: 64-bit, bit 1: boot).
    pub flags: u32,
    /// OS build, for example `21A559`.
    pub build_version: String,
    /// Hardware model, for example `MacBookPro16,1`.
    pub hardware_model: String,
    /// Boot session UUID, big-endian as stored.
    pub boot_uuid: [u8; 16],
    /// Process identifier of the `logd` that wrote the file.
    pub logd_pid: u32,
    /// Exit status of that `logd`.
    pub logd_exit_status: u32,
    /// Time zone file path, for example
    /// `/var/db/timezone/zoneinfo/America/New_York`.
    pub timezone_path: String,
}

impl LogHeader {
    /// Parse a header chunk's data, the bytes after the 16-byte preamble.
    pub fn parse(data: &[u8]) -> Result<LogHeader, UnifiedLogError> {
        Self::parse_versioned(data, HEADER_SUBTAG)
    }

    fn parse_versioned(data: &[u8], version: u32) -> Result<LogHeader, UnifiedLogError> {
        let mut reader = Reader::new(data);
        let mut header = LogHeader {
            version,
            timebase_numerator: reader.u32()?,
            timebase_denominator: reader.u32()?,
            continuous_time: reader.u64()?,
            wallclock_seconds: reader.u32()?,
            ..LogHeader::default()
        };
        reader.skip(8)?; // unknown, then the upper half of the wall-clock field
        header.timezone_bias_minutes = reader.i32()?;
        header.daylight_savings = reader.u32()? != 0;
        header.flags = reader.u32()?;

        while reader.remaining() >= 8 {
            let tag = reader.u32()?;
            let size = reader.u32()? as usize;
            let available = reader.remaining();
            let mut sub = Reader::new(reader.take(size.min(available))?);
            match tag {
                HEADER_SUBCHUNK_SYSTEM => {
                    sub.skip(8)?;
                    header.build_version = sub.fixed_text(16)?;
                    header.hardware_model = sub.fixed_text(32)?;
                }
                HEADER_SUBCHUNK_GENERATION => {
                    header.boot_uuid = sub.uuid()?;
                    header.logd_pid = sub.u32()?;
                    header.logd_exit_status = sub.u32()?;
                }
                HEADER_SUBCHUNK_TIME_ZONE => {
                    header.timezone_path = text_field(sub.rest());
                }
                HEADER_SUBCHUNK_CONTINUOUS => {}
                _ => {}
            }
        }
        Ok(header)
    }

    /// Convert a Mach continuous timestamp to nanoseconds since 1970.
    ///
    /// `continuous_time` is mapped to `wallclock_seconds` and the rest is
    /// scaled by the Mach timebase, so both Intel (nanosecond ticks) and
    /// Apple silicon (24 MHz ticks) files come out right. Times before the
    /// header's start are counted backwards, and the result stays within
    /// `0..=u64::MAX`.
    pub fn unix_ns(&self, continuous_time: u64) -> u64 {
        let base = u64::from(self.wallclock_seconds) as i128 * 1_000_000_000;
        let delta = i128::from(continuous_time) - i128::from(self.continuous_time);
        let denominator = i128::from(self.timebase_denominator.max(1));
        let scaled = delta.saturating_mul(i128::from(self.timebase_numerator)) / denominator;
        let total = base.saturating_add(scaled);
        total.clamp(0, i128::from(u64::MAX)) as u64
    }

    /// The time zone name, the last component of [`Self::timezone_path`].
    pub fn timezone_name(&self) -> &str {
        self.timezone_path
            .rsplit('/')
            .next()
            .unwrap_or(&self.timezone_path)
    }

    /// The boot UUID as the usual `8-4-4-4-12` uppercase string.
    pub fn boot_uuid_string(&self) -> String {
        format_uuid(&self.boot_uuid)
    }
}

fn format_uuid(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// A parsed catalog chunk: process, subsystem and sender metadata for the
/// chunk sets that follow it.
///
/// Offsets inside a catalog are relative to the start of its UUID array.
/// A newer catalog replaces the previous one, as it does in the log daemon.
#[derive(Clone, Debug, Default)]
pub struct Catalog {
    uuids: Vec<[u8; 16]>,
    subsystem_strings: Vec<u8>,
    earliest_continuous_time: u64,
    processes: Vec<ProcessInfo>,
    subchunks: Vec<CatalogSubchunk>,
    by_proc_id: BTreeMap<(u64, u32), usize>,
}

/// One process that logged: its executable and shared-cache UUIDs, loaded
/// images and the subsystems it used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Entry index, referenced by catalog sub-chunks.
    pub index: u16,
    /// Main executable UUID, an index into [`Catalog::uuids`].
    pub main_uuid: Option<[u8; 16]>,
    /// Shared-cache UUID, an index into [`Catalog::uuids`].
    pub dsc_uuid: Option<[u8; 16]>,
    /// First process identifier used by firehose entries.
    pub first_proc_id: u64,
    /// Second process identifier used by firehose entries.
    pub second_proc_id: u32,
    /// Process identifier.
    pub pid: u32,
    /// Effective user identifier.
    pub euid: u32,
    /// Loaded images with their load addresses.
    pub uuid_infos: Vec<UuidInfo>,
    /// Subsystem and category entries of this process.
    pub subsystems: Vec<Subsystem>,
}

/// A loaded image of a process: the sender of a log entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UuidInfo {
    /// Index into [`Catalog::uuids`].
    pub uuid_index: u16,
    /// The resolved UUID, when the index is valid.
    pub uuid: Option<[u8; 16]>,
    /// Size of the image's address range.
    pub size: u32,
    /// Base load address.
    pub load_address: u64,
}

/// One subsystem entry: the reverse-DNS subsystem and its category.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subsystem {
    /// Identifier a firehose entry refers to.
    pub identifier: u16,
    /// Subsystem string, resolved from the catalog's string table.
    pub subsystem: String,
    /// Category string, resolved from the catalog's string table.
    pub category: String,
}

/// A catalog sub-chunk descriptor: metadata of one following chunk set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogSubchunk {
    /// Earliest continuous time in the chunk set.
    pub start: u64,
    /// Latest continuous time in the chunk set.
    pub end: u64,
    /// Expected decompressed size.
    pub uncompressed_size: u32,
    /// Compression algorithm (`0x100` is LZ4, `0x700` LZBITMAP).
    pub compression: u32,
    /// Indexes into the catalog's process entries.
    pub process_indexes: Vec<u16>,
    /// Offsets into the catalog's subsystem strings.
    pub string_offsets: Vec<u16>,
}

impl Catalog {
    /// Parse the data of a catalog chunk, the bytes after the preamble.
    pub fn parse(data: &[u8]) -> Result<Catalog, UnifiedLogError> {
        let mut reader = Reader::new(data);
        let subsystem_strings_offset = usize::from(reader.u16()?);
        let process_offset = usize::from(reader.u16()?);
        let process_count = usize::from(reader.u16()?);
        let subchunks_offset = usize::from(reader.u16()?);
        let subchunk_count = usize::from(reader.u16()?);
        let _persona_offset = reader.u16()?;
        let _persona_count = reader.u16()?;
        let _unknown = reader.u16()?;
        let earliest_continuous_time = reader.u64()?;

        if subsystem_strings_offset % 16 != 0 {
            return Err(UnifiedLogError::BadCatalog {
                offset: subsystem_strings_offset,
                reason: "the UUID table offset is not a multiple of 16",
            });
        }
        if process_offset < subsystem_strings_offset {
            return Err(UnifiedLogError::BadCatalog {
                offset: process_offset,
                reason: "the process table starts before the subsystem strings",
            });
        }
        let uuid_count = subsystem_strings_offset / 16;
        if uuid_count > MAX_CATALOG_UUIDS {
            return Err(UnifiedLogError::TooLarge {
                what: "catalog UUIDs",
                value: uuid_count as u64,
            });
        }

        // Offsets are relative to the UUID array, which starts after the
        // 24-byte catalog header.
        let uuids_start = CATALOG_HEADER_SIZE;
        let strings_start = uuids_start
            .checked_add(subsystem_strings_offset)
            .ok_or(UnifiedLogError::Overflow)?;
        let processes_start = uuids_start
            .checked_add(process_offset)
            .ok_or(UnifiedLogError::Overflow)?;
        let subchunks_start = uuids_start
            .checked_add(subchunks_offset)
            .ok_or(UnifiedLogError::Overflow)?;

        let mut uuids = Vec::with_capacity(uuid_count);
        for _ in 0..uuid_count {
            uuids.push(reader.uuid()?);
        }

        if strings_start > processes_start || processes_start > data.len() {
            return Err(UnifiedLogError::BadCatalog {
                offset: processes_start,
                reason: "the process table lies outside the catalog",
            });
        }
        let subsystem_strings = data
            .get(strings_start..processes_start)
            .ok_or(UnifiedLogError::BadCatalog {
                offset: strings_start,
                reason: "the subsystem strings lie outside the catalog",
            })?
            .to_vec();

        let mut processes = Vec::new();
        let mut position = processes_start;
        for _ in 0..process_count {
            if processes.len() >= MAX_CATALOG_PROCESSES {
                return Err(UnifiedLogError::TooLarge {
                    what: "catalog processes",
                    value: process_count as u64,
                });
            }
            let tail = data.get(position..).ok_or(UnifiedLogError::BadCatalog {
                offset: position,
                reason: "process entry starts past the catalog",
            })?;
            let (process, used) = ProcessInfo::parse(tail, &uuids, &subsystem_strings)?;
            processes.push(process);
            position = position
                .checked_add(used)
                .ok_or(UnifiedLogError::Overflow)?;
        }

        let mut subchunks = Vec::new();
        if subchunk_count > 0 {
            if subchunk_count > MAX_CATALOG_SUBCHUNKS {
                return Err(UnifiedLogError::TooLarge {
                    what: "catalog sub-chunks",
                    value: subchunk_count as u64,
                });
            }
            let tail = data
                .get(subchunks_start..)
                .ok_or(UnifiedLogError::BadCatalog {
                    offset: subchunks_start,
                    reason: "sub-chunk table starts past the catalog",
                })?;
            let mut reader = Reader::new(tail);
            for _ in 0..subchunk_count {
                subchunks.push(CatalogSubchunk::parse(&mut reader)?);
            }
        }

        let mut by_proc_id = BTreeMap::new();
        for (index, process) in processes.iter().enumerate() {
            by_proc_id
                .entry((process.first_proc_id, process.second_proc_id))
                .or_insert(index);
        }

        Ok(Catalog {
            uuids,
            subsystem_strings,
            earliest_continuous_time,
            processes,
            subchunks,
            by_proc_id,
        })
    }

    /// The UUID table referenced by process and sender entries.
    pub fn uuids(&self) -> &[[u8; 16]] {
        &self.uuids
    }

    /// The subsystem and category string table.
    pub fn subsystem_strings(&self) -> &[u8] {
        &self.subsystem_strings
    }

    /// The earliest continuous time the catalog's chunk sets cover.
    pub fn earliest_continuous_time(&self) -> u64 {
        self.earliest_continuous_time
    }

    /// The processes described by this catalog.
    pub fn processes(&self) -> &[ProcessInfo] {
        &self.processes
    }

    /// The chunk set descriptors of this catalog.
    pub fn subchunks(&self) -> &[CatalogSubchunk] {
        &self.subchunks
    }

    /// The process entry for a firehose chunk's process identifiers.
    pub fn process(&self, first_proc_id: u64, second_proc_id: u32) -> Option<&ProcessInfo> {
        self.by_proc_id
            .get(&(first_proc_id, second_proc_id))
            .and_then(|&index| self.processes.get(index))
    }

    /// The subsystem and category for a process and subsystem identifier.
    pub fn subsystem(
        &self,
        first_proc_id: u64,
        second_proc_id: u32,
        identifier: u16,
    ) -> (String, String) {
        let Some(process) = self.process(first_proc_id, second_proc_id) else {
            return (String::new(), String::new());
        };
        let Some(subsystem) = process
            .subsystems
            .iter()
            .find(|subsystem| subsystem.identifier == identifier)
        else {
            return (String::new(), String::new());
        };
        (subsystem.subsystem.clone(), subsystem.category.clone())
    }
}

impl ProcessInfo {
    /// Parse one process entry, returning it and the bytes it used
    /// (including its 8-byte alignment padding).
    fn parse(
        data: &[u8],
        uuids: &[[u8; 16]],
        strings: &[u8],
    ) -> Result<(ProcessInfo, usize), UnifiedLogError> {
        let mut reader = Reader::new(data);
        let mut process = ProcessInfo {
            index: reader.u16()?,
            ..ProcessInfo::default()
        };
        let _unknown = reader.u16()?;
        let main_index = reader.u16()?;
        let dsc_index = reader.u16()?;
        process.first_proc_id = reader.u64()?;
        process.second_proc_id = reader.u32()?;
        process.pid = reader.u32()?;
        process.euid = reader.u32()?;
        let _persona = reader.u32()?;
        let uuid_count = reader.u32()?;
        let _unknown = reader.u32()?;
        if uuid_count as usize > MAX_CATALOG_UUIDS {
            return Err(UnifiedLogError::TooLarge {
                what: "process UUID entries",
                value: u64::from(uuid_count),
            });
        }
        for _ in 0..uuid_count {
            let size = reader.u32()?;
            let _unknown = reader.u32()?;
            let uuid_index = reader.u16()?;
            let load_low = reader.u32()?;
            let load_high = reader.u16()?;
            process.uuid_infos.push(UuidInfo {
                uuid_index,
                uuid: uuids.get(usize::from(uuid_index)).copied(),
                size,
                load_address: u64::from(load_high) << 32 | u64::from(load_low),
            });
        }
        let subsystem_count = reader.u32()?;
        let _unknown = reader.u32()?;
        if subsystem_count as usize > MAX_SUBSYSTEMS {
            return Err(UnifiedLogError::TooLarge {
                what: "process subsystems",
                value: u64::from(subsystem_count),
            });
        }
        for _ in 0..subsystem_count {
            let identifier = reader.u16()?;
            let subsystem_offset = usize::from(reader.u16()?);
            let category_offset = usize::from(reader.u16()?);
            process.subsystems.push(Subsystem {
                identifier,
                subsystem: catalog_string(strings, subsystem_offset),
                category: catalog_string(strings, category_offset),
            });
        }
        process.main_uuid = uuids.get(usize::from(main_index)).copied();
        process.dsc_uuid = if dsc_index == u16::MAX {
            None
        } else {
            uuids.get(usize::from(dsc_index)).copied()
        };

        let padding = padding_size_8(reader.position());
        reader.skip(padding)?;
        Ok((process, reader.position()))
    }
}

/// A C string at `offset` in a catalog string table; empty when out of range.
fn catalog_string(strings: &[u8], offset: usize) -> String {
    c_string_at(strings, offset)
        .map(str::to_string)
        .unwrap_or_default()
}

impl CatalogSubchunk {
    fn parse(reader: &mut Reader<'_>) -> Result<CatalogSubchunk, UnifiedLogError> {
        let mut subchunk = CatalogSubchunk {
            start: reader.u64()?,
            end: reader.u64()?,
            uncompressed_size: reader.u32()?,
            compression: reader.u32()?,
            ..CatalogSubchunk::default()
        };
        let index_count = reader.u32()?;
        if index_count as usize > MAX_CATALOG_SUBCHUNKS {
            return Err(UnifiedLogError::TooLarge {
                what: "sub-chunk process indexes",
                value: u64::from(index_count),
            });
        }
        for _ in 0..index_count {
            subchunk.process_indexes.push(reader.u16()?);
        }
        let string_count = reader.u32()?;
        if string_count as usize > MAX_CATALOG_SUBCHUNKS {
            return Err(UnifiedLogError::TooLarge {
                what: "sub-chunk string offsets",
                value: u64::from(string_count),
            });
        }
        for _ in 0..string_count {
            subchunk.string_offsets.push(reader.u16()?);
        }
        let padding = padding_size_8(reader.position());
        reader.skip(padding)?;
        Ok(subchunk)
    }
}

// ---------------------------------------------------------------------------
// String cache: UUID text and shared-cache strings files
// ---------------------------------------------------------------------------

/// Format strings and image paths from UUID text and shared-cache strings
/// files, keyed by the UUID that names each file.
///
/// A tracev3 file only references format strings by UUID and offset; the text
/// lives beside it in `uuidtext/` and `uuidtext/dsc/`. Feed the files that are
/// available with [`StringCache::add_uuidtext`] and [`StringCache::add_dsc`]
/// and pass the cache to [`UnifiedLog::parse_with_strings`].
#[derive(Clone, Debug, Default)]
pub struct StringCache {
    uuidtext: BTreeMap<[u8; 16], UuidTextFile>,
    dsc: BTreeMap<[u8; 16], DscFile>,
    bytes: usize,
}

#[derive(Clone, Debug, Default)]
struct UuidTextFile {
    footer: Vec<u8>,
    /// Range start to (footer position, entry size).
    ranges: BTreeMap<u32, (usize, u32)>,
    image_path: Option<String>,
}

impl UuidTextFile {
    fn format_string(&self, offset: u64) -> Option<&str> {
        let offset = u32::try_from(offset).ok()?;
        let (&start, &(footer_position, size)) = self.ranges.range(..=offset).next_back()?;
        let local = offset.checked_sub(start)?;
        if local >= size {
            return None;
        }
        let position = footer_position.checked_add(local as usize)?;
        c_string_at(&self.footer, position)
    }
}

#[derive(Clone, Debug, Default)]
struct DscFile {
    data: Vec<u8>,
    ranges: Vec<DscRange>,
    uuids: Vec<DscUuid>,
    /// Disjoint `(start, end, range index)` segments, sorted.
    segments: Vec<(u64, u64, usize)>,
}

#[derive(Clone, Debug, Default)]
struct DscRange {
    range_offset: u64,
    data_offset: u32,
    range_size: u32,
    uuid_index: u64,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Default)]
struct DscUuid {
    text_offset: u64,
    text_size: u32,
    uuid: [u8; 16],
    path: String,
}

impl DscFile {
    fn format_string(&self, offset: u64) -> Option<&str> {
        let index = find_segment(&self.segments, offset)?;
        let range = self.ranges.get(index)?;
        let local = offset.checked_sub(range.range_offset)?;
        if local >= u64::from(range.range_size) {
            return None;
        }
        let position = u64::from(range.data_offset).checked_add(local)?;
        c_string_at(&self.data, usize::try_from(position).ok()?)
    }

    fn library_path(&self, offset: u64) -> Option<&str> {
        let range = self.ranges.get(find_segment(&self.segments, offset)?)?;
        let uuid = self.uuids.get(usize::try_from(range.uuid_index).ok()?)?;
        Some(&uuid.path)
    }
}

/// Split ranges into disjoint sorted segments, each owned by the first range
/// (in file order) that covers it. Overlaps are rare but legal.
fn build_segments(ranges: &[DscRange]) -> Vec<(u64, u64, usize)> {
    let mut bounds: Vec<(u64, bool, usize)> = Vec::new();
    for (index, range) in ranges.iter().enumerate() {
        let end = range
            .range_offset
            .saturating_add(u64::from(range.range_size));
        if end > range.range_offset {
            bounds.push((range.range_offset, true, index));
            bounds.push((end, false, index));
        }
    }
    bounds.sort_unstable();

    let mut active: BTreeSet<usize> = BTreeSet::new();
    let mut segments = Vec::new();
    let mut bounds = bounds.into_iter().peekable();
    while let Some((offset, starts, index)) = bounds.next() {
        if starts {
            active.insert(index);
        } else {
            active.remove(&index);
        }
        let Some(&(next, _, _)) = bounds.peek() else {
            break;
        };
        if next == offset {
            continue;
        }
        if let Some(&owner) = active.first() {
            match segments.last_mut() {
                Some((_, end, last_owner)) if *last_owner == owner && *end == offset => {
                    *end = next;
                }
                _ => segments.push((offset, next, owner)),
            }
        }
    }
    segments
}

fn find_segment(segments: &[(u64, u64, usize)], offset: u64) -> Option<usize> {
    let index = segments.partition_point(|&(start, _, _)| start <= offset);
    let &(_, end, range) = segments.get(index.checked_sub(1)?)?;
    (offset < end).then_some(range)
}

impl StringCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the cache holds no files.
    pub fn is_empty(&self) -> bool {
        self.uuidtext.is_empty() && self.dsc.is_empty()
    }

    /// Number of UUID text files held.
    pub fn uuidtext_count(&self) -> usize {
        self.uuidtext.len()
    }

    /// Number of shared-cache strings files held.
    pub fn dsc_count(&self) -> usize {
        self.dsc.len()
    }

    /// Add one UUID text file, named by the UUID of its image.
    pub fn add_uuidtext(&mut self, uuid: [u8; 16], data: &[u8]) -> Result<(), UnifiedLogError> {
        self.reserve(data.len())?;
        let mut reader = Reader::new(data);
        let signature = reader.u32()?;
        if signature != UUIDTEXT_SIGNATURE {
            return Err(UnifiedLogError::BadString {
                offset: 0,
                reason: "not a UUID text file: bad signature",
            });
        }
        let _major = reader.u32()?;
        let _minor = reader.u32()?;
        let count = reader.u32()? as usize;
        let descriptors = count.checked_mul(8).ok_or(UnifiedLogError::Overflow)?;
        if descriptors > reader.remaining() {
            return Err(UnifiedLogError::TooShort {
                needed: descriptors,
                available: reader.remaining(),
            });
        }
        let mut entries = Vec::with_capacity(count.min(reader.remaining() / 8));
        for _ in 0..count {
            let start = reader.u32()?;
            let size = reader.u32()?;
            entries.push((start, size));
        }
        let footer = reader.rest().to_vec();

        let mut ranges = BTreeMap::new();
        let mut footer_position = 0usize;
        for (start, size) in &entries {
            ranges.entry(*start).or_insert((footer_position, *size));
            footer_position = footer_position.saturating_add(*size as usize);
        }
        let image_path = c_string_at(&footer, footer_position).map(str::to_string);

        self.bytes = self.bytes.saturating_add(data.len());
        self.uuidtext.insert(
            uuid,
            UuidTextFile {
                footer,
                ranges,
                image_path,
            },
        );
        Ok(())
    }

    /// Add one shared-cache strings (DSC) file, named by its UUID.
    pub fn add_dsc(&mut self, uuid: [u8; 16], data: &[u8]) -> Result<(), UnifiedLogError> {
        self.reserve(data.len())?;
        let mut reader = Reader::new(data);
        let signature = reader.take(4)?;
        if signature != DSC_SIGNATURE {
            return Err(UnifiedLogError::BadString {
                offset: 0,
                reason: "not a shared-cache strings file: bad signature",
            });
        }
        let major = reader.u16()?;
        let _minor = reader.u16()?;
        let range_count = reader.u32()? as usize;
        let uuid_count = reader.u32()? as usize;
        // Each range is at least 16 bytes and each UUID 28.
        if range_count > reader.remaining() / 16 || uuid_count > reader.remaining() / 28 {
            return Err(UnifiedLogError::TooLarge {
                what: "shared-cache descriptors",
                value: (range_count as u64).max(uuid_count as u64),
            });
        }
        let mut ranges = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            ranges.push(if major >= 2 {
                DscRange {
                    range_offset: reader.u64()?,
                    data_offset: reader.u32()?,
                    range_size: reader.u32()?,
                    uuid_index: reader.u64()?,
                }
            } else {
                DscRange {
                    uuid_index: u64::from(reader.u32()?),
                    range_offset: u64::from(reader.u32()?),
                    data_offset: reader.u32()?,
                    range_size: reader.u32()?,
                }
            });
        }
        let mut uuids = Vec::with_capacity(uuid_count);
        for _ in 0..uuid_count {
            let text_offset = if major >= 2 {
                reader.u64()?
            } else {
                u64::from(reader.u32()?)
            };
            let text_size = reader.u32()?;
            let image_uuid = reader.uuid()?;
            let path_offset = reader.u32()?;
            let path = c_string_at(data, path_offset as usize)
                .map(str::to_string)
                .unwrap_or_default();
            uuids.push(DscUuid {
                text_offset,
                text_size,
                uuid: image_uuid,
                path,
            });
        }
        let segments = build_segments(&ranges);

        self.bytes = self.bytes.saturating_add(data.len());
        self.dsc.insert(
            uuid,
            DscFile {
                data: data.to_vec(),
                ranges,
                uuids,
                segments,
            },
        );
        Ok(())
    }

    fn reserve(&self, additional: usize) -> Result<(), UnifiedLogError> {
        if self.uuidtext.len() + self.dsc.len() >= MAX_STRING_CACHE_FILES {
            return Err(UnifiedLogError::TooLarge {
                what: "string cache files",
                value: MAX_STRING_CACHE_FILES as u64,
            });
        }
        let total = self.bytes.saturating_add(additional);
        if total > MAX_STRING_CACHE_BYTES {
            return Err(UnifiedLogError::TooLarge {
                what: "string cache bytes",
                value: total as u64,
            });
        }
        Ok(())
    }

    /// The format string at `offset` in the file named by `uuid`, from a UUID
    /// text file or a shared-cache strings file.
    pub fn lookup(&self, uuid: &[u8; 16], offset: u64) -> Option<&str> {
        if let Some(file) = self.uuidtext.get(uuid)
            && let Some(text) = file.format_string(offset)
        {
            return Some(text);
        }
        self.dsc.get(uuid)?.format_string(offset)
    }

    /// The image path recorded in the UUID text file named by `uuid`.
    pub fn image_path(&self, uuid: &[u8; 16]) -> Option<&str> {
        self.uuidtext.get(uuid)?.image_path.as_deref()
    }

    /// The library path a shared-cache offset falls in.
    pub fn dsc_library_path(&self, uuid: &[u8; 16], offset: u64) -> Option<&str> {
        self.dsc.get(uuid)?.library_path(offset)
    }
}

// ---------------------------------------------------------------------------
// Firehose entries and data items
// ---------------------------------------------------------------------------

/// A log entry's severity, from the firehose log type byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogLevel {
    /// The default level, `0x00`.
    #[default]
    Default,
    /// Informational, `0x01` (also activity "create").
    Info,
    /// Debug, `0x02`.
    Debug,
    /// User action, `0x03`.
    UserAction,
    /// Error, `0x10`.
    Error,
    /// Fault, `0x11`.
    Fault,
    /// A signpost event, begin or end (`0x40`-`0xc2`).
    Signpost,
    /// Any other raw value.
    Other(u8),
}

impl LogLevel {
    /// Map the raw firehose log type byte.
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => LogLevel::Default,
            0x01 => LogLevel::Info,
            0x02 => LogLevel::Debug,
            0x03 => LogLevel::UserAction,
            0x10 => LogLevel::Error,
            0x11 => LogLevel::Fault,
            0x40..=0x42 | 0x80..=0x82 | 0xc0..=0xc2 => LogLevel::Signpost,
            other => LogLevel::Other(other),
        }
    }

    /// The raw log type byte.
    pub fn raw(self) -> u8 {
        match self {
            LogLevel::Default => 0x00,
            LogLevel::Info => 0x01,
            LogLevel::Debug => 0x02,
            LogLevel::UserAction => 0x03,
            LogLevel::Error => 0x10,
            LogLevel::Fault => 0x11,
            LogLevel::Signpost => 0x40,
            LogLevel::Other(raw) => raw,
        }
    }

    /// A short display name.
    pub fn label(self) -> &'static str {
        match self {
            LogLevel::Default => "Default",
            LogLevel::Info => "Info",
            LogLevel::Debug => "Debug",
            LogLevel::UserAction => "UserAction",
            LogLevel::Error => "Error",
            LogLevel::Fault => "Fault",
            LogLevel::Signpost => "Signpost",
            LogLevel::Other(_) => "Unknown",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One value of a firehose data item.
#[derive(Clone, Debug, PartialEq)]
enum ItemValue {
    /// A signed integer, sign-extended from its stored width.
    Number(i64),
    /// An unsigned trace value.
    Unsigned(u64),
    /// A UTF-8 string, without its trailing NULs.
    String(String),
    /// Arbitrary data, shown as a hexdump.
    Bytes(Vec<u8>),
    /// A private or sensitive value that was redacted.
    Private,
    /// A precision or width hint, consumed but not substituted.
    Empty,
    /// An item whose value was cut off.
    Missing,
    /// An item of an unknown type, with the raw bytes that followed it.
    Unknown(Vec<u8>),
}

/// One data item of a tracepoint: a header and its value.
#[derive(Clone, Debug, PartialEq)]
struct Item {
    kind: ItemKind,
    /// Stored width of a number, or declared size of a string or byte value.
    size: u16,
    value: ItemValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    Number,
    String,
    Bytes,
    Private,
    Precision,
    Unknown,
}

fn classify_item(item_type: u8) -> ItemKind {
    match item_type {
        // 0x02 is a number in 8/16/32/64-bit widths.
        0x00 | 0x02 => ItemKind::Number,
        // Private and sensitive numbers, strings and objects all carry a
        // 4-byte (offset, size) pair.
        0x01 | 0x05 | 0x21 | 0x25 | 0x31 | 0x35 | 0x41 | 0x45 | 0x81 | 0x85 | 0xf1 => {
            ItemKind::Private
        }
        // Width and precision hints for the next conversion.
        0x10 | 0x12 => ItemKind::Precision,
        // String-like values: (offset, size) metadata, data in the values.
        0x20 | 0x22 | 0x40 | 0x42 => ItemKind::String,
        // Binary data: (offset, size) metadata, data in the values.
        0x30 | 0x32 | 0xf2 => ItemKind::Bytes,
        _ => ItemKind::Unknown,
    }
}

/// Parse the items of a tracepoint body. Malformed or truncated items end the
/// list instead of failing the entry.
fn parse_items(data: &[u8], flags: u16) -> Vec<Item> {
    let mut reader = Reader::new(data);
    if reader.remaining() < 2 {
        return Vec::new();
    }
    let Ok(_unknown) = reader.u8() else {
        return Vec::new();
    };
    let Ok(count) = reader.u8() else {
        return Vec::new();
    };
    let mut items = Vec::with_capacity(usize::from(count).min(MAX_ITEMS));
    for _ in 0..count {
        let Ok(item_type) = reader.u8() else {
            break;
        };
        let Ok(item_size) = reader.u8() else {
            break;
        };
        let kind = classify_item(item_type);
        match kind {
            ItemKind::Number => {
                let Ok(raw) = reader.take(usize::from(item_size)) else {
                    break;
                };
                let (kind, value) = match item_size {
                    1 | 2 | 4 | 8 => (ItemKind::Number, ItemValue::Number(number_from_le(raw))),
                    _ => (ItemKind::Unknown, ItemValue::Unknown(raw.to_vec())),
                };
                items.push(Item {
                    kind,
                    size: u16::from(item_size),
                    value,
                });
            }
            ItemKind::Private => {
                let Ok(_offset) = reader.u16() else {
                    break;
                };
                let Ok(size) = reader.u16() else {
                    break;
                };
                items.push(Item {
                    kind,
                    size,
                    value: ItemValue::Private,
                });
            }
            ItemKind::Precision => {
                let Ok(raw) = reader.take(usize::from(item_size)) else {
                    break;
                };
                let _ = raw;
                items.push(Item {
                    kind,
                    size: u16::from(item_size),
                    value: ItemValue::Empty,
                });
            }
            ItemKind::String | ItemKind::Bytes => {
                let Ok(_offset) = reader.u16() else {
                    break;
                };
                let Ok(size) = reader.u16() else {
                    break;
                };
                items.push(Item {
                    kind,
                    size,
                    value: ItemValue::Missing, // filled from the values data
                });
            }
            ItemKind::Unknown => {
                let Ok(raw) = reader.take(usize::from(item_size)) else {
                    break;
                };
                items.push(Item {
                    kind,
                    size: u16::from(item_size),
                    value: ItemValue::Unknown(raw.to_vec()),
                });
            }
        }
    }

    // The values data follows the item headers, after an optional backtrace.
    let mut values = reader.rest();
    if flags & FLAG_HAS_BACKTRACE != 0
        && let Some(rest) = skip_backtrace(values)
    {
        values = rest;
    }
    let mut position = 0usize;
    for item in items.iter_mut() {
        if !matches!(item.kind, ItemKind::String | ItemKind::Bytes) {
            continue;
        }
        let size = usize::from(item.size);
        let available = values.len().saturating_sub(position);
        let take = size.min(available);
        let raw = values
            .get(position..position.saturating_add(take))
            .unwrap_or_default();
        position = position.saturating_add(take);
        item.value = if take < size {
            ItemValue::Missing
        } else {
            match item.kind {
                ItemKind::String => {
                    let text = String::from_utf8_lossy(raw);
                    ItemValue::String(text.trim_end_matches('\0').to_string())
                }
                _ => ItemValue::Bytes(raw.to_vec()),
            }
        };
    }
    items.retain(|item| item.kind != ItemKind::Precision);
    items
}

/// A little-endian integer of 1, 2, 4 or 8 bytes, sign-extended.
fn number_from_le(raw: &[u8]) -> i64 {
    match raw.len() {
        1 => i64::from(raw[0] as i8),
        2 => i64::from(i16::from_le_bytes([raw[0], raw[1]])),
        4 => i64::from(i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
        8 => i64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]),
        _ => 0,
    }
}

/// Skip a backtrace: 3 unknown bytes, counts, UUIDs, frame offsets, image
/// indexes and 4-byte alignment padding. Returns the values data after it.
fn skip_backtrace(data: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader::new(data);
    reader.skip(3).ok()?;
    let uuid_count = usize::from(reader.u8().ok()?);
    let frame_count = usize::from(reader.u16().ok()?);
    reader.skip(uuid_count.checked_mul(16)?).ok()?;
    reader.skip(frame_count.checked_mul(4)?).ok()?;
    reader.skip(frame_count).ok()?;
    let padding = (4 - frame_count % 4) % 4;
    reader.skip(padding).ok()?;
    Some(reader.rest())
}

/// Parse the reversed, big-endian numeric items of a trace record.
fn parse_trace_items(data: &[u8]) -> Vec<Item> {
    let mut reversed = data.to_vec();
    reversed.reverse();
    let mut reader = Reader::new(&reversed);
    let Ok(count) = reader.u8() else {
        return Vec::new();
    };
    let mut sizes = Vec::with_capacity(usize::from(count).min(MAX_ITEMS));
    for _ in 0..count {
        match reader.u8() {
            Ok(size) => sizes.push(size),
            Err(_) => return Vec::new(),
        }
    }
    let mut items = Vec::with_capacity(sizes.len());
    for size in sizes {
        let Ok(raw) = reader.take(usize::from(size)) else {
            break;
        };
        let value = match size {
            1 => ItemValue::Number(i64::from(raw[0])),
            2 => ItemValue::Number(i64::from(u16::from_be_bytes([raw[0], raw[1]]))),
            4 => ItemValue::Number(i64::from(u32::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3],
            ]))),
            8 => ItemValue::Unsigned(u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ])),
            _ => continue,
        };
        items.push(Item {
            kind: ItemKind::Number,
            size: u16::from(size),
            value,
        });
    }
    items.reverse();
    items
}

// ---------------------------------------------------------------------------
// Format strings
// ---------------------------------------------------------------------------

/// One parsed `%` conversion.
#[derive(Debug, Default)]
struct Spec {
    left: bool,
    plus: bool,
    alternate: bool,
    zero: bool,
    width: usize,
    has_width: bool,
    star_width: bool,
    precision: Option<usize>,
    star_precision: bool,
    conversion: char,
}

/// Parse a conversion starting right after `%`. Returns it and the bytes used.
fn parse_spec(bytes: &[u8]) -> (Spec, usize) {
    let at = |position: usize| bytes.get(position).copied();
    let mut position = 0usize;
    let mut spec = Spec::default();

    while let Some(byte) = at(position) {
        match byte {
            b'-' => spec.left = true,
            b'+' => spec.plus = true,
            b'#' => spec.alternate = true,
            b'0' => spec.zero = true,
            b' ' | b'\'' => {}
            _ => break,
        }
        position += 1;
    }

    if at(position) == Some(b'*') {
        spec.star_width = true;
        position += 1;
    } else if let Some((width, used)) = parse_digits(bytes, position) {
        spec.width = width.min(MAX_MESSAGE_BYTES);
        spec.has_width = true;
        position += used;
    }

    if at(position) == Some(b'.') {
        position += 1;
        if at(position) == Some(b'*') {
            spec.star_precision = true;
            position += 1;
        } else if let Some((precision, used)) = parse_digits(bytes, position) {
            spec.precision = Some(precision.min(MAX_MESSAGE_BYTES));
            position += used;
        } else {
            spec.precision = Some(0);
        }
    }

    if let Some(modifier) =
        at(position).filter(|&b| matches!(b, b'h' | b'l' | b'j' | b'q' | b't' | b'z' | b'w' | b'I'))
    {
        position += 1;
        if matches!(modifier, b'h' | b'l') && at(position) == Some(modifier) {
            position += 1;
        }
    }

    if let Some(conversion) = at(position).map(char::from) {
        spec.conversion = conversion;
        position += 1;
    }
    (spec, position)
}

fn parse_digits(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let rest = bytes.get(start..)?;
    let count = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if count == 0 {
        return None;
    }
    let value = std::str::from_utf8(rest.get(..count)?).ok()?.parse().ok()?;
    Some((value, count))
}

/// Render a format string with the items substituted printf-style.
fn format_message(format: &str, items: &[Item]) -> String {
    let mut output = String::new();
    let bytes = format.as_bytes();
    let mut position = 0usize;
    let mut item_index = 0usize;

    while let Some(&byte) = bytes.get(position) {
        if byte != b'%' {
            let run_end = bytes
                .get(position..)
                .and_then(|rest| rest.iter().position(|&b| b == b'%'))
                .map_or(bytes.len(), |index| position + index);
            push_limited(
                &mut output,
                format.get(position..run_end).unwrap_or_default(),
            );
            position = run_end;
            continue;
        }
        position += 1;
        let Some(&next) = bytes.get(position) else {
            push_limited(&mut output, "%");
            break;
        };
        if next == b'%' {
            push_limited(&mut output, "%");
            position += 1;
            continue;
        }
        if next == b'{' {
            // Apple annotation, for example %{public, uuid_t}.16P.
            let close = bytes
                .get(position..)
                .and_then(|rest| rest.iter().position(|&b| b == b'}'));
            match close {
                Some(offset) => position += offset + 1,
                None => {
                    push_limited(&mut output, "%");
                    continue;
                }
            }
        }
        let (mut spec, used) = parse_spec(bytes.get(position..).unwrap_or_default());
        position += used;
        if spec.conversion == 'n' {
            // Writes to a pointer; nothing to show.
            continue;
        }
        if spec.star_width {
            let width_item = items.get(item_index);
            item_index += 1;
            if let Some(item) = width_item {
                let width = item_as_i64(item);
                if width < 0 {
                    spec.left = true;
                    spec.width = width.unsigned_abs().min(MAX_MESSAGE_BYTES as u64) as usize;
                } else {
                    spec.width = (width as u64).min(MAX_MESSAGE_BYTES as u64) as usize;
                }
                spec.has_width = true;
            }
        }
        if spec.star_precision {
            let precision_item = items.get(item_index);
            item_index += 1;
            if let Some(item) = precision_item {
                let precision = item_as_i64(item);
                if precision >= 0 {
                    spec.precision =
                        Some((precision as u64).min(MAX_MESSAGE_BYTES as u64) as usize);
                } else {
                    spec.precision = None;
                }
            }
        }
        let item = items.get(item_index);
        item_index += 1;
        let rendered = render_item(item, &spec);
        push_padded(&mut output, &rendered, &spec);
    }
    output
}

fn item_as_i64(item: &Item) -> i64 {
    match &item.value {
        ItemValue::Number(number) => *number,
        ItemValue::Unsigned(number) => *number as i64,
        _ => 0,
    }
}

fn render_item(item: Option<&Item>, spec: &Spec) -> String {
    let Some(item) = item else {
        return "<decode: missing data>".to_string();
    };
    let conversion = spec.conversion;
    match &item.value {
        ItemValue::Number(number) => render_number(*number, item.size, conversion),
        ItemValue::Unsigned(number) => render_unsigned(*number, conversion),
        ItemValue::String(text) => render_text(text, conversion),
        ItemValue::Bytes(bytes) => render_bytes(bytes, conversion),
        ItemValue::Private => "<private>".to_string(),
        ItemValue::Empty => String::new(),
        ItemValue::Missing => "<decode: missing data>".to_string(),
        ItemValue::Unknown(bytes) => render_bytes(bytes, conversion),
    }
}

fn render_number(number: i64, size: u16, conversion: char) -> String {
    match conversion {
        'd' | 'i' | 'D' | 'n' | 'm' => number.to_string(),
        'u' | 'U' => unsigned_at_width(number, size).to_string(),
        'o' | 'O' => format!("{:o}", unsigned_at_width(number, size)),
        'x' => format!("{:x}", unsigned_at_width(number, size)),
        'X' => format!("{:X}", unsigned_at_width(number, size)),
        'p' => format!("0x{:x}", unsigned_at_width(number, size)),
        'c' | 'C' => char_from(number),
        'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A' => {
            format!("{}", f64::from_bits(number as u64))
        }
        's' | 'S' | '@' | 'P' => number.to_string(),
        _ => number.to_string(),
    }
}

fn render_unsigned(number: u64, conversion: char) -> String {
    match conversion {
        'x' | 'X' | 'p' => format!("{number:x}"),
        'o' | 'O' => format!("{number:o}"),
        'c' | 'C' => char_from(number as i64),
        _ => number.to_string(),
    }
}

fn render_text(text: &str, conversion: char) -> String {
    match conversion {
        'P' => hexdump(text.as_bytes()),
        _ => text.to_string(),
    }
}

fn render_bytes(bytes: &[u8], _conversion: char) -> String {
    hexdump(bytes)
}

fn unsigned_at_width(number: i64, size: u16) -> u64 {
    let value = number as u64;
    match size {
        1 => value & 0xff,
        2 => value & 0xffff,
        4 => value & 0xffff_ffff,
        _ => value,
    }
}

fn char_from(number: i64) -> String {
    match u8::try_from(number).ok().map(char::from) {
        Some(character) if !character.is_control() => character.to_string(),
        Some(character) => format!("\\x{:02x}", character as u32),
        None => format!("<invalid char {number}>"),
    }
}

/// Apply width and precision of a conversion.
fn push_padded(output: &mut String, text: &str, spec: &Spec) {
    let text = match spec.precision {
        Some(_) if !matches!(spec.conversion, 's' | 'S' | '@' | 'P') => text,
        Some(precision) => {
            let mut end = precision.min(text.len());
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text.get(..end).unwrap_or_default()
        }
        None => text,
    };
    let width = if spec.has_width { spec.width } else { 0 };
    let padding = width.saturating_sub(text.chars().count());
    if padding == 0 {
        push_limited(output, text);
        return;
    }
    let fill = if spec.zero && !spec.left { '0' } else { ' ' };
    if spec.left {
        push_limited(output, text);
        push_fill(output, fill, padding);
    } else {
        push_fill(output, fill, padding);
        push_limited(output, text);
    }
}

fn push_fill(output: &mut String, fill: char, count: usize) {
    let mut remaining = count.min(MAX_MESSAGE_BYTES);
    while remaining > 0 {
        let take = remaining.min(64);
        let piece: String = std::iter::repeat_n(fill, take).collect();
        push_limited(output, &piece);
        remaining -= take;
    }
}

/// Append only as much of `text` as fits in [`MAX_MESSAGE_BYTES`].
fn push_limited(output: &mut String, text: &str) {
    let remaining = MAX_MESSAGE_BYTES.saturating_sub(output.len());
    if remaining == 0 {
        return;
    }
    if text.len() <= remaining {
        output.push_str(text);
        return;
    }
    let mut end = remaining;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    output.push_str(text.get(..end).unwrap_or_default());
}

/// A hexdump of binary data for conversions that cannot show it as text.
fn hexdump(bytes: &[u8]) -> String {
    let mut output = String::new();
    let limit = bytes.len().min(MAX_MESSAGE_BYTES / 8);
    for (line, chunk) in bytes
        .get(..limit)
        .unwrap_or_default()
        .chunks(16)
        .enumerate()
    {
        let _ = write!(output, "{:08x}  ", line * 16);
        for index in 0..16 {
            if index == 8 {
                output.push(' ');
            }
            match chunk.get(index) {
                Some(byte) => {
                    let _ = write!(output, "{byte:02x} ");
                }
                None => output.push_str("   "),
            }
        }
        output.push_str(" |");
        for byte in chunk {
            output.push(if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            });
        }
        output.push_str("|\n");
    }
    if limit < bytes.len() {
        let _ = writeln!(output, "... {} bytes truncated", bytes.len() - limit);
    }
    output
}

/// One-line summary of an item for messages with no format string.
fn item_summary(item: &Item) -> String {
    match &item.value {
        ItemValue::Number(number) => number.to_string(),
        ItemValue::Unsigned(number) => number.to_string(),
        ItemValue::String(text) => format!("\"{}\"", text.escape_debug()),
        ItemValue::Bytes(bytes) | ItemValue::Unknown(bytes) => {
            let shown = bytes.len().min(32);
            let mut out = String::new();
            for byte in bytes.get(..shown).unwrap_or_default() {
                let _ = write!(out, "{byte:02x}");
            }
            if shown < bytes.len() {
                out.push('…');
            }
            out
        }
        ItemValue::Private => "<private>".to_string(),
        ItemValue::Empty => String::new(),
        ItemValue::Missing => "<missing>".to_string(),
    }
}

/// A message for an entry whose format string could not be found: the
/// reference itself plus the values that were captured.
fn unresolved_message(location: u32, items: &[Item]) -> String {
    let mut output = format!("<unresolved format 0x{location:08x}>");
    if !items.is_empty() {
        output.push_str(" [");
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                output.push_str(", ");
            }
            output.push_str(&item_summary(item));
        }
        output.push(']');
    }
    let mut capped = String::new();
    push_limited(&mut capped, &output);
    capped
}

// ---------------------------------------------------------------------------
// Log entries and the parsed log
// ---------------------------------------------------------------------------

/// One resolved unified log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedLogEntry {
    /// Nanoseconds since 1970-01-01 UTC.
    pub timestamp: u64,
    /// Reverse-DNS subsystem, for example `com.apple.securityd`.
    pub subsystem: String,
    /// Process that logged.
    pub process: String,
    /// Category within the subsystem.
    pub category: String,
    /// Severity of the entry.
    pub level: LogLevel,
    /// The formatted message.
    pub message: String,
}

impl UnifiedLogEntry {
    /// One text line, `TIMESTAMP LEVEL PROCESS [SUBSYSTEM:CATEGORY] MESSAGE`.
    pub fn to_text(&self) -> String {
        let stamp = format_timestamp(self.timestamp);
        let mut location = self.subsystem.clone();
        if !self.category.is_empty() {
            if !location.is_empty() {
                location.push(':');
            }
            location.push_str(&self.category);
        }
        if location.is_empty() {
            location.push('-');
        }
        format!(
            "{}  {:<10} {:<24} {}  {}",
            stamp,
            self.level.label(),
            self.process,
            location,
            self.message
        )
    }

    /// One JSON object with the entry's fields.
    pub fn to_jsonl(&self) -> String {
        format!(
            "{{\"timestamp\":{},\"subsystem\":{},\"process\":{},\"category\":{},\"level\":{},\"message\":{}}}",
            self.timestamp,
            json_string(&self.subsystem),
            json_string(&self.process),
            json_string(&self.category),
            json_string(self.level.label()),
            json_string(&self.message)
        )
    }
}

fn format_timestamp(nanoseconds: u64) -> String {
    let seconds = (nanoseconds / 1_000_000_000) as i64;
    let nanos = nanoseconds % 1_000_000_000;
    let base = crate::inspector::format_unix_time(seconds);
    let base = base.strip_suffix(" UTC").unwrap_or(&base);
    format!("{base}.{nanos:09}")
}

fn json_string(text: &str) -> String {
    let mut output = String::with_capacity(text.len() + 2);
    output.push('"');
    for character in text.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

/// A parsed unified log: its header, entries and warnings.
#[derive(Clone, Debug)]
pub struct UnifiedLog {
    header: LogHeader,
    entries: Vec<UnifiedLogEntry>,
    warnings: Vec<String>,
}

impl UnifiedLog {
    /// Parse tracev3 bytes (optionally gzip-wrapped).
    ///
    /// Format strings are not resolved; entries report their reference id
    /// instead. Use [`Self::parse_with_strings`] when the `uuidtext`/`dsc`
    /// files are available.
    pub fn parse(bytes: &[u8]) -> Result<UnifiedLog, UnifiedLogError> {
        Parser::new(None).parse(bytes)
    }

    /// Parse tracev3 bytes, resolving format strings and image paths from
    /// `strings`.
    pub fn parse_with_strings(
        bytes: &[u8],
        strings: &StringCache,
    ) -> Result<UnifiedLog, UnifiedLogError> {
        Parser::new(Some(strings)).parse(bytes)
    }

    /// The file header.
    pub fn header(&self) -> &LogHeader {
        &self.header
    }

    /// The resolved entries, in file order.
    pub fn entries(&self) -> &[UnifiedLogEntry] {
        &self.entries
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entry was produced.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Non-fatal problems met while parsing.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// One text line per entry.
    pub fn to_text(&self) -> String {
        let mut output = String::new();
        for entry in &self.entries {
            let _ = writeln!(output, "{}", entry.to_text());
        }
        output
    }

    /// One JSON object per entry, newline-delimited.
    pub fn to_jsonl(&self) -> String {
        let mut output = String::new();
        for entry in &self.entries {
            output.push_str(&entry.to_jsonl());
            output.push('\n');
        }
        output
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// An entry whose oversize reference may still be resolved.
struct RawEntry {
    timestamp: u64,
    subsystem: String,
    process: String,
    category: String,
    level: LogLevel,
    format: Option<String>,
    format_location: u32,
    items: Vec<Item>,
    oversize: Option<u32>,
}

/// Formatter flags of an entry: where its format string lives.
#[derive(Clone, Copy, Debug, Default)]
struct Formatter {
    /// Bits 1-3 of the flags: main executable, shared cache, absolute or
    /// UUID-relative.
    file_type: u8,
    large_offset: u16,
    large_shared_cache: u16,
    alt_index: u16,
    uuid: Option<[u8; 16]>,
}

impl Formatter {
    fn parse(reader: &mut Reader<'_>, flags: u16) -> Result<Formatter, UnifiedLogError> {
        let file_type = (flags & FORMATTER_TYPE_MASK) as u8;
        let mut formatter = Formatter {
            file_type,
            ..Formatter::default()
        };
        match file_type {
            0x04 => {
                if flags & FLAG_HAS_LARGE_OFFSET != 0 {
                    formatter.large_offset = reader.u16()?;
                }
            }
            0x08 => formatter.alt_index = reader.u16()?,
            0x0a => formatter.uuid = Some(reader.uuid()?),
            0x0c => {
                if flags & FLAG_HAS_LARGE_OFFSET != 0 {
                    formatter.large_offset = reader.u16()?;
                }
                formatter.large_shared_cache = reader.u16()?;
            }
            // Main executable and unknown formatters carry no extra bytes.
            _ => {}
        }
        Ok(formatter)
    }

    /// The effective shared-cache text offset.
    fn shared_cache_offset(&self, location: u64) -> u64 {
        if self.large_offset == 0 {
            return location;
        }
        let large =
            if matches!(self.large_offset, 1 | 2) && self.large_offset > self.large_shared_cache {
                0x8000_0000u64.saturating_mul(u64::from(self.large_offset))
            } else if self.large_shared_cache != 0 {
                0x1_0000_0000u64.saturating_mul(u64::from(self.large_shared_cache / 2))
            } else {
                0x1_0000_0000u64.saturating_mul(u64::from(self.large_offset))
            };
        large.saturating_add(location)
    }
}

/// A firehose tracepoint header, before its type-dependent body.
struct FirehoseEntry<'a> {
    record_type: u8,
    log_type: u8,
    flags: u16,
    format_location: u32,
    #[allow(dead_code)]
    thread_id: u64,
    continuous_time: u64,
    data: &'a [u8],
}

/// The fields every log-like tracepoint body shares.
struct Prefix {
    pc_id: u32,
    formatter: Formatter,
    subsystem: Option<u16>,
}

struct Parser<'a> {
    strings: Option<&'a StringCache>,
    header: Option<LogHeader>,
    catalog: Option<Catalog>,
    raw_entries: Vec<RawEntry>,
    oversize: BTreeMap<u32, Vec<Item>>,
    warnings: Vec<String>,
    chunks: usize,
    entry_limit_warned: bool,
}

impl<'a> Parser<'a> {
    fn new(strings: Option<&'a StringCache>) -> Self {
        Self {
            strings,
            header: None,
            catalog: None,
            raw_entries: Vec::new(),
            oversize: BTreeMap::new(),
            warnings: Vec::new(),
            chunks: 0,
            entry_limit_warned: false,
        }
    }

    fn parse(mut self, bytes: &[u8]) -> Result<UnifiedLog, UnifiedLogError> {
        let inflated;
        let data: &[u8] = if bytes.starts_with(&[0x1f, 0x8b]) {
            inflated = inflate::gzip_decompress(bytes).map_err(UnifiedLogError::Gzip)?;
            &inflated
        } else {
            bytes
        };
        if data.len() < CHUNK_PREAMBLE_SIZE {
            return Err(UnifiedLogError::TooShort {
                needed: CHUNK_PREAMBLE_SIZE,
                available: data.len(),
            });
        }
        self.parse_chunks(data, true)?;
        let header = self.header.take().ok_or(UnifiedLogError::MissingHeader)?;
        Ok(self.finish(header))
    }

    fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(message);
        }
    }

    /// Walk a sequence of chunks. `top` marks the file itself, whose first
    /// chunk must be the header.
    fn parse_chunks(&mut self, data: &[u8], top: bool) -> Result<(), UnifiedLogError> {
        let mut position = 0usize;
        let mut first = top;
        while position < data.len() {
            if self.raw_entries.len() >= MAX_ENTRIES {
                self.note_entry_limit();
                return Ok(());
            }
            let remaining = data.len() - position;
            if remaining < CHUNK_PREAMBLE_SIZE {
                // Only zero padding may remain.
                if data
                    .get(position..)
                    .unwrap_or_default()
                    .iter()
                    .all(|&byte| byte == 0)
                {
                    return Ok(());
                }
                return Err(UnifiedLogError::BadChunk {
                    offset: position,
                    reason: "trailing bytes shorter than a chunk preamble",
                });
            }
            let mut reader = Reader::new(data.get(position..).unwrap_or_default());
            let tag = reader.u32()?;
            let subtag = reader.u32()?;
            if first && tag != CHUNK_HEADER {
                return Err(UnifiedLogError::BadSignature);
            }
            let size = reader.u64()?;
            if first && tag != CHUNK_HEADER {
                return Err(UnifiedLogError::BadSignature);
            }
            let size = usize::try_from(size).map_err(|_| UnifiedLogError::TooLarge {
                what: "chunk size",
                value: size,
            })?;
            if size > MAX_CHUNK_BYTES {
                return Err(UnifiedLogError::TooLarge {
                    what: "chunk size",
                    value: size as u64,
                });
            }
            if size > remaining - CHUNK_PREAMBLE_SIZE {
                return Err(UnifiedLogError::BadChunk {
                    offset: position,
                    reason: "chunk extends past the end of the data",
                });
            }
            first = false;
            let outer = top;
            let body = data
                .get(position + CHUNK_PREAMBLE_SIZE..position + CHUNK_PREAMBLE_SIZE + size)
                .unwrap_or_default();
            self.parse_chunk(tag, subtag, body, outer)?;
            self.chunks += 1;
            if self.chunks > MAX_CHUNKS {
                return Err(UnifiedLogError::TooLarge {
                    what: "chunks",
                    value: self.chunks as u64,
                });
            }
            position = align8(position + CHUNK_PREAMBLE_SIZE + size).min(data.len());
        }
        Ok(())
    }

    /// Parse one chunk. `outer` chunks may be a header, a catalog or a chunk
    /// set; chunks inside a chunk set are firehose and auxiliary records.
    fn parse_chunk(
        &mut self,
        tag: u32,
        subtag: u32,
        body: &[u8],
        outer: bool,
    ) -> Result<(), UnifiedLogError> {
        match tag {
            CHUNK_HEADER => {
                if outer {
                    self.header = Some(LogHeader::parse_versioned(body, subtag)?);
                }
            }
            CHUNK_CATALOG => {
                if outer {
                    self.catalog = Some(Catalog::parse(body)?);
                }
            }
            CHUNK_CHUNK_SET => {
                if outer {
                    self.parse_chunk_set(body)?;
                }
            }
            CHUNK_FIREHOSE => {
                let result = self.parse_firehose(body);
                self.keep_partial(result, "firehose")?;
            }
            CHUNK_OVERSIZE => {
                let result = self.parse_oversize(body);
                self.keep_partial(result, "oversize")?;
            }
            CHUNK_STATE_DUMP => {
                let result = self.parse_state_dump(body);
                self.keep_partial(result, "state dump")?;
            }
            CHUNK_SIMPLE_DUMP => {
                let result = self.parse_simple_dump(body);
                self.keep_partial(result, "simple dump")?;
            }
            other => self.warn(format!("skipped unknown chunk tag 0x{other:04x}")),
        }
        Ok(())
    }

    /// A malformed auxiliary chunk is a warning, not a fatal error, but a
    /// missing header still is.
    fn keep_partial(
        &mut self,
        result: Result<(), UnifiedLogError>,
        what: &str,
    ) -> Result<(), UnifiedLogError> {
        match result {
            Ok(()) => Ok(()),
            Err(UnifiedLogError::MissingHeader) => Err(UnifiedLogError::MissingHeader),
            Err(error) => {
                self.warn(format!("skipped a malformed {what} chunk: {error}"));
                Ok(())
            }
        }
    }

    /// Decompress a chunk set and parse the chunks inside it.
    fn parse_chunk_set(&mut self, data: &[u8]) -> Result<(), UnifiedLogError> {
        let mut payload = Vec::new();
        let mut position = 0usize;
        loop {
            let magic = data
                .get(position..position + 4)
                .ok_or(UnifiedLogError::BadChunk {
                    offset: position,
                    reason: "truncated chunk set block",
                })?;
            if magic == CHUNKSET_BLOCK_END.as_slice() {
                position += 4;
                break;
            } else if magic == CHUNKSET_BLOCK_COMPRESSED.as_slice() {
                let header =
                    data.get(position + 4..position + 12)
                        .ok_or(UnifiedLogError::BadChunk {
                            offset: position,
                            reason: "truncated LZ4 block header",
                        })?;
                let uncompressed = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
                let compressed = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
                let compressed = compressed as usize;
                let uncompressed = uncompressed as usize;
                if uncompressed > MAX_CHUNKSET_BYTES.saturating_sub(payload.len()) {
                    return Err(UnifiedLogError::TooLarge {
                        what: "chunk set uncompressed size",
                        value: uncompressed as u64,
                    });
                }
                let block = data.get(position + 12..position + 12 + compressed).ok_or(
                    UnifiedLogError::BadChunk {
                        offset: position,
                        reason: "LZ4 block extends past the chunk",
                    },
                )?;
                let decoded = crate::compress::decompress_lz4_block(block, uncompressed)
                    .map_err(|_| UnifiedLogError::ChunkSet("LZ4 block does not decode"))?;
                if decoded.len() != uncompressed {
                    return Err(UnifiedLogError::ChunkSet(
                        "LZ4 block does not match its declared size",
                    ));
                }
                payload.extend_from_slice(&decoded);
                position += 12 + compressed;
            } else if magic == CHUNKSET_BLOCK_STORED.as_slice() {
                let header =
                    data.get(position + 4..position + 8)
                        .ok_or(UnifiedLogError::BadChunk {
                            offset: position,
                            reason: "truncated stored block header",
                        })?;
                let size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
                let size = size as usize;
                if size > MAX_CHUNKSET_BYTES.saturating_sub(payload.len()) {
                    return Err(UnifiedLogError::TooLarge {
                        what: "chunk set uncompressed size",
                        value: size as u64,
                    });
                }
                let block = data.get(position + 8..position + 8 + size).ok_or(
                    UnifiedLogError::BadChunk {
                        offset: position,
                        reason: "stored block extends past the chunk",
                    },
                )?;
                payload.extend_from_slice(block);
                position += 8 + size;
            } else {
                return Err(UnifiedLogError::BadChunk {
                    offset: position,
                    reason: "unknown chunk set block marker",
                });
            }
        }
        if data
            .get(position..)
            .unwrap_or_default()
            .iter()
            .any(|&byte| byte != 0)
        {
            return Err(UnifiedLogError::BadChunk {
                offset: position,
                reason: "trailing bytes after the chunk set",
            });
        }
        self.parse_chunks(&payload, false)
    }

    fn note_entry_limit(&mut self) {
        if !self.entry_limit_warned {
            self.entry_limit_warned = true;
            self.warn(format!(
                "entry limit of {MAX_ENTRIES} reached; the remaining entries are ignored"
            ));
        }
    }

    fn timestamp(&self, continuous_time: u64) -> Result<u64, UnifiedLogError> {
        self.header
            .as_ref()
            .map(|header| header.unix_ns(continuous_time))
            .ok_or(UnifiedLogError::MissingHeader)
    }

    /// Parse a firehose chunk: a 32-byte header then 24-byte entry headers,
    /// each followed by its type-dependent body and 8-byte alignment padding.
    fn parse_firehose(&mut self, data: &[u8]) -> Result<(), UnifiedLogError> {
        let mut reader = Reader::new(data);
        let first_proc_id = reader.u64()?;
        let second_proc_id = reader.u32()?;
        let _ttl = reader.u8()?;
        let _collapsed = reader.u8()?;
        reader.skip(2)?;
        let public_data_size = reader.u16()?;
        let _private_virtual_offset = reader.u16()?;
        let _unknown = reader.u16()?;
        let _unknown = reader.u16()?;
        let base_continuous_time = reader.u64()?;
        let rest = reader.rest();
        // The public size includes the 16 header bytes from its own field to
        // the base time; private data follows the public data.
        let public_len = usize::from(public_data_size.saturating_sub(16)).min(rest.len());
        let public = rest.get(..public_len).unwrap_or_default();

        let mut position = 0usize;
        while position.saturating_add(FIREHOSE_ENTRY_HEADER_SIZE) <= public.len() {
            if self.raw_entries.len() >= MAX_ENTRIES {
                self.note_entry_limit();
                return Ok(());
            }
            let tail = public.get(position..).unwrap_or_default();
            let Some(header) = tail.get(..FIREHOSE_ENTRY_HEADER_SIZE) else {
                break;
            };
            let record_type = header[0];
            if record_type == 0 {
                break;
            }
            let log_type = header[1];
            let flags = u16::from_le_bytes([header[2], header[3]]);
            let format_location = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let thread_id = u64::from_le_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ]);
            let delta_low = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
            let delta_high = u16::from_le_bytes([header[20], header[21]]);
            let data_size = u16::from_le_bytes([header[22], header[23]]) as usize;
            let Some(body) =
                tail.get(FIREHOSE_ENTRY_HEADER_SIZE..FIREHOSE_ENTRY_HEADER_SIZE + data_size)
            else {
                self.warn(format!(
                    "firehose entry at 0x{position:X} extends past the chunk"
                ));
                break;
            };
            let continuous_time = base_continuous_time
                .saturating_add(u64::from(delta_low) | (u64::from(delta_high) << 32));
            let entry = FirehoseEntry {
                record_type,
                log_type,
                flags,
                format_location,
                thread_id,
                continuous_time,
                data: body,
            };
            if let Err(error) = self.handle_firehose_entry(first_proc_id, second_proc_id, &entry) {
                if error == UnifiedLogError::MissingHeader {
                    return Err(error);
                }
                self.warn(format!(
                    "skipped a malformed firehose entry at 0x{position:X}: {error}"
                ));
            }

            let next = position
                .saturating_add(FIREHOSE_ENTRY_HEADER_SIZE)
                .saturating_add(data_size);
            let padding = padding_size_8(data_size);
            let after = public.get(next..).unwrap_or_default();
            let leading_zeros = after.iter().take_while(|&&byte| byte == 0).count();
            let skip = if padding > leading_zeros {
                leading_zeros
            } else {
                padding
            };
            position = next.saturating_add(skip);
        }
        Ok(())
    }

    fn handle_firehose_entry(
        &mut self,
        first_proc_id: u64,
        second_proc_id: u32,
        entry: &FirehoseEntry<'_>,
    ) -> Result<(), UnifiedLogError> {
        match entry.record_type {
            RECORD_LOG => {
                let mut reader = Reader::new(entry.data);
                let prefix = parse_prefix(&mut reader, entry.flags)?;
                if entry.flags & FLAG_HAS_RULES != 0 {
                    reader.skip(1)?;
                }
                let oversize = if entry.flags & FLAG_HAS_OVERSIZE != 0 {
                    Some(reader.u32()?)
                } else {
                    None
                };
                let items = parse_items(reader.rest(), entry.flags);
                self.record_entry(
                    first_proc_id,
                    second_proc_id,
                    entry,
                    &prefix,
                    items,
                    oversize,
                )
            }
            RECORD_SIGNPOST => {
                let mut reader = Reader::new(entry.data);
                let prefix = parse_prefix(&mut reader, entry.flags)?;
                reader.skip(8)?; // signpost identifier
                if entry.flags & FLAG_HAS_RULES != 0 {
                    reader.skip(1)?;
                }
                if entry.flags & FLAG_HAS_OVERSIZE != 0 {
                    reader.skip(4)?;
                }
                if entry.flags & FLAG_HAS_NAME != 0 {
                    reader.skip(4)?;
                    if entry.flags & FLAG_HAS_LARGE_OFFSET != 0 {
                        reader.skip(2)?;
                    }
                }
                let items = parse_items(reader.rest(), entry.flags);
                self.record_entry(first_proc_id, second_proc_id, entry, &prefix, items, None)
            }
            RECORD_TRACE => {
                let mut reader = Reader::new(entry.data);
                let pc_id = reader.u32()?;
                let items = parse_trace_items(reader.rest());
                let prefix = Prefix {
                    pc_id,
                    formatter: Formatter {
                        file_type: (entry.flags & FORMATTER_TYPE_MASK) as u8,
                        ..Formatter::default()
                    },
                    subsystem: None,
                };
                self.record_entry(first_proc_id, second_proc_id, entry, &prefix, items, None)
            }
            RECORD_LOSS => {
                let mut reader = Reader::new(entry.data);
                let _start = reader.u64().unwrap_or(0);
                let _end = reader.u64().unwrap_or(0);
                let count = reader.u64().unwrap_or(0);
                let timestamp = self.timestamp(entry.continuous_time)?;
                let (subsystem, category) = ("".to_string(), "".to_string());
                let process = self.process_label(first_proc_id, second_proc_id);
                self.push_raw(RawEntry {
                    timestamp,
                    subsystem,
                    process,
                    category,
                    level: LogLevel::from_raw(entry.log_type),
                    format: Some(format!("{count} messages lost")),
                    format_location: entry.format_location,
                    items: Vec::new(),
                    oversize: None,
                });
                Ok(())
            }
            // Activity records carry activity identifiers, not messages.
            _ => Ok(()),
        }
    }

    fn record_entry(
        &mut self,
        first_proc_id: u64,
        second_proc_id: u32,
        entry: &FirehoseEntry<'_>,
        prefix: &Prefix,
        items: Vec<Item>,
        oversize: Option<u32>,
    ) -> Result<(), UnifiedLogError> {
        let timestamp = self.timestamp(entry.continuous_time)?;
        let (subsystem, category) = match prefix.subsystem {
            Some(identifier) => self.subsystem_strings(first_proc_id, second_proc_id, identifier),
            None => (String::new(), String::new()),
        };
        let process = self.process_label(first_proc_id, second_proc_id);
        let format = self.resolve_format(
            entry.format_location,
            &prefix.formatter,
            first_proc_id,
            second_proc_id,
            prefix.pc_id,
        );
        self.push_raw(RawEntry {
            timestamp,
            subsystem,
            process,
            category,
            level: LogLevel::from_raw(entry.log_type),
            format,
            format_location: entry.format_location,
            items,
            oversize,
        });
        Ok(())
    }

    fn push_raw(&mut self, entry: RawEntry) {
        if self.raw_entries.len() >= MAX_ENTRIES {
            self.note_entry_limit();
            return;
        }
        self.raw_entries.push(entry);
    }

    fn subsystem_strings(
        &self,
        first_proc_id: u64,
        second_proc_id: u32,
        identifier: u16,
    ) -> (String, String) {
        self.catalog
            .as_ref()
            .map(|catalog| catalog.subsystem(first_proc_id, second_proc_id, identifier))
            .unwrap_or_default()
    }

    fn process_label(&self, first_proc_id: u64, second_proc_id: u32) -> String {
        let Some(process) = self
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.process(first_proc_id, second_proc_id))
        else {
            return "unknown".to_string();
        };
        if let (Some(strings), Some(uuid)) = (self.strings, process.main_uuid)
            && let Some(path) = strings.image_path(&uuid)
            && let Some(name) = path.rsplit('/').next()
            && !name.is_empty()
        {
            return name.to_string();
        }
        format!("pid:{}", process.pid)
    }

    fn resolve_format(
        &self,
        location: u32,
        formatter: &Formatter,
        first_proc_id: u64,
        second_proc_id: u32,
        pc_id: u32,
    ) -> Option<String> {
        if location & DYNAMIC_FORMAT_FLAG != 0 {
            return Some("%s".to_string());
        }
        let strings = self.strings?;
        let process = self
            .catalog
            .as_ref()
            .and_then(|catalog| catalog.process(first_proc_id, second_proc_id));
        let (uuid, offset) = match formatter.file_type {
            0x04 | 0x0c => (
                process?.dsc_uuid?,
                formatter.shared_cache_offset(u64::from(location)),
            ),
            0x08 => {
                let absolute = u64::from(formatter.alt_index) << 32 | u64::from(pc_id);
                let process = process?;
                let info = process.uuid_infos.iter().find(|info| {
                    absolute >= info.load_address
                        && absolute < info.load_address.saturating_add(u64::from(info.size))
                })?;
                (info.uuid?, u64::from(location))
            }
            0x0a => (formatter.uuid?, u64::from(location)),
            _ => (process?.main_uuid?, u64::from(location)),
        };
        strings.lookup(&uuid, offset).map(str::to_string)
    }

    fn parse_oversize(&mut self, data: &[u8]) -> Result<(), UnifiedLogError> {
        let mut reader = Reader::new(data);
        let _first_proc_id = reader.u64()?;
        let _second_proc_id = reader.u32()?;
        let _ttl = reader.u8()?;
        reader.skip(3)?;
        let _continuous_time = reader.u64()?;
        let reference = reader.u32()?;
        let _data_size = reader.u16()?;
        let _private_size = reader.u16()?;
        if self.oversize.len() >= MAX_OVERSIZE_RECORDS {
            self.warn("oversize record limit reached; the rest are ignored".to_string());
            return Ok(());
        }
        let items = parse_items(reader.rest(), 0);
        self.oversize.entry(reference).or_insert(items);
        Ok(())
    }

    fn parse_state_dump(&mut self, data: &[u8]) -> Result<(), UnifiedLogError> {
        let mut reader = Reader::new(data);
        let first_proc_id = reader.u64()?;
        let second_proc_id = reader.u32()?;
        let _ttl = reader.u8()?;
        reader.skip(3)?;
        let continuous_time = reader.u64()?;
        let _activity_id = reader.u64()?;
        let _sender = reader.uuid()?;
        let data_type = reader.u32()?;
        let _data_size = reader.u32()?;
        let _decoder_library = reader.fixed_text(64)?;
        let decoder_type = reader.fixed_text(64)?;
        let title = reader.fixed_text(64)?;
        let timestamp = self.timestamp(continuous_time)?;
        let message = if !title.is_empty() {
            title
        } else if !decoder_type.is_empty() {
            format!("<state dump: {decoder_type}>")
        } else {
            format!("<state dump type {data_type}>")
        };
        let process = self.process_label(first_proc_id, second_proc_id);
        self.push_raw(RawEntry {
            timestamp,
            subsystem: String::new(),
            process,
            category: "statedump".to_string(),
            level: LogLevel::Info,
            format: Some(message),
            format_location: 0,
            items: Vec::new(),
            oversize: None,
        });
        Ok(())
    }

    fn parse_simple_dump(&mut self, data: &[u8]) -> Result<(), UnifiedLogError> {
        let mut reader = Reader::new(data);
        let first_proc_id = reader.u64()?;
        let second_proc_id = reader.u32()?;
        let _ttl = reader.u8()?;
        let log_type = reader.u8()?;
        reader.skip(2)?;
        let continuous_time = reader.u64()?;
        let _thread_id = reader.u64()?;
        let _load_address = reader.u64()?;
        let _sender = reader.uuid()?;
        let _dsc = reader.uuid()?;
        let _unknown = reader.u32()?;
        let subsystem_size = reader.u32()? as usize;
        let message_size = reader.u32()? as usize;
        let remaining = reader.remaining();
        let subsystem = text_field(reader.take(subsystem_size.min(remaining))?);
        let message = text_field(reader.take(message_size.min(reader.remaining()))?);
        let timestamp = self.timestamp(continuous_time)?;
        let process = self.process_label(first_proc_id, second_proc_id);
        self.push_raw(RawEntry {
            timestamp,
            subsystem,
            process,
            category: String::new(),
            level: LogLevel::from_raw(log_type),
            format: Some(message),
            format_location: 0,
            items: Vec::new(),
            oversize: None,
        });
        Ok(())
    }

    fn finish(self, header: LogHeader) -> UnifiedLog {
        let mut entries = Vec::with_capacity(self.raw_entries.len());
        for raw in self.raw_entries {
            let mut items = raw.items;
            let mut suffix = String::new();
            if let Some(reference) = raw.oversize {
                match self.oversize.get(&reference) {
                    Some(extra) => items.extend(extra.iter().cloned()),
                    None => suffix = format!(" <oversize 0x{reference:08x} not found>"),
                }
            }
            let mut message = match &raw.format {
                Some(format) => format_message(format, &items),
                None => unresolved_message(raw.format_location, &items),
            };
            message.push_str(&suffix);
            entries.push(UnifiedLogEntry {
                timestamp: raw.timestamp,
                subsystem: raw.subsystem,
                process: raw.process,
                category: raw.category,
                level: raw.level,
                message,
            });
        }
        UnifiedLog {
            header,
            entries,
            warnings: self.warnings,
        }
    }
}

/// Parse the shared fields of a log-like tracepoint body.
fn parse_prefix(reader: &mut Reader<'_>, flags: u16) -> Result<Prefix, UnifiedLogError> {
    if flags & FLAG_HAS_CURRENT_AID != 0 {
        reader.skip(8)?;
    }
    if flags & FLAG_HAS_PERSONA != 0 {
        reader.skip(4)?;
    }
    if flags & FLAG_HAS_PRIVATE_DATA != 0 {
        reader.skip(4)?;
    }
    let pc_id = reader.u32()?;
    let formatter = Formatter::parse(reader, flags)?;
    let subsystem = if flags & FLAG_HAS_SUBSYSTEM != 0 {
        Some(reader.u16()?)
    } else {
        None
    };
    Ok(Prefix {
        pc_id,
        formatter,
        subsystem,
    })
}
