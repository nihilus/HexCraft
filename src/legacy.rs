//! Parsers for legacy forensic artifacts.
//!
//! Nine legacy formats are read here:
//!
//! * INFO2, the pre-Vista Recycle Bin index (Windows 95-ME, NT4, 2000, XP),
//!   with the 280-byte Windows 95/ME record and the 800-byte Windows 2000
//!   record that adds a UTF-16 path.
//! * utmp/wtmp/btmp login records on Linux (384-byte records) and BSD
//!   (variable classic record), with the utmp type names.
//! * index.dat, the Internet Explorer cache, history and cookie database,
//!   followed through its hash table bucket chain.
//! * NK2, the Outlook nickname cache, with the auto-complete rows.
//! * .job, the Task Scheduler 1.0 task description, with its triggers.
//! * APM, the Apple Partition Map, with its partition and volume names.
//! * WAB, the Windows Address Book, with its contact records and properties.
//! * $EFS, the Encrypting File System metadata of an encrypted NTFS file,
//!   with the certificate thumbprint, user SID and key container of every
//!   data decryption and recovery field.
//! * kcpassword, the obfuscated macOS automatic login password.
//!
//! Every count and offset read from a file is untrusted: it is bounds-checked,
//! capped and checked for overflow before use, so a truncated or hostile file
//! yields a [`LegacyError`] or a short result instead of a panic or an
//! unbounded allocation.
//!
//! [`parse_all`] flattens everything it recognises into [`LegacyArtifact`]
//! rows. Each row is one record, not one byte field: `name` labels it (the
//! utmp type, the partition name, ...), `value` carries its main text,
//! `timestamp` is Unix seconds when the record has a time, and `offset` is
//! where the record starts.

use crate::encoding::TextEncoding;
use crate::partition::Guid;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

/// Most characters kept from one decoded string field.
pub const MAX_STRING_CHARS: usize = 4096;

/// Ticks of a FILETIME per second.
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;

/// Earliest timestamp accepted as plausible for a login record (1980).
const PLAUSIBLE_TIME_MIN: i64 = 315_532_800;
/// Latest timestamp accepted as plausible for a login record (2100).
const PLAUSIBLE_TIME_MAX: i64 = 4_102_444_800;

/// The artifact family an entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LegacyKind {
    Info2,
    Utmp,
    IndexDat,
    Nk2,
    Job,
    Apm,
    Wab,
    Efs,
    KcPassword,
}

impl LegacyKind {
    /// Every kind, in the order [`parse_all`] tries them.
    pub const ALL: [LegacyKind; 9] = [
        LegacyKind::Info2,
        LegacyKind::Utmp,
        LegacyKind::IndexDat,
        LegacyKind::Nk2,
        LegacyKind::Job,
        LegacyKind::Apm,
        LegacyKind::Wab,
        LegacyKind::Efs,
        LegacyKind::KcPassword,
    ];

    /// The name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            LegacyKind::Info2 => "INFO2",
            LegacyKind::Utmp => "utmp",
            LegacyKind::IndexDat => "index.dat",
            LegacyKind::Nk2 => "NK2",
            LegacyKind::Job => "job",
            LegacyKind::Apm => "APM",
            LegacyKind::Wab => "WAB",
            LegacyKind::Efs => "$EFS",
            LegacyKind::KcPassword => "kcpassword",
        }
    }
}

/// One record of any supported format, flattened for a timeline or a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyArtifact {
    /// Format the record came from.
    pub kind: LegacyKind,
    /// Byte offset of the record in the parsed file.
    pub offset: usize,
    /// Record label: the utmp type, the partition name, ...
    pub name: String,
    /// Main text of the record.
    pub value: String,
    /// Unix seconds, when the record carries a time.
    pub timestamp: Option<i64>,
}

/// Why a legacy artifact could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyError {
    /// The file ended before a field could be read.
    Truncated {
        field: &'static str,
        needed: usize,
        available: usize,
    },
    /// A signature does not match the format.
    BadMagic { format: &'static str },
    /// The header is present but inconsistent.
    BadHeader(&'static str),
    /// A count or size from the file exceeds the parser's cap.
    CountTooLarge { what: &'static str, count: u64 },
}

impl fmt::Display for LegacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LegacyError::Truncated {
                field,
                needed,
                available,
            } => write!(
                f,
                "truncated {field}: need {needed} bytes, {available} available"
            ),
            LegacyError::BadMagic { format } => write!(f, "not a {format} file"),
            LegacyError::BadHeader(reason) => write!(f, "bad header: {reason}"),
            LegacyError::CountTooLarge { what, count } => {
                write!(f, "{what} {count} exceeds the parser's limit")
            }
        }
    }
}

impl std::error::Error for LegacyError {}

fn field<'a>(
    bytes: &'a [u8],
    offset: usize,
    len: usize,
    name: &'static str,
) -> Result<&'a [u8], LegacyError> {
    let end = offset.checked_add(len).ok_or(LegacyError::Truncated {
        field: name,
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    bytes.get(offset..end).ok_or(LegacyError::Truncated {
        field: name,
        needed: end,
        available: bytes.len(),
    })
}

fn u16_le(bytes: &[u8], offset: usize, name: &'static str) -> Result<u16, LegacyError> {
    let raw = field(bytes, offset, 2, name)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_le(bytes: &[u8], offset: usize, name: &'static str) -> Result<u32, LegacyError> {
    let raw = field(bytes, offset, 4, name)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_le(bytes: &[u8], offset: usize, name: &'static str) -> Result<u64, LegacyError> {
    let raw = field(bytes, offset, 8, name)?;
    Ok(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn i32_le(bytes: &[u8], offset: usize, name: &'static str) -> Result<i32, LegacyError> {
    u32_le(bytes, offset, name).map(|value| value as i32)
}

fn i16_le(bytes: &[u8], offset: usize, name: &'static str) -> Result<i16, LegacyError> {
    u16_le(bytes, offset, name).map(|value| value as i16)
}

fn u16_be(bytes: &[u8], offset: usize, name: &'static str) -> Result<u16, LegacyError> {
    let raw = field(bytes, offset, 2, name)?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn u32_be(bytes: &[u8], offset: usize, name: &'static str) -> Result<u32, LegacyError> {
    let raw = field(bytes, offset, 4, name)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// A FILETIME as Unix seconds, saturating at the i64 range.
fn filetime_to_unix(filetime: u64) -> i64 {
    let seconds = filetime / FILETIME_TICKS_PER_SECOND;
    i64::try_from(seconds)
        .unwrap_or(i64::MAX)
        .saturating_sub(FILETIME_UNIX_EPOCH_SECONDS)
}

/// A FILETIME as Unix seconds, or `None` for the zero FILETIME.
fn option_filetime(filetime: u64) -> Option<i64> {
    (filetime != 0).then(|| filetime_to_unix(filetime))
}

/// A NUL-terminated (or fixed-width) string field, decoded with `encoding`.
fn c_string(bytes: &[u8], encoding: TextEncoding) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    encoding.decode(&bytes[..end])
}

/// A NUL-terminated UTF-16LE string, capped at [`MAX_STRING_CHARS`].
fn utf16_string(bytes: &[u8]) -> String {
    let even = bytes.len() & !1;
    let end = (0..even)
        .step_by(2)
        .find(|&index| bytes[index] == 0 && bytes[index + 1] == 0)
        .unwrap_or(even);
    let limit = end.min(MAX_STRING_CHARS.saturating_mul(2)) & !1;
    TextEncoding::Utf16Le.decode(&bytes[..limit])
}

// INFO2: the pre-Vista Recycle Bin index.
//
// Header (20 bytes): version, entry count, previous count, record size,
// unknown. Record, from the libyal dtformats specification: ANSI path[260],
// index u32, drive u32, deletion FILETIME, file size u32 and, when the record
// is larger than 280 bytes, the UTF-16 path[520].

/// Size of the INFO2 header.
pub const INFO2_HEADER_SIZE: usize = 20;
/// Record size of the Windows 95/ME layout.
pub const INFO2_RECORD_SIZE_LEGACY: usize = 280;
/// Record size of the Windows 2000 and later layout.
pub const INFO2_RECORD_SIZE_MODERN: usize = 800;
/// Length of the ANSI path field in an INFO2 record.
pub const INFO2_ANSI_PATH_SIZE: usize = 260;
/// Length of the UTF-16 path field in the 800-byte record.
pub const INFO2_UNICODE_PATH_SIZE: usize = 520;
/// Most INFO2 entries one file yields.
pub const MAX_INFO2_ENTRIES: usize = 16_384;
/// Largest INFO2 record size accepted.
const INFO2_MAX_RECORD_SIZE: usize = 4096;

/// One entry of an INFO2 file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info2Entry {
    /// Byte offset of the record.
    pub offset: usize,
    /// Index within the INFO2 file, also part of the recycled file name.
    pub index: u32,
    /// Drive number: 0 is A:, 2 is C:, ...
    pub drive: u32,
    /// The original path, UTF-16 when present, ANSI otherwise.
    pub original_path: String,
    /// The ANSI path field as stored.
    pub ansi_path: String,
    /// The UTF-16 path field, for records larger than 280 bytes.
    pub unicode_path: Option<String>,
    /// Deletion time as Unix seconds.
    pub deleted: i64,
    /// Recorded size in bytes.
    pub file_size: u32,
}

/// A parsed INFO2 file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info2File {
    /// Header version, 5 in the documented files.
    pub version: u32,
    /// Entry count the header declares.
    pub declared_count: u32,
    /// Previous entry count from the header.
    pub previous_count: u32,
    /// Size of one record: 280 or 800 in real files.
    pub record_size: u32,
    /// Unknown header word.
    pub unknown: u32,
    /// Entries that fit in the file.
    pub entries: Vec<Info2Entry>,
}

impl Info2File {
    /// Whether this looks like a real INFO2 file rather than random bytes.
    pub fn is_plausible(&self) -> bool {
        matches!(
            self.record_size as usize,
            INFO2_RECORD_SIZE_LEGACY | INFO2_RECORD_SIZE_MODERN
        ) && (5..=6).contains(&self.version)
            && !self.entries.is_empty()
            && self
                .entries
                .iter()
                .any(|entry| !entry.original_path.is_empty())
    }
}

/// Parse an INFO2 Recycle Bin index.
pub fn parse_info2(bytes: &[u8]) -> Result<Info2File, LegacyError> {
    let version = u32_le(bytes, 0, "INFO2 version")?;
    let declared_count = u32_le(bytes, 4, "INFO2 entry count")?;
    let previous_count = u32_le(bytes, 8, "INFO2 previous count")?;
    let record_size = u32_le(bytes, 12, "INFO2 record size")?;
    let unknown = u32_le(bytes, 16, "INFO2 unknown")?;
    let record_size_usize = record_size as usize;
    if record_size_usize < INFO2_RECORD_SIZE_LEGACY {
        return Err(LegacyError::BadHeader("INFO2 record size below 280"));
    }
    if record_size_usize > INFO2_MAX_RECORD_SIZE {
        return Err(LegacyError::CountTooLarge {
            what: "INFO2 record size",
            count: u64::from(record_size),
        });
    }
    let available = bytes.len().saturating_sub(INFO2_HEADER_SIZE);
    let fits = available / record_size_usize;
    let count = (declared_count as usize).min(MAX_INFO2_ENTRIES).min(fits);
    let mut entries = Vec::with_capacity(count);
    for slot in 0..count {
        let offset = INFO2_HEADER_SIZE + slot * record_size_usize;
        let record = field(bytes, offset, record_size_usize, "INFO2 record")?;
        let ansi_path = c_string(
            record.get(..INFO2_ANSI_PATH_SIZE).unwrap_or_default(),
            TextEncoding::Windows1252,
        );
        let index = u32_le(record, 260, "INFO2 index")?;
        let drive = u32_le(record, 264, "INFO2 drive")?;
        let deleted = filetime_to_unix(u64_le(record, 268, "INFO2 deletion time")?);
        let file_size = u32_le(record, 276, "INFO2 file size")?;
        let unicode_path = (record_size_usize > INFO2_RECORD_SIZE_LEGACY).then(|| {
            let unicode_field = record
                .get(INFO2_RECORD_SIZE_LEGACY..INFO2_RECORD_SIZE_LEGACY + INFO2_UNICODE_PATH_SIZE)
                .or_else(|| record.get(INFO2_RECORD_SIZE_LEGACY..))
                .unwrap_or_default();
            utf16_string(unicode_field)
        });
        let original_path = match &unicode_path {
            Some(path) if !path.is_empty() => path.clone(),
            _ => ansi_path.clone(),
        };
        entries.push(Info2Entry {
            offset,
            index,
            drive,
            original_path,
            ansi_path,
            unicode_path,
            deleted,
            file_size,
        });
    }
    Ok(Info2File {
        version,
        declared_count,
        previous_count,
        record_size,
        unknown,
        entries,
    })
}

// utmp/wtmp/btmp: login records.
//
// Linux stores 384-byte struct utmp records (offsets verified against glibc
// on x86-64): type i16 @0, pid i32 @4, line[32] @8, id[4] @40, user[32] @44,
// host[256] @76, exit @332, session i32 @336, timeval @340, addr_v6[16] @348.
// BSD stores classic records of line[8], user[8], host, time.

/// Record size of the Linux utmp layout.
pub const UTMP_LINUX_RECORD_SIZE: usize = 384;
/// Most login records one file yields.
pub const MAX_UTMP_RECORDS: usize = 65_536;

/// Which utmp family a file uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginLayout {
    Linux,
    Bsd,
}

impl LoginLayout {
    /// The name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            LoginLayout::Linux => "Linux utmp",
            LoginLayout::Bsd => "BSD utmp",
        }
    }
}

/// One login record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoginRecord {
    /// Byte offset of the record.
    pub offset: usize,
    /// Raw ut_type; -1 for a BSD record, which has no type.
    pub record_type: i16,
    /// Type name, inferred from the content for BSD records.
    pub type_name: &'static str,
    /// Process id, 0 when the layout has none.
    pub pid: i32,
    /// Terminal line, `tty1` or `pts/0`.
    pub line: String,
    /// ut_id, empty for BSD.
    pub id: String,
    /// User name.
    pub user: String,
    /// Remote host name.
    pub host: String,
    /// ut_exit termination status (Linux only, 0 on BSD).
    pub exit_termination: i16,
    /// ut_exit exit status (Linux only, 0 on BSD).
    pub exit_status: i16,
    /// ut_session session leader pid (Linux only, 0 on BSD).
    pub session_id: i32,
    /// Seconds of the record time.
    pub time_seconds: i64,
    /// Microseconds of the record time.
    pub time_microseconds: i64,
    /// Remote address, from ut_addr_v6 on Linux.
    pub address: Option<IpAddr>,
}

/// A parsed utmp/wtmp/btmp file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtmpFile {
    /// Family detected.
    pub layout: LoginLayout,
    /// Bytes per record.
    pub record_size: usize,
    /// Records, capped at [`MAX_UTMP_RECORDS`].
    pub records: Vec<LoginRecord>,
}

impl UtmpFile {
    /// Whether at least one record looks like a real login record.
    pub fn is_plausible(&self) -> bool {
        self.records.iter().any(|record| {
            let has_text = !record.user.is_empty() || !record.line.is_empty();
            let time_ok = (PLAUSIBLE_TIME_MIN..=PLAUSIBLE_TIME_MAX).contains(&record.time_seconds);
            has_text && time_ok && record.type_name != "UNKNOWN" && record.type_name != "EMPTY"
        })
    }
}

/// Name of a utmp record type.
pub fn login_type_name(record_type: i16) -> &'static str {
    match record_type {
        0 => "EMPTY",
        1 => "RUN_LVL",
        2 => "BOOT_TIME",
        3 => "NEW_TIME",
        4 => "OLD_TIME",
        5 => "INIT_PROCESS",
        6 => "LOGIN_PROCESS",
        7 => "USER_PROCESS",
        8 => "DEAD_PROCESS",
        9 => "ACCOUNTING",
        _ => "UNKNOWN",
    }
}

/// One BSD record shape: record size, host field length and time width.
struct BsdVariant {
    record_size: usize,
    host_len: usize,
    time_len: usize,
}

/// Classic BSD layouts: without host, host[8], host[16] with 32-bit time,
/// and host[16] with a 64-bit time.
const BSD_VARIANTS: [BsdVariant; 4] = [
    BsdVariant {
        record_size: 20,
        host_len: 0,
        time_len: 4,
    },
    BsdVariant {
        record_size: 28,
        host_len: 8,
        time_len: 4,
    },
    BsdVariant {
        record_size: 36,
        host_len: 16,
        time_len: 4,
    },
    BsdVariant {
        record_size: 40,
        host_len: 16,
        time_len: 8,
    },
];

fn bsd_variant(record_size: usize) -> Option<&'static BsdVariant> {
    BSD_VARIANTS
        .iter()
        .find(|variant| variant.record_size == record_size)
}

/// Whether bytes up to a NUL are printable text (and at least one byte long).
fn printable_field(bytes: &[u8]) -> bool {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    end > 0
        && bytes[..end]
            .iter()
            .all(|&byte| byte.is_ascii_graphic() || byte == b' ')
}

fn sane_time(seconds: i64) -> bool {
    (PLAUSIBLE_TIME_MIN..=PLAUSIBLE_TIME_MAX).contains(&seconds)
}

/// Score one candidate record, 0 when it cannot be a login record.
fn utmp_record_score(record: &[u8], layout: LoginLayout, record_size: usize) -> usize {
    match layout {
        LoginLayout::Linux => {
            let record_type = i16_le(record, 0, "type").unwrap_or(-1);
            if !(0..=9).contains(&record_type) {
                return 0;
            }
            let line = record.get(8..40).unwrap_or_default();
            let user = record.get(44..76).unwrap_or_default();
            let host = record.get(76..332).unwrap_or_default();
            let time = i64::from(i32_le(record, 340, "time").unwrap_or(0));
            let mut score = 1;
            if printable_field(line) {
                score += 1;
            }
            if printable_field(user) {
                score += 1;
            }
            if printable_field(host) {
                score += 1;
            }
            if time != 0 && sane_time(time) {
                score += 1;
            }
            score
        }
        LoginLayout::Bsd => {
            let Some(variant) = bsd_variant(record_size) else {
                return 0;
            };
            let line = record.get(0..8).unwrap_or_default();
            let user = record.get(8..16).unwrap_or_default();
            let host = record.get(16..16 + variant.host_len).unwrap_or_default();
            let time_offset = 16 + variant.host_len;
            let time = if variant.time_len == 8 {
                u64_le(record, time_offset, "time").unwrap_or(0) as i64
            } else {
                i64::from(u32_le(record, time_offset, "time").unwrap_or(0))
            };
            let mut score = 0;
            if printable_field(line) || printable_field(user) {
                score += 1;
            }
            if printable_field(user) {
                score += 1;
            }
            if printable_field(host) {
                score += 1;
            }
            if time != 0 && sane_time(time) {
                score += 1;
            }
            score
        }
    }
}

/// Parse a utmp/wtmp/btmp file, choosing the layout that fits the length and
/// the records.
pub fn parse_utmp(bytes: &[u8]) -> Result<UtmpFile, LegacyError> {
    let mut best: Option<(LoginLayout, usize, usize)> = None;
    if bytes.len() >= UTMP_LINUX_RECORD_SIZE && bytes.len().is_multiple_of(UTMP_LINUX_RECORD_SIZE) {
        let score: usize = bytes
            .chunks_exact(UTMP_LINUX_RECORD_SIZE)
            .take(64)
            .map(|record| utmp_record_score(record, LoginLayout::Linux, UTMP_LINUX_RECORD_SIZE))
            .sum();
        best = Some((LoginLayout::Linux, UTMP_LINUX_RECORD_SIZE, score));
    }
    for variant in &BSD_VARIANTS {
        if bytes.len() < variant.record_size || !bytes.len().is_multiple_of(variant.record_size) {
            continue;
        }
        let score: usize = bytes
            .chunks_exact(variant.record_size)
            .take(64)
            .map(|record| utmp_record_score(record, LoginLayout::Bsd, variant.record_size))
            .sum();
        if best.is_none_or(|(_, _, best_score)| score > best_score) {
            best = Some((LoginLayout::Bsd, variant.record_size, score));
        }
    }
    let Some((layout, record_size, _)) = best else {
        return Err(LegacyError::Truncated {
            field: "utmp records",
            needed: UTMP_LINUX_RECORD_SIZE,
            available: bytes.len(),
        });
    };
    let count = (bytes.len() / record_size).min(MAX_UTMP_RECORDS);
    let mut records = Vec::with_capacity(count);
    for slot in 0..count {
        let offset = slot * record_size;
        let record = field(bytes, offset, record_size, "utmp record")?;
        records.push(match layout {
            LoginLayout::Linux => parse_linux_login_record(record, offset)?,
            LoginLayout::Bsd => parse_bsd_login_record(record, offset),
        });
    }
    Ok(UtmpFile {
        layout,
        record_size,
        records,
    })
}

fn parse_linux_login_record(record: &[u8], offset: usize) -> Result<LoginRecord, LegacyError> {
    let record_type = i16_le(record, 0, "utmp type")?;
    let address = record
        .get(348..364)
        .and_then(|raw| <[u8; 16]>::try_from(raw).ok())
        .and_then(utmp_address);
    Ok(LoginRecord {
        offset,
        record_type,
        type_name: login_type_name(record_type),
        pid: i32_le(record, 4, "utmp pid")?,
        line: c_string(record.get(8..40).unwrap_or_default(), TextEncoding::Latin1),
        id: c_string(record.get(40..44).unwrap_or_default(), TextEncoding::Latin1),
        user: c_string(record.get(44..76).unwrap_or_default(), TextEncoding::Latin1),
        host: c_string(
            record.get(76..332).unwrap_or_default(),
            TextEncoding::Latin1,
        ),
        exit_termination: i16_le(record, 332, "utmp exit termination")?,
        exit_status: i16_le(record, 334, "utmp exit status")?,
        session_id: i32_le(record, 336, "utmp session")?,
        time_seconds: i64::from(i32_le(record, 340, "utmp time")?),
        time_microseconds: i64::from(i32_le(record, 344, "utmp microseconds")?),
        address,
    })
}

fn parse_bsd_login_record(record: &[u8], offset: usize) -> LoginRecord {
    let variant = bsd_variant(record.len()).unwrap_or(&BSD_VARIANTS[0]);
    let line = c_string(record.get(0..8).unwrap_or_default(), TextEncoding::Latin1);
    let user = c_string(record.get(8..16).unwrap_or_default(), TextEncoding::Latin1);
    let host = c_string(
        record.get(16..16 + variant.host_len).unwrap_or_default(),
        TextEncoding::Latin1,
    );
    let time_offset = 16 + variant.host_len;
    let time_seconds = if variant.time_len == 8 {
        u64_le(record, time_offset, "time").unwrap_or(0) as i64
    } else {
        i64::from(u32_le(record, time_offset, "time").unwrap_or(0))
    };
    let type_name = if user == "reboot" || user == "shutdown" || line == "~" {
        "BOOT_TIME"
    } else if user.is_empty() && line.is_empty() {
        "EMPTY"
    } else if user.is_empty() {
        "LOGIN_PROCESS"
    } else {
        "USER_PROCESS"
    };
    LoginRecord {
        offset,
        record_type: -1,
        type_name,
        pid: 0,
        line,
        id: String::new(),
        user,
        host,
        exit_termination: 0,
        exit_status: 0,
        session_id: 0,
        time_seconds,
        time_microseconds: 0,
        address: None,
    }
}

/// The remote address from ut_addr_v6: an IPv4 address sits in the first four
/// bytes (network order) with the rest zero, anything else non-zero is IPv6.
fn utmp_address(raw: [u8; 16]) -> Option<IpAddr> {
    if raw == [0; 16] {
        return None;
    }
    if raw[4..].iter().all(|&byte| byte == 0) {
        return Some(IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])));
    }
    Some(IpAddr::V6(Ipv6Addr::from(raw)))
}

// index.dat: the Internet Explorer cache database.
//
// Header (72 bytes): 28-byte "Client UrlCache MMF Ver #.#" signature, file
// size, first hash record offset, block counts and cache sizes, then the
// cache directory table. The hash table is a chain of 4096-byte records,
// each "HASH" plus 8-byte (hash, record offset) entries. URL records start
// with "URL " and hold two FILETIMEs, a size, the location and filename
// offsets, flags and counters; hash buckets whose hash ends in 5 point at
// "REDR" redirect records. Deleted URL records the hash table no longer
// refers to, and the "LEAK" remains of deleted entries, are recovered by
// scanning block-aligned offsets.

/// Size of the index.dat file header.
pub const INDEX_DAT_HEADER_SIZE: usize = 72;
/// Size of one hash table record.
pub const INDEX_DAT_HASH_RECORD_SIZE: usize = 4096;
/// Allocation block size used by record sizes and offsets.
pub const INDEX_DAT_BLOCK_SIZE: usize = 128;
/// Signature that starts every index.dat.
pub const INDEX_DAT_SIGNATURE: &[u8] = b"Client UrlCache MMF Ver ";
/// Signature of a hash table record.
pub const INDEX_DAT_HASH_SIGNATURE: &[u8; 4] = b"HASH";
/// Signature of a URL record.
pub const INDEX_DAT_URL_SIGNATURE: &[u8; 4] = b"URL ";
/// Signature of a redirected (REDR) record.
pub const INDEX_DAT_REDR_SIGNATURE: &[u8; 4] = b"REDR";
/// Signature of a leak record left by a deleted entry.
pub const INDEX_DAT_LEAK_SIGNATURE: &[u8; 4] = b"LEAK";
/// Size of one cache directory table entry.
pub const INDEX_DAT_DIRECTORY_ENTRY_SIZE: usize = 12;
/// Most URL records one file yields.
pub const MAX_INDEX_DAT_ENTRIES: usize = 4096;
/// Most hash table records followed through the chain.
pub const MAX_INDEX_DAT_HASH_RECORDS: usize = 256;

/// Cache entry flag bits with their WININET names.
pub const CACHE_ENTRY_FLAGS: &[(u32, &str)] = &[
    (0x0000_0001, "NORMAL"),
    (0x0000_0002, "STABLE"),
    (0x0000_0004, "STICKY"),
    (0x0000_0008, "EDITED"),
    (0x0000_0010, "TRACK_OFFLINE"),
    (0x0000_0020, "TRACK_ONLINE"),
    (0x0001_0000, "SPARSE"),
    (0x0002_0000, "OCX"),
    (0x0010_0000, "COOKIE"),
    (0x0020_0000, "URLHISTORY"),
    (0x0040_0000, "PENDING_DELETE"),
    (0x1000_0000, "INSTALLED"),
    (0x8000_0000, "IDENTITY"),
];

/// The index.dat file header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatHeader {
    /// Signature and version, `Client UrlCache MMF Ver 5.2`.
    pub version: String,
    /// File size recorded by the writer.
    pub file_size: u32,
    /// Offset of the first hash table record.
    pub hash_table_offset: u32,
    /// Total number of 128-byte blocks.
    pub total_blocks: u32,
    /// Allocated blocks.
    pub allocated_blocks: u32,
    /// Cache size limit in bytes.
    pub cache_limit: u32,
    /// Current cache size in bytes.
    pub cache_size: u32,
    /// Non-releasable cache size in bytes.
    pub non_releasable_size: u32,
}

/// One hash bucket: the record hash and the offsets chained to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexDatBucket {
    pub hash: u32,
    /// Record offsets in hash table order; a chain may repeat an offset.
    pub record_offsets: Vec<u32>,
}

/// One URL record of an index.dat.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatEntry {
    /// Byte offset of the record.
    pub offset: usize,
    /// Hash bucket the record was reached from.
    pub hash: u32,
    /// Location string: a URL, or `Cookie: user@host/`, `Visited: ...`.
    pub url: String,
    /// User name carried by the location string, when it has one.
    pub username: Option<String>,
    /// Secondary FILETIME as Unix seconds (server or cookie modification).
    pub last_modified: Option<i64>,
    /// Primary FILETIME as Unix seconds (last access or visit).
    pub last_accessed: Option<i64>,
    /// Cached file size.
    pub file_size: u64,
    /// Cache entry flag bits.
    pub flags: u32,
    /// Number of hits.
    pub hits: u32,
    /// Cached file name, when set.
    pub filename: Option<String>,
    /// Recovered by scanning: not reachable from the hash table.
    pub deleted: bool,
    /// Expiry time as Unix seconds: a FAT date/time in version 5.2, a
    /// FILETIME in version 4.7.
    pub expires: Option<i64>,
    /// Non-releasable time delta in seconds (version 5.2 only).
    pub non_releasable_delta_seconds: u32,
    /// Cache directory index byte of the record.
    pub cache_directory_index: u8,
    /// Format version byte (version 5.2 only: 0x10 is the IE6 entry).
    pub format_version: u8,
    /// Offset of the embedded data within the record, 0 when unset.
    pub data_offset: u32,
    /// Size of the embedded data.
    pub data_size: u32,
    /// Last checked/synchronized time, a FAT date/time as Unix seconds.
    pub last_checked: Option<i64>,
    /// Last cache synchronization time, a FAT date/time as Unix seconds.
    pub last_synced: Option<i64>,
}

/// One redirected record of an index.dat, reached from a hash bucket
/// whose hash ends in 5.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatRedirect {
    /// Byte offset of the record.
    pub offset: usize,
    /// Hash bucket the record was reached from.
    pub hash: u32,
    /// Target hash table entry offset.
    pub target_offset: u32,
    /// Target URL hash value.
    pub target_hash: u32,
    /// Location string stored in the record.
    pub url: String,
}

/// One leak record of an index.dat: the remains of a deleted URL record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatLeak {
    /// Byte offset of the record.
    pub offset: usize,
    /// Cached file size recorded in the remains.
    pub file_size: u32,
    /// Offset of the next leak record in the chain, 0 at its end.
    pub next_leak_offset: u32,
    /// Cached file name, when set.
    pub filename: Option<String>,
}

/// One entry of the cache directory table after the file header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatDirectory {
    /// Number of cached files in the directory.
    pub file_count: u32,
    /// Cache directory name (not NUL-terminated in the file).
    pub name: String,
}

impl IndexDatEntry {
    /// Names of the cache entry flag bits that are set.
    pub fn type_names(&self) -> Vec<&'static str> {
        CACHE_ENTRY_FLAGS
            .iter()
            .filter(|(bit, _)| self.flags & bit != 0)
            .map(|(_, name)| *name)
            .collect()
    }
}

/// A parsed index.dat.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexDatFile {
    pub header: IndexDatHeader,
    /// Cache directory table entries.
    pub directories: Vec<IndexDatDirectory>,
    /// Hash buckets in first-seen order.
    pub buckets: Vec<IndexDatBucket>,
    /// URL records reached through the buckets, then recovered deleted
    /// records (`deleted` set) that the buckets no longer refer to.
    pub entries: Vec<IndexDatEntry>,
    /// Redirected records reached through the buckets.
    pub redirects: Vec<IndexDatRedirect>,
    /// Leak records recovered by scanning block-aligned offsets.
    pub leaks: Vec<IndexDatLeak>,
    /// Records skipped because they were malformed.
    pub warnings: Vec<String>,
}

/// Parse an index.dat file and follow its hash table bucket chains.
pub fn parse_index_dat(bytes: &[u8]) -> Result<IndexDatFile, LegacyError> {
    let header_bytes = field(bytes, 0, INDEX_DAT_HEADER_SIZE, "index.dat header")?;
    if !header_bytes.starts_with(INDEX_DAT_SIGNATURE) {
        return Err(LegacyError::BadMagic {
            format: "index.dat",
        });
    }
    let header = IndexDatHeader {
        version: c_string(
            header_bytes.get(..28).unwrap_or_default(),
            TextEncoding::Latin1,
        ),
        file_size: u32_le(bytes, 28, "index.dat file size")?,
        hash_table_offset: u32_le(bytes, 32, "index.dat hash offset")?,
        total_blocks: u32_le(bytes, 36, "index.dat total blocks")?,
        allocated_blocks: u32_le(bytes, 40, "index.dat allocated blocks")?,
        cache_limit: u32_le(bytes, 48, "index.dat cache limit")?,
        cache_size: u32_le(bytes, 56, "index.dat cache size")?,
        non_releasable_size: u32_le(bytes, 64, "index.dat non-releasable size")?,
    };
    let chain = read_hash_entries(bytes, header.hash_table_offset as usize)?;
    let mut buckets: Vec<IndexDatBucket> = Vec::new();
    let mut bucket_slots: HashMap<u32, usize> = HashMap::new();
    for (hash, record_offset) in chain {
        let slot = *bucket_slots.entry(hash).or_insert_with(|| {
            buckets.push(IndexDatBucket {
                hash,
                record_offsets: Vec::new(),
            });
            buckets.len() - 1
        });
        buckets[slot].record_offsets.push(record_offset);
    }
    let version_47 = header.version.contains("4.7");
    let directories = read_index_dat_directories(bytes);
    let mut entries = Vec::new();
    let mut redirects = Vec::new();
    let mut seen = HashSet::new();
    let mut warnings = Vec::new();
    'buckets: for bucket in &buckets {
        for &record_offset in &bucket.record_offsets {
            if !seen.insert(record_offset) {
                continue;
            }
            if entries.len() + redirects.len() >= MAX_INDEX_DAT_ENTRIES {
                warnings.push("entry limit reached".to_string());
                break 'buckets;
            }
            if let Some(redirect) =
                parse_index_dat_redirect(bytes, record_offset as usize, bucket.hash)
            {
                redirects.push(redirect);
                continue;
            }
            match parse_index_dat_entry(
                bytes,
                record_offset as usize,
                bucket.hash,
                version_47,
                false,
            ) {
                Some(entry) => entries.push(entry),
                None => warnings.push(format!("skipped record at 0x{record_offset:08X}")),
            }
        }
    }
    let mut leaks = Vec::new();
    scan_index_dat_deleted(bytes, version_47, &seen, &mut entries, &mut leaks);
    Ok(IndexDatFile {
        header,
        directories,
        buckets,
        entries,
        redirects,
        leaks,
        warnings,
    })
}

fn read_hash_entries(bytes: &[u8], start: usize) -> Result<Vec<(u32, u32)>, LegacyError> {
    let mut entries = Vec::new();
    let mut visited: Vec<usize> = Vec::new();
    let mut offset = start;
    while offset != 0 && visited.len() < MAX_INDEX_DAT_HASH_RECORDS {
        if visited.contains(&offset) {
            break;
        }
        visited.push(offset);
        let header = field(bytes, offset, 16, "index.dat hash record")?;
        if header.get(..4) != Some(&INDEX_DAT_HASH_SIGNATURE[..]) {
            return Err(LegacyError::BadMagic {
                format: "index.dat hash record",
            });
        }
        let next = u32_le(header, 8, "index.dat next hash")? as usize;
        let end = offset
            .saturating_add(INDEX_DAT_HASH_RECORD_SIZE)
            .min(bytes.len());
        let data_start = offset.saturating_add(16);
        let data = bytes.get(data_start..end).unwrap_or_default();
        for chunk in data.chunks_exact(8) {
            let hash = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let record_offset = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            if hash == 0x0BAD_F00D || hash == 0xDEAD_BEEF {
                continue;
            }
            if record_offset == 0 || record_offset == 3 || record_offset == hash {
                continue;
            }
            entries.push((hash, record_offset));
        }
        offset = next;
    }
    Ok(entries)
}

fn index_dat_string(record: &[u8], offset: usize) -> String {
    if offset == 0 {
        return String::new();
    }
    let slice = record.get(offset..).unwrap_or_default();
    c_string(
        slice.get(..MAX_STRING_CHARS).unwrap_or(slice),
        TextEncoding::Windows1252,
    )
}

fn parse_index_dat_entry(
    bytes: &[u8],
    offset: usize,
    hash: u32,
    version_47: bool,
    deleted: bool,
) -> Option<IndexDatEntry> {
    let offset_end = offset.checked_add(4)?;
    if bytes.get(offset..offset_end)? != INDEX_DAT_URL_SIGNATURE {
        return None;
    }
    let blocks = u32_le(bytes, offset + 4, "url blocks").ok()? as usize;
    let record_len = blocks.checked_mul(INDEX_DAT_BLOCK_SIZE)?;
    let remaining = bytes.len().checked_sub(offset)?;
    let record = bytes.get(offset..offset + record_len.min(remaining))?;
    if record.len() < 96 {
        return None;
    }
    let (location_offset, filename_offset, flags_offset, hits_offset) = if version_47 {
        (56, 64, 68, 88)
    } else {
        (52, 60, 64, 84)
    };
    let location_offset = u32_le(record, location_offset, "location offset").ok()? as usize;
    let filename_offset = u32_le(record, filename_offset, "filename offset").ok()? as usize;
    let url = index_dat_string(record, location_offset);
    if url.is_empty() {
        return None;
    }
    let file_size = if version_47 {
        u64::from(u32_le(record, 32, "file size").ok()?)
    } else {
        u64::from(u32_le(record, 32, "file size").ok()?)
            | u64::from(u32_le(record, 36, "file size high").ok()?) << 32
    };
    let filename = index_dat_string(record, filename_offset);
    let (expires, delta, dir_index, format_version, data_offset, data_size, checked_at, synced_at) =
        if version_47 {
            (
                u64_le(record, 24, "expires").ok().and_then(option_filetime),
                0,
                record.get(60).copied().unwrap_or(0),
                0,
                u32_le(record, 72, "data offset").unwrap_or(0),
                u32_le(record, 76, "data size").unwrap_or(0),
                fat_at(record, 84),
                fat_at(record, 96),
            )
        } else {
            (
                fat_at(record, 24),
                u32_le(record, 44, "non-releasable delta").unwrap_or(0),
                record.get(56).copied().unwrap_or(0),
                record.get(58).copied().unwrap_or(0),
                u32_le(record, 68, "data offset").unwrap_or(0),
                u32_le(record, 72, "data size").unwrap_or(0),
                fat_at(record, 80),
                fat_at(record, 92),
            )
        };
    Some(IndexDatEntry {
        offset,
        hash,
        username: index_dat_username(&url),
        url,
        last_modified: u64_le(record, 8, "modified").ok().and_then(option_filetime),
        last_accessed: u64_le(record, 16, "accessed")
            .ok()
            .and_then(option_filetime),
        file_size,
        flags: u32_le(record, flags_offset, "flags").unwrap_or(0),
        hits: u32_le(record, hits_offset, "hits").unwrap_or(0),
        filename: (!filename.is_empty()).then_some(filename),
        deleted,
        expires,
        non_releasable_delta_seconds: delta,
        cache_directory_index: dir_index,
        format_version,
        data_offset,
        data_size,
        last_checked: checked_at,
        last_synced: synced_at,
    })
}

/// A FAT date/time word pair at `offset` (date u16, then time u16) as Unix
/// seconds, `None` when unset or out of range. The stored time carries no
/// zone and is kept as stored.
fn fat_at(record: &[u8], offset: usize) -> Option<i64> {
    let date = u16_le(record, offset, "FAT date").ok()?;
    let time = u16_le(record, offset + 2, "FAT time").ok()?;
    fat_datetime_to_unix(date, time)
}

fn fat_datetime_to_unix(date: u16, time: u16) -> Option<i64> {
    if date == 0 {
        return None;
    }
    let day = i64::from(date & 0x1F);
    let month = i64::from((date >> 5) & 0x0F);
    let year = i64::from((date >> 9) & 0x7F) + 1980;
    let hour = i64::from((time >> 11) & 0x1F);
    let minute = i64::from((time >> 5) & 0x3F);
    let second = i64::from(time & 0x1F) * 2;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Days from civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The cache directory table after the 72-byte header: a count word, then
/// 12-byte entries (file count, 8-byte name without a terminator).
fn read_index_dat_directories(bytes: &[u8]) -> Vec<IndexDatDirectory> {
    let header_end = INDEX_DAT_HEADER_SIZE + 4;
    let Ok(count) = u32_le(bytes, INDEX_DAT_HEADER_SIZE, "index.dat directory count") else {
        return Vec::new();
    };
    let fits = bytes.len().saturating_sub(header_end) / INDEX_DAT_DIRECTORY_ENTRY_SIZE;
    let count = (count as usize).min(fits).min(256);
    let mut directories = Vec::with_capacity(count);
    for slot in 0..count {
        let at = header_end + slot * INDEX_DAT_DIRECTORY_ENTRY_SIZE;
        let file_count = u32_le(bytes, at, "index.dat directory files").unwrap_or(0);
        let name = c_string(
            bytes.get(at + 4..at + 12).unwrap_or_default(),
            TextEncoding::Windows1252,
        );
        directories.push(IndexDatDirectory { file_count, name });
    }
    directories
}

fn index_dat_record_slice(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let blocks = u32_le(bytes, offset + 4, "record blocks").ok()? as usize;
    let record_len = blocks.checked_mul(INDEX_DAT_BLOCK_SIZE)?;
    let remaining = bytes.len().checked_sub(offset)?;
    bytes.get(offset..offset + record_len.min(remaining))
}

/// A REDR record: target hash entry offset and hash, then the location.
fn parse_index_dat_redirect(bytes: &[u8], offset: usize, hash: u32) -> Option<IndexDatRedirect> {
    if bytes.get(offset..offset.checked_add(4)?)? != INDEX_DAT_REDR_SIGNATURE {
        return None;
    }
    let record = index_dat_record_slice(bytes, offset)?;
    if record.len() < 16 {
        return None;
    }
    let url = index_dat_string(record, 16);
    if url.is_empty() {
        return None;
    }
    Some(IndexDatRedirect {
        offset,
        hash,
        target_offset: u32_le(record, 8, "REDR target offset").ok()?,
        target_hash: u32_le(record, 12, "REDR target hash").ok()?,
        url,
    })
}

fn parse_index_dat_leak(bytes: &[u8], offset: usize, version_47: bool) -> Option<IndexDatLeak> {
    if bytes.get(offset..offset.checked_add(4)?)? != INDEX_DAT_LEAK_SIGNATURE {
        return None;
    }
    let record = index_dat_record_slice(bytes, offset)?;
    let filename_offset_at = if version_47 { 64 } else { 60 };
    if record.len() < filename_offset_at + 4 {
        return None;
    }
    let filename_offset = u32_le(record, filename_offset_at, "LEAK filename offset").ok()? as usize;
    let filename = index_dat_string(record, filename_offset);
    Some(IndexDatLeak {
        offset,
        file_size: u32_le(record, 32, "LEAK file size").ok()?,
        next_leak_offset: u32_le(record, 44, "LEAK next offset").ok()?,
        filename: (!filename.is_empty()).then_some(filename),
    })
}

fn index_dat_span(bytes: &[u8], offset: usize) -> (usize, usize) {
    let blocks = u32_le(bytes, offset + 4, "record blocks").unwrap_or(1) as usize;
    let end = offset
        .saturating_add(blocks.saturating_mul(INDEX_DAT_BLOCK_SIZE))
        .min(bytes.len());
    (offset, end.max(offset + 4))
}

/// Scan block-aligned offsets for URL and LEAK records the hash table does
/// not refer to: deleted entries whose blocks were not reused yet.
fn scan_index_dat_deleted(
    bytes: &[u8],
    version_47: bool,
    seen: &HashSet<u32>,
    entries: &mut Vec<IndexDatEntry>,
    leaks: &mut Vec<IndexDatLeak>,
) {
    let mut spans: Vec<(usize, usize)> = entries
        .iter()
        .map(|entry| index_dat_span(bytes, entry.offset))
        .collect();
    let mut offset = 0usize;
    while offset + 4 <= bytes.len() {
        if spans
            .iter()
            .any(|&(start, end)| offset > start && offset < end)
        {
            offset += INDEX_DAT_BLOCK_SIZE;
            continue;
        }
        let signature = &bytes[offset..offset + 4];
        if signature == INDEX_DAT_URL_SIGNATURE {
            if !seen.contains(&(offset as u32))
                && entries.len() < MAX_INDEX_DAT_ENTRIES
                && let Some(entry) = parse_index_dat_entry(bytes, offset, 0, version_47, true)
            {
                spans.push(index_dat_span(bytes, offset));
                entries.push(entry);
            }
        } else if signature == INDEX_DAT_LEAK_SIGNATURE
            && leaks.len() < MAX_INDEX_DAT_ENTRIES
            && let Some(leak) = parse_index_dat_leak(bytes, offset, version_47)
        {
            spans.push(index_dat_span(bytes, offset));
            leaks.push(leak);
        }
        offset += INDEX_DAT_BLOCK_SIZE;
    }
}

/// The user name in `Cookie: user@host/` or `user@http://...` locations.
fn index_dat_username(location: &str) -> Option<String> {
    let rest = location
        .strip_prefix("Cookie: ")
        .or_else(|| location.strip_prefix("Visited: "))
        .unwrap_or(location);
    let (user, _) = rest.split_once('@')?;
    if user.is_empty() || user.contains('/') || user.contains(':') {
        return None;
    }
    Some(user.to_string())
}

// NK2: the Outlook nickname cache.
//
// Header: magic 0D F0 AD BA, two version words and the row count. Then rows
// of MAPI properties (tag, reserved, 8-byte union, optional size-prefixed
// value). Footer: a zero word and the last-written FILETIME.

/// Magic at the start of an NK2 file.
pub const NK2_MAGIC: [u8; 4] = [0x0D, 0xF0, 0xAD, 0xBA];
/// Size of the NK2 header.
pub const NK2_HEADER_SIZE: usize = 16;
/// Size of the NK2 footer.
pub const NK2_FOOTER_SIZE: usize = 12;
/// Most nickname rows one file yields.
pub const MAX_NK2_ROWS: usize = 4096;
/// Most properties read from one row.
pub const MAX_NK2_PROPERTIES: usize = 512;

const NK2_PROP_DISPLAY_NAME: u16 = 0x3001;
const NK2_PROP_EMAIL_ADDRESS: u16 = 0x3003;
const NK2_PROP_ADDRESS_TYPE: u16 = 0x3002;
const NK2_PROP_SMTP_ADDRESS: u16 = 0x39FE;
const NK2_PROP_NICK_NAME: u16 = 0x6001;
const NK2_PROP_DROPDOWN_NAME: u16 = 0x6003;
const NK2_PROP_ENTRY_ID: u16 = 0x0FFF;
const NK2_PROP_SEARCH_KEY: u16 = 0x300B;
const NK2_PROP_OBJECT_TYPE: u16 = 0x0FFE;
const NK2_PROP_DISPLAY_TYPE: u16 = 0x3900;
const NK2_PROP_NEW_NICK_NAME: u16 = 0x6002;
const NK2_PROP_WEIGHT: u16 = 0x6004;

/// One auto-complete row of an NK2 file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nk2Entry {
    /// Byte offset of the row.
    pub offset: usize,
    /// Display name (PR_DISPLAY_NAME_W).
    pub name: String,
    /// SMTP address (PR_SMTP_ADDRESS_W).
    pub smtp_address: String,
    /// E-mail address (PR_EMAIL_ADDRESS_W).
    pub email_address: String,
    /// Address type, SMTP or EX (PR_ADDRTYPE_W).
    pub address_type: String,
    /// Nickname key (PR_NICK_NAME_W).
    pub nickname: String,
    /// Text shown in the drop-down (PR_DROPDOWN_DISPLAY_NAME_W).
    pub dropdown_name: String,
    /// Entry identifier as hex (PR_ENTRYID, PT_BINARY).
    pub entry_id: Option<String>,
    /// Search key as hex (PR_SEARCH_KEY, PT_BINARY).
    pub search_key: Option<String>,
    /// Object type from the property union (PR_OBJECT_TYPE, PT_LONG).
    pub object_type: Option<i32>,
    /// Display type from the property union (PR_DISPLAY_TYPE, PT_LONG).
    pub display_type: Option<i32>,
    /// New-row flag from the property union (PR_NEW_NICK_NAME, PT_BOOLEAN).
    pub is_new: bool,
    /// Autocomplete weight from the property union (PR_NICK_NAME_WEIGHT).
    pub weight: Option<i32>,
}

/// A parsed NK2 file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nk2File {
    /// First version word.
    pub version: u32,
    /// Second version word.
    pub version2: u32,
    /// Row count the header declares.
    pub declared_count: u32,
    /// Rows with at least one recognised value.
    pub entries: Vec<Nk2Entry>,
    /// Last written time as Unix seconds, from the footer.
    pub last_written: Option<i64>,
}

impl Nk2File {
    /// Whether the header and rows are consistent enough to trust.
    pub fn is_plausible(&self) -> bool {
        !self.entries.is_empty()
    }
}

/// Parse an Outlook NK2 nickname cache.
pub fn parse_nk2(bytes: &[u8]) -> Result<Nk2File, LegacyError> {
    let magic = field(bytes, 0, 4, "NK2 magic")?;
    if magic != &NK2_MAGIC[..] {
        return Err(LegacyError::BadMagic { format: "NK2" });
    }
    let version = u32_le(bytes, 4, "NK2 version")?;
    let version2 = u32_le(bytes, 8, "NK2 version 2")?;
    let declared_count = u32_le(bytes, 12, "NK2 row count")?;
    // The header row count is the only row count: rows follow the 16-byte
    // header directly, each starting with its property count. A zero
    // property count is the footer terminator.
    let mut offset = NK2_HEADER_SIZE;
    let row_count = declared_count as usize;
    let rows = row_count.min(MAX_NK2_ROWS);
    let mut entries = Vec::new();
    let mut last_written = None;
    for _ in 0..rows {
        let row_offset = offset;
        let property_count = u32_le(bytes, offset, "NK2 property count")? as usize;
        offset += 4;
        if property_count == 0 {
            last_written = u64_le(bytes, offset, "NK2 last written")
                .ok()
                .and_then(option_filetime);
            break;
        }
        if property_count > MAX_NK2_PROPERTIES {
            return Err(LegacyError::CountTooLarge {
                what: "NK2 properties in row",
                count: property_count as u64,
            });
        }
        let mut entry = Nk2Entry {
            offset: row_offset,
            ..Nk2Entry::default()
        };
        for _ in 0..property_count {
            let tag = u32_le(bytes, offset, "NK2 property tag")?;
            offset += 4;
            let _reserved = u32_le(bytes, offset, "NK2 reserved")?;
            offset += 4;
            let union_raw = field(bytes, offset, 8, "NK2 property union")?;
            let mut union = [0u8; 8];
            union.copy_from_slice(union_raw);
            offset += 8;
            let property_type = (tag & 0xFFFF) as u16;
            let property_id = (tag >> 16) as u16;
            nk2_static_property(&mut entry, property_id, property_type, &union);
            let (text, binary) = nk2_value_data(bytes, &mut offset, property_type)?;
            if let Some(data) = binary {
                match property_id {
                    NK2_PROP_ENTRY_ID if property_type == 0x0102 => {
                        entry.entry_id = Some(hex_value(&data));
                    }
                    NK2_PROP_SEARCH_KEY if property_type == 0x0102 => {
                        entry.search_key = Some(hex_value(&data));
                    }
                    _ => {}
                }
                continue;
            }
            if text.is_empty() {
                continue;
            }
            match property_id {
                NK2_PROP_DISPLAY_NAME => entry.name = text,
                NK2_PROP_EMAIL_ADDRESS => entry.email_address = text,
                NK2_PROP_ADDRESS_TYPE => entry.address_type = text,
                NK2_PROP_SMTP_ADDRESS => entry.smtp_address = text,
                NK2_PROP_NICK_NAME => entry.nickname = text,
                NK2_PROP_DROPDOWN_NAME => entry.dropdown_name = text,
                _ => {}
            }
        }
        if !entry.name.is_empty()
            || !entry.smtp_address.is_empty()
            || !entry.email_address.is_empty()
            || !entry.nickname.is_empty()
            || entry.entry_id.is_some()
        {
            entries.push(entry);
        }
    }
    if last_written.is_none()
        && rows == row_count
        && bytes.len().saturating_sub(offset) >= NK2_FOOTER_SIZE
        && let Ok(terminator) = u32_le(bytes, offset, "NK2 footer")
        && terminator == 0
    {
        last_written = u64_le(bytes, offset + 4, "NK2 last written")
            .ok()
            .and_then(option_filetime);
    }
    Ok(Nk2File {
        version,
        version2,
        declared_count,
        entries,
        last_written,
    })
}

/// Decode the static property types, whose value sits in the 8-byte union.
fn nk2_static_property(
    entry: &mut Nk2Entry,
    property_id: u16,
    property_type: u16,
    union: &[u8; 8],
) {
    match (property_id, property_type) {
        (NK2_PROP_OBJECT_TYPE, 0x0003) => {
            entry.object_type = Some(i32::from_le_bytes([union[0], union[1], union[2], union[3]]));
        }
        (NK2_PROP_DISPLAY_TYPE, 0x0003) => {
            entry.display_type = Some(i32::from_le_bytes([union[0], union[1], union[2], union[3]]));
        }
        (NK2_PROP_WEIGHT, 0x0003) => {
            entry.weight = Some(i32::from_le_bytes([union[0], union[1], union[2], union[3]]));
        }
        (NK2_PROP_NEW_NICK_NAME, 0x000B) => {
            entry.is_new = i16::from_le_bytes([union[0], union[1]]) != 0;
        }
        _ => {}
    }
}

/// Read the value data after a property header according to its type:
/// size-prefixed strings and binary, fixed 16-byte PT_CLSID, and the
/// multi-valued types (a count, then size-prefixed elements). Static
/// types have no value data. Returns the decoded text, or the raw binary
/// for single-valued PT_BINARY.
fn nk2_value_data(
    bytes: &[u8],
    offset: &mut usize,
    property_type: u16,
) -> Result<(String, Option<Vec<u8>>), LegacyError> {
    match property_type {
        0x001E | 0x001F | 0x000D | 0x0102 => {
            let size = u32_le(bytes, *offset, "NK2 value size")? as usize;
            *offset += 4;
            let data = field(bytes, *offset, size, "NK2 value data")?;
            *offset = offset.checked_add(size).ok_or(LegacyError::Truncated {
                field: "NK2 value data",
                needed: usize::MAX,
                available: bytes.len(),
            })?;
            let text = match property_type {
                0x001F => utf16_string(data),
                0x001E => c_string(data, TextEncoding::Windows1252),
                _ => String::new(),
            };
            let binary = (property_type == 0x0102).then(|| data.to_vec());
            Ok((text, binary))
        }
        0x0048 => {
            field(bytes, *offset, 16, "NK2 CLSID value")?;
            *offset += 16;
            Ok((String::new(), None))
        }
        0x101E | 0x101F | 0x1102 => {
            let count = u32_le(bytes, *offset, "NK2 multi-value count")? as usize;
            *offset += 4;
            let mut parts = Vec::new();
            let mut total = 0usize;
            for _ in 0..count {
                let size = u32_le(bytes, *offset, "NK2 multi-value size")? as usize;
                *offset += 4;
                let data = field(bytes, *offset, size, "NK2 multi-value data")?;
                *offset = offset.checked_add(size).ok_or(LegacyError::Truncated {
                    field: "NK2 multi-value data",
                    needed: usize::MAX,
                    available: bytes.len(),
                })?;
                if parts.len() < MAX_NK2_PROPERTIES && total <= MAX_STRING_CHARS {
                    let text = match property_type {
                        0x101F => utf16_string(data),
                        0x101E => c_string(data, TextEncoding::Windows1252),
                        _ => hex_value(data),
                    };
                    total += text.len() + 2;
                    parts.push(text);
                }
            }
            Ok((capped_text(parts.join("; ")), None))
        }
        _ => Ok((String::new(), None)),
    }
}

// .job: Task Scheduler 1.0 task files.
//
// Fixed section (68 bytes, MS-TSCH FIXDLEN_DATA): product version, file
// version, job GUID, application name offset, trigger offset, retry and idle
// settings, priority, run time, exit code, status, flags and the last run
// SYSTEMTIME. The variable section holds five length-prefixed UTF-16LE
// strings (application, parameters, working directory, author, comment), user
// and reserved data, then the triggers: a count and 48-byte structures.

/// Size of the fixed .job header.
pub const JOB_HEADER_SIZE: usize = 68;
/// Size of one .job trigger structure.
pub const JOB_TRIGGER_SIZE: usize = 48;
/// Most triggers one .job yields.
pub const MAX_JOB_TRIGGERS: usize = 1024;
/// The word at offset 20 of legacy .job notes, the application name offset.
pub const JOB_LEGACY_MARKER: u16 = 0x0074;

/// A SYSTEMTIME as stored in a .job: eight 16-bit fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub weekday: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

impl SystemTime {
    /// Whether every field is zero, the "never ran" value.
    pub fn is_zero(&self) -> bool {
        *self == SystemTime::default()
    }
}

/// One .job trigger.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobTrigger {
    /// Byte offset of the trigger.
    pub offset: usize,
    /// Size field, 48 in real files.
    pub size: u16,
    pub begin_year: u16,
    pub begin_month: u16,
    pub begin_day: u16,
    pub end_year: u16,
    pub end_month: u16,
    pub end_day: u16,
    pub start_hour: u16,
    pub start_minute: u16,
    /// Duration in minutes.
    pub duration_minutes: u32,
    /// Repetition interval in minutes.
    pub interval_minutes: u32,
    /// Trigger flags: has end date, kill at duration end, disabled.
    pub flags: u32,
    /// Trigger type number.
    pub trigger_type: u32,
    /// Type-specific values: days, weekdays, months, ...
    pub specific: [u16; 3],
}

impl JobTrigger {
    /// Name of the trigger type.
    pub fn type_name(&self) -> &'static str {
        match self.trigger_type {
            0 => "ONCE",
            1 => "DAILY",
            2 => "WEEKLY",
            3 => "MONTHLYDATE",
            4 => "MONTHLYDOW",
            5 => "EVENT_ON_IDLE",
            6 => "EVENT_AT_SYSTEMSTART",
            7 => "EVENT_AT_LOGON",
            _ => "UNKNOWN",
        }
    }

    /// One line describing the type-specific fields.
    pub fn detail(&self) -> String {
        match self.trigger_type {
            1 => format!("every {} day(s)", self.specific[0]),
            2 => format!(
                "every {} week(s), days 0x{:04X}",
                self.specific[0], self.specific[1]
            ),
            3 => format!(
                "days 0x{:08X}, months 0x{:04X}",
                u32::from(self.specific[0]) | u32::from(self.specific[1]) << 16,
                self.specific[2]
            ),
            4 => format!(
                "weeks 0x{:04X}, days 0x{:04X}, months 0x{:04X}",
                self.specific[0], self.specific[1], self.specific[2]
            ),
            5 => "on idle".to_string(),
            6 => "at system start".to_string(),
            7 => "at logon".to_string(),
            _ => String::new(),
        }
    }

    /// Names of the trigger flag bits that are set (0x1, 0x2, 0x4).
    pub fn flag_names(&self) -> Vec<&'static str> {
        const FLAGS: &[(u32, &str)] = &[
            (0x0000_0001, "HAS_END_DATE"),
            (0x0000_0002, "KILL_AT_DURATION_END"),
            (0x0000_0004, "DISABLED"),
        ];
        FLAGS
            .iter()
            .filter(|(bit, _)| self.flags & bit != 0)
            .map(|(_, name)| *name)
            .collect()
    }

    /// Weekday names of the DaysOfWeek bitmask (Sunday is bit 0) for
    /// WEEKLY and MONTHLYDOW triggers.
    pub fn weekdays(&self) -> Vec<&'static str> {
        const WEEKDAYS: [&str; 7] = [
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
        ];
        if !matches!(self.trigger_type, 2 | 4) {
            return Vec::new();
        }
        (0..7)
            .filter(|day| self.specific[1] & (1 << day) != 0)
            .map(|day| WEEKDAYS[day])
            .collect()
    }

    /// Month names of the Months bitmask (January is bit 0) for
    /// MONTHLYDATE and MONTHLYDOW triggers.
    pub fn months(&self) -> Vec<&'static str> {
        const MONTHS: [&str; 12] = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ];
        if !matches!(self.trigger_type, 3 | 4) {
            return Vec::new();
        }
        (0..12)
            .filter(|month| self.specific[2] & (1 << month) != 0)
            .map(|month| MONTHS[month])
            .collect()
    }

    /// Days of the month of the MONTHLYDATE Days bitmask, where day 1 is
    /// bit 0 and bit 31 is unused.
    pub fn month_days(&self) -> Vec<u32> {
        if self.trigger_type != 3 {
            return Vec::new();
        }
        let days = u32::from(self.specific[0]) | u32::from(self.specific[1]) << 16;
        (1..=31)
            .filter(|day| days & (1u32 << (day - 1)) != 0)
            .collect()
    }

    /// WhichWeek name of a MONTHLYDOW trigger (1 to 5 on disk).
    pub fn which_week(&self) -> Option<&'static str> {
        if self.trigger_type != 4 {
            return None;
        }
        match self.specific[0] {
            1 => Some("FIRST_WEEK"),
            2 => Some("SECOND_WEEK"),
            3 => Some("THIRD_WEEK"),
            4 => Some("FOURTH_WEEK"),
            5 => Some("LAST_WEEK"),
            _ => None,
        }
    }
}

/// A parsed .job file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobFile {
    /// Product version, e.g. 0x0601 for Windows 7.
    pub product_version: u16,
    /// File format version, 1.
    pub file_version: u16,
    /// Job UUID in on-disk byte order.
    pub job_uuid: [u8; 16],
    /// Offset of the application name length word.
    pub app_name_offset: u16,
    /// Offset of the trigger count.
    pub trigger_offset: u16,
    pub error_retry_count: u16,
    pub error_retry_interval: u16,
    pub idle_deadline: u16,
    pub idle_wait: u16,
    pub priority: u32,
    pub maximum_run_time: u32,
    pub exit_code: u32,
    pub status: u32,
    pub flags: u32,
    /// Last run time, `None` when never run.
    pub last_run: Option<SystemTime>,
    pub running_instances: u16,
    pub application_name: String,
    pub parameters: String,
    pub working_directory: String,
    pub author: String,
    pub comment: String,
    /// User data bytes, opaque in the format.
    pub user_data: Vec<u8>,
    /// Start error (HRESULT) of the reserved data, when it is 8 bytes.
    pub start_error: Option<u32>,
    /// Reserved task flags of the reserved data, when it is 8 bytes.
    pub reserved_flags: Option<u32>,
    pub triggers: Vec<JobTrigger>,
}

impl JobFile {
    /// The job UUID in canonical text form.
    pub fn job_uuid_text(&self) -> String {
        Guid::from_bytes(self.job_uuid).to_string()
    }

    /// Whether offset 20 holds the 0x0074 marker seen in legacy notes.
    pub fn has_legacy_marker(&self) -> bool {
        self.app_name_offset == JOB_LEGACY_MARKER
    }

    /// Whether this looks like a real .job file rather than random bytes.
    pub fn is_plausible(&self) -> bool {
        (0x0400..=0x0A00).contains(&self.product_version)
            && self.file_version == 1
            && !self.application_name.is_empty()
    }
}

/// Parse a Task Scheduler .job file.
pub fn parse_job(bytes: &[u8]) -> Result<JobFile, LegacyError> {
    let product_version = u16_le(bytes, 0, "job product version")?;
    let file_version = u16_le(bytes, 2, "job file version")?;
    let uuid = field(bytes, 4, 16, "job UUID")?;
    let mut job_uuid = [0u8; 16];
    job_uuid.copy_from_slice(uuid);
    let app_name_offset = u16_le(bytes, 20, "job app name offset")?;
    let trigger_offset = u16_le(bytes, 22, "job trigger offset")?;
    let error_retry_count = u16_le(bytes, 24, "job retry count")?;
    let error_retry_interval = u16_le(bytes, 26, "job retry interval")?;
    let idle_deadline = u16_le(bytes, 28, "job idle deadline")?;
    let idle_wait = u16_le(bytes, 30, "job idle wait")?;
    let priority = u32_le(bytes, 32, "job priority")?;
    let maximum_run_time = u32_le(bytes, 36, "job maximum run time")?;
    let exit_code = u32_le(bytes, 40, "job exit code")?;
    let status = u32_le(bytes, 44, "job status")?;
    let flags = u32_le(bytes, 48, "job flags")?;
    let last_run = parse_system_time(bytes, 52)?;
    let running_instances = u16_le(bytes, 68, "job running instances")?;
    let mut offset = 70;
    if usize::from(app_name_offset) >= offset && usize::from(app_name_offset) < bytes.len() {
        offset = usize::from(app_name_offset);
    }
    let application_name = job_string(bytes, &mut offset)?;
    let parameters = job_string(bytes, &mut offset)?;
    let working_directory = job_string(bytes, &mut offset)?;
    let author = job_string(bytes, &mut offset)?;
    let comment = job_string(bytes, &mut offset)?;
    let user_data_size = usize::from(u16_le(bytes, offset, "job user data size")?);
    offset += 2;
    let user_data = field(bytes, offset, user_data_size, "job user data")?.to_vec();
    offset += user_data_size;
    let reserved_size = usize::from(u16_le(bytes, offset, "job reserved size")?);
    offset += 2;
    let reserved = field(bytes, offset, reserved_size, "job reserved data")?;
    let start_error = (reserved_size >= 8)
        .then(|| u32_le(reserved, 0, "job start error"))
        .transpose()?;
    let reserved_flags = (reserved_size >= 8)
        .then(|| u32_le(reserved, 4, "job reserved flags"))
        .transpose()?;
    let trigger_start = usize::from(trigger_offset);
    let trigger_count = u16_le(bytes, trigger_start, "job trigger count")?;
    let mut triggers = Vec::new();
    let mut trigger_cursor = trigger_start + 2;
    for _ in 0..usize::from(trigger_count).min(MAX_JOB_TRIGGERS) {
        let trigger = parse_job_trigger(bytes, trigger_cursor)?;
        trigger_cursor += JOB_TRIGGER_SIZE;
        triggers.push(trigger);
        if trigger_cursor > bytes.len() {
            break;
        }
    }
    Ok(JobFile {
        product_version,
        file_version,
        job_uuid,
        app_name_offset,
        trigger_offset,
        error_retry_count,
        error_retry_interval,
        idle_deadline,
        idle_wait,
        priority,
        maximum_run_time,
        exit_code,
        status,
        flags,
        last_run,
        running_instances,
        application_name,
        parameters,
        working_directory,
        author,
        comment,
        user_data,
        start_error,
        reserved_flags,
        triggers,
    })
}

fn parse_system_time(bytes: &[u8], offset: usize) -> Result<Option<SystemTime>, LegacyError> {
    let time = SystemTime {
        year: u16_le(bytes, offset, "SYSTEMTIME year")?,
        month: u16_le(bytes, offset + 2, "SYSTEMTIME month")?,
        weekday: u16_le(bytes, offset + 4, "SYSTEMTIME weekday")?,
        day: u16_le(bytes, offset + 6, "SYSTEMTIME day")?,
        hour: u16_le(bytes, offset + 8, "SYSTEMTIME hour")?,
        minute: u16_le(bytes, offset + 10, "SYSTEMTIME minute")?,
        second: u16_le(bytes, offset + 12, "SYSTEMTIME second")?,
        milliseconds: u16_le(bytes, offset + 14, "SYSTEMTIME milliseconds")?,
    };
    Ok((!time.is_zero()).then_some(time))
}

fn job_string(bytes: &[u8], offset: &mut usize) -> Result<String, LegacyError> {
    let characters = usize::from(u16_le(bytes, *offset, "job string length")?);
    *offset += 2;
    let byte_length = characters.checked_mul(2).ok_or(LegacyError::Truncated {
        field: "job string",
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    let data = field(bytes, *offset, byte_length, "job string")?;
    *offset += byte_length;
    Ok(utf16_string(data))
}

fn parse_job_trigger(bytes: &[u8], offset: usize) -> Result<JobTrigger, LegacyError> {
    field(bytes, offset, JOB_TRIGGER_SIZE, "job trigger")?;
    Ok(JobTrigger {
        offset,
        size: u16_le(bytes, offset, "trigger size")?,
        begin_year: u16_le(bytes, offset + 4, "trigger begin year")?,
        begin_month: u16_le(bytes, offset + 6, "trigger begin month")?,
        begin_day: u16_le(bytes, offset + 8, "trigger begin day")?,
        end_year: u16_le(bytes, offset + 10, "trigger end year")?,
        end_month: u16_le(bytes, offset + 12, "trigger end month")?,
        end_day: u16_le(bytes, offset + 14, "trigger end day")?,
        start_hour: u16_le(bytes, offset + 16, "trigger start hour")?,
        start_minute: u16_le(bytes, offset + 18, "trigger start minute")?,
        duration_minutes: u32_le(bytes, offset + 20, "trigger duration")?,
        interval_minutes: u32_le(bytes, offset + 24, "trigger interval")?,
        flags: u32_le(bytes, offset + 28, "trigger flags")?,
        trigger_type: u32_le(bytes, offset + 32, "trigger type")?,
        specific: [
            u16_le(bytes, offset + 36, "trigger specific 0")?,
            u16_le(bytes, offset + 38, "trigger specific 1")?,
            u16_le(bytes, offset + 40, "trigger specific 2")?,
        ],
    })
}

// APM: the Apple Partition Map.
//
// Block 0 is the driver descriptor: signature 0x4552, block size, block
// count. Block 1 and on hold 512-byte partition entries signed 0x504D, all
// big-endian: map count, start block, block count, name[32], type[32],
// logical data area, status and boot fields.

/// Signature of block 0 of an APM disk.
pub const APM_SIGNATURE: u16 = 0x4552;
/// Signature of a partition map entry.
pub const APM_ENTRY_SIGNATURE: u16 = 0x504D;
/// Size of one partition map entry.
pub const APM_ENTRY_SIZE: usize = 512;
/// Most partition entries one map yields.
pub const APM_MAX_ENTRIES: usize = 1024;

/// One entry of an Apple Partition Map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApmPartition {
    /// 1-based entry number.
    pub index: usize,
    /// Byte offset of the entry.
    pub offset: usize,
    /// Number of entries in the map.
    pub map_count: u32,
    /// First physical block of the partition.
    pub start_block: u32,
    /// Number of blocks in the partition.
    pub block_count: u32,
    /// Partition name, used as the volume name.
    pub name: String,
    /// Partition type, e.g. `Apple_HFS`.
    pub partition_type: String,
    /// First logical block of the data area.
    pub data_start: u32,
    /// Number of blocks in the data area.
    pub data_count: u32,
    /// Partition status flags.
    pub status: u32,
    /// First block of the boot code.
    pub boot_start: u32,
    /// Size of the boot code in bytes.
    pub boot_size: u32,
    /// Boot code load address.
    pub boot_load_address: u32,
    /// Boot code entry point.
    pub boot_entry_point: u32,
    /// Boot code checksum.
    pub boot_checksum: u32,
    /// Processor type string.
    pub processor: String,
}

impl ApmPartition {
    /// The volume name, which APM keeps in the partition name field.
    pub fn volume_name(&self) -> &str {
        &self.name
    }

    /// Bytes the partition covers with `block_size` blocks.
    pub fn size_bytes(&self, block_size: u64) -> u64 {
        u64::from(self.block_count).saturating_mul(block_size)
    }
}

/// A parsed Apple Partition Map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApmMap {
    /// Block size from the driver descriptor.
    pub block_size: u16,
    /// Device block count from the driver descriptor.
    pub device_blocks: u32,
    /// Partition entries in map order.
    pub partitions: Vec<ApmPartition>,
}

/// Parse an Apple Partition Map.
pub fn parse_apm(bytes: &[u8]) -> Result<ApmMap, LegacyError> {
    let signature = u16_be(bytes, 0, "APM signature")?;
    if signature != APM_SIGNATURE {
        return Err(LegacyError::BadMagic { format: "APM" });
    }
    let descriptor = field(bytes, 0, 8, "APM driver descriptor")?;
    let declared_block_size = u16_be(descriptor, 2, "APM block size")?;
    let device_blocks = u32_be(descriptor, 4, "APM block count")?;
    // The driver descriptor block size is not always filled in, and some
    // media advertise a sector size while the map is still laid out in
    // 512-byte blocks. Use the advertised size only when block 1 has a map
    // entry there.
    let block_size = if declared_block_size >= APM_ENTRY_SIZE as u16
        && bytes.get(usize::from(declared_block_size)..usize::from(declared_block_size) + 2)
            == Some(&APM_ENTRY_SIGNATURE.to_be_bytes()[..])
    {
        usize::from(declared_block_size)
    } else {
        APM_ENTRY_SIZE
    };
    let first = field(bytes, block_size, APM_ENTRY_SIZE, "APM entry")?;
    if u16_be(first, 0, "APM entry signature")? != APM_ENTRY_SIGNATURE {
        return Err(LegacyError::BadMagic {
            format: "APM entry",
        });
    }
    let map_count = u32_be(first, 4, "APM map count")? as usize;
    let count = map_count.min(APM_MAX_ENTRIES).min(
        bytes
            .len()
            .saturating_sub(block_size)
            .saturating_div(block_size.max(1)),
    );
    let mut partitions = Vec::with_capacity(count);
    for slot in 0..count {
        let offset = block_size * (slot + 1);
        let Some(entry) = bytes.get(offset..offset.saturating_add(APM_ENTRY_SIZE).min(bytes.len()))
        else {
            break;
        };
        if entry.len() < 80 || u16_be(entry, 0, "APM entry signature")? != APM_ENTRY_SIGNATURE {
            break;
        }
        partitions.push(ApmPartition {
            index: slot + 1,
            offset,
            map_count: u32_be(entry, 4, "APM map count")?,
            start_block: u32_be(entry, 8, "APM start block")?,
            block_count: u32_be(entry, 12, "APM block count")?,
            name: c_string(entry.get(16..48).unwrap_or_default(), TextEncoding::Latin1),
            partition_type: c_string(entry.get(48..80).unwrap_or_default(), TextEncoding::Latin1),
            data_start: u32_be(entry, 80, "APM data start")?,
            data_count: u32_be(entry, 84, "APM data count")?,
            status: u32_be(entry, 88, "APM status")?,
            boot_start: u32_be(entry, 92, "APM boot start")?,
            boot_size: u32_be(entry, 96, "APM boot size")?,
            boot_load_address: u32_be(entry, 100, "APM boot load address")?,
            boot_entry_point: u32_be(entry, 108, "APM boot entry point")?,
            boot_checksum: u32_be(entry, 116, "APM boot checksum")?,
            processor: c_string(
                entry.get(120..136).unwrap_or_default(),
                TextEncoding::Latin1,
            ),
        });
    }
    if partitions.is_empty() {
        return Err(LegacyError::BadHeader("APM has no partition entries"));
    }
    Ok(ApmMap {
        block_size: u16::try_from(block_size).unwrap_or(APM_ENTRY_SIZE as u16),
        device_blocks,
        partitions,
    })
}

// WAB: the Windows Address Book.
//
// Header (120 bytes): a 16-byte magic, two count words and six 16-byte table
// descriptors (type, record size, offset, count). Index tables hold 8-byte
// (record id, record offset) entries that point at contact records. A record
// is a 32-byte header (state, id, property count, data length), then the
// opcode list and the data area: each property repeats its opcode and
// carries a size (an array an element count before it) and its value bytes.
// An opcode is a MAPI property tag: the low 16 bits are the value type and
// the high 16 bits the property id.

/// Magic at the start of a WAB file.
pub const WAB_MAGIC: [u8; 16] = [
    0x9C, 0xCB, 0xCB, 0x8D, 0x13, 0x75, 0xD2, 0x11, 0x91, 0x58, 0x00, 0xC0, 0x4F, 0x79, 0x56, 0xA4,
];
/// Size of the WAB header: magic, two counts and six table descriptors.
pub const WAB_HEADER_SIZE: usize = 120;
/// Number of table descriptors in the WAB header.
pub const WAB_TABLE_COUNT: usize = 6;
/// Size of one WAB table descriptor.
pub const WAB_TABLE_DESCRIPTOR_SIZE: usize = 16;
/// Table descriptor type of an index table.
pub const WAB_TABLE_TYPE_INDEX: u32 = 0x0FA0;
/// Table descriptor type of a text table.
pub const WAB_TABLE_TYPE_TEXT: u32 = 0x84D0;
/// Size of a WAB contact record header.
pub const WAB_RECORD_HEADER_SIZE: usize = 32;
/// Size of one index table entry.
pub const WAB_INDEX_ENTRY_SIZE: usize = 8;
/// Most contact records one file yields.
pub const MAX_WAB_RECORDS: usize = 4096;
/// Most properties one contact record yields.
pub const MAX_WAB_PROPERTIES: usize = 1024;

/// MAPI value type of a 16-bit integer property.
pub const WAB_TYPE_SINT16: u16 = 0x0002;
/// MAPI value type of a 32-bit integer property.
pub const WAB_TYPE_SINT32: u16 = 0x0003;
/// MAPI value type of a boolean property.
pub const WAB_TYPE_BOOL: u16 = 0x000B;
/// MAPI value type of an ANSI string property.
pub const WAB_TYPE_STRING: u16 = 0x001E;
/// MAPI value type of a UTF-16 string property.
pub const WAB_TYPE_UNICODE: u16 = 0x001F;
/// MAPI value type of a FILETIME property.
pub const WAB_TYPE_SYSTIME: u16 = 0x0040;
/// MAPI value type of a GUID property.
pub const WAB_TYPE_GUID: u16 = 0x0048;
/// MAPI value type of a binary property.
pub const WAB_TYPE_BINARY: u16 = 0x0102;
/// First value type number used for composite (multiple value) properties.
pub const WAB_TYPE_COMPOSITE: u16 = 0x1000;
/// MAPI value type of an array of 32-bit integers.
pub const WAB_TYPE_SINT32_ARRAY: u16 = 0x1003;
/// MAPI value type of an array of ANSI strings.
pub const WAB_TYPE_STRING_ARRAY: u16 = 0x101E;
/// MAPI value type of an array of UTF-16 strings.
pub const WAB_TYPE_UNICODE_ARRAY: u16 = 0x101F;
/// MAPI value type of an array of binary values.
pub const WAB_TYPE_BINARY_ARRAY: u16 = 0x1102;

/// Property id of the contact display name.
pub const WAB_PROP_DISPLAY_NAME: u16 = 0x3001;
/// Property id of the contact e-mail address.
pub const WAB_PROP_EMAIL_ADDRESS: u16 = 0x3003;
/// Property id of the contact comment.
pub const WAB_PROP_COMMENT: u16 = 0x3004;
/// Property id of the contact given name.
pub const WAB_PROP_GIVEN_NAME: u16 = 0x3A06;
/// Property id of the contact surname.
pub const WAB_PROP_SURNAME: u16 = 0x3A11;
/// Property id of the contact company.
pub const WAB_PROP_COMPANY: u16 = 0x3A16;
/// Property id of the contact job title.
pub const WAB_PROP_JOB_TITLE: u16 = 0x3A17;

/// Longest binary value rendered as hex text.
const MAX_BINARY_BYTES: usize = 256;

/// One table descriptor of the WAB header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WabTable {
    /// Table type, [`WAB_TABLE_TYPE_INDEX`] or [`WAB_TABLE_TYPE_TEXT`].
    pub table_type: u32,
    /// Size of one record in the table.
    pub record_size: u32,
    /// Offset of the table from the start of the file.
    pub offset: u32,
    /// Number of records in the table.
    pub count: u32,
}

/// One property of a WAB contact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WabProperty {
    /// MAPI property id (the high 16 bits of the opcode).
    pub property_id: u16,
    /// MAPI value type (the low 16 bits of the opcode).
    pub value_type: u16,
    /// Decoded value: text for strings, decimal for numbers, hex for binary.
    pub value: String,
    /// Unix seconds for a FILETIME property.
    pub timestamp: Option<i64>,
}

/// One contact record of a WAB file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WabContact {
    /// Byte offset of the record.
    pub offset: usize,
    /// Record id from the record header.
    pub record_id: u32,
    /// The record is marked deleted (the first header word is zero).
    pub deleted: bool,
    /// Properties in file order.
    pub properties: Vec<WabProperty>,
}

impl WabContact {
    /// The decoded value of the first property with `property_id`.
    pub fn value(&self, property_id: u16) -> Option<&str> {
        self.properties
            .iter()
            .find(|property| property.property_id == property_id)
            .map(|property| property.value.as_str())
    }

    /// The display name, [`WAB_PROP_DISPLAY_NAME`].
    pub fn display_name(&self) -> Option<&str> {
        self.value(WAB_PROP_DISPLAY_NAME)
    }

    /// The e-mail address, [`WAB_PROP_EMAIL_ADDRESS`].
    pub fn email_address(&self) -> Option<&str> {
        self.value(WAB_PROP_EMAIL_ADDRESS)
    }

    /// The first timestamp carried by a property.
    pub fn timestamp(&self) -> Option<i64> {
        self.properties
            .iter()
            .find_map(|property| property.timestamp)
    }
}

/// A parsed WAB file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WabFile {
    /// First count word of the header.
    pub count1: u32,
    /// Second count word of the header.
    pub count2: u32,
    /// The six table descriptors.
    pub tables: Vec<WabTable>,
    /// Contact records reached through the index tables.
    pub contacts: Vec<WabContact>,
    /// Records skipped because they were malformed.
    pub warnings: Vec<String>,
}

impl WabFile {
    /// Whether at least one contact record was read.
    pub fn is_plausible(&self) -> bool {
        !self.contacts.is_empty()
    }
}

/// Parse a Windows Address Book file.
pub fn parse_wab(bytes: &[u8]) -> Result<WabFile, LegacyError> {
    let magic = field(bytes, 0, WAB_MAGIC.len(), "WAB magic")?;
    if magic != &WAB_MAGIC[..] {
        return Err(LegacyError::BadMagic { format: "WAB" });
    }
    let count1 = u32_le(bytes, 16, "WAB count 1")?;
    let count2 = u32_le(bytes, 20, "WAB count 2")?;
    let mut tables = Vec::with_capacity(WAB_TABLE_COUNT);
    for slot in 0..WAB_TABLE_COUNT {
        let offset = 24 + slot * WAB_TABLE_DESCRIPTOR_SIZE;
        tables.push(WabTable {
            table_type: u32_le(bytes, offset, "WAB table type")?,
            record_size: u32_le(bytes, offset + 4, "WAB table record size")?,
            offset: u32_le(bytes, offset + 8, "WAB table offset")?,
            count: u32_le(bytes, offset + 12, "WAB table count")?,
        });
    }
    let mut contacts = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    'tables: for table in &tables {
        if table.table_type != WAB_TABLE_TYPE_INDEX {
            continue;
        }
        let start = table.offset as usize;
        let fits = bytes
            .len()
            .saturating_sub(start)
            .saturating_div(WAB_INDEX_ENTRY_SIZE);
        let count = (table.count as usize).min(fits).min(MAX_WAB_RECORDS);
        if count < table.count as usize {
            warnings.push(format!(
                "index table at 0x{start:X}: {count} of {} entries fit",
                table.count
            ));
        }
        for slot in 0..count {
            if contacts.len() >= MAX_WAB_RECORDS {
                warnings.push("contact limit reached".to_string());
                break 'tables;
            }
            let entry = start + slot * WAB_INDEX_ENTRY_SIZE;
            u32_le(bytes, entry, "WAB index record id")?;
            let record_offset = u32_le(bytes, entry + 4, "WAB index record offset")? as usize;
            if record_offset == 0 || record_offset >= bytes.len() || !seen.insert(record_offset) {
                continue;
            }
            match parse_wab_record(bytes, record_offset) {
                Ok(contact) => contacts.push(contact),
                Err(error) => {
                    warnings.push(format!("record at 0x{record_offset:X}: {error}"));
                }
            }
        }
    }
    Ok(WabFile {
        count1,
        count2,
        tables,
        contacts,
        warnings,
    })
}

fn parse_wab_record(bytes: &[u8], offset: usize) -> Result<WabContact, LegacyError> {
    let header = field(bytes, offset, WAB_RECORD_HEADER_SIZE, "WAB record header")?;
    let deleted = u32_le(header, 0, "WAB record state")? == 0;
    let record_id = u32_le(header, 8, "WAB record id")?;
    let property_count = u32_le(header, 12, "WAB property count")? as usize;
    let data_length = u32_le(header, 28, "WAB data length")? as usize;
    if property_count > MAX_WAB_PROPERTIES {
        return Err(LegacyError::CountTooLarge {
            what: "WAB properties in record",
            count: property_count as u64,
        });
    }
    let opcodes_offset =
        offset
            .checked_add(WAB_RECORD_HEADER_SIZE)
            .ok_or(LegacyError::Truncated {
                field: "WAB opcode list",
                needed: usize::MAX,
                available: bytes.len(),
            })?;
    let opcode_bytes = property_count
        .checked_mul(4)
        .ok_or(LegacyError::Truncated {
            field: "WAB opcode list",
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    field(bytes, opcodes_offset, opcode_bytes, "WAB opcode list")?;
    let data_offset = opcodes_offset
        .checked_add(opcode_bytes)
        .ok_or(LegacyError::Truncated {
            field: "WAB record data",
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    let data = field(bytes, data_offset, data_length, "WAB record data")?;
    let mut properties = Vec::with_capacity(property_count);
    let mut cursor = 0usize;
    for _ in 0..property_count {
        let opcode = u32_le(data, cursor, "WAB property opcode")?;
        cursor += 4;
        let property_id = (opcode >> 16) as u16;
        let value_type = (opcode & 0xFFFF) as u16;
        let elements = if value_type >= WAB_TYPE_COMPOSITE {
            let count = u32_le(data, cursor, "WAB element count")? as usize;
            cursor += 4;
            count
        } else {
            1
        };
        let size = u32_le(data, cursor, "WAB property size")? as usize;
        cursor += 4;
        let value = field(data, cursor, size, "WAB property value")?;
        cursor += size;
        let (value, timestamp) = decode_wab_property(value_type, elements, value);
        properties.push(WabProperty {
            property_id,
            value_type,
            value,
            timestamp,
        });
    }
    Ok(WabContact {
        offset,
        record_id,
        deleted,
        properties,
    })
}

fn decode_wab_property(value_type: u16, elements: usize, data: &[u8]) -> (String, Option<i64>) {
    match value_type {
        WAB_TYPE_UNICODE => (utf16_string(data), None),
        WAB_TYPE_STRING => (wab_ansi_string(data), None),
        WAB_TYPE_SINT16 => (
            i16_le(data, 0, "WAB i16")
                .map(|value| value.to_string())
                .unwrap_or_default(),
            None,
        ),
        WAB_TYPE_SINT32 => (
            i32_le(data, 0, "WAB i32")
                .map(|value| value.to_string())
                .unwrap_or_default(),
            None,
        ),
        WAB_TYPE_BOOL => (
            match u32_le(data, 0, "WAB bool") {
                Ok(0) | Err(_) => "FALSE",
                Ok(_) => "TRUE",
            }
            .to_string(),
            None,
        ),
        WAB_TYPE_SYSTIME => {
            let timestamp = u64_le(data, 0, "WAB time").ok().and_then(option_filetime);
            (
                timestamp
                    .map(|seconds| seconds.to_string())
                    .unwrap_or_default(),
                timestamp,
            )
        }
        WAB_TYPE_GUID => (wab_guid(data), None),
        WAB_TYPE_BINARY => (hex_value(data), None),
        WAB_TYPE_SINT32_ARRAY => (wab_i32_array(data, elements), None),
        WAB_TYPE_STRING_ARRAY => (wab_text_array(data, elements, false), None),
        WAB_TYPE_UNICODE_ARRAY => (wab_text_array(data, elements, true), None),
        WAB_TYPE_BINARY_ARRAY => (wab_binary_array(data, elements), None),
        _ => (hex_value(data), None),
    }
}

fn wab_ansi_string(bytes: &[u8]) -> String {
    let capped = bytes
        .get(..bytes.len().min(MAX_STRING_CHARS))
        .unwrap_or(bytes);
    c_string(capped, TextEncoding::Windows1252)
}

fn wab_guid(data: &[u8]) -> String {
    data.get(..16)
        .and_then(|raw| <[u8; 16]>::try_from(raw).ok())
        .map(|raw| Guid::from_bytes(raw).to_string())
        .unwrap_or_default()
}

fn wab_i32_array(data: &[u8], elements: usize) -> String {
    let count = elements.min(data.len() / 4).min(MAX_WAB_PROPERTIES);
    let mut parts = Vec::with_capacity(count);
    for slot in 0..count {
        if let Ok(value) = i32_le(data, slot * 4, "WAB i32 array") {
            parts.push(value.to_string());
        }
    }
    capped_text(parts.join(", "))
}

fn wab_text_array(data: &[u8], elements: usize, unicode: bool) -> String {
    let mut parts = Vec::new();
    let mut offset = 0usize;
    let mut total = 0usize;
    for _ in 0..elements.min(MAX_WAB_PROPERTIES) {
        let Ok(size) = u32_le(data, offset, "WAB array element size") else {
            break;
        };
        offset += 4;
        let Ok(element) = field(data, offset, size as usize, "WAB array element") else {
            break;
        };
        offset += size as usize;
        let text = if unicode {
            utf16_string(element)
        } else {
            wab_ansi_string(element)
        };
        if text.is_empty() {
            continue;
        }
        total += text.len() + 2;
        parts.push(text);
        if total > MAX_STRING_CHARS {
            break;
        }
    }
    capped_text(parts.join("; "))
}

fn wab_binary_array(data: &[u8], elements: usize) -> String {
    let mut parts = Vec::new();
    let mut offset = 0usize;
    let mut total = 0usize;
    for _ in 0..elements.min(MAX_WAB_PROPERTIES) {
        let Ok(size) = u32_le(data, offset, "WAB array element size") else {
            break;
        };
        offset += 4;
        let Ok(element) = field(data, offset, size as usize, "WAB array element") else {
            break;
        };
        offset += size as usize;
        let text = hex_value(element);
        total += text.len() + 2;
        parts.push(text);
        if total > MAX_STRING_CHARS {
            break;
        }
    }
    capped_text(parts.join("; "))
}

/// Hex text of a binary value, capped at [`MAX_BINARY_BYTES`].
fn hex_value(bytes: &[u8]) -> String {
    let shown = bytes
        .get(..bytes.len().min(MAX_BINARY_BYTES))
        .unwrap_or(bytes);
    let mut text = crate::checksums::to_hex(shown);
    if shown.len() < bytes.len() {
        text.push_str("...");
    }
    text
}

/// `text` reduced to at most [`MAX_STRING_CHARS`] characters.
fn capped_text(text: String) -> String {
    if text.chars().count() <= MAX_STRING_CHARS {
        text
    } else {
        text.chars().take(MAX_STRING_CHARS).collect()
    }
}

// $EFS: Encrypting File System metadata.
//
// The logged utility stream named $EFS of an encrypted file starts with the
// 76-byte EFS_ATTR_HEADER taken from ntfs-3g's layout.h: length, state,
// version, crypto API version, three 16-byte hashes and the offsets of the
// DDF and DRF arrays. Each array is a count followed by variable-length key
// entries: an entry header (length, credential offset, FEK size and offset),
// then a credential header (length, SID offset, type) with either a CryptoAPI
// container or a certificate thumbprint description. Offsets inside a
// credential are relative to that credential, and the thumbprint offsets to
// the thumbprint header.

/// Size of the $EFS attribute header.
pub const EFS_HEADER_SIZE: usize = 76;
/// Size of a DDF/DRF array header.
pub const EFS_DF_ARRAY_HEADER_SIZE: usize = 4;
/// Size of a DDF/DRF entry header.
pub const EFS_DF_HEADER_SIZE: usize = 20;
/// Size of a credential header.
pub const EFS_CREDENTIAL_HEADER_SIZE: usize = 28;
/// Size of the certificate thumbprint header.
pub const EFS_CERT_THUMBPRINT_HEADER_SIZE: usize = 20;
/// Most DDF and DRF entries parsed from one attribute.
pub const MAX_EFS_FIELDS: usize = 64;

/// Which key ring a DDF/DRF entry belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EfsFieldKind {
    /// Data decryption field: a user.
    #[default]
    Decryption,
    /// Data recovery field: a recovery agent.
    Recovery,
}

impl EfsFieldKind {
    /// The name shown to the user.
    pub fn label(self) -> &'static str {
        match self {
            EfsFieldKind::Decryption => "DDF",
            EfsFieldKind::Recovery => "DRF",
        }
    }
}

/// One DDF or DRF key entry of a $EFS attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EfsField {
    /// Key ring the entry belongs to.
    pub kind: EfsFieldKind,
    /// Byte offset of the entry in the attribute.
    pub offset: usize,
    /// Entry length from its header.
    pub df_length: u32,
    /// Size of the encrypted file encryption key.
    pub fek_size: u32,
    /// Offset of the encrypted FEK from the entry start.
    pub fek_offset: u32,
    /// Credential header length.
    pub cred_length: u32,
    /// Credential type: 1 CryptoAPI container, 3 certificate thumbprint.
    pub cred_type: u32,
    /// User SID as `S-1-5-...`, when present.
    pub sid: Option<String>,
    /// Certificate thumbprint as hex, when the credential has one.
    pub certificate_hash: Option<String>,
    /// Key container name.
    pub container_name: String,
    /// Cryptographic provider name.
    pub provider_name: String,
    /// User display name.
    pub user_name: String,
}

impl EfsField {
    /// Name of the credential type.
    pub fn credential_type_name(&self) -> &'static str {
        match self.cred_type {
            1 => "CryptoAPI container",
            2 => "unexpected credential",
            3 => "certificate thumbprint",
            _ => "unknown credential",
        }
    }

    /// Byte range of the encrypted FEK within the attribute.
    pub fn fek_range(&self) -> Option<Range<usize>> {
        let start = self.offset.checked_add(self.fek_offset as usize)?;
        let end = start.checked_add(self.fek_size as usize)?;
        Some(start..end)
    }
}

/// A parsed $EFS attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EfsMetadata {
    pub length: u32,
    pub state: u32,
    /// EFS metadata version, 2 or 4 in observed files.
    pub version: u32,
    pub crypto_api_version: u32,
    /// GUID of the encrypted file.
    pub file_guid: [u8; 16],
    /// MD5 hash of the DDFs.
    pub ddf_hash: [u8; 16],
    /// MD5 hash of the DRFs.
    pub drf_hash: [u8; 16],
    /// Offset of the DDF array, zero when absent.
    pub ddf_offset: u32,
    /// Offset of the DRF array, zero when absent.
    pub drf_offset: u32,
    /// Key entries of both rings, DDFs first.
    pub fields: Vec<EfsField>,
    /// Entries skipped or capped while parsing.
    pub warnings: Vec<String>,
}

impl EfsMetadata {
    /// Whether the header and at least one key entry look like real EFS data.
    pub fn is_plausible(&self) -> bool {
        (1..=4).contains(&self.version)
            && self.fields.iter().any(|field| {
                field.sid.is_some()
                    || field
                        .certificate_hash
                        .as_deref()
                        .is_some_and(|hash| !hash.is_empty())
                    || !field.user_name.is_empty()
                    || !field.container_name.is_empty()
            })
    }
}

/// Parse the $EFS metadata of an encrypted file.
pub fn parse_efs(bytes: &[u8]) -> Result<EfsMetadata, LegacyError> {
    let header = field(bytes, 0, EFS_HEADER_SIZE, "$EFS header")?;
    let length = u32_le(header, 0, "$EFS length")?;
    let end = length as usize;
    if end < EFS_HEADER_SIZE {
        return Err(LegacyError::BadHeader("$EFS length below the header size"));
    }
    if end > bytes.len() {
        return Err(LegacyError::Truncated {
            field: "$EFS attribute",
            needed: end,
            available: bytes.len(),
        });
    }
    let ddf_offset = u32_le(header, 64, "$EFS DDF offset")?;
    let drf_offset = u32_le(header, 68, "$EFS DRF offset")?;
    let mut fields = Vec::new();
    let mut warnings = Vec::new();
    parse_efs_array(
        bytes,
        ddf_offset,
        EfsFieldKind::Decryption,
        end,
        &mut fields,
        &mut warnings,
    )?;
    parse_efs_array(
        bytes,
        drf_offset,
        EfsFieldKind::Recovery,
        end,
        &mut fields,
        &mut warnings,
    )?;
    Ok(EfsMetadata {
        length,
        state: u32_le(header, 4, "$EFS state")?,
        version: u32_le(header, 8, "$EFS version")?,
        crypto_api_version: u32_le(header, 12, "$EFS crypto API version")?,
        file_guid: array16(header, 16),
        ddf_hash: array16(header, 32),
        drf_hash: array16(header, 48),
        ddf_offset,
        drf_offset,
        fields,
        warnings,
    })
}

/// The 16 bytes at `offset`, zero-filled when the slice is shorter.
fn array16(bytes: &[u8], offset: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Some(raw) = bytes.get(offset..).and_then(|rest| rest.get(..16)) {
        out.copy_from_slice(raw);
    }
    out
}

fn parse_efs_array(
    bytes: &[u8],
    offset: u32,
    kind: EfsFieldKind,
    limit: usize,
    fields: &mut Vec<EfsField>,
    warnings: &mut Vec<String>,
) -> Result<(), LegacyError> {
    if offset == 0 {
        return Ok(());
    }
    let start = offset as usize;
    if start >= limit {
        return Err(LegacyError::BadHeader(
            "$EFS key ring outside the attribute",
        ));
    }
    let declared = u32_le(bytes, start, "$EFS key ring count")? as usize;
    let count = declared.min(MAX_EFS_FIELDS);
    if count < declared {
        warnings.push(format!(
            "{} count {declared} capped at {count}",
            kind.label()
        ));
    }
    let mut cursor = start
        .checked_add(EFS_DF_ARRAY_HEADER_SIZE)
        .ok_or(LegacyError::Truncated {
            field: "$EFS key ring",
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    for _ in 0..count {
        if fields.len() >= MAX_EFS_FIELDS {
            break;
        }
        match parse_efs_field(bytes, cursor, kind, limit) {
            Ok(entry) => {
                cursor =
                    cursor
                        .checked_add(entry.df_length as usize)
                        .ok_or(LegacyError::Truncated {
                            field: "$EFS field",
                            needed: usize::MAX,
                            available: bytes.len(),
                        })?;
                fields.push(entry);
            }
            Err(error) => {
                warnings.push(format!("{}: {error}", kind.label()));
                break;
            }
        }
    }
    Ok(())
}

fn parse_efs_field(
    bytes: &[u8],
    offset: usize,
    kind: EfsFieldKind,
    limit: usize,
) -> Result<EfsField, LegacyError> {
    let df_length = u32_le(bytes, offset, "$EFS field length")?;
    let cred_header_offset = u32_le(bytes, offset + 4, "$EFS credential offset")? as usize;
    let fek_size = u32_le(bytes, offset + 8, "$EFS FEK size")?;
    let fek_offset = u32_le(bytes, offset + 12, "$EFS FEK offset")?;
    let length = df_length as usize;
    if length < EFS_DF_HEADER_SIZE {
        return Err(LegacyError::BadHeader("$EFS field shorter than its header"));
    }
    let record_end = offset.checked_add(length).ok_or(LegacyError::Truncated {
        field: "$EFS field",
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    if record_end > limit {
        return Err(LegacyError::Truncated {
            field: "$EFS field",
            needed: record_end,
            available: limit,
        });
    }
    if fek_size != 0
        && (fek_offset as usize)
            .checked_add(fek_size as usize)
            .is_none_or(|fek_end| fek_end > length)
    {
        return Err(LegacyError::BadHeader("$EFS FEK outside its field"));
    }
    let cred = checked_offset(offset, cred_header_offset, "$EFS credential", limit)?;
    let cred_header_end =
        cred.checked_add(EFS_CREDENTIAL_HEADER_SIZE)
            .ok_or(LegacyError::Truncated {
                field: "$EFS credential header",
                needed: usize::MAX,
                available: bytes.len(),
            })?;
    if cred < offset || cred_header_end > record_end {
        return Err(LegacyError::BadHeader(
            "$EFS credential header outside its field",
        ));
    }
    let cred_length = u32_le(bytes, cred, "$EFS credential length")? as usize;
    if cred_length < EFS_CREDENTIAL_HEADER_SIZE {
        return Err(LegacyError::BadHeader(
            "$EFS credential shorter than its header",
        ));
    }
    let cred_end = cred
        .checked_add(cred_length)
        .ok_or(LegacyError::Truncated {
            field: "$EFS credential",
            needed: usize::MAX,
            available: bytes.len(),
        })?;
    if cred_end > record_end {
        return Err(LegacyError::BadHeader("$EFS credential exceeds its field"));
    }
    let sid_offset = u32_le(bytes, cred + 4, "$EFS SID offset")? as usize;
    let cred_type = u32_le(bytes, cred + 8, "$EFS credential type")?;
    let sid = if sid_offset == 0 {
        None
    } else {
        checked_offset(cred, sid_offset, "$EFS SID", cred_end)
            .ok()
            .and_then(|at| parse_sid(bytes, at, cred_end))
    };
    let mut entry = EfsField {
        kind,
        offset,
        df_length,
        fek_size,
        fek_offset,
        cred_length: cred_length as u32,
        cred_type,
        sid,
        ..EfsField::default()
    };
    match cred_type {
        1 => {
            let container_offset = u32_le(bytes, cred + 12, "$EFS container offset")? as usize;
            let provider_offset = u32_le(bytes, cred + 16, "$EFS provider offset")? as usize;
            let public_key_offset = u32_le(bytes, cred + 20, "$EFS public key offset")? as usize;
            let public_key_size = u32_le(bytes, cred + 24, "$EFS public key size")? as usize;
            entry.container_name = utf16_at(bytes, cred, container_offset, cred_end)?;
            entry.provider_name = utf16_at(bytes, cred, provider_offset, cred_end)?;
            if public_key_offset != 0 {
                let at = checked_offset(cred, public_key_offset, "$EFS public key", cred_end)?;
                let key_end = at
                    .checked_add(public_key_size)
                    .ok_or(LegacyError::Truncated {
                        field: "$EFS public key",
                        needed: usize::MAX,
                        available: cred_end,
                    })?;
                if key_end > cred_end {
                    return Err(LegacyError::BadHeader(
                        "$EFS public key outside its credential",
                    ));
                }
            }
        }
        3 => {
            let header_size = u32_le(bytes, cred + 12, "$EFS thumbprint header size")? as usize;
            let header_offset = u32_le(bytes, cred + 16, "$EFS thumbprint header offset")?;
            if header_size < EFS_CERT_THUMBPRINT_HEADER_SIZE {
                return Err(LegacyError::BadHeader("$EFS thumbprint header too short"));
            }
            let header = checked_offset(
                cred,
                header_offset as usize,
                "$EFS thumbprint header",
                cred_end,
            )?;
            let header_end = header.checked_add(EFS_CERT_THUMBPRINT_HEADER_SIZE).ok_or(
                LegacyError::Truncated {
                    field: "$EFS thumbprint header",
                    needed: usize::MAX,
                    available: cred_end,
                },
            )?;
            if header_end > cred_end {
                return Err(LegacyError::BadHeader(
                    "$EFS thumbprint header outside its credential",
                ));
            }
            let thumbprint_offset = u32_le(bytes, header, "$EFS thumbprint offset")? as usize;
            let thumbprint_size = u32_le(bytes, header + 4, "$EFS thumbprint size")? as usize;
            let container_offset = u32_le(bytes, header + 8, "$EFS container offset")? as usize;
            let provider_offset = u32_le(bytes, header + 12, "$EFS provider offset")? as usize;
            let user_offset = u32_le(bytes, header + 16, "$EFS user name offset")? as usize;
            let thumbprint_at =
                checked_offset(header, thumbprint_offset, "$EFS thumbprint", cred_end)?;
            let thumbprint = field(
                bytes,
                thumbprint_at,
                thumbprint_size.min(cred_end.saturating_sub(thumbprint_at)),
                "$EFS thumbprint",
            )?;
            entry.certificate_hash = Some(hex_value(thumbprint));
            entry.container_name = utf16_at(bytes, header, container_offset, cred_end)?;
            entry.provider_name = utf16_at(bytes, header, provider_offset, cred_end)?;
            entry.user_name = utf16_at(bytes, header, user_offset, cred_end)?;
        }
        _ => {}
    }
    Ok(entry)
}

/// `base + offset`, checked against `limit`.
fn checked_offset(
    base: usize,
    offset: usize,
    name: &'static str,
    limit: usize,
) -> Result<usize, LegacyError> {
    let at = base.checked_add(offset).ok_or(LegacyError::Truncated {
        field: name,
        needed: usize::MAX,
        available: limit,
    })?;
    if at > limit {
        return Err(LegacyError::Truncated {
            field: name,
            needed: at,
            available: limit,
        });
    }
    Ok(at)
}

/// A NUL-terminated UTF-16LE string at `base + offset`, capped at
/// [`MAX_STRING_CHARS`]; empty when the offset is zero or outside `limit`.
fn utf16_at(bytes: &[u8], base: usize, offset: usize, limit: usize) -> Result<String, LegacyError> {
    if offset == 0 {
        return Ok(String::new());
    }
    let start = checked_offset(base, offset, "$EFS string", limit)?;
    let end = limit.min(bytes.len());
    if start >= end {
        return Ok(String::new());
    }
    Ok(utf16_string(bytes.get(start..end).unwrap_or_default()))
}

/// The `S-1-5-...` text of a binary SID at `offset`, bounded by `limit`.
fn parse_sid(bytes: &[u8], offset: usize, limit: usize) -> Option<String> {
    let end = limit.min(bytes.len());
    let remaining = bytes.get(offset..end)?;
    let revision = *remaining.first()?;
    let count = usize::from(*remaining.get(1)?);
    if count > 15 {
        return None;
    }
    let needed = 8usize.checked_add(count.checked_mul(4)?)?;
    let raw = remaining.get(..needed)?;
    let authority = raw[2..8]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut text = format!("S-{revision}-{authority}");
    for chunk in raw[8..].chunks_exact(4) {
        let sub_authority = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        text.push_str(&format!("-{sub_authority}"));
    }
    Some(text)
}

// kcpassword: the obfuscated macOS automatic login password.
//
// /etc/kcpassword holds the login password XORed with a fixed 11-byte key,
// NUL-terminated and padded to a multiple of 12 bytes. Apple's
// SecKeychain.cpp names the key bytes and pads the tail with random bytes
// after the terminator, so only the bytes up to the first zero are the
// password.

/// XOR key of /etc/kcpassword.
pub const KCPASSWORD_KEY: [u8; 11] = [
    0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F,
];
/// Length multiple of a kcpassword file.
pub const KCPASSWORD_BLOCK_SIZE: usize = 12;
/// Largest kcpassword file decoded.
pub const MAX_KCPASSWORD_SIZE: usize = 4096;

/// The decoded automatic login password.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KcPassword {
    /// The password, up to its NUL terminator.
    pub password: String,
    /// Size of the stored file.
    pub stored_length: usize,
}

impl KcPassword {
    /// Whether the file has the expected block size and a printable,
    /// non-empty password.
    pub fn is_plausible(&self) -> bool {
        self.stored_length.is_multiple_of(KCPASSWORD_BLOCK_SIZE)
            && !self.password.is_empty()
            && self.password.chars().all(|c| !c.is_control())
    }
}

/// Decode a kcpassword file.
pub fn parse_kcpassword(bytes: &[u8]) -> Result<KcPassword, LegacyError> {
    if bytes.is_empty() {
        return Err(LegacyError::Truncated {
            field: "kcpassword",
            needed: 1,
            available: 0,
        });
    }
    if bytes.len() > MAX_KCPASSWORD_SIZE {
        return Err(LegacyError::CountTooLarge {
            what: "kcpassword length",
            count: bytes.len() as u64,
        });
    }
    if !bytes.len().is_multiple_of(KCPASSWORD_BLOCK_SIZE) {
        return Err(LegacyError::BadHeader(
            "kcpassword length is not a multiple of 12",
        ));
    }
    let decoded: Vec<u8> = bytes
        .iter()
        .enumerate()
        .map(|(index, &byte)| byte ^ KCPASSWORD_KEY[index % KCPASSWORD_KEY.len()])
        .collect();
    let end = decoded
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(LegacyError::BadHeader("kcpassword has no terminator"))?;
    let password = std::str::from_utf8(&decoded[..end])
        .map_err(|_| LegacyError::BadHeader("kcpassword is not UTF-8"))?;
    Ok(KcPassword {
        password: password.to_string(),
        stored_length: bytes.len(),
    })
}

/// Try every format and flatten the plausible parses into artifact rows.
pub fn parse_all(bytes: &[u8]) -> Vec<LegacyArtifact> {
    let mut artifacts = Vec::new();

    if let Ok(info2) = parse_info2(bytes)
        && info2.is_plausible()
    {
        for entry in &info2.entries {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Info2,
                offset: entry.offset,
                name: "INFO2 entry".to_string(),
                value: format!(
                    "{} (drive {}, index {}, {} bytes)",
                    entry.original_path, entry.drive, entry.index, entry.file_size
                ),
                timestamp: Some(entry.deleted),
            });
        }
    }

    if let Ok(utmp) = parse_utmp(bytes)
        && utmp.is_plausible()
    {
        for record in &utmp.records {
            if record.type_name == "EMPTY" && record.user.is_empty() && record.line.is_empty() {
                continue;
            }
            let mut value = record.user.clone();
            if !record.host.is_empty() {
                if !value.is_empty() {
                    value.push('@');
                }
                value.push_str(&record.host);
            }
            if !record.line.is_empty() {
                if !value.is_empty() {
                    value.push(' ');
                }
                value.push_str(&record.line);
            }
            if let Some(address) = record.address {
                value.push_str(&format!(" [{address}]"));
            }
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Utmp,
                offset: record.offset,
                name: record.type_name.to_string(),
                value,
                timestamp: (record.time_seconds != 0).then_some(record.time_seconds),
            });
        }
    }

    if let Ok(index) = parse_index_dat(bytes) {
        for entry in &index.entries {
            let types = entry.type_names();
            let mut name = if types.is_empty() {
                "URL".to_string()
            } else {
                types.join("|")
            };
            if entry.deleted {
                name = format!("DELETED|{name}");
            }
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::IndexDat,
                offset: entry.offset,
                name,
                value: entry.url.clone(),
                timestamp: entry.last_accessed.or(entry.last_modified),
            });
        }
        for redirect in &index.redirects {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::IndexDat,
                offset: redirect.offset,
                name: "REDR".to_string(),
                value: redirect.url.clone(),
                timestamp: None,
            });
        }
        for leak in &index.leaks {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::IndexDat,
                offset: leak.offset,
                name: "LEAK".to_string(),
                value: leak.filename.clone().unwrap_or_default(),
                timestamp: None,
            });
        }
    }

    if let Ok(nk2) = parse_nk2(bytes)
        && nk2.is_plausible()
    {
        for entry in &nk2.entries {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Nk2,
                offset: entry.offset,
                name: if entry.name.is_empty() {
                    entry.nickname.clone()
                } else {
                    entry.name.clone()
                },
                value: if entry.smtp_address.is_empty() {
                    entry.email_address.clone()
                } else {
                    entry.smtp_address.clone()
                },
                timestamp: nk2.last_written,
            });
        }
    }

    if let Ok(job) = parse_job(bytes)
        && job.is_plausible()
    {
        for (name, value) in [
            ("application", &job.application_name),
            ("parameters", &job.parameters),
            ("working directory", &job.working_directory),
            ("author", &job.author),
            ("comment", &job.comment),
        ] {
            if value.is_empty() {
                continue;
            }
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Job,
                offset: 0,
                name: name.to_string(),
                value: value.clone(),
                timestamp: None,
            });
        }
        for trigger in &job.triggers {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Job,
                offset: trigger.offset,
                name: trigger.type_name().to_string(),
                value: trigger.detail(),
                timestamp: None,
            });
        }
    }

    if let Ok(apm) = parse_apm(bytes) {
        for partition in &apm.partitions {
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Apm,
                offset: partition.offset,
                name: partition.name.clone(),
                value: partition.partition_type.clone(),
                timestamp: None,
            });
        }
    }

    if let Ok(wab) = parse_wab(bytes)
        && wab.is_plausible()
    {
        for contact in &wab.contacts {
            let name = contact
                .display_name()
                .filter(|name| !name.is_empty())
                .unwrap_or("WAB contact")
                .to_string();
            let value = contact
                .email_address()
                .filter(|email| !email.is_empty())
                .or_else(|| {
                    contact
                        .properties
                        .iter()
                        .map(|property| property.value.as_str())
                        .find(|value| !value.is_empty())
                })
                .unwrap_or_default()
                .to_string();
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Wab,
                offset: contact.offset,
                name,
                value,
                timestamp: contact.timestamp(),
            });
        }
    }

    if let Ok(efs) = parse_efs(bytes)
        && efs.is_plausible()
    {
        for entry in &efs.fields {
            let value = if !entry.user_name.is_empty() {
                entry.user_name.clone()
            } else if let Some(sid) = &entry.sid {
                sid.clone()
            } else if let Some(hash) = &entry.certificate_hash {
                hash.clone()
            } else {
                entry.container_name.clone()
            };
            artifacts.push(LegacyArtifact {
                kind: LegacyKind::Efs,
                offset: entry.offset,
                name: format!("{} {}", entry.kind.label(), entry.credential_type_name()),
                value,
                timestamp: None,
            });
        }
    }

    if let Ok(kcpassword) = parse_kcpassword(bytes)
        && kcpassword.is_plausible()
    {
        artifacts.push(LegacyArtifact {
            kind: LegacyKind::KcPassword,
            offset: 0,
            name: "password".to_string(),
            value: kcpassword.password,
            timestamp: None,
        });
    }

    artifacts
}
