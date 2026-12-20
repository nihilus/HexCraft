//! Cloud-storage client artifact extraction.
//!
//! Cloud sync clients leave their configuration, file indexes and logs on
//! disk, and each one has its own mix of INI files, JSON, SQLite databases and
//! property lists. This module reads them for OneDrive, Dropbox, Google Drive
//! and iCloud:
//!
//! * [`OnedriveConfig`] parses `settings`, `global.ini` and `ClientPolicy.ini`
//!   (INI, or JSON for `settings`), and [`OnedriveDatabase`] reads
//!   `SyncEngineDatabase.db` through [`crate::sqlite`].
//! * [`DropboxInfo`] reads `.dropbox/info.json`, [`DropboxConfigDb`] the
//!   config, recent-file and journal tables of `config.db`, and
//!   [`DropboxFileCache`] `filecache.db`.
//! * [`GoogleDriveConfigDb`] reads `sync_config.db` and
//!   [`GoogleDriveSnapshotDb`] the DriveFS `snapshot.db`.
//! * [`IcloudMetadata`] walks CloudDocs container metadata plists through
//!   [`crate::plist`].
//! * [`CloudLog`] extracts bounded log records for any of the providers.
//!
//! Every reader produces the unified [`CloudArtifact`] - provider, kind, path,
//! account, Unix timestamp and a detail string - inside a [`CloudExtract`],
//! which is capped at [`MAX_ARTIFACTS`] and records truncation and non-fatal
//! warnings. [`detect_cloud`] names the providers a path list belongs to,
//! [`find_sync_roots`] locates local sync-root directories, [`classify_file`]
//! maps an artifact file name to its reader and [`extract_cloud_file`]
//! dispatches to it. [`read_file_bounded`] and [`extract_cloud_path`] read
//! from disk only after checking the file size against [`MAX_FILE_BYTES`].
//!
//! Every input is untrusted. File sizes, table and row counts, strings, plist
//! nodes, JSON nesting and log lines are capped; SQLite and plist failures
//! become [`CloudError`] values, a malformed table is a warning that skips
//! that table, and no hostile database, plist or log can make a reader panic.

use crate::encoding::decode_with_detection;
use crate::plist::{Plist, PlistError, Value as PlistValue};
use crate::sqlite::{Sqlite, SqliteError, TableKind, Value};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Bytes read from one artifact file at most.
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Artifacts one extraction returns at most.
pub const MAX_ARTIFACTS: usize = 100_000;

/// Database rows one extraction reads at most, across all tables.
pub const MAX_DATABASE_ROWS: usize = 100_000;

/// Rows read from one database table at most.
pub const MAX_ROWS_PER_TABLE: usize = 10_000;

/// Database tables read from one database at most.
pub const MAX_TABLES: usize = 256;

/// Configuration entries one INI or JSON config yields at most.
pub const MAX_CONFIG_ENTRIES: usize = 10_000;

/// Log records one log file yields at most.
pub const MAX_LOG_ENTRIES: usize = 10_000;

/// Bytes of one log line kept.
pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;

/// Bytes of a log file inspected at most.
pub const MAX_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Bytes of one extracted string kept.
pub const MAX_STRING_BYTES: usize = 64 * 1024;

/// Property list values one metadata plist may materialize.
pub const MAX_PLIST_VALUES: usize = 100_000;

/// JSON values one document may materialize.
pub const MAX_JSON_NODES: usize = 100_000;

/// Warnings one extraction keeps.
pub const MAX_WARNINGS: usize = 4096;

/// Maximum nesting of JSON objects and arrays.
const MAX_JSON_DEPTH: usize = 64;

/// Maximum nesting of a property list walk.
const MAX_PLIST_DEPTH: usize = 128;

/// Fields of one database row shown in an artifact's detail text.
const MAX_DETAIL_FIELDS: usize = 12;

/// Bytes of one artifact's detail text.
const MAX_DETAIL_BYTES: usize = 4096;

/// Bytes of one field value inside a detail text.
const MAX_DETAIL_VALUE: usize = 256;

// ---------------------------------------------------------------------------
// Providers and artifacts
// ---------------------------------------------------------------------------

/// The cloud-storage client an artifact came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CloudProvider {
    OneDrive,
    Dropbox,
    GoogleDrive,
    ICloud,
}

impl CloudProvider {
    /// Every provider, in report order.
    pub const ALL: [CloudProvider; 4] = [
        CloudProvider::OneDrive,
        CloudProvider::Dropbox,
        CloudProvider::GoogleDrive,
        CloudProvider::ICloud,
    ];

    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            CloudProvider::OneDrive => "OneDrive",
            CloudProvider::Dropbox => "Dropbox",
            CloudProvider::GoogleDrive => "Google Drive",
            CloudProvider::ICloud => "iCloud",
        }
    }
}

/// What an artifact records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CloudArtifactKind {
    /// An account identity: an email address, host id or user name.
    Account,
    /// A local sync root or mount point.
    SyncRoot,
    /// One configuration key and its value.
    Setting,
    /// One device-policy key and its value.
    Policy,
    /// A file record from a sync database.
    File,
    /// A path record from a sync database.
    Path,
    /// An entry of a recent-file, history or journal list.
    RecentFile,
    /// One log line, with its timestamp when it has one.
    LogEntry,
    /// Metadata from a property list or another store.
    Metadata,
}

impl CloudArtifactKind {
    /// Every kind, in report order.
    pub const ALL: [CloudArtifactKind; 9] = [
        CloudArtifactKind::Account,
        CloudArtifactKind::SyncRoot,
        CloudArtifactKind::Setting,
        CloudArtifactKind::Policy,
        CloudArtifactKind::File,
        CloudArtifactKind::Path,
        CloudArtifactKind::RecentFile,
        CloudArtifactKind::LogEntry,
        CloudArtifactKind::Metadata,
    ];

    /// Short lower-case label.
    pub fn label(self) -> &'static str {
        match self {
            CloudArtifactKind::Account => "account",
            CloudArtifactKind::SyncRoot => "sync root",
            CloudArtifactKind::Setting => "setting",
            CloudArtifactKind::Policy => "policy",
            CloudArtifactKind::File => "file",
            CloudArtifactKind::Path => "path",
            CloudArtifactKind::RecentFile => "recent file",
            CloudArtifactKind::LogEntry => "log entry",
            CloudArtifactKind::Metadata => "metadata",
        }
    }
}

/// One extracted cloud-storage artifact.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CloudArtifact {
    pub provider: CloudProvider,
    pub kind: CloudArtifactKind,
    /// The file, sync root or metadata path the artifact refers to. When the
    /// store records no path, the source file name is used instead.
    pub path: Option<String>,
    /// The account the artifact belongs to, when it is known.
    pub account: Option<String>,
    /// Unix seconds, when the store records a time.
    pub timestamp: Option<i64>,
    /// Human-readable summary of the record.
    pub detail: String,
}

impl CloudArtifact {
    /// An artifact with only its provider, kind and detail text set.
    pub fn new(
        provider: CloudProvider,
        kind: CloudArtifactKind,
        detail: impl Into<String>,
    ) -> Self {
        CloudArtifact {
            provider,
            kind,
            path: None,
            account: None,
            timestamp: None,
            detail: detail.into(),
        }
    }
}

/// The artifacts of one extraction, with its warnings and truncation state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloudExtract {
    pub artifacts: Vec<CloudArtifact>,
    /// Non-fatal problems: a table that could not be read, a cap that was hit.
    pub warnings: Vec<String>,
    /// A cap stopped the extraction before the input was exhausted.
    pub truncated: bool,
}

impl CloudExtract {
    /// An empty extraction.
    pub fn new() -> Self {
        CloudExtract::default()
    }

    /// Append one artifact unless [`MAX_ARTIFACTS`] is reached.
    pub fn push(&mut self, artifact: CloudArtifact) {
        if self.artifacts.len() >= MAX_ARTIFACTS {
            self.truncated = true;
            return;
        }
        self.artifacts.push(artifact);
    }

    /// Keep one warning unless [`MAX_WARNINGS`] is reached.
    pub fn warn(&mut self, warning: impl Into<String>) {
        if self.warnings.len() >= MAX_WARNINGS {
            self.truncated = true;
            return;
        }
        self.warnings.push(warning.into());
    }

    /// Append another extraction, keeping the caps.
    pub fn merge(&mut self, other: CloudExtract) {
        for artifact in other.artifacts {
            self.push(artifact);
        }
        for warning in other.warnings {
            self.warn(warning);
        }
        self.truncated |= other.truncated;
    }

    pub fn len(&self) -> usize {
        self.artifacts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty()
    }
}

/// A failure while reading a cloud-storage artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloudError {
    /// The file or directory could not be read.
    Io {
        path: Option<PathBuf>,
        message: String,
    },
    /// The file is larger than the reader's limit.
    FileTooLarge {
        path: Option<PathBuf>,
        size: u64,
        limit: u64,
    },
    /// The bytes are not a readable SQLite database.
    Sqlite(SqliteError),
    /// The bytes are not a readable property list.
    Plist(PlistError),
    /// The bytes are not valid JSON.
    Json { offset: usize, message: String },
    /// The data parsed but does not have the expected shape.
    Unsupported(&'static str),
    /// A defensive cap was reached.
    LimitExceeded(&'static str),
}

impl fmt::Display for CloudError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloudError::Io { path, message } => match path {
                Some(path) => write!(f, "{}: {message}", path.display()),
                None => f.write_str(message),
            },
            CloudError::FileTooLarge { path, size, limit } => {
                if let Some(path) = path {
                    write!(
                        f,
                        "{}: {size} bytes exceeds the {limit}-byte limit",
                        path.display()
                    )
                } else {
                    write!(f, "{size} bytes exceeds the {limit}-byte limit")
                }
            }
            CloudError::Sqlite(error) => write!(f, "not a readable SQLite database: {error}"),
            CloudError::Plist(error) => write!(f, "not a readable property list: {error}"),
            CloudError::Json { offset, message } => {
                write!(f, "invalid JSON at byte {offset}: {message}")
            }
            CloudError::Unsupported(what) => f.write_str(what),
            CloudError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for CloudError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CloudError::Sqlite(error) => Some(error),
            CloudError::Plist(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SqliteError> for CloudError {
    fn from(error: SqliteError) -> Self {
        CloudError::Sqlite(error)
    }
}

impl From<PlistError> for CloudError {
    fn from(error: PlistError) -> Self {
        CloudError::Plist(error)
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Decode bytes as text with the encoding detector.
fn decode_text(bytes: &[u8]) -> String {
    decode_with_detection(bytes).0
}

/// Keep at most `max` bytes of `text`, ending on a character boundary.
fn cap_string(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Whether `text` looks like an absolute local path or a file URL.
fn looks_like_path(text: &str) -> bool {
    let text = text.trim();
    text.starts_with('/')
        || text.starts_with('\\')
        || text.starts_with("~/")
        || text.starts_with("file://")
        || (text.len() >= 3
            && text.as_bytes()[1] == b':'
            && text.as_bytes()[0].is_ascii_alphabetic()
            && matches!(text.as_bytes()[2], b'\\' | b'/'))
}

/// RFC 3339 / log timestamps to Unix seconds.
///
/// A timestamp is `YYYY-MM-DD` followed by `T`, a space or `_`, then
/// `HH:MM:SS`, an optional fraction after `.` or `,`, and an optional `Z` or
/// `+HH:MM`/`-HHMM` offset, which may be preceded by spaces. Without an
/// offset the time is taken as UTC.
pub fn parse_log_timestamp(line: &str) -> Option<i64> {
    let bytes = line.as_bytes();
    for start in 0..bytes.len() {
        if let Some((timestamp, _end)) = timestamp_at(bytes, start) {
            return Some(timestamp);
        }
    }
    None
}

/// Read `count` ASCII digits at `index`.
fn digits(bytes: &[u8], index: usize, count: usize) -> Option<i64> {
    let end = index.checked_add(count)?;
    let slice = bytes.get(index..end)?;
    let mut value = 0i64;
    for &byte in slice {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + i64::from(byte - b'0');
    }
    Some(value)
}

/// A trailing `Z`, `+HH:MM`, `+HHMM` or the same with a minus sign, returning
/// the offset in seconds and the index past it. Anything that is not a full
/// offset is ignored rather than failing the timestamp.
fn timezone_offset(bytes: &[u8], index: usize) -> Option<(i64, usize)> {
    match bytes.get(index)? {
        b'Z' => Some((0, index + 1)),
        b'+' | b'-' => {
            let sign = if bytes[index] == b'-' { -1 } else { 1 };
            let hours = digits(bytes, index + 1, 2)?;
            let mut end = index + 3;
            let minutes = if bytes.get(end) == Some(&b':') {
                let minutes = digits(bytes, end + 1, 2)?;
                end += 3;
                minutes
            } else if bytes.get(end).is_some_and(u8::is_ascii_digit) {
                let minutes = digits(bytes, end, 2)?;
                end += 2;
                minutes
            } else {
                0
            };
            if hours > 23 || minutes > 59 {
                return None;
            }
            Some((sign * (hours * 3600 + minutes * 60), end))
        }
        _ => None,
    }
}

/// Parse a timestamp starting exactly at `start`, returning it and the index
/// just past it.
fn timestamp_at(bytes: &[u8], start: usize) -> Option<(i64, usize)> {
    let year = digits(bytes, start, 4)?;
    if bytes.get(start + 4) != Some(&b'-') {
        return None;
    }
    let month = digits(bytes, start + 5, 2)?;
    if bytes.get(start + 7) != Some(&b'-') {
        return None;
    }
    let day = digits(bytes, start + 8, 2)?;
    let mut index = start + 10;
    match bytes.get(index)? {
        b'T' | b' ' | b'_' => index += 1,
        _ => return None,
    }
    let hour = digits(bytes, index, 2)?;
    if bytes.get(index + 2) != Some(&b':') {
        return None;
    }
    let minute = digits(bytes, index + 3, 2)?;
    if bytes.get(index + 5) != Some(&b':') {
        return None;
    }
    let second = digits(bytes, index + 6, 2)?;
    index += 8;
    if matches!(bytes.get(index), Some(b'.' | b',')) {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == fraction_start {
            return None;
        }
    }
    let mut offset = 0i64;
    let mut offset_start = index;
    while matches!(bytes.get(offset_start), Some(b' ' | b'\t')) {
        offset_start += 1;
    }
    if let Some((parsed, end)) = timezone_offset(bytes, offset_start) {
        offset = parsed;
        index = end;
    }
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    Some((seconds, index))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Convert a stored timestamp to Unix seconds.
///
/// Values are classified by magnitude: Windows FILETIME (100 ns ticks since
/// 1601), then microseconds and milliseconds since 1970, then plain seconds,
/// which are returned unchanged. A Cocoa timestamp (seconds since 2001) is
/// therefore indistinguishable from a Unix one and is kept as stored. Zero
/// and negative values mean "no time".
pub fn normalize_timestamp(value: i64) -> Option<i64> {
    const FILETIME_UNIX_EPOCH: i64 = 11_644_473_600;
    const TICKS_PER_SECOND: i64 = 10_000_000;
    if value <= 0 {
        return None;
    }
    if value >= 100_000_000_000_000_000 {
        return Some(value / TICKS_PER_SECOND - FILETIME_UNIX_EPOCH);
    }
    if value >= 100_000_000_000_000 {
        return Some(value / 1_000_000);
    }
    if value >= 100_000_000_000 {
        return Some(value / 1_000);
    }
    Some(value)
}

// ---------------------------------------------------------------------------
// INI configuration
// ---------------------------------------------------------------------------

/// One `key = value` entry of an INI file or a flattened JSON config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigEntry {
    /// The `[Section]` the entry is in; empty outside a section.
    pub section: String,
    pub key: String,
    pub value: String,
    /// 1-based source line, 0 for entries flattened from JSON.
    pub line: usize,
}

impl ConfigEntry {
    fn detail(&self) -> String {
        if self.section.is_empty() {
            format!(
                "{} = {}",
                self.key,
                cap_string(&self.value, MAX_DETAIL_VALUE)
            )
        } else {
            format!(
                "[{}] {} = {}",
                self.section,
                self.key,
                cap_string(&self.value, MAX_DETAIL_VALUE)
            )
        }
    }
}

/// Drop one pair of matching surrounding quotes.
fn unquote(text: &str) -> &str {
    let bytes = text.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        &text[1..text.len() - 1]
    } else {
        text
    }
}

/// Parse an INI file into its entries, bounded by [`MAX_CONFIG_ENTRIES`].
fn parse_ini(bytes: &[u8]) -> (Vec<ConfigEntry>, bool) {
    let text = decode_text(bytes);
    let mut entries = Vec::new();
    let mut section = String::new();
    let mut truncated = false;
    for (index, raw) in text.lines().enumerate() {
        if entries.len() >= MAX_CONFIG_ENTRIES {
            truncated = true;
            break;
        }
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = cap_string(name.trim(), MAX_STRING_BYTES);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        entries.push(ConfigEntry {
            section: section.clone(),
            key: cap_string(key, MAX_STRING_BYTES),
            value: cap_string(unquote(value.trim()), MAX_STRING_BYTES),
            line: index + 1,
        });
    }
    (entries, truncated)
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// A parsed JSON value. Numbers keep their source text so large integers
/// such as Dropbox host ids survive.
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(entries) => entries
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(flag) => Some(*flag),
            _ => None,
        }
    }

    /// Text of a string, number or boolean; objects, arrays and null have
    /// none.
    fn scalar_text(&self) -> Option<String> {
        match self {
            Json::String(text) => Some(text.clone()),
            Json::Number(text) => Some(text.clone()),
            Json::Bool(flag) => Some(flag.to_string()),
            Json::Null | Json::Array(_) | Json::Object(_) => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    index: usize,
    nodes: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Json, CloudError> {
        let mut parser = JsonParser {
            bytes,
            index: 0,
            nodes: 0,
        };
        parser.skip_whitespace();
        let value = parser.value(0)?;
        parser.skip_whitespace();
        if parser.index != bytes.len() {
            return Err(parser.error("trailing data after the JSON value"));
        }
        Ok(value)
    }

    fn error(&self, message: &str) -> CloudError {
        CloudError::Json {
            offset: self.index,
            message: message.to_string(),
        }
    }

    fn skip_whitespace(&mut self) {
        while self
            .bytes
            .get(self.index)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.index += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, CloudError> {
        if depth > MAX_JSON_DEPTH {
            return Err(CloudError::LimitExceeded("JSON nesting"));
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(CloudError::LimitExceeded("JSON values"));
        }
        match self.bytes.get(self.index) {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.error("unexpected character")),
            None => Err(self.error("unexpected end of input")),
        }
    }

    fn literal(&mut self, text: &[u8]) -> Result<(), CloudError> {
        let end = self.index + text.len();
        if self.bytes.get(self.index..end) != Some(text) {
            return Err(self.error("invalid literal"));
        }
        self.index = end;
        Ok(())
    }

    fn string(&mut self) -> Result<String, CloudError> {
        self.index += 1;
        let mut out = String::new();
        loop {
            let Some(&byte) = self.bytes.get(self.index) else {
                return Err(self.error("unterminated string"));
            };
            self.index += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&escape) = self.bytes.get(self.index) else {
                        return Err(self.error("unterminated escape"));
                    };
                    self.index += 1;
                    let character = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                if self.bytes.get(self.index..self.index + 2) != Some(&b"\\u"[..]) {
                                    return Err(self.error("lone high surrogate"));
                                }
                                self.index += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return Err(self.error("invalid surrogate pair"));
                                }
                                let code = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                                char::from_u32(code)
                                    .ok_or_else(|| self.error("invalid code point"))?
                            } else {
                                char::from_u32(unit)
                                    .ok_or_else(|| self.error("invalid code point"))?
                            }
                        }
                        _ => return Err(self.error("invalid escape")),
                    };
                    if out.len() < MAX_STRING_BYTES {
                        out.push(character);
                    }
                }
                0x00..=0x1F => return Err(self.error("control character in string")),
                _ => {
                    let start = self.index - 1;
                    let width = utf8_width(byte);
                    let end = start + width;
                    let text = self
                        .bytes
                        .get(start..end)
                        .and_then(|slice| std::str::from_utf8(slice).ok())
                        .ok_or_else(|| self.error("invalid UTF-8"))?;
                    self.index = end;
                    if out.len() < MAX_STRING_BYTES {
                        out.push_str(text);
                    }
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, CloudError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let Some(&byte) = self.bytes.get(self.index) else {
                return Err(self.error("truncated unicode escape"));
            };
            let digit = (byte as char)
                .to_digit(16)
                .ok_or_else(|| self.error("invalid unicode escape"))?;
            value = value * 16 + digit;
            self.index += 1;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, CloudError> {
        let start = self.index;
        if self.bytes.get(self.index) == Some(&b'-') {
            self.index += 1;
        }
        let integer_start = self.index;
        while self.bytes.get(self.index).is_some_and(u8::is_ascii_digit) {
            self.index += 1;
        }
        if self.index == integer_start {
            return Err(self.error("invalid number"));
        }
        if self.bytes.get(self.index) == Some(&b'.') {
            self.index += 1;
            let fraction_start = self.index;
            while self.bytes.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == fraction_start {
                return Err(self.error("invalid fraction"));
            }
        }
        if matches!(self.bytes.get(self.index), Some(b'e' | b'E')) {
            self.index += 1;
            if matches!(self.bytes.get(self.index), Some(b'+' | b'-')) {
                self.index += 1;
            }
            let exponent_start = self.index;
            while self.bytes.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == exponent_start {
                return Err(self.error("invalid exponent"));
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.index])
            .map_err(|_| self.error("invalid number"))?;
        Ok(Json::Number(text.to_string()))
    }

    fn array(&mut self, depth: usize) -> Result<Json, CloudError> {
        self.index += 1;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.bytes.get(self.index) == Some(&b']') {
            self.index += 1;
            return Ok(Json::Array(items));
        }
        loop {
            self.skip_whitespace();
            items.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.bytes.get(self.index) {
                Some(b',') => self.index += 1,
                Some(b']') => {
                    self.index += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, CloudError> {
        self.index += 1;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.bytes.get(self.index) == Some(&b'}') {
            self.index += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            if self.bytes.get(self.index) != Some(&b'"') {
                return Err(self.error("expected a key"));
            }
            let key = self.string()?;
            self.skip_whitespace();
            if self.bytes.get(self.index) != Some(&b':') {
                return Err(self.error("expected ':'"));
            }
            self.index += 1;
            self.skip_whitespace();
            let value = self.value(depth + 1)?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.bytes.get(self.index) {
                Some(b',') => self.index += 1,
                Some(b'}') => {
                    self.index += 1;
                    return Ok(Json::Object(entries));
                }
                _ => return Err(self.error("expected ',' or '}'")),
            }
        }
    }
}

/// Length in bytes of the UTF-8 sequence that starts with `byte`.
fn utf8_width(byte: u8) -> usize {
    match byte {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF7 => 4,
        _ => 1,
    }
}

/// Flatten a JSON value into `section.key` configuration entries.
fn flatten_json(value: &Json, path: &str, entries: &mut Vec<ConfigEntry>) {
    if entries.len() >= MAX_CONFIG_ENTRIES {
        return;
    }
    match value {
        Json::Object(fields) => {
            for (key, value) in fields {
                let next = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                flatten_json(value, &next, entries);
            }
        }
        Json::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                flatten_json(value, &format!("{path}[{index}]"), entries);
            }
        }
        scalar => {
            let Some(text) = scalar.scalar_text() else {
                return;
            };
            let (section, key) = match path.rsplit_once('.') {
                Some((section, key)) => (section.to_string(), key.to_string()),
                None => (String::new(), path.to_string()),
            };
            entries.push(ConfigEntry {
                section,
                key,
                value: cap_string(&text, MAX_STRING_BYTES),
                line: 0,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// SQLite helpers
// ---------------------------------------------------------------------------

/// The column names of a table, in record order, from its `CREATE TABLE` SQL.
fn column_names(table: &crate::sqlite::Table) -> Vec<String> {
    table
        .sql
        .as_deref()
        .map(sql_column_names)
        .unwrap_or_default()
}

/// The column names in the parenthesised definition list of a `CREATE TABLE`
/// statement, in order, without table constraints.
fn sql_column_names(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let Some(close) = matching_paren(sql, open) else {
        return Vec::new();
    };
    split_top_level(&sql[open + 1..close])
        .into_iter()
        .filter_map(column_name)
        .collect()
}

/// The closing parenthesis that matches the one at `open`, skipping quoted
/// strings and identifiers.
fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut index = open;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(end) => {
                if byte == end {
                    if bytes.get(index + 1) == Some(&end) {
                        index += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => match byte {
                b'\'' | b'"' | b'`' => quote = Some(byte),
                b'[' => quote = Some(b']'),
                b'(' => depth += 1,
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(index);
                    }
                }
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// Split on commas that are outside parentheses and quotes.
fn split_top_level(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(end) => {
                if byte == end {
                    if bytes.get(index + 1) == Some(&end) {
                        index += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => match byte {
                b'\'' | b'"' | b'`' => quote = Some(byte),
                b'[' => quote = Some(b']'),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&body[start..index]);
                    start = index + 1;
                }
                _ => {}
            },
        }
        index += 1;
    }
    parts.push(&body[start..]);
    parts
}

/// The column name at the start of one definition, or `None` for a table
/// constraint.
fn column_name(definition: &str) -> Option<String> {
    let definition = definition.trim();
    let first = *definition.as_bytes().first()?;
    let name = match first {
        b'"' | b'\'' | b'`' | b'[' => {
            let close = if first == b'[' { b']' } else { first };
            let end = definition[1..].find(close as char)? + 1;
            definition[1..end].to_string()
        }
        _ => {
            let end = definition
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(definition.len());
            definition[..end].to_string()
        }
    };
    if name.is_empty() {
        return None;
    }
    let upper = name.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
    ) {
        return None;
    }
    Some(name)
}

/// Text of a database value, with blobs shown only when they hold text.
fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::Integer(number) => Some(number.to_string()),
        Value::Real(number) => Some(number.to_string()),
        Value::Text(text) => Some(cap_string(text, MAX_STRING_BYTES)),
        Value::Blob(blob) => Some(blob_text(blob)),
    }
}

/// A blob as text when it is printable UTF-8, otherwise its size.
fn blob_text(blob: &[u8]) -> String {
    if blob.len() > MAX_STRING_BYTES {
        return format!("<blob {} bytes>", blob.len());
    }
    match std::str::from_utf8(blob) {
        Ok(text)
            if !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')) =>
        {
            cap_string(text, MAX_STRING_BYTES)
        }
        _ => format!("<blob {} bytes>", blob.len()),
    }
}

/// An integer value, also from a real or numeric text.
fn value_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        Value::Real(number)
            if number.is_finite() && *number >= i64::MIN as f64 && *number <= i64::MAX as f64 =>
        {
            Some(*number as i64)
        }
        Value::Text(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// One database record addressed by column name.
struct DbRow<'a> {
    table: &'a str,
    columns: &'a [String],
    values: &'a [Value],
}

impl DbRow<'_> {
    fn get(&self, name: &str) -> Option<&Value> {
        let index = self
            .columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(name))?;
        self.values.get(index)
    }

    fn text(&self, name: &str) -> Option<String> {
        self.get(name).and_then(value_text)
    }

    fn first_text(&self, names: &[&str]) -> Option<String> {
        names.iter().find_map(|name| self.text(name))
    }

    fn first_integer(&self, names: &[&str]) -> Option<i64> {
        names
            .iter()
            .find_map(|name| self.get(name).and_then(value_integer))
    }

    fn has_column(&self, name: &str) -> bool {
        self.columns
            .iter()
            .any(|column| column.eq_ignore_ascii_case(name))
    }
}

/// Columns that make a table worth reading even when its name is unknown.
fn relevant_columns(columns: &[String]) -> bool {
    columns.iter().any(|column| {
        let lower = column.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "path"
                | "file_path"
                | "filepath"
                | "local_path"
                | "localpath"
                | "name"
                | "file_name"
                | "filename"
                | "entry_key"
                | "key"
                | "url"
                | "local_title"
        )
    })
}

/// Columns that hold a file or sync-root path.
const PATH_COLUMNS: &[&str] = &[
    "path",
    "full_path",
    "fullpath",
    "file_path",
    "filepath",
    "local_path",
    "localpath",
    "relative_path",
    "relativepath",
    "target_path",
    "targetpath",
    "display_path",
    "displaypath",
    "sync_root",
    "syncroot",
    "root_path",
    "rootpath",
    "mount_point",
    "mountpoint",
    "local_title",
    "url",
    "uri",
];

/// Columns that hold a file or item name.
const NAME_COLUMNS: &[&str] = &[
    "name",
    "file_name",
    "filename",
    "display_name",
    "displayname",
    "item_name",
    "itemname",
    "title",
    "local_title",
    "entry_key",
];

/// Columns that hold a time.
const TIMESTAMP_COLUMNS: &[&str] = &[
    "mtime",
    "modified",
    "modified_time",
    "modification_time",
    "last_modified",
    "lastmodified",
    "last_write_time",
    "lastwritetime",
    "ctime",
    "created",
    "creation_time",
    "creationtime",
    "timestamp",
    "date",
    "updated",
    "update_time",
    "server_ts",
    "local_ts",
    "time",
    "ts",
];

/// Columns that identify an account.
const ACCOUNT_COLUMNS: &[&str] = &[
    "email",
    "user_email",
    "account_email",
    "account",
    "user",
    "username",
    "host_id",
    "host",
];

/// The artifact kind a table's records map to.
fn row_kind(table: &str) -> CloudArtifactKind {
    let lower = table.to_ascii_lowercase();
    if lower.contains("recent") || lower.contains("journal") || lower.contains("history") {
        CloudArtifactKind::RecentFile
    } else if lower.contains("account") && !lower.contains("mount") {
        CloudArtifactKind::Account
    } else if lower.contains("mount") || lower.contains("root") || lower.contains("scope") {
        CloudArtifactKind::SyncRoot
    } else if lower.contains("path") {
        CloudArtifactKind::Path
    } else if lower.contains("file")
        || lower.contains("item")
        || lower.contains("director")
        || lower.contains("metadata")
        || lower.contains("parent")
    {
        CloudArtifactKind::File
    } else {
        CloudArtifactKind::Metadata
    }
}

/// Render one database record: its table and up to [`MAX_DETAIL_FIELDS`]
/// named values.
fn row_detail(row: &DbRow<'_>) -> String {
    let mut detail = String::from(row.table);
    detail.push(':');
    let mut fields = 0;
    for (index, column) in row.columns.iter().enumerate() {
        if fields >= MAX_DETAIL_FIELDS || detail.len() >= MAX_DETAIL_BYTES {
            break;
        }
        let Some(value) = row.values.get(index).and_then(value_text) else {
            continue;
        };
        detail.push(' ');
        detail.push_str(column);
        detail.push('=');
        detail.push_str(&cap_string(&value, MAX_DETAIL_VALUE));
        fields += 1;
    }
    cap_string(&detail, MAX_DETAIL_BYTES)
}

/// A key/value record turned into an account, sync-root or setting artifact.
fn config_artifact(provider: CloudProvider, key: &str, value: &str) -> CloudArtifact {
    let key = cap_string(key, MAX_STRING_BYTES);
    let value = cap_string(value, MAX_STRING_BYTES);
    let lower = key.to_ascii_lowercase();
    let mut kind = CloudArtifactKind::Setting;
    let mut account = None;
    let mut path = None;
    if lower.contains("email")
        || lower.contains("account")
        || lower.contains("host")
        || lower.contains("user")
    {
        kind = CloudArtifactKind::Account;
        account = Some(value.clone());
    } else if (lower.contains("path")
        || lower.contains("root")
        || lower.contains("mount")
        || lower.contains("folder"))
        && looks_like_path(&value)
    {
        kind = CloudArtifactKind::SyncRoot;
        path = Some(value.clone());
    }
    let timestamp = if lower.contains("time") || lower.contains("date") {
        value.parse::<i64>().ok().and_then(normalize_timestamp)
    } else {
        None
    };
    CloudArtifact {
        provider,
        kind,
        path,
        account,
        timestamp,
        detail: format!("{key} = {value}"),
    }
}

/// A file, path, recent-file or metadata record.
fn record_artifact(provider: CloudProvider, row: &DbRow<'_>) -> CloudArtifact {
    let path = row.first_text(PATH_COLUMNS);
    let name = row.first_text(NAME_COLUMNS);
    let timestamp = row
        .first_integer(TIMESTAMP_COLUMNS)
        .and_then(normalize_timestamp);
    let account = row.first_text(ACCOUNT_COLUMNS);
    let mut kind = row_kind(row.table);
    if kind == CloudArtifactKind::Metadata && path.is_some() {
        kind = CloudArtifactKind::Path;
    }
    let artifact_path = match kind {
        CloudArtifactKind::File
        | CloudArtifactKind::Path
        | CloudArtifactKind::RecentFile
        | CloudArtifactKind::SyncRoot => path.or(name),
        _ => path,
    };
    CloudArtifact {
        provider,
        kind,
        path: artifact_path,
        account,
        timestamp,
        detail: row_detail(row),
    }
}

/// Read every matching table of a database into unified artifacts.
fn database_extract(
    bytes: &[u8],
    provider: CloudProvider,
    matches_table: fn(&str) -> bool,
) -> Result<CloudExtract, CloudError> {
    let sqlite = Sqlite::parse(bytes)?;
    let schema = sqlite.try_tables()?;
    let mut extract = CloudExtract::new();
    let mut tables_read = 0usize;
    let mut rows_read = 0usize;
    'tables: for table in &schema {
        if table.kind != TableKind::Table || table.name.to_ascii_lowercase().starts_with("sqlite_")
        {
            continue;
        }
        let columns = column_names(table);
        if !matches_table(&table.name) && !relevant_columns(&columns) {
            continue;
        }
        if tables_read >= MAX_TABLES {
            extract.truncated = true;
            extract.warn(format!(
                "more than {MAX_TABLES} tables were present; the rest were skipped"
            ));
            break;
        }
        tables_read += 1;
        let mut rows = match sqlite.rows(table, MAX_ROWS_PER_TABLE + 1) {
            Ok(rows) => rows,
            Err(error) => {
                extract.warn(format!("table {}: {error}", table.name));
                continue;
            }
        };
        if rows.len() > MAX_ROWS_PER_TABLE {
            rows.truncate(MAX_ROWS_PER_TABLE);
            extract.truncated = true;
            extract.warn(format!(
                "table {}: only the first {MAX_ROWS_PER_TABLE} rows were read",
                table.name
            ));
        }
        for values in rows {
            if rows_read >= MAX_DATABASE_ROWS {
                extract.truncated = true;
                extract.warn(format!(
                    "more than {MAX_DATABASE_ROWS} database rows were read; the rest were skipped"
                ));
                break 'tables;
            }
            rows_read += 1;
            let row = DbRow {
                table: &table.name,
                columns: &columns,
                values: &values,
            };
            push_row(&mut extract, provider, &row);
            if extract.artifacts.len() >= MAX_ARTIFACTS {
                extract.truncated = true;
                break 'tables;
            }
        }
    }
    Ok(extract)
}

/// Turn one row into artifacts: key/value rows as config entries, the rest as
/// file records.
fn push_row(extract: &mut CloudExtract, provider: CloudProvider, row: &DbRow<'_>) {
    let lower = row.table.to_ascii_lowercase();
    let config_table = lower.contains("config")
        || lower.contains("data")
        || lower.contains("preference")
        || lower.contains("setting")
        || row.has_column("entry_key")
        || row.has_column("entry_value");
    if config_table {
        let key = row.first_text(&["entry_key", "key", "pref_key", "config_key"]);
        let value = row.first_text(&["entry_value", "value", "pref_value", "config_value"]);
        if let (Some(key), Some(value)) = (key, value)
            && !key.is_empty()
        {
            extract.push(config_artifact(provider, &key, &value));
            return;
        }
    }
    extract.push(record_artifact(provider, row));
}

// ---------------------------------------------------------------------------
// OneDrive
// ---------------------------------------------------------------------------

/// OneDrive configuration from `settings`, `global.ini` or `ClientPolicy.ini`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnedriveConfig {
    entries: Vec<ConfigEntry>,
    truncated: bool,
}

impl OnedriveConfig {
    /// Parse an INI file, or the JSON `settings` variant.
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        let text = decode_text(bytes);
        let trimmed = text.trim_start();
        let json = if trimmed.starts_with('{') {
            Some(JsonParser::parse(bytes)?)
        } else if trimmed.starts_with('[') {
            JsonParser::parse(bytes).ok()
        } else {
            None
        };
        if let Some(json) = json {
            let mut entries = Vec::new();
            flatten_json(&json, "", &mut entries);
            let truncated = entries.len() >= MAX_CONFIG_ENTRIES;
            return Ok(OnedriveConfig { entries, truncated });
        }
        let (entries, truncated) = parse_ini(bytes);
        Ok(OnedriveConfig { entries, truncated })
    }

    pub fn entries(&self) -> &[ConfigEntry] {
        &self.entries
    }

    /// Whether [`MAX_CONFIG_ENTRIES`] cut the configuration short.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The first value for `key`, case-insensitively. A `section.key` lookup
    /// restricts the match to that section.
    pub fn get(&self, key: &str) -> Option<&str> {
        let (section, key) = match key.split_once('.') {
            Some((section, key)) => (Some(section), key),
            None => (None, key),
        };
        self.entries
            .iter()
            .find(|entry| {
                entry.key.eq_ignore_ascii_case(key)
                    && section.is_none_or(|section| entry.section.eq_ignore_ascii_case(section))
            })
            .map(|entry| entry.value.as_str())
    }

    /// The account the configuration belongs to: an email address when one is
    /// stored, otherwise the account id, user name or display name.
    pub fn account(&self) -> Option<String> {
        const KEYS: &[&str] = &[
            "useremail",
            "user_email",
            "email",
            "accountemail",
            "account_email",
            "appleid",
            "cid",
            "userid",
            "user_id",
            "username",
            "user_name",
            "displayname",
            "display_name",
        ];
        for wanted in KEYS {
            if let Some(entry) = self
                .entries
                .iter()
                .find(|entry| entry.key.eq_ignore_ascii_case(wanted))
            {
                let value = entry.value.trim();
                if !value.is_empty() {
                    return Some(cap_string(value, MAX_STRING_BYTES));
                }
            }
        }
        None
    }

    /// Paths that look like sync roots, from root/path/folder keys.
    pub fn sync_roots(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut roots = Vec::new();
        for entry in &self.entries {
            let key = entry.key.to_ascii_lowercase();
            if is_root_key(&key)
                && looks_like_path(&entry.value)
                && seen.insert(entry.value.clone())
            {
                roots.push(entry.value.clone());
            }
        }
        roots
    }

    /// Every entry as an artifact, with account, root and policy classified.
    pub fn artifacts(&self) -> CloudExtract {
        let mut extract = CloudExtract::new();
        let account = self.account();
        for entry in &self.entries {
            let key = entry.key.to_ascii_lowercase();
            let section = entry.section.to_ascii_lowercase();
            let kind = if section.contains("policy") || key.contains("policy") {
                CloudArtifactKind::Policy
            } else if is_account_key(&key) {
                CloudArtifactKind::Account
            } else if is_root_key(&key) && looks_like_path(&entry.value) {
                CloudArtifactKind::SyncRoot
            } else {
                CloudArtifactKind::Setting
            };
            let path = if kind == CloudArtifactKind::SyncRoot
                || (looks_like_path(&entry.value) && key.contains("path"))
            {
                Some(cap_string(&entry.value, MAX_STRING_BYTES))
            } else {
                None
            };
            extract.push(CloudArtifact {
                provider: CloudProvider::OneDrive,
                kind,
                path,
                account: account.clone(),
                timestamp: None,
                detail: cap_string(&entry.detail(), MAX_DETAIL_BYTES),
            });
        }
        if self.truncated {
            extract.truncated = true;
        }
        extract
    }
}

/// A key that names an account.
fn is_account_key(key: &str) -> bool {
    key.contains("email")
        || key.contains("account")
        || key == "cid"
        || key.contains("userid")
        || key.contains("user_id")
        || key.contains("username")
        || key.contains("displayname")
        || key.contains("display_name")
}

/// A key that names a sync root.
fn is_root_key(key: &str) -> bool {
    key.contains("syncroot")
        || key.contains("sync_root")
        || key.contains("rootpath")
        || key.contains("root_path")
        || key.contains("libraryfolder")
        || key.contains("library_folder")
        || key.contains("mountpoint")
        || key.contains("mount_point")
        || key.contains("syncfolder")
        || key.contains("sync_folder")
        || key.contains("folder")
        || key.contains("path")
}

/// The tables of `SyncEngineDatabase.db` worth reading.
fn onedrive_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "file", "path", "item", "scope", "director", "metadata", "resource", "sync", "folder",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

/// OneDrive's `SyncEngineDatabase.db`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnedriveDatabase {
    extract: CloudExtract,
}

impl OnedriveDatabase {
    /// Read the file, path, item and scope tables of the database.
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        Ok(OnedriveDatabase {
            extract: database_extract(bytes, CloudProvider::OneDrive, onedrive_table)?,
        })
    }

    pub fn artifacts(&self) -> CloudExtract {
        self.extract.clone()
    }

    pub fn truncated(&self) -> bool {
        self.extract.truncated
    }
}

// ---------------------------------------------------------------------------
// Dropbox
// ---------------------------------------------------------------------------

/// One account listed in `.dropbox/info.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropboxAccount {
    /// `personal` or `business`.
    pub kind: String,
    /// The local sync root of the account.
    pub path: Option<String>,
    /// Dropbox's host id for the machine/account pair, as stored.
    pub host_id: Option<String>,
    pub is_team: bool,
    pub subscription_type: Option<String>,
}

/// Dropbox's `.dropbox/info.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropboxInfo {
    accounts: Vec<DropboxAccount>,
}

impl DropboxInfo {
    /// Parse the account list.
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        let json = JsonParser::parse(bytes)?;
        let Json::Object(entries) = &json else {
            return Err(CloudError::Unsupported(
                "the Dropbox info.json is not a JSON object",
            ));
        };
        let mut accounts = Vec::new();
        for (kind, value) in entries {
            if (kind.eq_ignore_ascii_case("personal") || kind.eq_ignore_ascii_case("business"))
                && matches!(value, Json::Object(_))
            {
                accounts.push(dropbox_account(kind, value));
            }
        }
        if accounts.is_empty()
            && (json.get("path").is_some()
                || json.get("host").is_some()
                || json.get("host_id").is_some())
        {
            accounts.push(dropbox_account("default", &json));
        }
        Ok(DropboxInfo { accounts })
    }

    pub fn accounts(&self) -> &[DropboxAccount] {
        &self.accounts
    }

    /// Host ids of every account, in file order.
    pub fn host_ids(&self) -> Vec<&str> {
        self.accounts
            .iter()
            .filter_map(|account| account.host_id.as_deref())
            .collect()
    }

    /// Local sync roots of every account, in file order.
    pub fn sync_roots(&self) -> Vec<&str> {
        self.accounts
            .iter()
            .filter_map(|account| account.path.as_deref())
            .collect()
    }

    /// One account artifact and one sync-root artifact per account.
    pub fn artifacts(&self) -> CloudExtract {
        let mut extract = CloudExtract::new();
        for account in &self.accounts {
            let mut detail = format!("{} account", account.kind);
            if account.is_team {
                detail.push_str(" (team)");
            }
            if let Some(subscription) = &account.subscription_type {
                detail.push_str(&format!(", subscription {subscription}"));
            }
            if let Some(host) = &account.host_id {
                detail.push_str(&format!(", host {host}"));
            }
            extract.push(CloudArtifact {
                provider: CloudProvider::Dropbox,
                kind: CloudArtifactKind::Account,
                path: account.path.clone(),
                account: account.host_id.clone(),
                timestamp: None,
                detail: cap_string(&detail, MAX_DETAIL_BYTES),
            });
            if let Some(path) = &account.path {
                extract.push(CloudArtifact {
                    provider: CloudProvider::Dropbox,
                    kind: CloudArtifactKind::SyncRoot,
                    path: Some(cap_string(path, MAX_STRING_BYTES)),
                    account: account.host_id.clone(),
                    timestamp: None,
                    detail: format!("{} sync root: {path}", account.kind),
                });
            }
        }
        extract
    }
}

fn dropbox_account(kind: &str, value: &Json) -> DropboxAccount {
    DropboxAccount {
        kind: kind.to_string(),
        path: value
            .get("path")
            .and_then(Json::scalar_text)
            .map(|path| cap_string(&path, MAX_STRING_BYTES)),
        host_id: value
            .get("host")
            .or_else(|| value.get("host_id"))
            .and_then(Json::scalar_text),
        is_team: value
            .get("is_team")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        subscription_type: value.get("subscription_type").and_then(Json::scalar_text),
    }
}

/// The tables of Dropbox's `config.db` worth reading.
fn dropbox_config_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "config", "recent", "file", "path", "journal", "history", "mount", "metadata", "tracking",
        "xattr", "sync",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

/// The tables of Dropbox's `filecache.db` worth reading.
fn dropbox_filecache_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "file", "block", "mount", "cache", "path", "metadata", "journal", "deleted",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

/// Dropbox's `config.db`: config keys, recent files and the file journal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropboxConfigDb {
    extract: CloudExtract,
}

impl DropboxConfigDb {
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        Ok(DropboxConfigDb {
            extract: database_extract(bytes, CloudProvider::Dropbox, dropbox_config_table)?,
        })
    }

    pub fn artifacts(&self) -> CloudExtract {
        self.extract.clone()
    }

    pub fn truncated(&self) -> bool {
        self.extract.truncated
    }
}

/// Dropbox's `filecache.db`: the cached file metadata.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropboxFileCache {
    extract: CloudExtract,
}

impl DropboxFileCache {
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        Ok(DropboxFileCache {
            extract: database_extract(bytes, CloudProvider::Dropbox, dropbox_filecache_table)?,
        })
    }

    pub fn artifacts(&self) -> CloudExtract {
        self.extract.clone()
    }

    pub fn truncated(&self) -> bool {
        self.extract.truncated
    }
}

// ---------------------------------------------------------------------------
// Google Drive
// ---------------------------------------------------------------------------

/// The tables of Backup and Sync's `sync_config.db` worth reading.
fn google_config_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "data",
        "root",
        "mount",
        "cache",
        "account",
        "config",
        "preference",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

/// The tables of DriveFS's `snapshot.db` worth reading.
fn google_snapshot_table(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "item", "parent", "mount", "root", "account", "shortcut", "cloud", "stable", "content",
        "metadata", "file",
    ]
    .iter()
    .any(|hint| lower.contains(hint))
}

/// Google Drive's `sync_config.db` (Backup and Sync): account, sync root and
/// settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoogleDriveConfigDb {
    extract: CloudExtract,
}

impl GoogleDriveConfigDb {
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        Ok(GoogleDriveConfigDb {
            extract: database_extract(bytes, CloudProvider::GoogleDrive, google_config_table)?,
        })
    }

    pub fn artifacts(&self) -> CloudExtract {
        self.extract.clone()
    }

    pub fn truncated(&self) -> bool {
        self.extract.truncated
    }
}

/// DriveFS's `snapshot.db`: the item metadata of the mounted drive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoogleDriveSnapshotDb {
    extract: CloudExtract,
}

impl GoogleDriveSnapshotDb {
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        Ok(GoogleDriveSnapshotDb {
            extract: database_extract(bytes, CloudProvider::GoogleDrive, google_snapshot_table)?,
        })
    }

    pub fn artifacts(&self) -> CloudExtract {
        self.extract.clone()
    }

    pub fn truncated(&self) -> bool {
        self.extract.truncated
    }
}

// ---------------------------------------------------------------------------
// iCloud
// ---------------------------------------------------------------------------

/// One scalar of a CloudDocs metadata plist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetadataEntry {
    /// The dictionary/array path of the value, joined with dots.
    pub key: String,
    /// The scalar rendered as text.
    pub value: String,
    /// Unix seconds for date values and normalized time-like integers.
    pub timestamp: Option<i64>,
}

/// A CloudDocs container metadata property list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IcloudMetadata {
    entries: Vec<MetadataEntry>,
    truncated: bool,
}

impl IcloudMetadata {
    /// Parse a plist and keep its interesting scalar values.
    pub fn parse(bytes: &[u8]) -> Result<Self, CloudError> {
        let plist = Plist::parse(bytes)?;
        let mut walk = PlistWalk {
            entries: Vec::new(),
            visited: 0,
            truncated: false,
        };
        walk_value(plist.value(), "", 0, &mut walk);
        Ok(IcloudMetadata {
            entries: walk.entries,
            truncated: walk.truncated,
        })
    }

    pub fn entries(&self) -> &[MetadataEntry] {
        &self.entries
    }

    /// Whether a cap cut the walk short.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The Apple account the metadata names, when it stores one.
    pub fn account(&self) -> Option<String> {
        const HINTS: &[&str] = &[
            "appleid",
            "apple_id",
            "email",
            "accountname",
            "account_name",
            "dsid",
            "account",
        ];
        for hint in HINTS {
            for entry in &self.entries {
                if entry.key.to_ascii_lowercase().contains(hint) && !entry.value.is_empty() {
                    return Some(entry.value.clone());
                }
            }
        }
        None
    }

    /// Every entry as an artifact, classified by key.
    pub fn artifacts(&self) -> CloudExtract {
        let mut extract = CloudExtract::new();
        let account = self.account();
        for entry in &self.entries {
            let key = entry.key.to_ascii_lowercase();
            let kind = if ["account", "appleid", "email", "dsid", "user"]
                .iter()
                .any(|hint| key.contains(hint))
            {
                CloudArtifactKind::Account
            } else if ["path", "url", "root", "folder", "file", "mount", "volume"]
                .iter()
                .any(|hint| key.contains(hint))
                && looks_like_path(&entry.value)
            {
                CloudArtifactKind::Path
            } else {
                CloudArtifactKind::Metadata
            };
            let path = if looks_like_path(&entry.value) {
                Some(entry.value.clone())
            } else {
                None
            };
            extract.push(CloudArtifact {
                provider: CloudProvider::ICloud,
                kind,
                path,
                account: account.clone(),
                timestamp: entry.timestamp,
                detail: format!(
                    "{} = {}",
                    entry.key,
                    cap_string(&entry.value, MAX_DETAIL_VALUE)
                ),
            });
        }
        if self.truncated {
            extract.truncated = true;
        }
        extract
    }
}

struct PlistWalk {
    entries: Vec<MetadataEntry>,
    visited: usize,
    truncated: bool,
}

/// Keys whose values matter in CloudDocs metadata.
const METADATA_KEY_HINTS: &[&str] = &[
    "path",
    "url",
    "name",
    "title",
    "time",
    "date",
    "size",
    "container",
    "account",
    "email",
    "apple",
    "dsid",
    "root",
    "folder",
    "file",
    "identifier",
    "id",
    "host",
    "user",
    "display",
    "location",
    "mount",
    "volume",
    "sync",
];

/// Whether a metadata key is worth keeping.
fn interesting_metadata_key(key: &str) -> bool {
    let last = key.rsplit('.').next().unwrap_or(key).to_ascii_lowercase();
    METADATA_KEY_HINTS.iter().any(|hint| last.contains(hint))
}

/// Whether a key names a time.
fn time_key(key: &str) -> bool {
    let last = key.rsplit('.').next().unwrap_or(key).to_ascii_lowercase();
    ["time", "date", "mtime", "modified", "created"]
        .iter()
        .any(|hint| last.contains(hint))
}

fn join_key(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_string()
    } else {
        format!("{parent}.{child}")
    }
}

fn walk_value(value: &PlistValue, key: &str, depth: usize, walk: &mut PlistWalk) {
    if depth > MAX_PLIST_DEPTH || walk.visited >= MAX_PLIST_VALUES {
        walk.truncated = true;
        return;
    }
    walk.visited += 1;
    match value {
        PlistValue::Dict(map) => {
            for (child, value) in map {
                walk_value(value, &join_key(key, child), depth + 1, walk);
            }
        }
        PlistValue::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                walk_value(value, &join_key(key, &index.to_string()), depth + 1, walk);
            }
        }
        scalar => {
            let (text, mut timestamp) = match scalar {
                PlistValue::String(text) => (cap_string(text, MAX_STRING_BYTES), None),
                PlistValue::Integer(number) => {
                    let timestamp = time_key(key)
                        .then(|| normalize_timestamp(*number))
                        .flatten();
                    (number.to_string(), timestamp)
                }
                PlistValue::Int128(number) => (number.to_string(), None),
                PlistValue::Real(number) => (number.to_string(), None),
                PlistValue::Bool(flag) => (flag.to_string(), None),
                PlistValue::Date(seconds) => (seconds.to_string(), Some(*seconds)),
                PlistValue::Data(data) => (format!("<{} bytes>", data.len()), None),
                PlistValue::Uid(uid) => (uid.to_string(), None),
                PlistValue::Dict(_) | PlistValue::Array(_) => return,
            };
            if timestamp.is_none() && time_key(key) {
                timestamp = text.parse::<i64>().ok().and_then(normalize_timestamp);
            }
            if interesting_metadata_key(key) || looks_like_path(&text) || timestamp.is_some() {
                walk.entries.push(MetadataEntry {
                    key: cap_string(key, MAX_STRING_BYTES),
                    value: text,
                    timestamp,
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

/// One log line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// 1-based line number in the decoded log.
    pub line: usize,
    /// Unix seconds parsed from the line, when it carries a timestamp.
    pub timestamp: Option<i64>,
    /// The line, capped at [`MAX_LOG_LINE_BYTES`].
    pub text: String,
}

/// A bounded log file of one provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudLog {
    pub provider: CloudProvider,
    pub entries: Vec<LogEntry>,
    pub truncated: bool,
}

impl CloudLog {
    /// Read non-empty lines, capped at [`MAX_LOG_ENTRIES`] entries and
    /// [`MAX_LOG_BYTES`] inspected bytes.
    pub fn parse(provider: CloudProvider, bytes: &[u8]) -> Self {
        let mut truncated = bytes.len() > MAX_LOG_BYTES;
        let text = decode_text(&bytes[..bytes.len().min(MAX_LOG_BYTES)]);
        let mut entries = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if entries.len() >= MAX_LOG_ENTRIES {
                truncated = true;
                break;
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let text = cap_string(line, MAX_LOG_LINE_BYTES.min(MAX_STRING_BYTES));
            entries.push(LogEntry {
                line: index + 1,
                timestamp: parse_log_timestamp(&text),
                text,
            });
        }
        CloudLog {
            provider,
            entries,
            truncated,
        }
    }

    /// Every log line as an artifact.
    pub fn artifacts(&self) -> CloudExtract {
        let mut extract = CloudExtract::new();
        for entry in &self.entries {
            extract.push(CloudArtifact {
                provider: self.provider,
                kind: CloudArtifactKind::LogEntry,
                path: None,
                account: None,
                timestamp: entry.timestamp,
                detail: entry.text.clone(),
            });
        }
        if self.truncated {
            extract.truncated = true;
        }
        extract
    }
}

// ---------------------------------------------------------------------------
// Detection and dispatch
// ---------------------------------------------------------------------------

/// The kind of artifact file [`classify_file`] recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CloudFileKind {
    OnedriveConfig,
    OnedriveDatabase,
    OnedriveLog,
    DropboxInfo,
    DropboxConfigDb,
    DropboxFileCache,
    DropboxLog,
    GoogleDriveConfigDb,
    GoogleDriveSnapshotDb,
    GoogleDriveLog,
    ICloudMetadata,
    ICloudLog,
}

impl CloudFileKind {
    pub fn provider(self) -> CloudProvider {
        match self {
            CloudFileKind::OnedriveConfig
            | CloudFileKind::OnedriveDatabase
            | CloudFileKind::OnedriveLog => CloudProvider::OneDrive,
            CloudFileKind::DropboxInfo
            | CloudFileKind::DropboxConfigDb
            | CloudFileKind::DropboxFileCache
            | CloudFileKind::DropboxLog => CloudProvider::Dropbox,
            CloudFileKind::GoogleDriveConfigDb
            | CloudFileKind::GoogleDriveSnapshotDb
            | CloudFileKind::GoogleDriveLog => CloudProvider::GoogleDrive,
            CloudFileKind::ICloudMetadata | CloudFileKind::ICloudLog => CloudProvider::ICloud,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CloudFileKind::OnedriveConfig => "OneDrive config",
            CloudFileKind::OnedriveDatabase => "OneDrive SyncEngineDatabase",
            CloudFileKind::OnedriveLog => "OneDrive log",
            CloudFileKind::DropboxInfo => "Dropbox info.json",
            CloudFileKind::DropboxConfigDb => "Dropbox config.db",
            CloudFileKind::DropboxFileCache => "Dropbox filecache.db",
            CloudFileKind::DropboxLog => "Dropbox log",
            CloudFileKind::GoogleDriveConfigDb => "Google Drive sync_config.db",
            CloudFileKind::GoogleDriveSnapshotDb => "Google DriveFS snapshot.db",
            CloudFileKind::GoogleDriveLog => "Google DriveFS log",
            CloudFileKind::ICloudMetadata => "iCloud CloudDocs metadata",
            CloudFileKind::ICloudLog => "iCloud log",
        }
    }
}

/// Name the providers a path list belongs to, in [`CloudProvider::ALL`]
/// order.
///
/// Components are matched case-insensitively on both `/` and `\` separators,
/// so Windows paths work on any host. A provider is detected from its
/// directory names (`OneDrive`, `.dropbox`, `Google Drive`, `CloudDocs`, ...)
/// or from a file name only that client uses (`SyncEngineDatabase.db`,
/// `filecache.db`, `sync_config.db`, `snapshot.db`, ...).
pub fn detect_cloud<P: AsRef<Path>>(paths: &[P]) -> Vec<CloudProvider> {
    let mut found = BTreeSet::new();
    for path in paths {
        let text = path.as_ref().to_string_lossy();
        let segments: Vec<&str> = text
            .split(['/', '\\'])
            .filter(|segment| !segment.is_empty())
            .collect();
        let file = segments.last().copied().unwrap_or_default();
        for provider in CloudProvider::ALL {
            if detects_provider(provider, &segments, file) {
                found.insert(provider);
            }
        }
    }
    CloudProvider::ALL
        .into_iter()
        .filter(|provider| found.contains(provider))
        .collect()
}

fn has_component(segments: &[&str], matches: fn(&str) -> bool) -> bool {
    segments.iter().any(|segment| matches(segment))
}

fn detects_provider(provider: CloudProvider, segments: &[&str], file: &str) -> bool {
    let file = file.to_ascii_lowercase();
    match provider {
        CloudProvider::OneDrive => {
            has_component(segments, is_onedrive_component)
                || matches!(
                    file.as_str(),
                    "syncenginedatabase.db" | "syncenginedatabase.sqlite" | "clientpolicy.ini"
                )
        }
        CloudProvider::Dropbox => {
            has_component(segments, is_dropbox_component) || file == "filecache.db"
        }
        CloudProvider::GoogleDrive => {
            has_component(segments, is_google_drive_component)
                || matches!(
                    file.as_str(),
                    "sync_config.db" | "snapshot.db" | "drive_fs.txt"
                )
        }
        CloudProvider::ICloud => {
            has_component(segments, is_icloud_component)
                || (file.ends_with(".plist") && (file.contains("cloud") || file.contains("icloud")))
        }
    }
}

fn is_onedrive_component(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    segment == "onedrive"
        || segment.starts_with("onedrive ")
        || segment.starts_with("onedrive-")
        || segment.starts_with("onedrive~")
        || segment == "microsoft onedrive"
}

fn is_dropbox_component(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    segment == "dropbox" || segment == ".dropbox" || segment.starts_with("dropbox (")
}

fn is_google_drive_component(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    matches!(
        segment.as_str(),
        "google drive" | "googledrive" | "drivefs" | "my drive" | "shared drives"
    ) || segment.starts_with("google drive")
        || segment.starts_with("googledrive")
}

fn is_icloud_component(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    matches!(
        segment.as_str(),
        "clouddocs" | "mobile documents" | "icloud drive" | "com~apple~clouddocs" | "icloud"
    ) || segment.contains("clouddocs")
}

/// A component that is the iCloud Drive sync root itself. `Mobile Documents`
/// is only the container that holds it, so it does not count.
fn is_icloud_root_component(segment: &str) -> bool {
    let segment = segment.to_ascii_lowercase();
    segment == "icloud drive" || segment.contains("clouddocs")
}

/// A local sync root found by its path components.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SyncRoot {
    pub provider: CloudProvider,
    pub path: String,
}

/// Find sync-root directories among `paths` by their components, one root
/// per provider and path, sorted.
pub fn find_sync_roots<P: AsRef<Path>>(paths: &[P]) -> Vec<SyncRoot> {
    let mut roots = BTreeSet::new();
    for path in paths {
        let text = path.as_ref().to_string_lossy();
        for (start, segment) in path_segments(&text) {
            let provider = if is_onedrive_component(segment) {
                Some(CloudProvider::OneDrive)
            } else if is_dropbox_component(segment) {
                Some(CloudProvider::Dropbox)
            } else if is_google_drive_component(segment) {
                Some(CloudProvider::GoogleDrive)
            } else if is_icloud_root_component(segment) {
                Some(CloudProvider::ICloud)
            } else {
                None
            };
            if let Some(provider) = provider {
                roots.insert(SyncRoot {
                    provider,
                    path: text[..start + segment.len()].to_string(),
                });
                break;
            }
        }
    }
    roots.into_iter().collect()
}

/// The non-empty components of a path and their byte offsets.
fn path_segments(text: &str) -> Vec<(usize, &str)> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'/' || byte == b'\\' {
            if index > start {
                segments.push((start, &text[start..index]));
            }
            start = index + 1;
        }
    }
    if start < text.len() {
        segments.push((start, &text[start..]));
    }
    segments
}

/// Classify an artifact file name. Only the file name matters, never its
/// directory; a generic name such as `config.db` is mapped to the client that
/// uses it, as documented per variant.
pub fn classify_file(name: &str) -> Option<CloudFileKind> {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());
    match base {
        "syncenginedatabase.db" | "syncenginedatabase.sqlite" => {
            Some(CloudFileKind::OnedriveDatabase)
        }
        "global.ini" | "clientpolicy.ini" | "settings" => Some(CloudFileKind::OnedriveConfig),
        "info.json" => Some(CloudFileKind::DropboxInfo),
        "config.db" => Some(CloudFileKind::DropboxConfigDb),
        "filecache.db" => Some(CloudFileKind::DropboxFileCache),
        "sync_config.db" => Some(CloudFileKind::GoogleDriveConfigDb),
        "snapshot.db" => Some(CloudFileKind::GoogleDriveSnapshotDb),
        "drive_fs.txt" => Some(CloudFileKind::GoogleDriveLog),
        _ => {
            if base.starts_with("syncengine") && (base.ends_with(".log") || base.ends_with(".odl"))
            {
                Some(CloudFileKind::OnedriveLog)
            } else if base.contains("dropbox") && base.ends_with(".log") {
                Some(CloudFileKind::DropboxLog)
            } else if base.contains("drivefs") && (base.ends_with(".log") || base.ends_with(".txt"))
            {
                Some(CloudFileKind::GoogleDriveLog)
            } else if base.ends_with(".plist")
                && (base.contains("cloud") || base.contains("icloud"))
            {
                Some(CloudFileKind::ICloudMetadata)
            } else if base.contains("clouddocs") && base.ends_with(".log") {
                Some(CloudFileKind::ICloudLog)
            } else {
                None
            }
        }
    }
}

/// Read and classify an artifact file by name.
///
/// The file is read only after its size is checked against [`MAX_FILE_BYTES`]
/// (see [`read_file_bounded`]). `None` means the name is not a known cloud
/// artifact; a known name with unreadable content yields a [`CloudError`].
///
/// The artifacts' `path` is filled with `name` when the store records no path
/// of its own.
pub fn extract_cloud_file(name: &str, bytes: &[u8]) -> Option<Result<CloudExtract, CloudError>> {
    let kind = classify_file(name)?;
    let mut result = match kind {
        CloudFileKind::OnedriveConfig => {
            OnedriveConfig::parse(bytes).map(|config| config.artifacts())
        }
        CloudFileKind::OnedriveDatabase => {
            OnedriveDatabase::parse(bytes).map(|database| database.artifacts())
        }
        CloudFileKind::OnedriveLog => {
            Ok(CloudLog::parse(CloudProvider::OneDrive, bytes).artifacts())
        }
        CloudFileKind::DropboxInfo => DropboxInfo::parse(bytes).map(|info| info.artifacts()),
        CloudFileKind::DropboxConfigDb => {
            DropboxConfigDb::parse(bytes).map(|database| database.artifacts())
        }
        CloudFileKind::DropboxFileCache => {
            DropboxFileCache::parse(bytes).map(|database| database.artifacts())
        }
        CloudFileKind::DropboxLog => Ok(CloudLog::parse(CloudProvider::Dropbox, bytes).artifacts()),
        CloudFileKind::GoogleDriveConfigDb => {
            GoogleDriveConfigDb::parse(bytes).map(|database| database.artifacts())
        }
        CloudFileKind::GoogleDriveSnapshotDb => {
            GoogleDriveSnapshotDb::parse(bytes).map(|database| database.artifacts())
        }
        CloudFileKind::GoogleDriveLog => {
            Ok(CloudLog::parse(CloudProvider::GoogleDrive, bytes).artifacts())
        }
        CloudFileKind::ICloudMetadata => {
            IcloudMetadata::parse(bytes).map(|metadata| metadata.artifacts())
        }
        CloudFileKind::ICloudLog => Ok(CloudLog::parse(CloudProvider::ICloud, bytes).artifacts()),
    };
    if let Ok(extract) = &mut result {
        for artifact in &mut extract.artifacts {
            if artifact.path.is_none() {
                artifact.path = Some(name.to_string());
            }
        }
    }
    Some(result)
}

/// Read at most `limit` bytes of a regular file.
///
/// The size from the file metadata is checked first, and the read itself is
/// capped, so a file that grows while it is read is still bounded.
pub fn read_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, CloudError> {
    let io_error = |message: String| CloudError::Io {
        path: Some(path.to_path_buf()),
        message,
    };
    let metadata = fs::metadata(path).map_err(|error| io_error(error.to_string()))?;
    if !metadata.is_file() {
        return Err(io_error("not a regular file".to_string()));
    }
    let size = metadata.len();
    if size > limit {
        return Err(CloudError::FileTooLarge {
            path: Some(path.to_path_buf()),
            size,
            limit,
        });
    }
    let file = fs::File::open(path).map_err(|error| io_error(error.to_string()))?;
    let mut data = Vec::with_capacity(usize::try_from(size.min(limit)).unwrap_or(0));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|error| io_error(error.to_string()))?;
    if data.len() as u64 > limit {
        return Err(CloudError::FileTooLarge {
            path: Some(path.to_path_buf()),
            size: data.len() as u64,
            limit,
        });
    }
    Ok(data)
}

/// Read a cloud artifact file from disk and extract it.
///
/// `Ok(None)` means the file name is not a known cloud artifact. The content
/// is read through [`read_file_bounded`] with [`MAX_FILE_BYTES`].
pub fn extract_cloud_path(path: &Path) -> Result<Option<CloudExtract>, CloudError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if classify_file(name).is_none() {
        return Ok(None);
    }
    let bytes = read_file_bounded(path, MAX_FILE_BYTES)?;
    match extract_cloud_file(name, &bytes) {
        Some(result) => result.map(Some),
        None => Ok(None),
    }
}
