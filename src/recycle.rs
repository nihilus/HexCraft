//! Windows Recycle Bin parsing.
//!
//! A deleted item is described by a `$I` metadata file (original path, size
//! and deletion time) and a `$R` file holding the content. Version 1 metadata
//! (Vista/7 style) ends with a UTF-16 path, either variable length or a fixed
//! NUL-padded field; version 2 (Windows 8, 10 and 11) prefixes the path with
//! its length in UTF-16 code units. A pre-Vista bin instead keeps an `INFO2`
//! index whose records the [`crate::legacy`] parser reads; its content files
//! are named `<drive letter><index>.<extension>`.
//!
//! [`deleted_items`] reads a whole bin directory into [`RecycleItem`]s, and
//! [`list_by_original_path`], [`recover_by_original_path`] and
//! [`delete_by_original_path`] find, restore and remove items by the path
//! they had before deletion. A standalone `$I` file, without its `$R`, is
//! read by [`RecycleItem::parse_file`] or parsed from bytes by
//! [`RecycleItem::parse`] with no content.
//!
//! Every field is bounds-checked and every length is capped, so truncated or
//! hostile metadata returns a [`RecycleError`] instead of panicking.

use crate::encoding::TextEncoding;
use crate::legacy::{self, LegacyError};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Largest amount of `$R` content kept in [`RecycleItem::content`].
pub const MAX_CONTENT_SIZE: usize = 64 * 1024 * 1024;

/// Longest path field accepted, in UTF-16 code units: the Windows extended
/// path limit is 32,767 characters.
pub const MAX_PATH_UNITS: usize = 32_768;

/// Most items read from one bin directory.
const MAX_ITEMS: usize = 65_536;

/// Largest `$I` metadata file read.
const MAX_METADATA_SIZE: usize = 1024 * 1024;

/// Name of the pre-Vista Recycle Bin index file.
pub const INFO2_NAME: &str = "INFO2";

const HEADER_SIZE: usize = 24;
const VERSION_1: u64 = 1;
const VERSION_2: u64 = 2;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;
const SECONDS_PER_DAY: i64 = 86_400;

/// Errors returned for malformed or truncated metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecycleError {
    /// The metadata ended before a field could be read.
    Truncated {
        field: &'static str,
        needed: usize,
        available: usize,
    },
    /// The version is neither 1 nor 2.
    BadVersion(u64),
    /// A version 2 path length needs more bytes than the metadata holds.
    PathLengthExceedsData {
        declared: usize,
        needed: usize,
        available: usize,
    },
    /// A path field is longer than a Windows path can be.
    PathTooLong { declared: usize, limit: usize },
    /// The legacy INFO2 index could not be parsed.
    Info2(LegacyError),
}

impl fmt::Display for RecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecycleError::Truncated {
                field,
                needed,
                available,
            } => write!(
                f,
                "truncated {field}: need {needed} bytes, {available} available"
            ),
            RecycleError::BadVersion(version) => {
                write!(f, "unsupported $I version {version} (expected 1 or 2)")
            }
            RecycleError::PathLengthExceedsData {
                declared,
                needed,
                available,
            } => write!(
                f,
                "path length {declared} characters needs {needed} bytes, {available} available"
            ),
            RecycleError::PathTooLong { declared, limit } => {
                write!(
                    f,
                    "path length {declared} characters exceeds the {limit} limit"
                )
            }
            RecycleError::Info2(error) => write!(f, "bad INFO2 index: {error}"),
        }
    }
}

impl std::error::Error for RecycleError {}

impl From<LegacyError> for RecycleError {
    fn from(error: LegacyError) -> Self {
        Self::Info2(error)
    }
}

/// A deleted item described by one `$I` file and, when present, its `$R`
/// content file, or by one record of a legacy INFO2 index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecycleItem {
    /// `$I` format version: 1 (Vista/7 style) or 2 (Windows 10 and later);
    /// 0 for a legacy INFO2 record.
    pub version: u64,
    /// The path the item had before deletion, with Windows separators.
    pub original_path: String,
    /// The original size recorded in the metadata, in bytes.
    pub size: u64,
    /// Deletion time as Unix seconds.
    pub deleted: i64,
    /// Whether the item was a directory.
    pub is_directory: bool,
    /// The `$R` content, capped at [`MAX_CONTENT_SIZE`]; `None` when the
    /// content file is missing or is a directory.
    pub content: Option<Vec<u8>>,
    /// The `$R` file name when known; empty when parsing raw metadata.
    pub r_name: String,
}

impl RecycleItem {
    /// Parse `$I` metadata, attaching `r_bytes` as the content when given.
    pub fn parse(i_bytes: &[u8], r_bytes: Option<&[u8]>) -> Result<RecycleItem, RecycleError> {
        let version = read_u64(i_bytes, 0, "version")?;
        if version != VERSION_1 && version != VERSION_2 {
            return Err(RecycleError::BadVersion(version));
        }
        let size = read_u64(i_bytes, 8, "original size")?;
        let filetime = read_u64(i_bytes, 16, "deletion time")?;
        let original_path = if version == VERSION_1 {
            let path_bytes = i_bytes.get(HEADER_SIZE..).unwrap_or_default();
            let units = path_bytes.len() / 2;
            if units > MAX_PATH_UNITS {
                return Err(RecycleError::PathTooLong {
                    declared: units,
                    limit: MAX_PATH_UNITS,
                });
            }
            decode_path(path_bytes)
        } else {
            decode_path_v2(i_bytes)?
        };
        let content = r_bytes.map(|bytes| bytes[..bytes.len().min(MAX_CONTENT_SIZE)].to_vec());
        Ok(RecycleItem {
            version,
            is_directory: original_path.ends_with('\\') || original_path.ends_with('/'),
            original_path,
            size,
            deleted: filetime_to_unix(filetime),
            content,
            r_name: String::new(),
        })
    }

    /// Parse `$I` metadata on its own, without looking for its `$R` content.
    pub fn parse_metadata(i_bytes: &[u8]) -> Result<RecycleItem, RecycleError> {
        Self::parse(i_bytes, None)
    }

    /// Read and parse one standalone `$I` metadata file, without its `$R`.
    ///
    /// A file that is not valid metadata is reported as an
    /// [`io::ErrorKind::InvalidData`] error naming the file.
    pub fn parse_file(path: &Path) -> io::Result<RecycleItem> {
        let bytes = read_capped(path, MAX_METADATA_SIZE)?;
        Self::parse(&bytes, None).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        })
    }

    /// Read and parse a legacy INFO2 index file into items, without their
    /// content files.
    pub fn parse_info2_file(path: &Path) -> io::Result<Vec<RecycleItem>> {
        let bytes = read_capped(path, MAX_CONTENT_SIZE)?;
        Self::parse_info2(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        })
    }

    /// Parse a legacy INFO2 index into items, without their content files.
    pub fn parse_info2(bytes: &[u8]) -> Result<Vec<RecycleItem>, RecycleError> {
        Ok(legacy::parse_info2(bytes)?
            .entries
            .into_iter()
            .map(item_from_info2)
            .collect())
    }

    /// Whether the `$R` content is attached.
    pub fn has_content(&self) -> bool {
        self.content.is_some()
    }

    /// Length of the attached content in bytes; zero without content.
    pub fn content_len(&self) -> usize {
        self.content.as_ref().map(Vec::len).unwrap_or(0)
    }

    /// Write the attached content below `target`, named by the original
    /// name, and return the file written. Without content nothing is
    /// written and `None` is returned.
    pub fn recover(&self, target: &Path) -> io::Result<Option<PathBuf>> {
        let Some(content) = &self.content else {
            return Ok(None);
        };
        fs::create_dir_all(target)?;
        let path = unique_path(target.join(safe_file_name(self, 0)), &mut HashSet::new());
        fs::write(&path, content)?;
        Ok(Some(path))
    }

    /// Whether the item came from a legacy INFO2 record.
    pub fn is_info2(&self) -> bool {
        self.version == 0
    }

    /// The last component of [`Self::original_path`], for `\` and `/`
    /// separators alike.
    pub fn original_name(&self) -> &str {
        self.original_path
            .rsplit(['\\', '/'])
            .find(|part| !part.is_empty())
            .unwrap_or("")
    }

    /// The deletion time as `YYYY-MM-DD HH:MM:SS UTC`.
    pub fn deleted_utc(&self) -> String {
        format_unix_utc(self.deleted)
    }
}

/// Read every deleted item in a bin `directory`: `$I`/`$R` pairs (paired
/// case-insensitively) and, when an `INFO2` index is present, its legacy
/// records paired with their `<drive letter><index>.<extension>` files.
///
/// INFO2 items come first, in record order, then `$I` items in
/// case-insensitive `$I` name order. Orphan `$R` files (content without
/// metadata) are skipped with a warning. `$I` files without `$R` are still
/// reported, with `content` set to `None`.
pub fn deleted_items(directory: &Path) -> io::Result<Vec<RecycleItem>> {
    Ok(scan(directory, true)?
        .into_iter()
        .map(|entry| entry.item)
        .collect())
}

/// One item found in a bin directory, with the files it was read from.
struct BinEntry {
    item: RecycleItem,
    /// The `$I` metadata file; `None` for an INFO2 record.
    metadata_path: Option<PathBuf>,
    /// The `$R` content file or the legacy content file.
    content_path: Option<PathBuf>,
}

/// Scan a bin directory. With `load_content` the content of every item is
/// read; otherwise the content files are only located.
fn scan(directory: &Path, load_content: bool) -> io::Result<Vec<BinEntry>> {
    let mut metadata_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut content_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut legacy_content: BTreeMap<(char, u32), PathBuf> = BTreeMap::new();
    let mut info2_path: Option<PathBuf> = None;

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case(INFO2_NAME) {
            if !entry.file_type()?.is_dir() {
                info2_path = Some(entry.path());
            }
            continue;
        }
        if let Some((is_metadata, key)) = recycle_key(&name) {
            if is_metadata {
                if entry.file_type()?.is_dir() {
                    continue;
                }
                if metadata_files.len() >= MAX_ITEMS {
                    continue;
                }
                metadata_files.insert(key, entry.path());
            } else {
                if content_files.len() >= MAX_ITEMS {
                    continue;
                }
                content_files.insert(key, entry.path());
            }
        } else if !name.starts_with('$')
            && let Some(key) = legacy_content_key(&name)
        {
            if legacy_content.len() >= MAX_ITEMS {
                continue;
            }
            legacy_content.insert(key, entry.path());
        }
    }

    let mut entries = Vec::new();
    if let Some(info2_path) = &info2_path {
        let bytes = fs::read(info2_path)?;
        let info2 = legacy::parse_info2(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", info2_path.display()),
            )
        })?;
        let mut used: HashSet<(char, u32)> = HashSet::new();
        for record in info2.entries {
            let key = drive_letter(record.drive).map(|drive| (drive, record.index));
            let content_path = key.and_then(|key| legacy_content.get(&key).cloned());
            if let Some(key) = key {
                used.insert(key);
            }
            let mut item = item_from_info2(record);
            if let Some(path) = &content_path {
                item.r_name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let is_directory = fs::metadata(path)?.is_dir();
                item.is_directory |= is_directory;
                if load_content && !is_directory {
                    item.content = Some(read_capped(path, MAX_CONTENT_SIZE)?);
                }
            }
            entries.push(BinEntry {
                item,
                metadata_path: None,
                content_path,
            });
        }
    }

    for (key, i_path) in &metadata_files {
        let r_path = content_files.get(key);
        let i_bytes = read_capped(i_path, MAX_METADATA_SIZE)?;
        let (r_bytes, r_is_directory) = match r_path {
            Some(path) if fs::metadata(path)?.is_dir() => (None, true),
            Some(path) if load_content => (Some(read_capped(path, MAX_CONTENT_SIZE)?), false),
            Some(_) => (None, false),
            None => (None, false),
        };
        let mut item = RecycleItem::parse(&i_bytes, r_bytes.as_deref()).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", i_path.display()),
            )
        })?;
        item.r_name = r_path
            .and_then(|path| path.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        item.is_directory |= r_is_directory;
        entries.push(BinEntry {
            item,
            metadata_path: Some(i_path.clone()),
            content_path: r_path.cloned(),
        });
    }

    Ok(entries)
}

/// Whether a stored original path refers to `query`.
///
/// Separators are normalised (`/` counts as `\`), case is ignored, a trailing
/// separator is dropped, and a query shorter than the stored path matches on
/// whole trailing components: `report.docx` matches
/// `C:\Users\analyst\Desktop\report.docx`.
pub fn original_path_matches(stored: &str, query: &str) -> bool {
    let stored = normalize_path(stored);
    let query = normalize_path(query);
    if query.is_empty() {
        return false;
    }
    stored == query || stored.ends_with(&format!("\\{query}"))
}

/// The items whose original path matches `query`.
pub fn find_by_original_path<'a>(items: &'a [RecycleItem], query: &str) -> Vec<&'a RecycleItem> {
    items
        .iter()
        .filter(|item| original_path_matches(&item.original_path, query))
        .collect()
}

/// The items in a bin directory whose original path matches `query`,
/// without reading their content.
pub fn list_by_original_path(directory: &Path, query: &str) -> io::Result<Vec<RecycleItem>> {
    Ok(scan(directory, false)?
        .into_iter()
        .map(|entry| entry.item)
        .filter(|item| original_path_matches(&item.original_path, query))
        .collect())
}

/// Recover the content of every matching item below `target`, named by the
/// original name with collisions numbered. Directories and items without
/// content are skipped. Returns the files written.
pub fn recover_by_original_path(
    directory: &Path,
    query: &str,
    target: &Path,
) -> io::Result<Vec<PathBuf>> {
    let matching: Vec<BinEntry> = scan(directory, true)?
        .into_iter()
        .filter(|entry| original_path_matches(&entry.item.original_path, query))
        .collect();
    if matching.is_empty() {
        return Ok(Vec::new());
    }
    fs::create_dir_all(target)?;
    let mut used = HashSet::new();
    let mut written = Vec::new();
    for (ordinal, entry) in matching.iter().enumerate() {
        let Some(content) = &entry.item.content else {
            continue;
        };
        let path = unique_path(target.join(safe_file_name(&entry.item, ordinal)), &mut used);
        fs::write(&path, content)?;
        used.insert(path.clone());
        written.push(path);
    }
    Ok(written)
}

/// Delete the files behind every matching item: the `$I`/`$R` pair for a
/// `$I` item, the content file for an INFO2 record (the INFO2 index itself is
/// left alone). Returns how many items had files removed.
pub fn delete_by_original_path(directory: &Path, query: &str) -> io::Result<usize> {
    let matching: Vec<BinEntry> = scan(directory, false)?
        .into_iter()
        .filter(|entry| original_path_matches(&entry.item.original_path, query))
        .collect();
    let mut removed = 0;
    for entry in matching {
        let mut gone = false;
        if let Some(path) = &entry.metadata_path {
            gone |= remove_path(path)?;
        }
        if let Some(path) = &entry.content_path {
            gone |= remove_path(path)?;
        }
        if gone {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Remove a file or directory tree; a path that is already gone is not an
/// error. Returns whether anything was removed.
fn remove_path(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path).map(|()| true),
        Ok(_) => fs::remove_file(path).map(|()| true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether `name` is a `$I` (metadata) or `$R` (content) file, with the
/// case-insensitive suffix that pairs the two.
fn recycle_key(name: &str) -> Option<(bool, String)> {
    let bytes = name.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' {
        return None;
    }
    let is_metadata = match bytes[1] {
        b'i' | b'I' => true,
        b'r' | b'R' => false,
        _ => return None,
    };
    Some((is_metadata, name.get(2..).unwrap_or("").to_lowercase()))
}

/// The `$R` name that pairs with a `$I` name, keeping the suffix as stored:
/// `$IABCD.txt` pairs with `$RABCD.txt`. `None` when `i_name` is not a `$I`
/// name.
pub fn paired_r_name(i_name: &str) -> Option<String> {
    let bytes = i_name.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' || !matches!(bytes[1], b'i' | b'I') {
        return None;
    }
    Some(format!("$R{}", &i_name[2..]))
}

fn read_capped(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut reader = fs::File::open(path)?.take(limit as u64);
    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    Ok(data)
}

fn decode_path_v2(i_bytes: &[u8]) -> Result<String, RecycleError> {
    let declared = read_u32(i_bytes, HEADER_SIZE, "path length")? as usize;
    let available = i_bytes.len().saturating_sub(HEADER_SIZE + 4);
    let needed = declared
        .checked_mul(2)
        .ok_or(RecycleError::PathLengthExceedsData {
            declared,
            needed: usize::MAX,
            available,
        })?;
    let start = HEADER_SIZE + 4;
    let end = start
        .checked_add(needed)
        .ok_or(RecycleError::PathLengthExceedsData {
            declared,
            needed,
            available,
        })?;
    let path_bytes = i_bytes
        .get(start..end)
        .ok_or(RecycleError::PathLengthExceedsData {
            declared,
            needed,
            available,
        })?;
    if declared > MAX_PATH_UNITS {
        return Err(RecycleError::PathTooLong {
            declared,
            limit: MAX_PATH_UNITS,
        });
    }
    Ok(decode_path(path_bytes))
}

/// Decode a UTF-16LE path, stopping at the first NUL unit so fixed-size
/// NUL-padded fields and variable-length fields read alike. An odd trailing
/// byte is ignored.
fn decode_path(bytes: &[u8]) -> String {
    let even = bytes.len() & !1;
    let end = (0..even)
        .step_by(2)
        .find(|&index| bytes[index] == 0 && bytes[index + 1] == 0)
        .unwrap_or(even);
    TextEncoding::Utf16Le.decode(&bytes[..end])
}

fn filetime_to_unix(filetime: u64) -> i64 {
    (filetime / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS
}

fn field<'a>(
    bytes: &'a [u8],
    offset: usize,
    len: usize,
    name: &'static str,
) -> Result<&'a [u8], RecycleError> {
    let end = offset.checked_add(len).ok_or(RecycleError::Truncated {
        field: name,
        needed: usize::MAX,
        available: bytes.len(),
    })?;
    bytes.get(offset..end).ok_or(RecycleError::Truncated {
        field: name,
        needed: end,
        available: bytes.len(),
    })
}

fn read_u32(bytes: &[u8], offset: usize, name: &'static str) -> Result<u32, RecycleError> {
    let mut value = [0u8; 4];
    value.copy_from_slice(field(bytes, offset, 4, name)?);
    Ok(u32::from_le_bytes(value))
}

fn read_u64(bytes: &[u8], offset: usize, name: &'static str) -> Result<u64, RecycleError> {
    let mut value = [0u8; 8];
    value.copy_from_slice(field(bytes, offset, 8, name)?);
    Ok(u64::from_le_bytes(value))
}

/// Map an INFO2 record onto an item; the content is attached by the caller.
fn item_from_info2(record: legacy::Info2Entry) -> RecycleItem {
    let is_directory = record.original_path.ends_with('\\') || record.original_path.ends_with('/');
    RecycleItem {
        version: 0,
        original_path: record.original_path,
        size: u64::from(record.file_size),
        deleted: record.deleted,
        is_directory,
        content: None,
        r_name: String::new(),
    }
}

/// The drive number of an INFO2 record as a drive letter: 0 is A:, 2 is C:.
fn drive_letter(drive: u32) -> Option<char> {
    (drive < 26).then(|| char::from(b'A' + drive as u8))
}

/// The drive letter and index a legacy recycled file name encodes: `DC1.txt`
/// is the first deleted file of drive C.
fn legacy_content_key(name: &str) -> Option<(char, u32)> {
    let bytes = name.as_bytes();
    let drive = char::from(*bytes.get(1)?).to_ascii_uppercase();
    if !drive.is_ascii_uppercase() {
        return None;
    }
    let rest = name.get(2..)?;
    let digits = &rest[..rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len())];
    if digits.is_empty() {
        return None;
    }
    Some((drive, digits.parse().ok()?))
}

/// A path with `/` folded into `\`, a trailing separator dropped and ASCII
/// case removed.
fn normalize_path(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// A file name for a recovered item: its original name with characters that
/// are invalid in a file name replaced, or a numbered name when nothing is
/// left.
fn safe_file_name(item: &RecycleItem, ordinal: usize) -> String {
    let name = item.original_name();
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
        format!("recovered-{ordinal:04}")
    } else {
        trimmed.to_string()
    }
}

/// A target path that neither collides with an earlier one nor with an
/// existing file.
fn unique_path(path: PathBuf, used: &mut HashSet<PathBuf>) -> PathBuf {
    if !used.contains(&path) && !path.exists() {
        return path;
    }
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "recovered".to_string());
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

/// Format Unix seconds as `YYYY-MM-DD HH:MM:SS UTC`.
fn format_unix_utc(seconds: i64) -> String {
    let days = seconds.div_euclid(SECONDS_PER_DAY);
    let rest = seconds.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// The civil date of a day count since 1970-01-01, after Howard Hinnant's
/// `civil_from_days`; negative counts are days before 1970.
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
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}
