//! Windows Jump List parsing.
//!
//! Two file families are handled:
//!
//! * AutomaticDestinations (`*.automaticDestinations-ms`): an OLE compound
//!   file (see [`crate::ole`]) holding a `DestList` stream and one numbered
//!   stream per entry (`"1"`, `"2"`, ... `"a"`, ...), each a shell link (see
//!   [`crate::lnk`]). The `DestList` entries are stored in most-recently-used
//!   order and carry the last access FILETIME, pin status, hostname and the
//!   path of the entry; a numbered stream is matched to an entry by the
//!   entry number in the `DestList` record.
//! * CustomDestinations (`*.customDestinations-ms`): a flat file. This crate
//!   reads a five-byte magic (0xABCDEF1234, on disk `AB CD EF 12 34`), a
//!   32-bit format version, a 32-bit entry count, then per entry a 32-bit byte
//!   size followed by that many bytes of shell link.
//!
//! `DestList` versions 1 (the Windows 7 layout) and 3/4 (the Windows 10
//! extended layout, which inserts a 16-byte block before the path and pads
//! each entry) are supported. Other versions are read with the extended
//! layout and reported unchanged, since the version field is not
//! authoritative in practice.
//!
//! Every size and offset is bounds-checked and every string is capped, so a
//! truncated or hostile file yields a [`JumpListError`] or a warning instead
//! of a panic. A malformed shell link stream is kept as an entry with a
//! warning rather than failing the whole list.

use std::fmt;

use crate::encoding::TextEncoding;
use crate::lnk::{self, ShellLink};
use crate::ole::{self, CompoundFile};

/// The most entries a single Jump List yields.
pub const MAX_ENTRIES: usize = 4096;
/// The most characters kept from one string field.
pub const MAX_STRING_CHARS: usize = 4096;
/// Size of the `DestList` header.
pub const DESTLIST_HEADER_SIZE: usize = 32;
/// Fixed bytes in a version 1 `DestList` entry before its path.
pub const DESTLIST_V1_PREFIX: usize = 114;
/// Fixed bytes in a version 2+ `DestList` entry before its path.
pub const DESTLIST_V2_PREFIX: usize = 130;
/// Alignment bytes after a version 2+ `DestList` entry path.
pub const DESTLIST_V2_TRAILING: usize = 4;
/// `PinStatus` value meaning the entry is not pinned.
pub const PIN_STATUS_UNPINNED: i32 = -1;
/// Magic of a CustomDestinations file: 0xABCDEF1234 as five bytes.
pub const CUSTOM_MAGIC: [u8; 5] = [0xAB, 0xCD, 0xEF, 0x12, 0x34];
/// The CustomDestinations format version this parser knows.
pub const CUSTOM_FORMAT_VERSION: u32 = 1;

/// Which Jump List family the bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JumpListKind {
    /// An OLE compound file with a `DestList` and numbered shell link streams.
    AutomaticDestinations,
    /// A flat CustomDestinations file.
    CustomDestinations,
}

impl JumpListKind {
    /// A human-readable label for the kind.
    pub fn label(self) -> &'static str {
        match self {
            Self::AutomaticDestinations => "AutomaticDestinations",
            Self::CustomDestinations => "CustomDestinations",
        }
    }
}

/// Errors returned for input that is not a Jump List at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JumpListError {
    /// The input is empty.
    Empty,
    /// The input is neither a compound file nor a CustomDestinations file.
    BadMagic,
    /// The OLE compound file could not be parsed.
    Ole(ole::OleError),
    /// The input ended before a fixed field could be read.
    Truncated {
        context: &'static str,
        needed: usize,
        available: usize,
    },
}

impl From<ole::OleError> for JumpListError {
    fn from(error: ole::OleError) -> Self {
        Self::Ole(error)
    }
}

impl fmt::Display for JumpListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "the input is empty"),
            Self::BadMagic => write!(
                f,
                "not a Jump List: neither a compound file nor CustomDestinations"
            ),
            Self::Ole(error) => write!(f, "compound file: {error}"),
            Self::Truncated {
                context,
                needed,
                available,
            } => write!(
                f,
                "truncated {context}: need {needed} bytes, {available} available"
            ),
        }
    }
}

impl std::error::Error for JumpListError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ole(error) => Some(error),
            _ => None,
        }
    }
}

/// One Jump List entry: DestList metadata merged with the shell link it names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JumpEntry {
    /// Display name: the shell link's NameString, else the path's last
    /// component, else the stream name.
    pub name: String,
    /// Target path from the shell link (LinkInfo or relative path), falling
    /// back to the `DestList` path when the shell link cannot be parsed.
    pub target: Option<String>,
    /// Command line arguments from the shell link.
    pub arguments: Option<String>,
    /// Working directory from the shell link.
    pub working_dir: Option<String>,
    /// 1-based position in MRU order; 1 is the most recently used.
    pub mru_rank: u32,
    /// Whether the entry is pinned.
    pub pinned: bool,
    /// Last access time as Unix seconds, from the `DestList` FILETIME.
    pub accessed: Option<i64>,
    /// NetBIOS name of the host that recorded the entry (empty when unknown).
    pub hostname: String,
}

/// The fixed 32-byte header of a `DestList` stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DestListHeader {
    /// Format version: 1 is the Windows 7 layout, 2 and later the extended
    /// one.
    pub version: u32,
    /// Number of entries the header claims, before the parser's cap.
    pub entry_count: u32,
    /// Number of pinned entries the header claims.
    pub pinned_count: u32,
    /// Last entry number assigned, as stored at offset 16.
    pub last_entry_number: u32,
}

/// A parsed Jump List.
#[derive(Clone, Debug)]
pub struct JumpList {
    kind: JumpListKind,
    entries: Vec<JumpEntry>,
    dest_list_header: Option<DestListHeader>,
    warnings: Vec<String>,
}

impl JumpList {
    /// Parse an AutomaticDestinations or CustomDestinations file, detecting
    /// which by its signature.
    pub fn parse(bytes: &[u8]) -> Result<JumpList, JumpListError> {
        if bytes.is_empty() {
            return Err(JumpListError::Empty);
        }
        if bytes.starts_with(&ole::SIGNATURE) {
            return Self::parse_automatic(bytes);
        }
        if bytes.starts_with(&CUSTOM_MAGIC) {
            return Self::parse_custom(bytes);
        }
        Err(JumpListError::BadMagic)
    }

    fn parse_automatic(bytes: &[u8]) -> Result<JumpList, JumpListError> {
        let compound = CompoundFile::parse(bytes)?;
        let mut warnings = Vec::new();
        let (dest_list_header, dest_entries) = match compound.stream("DestList") {
            Some(data) => parse_dest_list(data, &mut warnings),
            None => {
                warnings.push("no DestList stream".to_string());
                (None, Vec::new())
            }
        };

        let mut streams: Vec<(u32, &str, &[u8])> = compound
            .entries()
            .iter()
            .filter(|entry| entry.is_stream())
            .filter_map(|entry| {
                numbered_stream(&entry.name)
                    .map(|number| (number, entry.name.as_str(), entry.data()))
            })
            .collect();
        streams.sort_by_key(|(number, _, _)| *number);
        streams.dedup_by_key(|(number, _, _)| *number);

        let mut entries: Vec<JumpEntry> = Vec::new();
        let mut used = vec![false; streams.len()];
        for dest in dest_entries {
            if entries.len() >= MAX_ENTRIES {
                warnings.push(format!("entry limit {MAX_ENTRIES} reached"));
                break;
            }
            let mut entry = JumpEntry {
                mru_rank: dest.mru_rank,
                pinned: dest.pinned,
                accessed: dest.accessed,
                hostname: dest.hostname,
                ..JumpEntry::default()
            };
            let stream_index = streams
                .iter()
                .position(|(number, _, _)| *number == dest.entry_number);
            let mut stream_name = None;
            if let Some(index) = stream_index {
                used[index] = true;
                let (_, name, data) = streams[index];
                stream_name = Some(name);
                match ShellLink::parse(data) {
                    Ok(link) => apply_link(&mut entry, &link),
                    Err(error) => warnings.push(format!("stream {name}: {error}")),
                }
            }
            if entry.name.is_empty() {
                entry.name = path_name(&dest.path);
            }
            if entry.name.is_empty() {
                entry.name = match stream_name {
                    Some(name) => format!("stream {name}"),
                    None => format!("entry {}", entry.mru_rank),
                };
            }
            if entry.target.is_none() && !dest.path.is_empty() {
                entry.target = Some(cap_string(&dest.path));
            }
            entries.push(entry);
        }

        for (index, (_, stream_name, data)) in streams.iter().enumerate() {
            if used[index] {
                continue;
            }
            if entries.len() >= MAX_ENTRIES {
                warnings.push(format!("entry limit {MAX_ENTRIES} reached"));
                break;
            }
            let mut entry = JumpEntry {
                name: format!("stream {stream_name}"),
                mru_rank: entries.len() as u32 + 1,
                ..JumpEntry::default()
            };
            match ShellLink::parse(data) {
                Ok(link) => apply_link(&mut entry, &link),
                Err(error) => warnings.push(format!("stream {stream_name}: {error}")),
            }
            entries.push(entry);
        }

        if entries.is_empty() && warnings.is_empty() {
            warnings.push("no DestList or numbered streams".to_string());
        }

        Ok(JumpList {
            kind: JumpListKind::AutomaticDestinations,
            entries,
            dest_list_header,
            warnings,
        })
    }

    fn parse_custom(bytes: &[u8]) -> Result<JumpList, JumpListError> {
        const HEADER_SIZE: usize = CUSTOM_MAGIC.len() + 8;
        if bytes.len() < HEADER_SIZE {
            return Err(JumpListError::Truncated {
                context: "CustomDestinations header",
                needed: HEADER_SIZE,
                available: bytes.len(),
            });
        }
        let version = u32_at(bytes, CUSTOM_MAGIC.len()).unwrap_or(0);
        let entry_count = u32_at(bytes, CUSTOM_MAGIC.len() + 4).unwrap_or(0);
        let mut warnings = Vec::new();
        if version != CUSTOM_FORMAT_VERSION {
            warnings.push(format!(
                "CustomDestinations version {version}, expected {CUSTOM_FORMAT_VERSION}"
            ));
        }
        let wanted = (entry_count as usize).min(MAX_ENTRIES);
        if entry_count as usize > MAX_ENTRIES {
            warnings.push(format!(
                "CustomDestinations claims {entry_count} entries, keeping {MAX_ENTRIES}"
            ));
        }
        let mut entries = Vec::new();
        let mut offset = HEADER_SIZE;
        for index in 0..wanted {
            let Some(size) = u32_at(bytes, offset) else {
                warnings.push(format!(
                    "CustomDestinations entry {} is truncated",
                    index + 1
                ));
                break;
            };
            offset += 4;
            let available = bytes.len() - offset;
            let size = size as usize;
            let take = size.min(available);
            if take == 0 {
                warnings.push(format!("CustomDestinations entry {} is empty", index + 1));
                break;
            }
            if size > available {
                warnings.push(format!(
                    "CustomDestinations entry {} claims {size} bytes, {available} available",
                    index + 1
                ));
            }
            let mut entry = JumpEntry {
                name: format!("entry {}", index + 1),
                mru_rank: index as u32 + 1,
                ..JumpEntry::default()
            };
            match ShellLink::parse(&bytes[offset..offset + take]) {
                Ok(link) => apply_link(&mut entry, &link),
                Err(error) => warnings.push(format!("entry {}: {error}", index + 1)),
            }
            entries.push(entry);
            offset += take;
            if size > available {
                break;
            }
        }
        Ok(JumpList {
            kind: JumpListKind::CustomDestinations,
            entries,
            dest_list_header: None,
            warnings,
        })
    }

    /// Which family the parsed file belongs to.
    pub fn kind(&self) -> JumpListKind {
        self.kind
    }

    /// The entries, in MRU order when the file records one.
    pub fn entries(&self) -> &[JumpEntry] {
        &self.entries
    }

    /// The `DestList` format version, `None` for CustomDestinations or a
    /// missing/empty `DestList` stream.
    pub fn dest_list_version(&self) -> Option<u32> {
        self.dest_list_header.map(|header| header.version)
    }

    /// The `DestList` header fields, when a `DestList` stream was read.
    pub fn dest_list_header(&self) -> Option<DestListHeader> {
        self.dest_list_header
    }

    /// Non-fatal problems found while parsing: malformed shell link streams,
    /// truncated `DestList` records, capped counts.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The first entry whose target matches `target`, ASCII case-insensitively.
    pub fn by_target(&self, target: &str) -> Option<&JumpEntry> {
        self.entries.iter().find(|entry| {
            entry
                .target
                .as_deref()
                .is_some_and(|value| value.eq_ignore_ascii_case(target))
        })
    }
}

/// One parsed `DestList` record.
struct DestListEntry {
    entry_number: u32,
    hostname: String,
    accessed: Option<i64>,
    pinned: bool,
    path: String,
    mru_rank: u32,
}

/// Parse the `DestList` stream: its header, then the entries in MRU order.
fn parse_dest_list(
    data: &[u8],
    warnings: &mut Vec<String>,
) -> (Option<DestListHeader>, Vec<DestListEntry>) {
    if data.len() < DESTLIST_HEADER_SIZE {
        warnings.push(format!(
            "DestList is {} bytes, shorter than its {DESTLIST_HEADER_SIZE}-byte header",
            data.len()
        ));
    }
    let Some(version) = u32_at(data, 0) else {
        return (None, Vec::new());
    };
    let header = DestListHeader {
        version,
        entry_count: u32_at(data, 4).unwrap_or(0),
        pinned_count: u32_at(data, 8).unwrap_or(0),
        last_entry_number: u32_at(data, 16).unwrap_or(0),
    };
    let entry_count = header.entry_count;
    let extended = version != 1;
    let prefix = if extended {
        DESTLIST_V2_PREFIX
    } else {
        DESTLIST_V1_PREFIX
    };
    let wanted = (entry_count as usize).min(MAX_ENTRIES);
    if entry_count as usize > MAX_ENTRIES {
        warnings.push(format!(
            "DestList claims {entry_count} entries, keeping {MAX_ENTRIES}"
        ));
    }
    let mut entries = Vec::new();
    let mut offset = DESTLIST_HEADER_SIZE;
    for index in 0..wanted {
        if data.len().saturating_sub(offset) < prefix {
            warnings.push(format!("DestList truncated at entry {}", index + 1));
            break;
        }
        let hostname = hostname_at(data, offset.saturating_add(72));
        let entry_number = u32_at(data, offset.saturating_add(88)).unwrap_or(0);
        let accessed = u64_at(data, offset.saturating_add(100)).and_then(lnk::filetime_to_unix);
        let pin_status = u32_at(data, offset.saturating_add(108)).unwrap_or(0) as i32;
        let path_size = u16_at(data, offset.saturating_add(prefix - 2)).unwrap_or(0) as usize;
        let path_start = offset.saturating_add(prefix);
        let path_units = path_size
            .min(MAX_STRING_CHARS)
            .min(data.len().saturating_sub(path_start) / 2);
        let path = TextEncoding::Utf16Le.decode(&data[path_start..path_start + path_units * 2]);
        let path = path.trim_end_matches('\0');
        if path_size > path_units {
            warnings.push(format!(
                "DestList entry {} path truncated from {path_size} to {path_units} characters",
                index + 1
            ));
        }
        entries.push(DestListEntry {
            entry_number,
            hostname,
            accessed,
            pinned: pin_status >= 0,
            path: path.to_string(),
            mru_rank: index as u32 + 1,
        });
        if path_size > path_units {
            break;
        }
        let mut next = path_start + path_units * 2;
        if extended {
            let remaining = data.len().saturating_sub(next);
            next += remaining.min(DESTLIST_V2_TRAILING);
        }
        if next <= offset {
            break;
        }
        offset = next;
        if offset >= data.len() {
            break;
        }
    }
    (Some(header), entries)
}

/// Merge a parsed shell link into an entry.
fn apply_link(entry: &mut JumpEntry, link: &ShellLink) {
    if let Some(name) = link.name().filter(|name| !name.is_empty()) {
        entry.name = cap_string(name);
    }
    if let Some(target) = link_target(link) {
        entry.target = Some(cap_string(&target));
    }
    if let Some(arguments) = link.arguments() {
        entry.arguments = Some(cap_string(arguments));
    }
    if let Some(working_dir) = link.working_dir() {
        entry.working_dir = Some(cap_string(working_dir));
    }
}

/// The target path of a shell link: LinkInfo's base path plus suffix (local or
/// network), or else the relative path.
fn link_target(link: &ShellLink) -> Option<String> {
    if let Some(info) = &link.link_info {
        let base = info
            .local_base_path_unicode
            .as_deref()
            .or(info.local_base_path.as_deref());
        let suffix = info
            .common_path_suffix_unicode
            .as_deref()
            .or(info.common_path_suffix.as_deref());
        if let Some(base) = base.filter(|base| !base.is_empty()) {
            return Some(join_path(base, suffix.unwrap_or("")));
        }
        if let Some(network) = &info.common_network_relative_link {
            let name = network
                .net_name_unicode
                .as_deref()
                .or(network.net_name.as_deref());
            if let Some(name) = name.filter(|name| !name.is_empty()) {
                return Some(join_path(name, suffix.unwrap_or("")));
            }
        }
    }
    link.relative_path()
        .filter(|path| !path.is_empty())
        .map(str::to_string)
}

fn join_path(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        return base.to_string();
    }
    let mut path = base.to_string();
    if !path.ends_with(['\\', '/']) && !suffix.starts_with(['\\', '/']) {
        path.push('\\');
    }
    path.push_str(suffix);
    path
}

/// The last component of a Windows or Unix path.
fn path_name(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    cap_string(if name.is_empty() { path } else { name })
}

/// A stream name that is a hexadecimal number (`"1"`, `"2"`, `"1a"`).
fn numbered_stream(name: &str) -> Option<u32> {
    if name.is_empty() || name.len() > 8 {
        return None;
    }
    let mut value: u32 = 0;
    for (index, c) in name.chars().enumerate() {
        let digit = c.to_digit(16)?;
        if index == 0 && digit == 0 {
            return None;
        }
        value = value.checked_mul(16)?.checked_add(digit)?;
    }
    Some(value)
}

fn cap_string(text: &str) -> String {
    if text.chars().count() <= MAX_STRING_CHARS {
        return text.to_string();
    }
    text.chars().take(MAX_STRING_CHARS).collect()
}

/// The 16-byte NUL-padded hostname field.
fn hostname_at(data: &[u8], offset: usize) -> String {
    let Some(bytes) = data.get(offset..offset.saturating_add(16)) else {
        return String::new();
    };
    let len = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    TextEncoding::Windows1252.decode(&bytes[..len])
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
