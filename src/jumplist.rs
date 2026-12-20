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
//! * CustomDestinations (`*.customDestinations-ms`): a flat file. Two
//!   layouts are read. The category layout starts with a 32-bit format
//!   version (2), a category count and a reserved word, then categories
//!   (custom, known or tasks), each ending with the footer signature
//!   `AB FB BF BA`; a category's entries are shell objects, each a 16-byte
//!   class identifier followed by a shell link with no stored length, so a
//!   link runs to the next shell object or its category footer. The older
//!   layout starts with a five-byte magic (0xABCDEF1234, on disk
//!   `AB CD EF 12 34`), a 32-bit format version, a 32-bit entry count, then
//!   per entry a 32-bit byte size followed by that many bytes of shell link.
//!
//! `DestList` versions 1 (the Windows 7 layout) and 3/4 (the Windows 10
//! extended layout, which inserts a 16-byte block before the path and a
//! sized serialized property store after it) are supported. Other versions
//! are read with the extended layout and reported unchanged, since the
//! version field is not authoritative in practice. Records past the header
//! entry count are not live entries: they are surfaced separately as
//! [`DestListRemnant`]s, as is any incomplete trailing slack.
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
/// Bytes in the property-store size field after a version 2+ `DestList`
/// entry path; that many bytes of property store follow the size.
pub const DESTLIST_V2_TRAILING: usize = 4;
/// The most bytes kept from one entry property store or the
/// `DestListPropertyStore` stream.
pub const MAX_PROPERTY_STORE_BYTES: usize = 1024 * 1024;
/// `PinStatus` value meaning the entry is not pinned.
pub const PIN_STATUS_UNPINNED: i32 = -1;
/// Magic of a CustomDestinations file: 0xABCDEF1234 as five bytes.
pub const CUSTOM_MAGIC: [u8; 5] = [0xAB, 0xCD, 0xEF, 0x12, 0x34];
/// The CustomDestinations format version this parser knows.
pub const CUSTOM_FORMAT_VERSION: u32 = 1;
/// Format version of the category-based CustomDestinations layout.
pub const CUSTOM_CATEGORY_FORMAT_VERSION: u32 = 2;
/// Size of the category-based CustomDestinations file header.
pub const CUSTOM_CATEGORY_HEADER_SIZE: usize = 12;
/// Footer signature ending a CustomDestinations category, on disk
/// `AB FB BF BA` (0xBABFFBAB little-endian).
pub const CUSTOM_CATEGORY_FOOTER: [u8; 4] = [0xAB, 0xFB, 0xBF, 0xBA];
/// CustomDestinations category type 0: a named custom category.
pub const CUSTOM_CATEGORY_CUSTOM: u32 = 0;
/// CustomDestinations category type 1: a known category (frequent/recent).
pub const CUSTOM_CATEGORY_KNOWN: u32 = 1;
/// CustomDestinations category type 2: user tasks.
pub const CUSTOM_CATEGORY_TASKS: u32 = 2;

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
#[derive(Clone, Debug, Default, PartialEq)]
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
    /// Hexadecimal stream number named by the `DestList` record at offset
    /// 88, `None` for CustomDestinations entries and orphan streams. Gaps
    /// against [`DestListHeader::last_entry_number`] mark deleted streams.
    pub entry_number: Option<u32>,
    /// Path recorded in the `DestList` record, when it has one. `target`
    /// prefers the shell link's path and only falls back to this one.
    pub dest_path: Option<String>,
    /// Checksum stored at `DestList` entry offset 0.
    pub checksum: Option<u64>,
    /// Volume DROiD (NTFS object identifier GUID), formatted with braces.
    pub volume_droid: Option<String>,
    /// File DROiD (NTFS object identifier GUID), formatted with braces.
    pub file_droid: Option<String>,
    /// Birth volume DROiD, formatted with braces.
    pub volume_birth_droid: Option<String>,
    /// Birth file DROiD, formatted with braces.
    pub file_birth_droid: Option<String>,
    /// Raw `PinStatus` value: -1 is unpinned, 0 or greater is pinned.
    pub pin_status: Option<i32>,
    /// Access-count float stored at `DestList` entry offset 96.
    pub access_count: Option<f32>,
    /// Interaction count at offset 116, present only in version 2+ records.
    pub interaction_count: Option<i32>,
    /// Unix seconds decoded from time-based (version 1) file DROiDs only;
    /// `None` when the DROiD is not a time-based GUID or has no record.
    pub created: Option<i64>,
    /// MAC address carried in a time-based file DROiD, else `None`.
    pub mac_address: Option<String>,
    /// Serialized property store following the path of a version 2+
    /// `DestList` record (empty when its stored size is zero).
    pub dest_list_property_store: Vec<u8>,
    /// Payload of the shell link's PropertyStore extra-data block, when
    /// the link carries one.
    pub link_property_store: Vec<u8>,
    /// Index into [`JumpList::custom_categories`] for category-based
    /// CustomDestinations entries, else `None`.
    pub custom_category_index: Option<usize>,
}

/// The fixed 32-byte header of a `DestList` stream: eight little-endian
/// words. The words at offsets 12, 20 and 28 have no agreed meaning in the
/// format documents and are kept under their reference-parser names.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DestListHeader {
    /// Format version: 1 is the Windows 7 layout, 3 and 4 the Windows 10
    /// extended one.
    pub version: u32,
    /// Number of entries the header claims, before the parser's cap.
    pub entry_count: u32,
    /// Number of pinned entries the header claims.
    pub pinned_count: u32,
    /// Word at offset 12, read as a 32-bit float by reference parsers.
    pub unknown_counter: f32,
    /// Last entry number assigned, as stored at offset 16.
    pub last_entry_number: u32,
    /// Word at offset 20 (empty in the format documents' samples).
    pub unknown1: u32,
    /// Last revision number, as stored at offset 24.
    pub last_revision_number: u32,
    /// Word at offset 28 (empty in the format documents' samples).
    pub unknown2: u32,
}

/// A `DestList` record found past the header entry count, or incomplete
/// trailing slack after the last counted record. Remnants are recovered
/// data, not live entries, so they stand apart from
/// [`JumpList::entries`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DestListRemnant {
    /// Offset of the record in the `DestList` stream.
    pub offset: usize,
    /// Bytes the record occupies; for an incomplete remnant, the bytes
    /// remaining in the stream.
    pub byte_len: usize,
    /// Whether the record was read completely within the stream.
    pub complete: bool,
    /// Stream number at record offset 88, when the prefix was readable.
    pub entry_number: Option<u32>,
    /// Hostname field of the record, when readable.
    pub hostname: String,
    /// Last-access FILETIME as Unix seconds, when readable.
    pub accessed: Option<i64>,
    /// Whether the raw pin status marks the entry pinned.
    pub pinned: bool,
    /// Raw `PinStatus` value, when readable.
    pub pin_status: Option<i32>,
    /// Record path, clamped to what the stream actually holds.
    pub path: String,
}

/// One category of a category-based CustomDestinations file. Entries are
/// flattened into [`JumpList::entries`] in file order; this record says
/// which slice of that list a category contributed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustomCategory {
    /// Category type word: 0 custom, 1 known, 2 tasks (see the
    /// `CUSTOM_CATEGORY_*` constants). Unknown values are kept as stored.
    pub category_type: u32,
    /// Category name, for custom categories.
    pub name: Option<String>,
    /// Category identifier, for known categories: 1 frequent, 2 recent.
    pub known_category_id: Option<u32>,
    /// Entry count the category header claims, for custom and task
    /// categories. Known categories carry no count.
    pub claimed_entry_count: Option<u32>,
    /// Offset of this category's footer signature in the file, `None`
    /// when the file ends without one.
    pub footer_offset: Option<usize>,
    /// Index of this category's first entry in [`JumpList::entries`].
    pub entry_start: usize,
    /// Number of entries this category contributed.
    pub entry_count: usize,
}

/// A parsed Jump List.
#[derive(Clone, Debug)]
pub struct JumpList {
    kind: JumpListKind,
    entries: Vec<JumpEntry>,
    dest_list_header: Option<DestListHeader>,
    dest_list_remnants: Vec<DestListRemnant>,
    dest_list_property_store: Vec<u8>,
    custom_categories: Vec<CustomCategory>,
    custom_category_count: Option<u32>,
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
        if is_custom_category_file(bytes) {
            return Self::parse_custom_categories(bytes);
        }
        Err(JumpListError::BadMagic)
    }

    fn parse_automatic(bytes: &[u8]) -> Result<JumpList, JumpListError> {
        let compound = CompoundFile::parse(bytes)?;
        let mut warnings = Vec::new();
        let (dest_list_header, dest_entries, dest_list_remnants) = match compound.stream("DestList")
        {
            Some(data) => parse_dest_list(data, &mut warnings),
            None => {
                warnings.push("no DestList stream".to_string());
                (None, Vec::new(), Vec::new())
            }
        };
        let dest_list_property_store =
            parse_dest_list_property_store(compound.stream("DestListPropertyStore"), &mut warnings);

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
                entry_number: Some(dest.entry_number),
                dest_path: (!dest.path.is_empty()).then(|| cap_string(&dest.path)),
                checksum: Some(dest.checksum),
                volume_droid: Some(dest.volume_droid),
                file_droid: Some(dest.file_droid),
                volume_birth_droid: Some(dest.volume_birth_droid),
                file_birth_droid: Some(dest.file_birth_droid),
                pin_status: Some(dest.pin_status),
                access_count: Some(dest.access_count),
                interaction_count: dest.interaction_count,
                created: dest.created,
                mac_address: dest.mac_address,
                dest_list_property_store: dest.property_store,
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
            dest_list_remnants,
            dest_list_property_store,
            custom_categories: Vec::new(),
            custom_category_count: None,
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
            dest_list_remnants: Vec::new(),
            dest_list_property_store: Vec::new(),
            custom_categories: Vec::new(),
            custom_category_count: None,
            warnings,
        })
    }

    /// Parse the category-based CustomDestinations layout: a 12-byte file
    /// header, then categories closed by [`CUSTOM_CATEGORY_FOOTER`]. A
    /// category's shell objects have no stored length, so each link runs
    /// to the class identifier of the next shell object (or the footer).
    fn parse_custom_categories(bytes: &[u8]) -> Result<JumpList, JumpListError> {
        if bytes.len() < CUSTOM_CATEGORY_HEADER_SIZE {
            return Err(JumpListError::Truncated {
                context: "CustomDestinations header",
                needed: CUSTOM_CATEGORY_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        let claimed_categories = u32_at(bytes, 4).unwrap_or(0);
        let mut warnings = Vec::new();
        if claimed_categories as usize > MAX_ENTRIES {
            warnings.push(format!(
                "CustomDestinations claims {claimed_categories} categories, keeping {MAX_ENTRIES}"
            ));
        }

        // Split the file at every category footer; a chunk is one category.
        let mut chunks: Vec<(usize, usize, Option<usize>)> = Vec::new();
        let mut chunk_start = 0usize;
        let mut search = 0usize;
        while let Some(footer) = find_bytes(bytes, &CUSTOM_CATEGORY_FOOTER, search) {
            chunks.push((chunk_start, footer, Some(footer)));
            chunk_start = footer + CUSTOM_CATEGORY_FOOTER.len();
            search = chunk_start;
        }
        if chunk_start < bytes.len() && bytes[chunk_start..].iter().any(|&byte| byte != 0) {
            warnings.push(format!(
                "CustomDestinations has {} trailing byte(s) after the final category footer",
                bytes.len() - chunk_start
            ));
        }
        if chunks.is_empty() {
            warnings.push("CustomDestinations has no category footer".to_string());
            chunks.push((0, bytes.len(), None));
        }

        let mut entries = Vec::new();
        let mut categories = Vec::new();
        for (chunk_index, &(start, body_end, footer_offset)) in chunks.iter().enumerate() {
            if categories.len() >= MAX_ENTRIES {
                warnings.push(format!("category limit {MAX_ENTRIES} reached"));
                break;
            }
            let body_start = if chunk_index == 0 {
                CUSTOM_CATEGORY_HEADER_SIZE
            } else {
                start
            };
            let Some(category_type) =
                u32_at(bytes, body_start).filter(|_| body_start.saturating_add(4) <= body_end)
            else {
                warnings.push(format!(
                    "CustomDestinations category {} is too short for its type",
                    chunk_index + 1
                ));
                continue;
            };
            let mut cursor = body_start + 4;
            let mut name = None;
            let mut known_category_id = None;
            let mut claimed_entry_count = None;
            match category_type {
                CUSTOM_CATEGORY_CUSTOM => {
                    if cursor.saturating_add(2) <= body_end {
                        let name_len = u16_at(bytes, cursor).unwrap_or(0) as usize;
                        cursor += 2;
                        let available = body_end.saturating_sub(cursor) / 2;
                        let take = name_len.min(MAX_STRING_CHARS).min(available);
                        if take < name_len {
                            warnings.push(format!(
                                "CustomDestinations category {} name truncated from {name_len} to {take} characters",
                                chunk_index + 1
                            ));
                        }
                        let decoded =
                            TextEncoding::Utf16Le.decode(&bytes[cursor..cursor + take * 2]);
                        name = Some(cap_string(decoded.trim_end_matches('\0')));
                        cursor += take * 2;
                        if take == name_len {
                            claimed_entry_count = u32_at(bytes, cursor)
                                .filter(|_| cursor.saturating_add(4) <= body_end);
                            if claimed_entry_count.is_some() {
                                cursor += 4;
                            }
                        }
                    } else {
                        warnings.push(format!(
                            "CustomDestinations category {} name is truncated",
                            chunk_index + 1
                        ));
                    }
                }
                CUSTOM_CATEGORY_KNOWN => {
                    known_category_id =
                        u32_at(bytes, cursor).filter(|_| cursor.saturating_add(4) <= body_end);
                    if known_category_id.is_some() {
                        cursor += 4;
                    } else {
                        warnings.push(format!(
                            "CustomDestinations category {} identifier is truncated",
                            chunk_index + 1
                        ));
                    }
                }
                CUSTOM_CATEGORY_TASKS => {
                    claimed_entry_count =
                        u32_at(bytes, cursor).filter(|_| cursor.saturating_add(4) <= body_end);
                    if claimed_entry_count.is_some() {
                        cursor += 4;
                    } else {
                        warnings.push(format!(
                            "CustomDestinations category {} entry count is truncated",
                            chunk_index + 1
                        ));
                    }
                }
                other => warnings.push(format!(
                    "CustomDestinations category {} has unknown type {other}",
                    chunk_index + 1
                )),
            }

            let entry_start = entries.len();
            let mut lnk_starts = Vec::new();
            let mut scan = cursor;
            while let Some(found) = find_lnk_header(bytes, scan, body_end) {
                lnk_starts.push(found);
                scan = found + 1;
                if lnk_starts.len() >= MAX_ENTRIES {
                    break;
                }
            }
            for (index, &lnk_start) in lnk_starts.iter().enumerate() {
                if entries.len() >= MAX_ENTRIES {
                    warnings.push(format!("entry limit {MAX_ENTRIES} reached"));
                    break;
                }
                let mut end = body_end;
                if let Some(&next) = lnk_starts.get(index + 1) {
                    end = next;
                    // The next shell object's class identifier is not part
                    // of this link.
                    if next >= lnk::LINK_CLSID.len()
                        && bytes.get(next - lnk::LINK_CLSID.len()..next)
                            == Some(lnk::LINK_CLSID.as_slice())
                    {
                        end = next - lnk::LINK_CLSID.len();
                    }
                }
                if end <= lnk_start {
                    warnings.push(format!(
                        "CustomDestinations entry {} has no link bytes",
                        entries.len() + 1
                    ));
                    continue;
                }
                let mut entry = JumpEntry {
                    name: format!("entry {}", entries.len() + 1),
                    mru_rank: entries.len() as u32 + 1,
                    custom_category_index: Some(categories.len()),
                    ..JumpEntry::default()
                };
                match ShellLink::parse(&bytes[lnk_start..end]) {
                    Ok(link) => apply_link(&mut entry, &link),
                    Err(error) => warnings.push(format!("entry {}: {error}", entry.mru_rank)),
                }
                entries.push(entry);
            }
            categories.push(CustomCategory {
                category_type,
                name,
                known_category_id,
                claimed_entry_count,
                footer_offset,
                entry_start,
                entry_count: entries.len() - entry_start,
            });
        }
        let claimed = claimed_categories as usize;
        if claimed <= MAX_ENTRIES && claimed != categories.len() {
            warnings.push(format!(
                "CustomDestinations header claims {claimed_categories} categories, {} found",
                categories.len()
            ));
        }

        Ok(JumpList {
            kind: JumpListKind::CustomDestinations,
            entries,
            dest_list_header: None,
            dest_list_remnants: Vec::new(),
            dest_list_property_store: Vec::new(),
            custom_categories: categories,
            custom_category_count: Some(claimed_categories),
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

    /// `DestList` records past the header entry count and any incomplete
    /// trailing slack, recovered separately from the live entries.
    pub fn dest_list_remnants(&self) -> &[DestListRemnant] {
        &self.dest_list_remnants
    }

    /// Payload of the `DestListPropertyStore` stream (after its 4-byte
    /// size word), empty when the stream is absent or carries no store.
    pub fn dest_list_property_store(&self) -> &[u8] {
        &self.dest_list_property_store
    }

    /// Categories of a category-based CustomDestinations file, in file
    /// order. Empty for AutomaticDestinations and the legacy layout.
    pub fn custom_categories(&self) -> &[CustomCategory] {
        &self.custom_categories
    }

    /// Category count claimed by a category-based CustomDestinations
    /// header, before the parser's cap. `None` for other layouts.
    pub fn custom_category_count(&self) -> Option<u32> {
        self.custom_category_count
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
    pin_status: i32,
    path: String,
    mru_rank: u32,
    checksum: u64,
    volume_droid: String,
    file_droid: String,
    volume_birth_droid: String,
    file_birth_droid: String,
    access_count: f32,
    interaction_count: Option<i32>,
    created: Option<i64>,
    mac_address: Option<String>,
    property_store: Vec<u8>,
}

/// Parse the `DestList` stream: its header, then the entries in MRU order.
/// Records past the header count, and incomplete trailing slack after
/// them, come back as remnants rather than live entries.
fn parse_dest_list(
    data: &[u8],
    warnings: &mut Vec<String>,
) -> (
    Option<DestListHeader>,
    Vec<DestListEntry>,
    Vec<DestListRemnant>,
) {
    if data.len() < DESTLIST_HEADER_SIZE {
        warnings.push(format!(
            "DestList is {} bytes, shorter than its {DESTLIST_HEADER_SIZE}-byte header",
            data.len()
        ));
    }
    let Some(version) = u32_at(data, 0) else {
        return (None, Vec::new(), Vec::new());
    };
    let header = DestListHeader {
        version,
        entry_count: u32_at(data, 4).unwrap_or(0),
        pinned_count: u32_at(data, 8).unwrap_or(0),
        unknown_counter: f32::from_bits(u32_at(data, 12).unwrap_or(0)),
        last_entry_number: u32_at(data, 16).unwrap_or(0),
        unknown1: u32_at(data, 20).unwrap_or(0),
        last_revision_number: u32_at(data, 24).unwrap_or(0),
        unknown2: u32_at(data, 28).unwrap_or(0),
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
    let mut remnants = Vec::new();
    let mut offset = DESTLIST_HEADER_SIZE;
    loop {
        if offset >= data.len() {
            if entries.len() < wanted {
                warnings.push(format!("DestList truncated at entry {}", entries.len() + 1));
            }
            break;
        }
        let remnant_phase = entries.len() >= wanted;
        if remnant_phase && remnants.len() >= MAX_ENTRIES {
            warnings.push(format!("DestList remnant limit {MAX_ENTRIES} reached"));
            break;
        }
        if data.len().saturating_sub(offset) < prefix {
            if remnant_phase {
                remnants.push(DestListRemnant {
                    offset,
                    byte_len: data.len() - offset,
                    complete: false,
                    ..DestListRemnant::default()
                });
            } else {
                warnings.push(format!("DestList truncated at entry {}", entries.len() + 1));
            }
            break;
        }
        let index = entries.len() + remnants.len();
        let Some((entry, next, fatal)) =
            parse_dest_list_entry(data, offset, extended, prefix, index, warnings)
        else {
            break;
        };
        if remnant_phase {
            let byte_len = next.min(data.len()).saturating_sub(offset);
            if entry.path.is_empty() {
                // Zero padding or slack, not a deleted record: keep the
                // rest of the stream as one incomplete remnant.
                remnants.push(remnant_from(entry, offset, data.len() - offset, false));
                break;
            }
            remnants.push(remnant_from(entry, offset, byte_len, !fatal));
        } else {
            entries.push(entry);
        }
        if fatal || next <= offset {
            break;
        }
        offset = next;
    }
    if !remnants.is_empty() {
        warnings.push(format!(
            "DestList has {} remnant(s) beyond the {entry_count} header entries",
            remnants.len()
        ));
    }
    (Some(header), entries, remnants)
}

/// Parse one `DestList` record at `offset`; the caller has checked that at
/// least the fixed prefix is present. Returns the record, the offset of
/// the next record (past the path and, for version 2+, the sized property
/// store), and whether a truncation ends the table here.
fn parse_dest_list_entry(
    data: &[u8],
    offset: usize,
    extended: bool,
    prefix: usize,
    index: usize,
    warnings: &mut Vec<String>,
) -> Option<(DestListEntry, usize, bool)> {
    let at = |relative: usize| offset.saturating_add(relative);
    let hostname = hostname_at(data, at(72));
    let entry_number = u32_at(data, at(88)).unwrap_or(0);
    let accessed = u64_at(data, at(100)).and_then(lnk::filetime_to_unix);
    let pin_status = u32_at(data, at(108)).unwrap_or(0) as i32;
    let path_size = u16_at(data, at(prefix - 2))? as usize;
    let path_start = at(prefix);
    let path_units = path_size
        .min(MAX_STRING_CHARS)
        .min(data.len().saturating_sub(path_start) / 2);
    let path = TextEncoding::Utf16Le
        .decode(&data[path_start..path_start + path_units * 2])
        .trim_end_matches('\0')
        .to_string();
    let path_truncated = path_size > path_units;
    if path_truncated {
        warnings.push(format!(
            "DestList entry {} path truncated from {path_size} to {path_units} characters",
            index + 1
        ));
    }
    let file_droid = guid_bytes_at(data, at(24));
    let (created, mac_address) = droid_created_and_mac(&file_droid);
    let mut property_store = Vec::new();
    let mut next = path_start + path_units * 2;
    let mut fatal = path_truncated;
    if extended && !path_truncated {
        let available = data.len().saturating_sub(next);
        if available < DESTLIST_V2_TRAILING {
            warnings.push(format!(
                "DestList entry {} is missing its property store size ({available} bytes remain)",
                index + 1
            ));
            fatal = true;
        } else {
            let store_size = u32_at(data, next).unwrap_or(0) as usize;
            let store_start = next + DESTLIST_V2_TRAILING;
            let present = data.len().saturating_sub(store_start);
            let take = store_size.min(present).min(MAX_PROPERTY_STORE_BYTES);
            property_store = data[store_start..store_start + take].to_vec();
            if store_size > present {
                warnings.push(format!(
                    "DestList entry {} property store claims {store_size} bytes, {present} available",
                    index + 1
                ));
                fatal = true;
            } else if store_size > MAX_PROPERTY_STORE_BYTES {
                warnings.push(format!(
                    "DestList entry {} property store clipped from {store_size} to {MAX_PROPERTY_STORE_BYTES} bytes",
                    index + 1
                ));
            }
            next = store_start.saturating_add(store_size);
        }
    }
    Some((
        DestListEntry {
            entry_number,
            hostname,
            accessed,
            pinned: pin_status >= 0,
            pin_status,
            path,
            mru_rank: index as u32 + 1,
            checksum: u64_at(data, at(0)).unwrap_or(0),
            volume_droid: format_guid(&guid_bytes_at(data, at(8))),
            file_droid: format_guid(&file_droid),
            volume_birth_droid: format_guid(&guid_bytes_at(data, at(40))),
            file_birth_droid: format_guid(&guid_bytes_at(data, at(56))),
            access_count: f32::from_bits(u32_at(data, at(96)).unwrap_or(0)),
            interaction_count: extended.then(|| u32_at(data, at(116)).unwrap_or(0) as i32),
            created,
            mac_address,
            property_store,
        },
        next,
        fatal,
    ))
}

/// The remnant view of a parsed record.
fn remnant_from(
    entry: DestListEntry,
    offset: usize,
    byte_len: usize,
    complete: bool,
) -> DestListRemnant {
    DestListRemnant {
        offset,
        byte_len,
        complete,
        entry_number: Some(entry.entry_number),
        hostname: entry.hostname,
        accessed: entry.accessed,
        pinned: entry.pinned,
        pin_status: Some(entry.pin_status),
        path: entry.path,
    }
}

/// The `DestListPropertyStore` stream: a 32-bit payload size followed by
/// the store. An absent stream, or a zero size, is an empty store.
fn parse_dest_list_property_store(data: Option<&[u8]>, warnings: &mut Vec<String>) -> Vec<u8> {
    let Some(data) = data else {
        return Vec::new();
    };
    if data.is_empty() {
        return Vec::new();
    }
    let Some(size) = u32_at(data, 0) else {
        warnings.push(format!(
            "DestListPropertyStore stream is {} bytes, shorter than its 4-byte size",
            data.len()
        ));
        return Vec::new();
    };
    let available = data.len() - 4;
    let take = (size as usize).min(available).min(MAX_PROPERTY_STORE_BYTES);
    if size as usize > available {
        warnings.push(format!(
            "DestListPropertyStore claims {size} bytes, {available} available"
        ));
    } else if size as usize > MAX_PROPERTY_STORE_BYTES {
        warnings.push(format!(
            "DestListPropertyStore clipped from {size} to {MAX_PROPERTY_STORE_BYTES} bytes"
        ));
    }
    data[4..4 + take].to_vec()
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
    // The DestList last-access time wins when the entry has one; otherwise
    // the link header's access time is the only timestamp available.
    if entry.accessed.is_none() {
        entry.accessed = link.header.access_time.unix;
    }
    if let Some(block) = link.extra_block(lnk::SIGNATURE_PROPERTY_STORE) {
        entry.link_property_store = block.data.clone();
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

/// The 16-byte hostname field: UTF-16LE when its second byte is zero
/// (an ASCII first character in UTF-16), else a NUL-padded ANSI string.
fn hostname_at(data: &[u8], offset: usize) -> String {
    let Some(bytes) = data.get(offset..offset.saturating_add(16)) else {
        return String::new();
    };
    if bytes.get(1) == Some(&0) {
        let decoded = TextEncoding::Utf16Le.decode(bytes);
        return decoded.split('\0').next().unwrap_or_default().to_string();
    }
    let len = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    TextEncoding::Windows1252.decode(&bytes[..len])
}

/// Sixteen bytes at `offset` as a GUID array, zero when out of range.
fn guid_bytes_at(data: &[u8], offset: usize) -> [u8; 16] {
    let mut guid = [0u8; 16];
    if let Some(bytes) = data.get(offset..offset.saturating_add(16)) {
        guid.copy_from_slice(bytes);
    }
    guid
}

/// Format a 16-byte GUID as Windows prints it, with braces.
fn format_guid(raw: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
        u16::from_le_bytes([raw[6], raw[7]]),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

/// Creation time and MAC address from a file DROiD, present only when the
/// DROiD is a time-based (version 1) GUID: its 60-bit timestamp counts
/// 100 ns intervals from 1582-10-15, and its last six bytes are a MAC.
fn droid_created_and_mac(file_droid: &[u8; 16]) -> (Option<i64>, Option<String>) {
    if file_droid[7] >> 4 != 1 {
        return (None, None);
    }
    let mut stamp = [0u8; 8];
    stamp.copy_from_slice(&file_droid[..8]);
    stamp[7] &= 0x0F;
    let ticks = i64::from_le_bytes(stamp);
    let created = ticks / 10_000_000 - 12_219_292_800;
    let mac = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        file_droid[10],
        file_droid[11],
        file_droid[12],
        file_droid[13],
        file_droid[14],
        file_droid[15]
    );
    (Some(created), Some(mac))
}

/// Whether the bytes carry the category-based CustomDestinations header
/// and at least one category footer or embedded shell link.
fn is_custom_category_file(bytes: &[u8]) -> bool {
    if bytes.len() < CUSTOM_CATEGORY_HEADER_SIZE + 4 {
        return false;
    }
    if u32_at(bytes, 0) != Some(CUSTOM_CATEGORY_FORMAT_VERSION) {
        return false;
    }
    if u32_at(bytes, 4) == Some(0) {
        return false;
    }
    if u32_at(bytes, 12).is_none_or(|category_type| category_type > CUSTOM_CATEGORY_TASKS) {
        return false;
    }
    find_bytes(bytes, &CUSTOM_CATEGORY_FOOTER, 0).is_some()
        || find_lnk_header(bytes, 0, bytes.len()).is_some()
}

/// The next occurrence of `needle` at or after `start`.
fn find_bytes(bytes: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start > bytes.len() || needle.len() > bytes.len() - start {
        return None;
    }
    bytes[start..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| position + start)
}

/// The next shell-link header (size word plus link class identifier) in
/// `bytes[start..end]`.
fn find_lnk_header(bytes: &[u8], start: usize, end: usize) -> Option<usize> {
    let mut pattern = [0u8; 20];
    pattern[0] = 0x4C;
    pattern[4..].copy_from_slice(&lnk::LINK_CLSID);
    let end = end.min(bytes.len());
    if start >= end {
        return None;
    }
    find_bytes(&bytes[..end], &pattern, start)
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
