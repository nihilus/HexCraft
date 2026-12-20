//! macOS FSEvents logs: the files of `/.fseventsd`, gzip streams of pages that
//! list changed paths with their event number and flags. They hold no times.
//!
//! The record flags are the on-disk `fse_flags` word, not the live API's
//! `kFSEventStreamEventFlag*` constants: the bits differ (on disk 0x08 is
//! Renamed, where the API's EventIdsWrapped is). Stream states such as
//! UserDropped or EventIdsWrapped are never stored; on disk, coalesced or
//! dropped sub-events show as RemoteDirectoryEvent and PathTruncated
//! records, which the log counts.

use std::fmt;

use crate::inflate::gzip_decompress;

/// Records kept from one file; further ones are dropped with a warning.
pub const MAX_RECORDS: usize = 1_000_000;
const PAGE_HEADER_BYTES: usize = 12;

/// The flag bits of `sys/fsevents.h` and `FSEvents.h`.
const FLAG_NAMES: &[(u32, &str)] = &[
    (0x0000_0001, "Created"),
    (0x0000_0002, "Removed"),
    (0x0000_0004, "StatChanged"),
    (0x0000_0008, "Renamed"),
    (0x0000_0010, "Modified"),
    (0x0000_0020, "Exchange"),
    (0x0000_0040, "FinderInfoChanged"),
    (0x0000_0080, "DirectoryCreated"),
    (0x0000_0100, "OwnerChanged"),
    (0x0000_0200, "XattrModified"),
    (0x0000_0400, "XattrRemoved"),
    (0x0000_0800, "DocIdCreated"),
    (0x0000_1000, "DocIdChanged"),
    (0x0000_2000, "UnmountPending"),
    (0x0000_4000, "Cloned"),
    (0x0001_0000, "CloneNotification"),
    (0x0002_0000, "PathTruncated"),
    (0x0004_0000, "RemoteDirectoryEvent"),
    (0x0008_0000, "LastHardLinkRemoved"),
    (0x0010_0000, "IsHardLink"),
    (0x0040_0000, "IsSymlink"),
    (0x0080_0000, "IsFile"),
    (0x0100_0000, "IsDirectory"),
    (0x0200_0000, "Mount"),
    (0x0400_0000, "Unmount"),
    (0x2000_0000, "EndOfTransaction"),
];

/// A typed view of the on-disk record flags (see the module docs for why
/// these are not the `kFSEventStreamEventFlag*` values).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EventFlags(u32);

impl EventFlags {
    pub const CREATED: Self = Self(0x0000_0001);
    pub const REMOVED: Self = Self(0x0000_0002);
    pub const STAT_CHANGED: Self = Self(0x0000_0004);
    pub const RENAMED: Self = Self(0x0000_0008);
    pub const MODIFIED: Self = Self(0x0000_0010);
    pub const EXCHANGE: Self = Self(0x0000_0020);
    pub const FINDER_INFO_CHANGED: Self = Self(0x0000_0040);
    pub const DIRECTORY_CREATED: Self = Self(0x0000_0080);
    pub const OWNER_CHANGED: Self = Self(0x0000_0100);
    pub const XATTR_MODIFIED: Self = Self(0x0000_0200);
    pub const XATTR_REMOVED: Self = Self(0x0000_0400);
    pub const DOC_ID_CREATED: Self = Self(0x0000_0800);
    pub const DOC_ID_CHANGED: Self = Self(0x0000_1000);
    pub const UNMOUNT_PENDING: Self = Self(0x0000_2000);
    pub const CLONED: Self = Self(0x0000_4000);
    pub const CLONE_NOTIFICATION: Self = Self(0x0001_0000);
    pub const PATH_TRUNCATED: Self = Self(0x0002_0000);
    pub const REMOTE_DIRECTORY_EVENT: Self = Self(0x0004_0000);
    pub const LAST_HARD_LINK_REMOVED: Self = Self(0x0008_0000);
    pub const IS_HARD_LINK: Self = Self(0x0010_0000);
    pub const IS_SYMLINK: Self = Self(0x0040_0000);
    pub const IS_FILE: Self = Self(0x0080_0000);
    pub const IS_DIRECTORY: Self = Self(0x0100_0000);
    pub const MOUNT: Self = Self(0x0200_0000);
    pub const UNMOUNT: Self = Self(0x0400_0000);
    pub const END_OF_TRANSACTION: Self = Self(0x2000_0000);

    /// Keep every bit, named or not, so nothing is silently dropped.
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 == flag.0
    }

    /// The path had to be shortened when the event was stored; the stored
    /// path is a prefix of the real one and no continuation record follows.
    pub const fn path_truncated(self) -> bool {
        self.contains(Self::PATH_TRUNCATED)
    }

    /// A directory-level event generated remotely: changes below it were
    /// coalesced into this record instead of being stored individually.
    pub const fn remote_directory_event(self) -> bool {
        self.contains(Self::REMOTE_DIRECTORY_EVENT)
    }
}

impl std::ops::BitOr for EventFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for EventFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEvent {
    /// Path from the volume root.
    pub path: String,
    pub event_id: u64,
    pub flags: u32,
    /// The inode number, from macOS 10.13 on.
    pub node_id: Option<u64>,
    /// The page format version the record came from: 1, 2 or 3.
    pub version: u8,
}

impl FsEvent {
    pub fn event_flags(&self) -> EventFlags {
        EventFlags::from_bits(self.flags)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEventsLog {
    pub records: Vec<FsEvent>,
    pub warnings: Vec<String>,
    /// Records whose path was truncated when stored (see
    /// [`EventFlags::path_truncated`]).
    pub truncated_paths: usize,
    /// Records that stand for coalesced changes below a directory (see
    /// [`EventFlags::remote_directory_event`]).
    pub remote_directory_events: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsEventsError {
    NotFsEvents,
    Gzip(String),
}

impl fmt::Display for FsEventsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsEventsError::NotFsEvents => write!(f, "not an FSEvents log"),
            FsEventsError::Gzip(reason) => write!(f, "cannot decompress: {reason}"),
        }
    }
}

impl std::error::Error for FsEventsError {}

/// The page format version and the bytes a record has after its path, by
/// page signature.
fn page_shape(signature: &[u8]) -> Option<(u8, usize)> {
    match signature {
        b"1SLD" => Some((1, 12)),
        b"2SLD" => Some((2, 20)),
        // Version 3 appends four bytes of unknown meaning.
        b"3SLD" => Some((3, 24)),
        _ => None,
    }
}

/// The offset of the next page signature in `data`, if any.
fn next_page_offset(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|window| page_shape(window).is_some())
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1F, 0x8B])
}

/// Whether `bytes` is a page stream, compressed as it lies on disk or not.
pub fn is_fsevents(bytes: &[u8]) -> bool {
    let signed = |data: &[u8]| data.get(..4).and_then(page_shape).is_some();
    if is_gzip(bytes) {
        gzip_decompress(bytes).is_ok_and(|data| signed(&data))
    } else {
        signed(bytes)
    }
}

/// The names of the bits set in `flags`, joined by `|`.
pub fn flag_names(flags: u32) -> String {
    let mut names = Vec::new();
    let mut unnamed = flags;
    for &(bit, name) in FLAG_NAMES {
        if flags & bit != 0 {
            names.push(name.to_string());
            unnamed &= !bit;
        }
    }
    if unnamed != 0 {
        names.push(format!("0x{unnamed:08X}"));
    }
    names.join("|")
}

fn little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0, |value, &byte| value << 8 | u64::from(byte))
}

impl FsEventsLog {
    /// Read one `.fseventsd` file, or its decompressed pages.
    ///
    /// # Errors
    ///
    /// [`FsEventsError`] when it is neither. Damage further in is a warning.
    pub fn parse(bytes: &[u8]) -> Result<Self, FsEventsError> {
        let inflated;
        let data = if is_gzip(bytes) {
            inflated =
                gzip_decompress(bytes).map_err(|error| FsEventsError::Gzip(error.to_string()))?;
            &inflated[..]
        } else {
            bytes
        };
        if data.get(..4).and_then(page_shape).is_none() {
            return Err(FsEventsError::NotFsEvents);
        }
        let mut log = Self {
            records: Vec::new(),
            warnings: Vec::new(),
            truncated_paths: 0,
            remote_directory_events: 0,
        };
        let mut at = 0;
        while at < data.len() {
            let header = data.get(at..at + PAGE_HEADER_BYTES);
            let Some((header, (version, tail))) =
                header.and_then(|header| Some((header, page_shape(&header[..4])?)))
            else {
                // Zero padding after the last page is slack, not damage.
                if data[at..].iter().all(|&byte| byte == 0) {
                    break;
                }
                // Resynchronise on the next page so damage between pages
                // does not lose the pages after it.
                match next_page_offset(&data[at + 1..]).map(|offset| at + 1 + offset) {
                    Some(next) if next + PAGE_HEADER_BYTES <= data.len() => {
                        log.warnings.push(format!(
                            "skipped {} bytes at offset {at} to page at {next}",
                            next - at
                        ));
                        at = next;
                        continue;
                    }
                    _ => {
                        log.warnings.push(format!("no page at offset {at}"));
                        break;
                    }
                }
            };
            let size = little_endian(&header[8..]) as usize;
            if size < PAGE_HEADER_BYTES {
                log.warnings
                    .push(format!("page at offset {at}: impossible size {size}"));
                break;
            }
            let end = at.saturating_add(size);
            if end > data.len() {
                log.warnings.push(format!("page at offset {at} is cut off"));
            }
            let records = &data[at + PAGE_HEADER_BYTES..end.min(data.len())];
            if !log.read_records(records, tail, version) {
                log.warnings
                    .push(format!("page at offset {at}: incomplete record"));
            }
            if log.records.len() >= MAX_RECORDS {
                log.warnings.push(format!(
                    "record limit of {MAX_RECORDS} reached, the rest is ignored"
                ));
                break;
            }
            at = end;
        }
        Ok(log)
    }

    /// Append the records of one page; `false` when it ends inside one.
    fn read_records(&mut self, mut page: &[u8], tail: usize, version: u8) -> bool {
        while !page.is_empty() && self.records.len() < MAX_RECORDS {
            let Some(path_len) = page.iter().position(|&byte| byte == 0) else {
                return false;
            };
            let Some(fields) = page.get(path_len + 1..path_len + 1 + tail) else {
                return false;
            };
            let flags = EventFlags::from_bits(little_endian(&fields[8..12]) as u32);
            if flags.path_truncated() {
                self.truncated_paths += 1;
            }
            if flags.remote_directory_event() {
                self.remote_directory_events += 1;
            }
            self.records.push(FsEvent {
                path: String::from_utf8_lossy(&page[..path_len]).into_owned(),
                event_id: little_endian(&fields[..8]),
                flags: flags.bits(),
                node_id: fields.get(12..20).map(little_endian),
                version,
            });
            page = &page[path_len + 1 + tail..];
        }
        true
    }
}
