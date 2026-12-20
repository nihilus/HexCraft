//! macOS FSEvents logs: the files of `/.fseventsd`, gzip streams of pages that
//! list changed paths with their event number and flags. They hold no times.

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEvent {
    /// Path from the volume root.
    pub path: String,
    pub event_id: u64,
    pub flags: u32,
    /// The inode number, from macOS 10.13 on.
    pub node_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEventsLog {
    pub records: Vec<FsEvent>,
    pub warnings: Vec<String>,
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

/// Bytes a record has after its path, by page signature.
fn tail_len(signature: &[u8]) -> Option<usize> {
    match signature {
        b"1SLD" => Some(12),
        b"2SLD" => Some(20),
        // Version 3 appends four bytes of unknown meaning.
        b"3SLD" => Some(24),
        _ => None,
    }
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1F, 0x8B])
}

/// Whether `bytes` is a page stream, compressed as it lies on disk or not.
pub fn is_fsevents(bytes: &[u8]) -> bool {
    let signed = |data: &[u8]| data.get(..4).and_then(tail_len).is_some();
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
        if data.get(..4).and_then(tail_len).is_none() {
            return Err(FsEventsError::NotFsEvents);
        }
        let mut log = Self {
            records: Vec::new(),
            warnings: Vec::new(),
        };
        let mut at = 0;
        while at < data.len() {
            let header = data.get(at..at + PAGE_HEADER_BYTES);
            let Some((header, tail)) =
                header.and_then(|header| Some((header, tail_len(&header[..4])?)))
            else {
                log.warnings.push(format!("no page at offset {at}"));
                break;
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
            if !log.read_records(records, tail) {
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
    fn read_records(&mut self, mut page: &[u8], tail: usize) -> bool {
        while !page.is_empty() && self.records.len() < MAX_RECORDS {
            let Some(path_len) = page.iter().position(|&byte| byte == 0) else {
                return false;
            };
            let Some(fields) = page.get(path_len + 1..path_len + 1 + tail) else {
                return false;
            };
            self.records.push(FsEvent {
                path: String::from_utf8_lossy(&page[..path_len]).into_owned(),
                event_id: little_endian(&fields[..8]),
                flags: little_endian(&fields[8..12]) as u32,
                node_id: fields.get(12..20).map(little_endian),
            });
            page = &page[path_len + 1 + tail..];
        }
        true
    }
}
