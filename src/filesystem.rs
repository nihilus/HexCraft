//! Filesystem identification and directory listing from disk images.
//!
//! [`Filesystem::open`] detects and parses FAT12/16/32, exFAT or ext2/3/4 in an
//! in-memory image, walks the directory tree once and exposes it through one
//! API: [`Filesystem::kind`], [`Filesystem::volume_info`],
//! [`Filesystem::entries`], [`Filesystem::by_path`] and
//! [`Filesystem::read_file`].
//!
//! Every on-disk value is treated as untrusted. Cluster, block, inode and byte
//! offsets are bounds-checked, cluster chains are cycle-checked by a length
//! bound, and recursion depth, entry counts, directory bytes, extent counts
//! and file sizes are capped, so a truncated or hostile image yields an error
//! or a skipped entry, never a panic.
//!
//! Capabilities per filesystem:
//!
//! * **FAT12/16/32**: boot sector values, both FAT copies (the active copy is
//!   read: BPB_ExtFlags, the TFAT state marker or a zero FAT count selects
//!   it), 8.3 names with the NT case flags, VFAT long names, deleted entries,
//!   cluster chains, subdirectories and the fixed FAT12/16 root directory.
//!   `read_file` follows the entry's cluster chain. No FAT32 FSInfo use, no
//!   recovery of overwritten data.
//! * **exFAT**: boot sector values, root and subdirectory entries, file
//!   entries with stream and UTF-16LE names, contiguous (`NoFatChain`) and
//!   FAT-chained files, valid-data-length zero fill, deleted entries and the
//!   volume label. Allocation bitmap and upcase entries are recognised and
//!   skipped, including the second allocation bitmap of a TexFAT volume,
//!   whose active FAT is selected by the VolumeFlags ActiveFat bit. No
//!   upcase-based name normalisation.
//! * **ext2/3/4**: the superblock, 32- and 64-bit group descriptors, inodes,
//!   ext4 extent trees, ext2/3 direct and indirect block maps, directory
//!   entries with file types, and symlinks, inline or in blocks. `read_file`
//!   returns the target of a symlink. Inline-data files, symlinks and
//!   directories are read from `i_block` plus the `system.data` extended
//!   attribute in the inode body or its external xattr block. Normal reads
//!   do not replay the journal (journal replay is applied only when
//!   recovering deleted entries and in the volume journal view), there is no
//!   checksum verification, and compressed or encrypted inodes are listed
//!   but not decoded.
//!
//! [`Filesystem::recover`] is the damaged-image entry point. It locates a
//! backup boot record when the primary one is unusable (a FAT32 backup boot
//! sector, the exFAT backup boot region, an ext backup superblock, or the boot
//! sector copy in the last sector that NTFS keeps), descends into deleted
//! directories, salvages deleted VFAT long names, scans ext directory slack
//! for entries that were unlinked into a previous entry, reattaches orphaned
//! directories through their `..` entry (FAT and ext; exFAT directories carry
//! no parent reference), surfaces deleted ext inodes that no directory entry
//! names any more, cuts a deleted ext entry's extents where a live file now
//! owns the block, and falls back to the other FAT copies when a chain
//! is broken. Recovered entries keep their reconstructed path, expose their
//! data runs through [`FsEntry::data_ranges`] and can be read with
//! [`Filesystem::read_file_bounded`]; [`Filesystem::recover_entries`] filters
//! them by name pattern, extension or leading magic. A boot record that turns
//! out to be NTFS is located and reported by [`find_boot_record`], but NTFS
//! itself is parsed by the `ntfs` module, so `recover` returns
//! [`FsError::UnsupportedBootRecord`] for it; that parser falls back to the
//! last-sector backup boot sector read-only when the primary is unusable.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::logfile::{JournalOperationKind, LogFile, ResurrectedRecord};
use crate::ntfs::{
    DeletedEntry as NtfsDeletedEntry, Entry as NtfsEntry, IndexEntry as NtfsIndexEntry, Ntfs,
    NtfsError, VolumeInfo as NtfsVolumeInfo,
};
use crate::usn::{MAJOR_VERSION_V4, UsnJournal};

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Upper bound for one file, so a corrupt size cannot exhaust memory.
/// Deleted files larger than this are listed but do not read back.
const MAX_FILE_SIZE: u64 = 1024 * 1024 * 1024;
/// Bytes of one directory read into memory before parsing.
const MAX_DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
/// Extents a single file may be split into.
const MAX_EXTENTS: usize = 65_536;
/// File clusters a chain walk may follow; 64 MiB in 512-byte clusters.
const MAX_FILE_CLUSTERS: usize = 131_072;
/// Depth of an ext4 extent tree.
const MAX_EXTENT_DEPTH: u16 = 8;
/// Indirect block-map nodes visited for one ext2/3 inode.
const MAX_INDIRECT_BLOCKS: usize = 100_000;
/// LFN entries a single VFAT long name may use (255 UTF-16 units).
const MAX_LFN_PARTS: usize = 20;
/// Stride of the backup boot record scan: every offset where a superblock or
/// boot sector can start is a multiple of the smallest block size.
const BOOT_SCAN_STRIDE: usize = 1024;
/// Leading bytes compared by a magic filter; signatures are much shorter.
const MAX_MAGIC_BYTES: usize = 4096;
/// The exFAT backup boot region starts at this sector.
const EXFAT_BACKUP_SECTOR: usize = 12;
/// The FAT32 backup boot sector is usually at this sector.
const FAT_BACKUP_SECTOR: usize = 6;
/// Clusters or inodes the orphan scan examines.
const MAX_ORPHAN_SCAN: u64 = 1_000_000;
/// Orphaned directories adopted into a rebuilt tree.
const MAX_ORPHAN_DIRS: usize = 256;
/// Deleted inodes named only by the inode table, adopted into a rebuilt tree.
const MAX_ORPHAN_FILES: usize = 256;

// ---------------------------------------------------------------------------
// Small bounds-checked readers
// ---------------------------------------------------------------------------

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn slice_at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    bytes.get(offset..end)
}

fn to_usize(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

/// A fixed-width on-disk string, cut at the first NUL and right-trimmed.
fn fixed_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
        .trim_end()
        .to_string()
}

/// A NUL-terminated UTF-16LE string, with invalid sequences replaced.
fn utf16_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn normalize_path(path: &str, windows: bool) -> String {
    let path = path.trim_matches('/');
    if windows {
        path.replace('\\', "/")
    } else {
        path.to_string()
    }
}

/// One byte compared exactly, or ASCII case-insensitively.
fn byte_matches(pattern: u8, text: u8, case_insensitive: bool) -> bool {
    if case_insensitive {
        pattern.eq_ignore_ascii_case(&text)
    } else {
        pattern == text
    }
}

/// A `*`/`?` glob over bytes, with `*` backtracking bounded by the text length.
fn glob_match(pattern: &[u8], text: &[u8], case_insensitive: bool) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while t < text.len() {
        if p < pattern.len()
            && (pattern[p] == b'?' || byte_matches(pattern[p], text[t], case_insensitive))
        {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            mark = t;
        } else if let Some(position) = star {
            p = position + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

/// Whether a name's extension equals `wanted`, which may carry a leading dot.
fn extension_matches(name: &str, wanted: &str, case_insensitive: bool) -> bool {
    let wanted = wanted.strip_prefix('.').unwrap_or(wanted);
    let Some((_, extension)) = name.rsplit_once('.') else {
        return false;
    };
    if case_insensitive {
        extension.eq_ignore_ascii_case(wanted)
    } else {
        extension == wanted
    }
}

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// A calendar timestamp as recorded by the filesystem.
///
/// FAT fields carry no time zone and are kept as stored; ext timestamps are
/// converted from Unix seconds in UTC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl Timestamp {
    /// Convert Unix seconds (UTC) to a calendar timestamp, or `None` when the
    /// value is outside years 0..=9999.
    pub fn from_unix(seconds: i64) -> Option<Self> {
        let days = seconds.div_euclid(86_400);
        let remainder = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        if !(0..=9999).contains(&year) {
            return None;
        }
        Some(Self {
            year: year as u16,
            month: month as u8,
            day: day as u8,
            hour: (remainder / 3600) as u8,
            minute: (remainder % 3600 / 60) as u8,
            second: (remainder % 60) as u8,
        })
    }

    /// Convert to Unix seconds (UTC), or `None` when a field is out of range.
    pub fn to_unix(self) -> Option<i64> {
        if !(1..=12).contains(&self.month)
            || !(1..=31).contains(&self.day)
            || self.hour > 23
            || self.minute > 59
            || self.second > 60
        {
            return None;
        }
        let days = days_from_civil(
            i64::from(self.year),
            u32::from(self.month),
            u32::from(self.day),
        );
        days.checked_mul(86_400)?
            .checked_add(i64::from(self.hour) * 3600)?
            .checked_add(i64::from(self.minute) * 60)?
            .checked_add(i64::from(self.second))
    }

    /// Decode a FAT date and time word pair; a zero date means "not set".
    fn from_fat(date: u16, time: u16) -> Option<Self> {
        if date == 0 {
            return None;
        }
        let year = 1980 + (date >> 9);
        let month = ((date >> 5) & 0x0F) as u8;
        let day = (date & 0x1F) as u8;
        let hour = (time >> 11) as u8;
        let minute = ((time >> 5) & 0x3F) as u8;
        let second = ((time & 0x1F) * 2) as u8;
        Self::from_fields(year, month, day, hour, minute, second)
    }

    /// Decode the packed exFAT timestamp: 2-second units, minute, hour, day,
    /// month and years since 1980.
    fn from_exfat(value: u32) -> Option<Self> {
        if value == 0 {
            return None;
        }
        let second = ((value & 0x1F) * 2) as u8;
        let minute = ((value >> 5) & 0x3F) as u8;
        let hour = ((value >> 11) & 0x1F) as u8;
        let day = ((value >> 16) & 0x1F) as u8;
        let month = ((value >> 21) & 0x0F) as u8;
        let year = 1980 + ((value >> 25) & 0x7F) as u16;
        Self::from_fields(year, month, day, hour, minute, second)
    }

    fn from_fields(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return None;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let shifted_month = (i64::from(month) + 9) % 12;
    let doy = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// Errors and the unified API
// ---------------------------------------------------------------------------

/// Something wrong with the image or one of its filesystem structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    /// The image is too short for even a boot sector.
    TooShort,
    /// The sector size argument is zero, not a power of two or outside
    /// 512..=65536.
    InvalidSectorSize,
    /// No FAT, exFAT or ext signature was found.
    UnknownFilesystem,
    /// A FAT or exFAT boot sector is malformed.
    InvalidBootSector,
    /// An ext superblock is malformed.
    InvalidSuperblock,
    /// A boot record was found, but its filesystem is not parsed here (NTFS).
    UnsupportedBootRecord,
}

impl fmt::Display for FsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FsError::TooShort => write!(formatter, "the image is too short for a boot sector"),
            FsError::InvalidSectorSize => write!(formatter, "invalid sector size"),
            FsError::UnknownFilesystem => write!(formatter, "no supported filesystem found"),
            FsError::InvalidBootSector => write!(formatter, "invalid FAT or exFAT boot sector"),
            FsError::InvalidSuperblock => write!(formatter, "invalid ext superblock"),
            FsError::UnsupportedBootRecord => {
                write!(
                    formatter,
                    "a boot record was found, but its filesystem is not parsed here"
                )
            }
        }
    }
}

impl std::error::Error for FsError {}

/// The filesystem family detected in an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FsKind {
    Fat12,
    Fat16,
    Fat32,
    ExFat,
    /// exFAT with two FAT copies and two allocation bitmaps (TexFAT).
    TexFat,
    Ext2,
    Ext3,
    Ext4,
}

impl FsKind {
    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            FsKind::Fat12 => "FAT12",
            FsKind::Fat16 => "FAT16",
            FsKind::Fat32 => "FAT32",
            FsKind::ExFat => "exFAT",
            FsKind::TexFat => "TexFAT",
            FsKind::Ext2 => "ext2",
            FsKind::Ext3 => "ext3",
            FsKind::Ext4 => "ext4",
        }
    }

    /// Whether this is one of the FAT variants, including exFAT.
    pub fn is_fat_like(self) -> bool {
        matches!(
            self,
            FsKind::Fat12 | FsKind::Fat16 | FsKind::Fat32 | FsKind::ExFat | FsKind::TexFat
        )
    }

    /// Whether this is an ext volume.
    pub fn is_ext(self) -> bool {
        matches!(self, FsKind::Ext2 | FsKind::Ext3 | FsKind::Ext4)
    }

    /// Whether names compare case-insensitively, as FAT and exFAT do.
    pub fn is_case_insensitive(self) -> bool {
        self.is_fat_like()
    }
}

/// Where the boot record a filesystem was parsed from was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootRecordSource {
    /// The boot sector (or ext superblock) at the start of the volume.
    Primary,
    /// A FAT32 backup boot sector, from BPB_BkBootSec or sector 6.
    BackupBootSector,
    /// The exFAT backup boot region at sector 12.
    ExfatBackupBootSector,
    /// An ext backup superblock in a later block group.
    ExtBackupSuperblock,
    /// The copy NTFS keeps in the volume's last sector.
    LastSector,
}

impl BootRecordSource {
    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            BootRecordSource::Primary => "primary",
            BootRecordSource::BackupBootSector => "FAT32 backup boot sector",
            BootRecordSource::ExfatBackupBootSector => "exFAT backup boot region",
            BootRecordSource::ExtBackupSuperblock => "ext backup superblock",
            BootRecordSource::LastSector => "last sector",
        }
    }
}

/// The filesystem family a boot record describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootRecordFamily {
    Fat,
    ExFat,
    Ext,
    Ntfs,
}

impl BootRecordFamily {
    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            BootRecordFamily::Fat => "FAT",
            BootRecordFamily::ExFat => "exFAT",
            BootRecordFamily::Ext => "ext",
            BootRecordFamily::Ntfs => "NTFS",
        }
    }
}

/// A usable boot record found in an image.
///
/// `offset` is the byte offset of the boot sector, or of the ext superblock;
/// it is the location the record was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BootRecord {
    pub offset: u64,
    pub source: BootRecordSource,
    pub family: BootRecordFamily,
}

impl BootRecord {
    /// Whether this record is the volume's primary one.
    pub fn is_primary(self) -> bool {
        self.source == BootRecordSource::Primary
    }

    /// Copy this record over the damaged primary location, repairing `image`
    /// in place: a sector to offset 0, or a 1 KiB ext superblock to offset
    /// 1024. Returns whether anything was copied.
    ///
    /// The image is only patched when the source bytes are present; callers
    /// re-parse it afterwards.
    pub fn repair(self, image: &mut [u8], sector_size: usize) -> bool {
        if self.is_primary() || sector_size == 0 {
            return false;
        }
        let source = match to_usize(self.offset) {
            Some(source) => source,
            None => return false,
        };
        let (length, target) = match self.family {
            BootRecordFamily::Ext => (1024usize, EXT_SUPERBLOCK),
            _ => (sector_size, 0usize),
        };
        let Some(bytes) = slice_at(image, source, length).map(<[u8]>::to_vec) else {
            return false;
        };
        let end = match target.checked_add(length) {
            Some(end) => end,
            None => return false,
        };
        let Some(destination) = image.get_mut(target..end) else {
            return false;
        };
        destination.copy_from_slice(&bytes);
        true
    }
}

/// Volume-level values collected from the boot sector or superblock.
///
/// Fields not present in a given filesystem stay `None`, so one struct serves
/// all three families.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Volume label, from the boot sector, root directory or superblock.
    pub label: String,
    /// The filesystem type string on disk (`FAT16`, `ext4`, ...).
    pub fs_type: String,
    /// FAT OEM name.
    pub oem: Option<String>,
    /// FAT or exFAT volume serial number.
    pub serial: Option<u32>,
    /// ext volume UUID.
    pub uuid: Option<[u8; 16]>,
    /// Sector size declared by the boot sector.
    pub bytes_per_sector: Option<u32>,
    pub sectors_per_cluster: Option<u32>,
    /// Bytes per cluster.
    pub cluster_size: Option<u64>,
    pub reserved_sectors: Option<u64>,
    pub fat_count: Option<u64>,
    /// Active FAT copy (0-based) of a TFAT or TexFAT volume.
    pub active_fat: Option<u8>,
    /// Fixed root directory entries (FAT12/16).
    pub root_entries: Option<u64>,
    pub total_sectors: Option<u64>,
    /// Sectors per FAT copy.
    pub fat_size_sectors: Option<u64>,
    /// First sector of the FAT.
    pub fat_offset_sectors: Option<u64>,
    /// Root directory cluster (FAT32, exFAT).
    pub root_cluster: Option<u64>,
    /// Sectors of the fixed FAT12/16 root directory.
    pub root_dir_sectors: Option<u64>,
    /// First sector of the data area or cluster heap.
    pub data_offset_sectors: Option<u64>,
    pub total_clusters: Option<u64>,
    /// exFAT partition offset in sectors.
    pub partition_offset: Option<u64>,
    /// exFAT volume length in sectors.
    pub volume_length: Option<u64>,
    /// exFAT revision, major then minor.
    pub revision: Option<(u8, u8)>,
    // ext superblock values.
    pub inode_count: Option<u64>,
    pub block_count: Option<u64>,
    pub first_data_block: Option<u64>,
    pub block_size: Option<u64>,
    pub inodes_per_group: Option<u64>,
    pub blocks_per_group: Option<u64>,
    pub inode_size: Option<u64>,
    pub feature_compat: Option<u32>,
    pub feature_incompat: Option<u32>,
    pub feature_ro_compat: Option<u32>,
    /// Last mount and last write time (ext).
    pub last_mount: Option<Timestamp>,
    pub last_write: Option<Timestamp>,
    pub mount_count: Option<u32>,
    pub journal_inode: Option<u64>,
    /// Group 0 block bitmap block (ext).
    pub block_bitmap: Option<u64>,
    /// Group 0 inode bitmap block (ext).
    pub inode_bitmap: Option<u64>,
    /// Group 0 inode table block (ext).
    pub inode_table: Option<u64>,
}

/// One file or directory in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsEntry {
    /// Full path from the volume root, `/`-separated.
    pub path: String,
    /// The entry's own name.
    pub name: String,
    pub is_dir: bool,
    /// Size in bytes as recorded on disk.
    pub size: u64,
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
    pub accessed: Option<Timestamp>,
    /// First cluster (FAT, exFAT) or first data block (ext).
    pub first_block: u64,
    /// ext inode number.
    pub inode: Option<u64>,
    /// Whether the entry is marked deleted.
    pub deleted: bool,
    /// FAT attribute byte, exFAT attributes or ext mode bits.
    pub attributes: u32,
    /// ext symlink target.
    pub symlink: Option<String>,
    /// Whether the entry was reconstructed by recovery: found in directory
    /// slack, or reached through a deleted directory. Its path is a best-effort
    /// reconstruction, unlike a live entry's.
    pub recovered: bool,
    /// Data locations resolved during the walk.
    extents: Vec<Extent>,
    /// Bytes of the file that are initialised; the rest reads as zero.
    valid_size: Option<u64>,
}

impl FsEntry {
    /// Data locations resolved during the walk, as image byte ranges.
    ///
    /// Holes are left out, so a sparse file returns only the ranges that hold
    /// data and a fragmented file returns one range per run. The final range
    /// is the one that ends the file's allocation.
    pub fn data_ranges(&self) -> Vec<std::ops::Range<u64>> {
        self.extents
            .iter()
            .filter(|extent| !extent.zero)
            .map(|extent| extent.offset..extent.offset.saturating_add(extent.length))
            .collect()
    }

    /// Whether the entry is marked deleted on disk or was reconstructed by
    /// recovery.
    pub fn is_recovered(&self) -> bool {
        self.deleted || self.recovered
    }
}

/// Criteria for [`Filesystem::recover_entries`].
///
/// Every field is optional; an unset field matches everything. Name matching
/// follows the filesystem: case-insensitive on FAT and exFAT, exact on ext.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryFilter {
    /// Glob on the entry name: `*` matches any run, `?` one character.
    pub name: Option<String>,
    /// Extension to match, with or without the leading dot.
    pub extension: Option<String>,
    /// Leading bytes the file data must start with.
    pub magic: Option<Vec<u8>>,
    /// Keep only entries that are deleted or reconstructed by recovery.
    pub recovered_only: bool,
}

impl RecoveryFilter {
    /// A filter that keeps recovered entries only.
    pub fn recovered() -> Self {
        Self {
            recovered_only: true,
            ..Self::default()
        }
    }

    /// Set the name glob.
    pub fn with_name(mut self, pattern: impl Into<String>) -> Self {
        self.name = Some(pattern.into());
        self
    }

    /// Set the extension.
    pub fn with_extension(mut self, extension: impl Into<String>) -> Self {
        self.extension = Some(extension.into());
        self
    }

    /// Set the leading magic bytes.
    pub fn with_magic(mut self, magic: impl Into<Vec<u8>>) -> Self {
        self.magic = Some(magic.into());
        self
    }
}

/// A contiguous piece of a file: image bytes, or a hole that reads as zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    offset: u64,
    length: u64,
    zero: bool,
}

/// Append an extent, merging it into the previous one when it continues it.
fn push_extent(extents: &mut Vec<Extent>, offset: u64, length: u64, zero: bool) {
    if length == 0 || extents.len() >= MAX_EXTENTS {
        return;
    }
    if let Some(last) = extents.last_mut() {
        if last.zero && zero {
            last.length = last.length.saturating_add(length);
            return;
        }
        if !last.zero && !zero && last.offset.checked_add(last.length) == Some(offset) {
            last.length = last.length.saturating_add(length);
            return;
        }
    }
    extents.push(Extent {
        offset,
        length,
        zero,
    });
}

/// Append the data or hole at `logical`, first filling any skipped blocks with
/// a zero extent so logical positions stay aligned.
#[allow(clippy::too_many_arguments)]
fn push_logical_extent(
    extents: &mut Vec<Extent>,
    next_logical: &mut u64,
    logical: u64,
    length: u64,
    offset: u64,
    zero: bool,
    block_size: u64,
) {
    if logical < *next_logical {
        return;
    }
    if logical > *next_logical {
        push_extent(
            extents,
            0,
            (logical - *next_logical).saturating_mul(block_size),
            true,
        );
    }
    push_extent(extents, offset, length.saturating_mul(block_size), zero);
    *next_logical = logical.saturating_add(length);
}

/// Assemble `size` bytes from extents, bounds-checked against the image.
///
/// Returns `None` when the extents cannot supply the whole size, so a broken
/// chain or a truncated image is not mistaken for a short file.
fn assemble_extents(
    image: &[u8],
    extents: &[Extent],
    size: u64,
    valid_size: Option<u64>,
) -> Option<Vec<u8>> {
    assemble_extents_partial(image, extents, size, valid_size, true)
}

/// Assemble up to `size` bytes from extents; without `require_full`, the
/// prefix that is present is returned instead of `None`.
fn assemble_extents_partial(
    image: &[u8],
    extents: &[Extent],
    size: u64,
    valid_size: Option<u64>,
    require_full: bool,
) -> Option<Vec<u8>> {
    if size > MAX_FILE_SIZE {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    let mut out = Vec::with_capacity(size.min(1 << 20));
    for extent in extents {
        if out.len() >= size {
            break;
        }
        let remaining = (size - out.len()) as u64;
        let take = usize::try_from(extent.length.min(remaining)).ok()?;
        if take == 0 {
            continue;
        }
        if extent.zero {
            out.resize(out.len() + take, 0);
            continue;
        }
        let offset = usize::try_from(extent.offset).ok()?;
        let end = offset.checked_add(take)?;
        match image.get(offset..end) {
            Some(bytes) => out.extend_from_slice(bytes),
            None => {
                let available = image.len().saturating_sub(offset).min(take);
                out.extend_from_slice(image.get(offset..offset + available)?);
                if require_full {
                    return None;
                }
                break;
            }
        }
    }
    if require_full && out.len() < size {
        return None;
    }
    if let Some(valid) = valid_size {
        let valid = usize::try_from(valid).unwrap_or(usize::MAX).min(out.len());
        out[valid..].fill(0);
    }
    Some(out)
}

/// A parsed filesystem over a byte image.
#[derive(Debug)]
pub struct Filesystem<'a> {
    image: &'a [u8],
    sector_size: usize,
    kind: FsKind,
    volume: VolumeInfo,
    entries: Vec<FsEntry>,
    index: BTreeMap<String, usize>,
    boot: BootRecord,
    journal_warnings: Vec<String>,
}

/// The boot record family of a parsed filesystem kind.
fn family_of(kind: FsKind) -> BootRecordFamily {
    if kind.is_ext() {
        BootRecordFamily::Ext
    } else if kind.is_fat_like() {
        if matches!(kind, FsKind::ExFat | FsKind::TexFat) {
            BootRecordFamily::ExFat
        } else {
            BootRecordFamily::Fat
        }
    } else {
        BootRecordFamily::Fat
    }
}

/// Check the sector size argument shared by the constructors.
fn check_sector_size(sector_size: usize) -> Result<(), FsError> {
    if sector_size == 0 || !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
        return Err(FsError::InvalidSectorSize);
    }
    Ok(())
}

impl<'a> Filesystem<'a> {
    /// Detect and parse the filesystem in `image`.
    ///
    /// `sector_size` is the logical sector size of the image; FAT and exFAT
    /// take their own from the boot sector, ext does not need it. It is only
    /// validated here.
    pub fn open(image: &'a [u8], sector_size: usize) -> Result<Self, FsError> {
        check_sector_size(sector_size)?;
        if image.len() < 512 {
            return Err(FsError::TooShort);
        }
        let (kind, volume, entries) = if image.get(3..11) == Some(&b"EXFAT   "[..]) {
            read_exfat(image)?
        } else if le_u16(image, EXT_SUPERBLOCK + EXT_SB_MAGIC) == Some(EXT_MAGIC) {
            read_ext(image)?
        } else if looks_like_fat(image) {
            read_fat(image)?
        } else {
            return Err(FsError::UnknownFilesystem);
        };
        let boot = BootRecord {
            offset: if kind.is_ext() {
                EXT_SUPERBLOCK as u64
            } else {
                0
            },
            source: BootRecordSource::Primary,
            family: family_of(kind),
        };
        let mut filesystem = Self {
            image,
            sector_size,
            kind,
            volume,
            entries,
            index: BTreeMap::new(),
            boot,
            journal_warnings: Vec::new(),
        };
        for (slot, entry) in filesystem.entries.iter().enumerate() {
            filesystem.index.entry(entry.path.clone()).or_insert(slot);
        }
        Ok(filesystem)
    }

    /// Parse a filesystem from a damaged image, recovering what it can.
    ///
    /// The primary boot record is tried first; when it is unusable a backup
    /// is searched for with [`find_boot_record`]. The walk descends into
    /// deleted directories and ext directory slack, salvages deleted VFAT long
    /// names, and may fall back to the other FAT copies for a broken chain.
    /// Recovered entries carry `recovered = true` and keep the path rebuilt
    /// from their surviving parent chain.
    ///
    /// An NTFS boot record is found but not parsed here: that returns
    /// [`FsError::UnsupportedBootRecord`] and the `ntfs` module handles it.
    /// Its parser falls back to the last-sector backup boot sector on its
    /// own, so a volume with a destroyed primary sector still parses
    /// read-only there without a [`BootRecord::repair`] copy.
    pub fn recover(image: &'a [u8], sector_size: usize) -> Result<Self, FsError> {
        check_sector_size(sector_size)?;
        if image.len() < 512 {
            return Err(FsError::TooShort);
        }
        let boot = find_boot_record(image, sector_size).ok_or(FsError::UnknownFilesystem)?;
        let offset = to_usize(boot.offset).ok_or(FsError::InvalidBootSector)?;
        let (kind, volume, entries, journal_warnings) = match boot.family {
            BootRecordFamily::Fat => {
                let (kind, volume, entries) = read_fat_at(image, offset, true)?;
                (kind, volume, entries, Vec::new())
            }
            BootRecordFamily::ExFat => {
                let (kind, volume, entries) = read_exfat_at(image, offset, true)?;
                (kind, volume, entries, Vec::new())
            }
            BootRecordFamily::Ext => read_ext_at(image, offset, true)?,
            BootRecordFamily::Ntfs => return Err(FsError::UnsupportedBootRecord),
        };
        let mut filesystem = Self {
            image,
            sector_size,
            kind,
            volume,
            entries,
            index: BTreeMap::new(),
            boot,
            journal_warnings,
        };
        for (slot, entry) in filesystem.entries.iter().enumerate() {
            filesystem.index.entry(entry.path.clone()).or_insert(slot);
        }
        Ok(filesystem)
    }

    /// The logical sector size the image was opened with.
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }

    /// Which filesystem family was detected.
    pub fn kind(&self) -> FsKind {
        self.kind
    }

    /// The boot record the filesystem was parsed from.
    pub fn boot_record(&self) -> BootRecord {
        self.boot
    }

    /// Volume-level values from the boot sector or superblock.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// Problems recorded while recovering this volume's journal, such as
    /// checksum failures or applied blocks dropped over the size budget.
    /// Empty for a plain `open` and for non-ext volumes.
    pub fn journal_warnings(&self) -> &[String] {
        &self.journal_warnings
    }

    /// Every entry of the tree, depth-first in directory order.
    pub fn entries(&self) -> Vec<FsEntry> {
        self.entries.clone()
    }

    /// Look an entry up by path. A leading `/` is optional and `\` counts as a
    /// separator on FAT and exFAT; matching is case-insensitive there too.
    pub fn by_path(&self, path: &str) -> Option<&FsEntry> {
        let wanted = normalize_path(path, self.kind.is_case_insensitive());
        if let Some(slot) = self.index.get(&wanted) {
            return self.entries.get(*slot);
        }
        if self.kind.is_case_insensitive() {
            return self
                .entries
                .iter()
                .find(|entry| entry.path.eq_ignore_ascii_case(&wanted));
        }
        None
    }

    /// The contents of a file entry, bounded by [`MAX_FILE_SIZE`].
    ///
    /// `None` for directories, for files above the cap and when the recorded
    /// extents cannot supply the full size (broken chain, truncated image).
    /// For an ext symlink, the link target is returned.
    pub fn read_file(&self, entry: &FsEntry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        if let Some(target) = &entry.symlink
            && entry.extents.is_empty()
        {
            return Some(target.as_bytes().to_vec());
        }
        assemble_extents(self.image, &entry.extents, entry.size, entry.valid_size)
    }

    /// Read at most `max_bytes` of a file entry.
    ///
    /// Like [`Filesystem::read_file`], but the read stops at the cap (and at
    /// the module's file-size cap): a recovered file whose chain is cut still
    /// yields the prefix that is present, instead of `None`.
    pub fn read_file_bounded(&self, entry: &FsEntry, max_bytes: usize) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        if let Some(target) = &entry.symlink
            && entry.extents.is_empty()
        {
            let mut bytes = target.as_bytes().to_vec();
            bytes.truncate(max_bytes);
            return Some(bytes);
        }
        let size = entry.size.min(max_bytes as u64).min(MAX_FILE_SIZE);
        assemble_extents_partial(self.image, &entry.extents, size, entry.valid_size, false)
    }

    /// Every entry matching `filter`, in walk order.
    ///
    /// The magic criterion reads only the leading bytes it compares, so it
    /// stays cheap on large recovered files.
    pub fn recover_entries(&self, filter: &RecoveryFilter) -> Vec<FsEntry> {
        self.entries
            .iter()
            .filter(|entry| self.matches_filter(entry, filter))
            .cloned()
            .collect()
    }

    fn matches_filter(&self, entry: &FsEntry, filter: &RecoveryFilter) -> bool {
        if filter.recovered_only && !entry.is_recovered() {
            return false;
        }
        let insensitive = self.kind.is_case_insensitive();
        if let Some(pattern) = &filter.name
            && !glob_match(pattern.as_bytes(), entry.name.as_bytes(), insensitive)
        {
            return false;
        }
        if let Some(extension) = &filter.extension
            && !extension_matches(&entry.name, extension, insensitive)
        {
            return false;
        }
        if let Some(magic) = &filter.magic {
            if magic.is_empty() {
                return true;
            }
            let length = magic.len().min(MAX_MAGIC_BYTES);
            return match self.read_file_bounded(entry, length) {
                Some(prefix) => prefix.len() == length && prefix == magic[..length],
                None => false,
            };
        }
        true
    }
}

// ---------------------------------------------------------------------------
// FAT12/16/32
// ---------------------------------------------------------------------------

/// FAT12 cluster count limit: below this a volume is FAT12.
const FAT12_MAX_CLUSTERS: u64 = 4085;
/// FAT16 cluster count limit: below this (and above FAT12) it is FAT16.
const FAT16_MAX_CLUSTERS: u64 = 65_525;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FatVariant {
    Fat12,
    Fat16,
    Fat32,
}

/// Whether a FAT type string names a transaction-safe variant (`TFAT16`).
fn is_tfat_type(fs_type: &str) -> bool {
    fs_type
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("TFAT"))
}

/// One entry of a FAT copy that starts at byte `table`.
fn fat_copy_entry(image: &[u8], variant: FatVariant, table: u64, cluster: u32) -> Option<u32> {
    match variant {
        FatVariant::Fat12 => {
            let offset = u64::from(cluster) + u64::from(cluster) / 2;
            let value = le_u16(image, to_usize(table.checked_add(offset)?)?)?;
            Some(if cluster.is_multiple_of(2) {
                u32::from(value & 0x0FFF)
            } else {
                u32::from(value >> 4)
            })
        }
        FatVariant::Fat16 => {
            let offset = table.checked_add(u64::from(cluster) * 2)?;
            Some(u32::from(le_u16(image, to_usize(offset)?)?))
        }
        FatVariant::Fat32 => {
            let offset = table.checked_add(u64::from(cluster) * 4)?;
            Some(le_u32(image, to_usize(offset)?)? & 0x0FFF_FFFF)
        }
    }
}

/// The parsed FAT boot sector and layout.
struct FatLayout {
    kind: FsKind,
    variant: FatVariant,
    bytes_per_sector: usize,
    sectors_per_cluster: usize,
    cluster_size: usize,
    reserved_sectors: u32,
    fat_count: u32,
    root_entries: u32,
    total_sectors: u64,
    fat_sectors: u32,
    root_cluster: u32,
    cluster_count: u32,
    fat_offset: u64,
    /// Zero-based FAT copy the chains are read from.
    active_fat: u32,
    /// Two FAT copies in a transaction-safe (TFAT) layout.
    transaction_safe: bool,
    root_dir_offset: u64,
    root_dir_bytes: u64,
    data_offset: u64,
    oem: String,
    label: String,
    serial: u32,
    fs_type: String,
}

impl FatLayout {
    /// Parse the boot sector starting at byte `offset`; every layout value is
    /// still relative to the volume start, so a backup boot sector describes
    /// the same volume.
    fn parse_at(image: &[u8], offset: usize) -> Result<Self, FsError> {
        let boot = image.get(offset..).ok_or(FsError::InvalidBootSector)?;
        let bytes_per_sector = usize::from(le_u16(boot, 11).ok_or(FsError::InvalidBootSector)?);
        if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
            return Err(FsError::InvalidBootSector);
        }
        let sectors_per_cluster = usize::from(*boot.get(13).ok_or(FsError::InvalidBootSector)?);
        if sectors_per_cluster == 0
            || sectors_per_cluster > 128
            || !sectors_per_cluster.is_power_of_two()
        {
            return Err(FsError::InvalidBootSector);
        }
        let reserved_sectors = u32::from(le_u16(boot, 14).ok_or(FsError::InvalidBootSector)?);
        let raw_fat_count = u32::from(*boot.get(16).ok_or(FsError::InvalidBootSector)?);
        let fs_type16 = fixed_string(boot.get(54..62).unwrap_or(&[]));
        let fs_type32 = fixed_string(boot.get(82..90).unwrap_or(&[]));
        let named_tfat = is_tfat_type(&fs_type16) || is_tfat_type(&fs_type32);
        // A TFAT volume in a transaction zeroes the FAT count; its two copies
        // keep the layout the volume was formatted with.
        let fat_count = if raw_fat_count == 0 { 2 } else { raw_fat_count };
        let root_entries = u32::from(le_u16(boot, 17).ok_or(FsError::InvalidBootSector)?);
        let total16 = u32::from(le_u16(boot, 19).ok_or(FsError::InvalidBootSector)?);
        let fat16 = u32::from(le_u16(boot, 22).ok_or(FsError::InvalidBootSector)?);
        let total32 = le_u32(boot, 32).unwrap_or(0);
        let fat32 = le_u32(boot, 36).unwrap_or(0);
        let total_sectors = u64::from(if total16 != 0 { total16 } else { total32 });
        let fat_sectors = if fat16 != 0 { fat16 } else { fat32 };
        if reserved_sectors == 0
            || !(1..=4).contains(&fat_count)
            || total_sectors == 0
            || fat_sectors == 0
        {
            return Err(FsError::InvalidBootSector);
        }
        let cluster_size = bytes_per_sector
            .checked_mul(sectors_per_cluster)
            .ok_or(FsError::InvalidBootSector)?;
        let root_dir_sectors = (u64::from(root_entries) * 32).div_ceil(bytes_per_sector as u64);
        let overhead = u64::from(reserved_sectors)
            + u64::from(fat_count) * u64::from(fat_sectors)
            + root_dir_sectors;
        if total_sectors <= overhead {
            return Err(FsError::InvalidBootSector);
        }
        let cluster_count64 = (total_sectors - overhead) / sectors_per_cluster as u64;
        if cluster_count64 == 0 || cluster_count64 > u64::from(u32::MAX) {
            return Err(FsError::InvalidBootSector);
        }
        let cluster_count = cluster_count64 as u32;
        // The BPB layout is the stronger signal: a FAT32 BPB keeps the FAT16
        // size/root fields zero and stores them in the FAT32 area. mkfs.vfat
        // can produce such a layout on a volume whose cluster count falls in
        // the FAT16 range, so trust the layout before the cluster-count
        // heuristic.
        let (kind, variant) = if fat16 == 0 && fat32 != 0 && root_entries == 0 {
            (FsKind::Fat32, FatVariant::Fat32)
        } else if cluster_count64 < FAT12_MAX_CLUSTERS {
            (FsKind::Fat12, FatVariant::Fat12)
        } else if cluster_count64 < FAT16_MAX_CLUSTERS {
            (FsKind::Fat16, FatVariant::Fat16)
        } else {
            (FsKind::Fat32, FatVariant::Fat32)
        };
        let root_cluster = if variant == FatVariant::Fat32 {
            let root = le_u32(boot, 44).ok_or(FsError::InvalidBootSector)?;
            if root < 2 || u64::from(root) >= cluster_count64 + 2 {
                return Err(FsError::InvalidBootSector);
            }
            root
        } else {
            0
        };
        if variant == FatVariant::Fat32 && root_entries != 0 {
            return Err(FsError::InvalidBootSector);
        }
        if variant != FatVariant::Fat32 && root_entries == 0 {
            return Err(FsError::InvalidBootSector);
        }
        let fat_offset = u64::from(reserved_sectors) * bytes_per_sector as u64;
        let ext_flags = if variant == FatVariant::Fat32 {
            le_u16(boot, 40).unwrap_or(0)
        } else {
            0
        };
        let first_reserved = fat_copy_entry(image, variant, fat_offset, 1);
        let second_reserved = fat_copy_entry(
            image,
            variant,
            fat_offset + u64::from(fat_sectors) * bytes_per_sector as u64,
            1,
        );
        // TFAT keeps FAT0 stable and commits through FAT1: a zero entry 1 in
        // FAT0 says the second copy is the last known good one.
        let marker_second =
            fat_count > 1 && first_reserved == Some(0) && second_reserved != Some(0);
        let transaction_safe = named_tfat || raw_fat_count == 0 || marker_second;
        let active_fat = if variant == FatVariant::Fat32 && ext_flags & 0x0080 != 0 {
            let active = u32::from(ext_flags & 0x000F);
            if active < fat_count { active } else { 0 }
        } else if raw_fat_count == 0 || marker_second {
            1
        } else {
            0
        };
        let root_dir_offset =
            fat_offset + u64::from(fat_count) * u64::from(fat_sectors) * bytes_per_sector as u64;
        let root_dir_bytes = root_dir_sectors * bytes_per_sector as u64;
        let data_offset = root_dir_offset + root_dir_bytes;
        let oem = fixed_string(boot.get(3..11).unwrap_or(&[]));
        let (label_offset, fs_type_offset) = if variant == FatVariant::Fat32 {
            (71, 82)
        } else {
            (43, 54)
        };
        let label = fixed_string(boot.get(label_offset..label_offset + 11).unwrap_or(&[]));
        let fs_type = fixed_string(boot.get(fs_type_offset..fs_type_offset + 8).unwrap_or(&[]));
        let serial = le_u32(boot, if variant == FatVariant::Fat32 { 67 } else { 39 }).unwrap_or(0);
        Ok(Self {
            kind,
            variant,
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            reserved_sectors,
            fat_count,
            root_entries,
            total_sectors,
            fat_sectors,
            root_cluster,
            cluster_count,
            fat_offset,
            active_fat,
            transaction_safe,
            root_dir_offset,
            root_dir_bytes,
            data_offset,
            oem,
            label,
            serial,
            fs_type,
        })
    }

    fn volume_info(&self) -> VolumeInfo {
        let fat_table = self.fat_offset.saturating_add(
            u64::from(self.active_fat) * u64::from(self.fat_sectors) * self.bytes_per_sector as u64,
        );
        VolumeInfo {
            label: self.label.clone(),
            fs_type: self.fs_type.clone(),
            oem: Some(self.oem.clone()),
            serial: Some(self.serial),
            bytes_per_sector: Some(self.bytes_per_sector as u32),
            sectors_per_cluster: Some(self.sectors_per_cluster as u32),
            cluster_size: Some(self.cluster_size as u64),
            reserved_sectors: Some(u64::from(self.reserved_sectors)),
            fat_count: Some(u64::from(self.fat_count)),
            active_fat: (self.transaction_safe || self.active_fat != 0)
                .then_some(self.active_fat as u8),
            root_entries: Some(u64::from(self.root_entries)),
            total_sectors: Some(self.total_sectors),
            fat_size_sectors: Some(u64::from(self.fat_sectors)),
            fat_offset_sectors: Some(fat_table / self.bytes_per_sector as u64),
            root_cluster: (self.variant == FatVariant::Fat32)
                .then_some(u64::from(self.root_cluster)),
            root_dir_sectors: Some(self.root_dir_bytes / self.bytes_per_sector as u64),
            data_offset_sectors: Some(self.data_offset / self.bytes_per_sector as u64),
            total_clusters: Some(u64::from(self.cluster_count)),
            ..VolumeInfo::default()
        }
    }
}

/// Whether a boot sector has a plausible FAT BPB (and the 55AA signature).
fn looks_like_fat(image: &[u8]) -> bool {
    if image.get(510..512) != Some(&[0x55, 0xAA]) {
        return false;
    }
    let bytes_per_sector = le_u16(image, 11).unwrap_or(0);
    let sectors_per_cluster = image.get(13).copied().unwrap_or(0);
    let reserved = le_u16(image, 14).unwrap_or(0);
    let fat_count = image.get(16).copied().unwrap_or(0);
    let total = u32::from(le_u16(image, 19).unwrap_or(0)) | le_u32(image, 32).unwrap_or(0);
    matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        && sectors_per_cluster != 0
        && sectors_per_cluster.is_power_of_two()
        && reserved != 0
        // Zero is the FAT count of a TFAT volume in a transaction.
        && fat_count <= 4
        && total != 0
}

struct FatWalk<'a> {
    image: &'a [u8],
    layout: FatLayout,
    entries: Vec<FsEntry>,
    visited: BTreeSet<u32>,
    label: Option<String>,
    /// Descend into deleted directories, salvage deleted names and fall back
    /// to other FAT copies.
    recovering: bool,
    /// Paths already recorded, so a recovered entry cannot shadow a live one.
    seen: BTreeSet<String>,
    /// Rebuilt path of every directory cluster, for reattaching orphans.
    dir_paths: BTreeMap<u32, (String, usize)>,
}

impl<'a> FatWalk<'a> {
    fn walk(&mut self) {
        if self.layout.variant == FatVariant::Fat32 {
            let start = self.layout.root_cluster;
            if self.valid_cluster(start) {
                self.visited.insert(start);
                self.dir_paths.insert(start, (String::new(), 0));
                // Some formatters write 0 as the `..` of a top-level directory.
                self.dir_paths
                    .entry(0)
                    .or_insert_with(|| (String::new(), 0));
                let data = self.read_chain(start, MAX_DIRECTORY_BYTES);
                self.parse_dir(&data, "", true, 0, false);
            }
        } else {
            // The fixed root has no cluster; `..` of a top-level directory is 0.
            self.dir_paths.insert(0, (String::new(), 0));
            let offset = to_usize(self.layout.root_dir_offset);
            let length = to_usize(self.layout.root_dir_bytes);
            if let (Some(offset), Some(length)) = (offset, length)
                && let Some(data) = slice_at(self.image, offset, length)
            {
                self.parse_dir(data, "", true, 0, false);
            }
        }
    }

    fn valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && u64::from(cluster) < u64::from(self.layout.cluster_count) + 2
    }

    fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if !self.valid_cluster(cluster) {
            return None;
        }
        self.layout
            .data_offset
            .checked_add(u64::from(cluster - 2) * self.layout.cluster_size as u64)
    }

    fn fat_entry_in(&self, copy: u32, cluster: u32) -> Option<u32> {
        let table = self.layout.fat_offset.checked_add(
            u64::from(copy)
                * u64::from(self.layout.fat_sectors)
                * self.layout.bytes_per_sector as u64,
        )?;
        fat_copy_entry(self.image, self.layout.variant, table, cluster)
    }

    fn fat_entry(&self, cluster: u32) -> Option<u32> {
        self.fat_entry_in(self.layout.active_fat, cluster)
    }

    fn is_eoc(&self, value: u32) -> bool {
        match self.layout.variant {
            FatVariant::Fat12 => value >= 0x0FF8,
            FatVariant::Fat16 => value >= 0xFFF8,
            FatVariant::Fat32 => value & 0x0FFF_FFFF >= 0x0FFF_FFF8,
        }
    }

    fn is_bad(&self, value: u32) -> bool {
        match self.layout.variant {
            FatVariant::Fat12 => value == 0x0FF7,
            FatVariant::Fat16 => value == 0xFFF7,
            FatVariant::Fat32 => value & 0x0FFF_FFFF == 0x0FFF_FFF7,
        }
    }

    /// Follow a cluster chain for at most `limit` clusters, stopping at the
    /// end marker, a bad or free entry, or an out-of-range cluster. The step
    /// count is bounded by the cluster count, so a cycle terminates.
    fn chain_in(&self, copy: u32, start: u32, limit: usize) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut cluster = start;
        let mut steps = 0u32;
        while self.valid_cluster(cluster)
            && steps < self.layout.cluster_count
            && chain.len() < limit
        {
            chain.push(cluster);
            let Some(next) = self.fat_entry_in(copy, cluster) else {
                break;
            };
            if self.is_eoc(next) || self.is_bad(next) {
                break;
            }
            cluster = next;
            steps += 1;
        }
        chain
    }

    fn chain(&self, start: u32, limit: usize) -> Vec<u32> {
        self.chain_in(self.layout.active_fat, start, limit)
    }

    /// The longest chain any FAT copy gives: in recovery the active copy may
    /// be the damaged one.
    fn best_chain(&self, start: u32, limit: usize) -> Vec<u32> {
        let mut best = self.chain(start, limit);
        if !self.recovering || best.len() >= limit {
            return best;
        }
        for copy in 0..self.layout.fat_count {
            if copy == self.layout.active_fat {
                continue;
            }
            let chain = self.chain_in(copy, start, limit);
            if chain.len() > best.len() {
                best = chain;
            }
        }
        best
    }

    /// Clusters a recovered file occupies: the best chain, extended over
    /// contiguous free clusters when a deleted file's chain was freed.
    fn recovery_clusters(&self, start: u32, needed: usize) -> Vec<u32> {
        let mut clusters = self.best_chain(start, needed);
        if !self.recovering || clusters.len() >= needed {
            return clusters;
        }
        let mut next = clusters
            .last()
            .map(|&last| last.saturating_add(1))
            .unwrap_or(start);
        while clusters.len() < needed && self.valid_cluster(next) {
            if self.fat_entry(next) != Some(0) {
                break;
            }
            clusters.push(next);
            next = next.saturating_add(1);
        }
        clusters
    }

    fn read_chain(&self, start: u32, max_bytes: usize) -> Vec<u8> {
        let max_clusters = max_bytes.div_ceil(self.layout.cluster_size.max(1));
        let clusters = if self.recovering {
            self.best_chain(start, max_clusters)
        } else {
            self.chain(start, max_clusters)
        };
        let mut data = Vec::new();
        for cluster in clusters {
            if data.len() >= max_bytes {
                break;
            }
            let Some(offset) = self.cluster_offset(cluster).and_then(to_usize) else {
                continue;
            };
            let available = self.image.len().saturating_sub(offset);
            let take = available
                .min(self.layout.cluster_size)
                .min(max_bytes - data.len());
            if take > 0 {
                data.extend_from_slice(&self.image[offset..offset + take]);
            }
        }
        data
    }

    fn file_extents(&self, start: u32, size: u64) -> Vec<Extent> {
        let mut extents = Vec::new();
        if size == 0 || size > MAX_FILE_SIZE || !self.valid_cluster(start) {
            return extents;
        }
        let needed = size.div_ceil(self.layout.cluster_size as u64);
        let limit = usize::try_from(needed)
            .unwrap_or(MAX_FILE_CLUSTERS)
            .min(MAX_FILE_CLUSTERS);
        for cluster in self.recovery_clusters(start, limit) {
            if let Some(offset) = self.cluster_offset(cluster) {
                push_extent(&mut extents, offset, self.layout.cluster_size as u64, false);
            }
        }
        extents
    }

    /// Record an entry, dropping a recovered duplicate of a known path.
    fn push_entry(&mut self, entry: FsEntry) -> bool {
        if self.entries.len() >= MAX_ENTRIES {
            return false;
        }
        if self.recovering {
            let known = !self.seen.insert(entry.path.clone());
            if known && entry.recovered {
                return false;
            }
        }
        self.entries.push(entry);
        true
    }

    fn parse_dir(
        &mut self,
        data: &[u8],
        parent: &str,
        is_root: bool,
        depth: usize,
        recovered: bool,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        let mut lfn_parts: Vec<Vec<u16>> = Vec::new();
        let mut lfn_checksums: Vec<u8> = Vec::new();
        let mut lfn_next: Option<u8> = None;
        let mut deleted_lfn_parts: Vec<Vec<u16>> = Vec::new();
        let mut deleted_lfn_checksums: Vec<u8> = Vec::new();
        for entry in data.chunks_exact(32) {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            if entry[0] == 0x00 {
                break;
            }
            let attribute = entry[11];
            if attribute & 0x3F == 0x0F {
                self.collect_lfn(entry, &mut lfn_parts, &mut lfn_checksums, &mut lfn_next);
                if self.recovering && entry[0] == 0xE5 {
                    if deleted_lfn_parts.len() < MAX_LFN_PARTS {
                        deleted_lfn_parts.push(lfn_units(entry));
                        deleted_lfn_checksums.push(entry[13]);
                    }
                } else {
                    deleted_lfn_parts.clear();
                    deleted_lfn_checksums.clear();
                }
                continue;
            }
            let deleted = entry[0] == 0xE5;
            let short_name = fat_short_name(entry);
            let long_name =
                assemble_lfn(&lfn_parts, &lfn_checksums, lfn_next, entry).or_else(|| {
                    if deleted {
                        salvage_deleted_lfn(&deleted_lfn_parts, &deleted_lfn_checksums, entry)
                    } else {
                        None
                    }
                });
            lfn_parts.clear();
            lfn_checksums.clear();
            lfn_next = None;
            deleted_lfn_parts.clear();
            deleted_lfn_checksums.clear();
            if short_name.is_empty() || short_name == "." || short_name == ".." {
                continue;
            }
            if attribute & 0x08 != 0 {
                if is_root && !deleted {
                    let label: String = entry[..11]
                        .iter()
                        .map(|&byte| fat_name_byte(byte))
                        .collect::<String>()
                        .trim_end()
                        .to_string();
                    if !label.is_empty() {
                        self.label = Some(label);
                    }
                }
                continue;
            }
            let name = long_name.unwrap_or(short_name);
            let cluster = fat_entry_cluster(entry);
            let size = u64::from(le_u32(entry, 28).unwrap_or(0));
            let is_dir = attribute & 0x10 != 0;
            let extents = if is_dir {
                Vec::new()
            } else {
                self.file_extents(cluster, size)
            };
            let created = Timestamp::from_fat(
                le_u16(entry, 16).unwrap_or(0),
                le_u16(entry, 14).unwrap_or(0),
            );
            let modified = Timestamp::from_fat(
                le_u16(entry, 24).unwrap_or(0),
                le_u16(entry, 22).unwrap_or(0),
            );
            let accessed = Timestamp::from_fat(le_u16(entry, 18).unwrap_or(0), 0);
            let path = join_path(parent, &name);
            if is_dir && self.valid_cluster(cluster) {
                self.dir_paths
                    .entry(cluster)
                    .or_insert_with(|| (path.clone(), depth));
            }
            self.push_entry(FsEntry {
                path: path.clone(),
                name,
                is_dir,
                size,
                created,
                modified,
                accessed,
                first_block: u64::from(cluster),
                inode: None,
                deleted,
                attributes: u32::from(attribute),
                symlink: None,
                recovered,
                extents,
                valid_size: None,
            });
            // A deleted directory's cluster chain often survives; its children
            // then keep the original path below the reconstructed parent.
            if is_dir
                && (self.recovering || !deleted)
                && self.valid_cluster(cluster)
                && depth < MAX_DEPTH
                && self.visited.insert(cluster)
            {
                let data = self.read_chain(cluster, MAX_DIRECTORY_BYTES);
                self.parse_dir(&data, &path, false, depth + 1, recovered || deleted);
            }
        }
    }

    /// Attach directory clusters whose parent entry is gone.
    ///
    /// A directory names itself in `.` and its parent in `..`, so a cluster
    /// with no surviving parent entry can still be adopted below a directory
    /// that is already in the rebuilt tree. The adopted directory gets the
    /// placeholder name `ORPHAN_<cluster>`; its children keep their names.
    fn adopt_orphans(&mut self) {
        if !self.recovering {
            return;
        }
        let end = u64::from(self.layout.cluster_count)
            .saturating_add(2)
            .min(MAX_ORPHAN_SCAN);
        let mut candidates: Vec<(u32, u32)> = Vec::new();
        let mut cluster = 2u32;
        while u64::from(cluster) < end {
            if !self.visited.contains(&cluster)
                && let Some(parent) = self.orphan_parent(cluster)
            {
                candidates.push((cluster, parent));
                if candidates.len() >= MAX_ORPHAN_DIRS {
                    break;
                }
            }
            cluster += 1;
        }
        // Adopting one orphan can make its children attachable, so repeat the
        // candidate list until nothing more can be placed.
        loop {
            let mut progress = false;
            let mut index = 0;
            while index < candidates.len() {
                let (cluster, parent) = candidates[index];
                if self.visited.contains(&cluster) {
                    candidates.swap_remove(index);
                    continue;
                }
                let Some((parent_path, parent_depth)) = self.dir_paths.get(&parent).cloned() else {
                    index += 1;
                    continue;
                };
                candidates.swap_remove(index);
                if parent_depth >= MAX_DEPTH || self.entries.len() >= MAX_ENTRIES {
                    continue;
                }
                let path = join_path(&parent_path, &format!("ORPHAN_{cluster}"));
                self.visited.insert(cluster);
                self.dir_paths
                    .insert(cluster, (path.clone(), parent_depth + 1));
                let data = self.read_chain(cluster, MAX_DIRECTORY_BYTES);
                self.parse_dir(&data, &path, false, parent_depth + 1, true);
                progress = true;
            }
            if !progress {
                break;
            }
        }
    }

    /// The parent cluster of a directory cluster, from its `.` and `..`
    /// entries, which must agree that this is a directory.
    fn orphan_parent(&self, cluster: u32) -> Option<u32> {
        let offset = to_usize(self.cluster_offset(cluster)?)?;
        let data = slice_at(self.image, offset, self.layout.cluster_size)?;
        let dot = data.get(0..32)?;
        let dotdot = data.get(32..64)?;
        if dot[11] & 0x10 == 0 || dotdot[11] & 0x10 == 0 {
            return None;
        }
        if fat_short_name(dot) != "." || fat_short_name(dotdot) != ".." {
            return None;
        }
        if fat_entry_cluster(dot) != cluster {
            return None;
        }
        Some(fat_entry_cluster(dotdot))
    }

    fn collect_lfn(
        &self,
        entry: &[u8],
        parts: &mut Vec<Vec<u16>>,
        checksums: &mut Vec<u8>,
        next: &mut Option<u8>,
    ) {
        let raw = entry[0];
        if raw == 0xE5 {
            parts.clear();
            checksums.clear();
            *next = None;
            return;
        }
        let sequence = raw & 0x1F;
        if raw & 0x40 != 0 {
            parts.clear();
            checksums.clear();
            *next = Some(sequence);
        }
        if *next == Some(sequence) && sequence != 0 && parts.len() < MAX_LFN_PARTS {
            parts.push(lfn_units(entry));
            checksums.push(entry[13]);
            *next = sequence.checked_sub(1);
        } else {
            parts.clear();
            checksums.clear();
            *next = None;
        }
    }
}

/// One display character of a short FAT name.
fn fat_name_byte(byte: u8) -> char {
    match byte {
        0x20..=0x7E => byte as char,
        0 => ' ',
        _ => '?',
    }
}

/// The first cluster of a FAT directory entry.
fn fat_entry_cluster(entry: &[u8]) -> u32 {
    (u32::from(le_u16(entry, 20).unwrap_or(0)) << 16) | u32::from(le_u16(entry, 26).unwrap_or(0))
}

/// Decode the 8.3 name, applying the NT lowercase flags.
fn fat_short_name(entry: &[u8]) -> String {
    let mut base = String::new();
    for (index, &byte) in entry.iter().take(8).enumerate() {
        let byte = if index == 0 && byte == 0x05 {
            0xE5
        } else {
            byte
        };
        base.push(fat_name_byte(byte));
    }
    let mut extension: String = entry
        .iter()
        .take(11)
        .skip(8)
        .map(|&byte| fat_name_byte(byte))
        .collect();
    let ntres = entry.get(12).copied().unwrap_or(0);
    let mut base = base.trim_end().to_string();
    if ntres & 0x08 != 0 {
        base = base.to_lowercase();
    }
    if ntres & 0x10 != 0 {
        extension = extension.to_lowercase();
    }
    let extension = extension.trim_end();
    if extension.is_empty() {
        base
    } else {
        format!("{base}.{extension}")
    }
}

/// The 13 UTF-16 units of one VFAT long-name entry.
fn lfn_units(entry: &[u8]) -> Vec<u16> {
    let mut units = Vec::with_capacity(13);
    for range in [1..11, 14..26, 28..32] {
        for pair in entry[range].chunks_exact(2) {
            units.push(u16::from_le_bytes([pair[0], pair[1]]));
        }
    }
    units
}

/// The 8.3 checksum a VFAT long name carries.
fn lfn_checksum(short_name: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &byte in short_name.iter().take(11) {
        sum = sum.rotate_left(1).wrapping_add(byte);
    }
    sum
}

/// Rebuild a VFAT long name from its parts, if the sequence is complete and
/// every checksum matches the short name it belongs to.
fn assemble_lfn(
    parts: &[Vec<u16>],
    checksums: &[u8],
    next: Option<u8>,
    short_entry: &[u8],
) -> Option<String> {
    if next != Some(0) || parts.is_empty() {
        return None;
    }
    let checksum = lfn_checksum(short_entry);
    if checksums.iter().any(|&value| value != checksum) {
        return None;
    }
    let mut units = Vec::new();
    for part in parts.iter().rev() {
        units.extend_from_slice(part);
    }
    let units: Vec<u16> = units
        .into_iter()
        .take_while(|&unit| unit != 0 && unit != 0xFFFF)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

/// Rebuild a long name whose LFN entries were deleted with their short entry.
///
/// A deleted LFN entry keeps its name units and checksum but loses its
/// sequence byte, so the run is ordered by its position (the entry nearest the
/// short entry is the last part) and validated by finding a first name byte
/// whose checksum matches. The reconstructed long name does not depend on
/// which byte that is.
fn salvage_deleted_lfn(parts: &[Vec<u16>], checksums: &[u8], short_entry: &[u8]) -> Option<String> {
    if parts.is_empty() || parts.len() > MAX_LFN_PARTS || short_entry.len() < 11 {
        return None;
    }
    let checksum = *checksums.first()?;
    if checksums.iter().any(|&value| value != checksum) {
        return None;
    }
    let mut short_name = [0u8; 11];
    short_name.copy_from_slice(&short_entry[..11]);
    let mut matched = false;
    for first in 0u8..=0xFF {
        short_name[0] = first;
        if lfn_checksum(&short_name) == checksum {
            matched = true;
            break;
        }
    }
    if !matched {
        return None;
    }
    let mut units = Vec::new();
    for part in parts.iter().rev() {
        units.extend_from_slice(part);
    }
    let units: Vec<u16> = units
        .into_iter()
        .take_while(|&unit| unit != 0 && unit != 0xFFFF)
        .collect();
    if units.is_empty() || units.iter().any(|&unit| unit < 0x20 && unit != 0x09) {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_fat(image: &[u8]) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>), FsError> {
    read_fat_at(image, 0, false)
}

/// Parse a FAT volume whose boot sector is at `boot`, recovering deleted
/// structures when asked.
fn read_fat_at(
    image: &[u8],
    boot: usize,
    recovering: bool,
) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>), FsError> {
    let layout = FatLayout::parse_at(image, boot)?;
    let kind = layout.kind;
    let mut walk = FatWalk {
        image,
        layout,
        entries: Vec::new(),
        visited: BTreeSet::new(),
        label: None,
        recovering,
        seen: BTreeSet::new(),
        dir_paths: BTreeMap::new(),
    };
    walk.walk();
    walk.adopt_orphans();
    let mut volume = walk.layout.volume_info();
    if let Some(label) = walk.label.take() {
        volume.label = label;
    }
    Ok((kind, volume, walk.entries))
}

// ---------------------------------------------------------------------------
// exFAT
// ---------------------------------------------------------------------------

const EXFAT_OEM: &[u8] = b"EXFAT   ";
const EXFAT_END_OF_CHAIN: u32 = 0xFFFF_FFF8;

/// The parsed exFAT boot sector and layout.
struct ExfatLayout {
    bytes_per_sector: usize,
    sectors_per_cluster: usize,
    cluster_size: usize,
    fat_offset: u64,
    fat_length: u64,
    fat_count: u8,
    /// Zero-based FAT copy selected by VolumeFlags ActiveFat.
    active_fat: u8,
    heap_offset: u64,
    cluster_count: u32,
    root_cluster: u32,
    volume_length: u64,
    partition_offset: u64,
    serial: u32,
    revision: u16,
}

impl ExfatLayout {
    /// Parse the exFAT boot sector at byte `offset`; layout values stay
    /// relative to the volume start.
    fn parse_at(image: &[u8], offset: usize) -> Result<Self, FsError> {
        let boot = image.get(offset..).ok_or(FsError::InvalidBootSector)?;
        if boot.get(3..11) != Some(EXFAT_OEM) {
            return Err(FsError::InvalidBootSector);
        }
        let bytes_per_sector_shift = *boot.get(108).ok_or(FsError::InvalidBootSector)?;
        if !(9..=12).contains(&bytes_per_sector_shift) {
            return Err(FsError::InvalidBootSector);
        }
        let sectors_per_cluster_shift = *boot.get(109).ok_or(FsError::InvalidBootSector)?;
        if u32::from(bytes_per_sector_shift) + u32::from(sectors_per_cluster_shift) > 25 {
            return Err(FsError::InvalidBootSector);
        }
        let bytes_per_sector = 1usize << bytes_per_sector_shift;
        let sectors_per_cluster = 1usize << sectors_per_cluster_shift;
        let cluster_size = bytes_per_sector
            .checked_mul(sectors_per_cluster)
            .ok_or(FsError::InvalidBootSector)?;
        let partition_offset = le_u64(boot, 64).ok_or(FsError::InvalidBootSector)?;
        let volume_length = le_u64(boot, 72).ok_or(FsError::InvalidBootSector)?;
        let fat_offset = u64::from(le_u32(boot, 80).ok_or(FsError::InvalidBootSector)?);
        let fat_length = u64::from(le_u32(boot, 84).ok_or(FsError::InvalidBootSector)?);
        let heap_offset = u64::from(le_u32(boot, 88).ok_or(FsError::InvalidBootSector)?);
        let cluster_count = le_u32(boot, 92).ok_or(FsError::InvalidBootSector)?;
        let root_cluster = le_u32(boot, 96).ok_or(FsError::InvalidBootSector)?;
        let serial = le_u32(boot, 100).ok_or(FsError::InvalidBootSector)?;
        let revision = le_u16(boot, 104).ok_or(FsError::InvalidBootSector)?;
        let volume_flags = le_u16(boot, 106).ok_or(FsError::InvalidBootSector)?;
        // NumberOfFats 2 is the TexFAT marker: two FATs and two allocation
        // bitmaps, with ActiveFat choosing the pair in use.
        let fat_count = *boot.get(110).ok_or(FsError::InvalidBootSector)?;
        if !(1..=2).contains(&fat_count) {
            return Err(FsError::InvalidBootSector);
        }
        let active_fat = u8::from(volume_flags & 0x0001 != 0);
        if active_fat >= fat_count {
            return Err(FsError::InvalidBootSector);
        }
        if volume_length == 0
            || fat_offset == 0
            || fat_length == 0
            || cluster_count == 0
            || root_cluster < 2
            || u64::from(root_cluster) > u64::from(cluster_count) + 1
            || heap_offset
                < fat_offset
                    .checked_add(fat_length * u64::from(fat_count))
                    .ok_or(FsError::InvalidBootSector)?
        {
            return Err(FsError::InvalidBootSector);
        }
        let heap_end = heap_offset
            .checked_add(u64::from(cluster_count) * sectors_per_cluster as u64)
            .ok_or(FsError::InvalidBootSector)?;
        if heap_end > volume_length {
            return Err(FsError::InvalidBootSector);
        }
        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            fat_offset,
            fat_length,
            fat_count,
            active_fat,
            heap_offset,
            cluster_count,
            root_cluster,
            volume_length,
            partition_offset,
            serial,
            revision,
        })
    }

    fn volume_info(&self, label: String) -> VolumeInfo {
        let major = (self.revision >> 8) as u8;
        let minor = (self.revision & 0xFF) as u8;
        VolumeInfo {
            label,
            fs_type: if self.fat_count == 2 {
                "TexFAT".to_string()
            } else {
                "exFAT".to_string()
            },
            serial: Some(self.serial),
            bytes_per_sector: Some(self.bytes_per_sector as u32),
            sectors_per_cluster: Some(self.sectors_per_cluster as u32),
            cluster_size: Some(self.cluster_size as u64),
            fat_count: Some(u64::from(self.fat_count)),
            active_fat: (self.fat_count == 2).then_some(self.active_fat),
            total_sectors: Some(self.volume_length),
            fat_size_sectors: Some(self.fat_length),
            fat_offset_sectors: Some(
                self.fat_offset + u64::from(self.active_fat) * self.fat_length,
            ),
            root_cluster: Some(u64::from(self.root_cluster)),
            data_offset_sectors: Some(self.heap_offset),
            total_clusters: Some(u64::from(self.cluster_count)),
            partition_offset: Some(self.partition_offset),
            volume_length: Some(self.volume_length),
            revision: Some((major, minor)),
            ..VolumeInfo::default()
        }
    }
}

/// A file entry set being assembled from its 0x85/0xC0/0xC1 entries.
struct ExfatPending {
    deleted: bool,
    is_dir: bool,
    attributes: u16,
    created: Option<Timestamp>,
    modified: Option<Timestamp>,
    accessed: Option<Timestamp>,
    first_cluster: u32,
    size: u64,
    valid_size: u64,
    no_fat_chain: bool,
    name_length: u8,
    name_units: Vec<u16>,
}

impl ExfatPending {
    fn new(entry: &[u8]) -> Self {
        Self {
            deleted: entry[0] & 0x80 == 0,
            is_dir: le_u16(entry, 4).unwrap_or(0) & 0x10 != 0,
            attributes: le_u16(entry, 4).unwrap_or(0),
            created: Timestamp::from_exfat(le_u32(entry, 8).unwrap_or(0)),
            modified: Timestamp::from_exfat(le_u32(entry, 12).unwrap_or(0)),
            accessed: Timestamp::from_exfat(le_u32(entry, 16).unwrap_or(0)),
            first_cluster: 0,
            size: 0,
            valid_size: 0,
            no_fat_chain: false,
            name_length: 0,
            name_units: Vec::new(),
        }
    }

    fn stream(&mut self, entry: &[u8]) {
        self.no_fat_chain = entry[1] & 0x02 != 0;
        self.name_length = entry[3];
        self.valid_size = le_u64(entry, 5).unwrap_or(0);
        self.first_cluster = le_u32(entry, 13).unwrap_or(0);
        self.size = le_u64(entry, 17).unwrap_or(0);
    }

    fn add_name(&mut self, entry: &[u8]) {
        self.name_units.extend(
            entry[2..32]
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
        );
    }

    fn name(&self) -> String {
        let units: Vec<u16> = self
            .name_units
            .iter()
            .take(usize::from(self.name_length))
            .copied()
            .collect();
        String::from_utf16_lossy(&units)
    }
}

struct ExfatWalk<'a> {
    image: &'a [u8],
    layout: ExfatLayout,
    entries: Vec<FsEntry>,
    visited: BTreeSet<u32>,
    label: Option<String>,
    /// Descend into deleted directories and fall back to other FAT copies.
    recovering: bool,
    /// Paths already recorded, so a recovered entry cannot shadow a live one.
    seen: BTreeSet<String>,
}

impl<'a> ExfatWalk<'a> {
    fn walk(&mut self) {
        let start = self.layout.root_cluster;
        if self.valid_cluster(start) {
            self.visited.insert(start);
            let data = self.read_chain(start, MAX_DIRECTORY_BYTES);
            self.parse_dir(&data, "", 0, false);
        }
    }

    fn valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && u64::from(cluster) < u64::from(self.layout.cluster_count) + 2
    }

    fn cluster_offset(&self, cluster: u32) -> Option<u64> {
        if !self.valid_cluster(cluster) {
            return None;
        }
        let heap = self
            .layout
            .heap_offset
            .checked_mul(self.layout.bytes_per_sector as u64)?;
        heap.checked_add(u64::from(cluster - 2) * self.layout.cluster_size as u64)
    }

    fn fat_entry_in(&self, copy: u8, cluster: u32) -> Option<u32> {
        let table = self
            .layout
            .fat_offset
            .checked_add(u64::from(copy) * self.layout.fat_length)?;
        let offset = table
            .checked_mul(self.layout.bytes_per_sector as u64)?
            .checked_add(u64::from(cluster) * 4)?;
        le_u32(self.image, to_usize(offset)?)
    }

    fn fat_entry(&self, cluster: u32) -> Option<u32> {
        self.fat_entry_in(self.layout.active_fat, cluster)
    }

    fn chain_in(&self, copy: u8, start: u32, limit: usize) -> Vec<u32> {
        let mut chain = Vec::new();
        let mut cluster = start;
        let mut steps = 0u32;
        while self.valid_cluster(cluster)
            && steps < self.layout.cluster_count
            && chain.len() < limit
        {
            chain.push(cluster);
            let Some(next) = self.fat_entry_in(copy, cluster) else {
                break;
            };
            if next >= EXFAT_END_OF_CHAIN || next == 0xFFFF_FFF7 {
                break;
            }
            cluster = next;
            steps += 1;
        }
        chain
    }

    fn chain(&self, start: u32, limit: usize) -> Vec<u32> {
        self.chain_in(self.layout.active_fat, start, limit)
    }

    /// The longest chain any FAT copy gives, used in recovery.
    fn best_chain(&self, start: u32, limit: usize) -> Vec<u32> {
        let mut best = self.chain(start, limit);
        if !self.recovering || best.len() >= limit {
            return best;
        }
        for copy in 0..self.layout.fat_count {
            if copy == self.layout.active_fat {
                continue;
            }
            let chain = self.chain_in(copy, start, limit);
            if chain.len() > best.len() {
                best = chain;
            }
        }
        best
    }

    /// Clusters a recovered file occupies: the best chain, extended over
    /// contiguous free clusters when a deleted file's chain was freed.
    fn recovery_clusters(&self, start: u32, needed: usize) -> Vec<u32> {
        let mut clusters = self.best_chain(start, needed);
        if !self.recovering || clusters.len() >= needed {
            return clusters;
        }
        let mut next = clusters
            .last()
            .map(|&last| last.saturating_add(1))
            .unwrap_or(start);
        while clusters.len() < needed && self.valid_cluster(next) {
            if self.fat_entry(next) != Some(0) {
                break;
            }
            clusters.push(next);
            next = next.saturating_add(1);
        }
        clusters
    }

    fn read_chain(&self, start: u32, max_bytes: usize) -> Vec<u8> {
        let max_clusters = max_bytes.div_ceil(self.layout.cluster_size.max(1));
        let clusters = if self.recovering {
            self.best_chain(start, max_clusters)
        } else {
            self.chain(start, max_clusters)
        };
        let mut data = Vec::new();
        for cluster in clusters {
            if data.len() >= max_bytes {
                break;
            }
            let Some(offset) = self.cluster_offset(cluster).and_then(to_usize) else {
                continue;
            };
            let available = self.image.len().saturating_sub(offset);
            let take = available
                .min(self.layout.cluster_size)
                .min(max_bytes - data.len());
            if take > 0 {
                data.extend_from_slice(&self.image[offset..offset + take]);
            }
        }
        data
    }

    fn file_extents(&self, first_cluster: u32, size: u64, no_fat_chain: bool) -> Vec<Extent> {
        let mut extents = Vec::new();
        if size == 0 || size > MAX_FILE_SIZE || !self.valid_cluster(first_cluster) {
            return extents;
        }
        let needed = size.div_ceil(self.layout.cluster_size as u64);
        if no_fat_chain {
            let available =
                (u64::from(self.layout.cluster_count) + 2).saturating_sub(u64::from(first_cluster));
            let clusters = needed.min(available).min(MAX_FILE_CLUSTERS as u64);
            if let Some(offset) = self.cluster_offset(first_cluster) {
                push_extent(
                    &mut extents,
                    offset,
                    clusters * self.layout.cluster_size as u64,
                    false,
                );
            }
        } else {
            let limit = usize::try_from(needed)
                .unwrap_or(MAX_FILE_CLUSTERS)
                .min(MAX_FILE_CLUSTERS);
            for cluster in self.recovery_clusters(first_cluster, limit) {
                if let Some(offset) = self.cluster_offset(cluster) {
                    push_extent(&mut extents, offset, self.layout.cluster_size as u64, false);
                }
            }
        }
        extents
    }

    /// Record an entry, dropping a recovered duplicate of a known path.
    fn push_entry(&mut self, entry: FsEntry) -> bool {
        if self.entries.len() >= MAX_ENTRIES {
            return false;
        }
        if self.recovering {
            let known = !self.seen.insert(entry.path.clone());
            if known && entry.recovered {
                return false;
            }
        }
        self.entries.push(entry);
        true
    }

    fn parse_dir(&mut self, data: &[u8], parent: &str, depth: usize, recovered: bool) {
        if depth > MAX_DEPTH {
            return;
        }
        let mut pending: Option<ExfatPending> = None;
        let mut remaining = 0u8;
        for entry in data.chunks_exact(32) {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            let entry_type = entry[0];
            if entry_type == 0 {
                break;
            }
            let base = entry_type & 0x7F;
            if base == 0x05 {
                if let Some(finished) = pending.take() {
                    self.finish_entry(finished, parent, depth, recovered);
                }
                pending = Some(ExfatPending::new(entry));
                remaining = entry[1];
                continue;
            }
            if let Some(file) = pending.as_mut() {
                match base {
                    0x40 => file.stream(entry),
                    0x41 => file.add_name(entry),
                    _ => {}
                }
                remaining = remaining.saturating_sub(1);
                if remaining == 0 {
                    let finished = pending.take().expect("pending entry exists");
                    self.finish_entry(finished, parent, depth, recovered);
                }
                continue;
            }
            match base {
                0x02 if entry_type & 0x80 != 0 => {
                    let count = usize::from(entry[1]).min(11);
                    let label = utf16_string(entry.get(2..2 + count * 2).unwrap_or(&[]));
                    if !label.is_empty() {
                        self.label = Some(label);
                    }
                }
                // 0x01 allocation bitmap and 0x03 upcase table are metadata.
                _ => {}
            }
        }
        if let Some(finished) = pending.take() {
            self.finish_entry(finished, parent, depth, recovered);
        }
    }

    fn finish_entry(&mut self, file: ExfatPending, parent: &str, depth: usize, recovered: bool) {
        if self.entries.len() >= MAX_ENTRIES {
            return;
        }
        let name = file.name();
        if name.is_empty() {
            return;
        }
        let path = join_path(parent, &name);
        let extents = if file.is_dir {
            Vec::new()
        } else {
            self.file_extents(file.first_cluster, file.size, file.no_fat_chain)
        };
        let valid_size = if file.valid_size < file.size {
            Some(file.valid_size)
        } else {
            None
        };
        self.push_entry(FsEntry {
            path: path.clone(),
            name,
            is_dir: file.is_dir,
            size: file.size,
            created: file.created,
            modified: file.modified,
            accessed: file.accessed,
            first_block: u64::from(file.first_cluster),
            inode: None,
            deleted: file.deleted,
            attributes: u32::from(file.attributes),
            symlink: None,
            recovered,
            extents,
            valid_size,
        });
        // The entry set of a deleted directory survives with its name; walking
        // it rebuilds the paths below the deleted parent.
        if file.is_dir
            && (self.recovering || !file.deleted)
            && self.valid_cluster(file.first_cluster)
            && depth < MAX_DEPTH
            && self.visited.insert(file.first_cluster)
        {
            let data = self.read_chain(file.first_cluster, MAX_DIRECTORY_BYTES);
            self.parse_dir(&data, &path, depth + 1, recovered || file.deleted);
        }
    }
}

fn read_exfat(image: &[u8]) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>), FsError> {
    read_exfat_at(image, 0, false)
}

/// Parse an exFAT volume whose boot sector is at `boot`.
fn read_exfat_at(
    image: &[u8],
    boot: usize,
    recovering: bool,
) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>), FsError> {
    let layout = ExfatLayout::parse_at(image, boot)?;
    let mut walk = ExfatWalk {
        image,
        layout,
        entries: Vec::new(),
        visited: BTreeSet::new(),
        label: None,
        recovering,
        seen: BTreeSet::new(),
    };
    walk.walk();
    let kind = if walk.layout.fat_count == 2 {
        FsKind::TexFat
    } else {
        FsKind::ExFat
    };
    let volume = walk
        .layout
        .volume_info(walk.label.take().unwrap_or_default());
    Ok((kind, volume, walk.entries))
}

// ---------------------------------------------------------------------------
// ext2/3/4
// ---------------------------------------------------------------------------

const EXT_SUPERBLOCK: usize = 1024;
const EXT_MAGIC: u16 = 0xEF53;
const EXT_SB_MAGIC: usize = 56;
const EXT_SB_INODES_COUNT: usize = 0;
const EXT_SB_BLOCKS_COUNT_LO: usize = 4;
const EXT_SB_FIRST_DATA_BLOCK: usize = 20;
const EXT_SB_LOG_BLOCK_SIZE: usize = 24;
const EXT_SB_BLOCKS_PER_GROUP: usize = 32;
const EXT_SB_INODES_PER_GROUP: usize = 40;
const EXT_SB_MTIME: usize = 44;
const EXT_SB_WTIME: usize = 48;
const EXT_SB_MNT_COUNT: usize = 52;
const EXT_SB_REV_LEVEL: usize = 76;
const EXT_SB_INODE_SIZE: usize = 88;
const EXT_SB_FEATURE_COMPAT: usize = 92;
const EXT_SB_FEATURE_INCOMPAT: usize = 96;
const EXT_SB_FEATURE_RO_COMPAT: usize = 100;
const EXT_SB_UUID: usize = 104;
const EXT_SB_VOLUME_NAME: usize = 120;
const EXT_SB_JOURNAL_INUM: usize = 224;
const EXT_SB_DESC_SIZE: usize = 254;
const EXT_SB_BLOCKS_COUNT_HI: usize = 0x150;

const EXT_FEATURE_COMPAT_HAS_JOURNAL: u32 = 0x0004;
const EXT_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
const EXT_FEATURE_INCOMPAT_META_BG: u32 = 0x0010;
const EXT_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
const EXT_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT_FEATURE_INCOMPAT_FLEX_BG: u32 = 0x0200;
const EXT_FEATURE_RO_COMPAT_HUGE_FILE: u32 = 0x0008;
const EXT_FEATURE_RO_COMPAT_DIR_NLINK: u32 = 0x0020;
const EXT_FEATURE_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
const EXT_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

const EXT_INODE_FL_EXTENTS: u32 = 0x0008_0000;
const EXT_INODE_FL_INLINE_DATA: u32 = 0x1000_0000;
const EXT_INODE_FL_ENCRYPT: u32 = 0x0000_0800;
const EXT_INODE_FL_COMPRESSED: u32 = 0x0000_0004;
const EXTENT_MAGIC: u16 = 0xF30A;
/// Bytes of file data held in the 60-byte `i_block` area of an inline inode.
const EXT_INLINE_DATA_SIZE: usize = 60;
/// Magic at the start of an ext extended-attribute header (`0xEA020000`).
const EXT_XATTR_MAGIC: u32 = 0xEA02_0000;
/// `e_name_index` of the `system` extended attributes, which hold inline data.
const EXT_XATTR_INDEX_SYSTEM: u8 = 8;
/// Name of the inline-data extended attribute within the `system` index.
const EXT_XATTR_SYSTEM_DATA: &[u8] = b"data";
/// Inode field holding the low 32 bits of the external xattr block number.
const EXT_INODE_FILE_ACL_LO: usize = 104;
/// Inode field holding bits 32.. of the external xattr block number (64-bit only).
const EXT_INODE_FILE_ACL_HIGH: usize = 118;
/// Size of the part of an inode before `i_extra_isize` and the ibody xattrs.
const EXT_GOOD_OLD_INODE_SIZE: usize = 128;

/// The parsed ext superblock and layout.
struct ExtLayout {
    kind: FsKind,
    block_size: usize,
    first_data_block: u64,
    blocks_count: u64,
    inodes_count: u64,
    blocks_per_group: u64,
    inodes_per_group: u64,
    inode_size: usize,
    desc_size: usize,
    group_desc_offset: u64,
    has_64bit: bool,
    has_filetype: bool,
    feature_compat: u32,
    feature_incompat: u32,
    feature_ro_compat: u32,
    uuid: [u8; 16],
    label: String,
    last_mount: Option<Timestamp>,
    last_write: Option<Timestamp>,
    mount_count: u32,
    journal_inode: u64,
    block_bitmap: Option<u64>,
    inode_bitmap: Option<u64>,
    inode_table: Option<u64>,
}

impl ExtLayout {
    /// Parse the superblock at byte `superblock_offset`; a backup superblock
    /// in a later group has its group descriptor table in the next block.
    fn parse_at(image: &[u8], superblock_offset: usize) -> Result<Self, FsError> {
        let magic = superblock_offset
            .checked_add(EXT_SB_MAGIC)
            .and_then(|offset| le_u16(image, offset));
        if magic != Some(EXT_MAGIC) {
            return Err(FsError::InvalidSuperblock);
        }
        let superblock = image
            .get(superblock_offset..)
            .ok_or(FsError::InvalidSuperblock)?;
        let inodes_count =
            u64::from(le_u32(superblock, EXT_SB_INODES_COUNT).ok_or(FsError::InvalidSuperblock)?);
        let blocks_lo = u64::from(
            le_u32(superblock, EXT_SB_BLOCKS_COUNT_LO).ok_or(FsError::InvalidSuperblock)?,
        );
        let first_data_block = u64::from(
            le_u32(superblock, EXT_SB_FIRST_DATA_BLOCK).ok_or(FsError::InvalidSuperblock)?,
        );
        let log_block_size =
            le_u32(superblock, EXT_SB_LOG_BLOCK_SIZE).ok_or(FsError::InvalidSuperblock)?;
        if log_block_size > 6 {
            return Err(FsError::InvalidSuperblock);
        }
        let block_size = 1024usize << log_block_size;
        let blocks_per_group = u64::from(
            le_u32(superblock, EXT_SB_BLOCKS_PER_GROUP).ok_or(FsError::InvalidSuperblock)?,
        );
        let inodes_per_group = u64::from(
            le_u32(superblock, EXT_SB_INODES_PER_GROUP).ok_or(FsError::InvalidSuperblock)?,
        );
        let feature_compat = le_u32(superblock, EXT_SB_FEATURE_COMPAT).unwrap_or(0);
        let feature_incompat = le_u32(superblock, EXT_SB_FEATURE_INCOMPAT).unwrap_or(0);
        let feature_ro_compat = le_u32(superblock, EXT_SB_FEATURE_RO_COMPAT).unwrap_or(0);
        let has_64bit = feature_incompat & EXT_FEATURE_INCOMPAT_64BIT != 0;
        let blocks_hi = if has_64bit {
            u64::from(le_u32(superblock, EXT_SB_BLOCKS_COUNT_HI).unwrap_or(0))
        } else {
            0
        };
        let blocks_count = blocks_lo | blocks_hi << 32;
        if inodes_count == 0
            || blocks_count == 0
            || blocks_per_group == 0
            || inodes_per_group == 0
            || first_data_block >= blocks_count
        {
            return Err(FsError::InvalidSuperblock);
        }
        let rev_level = le_u32(superblock, EXT_SB_REV_LEVEL).unwrap_or(0);
        let inode_size = if rev_level == 0 {
            128
        } else {
            usize::from(le_u16(superblock, EXT_SB_INODE_SIZE).unwrap_or(0))
        };
        if inode_size < 128 || inode_size > block_size || inode_size % 128 != 0 {
            return Err(FsError::InvalidSuperblock);
        }
        let raw_desc_size = usize::from(le_u16(superblock, EXT_SB_DESC_SIZE).unwrap_or(0));
        let desc_size = if has_64bit {
            if raw_desc_size == 0 {
                64
            } else {
                raw_desc_size
            }
        } else {
            32
        };
        if desc_size < 32 || desc_size > block_size || desc_size % 8 != 0 {
            return Err(FsError::InvalidSuperblock);
        }
        if has_64bit && desc_size < 64 {
            return Err(FsError::InvalidSuperblock);
        }
        let group_desc_offset = {
            let block = (superblock_offset as u64) / block_size as u64;
            block
                .checked_add(1)
                .and_then(|block| block.checked_mul(block_size as u64))
                .ok_or(FsError::InvalidSuperblock)?
        };

        let mut uuid = [0u8; 16];
        if let Some(bytes) = slice_at(superblock, EXT_SB_UUID, 16) {
            uuid.copy_from_slice(bytes);
        }
        let label = fixed_string(
            superblock
                .get(EXT_SB_VOLUME_NAME..EXT_SB_VOLUME_NAME + 16)
                .unwrap_or(&[]),
        );
        let last_mount = le_u32(superblock, EXT_SB_MTIME)
            .filter(|&value| value != 0)
            .and_then(|value| Timestamp::from_unix(i64::from(value)));
        let last_write = le_u32(superblock, EXT_SB_WTIME)
            .filter(|&value| value != 0)
            .and_then(|value| Timestamp::from_unix(i64::from(value)));
        let mount_count = u32::from(le_u16(superblock, EXT_SB_MNT_COUNT).unwrap_or(0));
        let journal_inode = u64::from(le_u32(superblock, EXT_SB_JOURNAL_INUM).unwrap_or(0));

        let has_filetype = feature_incompat & EXT_FEATURE_INCOMPAT_FILETYPE != 0;
        let kind = classify_ext(feature_compat, feature_incompat, feature_ro_compat);

        let mut layout = Self {
            kind,
            block_size,
            first_data_block,
            blocks_count,
            inodes_count,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            group_desc_offset,
            has_64bit,
            has_filetype,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            label,
            last_mount,
            last_write,
            mount_count,
            journal_inode,
            block_bitmap: None,
            inode_bitmap: None,
            inode_table: None,
        };
        layout.read_group_zero(image);
        Ok(layout)
    }

    /// Record group 0's bitmap and inode table blocks, when readable.
    fn read_group_zero(&mut self, image: &[u8]) {
        let Some(offset) = to_usize(self.group_desc_offset) else {
            return;
        };
        let Some(descriptor) = slice_at(image, offset, self.desc_size) else {
            return;
        };
        let high = |offset: usize| -> u64 {
            if self.has_64bit && self.desc_size >= 64 {
                u64::from(le_u32(descriptor, offset).unwrap_or(0))
            } else {
                0
            }
        };
        self.block_bitmap = le_u32(descriptor, 0).map(|low| u64::from(low) | high(32) << 32);
        self.inode_bitmap = le_u32(descriptor, 4).map(|low| u64::from(low) | high(36) << 32);
        self.inode_table = le_u32(descriptor, 8).map(|low| u64::from(low) | high(40) << 32);
    }

    fn volume_info(&self) -> VolumeInfo {
        VolumeInfo {
            label: self.label.clone(),
            fs_type: self.kind.label().to_string(),
            uuid: Some(self.uuid),
            inode_count: Some(self.inodes_count),
            block_count: Some(self.blocks_count),
            first_data_block: Some(self.first_data_block),
            block_size: Some(self.block_size as u64),
            inodes_per_group: Some(self.inodes_per_group),
            blocks_per_group: Some(self.blocks_per_group),
            inode_size: Some(self.inode_size as u64),
            feature_compat: Some(self.feature_compat),
            feature_incompat: Some(self.feature_incompat),
            feature_ro_compat: Some(self.feature_ro_compat),
            last_mount: self.last_mount,
            last_write: self.last_write,
            mount_count: Some(self.mount_count),
            journal_inode: Some(self.journal_inode),
            block_bitmap: self.block_bitmap,
            inode_bitmap: self.inode_bitmap,
            inode_table: self.inode_table,
            ..VolumeInfo::default()
        }
    }
}

fn classify_ext(compat: u32, incompat: u32, ro_compat: u32) -> FsKind {
    let ext4 = incompat
        & (EXT_FEATURE_INCOMPAT_EXTENTS
            | EXT_FEATURE_INCOMPAT_64BIT
            | EXT_FEATURE_INCOMPAT_FLEX_BG
            | EXT_FEATURE_INCOMPAT_META_BG)
        != 0
        || ro_compat
            & (EXT_FEATURE_RO_COMPAT_HUGE_FILE
                | EXT_FEATURE_RO_COMPAT_DIR_NLINK
                | EXT_FEATURE_RO_COMPAT_EXTRA_ISIZE
                | EXT_FEATURE_RO_COMPAT_METADATA_CSUM)
            != 0;
    if ext4 {
        FsKind::Ext4
    } else if compat & EXT_FEATURE_COMPAT_HAS_JOURNAL != 0 {
        FsKind::Ext3
    } else {
        FsKind::Ext2
    }
}

/// Find the `system.data` entry in one xattr container.
///
/// `first_entry` is where the entries start in `container`; value offsets are
/// relative to `value_base` (the first entry for ibody xattrs, the block
/// start for an external block). Entries are 16-byte headers plus the name,
/// padded to four bytes, ended by a zero word. Every offset and length from
/// the image is checked against `container` before it is used: entry headers
/// and names must fit, names must not contain a NUL, and a found value must
/// not overlap the entries and must fit in the container. A value stored in
/// a separate ea inode (`e_value_inum != 0`) is rejected, as for inline data
/// in the kernel.
fn find_system_data(container: &[u8], first_entry: usize, value_base: usize) -> SystemData {
    let mut offset = first_entry;
    let mut found: Option<(usize, usize)> = None;
    let mut found_invalid = false;
    loop {
        let Some(first_word) = le_u32(container, offset) else {
            return if found_invalid || found.is_some() {
                SystemData::Invalid
            } else {
                SystemData::NotFound
            };
        };
        if first_word == 0 {
            let terminator = offset;
            if found_invalid {
                return SystemData::Invalid;
            }
            let Some((value_offs, value_size)) = found else {
                return SystemData::NotFound;
            };
            let Some(value_offset) = value_base.checked_add(value_offs) else {
                return SystemData::Invalid;
            };
            if value_size == 0 {
                return SystemData::Found {
                    offset: value_offset,
                    length: 0,
                };
            }
            // The value may not overlap the entries or the terminator word,
            // and it must fit in the container.
            let after_entries = terminator.checked_add(4);
            let value_end = value_offset.checked_add(value_size);
            return match (after_entries, value_end) {
                (Some(after_entries), Some(value_end))
                    if value_offset >= after_entries && value_end <= container.len() =>
                {
                    SystemData::Found {
                        offset: value_offset,
                        length: value_size,
                    }
                }
                _ => SystemData::Invalid,
            };
        }
        if offset
            .checked_add(16)
            .is_none_or(|end| end > container.len())
        {
            return SystemData::Invalid;
        }
        let name_len = usize::from(container[offset]);
        let name_index = container[offset + 1];
        let value_offs = usize::from(le_u16(container, offset + 2).unwrap_or(0));
        let value_inum = le_u32(container, offset + 4).unwrap_or(0);
        let value_size =
            usize::try_from(le_u32(container, offset + 8).unwrap_or(0)).unwrap_or(usize::MAX);
        let Some(name) = offset
            .checked_add(16)
            .and_then(|start| start.checked_add(name_len))
            .and_then(|end| container.get(offset + 16..end))
        else {
            return SystemData::Invalid;
        };
        if name.contains(&0) {
            return SystemData::Invalid;
        }
        // The next entry, and the 4-byte terminator after the last one, must fit.
        let entry_len = (16 + name_len + 3) & !3;
        let Some(next) = offset.checked_add(entry_len) else {
            return SystemData::Invalid;
        };
        if next.checked_add(4).is_none_or(|end| end > container.len()) {
            return SystemData::Invalid;
        }
        if name_index == EXT_XATTR_INDEX_SYSTEM
            && name == EXT_XATTR_SYSTEM_DATA
            && found.is_none()
            && !found_invalid
        {
            if value_inum != 0 {
                found_invalid = true;
            } else {
                found = Some((value_offs, value_size));
            }
        }
        offset = next;
    }
}

/// One decoded ext inode.
#[derive(Clone)]
struct ExtInode {
    mode: u16,
    size: u64,
    atime: u32,
    mtime: u32,
    dtime: u32,
    links: u16,
    /// `i_generation`: incremented on reuse, so a journal copy and the
    /// live copy of a reused inode carry different generations.
    generation: u32,
    crtime: Option<u32>,
    flags: u32,
    /// `i_blocks` in 512-byte units; tells a fast symlink from a slow one.
    blocks_512: u32,
    /// The 60-byte `i_block` area: block pointers or an extent header.
    block: [u8; 60],
    /// Image offset of this inode, so inline data can point into the inode.
    offset: u64,
    /// `i_extra_isize`: bytes of extra inode fields after the first 128.
    extra_isize: usize,
    /// External xattr block from `i_file_acl_lo`/`l_i_file_acl_high`, or 0.
    file_acl: u64,
}

/// Outcome of searching one xattr container for the `system.data` entry.
enum SystemData {
    /// A valid entry; `offset` is within the searched container.
    Found { offset: usize, length: usize },
    /// No such entry in a well-formed container.
    NotFound,
    /// The entry or container is malformed.
    Invalid,
}

impl ExtInode {
    fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }

    fn is_regular(&self) -> bool {
        self.mode & 0xF000 == 0x8000
    }

    fn is_symlink(&self) -> bool {
        self.mode & 0xF000 == 0xA000
    }

    fn is_inline_data(&self) -> bool {
        self.flags & EXT_INODE_FL_INLINE_DATA != 0
    }

    /// An inode as it stood before deletion: still linked, no deletion time.
    fn is_pre_delete(&self) -> bool {
        self.dtime == 0 && self.links > 0
    }

    /// Encrypted and compressed inodes are listed but never decoded.
    fn is_undecoded(&self) -> bool {
        self.flags & (EXT_INODE_FL_ENCRYPT | EXT_INODE_FL_COMPRESSED) != 0
    }

    fn block_pointer(&self, index: usize) -> u32 {
        let offset = index * 4;
        u32::from_le_bytes([
            self.block[offset],
            self.block[offset + 1],
            self.block[offset + 2],
            self.block[offset + 3],
        ])
    }

    fn modified(&self) -> Option<Timestamp> {
        (self.mtime != 0)
            .then(|| Timestamp::from_unix(i64::from(self.mtime)))
            .flatten()
    }

    fn accessed(&self) -> Option<Timestamp> {
        (self.atime != 0)
            .then(|| Timestamp::from_unix(i64::from(self.atime)))
            .flatten()
    }

    fn created(&self) -> Option<Timestamp> {
        self.crtime
            .filter(|&value| value != 0)
            .and_then(|value| Timestamp::from_unix(i64::from(value)))
    }
}

struct ExtWalk<'a> {
    image: &'a [u8],
    layout: ExtLayout,
    entries: Vec<FsEntry>,
    visited: BTreeSet<u64>,
    /// Descend into deleted directories and scan directory slack.
    recovering: bool,
    /// Paths already recorded, so a recovered entry cannot shadow a live one.
    seen: BTreeSet<String>,
    /// Rebuilt path of every directory inode, for reattaching orphans.
    dir_paths: BTreeMap<u64, (String, usize)>,
    /// Inodes decoded from journal copies of inode-table blocks, used only
    /// when the live inode is deleted or absent.
    journal_inodes: BTreeMap<u64, ExtInode>,
}

fn decode_ext_inode(raw: &[u8], offset: u64, layout: &ExtLayout) -> Option<ExtInode> {
    let mode = le_u16(raw, 0)?;
    if mode == 0 {
        return None;
    }
    let size_low = u64::from(le_u32(raw, 4)?);
    let size_high = u64::from(le_u32(raw, 108).unwrap_or(0));
    let kind = mode & 0xF000;
    let size = if kind == 0x8000 || kind == 0xA000 {
        size_low | size_high << 32
    } else {
        size_low
    };
    let extra_isize = le_u16(raw, 128).unwrap_or(0);
    let crtime = if layout.inode_size >= 148 && extra_isize >= 20 {
        le_u32(raw, 144)
    } else {
        None
    };
    let mut block = [0u8; 60];
    block.copy_from_slice(slice_at(raw, 40, 60)?);
    let file_acl_low = u64::from(le_u32(raw, EXT_INODE_FILE_ACL_LO).unwrap_or(0));
    let file_acl_high = if layout.has_64bit {
        u64::from(le_u16(raw, EXT_INODE_FILE_ACL_HIGH).unwrap_or(0))
    } else {
        0
    };
    Some(ExtInode {
        mode,
        size,
        atime: le_u32(raw, 8).unwrap_or(0),
        mtime: le_u32(raw, 16).unwrap_or(0),
        dtime: le_u32(raw, 20).unwrap_or(0),
        links: le_u16(raw, 26).unwrap_or(0),
        generation: le_u32(raw, 100).unwrap_or(0),
        crtime,
        flags: le_u32(raw, 32).unwrap_or(0),
        blocks_512: le_u32(raw, 28).unwrap_or(0),
        block,
        offset,
        extra_isize: usize::from(extra_isize),
        file_acl: file_acl_low | file_acl_high << 32,
    })
}

impl<'a> ExtWalk<'a> {
    fn walk(&mut self) {
        self.visited.insert(2);
        self.dir_paths.insert(2, (String::new(), 0));
        self.walk_dir(2, "", 0, false);
    }

    fn bytes(&self, offset: u64, length: usize) -> Option<&'a [u8]> {
        let image = self.image;
        slice_at(image, to_usize(offset)?, length)
    }

    fn block(&self, number: u64) -> Option<&'a [u8]> {
        let offset = number.checked_mul(self.layout.block_size as u64)?;
        self.bytes(offset, self.layout.block_size)
    }

    /// Byte offset of an inode from its group descriptor's inode table.
    fn inode_offset(&self, inode: u64) -> Option<u64> {
        if inode == 0 || inode > self.layout.inodes_count {
            return None;
        }
        let group = (inode - 1) / self.layout.inodes_per_group;
        let index = (inode - 1) % self.layout.inodes_per_group;
        let table = self.group_table_block(group)?;
        table
            .checked_mul(self.layout.block_size as u64)?
            .checked_add(index.checked_mul(self.layout.inode_size as u64)?)
    }

    fn read_inode(&self, inode: u64) -> Option<ExtInode> {
        let offset = self.inode_offset(inode)?;
        let raw = self.bytes(offset, self.layout.inode_size)?;
        decode_ext_inode(raw, offset, &self.layout)
    }

    /// Decode an inode from a journal copy of its inode-table block whose
    /// live copy is deleted or absent, falling back to the live inode.
    fn recovery_inode(&self, inode: u64) -> Option<ExtInode> {
        self.recovery_inode_with_provenance(inode)
            .map(|(data, _)| data)
    }

    /// As [`ExtWalk::recovery_inode`], plus whether the inode counts as
    /// deleted from the *live* copy's provenance: the live inode is absent
    /// (only the journal copy survives) or carries a deletion time. A
    /// journal copy taken before the deletion has `dtime == 0` of its own,
    /// so callers creating entries must not derive `deleted` from it.
    fn recovery_inode_with_provenance(&self, inode: u64) -> Option<(ExtInode, bool)> {
        let live = self.read_inode(inode);
        if !self.recovering {
            return live.map(|live| {
                let deleted = live.dtime != 0;
                (live, deleted)
            });
        }
        let Some(journal) = self.journal_inodes.get(&inode) else {
            return live.map(|live| {
                let deleted = live.dtime != 0;
                (live, deleted)
            });
        };
        match live {
            None => Some((journal.clone(), true)),
            Some(live) if live.dtime != 0 => Some((journal.clone(), true)),
            Some(live) => Some((live, false)),
        }
    }

    /// Whether a name recovered from the journal may carry this inode's
    /// data: only when the live inode is deleted or absent (so the data
    /// comes from a journal copy or the deleted live copy), or when the
    /// journal copy and the live inode are the same generation. A live,
    /// since-reused inode would otherwise lend the new file's bytes to
    /// the old journal name.
    fn journal_name_adoptable(&self, inode: u64) -> bool {
        match self.read_inode(inode) {
            None => true,
            Some(live) if live.dtime != 0 => true,
            Some(live) => self
                .journal_inodes
                .get(&inode)
                .is_some_and(|journal| journal.generation == live.generation),
        }
    }

    /// Whether the recovery inode for `inode` is usable slack evidence: a
    /// live deletion, or only a journal copy survives.
    fn recovery_inode_deleted(&self, inode: u64) -> bool {
        match self.read_inode(inode) {
            None => self.journal_inodes.contains_key(&inode),
            Some(live) => live.dtime != 0,
        }
    }

    /// Inode-table block ranges as `(first block, block count, group)`.
    fn inode_table_ranges(&self) -> Vec<(u64, u64, u64)> {
        let mut ranges = Vec::new();
        if self.layout.inodes_per_group == 0 || self.layout.block_size == 0 {
            return ranges;
        }
        let groups = self
            .layout
            .inodes_count
            .div_ceil(self.layout.inodes_per_group);
        let blocks_per_table = (self
            .layout
            .inodes_per_group
            .saturating_mul(self.layout.inode_size as u64))
        .div_ceil(self.layout.block_size as u64);
        for group in 0..groups {
            if ranges.len() >= MAX_EXT_DIR_BLOCKS {
                break;
            }
            // Group descriptors are sequential: once one lies past the
            // image (or its offset overflows) no later one is readable,
            // so stop instead of scanning a crafted group count.
            let descriptor_offset = self.layout.group_desc_offset.checked_add(
                group
                    .checked_mul(self.layout.desc_size as u64)
                    .unwrap_or(u64::MAX),
            );
            if descriptor_offset.is_none_or(|offset| {
                offset.saturating_add(self.layout.desc_size as u64) > self.image.len() as u64
            }) {
                break;
            }
            if let Some(table) = self.group_table_block(group)
                && table != 0
            {
                ranges.push((table, blocks_per_table, group));
            }
        }
        ranges
    }

    fn inode_table_blocks(&self) -> BTreeSet<u64> {
        let mut blocks = BTreeSet::new();
        let ranges = self.inode_table_ranges();
        // Cap total iterations, not just insertions: overlapping ranges
        // or a crafted huge count must not spin past the cap.
        let iteration_cap = MAX_EXT_DIR_BLOCKS.saturating_add(ranges.len());
        let mut scanned = 0usize;
        for (first, count, _) in ranges {
            for block in first..first.saturating_add(count) {
                scanned += 1;
                if blocks.len() >= MAX_EXT_DIR_BLOCKS || scanned > iteration_cap {
                    return blocks;
                }
                blocks.insert(block);
            }
        }
        blocks
    }

    /// Decode every inode in applied journal inode-table blocks.
    fn journal_inodes_from_applied(
        &self,
        applied: &BTreeMap<u64, Vec<u8>>,
    ) -> BTreeMap<u64, ExtInode> {
        let mut inodes = BTreeMap::new();
        if applied.is_empty() || self.layout.inode_size == 0 {
            return inodes;
        }
        let ranges = self.inode_table_ranges();
        for (target, raw_block) in applied {
            let found = ranges.iter().find(|range| {
                let &(first, count, _) = *range;
                count > 0 && *target >= first && *target < first.saturating_add(count)
            });
            let Some(&(table, _, group)) = found else {
                continue;
            };
            let Some(block_offset_in_table) =
                (*target - table).checked_mul(self.layout.block_size as u64)
            else {
                continue;
            };
            let mut slot = 0usize;
            while slot + self.layout.inode_size <= raw_block.len() {
                let index_in_group =
                    (block_offset_in_table + slot as u64) / self.layout.inode_size as u64;
                let Some(inode) = group
                    .checked_mul(self.layout.inodes_per_group)
                    .and_then(|base| base.checked_add(index_in_group))
                    .and_then(|base| base.checked_add(1))
                else {
                    break;
                };
                if inode <= self.layout.inodes_count
                    && let Some(raw) = raw_block.get(slot..slot + self.layout.inode_size)
                {
                    let offset = match self.inode_offset(inode) {
                        Some(offset) => offset,
                        None => match target
                            .checked_mul(self.layout.block_size as u64)
                            .and_then(|base| base.checked_add(slot as u64))
                        {
                            Some(offset) => offset,
                            None => {
                                slot += self.layout.inode_size;
                                continue;
                            }
                        },
                    };
                    if let Some(data) = decode_ext_inode(raw, offset, &self.layout)
                        && (data.is_regular() || data.is_dir() || data.is_symlink())
                    {
                        inodes.insert(inode, data);
                    }
                }
                slot += self.layout.inode_size;
            }
        }
        inodes
    }

    fn group_table_block(&self, group: u64) -> Option<u64> {
        let descriptor_offset = self
            .layout
            .group_desc_offset
            .checked_add(group.checked_mul(self.layout.desc_size as u64)?)?;
        let descriptor = self.bytes(descriptor_offset, self.layout.desc_size)?;
        let table_low = u64::from(le_u32(descriptor, 8)?);
        let table_high = if self.layout.has_64bit && self.layout.desc_size >= 64 {
            u64::from(le_u32(descriptor, 40)?)
        } else {
            0
        };
        Some(table_low | table_high << 32)
    }

    fn inode_extents(&self, inode: &ExtInode) -> Vec<Extent> {
        let mut extents = Vec::new();
        if inode.size == 0 || inode.is_undecoded() {
            return extents;
        }
        if inode.is_inline_data() {
            // Inline data only replaces the data location of these kinds;
            // any other kind keeps the empty result it had before.
            if inode.is_regular() || inode.is_symlink() || inode.is_dir() {
                return self.inline_data_extents(inode);
            }
            return extents;
        }
        let block_size = self.layout.block_size as u64;
        let file_blocks = inode.size.div_ceil(block_size);
        let mut next_logical = 0u64;
        if inode.flags & EXT_INODE_FL_EXTENTS != 0 && le_u16(&inode.block, 0) == Some(EXTENT_MAGIC)
        {
            let mut visited = BTreeSet::new();
            self.extent_node(&inode.block, &mut extents, &mut visited, &mut next_logical);
        } else {
            self.block_map_extents(inode, &mut extents, &mut next_logical);
        }
        // A sparse tail is a hole, not missing data.
        if next_logical < file_blocks {
            let missing = file_blocks - next_logical;
            push_extent(&mut extents, 0, missing.saturating_mul(block_size), true);
        }
        extents
    }

    /// Extents for an inline-data inode: the first 60 bytes in `i_block`,
    /// then the `system.data` xattr value, truncated to `i_size`.
    ///
    /// A missing or malformed xattr value leaves only the `i_block` part, so
    /// `read_file` fails for want of bytes while a bounded read still yields
    /// that prefix; nothing here assumes the recorded lengths fit.
    fn inline_data_extents(&self, inode: &ExtInode) -> Vec<Extent> {
        let mut extents = Vec::new();
        let first_length = inode.size.min(EXT_INLINE_DATA_SIZE as u64);
        let Some(first_offset) = inode.offset.checked_add(40) else {
            return extents;
        };
        let Ok(first_length_usize) = usize::try_from(first_length) else {
            return extents;
        };
        if self.bytes(first_offset, first_length_usize).is_none() {
            return extents;
        }
        push_extent(&mut extents, first_offset, first_length, false);
        if inode.size <= EXT_INLINE_DATA_SIZE as u64 {
            return extents;
        }
        let Some((value_offset, value_length)) = self.inline_xattr_value(inode) else {
            return extents;
        };
        let needed = inode.size - EXT_INLINE_DATA_SIZE as u64;
        let take = needed.min(value_length);
        let Ok(take_usize) = usize::try_from(take) else {
            return extents;
        };
        if take == 0 || self.bytes(value_offset, take_usize).is_none() {
            return extents;
        }
        push_extent(&mut extents, value_offset, take, false);
        extents
    }

    /// Image offset and length of the `system.data` value of an inline inode:
    /// first in the inode body, then in the external xattr block.
    fn inline_xattr_value(&self, inode: &ExtInode) -> Option<(u64, u64)> {
        match self.system_data_in_ibody(inode) {
            SystemData::Found { offset, length } => {
                let image_offset = inode.offset.checked_add(offset as u64)?;
                // The container check already bounded this inside the inode;
                // re-check against the image before trusting the offset.
                self.bytes(image_offset, length)?;
                Some((image_offset, length as u64))
            }
            SystemData::Invalid => None,
            SystemData::NotFound => self.system_data_in_external_block(inode),
        }
    }

    /// The `system.data` entry in the inode-body xattrs, if any.
    /// Ibody values are relative to the first entry (`IFIRST`).
    fn system_data_in_ibody(&self, inode: &ExtInode) -> SystemData {
        let ibody_offset = EXT_GOOD_OLD_INODE_SIZE.saturating_add(inode.extra_isize);
        // No room for the 4-byte header: the inode simply has no ibody xattrs.
        if self.layout.inode_size < ibody_offset.saturating_add(4) {
            return SystemData::NotFound;
        }
        let Some(raw) = self.bytes(inode.offset, self.layout.inode_size) else {
            return SystemData::NotFound;
        };
        if le_u32(raw, ibody_offset) != Some(EXT_XATTR_MAGIC) {
            return SystemData::NotFound;
        }
        let first_entry = ibody_offset + 4;
        find_system_data(raw, first_entry, first_entry)
    }

    /// The `system.data` entry in the external xattr block, if any.
    /// Block values are relative to the start of the block.
    fn system_data_in_external_block(&self, inode: &ExtInode) -> Option<(u64, u64)> {
        if inode.file_acl == 0 {
            return None;
        }
        let block = self.block(inode.file_acl)?;
        if block.len() < 36 || le_u32(block, 0) != Some(EXT_XATTR_MAGIC) {
            return None;
        }
        match find_system_data(block, 32, 0) {
            SystemData::Found { offset, length } => {
                let image_offset = inode
                    .file_acl
                    .checked_mul(self.layout.block_size as u64)?
                    .checked_add(offset as u64)?;
                self.bytes(image_offset, length)?;
                Some((image_offset, length as u64))
            }
            SystemData::NotFound | SystemData::Invalid => None,
        }
    }

    fn extent_node(
        &self,
        node: &[u8],
        extents: &mut Vec<Extent>,
        visited: &mut BTreeSet<u64>,
        next_logical: &mut u64,
    ) {
        if extents.len() >= MAX_EXTENTS || node.len() < 12 {
            return;
        }
        if le_u16(node, 0) != Some(EXTENT_MAGIC) {
            return;
        }
        let entries = usize::from(le_u16(node, 2).unwrap_or(0));
        let capacity = usize::from(le_u16(node, 4).unwrap_or(0));
        let depth = le_u16(node, 6).unwrap_or(0);
        if entries > capacity
            || depth > MAX_EXTENT_DEPTH
            || entries.saturating_mul(12).saturating_add(12) > node.len()
        {
            return;
        }
        if depth == 0 {
            let block_size = self.layout.block_size as u64;
            for slot in 0..entries {
                if extents.len() >= MAX_EXTENTS {
                    return;
                }
                let entry = &node[12 + slot * 12..12 + slot * 12 + 12];
                let length = le_u16(entry, 4).unwrap_or(0);
                if length == 0 {
                    continue;
                }
                let logical = u64::from(le_u32(entry, 0).unwrap_or(0));
                if logical < *next_logical {
                    continue;
                }
                let start_high = u64::from(le_u16(entry, 6).unwrap_or(0));
                let start_low = u64::from(le_u32(entry, 8).unwrap_or(0));
                let start = start_high << 32 | start_low;
                let Some(offset) = start.checked_mul(block_size) else {
                    continue;
                };
                let (length, zero) = if length > 32_768 {
                    (u64::from(length - 32_768), true)
                } else {
                    (u64::from(length), false)
                };
                if logical > *next_logical {
                    push_extent(
                        extents,
                        0,
                        (logical - *next_logical).saturating_mul(block_size),
                        true,
                    );
                }
                push_extent(extents, offset, length * block_size, zero);
                *next_logical = logical.saturating_add(length);
            }
        } else {
            for slot in 0..entries {
                if visited.len() >= MAX_EXTENTS {
                    return;
                }
                let entry = &node[12 + slot * 12..12 + slot * 12 + 12];
                let leaf_low = u64::from(le_u32(entry, 4).unwrap_or(0));
                let leaf_high = u64::from(le_u16(entry, 8).unwrap_or(0));
                let leaf = leaf_high << 32 | leaf_low;
                if !visited.insert(leaf) {
                    continue;
                }
                if let Some(block) = self.block(leaf) {
                    self.extent_node(block, extents, visited, next_logical);
                }
            }
        }
    }

    fn block_map_extents(
        &self,
        inode: &ExtInode,
        extents: &mut Vec<Extent>,
        next_logical: &mut u64,
    ) {
        let block_size = self.layout.block_size as u64;
        for index in 0..12 {
            let pointer = u64::from(inode.block_pointer(index));
            if pointer != 0 {
                push_logical_extent(
                    extents,
                    next_logical,
                    index as u64,
                    1,
                    pointer * block_size,
                    false,
                    block_size,
                );
            }
        }
        let pointers = block_size / 4;
        let mut budget = MAX_INDIRECT_BLOCKS;
        for (index, level) in [(12usize, 1u8), (13, 2), (14, 3)] {
            let pointer = u64::from(inode.block_pointer(index));
            if pointer != 0 {
                let start = match level {
                    1 => 12,
                    2 => 12 + pointers,
                    _ => 12 + pointers + pointers * pointers,
                };
                self.indirect_block(pointer, level, start, extents, next_logical, &mut budget);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn indirect_block(
        &self,
        block: u64,
        level: u8,
        logical_start: u64,
        extents: &mut Vec<Extent>,
        next_logical: &mut u64,
        budget: &mut usize,
    ) {
        if level == 0 || *budget == 0 || extents.len() >= MAX_EXTENTS {
            return;
        }
        *budget -= 1;
        let Some(data) = self.block(block) else {
            return;
        };
        let block_size = self.layout.block_size as u64;
        let pointers = (data.len() / 4) as u64;
        let span = if level <= 1 {
            1
        } else {
            pointers.saturating_pow(u32::from(level - 1))
        };
        for slot in 0..data.len() / 4 {
            if *budget == 0 || extents.len() >= MAX_EXTENTS {
                return;
            }
            let pointer = u64::from(le_u32(data, slot * 4).unwrap_or(0));
            if pointer == 0 {
                continue;
            }
            let logical = logical_start.saturating_add((slot as u64).saturating_mul(span));
            if level == 1 {
                push_logical_extent(
                    extents,
                    next_logical,
                    logical,
                    1,
                    pointer * block_size,
                    false,
                    block_size,
                );
            } else {
                self.indirect_block(pointer, level - 1, logical, extents, next_logical, budget);
            }
        }
    }

    fn walk_dir(&mut self, inode: u64, parent: &str, depth: usize, recovered: bool) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(data) = self.recovery_inode(inode) else {
            return;
        };
        if !data.is_dir() {
            return;
        }
        if data.is_inline_data() && !data.is_undecoded() {
            self.parse_inline_dir(&data, parent, depth, recovered);
            return;
        }
        let extents = self.inode_extents(&data);
        let block_size = self.layout.block_size as u64;
        for extent in extents {
            if extent.zero {
                continue;
            }
            let mut offset = extent.offset;
            let mut remaining = extent.length;
            while remaining >= block_size {
                if self.entries.len() >= MAX_ENTRIES {
                    return;
                }
                let Some(block) = self.bytes(offset, self.layout.block_size) else {
                    break;
                };
                self.parse_dir_block(block, parent, depth, recovered);
                offset += block_size;
                remaining -= block_size;
            }
        }
    }

    /// Parse an inline directory: the parent inode in the first four bytes of
    /// `i_block`, then entries in the rest of `i_block` and in the
    /// `system.data` value. The kernel treats those two spaces as separate
    /// dirent blocks, so an entry never spans them; each is truncated to
    /// `i_size`.
    fn parse_inline_dir(&mut self, data: &ExtInode, parent: &str, depth: usize, recovered: bool) {
        let first_total = data.size.min(EXT_INLINE_DATA_SIZE as u64);
        if first_total > 4 {
            let entries_length = (first_total - 4) as usize;
            if let Some(offset) = data.offset.checked_add(44)
                && let Some(chunk) = self.bytes(offset, entries_length)
            {
                self.parse_dir_block(chunk, parent, depth, recovered);
            }
        }
        if data.size <= EXT_INLINE_DATA_SIZE as u64 {
            return;
        }
        let Some((value_offset, value_length)) = self.inline_xattr_value(data) else {
            return;
        };
        let needed = data.size - EXT_INLINE_DATA_SIZE as u64;
        let take = needed.min(value_length);
        let Ok(take) = usize::try_from(take) else {
            return;
        };
        if take == 0 {
            return;
        }
        if let Some(chunk) = self.bytes(value_offset, take) {
            self.parse_dir_block(chunk, parent, depth, recovered);
        }
    }

    fn parse_dir_block(&mut self, block: &'a [u8], parent: &str, depth: usize, recovered: bool) {
        let mut offset = 0usize;
        while offset + 8 <= block.len() {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            let inode = le_u32(block, offset).unwrap_or(0);
            let rec_len = usize::from(le_u16(block, offset + 4).unwrap_or(0));
            if rec_len < 8 || rec_len % 4 != 0 || offset + rec_len > block.len() {
                return;
            }
            let name_len = if self.layout.has_filetype {
                usize::from(block[offset + 6])
            } else {
                usize::from(le_u16(block, offset + 6).unwrap_or(0))
            };
            if inode != 0 && name_len > 0 && name_len <= rec_len - 8 {
                let name =
                    String::from_utf8_lossy(&block[offset + 8..offset + 8 + name_len]).into_owned();
                if name != "." && name != ".." {
                    self.add_child(inode, name, parent, depth, recovered);
                }
            }
            // A deleted entry is merged into the previous entry's rec_len;
            // its old header and name often survive in that slack.
            if self.recovering {
                let used = 8usize.saturating_add(name_len).saturating_add(3) & !3;
                let used = used.min(rec_len);
                if rec_len > used
                    && let Some(slack) = block.get(offset + used..offset + rec_len)
                {
                    self.scan_dir_slack(slack, parent, depth);
                }
            }
            offset += rec_len;
        }
    }

    /// Look for unlinked entries left in a directory entry's slack.
    fn scan_dir_slack(&mut self, slack: &[u8], parent: &str, depth: usize) {
        let mut offset = 0usize;
        while offset + 8 <= slack.len() {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            match self.deleted_dir_entry(slack, offset) {
                Some((inode, name, rec_len)) => {
                    self.add_child(inode, name, parent, depth, true);
                    offset = offset.saturating_add(rec_len.max(4));
                }
                None => offset += 4,
            }
        }
    }

    /// A plausible unlinked entry: a valid header and name whose inode still
    /// carries a deletion time. A reused inode is not attributed to it.
    fn deleted_dir_entry(&self, slack: &[u8], offset: usize) -> Option<(u32, String, usize)> {
        let inode = le_u32(slack, offset)?;
        if inode == 0 || u64::from(inode) > self.layout.inodes_count {
            return None;
        }
        let rec_len = usize::from(le_u16(slack, offset + 4)?);
        if rec_len < 8 || rec_len % 4 != 0 || offset.checked_add(rec_len)? > slack.len() {
            return None;
        }
        let name_len = if self.layout.has_filetype {
            usize::from(*slack.get(offset + 6)?)
        } else {
            usize::from(le_u16(slack, offset + 6)?)
        };
        if name_len == 0 || name_len > 255 || name_len.checked_add(8)? > rec_len {
            return None;
        }
        let name_bytes = slack.get(offset + 8..offset + 8 + name_len)?;
        if name_bytes
            .iter()
            .any(|&byte| byte == 0 || byte == b'/' || byte < 0x20)
        {
            return None;
        }
        let name = std::str::from_utf8(name_bytes).ok()?.to_string();
        if name == "." || name == ".." {
            return None;
        }
        if !self.recovery_inode_deleted(u64::from(inode))
            || self.recovery_inode(u64::from(inode)).is_none()
        {
            return None;
        }
        Some((inode, name, rec_len))
    }

    /// Record an entry, dropping a recovered duplicate of a known path.
    fn push_entry(&mut self, entry: FsEntry) -> bool {
        if self.entries.len() >= MAX_ENTRIES {
            return false;
        }
        if self.recovering {
            let known = !self.seen.insert(entry.path.clone());
            if known && entry.recovered {
                return false;
            }
        }
        self.entries.push(entry);
        true
    }

    fn add_child(&mut self, inode: u32, name: String, parent: &str, depth: usize, recovered: bool) {
        let Some((data, deleted)) = self.recovery_inode_with_provenance(u64::from(inode)) else {
            return;
        };
        self.add_child_data(inode, name, parent, depth, recovered, data, Some(deleted));
    }

    fn add_child_data(
        &mut self,
        inode: u32,
        name: String,
        parent: &str,
        depth: usize,
        recovered: bool,
        data: ExtInode,
        deleted: Option<bool>,
    ) {
        let fast_symlink = data.is_symlink() && data.size <= 60 && data.blocks_512 == 0;
        let extents = if fast_symlink {
            Vec::new()
        } else {
            self.inode_extents(&data)
        };
        let symlink = if data.is_symlink() {
            self.read_symlink(&data, &extents)
        } else {
            None
        };
        let stored_extents = if data.is_symlink() {
            Vec::new()
        } else {
            extents
        };
        // An inline inode has no data block, however its extents point into
        // the inode table (or an xattr block).
        let first_block = if data.is_inline_data() {
            0
        } else {
            stored_extents
                .iter()
                .find(|extent| !extent.zero)
                .and_then(|extent| extent.offset.checked_div(self.layout.block_size as u64))
                .unwrap_or(0)
        };
        let path = join_path(parent, &name);
        if data.is_dir() {
            self.dir_paths
                .entry(u64::from(inode))
                .or_insert_with(|| (path.clone(), depth));
        }
        let deleted = deleted.unwrap_or(data.dtime != 0);
        self.push_entry(FsEntry {
            path: path.clone(),
            name,
            is_dir: data.is_dir(),
            size: data.size,
            created: data.created(),
            modified: data.modified(),
            accessed: data.accessed(),
            first_block,
            inode: Some(u64::from(inode)),
            deleted,
            attributes: u32::from(data.mode),
            symlink,
            recovered,
            extents: stored_extents,
            valid_size: None,
        });
        if data.is_dir()
            && (self.recovering || !deleted)
            && depth < MAX_DEPTH
            && self.visited.insert(u64::from(inode))
        {
            self.walk_dir(u64::from(inode), &path, depth + 1, recovered || deleted);
        }
    }

    /// Attach deleted directory inodes whose parent entry is gone.
    ///
    /// A directory's first block starts with `.` and `..`, so an unlinked
    /// directory inode can be adopted below a directory already in the tree.
    /// The adopted directory gets the placeholder name `ORPHAN_<inode>`.
    fn adopt_orphans(&mut self) {
        if !self.recovering {
            return;
        }
        let limit = self.layout.inodes_count.min(MAX_ORPHAN_SCAN);
        let mut candidates: Vec<(u64, u64)> = Vec::new();
        for inode in 1..=limit {
            if self.visited.contains(&inode) {
                continue;
            }
            let Some(data) = self.recovery_inode(inode) else {
                continue;
            };
            if !data.is_dir() || !self.recovery_inode_deleted(inode) {
                continue;
            }
            if let Some(parent) = self.orphan_parent(inode, &data) {
                candidates.push((inode, parent));
                if candidates.len() >= MAX_ORPHAN_DIRS {
                    break;
                }
            }
        }
        loop {
            let mut progress = false;
            let mut index = 0;
            while index < candidates.len() {
                let (inode, parent) = candidates[index];
                if self.visited.contains(&inode) {
                    candidates.swap_remove(index);
                    continue;
                }
                let Some((parent_path, parent_depth)) = self.dir_paths.get(&parent).cloned() else {
                    index += 1;
                    continue;
                };
                candidates.swap_remove(index);
                if parent_depth >= MAX_DEPTH || self.entries.len() >= MAX_ENTRIES {
                    continue;
                }
                let path = join_path(&parent_path, &format!("ORPHAN_{inode}"));
                self.visited.insert(inode);
                self.dir_paths
                    .insert(inode, (path.clone(), parent_depth + 1));
                self.walk_dir(inode, &path, parent_depth + 1, true);
                progress = true;
            }
            if !progress {
                break;
            }
        }
    }

    /// Surface deleted regular-file and symlink inodes that no directory
    /// entry names any more.
    ///
    /// The inode still carries its size and block map, so its contents read
    /// through the usual extents; only the name and parent are gone, hence
    /// the placeholder `.deleted-inode-<inode>` at the root. An inode a
    /// surviving, slack or adopted entry already names is not repeated.
    fn adopt_orphan_files(&mut self) {
        if !self.recovering {
            return;
        }
        let named: BTreeSet<u64> = self
            .entries
            .iter()
            .filter_map(|entry| entry.inode)
            .collect();
        let limit = self.layout.inodes_count.min(MAX_ORPHAN_SCAN);
        let mut candidates: Vec<u64> = (1..=limit).collect();
        for &inode in self.journal_inodes.keys() {
            if inode > limit {
                candidates.push(inode);
            }
        }
        candidates.sort_unstable();
        candidates.dedup();
        let mut adopted = 0usize;
        for inode in candidates {
            if named.contains(&inode) || self.visited.contains(&inode) {
                continue;
            }
            let Some(data) = self.recovery_inode(inode) else {
                continue;
            };
            if !self.recovery_inode_deleted(inode) || !(data.is_regular() || data.is_symlink()) {
                continue;
            }
            let Ok(inode32) = u32::try_from(inode) else {
                continue;
            };
            self.add_child_data(
                inode32,
                format!(".deleted-inode-{inode}"),
                "",
                0,
                true,
                data,
                Some(true),
            );
            adopted += 1;
            if adopted >= MAX_ORPHAN_FILES {
                break;
            }
        }
    }

    /// Add directory entries recovered from committed journal blocks.
    ///
    /// An entry whose inode can be decoded, live or from a journal
    /// inode-table copy, carries that inode's size and extents, provided
    /// the inode is deleted-or-absent live or the journal copy matches
    /// the live generation (see `journal_name_adoptable`). One with no
    /// surviving inode anywhere, or whose live inode has since been
    /// reused by another generation, is listed by name only: size zero
    /// and no data ranges, so nothing claims contents it does not have.
    fn adopt_journal_entries(&mut self, journal: &ExtJournal) {
        if !self.recovering {
            return;
        }
        for entry in &journal.recovered_entries {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            if entry.name.is_empty()
                || entry.name == "."
                || entry.name == ".."
                || entry.name.contains('/')
                || entry.name.contains('\0')
            {
                continue;
            }
            let parent = entry.parent.trim_matches('/');
            let path = journal_child_path(&entry.parent, &entry.name);
            if self.seen.contains(&path) {
                continue;
            }
            let depth = parent.split('/').filter(|part| !part.is_empty()).count();
            let added = u32::try_from(entry.inode).ok().and_then(|inode32| {
                if !self.journal_name_adoptable(entry.inode) {
                    return None;
                }
                self.recovery_inode(entry.inode).map(|data| {
                    self.add_child_data(
                        inode32,
                        entry.name.clone(),
                        parent,
                        depth,
                        true,
                        data,
                        Some(true),
                    )
                })
            });
            if added.is_some() {
                continue;
            }
            self.push_entry(FsEntry {
                path,
                name: entry.name.clone(),
                is_dir: false,
                size: 0,
                created: None,
                modified: None,
                accessed: None,
                first_block: 0,
                inode: Some(entry.inode),
                deleted: true,
                attributes: 0,
                symlink: None,
                recovered: true,
                extents: Vec::new(),
                valid_size: None,
            });
        }
    }

    /// Cut a deleted entry's extents where they run into a block a live
    /// entry (or the root directory) now owns.
    ///
    /// The block was reallocated after the deletion freed it, so its bytes
    /// are the new owner's, not the deleted file's. Only the overlapping
    /// run is cut, per extent: it becomes a zero hole, the extents before
    /// it keep their bytes and the extents after it are preserved, so a
    /// cut file still reads at its recorded size with zeros in the hole.
    /// A block no live entry owns keeps its old bytes.
    fn drop_reallocated_extents(&mut self) {
        let mut live: Vec<(u64, u64)> = Vec::new();
        let mut own = |extents: &[Extent]| {
            for extent in extents {
                if !extent.zero {
                    live.push((extent.offset, extent.offset.saturating_add(extent.length)));
                }
            }
        };
        for entry in &self.entries {
            if !entry.deleted {
                own(&entry.extents);
            }
        }
        if let Some(root) = self.read_inode(2)
            && root.dtime == 0
        {
            own(&self.inode_extents(&root));
        }
        if live.is_empty() {
            return;
        }
        live.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(live.len());
        for (start, end) in live {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        for entry in &mut self.entries {
            if !entry.deleted {
                continue;
            }
            let mut kept: Vec<Extent> = Vec::with_capacity(entry.extents.len());
            for extent in entry.extents.iter() {
                if extent.zero {
                    kept.push(*extent);
                    continue;
                }
                let end = extent.offset.saturating_add(extent.length);
                let mut cursor = extent.offset;
                for &(start, live_end) in &merged {
                    if live_end <= cursor {
                        continue;
                    }
                    if start >= end {
                        break;
                    }
                    if cursor < start {
                        kept.push(Extent {
                            offset: cursor,
                            length: start - cursor,
                            zero: false,
                        });
                    }
                    let hole_end = live_end.min(end);
                    if hole_end > cursor.max(start) {
                        kept.push(Extent {
                            offset: 0,
                            length: hole_end - cursor.max(start),
                            zero: true,
                        });
                    }
                    cursor = hole_end;
                }
                if cursor < end {
                    kept.push(Extent {
                        offset: cursor,
                        length: end - cursor,
                        zero: false,
                    });
                }
            }
            entry.extents = kept;
        }
    }

    /// The parent inode of a deleted directory, from the `.` and `..` entries
    /// of its first block. An inline directory stores only the `..` inode
    /// number, in the first four bytes of `i_block`.
    fn orphan_parent(&self, inode: u64, data: &ExtInode) -> Option<u64> {
        if data.is_inline_data() && !data.is_undecoded() && data.size >= 4 {
            let parent = u64::from(le_u32(&data.block, 0)?);
            return (parent != 0 && parent != inode && parent <= self.layout.inodes_count)
                .then_some(parent);
        }
        let extents = self.inode_extents(data);
        let first = extents.iter().find(|extent| !extent.zero)?;
        let block = self.bytes(first.offset, self.layout.block_size)?;
        let (dot_inode, rec_len, dot_name) = self.dir_entry(block, 0)?;
        if dot_name != b"." || u64::from(dot_inode) != inode {
            return None;
        }
        let (parent_inode, _, parent_name) = self.dir_entry(block, rec_len)?;
        if parent_name != b".." {
            return None;
        }
        Some(u64::from(parent_inode))
    }

    /// Inode, record length and name of the directory entry at `offset`.
    fn dir_entry<'b>(&self, block: &'b [u8], offset: usize) -> Option<(u32, usize, &'b [u8])> {
        let inode = le_u32(block, offset)?;
        let rec_len = usize::from(le_u16(block, offset + 4)?);
        if rec_len < 8 || rec_len % 4 != 0 || offset.checked_add(rec_len)? > block.len() {
            return None;
        }
        let name_len = if self.layout.has_filetype {
            usize::from(*block.get(offset + 6)?)
        } else {
            usize::from(le_u16(block, offset + 6)?)
        };
        let name = block.get(offset + 8..offset + 8 + name_len)?;
        Some((inode, rec_len, name))
    }

    fn read_symlink(&self, inode: &ExtInode, extents: &[Extent]) -> Option<String> {
        let fast = inode.size <= 60 && inode.blocks_512 == 0;
        let target = if fast {
            let length = usize::try_from(inode.size).ok()?;
            inode.block.get(..length)?.to_vec()
        } else {
            assemble_extents(self.image, extents, inode.size, None)?
        };
        Some(String::from_utf8_lossy(&target).into_owned())
    }
}

fn read_ext(image: &[u8]) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>), FsError> {
    read_ext_at(image, EXT_SUPERBLOCK, false)
        .map(|(kind, volume, entries, _)| (kind, volume, entries))
}

/// Parse an ext volume whose superblock is at `superblock`.
fn read_ext_at(
    image: &[u8],
    superblock: usize,
    recovering: bool,
) -> Result<(FsKind, VolumeInfo, Vec<FsEntry>, Vec<String>), FsError> {
    let layout = ExtLayout::parse_at(image, superblock)?;
    let kind = layout.kind;
    let volume = layout.volume_info();
    let mut walk = ExtWalk {
        image,
        layout,
        entries: Vec::new(),
        visited: BTreeSet::new(),
        recovering,
        seen: BTreeSet::new(),
        dir_paths: BTreeMap::new(),
        journal_inodes: BTreeMap::new(),
    };
    walk.walk();
    let mut journal_warnings = Vec::new();
    if recovering {
        let (journal, applied) = parse_ext_journal_full(image, &walk.entries)
            .unwrap_or_else(|_| (ExtJournal::default(), BTreeMap::new()));
        journal_warnings = journal.warnings.clone();
        let journal_inodes = walk.journal_inodes_from_applied(&applied);
        if !journal_inodes.is_empty() {
            walk.journal_inodes = journal_inodes;
            walk.entries.clear();
            walk.visited.clear();
            walk.seen.clear();
            walk.dir_paths.clear();
            walk.walk();
        }
        walk.adopt_orphans();
        walk.adopt_journal_entries(&journal);
    } else {
        walk.adopt_orphans();
    }
    walk.adopt_orphan_files();
    walk.drop_reallocated_extents();
    Ok((kind, volume, walk.entries, journal_warnings))
}

// ---------------------------------------------------------------------------
// Boot record recovery
// ---------------------------------------------------------------------------

const NTFS_OEM: &[u8] = b"NTFS    ";

/// Search an image for a usable boot record.
///
/// The primary record is tried first, then the FAT32 backup boot sector (from
/// BPB_BkBootSec or sector 6), the exFAT backup boot region at sector 12, an
/// ext backup superblock, and finally the last sector, where NTFS keeps its
/// copy of the boot sector (probed at the caller's sector size, then at
/// every other plausible one). `sector_size` is the logical sector size, as for
/// [`Filesystem::open`].
///
/// The returned record is located, not parsed into a filesystem:
/// [`Filesystem::recover`] does that for the families this module reads, and
/// [`BootRecord::repair`] copies a backup over the damaged primary location
/// for a caller with another parser.
pub fn find_boot_record(image: &[u8], sector_size: usize) -> Option<BootRecord> {
    if check_sector_size(sector_size).is_err() || image.len() < 512 {
        return None;
    }
    if let Some(record) = primary_boot_record(image) {
        return Some(record);
    }
    let mut fat_candidates = [FAT_BACKUP_SECTOR, 0];
    fat_candidates[1] = usize::from(le_u16(image, 50).unwrap_or(0));
    for sector in fat_candidates {
        if sector == 0 {
            continue;
        }
        let Some(offset) = sector.checked_mul(sector_size) else {
            continue;
        };
        if offset == 0 {
            continue;
        }
        if let Some(record) = boot_record_at(image, offset, BootRecordSource::BackupBootSector) {
            return Some(record);
        }
    }
    if let Some(offset) = EXFAT_BACKUP_SECTOR.checked_mul(sector_size)
        && let Some(record) = boot_record_at(image, offset, BootRecordSource::ExfatBackupBootSector)
    {
        return Some(record);
    }
    if let Some(record) = find_ext_backup(image) {
        return Some(record);
    }
    // The last sector at the caller's size first (the historical probe),
    // then at every other plausible sector size: a backup NTFS boot sector
    // sits in the volume's last sector whatever size the caller assumed.
    let mut probed = [0usize; 5];
    for (slot, size) in [sector_size, 512, 1024, 2048, 4096].iter().enumerate() {
        if probed[..slot].contains(size) {
            continue;
        }
        probed[slot] = *size;
        let Some(last) = image.len().checked_sub(*size) else {
            continue;
        };
        if last != 0
            && let Some(record) = boot_record_at(image, last, BootRecordSource::LastSector)
        {
            return Some(record);
        }
    }
    None
}

/// Find a boot record and copy a backup over the damaged primary location.
///
/// This is the bridge to parsers outside this module: an NTFS volume whose
/// first sector is unusable gets its last-sector copy restored, after which
/// the `ntfs` module can parse it. Returns the record that was used, or
/// `None` when none was found or the copy failed; a primary record is
/// returned unchanged without copying.
pub fn repair_boot_record(image: &mut [u8], sector_size: usize) -> Option<BootRecord> {
    let record = find_boot_record(image, sector_size)?;
    if record.is_primary() {
        return Some(record);
    }
    record.repair(image, sector_size).then_some(record)
}

/// The boot record at the volume start, matching [`Filesystem::open`].
fn primary_boot_record(image: &[u8]) -> Option<BootRecord> {
    if image.get(3..11) == Some(EXFAT_OEM) && ExfatLayout::parse_at(image, 0).is_ok() {
        return Some(BootRecord {
            offset: 0,
            source: BootRecordSource::Primary,
            family: BootRecordFamily::ExFat,
        });
    }
    if le_u16(image, EXT_SUPERBLOCK + EXT_SB_MAGIC) == Some(EXT_MAGIC)
        && ExtLayout::parse_at(image, EXT_SUPERBLOCK).is_ok()
    {
        return Some(BootRecord {
            offset: EXT_SUPERBLOCK as u64,
            source: BootRecordSource::Primary,
            family: BootRecordFamily::Ext,
        });
    }
    if looks_like_fat(image) && FatLayout::parse_at(image, 0).is_ok() {
        return Some(BootRecord {
            offset: 0,
            source: BootRecordSource::Primary,
            family: BootRecordFamily::Fat,
        });
    }
    None
}

/// Identify a boot record at `offset`, validating it enough that random data
/// in a reserved area is not mistaken for one.
fn boot_record_at(image: &[u8], offset: usize, source: BootRecordSource) -> Option<BootRecord> {
    let slice = image.get(offset..)?;
    if slice.get(3..11) == Some(EXFAT_OEM) && ExfatLayout::parse_at(image, offset).is_ok() {
        return Some(BootRecord {
            offset: offset as u64,
            source,
            family: BootRecordFamily::ExFat,
        });
    }
    if slice.get(3..11) == Some(NTFS_OEM) && plausible_ntfs_boot(slice) {
        // A last-sector copy must be the volume's last sector by its own
        // fields, not merely NTFS-looking data near the end of the image.
        let at_volume_end = source != BootRecordSource::LastSector || {
            let bytes_per_sector = u64::from(le_u16(slice, 11).unwrap_or(0));
            bytes_per_sector != 0
                && le_u64(slice, 40)
                    .unwrap_or(0)
                    .checked_mul(bytes_per_sector)
                    .and_then(|end| end.checked_sub(bytes_per_sector))
                    == Some(offset as u64)
        };
        if at_volume_end {
            return Some(BootRecord {
                offset: offset as u64,
                source,
                family: BootRecordFamily::Ntfs,
            });
        }
    }
    if looks_like_fat(slice)
        && let Ok(layout) = FatLayout::parse_at(image, offset)
    {
        let volume_bytes = layout
            .total_sectors
            .saturating_mul(layout.bytes_per_sector as u64);
        if layout.data_offset < image.len() as u64
            && volume_bytes <= image.len() as u64 + layout.bytes_per_sector as u64
        {
            return Some(BootRecord {
                offset: offset as u64,
                source,
                family: BootRecordFamily::Fat,
            });
        }
    }
    if le_u16(slice, EXT_SB_MAGIC) == Some(EXT_MAGIC) && ExtLayout::parse_at(image, offset).is_ok()
    {
        return Some(BootRecord {
            offset: offset as u64,
            source,
            family: BootRecordFamily::Ext,
        });
    }
    None
}

/// The NTFS boot sector fields, checked without the rest of the NTFS parser.
fn plausible_ntfs_boot(slice: &[u8]) -> bool {
    if slice.get(510..512) != Some(&[0x55, 0xAA]) {
        return false;
    }
    let bytes_per_sector = le_u16(slice, 11).unwrap_or(0);
    let sectors_per_cluster = slice.get(13).copied().unwrap_or(0);
    matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        && sectors_per_cluster != 0
        && sectors_per_cluster.is_power_of_two()
        && le_u64(slice, 40).unwrap_or(0) != 0
}

/// Scan for an ext backup superblock: every group after the first keeps one,
/// followed by its copy of the group descriptor table.
fn find_ext_backup(image: &[u8]) -> Option<BootRecord> {
    let mut offset = 0usize;
    while offset.saturating_add(BOOT_SCAN_STRIDE) <= image.len() {
        let magic_offset = offset.checked_add(EXT_SB_MAGIC)?;
        if offset != EXT_SUPERBLOCK
            && le_u16(image, magic_offset) == Some(EXT_MAGIC)
            && let Ok(layout) = ExtLayout::parse_at(image, offset)
        {
            let block = offset as u64 / layout.block_size as u64;
            let group =
                block.saturating_sub(layout.first_data_block) / layout.blocks_per_group.max(1);
            let volume_bytes = layout.blocks_count.saturating_mul(layout.block_size as u64);
            if offset.is_multiple_of(layout.block_size)
                && group >= 1
                && volume_bytes <= image.len() as u64 + layout.block_size as u64
            {
                return Some(BootRecord {
                    offset: offset as u64,
                    source: BootRecordSource::ExtBackupSuperblock,
                    family: BootRecordFamily::Ext,
                });
            }
        }
        offset += BOOT_SCAN_STRIDE;
    }
    None
}

// ---------------------------------------------------------------------------
// Volume journals
// ---------------------------------------------------------------------------

/// Bytes of one journal stream read into memory.
const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;
/// Logical bytes of the $UsnJrnl:$J stream parsed at most; records past
/// the cap are dropped with `VolumeJournals::truncated` set, not silently.
const MAX_USN_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
/// Window of one NTFS journal stream handed to a parser at a time.
const MAX_JOURNAL_WINDOW_BYTES: usize = 4 * 1024 * 1024;
/// Data runs kept for one NTFS journal stream.
const MAX_NTFS_STREAM_RUNS: usize = 4096;
/// Replayed $LogFile operations kept for one volume.
const MAX_REPLAYED_RECORDS: usize = 4096;
/// Merged activity records kept for one volume.
const MAX_ACTIVITY_RECORDS: usize = 100_000;
/// Replayed ext journal blocks kept for one volume.
const MAX_EXT_JOURNAL_BLOCKS: usize = 8192;
/// Directory entries recovered from the ext journal.
const MAX_EXT_JOURNAL_ENTRIES: usize = 10_000;
/// Tags read from one jbd2 descriptor block.
const MAX_EXT_JOURNAL_TAGS: usize = 1024;
/// Committed ext journal transactions replayed.
const MAX_EXT_TRANSACTIONS: usize = 1024;
/// Directory blocks indexed for ext journal correlation.
const MAX_EXT_DIR_BLOCKS: usize = 100_000;
/// Bytes of ext inode-table and directory blocks applied from the journal
/// onto an in-memory copy during recovery.
const MAX_EXT_APPLIED_BYTES: usize = 16 * 1024 * 1024;

const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
const JBD2_COMMIT_BLOCK: u32 = 2;
const JBD2_SUPERBLOCK_V1: u32 = 3;
const JBD2_SUPERBLOCK_V2: u32 = 4;
const JBD2_REVOKE_BLOCK: u32 = 5;
const JBD2_FAST_COMMIT_BLOCK: u32 = 6;
const JBD2_FLAG_ESCAPE: u32 = 0x1;
const JBD2_FLAG_SAME_UUID: u32 = 0x2;
const JBD2_FLAG_DELETED: u32 = 0x4;
const JBD2_FLAG_LAST_TAG: u32 = 0x8;
const JBD2_FEATURE_INCOMPAT_64BIT: u32 = 0x0000_0002;
const JBD2_FEATURE_INCOMPAT_CSUM_V2: u32 = 0x0000_0008;
const JBD2_FEATURE_INCOMPAT_CSUM_V3: u32 = 0x0000_0010;
/// `s_checksum_type` value for CRC-32C, the only type CSUM_V2/V3 may use.
const JBD2_CRC32C_CHKSUM: u8 = 4;
/// Cap on per-transaction jbd2 checksum warnings; a stale ring would
/// otherwise produce one per leftover block.
const MAX_JBD2_CSUM_WARNINGS: usize = 8;

/// CRC-32C (Castagnoli) table, reflected.
const JBD2_CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

/// Kernel `jbd2_chksum` running CRC-32C: the seed is the previous running
/// value and no final xor is applied, so chaining calls matches the
/// kernel's `crc32c(seed, data)` update exactly.
fn jbd2_crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc = (crc >> 8) ^ JBD2_CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    crc
}

/// 100 ns ticks per second in a FILETIME.
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_EPOCH: i128 = 11_644_473_600;

/// Something wrong with the journals of a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalError {
    /// The image is too short to hold a filesystem.
    TooShort,
    /// Neither an NTFS nor an ext filesystem was recognized.
    UnsupportedFilesystem,
    /// The NTFS volume could not be parsed.
    Ntfs(NtfsError),
    /// The ext filesystem could not be parsed.
    Ext(FsError),
    /// Journal data is larger than the cap.
    TooLarge { length: u64, maximum: u64 },
    /// A journal structure is malformed.
    BadJournal { offset: u64, reason: &'static str },
}

impl fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::TooShort => {
                write!(formatter, "the image is too short for a filesystem")
            }
            JournalError::UnsupportedFilesystem => {
                write!(formatter, "no NTFS or ext volume found")
            }
            JournalError::Ntfs(error) => write!(formatter, "NTFS: {error}"),
            JournalError::Ext(error) => write!(formatter, "ext: {error}"),
            JournalError::TooLarge { length, maximum } => {
                write!(
                    formatter,
                    "{length} bytes exceed the {maximum}-byte journal cap"
                )
            }
            JournalError::BadJournal { offset, reason } => {
                write!(formatter, "bad journal at offset {offset:#x}: {reason}")
            }
        }
    }
}

impl std::error::Error for JournalError {}

impl From<NtfsError> for JournalError {
    fn from(error: NtfsError) -> Self {
        JournalError::Ntfs(error)
    }
}

impl From<FsError> for JournalError {
    fn from(error: FsError) -> Self {
        JournalError::Ext(error)
    }
}

/// The volume family a journal view was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalVolumeKind {
    Ntfs,
    Ext,
}

impl JournalVolumeKind {
    pub fn label(self) -> &'static str {
        match self {
            JournalVolumeKind::Ntfs => "NTFS",
            JournalVolumeKind::Ext => "ext",
        }
    }
}

/// One MFT record or directory entry as the volume's tree shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MftViewEntry {
    /// MFT record number, or inode number on ext.
    pub mft_index: u64,
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    /// Whether the record is no longer live.
    pub deleted: bool,
    pub size: u64,
    /// Creation, modification and access time as Unix seconds.
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    /// Offset of the record's first data in the image, when known.
    pub offset: Option<u64>,
}

/// Where an activity record came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActivitySource {
    LogFile,
    Usn,
    Mft,
    ExtJournal,
}

impl ActivitySource {
    pub fn label(self) -> &'static str {
        match self {
            ActivitySource::LogFile => "$LogFile",
            ActivitySource::Usn => "$UsnJrnl",
            ActivitySource::Mft => "MFT",
            ActivitySource::ExtJournal => "ext journal",
        }
    }
}

/// What an activity record's offset points into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityOffset {
    /// A byte offset into the image.
    Image(u64),
    /// A byte offset into the extracted $J stream.
    UsnStream(u64),
    /// An MFT record number, when no byte offset is exposed.
    Mft(u64),
}

impl ActivityOffset {
    /// The numeric offset or record index.
    pub fn value(self) -> u64 {
        match self {
            ActivityOffset::Image(offset)
            | ActivityOffset::UsnStream(offset)
            | ActivityOffset::Mft(offset) => offset,
        }
    }
}

/// One entry of the merged activity timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRecord {
    pub source: ActivitySource,
    /// Unix seconds, when the source records a time.
    pub timestamp: Option<i64>,
    pub mft: Option<u64>,
    pub sequence: Option<u16>,
    /// File name, when the source or the MFT view knows it.
    pub name: String,
    /// The $LogFile operation kind, for a log record.
    pub log_kind: Option<JournalOperationKind>,
    /// The reason bits of a USN record.
    pub reason_bits: Option<u32>,
    /// LSN of a $LogFile record.
    pub lsn: Option<u64>,
    /// USN of a $J record.
    pub usn: Option<i64>,
    /// Where to jump for this record.
    pub offset: ActivityOffset,
    /// Whether the live MFT still has a record for `mft`.
    pub present_in_mft: bool,
}

impl ActivityRecord {
    /// The numeric jump target (image offset, $J stream offset or MFT index).
    pub fn jump_offset(&self) -> u64 {
        self.offset.value()
    }
}

/// One $LogFile redo record replayed over the MFT view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedRecord {
    /// MFT record the operation names.
    pub mft: u64,
    pub sequence: Option<u16>,
    /// File name from the replayed FILE record, when it carries one.
    pub name: Option<String>,
    pub kind: JournalOperationKind,
    pub lsn: u64,
    pub transaction_id: u32,
    /// Whether the live MFT still has an entry for `mft`.
    pub present_in_mft: bool,
    /// Byte offset of the log record in the $LogFile image.
    pub offset: u64,
}

/// One metadata block replayed from a committed ext journal transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtJournalBlock {
    /// Target filesystem block number.
    pub target: u64,
    /// Journal block that holds the data.
    pub journal_block: u64,
    /// Transaction sequence number.
    pub sequence: u32,
    /// Commit time of the transaction as Unix seconds.
    pub commit_time: Option<i64>,
    /// The data block was stored escaped: its first four bytes are the magic.
    pub escaped: bool,
    /// Byte offset of the target block in the image, when it lies inside it.
    pub offset: Option<u64>,
}

/// A directory entry recovered from the ext journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtJournalEntry {
    pub inode: u64,
    pub name: String,
    /// Path of the directory the replayed block belongs to.
    pub parent: String,
    /// Target block the entry was recovered from.
    pub block: u64,
    pub commit_time: Option<i64>,
}

/// The ext journal (jbd2) found on a volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtJournal {
    /// Whether the volume has a journal inode and the HAS_JOURNAL feature.
    pub present: bool,
    /// The journal inode number from the superblock.
    pub inode: u64,
    /// Size of the journal file in bytes.
    pub size: u64,
    /// Block size declared by the journal superblock.
    pub block_size: u32,
    /// The journal had nothing to replay.
    pub clean: bool,
    /// Committed transactions replayed.
    pub transactions: usize,
    /// Metadata blocks restored from committed transactions.
    pub blocks: Vec<ExtJournalBlock>,
    /// Directory entries the live tree no longer has.
    pub recovered_entries: Vec<ExtJournalEntry>,
    /// Problems found while replaying.
    pub warnings: Vec<String>,
}

impl ExtJournal {
    /// The journal inode's directory entries that the live tree still lacks.
    pub fn recovered_inodes(&self) -> Vec<u64> {
        let mut inodes: Vec<u64> = self
            .recovered_entries
            .iter()
            .map(|entry| entry.inode)
            .collect();
        inodes.sort_unstable();
        inodes.dedup();
        inodes
    }
}

/// The journals of one volume, parsed alongside its MFT or directory view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeJournals {
    pub kind: JournalVolumeKind,
    /// The MFT or directory view the journals are correlated against.
    pub mft: Vec<MftViewEntry>,
    /// The parsed $LogFile, when present and readable.
    pub logfile: Option<LogFile>,
    /// The parsed $UsnJrnl:$J, when present and readable.
    pub usn: Option<UsnJournal>,
    /// The $Extend:$ObjId entry, when the volume has one.
    pub objid: Option<NtfsEntry>,
    /// Entries of the $ObjId index, when it could be read.
    pub objid_entries: Vec<NtfsIndexEntry>,
    /// The replayed ext journal, when the volume is ext.
    pub ext_journal: Option<ExtJournal>,
    /// $LogFile redo records replayed over the MFT view.
    pub replayed: Vec<ReplayedRecord>,
    /// Merged, sorted activity from every source.
    pub activity: Vec<ActivityRecord>,
    /// Whether a journal stream exceeded its cap and only a prefix of it
    /// was parsed, so the view is incomplete rather than whole.
    pub truncated: bool,
    /// Problems that did not stop parsing.
    pub warnings: Vec<String>,
}

impl VolumeJournals {
    /// Detect the filesystem in `image` and read its journals.
    pub fn parse(image: &[u8], sector_size: usize) -> Result<Self, JournalError> {
        if image.len() < 512 {
            return Err(JournalError::TooShort);
        }
        if image.get(3..11) == Some(&b"NTFS    "[..]) {
            return Self::from_ntfs(image);
        }
        if le_u16(image, EXT_SUPERBLOCK + EXT_SB_MAGIC) == Some(EXT_MAGIC) {
            return Self::from_ext(image, sector_size);
        }
        Err(JournalError::UnsupportedFilesystem)
    }

    /// Read $LogFile, $UsnJrnl:$J and $ObjId from an NTFS image.
    pub fn from_ntfs(image: &[u8]) -> Result<Self, JournalError> {
        let ntfs = Ntfs::parse(image).map_err(JournalError::Ntfs)?;
        let volume = ntfs.volume_info();
        let mut mft = Vec::new();
        for entry in ntfs.entries() {
            if mft.len() >= MAX_ACTIVITY_RECORDS {
                break;
            }
            mft.push(mft_entry_from_ntfs(&entry, volume, image.len() as u64));
        }
        for entry in ntfs.deleted_entries() {
            if mft.len() >= MAX_ACTIVITY_RECORDS {
                break;
            }
            mft.push(mft_entry_from_deleted_ntfs(
                entry,
                volume,
                image.len() as u64,
            ));
        }

        let mut warnings = Vec::new();
        let (logfile, logfile_truncated) = match ntfs.by_path("$LogFile") {
            Some(entry) => read_ntfs_logfile(image, volume, &ntfs, entry, &mut warnings),
            None => {
                warnings.push("$LogFile not found".to_string());
                (None, false)
            }
        };
        let (usn, usn_truncated) = match ntfs.by_path("$Extend/$UsnJrnl") {
            Some(entry) => read_ntfs_usn(image, volume, &ntfs, entry, &mut warnings),
            None => {
                warnings.push("$Extend/$UsnJrnl not found".to_string());
                (None, false)
            }
        };
        let objid = ntfs.by_path("$Extend/$ObjId").cloned();
        let mut objid_entries = Vec::new();
        if let Some(entry) = &objid {
            match ntfs.index_entries(entry) {
                Ok(entries) => objid_entries = entries,
                Err(error) => warnings.push(format!("$ObjId index: {error}")),
            }
        } else {
            warnings.push("$Extend/$ObjId not found".to_string());
        }

        let mut journals = Self::from_parts_parsed(
            JournalVolumeKind::Ntfs,
            mft,
            logfile.as_deref(),
            usn,
            logfile_truncated || usn_truncated,
        );
        journals.objid = objid;
        journals.objid_entries = objid_entries;
        journals.warnings.extend(warnings);
        Ok(journals)
    }

    /// Read the ext journal from an ext2/3/4 image.
    pub fn from_ext(image: &[u8], sector_size: usize) -> Result<Self, JournalError> {
        let filesystem = Filesystem::open(image, sector_size).map_err(JournalError::Ext)?;
        let block_size = filesystem.volume_info().block_size.unwrap_or(0);
        let entries = filesystem.entries();
        let mut mft = Vec::new();
        for entry in &entries {
            if mft.len() >= MAX_ACTIVITY_RECORDS {
                break;
            }
            mft.push(mft_entry_from_fs(entry, block_size, image.len() as u64));
        }
        let mut journals = Self {
            kind: JournalVolumeKind::Ext,
            mft,
            logfile: None,
            usn: None,
            objid: None,
            objid_entries: Vec::new(),
            ext_journal: None,
            replayed: Vec::new(),
            activity: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
        };
        match parse_ext_journal(image, &entries) {
            Ok(journal) => journals.ext_journal = Some(journal),
            Err(error) => journals.warnings.push(format!("ext journal: {error}")),
        }
        journals.merge_activity();
        Ok(journals)
    }

    /// Build the journal view from parts a caller already extracted: MFT
    /// entries and the raw $LogFile and $J streams. The streams are parsed
    /// here, replayed over the MFT view and merged into the activity list.
    /// A stream over its cap is parsed only up to the cap and recorded in
    /// [`VolumeJournals::truncated`], never presented as complete.
    pub fn from_parts(
        kind: JournalVolumeKind,
        mft: Vec<MftViewEntry>,
        logfile: Option<&[u8]>,
        usn: Option<&[u8]>,
    ) -> Self {
        let mut journals = Self::blank(kind, mft);
        if let Some(bytes) = logfile {
            let usable = capped_prefix(bytes, MAX_JOURNAL_BYTES, "$LogFile", &mut journals);
            journals.set_logfile(usable);
        }
        if let Some(bytes) = usn {
            let usable = capped_prefix(bytes, MAX_USN_JOURNAL_BYTES, "$UsnJrnl:$J", &mut journals);
            journals.usn = Some(UsnJournal::parse(usable));
        }
        journals.finish();
        journals
    }

    /// As [`VolumeJournals::from_parts`], but from a $UsnJrnl journal
    /// already parsed window by window over the NTFS data runs, with the
    /// caller's truncation state for streams read by prefix.
    fn from_parts_parsed(
        kind: JournalVolumeKind,
        mft: Vec<MftViewEntry>,
        logfile: Option<&[u8]>,
        usn: Option<UsnJournal>,
        truncated: bool,
    ) -> Self {
        let mut journals = Self::blank(kind, mft);
        journals.truncated = truncated;
        if let Some(bytes) = logfile {
            journals.set_logfile(bytes);
        }
        journals.usn = usn;
        journals.finish();
        journals
    }

    fn blank(kind: JournalVolumeKind, mft: Vec<MftViewEntry>) -> Self {
        Self {
            kind,
            mft,
            logfile: None,
            usn: None,
            objid: None,
            objid_entries: Vec::new(),
            ext_journal: None,
            replayed: Vec::new(),
            activity: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
        }
    }

    fn set_logfile(&mut self, bytes: &[u8]) {
        match LogFile::parse(bytes) {
            Ok(parsed) => self.logfile = Some(parsed),
            Err(error) => self.warnings.push(format!("$LogFile: {error}")),
        }
    }

    fn finish(&mut self) {
        self.replay_logfile();
        self.merge_activity();
    }

    /// Replayed $LogFile records whose MFT record the live MFT no longer has.
    pub fn missing_mft_records(&self) -> Vec<&ReplayedRecord> {
        self.replayed
            .iter()
            .filter(|record| !record.present_in_mft)
            .collect()
    }

    /// Activity records of one source, in merged order.
    pub fn activity_by_source(&self, source: ActivitySource) -> Vec<&ActivityRecord> {
        self.activity
            .iter()
            .filter(|record| record.source == source)
            .collect()
    }

    /// Replay the decoded $LogFile operations over the MFT view.
    fn replay_logfile(&mut self) {
        let Some(logfile) = &self.logfile else {
            self.replayed.clear();
            return;
        };
        let present: BTreeSet<u64> = self.mft.iter().map(|entry| entry.mft_index).collect();
        let mut replayed = Vec::new();
        for operation in logfile.journal_operations() {
            if replayed.len() >= MAX_REPLAYED_RECORDS {
                break;
            }
            if !operation.is_file_operation() {
                continue;
            }
            let Some(mft) = operation.file_mft.or(operation.target_mft) else {
                continue;
            };
            replayed.push(ReplayedRecord {
                mft,
                sequence: operation.file_sequence,
                name: operation.file_name.clone(),
                kind: operation.kind,
                lsn: operation.record_lsn,
                transaction_id: operation.transaction_id,
                present_in_mft: present.contains(&mft),
                offset: operation.record_offset as u64,
            });
        }
        // Rows naming a record the live MFT no longer has may carry no name
        // or sequence of their own (their operation was not an Initialize):
        // fill them from the record resurrected from the same log only when
        // the resurrected incarnation is the row's own generation, matched
        // by (mft, sequence). A row carrying a sequence matches only a
        // resurrected record with that sequence; a row without one matches
        // only when the log shows exactly one incarnation of the record
        // (one resurrected record whose sequence, if any, is the only
        // sequence any row for the record carries). Rows with no such
        // match keep their empty fields rather than borrowing a later
        // incarnation's name, sequence or deletion, and a FileCreate is
        // shown as FileDelete only for a matched deleted incarnation.
        let mut resurrected: BTreeMap<u64, Vec<ResurrectedRecord>> = BTreeMap::new();
        for found in logfile.resurrected_records() {
            resurrected.entry(found.mft).or_default().push(found);
        }
        let mut row_sequences: BTreeMap<u64, BTreeSet<u16>> = BTreeMap::new();
        for record in &replayed {
            if let Some(sequence) = record.sequence {
                row_sequences
                    .entry(record.mft)
                    .or_default()
                    .insert(sequence);
            }
        }
        for record in &mut replayed {
            if record.present_in_mft {
                continue;
            }
            let Some(group) = resurrected.get(&record.mft) else {
                continue;
            };
            let matched = match record.sequence {
                Some(sequence) => group.iter().find(|found| found.sequence == Some(sequence)),
                None => {
                    let mut incarnations: BTreeSet<u16> = BTreeSet::new();
                    if let Some(sequences) = row_sequences.get(&record.mft) {
                        incarnations.extend(sequences.iter().copied());
                    }
                    incarnations.extend(group.iter().filter_map(|found| found.sequence));
                    (group.len() == 1 && incarnations.len() <= 1).then(|| &group[0])
                }
            };
            if let Some(found) = matched {
                if record.sequence.is_none() {
                    record.sequence = found.sequence;
                }
                if record.name.is_none() {
                    record.name = found.name.clone();
                }
                if found.deleted && record.kind == JournalOperationKind::FileCreate {
                    record.kind = JournalOperationKind::FileDelete;
                }
            }
        }
        self.replayed = replayed;
    }

    /// Merge the MFT view, the replayed log records, the USN records and the
    /// ext journal entries into one timeline.
    fn merge_activity(&mut self) {
        let mft_index: BTreeMap<u64, (&str, bool)> = self
            .mft
            .iter()
            .map(|entry| (entry.mft_index, (entry.name.as_str(), !entry.deleted)))
            .collect();
        let mut activity = Vec::new();

        for entry in &self.mft {
            if activity.len() >= MAX_ACTIVITY_RECORDS {
                break;
            }
            activity.push(ActivityRecord {
                source: ActivitySource::Mft,
                timestamp: entry.modified.or(entry.created),
                mft: Some(entry.mft_index),
                sequence: None,
                name: entry.name.clone(),
                log_kind: None,
                reason_bits: None,
                lsn: None,
                usn: None,
                offset: match entry.offset {
                    Some(offset) => ActivityOffset::Image(offset),
                    None => ActivityOffset::Mft(entry.mft_index),
                },
                present_in_mft: !entry.deleted,
            });
        }

        // $UsnJrnl candidates for bracketing the undated $LogFile rows:
        // per MFT record, (sequence, usn, timestamp) sorted by sequence
        // then USN. V4 range records carry no timestamp and are excluded.
        let mut usn_by_mft: BTreeMap<u64, Vec<(u16, i64, i64)>> = BTreeMap::new();
        if let Some(usn) = &self.usn {
            for record in usn.records() {
                if record.major != MAJOR_VERSION_V4 {
                    usn_by_mft.entry(record.mft_entry).or_default().push((
                        record.sequence,
                        record.usn,
                        record.timestamp,
                    ));
                }
            }
        }
        for candidates in usn_by_mft.values_mut() {
            candidates.sort_unstable();
        }

        for record in &self.replayed {
            if activity.len() >= MAX_ACTIVITY_RECORDS {
                break;
            }
            let name = record
                .name
                .clone()
                .or_else(|| mft_index.get(&record.mft).map(|(name, _)| name.to_string()))
                .unwrap_or_default();
            activity.push(ActivityRecord {
                source: ActivitySource::LogFile,
                timestamp: usn_by_mft
                    .get(&record.mft)
                    .and_then(|candidates| logfile_bracket_timestamp(candidates, record.sequence)),
                mft: Some(record.mft),
                sequence: record.sequence,
                name,
                log_kind: Some(record.kind),
                reason_bits: None,
                lsn: Some(record.lsn),
                usn: None,
                offset: ActivityOffset::Image(record.offset),
                present_in_mft: record.present_in_mft,
            });
        }

        if let Some(usn) = &self.usn {
            for record in usn.records() {
                if activity.len() >= MAX_ACTIVITY_RECORDS {
                    break;
                }
                let name = if record.name.is_empty() {
                    mft_index
                        .get(&record.mft_entry)
                        .map(|(name, _)| name.to_string())
                        .unwrap_or_default()
                } else {
                    record.name.clone()
                };
                activity.push(ActivityRecord {
                    source: ActivitySource::Usn,
                    timestamp: (record.major != MAJOR_VERSION_V4).then_some(record.timestamp),
                    mft: Some(record.mft_entry),
                    sequence: Some(record.sequence),
                    name,
                    log_kind: None,
                    reason_bits: Some(record.reason_bits),
                    lsn: None,
                    usn: Some(record.usn),
                    offset: ActivityOffset::UsnStream(record.offset),
                    present_in_mft: mft_index.contains_key(&record.mft_entry),
                });
            }
        }

        if let Some(journal) = &self.ext_journal {
            for entry in &journal.recovered_entries {
                if activity.len() >= MAX_ACTIVITY_RECORDS {
                    break;
                }
                let offset = entry
                    .block
                    .checked_mul(u64::from(journal.block_size))
                    .unwrap_or(0);
                activity.push(ActivityRecord {
                    source: ActivitySource::ExtJournal,
                    timestamp: entry.commit_time,
                    mft: Some(entry.inode),
                    sequence: None,
                    name: entry.name.clone(),
                    log_kind: None,
                    reason_bits: None,
                    lsn: None,
                    usn: None,
                    offset: ActivityOffset::Image(offset),
                    present_in_mft: mft_index.contains_key(&entry.inode),
                });
            }
        }

        drop(mft_index);
        activity.sort_by_key(activity_key);
        activity.truncate(MAX_ACTIVITY_RECORDS);
        self.activity = activity;
    }
}

/// Bracket a $LogFile row's time from the $UsnJrnl records of the same
/// MFT record, ordered by the record sequence (incarnation) in
/// `candidates`, sorted by (sequence, usn).
///
/// An exact sequence match takes the first USN change of that
/// incarnation. Otherwise the row is bracketed only when USN records
/// exist on both sides in sequence order, and the nearer side's
/// timestamp is assigned (predecessor: the last change of the greatest
/// lower incarnation; successor: the first change of the smallest
/// higher one; ties take the predecessor). With no sequence, no USN
/// records, or only one side, the row stays undated rather than being
/// extrapolated from a neighbouring incarnation. Sequence values
/// compare as plain integers; a wrapped-around sequence (after 65535)
/// is not special-cased.
fn logfile_bracket_timestamp(candidates: &[(u16, i64, i64)], sequence: Option<u16>) -> Option<i64> {
    let sequence = sequence?;
    if let Some(exact) = candidates.iter().find(|&&(seq, _, _)| seq == sequence) {
        return Some(exact.2);
    }
    let predecessor = candidates
        .iter()
        .rev()
        .find(|&&(seq, _, _)| seq < sequence)?;
    let successor = candidates.iter().find(|&&(seq, _, _)| seq > sequence)?;
    if sequence - predecessor.0 <= successor.0 - sequence {
        Some(predecessor.2)
    } else {
        Some(successor.2)
    }
}

fn activity_key(record: &ActivityRecord) -> (i64, ActivitySource, u64) {
    (
        record.timestamp.unwrap_or(i64::MAX),
        record.source,
        record.offset.value(),
    )
}

fn filetime_to_unix(filetime: u64) -> i64 {
    let seconds = i128::from(filetime).div_euclid(FILETIME_TICKS_PER_SECOND) - FILETIME_UNIX_EPOCH;
    seconds.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn ntfs_record_offset(volume: &NtfsVolumeInfo, index: u64, image_length: u64) -> Option<u64> {
    volume
        .mft_lcn
        .checked_mul(volume.cluster_size)?
        .checked_add(index.checked_mul(volume.mft_record_size)?)
        .filter(|offset| *offset < image_length)
}

fn mft_entry_from_ntfs(
    entry: &NtfsEntry,
    volume: &NtfsVolumeInfo,
    image_length: u64,
) -> MftViewEntry {
    MftViewEntry {
        mft_index: entry.mft_index,
        path: entry.path.clone(),
        name: entry.name.clone(),
        is_dir: entry.is_dir,
        deleted: false,
        size: entry.size,
        created: entry.created.map(filetime_to_unix),
        modified: entry.modified.map(filetime_to_unix),
        accessed: entry.accessed.map(filetime_to_unix),
        offset: ntfs_record_offset(volume, entry.mft_index, image_length),
    }
}

fn mft_entry_from_deleted_ntfs(
    entry: &NtfsDeletedEntry,
    volume: &NtfsVolumeInfo,
    image_length: u64,
) -> MftViewEntry {
    MftViewEntry {
        mft_index: entry.mft_index,
        path: entry.path_guess.clone(),
        name: entry.name.clone(),
        is_dir: false,
        deleted: true,
        size: entry.size,
        created: entry.timestamps.created.map(filetime_to_unix),
        modified: entry.timestamps.modified.map(filetime_to_unix),
        accessed: entry.timestamps.accessed.map(filetime_to_unix),
        offset: ntfs_record_offset(volume, entry.mft_index, image_length),
    }
}

fn mft_entry_from_fs(entry: &FsEntry, block_size: u64, image_length: u64) -> MftViewEntry {
    MftViewEntry {
        mft_index: entry.inode.unwrap_or(0),
        path: entry.path.clone(),
        name: entry.name.clone(),
        is_dir: entry.is_dir,
        deleted: entry.is_recovered(),
        size: entry.size,
        created: entry.created.and_then(Timestamp::to_unix),
        modified: entry.modified.and_then(Timestamp::to_unix),
        accessed: entry.accessed.and_then(Timestamp::to_unix),
        offset: entry
            .first_block
            .checked_mul(block_size)
            .filter(|offset| *offset != 0 && *offset < image_length),
    }
}

/// The prefix of `bytes` up to `cap`, recording truncation on `journals`
/// when the stream runs past it.
fn capped_prefix<'a>(
    bytes: &'a [u8],
    cap: u64,
    label: &str,
    journals: &mut VolumeJournals,
) -> &'a [u8] {
    let cap = usize::try_from(cap).unwrap_or(usize::MAX);
    let usable = &bytes[..cap.min(bytes.len())];
    if usable.len() < bytes.len() {
        journals.truncated = true;
        journals.warnings.push(format!(
            "{label} is {} bytes, over the {cap}-byte journal cap; first {} bytes parsed",
            bytes.len(),
            usable.len()
        ));
    }
    usable
}

/// One NTFS $DATA stream laid out as (vcn, lcn, clusters) runs; a sparse
/// run has no LCN and reads as zeros without occupying image bytes.
struct NtfsStreamRuns {
    size: u64,
    initialized: u64,
    runs: Vec<(u64, Option<u64>, u64)>,
}

/// Runs of one $DATA stream read directly from the entry's MFT record at
/// its $MFT-relative offset, so oversize and sparse streams are read in
/// bounded windows instead of being materialized whole. `None` (the
/// caller falls back to `Ntfs::read_stream`) for a resident, compressed,
/// encrypted or multi-extent stream, a record the direct offset does not
/// reach, or any malformed field.
fn ntfs_stream_runs(
    image: &[u8],
    volume: &NtfsVolumeInfo,
    entry: &NtfsEntry,
    stream_name: &str,
) -> Option<NtfsStreamRuns> {
    let record_size = usize::try_from(volume.mft_record_size).ok()?;
    if !(512..=4096).contains(&record_size) {
        return None;
    }
    let offset = volume
        .mft_lcn
        .checked_mul(volume.cluster_size)?
        .checked_add(entry.mft_index.checked_mul(volume.mft_record_size)?)?;
    let offset = usize::try_from(offset).ok()?;
    let mut record = image
        .get(offset..offset.checked_add(record_size)?)?
        .to_vec();
    if record.get(..4)? != b"FILE" {
        return None;
    }
    let usa_offset = le_u16(&record, 4)? as usize;
    let usa_count = le_u16(&record, 6)? as usize;
    let sector_size = usize::from(volume.bytes_per_sector);
    if sector_size == 0 || usa_count == 0 {
        return None;
    }
    if usa_offset.checked_add(usa_count.checked_mul(2)?)? > record.len() {
        return None;
    }
    let sequence = le_u16(&record, usa_offset)?;
    for index in 1..usa_count {
        let trailer = index.checked_mul(sector_size)?.checked_sub(2)?;
        let saved = le_u16(&record, usa_offset.checked_add(index.checked_mul(2)?)?)?;
        if le_u16(&record, trailer)? != sequence {
            return None;
        }
        record[trailer..trailer + 2].copy_from_slice(&saved.to_le_bytes());
    }
    let mut position = le_u16(&record, 20)? as usize;
    while position.checked_add(16)? <= record.len() {
        let attr_type = le_u32(&record, position)?;
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_length = le_u32(&record, position + 4)? as usize;
        let attr_end = position.checked_add(attr_length)?;
        if attr_length < 16 || attr_end > record.len() {
            return None;
        }
        let name_length = record[position + 9] as usize;
        let name_offset = le_u16(&record, position + 10)? as usize;
        let name_start = position.checked_add(name_offset)?;
        let name_end = name_start.checked_add(name_length.checked_mul(2)?)?;
        if attr_type == 0x80
            && name_end <= attr_end
            && utf16_string(record.get(name_start..name_end)?).eq_ignore_ascii_case(stream_name)
        {
            if record[position + 8] == 0 || le_u16(&record, position + 12)? & 0x4001 != 0 {
                return None;
            }
            if le_u64(&record, position + 16)? != 0 {
                return None;
            }
            let size = le_u64(&record, position + 48)?;
            let initialized = le_u64(&record, position + 56)?.min(size);
            let mut runs = Vec::new();
            let mut vcn: u64 = 0;
            let mut lcn_base: i128 = 0;
            let mut pair = position.checked_add(le_u16(&record, position + 32)? as usize)?;
            loop {
                let header = *record.get(pair)?;
                if header == 0 {
                    break;
                }
                let length_size = (header & 0x0F) as usize;
                let offset_size = (header >> 4) as usize;
                let length_start = pair.checked_add(1)?;
                let offset_start = length_start.checked_add(length_size)?;
                let next = offset_start.checked_add(offset_size)?;
                if length_size == 0
                    || length_size > 8
                    || offset_size > 8
                    || next > attr_end
                    || runs.len() >= MAX_NTFS_STREAM_RUNS
                {
                    return None;
                }
                let mut length: u64 = 0;
                for index in 0..length_size {
                    length |= u64::from(record[length_start + index]) << (8 * index);
                }
                if length == 0 {
                    return None;
                }
                let lcn = if offset_size == 0 {
                    None
                } else {
                    let mut raw: u64 = 0;
                    for index in 0..offset_size {
                        raw |= u64::from(record[offset_start + index]) << (8 * index);
                    }
                    let shift = 64 - offset_size * 8;
                    let delta = ((raw << shift) as i64 >> shift) as i128;
                    lcn_base += delta;
                    if !(0..=u64::MAX as i128).contains(&lcn_base) {
                        return None;
                    }
                    Some(lcn_base as u64)
                };
                runs.push((vcn, lcn, length));
                vcn = vcn.checked_add(length)?;
                pair = next;
            }
            return Some(NtfsStreamRuns {
                size,
                initialized,
                runs,
            });
        }
        position = attr_end;
    }
    None
}

/// Visit the non-sparse windows of a stream up to `limit` logical bytes,
/// in order, each at most `MAX_JOURNAL_WINDOW_BYTES`. Sparse runs and
/// bytes past the initialized size are skipped, never materialized.
fn for_each_ntfs_window(
    image: &[u8],
    volume: &NtfsVolumeInfo,
    stream: &NtfsStreamRuns,
    limit: u64,
    mut visit: impl FnMut(u64, &[u8]),
) {
    let cluster = volume.cluster_size;
    if cluster == 0 {
        return;
    }
    let limit = limit.min(stream.size);
    for &(vcn, lcn, length) in &stream.runs {
        let Some(lcn) = lcn else {
            continue;
        };
        let run_start = vcn.saturating_mul(cluster);
        let run_end = run_start.saturating_add(length.saturating_mul(cluster));
        let mut start = run_start;
        let end = run_end.min(limit).min(stream.initialized);
        while start < end {
            let take = (end - start).min(MAX_JOURNAL_WINDOW_BYTES as u64);
            let image_start = lcn.saturating_mul(cluster).checked_add(start - run_start);
            let Some(image_start) = image_start.and_then(|at| usize::try_from(at).ok()) else {
                return;
            };
            let Some(slice) = usize::try_from(take).ok().and_then(|take| {
                image_start
                    .checked_add(take)
                    .and_then(|end| image.get(image_start..end))
            }) else {
                return;
            };
            visit(start, slice);
            start = start.saturating_add(take);
        }
    }
}

/// Read the $LogFile prefix up to the journal cap through its data runs,
/// reporting truncation when the stream is larger.
fn read_ntfs_logfile(
    image: &[u8],
    volume: &NtfsVolumeInfo,
    ntfs: &Ntfs<'_>,
    entry: &NtfsEntry,
    warnings: &mut Vec<String>,
) -> (Option<Vec<u8>>, bool) {
    let Some(stream) = ntfs
        .streams(entry)
        .into_iter()
        .find(|stream| stream.name.is_empty())
    else {
        return (None, false);
    };
    if let Some(runs) = ntfs_stream_runs(image, volume, entry, "")
        && runs.size == stream.size
    {
        let truncated = runs.size > MAX_JOURNAL_BYTES;
        let limit = runs.size.min(MAX_JOURNAL_BYTES);
        if truncated {
            warnings.push(format!(
                "{}:(default) is {} bytes, over the {}-byte journal cap; first {} bytes parsed",
                entry.path, runs.size, MAX_JOURNAL_BYTES, limit
            ));
        }
        let mut bytes = vec![0u8; usize::try_from(limit).unwrap_or(0)];
        for_each_ntfs_window(image, volume, &runs, limit, |offset, slice| {
            if let Ok(start) = usize::try_from(offset)
                && let Some(slot) = bytes.get_mut(start..start + slice.len())
            {
                slot.copy_from_slice(slice);
            }
        });
        return (Some(bytes), truncated);
    }
    let truncated = stream.size > MAX_JOURNAL_BYTES;
    match ntfs.read_stream(entry, "") {
        Ok(mut bytes) => {
            bytes.truncate(usize::try_from(MAX_JOURNAL_BYTES).unwrap_or(usize::MAX));
            if truncated {
                warnings.push(format!(
                    "{}:(default) is {} bytes, over the {}-byte journal cap; first {} bytes parsed",
                    entry.path,
                    stream.size,
                    MAX_JOURNAL_BYTES,
                    bytes.len()
                ));
            }
            (Some(bytes), truncated)
        }
        Err(error) => {
            warnings.push(format!("{}:(default): {error}", entry.path));
            (None, truncated)
        }
    }
}

/// Parse the $UsnJrnl:$J stream window by window over its data runs up
/// to the raised cap, skipping sparse holes without materializing them.
fn read_ntfs_usn(
    image: &[u8],
    volume: &NtfsVolumeInfo,
    ntfs: &Ntfs<'_>,
    entry: &NtfsEntry,
    warnings: &mut Vec<String>,
) -> (Option<UsnJournal>, bool) {
    let Some(stream) = ntfs
        .streams(entry)
        .into_iter()
        .find(|stream| stream.name == "$J")
    else {
        return (None, false);
    };
    if let Some(runs) = ntfs_stream_runs(image, volume, entry, "$J")
        && runs.size == stream.size
    {
        let truncated = runs.size > MAX_USN_JOURNAL_BYTES;
        let limit = runs.size.min(MAX_USN_JOURNAL_BYTES);
        if truncated {
            warnings.push(format!(
                "{}:$J is {} bytes, over the {}-byte journal cap; first {} bytes parsed",
                entry.path, runs.size, MAX_USN_JOURNAL_BYTES, limit
            ));
        }
        let mut journal = UsnJournal::default();
        for_each_ntfs_window(image, volume, &runs, limit, |offset, slice| {
            journal.append(UsnJournal::parse_at(slice, offset));
        });
        return (Some(journal), truncated);
    }
    if stream.size > MAX_USN_JOURNAL_BYTES {
        warnings.push(format!(
            "{}:$J is {} bytes, over the {}-byte journal cap",
            entry.path, stream.size, MAX_USN_JOURNAL_BYTES
        ));
        return (None, true);
    }
    match ntfs.read_stream(entry, "$J") {
        Ok(bytes) => (Some(UsnJournal::parse(&bytes)), false),
        Err(error) => {
            warnings.push(format!("{}:$J: {error}", entry.path));
            (None, false)
        }
    }
}

fn parse_ext_journal(image: &[u8], entries: &[FsEntry]) -> Result<ExtJournal, JournalError> {
    Ok(parse_ext_journal_full(image, entries)?.0)
}

/// Parse the ext journal and apply its committed inode-table and directory
/// blocks onto a bounded in-memory copy keyed by target block.
fn parse_ext_journal_full(
    image: &[u8],
    entries: &[FsEntry],
) -> Result<(ExtJournal, BTreeMap<u64, Vec<u8>>), JournalError> {
    let layout = ExtLayout::parse_at(image, EXT_SUPERBLOCK).map_err(JournalError::Ext)?;
    let has_journal = layout.feature_compat & EXT_FEATURE_COMPAT_HAS_JOURNAL != 0;
    let mut journal = ExtJournal {
        present: has_journal && layout.journal_inode != 0,
        inode: layout.journal_inode,
        ..ExtJournal::default()
    };
    if !journal.present {
        journal.warnings.push("no ext journal inode".to_string());
        return Ok((journal, BTreeMap::new()));
    }
    let has_filetype = layout.has_filetype;
    let block_size = layout.block_size;
    let walk = ExtWalk {
        image,
        layout,
        entries: Vec::new(),
        visited: BTreeSet::new(),
        recovering: false,
        seen: BTreeSet::new(),
        dir_paths: BTreeMap::new(),
        journal_inodes: BTreeMap::new(),
    };
    let Some(inode) = walk.read_inode(journal.inode) else {
        journal
            .warnings
            .push(format!("journal inode {} is unreadable", journal.inode));
        return Ok((journal, BTreeMap::new()));
    };
    if inode.size > MAX_JOURNAL_BYTES {
        return Err(JournalError::TooLarge {
            length: inode.size,
            maximum: MAX_JOURNAL_BYTES,
        });
    }
    journal.size = inode.size;
    if inode.size == 0 {
        journal.warnings.push("journal inode is empty".to_string());
        return Ok((journal, BTreeMap::new()));
    }
    let extents = walk.inode_extents(&inode);
    let Some(data) = assemble_extents_partial(image, &extents, inode.size, None, false) else {
        journal
            .warnings
            .push("journal inode has no readable data".to_string());
        return Ok((journal, BTreeMap::new()));
    };
    if (data.len() as u64) < inode.size {
        journal.warnings.push(format!(
            "journal truncated: {} of {} bytes",
            data.len(),
            inode.size
        ));
    }
    let directory_blocks = ext_directory_blocks(&walk, entries);
    replay_ext_journal(
        &data,
        entries,
        &directory_blocks,
        block_size,
        has_filetype,
        image.len(),
        &mut journal,
    )?;
    let (applied, dropped) = applied_ext_blocks(&data, &journal, &directory_blocks, &walk);
    if dropped > 0 {
        journal.warnings.push(format!(
            "ext journal: applied-block budget exhausted; {dropped} block(s) dropped"
        ));
    }
    Ok((journal, applied))
}

/// Apply committed journal blocks that target an inode table or a known
/// directory onto a bounded in-memory copy, latest transaction winning,
/// except that an inode-table block keeps an earlier pre-delete copy of
/// an inode the later transaction deleted (see
/// [`merge_journal_inode_block`]). Inode-table blocks are admitted in a
/// first pass so directory blocks cannot spend the budget the inode
/// copies need. Returns the applied copy and how many new blocks the
/// budget dropped.
fn applied_ext_blocks(
    data: &[u8],
    journal: &ExtJournal,
    directory_blocks: &BTreeMap<u64, String>,
    walk: &ExtWalk<'_>,
) -> (BTreeMap<u64, Vec<u8>>, usize) {
    let block_size = walk.layout.block_size;
    if block_size == 0 || journal.block_size as usize != block_size {
        return (BTreeMap::new(), 0);
    }
    let inode_table_blocks = walk.inode_table_blocks();
    let mut blocks: Vec<&ExtJournalBlock> = journal.blocks.iter().collect();
    // Transaction ids wrap at 2^32: reinterpreted as i32, a wrapped newer
    // id sorts after its predecessor instead of first.
    blocks.sort_by_key(|block| block.sequence as i32);
    let mut applied: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut applied_bytes = 0usize;
    let mut dropped = 0usize;
    let fetch = |block: &ExtJournalBlock| -> Option<Vec<u8>> {
        let journal_offset = usize::try_from(block.journal_block)
            .ok()
            .and_then(|number| number.checked_mul(block_size))?;
        let mut raw = data
            .get(journal_offset..journal_offset.saturating_add(block_size))?
            .to_vec();
        if block.escaped && raw.len() >= 4 {
            raw[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        }
        Some(raw)
    };
    for inode_table_pass in [true, false] {
        for block in &blocks {
            let is_table = inode_table_blocks.contains(&block.target);
            if inode_table_pass != is_table {
                continue;
            }
            let is_dir = block
                .target
                .checked_mul(block_size as u64)
                .is_some_and(|offset| directory_blocks.contains_key(&offset));
            if !is_table && !is_dir {
                continue;
            }
            let Some(raw) = fetch(block) else {
                continue;
            };
            if is_table && let Some(applied_block) = applied.get_mut(&block.target) {
                merge_journal_inode_block(applied_block, &raw, &walk.layout);
            } else if applied.contains_key(&block.target) {
                applied.insert(block.target, raw);
            } else if applied_bytes.saturating_add(raw.len()) <= MAX_EXT_APPLIED_BYTES {
                applied_bytes = applied_bytes.saturating_add(raw.len());
                applied.insert(block.target, raw);
            } else {
                dropped += 1;
            }
        }
    }
    (applied, dropped)
}

/// Merge a later journal copy of an inode-table block into the applied one,
/// slot by slot. The copy logged by the transaction that deleted an inode
/// has it emptied (no links, a deletion time, extents gone), so keeping the
/// earlier pre-delete slot lets recovery read the file as it was. Every
/// other slot takes the later copy, so a reused inode wins over its
/// predecessor.
fn merge_journal_inode_block(applied: &mut [u8], raw: &[u8], layout: &ExtLayout) {
    let inode_size = layout.inode_size;
    if inode_size == 0 {
        let take = applied.len().min(raw.len());
        applied[..take].copy_from_slice(&raw[..take]);
        return;
    }
    let mut slot = 0usize;
    while slot + inode_size <= applied.len() && slot + inode_size <= raw.len() {
        let old = decode_ext_inode(&applied[slot..slot + inode_size], 0, layout);
        let new = decode_ext_inode(&raw[slot..slot + inode_size], 0, layout);
        let keep_old = old.as_ref().is_some_and(|old| old.is_pre_delete())
            && new.as_ref().is_none_or(|new| !new.is_pre_delete());
        if !keep_old {
            applied[slot..slot + inode_size].copy_from_slice(&raw[slot..slot + inode_size]);
        }
        slot += inode_size;
    }
}

/// Map image byte offsets of directory data blocks to the directory path,
/// starting from the root inode (which is not one of the walked entries).
fn ext_directory_blocks(walk: &ExtWalk<'_>, entries: &[FsEntry]) -> BTreeMap<u64, String> {
    let block_size = walk.layout.block_size as u64;
    let mut blocks = BTreeMap::new();
    let mut add = |extents: &[Extent], path: &str| {
        for extent in extents {
            if extent.zero {
                continue;
            }
            let end = extent.offset.saturating_add(extent.length);
            let mut offset = extent.offset;
            while offset < end && blocks.len() < MAX_EXT_DIR_BLOCKS {
                blocks.entry(offset).or_insert_with(|| path.to_string());
                offset = offset.saturating_add(block_size);
            }
        }
    };
    if let Some(root) = walk.read_inode(2) {
        add(&walk.inode_extents(&root), "/");
    }
    for entry in entries.iter().filter(|entry| entry.is_dir) {
        let mut extents = Vec::new();
        for range in entry.data_ranges() {
            extents.push(Extent {
                offset: range.start,
                length: range.end.saturating_sub(range.start),
                zero: false,
            });
        }
        add(&extents, &entry.path);
    }
    blocks
}

#[allow(clippy::too_many_arguments)]
fn replay_ext_journal(
    data: &[u8],
    entries: &[FsEntry],
    directory_blocks: &BTreeMap<u64, String>,
    filesystem_block_size: usize,
    has_filetype: bool,
    image_length: usize,
    journal: &mut ExtJournal,
) -> Result<(), JournalError> {
    let header = slice_at(data, 0, 12).ok_or(JournalError::BadJournal {
        offset: 0,
        reason: "short journal superblock",
    })?;
    if be_u32(header, 0) != Some(JBD2_MAGIC) {
        return Err(JournalError::BadJournal {
            offset: 0,
            reason: "bad jbd2 magic",
        });
    }
    let block_type = be_u32(header, 4).unwrap_or(0);
    if block_type != JBD2_SUPERBLOCK_V2 && block_type != JBD2_SUPERBLOCK_V1 {
        return Err(JournalError::BadJournal {
            offset: 4,
            reason: "not a jbd2 superblock",
        });
    }
    let block_size = be_u32(data, 0x0C).unwrap_or(0) as usize;
    if block_size < 512 || !block_size.is_power_of_two() || block_size > 65_536 {
        return Err(JournalError::BadJournal {
            offset: 0x0C,
            reason: "bad journal block size",
        });
    }
    journal.block_size = block_size as u32;
    if filesystem_block_size != 0 && block_size != filesystem_block_size {
        journal.warnings.push(format!(
            "journal block size {block_size} differs from the filesystem's {filesystem_block_size}"
        ));
    }
    let maxlen = be_u32(data, 0x10).unwrap_or(0) as usize;
    let first = be_u32(data, 0x14).unwrap_or(0) as usize;
    let start = be_u32(data, 0x1C).unwrap_or(0) as usize;
    let incompat = be_u32(data, 0x28).unwrap_or(0);
    let available = data.len() / block_size;
    let last = maxlen.min(available);
    if first == 0 || first >= last {
        return Err(JournalError::BadJournal {
            offset: 0x14,
            reason: "bad first log block",
        });
    }
    // A clean journal (start == 0) has nothing the filesystem still needs
    // to replay, but committed transactions may still be readable in the
    // journal area; scan the whole area either way (bounded below).
    let start_block = if start == 0 {
        journal.clean = true;
        first
    } else if start < first || start >= last {
        return Err(JournalError::BadJournal {
            offset: 0x1C,
            reason: "log start outside the journal",
        });
    } else {
        start
    };

    let has_64bit = incompat & JBD2_FEATURE_INCOMPAT_64BIT != 0;
    let has_csum2 = incompat & JBD2_FEATURE_INCOMPAT_CSUM_V2 != 0;
    let has_csum3 = incompat & JBD2_FEATURE_INCOMPAT_CSUM_V3 != 0;
    // CSUM_V2/V3 checksums are CRC-32C seeded with the journal UUID from
    // the superblock (kernel j_csum_seed); any other s_checksum_type is
    // not verifiable here, so nothing is replayed from such a journal.
    let mut csum_seed: Option<u32> = None;
    if has_csum2 || has_csum3 {
        let checksum_type = data.get(0x50).copied().unwrap_or(0);
        if checksum_type != JBD2_CRC32C_CHKSUM {
            journal.warnings.push(format!(
                "jbd2 checksum type {checksum_type} is not CRC-32C; no transactions replayed"
            ));
            return Ok(());
        }
        csum_seed = Some(jbd2_crc32c(!0, data.get(0x30..0x40).unwrap_or(&[])));
    }
    let tag_bytes = if has_csum3 {
        16
    } else {
        8 + usize::from(has_csum2) * 2 + usize::from(has_64bit) * 4
    };
    let tail = if has_csum2 || has_csum3 { 4 } else { 0 };
    let mut csum_failures = 0usize;
    let mut block = start_block;
    let mut revoked: BTreeMap<u64, u32> = BTreeMap::new();
    // Positions left in one pass around the journal ring. A mismatch,
    // unknown block or uncommitted descriptor resynchronises by one block
    // instead of ending the scan, so a later committed transaction is
    // still found; each position is passed once per pass.
    let mut remaining = last.saturating_sub(first);

    while remaining > 0
        && journal.transactions < MAX_EXT_TRANSACTIONS
        && journal.blocks.len() < MAX_EXT_JOURNAL_BLOCKS
    {
        let Some(header) = journal_block(data, block, block_size) else {
            break;
        };
        if be_u32(header, 0) == Some(JBD2_MAGIC)
            && be_u32(header, 4) == Some(JBD2_FAST_COMMIT_BLOCK)
        {
            let skip = journal_fc_skip(header, block_size, remaining);
            for _ in 0..skip {
                block = journal_next(block, first, last);
            }
            remaining = remaining.saturating_sub(skip);
            continue;
        }
        if be_u32(header, 0) != Some(JBD2_MAGIC) || be_u32(header, 4) != Some(JBD2_DESCRIPTOR_BLOCK)
        {
            block = journal_next(block, first, last);
            remaining -= 1;
            continue;
        }
        let sequence = be_u32(header, 8).unwrap_or(0);
        let descriptor_block = block;
        if let Some(seed) = csum_seed
            && !jbd2_descriptor_csum_ok(header, seed)
        {
            warn_jbd2_csum(
                journal,
                &mut csum_failures,
                format!(
                    "jbd2 descriptor block {descriptor_block} checksum failed; transaction {sequence} skipped"
                ),
            );
            block = journal_next(descriptor_block, first, last);
            remaining -= 1;
            continue;
        }
        let mut tags = Vec::new();
        let mut position = 12usize;
        let limit = block_size.saturating_sub(tail);
        while position
            .checked_add(tag_bytes)
            .is_some_and(|end| end <= limit)
            && tags.len() < MAX_EXT_JOURNAL_TAGS
        {
            let tag = &header[position..];
            let (target, flags, tag_csum) = if has_csum3 {
                let low = u64::from(be_u32(tag, 0).unwrap_or(0));
                let flags = be_u32(tag, 4).unwrap_or(0);
                let high = u64::from(be_u32(tag, 8).unwrap_or(0));
                (low | high << 32, flags, be_u32(tag, 12).unwrap_or(0))
            } else {
                let low = u64::from(be_u32(tag, 0).unwrap_or(0));
                let flags = u32::from(be_u16(tag, 6).unwrap_or(0));
                let high = if has_64bit {
                    u64::from(be_u32(tag, 8).unwrap_or(0))
                } else {
                    0
                };
                (
                    low | high << 32,
                    flags,
                    u32::from(be_u16(tag, 4).unwrap_or(0)),
                )
            };
            tags.push((target, flags, tag_csum));
            position = position.saturating_add(tag_bytes);
            if flags & JBD2_FLAG_SAME_UUID == 0 {
                position = position.saturating_add(16);
            }
            if flags & JBD2_FLAG_LAST_TAG != 0 {
                break;
            }
        }

        let mut data_block = journal_next(block, first, last);
        let mut pending = Vec::new();
        let tag_count = tags.len();
        // First checksum failure of this transaction, if any: a failed
        // block is never replayed on its own, the whole transaction is
        // skipped and not counted as committed.
        let mut bad_reason: Option<String> = None;
        for (target, flags, tag_csum) in tags {
            let stored = data_block;
            data_block = journal_next(data_block, first, last);
            if flags & JBD2_FLAG_DELETED != 0 {
                continue;
            }
            if let Some(seed) = csum_seed {
                let verified = journal_block(data, stored, block_size).is_some_and(|stored_data| {
                    jbd2_tag_csum_ok(seed, sequence, tag_csum, has_csum3, stored_data)
                });
                if !verified {
                    bad_reason.get_or_insert_with(|| {
                        format!(
                            "jbd2 data block {stored} checksum failed; transaction {sequence} skipped"
                        )
                    });
                }
            }
            pending.push((target, stored, flags));
        }

        // Revoke blocks logged by this transaction, at most one journal pass.
        // They count only once the commit block confirms the transaction.
        let mut pending_revokes: Vec<u64> = Vec::new();
        let mut revokes = 0usize;
        while revokes < last.saturating_sub(first) && revokes + tag_count + 1 < remaining {
            let Some(header) = journal_block(data, data_block, block_size) else {
                break;
            };
            if be_u32(header, 0) != Some(JBD2_MAGIC)
                || be_u32(header, 4) != Some(JBD2_REVOKE_BLOCK)
                || be_u32(header, 8) != Some(sequence)
            {
                break;
            }
            if let Some(seed) = csum_seed
                && !jbd2_descriptor_csum_ok(header, seed)
            {
                bad_reason.get_or_insert_with(|| {
                    format!(
                        "jbd2 revoke block {data_block} checksum failed; transaction {sequence} skipped"
                    )
                });
                break;
            }
            let count =
                (be_u32(header, 12).unwrap_or(0) as usize).min(block_size.saturating_sub(tail));
            let record_len = if has_64bit { 8 } else { 4 };
            let mut position = 16usize;
            while position + record_len <= count {
                let target = if has_64bit {
                    be_u64(header, position)
                } else {
                    be_u32(header, position).map(u64::from)
                };
                if let Some(target) = target {
                    pending_revokes.push(target);
                }
                position += record_len;
            }
            revokes += 1;
            data_block = journal_next(data_block, first, last);
        }

        let committed = journal_block(data, data_block, block_size).is_some_and(|commit| {
            be_u32(commit, 0) == Some(JBD2_MAGIC)
                && be_u32(commit, 4) == Some(JBD2_COMMIT_BLOCK)
                && be_u32(commit, 8) == Some(sequence)
        });
        if committed
            && let Some(seed) = csum_seed
            && !journal_block(data, data_block, block_size)
                .is_some_and(|commit| jbd2_commit_csum_ok(commit, seed))
        {
            bad_reason.get_or_insert_with(|| {
                format!(
                    "jbd2 commit block {data_block} checksum failed; transaction {sequence} skipped"
                )
            });
        }
        if !committed || bad_reason.is_some() {
            if let Some(reason) = bad_reason {
                warn_jbd2_csum(journal, &mut csum_failures, reason);
            }
            block = journal_next(descriptor_block, first, last);
            remaining -= 1;
            continue;
        }
        let commit = journal_block(data, data_block, block_size).unwrap_or(&[]);
        let commit_time = be_u64(commit, 0x30).and_then(|seconds| i64::try_from(seconds).ok());
        for (target, stored, flags) in pending {
            if journal.blocks.len() >= MAX_EXT_JOURNAL_BLOCKS {
                break;
            }
            journal.blocks.push(ExtJournalBlock {
                target,
                journal_block: stored as u64,
                sequence,
                commit_time,
                escaped: flags & JBD2_FLAG_ESCAPE != 0,
                offset: target
                    .checked_mul(block_size as u64)
                    .filter(|offset| *offset < image_length as u64),
            });
        }
        for target in pending_revokes {
            revoked
                .entry(target)
                .and_modify(|stored| *stored = (*stored).max(sequence))
                .or_insert(sequence);
        }
        journal.transactions += 1;
        let consumed = 1usize
            .saturating_add(tag_count)
            .saturating_add(revokes)
            .saturating_add(1);
        remaining = remaining.saturating_sub(consumed);
        block = journal_next(data_block, first, last);
    }

    if csum_failures > MAX_JBD2_CSUM_WARNINGS {
        journal.warnings.push(format!(
            "jbd2 checksum failed for {} more transaction(s); skipped",
            csum_failures - MAX_JBD2_CSUM_WARNINGS
        ));
    }
    journal.blocks.retain(|entry| {
        revoked
            .get(&entry.target)
            .is_none_or(|&revoke_sequence| entry.sequence > revoke_sequence)
    });
    if filesystem_block_size == block_size {
        recover_ext_entries(
            data,
            entries,
            directory_blocks,
            block_size,
            has_filetype,
            journal,
        );
    } else {
        journal
            .warnings
            .push("journal and filesystem block sizes differ; entries not recovered".to_string());
    }
    Ok(())
}

/// Record one jbd2 checksum failure, capped so a ring of stale blocks
/// cannot flood the warnings list.
fn warn_jbd2_csum(journal: &mut ExtJournal, failures: &mut usize, message: String) {
    if *failures < MAX_JBD2_CSUM_WARNINGS {
        journal.warnings.push(message);
    }
    *failures += 1;
}

/// Descriptor/revoke tail checksum: CRC-32C of the whole block with the
/// last four bytes (the stored big-endian checksum) zeroed.
fn jbd2_descriptor_csum_ok(block: &[u8], seed: u32) -> bool {
    let Some(tail_start) = block.len().checked_sub(4) else {
        return false;
    };
    let stored = be_u32(block, tail_start).unwrap_or(0);
    let crc = jbd2_crc32c(seed, &block[..tail_start]);
    jbd2_crc32c(crc, &[0, 0, 0, 0]) == stored
}

/// Commit block checksum: CRC-32C of the whole block with the stored
/// checksum word at offset 16 zeroed.
fn jbd2_commit_csum_ok(block: &[u8], seed: u32) -> bool {
    let Some(stored) = be_u32(block, 16) else {
        return false;
    };
    let crc = jbd2_crc32c(seed, &block[..16]);
    let crc = jbd2_crc32c(crc, &[0, 0, 0, 0]);
    jbd2_crc32c(crc, &block[20..]) == stored
}

/// Per-tag data checksum: CRC-32C seeded, then the big-endian sequence
/// number, then the stored journal data block. CSUM_V3 stores the full
/// word, CSUM_V2 its low 16 bits.
fn jbd2_tag_csum_ok(seed: u32, sequence: u32, stored: u32, v3: bool, data: &[u8]) -> bool {
    let crc = jbd2_crc32c(seed, &sequence.to_be_bytes());
    let crc = jbd2_crc32c(crc, data);
    if v3 {
        crc == stored
    } else {
        crc & 0xFFFF == stored
    }
}

/// Blocks occupied by a fast-commit block: the big-endian length at offset
/// 12 is its total byte length, header block included. An implausible
/// length skips one block, which the scan then resynchronises past.
fn journal_fc_skip(header: &[u8], block_size: usize, remaining: usize) -> usize {
    let length = be_u32(header, 12).unwrap_or(0) as usize;
    if length < 12 || block_size == 0 || length > remaining.saturating_mul(block_size) {
        return 1;
    }
    length.div_ceil(block_size).clamp(1, remaining.max(1))
}

fn journal_next(block: usize, first: usize, last: usize) -> usize {
    let next = block.saturating_add(1);
    if next >= last { first } else { next }
}

fn journal_block(data: &[u8], block: usize, block_size: usize) -> Option<&[u8]> {
    slice_at(data, block.checked_mul(block_size)?, block_size)
}

/// Match replayed directory blocks against the live tree and collect entries
/// that disappeared from it.
fn recover_ext_entries(
    data: &[u8],
    entries: &[FsEntry],
    directory_blocks: &BTreeMap<u64, String>,
    block_size: usize,
    has_filetype: bool,
    journal: &mut ExtJournal,
) {
    if journal.blocks.is_empty() {
        return;
    }
    let live: BTreeSet<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    let mut dir_path_by_inode: BTreeMap<u64, String> = BTreeMap::from([(2, "/".to_string())]);
    for entry in entries.iter().filter(|entry| entry.is_dir) {
        if let Some(inode) = entry.inode {
            dir_path_by_inode
                .entry(inode)
                .or_insert_with(|| entry.path.clone());
        }
    }
    let mut seen: BTreeSet<(u64, String, String)> = BTreeSet::new();
    for block in &journal.blocks {
        if journal.recovered_entries.len() >= MAX_EXT_JOURNAL_ENTRIES {
            break;
        }
        let Some(target_offset) = block.target.checked_mul(block_size as u64) else {
            continue;
        };
        let Some(journal_offset) = usize::try_from(block.journal_block)
            .ok()
            .and_then(|block| block.checked_mul(block_size))
        else {
            continue;
        };
        let Some(mut raw) = data
            .get(journal_offset..journal_offset.saturating_add(block_size))
            .map(<[u8]>::to_vec)
        else {
            continue;
        };
        if block.escaped && raw.len() >= 4 {
            raw[0..4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
        }
        // The parent is the live directory that owns this block, or, when
        // that block moved, the directory its `.` entry names.
        let parent_owned: String = if let Some(parent) = directory_blocks.get(&target_offset) {
            parent.clone()
        } else {
            let dot_inode = le_u32(&raw, 0).unwrap_or(0);
            let dot_rec_len = usize::from(le_u16(&raw, 4).unwrap_or(0));
            let dot_name_len = if has_filetype {
                usize::from(raw.get(6).copied().unwrap_or(0))
            } else {
                usize::from(le_u16(&raw, 6).unwrap_or(0))
            };
            let is_dot = dot_rec_len >= 8
                && dot_rec_len % 4 == 0
                && dot_name_len == 1
                && raw.get(8) == Some(&b'.');
            if !is_dot {
                continue;
            }
            let Some(parent) = dir_path_by_inode.get(&u64::from(dot_inode)) else {
                continue;
            };
            parent.clone()
        };
        let parent = &parent_owned;
        let mut offset = 0usize;
        while offset + 8 <= raw.len() {
            let inode = le_u32(&raw, offset).unwrap_or(0);
            let record_length = usize::from(le_u16(&raw, offset + 4).unwrap_or(0));
            if record_length < 8 || record_length % 4 != 0 || offset + record_length > raw.len() {
                break;
            }
            let name_length = if has_filetype {
                usize::from(raw[offset + 6])
            } else {
                usize::from(le_u16(&raw, offset + 6).unwrap_or(0))
            };
            if inode != 0 && name_length > 0 && name_length <= record_length - 8 {
                let name = String::from_utf8_lossy(&raw[offset + 8..offset + 8 + name_length])
                    .into_owned();
                if name != "." && name != ".." && !name.contains('/') && !name.contains('\0') {
                    let path = journal_child_path(parent, &name);
                    if !live.contains(path.as_str())
                        && seen.insert((u64::from(inode), name.clone(), parent.clone()))
                        && journal.recovered_entries.len() < MAX_EXT_JOURNAL_ENTRIES
                    {
                        journal.recovered_entries.push(ExtJournalEntry {
                            inode: u64::from(inode),
                            name,
                            parent: parent.clone(),
                            block: block.target,
                            commit_time: block.commit_time,
                        });
                    }
                }
            }
            offset += record_length;
        }
    }
}

/// A child path in the form the ext walk uses: no leading slash at the root.
fn journal_child_path(parent: &str, name: &str) -> String {
    let parent = parent.trim_matches('/');
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn be_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn be_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn be_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_be_bytes(slice.try_into().ok()?))
}
