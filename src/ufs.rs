//! UFS1/UFS2 reader for an image held in memory.
//!
//! UFS is the Berkeley Fast File System, written by FreeBSD, macOS and
//! Solaris (and their ancestors). The reader parses the superblock, the
//! cylinder group headers and the inode table, then walks the directory tree
//! from the root inode. Entries come back flattened depth-first with full
//! paths, like the other filesystem readers in this crate.
//!
//! The superblock is searched at the standard locations (8 KiB for UFS1,
//! 64 KiB for UFS2, the front of a floppy, 256 KiB), and, failing those, at
//! every 512-byte boundary in the first [`MAX_SUPERBLOCK_SCAN`] bytes. Its
//! magic determines both the filesystem kind and the byte order: UFS stores
//! all metadata in the host byte order it was created with.
//!
//! Inodes are the 128-byte UFS1 and 256-byte UFS2 records at the fixed
//! offsets given by the superblock geometry. File data is read through the
//! twelve direct and three indirect block addresses, fragment-aware, with
//! holes reading as zeros; the block map is also exposed as merged extents
//! and as offset ranges. Symlinks short enough for the inode body are read
//! from it. Inodes the cylinder group inode bitmap marks free while their
//! records still hold metadata are listed as deleted, with best-effort data
//! reads. Every block and inode reference is bounds-checked against the
//! image, and the walk is capped in depth and entry count.
//!
//! Format extras with forensic value are surfaced where present: the
//! soft-updates journal file (`.sujournal` in the root) and its segment
//! and record listing, UFS2 extended attributes (`di_extb`), and snapshot
//! files, whose `BLK_NOCOPY`/`BLK_SNAP` block sentinels read as zeros
//! exactly as the kernel reads them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// UFS1 superblock magic (`FS_UFS1_MAGIC`).
const UFS1_MAGIC: u32 = 0x0001_1954;
/// UFS2 superblock magic (`FS_UFS2_MAGIC`).
const UFS2_MAGIC: u32 = 0x1954_0119;
/// Offset of `fs_magic` inside `struct fs`.
const FS_MAGIC_OFFSET: usize = 1372;
/// `sizeof(struct fs)`; the magic is the last field.
const FS_SIZE: usize = 1376;
/// Standard UFS1 superblock location.
const SBLOCK_UFS1: usize = 8192;
/// Standard UFS2 superblock location.
const SBLOCK_UFS2: usize = 65536;
/// Superblock location at the very front of a floppy image.
const SBLOCK_FLOPPY: usize = 0;
/// Last-resort standard location for really piggy systems.
const SBLOCK_PIGGY: usize = 262144;
/// Bytes scanned for a superblock magic when the standard spots fail.
const MAX_SUPERBLOCK_SCAN: usize = 64 * 1024 * 1024;
/// Granularity of the fallback superblock scan: fragments are at least a
/// sector and always a power of two.
const SCAN_STEP: usize = 512;

/// Cylinder group magic (`CG_MAGIC`).
const CG_MAGIC: u32 = 0x90255;
/// Bytes of a cylinder group header this reader needs: through `cg_space`.
const CG_HEADER_SIZE: usize = 168;
/// Cylinder group headers parsed at most.
const MAX_CG_HEADERS: u32 = 1024;

/// Root inode (`UFS_ROOTINO`): inodes 0 and 1 are reserved.
const ROOT_INO: u32 = 2;
/// Direct block addresses in an inode.
const NDADDR: usize = 12;
/// Indirect block addresses in an inode.
const NIADDR: usize = 3;

/// Directory entries never cross this boundary.
const DIRBLKSIZ: usize = 512;
/// Longest file name UFS stores.
const MAX_NAME_LEN: usize = 255;

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory data read for one inode.
const MAX_DIR_BYTES: usize = 32 * 1024 * 1024;
/// File data read for one inode.
const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Symlink target read for one inode.
const MAX_SYMLINK_BYTES: usize = 64 * 1024;
/// Extents one file's block map may be split into.
const MAX_EXTENTS: usize = 65_536;
/// Logical blocks examined while listing one file's extents.
const MAX_EXTENT_BLOCKS: u64 = 1 << 20;
/// Deleted inodes collected from the cylinder group bitmaps.
const MAX_DELETED_INODES: usize = 10_000;
/// Extended-attribute block pointers in a UFS2 inode (`UFS_NXADDR`).
const NXADDR: usize = 2;
/// Snapshot inodes recorded in the superblock (`FSMAXSNAP`).
const FSMAXSNAP: usize = 20;
/// `FS_SUJ`: the filesystem uses soft-updates journaling.
const FS_SUJ: u32 = 0x0000_0008;
/// `SF_SNAPSHOT`: the inode is a snapshot file.
const SF_SNAPSHOT: u32 = 0x0020_0000;
/// `BLK_NOCOPY`: snapshot block pointer for a block unallocated when the
/// snapshot was taken.
const BLK_NOCOPY: u64 = 1;
/// `BLK_SNAP`: snapshot block pointer for a block held by another snapshot.
const BLK_SNAP: u64 = 2;
/// Soft-updates journal file name in the root directory (`SUJ_FILE`).
const SUJ_FILE: &str = ".sujournal";
/// Journal-like name some writers use for the same root file.
const JOURNAL_ALIAS: &str = ".journal";
/// Size of one soft-updates journal record or segment header (`JREC_SIZE`).
const JREC_SIZE: usize = 32;
/// Journal bytes [`Ufs::journal_report`] will scan.
const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
/// Segments [`Ufs::journal_report`] will list.
const MAX_JOURNAL_SEGMENTS: usize = 262_144;
/// Device block size assumed when the geometry gives none (`DEV_BSIZE`).
const DEV_BSIZE: usize = 512;
/// Journal operation codes (`JOP_*`).
const JOP_ADDREF: u32 = 1;
const JOP_REMREF: u32 = 2;
const JOP_NEWBLK: u32 = 3;
const JOP_FREEBLK: u32 = 4;
const JOP_MVREF: u32 = 5;
const JOP_TRUNC: u32 = 6;
const JOP_SYNC: u32 = 7;

/// `FSOKAY`, the constant `fs_state` is derived from.
const FSOKAY: u32 = 0x7c26_9d38;
/// `FS_44INODEFMT`, the 4.4BSD inode format.
const FS_44INODEFMT: i32 = 2;

/// File type mask.
const IFMT: u16 = 0o170000;
const IFDIR: u16 = 0o040000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;

/// Directory entry type bytes (`DT_*`).
const DT_UNKNOWN: u8 = 0;
const DT_DIR: u8 = 4;

/// Byte order of an image's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        Some(match self {
            ByteOrder::Little => u16::from_le_bytes(array_at(bytes, at)?),
            ByteOrder::Big => u16::from_be_bytes(array_at(bytes, at)?),
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        Some(match self {
            ByteOrder::Little => u32::from_le_bytes(array_at(bytes, at)?),
            ByteOrder::Big => u32::from_be_bytes(array_at(bytes, at)?),
        })
    }

    fn i32(self, bytes: &[u8], at: usize) -> Option<i32> {
        self.u32(bytes, at).map(|value| value as i32)
    }

    fn u64(self, bytes: &[u8], at: usize) -> Option<u64> {
        Some(match self {
            ByteOrder::Little => u64::from_le_bytes(array_at(bytes, at)?),
            ByteOrder::Big => u64::from_be_bytes(array_at(bytes, at)?),
        })
    }

    fn i64(self, bytes: &[u8], at: usize) -> Option<i64> {
        self.u64(bytes, at).map(|value| value as i64)
    }
}

/// The UFS flavor an image uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UfsKind {
    Ufs1,
    Ufs2,
}

impl UfsKind {
    pub fn name(self) -> &'static str {
        match self {
            UfsKind::Ufs1 => "UFS1",
            UfsKind::Ufs2 => "UFS2",
        }
    }

    /// On-disk inode record size.
    fn inode_size(self) -> u32 {
        match self {
            UfsKind::Ufs1 => 128,
            UfsKind::Ufs2 => 256,
        }
    }

    /// Size of one block address inside an indirect block.
    fn address_size(self) -> usize {
        match self {
            UfsKind::Ufs1 => 4,
            UfsKind::Ufs2 => 8,
        }
    }

    fn magic(self) -> u32 {
        match self {
            UfsKind::Ufs1 => UFS1_MAGIC,
            UfsKind::Ufs2 => UFS2_MAGIC,
        }
    }
}

/// A failure while reading the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UfsError {
    /// The image ends before any superblock location.
    TooShort,
    /// No superblock magic was found.
    BadMagic,
    /// A superblock was found but its geometry is unusable.
    BadGeometry,
}

impl fmt::Display for UfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UfsError::TooShort => write!(f, "the image is too short for a UFS superblock"),
            UfsError::BadMagic => write!(f, "not a UFS image (bad superblock magic)"),
            UfsError::BadGeometry => write!(f, "inconsistent UFS geometry"),
        }
    }
}

impl std::error::Error for UfsError {}

/// A timestamp read from the superblock or an inode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UfsTimestamp {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// Nanoseconds, 0 when the field has second resolution.
    pub nsecs: i32,
}

impl UfsTimestamp {
    fn seconds(secs: i64) -> Self {
        Self { secs, nsecs: 0 }
    }

    fn new(secs: i64, nsecs: i32) -> Self {
        Self {
            secs,
            nsecs: nsecs.clamp(0, 999_999_999),
        }
    }
}

/// The superblock summary of an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub kind: UfsKind,
    pub byte_order: ByteOrder,
    /// Byte offset of the superblock copy that was parsed.
    pub superblock_offset: usize,
    pub magic: u32,
    /// `fs_sblockloc`: byte offset of the standard superblock.
    pub superblock_location: u64,
    /// `fs_sblockactualloc`: byte offset the superblock records for itself.
    pub superblock_actual: u64,
    /// `fs_bsize`.
    pub block_size: u32,
    /// `fs_fsize`.
    pub fragment_size: u32,
    /// `fs_frag`.
    pub fragments_per_block: u32,
    /// `fs_bshift`.
    pub block_shift: u32,
    /// `fs_fshift`.
    pub fragment_shift: u32,
    /// `fs_fragshift`.
    pub frag_shift: u32,
    /// `fs_fsbtodb`: fragments to disk sectors.
    pub fragment_to_disk_shift: u32,
    /// `fs_minfree`, the reserved percentage.
    pub minfree: u32,
    /// `fs_optim`: 0 favours time, 1 favours space.
    pub optimization: i32,
    /// `fs_ncg`.
    pub cylinder_groups: u32,
    /// `fs_ipg`.
    pub inodes_per_group: u32,
    /// `fs_fpg`, in fragments.
    pub fragments_per_group: u32,
    /// `fs_old_nsect`: sectors per track.
    pub sectors_per_track: u32,
    /// `fs_old_spc`: sectors per cylinder.
    pub sectors_per_cylinder: u32,
    /// `fs_old_ncyl`: cylinders in the filesystem.
    pub cylinders: u32,
    /// `fs_old_cpg`: cylinders per group.
    pub cylinders_per_group: u32,
    /// `fs_ipg * fs_ncg`.
    pub inode_count: u64,
    /// `fs_size`, in fragments.
    pub size_fragments: u64,
    /// `fs_dsize`, in fragments.
    pub data_fragments: u64,
    /// `cs_nbfree`: free full blocks.
    pub free_blocks: u64,
    /// `cs_nffree`: free fragments beyond the free blocks.
    pub free_fragments: u64,
    /// `cs_nifree`.
    pub free_inodes: u64,
    /// `cs_ndir`: directories in use.
    pub directories: u64,
    /// `fs_sbsize`: size of the superblock.
    pub superblock_size: u32,
    /// `fs_cssize`: size of the cylinder group summary area.
    pub summary_size: u32,
    /// `fs_id`: the filesystem's unique id words.
    pub filesystem_id: [u32; 2],
    /// The root inode, always [`ROOT_INO`].
    pub root_inode: u32,
    /// `fs_flags`, the modern flag word.
    pub flags: u32,
    /// `fs_old_flags`, the pre-UFS2 flag byte.
    pub old_flags: u8,
    /// `fs_volname`, empty when unset or unreadable.
    pub volume_name: String,
    /// `fs_time`: the last time the superblock was written.
    pub time: UfsTimestamp,
    /// `fs_mtime`: the last mount or fsck time.
    pub last_mount_time: UfsTimestamp,
    /// `fs_cgsize`.
    pub cg_size: u32,
    /// `fs_maxsymlinklen`: longest symlink stored in the inode body.
    pub max_symlink_length: u32,
    /// `fs_old_inodefmt`: -1 for 4.2BSD, 2 for 4.4BSD.
    pub inode_format: i32,
    /// `fs_state`, the value that validates the clean flag.
    pub state: i32,
    /// `fs_clean` says the filesystem was unmounted cleanly.
    pub clean: bool,
    /// `fs_pendingblocks`.
    pub pending_blocks: i64,
    /// `fs_pendinginodes`.
    pub pending_inodes: u32,
    /// `fs_maxfilesize`: largest file the filesystem can represent.
    pub max_file_size: u64,
    /// `fs_avgfilesize`: expected average file size.
    pub average_file_size: u32,
    /// `fs_avgfpdir`: expected files per directory.
    pub average_files_per_directory: u32,
    /// `fs_unrefs`: unreferenced inodes left by a failed operation.
    pub unreferenced_inodes: i64,
    /// `fs_providersize`: size of the underlying provider, in blocks.
    pub provider_size: i64,
    /// `fs_metaspace`: metadata area reserved in each cylinder group.
    pub metadata_space: i64,
    /// `fs_snapinum`: snapshot inode numbers, 0 for an unused slot.
    pub snapshot_inodes: [u32; FSMAXSNAP],
    /// `fs_sujfree`: head of the soft-updates list of unlinked but still
    /// referenced inodes, linked through `di_freelink`; 0 when empty.
    pub suj_free_head: i32,
}

impl VolumeInfo {
    /// `FS_SUJ` is set in [`Self::flags`].
    pub fn uses_soft_updates_journal(&self) -> bool {
        self.flags & FS_SUJ != 0
    }
}

/// One cylinder group header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CylinderGroup {
    pub index: u32,
    /// The `CG_MAGIC` word was where it belongs.
    pub magic_ok: bool,
    /// `cg_ndblk`: data blocks in this group.
    pub blocks: u32,
    /// `cg_niblk`: inode blocks in this group.
    pub inode_blocks: u32,
    /// `cg_initediblk * fs_inopb`: initialized inode slots; 0 when the
    /// field is absent, which means every slot of the group is in use.
    pub initialized_inodes: u32,
    /// `cg_cs.cs_nbfree`.
    pub free_blocks: u32,
    /// `cg_cs.cs_nifree`.
    pub free_inodes: u32,
    /// `cg_cs.cs_nffree`.
    pub free_fragments: u32,
    /// `cg_iusedoff`: inode bitmap, relative to the cylinder group header.
    pub iused_offset: u32,
    /// `cg_freeoff`: block bitmap, relative to the cylinder group header.
    pub free_offset: u32,
    /// `cg_nextfreeoff`.
    pub next_free_offset: u32,
    /// First inode block of the group, in fragments.
    pub inode_table: u64,
    /// Byte offset of [`Self::inode_table`].
    pub inode_table_offset: u64,
}

/// An inode read from the inode table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub inode: u32,
    pub mode: u16,
    pub nlink: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Allocated space, in 512-byte units.
    pub blocks: u64,
    /// External attribute size (`di_extsize`, UFS2 only).
    pub extsize: u32,
    /// Preferred block size (`di_blksize`, UFS2 only; 0 on UFS1).
    pub block_size: u32,
    /// Kernel flags (`di_kernflags`, UFS2 only; 0 on UFS1).
    pub kern_flags: u32,
    /// Extended attribute block addresses (`di_extb`, UFS2 only).
    pub extb: [u64; NXADDR],
    /// `di_modrev` (UFS2 only; on the journal inode it records the
    /// filesystem mount time, `fs_mtime`).
    pub modrev: u64,
    /// `di_freelink` / `di_dirdepth` union: the next unlinked inode on
    /// the SUJ free list, or a directory's depth from the root. On UFS1
    /// the union sits at offset 4 over the legacy 16-bit ids.
    pub free_link_or_dir_depth: u32,
    /// Direct block addresses, in fragments.
    pub db: [u64; NDADDR],
    /// Indirect block addresses, in fragments.
    pub ib: [u64; NIADDR],
    pub atime: UfsTimestamp,
    pub mtime: UfsTimestamp,
    pub ctime: UfsTimestamp,
    /// `di_birthtime` (UFS2 only).
    pub birthtime: Option<UfsTimestamp>,
    pub generation: u32,
    /// `di_flags`.
    pub flags: u32,
    /// The symlink area inside the inode body.
    pub shortlink: Vec<u8>,
}

impl Inode {
    pub fn file_type(&self) -> u16 {
        self.mode & IFMT
    }

    pub fn is_dir(&self) -> bool {
        self.file_type() == IFDIR
    }

    pub fn is_file(&self) -> bool {
        self.file_type() == IFREG
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type() == IFLNK
    }

    /// `SF_SNAPSHOT` is set in [`Self::flags`].
    pub fn is_snapshot(&self) -> bool {
        self.flags & SF_SNAPSHOT != 0
    }
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the filesystem root, `/`-separated (`SUB/INNER.BIN`).
    pub path: String,
    pub name: String,
    pub inode: u32,
    /// `di_mode` of the inode.
    pub mode: u16,
    pub is_dir: bool,
    pub size: u64,
    /// Directory entry type byte, 0 when the filesystem uses the old
    /// directory format or does not know.
    pub ftype: u8,
    /// Symlink target, when the entry is a symlink.
    pub symlink_target: Option<String>,
}

/// One run of a file's logical blocks mapped to contiguous fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtent {
    /// First logical block of the run.
    pub logical_block: u64,
    /// Fragment address of the run's first block; 0 for a hole.
    pub fragment: u64,
    /// Blocks in the run.
    pub blocks: u64,
    /// Physical fragments the run occupies; the last block of a file may
    /// be a fragment smaller than a full block, so this can be less than
    /// `blocks * fragments_per_block`. 0 for a hole.
    pub fragments: u64,
}

/// An inode the cylinder group bitmap marks free while its record still
/// holds plausible metadata: a deleted file whose data may survive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedInode {
    pub inode: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Allocated space, in 512-byte units.
    pub blocks: u64,
    pub atime: UfsTimestamp,
    pub mtime: UfsTimestamp,
    pub ctime: UfsTimestamp,
    pub generation: u32,
}

/// A failure while locating or scanning the soft-updates journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalError {
    /// No `.sujournal` (or `.journal`) entry exists in the root.
    NoJournal,
    /// The journal entry is not a regular file.
    NotRegularFile,
    /// The journal is larger than [`MAX_JOURNAL_BYTES`].
    TooLarge,
    /// More than [`MAX_JOURNAL_SEGMENTS`] segments were found.
    TooManySegments,
    /// A journal block could not be read through the inode block map.
    Unreadable,
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::NoJournal => write!(f, "no soft-updates journal file"),
            JournalError::NotRegularFile => write!(f, "journal entry is not a regular file"),
            JournalError::TooLarge => write!(f, "journal exceeds the scan limit"),
            JournalError::TooManySegments => write!(f, "journal has too many segments"),
            JournalError::Unreadable => write!(f, "journal block is unreadable"),
        }
    }
}

impl std::error::Error for JournalError {}

/// One soft-updates journal operation (`JOP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalOp {
    AddRef,
    RemRef,
    NewBlk,
    FreeBlk,
    MvRef,
    Trunc,
    Sync,
}

impl JournalOp {
    fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            JOP_ADDREF => Self::AddRef,
            JOP_REMREF => Self::RemRef,
            JOP_NEWBLK => Self::NewBlk,
            JOP_FREEBLK => Self::FreeBlk,
            JOP_MVREF => Self::MvRef,
            JOP_TRUNC => Self::Trunc,
            JOP_SYNC => Self::Sync,
            _ => return None,
        })
    }

    pub fn code(self) -> u32 {
        match self {
            Self::AddRef => JOP_ADDREF,
            Self::RemRef => JOP_REMREF,
            Self::NewBlk => JOP_NEWBLK,
            Self::FreeBlk => JOP_FREEBLK,
            Self::MvRef => JOP_MVREF,
            Self::Trunc => JOP_TRUNC,
            Self::Sync => JOP_SYNC,
        }
    }

    /// The `JOP_NAMES` spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::AddRef => "JOP_ADDREF",
            Self::RemRef => "JOP_REMREF",
            Self::NewBlk => "JOP_NEWBLK",
            Self::FreeBlk => "JOP_FREEBLK",
            Self::MvRef => "JOP_MVREF",
            Self::Trunc => "JOP_TRUNC",
            Self::Sync => "JOP_SYNC",
        }
    }
}

/// One 32-byte soft-updates journal record, decoded by its opcode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalRecord {
    /// `JOP_ADDREF`/`JOP_REMREF` (`struct jrefrec`).
    Ref {
        op: JournalOp,
        ino: u32,
        parent: u32,
        nlink: u16,
        mode: u16,
        dir_offset: i64,
    },
    /// `JOP_MVREF` (`struct jmvrec`).
    Move {
        ino: u32,
        parent: u32,
        old_offset: i64,
        new_offset: i64,
    },
    /// `JOP_NEWBLK`/`JOP_FREEBLK` (`struct jblkrec`); `block` and `lbn`
    /// are fragment and logical block numbers.
    Block {
        op: JournalOp,
        ino: u32,
        block: i64,
        lbn: i64,
        frags: u16,
        old_frags: u16,
    },
    /// `JOP_TRUNC`/`JOP_SYNC` (`struct jtrncrec`).
    Trunc {
        op: JournalOp,
        ino: u32,
        size: i64,
        extsize: u32,
    },
    /// An opcode outside `JOP_*`; the raw 32 bytes are kept.
    Unknown { op: u32, bytes: [u8; JREC_SIZE] },
}

/// One complete soft-updates journal segment (`struct jsegrec` plus the
/// records that follow it). A segment header repeats at every device
/// block inside the segment; only segments whose repeats all agree on
/// sequence and time are listed, mirroring fsck's journal scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalSegment {
    /// Byte offset of the segment in the journal file.
    pub offset: u64,
    /// `jsr_seq`: this segment's sequence number.
    pub sequence: u64,
    /// `jsr_oldest`: oldest valid sequence number when written.
    pub oldest_sequence: u64,
    /// `jsr_cnt`: records in the segment that were valid when written.
    pub record_count: u16,
    /// `jsr_blocks`: device blocks the segment spans.
    pub device_blocks: u16,
    /// `jsr_crc`, stored raw. The kernel writer writes 0 here and fsck
    /// does not verify it, so it is reported, not checked.
    pub crc: u32,
    /// `jsr_time`: the mount instance that wrote the segment.
    pub time: i64,
    /// `time` equals the superblock `fs_mtime` (this mount).
    pub current_mount: bool,
    /// The segment belongs to the contiguous sequence chain fsck would
    /// process: current-mount segments from the newest segment's oldest
    /// valid sequence, with no gap.
    pub in_valid_chain: bool,
    pub records: Vec<JournalRecord>,
}

/// The result of scanning the soft-updates journal; nothing is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalReport {
    /// Journal inode number.
    pub inode: u32,
    /// Journal file size in bytes.
    pub size: u64,
    /// Device block size the segment headers repeat at, in bytes.
    pub device_block_size: usize,
    /// Complete segments in journal file order.
    pub segments: Vec<JournalSegment>,
    /// Device blocks that held no complete segment header (stale mount,
    /// zeroed, or incomplete segment).
    pub skipped_device_blocks: u64,
    /// Oldest valid sequence among current-mount segments (fsck's
    /// `oldseq`), if any.
    pub oldest_valid_sequence: Option<u64>,
}

/// A failure while reading extended attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtendedAttributeError {
    /// The inode has no extended attribute area (`di_extsize` is 0).
    None,
    /// The entry's inode cannot be read.
    Unreadable,
    /// The attribute area is inconsistent with the inode geometry.
    Malformed,
}

impl fmt::Display for ExtendedAttributeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtendedAttributeError::None => write!(f, "no extended attributes"),
            ExtendedAttributeError::Unreadable => write!(f, "inode is unreadable"),
            ExtendedAttributeError::Malformed => {
                write!(f, "malformed extended attribute area")
            }
        }
    }
}

impl std::error::Error for ExtendedAttributeError {}

/// One entry of a UFS2 extended attribute area (`struct extattr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedAttribute {
    /// `ea_namespace`: 1 user, 2 system.
    pub namespace: u8,
    pub name: String,
    /// `ea_contentpadlen`: padding bytes after the value.
    pub content_pad_len: u8,
    pub value: Vec<u8>,
}

/// A name read out of a directory inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    inode: u32,
    ftype: u8,
}

/// Geometry and layout facts the parser needs after the superblock.
#[derive(Clone, Copy, Debug)]
struct Geometry {
    kind: UfsKind,
    order: ByteOrder,
    bsize: u32,
    fsize: u32,
    frag: u32,
    ncg: u32,
    ipg: u32,
    fpg: u32,
    inopb: u32,
    nindir: u32,
    iblkno: u32,
    cblkno: u32,
    cgoffset: u32,
    cgmask: u32,
    max_symlink_len: u32,
    inode_format: i32,
}

impl Geometry {
    fn address_size(&self) -> usize {
        self.kind.address_size()
    }

    fn inode_size(&self) -> u32 {
        self.kind.inode_size()
    }

    /// Fragment address where cylinder group `cg` starts.
    fn cgstart(&self, cg: u32) -> Option<u64> {
        let base = u64::from(cg).checked_mul(u64::from(self.fpg))?;
        match self.kind {
            UfsKind::Ufs2 => Some(base),
            UfsKind::Ufs1 => {
                let cycles = u64::from(cg) & !u64::from(self.cgmask);
                let offset = u64::from(self.cgoffset).checked_mul(cycles)?;
                base.checked_add(offset)
            }
        }
    }
}

/// A parsed UFS image.
pub struct Ufs<'a> {
    image: &'a [u8],
    geometry: Geometry,
    info: VolumeInfo,
    cylinder_groups: Vec<CylinderGroup>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Ufs<'a> {
    /// Find and parse the superblock, then walk the directory tree.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, UfsError> {
        if bytes.len() < FS_SIZE {
            return Err(UfsError::TooShort);
        }
        let (geometry, info) = match find_superblock(bytes) {
            Ok(found) => found,
            Err(UfsError::BadMagic) if bytes.len() < SBLOCK_UFS1 + FS_SIZE => {
                return Err(UfsError::TooShort);
            }
            Err(error) => return Err(error),
        };
        let cylinder_groups = parse_cylinder_groups(bytes, &geometry);
        let mut filesystem = Self {
            image: bytes,
            geometry,
            info,
            cylinder_groups,
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        let mut visited = BTreeSet::new();
        filesystem.walk(ROOT_INO, "", 0, &mut visited);
        Ok(filesystem)
    }

    pub fn volume_info(&self) -> VolumeInfo {
        self.info.clone()
    }

    pub fn kind(&self) -> UfsKind {
        self.geometry.kind
    }

    /// The parsed cylinder group headers, at most [`MAX_CG_HEADERS`].
    pub fn cylinder_groups(&self) -> &[CylinderGroup] {
        &self.cylinder_groups
    }

    /// Every file and directory below the root, depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            return None;
        }
        self.index
            .get(path)
            .and_then(|index| self.entries.get(*index))
    }

    /// The bytes of a file or symlink. Directories, device nodes and
    /// unreadable inodes yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let inode = self.inode(entry.inode)?;
        if inode.is_dir() {
            return None;
        }
        if !inode.is_file() && !inode.is_symlink() {
            return None;
        }
        self.inode_data(&inode, MAX_FILE_BYTES)
    }

    /// Up to `length` bytes of a file at `offset`, clamped to the file size.
    ///
    /// Only the blocks the range touches are mapped, so a range past a
    /// hostile indirect address fails without reading the whole file.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        let inode = self.inode(entry.inode)?;
        if inode.is_dir() || (!inode.is_file() && !inode.is_symlink()) {
            return None;
        }
        if inode.is_symlink()
            && let Some(target) = self.inline_symlink(&inode)
        {
            return Some(range_of(&target, offset, length));
        }
        let size = inode.size;
        if offset >= size || length == 0 {
            return Some(Vec::new());
        }
        let want = u64::try_from(length)
            .ok()?
            .min(size - offset)
            .min(MAX_FILE_BYTES as u64);
        let want = usize::try_from(want).ok()?;
        self.read_inode_range(&inode, offset, want)
    }

    /// Read `length` bytes of an inode at `offset`, clamped to its size,
    /// mapping only the blocks the range touches. Holes read as zeros.
    fn read_inode_range(&self, inode: &Inode, offset: u64, length: usize) -> Option<Vec<u8>> {
        let size = inode.size;
        if offset >= size || length == 0 {
            return Some(Vec::new());
        }
        let want = usize::try_from(u64::try_from(length).ok()?.min(size - offset)).ok()?;
        let bsize = u64::from(self.geometry.bsize);
        let fsize = u64::from(self.geometry.fsize);
        let mut out = Vec::with_capacity(want.min(1 << 20));
        while out.len() < want {
            let position = offset.checked_add(out.len() as u64)?;
            let lbn = position / bsize;
            let within = usize::try_from(position % bsize).ok()?;
            let take = (self.geometry.bsize as usize - within).min(want - out.len());
            let fragment = self.block_fragment(inode, lbn)?;
            if fragment == 0 {
                out.resize(out.len() + take, 0);
                continue;
            }
            let start = fragment
                .checked_mul(fsize)?
                .checked_add(u64::try_from(within).ok()?)?;
            let start = usize::try_from(start).ok()?;
            out.extend_from_slice(self.image.get(start..start.checked_add(take)?)?);
        }
        Some(out)
    }

    /// A file's block map as runs of logical blocks: consecutive blocks
    /// mapped to consecutive fragments (or consecutive holes) share a run.
    ///
    /// Stops at the first logical block the inode cannot address, and lists
    /// at most [`MAX_EXTENTS`] runs over at most [`MAX_EXTENT_BLOCKS`] blocks.
    pub fn extents(&self, entry: &Entry) -> Vec<FileExtent> {
        let Some(inode) = self.inode(entry.inode) else {
            return Vec::new();
        };
        if inode.is_dir() {
            return Vec::new();
        }
        let blocks = inode
            .size
            .div_ceil(u64::from(self.geometry.bsize))
            .min(MAX_EXTENT_BLOCKS);
        let step = u64::from(self.geometry.frag);
        let fsize = u64::from(self.geometry.fsize);
        let bsize = u64::from(self.geometry.bsize);
        let mut out: Vec<FileExtent> = Vec::new();
        for logical in 0..blocks {
            if out.len() >= MAX_EXTENTS {
                break;
            }
            let Some(fragment) = self.block_fragment(&inode, logical) else {
                break;
            };
            // Physical fragments of this block: full except for a
            // partial tail fragment on the file's last block.
            let frags = if fragment == 0 {
                0
            } else {
                let remaining = inode.size - logical * bsize;
                remaining.min(bsize).div_ceil(fsize).clamp(1, step)
            };
            match out.last_mut() {
                Some(last) if fragment == 0 && last.fragment == 0 => {
                    last.blocks += 1;
                    last.fragments += frags;
                }
                Some(last)
                    if last.fragment != 0
                        && fragment == last.fragment.saturating_add(last.blocks * step) =>
                {
                    last.blocks += 1;
                    last.fragments += frags;
                }
                _ => out.push(FileExtent {
                    logical_block: logical,
                    fragment,
                    blocks: 1,
                    fragments: frags,
                }),
            }
        }
        out
    }

    /// Inodes the cylinder group bitmaps mark free while their records still
    /// hold metadata, up to [`MAX_DELETED_INODES`].
    ///
    /// This is a best-effort undelete list: the data blocks of a deleted file
    /// may already have been reused, so [`Ufs::read_deleted`] is not
    /// guaranteed to return the original contents.
    pub fn deleted_inodes(&self) -> Vec<DeletedInode> {
        let mut out = Vec::new();
        for group in &self.cylinder_groups {
            if out.len() >= MAX_DELETED_INODES {
                break;
            }
            let Some(bitmap) = self.inode_bitmap(group.index) else {
                continue;
            };
            for index in 0..self.initialized_inodes(group) {
                if out.len() >= MAX_DELETED_INODES {
                    break;
                }
                if bit_set(bitmap, index as usize) {
                    continue;
                }
                let Some(ino) = group
                    .index
                    .checked_mul(self.geometry.ipg)
                    .and_then(|base| base.checked_add(index))
                else {
                    continue;
                };
                if ino < ROOT_INO {
                    continue;
                }
                let Some(inode) = self.inode(ino) else {
                    continue;
                };
                if inode.file_type() == 0 {
                    continue;
                }
                if inode.size == 0
                    && inode.blocks == 0
                    && inode.db.iter().all(|&address| address == 0)
                    && inode.ib.iter().all(|&address| address == 0)
                {
                    continue;
                }
                out.push(DeletedInode {
                    inode: ino,
                    mode: inode.mode,
                    uid: inode.uid,
                    gid: inode.gid,
                    size: inode.size,
                    blocks: inode.blocks,
                    atime: inode.atime,
                    mtime: inode.mtime,
                    ctime: inode.ctime,
                    generation: inode.generation,
                });
            }
        }
        out
    }

    /// Best-effort contents of a deleted inode, through the block addresses
    /// its record still lists.
    pub fn read_deleted(&self, deleted: &DeletedInode) -> Option<Vec<u8>> {
        let inode = self.inode(deleted.inode)?;
        if inode.is_dir() {
            return None;
        }
        self.inode_data(&inode, MAX_FILE_BYTES)
    }

    /// Entries whose inodes the superblock lists as snapshots
    /// (`fs_snapinum`), in tree order.
    pub fn snapshot_entries(&self) -> Vec<Entry> {
        self.entries
            .iter()
            .filter(|entry| self.info.snapshot_inodes.contains(&entry.inode))
            .cloned()
            .collect()
    }

    /// The SUJ unlinked-but-referenced inode chain (`fs_sujfree` through
    /// `di_freelink`), in list order. Stops at a zero, out-of-range, or
    /// repeated inode; at most [`MAX_DELETED_INODES`] entries.
    pub fn suj_unlinked_inodes(&self) -> Vec<u32> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut next = self.info.suj_free_head;
        while next > 0 && out.len() < MAX_DELETED_INODES {
            let ino = u32::try_from(next).unwrap_or(0);
            if ino < ROOT_INO || !seen.insert(ino) {
                break;
            }
            let Some(inode) = self.inode(ino) else {
                break;
            };
            out.push(ino);
            next = i32::try_from(inode.free_link_or_dir_depth).unwrap_or(0);
        }
        out
    }

    /// The raw extended attribute area of a file (`di_extsize` bytes
    /// through `di_extb`), for UFS2 inodes that carry one.
    pub fn extended_attribute_data(
        &self,
        entry: &Entry,
    ) -> Result<Vec<u8>, ExtendedAttributeError> {
        let inode = self
            .inode(entry.inode)
            .ok_or(ExtendedAttributeError::Unreadable)?;
        self.extattr_bytes(&inode)
    }

    /// The extended attributes of a file, parsed from its raw area.
    pub fn extended_attributes(
        &self,
        entry: &Entry,
    ) -> Result<Vec<ExtendedAttribute>, ExtendedAttributeError> {
        let data = self.extended_attribute_data(entry)?;
        parse_extattrs(&data, self.geometry.order).ok_or(ExtendedAttributeError::Malformed)
    }

    fn extattr_bytes(&self, inode: &Inode) -> Result<Vec<u8>, ExtendedAttributeError> {
        let size = inode.extsize as usize;
        if size == 0 {
            return Err(ExtendedAttributeError::None);
        }
        let bsize = self.geometry.bsize as usize;
        if size > NXADDR * bsize {
            return Err(ExtendedAttributeError::Malformed);
        }
        let fsize = u64::from(self.geometry.fsize);
        let mut out = vec![0u8; size];
        let mut done = 0usize;
        for &frag in &inode.extb {
            if done >= size {
                break;
            }
            let take = (size - done).min(bsize);
            if frag == 0 {
                done += take;
                continue;
            }
            let start = usize::try_from(
                frag.checked_mul(fsize)
                    .ok_or(ExtendedAttributeError::Malformed)?,
            )
            .map_err(|_| ExtendedAttributeError::Malformed)?;
            let data = self
                .image
                .get(
                    start
                        ..start
                            .checked_add(take)
                            .ok_or(ExtendedAttributeError::Malformed)?,
                )
                .ok_or(ExtendedAttributeError::Malformed)?;
            out[done..done + take].copy_from_slice(data);
            done += take;
        }
        Ok(out)
    }

    /// The root `.sujournal` entry (the `.journal` alias, if that is the
    /// name present), when the tree lists one.
    pub fn journal_entry(&self) -> Option<&Entry> {
        self.by_path(SUJ_FILE)
            .or_else(|| self.by_path(JOURNAL_ALIAS))
    }

    /// The journal inode, with its entry, or the reason there is none.
    fn journal_inode(&self) -> Result<(Entry, Inode), JournalError> {
        let entry = self.journal_entry().ok_or(JournalError::NoJournal)?;
        let inode = self.inode(entry.inode).ok_or(JournalError::Unreadable)?;
        if !inode.is_file() {
            return Err(JournalError::NotRegularFile);
        }
        Ok((entry.clone(), inode))
    }

    /// The journal file's raw contents, read through the same bounded
    /// path as [`Ufs::read_file`]. For a journal too large to hold, use
    /// [`Ufs::read_range`] on [`Ufs::journal_entry`] and
    /// [`Ufs::journal_report`] for the segment listing.
    pub fn read_journal(&self) -> Result<Vec<u8>, JournalError> {
        let (entry, _inode) = self.journal_inode()?;
        if _inode.size > MAX_JOURNAL_BYTES {
            return Err(JournalError::TooLarge);
        }
        self.read_range(&entry, 0, usize::try_from(_inode.size).unwrap_or(0))
            .ok_or(JournalError::Unreadable)
    }

    /// Device block size segment headers repeat at: the fragment size
    /// scaled by `fs_fsbtodb`, falling back to 512-byte sectors.
    fn journal_dev_block_size(&self) -> usize {
        let fsize = self.geometry.fsize;
        let shift = self.info.fragment_to_disk_shift;
        if shift < 31 {
            let sector = fsize >> shift;
            if sector >= JREC_SIZE as u32 && fsize.is_multiple_of(1u32 << shift) {
                return sector as usize;
            }
        }
        if fsize.is_multiple_of(DEV_BSIZE as u32) {
            DEV_BSIZE
        } else {
            (fsize as usize).max(JREC_SIZE)
        }
    }

    /// List the soft-updates journal's segments and records without
    /// applying any of them. The scan mirrors fsck's: at each device
    /// block, a header whose time, count, and span are plausible and
    /// whose in-segment repeats agree on sequence and time is a segment;
    /// anything else is skipped one device block at a time.
    pub fn journal_report(&self) -> Result<JournalReport, JournalError> {
        let (_entry, inode) = self.journal_inode()?;
        if inode.size > MAX_JOURNAL_BYTES {
            return Err(JournalError::TooLarge);
        }
        let dev = self.journal_dev_block_size();
        let order = self.geometry.order;
        let mtime = self.info.last_mount_time.secs;
        let mut segments: Vec<JournalSegment> = Vec::new();
        let mut skipped: u64 = 0;
        let mut offset: u64 = 0;
        while offset + JREC_SIZE as u64 <= inode.size {
            let Some(head) = self.read_inode_range(&inode, offset, JREC_SIZE.min(dev)) else {
                return Err(JournalError::Unreadable);
            };
            let (seq, oldest, cnt, blocks, crc, time) = parse_jsegrec(&head, order);
            let seg_bytes = u64::from(blocks) * dev as u64;
            if cnt == 0 || blocks == 0 || seg_bytes > inode.size - offset || seg_bytes == 0 {
                skipped += 1;
                offset += dev as u64;
                continue;
            }
            // Every device block in the segment repeats the header;
            // fsck requires the repeats to agree on sequence and time.
            let mut complete = true;
            let mut first_bad = blocks;
            for i in 1..blocks {
                let at = offset + u64::from(i) * dev as u64;
                let Some(repeat) = self.read_inode_range(&inode, at, JREC_SIZE) else {
                    return Err(JournalError::Unreadable);
                };
                let (rseq, _o, _c, _b, _crc, rtime) = parse_jsegrec(&repeat, order);
                if rseq != seq || rtime != time {
                    complete = false;
                    first_bad = i;
                    break;
                }
            }
            if !complete {
                skipped += u64::from(first_bad);
                offset += u64::from(first_bad) * dev as u64;
                continue;
            }
            if segments.len() >= MAX_JOURNAL_SEGMENTS {
                return Err(JournalError::TooManySegments);
            }
            let seg_len = usize::try_from(seg_bytes).map_err(|_| JournalError::TooLarge)?;
            let data = self
                .read_inode_range(&inode, offset, seg_len)
                .ok_or(JournalError::Unreadable)?;
            let records = parse_jrecords(&data, dev, cnt as usize, order);
            segments.push(JournalSegment {
                offset,
                sequence: seq,
                oldest_sequence: oldest,
                record_count: cnt,
                device_blocks: blocks,
                crc,
                time,
                current_mount: time == mtime,
                in_valid_chain: false,
                records,
            });
            offset += seg_bytes;
        }
        // fsck's chain: current-mount segments at or after the newest
        // segment's oldest valid sequence, contiguous up to the newest.
        let oldest_valid = segments
            .iter()
            .filter(|seg| seg.current_mount)
            .map(|seg| seg.oldest_sequence)
            .max();
        if let (Some(newest), Some(oldest)) = (
            segments
                .iter()
                .filter(|seg| seg.current_mount)
                .map(|seg| seg.sequence)
                .max(),
            oldest_valid,
        ) {
            let current: BTreeSet<u64> = segments
                .iter()
                .filter(|seg| seg.current_mount)
                .map(|seg| seg.sequence)
                .collect();
            let mut valid_seqs = BTreeSet::new();
            let mut seq = newest;
            loop {
                if current.contains(&seq) {
                    valid_seqs.insert(seq);
                } else {
                    break;
                }
                if seq == oldest || seq == 0 {
                    break;
                }
                seq -= 1;
            }
            for seg in &mut segments {
                seg.in_valid_chain = seg.current_mount && valid_seqs.contains(&seg.sequence);
            }
        }
        Ok(JournalReport {
            inode: inode.inode,
            size: inode.size,
            device_block_size: dev,
            segments,
            skipped_device_blocks: skipped,
            oldest_valid_sequence: oldest_valid,
        })
    }

    /// The cylinder group's inode allocation bitmap, one bit per inode.
    fn inode_bitmap(&self, cg: u32) -> Option<&'a [u8]> {
        let group = self.cylinder_groups.get(cg as usize)?;
        if group.iused_offset == 0 {
            return None;
        }
        let start = self
            .geometry
            .cgstart(cg)?
            .checked_add(u64::from(self.geometry.cblkno))?
            .checked_mul(u64::from(self.geometry.fsize))?
            .checked_add(u64::from(group.iused_offset))?;
        let start = usize::try_from(start).ok()?;
        let length = usize::try_from(self.geometry.ipg.div_ceil(8)).ok()?;
        let image: &'a [u8] = self.image;
        image.get(start..start.checked_add(length)?)
    }

    /// Inode slots of a group that have been initialized on disk.
    fn initialized_inodes(&self, group: &CylinderGroup) -> u32 {
        if group.initialized_inodes == 0 {
            self.geometry.ipg
        } else {
            group.initialized_inodes.min(self.geometry.ipg)
        }
    }

    /// Parse one inode by number.
    pub fn inode(&self, ino: u32) -> Option<Inode> {
        let offset = self.inode_offset(ino)?;
        let size = self.geometry.inode_size() as usize;
        let bytes = self.image.get(offset..offset.checked_add(size)?)?;
        self.parse_inode(ino, bytes)
    }

    /// Where an inode number lives in the image.
    fn inode_offset(&self, ino: u32) -> Option<usize> {
        let g = &self.geometry;
        let cg = ino / g.ipg;
        if cg >= g.ncg {
            return None;
        }
        let within = ino % g.ipg;
        let block = within / g.inopb;
        let index = within % g.inopb;
        let frag = g
            .cgstart(cg)?
            .checked_add(u64::from(g.iblkno))?
            .checked_add(u64::from(block).checked_mul(u64::from(g.frag))?)?;
        let start = frag
            .checked_mul(u64::from(g.fsize))?
            .checked_add(u64::from(index).checked_mul(u64::from(g.inode_size()))?)?;
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(g.inode_size() as usize)?;
        if end > self.image.len() {
            return None;
        }
        Some(start)
    }

    fn parse_inode(&self, ino: u32, bytes: &[u8]) -> Option<Inode> {
        match self.geometry.kind {
            UfsKind::Ufs1 => self.parse_ufs1_inode(ino, bytes),
            UfsKind::Ufs2 => self.parse_ufs2_inode(ino, bytes),
        }
    }

    /// `struct ufs1_dinode`: 128 bytes, 32-bit block addresses.
    fn parse_ufs1_inode(&self, ino: u32, bytes: &[u8]) -> Option<Inode> {
        let o = self.geometry.order;
        let mut db = [0u64; NDADDR];
        for (slot, at) in db.iter_mut().zip((0..NDADDR).map(|i| 40 + i * 4)) {
            *slot = u64::from(o.u32(bytes, at)?);
        }
        let mut ib = [0u64; NIADDR];
        for (slot, at) in ib.iter_mut().zip((0..NIADDR).map(|i| 88 + i * 4)) {
            *slot = u64::from(o.u32(bytes, at)?);
        }
        // The 16-bit ids at 4/6 predate the 32-bit ones at 112/116; modern
        // writers may reuse offset 4, so the wide fields win when set.
        let uid16 = u32::from(o.u16(bytes, 4)?);
        let gid16 = u32::from(o.u16(bytes, 6)?);
        let uid32 = o.u32(bytes, 112)?;
        let gid32 = o.u32(bytes, 116)?;
        Some(Inode {
            inode: ino,
            mode: o.u16(bytes, 0)?,
            nlink: o.u16(bytes, 2)?,
            uid: if uid32 != 0 { uid32 } else { uid16 },
            gid: if gid32 != 0 { gid32 } else { gid16 },
            size: o.u64(bytes, 8)?,
            blocks: u64::from(o.u32(bytes, 104)?),
            extsize: 0,
            block_size: 0,
            kern_flags: 0,
            extb: [0; NXADDR],
            modrev: 0,
            free_link_or_dir_depth: o.u32(bytes, 4)?,
            db,
            ib,
            atime: UfsTimestamp::new(i64::from(o.u32(bytes, 16)?), o.i32(bytes, 20)?),
            mtime: UfsTimestamp::new(i64::from(o.u32(bytes, 24)?), o.i32(bytes, 28)?),
            ctime: UfsTimestamp::new(i64::from(o.u32(bytes, 32)?), o.i32(bytes, 36)?),
            birthtime: None,
            generation: o.u32(bytes, 108)?,
            flags: o.u32(bytes, 100)?,
            shortlink: bytes.get(40..100)?.to_vec(),
        })
    }

    /// `struct ufs2_dinode`: 256 bytes, 64-bit block addresses.
    fn parse_ufs2_inode(&self, ino: u32, bytes: &[u8]) -> Option<Inode> {
        let o = self.geometry.order;
        let mut db = [0u64; NDADDR];
        for (slot, at) in db.iter_mut().zip((0..NDADDR).map(|i| 112 + i * 8)) {
            *slot = o.u64(bytes, at)?;
        }
        let mut ib = [0u64; NIADDR];
        for (slot, at) in ib.iter_mut().zip((0..NIADDR).map(|i| 208 + i * 8)) {
            *slot = o.u64(bytes, at)?;
        }
        let mut extb = [0u64; NXADDR];
        for (slot, at) in extb.iter_mut().zip((0..NXADDR).map(|i| 96 + i * 8)) {
            *slot = o.u64(bytes, at)?;
        }
        Some(Inode {
            inode: ino,
            mode: o.u16(bytes, 0)?,
            nlink: o.u16(bytes, 2)?,
            uid: o.u32(bytes, 4)?,
            gid: o.u32(bytes, 8)?,
            size: o.u64(bytes, 16)?,
            blocks: o.u64(bytes, 24)?,
            extsize: o.u32(bytes, 92)?,
            block_size: o.u32(bytes, 12)?,
            kern_flags: o.u32(bytes, 84)?,
            extb,
            modrev: o.u64(bytes, 232)?,
            free_link_or_dir_depth: o.u32(bytes, 240)?,
            db,
            ib,
            atime: UfsTimestamp::new(o.i64(bytes, 32)?, o.i32(bytes, 68)?),
            mtime: UfsTimestamp::new(o.i64(bytes, 40)?, o.i32(bytes, 64)?),
            ctime: UfsTimestamp::new(o.i64(bytes, 48)?, o.i32(bytes, 72)?),
            birthtime: Some(UfsTimestamp::new(o.i64(bytes, 56)?, o.i32(bytes, 76)?)),
            generation: o.u32(bytes, 80)?,
            flags: o.u32(bytes, 88)?,
            shortlink: bytes.get(112..232)?.to_vec(),
        })
    }

    /// Read an inode's data, at most `limit` bytes.
    fn inode_data(&self, inode: &Inode, limit: usize) -> Option<Vec<u8>> {
        if inode.is_symlink()
            && let Some(target) = self.inline_symlink(inode)
        {
            return Some(target);
        }
        let size = usize::try_from(inode.size).ok()?;
        if size > limit {
            return None;
        }
        let mut out = vec![0u8; size];
        let block_size = u64::from(self.geometry.bsize);
        let mut done = 0usize;
        let mut lbn = 0u64;
        while done < size {
            let want = (size - done).min(block_size as usize);
            let frag = self.block_fragment(inode, lbn)?;
            if frag != 0 {
                let start =
                    usize::try_from(frag.checked_mul(u64::from(self.geometry.fsize))?).ok()?;
                let data = self.image.get(start..start.checked_add(want)?)?;
                out[done..done + want].copy_from_slice(data);
            }
            done += want;
            lbn += 1;
        }
        Some(out)
    }

    /// A symlink target stored in the inode body.
    fn inline_symlink(&self, inode: &Inode) -> Option<Vec<u8>> {
        let size = usize::try_from(inode.size).ok()?;
        if size > inode.shortlink.len() {
            return None;
        }
        // Old filesystems have no fs_maxsymlinklen and mark fast links only
        // by having no allocated blocks.
        if size >= self.geometry.max_symlink_len as usize && inode.blocks != 0 {
            return None;
        }
        Some(inode.shortlink[..size].to_vec())
    }

    /// Whether the inode is a snapshot file: in the superblock snapshot
    /// list or carrying `SF_SNAPSHOT`.
    fn is_snapshot_inode(&self, inode: &Inode) -> bool {
        inode.is_snapshot() || self.info.snapshot_inodes.contains(&inode.inode)
    }

    /// Snapshot block sentinels read as holes, as the kernel returns a
    /// zeroed buffer for `BLK_NOCOPY` and `BLK_SNAP` pointers.
    fn snapshot_addr(&self, inode: &Inode, addr: u64) -> u64 {
        if self.is_snapshot_inode(inode) && (addr == BLK_NOCOPY || addr == BLK_SNAP) {
            0
        } else {
            addr
        }
    }

    /// Fragment address of logical block `lbn`; 0 is a hole, `None` is an
    /// address outside the block map.
    fn block_fragment(&self, inode: &Inode, lbn: u64) -> Option<u64> {
        let snap = |addr: u64| self.snapshot_addr(inode, addr);
        let nindir = u64::from(self.geometry.nindir);
        if lbn < NDADDR as u64 {
            return Some(snap(inode.db[lbn as usize]));
        }
        let mut index = lbn - NDADDR as u64;
        if index < nindir {
            return self.indirect(snap(inode.ib[0]), index).map(snap);
        }
        index -= nindir;
        if index < nindir.checked_mul(nindir)? {
            let first = snap(self.indirect(snap(inode.ib[1]), index / nindir)?);
            if first == 0 {
                return Some(0);
            }
            return self.indirect(first, index % nindir).map(snap);
        }
        index -= nindir.checked_mul(nindir)?;
        if index < nindir.checked_mul(nindir)?.checked_mul(nindir)? {
            let second = index / (nindir * nindir);
            let first = snap(self.indirect(snap(inode.ib[2]), second)?);
            if first == 0 {
                return Some(0);
            }
            let second = snap(self.indirect(first, (index / nindir) % nindir)?);
            if second == 0 {
                return Some(0);
            }
            return self.indirect(second, index % nindir).map(snap);
        }
        None
    }

    /// One entry of an indirect block; 0 is a hole.
    fn indirect(&self, block: u64, index: u64) -> Option<u64> {
        if block == 0 {
            return Some(0);
        }
        let g = &self.geometry;
        let addr_size = g.address_size();
        let at = usize::try_from(block.checked_mul(u64::from(g.fsize))?)
            .ok()?
            .checked_add(usize::try_from(index).ok()?.checked_mul(addr_size)?)?;
        let raw = self.image.get(at..at.checked_add(addr_size)?)?;
        match addr_size {
            4 => Some(u64::from(g.order.u32(raw, 0)?)),
            _ => g.order.u64(raw, 0),
        }
    }

    fn walk(&mut self, ino: u32, parent: &str, depth: usize, visited: &mut BTreeSet<u32>) {
        if depth > MAX_DEPTH || self.entries.len() >= MAX_ENTRIES || !visited.insert(ino) {
            return;
        }
        let Some(inode) = self.inode(ino) else {
            return;
        };
        if !inode.is_dir() {
            return;
        }
        for child in self.directory_entries(&inode) {
            if self.entries.len() >= MAX_ENTRIES {
                break;
            }
            if child.name.is_empty()
                || child.name.contains('/')
                || child.name == "."
                || child.name == ".."
            {
                continue;
            }
            let path = if parent.is_empty() {
                child.name.clone()
            } else {
                format!("{parent}/{}", child.name)
            };
            let child_inode = self.inode(child.inode);
            let mode = child_inode.as_ref().map(|inode| inode.mode).unwrap_or(0);
            let is_dir = child.ftype == DT_DIR || mode & IFMT == IFDIR;
            let size = child_inode.as_ref().map(|inode| inode.size).unwrap_or(0);
            let symlink_target = child_inode
                .as_ref()
                .filter(|inode| inode.is_symlink())
                .and_then(|inode| self.inode_data(inode, MAX_SYMLINK_BYTES))
                .map(|target| String::from_utf8_lossy(&target).into_owned());
            let index = self.entries.len();
            self.index.insert(path.clone(), index);
            self.entries.push(Entry {
                path: path.clone(),
                name: child.name,
                inode: child.inode,
                mode,
                is_dir,
                size,
                ftype: child.ftype,
                symlink_target,
            });
            if is_dir {
                self.walk(child.inode, &path, depth + 1, visited);
            }
        }
    }

    fn directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        let Some(data) = self.inode_data(inode, MAX_DIR_BYTES) else {
            return Vec::new();
        };
        self.parse_dirents(&data)
    }

    /// Directory blocks: inode, record length, then either `type, namlen`
    /// (DIRBLKSIZ v2) or a 16-bit namlen (the old format).
    fn parse_dirents(&self, data: &[u8]) -> Vec<DirEntry> {
        let order = self.geometry.order;
        let v2_preferred =
            self.geometry.max_symlink_len > 0 || self.geometry.inode_format >= FS_44INODEFMT;
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + 8 <= data.len() && out.len() < MAX_ENTRIES {
            let Some(ino) = order.u32(data, at) else {
                break;
            };
            let Some(reclen) = order.u16(data, at + 4).map(usize::from) else {
                break;
            };
            if reclen < 8 || at + reclen > data.len() {
                break;
            }
            // Records never cross a DIRBLKSIZ boundary; resynchronize when
            // one claims to.
            let block_left = DIRBLKSIZ - at % DIRBLKSIZ;
            if reclen > block_left {
                at += block_left;
                continue;
            }
            let max_name = reclen - 8;
            let old_len = order
                .u16(data, at + 6)
                .map(usize::from)
                .unwrap_or(usize::MAX);
            let new_len = usize::from(data[at + 7]);
            let new_type = data[at + 6];
            let candidates = if v2_preferred {
                [(new_len, new_type), (old_len, DT_UNKNOWN)]
            } else {
                [(old_len, DT_UNKNOWN), (new_len, new_type)]
            };
            let Some(&(namelen, ftype)) = candidates
                .iter()
                .find(|(len, _)| *len <= max_name && *len <= MAX_NAME_LEN)
            else {
                break;
            };
            // Inode 0 is free space and inode 1 is the whiteout placeholder.
            if ino > 1 && namelen > 0 {
                let name = &data[at + 8..at + 8 + namelen];
                out.push(DirEntry {
                    name: String::from_utf8_lossy(name).into_owned(),
                    inode: ino,
                    ftype,
                });
            }
            at += reclen;
        }
        out
    }
}

/// Try the standard superblock offsets, then every sector-aligned offset in
/// the scanned prefix.
fn find_superblock(image: &[u8]) -> Result<(Geometry, VolumeInfo), UfsError> {
    let mut last = UfsError::BadMagic;
    let standard = [SBLOCK_UFS1, SBLOCK_UFS2, SBLOCK_FLOPPY, SBLOCK_PIGGY];
    for at in standard {
        match superblock_at(image, at) {
            Ok(found) => return Ok(found),
            Err(UfsError::BadGeometry) => last = UfsError::BadGeometry,
            Err(_) => {}
        }
    }
    let limit = image.len().min(MAX_SUPERBLOCK_SCAN);
    let mut at = 0;
    while at + FS_SIZE <= limit {
        if !standard.contains(&at) {
            match superblock_at(image, at) {
                Ok(found) => return Ok(found),
                Err(UfsError::BadGeometry) => last = UfsError::BadGeometry,
                Err(_) => {}
            }
        }
        at += SCAN_STEP;
    }
    Err(last)
}

/// Parse and validate the superblock at `at`.
fn superblock_at(image: &[u8], at: usize) -> Result<(Geometry, VolumeInfo), UfsError> {
    let Some(sb) = image.get(at..at.checked_add(FS_SIZE).ok_or(UfsError::BadMagic)?) else {
        return Err(UfsError::BadMagic);
    };
    let raw = array_at::<4>(sb, FS_MAGIC_OFFSET).ok_or(UfsError::BadMagic)?;
    let (kind, order) = detect_magic(raw).ok_or(UfsError::BadMagic)?;

    let bsize = order.u32(sb, 48).ok_or(UfsError::BadGeometry)?;
    let fsize = order.u32(sb, 52).ok_or(UfsError::BadGeometry)?;
    let frag = order.u32(sb, 56).ok_or(UfsError::BadGeometry)?;
    if !(4096..=65536).contains(&bsize) || !bsize.is_power_of_two() {
        return Err(UfsError::BadGeometry);
    }
    if !(512..=bsize).contains(&fsize) || !fsize.is_power_of_two() || bsize % fsize != 0 {
        return Err(UfsError::BadGeometry);
    }
    let fragments_per_block = bsize / fsize;
    if fragments_per_block > 8 || (frag != 0 && frag != fragments_per_block) {
        return Err(UfsError::BadGeometry);
    }
    let ncg = order.u32(sb, 44).ok_or(UfsError::BadGeometry)?;
    let ipg = order.u32(sb, 184).ok_or(UfsError::BadGeometry)?;
    let fpg = order.u32(sb, 188).ok_or(UfsError::BadGeometry)?;
    if ncg == 0 || ipg == 0 || fpg == 0 {
        return Err(UfsError::BadGeometry);
    }
    let iblkno = order.u32(sb, 16).ok_or(UfsError::BadGeometry)?;
    let cblkno = order.u32(sb, 12).ok_or(UfsError::BadGeometry)?;
    let sblkno = order.u32(sb, 8).ok_or(UfsError::BadGeometry)?;
    if iblkno >= fpg || cblkno >= fpg || sblkno >= fpg {
        return Err(UfsError::BadGeometry);
    }
    let cgoffset = order.i32(sb, 24).unwrap_or(0).max(0) as u32;
    let cgmask = order.i32(sb, 28).unwrap_or(0).max(0) as u32;
    let inode_size = kind.inode_size();
    if bsize < inode_size {
        return Err(UfsError::BadGeometry);
    }
    let inopb = bsize / inode_size;
    let nindir = bsize / kind.address_size() as u32;

    // UFS1 keeps the authoritative counts in the classic 32-bit fields;
    // UFS2 uses the 64-bit fields that replaced the old scratch space.
    let old_size = order.u32(sb, 36).unwrap_or(0);
    let old_dsize = order.u32(sb, 40).unwrap_or(0);
    let new_size = order.u64(sb, 1080).unwrap_or(0);
    let new_dsize = order.u64(sb, 1088).unwrap_or(0);
    let (size_fragments, data_fragments) = match kind {
        UfsKind::Ufs1 => {
            if old_size == 0 && new_size != 0 {
                (new_size, new_dsize)
            } else {
                (u64::from(old_size), u64::from(old_dsize))
            }
        }
        UfsKind::Ufs2 => (new_size, new_dsize),
    };

    let old_ndir = u64::from(order.u32(sb, 192).unwrap_or(0));
    let old_nbfree = u64::from(order.u32(sb, 196).unwrap_or(0));
    let old_nifree = u64::from(order.u32(sb, 200).unwrap_or(0));
    let old_nffree = u64::from(order.u32(sb, 204).unwrap_or(0));
    let new_ndir = order.u64(sb, 1008).unwrap_or(0);
    let new_nbfree = order.u64(sb, 1016).unwrap_or(0);
    let new_nifree = order.u64(sb, 1024).unwrap_or(0);
    let new_nffree = order.u64(sb, 1032).unwrap_or(0);
    let (directories, free_blocks, free_inodes, free_fragments) = match kind {
        UfsKind::Ufs1 => {
            if old_nbfree == 0 && old_nifree == 0 && new_nbfree != 0 {
                (new_ndir, new_nbfree, new_nifree, new_nffree)
            } else {
                (old_ndir, old_nbfree, old_nifree, old_nffree)
            }
        }
        UfsKind::Ufs2 => (new_ndir, new_nbfree, new_nifree, new_nffree),
    };

    let time = match kind {
        UfsKind::Ufs1 => UfsTimestamp::seconds(i64::from(order.u32(sb, 32).unwrap_or(0))),
        UfsKind::Ufs2 => UfsTimestamp::seconds(order.i64(sb, 1072).unwrap_or(0)),
    };
    let last_mount_time = UfsTimestamp::seconds(order.i64(sb, 1208).unwrap_or(0));

    // fs_state validates fs_clean: FSOKAY - fs_time. UFS1 images may carry
    // it at the FreeBSD offset or, on Solaris little-endian disks, earlier.
    let expected_state = FSOKAY.wrapping_sub(time.secs as u32);
    let freebsd_state = order.i32(sb, 1352).unwrap_or(0);
    let solaris_state = order.i32(sb, 1336).unwrap_or(0);
    let state = if freebsd_state as u32 == expected_state {
        freebsd_state
    } else if solaris_state as u32 == expected_state {
        solaris_state
    } else {
        freebsd_state
    };
    let clean_byte = sb[209];
    let clean = clean_byte == 1 || clean_byte == 2;
    let flags = order.u32(sb, 1312).unwrap_or(0);
    let max_symlink_len = order.u32(sb, 1320).unwrap_or(0);
    let inode_format = order.i32(sb, 1324).unwrap_or(0);

    let info = VolumeInfo {
        kind,
        byte_order: order,
        superblock_offset: at,
        magic: kind.magic(),
        superblock_location: order.u64(sb, 1000).unwrap_or(0),
        superblock_actual: order.u64(sb, 992).unwrap_or(0),
        block_size: bsize,
        fragment_size: fsize,
        fragments_per_block,
        block_shift: order.u32(sb, 80).unwrap_or(0),
        fragment_shift: order.u32(sb, 84).unwrap_or(0),
        frag_shift: order.u32(sb, 96).unwrap_or(0),
        fragment_to_disk_shift: order.u32(sb, 100).unwrap_or(0),
        minfree: order.u32(sb, 60).unwrap_or(0),
        optimization: order.i32(sb, 128).unwrap_or(0),
        cylinder_groups: ncg,
        inodes_per_group: ipg,
        fragments_per_group: fpg,
        sectors_per_track: order.u32(sb, 168).unwrap_or(0),
        sectors_per_cylinder: order.u32(sb, 172).unwrap_or(0),
        cylinders: order.u32(sb, 176).unwrap_or(0),
        cylinders_per_group: order.u32(sb, 180).unwrap_or(0),
        inode_count: u64::from(ipg) * u64::from(ncg),
        size_fragments,
        data_fragments,
        free_blocks,
        free_fragments,
        free_inodes,
        directories,
        superblock_size: order.u32(sb, 104).unwrap_or(0),
        summary_size: order.u32(sb, 156).unwrap_or(0),
        filesystem_id: [
            order.u32(sb, 144).unwrap_or(0),
            order.u32(sb, 148).unwrap_or(0),
        ],
        root_inode: ROOT_INO,
        flags,
        old_flags: sb[211],
        volume_name: volume_name(sb),
        time,
        last_mount_time,
        cg_size: order.u32(sb, 160).unwrap_or(0),
        max_symlink_length: max_symlink_len,
        inode_format,
        state,
        clean,
        pending_blocks: order.i64(sb, 1104).unwrap_or(0),
        pending_inodes: order.u32(sb, 1112).unwrap_or(0),
        max_file_size: order.u64(sb, 1328).unwrap_or(0),
        average_file_size: order.u32(sb, 1196).unwrap_or(0),
        average_files_per_directory: order.u32(sb, 1200).unwrap_or(0),
        unreferenced_inodes: order.i64(sb, 864).unwrap_or(0),
        provider_size: order.i64(sb, 872).unwrap_or(0),
        metadata_space: order.i64(sb, 880).unwrap_or(0),
        snapshot_inodes: {
            let mut inodes = [0u32; FSMAXSNAP];
            for (index, slot) in inodes.iter_mut().enumerate() {
                *slot = order.u32(sb, 1116 + index * 4).unwrap_or(0);
            }
            inodes
        },
        suj_free_head: order.i32(sb, 1216).unwrap_or(0),
    };
    let geometry = Geometry {
        kind,
        order,
        bsize,
        fsize,
        frag: fragments_per_block,
        ncg,
        ipg,
        fpg,
        inopb,
        nindir,
        iblkno,
        cblkno,
        cgoffset,
        cgmask,
        max_symlink_len,
        inode_format,
    };
    Ok((geometry, info))
}

/// The magic word, read in both byte orders, gives the flavor and order.
fn detect_magic(raw: [u8; 4]) -> Option<(UfsKind, ByteOrder)> {
    let little = u32::from_le_bytes(raw);
    let big = u32::from_be_bytes(raw);
    match (little, big) {
        (UFS2_MAGIC, _) => Some((UfsKind::Ufs2, ByteOrder::Little)),
        (UFS1_MAGIC, _) => Some((UfsKind::Ufs1, ByteOrder::Little)),
        (_, UFS2_MAGIC) => Some((UfsKind::Ufs2, ByteOrder::Big)),
        (_, UFS1_MAGIC) => Some((UfsKind::Ufs1, ByteOrder::Big)),
        _ => None,
    }
}

fn parse_cylinder_groups(image: &[u8], geometry: &Geometry) -> Vec<CylinderGroup> {
    let order = geometry.order;
    let mut groups = Vec::new();
    for index in 0..geometry.ncg.min(MAX_CG_HEADERS) {
        let Some(start_frag) = geometry.cgstart(index) else {
            break;
        };
        let Some(block_frag) = start_frag.checked_add(u64::from(geometry.cblkno)) else {
            break;
        };
        let Some(start) = block_frag
            .checked_mul(u64::from(geometry.fsize))
            .and_then(|at| usize::try_from(at).ok())
        else {
            break;
        };
        let Some(bytes) = image.get(start..start.saturating_add(CG_HEADER_SIZE)) else {
            break;
        };
        let inode_table = start_frag
            .checked_add(u64::from(geometry.iblkno))
            .unwrap_or(0);
        let inode_blocks = order.u32(bytes, 116).unwrap_or(0);
        // Old cylinder groups put a reserved word here; only trust a value
        // that fits the group's inode blocks.
        let initialized_inodes = order
            .u32(bytes, 120)
            .unwrap_or(0)
            .min(inode_blocks)
            .saturating_mul(geometry.inopb);
        groups.push(CylinderGroup {
            index,
            magic_ok: order.u32(bytes, 4) == Some(CG_MAGIC),
            blocks: order.u32(bytes, 20).unwrap_or(0),
            inode_blocks,
            initialized_inodes,
            free_blocks: order.u32(bytes, 28).unwrap_or(0),
            free_inodes: order.u32(bytes, 32).unwrap_or(0),
            free_fragments: order.u32(bytes, 36).unwrap_or(0),
            iused_offset: order.u32(bytes, 92).unwrap_or(0),
            free_offset: order.u32(bytes, 96).unwrap_or(0),
            next_free_offset: order.u32(bytes, 100).unwrap_or(0),
            inode_table,
            inode_table_offset: inode_table.saturating_mul(u64::from(geometry.fsize)),
        });
    }
    groups
}

fn volume_name(sb: &[u8]) -> String {
    let Some(raw) = sb.get(680..712) else {
        return String::new();
    };
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let name = String::from_utf8_lossy(&raw[..end]).trim_end().to_string();
    if name.chars().any(char::is_control) {
        String::new()
    } else {
        name
    }
}

fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// A slice of `bytes`, with `offset` and `length` clamped to its bounds.
fn range_of(bytes: &[u8], offset: u64, length: usize) -> Vec<u8> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = start.saturating_add(length).min(bytes.len());
    bytes.get(start..end).unwrap_or(&[]).to_vec()
}

/// `struct jsegrec` fields from the first 32 bytes at a device block.
fn parse_jsegrec(bytes: &[u8], o: ByteOrder) -> (u64, u64, u16, u16, u32, i64) {
    let field = |at: usize, fallback: u64| o.u64(bytes, at).unwrap_or(fallback);
    (
        field(0, 0),
        field(8, 0),
        o.u16(bytes, 16).unwrap_or(0),
        o.u16(bytes, 18).unwrap_or(0),
        o.u32(bytes, 20).unwrap_or(0),
        field(24, 0) as i64,
    )
}

/// Records of one segment: 32-byte slots after the header that repeats
/// at every device block, at most `cnt` of them and only within `data`.
fn parse_jrecords(data: &[u8], dev: usize, cnt: usize, o: ByteOrder) -> Vec<JournalRecord> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + JREC_SIZE <= data.len() && out.len() < cnt {
        if at.is_multiple_of(dev) {
            at += JREC_SIZE;
            continue;
        }
        let slot = &data[at..at + JREC_SIZE];
        let op = o.u32(slot, 0).unwrap_or(0);
        let ino = o.u32(slot, 4).unwrap_or(0);
        out.push(match JournalOp::from_code(op) {
            Some(JournalOp::AddRef | JournalOp::RemRef) => JournalRecord::Ref {
                op: JournalOp::from_code(op).unwrap_or(JournalOp::AddRef),
                ino,
                parent: o.u32(slot, 8).unwrap_or(0),
                nlink: o.u16(slot, 12).unwrap_or(0),
                mode: o.u16(slot, 14).unwrap_or(0),
                dir_offset: o.i64(slot, 16).unwrap_or(0),
            },
            Some(JournalOp::MvRef) => JournalRecord::Move {
                ino,
                parent: o.u32(slot, 8).unwrap_or(0),
                old_offset: o.i64(slot, 16).unwrap_or(0),
                new_offset: o.i64(slot, 24).unwrap_or(0),
            },
            Some(JournalOp::NewBlk | JournalOp::FreeBlk) => JournalRecord::Block {
                op: JournalOp::from_code(op).unwrap_or(JournalOp::NewBlk),
                ino,
                block: o.i64(slot, 8).unwrap_or(0),
                lbn: o.i64(slot, 16).unwrap_or(0),
                frags: o.u16(slot, 24).unwrap_or(0),
                old_frags: o.u16(slot, 26).unwrap_or(0),
            },
            Some(op @ (JournalOp::Trunc | JournalOp::Sync)) => JournalRecord::Trunc {
                op,
                ino,
                size: o.i64(slot, 8).unwrap_or(0),
                extsize: o.u32(slot, 16).unwrap_or(0),
            },
            _ => {
                let mut raw = [0u8; JREC_SIZE];
                raw.copy_from_slice(slot);
                JournalRecord::Unknown { op, bytes: raw }
            }
        });
        at += JREC_SIZE;
    }
    out
}

/// The `struct extattr` chain in a UFS2 attribute area, in the image's
/// byte order. Every entry is checked against the area bounds; any
/// malformed entry fails the parse.
fn parse_extattrs(data: &[u8], o: ByteOrder) -> Option<Vec<ExtendedAttribute>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let length = usize::try_from(o.u32(data, at)?).ok()?;
        if length < 8 || length % 8 != 0 || at + length > data.len() {
            return None;
        }
        let namespace = *data.get(at + 4)?;
        let pad = *data.get(at + 5)?;
        let namelen = usize::from(*data.get(at + 6)?);
        // Name starts at offset 7; content follows at the next 8-byte
        // boundary (`EXTATTR_BASE_LENGTH`).
        let base = (7 + namelen + 7) & !7;
        if base > length || usize::from(pad) > length - base {
            return None;
        }
        let name = String::from_utf8_lossy(data.get(at + 7..at + 7 + namelen)?).into_owned();
        let value_start = at + base;
        let value_end = at + length - usize::from(pad);
        out.push(ExtendedAttribute {
            namespace,
            name,
            content_pad_len: pad,
            value: data.get(value_start..value_end)?.to_vec(),
        });
        at += length;
    }
    if at != data.len() {
        return None;
    }
    Some(out)
}

/// Whether bit `index` is set in a little-endian bitmap.
fn bit_set(bitmap: &[u8], index: usize) -> bool {
    bitmap
        .get(index / 8)
        .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
}
