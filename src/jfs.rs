//! JFS reader for an image held in memory.
//!
//! IBM JFS ("JFS1") keeps every on-disk integer little-endian, whatever host
//! wrote it. The primary superblock sits at 0x8000 and a replicated copy after
//! the aggregate inode table. The aggregate inode table itself is at a fixed
//! offset, and the fileset inode map inode describes where the IAG pages and
//! inode extents live. This reader parses that chain, then walks the directory
//! tree from the root inode. Entries come back flattened depth-first with full
//! paths, like the other filesystem readers in this crate. File data is read
//! through the inode xtree, and directory pages are followed from the dtree
//! root stored in the inode.
//!
//! Beyond the tree walk, file block maps are exposed as extents
//! ([`Jfs::extents`]) and as offset ranges ([`Jfs::read_range`]), and inodes
//! the persistent allocation map no longer covers are listed by
//! [`Jfs::deleted_inodes`], with best-effort reads by [`Jfs::read_deleted`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// `JFS1`, the superblock magic.
const JFS_MAGIC: &[u8; 4] = b"JFS1";
/// Highest superblock version this reader knows.
const JFS_VERSION: u32 = 2;

/// Byte offset of the primary superblock.
const SUPER1_OFF: usize = 0x8000;
/// Byte offset of the replicated superblock, right after the inode table.
const SUPER2_OFF: usize = 0xF000;
/// Space reserved for one superblock.
const SUPER_SIZE: usize = 4096;
/// Bytes of `struct jfs_superblock` this reader needs.
const SUPERBLOCK_MIN: usize = 184;

/// Log2 of the metadata page size.
const L2PSIZE: u32 = 12;
/// Metadata page size. Inode map pages, xtree/dtree pages and inodes are
/// addressed in 4K pages whatever the aggregate block size.
const PSIZE: usize = 1 << L2PSIZE;

/// On-disk inode size.
const DISIZE: usize = 512;
const L2DISIZE: u32 = 9;

/// The aggregate inode map starts one page after the primary superblock.
const AIMAP_OFF: usize = SUPER1_OFF + SUPER_SIZE;
/// The aggregate inode table starts after the map control page and one map
/// page.
const AITBL_OFF: usize = AIMAP_OFF + 2 * PSIZE;

/// Inodes per inode extent.
const INOSPEREXT: u32 = 32;
const L2INOSPEREXT: u32 = 5;
/// Inodes per inode allocation group.
const INOSPERIAG: u32 = 4096;
const L2INOSPERIAG: u32 = 12;
/// Inodes per 4K page.
const INOSPERPAGE: u32 = 8;
const L2INOSPERPAGE: u32 = 3;
/// Inode extents per IAG.
const EXTSPERIAG: usize = 128;
/// Offset of the inode extent descriptors in an IAG page.
const IAG_INOEXT: usize = 3072;
/// Offset of the persistent allocation map in an IAG page.
const IAG_PMAP: usize = 2560;

/// Aggregate inode numbers.
const FILESYSTEM_I: u32 = 16;
const BMAP_I: u32 = 2;
/// First inode of the fileset: the root directory.
const ROOT_I: u32 = 2;

/// B+-tree flags shared by the xtree and dtree.
const BT_LEAF: u8 = 0x02;
const BT_INTERNAL: u8 = 0x04;

/// xtree entries start after the two header slots.
const XTENTRYSTART: usize = 2;
const XTROOTMAXSLOT: usize = 18;
const XTPAGEMAXSLOT: usize = 256;
const XTSLOTSIZE: usize = 16;

/// dtree geometry.
const DTROOTMAXSLOT: usize = 9;
const DTPAGEMAXSLOT: usize = 128;
const DTSLOTSIZE: usize = 32;
const DTSLOTDATALEN: usize = 15;
const DTLHDRDATALEN: usize = 11;
const DTLHDRDATALEN_LEGACY: usize = 13;

/// Offset of the B+-tree root area inside a dinode.
const INODE_ROOT: usize = 224;
/// Offset of the inline data area inside a dinode.
const INODE_INLINE: usize = 256;
const ROOT_AREA: usize = 288;
const IDATASIZE: usize = 256;

/// Directory index flag: entries carry a 4-byte index.
const JFS_DIR_INDEX: u32 = 0x0020_0000;

/// File type mask and values from the POSIX mode.
const S_IFMT: u32 = 0xf000;
const S_IFDIR: u32 = 0x4000;
const S_IFREG: u32 = 0x8000;
const S_IFLNK: u32 = 0xa000;

const FM_CLEAN: u32 = 0;
const FM_MOUNT: u32 = 1;
const FM_DIRTY: u32 = 2;
const FM_LOGREDO: u32 = 4;
const FM_EXTENDFS: u32 = 8;
const FM_STATE_MAX: u32 = 0x0f;

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// B+-tree depth limit.
const MAX_TREE_DEPTH: usize = 8;
/// Pages one xtree walk may visit.
const MAX_TREE_PAGES: usize = 1024;
/// Extents one inode may describe.
const MAX_EXTENTS: usize = 4096;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory pages one inode walk may visit.
const MAX_DIR_PAGES: usize = 4096;
/// Longest name accepted, matching `JFS_NAME_MAX`.
const MAX_NAME: usize = 255;
/// Upper bound for one `read_file` result, so a corrupt size cannot exhaust
/// memory.
const MAX_READ_BYTES: u64 = 256 * 1024 * 1024;
/// IAGs examined while looking for deleted inodes.
const MAX_IAGS_SCANNED: u32 = 1024;
/// Deleted inodes collected.
const MAX_DELETED_INODES: usize = 10_000;

/// A failure while reading the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JfsError {
    /// The image ends before the superblock.
    TooShort,
    /// No superblock copy starts with `JFS1`.
    BadMagic,
    /// A superblock version this reader does not know.
    BadVersion(u32),
    /// The declared block size is unusable.
    BadBlockSize,
    /// The derived geometry (log fields, aggregate size) disagrees with the
    /// sizes it is derived from.
    BadGeometry,
    /// The filesystem state word is out of range.
    BadState(u32),
}

impl fmt::Display for JfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JfsError::TooShort => write!(f, "the image is too short for a JFS superblock"),
            JfsError::BadMagic => write!(f, "not a JFS image (bad superblock magic)"),
            JfsError::BadVersion(version) => {
                write!(f, "unsupported JFS superblock version {version}")
            }
            JfsError::BadBlockSize => write!(f, "invalid JFS block size"),
            JfsError::BadGeometry => write!(f, "inconsistent JFS geometry"),
            JfsError::BadState(state) => write!(f, "invalid JFS filesystem state {state:#x}"),
        }
    }
}

impl std::error::Error for JfsError {}

/// A JFS timestamp: seconds and nanoseconds since the Unix epoch. JFS stores
/// both halves as little-endian 32-bit words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JfsTimestamp {
    pub secs: u32,
    pub nsecs: u32,
}

impl JfsTimestamp {
    fn parse(bytes: &[u8], at: usize) -> Option<Self> {
        Some(Self {
            secs: le32(bytes, at)?,
            nsecs: le32(bytes, at + 4)?,
        })
    }
}

/// A JFS extent descriptor (`pxd_t`): a 24-bit length in filesystem blocks
/// and a 40-bit aggregate block address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pxd {
    pub address: u64,
    pub length: u32,
}

impl Pxd {
    fn parse(bytes: &[u8], at: usize) -> Option<Self> {
        let len_addr = le32(bytes, at)?;
        Some(Self {
            address: (u64::from(len_addr >> 24) << 32) | u64::from(le32(bytes, at + 4)?),
            length: len_addr & 0x00ff_ffff,
        })
    }
}

/// One data extent from an inode xtree: a logical block range mapped to an
/// aggregate block range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// First logical block covered.
    pub logical: u64,
    /// First aggregate block.
    pub address: u64,
    /// Length in filesystem blocks.
    pub length: u32,
    /// `xad` flags (`XAD_NOTRECORDED` and friends).
    pub flags: u8,
}

/// The parsed superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub version: u32,
    /// Aggregate size in hardware blocks (`s_size`): 512-byte units when the
    /// physical block size is 512.
    pub aggregate_size: u64,
    pub block_size: u32,
    pub l2bsize: u16,
    pub l2bfactor: u16,
    pub physical_block_size: u32,
    pub l2pbsize: u16,
    /// Allocation group size in aggregate blocks.
    pub allocation_group_size: u32,
    pub flags: u32,
    pub state: u32,
    pub compress: u32,
    /// First extent of the secondary aggregate inode table.
    pub ait2: Pxd,
    /// First extent of the secondary aggregate inode map.
    pub aim2: Pxd,
    pub log_device: u32,
    pub log_serial: u32,
    pub log_extent: Pxd,
    pub fsck_extent: Pxd,
    /// Time the volume was last updated.
    pub time: JfsTimestamp,
    pub fsck_log_length: u32,
    pub fsck_log: i8,
    /// OS/2 volume name, 11 characters.
    pub fpack: String,
    pub uuid: [u8; 16],
    /// Volume label, up to 16 characters.
    pub label: String,
    pub log_uuid: [u8; 16],
    /// `s_xsize`: extendfs size parameter.
    pub extend_size: u64,
    /// `s_xfsckpxd`: extendfs fsck workspace.
    pub extend_fsck_extent: Pxd,
    /// `s_xlogpxd`: extendfs log extent.
    pub extend_log_extent: Pxd,
    /// Root inode number of the fileset (`ROOT_I`).
    pub root_inode: u32,
    /// Aggregate block allocation map inode (`BMAP_I`).
    pub block_map_inode: u32,
    /// Fileset inode allocation map inode (`FILESYSTEM_I`).
    pub inode_map_inode: u32,
    /// Offset of the superblock copy this was read from.
    pub offset: usize,
}

impl VolumeInfo {
    /// Aggregate size in filesystem blocks.
    pub fn aggregate_blocks(&self) -> u64 {
        self.aggregate_size >> self.l2bfactor
    }

    /// Aggregate size in bytes.
    pub fn aggregate_bytes(&self) -> u64 {
        let physical = if self.physical_block_size == 0 {
            512
        } else {
            self.physical_block_size
        };
        self.aggregate_size.saturating_mul(u64::from(physical))
    }

    /// Whether the filesystem was unmounted cleanly.
    pub fn is_clean(&self) -> bool {
        self.state == FM_CLEAN
    }

    /// Whether the filesystem was mounted when the superblock was written.
    pub fn is_mounted(&self) -> bool {
        self.state == FM_MOUNT
    }

    /// Whether the filesystem needs fsck or log replay before mounting.
    pub fn needs_recovery(&self) -> bool {
        matches!(self.state, FM_DIRTY | FM_LOGREDO)
    }

    /// Whether an extendfs operation was in progress.
    pub fn is_extending(&self) -> bool {
        self.state == FM_EXTENDFS
    }

    /// Whether directories carry the persistent index.
    pub fn has_dir_index(&self) -> bool {
        self.flags & JFS_DIR_INDEX != 0
    }

    fn parse(image: &[u8]) -> Result<Self, JfsError> {
        let mut first_error = None;
        for offset in superblock_offsets(image.len()) {
            match Self::parse_at(image, offset) {
                Ok(info) => return Ok(info),
                Err(error) => {
                    if first_error.is_none()
                        || first_error == Some(JfsError::TooShort) && error != JfsError::TooShort
                    {
                        first_error = Some(error);
                    }
                }
            }
        }
        Err(first_error.unwrap_or(JfsError::TooShort))
    }

    fn parse_at(image: &[u8], offset: usize) -> Result<Self, JfsError> {
        let bytes = image.get(offset..).ok_or(JfsError::TooShort)?;
        if bytes.len() < SUPERBLOCK_MIN {
            return Err(JfsError::TooShort);
        }
        if !bytes.starts_with(JFS_MAGIC) {
            return Err(JfsError::BadMagic);
        }

        let version = le32(bytes, 4).ok_or(JfsError::TooShort)?;
        if version == 0 || version > JFS_VERSION {
            return Err(JfsError::BadVersion(version));
        }

        let block_size = le32(bytes, 16).ok_or(JfsError::TooShort)?;
        if !(512..=4096).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(JfsError::BadBlockSize);
        }
        let l2bsize = le16(bytes, 20).ok_or(JfsError::TooShort)?;
        if !(9..=12).contains(&l2bsize) || 1u32 << l2bsize != block_size {
            return Err(JfsError::BadGeometry);
        }
        let l2bfactor = le16(bytes, 22).ok_or(JfsError::TooShort)?;
        if l2bfactor > l2bsize {
            return Err(JfsError::BadGeometry);
        }
        let physical_block_size = le32(bytes, 24).ok_or(JfsError::TooShort)?;
        let l2pbsize = le16(bytes, 28).ok_or(JfsError::TooShort)?;
        if physical_block_size != 0
            && (!physical_block_size.is_power_of_two()
                || !(9..=12).contains(&l2pbsize)
                || 1u32 << l2pbsize != physical_block_size)
        {
            return Err(JfsError::BadGeometry);
        }

        let aggregate_size = le64(bytes, 8).ok_or(JfsError::TooShort)?;
        if aggregate_size == 0 {
            return Err(JfsError::BadGeometry);
        }
        let state = le32(bytes, 40).ok_or(JfsError::TooShort)?;
        if state > FM_STATE_MAX {
            return Err(JfsError::BadState(state));
        }

        Ok(Self {
            version,
            aggregate_size,
            block_size,
            l2bsize,
            l2bfactor,
            physical_block_size,
            l2pbsize,
            allocation_group_size: le32(bytes, 32).ok_or(JfsError::TooShort)?,
            flags: le32(bytes, 36).ok_or(JfsError::TooShort)?,
            state,
            compress: le32(bytes, 44).ok_or(JfsError::TooShort)?,
            ait2: Pxd::parse(bytes, 48).ok_or(JfsError::TooShort)?,
            aim2: Pxd::parse(bytes, 56).ok_or(JfsError::TooShort)?,
            log_device: le32(bytes, 64).ok_or(JfsError::TooShort)?,
            log_serial: le32(bytes, 68).ok_or(JfsError::TooShort)?,
            log_extent: Pxd::parse(bytes, 72).ok_or(JfsError::TooShort)?,
            fsck_extent: Pxd::parse(bytes, 80).ok_or(JfsError::TooShort)?,
            time: JfsTimestamp::parse(bytes, 88).ok_or(JfsError::TooShort)?,
            fsck_log_length: le32(bytes, 96).ok_or(JfsError::TooShort)?,
            fsck_log: byte_at(bytes, 100).ok_or(JfsError::TooShort)? as i8,
            fpack: c_string(bytes.get(101..112).unwrap_or(&[])),
            uuid: array_at(bytes, 136).unwrap_or([0; 16]),
            label: c_string(bytes.get(152..168).unwrap_or(&[])),
            log_uuid: array_at(bytes, 168).unwrap_or([0; 16]),
            extend_size: le64(bytes, 112).ok_or(JfsError::TooShort)?,
            extend_fsck_extent: Pxd::parse(bytes, 120).ok_or(JfsError::TooShort)?,
            extend_log_extent: Pxd::parse(bytes, 128).ok_or(JfsError::TooShort)?,
            root_inode: ROOT_I,
            block_map_inode: BMAP_I,
            inode_map_inode: FILESYSTEM_I,
            offset,
        })
    }
}

/// The fileset inode map control page (`struct dinomap_disk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InodeMap {
    /// Free IAG list anchor.
    pub free_iag: u32,
    /// Next free IAG number.
    pub next_iag: u32,
    /// Number of backed inodes.
    pub inodes: u32,
    /// Number of free backed inodes.
    pub free_inodes: u32,
    /// Blocks per inode extent.
    pub blocks_per_extent: u32,
    pub l2_blocks_per_extent: u32,
    /// Highest allocation group number.
    pub max_ag: u32,
}

/// One inode allocation group page (`struct iag`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iag {
    /// Starting aggregate block of the allocation group.
    pub agstart: u64,
    pub iagnum: u32,
    pub free_inodes: u32,
    pub free_extents: u32,
    /// Inode extent descriptors, `EXTSPERIAG` of them; unused extents are
    /// zero.
    pub inode_extents: Vec<Pxd>,
    /// Persistent allocation map, one bit per inode, high bit first.
    allocation: [u32; EXTSPERIAG],
}

impl Iag {
    /// Whether inode `index` within the IAG is allocated.
    pub fn is_allocated(&self, index: u32) -> bool {
        if index >= INOSPERIAG {
            return false;
        }
        let word = self.allocation[(index >> 5) as usize];
        word & (1 << (31 - (index & 31))) != 0
    }

    fn parse(page: &[u8], iagno: u32) -> Option<Self> {
        if page.len() < PSIZE {
            return None;
        }
        let mut inode_extents = Vec::with_capacity(EXTSPERIAG);
        for extent in 0..EXTSPERIAG {
            inode_extents.push(Pxd::parse(page, IAG_INOEXT + extent * 8)?);
        }
        let mut allocation = [0u32; EXTSPERIAG];
        for (index, word) in allocation.iter_mut().enumerate() {
            *word = le32(page, IAG_PMAP + index * 4)?;
        }
        Some(Self {
            agstart: le64(page, 0)?,
            iagnum: le32(page, 8).unwrap_or(iagno),
            free_inodes: le32(page, 64)?,
            free_extents: le32(page, 68)?,
            inode_extents,
            allocation,
        })
    }
}

/// The core of one on-disk inode (`struct dinode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u32,
    /// Inode stamp: the fileset instance the inode belongs to.
    pub inostamp: u32,
    pub fileset: u32,
    pub generation: u32,
    /// Extent descriptor of the inode extent holding this inode.
    pub ixpxd: Pxd,
    pub size: u64,
    pub nblocks: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub atime: JfsTimestamp,
    pub ctime: JfsTimestamp,
    pub mtime: JfsTimestamp,
    pub otime: JfsTimestamp,
    /// Next available directory table index.
    pub next_index: u32,
    pub acl_type: u32,
    /// Data extents flattened from the xtree, in tree order.
    pub extents: Vec<Extent>,
    /// Bytes stored in the inode itself, for fast symlinks and small files.
    pub inline_data: Vec<u8>,
    /// The 288-byte B+-tree root area: xtree root for files, dtree root for
    /// directories.
    root: Vec<u8>,
}

impl Inode {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    pub fn file_type_name(&self) -> &'static str {
        match self.mode & S_IFMT {
            S_IFDIR => "directory",
            S_IFREG => "file",
            S_IFLNK => "symlink",
            0x2000 => "char device",
            0x6000 => "block device",
            0x1000 => "fifo",
            0xc000 => "socket",
            _ => "unknown",
        }
    }
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the filesystem root, `/`-separated.
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Inode number.
    pub inode: u32,
    pub atime: JfsTimestamp,
    pub ctime: JfsTimestamp,
    pub mtime: JfsTimestamp,
    pub otime: JfsTimestamp,
}

/// An inode whose persistent allocation map bit is clear but whose record
/// still holds metadata: a deleted file whose data may survive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedInode {
    pub ino: u32,
    pub mode: u32,
    pub size: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub generation: u32,
    pub atime: JfsTimestamp,
    pub ctime: JfsTimestamp,
    pub mtime: JfsTimestamp,
    pub otime: JfsTimestamp,
}

/// A name read out of a directory inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    inode: u32,
}

/// A parsed JFS image.
pub struct Jfs<'a> {
    image: &'a [u8],
    volume: VolumeInfo,
    imap_inode: Option<Inode>,
    inode_map: Option<InodeMap>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Jfs<'a> {
    /// Parse the superblock, inode map and inode table, then walk the
    /// directory tree from the root inode.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, JfsError> {
        let volume = VolumeInfo::parse(bytes)?;
        let mut filesystem = Self {
            image: bytes,
            volume,
            imap_inode: None,
            inode_map: None,
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        let imap_inode = filesystem.read_special_inode(FILESYSTEM_I);
        let inode_map = imap_inode
            .as_ref()
            .and_then(|inode| filesystem.read_inode_map(inode));
        filesystem.imap_inode = imap_inode;
        filesystem.inode_map = inode_map;
        filesystem.walk(ROOT_I, "", 0, &mut BTreeSet::new());
        Ok(filesystem)
    }

    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    pub fn inode_map(&self) -> Option<&InodeMap> {
        self.inode_map.as_ref()
    }

    /// Every file and directory below the root, depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        self.index
            .get(path.trim_matches('/'))
            .and_then(|index| self.entries.get(*index))
    }

    /// The bytes of a file, following its xtree. Directories and special
    /// files yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let inode = self.inode(entry.inode)?;
        if !inode.is_file() && !inode.is_symlink() {
            return None;
        }
        self.inode_data(&inode)
    }

    /// An inode's xtree extents, in tree order.
    pub fn extents(&self, entry: &Entry) -> Vec<Extent> {
        self.inode(entry.inode)
            .map(|inode| inode.extents)
            .unwrap_or_default()
    }

    /// Up to `length` bytes of a file at `offset`, clamped to its size.
    ///
    /// A hole in the xtree reads as zeros; an extent outside the image makes
    /// the range unreadable.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        let inode = self.inode(entry.inode)?;
        if !inode.is_file() && !inode.is_symlink() {
            return None;
        }
        self.inode_range(&inode, offset, length)
    }

    /// Inodes the persistent allocation map marks free while their records
    /// still hold metadata, up to [`MAX_DELETED_INODES`].
    ///
    /// Best effort: the extents of a deleted file may already have been
    /// reused, so [`Jfs::read_deleted`] is not guaranteed to return the
    /// original contents.
    pub fn deleted_inodes(&self) -> Vec<DeletedInode> {
        let mut out = Vec::new();
        let Some(map) = self.inode_map.as_ref() else {
            return out;
        };
        if map.blocks_per_extent == 0 {
            return out;
        }
        for iagno in 0..map.next_iag.min(MAX_IAGS_SCANNED) {
            if out.len() >= MAX_DELETED_INODES {
                break;
            }
            let Some(iag) = self.iag(iagno) else {
                continue;
            };
            for extno in 0..EXTSPERIAG {
                if out.len() >= MAX_DELETED_INODES {
                    break;
                }
                let Some(pxd) = iag.inode_extents.get(extno) else {
                    break;
                };
                if pxd.address == 0 || pxd.length != map.blocks_per_extent {
                    continue;
                }
                for slot in 0..INOSPEREXT {
                    if out.len() >= MAX_DELETED_INODES {
                        break;
                    }
                    let index = (extno as u32)
                        .saturating_mul(INOSPEREXT)
                        .saturating_add(slot);
                    if iag.is_allocated(index) {
                        continue;
                    }
                    let Some(ino) = iagno
                        .checked_mul(INOSPERIAG)
                        .and_then(|base| base.checked_add(index))
                    else {
                        continue;
                    };
                    let Some(inode) = self.inode_unlinked(ino) else {
                        continue;
                    };
                    if inode.mode & S_IFMT == 0 || inode.inostamp == 0 {
                        continue;
                    }
                    out.push(DeletedInode {
                        ino,
                        mode: inode.mode,
                        size: inode.size,
                        nlink: inode.nlink,
                        uid: inode.uid,
                        gid: inode.gid,
                        generation: inode.generation,
                        atime: inode.atime,
                        ctime: inode.ctime,
                        mtime: inode.mtime,
                        otime: inode.otime,
                    });
                }
            }
        }
        out
    }

    /// Best-effort contents of a deleted inode through the xtree its record
    /// still holds.
    pub fn read_deleted(&self, deleted: &DeletedInode) -> Option<Vec<u8>> {
        let inode = self.inode_unlinked(deleted.ino)?;
        self.inode_data(&inode)
    }

    /// Read a range of an inode's data from its inline area or xtree.
    fn inode_range(&self, inode: &Inode, offset: u64, length: usize) -> Option<Vec<u8>> {
        if offset >= inode.size || length == 0 {
            return Some(Vec::new());
        }
        let want =
            usize::try_from((inode.size - offset).min(length as u64).min(MAX_READ_BYTES)).ok()?;
        if want == 0 {
            return Some(Vec::new());
        }
        if inode.extents.is_empty() && inode.size <= IDATASIZE as u64 {
            return Some(range_of(&inode.inline_data, offset, length));
        }
        let mut out = vec![0u8; want];
        let block_size = self.block_size();
        let end = offset.checked_add(want as u64)?;
        for extent in &inode.extents {
            if extent.address == 0 {
                continue;
            }
            let extent_start = extent.logical.checked_mul(block_size)?;
            let extent_end =
                extent_start.checked_add(u64::from(extent.length).checked_mul(block_size)?)?;
            let from = extent_start.max(offset);
            let to = extent_end.min(end);
            if to <= from {
                continue;
            }
            let disk = extent
                .address
                .checked_mul(block_size)?
                .checked_add(from - extent_start)?;
            let start = usize::try_from(disk).ok()?;
            let take = usize::try_from(to - from).ok()?;
            let target = usize::try_from(from - offset).ok()?;
            let data = self.image.get(start..start.checked_add(take)?)?;
            out.get_mut(target..target.checked_add(take)?)?
                .copy_from_slice(data);
        }
        Some(out)
    }

    /// Parse one inode by number through the inode map.
    pub fn inode(&self, ino: u32) -> Option<Inode> {
        let bytes = self.inode_bytes(ino)?;
        self.parse_inode(ino, bytes, true, false)
    }

    /// Parse an inode the allocation map no longer covers, allowing a zero
    /// link count.
    fn inode_unlinked(&self, ino: u32) -> Option<Inode> {
        let bytes = self.inode_bytes(ino)?;
        self.parse_inode(ino, bytes, true, true)
    }

    /// Parse one IAG page by number.
    pub fn iag(&self, iagno: u32) -> Option<Iag> {
        let imap_inode = self.imap_inode.as_ref()?;
        let l2nbperpage = self.l2nbperpage();
        let page = u64::from(iagno).checked_add(1)? << l2nbperpage;
        let offset = page.checked_mul(self.block_size())?;
        let bytes = self.read_inode_bytes(imap_inode, offset, PSIZE)?;
        Iag::parse(&bytes, iagno)
    }

    fn l2nbperpage(&self) -> u32 {
        L2PSIZE - u32::from(self.volume.l2bsize)
    }

    fn nbperpage(&self) -> u64 {
        1u64 << self.l2nbperpage()
    }

    fn block_size(&self) -> u64 {
        u64::from(self.volume.block_size)
    }

    /// A physical aggregate slice, bounds-checked against the image.
    fn aggregate_slice(&self, block: u64, length: usize) -> Option<&'a [u8]> {
        let image: &'a [u8] = self.image;
        let start = usize::try_from(block.checked_mul(self.block_size())?).ok()?;
        let end = start.checked_add(length)?;
        image.get(start..end)
    }

    /// The on-disk inode bytes for `ino`, located through the inode map.
    fn inode_bytes(&self, ino: u32) -> Option<&'a [u8]> {
        let map = self.inode_map.as_ref()?;
        if map.blocks_per_extent == 0 {
            return None;
        }
        let iag = self.iag(ino >> L2INOSPERIAG)?;
        let extno = ((ino & (INOSPERIAG - 1)) >> L2INOSPEREXT) as usize;
        let pxd = *iag.inode_extents.get(extno)?;
        if pxd.address == 0 || pxd.length != map.blocks_per_extent {
            return None;
        }

        let l2nbperpage = self.l2nbperpage();
        let ino_in_iag = ino & (INOSPERIAG - 1);
        let blkno = pxd.address.checked_add(
            u64::from((ino_in_iag & (INOSPEREXT - 1)) >> L2INOSPERPAGE) << l2nbperpage,
        )?;
        let nbperpage = self.nbperpage();
        let mut rel_inode = u64::from(ino & (INOSPERPAGE - 1));
        let mut pageno = blkno >> l2nbperpage;
        let block_offset = blkno & (nbperpage - 1);
        if block_offset != 0 {
            // Inode extents are not always page aligned (OS/2 images).
            let l2niperblk = u32::from(self.volume.l2bsize) - L2DISIZE;
            let inodes_left = ((nbperpage - block_offset) as u32) << l2niperblk;
            if rel_inode < u64::from(inodes_left) {
                rel_inode += block_offset << l2niperblk;
            } else {
                pageno += 1;
                rel_inode -= u64::from(inodes_left);
            }
        }

        let page = self.aggregate_slice(pageno << l2nbperpage, PSIZE)?;
        let start = usize::try_from(rel_inode).ok()?.checked_mul(DISIZE)?;
        page.get(start..start.checked_add(DISIZE)?)
    }

    /// Read `length` bytes at `offset` inside an inode's data, following its
    /// extent list block by block.
    fn read_inode_bytes(&self, inode: &Inode, offset: u64, length: usize) -> Option<Vec<u8>> {
        let block_size = self.block_size();
        let mut out = Vec::with_capacity(length);
        let mut done = 0usize;
        while done < length {
            let position = offset.checked_add(done as u64)?;
            let logical = position / block_size;
            let within = usize::try_from(position % block_size).ok()?;
            let physical = self.map_block(inode, logical)?;
            let block = self.aggregate_slice(physical, usize::try_from(block_size).ok()?)?;
            let take = (block.len() - within).min(length - done);
            out.extend_from_slice(block.get(within..within + take)?);
            done += take;
        }
        Some(out)
    }

    fn map_block(&self, inode: &Inode, logical: u64) -> Option<u64> {
        for extent in &inode.extents {
            let end = extent.logical.checked_add(u64::from(extent.length))?;
            if logical >= extent.logical && logical < end {
                return extent.address.checked_add(logical - extent.logical);
            }
        }
        None
    }

    /// The inline `struct dinomap_disk` at logical block 0 of the inode map
    /// inode.
    fn read_inode_map(&self, imap_inode: &Inode) -> Option<InodeMap> {
        let page = self.read_inode_bytes(imap_inode, 0, PSIZE)?;
        Some(InodeMap {
            free_iag: le32(&page, 0)?,
            next_iag: le32(&page, 4)?,
            inodes: le32(&page, 8)?,
            free_inodes: le32(&page, 12)?,
            blocks_per_extent: le32(&page, 16)?,
            l2_blocks_per_extent: le32(&page, 20)?,
            max_ag: le32(&page, 28)?,
        })
    }

    /// An aggregate inode from the fixed inode table at the front of the
    /// aggregate.
    fn read_special_inode(&self, inum: u32) -> Option<Inode> {
        if inum >= INOSPEREXT {
            return None;
        }
        let page = (AITBL_OFF / PSIZE).checked_add((inum as usize) >> 3)?;
        let start = page.checked_mul(PSIZE)?;
        let page = self.image.get(start..start.checked_add(PSIZE)?)?;
        let slot = (inum as usize) % 8;
        let inode = page.get(slot * DISIZE..slot * DISIZE + DISIZE)?;
        self.parse_inode(inum, inode, false, false)
    }

    fn parse_inode(
        &self,
        ino: u32,
        bytes: &[u8],
        check_number: bool,
        allow_unlinked: bool,
    ) -> Option<Inode> {
        if bytes.len() < DISIZE {
            return None;
        }
        if check_number && le32(bytes, 8)? != ino {
            return None;
        }
        let nlink = le32(bytes, 40)?;
        if check_number && nlink == 0 && !allow_unlinked {
            return None;
        }
        let mode = le32(bytes, 52)?;
        let size = le64(bytes, 24)?;
        let root = bytes.get(INODE_ROOT..INODE_ROOT + ROOT_AREA)?.to_vec();
        let inline_len = usize::try_from(size).unwrap_or(usize::MAX).min(IDATASIZE);
        let inline_data = bytes.get(INODE_INLINE..INODE_INLINE + inline_len)?.to_vec();
        let extents = match mode & S_IFMT {
            S_IFREG | S_IFLNK => self.collect_xtree(&root),
            _ => Vec::new(),
        };
        Some(Inode {
            ino,
            inostamp: le32(bytes, 0)?,
            fileset: le32(bytes, 4)?,
            generation: le32(bytes, 12)?,
            ixpxd: Pxd::parse(bytes, 16)?,
            size,
            nblocks: le64(bytes, 32)?,
            nlink,
            uid: le32(bytes, 44)?,
            gid: le32(bytes, 48)?,
            mode,
            atime: JfsTimestamp::parse(bytes, 56)?,
            ctime: JfsTimestamp::parse(bytes, 64)?,
            mtime: JfsTimestamp::parse(bytes, 72)?,
            otime: JfsTimestamp::parse(bytes, 80)?,
            next_index: le32(bytes, 120)?,
            acl_type: le32(bytes, 124)?,
            extents,
            inline_data,
            root,
        })
    }

    /// Flatten an xtree into its data extents, following internal pages.
    fn collect_xtree(&self, root: &[u8]) -> Vec<Extent> {
        let mut extents = Vec::new();
        let mut visited = BTreeSet::new();
        self.walk_xtree(root, true, 0, &mut visited, &mut extents);
        extents
    }

    fn walk_xtree(
        &self,
        page: &[u8],
        is_root: bool,
        depth: usize,
        visited: &mut BTreeSet<u64>,
        out: &mut Vec<Extent>,
    ) {
        if depth > MAX_TREE_DEPTH || out.len() >= MAX_EXTENTS || visited.len() >= MAX_TREE_PAGES {
            return;
        }
        let flag = byte_at(page, 16).unwrap_or(0);
        let nextindex = usize::from(le16(page, 18).unwrap_or(0));
        let maxentry = if is_root {
            XTROOTMAXSLOT
        } else {
            XTPAGEMAXSLOT
        };
        if nextindex > maxentry {
            return;
        }
        for index in XTENTRYSTART..nextindex {
            if out.len() >= MAX_EXTENTS {
                return;
            }
            let at = index * XTSLOTSIZE;
            let Some(record) = page.get(at..at + XTSLOTSIZE) else {
                break;
            };
            let Some((logical, pxd, flags)) = parse_xad(record) else {
                break;
            };
            if flag & BT_LEAF != 0 {
                if pxd.length == 0 {
                    continue;
                }
                out.push(Extent {
                    logical,
                    address: pxd.address,
                    length: pxd.length,
                    flags,
                });
            } else {
                if !visited.insert(pxd.address) {
                    continue;
                }
                let Some(child) = self.aggregate_slice(pxd.address, PSIZE) else {
                    continue;
                };
                self.walk_xtree(child, false, depth + 1, visited, out);
            }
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
            if child.name.is_empty() || child.name.contains('/') {
                continue;
            }
            let path = if parent.is_empty() {
                child.name.clone()
            } else {
                format!("{parent}/{}", child.name)
            };
            let child_inode = self.inode(child.inode);
            let is_dir = child_inode.as_ref().is_some_and(Inode::is_dir);
            let (size, atime, ctime, mtime, otime) = match &child_inode {
                Some(child) => (
                    child.size,
                    child.atime,
                    child.ctime,
                    child.mtime,
                    child.otime,
                ),
                None => (
                    0,
                    JfsTimestamp::default(),
                    JfsTimestamp::default(),
                    JfsTimestamp::default(),
                    JfsTimestamp::default(),
                ),
            };
            let index = self.entries.len();
            self.index.insert(path.clone(), index);
            self.entries.push(Entry {
                path: path.clone(),
                name: child.name,
                is_dir,
                size,
                inode: child.inode,
                atime,
                ctime,
                mtime,
                otime,
            });
            if is_dir {
                self.walk(child.inode, &path, depth + 1, visited);
            }
        }
    }

    fn directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        let mut out = Vec::new();
        if !inode.is_dir() {
            return out;
        }
        let mut visited = BTreeSet::new();
        let mut pages = 0usize;
        self.walk_dir_page(&inode.root, true, 0, &mut visited, &mut pages, &mut out);
        out
    }

    /// Walk one dtree page: the inline root or a 4K page addressed by an
    /// internal entry.
    fn walk_dir_page(
        &self,
        page: &[u8],
        is_root: bool,
        depth: usize,
        visited: &mut BTreeSet<u64>,
        pages: &mut usize,
        out: &mut Vec<DirEntry>,
    ) {
        if depth > MAX_DEPTH || out.len() >= MAX_ENTRIES || *pages >= MAX_DIR_PAGES {
            return;
        }
        *pages += 1;

        let flag = byte_at(page, 16).unwrap_or(0);
        let nextindex = usize::from(byte_at(page, 17).unwrap_or(0));
        let maxslot = if is_root {
            DTROOTMAXSLOT
        } else {
            usize::from(byte_at(page, 20).unwrap_or(0))
        };
        // The inline root has room for eight sorted indexes in its header.
        let max_index = if is_root { 8 } else { maxslot };
        if maxslot == 0 || maxslot > DTPAGEMAXSLOT || nextindex > max_index {
            return;
        }
        let stbl_at = if is_root {
            24
        } else {
            match usize::from(byte_at(page, 21).unwrap_or(DTPAGEMAXSLOT as u8))
                .checked_mul(DTSLOTSIZE)
            {
                Some(at) => at,
                None => return,
            }
        };
        let Some(stbl_end) = stbl_at.checked_add(nextindex) else {
            return;
        };
        let Some(stbl) = page.get(stbl_at..stbl_end) else {
            return;
        };

        for &raw in stbl {
            if out.len() >= MAX_ENTRIES {
                return;
            }
            let slot = raw as i8;
            if slot < 0 {
                continue;
            }
            let slot = slot as usize;
            if slot >= maxslot {
                continue;
            }
            let at = slot * DTSLOTSIZE;
            let Some(entry) = page.get(at..at + DTSLOTSIZE) else {
                continue;
            };
            if flag & BT_LEAF != 0 {
                if let Some(item) = self.leaf_entry(page, entry, maxslot) {
                    out.push(item);
                }
            } else if flag & BT_INTERNAL != 0 {
                let Some(pxd) = Pxd::parse(entry, 0) else {
                    continue;
                };
                if pxd.address == 0 || pxd.length == 0 || !visited.insert(pxd.address) {
                    continue;
                }
                let length = u64::from(pxd.length)
                    .saturating_mul(self.block_size())
                    .min(PSIZE as u64) as usize;
                if length < DTSLOTSIZE {
                    continue;
                }
                let Some(child) = self.aggregate_slice(pxd.address, length) else {
                    continue;
                };
                self.walk_dir_page(child, false, depth + 1, visited, pages, out);
            }
        }
    }

    /// Decode one leaf entry, joining the name from its slot chain.
    fn leaf_entry(&self, page: &[u8], entry: &[u8], maxslot: usize) -> Option<DirEntry> {
        let inode = le32(entry, 0)?;
        let mut next = byte_at(entry, 4)? as i8;
        let namlen = usize::from(byte_at(entry, 5)?);
        if namlen == 0 || namlen > MAX_NAME {
            return None;
        }
        let indexed = self.volume.flags & JFS_DIR_INDEX != 0;
        let head = if indexed {
            DTLHDRDATALEN
        } else {
            DTLHDRDATALEN_LEGACY
        };

        let mut units = Vec::with_capacity(namlen);
        let mut remaining = namlen;
        for index in 0..head.min(remaining) {
            units.push(le16(entry, 6 + 2 * index)?);
        }
        remaining -= head.min(remaining);

        let mut steps = 0usize;
        while next >= 0 && remaining > 0 {
            if steps >= DTPAGEMAXSLOT {
                return None;
            }
            steps += 1;
            let slot = usize::from(next as u8);
            if slot >= maxslot {
                return None;
            }
            let at = slot * DTSLOTSIZE;
            let continuation = page.get(at..at + DTSLOTSIZE)?;
            next = byte_at(continuation, 0)? as i8;
            let take = remaining.min(DTSLOTDATALEN);
            for index in 0..take {
                units.push(le16(continuation, 2 + 2 * index)?);
            }
            remaining -= take;
        }
        if remaining != 0 {
            return None;
        }

        let name = String::from_utf16_lossy(&units);
        if name == "." || name == ".." {
            return None;
        }
        Some(DirEntry { name, inode })
    }

    /// Assemble a file's bytes from inline data or its xtree extents.
    fn inode_data(&self, inode: &Inode) -> Option<Vec<u8>> {
        if inode.size > MAX_READ_BYTES {
            return None;
        }
        let size = usize::try_from(inode.size).ok()?;
        if inode.extents.is_empty() && inode.size <= IDATASIZE as u64 {
            let available = inode.inline_data.len().min(size);
            return Some(inode.inline_data[..available].to_vec());
        }

        let mut out = vec![0u8; size];
        let block_size = self.block_size();
        for extent in &inode.extents {
            let logical = extent.logical.checked_mul(block_size)?;
            let start = extent.address.checked_mul(block_size)?;
            let length = u64::from(extent.length).checked_mul(block_size)?;
            let start = usize::try_from(start).ok()?;
            let length = usize::try_from(length).ok()?;
            let data = self.image.get(start..start.checked_add(length)?)?;
            let logical = usize::try_from(logical).ok()?;
            if logical >= out.len() {
                continue;
            }
            let count = data.len().min(out.len() - logical);
            out[logical..logical + count].copy_from_slice(&data[..count]);
        }
        Some(out)
    }
}

/// Candidate superblock locations: the primary at 0x8000, the replicated copy
/// JFS writes after the inode table, and a trailing copy some images carry in
/// their last block.
fn superblock_offsets(len: usize) -> Vec<usize> {
    let mut offsets = vec![SUPER1_OFF];
    let trailing = (len / PSIZE).saturating_sub(1) * PSIZE;
    for offset in [SUPER2_OFF, trailing] {
        if offset <= SUPER1_OFF || offsets.contains(&offset) {
            continue;
        }
        if offset
            .checked_add(SUPERBLOCK_MIN)
            .is_some_and(|end| end <= len)
        {
            offsets.push(offset);
        }
    }
    offsets
}

/// Decompose one `xad_t`: logical offset, extent descriptor and flags.
fn parse_xad(record: &[u8]) -> Option<(u64, Pxd, u8)> {
    let flags = byte_at(record, 0)?;
    let offset = (u64::from(byte_at(record, 3)?) << 32) | u64::from(le32(record, 4)?);
    Some((offset, Pxd::parse(record, 8)?, flags))
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// A slice of `bytes`, with `offset` and `length` clamped to its bounds.
fn range_of(bytes: &[u8], offset: u64, length: usize) -> Vec<u8> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = start.saturating_add(length).min(bytes.len());
    bytes.get(start..end).unwrap_or(&[]).to_vec()
}

fn byte_at(bytes: &[u8], at: usize) -> Option<u8> {
    bytes.get(at).copied()
}

fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    array_at(bytes, at).map(u16::from_le_bytes)
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    array_at(bytes, at).map(u32::from_le_bytes)
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    array_at(bytes, at).map(u64::from_le_bytes)
}
