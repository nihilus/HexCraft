//! ReiserFS 3.5/3.6 filesystem parsing.
//!
//! A read-only reader for ReiserFS 3.5 and 3.6 images. It reads the
//! superblock at 64 KiB, walks the B+tree from the root block and exposes the
//! volume information, the directory tree, file contents and hash-aware
//! lookup by path. The 3.5 superblock is the 76-byte common prefix; the 3.6
//! extension (uuid, label, mount counters, inode generation) is read only for
//! the 3.6 magic strings. File bodies are reassembled from direct items
//! (inline bytes, including packed tails) and indirect items (unformatted
//! block pointers, a zero pointer being a hole). Every block number, item
//! offset and length is bounds-checked and every walk is capped, so a hostile
//! image yields an error instead of a panic.
//!
//! On disk every block starts with a [`BLOCK_HEAD_SIZE`]-byte header: level,
//! item count, free space, reserved and the right delimiting key. A leaf
//! (level 1) follows it with item headers, each carrying a 16-byte key, a
//! union (free space or entry count), body length, body location and version;
//! item bodies are packed from the end of the block. An internal node follows
//! the header with `item count` keys and `item count + 1` child pointers.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

/// Byte offset of the primary superblock.
const SUPERBLOCK_OFFSET: usize = 64 * 1024;
/// Size of the 3.5 superblock, the common prefix of every variant.
const SUPERBLOCK_V1_SIZE: usize = 76;
/// Size of the 3.6 superblock, the 3.5 one plus its extension.
const SUPERBLOCK_SIZE: usize = 204;
/// Offset of the magic string within the superblock.
const MAGIC_OFFSET: usize = 52;
/// Length of the magic field.
const MAGIC_SIZE: usize = 10;

/// `s_version` of a volume using the 3.5 layout.
const REISERFS_VERSION_1: u16 = 0;

const MAGIC_35: &[u8] = b"ReIsErFs";
const MAGIC_36: &[u8] = b"ReIsEr2Fs";
const MAGIC_36_JR: &[u8] = b"ReIsEr3Fs";
const MAGIC_4: &[u8] = b"ReIsEr4";

/// Size of a formatted block header.
const BLOCK_HEAD_SIZE: usize = 24;
/// Size of an item header.
const ITEM_HEAD_SIZE: usize = 24;
/// Size of a key.
const KEY_SIZE: usize = 16;
/// Size of one child pointer of an internal node.
const DISK_CHILD_SIZE: usize = 8;
/// Size of a directory entry header.
const DE_HEAD_SIZE: usize = 16;
/// Size of a 3.5 stat data item.
const STAT_DATA_V1_SIZE: usize = 32;
/// Size of a 3.6 stat data item.
const STAT_DATA_V2_SIZE: usize = 44;

/// Block level of a leaf.
const LEAF_LEVEL: u16 = 1;
/// Deepest tree ReiserFS allows.
const MAX_HEIGHT: u16 = 5;
/// Smallest accepted block size.
const MIN_BLOCKSIZE: u16 = 512;
/// Largest accepted block size.
const MAX_BLOCKSIZE: u16 = 32768;
/// Longest name ReiserFS allows.
const MAX_NAME: usize = 255;
/// Longest path kept, in bytes.
const MAX_PATH_BYTES: usize = 4096;
/// Deepest directory nesting followed.
const MAX_DEPTH: usize = 64;
/// Most tree blocks one walk may visit.
const MAX_BLOCKS: usize = 1 << 20;
/// Most items one image may yield.
const MAX_ITEMS: usize = 1 << 20;
/// Most directory entries one image may yield.
const MAX_ENTRIES: usize = 1 << 20;
/// Most bytes of paths kept for the entry tree.
const MAX_TREE_BYTES: usize = 64 << 20;
/// Largest file [`ReiserFs::read_file`] will materialize.
const MAX_FILE_BYTES: u64 = 256 << 20;

/// Bit of a directory entry state marking it visible.
const DEH_VISIBLE: u16 = 1 << 2;
/// Bit of a directory entry state saying stat data follows the name.
const DEH_STATDATA: u16 = 1 << 0;
/// Mask of the hash value inside a directory entry key offset.
const HASH_MASK: u32 = 0x7FFF_FF80;
/// Mask of the generation number inside a directory entry key offset.
const GENERATION_MASK: u32 = 0x7F;

const MODE_TYPE_MASK: u16 = 0o170000;
const MODE_DIR: u16 = 0o040000;
const MODE_CHAR: u16 = 0o020000;
const MODE_BLOCK: u16 = 0o060000;

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn array16(data: &[u8], offset: usize) -> Option<[u8; 16]> {
    data.get(offset..offset.checked_add(16)?)?.try_into().ok()
}

/// Why a ReiserFS image could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReiserFsError {
    /// The image ends before a structure does.
    TooShort { needed: u64, available: u64 },
    /// No ReiserFS magic at 64 KiB.
    BadMagic,
    /// The image is ReiserFS 4, which this reader does not support.
    Reiser4 { disk_plugin_id: u16, blocksize: u16 },
    /// A superblock field is missing or inconsistent.
    InvalidSuperblock(&'static str),
    /// A tree block failed validation.
    InvalidBlock { block: u32, reason: &'static str },
    /// A leaf item failed validation.
    InvalidItem { block: u32, index: u16 },
    /// Tree contents are inconsistent with each other.
    InvalidContents(&'static str),
    /// The tree is deeper than ReiserFS allows.
    TreeTooDeep(u16),
    /// A tree walk exceeded its block budget.
    TooManyBlocks,
    /// An image produced more items than the budget allows.
    TooManyItems,
    /// The directory tree produced more entries than the budget allows.
    TooManyEntries,
    /// A block lies outside the image.
    OutOfBounds { offset: u64, length: u64 },
}

impl fmt::Display for ReiserFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "no ReiserFS magic at 0x10000"),
            Self::Reiser4 {
                disk_plugin_id,
                blocksize,
            } => write!(
                f,
                "Reiser4 is not supported (disk plugin {disk_plugin_id}, block size {blocksize})"
            ),
            Self::InvalidSuperblock(reason) => {
                write!(f, "invalid ReiserFS superblock: {reason}")
            }
            Self::InvalidBlock { block, reason } => {
                write!(f, "invalid ReiserFS block {block}: {reason}")
            }
            Self::InvalidItem { block, index } => {
                write!(f, "invalid ReiserFS item {index} in block {block}")
            }
            Self::InvalidContents(reason) => write!(f, "inconsistent ReiserFS data: {reason}"),
            Self::TreeTooDeep(level) => {
                write!(f, "ReiserFS tree level {level} is deeper than {MAX_HEIGHT}")
            }
            Self::TooManyBlocks => write!(f, "ReiserFS tree walk exceeded its block budget"),
            Self::TooManyItems => write!(f, "ReiserFS image has too many items"),
            Self::TooManyEntries => write!(f, "ReiserFS directory tree has too many entries"),
            Self::OutOfBounds { offset, length } => write!(
                f,
                "ReiserFS range {offset:#x}+{length:#x} lies outside the image"
            ),
        }
    }
}

impl std::error::Error for ReiserFsError {}

/// On-disk flavour of a ReiserFS volume, from its magic string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// `ReIsErFs`: ReiserFS 3.5.
    V35,
    /// `ReIsEr2Fs`: ReiserFS 3.6.
    V36,
    /// `ReIsEr3Fs`: ReiserFS with a relocated journal. Its `s_version` field
    /// says whether the volume uses the 3.5 or the 3.6 layout.
    V36JournalRelocated,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Self::V35 => "3.5",
            Self::V36 => "3.6",
            Self::V36JournalRelocated => "relocated journal",
        }
    }
}

/// Hash function ReiserFS uses to order directory entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashFunction {
    /// The original keyed TEA hash.
    Tea,
    /// Yura's decimal hash.
    Yura,
    /// The default R5 (Rupasov) hash.
    R5,
    /// A code this reader does not know.
    Unknown(u32),
}

impl HashFunction {
    fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::Tea,
            2 => Self::Yura,
            3 => Self::R5,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Tea => "tea",
            Self::Yura => "yura",
            Self::R5 => "r5",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Hash a name the way this function does, or `None` for an unknown one.
    pub fn hash(self, name: &[u8]) -> Option<u32> {
        match self {
            Self::Tea => Some(tea_hash(name)),
            Self::Yura => Some(yura_hash(name)),
            Self::R5 => Some(r5_hash(name)),
            Self::Unknown(_) => None,
        }
    }
}

/// The primary superblock at 64 KiB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    /// Magic string with trailing NULs removed.
    pub magic: String,
    pub format: Format,
    pub block_count: u32,
    pub free_blocks: u32,
    pub root_block: u32,
    pub journal_block: u32,
    pub journal_dev: u32,
    pub journal_size: u32,
    pub journal_trans_max: u32,
    pub journal_magic: u32,
    pub journal_max_batch: u32,
    pub journal_max_commit_age: u32,
    pub journal_max_trans_age: u32,
    pub blocksize: u16,
    pub hash: HashFunction,
    pub tree_height: u16,
    /// Bitmap blocks needed to address the volume.
    pub bitmap_blocks: u16,
    pub version: u16,
    pub reserved_for_journal: u16,
    pub umount_state: u16,
    pub fs_state: u16,
    /// Maximum size of the object id map, in bytes.
    pub oid_maxsize: u16,
    /// Current size of the object id map, in bytes.
    pub oid_cursize: u16,
    pub inode_generation: u32,
    pub flags: u32,
    pub uuid: [u8; 16],
    pub label: String,
    /// Mounts since the last check.
    pub mount_count: u16,
    /// Mounts allowed before a check is forced.
    pub max_mount_count: u16,
    /// Time of the last check, in seconds since 1970.
    pub last_check: u32,
    /// Seconds between checks.
    pub check_interval: u32,
    /// Whether the 3.6 extension of the superblock was present and read.
    pub extended: bool,
}

impl VolumeInfo {
    fn parse(image: &[u8]) -> Result<Self, ReiserFsError> {
        let common_end = SUPERBLOCK_OFFSET + SUPERBLOCK_V1_SIZE;
        let raw = image
            .get(SUPERBLOCK_OFFSET..common_end)
            .ok_or(ReiserFsError::TooShort {
                needed: common_end as u64,
                available: image.len() as u64,
            })?;

        let magic_bytes = raw
            .get(MAGIC_OFFSET..MAGIC_OFFSET + MAGIC_SIZE)
            .ok_or(ReiserFsError::InvalidSuperblock("magic"))?;
        let format = if magic_bytes.starts_with(MAGIC_36) {
            Format::V36
        } else if magic_bytes.starts_with(MAGIC_36_JR) {
            Format::V36JournalRelocated
        } else if magic_bytes.starts_with(MAGIC_35) {
            Format::V35
        } else if magic_bytes.starts_with(MAGIC_4) {
            return Err(ReiserFsError::Reiser4 {
                disk_plugin_id: le_u16(raw, 16)
                    .ok_or(ReiserFsError::InvalidSuperblock("disk plugin id"))?,
                blocksize: le_u16(raw, 18).ok_or(ReiserFsError::InvalidSuperblock("block size"))?,
            });
        } else {
            return Err(ReiserFsError::BadMagic);
        };

        // A 3.5 volume ends at the common prefix; 3.6 adds its extension.
        let extended = format != Format::V35;
        let size = if extended {
            SUPERBLOCK_SIZE
        } else {
            SUPERBLOCK_V1_SIZE
        };
        let end = SUPERBLOCK_OFFSET + size;
        let raw = image
            .get(SUPERBLOCK_OFFSET..end)
            .ok_or(ReiserFsError::TooShort {
                needed: end as u64,
                available: image.len() as u64,
            })?;

        let blocksize = le_u16(raw, 44).ok_or(ReiserFsError::InvalidSuperblock("block size"))?;
        if !blocksize.is_power_of_two() || !(MIN_BLOCKSIZE..=MAX_BLOCKSIZE).contains(&blocksize) {
            return Err(ReiserFsError::InvalidSuperblock(
                "block size is not a power of two in 512..32768",
            ));
        }
        let block_count = le_u32(raw, 0).ok_or(ReiserFsError::InvalidSuperblock("block count"))?;
        if block_count == 0 {
            return Err(ReiserFsError::InvalidSuperblock("block count is zero"));
        }
        let root_block = le_u32(raw, 8).ok_or(ReiserFsError::InvalidSuperblock("root block"))?;
        if root_block == 0 || root_block >= block_count {
            return Err(ReiserFsError::InvalidSuperblock(
                "root block is outside the volume",
            ));
        }
        let tree_height = le_u16(raw, 68).ok_or(ReiserFsError::InvalidSuperblock("tree height"))?;
        if !(1..=MAX_HEIGHT).contains(&tree_height) {
            return Err(ReiserFsError::InvalidSuperblock(
                "tree height is not in 1..=5",
            ));
        }
        let oid_maxsize =
            le_u16(raw, 46).ok_or(ReiserFsError::InvalidSuperblock("object id map size"))?;
        let oid_cursize =
            le_u16(raw, 48).ok_or(ReiserFsError::InvalidSuperblock("object id map length"))?;
        if oid_cursize > oid_maxsize || oid_maxsize % 4 != 0 || oid_cursize % 4 != 0 {
            return Err(ReiserFsError::InvalidSuperblock(
                "object id map is not a whole number of entries within its size",
            ));
        }

        let magic_end = magic_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(magic_bytes.len());
        let (
            inode_generation,
            flags,
            uuid,
            label,
            mount_count,
            max_mount_count,
            last_check,
            check_interval,
        ) = if extended {
            let label_bytes = raw
                .get(100..116)
                .ok_or(ReiserFsError::InvalidSuperblock("label"))?;
            let label_end = label_bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(label_bytes.len());
            (
                le_u32(raw, 76).ok_or(ReiserFsError::InvalidSuperblock("inode generation"))?,
                le_u32(raw, 80).ok_or(ReiserFsError::InvalidSuperblock("flags"))?,
                array16(raw, 84).ok_or(ReiserFsError::InvalidSuperblock("uuid"))?,
                String::from_utf8_lossy(&label_bytes[..label_end]).into_owned(),
                le_u16(raw, 116).ok_or(ReiserFsError::InvalidSuperblock("mount count"))?,
                le_u16(raw, 118).ok_or(ReiserFsError::InvalidSuperblock("max mount count"))?,
                le_u32(raw, 120).ok_or(ReiserFsError::InvalidSuperblock("last check"))?,
                le_u32(raw, 124).ok_or(ReiserFsError::InvalidSuperblock("check interval"))?,
            )
        } else {
            (0, 0, [0u8; 16], String::new(), 0, 0, 0, 0)
        };

        Ok(Self {
            magic: String::from_utf8_lossy(&magic_bytes[..magic_end]).into_owned(),
            format,
            block_count,
            free_blocks: le_u32(raw, 4).ok_or(ReiserFsError::InvalidSuperblock("free blocks"))?,
            root_block,
            journal_block: le_u32(raw, 12)
                .ok_or(ReiserFsError::InvalidSuperblock("journal block"))?,
            journal_dev: le_u32(raw, 16)
                .ok_or(ReiserFsError::InvalidSuperblock("journal device"))?,
            journal_size: le_u32(raw, 20)
                .ok_or(ReiserFsError::InvalidSuperblock("journal size"))?,
            journal_trans_max: le_u32(raw, 24)
                .ok_or(ReiserFsError::InvalidSuperblock("journal transaction max"))?,
            journal_magic: le_u32(raw, 28)
                .ok_or(ReiserFsError::InvalidSuperblock("journal magic"))?,
            journal_max_batch: le_u32(raw, 32)
                .ok_or(ReiserFsError::InvalidSuperblock("journal max batch"))?,
            journal_max_commit_age: le_u32(raw, 36)
                .ok_or(ReiserFsError::InvalidSuperblock("journal max commit age"))?,
            journal_max_trans_age: le_u32(raw, 40)
                .ok_or(ReiserFsError::InvalidSuperblock("journal max trans age"))?,
            blocksize,
            hash: HashFunction::from_raw(
                le_u32(raw, 64).ok_or(ReiserFsError::InvalidSuperblock("hash function"))?,
            ),
            tree_height,
            bitmap_blocks: le_u16(raw, 70)
                .ok_or(ReiserFsError::InvalidSuperblock("bitmap blocks"))?,
            version: le_u16(raw, 72).ok_or(ReiserFsError::InvalidSuperblock("version"))?,
            reserved_for_journal: le_u16(raw, 74)
                .ok_or(ReiserFsError::InvalidSuperblock("reserved for journal"))?,
            umount_state: le_u16(raw, 50)
                .ok_or(ReiserFsError::InvalidSuperblock("umount state"))?,
            fs_state: le_u16(raw, 62).ok_or(ReiserFsError::InvalidSuperblock("fs state"))?,
            oid_maxsize,
            oid_cursize,
            inode_generation,
            flags,
            uuid,
            label,
            mount_count,
            max_mount_count,
            last_check,
            check_interval,
            extended,
        })
    }

    /// Whether the volume uses the 3.5 item and stat data layout.
    ///
    /// The relocated-journal magic can describe either layout; its
    /// `s_version` field says which one.
    pub fn is_35(&self) -> bool {
        self.format == Format::V35
            || (self.format == Format::V36JournalRelocated && self.version == REISERFS_VERSION_1)
    }

    /// Whether the volume uses the 3.6 item and stat data layout.
    pub fn is_36(&self) -> bool {
        !self.is_35()
    }
}

/// What one tree item holds, from the type in its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemType {
    /// Inode metadata.
    StatData,
    /// Pointers to unformatted data blocks.
    Indirect,
    /// File body stored inline.
    Direct,
    /// Directory entries.
    DirEntry,
    /// Anything else.
    Any,
}

impl ItemType {
    /// The type of a 3.6 key, whose top nibble holds it.
    fn from_v2_type(kind: u8) -> Self {
        match kind {
            0 => Self::StatData,
            1 => Self::Indirect,
            2 => Self::Direct,
            3 => Self::DirEntry,
            _ => Self::Any,
        }
    }

    /// The type of a 3.5 key, which stores it in the uniqueness field.
    fn from_uniqueness(uniqueness: u32) -> Self {
        match uniqueness {
            0 => Self::StatData,
            0xFFFF_FFFE => Self::Indirect,
            0xFFFF_FFFF => Self::Direct,
            500 => Self::DirEntry,
            _ => Self::Any,
        }
    }

    /// Name of the item type.
    pub fn label(self) -> &'static str {
        match self {
            Self::StatData => "stat data",
            Self::Indirect => "indirect",
            Self::Direct => "direct",
            Self::DirEntry => "directory entry",
            Self::Any => "other",
        }
    }
}

/// Counts collected while walking the B+tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    /// Formatted blocks visited.
    pub blocks: u32,
    /// Leaf blocks.
    pub leaves: u32,
    /// Internal blocks.
    pub internal: u32,
    /// Items read from leaves.
    pub items: u64,
    /// Stat data items.
    pub stat_data: u64,
    /// Directory entry items.
    pub directory: u64,
    /// Direct items, file bodies stored inline.
    pub direct: u64,
    /// Indirect items, pointers to unformatted blocks.
    pub indirect: u64,
    /// Items of any other type.
    pub other: u64,
}

/// A tree key: directory id, object id, offset and type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    dir_id: u32,
    objectid: u32,
    offset: u64,
    kind: ItemType,
}

impl Key {
    /// Compare two keys the way the on-disk search order does: by directory
    /// id, object id and offset.
    fn cmp_short(&self, other: &Self) -> std::cmp::Ordering {
        (self.dir_id, self.objectid, self.offset).cmp(&(other.dir_id, other.objectid, other.offset))
    }

    /// Read a key in the given item version: 0 is the 3.5 layout, anything
    /// else the 3.6 one with a 60-bit offset and a 4-bit type.
    fn parse(data: &[u8], version: u16) -> Option<Self> {
        let dir_id = le_u32(data, 0)?;
        let objectid = le_u32(data, 4)?;
        let (offset, kind) = if version == 0 {
            let offset = u64::from(le_u32(data, 8)?);
            let uniqueness = le_u32(data, 12)?;
            (offset, ItemType::from_uniqueness(uniqueness))
        } else {
            let raw = le_u64(data, 8)?;
            (
                raw & (u64::MAX >> 4),
                ItemType::from_v2_type((raw >> 60) as u8),
            )
        };
        Some(Self {
            dir_id,
            objectid,
            offset,
            kind,
        })
    }
}

/// One validated item of a leaf block.
struct LeafItem<'a> {
    block: u32,
    index: u16,
    key: Key,
    version: u16,
    entry_count: u16,
    body: &'a [u8],
}

/// Stat data of one object, whichever layout it uses.
#[derive(Clone, Copy, Debug, Default)]
struct StatData {
    parent_id: u32,
    mode: u16,
    attrs: u16,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    atime: u32,
    mtime: u32,
    ctime: u32,
    blocks: u32,
    generation: u32,
    /// The shared device/generation field of stat data.
    device: u32,
    /// Whether this is the 3.5 layout, which has no generation.
    v1: bool,
    /// 3.5 only: first byte of the file kept in a direct item.
    first_direct_byte: u32,
}

impl StatData {
    fn parse(version: u16, body: &[u8]) -> Option<Self> {
        if version == 0 {
            if body.len() < STAT_DATA_V1_SIZE {
                return None;
            }
            // The last two words are a union (device or block count) and
            // the position of the first direct byte.
            let device = le_u32(body, 24)?;
            Some(Self {
                mode: le_u16(body, 0)?,
                nlink: u32::from(le_u16(body, 2)?),
                uid: u32::from(le_u16(body, 4)?),
                gid: u32::from(le_u16(body, 6)?),
                size: u64::from(le_u32(body, 8)?),
                atime: le_u32(body, 12)?,
                mtime: le_u32(body, 16)?,
                ctime: le_u32(body, 20)?,
                blocks: device,
                device,
                v1: true,
                first_direct_byte: le_u32(body, 28)?,
                ..Self::default()
            })
        } else {
            if body.len() < STAT_DATA_V2_SIZE {
                return None;
            }
            let device = le_u32(body, 40)?;
            Some(Self {
                mode: le_u16(body, 0)?,
                attrs: le_u16(body, 2)?,
                nlink: le_u32(body, 4)?,
                size: le_u64(body, 8)?,
                uid: le_u32(body, 16)?,
                gid: le_u32(body, 20)?,
                atime: le_u32(body, 24)?,
                mtime: le_u32(body, 28)?,
                ctime: le_u32(body, 32)?,
                blocks: le_u32(body, 36)?,
                generation: device,
                device,
                ..Self::default()
            })
        }
    }

    fn is_dir(&self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_DIR
    }
}

/// A directory entry header with its name.
#[derive(Clone, Debug)]
struct DirEntry {
    /// Hash of the name with the generation number in the low bits.
    offset: u32,
    objectid: u32,
    state: u16,
    name: Vec<u8>,
}

impl DirEntry {
    fn visible(&self) -> bool {
        self.state & DEH_VISIBLE != 0
    }

    fn hash(&self) -> u32 {
        self.offset & HASH_MASK
    }
}

/// One direct or indirect item of a file.
#[derive(Clone, Debug)]
enum FilePiece {
    /// Inline file bytes starting at `offset`.
    Direct { offset: u64, data: Vec<u8> },
    /// Unformatted block pointers starting at `offset`.
    Indirect { offset: u64, pointers: Vec<u32> },
}

/// One file or directory in the path tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the volume root, `/`-separated with a leading `/`.
    pub path: String,
    /// Last path component; `/` for the root entry.
    pub name: String,
    pub objectid: u32,
    /// Object id of the containing directory.
    pub parent_id: u32,
    pub is_dir: bool,
    /// Unix mode bits from stat data.
    pub mode: u16,
    /// Persistent inode attributes from 3.6 stat data.
    pub attrs: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    /// File size in bytes from stat data.
    pub size: u64,
    /// Blocks file uses, from stat data.
    pub blocks: u32,
    /// Device number for device nodes.
    pub rdev: u32,
    /// 3.5 only: first byte of the file kept in a direct item.
    pub first_direct_byte: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    /// Inode generation: the 3.6 stat data field, or the parent id for 3.5
    /// stat data and for device nodes, as the kernel derives it.
    pub generation: u32,
    /// Generation stored in the directory entry key.
    pub dir_generation: u8,
    /// Hash of the name stored in the directory entry key.
    pub hash: u32,
}

impl Entry {
    fn new(
        path: String,
        name: String,
        objectid: u32,
        parent_id: u32,
        offset: u32,
        stat: Option<&StatData>,
    ) -> Self {
        let stat = stat.copied().unwrap_or_default();
        // The last word of stat data is a device number for device nodes and
        // a generation for everything else; 3.5 stat data has no generation,
        // so the kernel uses the parent id instead.
        let is_device = matches!(stat.mode & MODE_TYPE_MASK, MODE_CHAR | MODE_BLOCK);
        Self {
            path,
            name,
            objectid,
            parent_id,
            is_dir: stat.is_dir(),
            mode: stat.mode,
            attrs: stat.attrs,
            nlink: stat.nlink,
            uid: stat.uid,
            gid: stat.gid,
            size: stat.size,
            blocks: stat.blocks,
            rdev: if is_device { stat.device } else { 0 },
            first_direct_byte: stat.first_direct_byte,
            atime: stat.atime,
            mtime: stat.mtime,
            ctime: stat.ctime,
            generation: if stat.v1 || is_device {
                parent_id
            } else {
                stat.generation
            },
            dir_generation: (offset & GENERATION_MASK) as u8,
            hash: offset & HASH_MASK,
        }
    }
}

/// Collects tree items into the maps the filesystem view is built from.
#[derive(Default)]
struct Collector {
    stats: HashMap<u32, StatData>,
    files: HashMap<u32, Vec<FilePiece>>,
    dirs: HashMap<u32, Vec<DirEntry>>,
    first_stat: Option<u32>,
    tree: TreeStats,
}

impl Collector {
    fn add(&mut self, item: LeafItem<'_>) -> Result<(), ReiserFsError> {
        self.tree.items = self.tree.items.saturating_add(1);
        if self.tree.items > MAX_ITEMS as u64 {
            return Err(ReiserFsError::TooManyItems);
        }
        match item.key.kind {
            ItemType::StatData => {
                self.tree.stat_data += 1;
                if item.key.offset != 0 {
                    return Err(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    });
                }
                let mut stat =
                    StatData::parse(item.version, item.body).ok_or(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    })?;
                stat.parent_id = item.key.dir_id;
                self.first_stat.get_or_insert(item.key.objectid);
                self.stats.entry(item.key.objectid).or_insert(stat);
            }
            ItemType::Direct => {
                self.tree.direct += 1;
                let offset = item
                    .key
                    .offset
                    .checked_sub(1)
                    .ok_or(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    })?;
                self.files
                    .entry(item.key.objectid)
                    .or_default()
                    .push(FilePiece::Direct {
                        offset,
                        data: item.body.to_vec(),
                    });
            }
            ItemType::Indirect => {
                self.tree.indirect += 1;
                let offset = item
                    .key
                    .offset
                    .checked_sub(1)
                    .ok_or(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    })?;
                if !item.body.len().is_multiple_of(4) {
                    return Err(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    });
                }
                let pointers = item
                    .body
                    .chunks_exact(4)
                    .filter_map(|chunk| Some(u32::from_le_bytes(chunk.try_into().ok()?)))
                    .collect();
                self.files
                    .entry(item.key.objectid)
                    .or_default()
                    .push(FilePiece::Indirect { offset, pointers });
            }
            ItemType::DirEntry => {
                self.tree.directory += 1;
                self.add_dir_entries(&item)?;
            }
            ItemType::Any => self.tree.other += 1,
        }
        Ok(())
    }

    fn add_dir_entries(&mut self, item: &LeafItem<'_>) -> Result<(), ReiserFsError> {
        let body = item.body;
        let count = usize::from(item.entry_count);
        if count
            .checked_mul(DE_HEAD_SIZE)
            .is_none_or(|heads| heads > body.len())
        {
            return Err(ReiserFsError::InvalidItem {
                block: item.block,
                index: item.index,
            });
        }
        let stat_size = if item.version == 0 {
            STAT_DATA_V1_SIZE
        } else {
            STAT_DATA_V2_SIZE
        };
        let mut following = body.len();
        for index in 0..count {
            let at = index * DE_HEAD_SIZE;
            let offset = le_u32(body, at).ok_or(ReiserFsError::InvalidItem {
                block: item.block,
                index: item.index,
            })?;
            let dir_id = le_u32(body, at + 4).ok_or(ReiserFsError::InvalidItem {
                block: item.block,
                index: item.index,
            })?;
            let objectid = le_u32(body, at + 8).ok_or(ReiserFsError::InvalidItem {
                block: item.block,
                index: item.index,
            })?;
            let location =
                usize::from(le_u16(body, at + 12).ok_or(ReiserFsError::InvalidItem {
                    block: item.block,
                    index: item.index,
                })?);
            let state = le_u16(body, at + 14).ok_or(ReiserFsError::InvalidItem {
                block: item.block,
                index: item.index,
            })?;
            // Entry lengths come from the distance to the previous name, and
            // names are packed towards the end of the item, after the entry
            // headers.
            if location < count * DE_HEAD_SIZE || location > following {
                return Err(ReiserFsError::InvalidItem {
                    block: item.block,
                    index: item.index,
                });
            }
            let entry_len = following - location;
            if entry_len == 0 {
                return Err(ReiserFsError::InvalidItem {
                    block: item.block,
                    index: item.index,
                });
            }
            let reserved = if state & DEH_STATDATA != 0 {
                stat_size
            } else {
                0
            };
            let name_len = entry_len
                .checked_sub(reserved)
                .ok_or(ReiserFsError::InvalidItem {
                    block: item.block,
                    index: item.index,
                })?;
            let name =
                body.get(location..location + name_len)
                    .ok_or(ReiserFsError::InvalidItem {
                        block: item.block,
                        index: item.index,
                    })?;
            // Names are padded with NULs; the kernel cuts at the first one.
            let end = name
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(name.len());
            let name = &name[..end];
            if !name.is_empty() && name.len() <= MAX_NAME {
                self.dirs.entry(dir_id).or_default().push(DirEntry {
                    offset,
                    objectid,
                    state,
                    name: name.to_vec(),
                });
            }
            following = location;
        }
        Ok(())
    }
}

/// A bounded view of the image blocks.
struct Image<'a> {
    bytes: &'a [u8],
    blocksize: usize,
    block_count: u32,
}

impl<'a> Image<'a> {
    fn block(&self, number: u32) -> Result<&'a [u8], ReiserFsError> {
        if number >= self.block_count {
            return Err(ReiserFsError::InvalidBlock {
                block: number,
                reason: "block number past the end of the volume",
            });
        }
        let offset = u64::from(number) * self.blocksize as u64;
        let length = self.blocksize as u64;
        let start =
            usize::try_from(offset).map_err(|_| ReiserFsError::OutOfBounds { offset, length })?;
        let end = start
            .checked_add(self.blocksize)
            .ok_or(ReiserFsError::OutOfBounds { offset, length })?;
        self.bytes
            .get(start..end)
            .ok_or(ReiserFsError::OutOfBounds { offset, length })
    }

    /// Walk the tree in key order, validating every block and item.
    fn walk(&self, volume: &VolumeInfo, collector: &mut Collector) -> Result<(), ReiserFsError> {
        let mut visited = HashSet::new();
        let mut stack = vec![(volume.root_block, volume.tree_height)];
        while let Some((number, expected_level)) = stack.pop() {
            if !visited.insert(number) {
                return Err(ReiserFsError::InvalidBlock {
                    block: number,
                    reason: "block is referenced twice",
                });
            }
            if visited.len() > MAX_BLOCKS {
                return Err(ReiserFsError::TooManyBlocks);
            }
            collector.tree.blocks += 1;
            let block = self.block(number)?;
            let level = le_u16(block, 0).ok_or(ReiserFsError::InvalidBlock {
                block: number,
                reason: "short block header",
            })?;
            let nr_items = le_u16(block, 2).ok_or(ReiserFsError::InvalidBlock {
                block: number,
                reason: "short block header",
            })?;
            if level != expected_level {
                return Err(ReiserFsError::InvalidBlock {
                    block: number,
                    reason: "unexpected node level",
                });
            }
            if level == LEAF_LEVEL {
                collector.tree.leaves += 1;
                self.read_leaf(number, block, nr_items, collector)?;
            } else if level <= MAX_HEIGHT {
                collector.tree.internal += 1;
                let keys_end = BLOCK_HEAD_SIZE + usize::from(nr_items) * KEY_SIZE;
                let children_end = keys_end + (usize::from(nr_items) + 1) * DISK_CHILD_SIZE;
                if children_end > self.blocksize {
                    return Err(ReiserFsError::InvalidBlock {
                        block: number,
                        reason: "child pointers past the end of the block",
                    });
                }
                let key_version = if volume.is_35() { 0 } else { 1 };
                let mut previous: Option<Key> = None;
                for index in 0..usize::from(nr_items) {
                    let key = Key::parse(&block[BLOCK_HEAD_SIZE + index * KEY_SIZE..], key_version)
                        .ok_or(ReiserFsError::InvalidBlock {
                            block: number,
                            reason: "short key",
                        })?;
                    if previous.is_some_and(|prev| prev.cmp_short(&key).is_gt()) {
                        return Err(ReiserFsError::InvalidBlock {
                            block: number,
                            reason: "keys are out of order",
                        });
                    }
                    previous = Some(key);
                }
                for index in (0..=usize::from(nr_items)).rev() {
                    let child = le_u32(block, keys_end + index * DISK_CHILD_SIZE).ok_or(
                        ReiserFsError::InvalidBlock {
                            block: number,
                            reason: "short child pointer",
                        },
                    )?;
                    if child == 0 || child >= volume.block_count {
                        return Err(ReiserFsError::InvalidBlock {
                            block: number,
                            reason: "child pointer outside the volume",
                        });
                    }
                    if stack.len() >= MAX_BLOCKS {
                        return Err(ReiserFsError::TooManyBlocks);
                    }
                    stack.push((child, level - 1));
                }
            } else {
                return Err(ReiserFsError::TreeTooDeep(level));
            }
        }
        Ok(())
    }

    fn read_leaf(
        &self,
        number: u32,
        block: &[u8],
        nr_items: u16,
        collector: &mut Collector,
    ) -> Result<(), ReiserFsError> {
        let headers_end = BLOCK_HEAD_SIZE + usize::from(nr_items) * ITEM_HEAD_SIZE;
        if headers_end > self.blocksize {
            return Err(ReiserFsError::InvalidBlock {
                block: number,
                reason: "item headers past the end of the block",
            });
        }
        let mut ranges = Vec::with_capacity(usize::from(nr_items));
        let mut previous: Option<Key> = None;
        for index in 0..usize::from(nr_items) {
            let at = BLOCK_HEAD_SIZE + index * ITEM_HEAD_SIZE;
            let raw_version = le_u16(block, at + 22).ok_or(ReiserFsError::InvalidItem {
                block: number,
                index: index as u16,
            })?;
            // Items fsck is moving are marked unreachable; skip them.
            if raw_version & (1 << 15) != 0 {
                continue;
            }
            let version = raw_version & 0x7FFF;
            if version > 1 {
                return Err(ReiserFsError::InvalidItem {
                    block: number,
                    index: index as u16,
                });
            }
            let key = Key::parse(&block[at..at + KEY_SIZE], version).ok_or(
                ReiserFsError::InvalidItem {
                    block: number,
                    index: index as u16,
                },
            )?;
            if previous.is_some_and(|prev| prev.cmp_short(&key).is_gt()) {
                return Err(ReiserFsError::InvalidBlock {
                    block: number,
                    reason: "item keys are out of order",
                });
            }
            previous = Some(key);
            let entry_count = le_u16(block, at + 16).ok_or(ReiserFsError::InvalidItem {
                block: number,
                index: index as u16,
            })?;
            let length = usize::from(le_u16(block, at + 18).ok_or(ReiserFsError::InvalidItem {
                block: number,
                index: index as u16,
            })?);
            let location =
                usize::from(le_u16(block, at + 20).ok_or(ReiserFsError::InvalidItem {
                    block: number,
                    index: index as u16,
                })?);
            if location < headers_end {
                return Err(ReiserFsError::InvalidItem {
                    block: number,
                    index: index as u16,
                });
            }
            let end = location
                .checked_add(length)
                .ok_or(ReiserFsError::InvalidItem {
                    block: number,
                    index: index as u16,
                })?;
            let body = block.get(location..end).ok_or(ReiserFsError::InvalidItem {
                block: number,
                index: index as u16,
            })?;
            ranges.push((location, end));
            collector.add(LeafItem {
                block: number,
                index: index as u16,
                key,
                version,
                entry_count,
                body,
            })?;
        }
        // Bodies may not overlap: each byte of a block is read at most once.
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(ReiserFsError::InvalidBlock {
                    block: number,
                    reason: "item bodies overlap",
                });
            }
        }
        Ok(())
    }
}

/// A parsed ReiserFS image.
pub struct ReiserFs {
    image: Vec<u8>,
    volume: VolumeInfo,
    root_objectid: u32,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    stats: HashMap<u32, StatData>,
    files: HashMap<u32, Vec<FilePiece>>,
    dirs: HashMap<u32, Vec<DirEntry>>,
    tree: TreeStats,
}

impl ReiserFs {
    /// Parse `bytes` as a ReiserFS 3.5 or 3.6 image.
    pub fn parse(bytes: &[u8]) -> Result<Self, ReiserFsError> {
        let volume = VolumeInfo::parse(bytes)?;
        let image = Image {
            bytes,
            blocksize: usize::from(volume.blocksize),
            block_count: volume.block_count,
        };
        let mut collector = Collector::default();
        image.walk(&volume, &mut collector)?;
        let root_objectid = collector.first_stat.ok_or(ReiserFsError::InvalidContents(
            "the tree holds no stat data for the root directory",
        ))?;
        let mut filesystem = Self {
            image: bytes.to_vec(),
            volume,
            root_objectid,
            entries: Vec::new(),
            index: BTreeMap::new(),
            stats: collector.stats,
            files: collector.files,
            dirs: collector.dirs,
            tree: collector.tree,
        };
        for entries in filesystem.dirs.values_mut() {
            entries.sort_by_key(|entry| entry.offset);
        }
        filesystem.build_tree()?;
        Ok(filesystem)
    }

    /// The superblock fields.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// Every file and directory reachable from the root, depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading slash. Each
    /// component is resolved through the directory's hashed entries.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let normalized = normalize_path(path);
        let mut objectid = self.root_objectid;
        if normalized != "/" {
            for component in normalized.trim_start_matches('/').split('/') {
                objectid = self.lookup_in_dir(objectid, component.as_bytes())?;
            }
        }
        let index = *self.index.get(&normalized)?;
        self.entries
            .get(index)
            .filter(|entry| entry.objectid == objectid)
    }

    /// The bytes of a file, bounded by its stat data size. Directories and
    /// objects without stat data yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        self.read_file_checked(entry).ok()
    }

    /// The bytes of a file, with a typed error instead of `None`.
    ///
    /// Holes read as zeroes; overlapping body pieces are an error.
    pub fn read_file_checked(&self, entry: &Entry) -> Result<Vec<u8>, ReiserFsError> {
        if entry.is_dir {
            return Err(ReiserFsError::InvalidContents("object is a directory"));
        }
        let stat = self
            .stats
            .get(&entry.objectid)
            .ok_or(ReiserFsError::InvalidContents("object has no stat data"))?;
        if stat.size > MAX_FILE_BYTES {
            return Err(ReiserFsError::InvalidContents(
                "file is larger than the read limit",
            ));
        }
        let size = usize::try_from(stat.size)
            .map_err(|_| ReiserFsError::InvalidContents("file size does not fit in memory"))?;
        let mut out = vec![0u8; size];
        let blocksize = usize::from(self.volume.blocksize);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        if let Some(pieces) = self.files.get(&entry.objectid) {
            for piece in pieces {
                match piece {
                    FilePiece::Direct { offset, data } => {
                        let start = usize::try_from(*offset).map_err(|_| {
                            ReiserFsError::InvalidContents("direct item offset overflow")
                        })?;
                        if start >= size {
                            continue;
                        }
                        let take = data.len().min(size - start);
                        out[start..start + take].copy_from_slice(&data[..take]);
                        if take > 0 {
                            ranges.push((start, start + take));
                        }
                    }
                    FilePiece::Indirect { offset, pointers } => {
                        for (index, pointer) in pointers.iter().enumerate() {
                            let start = offset
                                .checked_add((index as u64).checked_mul(blocksize as u64).ok_or(
                                    ReiserFsError::InvalidContents("indirect item offset overflow"),
                                )?)
                                .ok_or(ReiserFsError::InvalidContents(
                                    "indirect item offset overflow",
                                ))?;
                            if start >= stat.size {
                                break;
                            }
                            if *pointer == 0 {
                                // A hole reads as zeroes.
                                continue;
                            }
                            let block =
                                self.block(*pointer).ok_or(ReiserFsError::InvalidBlock {
                                    block: *pointer,
                                    reason: "unformatted node outside the image",
                                })?;
                            let start = usize::try_from(start).map_err(|_| {
                                ReiserFsError::InvalidContents("indirect item offset overflow")
                            })?;
                            let take = blocksize.min(size - start);
                            out[start..start + take].copy_from_slice(&block[..take]);
                            ranges.push((start, start + take));
                        }
                    }
                }
            }
        }
        // Every byte of a file is described by at most one body item.
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(ReiserFsError::InvalidContents("file body items overlap"));
            }
        }
        Ok(out)
    }

    /// Counts collected while walking the B+tree.
    pub fn tree_stats(&self) -> TreeStats {
        self.tree
    }

    /// The hash function recorded in the superblock.
    pub fn hash_function(&self) -> HashFunction {
        self.volume.hash
    }

    fn block(&self, number: u32) -> Option<&[u8]> {
        if number >= self.volume.block_count {
            return None;
        }
        let blocksize = usize::from(self.volume.blocksize);
        let start = usize::try_from(u64::from(number) * blocksize as u64).ok()?;
        self.image.get(start..start.checked_add(blocksize)?)
    }

    /// Find a name inside one directory, hashing it to the entry key first
    /// and only then scanning for the exact name.
    fn lookup_in_dir(&self, dir: u32, name: &[u8]) -> Option<u32> {
        let entries = self.dirs.get(&dir)?;
        if let Some(hash) = self.volume.hash.hash(name) {
            let mut key = hash & HASH_MASK;
            if key == 0 {
                // Names never sort before "." and "..".
                key = 128;
            }
            // Entries store the generation number in the low bits, so search
            // from the highest possible generation downwards.
            let search = key.wrapping_add(GENERATION_MASK);
            let mut index = entries.partition_point(|entry| entry.offset <= search);
            while index > 0 {
                index -= 1;
                let entry = &entries[index];
                if entry.hash() != key {
                    break;
                }
                if entry.visible() && entry.name == name {
                    return Some(entry.objectid);
                }
            }
        }
        // A hash this reader cannot compute, or a volume whose entries were
        // hashed with another function: fall back to the name alone.
        entries
            .iter()
            .find(|entry| entry.visible() && entry.name == name)
            .map(|entry| entry.objectid)
    }

    fn build_tree(&mut self) -> Result<(), ReiserFsError> {
        let root = self.root_objectid;
        let root_stat = self.stats.get(&root);
        let root_entry = Entry::new(
            "/".to_owned(),
            "/".to_owned(),
            root,
            root_stat.map_or(0, |stat| stat.parent_id),
            0,
            root_stat,
        );
        let mut tree_bytes = root_entry.path.len();
        self.index.insert(root_entry.path.clone(), 0);
        self.entries.push(root_entry);

        let mut visited = HashSet::new();
        visited.insert(root);
        let mut queue = VecDeque::new();
        queue.push_back((root, "/".to_owned(), 0usize));
        while let Some((objectid, parent_path, depth)) = queue.pop_front() {
            let children = self.dirs.get(&objectid).cloned().unwrap_or_default();
            for child in children {
                if !child.visible() || child.name == b"." || child.name == b".." {
                    continue;
                }
                let name = String::from_utf8_lossy(&child.name).into_owned();
                if name.is_empty() {
                    continue;
                }
                let path = if parent_path == "/" {
                    format!("/{name}")
                } else {
                    format!("{parent_path}/{name}")
                };
                if path.len() > MAX_PATH_BYTES {
                    continue;
                }
                let stat = self.stats.get(&child.objectid);
                let entry = Entry::new(
                    path.clone(),
                    name,
                    child.objectid,
                    objectid,
                    child.offset,
                    stat,
                );
                let is_dir = entry.is_dir;
                tree_bytes = tree_bytes.saturating_add(entry.path.len());
                if self.entries.len() >= MAX_ENTRIES || tree_bytes > MAX_TREE_BYTES {
                    return Err(ReiserFsError::TooManyEntries);
                }
                let index = self.entries.len();
                self.index.entry(entry.path.clone()).or_insert(index);
                self.entries.push(entry);
                if is_dir && depth + 1 < MAX_DEPTH && visited.insert(child.objectid) {
                    queue.push_back((child.objectid, path, depth + 1));
                }
            }
        }
        Ok(())
    }
}

fn normalize_path(path: &str) -> String {
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    let mut normalized = String::new();
    for component in components {
        normalized.push('/');
        normalized.push_str(component);
    }
    if normalized.is_empty() {
        normalized.push('/');
    }
    normalized
}

/// Sign-extend a byte the way C's `signed char` does.
fn signed(byte: u8) -> u32 {
    byte as i8 as i32 as u32
}

fn signed_word(bytes: &[u8]) -> u32 {
    bytes.iter().enumerate().fold(0u32, |word, (index, &byte)| {
        word | signed(byte) << (8 * index)
    })
}

const TEA_DELTA: u32 = 0x9E37_79B9;
const TEA_FULL_ROUNDS: u32 = 10;
const TEA_PART_ROUNDS: u32 = 6;

#[allow(clippy::too_many_arguments)]
fn tea_core(rounds: u32, a: u32, b: u32, c: u32, d: u32, h0: &mut u32, h1: &mut u32) {
    let mut sum = 0u32;
    let mut b0 = *h0;
    let mut b1 = *h1;
    for _ in 0..rounds {
        sum = sum.wrapping_add(TEA_DELTA);
        b0 = b0.wrapping_add(
            ((b1 << 4).wrapping_add(a)) ^ b1.wrapping_add(sum) ^ ((b1 >> 5).wrapping_add(b)),
        );
        b1 = b1.wrapping_add(
            ((b0 << 4).wrapping_add(c)) ^ b0.wrapping_add(sum) ^ ((b0 >> 5).wrapping_add(d)),
        );
    }
    *h0 = h0.wrapping_add(b0);
    *h1 = h1.wrapping_add(b1);
}

/// The original keyed TEA hash, in Davies-Meyer mode.
fn tea_hash(message: &[u8]) -> u32 {
    const KEY: [u32; 4] = [0x9464_a485, 0x542e_1a94, 0x3e84_6bff, 0xb75b_cfc3];
    let mut h0 = KEY[0];
    let mut h1 = KEY[1];
    let mut remaining = message.len();
    let mut position = 0usize;
    let length = remaining as u32;
    let mut pad = length | (length << 8);
    pad |= pad << 16;

    while remaining >= 16 {
        let chunk = &message[position..position + 16];
        tea_core(
            TEA_PART_ROUNDS,
            signed_word(&chunk[0..4]),
            signed_word(&chunk[4..8]),
            signed_word(&chunk[8..12]),
            signed_word(&chunk[12..16]),
            &mut h0,
            &mut h1,
        );
        remaining -= 16;
        position += 16;
    }

    let tail = &message[position..];
    let (a, b, c, d) = if remaining >= 12 {
        let mut d = pad;
        for &byte in &tail[12..] {
            d <<= 8;
            d |= signed(byte);
        }
        (
            signed_word(&tail[0..4]),
            signed_word(&tail[4..8]),
            signed_word(&tail[8..12]),
            d,
        )
    } else if remaining >= 8 {
        let mut c = pad;
        for &byte in &tail[8..] {
            c <<= 8;
            c |= signed(byte);
        }
        (signed_word(&tail[0..4]), signed_word(&tail[4..8]), c, pad)
    } else if remaining >= 4 {
        let mut b = pad;
        for &byte in &tail[4..] {
            b <<= 8;
            b |= signed(byte);
        }
        (signed_word(&tail[0..4]), b, pad, pad)
    } else {
        let mut a = pad;
        for &byte in tail {
            a <<= 8;
            a |= signed(byte);
        }
        (a, pad, pad, pad)
    };
    tea_core(TEA_FULL_ROUNDS, a, b, c, d, &mut h0, &mut h1);
    h0 ^ h1
}

/// Yura's hash: names are folded like decimal numbers.
fn yura_hash(message: &[u8]) -> u32 {
    if message.is_empty() {
        return 0;
    }
    let len = message.len();
    let digit = |byte: u8| (i32::from(byte as i8) - 48) as u32;
    let mut power = 1u32;
    for _ in 1..len {
        power = power.wrapping_mul(10);
    }
    let mut a = if len == 1 {
        digit(message[0])
    } else {
        digit(message[0]).wrapping_mul(power)
    };
    let mut i = 1;
    while i < len {
        let mut power = 1u32;
        for _ in i..len - 1 {
            power = power.wrapping_mul(10);
        }
        a = a.wrapping_add(digit(message[i]).wrapping_mul(power));
        i += 1;
    }
    while i < 40 {
        let mut power = 1u32;
        for _ in i..len - 1 {
            power = power.wrapping_mul(10);
        }
        a = a.wrapping_add(digit(b'0').wrapping_mul(power));
        i += 1;
    }
    while i < 256 {
        let mut power = 1u32;
        for _ in i..len - 1 {
            power = power.wrapping_mul(10);
        }
        a = a.wrapping_add((i as u32).wrapping_mul(power));
        i += 1;
    }
    a.wrapping_shl(7)
}

/// The R5 hash, the 3.6 default. Like the kernel's implementation it stops
/// at a NUL byte rather than at the end of the slice.
fn r5_hash(message: &[u8]) -> u32 {
    let mut a = 0u32;
    for &byte in message {
        if byte == 0 {
            break;
        }
        let byte = i32::from(byte as i8);
        a = a.wrapping_add((byte << 4) as u32);
        a = a.wrapping_add((byte >> 4) as u32);
        a = a.wrapping_mul(11);
    }
    a
}
