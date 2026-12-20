//! SquashFS 4.0 and legacy 3.0/3.1 reader.
//!
//! A SquashFS image packs a whole directory tree into compressed metadata
//! blocks: inodes, directory listings, fragment entries and the uid/gid table,
//! plus the file data itself. [`Squashfs::parse`] reads the superblock, the id
//! and fragment lookup tables and walks the tree from the root inode;
//! [`Squashfs::read_file`] assembles a file from its block list and fragment.
//!
//! Both byte orders are accepted (`hsqs` little-endian and `sqsh`
//! big-endian). gzip, lzma, lzo, xz, lz4 and zstd compression are decoded
//! through [`crate::compress`]. The legacy 3.x layout (119-byte superblock,
//! bit-packed inodes, plain uid/gid arrays) exists only with gzip, and is
//! read through the same metadata machinery; vendor LZMA-magic 3.x images
//! (`shsq`/`qshs`) report [`SquashfsError::UnsupportedCompression`].
//!
//! Every metadata position, table index and block size is bounds-checked and
//! capped, directory walks are cycle-checked and depth-limited, and entry and
//! output counts are capped, so a truncated or hostile image returns an error
//! or a shorter listing instead of panicking. Extended attributes are decoded
//! from the xattr table (including out-of-line values); the export table is
//! recorded in the superblock but not decoded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::checksums::adler32;
use crate::inflate::{self, InflateError};

/// The `hsqs` magic as a little-endian word; a big-endian image reads it
/// swapped, `sqsh`.
const MAGIC: u32 = 0x7371_7368;
/// Size of the on-disk 4.0 superblock.
const SUPERBLOCK_SIZE: usize = 96;
/// Size of the on-disk 3.x superblock.
const LEGACY_SUPERBLOCK_SIZE: usize = 119;
/// Uncompressed size of one metadata block.
const METADATA_SIZE: usize = 8192;
/// Metadata size header bit: set when the block is stored uncompressed.
const METADATA_UNCOMPRESSED: u16 = 1 << 15;
/// Data block list bit: set when the block is stored uncompressed.
const DATA_UNCOMPRESSED: u32 = 1 << 24;
/// Data block list mask for the on-disk size.
const DATA_SIZE_MASK: u32 = DATA_UNCOMPRESSED - 1;
/// Marker for a file without a fragment.
const INVALID_FRAGMENT: u32 = u32::MAX;
/// Marker for a table that is not present.
const INVALID_TABLE: u64 = u64::MAX;

const GZIP_COMPRESSION: u16 = 1;

/// Smallest block size the format allows.
const MIN_BLOCK_SIZE: u32 = 4096;
/// Largest block size the format allows.
const MAX_BLOCK_SIZE: u32 = 1 << 20;
/// Upper bound for one file, so a corrupt size cannot exhaust memory.
const MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Bytes of one directory listing that are parsed.
const MAX_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
/// Longest file name the format allows.
const MAX_NAME_LEN: usize = 256;
/// Most entries one directory header may describe.
const MAX_DIR_COUNT: u32 = 256;
/// Fragment entries the lookup table may hold.
const MAX_FRAGMENTS: usize = 1_000_000;
/// Longest symlink target that is read.
const MAX_SYMLINK_SIZE: u32 = 64 * 1024;
/// Bytes of the header every 4.0 inode starts with.
const BASE_INODE_SIZE: usize = 16;
/// Bytes of the header every 3.x inode starts with: its small fields are
/// packed into bit-fields instead of whole words.
const LEGACY_BASE_INODE_SIZE: usize = 12;
/// 3.x gid index meaning the group is the same as the user id.
const LEGACY_GID_SAME_AS_UID: u16 = 255;
/// Xattr id entries the lookup table may hold.
const MAX_XATTR_IDS: usize = 1_000_000;
/// Xattr entries one inode may carry.
const MAX_XATTR_ENTRIES: u32 = 4096;
/// Longest xattr name that is read.
const MAX_XATTR_NAME: usize = 4096;
/// Largest xattr value that is read.
const MAX_XATTR_VALUE: usize = 1 << 20;
/// Total xattr bytes one inode may carry.
const MAX_XATTR_BYTES: usize = 16 * 1024 * 1024;
/// Xattr namespace prefix mask, and the bit marking an out-of-line value.
const XATTR_PREFIX_MASK: u16 = 0xff;
const XATTR_VALUE_OOL: u16 = 0x100;
/// Namespace prefixes SquashFS records by type.
const XATTR_PREFIXES: [&str; 3] = ["user.", "trusted.", "security."];

/// The compressor names SquashFS records by id.
fn compression_name(id: u16) -> &'static str {
    match id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

/// Everything that can make a SquashFS image unreadable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SquashfsError {
    /// The image is shorter than its version's superblock.
    TooShort,
    /// Neither `hsqs` nor `sqsh` is at the start of the image.
    BadMagic,
    /// A SquashFS version other than 4.0 or 3.0/3.1.
    UnsupportedVersion { major: u16, minor: u16 },
    /// A compressor this reader does not decode. For a 3.x image this is the
    /// vendor LZMA magic, reported with the LZMA id 2.
    UnsupportedCompression(u16),
    /// The block size is not a power of two in 4096..=1 MiB, or `block_log`
    /// disagrees with it.
    InvalidBlockSize { block_size: u32, block_log: u16 },
    /// A superblock field is out of range.
    InvalidSuperblock(&'static str),
    /// A metadata block header, offset or table index is malformed.
    Malformed(&'static str),
    /// A metadata block extends past the filesystem or the image.
    TruncatedMetadata { position: usize },
    /// An inode reference points outside the inode table.
    InvalidInodeReference(u64),
    /// An inode type its version does not define (4.0: 1..=14, 3.x: 1..=9).
    InvalidInodeType(u16),
    /// The xattr table or one of its entries is malformed.
    InvalidXattr(&'static str),
    /// A zlib stream could not be inflated.
    Inflate(InflateError),
}

impl fmt::Display for SquashfsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => {
                write!(
                    formatter,
                    "the image is too short for a SquashFS superblock"
                )
            }
            Self::BadMagic => write!(formatter, "not a SquashFS image"),
            Self::UnsupportedVersion { major, minor } => {
                write!(formatter, "unsupported SquashFS version {major}.{minor}")
            }
            Self::UnsupportedCompression(id) => write!(
                formatter,
                "unsupported compression {id} ({})",
                compression_name(*id)
            ),
            Self::InvalidBlockSize {
                block_size,
                block_log,
            } => write!(
                formatter,
                "invalid block size {block_size} with block log {block_log}"
            ),
            Self::InvalidSuperblock(reason) => {
                write!(formatter, "invalid SquashFS superblock: {reason}")
            }
            Self::Malformed(reason) => write!(formatter, "malformed SquashFS structure: {reason}"),
            Self::TruncatedMetadata { position } => write!(
                formatter,
                "metadata block at {position:#x} runs past the filesystem"
            ),
            Self::InvalidInodeReference(reference) => {
                write!(formatter, "inode reference {reference:#x} is out of bounds")
            }
            Self::InvalidInodeType(inode_type) => {
                write!(formatter, "invalid inode type {inode_type}")
            }
            Self::InvalidXattr(reason) => write!(formatter, "invalid SquashFS xattr: {reason}"),
            Self::Inflate(error) => write!(formatter, "decompression failed: {error}"),
        }
    }
}

impl std::error::Error for SquashfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inflate(error) => Some(error),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Byte order and bounds-checked field readers
// ---------------------------------------------------------------------------

/// Byte order of every multi-byte field, taken from the magic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

fn read_u16(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

fn read_u32(bytes: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn read_u64(bytes: &[u8], offset: usize, endian: Endian) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u64::from_le_bytes(raw),
        Endian::Big => u64::from_be_bytes(raw),
    })
}

fn read_i16(bytes: &[u8], offset: usize, endian: Endian) -> Option<i16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => i16::from_le_bytes(raw),
        Endian::Big => i16::from_be_bytes(raw),
    })
}

/// Read `bit_count` bits at `bit_offset` the way C bit-fields pack them: in a
/// little-endian field the first bit is the lowest bit of its first byte and
/// bits run upward; in a big-endian field the first bit is the highest bit of
/// its first byte and bits run downward. A full-width field therefore reads
/// as the plain endian word. Only the 3.x layout packs fields this way.
fn bits_u64(bytes: &[u8], bit_offset: usize, bit_count: u32, endian: Endian) -> Option<u64> {
    if bit_count > 64 {
        return None;
    }
    let mut value: u64 = 0;
    for index in 0..bit_count {
        let position = bit_offset.checked_add(index as usize)?;
        let byte = *bytes.get(position / 8)?;
        let bit = match endian {
            Endian::Little => u64::from((byte >> (position % 8)) & 1),
            Endian::Big => u64::from((byte >> (7 - (position % 8))) & 1),
        };
        value = match endian {
            Endian::Little => value | (bit << index),
            Endian::Big => (value << 1) | bit,
        };
    }
    Some(value)
}

fn bits_u32(bytes: &[u8], bit_offset: usize, bit_count: u32, endian: Endian) -> Option<u32> {
    u32::try_from(bits_u64(bytes, bit_offset, bit_count, endian)?).ok()
}

// ---------------------------------------------------------------------------
// Superblock
// ---------------------------------------------------------------------------

/// Where a 3.x image keeps its plain (uncompressed) uid and gid arrays and
/// how many entries each holds. Unused in a 4.0 image, whose ids share one
/// metadata table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct LegacyIds {
    uid_start: u64,
    gid_start: u64,
    uid_count: u16,
    gid_count: u16,
}

/// The on-disk layout a superblock describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    V3,
    V4,
}

/// The SquashFS superblock, in the 4.0 layout or the legacy 3.x one mapped
/// onto the same fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// `hsqs` (little-endian) or `sqsh` (big-endian) as a word, [`MAGIC`].
    pub magic: u32,
    pub inode_count: u32,
    /// Creation time, in Unix seconds.
    pub modification_time: u32,
    pub block_size: u32,
    pub fragment_count: u32,
    /// 1 gzip, 2 lzma, 3 lzo, 4 xz, 5 lz4, 6 zstd.
    pub compression: u16,
    pub block_log: u16,
    pub flags: u16,
    /// 4.0: entries in the combined id table. 3.x: the uid and gid counts
    /// summed; the two arrays are tracked separately in `legacy_ids`.
    pub id_count: u16,
    pub major: u16,
    pub minor: u16,
    /// Inode reference of the root directory: metadata block offset in the
    /// upper 48 bits, byte offset within the block in the lower 16.
    pub root_inode: u64,
    pub bytes_used: u64,
    /// 4.0: combined id table index. 3.x: start of the plain uid array.
    pub id_table_start: u64,
    /// Always [`u64::MAX`] in a 3.x image, which has no xattrs.
    pub xattr_id_table_start: u64,
    pub inode_table_start: u64,
    pub directory_table_start: u64,
    pub fragment_table_start: u64,
    /// Inode lookup (export) table start, or [`u64::MAX`] when absent.
    pub export_table_start: u64,
    /// Whether every multi-byte field is big-endian.
    pub big_endian: bool,
    legacy_ids: LegacyIds,
}

impl Superblock {
    fn format(&self) -> Format {
        if self.major == 3 {
            Format::V3
        } else {
            Format::V4
        }
    }

    fn parse(image: &[u8]) -> Result<(Self, Endian), SquashfsError> {
        if image.len() < SUPERBLOCK_SIZE {
            return Err(SquashfsError::TooShort);
        }
        // Vendor builds that compress a 3.x layout with LZMA mark it only in
        // the magic; there is no compressor field to fall back on.
        if image[..4] == *b"shsq" || image[..4] == *b"qshs" {
            return Err(SquashfsError::UnsupportedCompression(2));
        }
        let magic = read_u32(image, 0, Endian::Little).ok_or(SquashfsError::TooShort)?;
        let endian = if magic == MAGIC {
            Endian::Little
        } else if magic == MAGIC.swap_bytes() {
            Endian::Big
        } else {
            return Err(SquashfsError::BadMagic);
        };

        let u16_at = |offset: usize| read_u16(image, offset, endian).ok_or(SquashfsError::TooShort);
        let u32_at = |offset: usize| read_u32(image, offset, endian).ok_or(SquashfsError::TooShort);
        let u64_at = |offset: usize| read_u64(image, offset, endian).ok_or(SquashfsError::TooShort);
        let u8_at = |offset: usize| image.get(offset).copied().ok_or(SquashfsError::TooShort);

        // The version words sit at the same offsets in both layouts.
        let major = u16_at(28)?;
        let minor = u16_at(30)?;
        let superblock = match (major, minor) {
            (4, 0) => Self {
                magic: MAGIC,
                inode_count: u32_at(4)?,
                modification_time: u32_at(8)?,
                block_size: u32_at(12)?,
                fragment_count: u32_at(16)?,
                compression: u16_at(20)?,
                block_log: u16_at(22)?,
                flags: u16_at(24)?,
                id_count: u16_at(26)?,
                major,
                minor,
                root_inode: u64_at(32)?,
                bytes_used: u64_at(40)?,
                id_table_start: u64_at(48)?,
                xattr_id_table_start: u64_at(56)?,
                inode_table_start: u64_at(64)?,
                directory_table_start: u64_at(72)?,
                fragment_table_start: u64_at(80)?,
                export_table_start: u64_at(88)?,
                big_endian: endian == Endian::Big,
                legacy_ids: LegacyIds::default(),
            },
            (3, 0) | (3, 1) => {
                if image.len() < LEGACY_SUPERBLOCK_SIZE {
                    return Err(SquashfsError::TooShort);
                }
                // The 3.x layout keeps 32-bit copies of the table offsets for
                // versions 1/2 up front and 64-bit ones at the end, puts the
                // version before the block size, and has no compressor field:
                // 3.x is gzip only. The uid and gid counts and the flags each
                // occupy a single byte, and mkfs_time follows them.
                let legacy_ids = LegacyIds {
                    uid_start: u64_at(71)?,
                    gid_start: u64_at(79)?,
                    uid_count: u16::from(u8_at(37)?),
                    gid_count: u16::from(u8_at(38)?),
                };
                Self {
                    magic: MAGIC,
                    inode_count: u32_at(4)?,
                    modification_time: u32_at(39)?,
                    block_size: u32_at(51)?,
                    fragment_count: u32_at(55)?,
                    compression: GZIP_COMPRESSION,
                    block_log: u16_at(34)?,
                    flags: u16::from(u8_at(36)?),
                    id_count: legacy_ids.uid_count + legacy_ids.gid_count,
                    major,
                    minor,
                    root_inode: u64_at(43)?,
                    bytes_used: u64_at(63)?,
                    id_table_start: legacy_ids.uid_start,
                    xattr_id_table_start: INVALID_TABLE,
                    inode_table_start: u64_at(87)?,
                    directory_table_start: u64_at(95)?,
                    fragment_table_start: u64_at(103)?,
                    export_table_start: u64_at(111)?,
                    big_endian: endian == Endian::Big,
                    legacy_ids,
                }
            }
            _ => {
                return Err(SquashfsError::UnsupportedVersion { major, minor });
            }
        };
        superblock.validate(image.len())?;
        Ok((superblock, endian))
    }

    fn validate(&self, image_len: usize) -> Result<(), SquashfsError> {
        match (self.major, self.minor) {
            (4, 0) | (3, 0) | (3, 1) => {}
            _ => {
                return Err(SquashfsError::UnsupportedVersion {
                    major: self.major,
                    minor: self.minor,
                });
            }
        }
        if !self.block_size.is_power_of_two()
            || !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&self.block_size)
            || u32::from(self.block_log) != self.block_size.trailing_zeros()
        {
            return Err(SquashfsError::InvalidBlockSize {
                block_size: self.block_size,
                block_log: self.block_log,
            });
        }
        let header_size = if self.format() == Format::V3 {
            LEGACY_SUPERBLOCK_SIZE
        } else {
            SUPERBLOCK_SIZE
        };
        let bytes_used = usize::try_from(self.bytes_used).ok();
        if !matches!(bytes_used, Some(used) if used >= header_size && used <= image_len) {
            return Err(SquashfsError::InvalidSuperblock(
                "bytes_used is outside the image",
            ));
        }
        if self.inode_table_start >= self.directory_table_start
            || self.directory_table_start >= self.bytes_used
        {
            return Err(SquashfsError::InvalidSuperblock(
                "the inode and directory tables are out of order",
            ));
        }
        if self.format() == Format::V3 {
            let ids = self.legacy_ids;
            if ids.uid_count == 0 {
                return Err(SquashfsError::InvalidSuperblock("the uid table is empty"));
            }
            let uid_end = ids
                .uid_start
                .checked_add(u64::from(ids.uid_count) * 4)
                .ok_or(SquashfsError::InvalidSuperblock(
                    "the uid table is out of bounds",
                ))?;
            if ids.uid_start < LEGACY_SUPERBLOCK_SIZE as u64 || uid_end > self.bytes_used {
                return Err(SquashfsError::InvalidSuperblock(
                    "the uid table is out of bounds",
                ));
            }
            if ids.gid_count == 0 {
                // With no gid array the image stores a zero start.
                if ids.gid_start != 0 {
                    return Err(SquashfsError::InvalidSuperblock(
                        "the gid table is out of bounds",
                    ));
                }
            } else {
                let gid_end = ids
                    .gid_start
                    .checked_add(u64::from(ids.gid_count) * 4)
                    .ok_or(SquashfsError::InvalidSuperblock(
                        "the gid table is out of bounds",
                    ))?;
                if ids.gid_start < uid_end || gid_end > self.bytes_used {
                    return Err(SquashfsError::InvalidSuperblock(
                        "the gid table is out of bounds",
                    ));
                }
            }
            if self.fragment_count > 0 && self.fragment_table_start > ids.uid_start {
                return Err(SquashfsError::InvalidSuperblock(
                    "the fragment table is out of bounds",
                ));
            }
        } else if self.id_count == 0 || self.id_table_start >= self.bytes_used {
            return Err(SquashfsError::InvalidSuperblock(
                "the id table is missing or out of bounds",
            ));
        }
        if self.root_inode & 0xffff >= METADATA_SIZE as u64 {
            return Err(SquashfsError::InvalidInodeReference(self.root_inode));
        }
        Ok(())
    }

    fn limit(&self, image_len: usize) -> usize {
        usize::try_from(self.bytes_used)
            .unwrap_or(image_len)
            .min(image_len)
    }
}

// ---------------------------------------------------------------------------
// Inode kinds and public entries
// ---------------------------------------------------------------------------

/// The kind of object an inode describes, with the extended inode types
/// folded into their basic kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InodeKind {
    Directory,
    File,
    Symlink,
    BlockDevice,
    CharDevice,
    Fifo,
    Socket,
}

impl InodeKind {
    fn from_type(inode_type: u16) -> Option<Self> {
        Some(match inode_type {
            1 | 8 => Self::Directory,
            2 | 9 => Self::File,
            3 | 10 => Self::Symlink,
            4 | 11 => Self::BlockDevice,
            5 | 12 => Self::CharDevice,
            6 | 13 => Self::Fifo,
            7 | 14 => Self::Socket,
            _ => return None,
        })
    }
}

/// One extended attribute of an inode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    /// Full name including its namespace prefix, such as `user.comment`.
    pub name: String,
    pub value: Vec<u8>,
}

/// One entry of the fragment lookup table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FragmentInfo {
    /// Position of the fragment block in the image.
    pub start_block: u64,
    /// Stored size of the block, before decompression.
    pub stored_size: u32,
    /// Whether the block is stored uncompressed.
    pub uncompressed: bool,
}

/// One inode reached from the root directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the root, `/`-separated; the root itself is `/`.
    pub path: String,
    /// The entry's own name; `/` for the root.
    pub name: String,
    pub is_dir: bool,
    /// File size, directory listing size or symlink target length. For a
    /// sparse file this is the logical size, holes included.
    pub size: u64,
    pub mode: u16,
    pub mtime: u32,
    pub uid: u32,
    pub gid: u32,
    /// Inode number recorded in the inode header. Entries that are hard links
    /// to each other share it.
    pub inode: u32,
    /// Link count recorded in the inode; 1 when the inode type has none.
    pub links: u32,
    pub kind: InodeKind,
    /// Symlink target, for [`InodeKind::Symlink`].
    pub symlink: Option<String>,
    /// Device number, for block and character devices, as SquashFS stores it.
    pub device: Option<u32>,
    /// Bytes that an extended file inode records as sparse; 0 otherwise.
    pub sparse: u64,
    /// Extended attributes attached to the inode.
    pub xattrs: Vec<Xattr>,
    /// Location of the inode, kept to read its data on demand.
    inode_ref: u64,
    /// Index into the xattr id table; resolved after the tree walk.
    xattr_index: u32,
}

impl Entry {
    /// Major and minor number of a block or character device, decoded from
    /// the raw SquashFS device number.
    pub fn device_number(&self) -> Option<(u32, u32)> {
        let device = self.device?;
        let major = (device & 0xfff00) >> 8;
        let minor = (device & 0xff) | ((device >> 12) & 0xfff00);
        Some((major, minor))
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn normalize_path(path: &str) -> &str {
    path.trim_matches('/')
}

/// Path of the directory holding `path`; `/` for entries at the root.
fn parent_of(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/",
        Some(index) => &trimmed[..index],
    }
}

// ---------------------------------------------------------------------------
// Inodes
// ---------------------------------------------------------------------------

/// The data blocks of a regular file.
struct FileData {
    start_block: u64,
    fragment: u32,
    fragment_offset: u32,
    block_sizes: Vec<u32>,
}

/// Where a directory's listing lives in the directory table.
#[derive(Clone, Copy)]
struct DirData {
    start_block: u32,
    offset: u16,
    size: u64,
}

/// One parsed inode, with the fields its type carries.
struct Inode {
    kind: InodeKind,
    mode: u16,
    uid_index: u16,
    gid_index: u16,
    mtime: u32,
    number: u32,
    size: u64,
    links: u32,
    sparse: u64,
    xattr: Option<u32>,
    file: Option<FileData>,
    directory: Option<DirData>,
    symlink: Option<String>,
    device: Option<u32>,
}

/// Number of block list entries a file of `file_size` has.
fn block_count(file_size: u64, fragment: u32, block_size: u32) -> u64 {
    let block_size = u64::from(block_size);
    let full = file_size / block_size;
    if fragment == INVALID_FRAGMENT {
        full + u64::from(!file_size.is_multiple_of(block_size))
    } else {
        full
    }
}

fn read_block_sizes(
    reader: &mut MetaReader<'_>,
    position: &mut usize,
    offset: &mut usize,
    file_size: u64,
    fragment: u32,
    block_size: u32,
) -> Result<Vec<u32>, SquashfsError> {
    // Oversized files are listed but never read, so their block list is
    // skipped instead of materialised.
    if file_size > MAX_FILE_SIZE {
        return Ok(Vec::new());
    }
    let count = block_count(file_size, fragment, block_size);
    let count =
        usize::try_from(count).map_err(|_| SquashfsError::Malformed("block list is too long"))?;
    let bytes = count
        .checked_mul(4)
        .ok_or(SquashfsError::Malformed("block list is too long"))?;
    let raw = reader.read_vec(position, offset, bytes)?;
    let endian = reader.endian;
    (0..count)
        .map(|index| {
            read_u32(&raw, index * 4, endian)
                .ok_or(SquashfsError::Malformed("block list entry is truncated"))
        })
        .collect()
}

/// The xattr id of an inode field, where all-ones means none.
fn xattr_index(raw: u32) -> Option<u32> {
    (raw != u32::MAX).then_some(raw)
}

/// The metadata-stream position an inode reference points at.
fn inode_position(
    reader: &MetaReader<'_>,
    inode_table_start: u64,
    reference: u64,
) -> Result<(usize, usize), SquashfsError> {
    let block = reference >> 16;
    let offset = usize::try_from(reference & 0xffff)
        .map_err(|_| SquashfsError::InvalidInodeReference(reference))?;
    if offset >= METADATA_SIZE {
        return Err(SquashfsError::InvalidInodeReference(reference));
    }
    let start = inode_table_start
        .checked_add(block)
        .ok_or(SquashfsError::InvalidInodeReference(reference))?;
    let position =
        usize::try_from(start).map_err(|_| SquashfsError::InvalidInodeReference(reference))?;
    if position >= reader.limit {
        return Err(SquashfsError::InvalidInodeReference(reference));
    }
    Ok((position, offset))
}

fn read_inode(
    reader: &mut MetaReader<'_>,
    inode_table_start: u64,
    block_size: u32,
    reference: u64,
    format: Format,
    inode_count: u32,
) -> Result<Inode, SquashfsError> {
    match format {
        Format::V4 => read_inode_v4(reader, inode_table_start, block_size, reference),
        Format::V3 => read_inode_v3(
            reader,
            inode_table_start,
            block_size,
            reference,
            inode_count,
        ),
    }
}

fn read_inode_v4(
    reader: &mut MetaReader<'_>,
    inode_table_start: u64,
    block_size: u32,
    reference: u64,
) -> Result<Inode, SquashfsError> {
    let (mut position, mut offset) = inode_position(reader, inode_table_start, reference)?;
    let endian = reader.endian;

    let header = reader.read_vec(&mut position, &mut offset, BASE_INODE_SIZE)?;
    let mut cursor = Cursor::new(&header, endian);
    let inode_type = cursor.u16()?;
    let mode = cursor.u16()?;
    let uid_index = cursor.u16()?;
    let gid_index = cursor.u16()?;
    let mtime = cursor.u32()?;
    let number = cursor.u32()?;
    let kind =
        InodeKind::from_type(inode_type).ok_or(SquashfsError::InvalidInodeType(inode_type))?;

    let mut inode = Inode {
        kind,
        mode,
        uid_index,
        gid_index,
        mtime,
        number,
        size: 0,
        links: 1,
        sparse: 0,
        xattr: None,
        file: None,
        directory: None,
        symlink: None,
        device: None,
    };

    match inode_type {
        1 => {
            let raw = reader.read_vec(&mut position, &mut offset, 16)?;
            let mut cursor = Cursor::new(&raw, endian);
            let start_block = cursor.u32()?;
            inode.links = cursor.u32()?;
            let file_size = u64::from(cursor.u16()?);
            let dir_offset = cursor.u16()?;
            let _parent_inode = cursor.u32()?;
            inode.size = file_size;
            inode.directory = Some(DirData {
                start_block,
                offset: dir_offset,
                size: file_size,
            });
        }
        2 => {
            let raw = reader.read_vec(&mut position, &mut offset, 16)?;
            let mut cursor = Cursor::new(&raw, endian);
            let start_block = u64::from(cursor.u32()?);
            let fragment = cursor.u32()?;
            let fragment_offset = cursor.u32()?;
            let file_size = u64::from(cursor.u32()?);
            inode.size = file_size;
            let block_sizes = read_block_sizes(
                reader,
                &mut position,
                &mut offset,
                file_size,
                fragment,
                block_size,
            )?;
            inode.file = Some(FileData {
                start_block,
                fragment,
                fragment_offset,
                block_sizes,
            });
        }
        3 | 10 => {
            let raw = reader.read_vec(&mut position, &mut offset, 8)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let symlink_size = cursor.u32()?;
            if symlink_size > MAX_SYMLINK_SIZE {
                return Err(SquashfsError::Malformed("symlink target is too long"));
            }
            let target = reader.read_vec(
                &mut position,
                &mut offset,
                usize::try_from(symlink_size)
                    .map_err(|_| SquashfsError::Malformed("symlink target is too long"))?,
            )?;
            inode.size = u64::from(symlink_size);
            inode.symlink = Some(String::from_utf8_lossy(&target).into_owned());
            if inode_type == 10 {
                let raw = reader.read_vec(&mut position, &mut offset, 4)?;
                inode.xattr = xattr_index(
                    read_u32(&raw, 0, endian)
                        .ok_or(SquashfsError::Malformed("short inode field"))?,
                );
            }
        }
        4 | 5 => {
            let raw = reader.read_vec(&mut position, &mut offset, 8)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            inode.device = Some(cursor.u32()?);
        }
        6 | 7 => {
            let raw = reader.read_vec(&mut position, &mut offset, 4)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
        }
        8 => {
            let raw = reader.read_vec(&mut position, &mut offset, 24)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let file_size = u64::from(cursor.u32()?);
            let start_block = cursor.u32()?;
            let _parent_inode = cursor.u32()?;
            let _index_count = cursor.u16()?;
            let dir_offset = cursor.u16()?;
            inode.xattr = xattr_index(cursor.u32()?);
            inode.size = file_size;
            inode.directory = Some(DirData {
                start_block,
                offset: dir_offset,
                size: file_size,
            });
        }
        9 => {
            let raw = reader.read_vec(&mut position, &mut offset, 40)?;
            let mut cursor = Cursor::new(&raw, endian);
            let start_block = cursor.u64()?;
            let file_size = cursor.u64()?;
            inode.sparse = cursor.u64()?;
            inode.links = cursor.u32()?;
            let fragment = cursor.u32()?;
            let fragment_offset = cursor.u32()?;
            inode.xattr = xattr_index(cursor.u32()?);
            inode.size = file_size;
            let block_sizes = read_block_sizes(
                reader,
                &mut position,
                &mut offset,
                file_size,
                fragment,
                block_size,
            )?;
            inode.file = Some(FileData {
                start_block,
                fragment,
                fragment_offset,
                block_sizes,
            });
        }
        11 | 12 => {
            let raw = reader.read_vec(&mut position, &mut offset, 12)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            inode.device = Some(cursor.u32()?);
            inode.xattr = xattr_index(cursor.u32()?);
        }
        13 | 14 => {
            let raw = reader.read_vec(&mut position, &mut offset, 8)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            inode.xattr = xattr_index(cursor.u32()?);
        }
        _ => return Err(SquashfsError::InvalidInodeType(inode_type)),
    }
    Ok(inode)
}

/// A 3.x inode: a 12-byte bit-packed header (type in 4 bits, mode in 12, uid
/// and gid indexes in 8 each), then whole fields per type. Types run 1..=9,
/// there are no xattrs, data block sizes are still 32-bit words, and the
/// extended directory packs its file size, offset and start block into
/// unaligned bit-fields. Trailing directory-index entries of a type 8 inode
/// are not consumed: inodes are only ever read by reference.
fn read_inode_v3(
    reader: &mut MetaReader<'_>,
    inode_table_start: u64,
    block_size: u32,
    reference: u64,
    inode_count: u32,
) -> Result<Inode, SquashfsError> {
    let (mut position, mut offset) = inode_position(reader, inode_table_start, reference)?;
    let endian = reader.endian;
    let malformed = || SquashfsError::Malformed("inode fields run past the metadata block");

    let header = reader.read_vec(&mut position, &mut offset, LEGACY_BASE_INODE_SIZE)?;
    let inode_type = bits_u32(&header, 0, 4, endian).ok_or_else(malformed)? as u16;
    let mode = bits_u32(&header, 4, 12, endian).ok_or_else(malformed)? as u16;
    let uid_index = bits_u32(&header, 16, 8, endian).ok_or_else(malformed)? as u16;
    let gid_index = bits_u32(&header, 24, 8, endian).ok_or_else(malformed)? as u16;
    let mtime = bits_u32(&header, 32, 32, endian).ok_or_else(malformed)?;
    let number = bits_u32(&header, 64, 32, endian).ok_or_else(malformed)?;
    if !(1..=9).contains(&inode_type) {
        return Err(SquashfsError::InvalidInodeType(inode_type));
    }
    if number == 0 || number > inode_count {
        return Err(SquashfsError::Malformed("inode number is out of range"));
    }
    let kind =
        InodeKind::from_type(inode_type).ok_or(SquashfsError::InvalidInodeType(inode_type))?;

    let mut inode = Inode {
        kind,
        mode,
        uid_index,
        gid_index,
        mtime,
        number,
        size: 0,
        links: 1,
        sparse: 0,
        xattr: None,
        file: None,
        directory: None,
        symlink: None,
        device: None,
    };

    // Bit offsets below are relative to the fields after the 12-byte header.
    match inode_type {
        1 => {
            let raw = reader.read_vec(&mut position, &mut offset, 16)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let file_size = u64::from(bits_u32(&raw, 32, 19, endian).ok_or_else(malformed)?);
            let dir_offset = bits_u32(&raw, 51, 13, endian).ok_or_else(malformed)? as u16;
            let start_block = read_u32(&raw, 8, endian).ok_or_else(malformed)?;
            inode.size = file_size;
            inode.directory = Some(DirData {
                start_block,
                offset: dir_offset,
                size: file_size,
            });
        }
        8 => {
            let raw = reader.read_vec(&mut position, &mut offset, 19)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let file_size = u64::from(bits_u32(&raw, 32, 27, endian).ok_or_else(malformed)?);
            let dir_offset = bits_u32(&raw, 59, 13, endian).ok_or_else(malformed)? as u16;
            let start_block = bits_u32(&raw, 72, 32, endian).ok_or_else(malformed)?;
            inode.size = file_size;
            inode.directory = Some(DirData {
                start_block,
                offset: dir_offset,
                size: file_size,
            });
        }
        2 => {
            let raw = reader.read_vec(&mut position, &mut offset, 20)?;
            let mut cursor = Cursor::new(&raw, endian);
            let start_block = cursor.u64()?;
            let fragment = cursor.u32()?;
            let fragment_offset = cursor.u32()?;
            let file_size = u64::from(cursor.u32()?);
            inode.size = file_size;
            let block_sizes = read_block_sizes(
                reader,
                &mut position,
                &mut offset,
                file_size,
                fragment,
                block_size,
            )?;
            inode.file = Some(FileData {
                start_block,
                fragment,
                fragment_offset,
                block_sizes,
            });
        }
        9 => {
            let raw = reader.read_vec(&mut position, &mut offset, 28)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let start_block = cursor.u64()?;
            let fragment = cursor.u32()?;
            let fragment_offset = cursor.u32()?;
            let file_size = cursor.u64()?;
            inode.size = file_size;
            let block_sizes = read_block_sizes(
                reader,
                &mut position,
                &mut offset,
                file_size,
                fragment,
                block_size,
            )?;
            inode.file = Some(FileData {
                start_block,
                fragment,
                fragment_offset,
                block_sizes,
            });
        }
        3 => {
            let raw = reader.read_vec(&mut position, &mut offset, 6)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            let symlink_size = u32::from(cursor.u16()?);
            if symlink_size > MAX_SYMLINK_SIZE {
                return Err(SquashfsError::Malformed("symlink target is too long"));
            }
            let target = reader.read_vec(
                &mut position,
                &mut offset,
                usize::try_from(symlink_size)
                    .map_err(|_| SquashfsError::Malformed("symlink target is too long"))?,
            )?;
            inode.size = u64::from(symlink_size);
            inode.symlink = Some(String::from_utf8_lossy(&target).into_owned());
        }
        4 | 5 => {
            let raw = reader.read_vec(&mut position, &mut offset, 6)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
            inode.device = Some(u32::from(cursor.u16()?));
        }
        6 | 7 => {
            let raw = reader.read_vec(&mut position, &mut offset, 4)?;
            let mut cursor = Cursor::new(&raw, endian);
            inode.links = cursor.u32()?;
        }
        _ => return Err(SquashfsError::InvalidInodeType(inode_type)),
    }
    Ok(inode)
}

// ---------------------------------------------------------------------------
// Metadata blocks
// ---------------------------------------------------------------------------

/// One decompressed metadata block and where the next one starts.
struct CachedBlock {
    data: Vec<u8>,
    next: usize,
}

/// Reads a metadata stream. Positions are byte offsets in the image, exactly
/// as the inode references and table indexes record them.
struct MetaReader<'a> {
    image: &'a [u8],
    endian: Endian,
    /// First byte past the filesystem, from `bytes_used`.
    limit: usize,
    compression: u16,
    cache: BTreeMap<usize, CachedBlock>,
}

impl<'a> MetaReader<'a> {
    fn new(image: &'a [u8], endian: Endian, limit: usize, compression: u16) -> Self {
        Self {
            image,
            endian,
            limit,
            compression,
            cache: BTreeMap::new(),
        }
    }

    /// Read one metadata block header and its (decompressed) payload.
    fn load(&self, position: usize) -> Result<CachedBlock, SquashfsError> {
        let header = read_u16(self.image, position, self.endian)
            .ok_or(SquashfsError::TruncatedMetadata { position })?;
        let stored = usize::from(header & !METADATA_UNCOMPRESSED);
        if stored == 0 || stored > METADATA_SIZE {
            return Err(SquashfsError::Malformed(
                "metadata block size is out of range",
            ));
        }
        let start = position
            .checked_add(2)
            .ok_or(SquashfsError::TruncatedMetadata { position })?;
        let end = start
            .checked_add(stored)
            .ok_or(SquashfsError::TruncatedMetadata { position })?;
        if end > self.limit || end > self.image.len() {
            return Err(SquashfsError::TruncatedMetadata { position });
        }
        let raw = &self.image[start..end];
        let data = if header & METADATA_UNCOMPRESSED != 0 {
            raw.to_vec()
        } else {
            decompress_block(self.compression, raw, METADATA_SIZE)?
        };
        if data.is_empty() || data.len() > METADATA_SIZE {
            return Err(SquashfsError::Malformed(
                "metadata block decompressed out of range",
            ));
        }
        Ok(CachedBlock { data, next: end })
    }

    /// Read `output.len()` bytes from `<position, offset>`, crossing metadata
    /// blocks as needed and advancing both.
    fn read(
        &mut self,
        position: &mut usize,
        offset: &mut usize,
        output: &mut [u8],
    ) -> Result<(), SquashfsError> {
        let mut done = 0usize;
        while done < output.len() {
            if !self.cache.contains_key(position) {
                let block = self.load(*position)?;
                self.cache.insert(*position, block);
            }
            let block = &self.cache[position];
            if *offset >= block.data.len() {
                return Err(SquashfsError::Malformed("metadata offset past the block"));
            }
            let take = (block.data.len() - *offset).min(output.len() - done);
            output[done..done + take].copy_from_slice(&block.data[*offset..*offset + take]);
            *offset += take;
            done += take;
            if *offset == block.data.len() {
                *position = block.next;
                *offset = 0;
            }
        }
        Ok(())
    }

    fn read_vec(
        &mut self,
        position: &mut usize,
        offset: &mut usize,
        length: usize,
    ) -> Result<Vec<u8>, SquashfsError> {
        let mut output = vec![0u8; length];
        self.read(position, offset, &mut output)?;
        Ok(output)
    }
}

/// Compression ids this reader decodes: gzip/zlib, lzma, lzo, xz, lz4 and
/// zstd.
fn supported_compression(id: u16) -> bool {
    matches!(id, GZIP_COMPRESSION | 2 | 3 | 4 | 5 | 6)
}

/// Decompress one data or metadata block with the image's compressor.
fn decompress_block(compression: u16, data: &[u8], limit: usize) -> Result<Vec<u8>, SquashfsError> {
    use crate::compress::{
        CompressError, Compression, decompress_as, decompress_lz4_block, decompress_lzo,
    };
    let result = match compression {
        GZIP_COMPRESSION => return zlib_block(data, limit),
        2 => decompress_as(Compression::Lzma, data, limit),
        3 => decompress_lzo(data, limit),
        4 => decompress_as(Compression::Xz, data, limit),
        5 => decompress_lz4_block(data, limit),
        6 => decompress_as(Compression::Zstd, data, limit),
        other => return Err(SquashfsError::UnsupportedCompression(other)),
    };
    result.map_err(|error| match error {
        CompressError::Limit => SquashfsError::Malformed("block decompressed out of range"),
        CompressError::Truncated => SquashfsError::Malformed("compressed block is truncated"),
        _ => SquashfsError::Malformed("compressed block is corrupt"),
    })
}

/// Decompress one zlib-wrapped block, refusing to produce more than `limit`
/// bytes and verifying the Adler-32 trailer.
fn zlib_block(data: &[u8], limit: usize) -> Result<Vec<u8>, SquashfsError> {
    let (cmf, flg) = match data {
        [cmf, flg, ..] => (*cmf, *flg),
        _ => return Err(SquashfsError::Malformed("zlib stream is too short")),
    };
    if cmf & 0x0f != 8
        || cmf >> 4 > 7
        || (u16::from(cmf) << 8 | u16::from(flg)) % 31 != 0
        || flg & 0x20 != 0
    {
        return Err(SquashfsError::Malformed("invalid zlib header"));
    }
    if data.len() < 6 {
        return Err(SquashfsError::Malformed("zlib stream is too short"));
    }
    let body = data
        .get(2..data.len() - 4)
        .ok_or(SquashfsError::Malformed("zlib stream is too short"))?;
    let output = inflate::inflate_with_limit(body, limit).map_err(SquashfsError::Inflate)?;
    let expected = read_u32(data, data.len() - 4, Endian::Big)
        .ok_or(SquashfsError::Malformed("zlib stream is too short"))?;
    let actual = adler32(&output);
    if expected != actual {
        return Err(SquashfsError::Malformed("zlib Adler-32 mismatch"));
    }
    Ok(output)
}

/// Reads fixed-size inode fields out of an already loaded metadata buffer.
struct Cursor<'r> {
    bytes: &'r [u8],
    position: usize,
    endian: Endian,
}

impl<'r> Cursor<'r> {
    fn new(bytes: &'r [u8], endian: Endian) -> Self {
        Self {
            bytes,
            position: 0,
            endian,
        }
    }

    fn take(&mut self, length: usize) -> Result<&'r [u8], SquashfsError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(SquashfsError::Malformed("inode field length overflows"))?;
        let bytes = self.bytes;
        let field = bytes
            .get(self.position..end)
            .ok_or(SquashfsError::Malformed(
                "inode fields run past the metadata block",
            ))?;
        self.position = end;
        Ok(field)
    }

    fn u16(&mut self) -> Result<u16, SquashfsError> {
        let field = self.take(2)?;
        read_u16(field, 0, self.endian).ok_or(SquashfsError::Malformed("short inode field"))
    }

    fn i16(&mut self) -> Result<i16, SquashfsError> {
        let field = self.take(2)?;
        read_i16(field, 0, self.endian).ok_or(SquashfsError::Malformed("short inode field"))
    }

    fn u32(&mut self) -> Result<u32, SquashfsError> {
        let field = self.take(4)?;
        read_u32(field, 0, self.endian).ok_or(SquashfsError::Malformed("short inode field"))
    }

    fn u64(&mut self) -> Result<u64, SquashfsError> {
        let field = self.take(8)?;
        read_u64(field, 0, self.endian).ok_or(SquashfsError::Malformed("short inode field"))
    }
}

// ---------------------------------------------------------------------------
// Lookup tables
// ---------------------------------------------------------------------------

/// One entry of the fragment table.
struct Fragment {
    start_block: u64,
    size: u32,
}

/// Metadata block a lookup table entry points at.
fn table_block(
    image: &[u8],
    table_start: u64,
    index: usize,
    endian: Endian,
) -> Result<u64, SquashfsError> {
    let position = usize::try_from(table_start)
        .ok()
        .and_then(|start| {
            index
                .checked_mul(8)
                .and_then(|bytes| start.checked_add(bytes))
        })
        .ok_or(SquashfsError::Malformed(
            "lookup table index is out of bounds",
        ))?;
    read_u64(image, position, endian).ok_or(SquashfsError::Malformed(
        "lookup table index is out of bounds",
    ))
}

fn read_ids(
    image: &[u8],
    superblock: &Superblock,
    endian: Endian,
) -> Result<Vec<u32>, SquashfsError> {
    let count = usize::from(superblock.id_count);
    if count == 0 {
        return Err(SquashfsError::InvalidSuperblock("the id table is empty"));
    }
    let limit = superblock.limit(image.len());
    let mut reader = MetaReader::new(image, endian, limit, superblock.compression);
    let mut ids = Vec::with_capacity(count);
    for id in 0..count {
        let byte = id * 4;
        let block = table_block(
            image,
            superblock.id_table_start,
            byte / METADATA_SIZE,
            endian,
        )?;
        let mut position = usize::try_from(block)
            .map_err(|_| SquashfsError::Malformed("id table block is out of bounds"))?;
        let mut offset = byte % METADATA_SIZE;
        let raw = reader.read_vec(&mut position, &mut offset, 4)?;
        ids.push(
            read_u32(&raw, 0, endian).ok_or(SquashfsError::Malformed("id entry is truncated"))?,
        );
    }
    Ok(ids)
}

/// The uid and gid lookup tables. In a 4.0 image both indexes address the
/// one combined table, kept in `uids`; in a 3.x image they address the two
/// plain arrays separately.
struct IdTables {
    uids: Vec<u32>,
    gids: Vec<u32>,
}

impl IdTables {
    fn resolve(
        &self,
        format: Format,
        uid_index: u16,
        gid_index: u16,
    ) -> Result<(u32, u32), SquashfsError> {
        let uid = self
            .uids
            .get(usize::from(uid_index))
            .copied()
            .ok_or(SquashfsError::Malformed("uid index is out of range"))?;
        let gid = match format {
            Format::V4 => self
                .uids
                .get(usize::from(gid_index))
                .copied()
                .ok_or(SquashfsError::Malformed("gid index is out of range"))?,
            Format::V3 => {
                if gid_index == LEGACY_GID_SAME_AS_UID {
                    uid
                } else {
                    self.gids
                        .get(usize::from(gid_index))
                        .copied()
                        .ok_or(SquashfsError::Malformed("gid index is out of range"))?
                }
            }
        };
        Ok((uid, gid))
    }
}

/// One plain, uncompressed id array of a 3.x image.
fn read_plain_ids(
    image: &[u8],
    start: u64,
    count: u16,
    endian: Endian,
) -> Result<Vec<u32>, SquashfsError> {
    let start = usize::try_from(start)
        .map_err(|_| SquashfsError::InvalidSuperblock("the id table is out of bounds"))?;
    let bytes = usize::from(count) * 4;
    let end = start
        .checked_add(bytes)
        .ok_or(SquashfsError::InvalidSuperblock(
            "the id table is out of bounds",
        ))?;
    let raw = image
        .get(start..end)
        .ok_or(SquashfsError::InvalidSuperblock(
            "the id table is out of bounds",
        ))?;
    (0..usize::from(count))
        .map(|index| {
            read_u32(raw, index * 4, endian).ok_or(SquashfsError::InvalidSuperblock(
                "the id table is truncated",
            ))
        })
        .collect()
}

fn read_id_tables(
    image: &[u8],
    superblock: &Superblock,
    endian: Endian,
) -> Result<IdTables, SquashfsError> {
    match superblock.format() {
        Format::V4 => Ok(IdTables {
            uids: read_ids(image, superblock, endian)?,
            gids: Vec::new(),
        }),
        Format::V3 => {
            let ids = superblock.legacy_ids;
            Ok(IdTables {
                uids: read_plain_ids(image, ids.uid_start, ids.uid_count, endian)?,
                gids: if ids.gid_count == 0 {
                    Vec::new()
                } else {
                    read_plain_ids(image, ids.gid_start, ids.gid_count, endian)?
                },
            })
        }
    }
}

fn read_fragments(
    image: &[u8],
    superblock: &Superblock,
    endian: Endian,
) -> Result<Vec<Fragment>, SquashfsError> {
    let count = usize::try_from(superblock.fragment_count)
        .map_err(|_| SquashfsError::Malformed("fragment count is too large"))?;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_FRAGMENTS {
        return Err(SquashfsError::Malformed("fragment count exceeds the cap"));
    }
    if superblock.fragment_table_start == INVALID_TABLE
        || superblock.fragment_table_start >= superblock.bytes_used
    {
        return Err(SquashfsError::InvalidSuperblock(
            "the fragment table is missing or out of bounds",
        ));
    }
    let limit = superblock.limit(image.len());
    let mut reader = MetaReader::new(image, endian, limit, superblock.compression);
    let mut fragments = Vec::with_capacity(count);
    for fragment in 0..count {
        let byte = fragment * 16;
        let block = table_block(
            image,
            superblock.fragment_table_start,
            byte / METADATA_SIZE,
            endian,
        )?;
        let mut position = usize::try_from(block)
            .map_err(|_| SquashfsError::Malformed("fragment table block is out of bounds"))?;
        let mut offset = byte % METADATA_SIZE;
        let raw = reader.read_vec(&mut position, &mut offset, 16)?;
        let start_block = read_u64(&raw, 0, endian)
            .ok_or(SquashfsError::Malformed("fragment entry is truncated"))?;
        let size = read_u32(&raw, 8, endian)
            .ok_or(SquashfsError::Malformed("fragment entry is truncated"))?;
        if size >> 25 != 0 {
            return Err(SquashfsError::Malformed("invalid fragment block size"));
        }
        fragments.push(Fragment { start_block, size });
    }
    Ok(fragments)
}

// ---------------------------------------------------------------------------
// Extended attributes
// ---------------------------------------------------------------------------

/// One entry of the xattr id table: where an inode's xattrs live.
struct XattrId {
    /// Metadata reference: block offset in the upper 48 bits and byte offset
    /// in the lower 16, relative to the xattr table start.
    reference: u64,
    count: u32,
    /// On-disk xattr bytes as mksquashfs accounts them; sanity-checked only.
    size: u32,
}

/// The xattr id table of an image, empty when the image has no xattrs.
struct XattrTable {
    /// First xattr data metadata block.
    data_start: u64,
    ids: Vec<XattrId>,
}

impl XattrTable {
    fn empty() -> Self {
        Self {
            data_start: 0,
            ids: Vec::new(),
        }
    }

    /// Image position and in-block offset of a metadata reference into the
    /// xattr data stream.
    fn locate(&self, reference: u64, limit: usize) -> Result<(usize, usize), SquashfsError> {
        let offset = usize::try_from(reference & 0xffff)
            .map_err(|_| SquashfsError::InvalidXattr("xattr reference offset is out of range"))?;
        if offset >= METADATA_SIZE {
            return Err(SquashfsError::InvalidXattr(
                "xattr reference offset is out of range",
            ));
        }
        let position = self
            .data_start
            .checked_add(reference >> 16)
            .and_then(|position| usize::try_from(position).ok())
            .ok_or(SquashfsError::InvalidXattr(
                "xattr reference is out of bounds",
            ))?;
        if position >= limit {
            return Err(SquashfsError::InvalidXattr(
                "xattr reference is out of bounds",
            ));
        }
        Ok((position, offset))
    }

    /// The xattrs of one inode, by xattr id.
    fn read_for(
        &self,
        image: &[u8],
        endian: Endian,
        compression: u16,
        limit: usize,
        index: u32,
    ) -> Result<Vec<Xattr>, SquashfsError> {
        let id = usize::try_from(index)
            .ok()
            .and_then(|index| self.ids.get(index))
            .ok_or(SquashfsError::InvalidXattr("xattr id is out of range"))?;
        if id.count > MAX_XATTR_ENTRIES {
            return Err(SquashfsError::InvalidXattr("xattr count exceeds the cap"));
        }
        if u64::from(id.size) > MAX_XATTR_BYTES as u64 {
            return Err(SquashfsError::InvalidXattr("xattr size exceeds the cap"));
        }
        let (mut position, mut offset) = self.locate(id.reference, limit)?;
        let mut reader = MetaReader::new(image, endian, limit, compression);
        let mut xattrs = Vec::new();
        let mut total = 0usize;
        for _ in 0..id.count {
            let header = reader.read_vec(&mut position, &mut offset, 4)?;
            let kind = read_u16(&header, 0, endian)
                .ok_or(SquashfsError::InvalidXattr("xattr entry is truncated"))?;
            let name_len = usize::from(
                read_u16(&header, 2, endian)
                    .ok_or(SquashfsError::InvalidXattr("xattr entry is truncated"))?,
            );
            if name_len == 0 || name_len > MAX_XATTR_NAME {
                return Err(SquashfsError::InvalidXattr("xattr name is out of range"));
            }
            let name = reader.read_vec(&mut position, &mut offset, name_len)?;
            let raw = reader.read_vec(&mut position, &mut offset, 4)?;
            let value_len = usize::try_from(read_u32(&raw, 0, endian).ok_or(
                SquashfsError::InvalidXattr("xattr value header is truncated"),
            )?)
            .map_err(|_| SquashfsError::InvalidXattr("xattr value is out of range"))?;
            let value = if kind & XATTR_VALUE_OOL != 0 {
                let raw = reader.read_vec(&mut position, &mut offset, 8)?;
                let reference = read_u64(&raw, 0, endian)
                    .ok_or(SquashfsError::InvalidXattr("xattr reference is truncated"))?;
                let (mut target_position, mut target_offset) = self.locate(reference, limit)?;
                let raw = reader.read_vec(&mut target_position, &mut target_offset, 4)?;
                let target_len = usize::try_from(read_u32(&raw, 0, endian).ok_or(
                    SquashfsError::InvalidXattr("xattr value header is truncated"),
                )?)
                .map_err(|_| SquashfsError::InvalidXattr("xattr value is out of range"))?;
                if target_len > MAX_XATTR_VALUE {
                    return Err(SquashfsError::InvalidXattr("xattr value exceeds the cap"));
                }
                reader.read_vec(&mut target_position, &mut target_offset, target_len)?
            } else {
                if value_len > MAX_XATTR_VALUE {
                    return Err(SquashfsError::InvalidXattr("xattr value exceeds the cap"));
                }
                reader.read_vec(&mut position, &mut offset, value_len)?
            };
            total = total
                .checked_add(name_len)
                .and_then(|total| total.checked_add(value.len()))
                .ok_or(SquashfsError::InvalidXattr("xattr data overflows"))?;
            if total > MAX_XATTR_BYTES {
                return Err(SquashfsError::InvalidXattr("xattr data exceeds the cap"));
            }
            let prefix = XATTR_PREFIXES
                .get(usize::from(kind & XATTR_PREFIX_MASK))
                .copied()
                .unwrap_or("");
            xattrs.push(Xattr {
                name: format!("{prefix}{}", String::from_utf8_lossy(&name)),
                value,
            });
        }
        Ok(xattrs)
    }
}

/// Read the xattr id index and the id entries' locations.
fn read_xattr_table(
    image: &[u8],
    superblock: &Superblock,
    endian: Endian,
) -> Result<XattrTable, SquashfsError> {
    if superblock.xattr_id_table_start == INVALID_TABLE {
        return Ok(XattrTable::empty());
    }
    let limit = superblock.limit(image.len());
    let table_start = usize::try_from(superblock.xattr_id_table_start)
        .map_err(|_| SquashfsError::InvalidXattr("the xattr table is out of bounds"))?;
    if table_start < SUPERBLOCK_SIZE || table_start >= limit {
        return Err(SquashfsError::InvalidXattr(
            "the xattr table is out of bounds",
        ));
    }
    let header_end = table_start
        .checked_add(16)
        .ok_or(SquashfsError::InvalidXattr(
            "the xattr table is out of bounds",
        ))?;
    let header = image
        .get(table_start..header_end)
        .ok_or(SquashfsError::InvalidXattr(
            "the xattr table header is truncated",
        ))?;
    let data_start = read_u64(header, 0, endian).ok_or(SquashfsError::InvalidXattr(
        "the xattr table header is truncated",
    ))?;
    let count = read_u32(header, 8, endian).ok_or(SquashfsError::InvalidXattr(
        "the xattr table header is truncated",
    ))?;
    if count == 0 {
        return Err(SquashfsError::InvalidXattr("the xattr id table is empty"));
    }
    let count = usize::try_from(count)
        .map_err(|_| SquashfsError::InvalidXattr("the xattr id count is out of range"))?;
    if count > MAX_XATTR_IDS {
        return Err(SquashfsError::InvalidXattr(
            "the xattr id count exceeds the cap",
        ));
    }
    if data_start < SUPERBLOCK_SIZE as u64 || data_start >= superblock.xattr_id_table_start {
        return Err(SquashfsError::InvalidXattr(
            "the xattr data table is out of bounds",
        ));
    }
    // The index array follows the 16-byte header and holds one u64 per
    // metadata block of 16-byte id entries.
    let blocks = count.div_ceil(METADATA_SIZE / 16);
    let index_bytes = blocks
        .checked_mul(8)
        .ok_or(SquashfsError::InvalidXattr("the xattr index is too large"))?;
    let index_end = header_end
        .checked_add(index_bytes)
        .ok_or(SquashfsError::InvalidXattr("the xattr index is too large"))?;
    if index_end > limit {
        return Err(SquashfsError::InvalidXattr(
            "the xattr index runs past the filesystem",
        ));
    }
    let mut reader = MetaReader::new(image, endian, limit, superblock.compression);
    let mut ids = Vec::with_capacity(count);
    for id_index in 0..count {
        let byte = id_index
            .checked_mul(16)
            .ok_or(SquashfsError::InvalidXattr("the xattr id table overflows"))?;
        let block_index = byte / METADATA_SIZE;
        let mut offset = byte % METADATA_SIZE;
        let index_at = header_end
            .checked_add(
                block_index
                    .checked_mul(8)
                    .ok_or(SquashfsError::InvalidXattr("the xattr index overflows"))?,
            )
            .ok_or(SquashfsError::InvalidXattr("the xattr index overflows"))?;
        let block = read_u64(image, index_at, endian)
            .ok_or(SquashfsError::InvalidXattr("the xattr index is truncated"))?;
        if block < data_start || block >= superblock.xattr_id_table_start {
            return Err(SquashfsError::InvalidXattr(
                "an xattr id block is out of bounds",
            ));
        }
        let mut position = usize::try_from(block)
            .map_err(|_| SquashfsError::InvalidXattr("an xattr id block is out of bounds"))?;
        if position >= limit {
            return Err(SquashfsError::InvalidXattr(
                "an xattr id block is out of bounds",
            ));
        }
        let raw = reader.read_vec(&mut position, &mut offset, 16)?;
        let reference = read_u64(&raw, 0, endian)
            .ok_or(SquashfsError::InvalidXattr("xattr id entry is truncated"))?;
        if reference & 0xffff >= METADATA_SIZE as u64 {
            return Err(SquashfsError::InvalidXattr(
                "xattr reference offset is out of range",
            ));
        }
        let count = read_u32(&raw, 8, endian)
            .ok_or(SquashfsError::InvalidXattr("xattr id entry is truncated"))?;
        if count > MAX_XATTR_ENTRIES {
            return Err(SquashfsError::InvalidXattr("xattr count exceeds the cap"));
        }
        let size = read_u32(&raw, 12, endian)
            .ok_or(SquashfsError::InvalidXattr("xattr id entry is truncated"))?;
        ids.push(XattrId {
            reference,
            count,
            size,
        });
    }
    Ok(XattrTable { data_start, ids })
}

// ---------------------------------------------------------------------------
// Tree walk
// ---------------------------------------------------------------------------

struct TreeWalker<'a> {
    reader: MetaReader<'a>,
    inode_table_start: u64,
    directory_table_start: u64,
    block_size: u32,
    root_inode: u64,
    ids: IdTables,
    format: Format,
    inode_count: u32,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    visited: BTreeSet<u64>,
    stopped: bool,
}

impl<'a> TreeWalker<'a> {
    fn new(
        image: &'a [u8],
        superblock: &Superblock,
        endian: Endian,
        ids: IdTables,
        limit: usize,
    ) -> Self {
        Self {
            reader: MetaReader::new(image, endian, limit, superblock.compression),
            inode_table_start: superblock.inode_table_start,
            directory_table_start: superblock.directory_table_start,
            block_size: superblock.block_size,
            root_inode: superblock.root_inode,
            ids,
            format: superblock.format(),
            inode_count: superblock.inode_count,
            entries: Vec::new(),
            index: BTreeMap::new(),
            visited: BTreeSet::new(),
            stopped: false,
        }
    }

    fn walk(&mut self) -> Result<(), SquashfsError> {
        let root = self.root_inode;
        self.visited.insert(root);
        self.visit_directory(root, "/", "/", 0)
    }

    fn push(&mut self, entry: Entry) {
        if self.entries.len() >= MAX_ENTRIES {
            self.stopped = true;
            return;
        }
        let key = normalize_path(&entry.path).to_string();
        if self.index.contains_key(&key) {
            return;
        }
        self.index.insert(key, self.entries.len());
        self.entries.push(entry);
    }

    fn entry_from(
        &self,
        inode: &Inode,
        path: String,
        name: String,
        reference: u64,
    ) -> Result<Entry, SquashfsError> {
        let (uid, gid) = self
            .ids
            .resolve(self.format, inode.uid_index, inode.gid_index)?;
        Ok(Entry {
            path,
            name,
            is_dir: inode.kind == InodeKind::Directory,
            size: inode.size,
            mode: inode.mode,
            mtime: inode.mtime,
            uid,
            gid,
            inode: inode.number,
            links: inode.links,
            kind: inode.kind,
            symlink: inode.symlink.clone(),
            device: inode.device,
            sparse: inode.sparse,
            xattrs: Vec::new(),
            inode_ref: reference,
            xattr_index: inode.xattr.unwrap_or(u32::MAX),
        })
    }

    fn visit_directory(
        &mut self,
        reference: u64,
        path: &str,
        name: &str,
        depth: usize,
    ) -> Result<(), SquashfsError> {
        if depth > MAX_DEPTH || self.stopped {
            return Ok(());
        }
        let inode = read_inode(
            &mut self.reader,
            self.inode_table_start,
            self.block_size,
            reference,
            self.format,
            self.inode_count,
        )?;
        let Some(directory) = inode.directory else {
            return Err(SquashfsError::Malformed(
                "a directory entry references a non-directory inode",
            ));
        };
        let entry = self.entry_from(&inode, path.to_string(), name.to_string(), reference)?;
        self.push(entry);
        self.list_entries(&directory, path, depth)
    }

    fn list_entries(
        &mut self,
        directory: &DirData,
        parent: &str,
        depth: usize,
    ) -> Result<(), SquashfsError> {
        let stored = directory.size.saturating_sub(3).min(MAX_DIRECTORY_BYTES);
        let start = self
            .directory_table_start
            .checked_add(u64::from(directory.start_block))
            .ok_or(SquashfsError::Malformed("directory is out of bounds"))?;
        let mut position = usize::try_from(start)
            .map_err(|_| SquashfsError::Malformed("directory is out of bounds"))?;
        if position >= self.reader.limit {
            return Err(SquashfsError::Malformed("directory is out of bounds"));
        }
        let mut offset = usize::from(directory.offset);
        if offset >= METADATA_SIZE {
            return Err(SquashfsError::Malformed(
                "directory offset is past the metadata block",
            ));
        }
        let endian = self.reader.endian;
        // A 3.x header is 9 bytes (count in one byte) and an entry 5 bytes
        // with its fields bit-packed; the 4.0 sizes are 12 and 8.
        let legacy = self.format == Format::V3;
        let header_size = if legacy { 9 } else { 12 };
        let entry_size = if legacy { 5 } else { 8 };
        let malformed = || SquashfsError::Malformed("directory fields are truncated");
        let mut consumed = 0u64;
        while consumed < stored && !self.stopped {
            if stored - consumed < header_size as u64 {
                return Err(SquashfsError::Malformed(
                    "directory header runs past the directory size",
                ));
            }
            let header = self
                .reader
                .read_vec(&mut position, &mut offset, header_size)?;
            consumed += header_size as u64;
            let (count, start_block, base_inode) = if legacy {
                (
                    bits_u32(&header, 0, 8, endian).ok_or_else(malformed)?,
                    bits_u32(&header, 8, 32, endian).ok_or_else(malformed)?,
                    bits_u32(&header, 40, 32, endian).ok_or_else(malformed)?,
                )
            } else {
                let mut cursor = Cursor::new(&header, endian);
                (cursor.u32()?, cursor.u32()?, cursor.u32()?)
            };
            let entries = count
                .checked_add(1)
                .ok_or(SquashfsError::Malformed("directory header count overflows"))?;
            if entries > MAX_DIR_COUNT {
                return Err(SquashfsError::Malformed(
                    "directory header count exceeds the cap",
                ));
            }
            for _ in 0..entries {
                if self.stopped {
                    break;
                }
                if stored - consumed < entry_size as u64 {
                    return Err(SquashfsError::Malformed(
                        "directory entry runs past the directory size",
                    ));
                }
                let raw = self
                    .reader
                    .read_vec(&mut position, &mut offset, entry_size)?;
                consumed += entry_size as u64;
                let (inode_offset, inode_delta, kind, name_size) = if legacy {
                    (
                        bits_u32(&raw, 0, 13, endian).ok_or_else(malformed)? as u16,
                        bits_u32(&raw, 24, 16, endian).ok_or_else(malformed)? as u16 as i16,
                        bits_u32(&raw, 13, 3, endian).ok_or_else(malformed)? as u16,
                        bits_u32(&raw, 16, 8, endian).ok_or_else(malformed)? as u16,
                    )
                } else {
                    let mut cursor = Cursor::new(&raw, endian);
                    (cursor.u16()?, cursor.i16()?, cursor.u16()?, cursor.u16()?)
                };
                let name_len = usize::from(name_size) + 1;
                if name_len > MAX_NAME_LEN {
                    return Err(SquashfsError::Malformed("file name is too long"));
                }
                if stored - consumed < name_len as u64 {
                    return Err(SquashfsError::Malformed(
                        "file name runs past the directory size",
                    ));
                }
                let raw_name = self.reader.read_vec(&mut position, &mut offset, name_len)?;
                consumed += name_len as u64;
                let _inode_number = i64::from(base_inode) + i64::from(inode_delta);
                if kind > 7 {
                    return Err(SquashfsError::Malformed(
                        "directory entry has an invalid type",
                    ));
                }
                let name = String::from_utf8_lossy(&raw_name).into_owned();
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains('\0')
                {
                    continue;
                }
                let reference = (u64::from(start_block) << 16) | u64::from(inode_offset);
                let inode = read_inode(
                    &mut self.reader,
                    self.inode_table_start,
                    self.block_size,
                    reference,
                    self.format,
                    self.inode_count,
                )?;
                let path = join_path(parent, &name);
                let is_dir = inode.kind == InodeKind::Directory;
                let entry = self.entry_from(&inode, path.clone(), name.clone(), reference)?;
                self.push(entry);
                if is_dir && self.visited.insert(reference) {
                    self.visit_directory(reference, &path, &name, depth + 1)?;
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Public reader
// ---------------------------------------------------------------------------

/// A parsed SquashFS image, in the 4.0 layout or the legacy 3.x one.
pub struct Squashfs<'a> {
    image: &'a [u8],
    endian: Endian,
    superblock: Superblock,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    fragments: Vec<Fragment>,
}

impl<'a> Squashfs<'a> {
    /// Parse the superblock and lookup tables and walk the tree from the root
    /// inode. Fails when the image is not SquashFS 4.0 or 3.0/3.1, uses an
    /// unsupported compressor, or a table it must read is out of bounds.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SquashfsError> {
        let (superblock, endian) = Superblock::parse(bytes)?;
        if !supported_compression(superblock.compression) {
            return Err(SquashfsError::UnsupportedCompression(
                superblock.compression,
            ));
        }
        let limit = superblock.limit(bytes.len());
        let ids = read_id_tables(bytes, &superblock, endian)?;
        let fragments = read_fragments(bytes, &superblock, endian)?;
        let xattr_table = read_xattr_table(bytes, &superblock, endian)?;
        let mut walker = TreeWalker::new(bytes, &superblock, endian, ids, limit);
        walker.walk()?;
        let mut entries = walker.entries;
        for entry in &mut entries {
            if entry.xattr_index != u32::MAX {
                entry.xattrs = xattr_table.read_for(
                    bytes,
                    endian,
                    superblock.compression,
                    limit,
                    entry.xattr_index,
                )?;
            }
        }
        Ok(Self {
            image: bytes,
            endian,
            superblock,
            entries,
            index: walker.index,
            fragments,
        })
    }

    /// The parsed superblock.
    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    /// Every reachable inode, the root directory first, then depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let key = normalize_path(path);
        self.index
            .get(key)
            .and_then(|index| self.entries.get(*index))
    }

    /// The direct children of a directory, with their full metadata.
    pub fn children(&self, path: &str) -> Vec<&Entry> {
        let key = normalize_path(path);
        let parent = if key.is_empty() {
            "/".to_string()
        } else {
            format!("/{key}")
        };
        let parent = parent.as_str();
        self.entries
            .iter()
            .filter(|entry| entry.path != parent && parent_of(&entry.path) == parent)
            .collect()
    }

    /// Groups of entries that share one inode, one group per hard-linked
    /// inode. A single entry per inode is left out.
    pub fn hard_links(&self) -> Vec<Vec<&Entry>> {
        let mut groups: BTreeMap<u32, Vec<&Entry>> = BTreeMap::new();
        for entry in &self.entries {
            groups.entry(entry.inode).or_default().push(entry);
        }
        groups
            .into_values()
            .filter(|group| group.len() > 1)
            .collect()
    }

    /// Every entry of the fragment lookup table.
    pub fn fragments(&self) -> Vec<FragmentInfo> {
        self.fragments
            .iter()
            .map(|fragment| FragmentInfo {
                start_block: fragment.start_block,
                stored_size: fragment.size & DATA_SIZE_MASK,
                uncompressed: fragment.size & DATA_UNCOMPRESSED != 0,
            })
            .collect()
    }

    /// The decompressed bytes of one fragment block, by table index.
    pub fn read_fragment(&self, index: usize) -> Option<Vec<u8>> {
        let fragment = self.fragments.get(index)?;
        let position = usize::try_from(fragment.start_block).ok()?;
        let block_size = usize::try_from(self.superblock.block_size).ok()?;
        self.data_block(position, fragment.size, block_size)
    }

    /// The contents of a file entry, or `None` when the entry is not a
    /// regular file, is too large, or a block is out of bounds. A symlink
    /// yields its target.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        match entry.kind {
            InodeKind::Directory
            | InodeKind::BlockDevice
            | InodeKind::CharDevice
            | InodeKind::Fifo
            | InodeKind::Socket => None,
            InodeKind::Symlink => entry
                .symlink
                .as_ref()
                .map(|target| target.as_bytes().to_vec()),
            InodeKind::File => self.read_regular_file(entry),
        }
    }

    /// The compressor the image uses, by name.
    pub fn compression_name(&self) -> &'static str {
        compression_name(self.superblock.compression)
    }

    /// The bytes at a data block position, bounded by `bytes_used`.
    fn data_at(&self, position: usize, stored: usize) -> Option<&'a [u8]> {
        let end = position.checked_add(stored)?;
        let limit = self.superblock.limit(self.image.len());
        if end > limit {
            return None;
        }
        let image = self.image;
        image.get(position..end)
    }

    /// Decompress one data block (file block or fragment) with the
    /// compressor the image uses.
    fn data_block(&self, position: usize, raw: u32, block_size: usize) -> Option<Vec<u8>> {
        if raw >> 25 != 0 {
            return None;
        }
        let stored = usize::try_from(raw & DATA_SIZE_MASK).ok()?;
        if stored == 0 || stored > block_size {
            return None;
        }
        let data = self.data_at(position, stored)?;
        if raw & DATA_UNCOMPRESSED != 0 {
            Some(data.to_vec())
        } else {
            decompress_block(self.superblock.compression, data, block_size).ok()
        }
    }

    fn read_regular_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.size > MAX_FILE_SIZE {
            return None;
        }
        let limit = self.superblock.limit(self.image.len());
        let mut reader =
            MetaReader::new(self.image, self.endian, limit, self.superblock.compression);
        let inode = read_inode(
            &mut reader,
            self.superblock.inode_table_start,
            self.superblock.block_size,
            entry.inode_ref,
            self.superblock.format(),
            self.superblock.inode_count,
        )
        .ok()?;
        let file = inode.file?;
        let file_size = usize::try_from(inode.size).ok()?;
        if inode.size > MAX_FILE_SIZE {
            return None;
        }
        let block_size = usize::try_from(self.superblock.block_size).ok()?;
        let mut position = usize::try_from(file.start_block).ok()?;
        let mut output = Vec::with_capacity(file_size.min(64 * 1024));

        for &raw in &file.block_sizes {
            if output.len() >= file_size {
                break;
            }
            let expected = (file_size - output.len()).min(block_size);
            if raw == 0 {
                // A sparse block is a hole and occupies no image bytes.
                output.resize(output.len() + expected, 0);
                continue;
            }
            let block = self.data_block(position, raw, block_size)?;
            if block.len() < expected {
                return None;
            }
            output.extend_from_slice(&block[..expected]);
            position = position.checked_add(usize::try_from(raw & DATA_SIZE_MASK).ok()?)?;
        }

        let remaining = file_size.checked_sub(output.len())?;
        if remaining > 0 {
            if file.fragment == INVALID_FRAGMENT {
                return None;
            }
            let fragment = self.fragments.get(usize::try_from(file.fragment).ok()?)?;
            let position = usize::try_from(fragment.start_block).ok()?;
            let block = self.data_block(position, fragment.size, block_size)?;
            let offset = usize::try_from(file.fragment_offset).ok()?;
            let end = offset.checked_add(remaining)?;
            output.extend_from_slice(block.get(offset..end)?);
        }
        (output.len() == file_size).then_some(output)
    }
}
