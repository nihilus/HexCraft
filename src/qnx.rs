//! QNX4 and QNX6 filesystem parsing.
//!
//! [`Qnx::parse`] detects either filesystem in an in-memory image, walks its
//! directory tree once and exposes it through one API: [`Qnx::version`],
//! [`Qnx::volume_info`], [`Qnx::entries`], [`Qnx::by_path`] and
//! [`Qnx::read_file`].
//!
//! QNX4 is the 512-byte-block, extent-based filesystem shared by QNX 4 and
//! Neutrino's `fs-qnx4.so`. Its root block at offset 512 holds the root
//! directory inode followed by the `.inodes`, `.boot` and `.altboot` inodes;
//! directory entries are 64-byte inode records (an entry either embeds the
//! inode or is a link record naming one), and file data is a first extent plus
//! a chain of extent blocks signed `IamXblk`. A volume is recognised either by
//! the `0x00011954` signature at the start of that block or, as native
//! volumes do, by the root inode named `/`. Inode numbers are indexes of
//! 64-byte records from the start of the image, so the root inode is 8.
//!
//! QNX6 is the Power-Safe filesystem of QNX Neutrino 6.4 and later. Its
//! 512-byte superblock sits at offset 0x2000 (there are two copies, and the
//! higher serial number is active). Root nodes address the inode table, the
//! allocation bitmap and the long-filename table through up to five levels of
//! indirect blocks; inodes are 128 bytes with 16 direct block pointers.
//! Either byte order may be recorded; the magic says which. Block sizes run
//! to 32768 bytes, with the data area padded so block 0 stays aligned (it
//! starts at 0x3000 up to a 4096-byte block). An unused block pointer inside
//! a file's size is a sparse hole and reads as zeros.
//!
//! Every on-disk value is treated as untrusted. Block, inode and byte offsets
//! are bounds-checked, recursion depth, entry counts, directory bytes, extent
//! counts and file sizes are capped, and a truncated or hostile image yields
//! an error or a skipped entry, never a panic.
//!
//! File data is exposed as merged extents ([`Qnx::extents`]) and as offset
//! ranges ([`Qnx::read_range`]); inode records that are no longer allocated are
//! listed by [`Qnx::deleted_inodes`], with best-effort reads by
//! [`Qnx::read_deleted`].

use std::collections::BTreeSet;
use std::fmt;

// ---------------------------------------------------------------------------
// Caps for hostile or corrupt images
// ---------------------------------------------------------------------------

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 64;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Upper bound for one file, so a corrupt size cannot exhaust memory.
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
/// Bytes of one directory read before parsing.
const MAX_DIRECTORY_BYTES: usize = 16 * 1024 * 1024;
/// Extents a single file may be split into.
const MAX_EXTENTS: usize = 65_536;
/// Extent blocks one QNX4 chain walk may follow.
const MAX_EXTENT_CHAIN: usize = 4096;
/// Indirect levels a QNX6 root node or inode may use.
const MAX_ROOT_LEVELS: u8 = 5;
/// QNX6 inode records examined while looking for deleted inodes.
const MAX_INODES_SCANNED: u64 = 1_000_000;
/// Deleted inodes collected.
const MAX_DELETED_INODES: usize = 10_000;
/// QNX4 inode-table blocks scanned for deleted records.
const MAX_INODE_SCAN_BLOCKS: u64 = 8192;

// ---------------------------------------------------------------------------
// QNX4 on-disk constants
// ---------------------------------------------------------------------------

const QNX4_BLOCK_SIZE: usize = 512;
/// The root block is 512-byte block 1.
const QNX4_SUPERBLOCK: usize = QNX4_BLOCK_SIZE;
/// Signature some images carry at the start of the root block.
const QNX4_MAGIC: u32 = 0x0001_1954;
const QNX4_INODE_SIZE: usize = 64;
const QNX4_INODES_PER_BLOCK: usize = QNX4_BLOCK_SIZE / QNX4_INODE_SIZE;
/// Inode number of the root directory: block 1, slot 0.
const QNX4_ROOT_INO: u32 = 8;
const QNX4_SHORT_NAME_MAX: usize = 16;
const QNX4_NAME_MAX: usize = 48;
/// Extent descriptors in one extent block.
const QNX4_XBLK_EXTENTS: usize = 60;
/// Offset of the `IamXblk` signature in an extent block.
const QNX4_XBLK_SIGNATURE: usize = 496;
const QNX4_FILE_USED: u8 = 0x01;
const QNX4_FILE_LINK: u8 = 0x08;
/// Version the Linux QNX4 driver reports.
const QNX4_VERSION: u32 = 4;
/// Volume label inside the root block, after the inode records.
const QNX4_LABEL_OFFSET: usize = 0x1C0;
const QNX4_LABEL_SIZE: usize = 48;

// ---------------------------------------------------------------------------
// QNX6 on-disk constants
// ---------------------------------------------------------------------------

/// The boot block preceding the superblocks.
const QNX6_BOOTBLOCK_SIZE: usize = 0x2000;
/// First superblock, after the boot block.
const QNX6_SUPERBLOCK: usize = QNX6_BOOTBLOCK_SIZE;
const QNX6_SUPERBLOCK_SIZE: usize = 512;
/// Space reserved for each superblock.
const QNX6_SUPERBLOCK_AREA: usize = 0x1000;
/// First filesystem block for block sizes up to 4096 bytes. Larger blocks
/// pad the data area so block 0 stays block-aligned (`QNX6FS_DATA_START`).
fn qnx6_data_start(block_size: u32) -> usize {
    let min = QNX6_BOOTBLOCK_SIZE + QNX6_SUPERBLOCK_AREA;
    let block = block_size as usize;
    if block <= 0x1000 {
        min
    } else {
        min + block.saturating_sub(min).max(min.saturating_sub(block))
    }
}
const QNX6_MAGIC: u32 = 0x6819_1122;
const QNX6_INODE_SIZE: usize = 128;
const QNX6_DIR_ENTRY_SIZE: usize = 32;
const QNX6_SHORT_NAME_MAX: usize = 27;
const QNX6_LONG_NAME_MAX: usize = 510;
const QNX6_NO_DIRECT_POINTERS: usize = 16;
/// An unused QNX6 block pointer.
const QNX6_PTR_UNUSED: u32 = u32::MAX;
/// Inode number of the root directory.
const QNX6_ROOT_INO: u32 = 1;

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;

/// QNX6 inode `i_flags` bit marking a record in use; a record without it is
/// free (deleted), whatever other bits survive.
const QNX6_INO_USED: u8 = 0x01;
/// [`Extent::offset`] of a sparse hole: no image bytes, reads as zeros.
const HOLE_OFFSET: u64 = u64::MAX;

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

/// A QNX6 field in the volume's byte order (the superblock magic says which).
fn rd_u16(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if big_endian {
        u16::from_be_bytes(raw)
    } else {
        u16::from_le_bytes(raw)
    })
}

fn rd_u32(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if big_endian {
        u32::from_be_bytes(raw)
    } else {
        u32::from_le_bytes(raw)
    })
}

fn rd_u64(bytes: &[u8], offset: usize, big_endian: bool) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let raw: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(if big_endian {
        u64::from_be_bytes(raw)
    } else {
        u64::from_le_bytes(raw)
    })
}

fn slice_at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    bytes.get(offset..end)
}

/// A fixed-width on-disk string, cut at the first NUL.
fn fixed_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() || parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn normalize_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// A timestamp, or `None` when the field is zero ("not set").
fn timestamp(value: u32) -> Option<u32> {
    (value != 0).then_some(value)
}

/// CRC-32 as QNX6 records it: polynomial 0x04C11DB7, MSB first, initial 0.
fn crc32_be(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// Errors and the unified API
// ---------------------------------------------------------------------------

/// Why an image could not be parsed as a QNX filesystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QnxError {
    /// The image ends before a superblock is complete.
    TooShort,
    /// Neither a QNX4 nor a QNX6 signature was found.
    BadMagic,
    /// A superblock or the structure it points at is malformed.
    InvalidSuperblock,
    /// The QNX6 block size is not a power of two in 512..=32768.
    InvalidBlockSize,
}

impl fmt::Display for QnxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QnxError::TooShort => write!(formatter, "the image is too short for a QNX superblock"),
            QnxError::BadMagic => write!(formatter, "no QNX4 or QNX6 filesystem signature found"),
            QnxError::InvalidSuperblock => write!(formatter, "invalid QNX superblock"),
            QnxError::InvalidBlockSize => write!(formatter, "invalid QNX6 block size"),
        }
    }
}

impl std::error::Error for QnxError {}

/// The QNX filesystem family a volume belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum QnxKind {
    #[default]
    Qnx4,
    Qnx6,
}

impl QnxKind {
    /// Short display name.
    pub fn label(self) -> &'static str {
        match self {
            QnxKind::Qnx4 => "QNX4",
            QnxKind::Qnx6 => "QNX6",
        }
    }
}

/// Volume-level values collected from the superblock.
///
/// Both families share the first fields; the block numbers keep the meaning
/// and numbering of the filesystem that recorded them. QNX4 numbers 512-byte
/// blocks from 1, QNX6 numbers blocks of [`VolumeInfo::block_size`] from 0 at
/// offset 0x3000. Fields a family does not record stay `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeInfo {
    pub kind: QnxKind,
    /// Filesystem block size in bytes.
    pub block_size: u32,
    /// QNX4 superblock version or QNX6 `version1 << 16 | version2`.
    pub version: u32,
    pub flags: u32,
    pub free_blocks: u32,
    /// Inode number of the root directory.
    pub root_dir_inode: u32,
    /// First block of the inode table (QNX4) or of its root node (QNX6).
    pub inodes: u32,
    /// Block holding the root inode (QNX4) or its first data block (QNX6).
    pub root_block: u32,
    /// Blocks of the allocation bitmap.
    pub bitmap_blocks: u32,
    /// Blocks of the inode table.
    pub inode_blocks: u32,
    /// Maximum file name length in bytes.
    pub name_len: u32,
    /// Volume label (QNX4 root block) or volume id (QNX6).
    pub label: String,
    // QNX6 superblock values.
    pub serial: Option<u64>,
    pub checksum: Option<u32>,
    /// Volume creation and last-access time, in Unix seconds.
    pub created: Option<u32>,
    pub accessed: Option<u32>,
    pub num_inodes: Option<u32>,
    pub free_inodes: Option<u32>,
    pub num_blocks: Option<u32>,
    pub allocgroup: Option<u32>,
    /// First block of each QNX6 root node.
    pub root_node: Option<u32>,
    pub bitmap: Option<u32>,
    pub longfile: Option<u32>,
    /// Byte size of each QNX6 root node's data.
    pub root_node_size: Option<u64>,
    pub bitmap_size: Option<u64>,
    pub longfile_size: Option<u64>,
    /// Fourth QNX6 root node (the "unknown" tree) and its byte size.
    pub unknown_node: Option<u32>,
    pub unknown_node_size: Option<u64>,
}

/// One file or directory in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the volume root, `/`-separated; the root is `/`.
    pub path: String,
    /// The entry's own name; `/` for the root.
    pub name: String,
    pub is_dir: bool,
    /// Size in bytes as recorded on disk.
    pub size: u64,
    /// Inode number, in the filesystem's own numbering.
    pub inode: u64,
    /// POSIX mode bits as recorded.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// Link count as recorded (QNX4 `nlink`, QNX6 inode +34).
    pub links: u16,
    /// Timestamps in Unix seconds: creation, modification, access, change.
    pub created: Option<u32>,
    pub modified: Option<u32>,
    pub accessed: Option<u32>,
    pub changed: Option<u32>,
    source: Source,
}

/// Where an entry's data lives, resolved only when the file is read.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Qnx4 {
        first_block: u32,
        first_blocks: u32,
        xblk: u32,
        extent_count: u16,
    },
    Qnx6 {
        block_ptr: [u32; QNX6_NO_DIRECT_POINTERS],
        levels: u8,
    },
}

/// An inode record that is no longer allocated but still holds metadata.
///
/// A record is reported when its used bit is clear but its fields still
/// describe a file, in both families.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedInode {
    pub kind: QnxKind,
    /// Inode number in the filesystem's own numbering.
    pub inode: u64,
    /// The QNX4 inode status byte or the QNX6 `i_flags`, as recorded. A QNX6
    /// record is reported deleted when its used bit (0x01) is clear.
    pub status: u8,
    pub mode: u16,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub created: Option<u32>,
    pub modified: Option<u32>,
    pub accessed: Option<u32>,
    pub changed: Option<u32>,
    source: Source,
}

/// A contiguous run of a file's bytes, in the order they occur in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    /// Byte offset in the image, or `u64::MAX` for a sparse hole (QNX6),
    /// which occupies no image bytes and reads as zeros.
    pub offset: u64,
    pub length: u64,
}

/// Append an extent, merging it into the previous one when it continues it.
fn push_extent(extents: &mut Vec<Extent>, offset: u64, length: u64) {
    if length == 0 || extents.len() >= MAX_EXTENTS {
        return;
    }
    if let Some(last) = extents.last_mut() {
        let continues = last.offset == offset && offset == HOLE_OFFSET
            || last.offset.checked_add(last.length) == Some(offset);
        if continues {
            last.length = last.length.saturating_add(length);
            return;
        }
    }
    extents.push(Extent { offset, length });
}

/// Assemble `size` bytes from extents, bounds-checked against the image.
///
/// Returns `None` when the extents cannot supply the whole size, so a broken
/// chain or a truncated image is not mistaken for a short file.
fn assemble(bytes: &[u8], extents: &[Extent], size: u64) -> Option<Vec<u8>> {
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
        if extent.offset == HOLE_OFFSET {
            out.resize(out.len() + take, 0);
            continue;
        }
        let offset = usize::try_from(extent.offset).ok()?;
        let end = offset.checked_add(take)?;
        out.extend_from_slice(bytes.get(offset..end)?);
    }
    if out.len() < size {
        return None;
    }
    Some(out)
}

/// Assemble `length` bytes at `offset` of a file, from extents that are
/// concatenated in file order.
///
/// Returns `None` when the extents cannot supply the whole range, so a broken
/// chain or a truncated image is not mistaken for a short read.
fn assemble_range(
    bytes: &[u8],
    extents: &[Extent],
    size: u64,
    offset: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if offset >= size || length == 0 {
        return Some(Vec::new());
    }
    let want = (size - offset).min(length as u64);
    let want = usize::try_from(want).ok()?;
    let mut out = Vec::with_capacity(want.min(1 << 20));
    let mut skip = offset;
    for extent in extents {
        if out.len() >= want {
            break;
        }
        if skip >= extent.length {
            skip -= extent.length;
            continue;
        }
        let available = extent.length - skip;
        let take = available.min((want - out.len()) as u64);
        let take = usize::try_from(take).ok()?;
        if extent.offset == HOLE_OFFSET {
            out.resize(out.len() + take, 0);
            skip = 0;
            continue;
        }
        let start = extent.offset.checked_add(skip)?;
        let start = usize::try_from(start).ok()?;
        out.extend_from_slice(bytes.get(start..start.checked_add(take)?)?);
        skip = 0;
    }
    if out.len() < want {
        return None;
    }
    Some(out)
}

/// A parsed QNX4 or QNX6 volume over a byte image.
#[derive(Debug)]
pub struct Qnx<'a> {
    bytes: &'a [u8],
    kind: QnxKind,
    volume: VolumeInfo,
    entries: Vec<Entry>,
    qnx6: Option<Qnx6Layout>,
}

impl<'a> Qnx<'a> {
    /// Detect and parse a QNX4 or QNX6 volume in `bytes`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, QnxError> {
        if bytes.len() < QNX4_SUPERBLOCK {
            return Err(QnxError::TooShort);
        }
        if let Some(magic) = le_u32(bytes, QNX6_SUPERBLOCK)
            && (magic == QNX6_MAGIC || magic == QNX6_MAGIC.swap_bytes())
        {
            // Little- or big-endian QNX6: the magic's byte order says which.
            return parse_qnx6(bytes);
        }
        let qnx4_signature = le_u32(bytes, QNX4_SUPERBLOCK) == Some(QNX4_MAGIC);
        let qnx4_root =
            bytes.get(QNX4_SUPERBLOCK) == Some(&b'/') && bytes.get(QNX4_SUPERBLOCK + 1) == Some(&0);
        if qnx4_signature || qnx4_root {
            return parse_qnx4(bytes);
        }
        Err(QnxError::BadMagic)
    }

    /// The QNX filesystem family that was parsed.
    pub fn version(&self) -> QnxKind {
        self.kind
    }

    /// Volume-level values from the superblock.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// Every entry of the tree, root first, then depth-first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path. A leading or trailing `/` is optional.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let wanted = normalize_path(path);
        self.entries.iter().find(|entry| entry.path == wanted)
    }

    /// The contents of a file entry, bounded by [`MAX_FILE_SIZE`].
    ///
    /// `None` for directories, for files above the cap and when the recorded
    /// extents cannot supply the full size (broken chain, truncated image).
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        match &entry.source {
            Source::Qnx4 {
                first_block,
                first_blocks,
                xblk,
                extent_count,
            } => {
                let source = Qnx4Extents {
                    first_block: *first_block,
                    first_blocks: *first_blocks,
                    xblk: *xblk,
                    extent_count: *extent_count,
                };
                let extents = qnx4_extents(self.bytes, &source);
                assemble(self.bytes, &extents, entry.size)
            }
            Source::Qnx6 { block_ptr, levels } => {
                let layout = self.qnx6.as_ref()?;
                let extents = layout.file_extents(self.bytes, block_ptr, *levels, entry.size);
                assemble(self.bytes, &extents, entry.size)
            }
        }
    }

    /// The extents behind an entry's data, in file order.
    pub fn extents(&self, entry: &Entry) -> Vec<Extent> {
        match &entry.source {
            Source::Qnx4 {
                first_block,
                first_blocks,
                xblk,
                extent_count,
            } => qnx4_extents(
                self.bytes,
                &Qnx4Extents {
                    first_block: *first_block,
                    first_blocks: *first_blocks,
                    xblk: *xblk,
                    extent_count: *extent_count,
                },
            ),
            Source::Qnx6 { block_ptr, levels } => match self.qnx6.as_ref() {
                Some(layout) => layout.file_extents(self.bytes, block_ptr, *levels, entry.size),
                None => Vec::new(),
            },
        }
    }

    /// Up to `length` bytes of a file at `offset`, clamped to its size.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        let extents = self.extents(entry);
        assemble_range(self.bytes, &extents, entry.size, offset, length)
    }

    /// Inode records that are no longer allocated but still hold metadata.
    ///
    /// A record counts when its used bit is clear, it is not reachable from
    /// the root, and its mode still names a file type.
    pub fn deleted_inodes(&self) -> Vec<DeletedInode> {
        match self.kind {
            QnxKind::Qnx4 => self.deleted_qnx4(),
            QnxKind::Qnx6 => self.deleted_qnx6(),
        }
    }

    /// Best-effort contents of a deleted inode through the addresses its
    /// record still lists. Freed blocks may already have been reused.
    pub fn read_deleted(&self, deleted: &DeletedInode) -> Option<Vec<u8>> {
        match &deleted.source {
            Source::Qnx4 {
                first_block,
                first_blocks,
                xblk,
                extent_count,
            } => {
                let extents = qnx4_extents(
                    self.bytes,
                    &Qnx4Extents {
                        first_block: *first_block,
                        first_blocks: *first_blocks,
                        xblk: *xblk,
                        extent_count: *extent_count,
                    },
                );
                assemble(self.bytes, &extents, deleted.size)
            }
            Source::Qnx6 { block_ptr, levels } => {
                let layout = self.qnx6.as_ref()?;
                let extents = layout.file_extents(self.bytes, block_ptr, *levels, deleted.size);
                assemble(self.bytes, &extents, deleted.size)
            }
        }
    }

    /// Scan the QNX4 inode table for records the used bit no longer covers.
    fn deleted_qnx4(&self) -> Vec<DeletedInode> {
        let mut out = Vec::new();
        if self.volume.inodes == 0 || self.volume.inode_blocks == 0 {
            return out;
        }
        let reachable: BTreeSet<u64> = self.entries.iter().map(|entry| entry.inode).collect();
        let first = u64::from(self.volume.inodes - 1) * QNX4_BLOCK_SIZE as u64;
        let span = u64::from(self.volume.inode_blocks)
            .min(MAX_INODE_SCAN_BLOCKS)
            .saturating_mul(QNX4_BLOCK_SIZE as u64);
        let end = first.saturating_add(span).min(self.bytes.len() as u64);
        let mut offset = first;
        while offset
            .checked_add(QNX4_INODE_SIZE as u64)
            .is_some_and(|next| next <= end)
            && out.len() < MAX_DELETED_INODES
        {
            let at = offset as usize;
            if let Some(raw) = slice_at(self.bytes, at, QNX4_INODE_SIZE)
                && let Some(inode) = Qnx4Inode::parse(raw)
            {
                let ino = offset / QNX4_INODE_SIZE as u64;
                let unused = inode.status & QNX4_FILE_USED == 0;
                let plausible = inode.mode & S_IFMT != 0
                    && (inode.size != 0 || inode.first_block != 0 || inode.xblk != 0);
                if unused && plausible && !reachable.contains(&ino) {
                    out.push(DeletedInode {
                        kind: QnxKind::Qnx4,
                        inode: ino,
                        status: inode.status,
                        mode: inode.mode,
                        size: u64::from(inode.size),
                        uid: u32::from(inode.uid),
                        gid: u32::from(inode.gid),
                        created: timestamp(inode.ftime),
                        modified: timestamp(inode.mtime),
                        accessed: timestamp(inode.atime),
                        changed: timestamp(inode.ctime),
                        source: Source::Qnx4 {
                            first_block: inode.first_block,
                            first_blocks: inode.first_blocks,
                            xblk: inode.xblk,
                            extent_count: inode.extent_count,
                        },
                    });
                }
            }
            offset += QNX4_INODE_SIZE as u64;
        }
        out
    }

    /// Scan the QNX6 inode table for records no longer in use.
    fn deleted_qnx6(&self) -> Vec<DeletedInode> {
        let mut out = Vec::new();
        let Some(layout) = self.qnx6.as_ref() else {
            return out;
        };
        let reachable: BTreeSet<u64> = self.entries.iter().map(|entry| entry.inode).collect();
        let total = layout.inode_node.size / QNX6_INODE_SIZE as u64;
        for ino in 1..=total.min(MAX_INODES_SCANNED) {
            if out.len() >= MAX_DELETED_INODES {
                break;
            }
            let Ok(ino) = u32::try_from(ino) else {
                break;
            };
            let Some(inode) = layout.inode(self.bytes, ino) else {
                continue;
            };
            // The used bit is clear and the remains still describe a file:
            // a never-used zeroed slot has no file type to report.
            if !inode.is_deleted()
                || inode.mode & S_IFMT == 0
                || reachable.contains(&u64::from(ino))
            {
                continue;
            }
            out.push(DeletedInode {
                kind: QnxKind::Qnx6,
                inode: u64::from(ino),
                status: inode.status,
                mode: inode.mode,
                size: inode.size,
                uid: inode.uid,
                gid: inode.gid,
                created: timestamp(inode.ftime),
                modified: timestamp(inode.mtime),
                accessed: timestamp(inode.atime),
                changed: timestamp(inode.ctime),
                source: qnx6_source(&inode),
            });
        }
        out
    }
}

// ---------------------------------------------------------------------------
// QNX4
// ---------------------------------------------------------------------------

/// The extent fields of one QNX4 inode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Qnx4Extents {
    first_block: u32,
    first_blocks: u32,
    xblk: u32,
    extent_count: u16,
}

/// The metadata of one 64-byte QNX4 inode record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Qnx4Inode {
    size: u32,
    first_block: u32,
    first_blocks: u32,
    xblk: u32,
    ftime: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    extent_count: u16,
    mode: u16,
    uid: u16,
    gid: u16,
    nlink: u16,
    status: u8,
}

impl Qnx4Inode {
    fn parse(raw: &[u8]) -> Option<Self> {
        raw.get(..QNX4_INODE_SIZE)?;
        Some(Self {
            size: le_u32(raw, 16)?,
            first_block: le_u32(raw, 20)?,
            first_blocks: le_u32(raw, 24)?,
            xblk: le_u32(raw, 28)?,
            ftime: le_u32(raw, 32)?,
            mtime: le_u32(raw, 36)?,
            atime: le_u32(raw, 40)?,
            ctime: le_u32(raw, 44)?,
            extent_count: le_u16(raw, 48)?,
            mode: le_u16(raw, 50)?,
            uid: le_u16(raw, 52)?,
            gid: le_u16(raw, 54)?,
            nlink: le_u16(raw, 56)?,
            status: *raw.get(63)?,
        })
    }

    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    fn extents(&self) -> Qnx4Extents {
        Qnx4Extents {
            first_block: self.first_block,
            first_blocks: self.first_blocks,
            xblk: self.xblk,
            extent_count: self.extent_count,
        }
    }
}

/// Byte offset of a 1-based QNX4 block.
fn qnx4_block_offset(block: u32) -> Option<u64> {
    if block == 0 {
        return None;
    }
    u64::from(block - 1).checked_mul(QNX4_BLOCK_SIZE as u64)
}

/// Read the 64-byte inode record with number `ino` (a record index).
fn qnx4_inode_at(bytes: &[u8], ino: u64) -> Option<Qnx4Inode> {
    if ino == 0 {
        return None;
    }
    let offset = usize::try_from(ino.checked_mul(QNX4_INODE_SIZE as u64)?).ok()?;
    let raw = slice_at(bytes, offset, QNX4_INODE_SIZE)?;
    Qnx4Inode::parse(raw)
}

/// Resolve an inode's data extents: the first extent plus the `IamXblk` chain.
fn qnx4_extents(bytes: &[u8], source: &Qnx4Extents) -> Vec<Extent> {
    let mut extents = Vec::new();
    let first_offset = qnx4_block_offset(source.first_block);
    if let Some(offset) = first_offset {
        push_extent(
            &mut extents,
            offset,
            u64::from(source.first_blocks) * QNX4_BLOCK_SIZE as u64,
        );
    }

    let wanted = usize::from(source.extent_count).clamp(1, MAX_EXTENTS);
    let mut block = source.xblk;
    let mut visited = BTreeSet::new();
    let mut steps = 0usize;
    while block != 0
        && extents.len() < wanted
        && steps < MAX_EXTENT_CHAIN
        && visited.len() < MAX_EXTENT_CHAIN
    {
        if !visited.insert(block) {
            break;
        }
        steps += 1;
        let Some(offset) = qnx4_block_offset(block).and_then(|value| usize::try_from(value).ok())
        else {
            break;
        };
        let Some(raw) = slice_at(bytes, offset, QNX4_BLOCK_SIZE) else {
            break;
        };
        if raw.get(QNX4_XBLK_SIGNATURE..QNX4_XBLK_SIGNATURE + 7) != Some(&b"IamXblk"[..]) {
            break;
        }
        let count = usize::from(raw[8]).min(QNX4_XBLK_EXTENTS);
        for index in 0..count {
            let at = 16 + index * 8;
            let (Some(block), Some(blocks)) = (le_u32(raw, at), le_u32(raw, at + 4)) else {
                break;
            };
            if let Some(offset) = qnx4_block_offset(block) {
                push_extent(
                    &mut extents,
                    offset,
                    u64::from(blocks) * QNX4_BLOCK_SIZE as u64,
                );
            }
        }
        block = le_u32(raw, 0).unwrap_or(0);
    }
    extents
}

/// Parse a QNX4 volume: either the root block itself or a signature header.
fn parse_qnx4(bytes: &[u8]) -> Result<Qnx<'_>, QnxError> {
    let superblock = slice_at(bytes, QNX4_SUPERBLOCK, QNX4_BLOCK_SIZE).ok_or(QnxError::TooShort)?;
    let magic = le_u32(superblock, 0).ok_or(QnxError::TooShort)?;

    let (volume, root_ino) = if magic == QNX4_MAGIC {
        // Signature header: magic, version, flags, free blocks, root dir
        // inode, inodes, root block, bitmap blocks, inode blocks, name length.
        let root_dir_inode = le_u32(superblock, 16).ok_or(QnxError::InvalidSuperblock)?;
        if root_dir_inode == 0 {
            return Err(QnxError::InvalidSuperblock);
        }
        let volume = VolumeInfo {
            kind: QnxKind::Qnx4,
            block_size: QNX4_BLOCK_SIZE as u32,
            version: le_u32(superblock, 4).unwrap_or(QNX4_VERSION),
            flags: le_u32(superblock, 8).unwrap_or(0),
            free_blocks: le_u32(superblock, 12).unwrap_or(0),
            root_dir_inode,
            inodes: le_u32(superblock, 20).unwrap_or(0),
            root_block: le_u32(superblock, 24).unwrap_or(0),
            bitmap_blocks: le_u32(superblock, 28).unwrap_or(0),
            inode_blocks: le_u32(superblock, 32).unwrap_or(0),
            name_len: le_u32(superblock, 36).unwrap_or(QNX4_NAME_MAX as u32),
            ..VolumeInfo::default()
        };
        (volume, root_dir_inode)
    } else {
        // Native layout: the block opens with the root inode named `/`.
        let root = Qnx4Inode::parse(superblock).ok_or(QnxError::InvalidSuperblock)?;
        if !root.is_dir() {
            return Err(QnxError::InvalidSuperblock);
        }
        let inodes_inode = qnx4_inode_at(bytes, u64::from(QNX4_ROOT_INO) + 1);
        let volume = VolumeInfo {
            kind: QnxKind::Qnx4,
            block_size: QNX4_BLOCK_SIZE as u32,
            version: QNX4_VERSION,
            flags: u32::from(root.status),
            free_blocks: 0,
            root_dir_inode: QNX4_ROOT_INO,
            inodes: inodes_inode.map(|inode| inode.first_block).unwrap_or(0),
            root_block: 2,
            bitmap_blocks: 0,
            inode_blocks: inodes_inode
                .map(|inode| inode.size / QNX4_BLOCK_SIZE as u32)
                .unwrap_or(0),
            name_len: QNX4_NAME_MAX as u32,
            label: fixed_string(
                superblock
                    .get(QNX4_LABEL_OFFSET..QNX4_LABEL_OFFSET + QNX4_LABEL_SIZE)
                    .unwrap_or(&[]),
            )
            .trim()
            .to_string(),
            ..VolumeInfo::default()
        };
        (volume, QNX4_ROOT_INO)
    };

    let root = qnx4_inode_at(bytes, u64::from(root_ino)).ok_or(QnxError::InvalidSuperblock)?;
    if !root.is_dir() {
        return Err(QnxError::InvalidSuperblock);
    }

    let mut walker = Qnx4Walk {
        bytes,
        entries: Vec::new(),
        visited: BTreeSet::new(),
        bitmap_blocks: 0,
        extended: magic == QNX4_MAGIC,
    };
    walker
        .entries
        .push(qnx4_entry_record("/", "/", u64::from(root_ino), &root));
    walker.visited.insert(u64::from(root_ino));
    walker.walk(&root, "/", 1);

    let mut volume = volume;
    if walker.bitmap_blocks != 0 {
        volume.bitmap_blocks = walker.bitmap_blocks;
    }
    Ok(Qnx {
        bytes,
        kind: QnxKind::Qnx4,
        volume,
        entries: walker.entries,
        qnx6: None,
    })
}

/// Build one tree entry from an inode record.
fn qnx4_entry_record(path: &str, name: &str, inode: u64, raw: &Qnx4Inode) -> Entry {
    Entry {
        path: path.to_string(),
        name: name.to_string(),
        is_dir: raw.is_dir(),
        size: u64::from(raw.size),
        inode,
        mode: raw.mode,
        uid: u32::from(raw.uid),
        gid: u32::from(raw.gid),
        links: raw.nlink,
        created: timestamp(raw.ftime),
        modified: timestamp(raw.mtime),
        accessed: timestamp(raw.atime),
        changed: timestamp(raw.ctime),
        source: Source::Qnx4 {
            first_block: raw.first_block,
            first_blocks: raw.first_blocks,
            xblk: raw.xblk,
            extent_count: raw.extent_count,
        },
    }
}

struct Qnx4Walk<'a> {
    bytes: &'a [u8],
    entries: Vec<Entry>,
    visited: BTreeSet<u64>,
    bitmap_blocks: u32,
    /// Whether the volume used the signature header, which also allows the
    /// plain "inode number + 48-byte name" directory entry form.
    extended: bool,
}

impl Qnx4Walk<'_> {
    fn walk(&mut self, inode: &Qnx4Inode, parent: &str, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let size = u64::from(inode.size).min(MAX_DIRECTORY_BYTES as u64);
        if size == 0 {
            return;
        }
        let extents = qnx4_extents(self.bytes, &inode.extents());
        let mut consumed = 0u64;
        for extent in extents {
            let mut offset = extent.offset;
            let mut left = extent.length;
            while left >= QNX4_BLOCK_SIZE as u64 && consumed < size {
                let Some(block) = usize::try_from(offset)
                    .ok()
                    .and_then(|start| slice_at(self.bytes, start, QNX4_BLOCK_SIZE))
                else {
                    return;
                };
                let block_number =
                    u32::try_from(offset / QNX4_BLOCK_SIZE as u64).unwrap_or(u32::MAX);
                for slot in 0..QNX4_INODES_PER_BLOCK {
                    if self.entries.len() >= MAX_ENTRIES {
                        return;
                    }
                    let at = slot * QNX4_INODE_SIZE;
                    if let Some(raw) = block.get(at..at + QNX4_INODE_SIZE) {
                        self.entry(raw, block_number, slot as u32, parent, depth);
                    }
                }
                offset += QNX4_BLOCK_SIZE as u64;
                left -= QNX4_BLOCK_SIZE as u64;
                consumed += QNX4_BLOCK_SIZE as u64;
            }
        }
    }

    /// An extended-header directory entry in the plain form: a 32-bit inode
    /// number followed by a 48-byte name, with no status byte.
    fn plain_entry(&mut self, raw: &[u8], parent: &str, depth: usize) {
        let inode = le_u32(raw, 0).unwrap_or(0);
        if inode == 0 {
            return;
        }
        let name = fixed_string(raw.get(4..4 + QNX4_NAME_MAX).unwrap_or(&[]));
        if name.is_empty() || name == "." || name == ".." {
            return;
        }
        let Some(record) = qnx4_inode_at(self.bytes, u64::from(inode)) else {
            return;
        };
        let path = join_path(parent, &name);
        let is_dir = record.is_dir();
        self.entries
            .push(qnx4_entry_record(&path, &name, u64::from(inode), &record));
        if is_dir && depth < MAX_DEPTH && self.visited.insert(u64::from(inode)) {
            self.walk(&record, &path, depth + 1);
        }
    }

    fn entry(&mut self, raw: &[u8], directory_block: u32, slot: u32, parent: &str, depth: usize) {
        if raw.first().copied().unwrap_or(0) == 0 {
            return;
        }
        let status = raw.get(63).copied().unwrap_or(0);
        if status & (QNX4_FILE_USED | QNX4_FILE_LINK) == 0 {
            if self.extended {
                self.plain_entry(raw, parent, depth);
            }
            return;
        }
        let is_link = status & QNX4_FILE_LINK != 0;
        let (name, inode, record) = if is_link {
            let name = fixed_string(&raw[..QNX4_NAME_MAX]);
            if name.is_empty() {
                return;
            }
            let block = le_u32(raw, 48).unwrap_or(0);
            if block == 0 {
                return;
            }
            let index = u32::from(raw.get(52).copied().unwrap_or(0));
            let inode = u64::from(block - 1) * QNX4_INODES_PER_BLOCK as u64 + u64::from(index);
            let Some(record) = qnx4_inode_at(self.bytes, inode) else {
                return;
            };
            (name, inode, record)
        } else {
            let name = fixed_string(&raw[..QNX4_SHORT_NAME_MAX]);
            if name.is_empty() {
                return;
            }
            let inode = u64::from(directory_block) * QNX4_INODES_PER_BLOCK as u64 + u64::from(slot);
            let Some(record) = Qnx4Inode::parse(raw) else {
                return;
            };
            (name, inode, record)
        };
        if name == "." || name == ".." {
            return;
        }
        if parent == "/" && name == ".bitmap" {
            self.bitmap_blocks = record.first_blocks;
        }
        let path = join_path(parent, &name);
        let is_dir = record.is_dir();
        self.entries
            .push(qnx4_entry_record(&path, &name, inode, &record));
        if is_dir && depth < MAX_DEPTH && self.visited.insert(inode) {
            self.walk(&record, &path, depth + 1);
        }
    }
}

// ---------------------------------------------------------------------------
// QNX6
// ---------------------------------------------------------------------------

/// One QNX6 root node: the size of its data, its block pointers and depth.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RootNode {
    size: u64,
    ptr: [u32; QNX6_NO_DIRECT_POINTERS],
    levels: u8,
}

impl RootNode {
    fn parse(raw: &[u8], offset: usize, big_endian: bool) -> Option<Self> {
        let size = rd_u64(raw, offset, big_endian)?;
        let mut ptr = [QNX6_PTR_UNUSED; QNX6_NO_DIRECT_POINTERS];
        for (index, value) in ptr.iter_mut().enumerate() {
            *value = rd_u32(raw, offset + 8 + index * 4, big_endian)?;
        }
        let levels = *raw.get(offset + 72)?;
        Some(Self { size, ptr, levels })
    }

    fn first_block(&self) -> Option<u32> {
        self.ptr.iter().copied().find(|&ptr| ptr != QNX6_PTR_UNUSED)
    }
}

/// The parsed QNX6 superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Qnx6Superblock {
    offset: usize,
    big_endian: bool,
    serial: u64,
    checksum: u32,
    ctime: u32,
    atime: u32,
    flags: u32,
    version1: u16,
    version2: u16,
    volume_id: [u8; 16],
    block_size: u32,
    num_inodes: u32,
    free_inodes: u32,
    num_blocks: u32,
    free_blocks: u32,
    allocgroup: u32,
    inode: RootNode,
    bitmap: RootNode,
    longfile: RootNode,
    unknown: RootNode,
}

impl Qnx6Superblock {
    /// Find the active superblock: the one of the two copies with the higher
    /// serial number, preferring the first when the second is missing.
    fn find(bytes: &[u8]) -> Result<Self, QnxError> {
        let first = Self::parse(bytes, QNX6_SUPERBLOCK)?;
        let second_offset = u64::from(first.num_blocks)
            .checked_mul(u64::from(first.block_size))
            .and_then(|value| value.checked_add(qnx6_data_start(first.block_size) as u64))
            .and_then(|value| usize::try_from(value).ok());
        if let Some(offset) = second_offset
            && offset != QNX6_SUPERBLOCK
            && let Ok(second) = Self::parse(bytes, offset)
            && second.big_endian == first.big_endian
            && second.serial > first.serial
        {
            return Ok(second);
        }
        Ok(first)
    }

    fn parse(bytes: &[u8], offset: usize) -> Result<Self, QnxError> {
        let raw = slice_at(bytes, offset, QNX6_SUPERBLOCK_SIZE).ok_or(QnxError::TooShort)?;
        let magic = le_u32(raw, 0).ok_or(QnxError::TooShort)?;
        let big_endian = if magic == QNX6_MAGIC {
            false
        } else if magic == QNX6_MAGIC.swap_bytes() {
            true
        } else {
            return Err(QnxError::BadMagic);
        };
        let block_size = rd_u32(raw, 48, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        if !(512..=32768).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(QnxError::InvalidBlockSize);
        }
        let checksum = rd_u32(raw, 4, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        let covered = raw
            .get(8..QNX6_SUPERBLOCK_SIZE)
            .ok_or(QnxError::InvalidSuperblock)?;
        if checksum != crc32_be(covered) {
            return Err(QnxError::InvalidSuperblock);
        }
        let inode = RootNode::parse(raw, 72, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        let bitmap = RootNode::parse(raw, 152, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        let longfile = RootNode::parse(raw, 232, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        let unknown = RootNode::parse(raw, 312, big_endian).ok_or(QnxError::InvalidSuperblock)?;
        if inode.levels > MAX_ROOT_LEVELS
            || bitmap.levels > MAX_ROOT_LEVELS
            || longfile.levels > MAX_ROOT_LEVELS
            || unknown.levels > MAX_ROOT_LEVELS
        {
            return Err(QnxError::InvalidSuperblock);
        }
        let mut volume_id = [0u8; 16];
        volume_id.copy_from_slice(raw.get(32..48).ok_or(QnxError::InvalidSuperblock)?);
        Ok(Self {
            offset,
            big_endian,
            serial: rd_u64(raw, 8, big_endian).ok_or(QnxError::InvalidSuperblock)?,
            checksum,
            ctime: rd_u32(raw, 16, big_endian).unwrap_or(0),
            atime: rd_u32(raw, 20, big_endian).unwrap_or(0),
            flags: rd_u32(raw, 24, big_endian).unwrap_or(0),
            version1: rd_u16(raw, 28, big_endian).unwrap_or(0),
            version2: rd_u16(raw, 30, big_endian).unwrap_or(0),
            volume_id,
            block_size,
            num_inodes: rd_u32(raw, 52, big_endian).unwrap_or(0),
            free_inodes: rd_u32(raw, 56, big_endian).unwrap_or(0),
            num_blocks: rd_u32(raw, 60, big_endian).unwrap_or(0),
            free_blocks: rd_u32(raw, 64, big_endian).unwrap_or(0),
            allocgroup: rd_u32(raw, 68, big_endian).unwrap_or(0),
            inode,
            bitmap,
            longfile,
            unknown,
        })
    }
}

/// The parts of a QNX6 volume needed to address blocks and read inodes.
#[derive(Clone, Debug)]
struct Qnx6Layout {
    block_size: usize,
    /// log2(block_size / 4): pointer bits per indirect level.
    ptr_bits: u32,
    big_endian: bool,
    /// Byte offset of filesystem block 0 (`qnx6_data_start`).
    data_start: usize,
    inode_node: RootNode,
    longfile_node: RootNode,
}

/// What mapping one logical block of a tree yields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockMap {
    /// The filesystem block holding it.
    Data(u32),
    /// An unused pointer: a sparse hole, which reads as zeros in a file.
    Hole,
    /// A pointer that cannot be followed (past the image or the tree).
    Broken,
}

impl Qnx6Layout {
    /// The bytes of filesystem block `block`, bounds-checked.
    fn fs_slice<'b>(&self, bytes: &'b [u8], block: u32, length: usize) -> Option<&'b [u8]> {
        let offset = u64::from(block)
            .checked_mul(self.block_size as u64)?
            .checked_add(self.data_start as u64)?;
        slice_at(bytes, usize::try_from(offset).ok()?, length)
    }

    /// Map a logical block of a tree to its filesystem block.
    fn map_block(
        &self,
        bytes: &[u8],
        ptr: &[u32; QNX6_NO_DIRECT_POINTERS],
        levels: u8,
        logical: u32,
    ) -> BlockMap {
        let depth = u32::from(levels);
        if depth > u32::from(MAX_ROOT_LEVELS) {
            return BlockMap::Broken;
        }
        let Some(bitdelta) = self.ptr_bits.checked_mul(depth) else {
            return BlockMap::Broken;
        };
        // A shift past the logical width selects slot 0 at that level.
        let slot = |shift: u32, mask: u32| -> usize {
            if shift >= 32 {
                0
            } else {
                ((logical >> shift) & mask) as usize
            }
        };
        let all = u32::MAX;
        let Some(mut block) = ptr.get(slot(bitdelta, all)).copied() else {
            return BlockMap::Broken;
        };
        if block == QNX6_PTR_UNUSED {
            return BlockMap::Hole;
        }
        let mask = (1u32 << self.ptr_bits) - 1;
        let mut shift = bitdelta;
        for _ in 0..depth {
            let Some(data) = self.fs_slice(bytes, block, self.block_size) else {
                return BlockMap::Broken;
            };
            shift = shift.saturating_sub(self.ptr_bits);
            let Some(index) = slot(shift, mask).checked_mul(4) else {
                return BlockMap::Broken;
            };
            let Some(next) = rd_u32(data, index, self.big_endian) else {
                return BlockMap::Broken;
            };
            if next == QNX6_PTR_UNUSED {
                return BlockMap::Hole;
            }
            block = next;
        }
        BlockMap::Data(block)
    }

    /// Read inode `ino` (1-based) from the inode table.
    fn inode(&self, bytes: &[u8], ino: u32) -> Option<Qnx6Inode> {
        if ino == 0 {
            return None;
        }
        let offset = u64::from(ino - 1).checked_mul(QNX6_INODE_SIZE as u64)?;
        let end = offset.checked_add(QNX6_INODE_SIZE as u64)?;
        if end > self.inode_node.size {
            return None;
        }
        let logical = offset / self.block_size as u64;
        let within = (offset % self.block_size as u64) as usize;
        let BlockMap::Data(block) = self.map_block(
            bytes,
            &self.inode_node.ptr,
            self.inode_node.levels,
            u32::try_from(logical).ok()?,
        ) else {
            return None;
        };
        let data = self.fs_slice(bytes, block, self.block_size)?;
        Qnx6Inode::parse(data.get(within..within + QNX6_INODE_SIZE)?, self.big_endian)
    }

    /// Read a long file name record at logical block `logical` of the
    /// long-filename tree.
    fn long_name(&self, bytes: &[u8], logical: u32) -> Option<String> {
        let BlockMap::Data(block) = self.map_block(
            bytes,
            &self.longfile_node.ptr,
            self.longfile_node.levels,
            logical,
        ) else {
            return None;
        };
        let data = self.fs_slice(bytes, block, self.block_size)?;
        let size = usize::from(rd_u16(data, 0, self.big_endian)?);
        if size == 0 || size > QNX6_LONG_NAME_MAX {
            return None;
        }
        let name = data.get(2..2 + size)?;
        Some(String::from_utf8_lossy(name).to_string())
    }

    /// Resolve the data extents of one inode, merging contiguous blocks.
    fn file_extents(
        &self,
        bytes: &[u8],
        ptr: &[u32; QNX6_NO_DIRECT_POINTERS],
        levels: u8,
        size: u64,
    ) -> Vec<Extent> {
        let mut extents = Vec::new();
        if size == 0 || size > MAX_FILE_SIZE {
            return extents;
        }
        let blocks = size.div_ceil(self.block_size as u64);
        for logical in 0..blocks {
            if extents.len() >= MAX_EXTENTS {
                break;
            }
            let Ok(logical) = u32::try_from(logical) else {
                break;
            };
            match self.map_block(bytes, ptr, levels, logical) {
                BlockMap::Hole => {
                    push_extent(&mut extents, HOLE_OFFSET, self.block_size as u64);
                }
                BlockMap::Broken => break,
                BlockMap::Data(block) => {
                    if self.fs_slice(bytes, block, self.block_size).is_none() {
                        break;
                    }
                    let offset = u64::from(block)
                        .saturating_mul(self.block_size as u64)
                        .saturating_add(self.data_start as u64);
                    push_extent(&mut extents, offset, self.block_size as u64);
                }
            }
        }
        extents
    }
}

/// One 128-byte QNX6 inode record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Qnx6Inode {
    size: u64,
    uid: u32,
    gid: u32,
    ftime: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    mode: u16,
    nlink: u16,
    block_ptr: [u32; QNX6_NO_DIRECT_POINTERS],
    filelevels: u8,
    status: u8,
}

impl Qnx6Inode {
    fn parse(raw: &[u8], big_endian: bool) -> Option<Self> {
        raw.get(..QNX6_INODE_SIZE)?;
        let mut block_ptr = [QNX6_PTR_UNUSED; QNX6_NO_DIRECT_POINTERS];
        for (index, value) in block_ptr.iter_mut().enumerate() {
            *value = rd_u32(raw, 36 + index * 4, big_endian)?;
        }
        Some(Self {
            size: rd_u64(raw, 0, big_endian)?,
            uid: rd_u32(raw, 8, big_endian)?,
            gid: rd_u32(raw, 12, big_endian)?,
            ftime: rd_u32(raw, 16, big_endian)?,
            mtime: rd_u32(raw, 20, big_endian)?,
            atime: rd_u32(raw, 24, big_endian)?,
            ctime: rd_u32(raw, 28, big_endian)?,
            mode: rd_u16(raw, 32, big_endian)?,
            nlink: rd_u16(raw, 34, big_endian)?,
            block_ptr,
            filelevels: *raw.get(100)?,
            status: *raw.get(101)?,
        })
    }

    fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }

    fn is_used(&self) -> bool {
        self.status & QNX6_INO_USED != 0
    }

    fn is_deleted(&self) -> bool {
        !self.is_used()
    }

    fn first_block(&self) -> Option<u32> {
        self.block_ptr
            .iter()
            .copied()
            .find(|&ptr| ptr != QNX6_PTR_UNUSED)
    }
}

/// Parse a QNX6 volume.
fn parse_qnx6(bytes: &[u8]) -> Result<Qnx<'_>, QnxError> {
    let superblock = Qnx6Superblock::find(bytes)?;
    let block_size = superblock.block_size as usize;
    let ptr_bits = block_size.trailing_zeros() - 2;
    let layout = Qnx6Layout {
        block_size,
        ptr_bits,
        big_endian: superblock.big_endian,
        data_start: qnx6_data_start(superblock.block_size),
        inode_node: superblock.inode.clone(),
        longfile_node: superblock.longfile.clone(),
    };
    let root = layout
        .inode(bytes, QNX6_ROOT_INO)
        .ok_or(QnxError::InvalidSuperblock)?;
    if !root.is_dir() {
        return Err(QnxError::InvalidSuperblock);
    }
    let blocks_of = |size: u64| u32::try_from(size / block_size as u64).unwrap_or(u32::MAX);
    let volume = VolumeInfo {
        kind: QnxKind::Qnx6,
        block_size: superblock.block_size,
        version: (u32::from(superblock.version1) << 16) | u32::from(superblock.version2),
        flags: superblock.flags,
        free_blocks: superblock.free_blocks,
        root_dir_inode: QNX6_ROOT_INO,
        inodes: superblock.inode.first_block().unwrap_or(0),
        root_block: root.first_block().unwrap_or(0),
        bitmap_blocks: blocks_of(superblock.bitmap.size),
        inode_blocks: blocks_of(superblock.inode.size),
        name_len: QNX6_LONG_NAME_MAX as u32,
        label: fixed_string(&superblock.volume_id).trim().to_string(),
        serial: Some(superblock.serial),
        checksum: Some(superblock.checksum),
        created: timestamp(superblock.ctime),
        accessed: timestamp(superblock.atime),
        num_inodes: Some(superblock.num_inodes),
        free_inodes: Some(superblock.free_inodes),
        num_blocks: Some(superblock.num_blocks),
        allocgroup: Some(superblock.allocgroup),
        root_node: superblock.inode.first_block(),
        bitmap: superblock.bitmap.first_block(),
        longfile: superblock.longfile.first_block(),
        root_node_size: Some(superblock.inode.size),
        bitmap_size: Some(superblock.bitmap.size),
        longfile_size: Some(superblock.longfile.size),
        unknown_node: superblock.unknown.first_block(),
        unknown_node_size: Some(superblock.unknown.size),
    };

    let mut walk = Qnx6Walk {
        bytes,
        layout,
        entries: Vec::new(),
        visited: BTreeSet::new(),
    };
    walk.entries.push(qnx6_entry(
        "/",
        "/",
        QNX6_ROOT_INO,
        &root,
        qnx6_source(&root),
    ));
    walk.visited.insert(QNX6_ROOT_INO);
    walk.walk_dir(QNX6_ROOT_INO, "/", 1);
    Ok(Qnx {
        bytes,
        kind: QnxKind::Qnx6,
        volume,
        entries: walk.entries,
        qnx6: Some(walk.layout),
    })
}

fn qnx6_source(inode: &Qnx6Inode) -> Source {
    Source::Qnx6 {
        block_ptr: inode.block_ptr,
        levels: inode.filelevels,
    }
}

fn qnx6_entry(path: &str, name: &str, inode: u32, raw: &Qnx6Inode, source: Source) -> Entry {
    Entry {
        path: path.to_string(),
        name: name.to_string(),
        is_dir: raw.is_dir(),
        size: raw.size,
        inode: u64::from(inode),
        mode: raw.mode,
        uid: raw.uid,
        gid: raw.gid,
        links: raw.nlink,
        created: timestamp(raw.ftime),
        modified: timestamp(raw.mtime),
        accessed: timestamp(raw.atime),
        changed: timestamp(raw.ctime),
        source,
    }
}

struct Qnx6Walk<'a> {
    bytes: &'a [u8],
    layout: Qnx6Layout,
    entries: Vec<Entry>,
    visited: BTreeSet<u32>,
}

impl Qnx6Walk<'_> {
    fn walk_dir(&mut self, ino: u32, parent: &str, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(inode) = self.layout.inode(self.bytes, ino) else {
            return;
        };
        if !inode.is_dir() {
            return;
        }
        let size = inode.size.min(MAX_DIRECTORY_BYTES as u64);
        let blocks = size.div_ceil(self.layout.block_size as u64);
        for logical in 0..blocks {
            if self.entries.len() >= MAX_ENTRIES {
                return;
            }
            let Ok(logical) = u32::try_from(logical) else {
                return;
            };
            let BlockMap::Data(block) =
                self.layout
                    .map_block(self.bytes, &inode.block_ptr, inode.filelevels, logical)
            else {
                continue;
            };
            let Some(data) = self
                .layout
                .fs_slice(self.bytes, block, self.layout.block_size)
            else {
                continue;
            };
            let done = logical as u64 * self.layout.block_size as u64;
            let limit = usize::try_from((size - done).min(self.layout.block_size as u64))
                .unwrap_or(self.layout.block_size);
            let usable = limit / QNX6_DIR_ENTRY_SIZE * QNX6_DIR_ENTRY_SIZE;
            for raw in data[..usable].chunks_exact(QNX6_DIR_ENTRY_SIZE) {
                if self.entries.len() >= MAX_ENTRIES {
                    return;
                }
                self.entry(raw, parent, depth);
            }
        }
    }

    fn entry(&mut self, raw: &[u8], parent: &str, depth: usize) {
        let big_endian = self.layout.big_endian;
        let inode_number = rd_u32(raw, 0, big_endian).unwrap_or(0);
        let name_size = raw.get(4).copied().unwrap_or(0);
        if inode_number == 0 || name_size == 0 {
            return;
        }
        let name = if name_size == 0xFF {
            let logical = rd_u32(raw, 8, big_endian).unwrap_or(0);
            match self.layout.long_name(self.bytes, logical) {
                Some(name) => name,
                None => return,
            }
        } else if usize::from(name_size) <= QNX6_SHORT_NAME_MAX {
            fixed_string(raw.get(5..5 + usize::from(name_size)).unwrap_or(&[]))
        } else {
            return;
        };
        if name.is_empty() || name == "." || name == ".." {
            return;
        }
        let Some(record) = self.layout.inode(self.bytes, inode_number) else {
            return;
        };
        if !record.is_used() {
            return;
        }
        let path = join_path(parent, &name);
        let is_dir = record.is_dir();
        self.entries.push(qnx6_entry(
            &path,
            &name,
            inode_number,
            &record,
            qnx6_source(&record),
        ));
        if is_dir && depth < MAX_DEPTH && self.visited.insert(inode_number) {
            self.walk_dir(inode_number, &path, depth + 1);
        }
    }
}
