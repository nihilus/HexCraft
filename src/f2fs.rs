//! F2FS (Flash-Friendly File System) reader for an image held in memory.
//!
//! F2FS is the log-structured flash filesystem from Samsung. All metadata is
//! little-endian and addressed in blocks of `1 << log_blocksize` bytes (the
//! kernel supports a block size equal to its page size). The superblock sits at byte 1024 of block 0;
//! behind it the image is a sequence of areas of whole segments: checkpoint,
//! SIT, NAT, SSA and main.
//!
//! The reader parses the superblock, selects the newer of the two checkpoint
//! packs (each starting its own segment, header checksummed), reads the SIT
//! and NAT version bitmaps out of it, and walks the node tree from the root
//! inode. The NAT maps node ids to block addresses; the SIT tracks which
//! blocks of each main segment are valid; an inode's address array plus direct
//! and indirect node blocks map file offsets to data blocks. Compressed
//! clusters (LZ4 and Zstandard) are expanded when the crate's compression
//! module can decode them.
//!
//! Every address, offset and count read from the image is bounds-checked and
//! capped, so a hostile image yields an error or an unreadable entry instead
//! of a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::compress;

/// Superblock magic (`F2FS_SUPER_MAGIC`).
pub const F2FS_MAGIC: u32 = 0xF2F5_2010;
/// A null block address: the block or node has no data.
pub const NULL_ADDR: u32 = 0;
/// A preallocated block address; reads as zeros.
pub const NEW_ADDR: u32 = u32::MAX;
/// The first address of a compressed cluster, followed by the compressed data
/// blocks.
pub const COMPRESS_ADDR: u32 = u32::MAX - 1;

/// Byte offset of the superblock inside block 0 (`F2FS_SUPER_OFFSET`).
const SUPERBLOCK_OFFSET: usize = 1024;
/// Smallest accepted `log_blocksize`: a 4 KiB block.
const MIN_LOG_BLOCK_SIZE: u32 = 12;
/// Largest accepted `log_blocksize`: a 64 KiB block.
const MAX_LOG_BLOCK_SIZE: u32 = 16;
/// Smallest superblock prefix this reader needs: magic through `meta_ino`.
const SUPERBLOCK_CORE: usize = 108;

/// Offset of the superblock volume name, an array of UTF-16 code units.
const SB_VOLUME_NAME: usize = 124;
/// Number of UTF-16 code units reserved for the volume name.
const SB_VOLUME_NAME_UNITS: usize = 512;
/// Offset of `cp_payload`.
const SB_CP_PAYLOAD: usize = 1664;
/// Offset of the kernel `version` string.
const SB_VERSION: usize = 1668;
/// Offset of the `init_version` string.
const SB_INIT_VERSION: usize = 1924;
/// Offset of the feature flags.
const SB_FEATURE: usize = 2180;
/// Length of the version strings.
const VERSION_LEN: usize = 256;

/// Checkpoint flags marking a clean unmount.
const CP_UMOUNT_FLAG: u32 = 0x0000_0001;
/// Checkpoint flags announcing the relocated large-NAT-bitmap layout.
const CP_LARGE_NAT_BITMAP_FLAG: u32 = 0x0000_0400;

/// Offset of `sit_nat_version_bitmap` inside a checkpoint block.
const CP_BITMAP_OFFSET: usize = 192;
/// Offset of the `checksum_offset` field inside a checkpoint block.
const CP_CHECKSUM_OFFSET_FIELD: usize = 164;
/// Offset of `ckpt_flags`.
const CP_FLAGS: usize = 132;
/// Offset of `cp_pack_total_block_count`.
const CP_TOTAL_BLOCKS: usize = 136;
/// Offset of `cp_pack_start_sum`.
const CP_START_SUM: usize = 140;
/// Offset of `sit_ver_bitmap_bytesize`.
const CP_SIT_BITMAP_BYTES: usize = 156;
/// Offset of `nat_ver_bitmap_bytesize`.
const CP_NAT_BITMAP_BYTES: usize = 160;
/// Offset of `elapsed_time`.
const CP_ELAPSED_TIME: usize = 168;
/// Checkpoint packs per filesystem.
const CP_PACKS: u32 = 2;

/// `struct f2fs_nat_entry`: version, ino, block address.
const NAT_ENTRY_SIZE: usize = 9;
/// `struct f2fs_sit_entry`: vblocks, valid map, mtime.
const SIT_ENTRY_SIZE: usize = 74;
/// Bytes in a SIT valid-block map (`SIT_VBLOCK_MAP_SIZE`).
const SIT_VBLOCK_MAP_SIZE: usize = 64;
/// Valid blocks a SIT map covers.
const SIT_BLOCKS_PER_MAP: u32 = (SIT_VBLOCK_MAP_SIZE * 8) as u32;

/// `struct node_footer`.
const NODE_FOOTER_SIZE: usize = 24;
/// Node ids an inode carries after its address array (`DEF_NIDS_PER_INODE`).
const NIDS_PER_INODE: usize = 5;
/// Bytes of those node ids (`SIZE_OF_I_NID`).
const I_NID_SIZE: usize = NIDS_PER_INODE * 4;
/// End of the fixed inode fields, where `i_addr` or the extra attributes start.
const I_EXT_END: usize = 360;
/// Size of the union of extra inode attributes (`F2FS_TOTAL_EXTRA_ATTR_SIZE`).
const TOTAL_EXTRA_ATTR_SIZE: usize = 40;
/// Words reserved before inline data (`DEF_INLINE_RESERVED_SIZE`).
const INLINE_RESERVED_SIZE: u32 = 1;
/// Longest F2FS name.
const MAX_NAME_LEN: usize = 255;

/// Inline flag: the inode body starts with inline xattr data.
const INLINE_XATTR: u8 = 0x01;
/// Inline flag: file content lives in the inode body.
const INLINE_DATA: u8 = 0x02;
/// Inline flag: directory entries live in the inode body.
const INLINE_DENTRY: u8 = 0x04;
/// Inline flag: the extra attribute area is present.
const EXTRA_ATTR: u8 = 0x20;

/// `i_flags` bit marking a compressed file (`F2FS_COMPR_FL`).
const F2FS_COMPR_FL: u32 = 0x0000_0004;

/// Size of one directory entry (`SIZE_OF_DIR_ENTRY`).
const DENTRY_SIZE: usize = 11;
/// Bytes of file name per directory slot (`F2FS_SLOT_LEN`).
const SLOT_LEN: usize = 8;
/// Slots a dentry name can span.
const SLOT_DIVISOR: usize = (DENTRY_SIZE + SLOT_LEN) * 8 + 1;

/// `struct compress_data`: clen, checksum, four reserved words, then the data.
const COMPRESS_HEADER_SIZE: usize = 24;

/// Largest cluster this reader expands.
const MAX_CLUSTER_SIZE: u32 = 64;

/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Entries one tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory data read for one inode.
const MAX_DIR_BYTES: usize = 32 * 1024 * 1024;
/// File data materialized for one inode.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes one [`F2fs::read_range`] call returns at most.
const MAX_RANGE_BYTES: usize = 64 * 1024 * 1024;
/// Longest path kept while walking.
const MAX_PATH_BYTES: usize = 4096;

/// File type byte for a directory (`DT_DIR`).
const DT_DIR: u8 = 4;

const IFMT: u16 = 0o170000;
const IFDIR: u16 = 0o040000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an F2FS image could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum F2fsError {
    /// The image ends before a structure does.
    TooShort { needed: u64, available: u64 },
    /// No F2FS superblock magic at byte 1024.
    BadMagic,
    /// The superblock declares a block size this reader does not support.
    UnsupportedBlockSize(u32),
    /// A superblock field is missing or inconsistent.
    InvalidSuperblock(&'static str),
    /// Neither checkpoint pack is usable.
    NoValidCheckpoint,
}

impl fmt::Display for F2fsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "not an F2FS image (no superblock magic at 1024)"),
            Self::UnsupportedBlockSize(size) => {
                write!(f, "unsupported F2FS block size: {size}")
            }
            Self::InvalidSuperblock(reason) => {
                write!(f, "invalid F2FS superblock: {reason}")
            }
            Self::NoValidCheckpoint => write!(f, "no valid F2FS checkpoint pack"),
        }
    }
}

impl std::error::Error for F2fsError {}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(at..end)?.try_into().ok()?))
}

fn array_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    let end = at.checked_add(N)?;
    bytes.get(at..end)?.try_into().ok()
}

/// The bit `index` of a little-endian bitmap; a missing byte is zero.
fn bit_set(bitmap: &[u8], index: usize) -> bool {
    bitmap
        .get(index / 8)
        .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
}

/// Raw reflected CRC-32 (the kernel's `crc32_le`), seeded like F2FS does.
fn crc32_le(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

/// The checksum F2FS stores: `crc32_le(F2FS_SUPER_MAGIC, data)`.
fn f2fs_crc32(data: &[u8]) -> u32 {
    crc32_le(F2FS_MAGIC, data)
}

/// A NUL-terminated printable string from a fixed field.
fn c_string(bytes: &[u8], at: usize, length: usize) -> String {
    let Some(raw) = bytes.get(at..at.saturating_add(length)) else {
        return String::new();
    };
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    raw[..end]
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            }
        })
        .collect::<String>()
        .trim_end()
        .to_string()
}

// ---------------------------------------------------------------------------
// Superblock
// ---------------------------------------------------------------------------

/// The superblock summary of an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub magic: u32,
    pub major_version: u16,
    pub minor_version: u16,
    /// `log_sectorsize`, usually 9.
    pub log_sector_size: u32,
    /// `log_sectors_per_block`.
    pub log_sectors_per_block: u32,
    /// `log_blocksize`.
    pub log_block_size: u32,
    /// `log_blocks_per_seg`, 9 on standard images.
    pub log_blocks_per_segment: u32,
    /// Block size in bytes.
    pub block_size: u32,
    /// Blocks in one segment.
    pub blocks_per_segment: u32,
    /// `segs_per_sec`.
    pub segments_per_section: u32,
    /// `secs_per_zone`.
    pub sections_per_zone: u32,
    /// `block_count`: total blocks of the underlying device.
    pub block_count: u64,
    /// `section_count`.
    pub section_count: u32,
    /// `segment_count`.
    pub segment_count: u32,
    /// Segments of the checkpoint area.
    pub segment_count_checkpoint: u32,
    /// Segments of the SIT area.
    pub segment_count_sit: u32,
    /// Segments of the NAT area.
    pub segment_count_nat: u32,
    /// Segments of the SSA area.
    pub segment_count_ssa: u32,
    /// Segments of the main area.
    pub segment_count_main: u32,
    /// First block of segment 0, where the checkpoint area starts.
    pub segment0_block: u32,
    /// First checkpoint block.
    pub checkpoint_block: u32,
    /// First SIT block.
    pub sit_block: u32,
    /// First NAT block.
    pub nat_block: u32,
    /// First SSA block.
    pub ssa_block: u32,
    /// First main-area block.
    pub main_block: u32,
    /// Root inode number.
    pub root_ino: u32,
    /// Node inode number.
    pub node_ino: u32,
    /// Meta inode number.
    pub meta_ino: u32,
    /// Volume UUID.
    pub uuid: [u8; 16],
    /// `volume_name`, UTF-16 on disk, empty when unset.
    pub volume_name: String,
    /// Extra blocks of checkpoint payload.
    pub checkpoint_payload: u32,
    /// Kernel version that made the filesystem.
    pub version: String,
    /// Kernel version that created the filesystem.
    pub init_version: String,
    /// Feature flag word (`F2FS_FEATURE_*`).
    pub feature: u32,
}

impl VolumeInfo {
    /// Whether a `F2FS_FEATURE_*` bit is set.
    pub fn has_feature(&self, flag: u32) -> bool {
        self.feature & flag != 0
    }
}

fn parse_superblock(image: &[u8]) -> Result<VolumeInfo, F2fsError> {
    let available = image.len() as u64;
    if image.len() < SUPERBLOCK_OFFSET + SUPERBLOCK_CORE {
        return Err(F2fsError::TooShort {
            needed: (SUPERBLOCK_OFFSET + SUPERBLOCK_CORE) as u64,
            available,
        });
    }
    let sb = &image[SUPERBLOCK_OFFSET..];
    let magic = le32(sb, 0).ok_or(F2fsError::TooShort {
        needed: (SUPERBLOCK_OFFSET + SUPERBLOCK_CORE) as u64,
        available,
    })?;
    if magic != F2FS_MAGIC {
        return Err(F2fsError::BadMagic);
    }
    let log_block_size = le32(sb, 16).unwrap_or(0);
    if !(MIN_LOG_BLOCK_SIZE..=MAX_LOG_BLOCK_SIZE).contains(&log_block_size) {
        return Err(F2fsError::UnsupportedBlockSize(
            1u32.checked_shl(log_block_size).unwrap_or(0),
        ));
    }
    let block_size = 1u32 << log_block_size;
    let log_blocks_per_segment = le32(sb, 20).unwrap_or(0);
    if !(1..=16).contains(&log_blocks_per_segment) {
        return Err(F2fsError::InvalidSuperblock("blocks per segment"));
    }
    let blocks_per_segment = 1u32 << log_blocks_per_segment;

    let segments_per_section = le32(sb, 24).unwrap_or(0);
    let sections_per_zone = le32(sb, 28).unwrap_or(0);
    if segments_per_section == 0 || sections_per_zone == 0 {
        return Err(F2fsError::InvalidSuperblock("section or zone count"));
    }
    let section_count = le32(sb, 44).unwrap_or(0);
    let segment_count = le32(sb, 48).unwrap_or(0);
    let segment_count_checkpoint = le32(sb, 52).unwrap_or(0);
    let segment_count_sit = le32(sb, 56).unwrap_or(0);
    let segment_count_nat = le32(sb, 60).unwrap_or(0);
    let segment_count_ssa = le32(sb, 64).unwrap_or(0);
    let segment_count_main = le32(sb, 68).unwrap_or(0);
    if segment_count == 0 || segment_count_main == 0 || segment_count_main > segment_count {
        return Err(F2fsError::InvalidSuperblock("segment count"));
    }
    if segment_count > 1 << 23 {
        return Err(F2fsError::InvalidSuperblock("segment count too large"));
    }
    let segment0_block = le32(sb, 72).unwrap_or(0);
    let checkpoint_block = le32(sb, 76).unwrap_or(0);
    let sit_block = le32(sb, 80).unwrap_or(0);
    let nat_block = le32(sb, 84).unwrap_or(0);
    let ssa_block = le32(sb, 88).unwrap_or(0);
    let main_block = le32(sb, 92).unwrap_or(0);
    if segment0_block > checkpoint_block
        || checkpoint_block > sit_block
        || sit_block > nat_block
        || nat_block > ssa_block
        || ssa_block > main_block
    {
        return Err(F2fsError::InvalidSuperblock("area boundary"));
    }
    // Area starts and the declared device size must land on whole blocks
    // without overflowing at this block size.
    let block_count = le64(sb, 36).unwrap_or(0);
    if block_count.checked_mul(u64::from(block_size)).is_none() {
        return Err(F2fsError::InvalidSuperblock("block count"));
    }
    for area in [
        segment0_block,
        checkpoint_block,
        sit_block,
        nat_block,
        ssa_block,
        main_block,
    ] {
        if u64::from(area).checked_mul(u64::from(block_size)).is_none() {
            return Err(F2fsError::InvalidSuperblock("area boundary"));
        }
    }
    let root_ino = le32(sb, 96).unwrap_or(0);
    let node_ino = le32(sb, 100).unwrap_or(0);
    let meta_ino = le32(sb, 104).unwrap_or(0);

    let uuid = array_at::<16>(sb, 108).unwrap_or([0; 16]);
    let volume_name = volume_name(sb);
    let checkpoint_payload = le32(sb, SB_CP_PAYLOAD).unwrap_or(0);

    Ok(VolumeInfo {
        magic,
        major_version: le16(sb, 4).unwrap_or(0),
        minor_version: le16(sb, 6).unwrap_or(0),
        log_sector_size: le32(sb, 8).unwrap_or(0),
        log_sectors_per_block: le32(sb, 12).unwrap_or(0),
        log_block_size,
        log_blocks_per_segment,
        block_size,
        blocks_per_segment,
        segments_per_section,
        sections_per_zone,
        block_count,
        section_count,
        segment_count,
        segment_count_checkpoint,
        segment_count_sit,
        segment_count_nat,
        segment_count_ssa,
        segment_count_main,
        segment0_block,
        checkpoint_block,
        sit_block,
        nat_block,
        ssa_block,
        main_block,
        root_ino,
        node_ino,
        meta_ino,
        uuid,
        volume_name,
        checkpoint_payload,
        version: c_string(sb, SB_VERSION, VERSION_LEN),
        init_version: c_string(sb, SB_INIT_VERSION, VERSION_LEN),
        feature: le32(sb, SB_FEATURE).unwrap_or(0),
    })
}

fn volume_name(sb: &[u8]) -> String {
    let Some(raw) = sb.get(SB_VOLUME_NAME..SB_VOLUME_NAME + SB_VOLUME_NAME_UNITS * 2) else {
        return String::new();
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units).trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Checkpoint
// ---------------------------------------------------------------------------

/// The checkpoint pack the reader selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Selected pack, 1 or 2.
    pub current_pack: u8,
    /// The other pack, where the next checkpoint is written.
    pub next_pack: u8,
    /// Byte offset of the selected checkpoint block.
    pub offset: u64,
    /// Blocks in the selected pack (`cp_pack_total_block_count`).
    pub pack_blocks: u32,
    /// The pack's header checksum was valid.
    pub checksum_valid: bool,
    /// `checkpoint_ver`.
    pub version: u64,
    /// `user_block_count`.
    pub user_block_count: u64,
    /// `valid_block_count`.
    pub valid_block_count: u64,
    /// `rsvd_segment_count`.
    pub reserved_segment_count: u32,
    /// `overprov_segment_count`.
    pub overprovision_segment_count: u32,
    /// `free_segment_count`.
    pub free_segment_count: u32,
    /// Current node segments, one per active node log.
    pub current_node_segments: [u32; 8],
    /// Write offsets inside the current node segments.
    pub current_node_offsets: [u16; 8],
    /// Current data segments, one per active data log.
    pub current_data_segments: [u32; 8],
    /// Write offsets inside the current data segments.
    pub current_data_offsets: [u16; 8],
    /// `ckpt_flags`.
    pub flags: u32,
    /// First summary block (`cp_pack_start_sum`).
    pub pack_start_sum: u32,
    /// `valid_node_count`.
    pub valid_node_count: u32,
    /// `valid_inode_count`.
    pub valid_inode_count: u32,
    /// `next_free_nid`.
    pub next_free_nid: u32,
    /// Bytes of SIT version bitmap.
    pub sit_bitmap_bytes: u32,
    /// Bytes of NAT version bitmap.
    pub nat_bitmap_bytes: u32,
    /// Seconds the checkpoint took.
    pub elapsed_time: u64,
}

impl Checkpoint {
    /// The checkpoint was written by a clean unmount.
    pub fn is_clean(&self) -> bool {
        self.flags & CP_UMOUNT_FLAG != 0
    }
}

/// Read one checkpoint pack header, if the block at `address` holds a
/// structurally plausible checkpoint.
fn parse_checkpoint(
    image: &[u8],
    address: u32,
    pack: u8,
    blocks_per_segment: u32,
    block_size: usize,
) -> Option<Checkpoint> {
    let start = usize::try_from(address).ok()?.checked_mul(block_size)?;
    let block = image.get(start..start.checked_add(block_size)?)?;
    let checksum_offset = le32(block, CP_CHECKSUM_OFFSET_FIELD)? as usize;
    let checksum_stored = le32(block, checksum_offset)?;
    let checksum_valid = checksum_offset >= CP_BITMAP_OFFSET
        && checksum_offset + 4 <= block.len()
        && f2fs_crc32(&block[..checksum_offset]) == checksum_stored;
    let pack_blocks = le32(block, CP_TOTAL_BLOCKS)?;
    let pack_start_sum = le32(block, CP_START_SUM)?;
    if pack_blocks <= CP_PACKS || pack_blocks > blocks_per_segment {
        return None;
    }
    if pack_start_sum == 0 || pack_start_sum >= blocks_per_segment {
        return None;
    }
    let sit_bitmap_bytes = le32(block, CP_SIT_BITMAP_BYTES)?;
    let nat_bitmap_bytes = le32(block, CP_NAT_BITMAP_BYTES)?;
    if sit_bitmap_bytes == 0 || nat_bitmap_bytes == 0 {
        return None;
    }
    // The bitmaps share the checkpoint block (and maybe the next one); a
    // hostile size must not be trusted, though they are only read through
    // bounds-checked slices.
    if sit_bitmap_bytes as usize > 1 << 20 || nat_bitmap_bytes as usize > 1 << 20 {
        return None;
    }
    let mut current_node_segments = [0u32; 8];
    let mut current_node_offsets = [0u16; 8];
    for (index, slot) in current_node_segments.iter_mut().enumerate() {
        *slot = le32(block, 36 + index * 4)?;
    }
    for (index, slot) in current_node_offsets.iter_mut().enumerate() {
        *slot = le16(block, 68 + index * 2)?;
    }
    let mut current_data_segments = [0u32; 8];
    let mut current_data_offsets = [0u16; 8];
    for (index, slot) in current_data_segments.iter_mut().enumerate() {
        *slot = le32(block, 84 + index * 4)?;
    }
    for (index, slot) in current_data_offsets.iter_mut().enumerate() {
        *slot = le16(block, 116 + index * 2)?;
    }
    Some(Checkpoint {
        current_pack: pack,
        next_pack: if pack == 1 { 2 } else { 1 },
        offset: start as u64,
        pack_blocks,
        checksum_valid,
        version: le64(block, 0)?,
        user_block_count: le64(block, 8)?,
        valid_block_count: le64(block, 16)?,
        reserved_segment_count: le32(block, 24)?,
        overprovision_segment_count: le32(block, 28)?,
        free_segment_count: le32(block, 32)?,
        current_node_segments,
        current_node_offsets,
        current_data_segments,
        current_data_offsets,
        flags: le32(block, CP_FLAGS)?,
        pack_start_sum,
        valid_node_count: le32(block, 144)?,
        valid_inode_count: le32(block, 148)?,
        next_free_nid: le32(block, 152)?,
        sit_bitmap_bytes,
        nat_bitmap_bytes,
        elapsed_time: le64(block, CP_ELAPSED_TIME)?,
    })
}

/// Whether `candidate` should be preferred over `current`.
fn preferred(current: &Checkpoint, candidate: &Checkpoint) -> bool {
    match (current.checksum_valid, candidate.checksum_valid) {
        (true, true) | (false, false) => candidate.version > current.version,
        (true, false) => false,
        (false, true) => true,
    }
}

fn select_checkpoint(image: &[u8], info: &VolumeInfo) -> Result<Checkpoint, F2fsError> {
    let blocks = info.blocks_per_segment;
    let block_size = info.block_size as usize;
    let first = parse_checkpoint(image, info.checkpoint_block, 1, blocks, block_size);
    let second = info
        .checkpoint_block
        .checked_add(blocks)
        .and_then(|address| parse_checkpoint(image, address, 2, blocks, block_size));
    match (first, second) {
        (Some(first), Some(second)) => {
            if preferred(&first, &second) {
                Ok(second)
            } else {
                Ok(first)
            }
        }
        (Some(checkpoint), None) | (None, Some(checkpoint)) => Ok(checkpoint),
        (None, None) => Err(F2fsError::NoValidCheckpoint),
    }
}

/// Copy `length` bitmap bytes at `at`, padded with zeros to `needed` bytes.
fn bitmap_at(image: &[u8], at: usize, length: usize, needed: usize) -> Vec<u8> {
    let mut bitmap = vec![0u8; needed.max(length)];
    if let Some(source) = image.get(at..at.saturating_add(length)) {
        bitmap[..source.len()].copy_from_slice(source);
    }
    bitmap.truncate(needed.max(length));
    bitmap
}

// ---------------------------------------------------------------------------
// NAT and SIT entries
// ---------------------------------------------------------------------------

/// One NAT entry: what a node id currently maps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatEntry {
    pub nid: u32,
    /// Entry version, bumped on every update.
    pub version: u8,
    /// Inode that owns the node.
    pub ino: u32,
    /// Block address of the node; 0 when the node id is free.
    pub block_address: u32,
}

/// One SIT entry: the valid-block map of a main-area segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SitEntry {
    pub segno: u32,
    /// Raw `vblocks` word: 10-bit valid count, 6-bit allocation type.
    pub vblocks: u16,
    /// One bit per block, set when the block holds live data.
    pub valid_map: [u8; SIT_VBLOCK_MAP_SIZE],
    /// Segment age for the cleaner.
    pub mtime: u64,
}

impl SitEntry {
    /// Live blocks in the segment.
    pub fn valid_blocks(&self) -> u16 {
        self.vblocks & 0x03FF
    }

    /// Allocation type of the segment (`CURSEG_*`).
    pub fn allocation_type(&self) -> u16 {
        self.vblocks >> 10
    }

    /// Whether block `index` of the segment is live.
    pub fn is_valid_block(&self, index: u32) -> bool {
        index < SIT_BLOCKS_PER_MAP && bit_set(&self.valid_map, index as usize)
    }
}

// ---------------------------------------------------------------------------
// Nodes and inodes
// ---------------------------------------------------------------------------

/// The footer every node block ends with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    /// Block address the node was read from.
    pub block_address: u32,
    /// Node id stored in the footer.
    pub nid: u32,
    /// Inode the node belongs to.
    pub ino: u32,
    /// Cold/fsync/dentry marks and the offset in the parent.
    pub flag: u32,
    /// Checkpoint version the node was written at.
    pub checkpoint_version: u64,
    /// Block address of the next node of the same file.
    pub next_block: u32,
}

impl Node {
    /// The block is an inode block (footer ino equals nid).
    pub fn is_inode(&self) -> bool {
        self.ino == self.nid
    }
}

/// A timestamp split into seconds and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

/// The largest extent an inode caches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Extent {
    /// First file offset of the extent.
    pub first_offset: u32,
    /// First block address.
    pub block: u32,
    /// Blocks in the extent.
    pub length: u32,
}

/// An inode read from a node block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u32,
    pub mode: u16,
    pub advise: u8,
    /// Inline and attribute flags (`F2FS_INLINE_*`, `F2FS_EXTRA_ATTR`).
    pub inline_flags: u8,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub size: u64,
    pub blocks: u64,
    pub atime: Timestamp,
    pub ctime: Timestamp,
    pub mtime: Timestamp,
    pub generation: u32,
    /// Depth of a hashed directory.
    pub current_depth: u32,
    /// Node id of the extended attributes, 0 when none.
    pub xattr_nid: u32,
    /// File attribute bits (`F2FS_COMPR_FL` and friends).
    pub flags: u32,
    pub parent_ino: u32,
    /// Length of the stored name.
    pub name_len: u32,
    /// Last path component, best effort.
    pub name: String,
    pub dir_level: u8,
    pub extent: Extent,
    /// Extra attribute bytes, 0 without `F2FS_EXTRA_ATTR`.
    pub extra_isize: u16,
    /// Inline xattr words, 0 without inline xattrs.
    pub inline_xattr_size: u16,
    pub project_id: u32,
    /// Creation time, when the extra attribute area has it.
    pub creation_time: Option<Timestamp>,
    /// Compressed blocks, when the extra attribute area has the field.
    pub compressed_blocks: u64,
    /// Compression algorithm number (`COMPRESS_*`).
    pub compress_algorithm: u8,
    /// `log2` of the cluster size, in blocks.
    pub log_cluster_size: u8,
    /// Compression flags: checksum bit and level.
    pub compress_flag: u16,
    /// Blocks per compressed cluster, 0 for an invalid declaration.
    pub cluster_size: u32,
    /// Node ids for the direct, indirect and double-indirect levels.
    nids: [u32; NIDS_PER_INODE],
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

    pub fn is_compressed(&self) -> bool {
        self.flags & F2FS_COMPR_FL != 0
    }

    pub fn has_inline_data(&self) -> bool {
        self.inline_flags & INLINE_DATA != 0
    }

    pub fn has_inline_dentry(&self) -> bool {
        self.inline_flags & INLINE_DENTRY != 0
    }

    pub fn has_inline_xattr(&self) -> bool {
        self.inline_flags & INLINE_XATTR != 0
    }

    pub fn has_extra_attr(&self) -> bool {
        self.inline_flags & EXTRA_ATTR != 0
    }
}

/// The compression algorithm an inode declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressAlgorithm {
    /// LZO.
    Lzo,
    /// LZ4 raw block.
    Lz4,
    /// Zstandard frame.
    Zstd,
    /// LZO with run-length encoding.
    LzoRle,
    /// LZMA.
    Lzma,
    /// Raw DEFLATE.
    Deflate,
    /// A number this reader does not know.
    Unknown(u8),
}

impl CompressAlgorithm {
    pub fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Lzo,
            1 => Self::Lz4,
            2 => Self::Zstd,
            3 => Self::LzoRle,
            4 => Self::Lzma,
            5 => Self::Deflate,
            other => Self::Unknown(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Lzo => "lzo",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
            Self::LzoRle => "lzo-rle",
            Self::Lzma => "lzma",
            Self::Deflate => "deflate",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the filesystem root, `/`-separated and starting with `/`.
    pub path: String,
    pub name: String,
    pub ino: u32,
    /// `i_mode` of the inode, 0 when it could not be read.
    pub mode: u16,
    /// Directory entry type byte (`DT_*`).
    pub file_type: u8,
    pub is_dir: bool,
    pub size: u64,
    /// Symlink target, when the entry is a symlink.
    pub symlink_target: Option<String>,
}

/// A name read out of a directory inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    ino: u32,
    file_type: u8,
}

// ---------------------------------------------------------------------------
// The filesystem
// ---------------------------------------------------------------------------

/// A parsed F2FS image.
pub struct F2fs<'a> {
    image: &'a [u8],
    info: VolumeInfo,
    checkpoint: Checkpoint,
    sit_bitmap: Vec<u8>,
    nat_bitmap: Vec<u8>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> F2fs<'a> {
    /// Parse the superblock, select a checkpoint pack and walk the tree.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, F2fsError> {
        let info = parse_superblock(bytes)?;
        let checkpoint = select_checkpoint(bytes, &info)?;
        let sit_blocks = u64::from(info.segment_count_sit / 2) * u64::from(info.blocks_per_segment);
        let nat_blocks = u64::from(info.segment_count_nat / 2) * u64::from(info.blocks_per_segment);
        let (sit_bitmap, nat_bitmap) =
            extract_bitmaps(bytes, &checkpoint, &info, sit_blocks, nat_blocks);
        let mut filesystem = Self {
            image: bytes,
            info,
            checkpoint,
            sit_bitmap,
            nat_bitmap,
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        let root = filesystem.info.root_ino;
        if let Some(inode) = filesystem.inode(root) {
            filesystem.index.insert(String::new(), 0);
            filesystem.entries.push(Entry {
                path: "/".to_string(),
                name: String::new(),
                ino: root,
                mode: inode.mode,
                file_type: DT_DIR,
                is_dir: inode.is_dir(),
                size: inode.size,
                symlink_target: None,
            });
            if inode.is_dir() {
                let mut visited = BTreeSet::new();
                filesystem.walk(root, "", 0, &mut visited);
            }
        }
        Ok(filesystem)
    }

    /// The parsed superblock.
    pub fn volume_info(&self) -> VolumeInfo {
        self.info.clone()
    }

    /// The selected checkpoint pack.
    pub fn checkpoint(&self) -> &Checkpoint {
        &self.checkpoint
    }

    /// The SIT version bitmap of the selected checkpoint, one bit per SIT
    /// block: set means the second copy of the block is current.
    pub fn sit_bitmap(&self) -> &[u8] {
        &self.sit_bitmap
    }

    /// The NAT version bitmap of the selected checkpoint, one bit per NAT
    /// block: set means the second copy of the block is current.
    pub fn nat_bitmap(&self) -> &[u8] {
        &self.nat_bitmap
    }

    /// Every file and directory below the root, depth-first, root first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path, with or without a leading `/`.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let path = path.trim_matches('/');
        self.index
            .get(path)
            .and_then(|index| self.entries.get(*index))
    }

    /// Block size in bytes, as declared in the superblock.
    fn block_size(&self) -> usize {
        self.info.block_size as usize
    }

    /// Addresses in an inode body (`F2FS_DEF_ADDRS_PER_INODE`).
    fn def_addrs_per_inode(&self) -> u32 {
        let addrs = self
            .block_size()
            .saturating_sub(I_EXT_END + I_NID_SIZE + NODE_FOOTER_SIZE)
            / 4;
        u32::try_from(addrs).unwrap_or(0)
    }

    /// Addresses in a direct node block and node ids in an indirect node
    /// block: both are `(blocksize - footer) / 4`.
    fn entries_per_node_block(&self) -> u32 {
        let entries = self.block_size().saturating_sub(NODE_FOOTER_SIZE) / 4;
        u32::try_from(entries).unwrap_or(0)
    }

    /// Directory entries in one block.
    fn nr_dentry_in_block(&self) -> usize {
        (8 * self.block_size()) / SLOT_DIVISOR
    }

    /// Bytes of one block's dentry validity bitmap.
    fn dentry_bitmap_size(&self) -> usize {
        self.nr_dentry_in_block().div_ceil(8)
    }

    /// The NAT entry of a node id, or `None` when it lies outside the NAT.
    pub fn nat(&self, nid: u32) -> Option<NatEntry> {
        let per_block = u32::try_from(self.block_size() / NAT_ENTRY_SIZE).ok()?;
        let block_offset = nid / per_block;
        let address = self.nat_block_address(block_offset)?;
        let block =
            self.block_in_area(address, self.info.nat_block, u64::from(self.info.ssa_block))?;
        let at = usize::try_from(nid % per_block)
            .ok()?
            .checked_mul(NAT_ENTRY_SIZE)?;
        Some(NatEntry {
            nid,
            version: *block.get(at)?,
            ino: le32(block, at + 1)?,
            block_address: le32(block, at + 5)?,
        })
    }

    /// Where the NAT entry block `block_offset` lives, honouring the version
    /// bitmap: entries are stored in segment-sized pairs, and the bitmap picks
    /// which copy of the pair is current.
    fn nat_block_address(&self, block_offset: u32) -> Option<u32> {
        let blocks_per_segment = self.info.blocks_per_segment;
        let doubled = block_offset.checked_mul(2)?;
        let within = block_offset & (blocks_per_segment - 1);
        let mut address = self
            .info
            .nat_block
            .checked_add(doubled.checked_sub(within)?)?;
        if bit_set(&self.nat_bitmap, block_offset as usize) {
            address = address.checked_add(blocks_per_segment)?;
        }
        Some(address)
    }

    /// The SIT entry of a main-area segment.
    pub fn sit(&self, segno: u32) -> Option<SitEntry> {
        if segno >= self.info.segment_count_main {
            return None;
        }
        let per_block = u32::try_from(self.block_size() / SIT_ENTRY_SIZE).ok()?;
        let block_offset = segno / per_block;
        let sit_blocks = u32::try_from(
            u64::from(self.info.segment_count_sit / 2) * u64::from(self.info.blocks_per_segment),
        )
        .ok()?;
        let mut address = self.info.sit_block.checked_add(block_offset)?;
        if bit_set(&self.sit_bitmap, block_offset as usize) {
            address = address.checked_add(sit_blocks)?;
        }
        let block =
            self.block_in_area(address, self.info.sit_block, u64::from(self.info.nat_block))?;
        let at = usize::try_from(segno % per_block)
            .ok()?
            .checked_mul(SIT_ENTRY_SIZE)?;
        let vblocks = le16(block, at)?;
        let valid_map = array_at::<SIT_VBLOCK_MAP_SIZE>(block, at + 2)?;
        Some(SitEntry {
            segno,
            vblocks,
            valid_map,
            mtime: le64(block, at + 2 + SIT_VBLOCK_MAP_SIZE)?,
        })
    }

    /// The node block a node id maps to, with its footer.
    pub fn node(&self, nid: u32) -> Option<Node> {
        let entry = self.nat(nid)?;
        let block = self.data_block(entry.block_address)?;
        let footer = node_footer(block)?;
        if footer.nid != nid {
            return None;
        }
        Some(Node {
            block_address: entry.block_address,
            nid: footer.nid,
            ino: footer.ino,
            flag: footer.flag,
            checkpoint_version: footer.checkpoint_version,
            next_block: footer.next_block,
        })
    }

    /// Parse an inode by inode number (which is also its node id).
    pub fn inode(&self, ino: u32) -> Option<Inode> {
        let block = self.node_block(ino)?;
        let footer = node_footer(block)?;
        if footer.ino != ino || footer.nid != ino {
            return None;
        }
        self.parse_inode(ino, block)
    }

    /// The raw block address of a logical block of a file, following direct,
    /// indirect and double-indirect node pointers.
    ///
    /// Addresses are returned raw: [`NULL_ADDR`] is a hole, [`NEW_ADDR`] a
    /// preallocated block, [`COMPRESS_ADDR`] the head of a compressed cluster.
    pub fn block_address(&self, inode: &Inode, logical: u64) -> Option<u32> {
        let direct = self.addrs_per_inode(inode)?;
        let per_block = u64::from(self.addrs_per_block(inode));
        if logical < direct {
            let block = self.node_block(inode.ino)?;
            let extra = u64::from(self.extra_words(inode));
            let index = extra.checked_add(logical)?;
            let at = I_EXT_END.checked_add(usize::try_from(index).ok()?.checked_mul(4)?)?;
            return le32(block, at);
        }
        let mut index = logical - direct;
        if index < per_block {
            return self.direct_address(inode.nids[0], index);
        }
        index -= per_block;
        if index < per_block {
            return self.direct_address(inode.nids[1], index);
        }
        index -= per_block;
        let indirect = per_block.checked_mul(u64::from(self.entries_per_node_block()))?;
        if index < indirect {
            let nid = self.indirect_nid(inode.nids[2], index / per_block)?;
            return self.direct_address(nid, index % per_block);
        }
        index -= indirect;
        if index < indirect {
            let nid = self.indirect_nid(inode.nids[3], index / per_block)?;
            return self.direct_address(nid, index % per_block);
        }
        index -= indirect;
        let double_indirect = indirect.checked_mul(u64::from(self.entries_per_node_block()))?;
        if index < double_indirect {
            let first = self.indirect_nid(inode.nids[4], index / indirect)?;
            let second = self.indirect_nid(
                first,
                (index / per_block) % u64::from(self.entries_per_node_block()),
            )?;
            return self.direct_address(second, index % per_block);
        }
        None
    }

    /// The bytes of a file or symlink, all of them. Directories, device nodes
    /// and files larger than the cap yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let inode = self.inode(entry.ino)?;
        if inode.is_dir() || (!inode.is_file() && !inode.is_symlink()) {
            return None;
        }
        if inode.size > MAX_FILE_BYTES {
            return None;
        }
        let length = usize::try_from(inode.size).ok()?;
        self.read_data(&inode, 0, length)
    }

    /// Up to `length` bytes of a file at `offset`, clamped to the file size and
    /// [`MAX_RANGE_BYTES`]. Only the blocks the range touches are mapped.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        let inode = self.inode(entry.ino)?;
        if inode.is_dir() || (!inode.is_file() && !inode.is_symlink()) {
            return None;
        }
        self.read_data(&inode, offset, length.min(MAX_RANGE_BYTES))
    }

    // -- block access -------------------------------------------------------

    /// A block of the image by address.
    fn block(&self, address: u32) -> Option<&'a [u8]> {
        let start = usize::try_from(address)
            .ok()?
            .checked_mul(self.block_size())?;
        self.image.get(start..start.checked_add(self.block_size())?)
    }

    /// A block inside `[start, end)`, both in block addresses.
    fn block_in_area(&self, address: u32, start: u32, end: u64) -> Option<&'a [u8]> {
        let address = u64::from(address);
        if address < u64::from(start) || address >= end {
            return None;
        }
        self.block(u32::try_from(address).ok()?)
    }

    /// Whether an address can hold file or node data of the main area.
    fn valid_data_address(&self, address: u32) -> bool {
        if address < self.info.main_block {
            return false;
        }
        let end = u64::from(self.info.segment0_block)
            + u64::from(self.info.segment_count) * u64::from(self.info.blocks_per_segment);
        u64::from(address) < end
    }

    /// A data or node block of the main area.
    fn data_block(&self, address: u32) -> Option<&'a [u8]> {
        if !self.valid_data_address(address) {
            return None;
        }
        self.block(address)
    }

    /// The node block a node id maps to, without interpreting its contents.
    fn node_block(&self, nid: u32) -> Option<&'a [u8]> {
        let entry = self.nat(nid)?;
        if entry.block_address == NULL_ADDR {
            return None;
        }
        let block = self.data_block(entry.block_address)?;
        if node_footer(block)?.nid != nid {
            return None;
        }
        Some(block)
    }

    /// One address of a direct node block.
    fn direct_address(&self, nid: u32, index: u64) -> Option<u32> {
        if index >= u64::from(self.entries_per_node_block()) {
            return None;
        }
        if nid == NULL_ADDR {
            return Some(NULL_ADDR);
        }
        let block = self.node_block(nid)?;
        let footer = node_footer(block)?;
        if footer.ino == footer.nid {
            return None;
        }
        le32(block, usize::try_from(index).ok()?.checked_mul(4)?)
    }

    /// One node id of an indirect node block.
    fn indirect_nid(&self, nid: u32, index: u64) -> Option<u32> {
        if index >= u64::from(self.entries_per_node_block()) {
            return None;
        }
        if nid == NULL_ADDR {
            return Some(NULL_ADDR);
        }
        let block = self.node_block(nid)?;
        let footer = node_footer(block)?;
        if footer.ino == footer.nid {
            return None;
        }
        le32(block, usize::try_from(index).ok()?.checked_mul(4)?)
    }

    // -- inode layout -------------------------------------------------------

    fn extra_words(&self, inode: &Inode) -> u32 {
        if inode.has_extra_attr() {
            u32::from(inode.extra_isize) / 4
        } else {
            0
        }
    }

    fn inline_xattr_words(&self, inode: &Inode) -> u32 {
        if inode.has_inline_xattr() {
            u32::from(inode.inline_xattr_size)
        } else {
            0
        }
    }

    fn addrs_per_inode(&self, inode: &Inode) -> Option<u64> {
        let mut addrs = u64::from(self.def_addrs_per_inode())
            .checked_sub(u64::from(self.extra_words(inode)))?
            .checked_sub(u64::from(self.inline_xattr_words(inode)))?;
        if inode.is_compressed() {
            if inode.cluster_size == 0 {
                return None;
            }
            addrs &= !(u64::from(inode.cluster_size) - 1);
        }
        Some(addrs)
    }

    fn addrs_per_block(&self, inode: &Inode) -> u32 {
        if !inode.is_compressed() {
            return self.entries_per_node_block();
        }
        match inode.cluster_size {
            0 => 0,
            cluster => self.entries_per_node_block() & !(cluster - 1),
        }
    }

    /// Bytes available for inline data or an inline directory.
    fn max_inline_data(&self, inode: &Inode) -> Option<u64> {
        let words = u64::from(self.def_addrs_per_inode())
            .checked_sub(u64::from(self.extra_words(inode)))?
            .checked_sub(u64::from(self.inline_xattr_words(inode)))?
            .checked_sub(u64::from(INLINE_RESERVED_SIZE))?;
        words.checked_mul(4)
    }

    /// Byte offset of the inline data area inside the inode block.
    fn inline_data_offset(&self, inode: &Inode) -> Option<usize> {
        I_EXT_END
            .checked_add(
                usize::try_from(self.extra_words(inode))
                    .ok()?
                    .checked_mul(4)?,
            )?
            .checked_add(INLINE_RESERVED_SIZE as usize * 4)
    }

    fn inline_area(&self, inode: &Inode) -> Option<&'a [u8]> {
        let block = self.node_block(inode.ino)?;
        let start = self.inline_data_offset(inode)?;
        let length = usize::try_from(self.max_inline_data(inode)?).ok()?;
        block.get(start..start.checked_add(length)?)
    }

    fn inline_data(&self, inode: &Inode) -> Option<&'a [u8]> {
        let area = self.inline_area(inode)?;
        let length = usize::try_from(inode.size.min(self.max_inline_data(inode)?)).ok()?;
        area.get(..length)
    }

    fn parse_inode(&self, ino: u32, block: &[u8]) -> Option<Inode> {
        let inline_flags = *block.get(3)?;
        let extra_attr = inline_flags & EXTRA_ATTR != 0;
        let extra_isize = if extra_attr {
            le16(block, I_EXT_END)?
        } else {
            0
        };
        if extra_attr && (usize::from(extra_isize) > TOTAL_EXTRA_ATTR_SIZE || extra_isize % 4 != 0)
        {
            return None;
        }
        let fits = |offset: usize, size: usize| {
            extra_attr
                && offset
                    .checked_add(size)
                    .is_some_and(|end| end <= usize::from(extra_isize))
        };
        let inline_xattr_size = if fits(2, 2) {
            le16(block, I_EXT_END + 2)?
        } else {
            0
        };
        let project_id = if fits(4, 4) {
            le32(block, I_EXT_END + 4)?
        } else {
            0
        };
        let creation_time = if fits(12, 8) {
            Some(Timestamp {
                seconds: le64(block, I_EXT_END + 12)?,
                nanoseconds: if fits(20, 4) {
                    le32(block, I_EXT_END + 20)?
                } else {
                    0
                },
            })
        } else {
            None
        };
        let compressed_blocks = if fits(24, 8) {
            le64(block, I_EXT_END + 24)?
        } else {
            0
        };
        let compress_algorithm = if fits(32, 1) {
            *block.get(I_EXT_END + 32)?
        } else {
            0
        };
        let log_cluster_size = if fits(33, 1) {
            *block.get(I_EXT_END + 33)?
        } else {
            0
        };
        let compress_flag = if fits(34, 2) {
            le16(block, I_EXT_END + 34)?
        } else {
            0
        };

        let flags = le32(block, 80)?;
        let cluster_size = if flags & F2FS_COMPR_FL != 0 {
            match 1u32.checked_shl(u32::from(log_cluster_size)) {
                Some(size) if size <= MAX_CLUSTER_SIZE && size <= self.info.blocks_per_segment => {
                    size
                }
                _ => 0,
            }
        } else {
            1
        };

        let name_len = le32(block, 88)?;
        let name = if name_len as usize <= MAX_NAME_LEN {
            let raw = block.get(92..92 + name_len as usize)?;
            String::from_utf8_lossy(raw)
                .trim_end_matches('\0')
                .to_string()
        } else {
            String::new()
        };

        let nid_base = self
            .block_size()
            .checked_sub(NODE_FOOTER_SIZE + I_NID_SIZE)?;
        let mut nids = [0u32; NIDS_PER_INODE];
        for (index, slot) in nids.iter_mut().enumerate() {
            *slot = le32(block, nid_base.checked_add(index.checked_mul(4)?)?)?;
        }

        Some(Inode {
            ino,
            mode: le16(block, 0)?,
            advise: *block.get(2)?,
            inline_flags,
            uid: le32(block, 4)?,
            gid: le32(block, 8)?,
            links: le32(block, 12)?,
            size: le64(block, 16)?,
            blocks: le64(block, 24)?,
            atime: Timestamp {
                seconds: le64(block, 32)?,
                nanoseconds: le32(block, 56)?,
            },
            ctime: Timestamp {
                seconds: le64(block, 40)?,
                nanoseconds: le32(block, 60)?,
            },
            mtime: Timestamp {
                seconds: le64(block, 48)?,
                nanoseconds: le32(block, 64)?,
            },
            generation: le32(block, 68)?,
            current_depth: le32(block, 72)?,
            xattr_nid: le32(block, 76)?,
            flags,
            parent_ino: le32(block, 84)?,
            name_len,
            name,
            dir_level: *block.get(347)?,
            extent: Extent {
                first_offset: le32(block, 348)?,
                block: le32(block, 352)?,
                length: le32(block, 356)?,
            },
            extra_isize,
            inline_xattr_size,
            project_id,
            creation_time,
            compressed_blocks,
            compress_algorithm,
            log_cluster_size,
            compress_flag,
            cluster_size,
            nids,
        })
    }

    // -- file data ----------------------------------------------------------

    fn read_data(&self, inode: &Inode, offset: u64, length: usize) -> Option<Vec<u8>> {
        if length == 0 || offset >= inode.size {
            return Some(Vec::new());
        }
        let want = (length as u64).min(inode.size - offset).min(MAX_FILE_BYTES) as usize;
        if inode.has_inline_data() {
            let inline = self.inline_data(inode)?;
            let start = usize::try_from(offset).ok()?;
            if start >= inline.len() {
                return Some(Vec::new());
            }
            let end = start.checked_add(want)?.min(inline.len());
            return Some(inline.get(start..end)?.to_vec());
        }
        let block_size = u64::try_from(self.block_size()).ok()?;
        let cluster = u64::from(inode.cluster_size.max(1));
        let mut out = Vec::with_capacity(want.min(1 << 20));
        while out.len() < want {
            let position = offset.checked_add(out.len() as u64)?;
            let logical = position / block_size;
            let within = usize::try_from(position % block_size).ok()?;
            let take = (self.block_size() - within).min(want - out.len());
            if inode.is_compressed() {
                let cluster_start = logical.checked_sub(logical % cluster)?;
                if self.block_address(inode, cluster_start)? == COMPRESS_ADDR {
                    let data = self.decompress_cluster(inode, cluster_start)?;
                    let start = usize::try_from(logical - cluster_start)
                        .ok()?
                        .checked_mul(self.block_size())?
                        .checked_add(within)?;
                    let available = data.len().checked_sub(start)?;
                    let take = take.min(available);
                    if take == 0 {
                        return None;
                    }
                    out.extend_from_slice(data.get(start..start.checked_add(take)?)?);
                    continue;
                }
            }
            match self.block_address(inode, logical)? {
                NULL_ADDR | NEW_ADDR => out.resize(out.len().checked_add(take)?, 0),
                COMPRESS_ADDR => return None,
                address => {
                    let block = self.data_block(address)?;
                    out.extend_from_slice(block.get(within..within.checked_add(take)?)?);
                }
            }
        }
        Some(out)
    }

    /// Expand one compressed cluster into its full block-aligned contents.
    fn decompress_cluster(&self, inode: &Inode, cluster_start: u64) -> Option<Vec<u8>> {
        let cluster_size = inode.cluster_size;
        if cluster_size == 0 {
            return None;
        }
        let expected = usize::try_from(cluster_size)
            .ok()?
            .checked_mul(self.block_size())?;
        let mut raw = Vec::new();
        let mut ended = false;
        for index in 0..u64::from(cluster_size) {
            let address = self.block_address(inode, cluster_start.checked_add(index)?)?;
            if index == 0 {
                if address != COMPRESS_ADDR {
                    return None;
                }
                continue;
            }
            match address {
                NULL_ADDR | NEW_ADDR => ended = true,
                COMPRESS_ADDR => return None,
                address => {
                    if ended {
                        return None;
                    }
                    let block = self.data_block(address)?;
                    raw.extend_from_slice(block);
                }
            }
        }
        if raw.len() < COMPRESS_HEADER_SIZE {
            return None;
        }
        let clen = usize::try_from(le32(&raw, 0)?).ok()?;
        if clen > raw.len() - COMPRESS_HEADER_SIZE {
            return None;
        }
        let data = raw.get(COMPRESS_HEADER_SIZE..COMPRESS_HEADER_SIZE.checked_add(clen)?)?;
        let expanded = match CompressAlgorithm::from_raw(inode.compress_algorithm) {
            CompressAlgorithm::Lz4 => compress::decompress_lz4_block(data, expected).ok()?,
            CompressAlgorithm::Zstd => {
                compress::decompress_as(compress::Compression::Zstd, data, expected).ok()?
            }
            _ => return None,
        };
        if expanded.len() > expected {
            return None;
        }
        Some(expanded)
    }

    // -- directories --------------------------------------------------------

    fn directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        if inode.has_inline_dentry() {
            return self.inline_directory_entries(inode);
        }
        let length = usize::try_from(inode.size)
            .unwrap_or(usize::MAX)
            .min(MAX_DIR_BYTES);
        let Some(data) = self.read_data(inode, 0, length) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        let block_size = self.block_size();
        let nr_dentry = self.nr_dentry_in_block();
        let bitmap_size = self.dentry_bitmap_size();
        for block in data.chunks_exact(block_size) {
            if entries.len() >= MAX_ENTRIES {
                break;
            }
            let bitmap = block.get(..bitmap_size).unwrap_or(&[]);
            let reserved = block_size
                .saturating_sub(bitmap_size)
                .saturating_sub(nr_dentry * (DENTRY_SIZE + SLOT_LEN));
            let dentries_at = bitmap_size + reserved;
            let Some(dentries) = block.get(dentries_at..) else {
                continue;
            };
            let names = dentries.get(nr_dentry * DENTRY_SIZE..).unwrap_or(&[]);
            self.parse_dentry_area(bitmap, dentries, names, nr_dentry, &mut entries);
        }
        entries
    }

    fn inline_directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        let Some(area) = self.inline_area(inode) else {
            return Vec::new();
        };
        let slots = area.len() * 8 / SLOT_DIVISOR;
        let bitmap_size = slots.div_ceil(8);
        let reserved = area
            .len()
            .saturating_sub((DENTRY_SIZE + SLOT_LEN) * slots + bitmap_size);
        let Some(bitmap) = area.get(..bitmap_size) else {
            return Vec::new();
        };
        let dentries_at = bitmap_size + reserved;
        let Some(dentries) = area.get(dentries_at..) else {
            return Vec::new();
        };
        let names = dentries.get(slots * DENTRY_SIZE..).unwrap_or(&[]);
        let mut entries = Vec::new();
        self.parse_dentry_area(bitmap, dentries, names, slots, &mut entries);
        entries
    }

    fn parse_dentry_area(
        &self,
        bitmap: &[u8],
        dentries: &[u8],
        names: &[u8],
        slots: usize,
        out: &mut Vec<DirEntry>,
    ) {
        for slot in 0..slots {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            if !bit_set(bitmap, slot) {
                continue;
            }
            let Some(at) = slot.checked_mul(DENTRY_SIZE) else {
                break;
            };
            let (Some(ino), Some(name_len), Some(file_type)) = (
                le32(dentries, at + 4),
                le16(dentries, at + 8),
                dentries.get(at + 10).copied(),
            ) else {
                break;
            };
            let name_len = usize::from(name_len);
            if ino == 0 || name_len == 0 || name_len > MAX_NAME_LEN {
                continue;
            }
            let Some(start) = slot.checked_mul(SLOT_LEN) else {
                continue;
            };
            let Some(raw) = names.get(start..start.saturating_add(name_len)) else {
                continue;
            };
            let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
            let Some(name) = normalized_name(&raw[..end]) else {
                continue;
            };
            out.push(DirEntry {
                name,
                ino,
                file_type,
            });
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
            let path = if parent.is_empty() {
                format!("/{}", child.name)
            } else {
                format!("{parent}/{}", child.name)
            };
            if path.len() > MAX_PATH_BYTES {
                continue;
            }
            let child_inode = self.inode(child.ino);
            let mode = child_inode.as_ref().map(|inode| inode.mode).unwrap_or(0);
            let is_dir = child.file_type == DT_DIR || mode & IFMT == IFDIR;
            let size = child_inode.as_ref().map(|inode| inode.size).unwrap_or(0);
            let symlink_target = child_inode
                .as_ref()
                .filter(|inode| inode.is_symlink())
                .and_then(|inode| self.read_data(inode, 0, usize::try_from(inode.size).ok()?))
                .map(|target| String::from_utf8_lossy(&target).into_owned());
            let index = self.entries.len();
            self.index
                .insert(path.trim_start_matches('/').to_string(), index);
            self.entries.push(Entry {
                path: path.clone(),
                name: child.name,
                ino: child.ino,
                mode,
                file_type: child.file_type,
                is_dir,
                size,
                symlink_target,
            });
            if is_dir {
                self.walk(child.ino, &path, depth + 1, visited);
            }
        }
    }
}

/// The footer of a node block.
struct Footer {
    nid: u32,
    ino: u32,
    flag: u32,
    checkpoint_version: u64,
    next_block: u32,
}

fn node_footer(block: &[u8]) -> Option<Footer> {
    let at = block.len().checked_sub(NODE_FOOTER_SIZE)?;
    Some(Footer {
        nid: le32(block, at)?,
        ino: le32(block, at + 4)?,
        flag: le32(block, at + 8)?,
        checkpoint_version: le64(block, at + 12)?,
        next_block: le32(block, at + 20)?,
    })
}

/// Read the SIT and NAT version bitmaps of the selected checkpoint.
fn extract_bitmaps(
    image: &[u8],
    checkpoint: &Checkpoint,
    info: &VolumeInfo,
    sit_blocks: u64,
    nat_blocks: u64,
) -> (Vec<u8>, Vec<u8>) {
    let sit_bytes = checkpoint.sit_bitmap_bytes as usize;
    let nat_bytes = checkpoint.nat_bitmap_bytes as usize;
    let sit_needed = usize::try_from(sit_blocks.div_ceil(8)).unwrap_or(0);
    let nat_needed = usize::try_from(nat_blocks.div_ceil(8)).unwrap_or(0);
    let start = usize::try_from(checkpoint.offset).unwrap_or(usize::MAX);
    let base = start.saturating_add(CP_BITMAP_OFFSET);
    if checkpoint.flags & CP_LARGE_NAT_BITMAP_FLAG != 0 {
        let nat_at = base.saturating_add(4);
        let sit_at = nat_at.saturating_add(nat_bytes);
        (
            bitmap_at(image, sit_at, sit_bytes, sit_needed),
            bitmap_at(image, nat_at, nat_bytes, nat_needed),
        )
    } else if info.checkpoint_payload > 0 {
        let sit_at = start.saturating_add(info.block_size as usize);
        (
            bitmap_at(image, sit_at, sit_bytes, sit_needed),
            bitmap_at(image, base, nat_bytes, nat_needed),
        )
    } else {
        let nat_at = base.saturating_add(sit_bytes);
        (
            bitmap_at(image, base, sit_bytes, sit_needed),
            bitmap_at(image, nat_at, nat_bytes, nat_needed),
        )
    }
}

/// A file name that can safely go into a path.
fn normalized_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.contains(&b'/') || raw.contains(&0) {
        return None;
    }
    let name = String::from_utf8_lossy(raw).into_owned();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(name)
}
