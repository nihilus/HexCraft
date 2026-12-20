//! btrfs filesystem parsing.
//!
//! A read-only reader for single-device btrfs images. It locates and verifies
//! the superblock mirrors, follows the system chunk array and the chunk tree
//! to translate logical block addresses into physical offsets, walks the root
//! tree to find the filesystem tree and the other trees, exposes their
//! entries, file contents and subvolumes, and collects extent back-references
//! from the extent tree. Compressed file extents are decoded through
//! [`crate::compress`] (zlib and zstd; LZ4 when the payload is an LZ4 frame).
//! Every on-disk address and length is bounds-checked and tree walks are
//! capped, so a hostile image yields an error instead of a panic.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use crate::compress::{self, Compression};

/// Byte offset of the primary superblock in a btrfs image.
const SUPERBLOCK_OFFSET: u64 = 0x1_0000;
/// The three superblock mirrors: 64 KiB, 64 MiB and 256 GiB.
const SUPERBLOCK_MIRRORS: [u64; 3] = [SUPERBLOCK_OFFSET, 0x400_0000, 0x40_0000_0000];
/// Size of a superblock.
const SUPERBLOCK_SIZE: usize = 4096;
/// Offset of `sys_chunk_array` inside the superblock.
const SYS_CHUNK_ARRAY_OFFSET: usize = 811;
/// Maximum size of `sys_chunk_array`.
const SYS_CHUNK_ARRAY_SIZE: usize = 2048;
/// `_BHRfS_M`, stored at superblock offset 64.
const MAGIC: [u8; 8] = *b"_BHRfS_M";

/// Size of a tree block header.
const HEADER_SIZE: usize = 101;
/// Size of a disk key.
const DISK_KEY_SIZE: usize = 17;
/// Size of a leaf item header.
const ITEM_SIZE: usize = 25;
/// Size of a node pointer.
const KEY_PTR_SIZE: usize = 33;
/// Size of the fixed chunk item fields, before the stripe array.
const CHUNK_HEADER_SIZE: usize = 48;
/// Size of one chunk stripe.
const STRIPE_SIZE: usize = 32;
/// Size of a directory item header, before name and data.
const DIR_ITEM_HEADER: usize = 30;
/// Size of the fixed inode item fields.
const INODE_ITEM_SIZE: usize = 160;
/// Size of the file extent item fields before inline data or the extent union.
const EXTENT_DATA_HEADER: usize = 21;
/// Smallest root item this reader uses; it ends at the tree `level`.
const ROOT_ITEM_MIN_SIZE: usize = 239;

/// Deepest tree btrfs allows.
const MAX_LEVEL: u8 = 8;
/// Largest tree block accepted, in bytes.
const MAX_NODESIZE: u32 = 1 << 20;
/// Most tree blocks one walk may visit.
const MAX_VISITED_BLOCKS: usize = 1 << 20;
/// Most entries one filesystem tree may produce.
const MAX_ENTRIES: usize = 1 << 20;
/// Longest path kept, in bytes.
const MAX_PATH_BYTES: usize = 4096;
/// Largest file [`Btrfs::read_file`] will materialize, in bytes.
const MAX_FILE_BYTES: u64 = 256 << 20;
/// Most chunk mappings kept.
const MAX_CHUNKS: usize = 1 << 16;
/// Most extent records and back-references kept.
const MAX_EXTENT_RECORDS: usize = 1 << 20;
/// Largest uncompressed extent accepted, in bytes.
const MAX_UNCOMPRESSED_EXTENT: u64 = 128 << 20;

const EXTENT_TREE_OBJECTID: u64 = 2;
const ROOT_TREE_DIR_OBJECTID: u64 = 6;
const FS_TREE_OBJECTID: u64 = 5;
const FIRST_FREE_OBJECTID: u64 = 256;
const FIRST_CHUNK_TREE_OBJECTID: u64 = 256;

const INODE_ITEM_KEY: u8 = 1;
const INODE_REF_KEY: u8 = 12;
const DIR_ITEM_KEY: u8 = 84;
const DIR_INDEX_KEY: u8 = 96;
const EXTENT_DATA_KEY: u8 = 108;
const ROOT_ITEM_KEY: u8 = 132;
const ROOT_BACKREF_KEY: u8 = 144;
const ROOT_REF_KEY: u8 = 156;
const EXTENT_ITEM_KEY: u8 = 168;
const METADATA_ITEM_KEY: u8 = 169;
const TREE_BLOCK_REF_KEY: u8 = 176;
const EXTENT_DATA_REF_KEY: u8 = 178;
const SHARED_BLOCK_REF_KEY: u8 = 182;
const SHARED_DATA_REF_KEY: u8 = 184;
const CHUNK_ITEM_KEY: u8 = 228;

const FILE_TYPE_DIR: u8 = 2;
const MODE_TYPE_MASK: u32 = 0o170000;
const MODE_DIR: u32 = 0o040000;

/// Compression types stored in a file extent item.
const COMPRESS_NONE: u8 = 0;
const COMPRESS_ZLIB: u8 = 1;
const COMPRESS_LZO: u8 = 2;
const COMPRESS_ZSTD: u8 = 3;
/// Out-of-tree kernels wrote LZ4 as type 4; mainline has no LZ4.
const COMPRESS_LZ4: u8 = 4;

/// Extent flags.
const EXTENT_FLAG_DATA: u64 = 1 << 0;
const EXTENT_FLAG_TREE_BLOCK: u64 = 1 << 1;

/// Bit 5: the DUP profile, which keeps two copies on the same device.
const BLOCK_GROUP_DUP: u64 = 1 << 5;
/// Every chunk profile bit, RAID0 through RAID1C4.
const PROFILE_MASK: u64 = 0x7F8;
/// Profiles a single device can serve from its first stripe.
const SUPPORTED_PROFILES: u64 = BLOCK_GROUP_DUP;

const EXTENT_DATA_INLINE: u8 = 0;
const EXTENT_DATA_REGULAR: u8 = 1;
const EXTENT_DATA_PREALLOC: u8 = 2;

/// The Castagnoli polynomial, reflected, as used by CRC-32C.
const CRC32C_POLYNOMIAL: u32 = 0x82F6_3B78;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC32C_POLYNOMIAL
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

/// CRC-32C (Castagnoli) as btrfs stores it: reflected, initial value `!0`,
/// final xor `!0`, written little-endian.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize];
    }
    !crc
}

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

/// Why a btrfs image could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtrfsError {
    /// The image ends before a structure does.
    TooShort { needed: u64, available: u64 },
    /// No `_BHRfS_M` magic at 0x10000.
    BadMagic,
    /// A CRC32C checksum does not match the stored one.
    BadChecksum { bytenr: u64 },
    /// The image uses a checksum type this reader cannot verify.
    UnsupportedChecksum(u16),
    /// A superblock field is missing or inconsistent.
    InvalidSuperblock(&'static str),
    /// A tree block failed validation.
    InvalidTreeBlock { bytenr: u64, reason: &'static str },
    /// A chunk item is malformed.
    InvalidChunk(u64),
    /// Tree contents are inconsistent with each other.
    InvalidContents(&'static str),
    /// A tree is deeper than btrfs allows.
    TreeTooDeep(u8),
    /// A tree walk exceeded its block budget.
    TooManyBlocks,
    /// A filesystem tree produced more entries than the budget allows.
    TooManyEntries,
    /// No chunk covers a logical address.
    UnmappedAddress(u64),
    /// A physical range lies outside the image.
    OutOfBounds { offset: u64, length: u64 },
    /// The chunk uses a RAID profile this reader cannot follow.
    UnsupportedRaid(u64),
    /// The image spans, or its chunks reference, more than one device.
    UnsupportedMultiDevice(u64),
    /// A file extent uses a compression this reader cannot decode.
    UnsupportedCompression(u8),
    /// A compressed file extent failed to decode.
    BadCompression(u8),
    /// A file or extent is larger than the reader will materialize.
    TooLarge(u64),
    /// The image holds more chunk or back-reference records than the
    /// budgets allow.
    TooManyRecords,
}

impl fmt::Display for BtrfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "no btrfs magic at 0x10000"),
            Self::BadChecksum { bytenr } => {
                write!(f, "CRC32C checksum mismatch at {bytenr:#x}")
            }
            Self::UnsupportedChecksum(kind) => {
                write!(f, "unsupported btrfs checksum type {kind}")
            }
            Self::InvalidSuperblock(reason) => {
                write!(f, "invalid btrfs superblock: {reason}")
            }
            Self::InvalidTreeBlock { bytenr, reason } => {
                write!(f, "invalid btrfs tree block at {bytenr:#x}: {reason}")
            }
            Self::InvalidChunk(logical) => {
                write!(f, "invalid btrfs chunk item at {logical:#x}")
            }
            Self::InvalidContents(reason) => write!(f, "inconsistent btrfs data: {reason}"),
            Self::TreeTooDeep(level) => {
                write!(f, "btrfs tree level {level} is deeper than 8")
            }
            Self::TooManyBlocks => write!(f, "btrfs tree walk exceeded its block budget"),
            Self::TooManyEntries => write!(f, "btrfs filesystem tree has too many entries"),
            Self::UnmappedAddress(logical) => {
                write!(f, "no btrfs chunk maps logical address {logical:#x}")
            }
            Self::OutOfBounds { offset, length } => write!(
                f,
                "btrfs range {offset:#x}+{length:#x} lies outside the image"
            ),
            Self::UnsupportedRaid(profile) => write!(
                f,
                "unsupported btrfs RAID profile {profile:#x}: only single and DUP are read"
            ),
            Self::UnsupportedMultiDevice(found) => {
                write!(f, "multi-device btrfs is not supported (found {found})")
            }
            Self::UnsupportedCompression(kind) => {
                write!(f, "unsupported btrfs compression type {kind}")
            }
            Self::BadCompression(kind) => {
                write!(f, "btrfs compressed extent (type {kind}) failed to decode")
            }
            Self::TooLarge(size) => {
                write!(
                    f,
                    "btrfs object of {size} bytes is larger than the reader allows"
                )
            }
            Self::TooManyRecords => write!(f, "btrfs image has too many records"),
        }
    }
}

impl std::error::Error for BtrfsError {}

/// Checksum algorithm recorded in the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChecksumType {
    Crc32c,
    XxHash64,
    Sha256,
    Blake2b,
    Other(u16),
}

impl ChecksumType {
    fn from_raw(raw: u16) -> Self {
        match raw {
            0 => Self::Crc32c,
            1 => Self::XxHash64,
            2 => Self::Sha256,
            3 => Self::Blake2b,
            other => Self::Other(other),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Crc32c => "CRC32C",
            Self::XxHash64 => "xxHash64",
            Self::Sha256 => "SHA-256",
            Self::Blake2b => "BLAKE2b",
            Self::Other(_) => "unknown",
        }
    }
}

/// One device recorded in the superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevItem {
    pub devid: u64,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub sector_size: u32,
    pub uuid: [u8; 16],
    pub fsid: [u8; 16],
}

/// A superblock copy, as read from one of the mirrors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    pub fsid: [u8; 16],
    pub bytenr: u64,
    pub flags: u64,
    pub generation: u64,
    pub root: u64,
    pub chunk_root: u64,
    pub log_root: u64,
    pub root_level: u8,
    pub chunk_root_level: u8,
    pub total_bytes: u64,
    pub bytes_used: u64,
    pub root_dir_objectid: u64,
    pub num_devices: u64,
    pub sectorsize: u32,
    pub nodesize: u32,
    pub leafsize: u32,
    pub stripesize: u32,
    pub sys_chunk_array_size: u32,
    /// Filesystem label, UTF-8 with invalid sequences replaced.
    pub label: String,
    pub checksum_type: ChecksumType,
    pub dev_item: DevItem,
}

impl Superblock {
    fn parse(image: &[u8]) -> Result<Self, BtrfsError> {
        Self::parse_at(image, SUPERBLOCK_OFFSET)
    }

    /// Parse the superblock copy at `offset`.
    fn parse_at(image: &[u8], offset: u64) -> Result<Self, BtrfsError> {
        let start =
            usize::try_from(offset).map_err(|_| BtrfsError::InvalidSuperblock("mirror offset"))?;
        let end = start
            .checked_add(SUPERBLOCK_SIZE)
            .ok_or(BtrfsError::InvalidSuperblock("mirror offset"))?;
        if image.len() < end {
            return Err(BtrfsError::TooShort {
                needed: end as u64,
                available: image.len() as u64,
            });
        }
        let raw = &image[start..end];
        if raw[64..72] != MAGIC {
            return Err(BtrfsError::BadMagic);
        }
        let stored = le_u32(raw, 0).ok_or(BtrfsError::InvalidSuperblock("checksum"))?;
        if crc32c(&raw[32..]) != stored {
            return Err(BtrfsError::BadChecksum { bytenr: offset });
        }
        let checksum_type = ChecksumType::from_raw(
            le_u16(raw, 196).ok_or(BtrfsError::InvalidSuperblock("checksum type"))?,
        );
        if checksum_type != ChecksumType::Crc32c {
            return Err(BtrfsError::UnsupportedChecksum(
                le_u16(raw, 196).unwrap_or(0),
            ));
        }

        let sectorsize = le_u32(raw, 144).ok_or(BtrfsError::InvalidSuperblock("sector size"))?;
        let nodesize = le_u32(raw, 148).ok_or(BtrfsError::InvalidSuperblock("node size"))?;
        if !sectorsize.is_power_of_two() || sectorsize < 512 {
            return Err(BtrfsError::InvalidSuperblock(
                "sector size is not a power of two",
            ));
        }
        if !nodesize.is_power_of_two()
            || !(4096..=MAX_NODESIZE).contains(&nodesize)
            || nodesize < sectorsize
        {
            return Err(BtrfsError::InvalidSuperblock("node size is out of range"));
        }
        let sys_chunk_array_size =
            le_u32(raw, 160).ok_or(BtrfsError::InvalidSuperblock("system chunk array size"))?;
        if sys_chunk_array_size as usize > SYS_CHUNK_ARRAY_SIZE {
            return Err(BtrfsError::InvalidSuperblock(
                "system chunk array is too large",
            ));
        }
        let num_devices = le_u64(raw, 136).ok_or(BtrfsError::InvalidSuperblock("device count"))?;
        if num_devices == 0 {
            return Err(BtrfsError::InvalidSuperblock("device count is zero"));
        }
        let fsid = array16(raw, 32).ok_or(BtrfsError::InvalidSuperblock("fsid"))?;
        let label_start = 299;
        let label_bytes = raw
            .get(label_start..label_start + 256)
            .ok_or(BtrfsError::InvalidSuperblock("label"))?;
        let label_end = label_bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(label_bytes.len());

        Ok(Self {
            fsid,
            bytenr: le_u64(raw, 48).ok_or(BtrfsError::InvalidSuperblock("bytenr"))?,
            flags: le_u64(raw, 56).ok_or(BtrfsError::InvalidSuperblock("flags"))?,
            generation: le_u64(raw, 72).ok_or(BtrfsError::InvalidSuperblock("generation"))?,
            root: le_u64(raw, 80).ok_or(BtrfsError::InvalidSuperblock("root"))?,
            chunk_root: le_u64(raw, 88).ok_or(BtrfsError::InvalidSuperblock("chunk root"))?,
            log_root: le_u64(raw, 96).ok_or(BtrfsError::InvalidSuperblock("log root"))?,
            root_level: *raw
                .get(198)
                .ok_or(BtrfsError::InvalidSuperblock("root level"))?,
            chunk_root_level: *raw
                .get(199)
                .ok_or(BtrfsError::InvalidSuperblock("chunk root level"))?,
            total_bytes: le_u64(raw, 112).ok_or(BtrfsError::InvalidSuperblock("total bytes"))?,
            bytes_used: le_u64(raw, 120).ok_or(BtrfsError::InvalidSuperblock("bytes used"))?,
            root_dir_objectid: le_u64(raw, 128)
                .ok_or(BtrfsError::InvalidSuperblock("root dir objectid"))?,
            num_devices,
            sectorsize,
            nodesize,
            leafsize: le_u32(raw, 152).ok_or(BtrfsError::InvalidSuperblock("leaf size"))?,
            stripesize: le_u32(raw, 156).ok_or(BtrfsError::InvalidSuperblock("stripe size"))?,
            sys_chunk_array_size,
            label: String::from_utf8_lossy(&label_bytes[..label_end]).into_owned(),
            checksum_type,
            dev_item: DevItem {
                devid: le_u64(raw, 201).ok_or(BtrfsError::InvalidSuperblock("device id"))?,
                total_bytes: le_u64(raw, 209)
                    .ok_or(BtrfsError::InvalidSuperblock("device size"))?,
                bytes_used: le_u64(raw, 217)
                    .ok_or(BtrfsError::InvalidSuperblock("device bytes used"))?,
                sector_size: le_u32(raw, 233)
                    .ok_or(BtrfsError::InvalidSuperblock("device sector size"))?,
                uuid: array16(raw, 267).ok_or(BtrfsError::InvalidSuperblock("device uuid"))?,
                fsid: array16(raw, 283).ok_or(BtrfsError::InvalidSuperblock("device fsid"))?,
            },
        })
    }
}

/// A btrfs key: object id, item type and offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key {
    objectid: u64,
    kind: u8,
    offset: u64,
}

impl Key {
    fn parse(data: &[u8], offset: usize) -> Option<Self> {
        Some(Self {
            objectid: le_u64(data, offset)?,
            kind: *data.get(offset.checked_add(8)?)?,
            offset: le_u64(data, offset.checked_add(9)?)?,
        })
    }
}

/// One stripe of a chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stripe {
    devid: u64,
    offset: u64,
}

/// A chunk mapping a logical range onto device stripes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Chunk {
    logical: u64,
    length: u64,
    kind: u64,
    stripes: Vec<Stripe>,
}

impl Chunk {
    fn parse(logical: u64, data: &[u8]) -> Result<Self, BtrfsError> {
        let length = le_u64(data, 0).ok_or(BtrfsError::InvalidChunk(logical))?;
        if length == 0 || logical.checked_add(length).is_none() {
            return Err(BtrfsError::InvalidChunk(logical));
        }
        let kind = le_u64(data, 24).ok_or(BtrfsError::InvalidChunk(logical))?;
        let num_stripes = le_u16(data, 44).ok_or(BtrfsError::InvalidChunk(logical))? as usize;
        if num_stripes == 0 {
            return Err(BtrfsError::InvalidChunk(logical));
        }
        let needed = CHUNK_HEADER_SIZE + STRIPE_SIZE * num_stripes;
        if data.len() < needed {
            return Err(BtrfsError::InvalidChunk(logical));
        }
        let mut stripes = Vec::with_capacity(num_stripes);
        for index in 0..num_stripes {
            let base = CHUNK_HEADER_SIZE + index * STRIPE_SIZE;
            stripes.push(Stripe {
                devid: le_u64(data, base).ok_or(BtrfsError::InvalidChunk(logical))?,
                offset: le_u64(data, base + 8).ok_or(BtrfsError::InvalidChunk(logical))?,
            });
        }
        Ok(Self {
            logical,
            length,
            kind,
            stripes,
        })
    }

    /// Physical offset of `offset` bytes into the chunk. SINGLE and DUP both
    /// keep a full copy in the first stripe.
    fn physical(&self, offset: u64) -> Result<u64, BtrfsError> {
        let stripe = self
            .stripes
            .first()
            .ok_or(BtrfsError::InvalidChunk(self.logical))?;
        stripe
            .offset
            .checked_add(offset)
            .ok_or(BtrfsError::OutOfBounds {
                offset: stripe.offset,
                length: offset,
            })
    }
}

fn parse_sys_chunk_array(image: &[u8], superblock: &Superblock) -> Result<Vec<Chunk>, BtrfsError> {
    let base = usize::try_from(superblock.bytenr)
        .map_err(|_| BtrfsError::InvalidSuperblock("superblock offset"))?;
    let start = base
        .checked_add(SYS_CHUNK_ARRAY_OFFSET)
        .ok_or(BtrfsError::InvalidSuperblock("system chunk array"))?;
    let size = superblock.sys_chunk_array_size as usize;
    let end = start
        .checked_add(size)
        .ok_or(BtrfsError::InvalidSuperblock("system chunk array"))?;
    let array = image.get(start..end).ok_or(BtrfsError::TooShort {
        needed: end as u64,
        available: image.len() as u64,
    })?;
    let mut chunks = Vec::new();
    let mut position = 0;
    while position + DISK_KEY_SIZE + CHUNK_HEADER_SIZE <= array.len() {
        let key = Key::parse(array, position).ok_or(BtrfsError::InvalidChunk(0))?;
        if key.objectid != FIRST_CHUNK_TREE_OBJECTID || key.kind != CHUNK_ITEM_KEY {
            break;
        }
        let payload = &array[position + DISK_KEY_SIZE..];
        let num_stripes = le_u16(payload, 44).ok_or(BtrfsError::InvalidChunk(key.offset))? as usize;
        let needed = CHUNK_HEADER_SIZE + STRIPE_SIZE * num_stripes;
        let data = payload
            .get(..needed)
            .ok_or(BtrfsError::InvalidChunk(key.offset))?;
        chunks.push(Chunk::parse(key.offset, data)?);
        position += DISK_KEY_SIZE + needed;
    }
    Ok(chunks)
}

fn insert_chunk(chunks: &mut Vec<Chunk>, chunk: Chunk) {
    match chunks
        .iter_mut()
        .find(|existing| existing.logical == chunk.logical)
    {
        Some(existing) => *existing = chunk,
        None => chunks.push(chunk),
    }
}

/// Reject chunks that need RAID or another device: this reader follows only
/// the first stripe of SINGLE and DUP chunks.
fn check_single_device(chunks: &[Chunk]) -> Result<(), BtrfsError> {
    for chunk in chunks {
        let profile = chunk.kind & PROFILE_MASK;
        if profile & !SUPPORTED_PROFILES != 0 {
            return Err(BtrfsError::UnsupportedRaid(profile));
        }
        let first = chunk.stripes[0].devid;
        if let Some(stripe) = chunk.stripes.iter().find(|stripe| stripe.devid != first) {
            return Err(BtrfsError::UnsupportedMultiDevice(stripe.devid));
        }
    }
    Ok(())
}

/// Copy `length` bytes of a logical address range, splitting it at chunk
/// boundaries.
fn read_logical(
    image: &[u8],
    chunks: &[Chunk],
    logical: u64,
    length: usize,
) -> Result<Vec<u8>, BtrfsError> {
    let mut out = Vec::with_capacity(length.min(1 << 16));
    let mut position = logical;
    let mut remaining = length as u64;
    while remaining > 0 {
        let chunk = chunks
            .iter()
            .find(|chunk| position >= chunk.logical && position - chunk.logical < chunk.length)
            .ok_or(BtrfsError::UnmappedAddress(position))?;
        let offset = position - chunk.logical;
        let take = remaining.min(chunk.length - offset);
        let physical = chunk.physical(offset)?;
        let start = usize::try_from(physical).map_err(|_| BtrfsError::OutOfBounds {
            offset: physical,
            length: take,
        })?;
        let take_len = usize::try_from(take).map_err(|_| BtrfsError::OutOfBounds {
            offset: physical,
            length: take,
        })?;
        let end = start.checked_add(take_len).ok_or(BtrfsError::OutOfBounds {
            offset: physical,
            length: take,
        })?;
        let slice = image.get(start..end).ok_or(BtrfsError::OutOfBounds {
            offset: physical,
            length: take,
        })?;
        out.extend_from_slice(slice);
        position = position
            .checked_add(take)
            .ok_or(BtrfsError::UnmappedAddress(logical))?;
        remaining -= take;
    }
    Ok(out)
}

/// A validated tree block.
struct TreeBlock {
    level: u8,
    nritems: u32,
    data: Vec<u8>,
}

/// The parts of the image needed while walking trees, before [`Btrfs`] is
/// assembled.
struct Image<'a> {
    bytes: &'a [u8],
    fsid: [u8; 16],
    metadata_uuid: [u8; 16],
    nodesize: u32,
    chunks: &'a [Chunk],
}

impl<'a> Image<'a> {
    fn read_tree_block(&self, bytenr: u64, expected_level: u8) -> Result<TreeBlock, BtrfsError> {
        let nodesize = self.nodesize as usize;
        let data = read_logical(self.bytes, self.chunks, bytenr, nodesize)?;
        let stored = le_u32(&data, 0).ok_or(BtrfsError::InvalidTreeBlock {
            bytenr,
            reason: "short checksum",
        })?;
        if crc32c(&data[32..]) != stored {
            return Err(BtrfsError::BadChecksum { bytenr });
        }
        let header_fsid = array16(&data, 32).ok_or(BtrfsError::InvalidTreeBlock {
            bytenr,
            reason: "short fsid",
        })?;
        if header_fsid != self.fsid && header_fsid != self.metadata_uuid {
            return Err(BtrfsError::InvalidTreeBlock {
                bytenr,
                reason: "fsid mismatch",
            });
        }
        if le_u64(&data, 48) != Some(bytenr) {
            return Err(BtrfsError::InvalidTreeBlock {
                bytenr,
                reason: "bytenr mismatch",
            });
        }
        let level = *data.get(100).ok_or(BtrfsError::InvalidTreeBlock {
            bytenr,
            reason: "short header",
        })?;
        if level != expected_level {
            return Err(BtrfsError::InvalidTreeBlock {
                bytenr,
                reason: "unexpected level",
            });
        }
        let nritems = le_u32(&data, 96).ok_or(BtrfsError::InvalidTreeBlock {
            bytenr,
            reason: "short item count",
        })?;
        let capacity = if level == 0 {
            (nodesize - HEADER_SIZE) / ITEM_SIZE
        } else {
            (nodesize - HEADER_SIZE) / KEY_PTR_SIZE
        };
        if nritems as usize > capacity {
            return Err(BtrfsError::InvalidTreeBlock {
                bytenr,
                reason: "too many items",
            });
        }
        Ok(TreeBlock {
            level,
            nritems,
            data,
        })
    }

    /// Walk a tree in key order, handing every leaf item to `visit`. Blocks
    /// are visited at most once, so cycles and shared pointers terminate.
    fn walk_tree(
        &self,
        root: u64,
        root_level: u8,
        mut visit: impl FnMut(&Key, &[u8]) -> Result<(), BtrfsError>,
    ) -> Result<(), BtrfsError> {
        if root_level > MAX_LEVEL {
            return Err(BtrfsError::TreeTooDeep(root_level));
        }
        let mut visited = HashSet::new();
        let mut stack = vec![(root, root_level)];
        while let Some((bytenr, expected_level)) = stack.pop() {
            if !visited.insert(bytenr) {
                continue;
            }
            if visited.len() > MAX_VISITED_BLOCKS {
                return Err(BtrfsError::TooManyBlocks);
            }
            let block = self.read_tree_block(bytenr, expected_level)?;
            if block.level == 0 {
                let items_end = HEADER_SIZE + block.nritems as usize * ITEM_SIZE;
                for index in 0..block.nritems as usize {
                    let item = HEADER_SIZE + index * ITEM_SIZE;
                    let key =
                        Key::parse(&block.data, item).ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "short item key",
                        })?;
                    let offset =
                        le_u32(&block.data, item + 17).ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "short item offset",
                        })? as usize;
                    let size =
                        le_u32(&block.data, item + 21).ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "short item size",
                        })? as usize;
                    if offset < items_end {
                        return Err(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "item data overlaps the item array",
                        });
                    }
                    let end = offset
                        .checked_add(size)
                        .ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "item range overflows",
                        })?;
                    let data = block
                        .data
                        .get(offset..end)
                        .ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "item data out of bounds",
                        })?;
                    visit(&key, data)?;
                }
            } else {
                let pointers_end = HEADER_SIZE + block.nritems as usize * KEY_PTR_SIZE;
                if pointers_end > block.data.len() {
                    return Err(BtrfsError::InvalidTreeBlock {
                        bytenr,
                        reason: "node pointers out of bounds",
                    });
                }
                for index in (0..block.nritems as usize).rev() {
                    let pointer = HEADER_SIZE + index * KEY_PTR_SIZE;
                    let child =
                        le_u64(&block.data, pointer + 17).ok_or(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "short child pointer",
                        })?;
                    if child == 0 {
                        return Err(BtrfsError::InvalidTreeBlock {
                            bytenr,
                            reason: "zero child pointer",
                        });
                    }
                    stack.push((child, expected_level - 1));
                }
            }
        }
        Ok(())
    }
}

/// A point in time stored by btrfs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

/// One path in the filesystem tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the filesystem tree root, e.g. `/dir/file`.
    pub path: String,
    /// Last path component; `/` for the root entry.
    pub name: String,
    /// Inode object id.
    pub objectid: u64,
    pub is_dir: bool,
    /// Inode size in bytes.
    pub size: u64,
    /// Inode generation.
    pub generation: u64,
    pub atime: Timestamp,
    pub ctime: Timestamp,
    pub mtime: Timestamp,
    pub otime: Timestamp,
}

impl Entry {
    fn from_inode(path: String, name: String, objectid: u64, is_dir: bool, inode: &Inode) -> Self {
        Self {
            path,
            name,
            objectid,
            is_dir,
            size: inode.size,
            generation: inode.generation,
            atime: inode.atime,
            ctime: inode.ctime,
            mtime: inode.mtime,
            otime: inode.otime,
        }
    }
}

/// One subvolume (or snapshot) named by the root tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subvolume {
    pub id: u64,
    pub name: String,
    pub generation: u64,
}

/// One tree registered in the root tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRoot {
    /// Tree object id; 5 is the filesystem tree, 256 and up subvolumes.
    pub id: u64,
    /// Name from the root directory or root references, `<id>` if unnamed.
    pub name: String,
    pub generation: u64,
    pub root_dirid: u64,
    /// Logical address of the tree's root block.
    pub bytenr: u64,
    pub level: u8,
    /// True for subvolumes and snapshots (object id 256 and up).
    pub is_subvolume: bool,
}

/// One device stripe of a chunk mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeInfo {
    pub devid: u64,
    pub offset: u64,
}

/// A chunk mapping a logical range onto device stripes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkInfo {
    pub logical: u64,
    pub length: u64,
    /// Block-group and RAID profile bits.
    pub kind: u64,
    pub stripes: Vec<StripeInfo>,
}

/// One extent allocated in the extent tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentRecord {
    pub bytenr: u64,
    /// Length in bytes; 0 for metadata extents (they are nodesize blocks).
    pub length: u64,
    /// Number of references.
    pub refs: u64,
    pub generation: u64,
    pub flags: u64,
}

impl ExtentRecord {
    pub fn is_data(&self) -> bool {
        self.flags & EXTENT_FLAG_DATA != 0
    }

    pub fn is_tree_block(&self) -> bool {
        self.flags & EXTENT_FLAG_TREE_BLOCK != 0
    }
}

/// A back-reference from an extent to its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtentRefKind {
    /// A data back-reference: tree, inode and file offset.
    Data {
        root: u64,
        objectid: u64,
        offset: u64,
        count: u32,
    },
    /// Several trees share the data extent.
    SharedData { count: u32 },
    /// A tree block owned by one tree.
    TreeBlock { root: u64 },
    /// A tree block shared through a parent node.
    SharedBlock { parent: u64 },
}

/// One back-reference of an extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentRef {
    pub bytenr: u64,
    pub kind: ExtentRefKind,
}

/// A parsed btrfs image.
pub struct Btrfs {
    superblock: Superblock,
    superblocks: Vec<Superblock>,
    chunks: Vec<Chunk>,
    roots: Vec<TreeRoot>,
    extents: Vec<ExtentRecord>,
    extent_refs: Vec<ExtentRef>,
    entries: Vec<Entry>,
    files: HashMap<u64, FileData>,
    subvolumes: Vec<Subvolume>,
    image: Vec<u8>,
}

impl Btrfs {
    /// Parse `bytes` as a single-device btrfs image.
    pub fn parse(bytes: &[u8]) -> Result<Self, BtrfsError> {
        let (superblock, superblocks) = read_superblocks(bytes)?;
        if superblock.num_devices > 1 {
            return Err(BtrfsError::UnsupportedMultiDevice(superblock.num_devices));
        }
        let metadata_uuid = superblock
            .bytenr
            .checked_add(571)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| array16(bytes, at))
            .unwrap_or([0; 16]);
        let mut chunks = parse_sys_chunk_array(bytes, &superblock)?;

        let chunk_reader = Image {
            bytes,
            fsid: superblock.fsid,
            metadata_uuid,
            nodesize: superblock.nodesize,
            chunks: &chunks,
        };
        let mut tree_chunks = Vec::new();
        chunk_reader.walk_tree(
            superblock.chunk_root,
            superblock.chunk_root_level,
            |key, data| {
                if key.objectid == FIRST_CHUNK_TREE_OBJECTID && key.kind == CHUNK_ITEM_KEY {
                    if tree_chunks.len() >= MAX_CHUNKS {
                        return Err(BtrfsError::TooManyRecords);
                    }
                    tree_chunks.push(Chunk::parse(key.offset, data)?);
                }
                Ok(())
            },
        )?;
        for chunk in tree_chunks {
            insert_chunk(&mut chunks, chunk);
        }
        chunks.sort_by_key(|chunk| chunk.logical);
        check_single_device(&chunks)?;

        let reader = Image {
            bytes,
            fsid: superblock.fsid,
            metadata_uuid,
            nodesize: superblock.nodesize,
            chunks: &chunks,
        };
        let mut roots: HashMap<u64, RootInfo> = HashMap::new();
        let mut root_names: HashMap<u64, String> = HashMap::new();
        reader.walk_tree(superblock.root, superblock.root_level, |key, data| {
            match key.kind {
                ROOT_ITEM_KEY => {
                    if roots.len() >= MAX_ENTRIES {
                        return Err(BtrfsError::TooManyRecords);
                    }
                    if let Some(info) = RootInfo::parse(data) {
                        roots.entry(key.objectid).or_insert(info);
                    }
                }
                DIR_ITEM_KEY | DIR_INDEX_KEY if key.objectid == ROOT_TREE_DIR_OBJECTID => {
                    for_each_dir_entry(data, |location, name, _| {
                        if location.kind == ROOT_ITEM_KEY
                            && location.objectid >= FIRST_FREE_OBJECTID
                        {
                            root_names
                                .entry(location.objectid)
                                .or_insert_with(|| name.to_owned());
                        }
                        Ok(())
                    })?;
                }
                ROOT_REF_KEY | ROOT_BACKREF_KEY => {
                    let child = if key.kind == ROOT_REF_KEY {
                        key.offset
                    } else {
                        key.objectid
                    };
                    if let Some(name) = parse_root_ref(data) {
                        root_names.entry(child).or_insert(name);
                    }
                }
                _ => {}
            }
            Ok(())
        })?;

        let fs_root = roots
            .get(&FS_TREE_OBJECTID)
            .copied()
            .ok_or(BtrfsError::InvalidContents(
                "root tree has no filesystem tree",
            ))?;
        if fs_root.bytenr == 0 {
            return Err(BtrfsError::InvalidContents(
                "filesystem tree root has no block address",
            ));
        }
        if fs_root.level > MAX_LEVEL {
            return Err(BtrfsError::TreeTooDeep(fs_root.level));
        }
        let mut fs_tree = FsTree::default();
        reader.walk_tree(fs_root.bytenr, fs_root.level, |key, data| {
            fs_tree.collect(*key, data)
        })?;

        // The extent tree only feeds the back-reference listing: a damaged
        // one leaves it partial instead of failing the whole image.
        let mut extent_tree = ExtentCollector::default();
        if let Some(extent_root) = roots.get(&EXTENT_TREE_OBJECTID).copied()
            && extent_root.bytenr != 0
            && extent_root.level <= MAX_LEVEL
        {
            let _ = reader.walk_tree(extent_root.bytenr, extent_root.level, |key, data| {
                extent_tree.collect(key, data)
            });
        }

        let entries = fs_tree.entries(fs_root.root_dirid)?;
        let files = fs_tree.files();
        let mut tree_roots: Vec<TreeRoot> = roots
            .iter()
            .map(|(id, info)| TreeRoot {
                id: *id,
                name: root_names
                    .get(id)
                    .cloned()
                    .unwrap_or_else(|| format!("<{id}>")),
                generation: info.generation,
                root_dirid: info.root_dirid,
                bytenr: info.bytenr,
                level: info.level,
                is_subvolume: *id >= FIRST_FREE_OBJECTID,
            })
            .collect();
        tree_roots.sort_by_key(|root| root.id);
        let subvolumes: Vec<Subvolume> = tree_roots
            .iter()
            .filter(|root| root.is_subvolume)
            .map(|root| Subvolume {
                id: root.id,
                name: root.name.clone(),
                generation: root.generation,
            })
            .collect();

        Ok(Self {
            superblock,
            superblocks,
            chunks,
            roots: tree_roots,
            extents: extent_tree.extents,
            extent_refs: extent_tree.refs,
            entries,
            files,
            subvolumes,
            image: bytes.to_vec(),
        })
    }

    /// The parsed superblock with the highest generation.
    pub fn superblock_info(&self) -> &Superblock {
        &self.superblock
    }

    /// Every superblock mirror that parsed, oldest offset first.
    pub fn superblock_mirrors(&self) -> &[Superblock] {
        &self.superblocks
    }

    /// The chunk mappings, from the system chunk array and the chunk tree.
    pub fn chunks(&self) -> Vec<ChunkInfo> {
        self.chunks
            .iter()
            .map(|chunk| ChunkInfo {
                logical: chunk.logical,
                length: chunk.length,
                kind: chunk.kind,
                stripes: chunk
                    .stripes
                    .iter()
                    .map(|stripe| StripeInfo {
                        devid: stripe.devid,
                        offset: stripe.offset,
                    })
                    .collect(),
            })
            .collect()
    }

    /// Trees registered in the root tree, ordered by id.
    pub fn roots(&self) -> &[TreeRoot] {
        &self.roots
    }

    /// Extent records read from the extent tree, in tree order.
    pub fn extents(&self) -> &[ExtentRecord] {
        &self.extents
    }

    /// Extent back-references read from the extent tree, in tree order.
    pub fn extent_refs(&self) -> &[ExtentRef] {
        &self.extent_refs
    }

    /// Back-references of one extent.
    pub fn refs_for(&self, bytenr: u64) -> Vec<&ExtentRef> {
        self.extent_refs
            .iter()
            .filter(|reference| reference.bytenr == bytenr)
            .collect()
    }

    /// Every reachable entry of the filesystem tree, the root first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Find an entry by path. A missing leading slash is accepted, and
    /// trailing slashes are ignored.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let normalized = normalize_path(path);
        self.entries.iter().find(|entry| entry.path == normalized)
    }

    /// Read the contents of a file entry, or `None` when the entry is not a
    /// regular file, is too large, or its extents cannot be decoded.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        self.read_file_result(entry).ok()
    }

    /// Read the contents of a file entry, decoding compressed extents
    /// through [`crate::compress`].
    pub fn read_file_result(&self, entry: &Entry) -> Result<Vec<u8>, BtrfsError> {
        let file = self
            .files
            .get(&entry.objectid)
            .ok_or(BtrfsError::InvalidContents("no inode for entry"))?;
        if entry.is_dir || file.mode & MODE_TYPE_MASK == MODE_DIR {
            return Err(BtrfsError::InvalidContents("entry is a directory"));
        }
        if file.size > MAX_FILE_BYTES {
            return Err(BtrfsError::TooLarge(file.size));
        }
        let length = usize::try_from(file.size).map_err(|_| BtrfsError::TooLarge(file.size))?;
        let mut out = vec![0u8; length];
        let mut extents: Vec<&FileExtent> = file.extents.iter().collect();
        extents.sort_by_key(|extent| extent.file_offset());
        for extent in extents {
            match extent {
                FileExtent::Inline {
                    file_offset,
                    compression,
                    ram_bytes,
                    data,
                } => {
                    if *compression == COMPRESS_NONE {
                        copy_into(&mut out, *file_offset, data);
                    } else {
                        let decoded = decompress_extent(*compression, data, *ram_bytes)?;
                        copy_into(&mut out, *file_offset, &decoded);
                    }
                }
                FileExtent::Regular {
                    file_offset,
                    compression,
                    ram_bytes,
                    disk_bytenr,
                    disk_num_bytes,
                    offset,
                    num_bytes,
                } => {
                    let take = clamped_length(*file_offset, *num_bytes, length)
                        .ok_or(BtrfsError::InvalidContents("file extent offset"))?;
                    if take == 0 {
                        continue;
                    }
                    if *compression == COMPRESS_NONE {
                        let logical = disk_bytenr
                            .checked_add(*offset)
                            .ok_or(BtrfsError::InvalidContents("file extent address"))?;
                        let data = read_logical(&self.image, &self.chunks, logical, take)?;
                        copy_into(&mut out, *file_offset, &data);
                    } else {
                        let compressed_length = usize::try_from(*disk_num_bytes)
                            .map_err(|_| BtrfsError::TooLarge(*disk_num_bytes))?;
                        if *disk_num_bytes > MAX_UNCOMPRESSED_EXTENT {
                            return Err(BtrfsError::TooLarge(*disk_num_bytes));
                        }
                        let compressed = read_logical(
                            &self.image,
                            &self.chunks,
                            *disk_bytenr,
                            compressed_length,
                        )?;
                        let decoded = decompress_extent(*compression, &compressed, *ram_bytes)?;
                        let start = usize::try_from(*offset)
                            .map_err(|_| BtrfsError::InvalidContents("file extent offset"))?;
                        let end = start
                            .checked_add(take)
                            .ok_or(BtrfsError::InvalidContents("file extent length"))?;
                        let slice = decoded.get(start..end).ok_or(BtrfsError::InvalidContents(
                            "compressed extent is shorter than its file extent",
                        ))?;
                        copy_into(&mut out, *file_offset, slice);
                    }
                }
                FileExtent::Zero { .. } => {}
                FileExtent::Unsupported { .. } => {
                    return Err(BtrfsError::InvalidContents(
                        "unsupported file extent encoding",
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Subvolumes and snapshots named by the root tree, ordered by id.
    pub fn subvolumes(&self) -> Vec<Subvolume> {
        self.subvolumes.clone()
    }
}

/// Parse every superblock mirror that fits in the image and return the one
/// with the highest generation, plus all valid mirrors in offset order.
fn read_superblocks(image: &[u8]) -> Result<(Superblock, Vec<Superblock>), BtrfsError> {
    let mut valid = Vec::new();
    for &offset in &SUPERBLOCK_MIRRORS {
        let Ok(start) = usize::try_from(offset) else {
            continue;
        };
        let Some(end) = start.checked_add(SUPERBLOCK_SIZE) else {
            continue;
        };
        if end > image.len() {
            continue;
        }
        if let Ok(superblock) = Superblock::parse_at(image, offset)
            && superblock.bytenr == offset
        {
            valid.push(superblock);
        }
    }
    if valid.is_empty() {
        // Report the primary's failure: it is the one a caller expects.
        let superblock = Superblock::parse(image)?;
        return Ok((superblock.clone(), vec![superblock]));
    }
    valid.sort_by_key(|superblock| superblock.bytenr);
    let chosen = valid
        .iter()
        .max_by_key(|superblock| superblock.generation)
        .cloned()
        .ok_or(BtrfsError::InvalidSuperblock("no valid mirror"))?;
    Ok((chosen, valid))
}

fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        return String::from("/");
    }
    let mut normalized = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        normalized.push('/');
    }
    normalized.push_str(path);
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    normalized
}

fn copy_into(out: &mut [u8], offset: u64, data: &[u8]) {
    let Ok(start) = usize::try_from(offset) else {
        return;
    };
    let available = out.len().saturating_sub(start);
    let length = data.len().min(available);
    if let Some(destination) = out.get_mut(start..start + length) {
        destination.copy_from_slice(&data[..length]);
    }
}

/// Bytes of a file extent that fall inside a file of `file_size` bytes.
fn clamped_length(file_offset: u64, num_bytes: u64, file_size: usize) -> Option<usize> {
    let start = usize::try_from(file_offset).ok()?;
    if start >= file_size {
        return Some(0);
    }
    let available = (file_size - start) as u64;
    usize::try_from(num_bytes.min(available)).ok()
}

/// Where a root item's tree lives.
#[derive(Clone, Copy, Debug)]
struct RootInfo {
    generation: u64,
    root_dirid: u64,
    bytenr: u64,
    level: u8,
}

impl RootInfo {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < ROOT_ITEM_MIN_SIZE {
            return None;
        }
        Some(Self {
            generation: le_u64(data, 160)?,
            root_dirid: le_u64(data, 168)?,
            bytenr: le_u64(data, 176)?,
            level: *data.get(238)?,
        })
    }
}

fn parse_root_ref(data: &[u8]) -> Option<String> {
    let name_len = le_u16(data, 16)? as usize;
    let name = data.get(18..18 + name_len)?;
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Visit every directory item packed into `data`. Stops quietly at a
/// malformed tail.
fn for_each_dir_entry(
    data: &[u8],
    mut visit: impl FnMut(&Key, &str, u8) -> Result<(), BtrfsError>,
) -> Result<(), BtrfsError> {
    let mut position = 0;
    while position + DIR_ITEM_HEADER <= data.len() {
        let Some(location) = Key::parse(data, position) else {
            break;
        };
        let (Some(data_len), Some(name_len), Some(file_type)) = (
            le_u16(data, position + 25),
            le_u16(data, position + 27),
            data.get(position + 29).copied(),
        ) else {
            break;
        };
        let name_start = position + DIR_ITEM_HEADER;
        let Some(name_end) = name_start.checked_add(name_len as usize) else {
            break;
        };
        let Some(entry_end) = name_end.checked_add(data_len as usize) else {
            break;
        };
        let Some(name) = data.get(name_start..name_end) else {
            break;
        };
        if entry_end > data.len() {
            break;
        }
        visit(&location, &String::from_utf8_lossy(name), file_type)?;
        position = entry_end;
    }
    Ok(())
}

/// Timestamps and metadata of one inode.
#[derive(Clone, Copy, Debug)]
struct Inode {
    generation: u64,
    size: u64,
    mode: u32,
    atime: Timestamp,
    ctime: Timestamp,
    mtime: Timestamp,
    otime: Timestamp,
}

impl Inode {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < INODE_ITEM_SIZE {
            return None;
        }
        Some(Self {
            generation: le_u64(data, 0)?,
            size: le_u64(data, 16)?,
            mode: le_u32(data, 52)?,
            atime: parse_timestamp(data, 112)?,
            ctime: parse_timestamp(data, 124)?,
            mtime: parse_timestamp(data, 136)?,
            otime: parse_timestamp(data, 148)?,
        })
    }

    fn is_dir(&self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_DIR
    }
}

fn parse_timestamp(data: &[u8], offset: usize) -> Option<Timestamp> {
    Some(Timestamp {
        seconds: le_u64(data, offset)?,
        nanoseconds: le_u32(data, offset + 8)?,
    })
}

/// A directory entry pointing at an inode.
#[derive(Clone, Debug)]
struct DirEntry {
    index: u64,
    indexed: bool,
    name: String,
    target: u64,
    file_type: u8,
}

/// One extent of a file.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FileExtent {
    Inline {
        file_offset: u64,
        compression: u8,
        ram_bytes: u64,
        data: Vec<u8>,
    },
    Regular {
        file_offset: u64,
        compression: u8,
        ram_bytes: u64,
        disk_bytenr: u64,
        disk_num_bytes: u64,
        offset: u64,
        num_bytes: u64,
    },
    Zero {
        file_offset: u64,
        num_bytes: u64,
    },
    Unsupported {
        file_offset: u64,
    },
}

impl FileExtent {
    fn parse(file_offset: u64, data: &[u8]) -> Option<Self> {
        if data.len() < EXTENT_DATA_HEADER {
            return None;
        }
        let ram_bytes = le_u64(data, 8)?;
        let compression = *data.get(16)?;
        let encryption = *data.get(17)?;
        let other_encoding = le_u16(data, 18)?;
        let kind = *data.get(20)?;
        let encoded = encryption != 0 || other_encoding != 0;
        match kind {
            EXTENT_DATA_INLINE => {
                if encoded {
                    return Some(Self::Unsupported { file_offset });
                }
                Some(Self::Inline {
                    file_offset,
                    compression,
                    ram_bytes,
                    data: data.get(EXTENT_DATA_HEADER..)?.to_vec(),
                })
            }
            EXTENT_DATA_REGULAR | EXTENT_DATA_PREALLOC => {
                let disk_bytenr = le_u64(data, 21)?;
                let disk_num_bytes = le_u64(data, 29)?;
                let offset = le_u64(data, 37)?;
                let num_bytes = le_u64(data, 45)?;
                if encoded {
                    Some(Self::Unsupported { file_offset })
                } else if kind == EXTENT_DATA_PREALLOC || disk_bytenr == 0 {
                    Some(Self::Zero {
                        file_offset,
                        num_bytes,
                    })
                } else {
                    Some(Self::Regular {
                        file_offset,
                        compression,
                        ram_bytes,
                        disk_bytenr,
                        disk_num_bytes,
                        offset,
                        num_bytes,
                    })
                }
            }
            _ => None,
        }
    }

    fn file_offset(&self) -> u64 {
        match self {
            Self::Inline { file_offset, .. }
            | Self::Regular { file_offset, .. }
            | Self::Zero { file_offset, .. }
            | Self::Unsupported { file_offset } => *file_offset,
        }
    }
}

/// Decode a compressed extent through [`crate::compress`]. `ram_bytes` is the
/// uncompressed size and caps the decoder's output.
fn decompress_extent(compression: u8, data: &[u8], ram_bytes: u64) -> Result<Vec<u8>, BtrfsError> {
    let limit = usize::try_from(ram_bytes)
        .unwrap_or(usize::MAX)
        .min(MAX_UNCOMPRESSED_EXTENT as usize)
        .max(1);
    let decoded = match compression {
        COMPRESS_ZLIB => compress::decompress_as(Compression::Zlib, data, limit),
        COMPRESS_ZSTD => compress::decompress_as(Compression::Zstd, data, limit),
        COMPRESS_LZ4 => match compress::detect(data) {
            Some(Compression::Lz4Frame) => {
                compress::decompress_as(Compression::Lz4Frame, data, limit)
            }
            Some(Compression::Lz4Legacy) => {
                compress::decompress_as(Compression::Lz4Legacy, data, limit)
            }
            _ => return Err(BtrfsError::UnsupportedCompression(COMPRESS_LZ4)),
        },
        COMPRESS_LZO => return Err(BtrfsError::UnsupportedCompression(COMPRESS_LZO)),
        other => return Err(BtrfsError::UnsupportedCompression(other)),
    };
    decoded.map_err(|_| BtrfsError::BadCompression(compression))
}

/// A file's inode metadata and extents.
#[derive(Clone, Debug)]
struct FileData {
    size: u64,
    mode: u32,
    extents: Vec<FileExtent>,
}

/// Items collected from the filesystem tree.
#[derive(Default)]
struct FsTree {
    items: usize,
    inodes: HashMap<u64, Inode>,
    dir_entries: HashMap<u64, Vec<DirEntry>>,
    refs: HashMap<u64, Vec<(u64, String)>>,
    extents: HashMap<u64, Vec<FileExtent>>,
}

impl FsTree {
    fn collect(&mut self, key: Key, data: &[u8]) -> Result<(), BtrfsError> {
        self.items += 1;
        if self.items > MAX_ENTRIES {
            return Err(BtrfsError::TooManyEntries);
        }
        match key.kind {
            INODE_ITEM_KEY => {
                if let Some(inode) = Inode::parse(data) {
                    self.inodes.insert(key.objectid, inode);
                }
            }
            DIR_ITEM_KEY | DIR_INDEX_KEY => {
                let indexed = key.kind == DIR_INDEX_KEY;
                let index = key.offset;
                let mut parsed = Vec::new();
                let _ = for_each_dir_entry(data, |location, name, file_type| {
                    parsed.push(DirEntry {
                        index: if indexed { index } else { 0 },
                        indexed,
                        name: name.to_owned(),
                        target: location.objectid,
                        file_type,
                    });
                    Ok(())
                });
                let list = self.dir_entries.entry(key.objectid).or_default();
                for entry in parsed {
                    match list
                        .iter_mut()
                        .find(|old| old.name == entry.name && old.target == entry.target)
                    {
                        Some(old) => {
                            if entry.indexed && !old.indexed {
                                *old = entry;
                            }
                        }
                        None => list.push(entry),
                    }
                }
            }
            INODE_REF_KEY => {
                if let Some(name) = data.get(8..) {
                    self.refs
                        .entry(key.objectid)
                        .or_default()
                        .push((key.offset, String::from_utf8_lossy(name).into_owned()));
                }
            }
            EXTENT_DATA_KEY => {
                if let Some(extent) = FileExtent::parse(key.offset, data) {
                    self.extents.entry(key.objectid).or_default().push(extent);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Paths reachable from the root inode, breadth first. Directories are
    /// visited once, so a looping directory entry cannot recurse forever.
    fn entries(&self, root_dirid: u64) -> Result<Vec<Entry>, BtrfsError> {
        let root = if root_dirid == 0 {
            FIRST_FREE_OBJECTID
        } else {
            root_dirid
        };
        let Some(root_inode) = self.inodes.get(&root) else {
            return Ok(Vec::new());
        };
        let mut entries = vec![Entry::from_inode(
            String::from("/"),
            String::from("/"),
            root,
            root_inode.is_dir(),
            root_inode,
        )];
        // INODE_REF carries the same parent/name pairs as the directory
        // items; it serves as a fallback for directories whose items are
        // missing.
        let mut referenced: HashMap<u64, Vec<DirEntry>> = HashMap::new();
        for (child, refs) in &self.refs {
            for (parent, name) in refs {
                referenced.entry(*parent).or_default().push(DirEntry {
                    index: 0,
                    indexed: false,
                    name: name.clone(),
                    target: *child,
                    file_type: 0,
                });
            }
        }
        let mut visited_dirs = HashSet::new();
        visited_dirs.insert(root);
        let mut queue = VecDeque::new();
        queue.push_back((root, String::from("/")));
        while let Some((directory, path)) = queue.pop_front() {
            let Some(children) = self
                .dir_entries
                .get(&directory)
                .or_else(|| referenced.get(&directory))
            else {
                continue;
            };
            let mut children: Vec<&DirEntry> = children.iter().collect();
            children.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
            for child in children {
                let Some(inode) = self.inodes.get(&child.target) else {
                    continue;
                };
                let child_path = join_path(&path, &child.name);
                if child_path.len() > MAX_PATH_BYTES {
                    continue;
                }
                let is_dir = child.file_type == FILE_TYPE_DIR || inode.is_dir();
                entries.push(Entry::from_inode(
                    child_path.clone(),
                    child.name.clone(),
                    child.target,
                    is_dir,
                    inode,
                ));
                if entries.len() > MAX_ENTRIES {
                    return Err(BtrfsError::TooManyEntries);
                }
                if is_dir && visited_dirs.insert(child.target) {
                    queue.push_back((child.target, child_path));
                }
            }
        }
        Ok(entries)
    }

    fn files(&self) -> HashMap<u64, FileData> {
        self.inodes
            .iter()
            .map(|(&id, inode)| {
                let extents = self.extents.get(&id).cloned().unwrap_or_default();
                (
                    id,
                    FileData {
                        size: inode.size,
                        mode: inode.mode,
                        extents,
                    },
                )
            })
            .collect()
    }
}

/// Collects extent records and their back-references from the extent tree.
#[derive(Default)]
struct ExtentCollector {
    extents: Vec<ExtentRecord>,
    refs: Vec<ExtentRef>,
}

impl ExtentCollector {
    fn collect(&mut self, key: &Key, data: &[u8]) -> Result<(), BtrfsError> {
        match key.kind {
            EXTENT_ITEM_KEY | METADATA_ITEM_KEY => {
                if self.extents.len() >= MAX_EXTENT_RECORDS {
                    return Err(BtrfsError::TooManyRecords);
                }
                let (Some(refs), Some(generation), Some(flags)) =
                    (le_u64(data, 0), le_u64(data, 8), le_u64(data, 16))
                else {
                    return Ok(());
                };
                let length = if key.kind == EXTENT_ITEM_KEY {
                    key.offset
                } else {
                    0
                };
                let mut position = 24;
                if key.kind == EXTENT_ITEM_KEY && flags & EXTENT_FLAG_TREE_BLOCK != 0 {
                    // struct btrfs_tree_block_info: disk key plus level.
                    position += 18;
                }
                self.extents.push(ExtentRecord {
                    bytenr: key.objectid,
                    length,
                    refs,
                    generation,
                    flags,
                });
                self.inline_refs(key.objectid, data, position)?;
            }
            EXTENT_DATA_REF_KEY => {
                let (Some(root), Some(objectid), Some(offset), Some(count)) = (
                    le_u64(data, 0),
                    le_u64(data, 8),
                    le_u64(data, 16),
                    le_u32(data, 24),
                ) else {
                    return Ok(());
                };
                self.push_ref(ExtentRef {
                    bytenr: key.objectid,
                    kind: ExtentRefKind::Data {
                        root,
                        objectid,
                        offset,
                        count,
                    },
                })?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Walk the packed inline references that follow an extent item header.
    fn inline_refs(
        &mut self,
        bytenr: u64,
        data: &[u8],
        mut position: usize,
    ) -> Result<(), BtrfsError> {
        while position < data.len() {
            let Some(&kind) = data.get(position) else {
                break;
            };
            position += 1;
            let (reference, size) = match kind {
                TREE_BLOCK_REF_KEY => match le_u64(data, position) {
                    Some(root) => (ExtentRefKind::TreeBlock { root }, 8),
                    None => break,
                },
                SHARED_BLOCK_REF_KEY => match le_u64(data, position) {
                    Some(parent) => (ExtentRefKind::SharedBlock { parent }, 8),
                    None => break,
                },
                EXTENT_DATA_REF_KEY => match (
                    le_u64(data, position),
                    le_u64(data, position + 8),
                    le_u64(data, position + 16),
                    le_u32(data, position + 24),
                ) {
                    (Some(root), Some(objectid), Some(offset), Some(count)) => (
                        ExtentRefKind::Data {
                            root,
                            objectid,
                            offset,
                            count,
                        },
                        28,
                    ),
                    _ => break,
                },
                SHARED_DATA_REF_KEY => match le_u32(data, position) {
                    Some(count) => (ExtentRefKind::SharedData { count }, 4),
                    None => break,
                },
                _ => break,
            };
            self.push_ref(ExtentRef {
                bytenr,
                kind: reference,
            })?;
            position += size;
        }
        Ok(())
    }

    fn push_ref(&mut self, reference: ExtentRef) -> Result<(), BtrfsError> {
        if self.refs.len() >= MAX_EXTENT_RECORDS {
            return Err(BtrfsError::TooManyRecords);
        }
        self.refs.push(reference);
        Ok(())
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}
