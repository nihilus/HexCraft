//! btrfs filesystem parsing.
//!
//! A read-only reader for btrfs images. [`Btrfs::parse`] reads a
//! single-device image; [`Btrfs::parse_devices`] and its alias
//! [`Btrfs::open_devices`] read a whole multi-device pool, identifying each
//! supplied image by the device id in its superblock. Either way it locates
//! and verifies the superblock mirrors, follows the system chunk array and
//! the chunk tree to translate logical block addresses into physical
//! offsets, walks the root tree to find the filesystem tree and the other
//! trees, exposes their entries, file contents and subvolumes, and collects
//! extent back-references from the extent tree. Compressed file extents are
//! decoded through [`crate::compress`] (zlib, zstd and LZO; LZ4 when the
//! payload is an LZ4 frame or a legacy frame). SINGLE, DUP, RAID0, RAID1,
//! RAID10, RAID1C3, RAID1C4, RAID5 and RAID6 chunks are followed. A pool
//! opened through [`Btrfs::parse_devices`] may omit up to the parity count
//! of devices of a RAID5/RAID6 chunk; the missing stripes are then
//! reconstructed from parity (XOR for RAID5, P/Q Reed-Solomon over
//! GF(2^8) for RAID6). Every on-disk address and
//! length is bounds-checked and tree walks are capped, so a hostile image
//! yields an error instead of a panic.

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

/// Bit 3: the RAID0 profile, striped across devices.
const BLOCK_GROUP_RAID0: u64 = 1 << 3;
/// Bit 4: the RAID1 profile, mirrored across devices.
const BLOCK_GROUP_RAID1: u64 = 1 << 4;
/// Bit 5: the DUP profile, which keeps two copies on the same device.
const BLOCK_GROUP_DUP: u64 = 1 << 5;
/// Bit 6: the RAID10 profile, striped across mirrored stripe pairs.
const BLOCK_GROUP_RAID10: u64 = 1 << 6;
/// Bit 7: the RAID5 profile, striped with one rotating parity stripe.
const BLOCK_GROUP_RAID5: u64 = 1 << 7;
/// Bit 8: the RAID6 profile, striped with rotating P and Q parity stripes.
const BLOCK_GROUP_RAID6: u64 = 1 << 8;
/// Bit 9: the RAID1C3 profile, three copies of every logical range.
const BLOCK_GROUP_RAID1C3: u64 = 1 << 9;
/// Bit 10: the RAID1C4 profile, four copies of every logical range.
const BLOCK_GROUP_RAID1C4: u64 = 1 << 10;
/// Every chunk profile bit, RAID0 through RAID1C4.
const PROFILE_MASK: u64 = 0x7F8;
/// Profiles this reader can follow: SINGLE (no profile bits), DUP, RAID0,
/// RAID1, RAID10, RAID5, RAID6, RAID1C3 and RAID1C4.
const SUPPORTED_PROFILES: u64 = BLOCK_GROUP_RAID0
    | BLOCK_GROUP_RAID1
    | BLOCK_GROUP_DUP
    | BLOCK_GROUP_RAID10
    | BLOCK_GROUP_RAID5
    | BLOCK_GROUP_RAID6
    | BLOCK_GROUP_RAID1C3
    | BLOCK_GROUP_RAID1C4;
/// RAID0 sub-stripe unit, in bytes: logical data is striped across a
/// chunk's devices in 64 KiB units, round-robin, returning to the first
/// device after every full round. This is the standard btrfs RAID0 stripe
/// unit; the reader does not derive it from the chunk item's stripe-length
/// or io_width fields.
const RAID0_STRIPE_UNIT: u64 = 64 * 1024;
/// RAID10 mirror sub-stripes per striped unit: adjacent stripe pairs, the
/// kernel's fixed `sub_stripes` for RAID10.
const RAID10_SUB_STRIPES: usize = 2;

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

/// Multiply in GF(2^8) with the kernel RAID6 polynomial
/// x^8 + x^4 + x^3 + x^2 + 1 (0x11d), as `lib/raid6` builds its tables.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    product
}

/// `2^i` in the RAID6 field: the Q coefficient of data stripe `i`.
fn gf_pow2(exponent: u64) -> u8 {
    let mut value = 1u8;
    for _ in 0..exponent {
        value = gf_mul(value, 2);
    }
    value
}

/// Multiplicative inverse in the RAID6 field; `a` must be non-zero.
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    let mut candidate = 1u8;
    loop {
        if gf_mul(a, candidate) == 1 {
            return candidate;
        }
        candidate = candidate.wrapping_add(1);
        debug_assert!(candidate != 0);
    }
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
    /// A RAID5/RAID6 stripe cannot be reconstructed: more devices are
    /// missing (or too short) than the profile's parity count tolerates,
    /// or the parity needed for the missing stripe is itself missing.
    RaidUnrecoverable { logical: u64 },
    /// The image spans, or its chunks reference, more than one device.
    /// Kept for compatibility; multi-device pools are now read through
    /// [`Btrfs::parse_devices`].
    UnsupportedMultiDevice(u64),
    /// A chunk stripe references a device id that no supplied image has.
    MissingDevice(u64),
    /// Two supplied images carry the same device id.
    DuplicateDevice(u64),
    /// The number of supplied device images does not match the
    /// superblocks' `num_devices`.
    DeviceCountMismatch { expected: u64, found: u64 },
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
            Self::UnsupportedRaid(profile) => {
                write!(f, "unsupported btrfs RAID profile {profile:#x}")
            }
            Self::RaidUnrecoverable { logical } => write!(
                f,
                "RAID stripe at {logical:#x} cannot be reconstructed from the supplied devices"
            ),
            Self::UnsupportedMultiDevice(found) => {
                write!(f, "multi-device btrfs is not supported (found {found})")
            }
            Self::MissingDevice(devid) => {
                write!(f, "no supplied btrfs device image has device id {devid}")
            }
            Self::DuplicateDevice(devid) => {
                write!(f, "two supplied btrfs device images have device id {devid}")
            }
            Self::DeviceCountMismatch { expected, found } => write!(
                f,
                "btrfs superblocks record {expected} devices but {found} device images were supplied"
            ),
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

    fn profile(&self) -> u64 {
        self.kind & PROFILE_MASK
    }

    /// True when stripes hold copies of the same logical data: every
    /// stripe for RAID1, RAID1C3, RAID1C4 and DUP, each pair for RAID10.
    fn is_mirrored(&self) -> bool {
        matches!(
            self.profile(),
            BLOCK_GROUP_RAID1
                | BLOCK_GROUP_RAID1C3
                | BLOCK_GROUP_RAID1C4
                | BLOCK_GROUP_DUP
                | BLOCK_GROUP_RAID10
        )
    }

    /// Parity stripes per full stripe for RAID56 profiles: one for
    /// RAID5, two for RAID6, none otherwise.
    fn raid56_parity(&self) -> usize {
        match self.profile() {
            BLOCK_GROUP_RAID5 => 1,
            BLOCK_GROUP_RAID6 => 2,
            _ => 0,
        }
    }

    fn is_raid56(&self) -> bool {
        self.raid56_parity() != 0
    }

    /// Data stripes per full stripe for a RAID56 chunk.
    fn raid56_data_stripes(&self) -> u64 {
        self.stripes.len().saturating_sub(self.raid56_parity()) as u64
    }

    /// Split a chunk offset for a RAID56 chunk into its full-stripe
    /// index, data index within the full stripe and offset within the
    /// stripe unit. The kernel maps unit `n` of the chunk onto device
    /// `(n / data_stripes + n % data_stripes) % num_stripes` at that
    /// stripe's offset plus `n / data_stripes` units
    /// (`__btrfs_map_block`, RAID56 read path).
    fn raid56_split(&self, offset: u64) -> (u64, u64, u64) {
        let unit = offset / RAID0_STRIPE_UNIT;
        let within = offset % RAID0_STRIPE_UNIT;
        let data_stripes = self.raid56_data_stripes();
        (unit / data_stripes, unit % data_stripes, within)
    }

    /// Locate `offset` bytes into the chunk as `(devid, physical offset,
    /// segment length)`, where the segment length caps how many bytes may
    /// be copied from that physical run before the mapping changes.
    ///
    /// SINGLE keeps the whole chunk in its only stripe. DUP, RAID1,
    /// RAID1C3 and RAID1C4 keep a full copy in every stripe, so
    /// `preference` selects the copy (the caller retries the next copy
    /// when checksum validation fails on the preferred one). RAID5 and
    /// RAID6 stripe logical data like RAID0 but rotate one (RAID5) or
    /// two (RAID6) parity stripes through the device array: data unit
    /// `n` sits on device `(n / data_stripes + n % data_stripes) %
    /// num_stripes`, at that stripe's offset plus `n / data_stripes`
    /// stripe units. RAID0 stripes logical data across its devices in
    /// [`RAID0_STRIPE_UNIT`] units, round-robin: unit `n` of the chunk
    /// lives on stripe `n % num_stripes` at that stripe's offset plus
    /// `n / num_stripes` units. RAID10 stripes the same units across
    /// adjacent mirror pairs: unit `n` lives on pair `n % pairs`, at
    /// either stripe of that pair (`preference` selects the member) at
    /// that stripe's offset plus `n / pairs` units.
    fn locate(&self, offset: u64, preference: usize) -> Result<(u64, u64, u64), BtrfsError> {
        let out_of_bounds = |stripe_offset: u64, length: u64| BtrfsError::OutOfBounds {
            offset: stripe_offset,
            length,
        };
        if self.stripes.is_empty() {
            return Err(BtrfsError::InvalidChunk(self.logical));
        }
        match self.profile() {
            0 | BLOCK_GROUP_RAID1 | BLOCK_GROUP_DUP | BLOCK_GROUP_RAID1C3 | BLOCK_GROUP_RAID1C4 => {
                let profile = self.profile();
                let copies = match profile {
                    BLOCK_GROUP_RAID1 => 2,
                    BLOCK_GROUP_RAID1C3 => 3,
                    BLOCK_GROUP_RAID1C4 => 4,
                    _ => 1,
                };
                if self.stripes.len() < copies {
                    return Err(BtrfsError::InvalidChunk(self.logical));
                }
                let index = if profile == 0 {
                    0
                } else {
                    preference.min(self.stripes.len() - 1)
                };
                let stripe = self
                    .stripes
                    .get(index)
                    .ok_or(BtrfsError::InvalidChunk(self.logical))?;
                let physical = stripe
                    .offset
                    .checked_add(offset)
                    .ok_or_else(|| out_of_bounds(stripe.offset, offset))?;
                Ok((stripe.devid, physical, u64::MAX))
            }
            BLOCK_GROUP_RAID0 | BLOCK_GROUP_RAID10 => {
                let profile = self.profile();
                if self.stripes.len() < 2
                    || (profile == BLOCK_GROUP_RAID10
                        && !self.stripes.len().is_multiple_of(RAID10_SUB_STRIPES))
                {
                    return Err(BtrfsError::InvalidChunk(self.logical));
                }
                let period = if profile == BLOCK_GROUP_RAID0 {
                    u64::try_from(self.stripes.len())
                        .map_err(|_| BtrfsError::InvalidChunk(self.logical))?
                } else {
                    u64::try_from(self.stripes.len() / RAID10_SUB_STRIPES)
                        .map_err(|_| BtrfsError::InvalidChunk(self.logical))?
                };
                let unit_index = offset / RAID0_STRIPE_UNIT;
                let within_unit = offset % RAID0_STRIPE_UNIT;
                let slot = unit_index % period;
                let stripe_index = if profile == BLOCK_GROUP_RAID0 {
                    slot
                } else {
                    let member = u64::try_from(preference.min(RAID10_SUB_STRIPES - 1))
                        .map_err(|_| BtrfsError::InvalidChunk(self.logical))?;
                    slot.checked_mul(RAID10_SUB_STRIPES as u64)
                        .and_then(|base| base.checked_add(member))
                        .ok_or(BtrfsError::InvalidChunk(self.logical))?
                };
                let stripe_index = usize::try_from(stripe_index)
                    .map_err(|_| BtrfsError::InvalidChunk(self.logical))?;
                let stripe = self
                    .stripes
                    .get(stripe_index)
                    .ok_or(BtrfsError::InvalidChunk(self.logical))?;
                let round_offset = (unit_index / period)
                    .checked_mul(RAID0_STRIPE_UNIT)
                    .ok_or_else(|| out_of_bounds(stripe.offset, offset))?;
                let physical = stripe
                    .offset
                    .checked_add(round_offset)
                    .and_then(|at| at.checked_add(within_unit))
                    .ok_or_else(|| out_of_bounds(stripe.offset, offset))?;
                Ok((stripe.devid, physical, RAID0_STRIPE_UNIT - within_unit))
            }
            BLOCK_GROUP_RAID5 | BLOCK_GROUP_RAID6 => {
                let n = self.stripes.len() as u64;
                if n <= self.raid56_parity() as u64 {
                    return Err(BtrfsError::InvalidChunk(self.logical));
                }
                let (full, data_index, within) = self.raid56_split(offset);
                let device = (full % n + data_index) % n;
                let device =
                    usize::try_from(device).map_err(|_| BtrfsError::InvalidChunk(self.logical))?;
                let stripe = self
                    .stripes
                    .get(device)
                    .ok_or(BtrfsError::InvalidChunk(self.logical))?;
                let round_offset = full
                    .checked_mul(RAID0_STRIPE_UNIT)
                    .ok_or_else(|| out_of_bounds(stripe.offset, offset))?;
                let physical = stripe
                    .offset
                    .checked_add(round_offset)
                    .and_then(|at| at.checked_add(within))
                    .ok_or_else(|| out_of_bounds(stripe.offset, offset))?;
                Ok((stripe.devid, physical, RAID0_STRIPE_UNIT - within))
            }
            profile => Err(BtrfsError::UnsupportedRaid(profile)),
        }
    }

    /// Bytes from a stripe's physical offset to the end of the data that
    /// stripe must hold for this chunk, for the stripe at `index`.
    fn stripe_span(&self, index: usize) -> u64 {
        if self.is_raid56() {
            return self.raid56_stripe_span(index);
        }
        let (period, slot) = match self.profile() {
            BLOCK_GROUP_RAID0 => (self.stripes.len(), index),
            BLOCK_GROUP_RAID10 => (
                self.stripes.len() / RAID10_SUB_STRIPES,
                index / RAID10_SUB_STRIPES,
            ),
            _ => return self.length,
        };
        let unit = u128::from(RAID0_STRIPE_UNIT);
        let stripes = u128::try_from(period).unwrap_or(0);
        let length = u128::from(self.length);
        if stripes == 0 || length == 0 {
            return 0;
        }
        let total_units = length.div_ceil(unit);
        let stripe = u128::try_from(slot).unwrap_or(u128::MAX);
        if stripe >= total_units {
            return 0;
        }
        // Last unit assigned to this stripe, and its round within the stripe.
        let last_unit = stripe + (total_units - 1 - stripe) / stripes * stripes;
        let round = (last_unit - stripe) / stripes;
        let last_bytes = (length - last_unit * unit).min(unit);
        let span = round * unit + last_bytes;
        u64::try_from(span).unwrap_or(u64::MAX)
    }

    /// Bytes from a RAID56 stripe's physical offset to the end of the
    /// data that stripe must hold. Every device holds one stripe unit
    /// per full stripe; in the last, possibly partial, full stripe a
    /// device holding a parity unit beyond the chunk's data units
    /// holds nothing this reader needs, so it contributes no span.
    fn raid56_stripe_span(&self, index: usize) -> u64 {
        let n = self.stripes.len() as u64;
        let data_stripes = self.raid56_data_stripes();
        if n == 0 || data_stripes == 0 || self.length == 0 {
            return 0;
        }
        let unit = u128::from(RAID0_STRIPE_UNIT);
        let length = u128::from(self.length);
        let data_stripes = u128::from(data_stripes);
        let total_units = length.div_ceil(unit);
        let full_stripes = total_units.div_ceil(data_stripes);
        let mut span = (full_stripes - 1) * unit;
        let last = full_stripes - 1;
        let remaining = total_units - last * data_stripes;
        let rot = last % u128::from(n);
        let slot =
            (u128::try_from(index).unwrap_or(u128::MAX) + u128::from(n) - rot) % u128::from(n);
        if slot < remaining {
            let unit_start = (last * data_stripes + slot) * unit;
            span += (length - unit_start).min(unit);
        }
        u64::try_from(span).unwrap_or(u64::MAX)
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

/// Validate every chunk against the supported profiles and the supplied
/// device images: an unknown profile combination is rejected, RAID0 and
/// RAID1 need at least two stripes, RAID10 an even number of at least
/// two, RAID1C3/C4 at least three/four, RAID56 at least one data stripe
/// plus parity. Every stripe's device must have been supplied, except
/// up to the parity count of missing devices in a RAID56 chunk, whose
/// stripes are rebuilt from parity at read time; the data each supplied
/// stripe must hold must fit inside its device image.
fn check_chunks(
    chunks: &[Chunk],
    images: &[&[u8]],
    device_index: &HashMap<u64, usize>,
) -> Result<(), BtrfsError> {
    for chunk in chunks {
        let profile = chunk.profile();
        if profile & !SUPPORTED_PROFILES != 0
            || !matches!(
                profile,
                0 | BLOCK_GROUP_RAID0
                    | BLOCK_GROUP_RAID1
                    | BLOCK_GROUP_DUP
                    | BLOCK_GROUP_RAID10
                    | BLOCK_GROUP_RAID5
                    | BLOCK_GROUP_RAID6
                    | BLOCK_GROUP_RAID1C3
                    | BLOCK_GROUP_RAID1C4
            )
        {
            return Err(BtrfsError::UnsupportedRaid(profile));
        }
        let copies = match profile {
            BLOCK_GROUP_RAID0 | BLOCK_GROUP_RAID1 => 2,
            BLOCK_GROUP_RAID1C3 => 3,
            BLOCK_GROUP_RAID1C4 => 4,
            _ => 0,
        };
        if chunk.stripes.len() < copies {
            return Err(BtrfsError::InvalidChunk(chunk.logical));
        }
        if profile == BLOCK_GROUP_RAID10
            && (chunk.stripes.len() < RAID10_SUB_STRIPES
                || !chunk.stripes.len().is_multiple_of(RAID10_SUB_STRIPES))
        {
            return Err(BtrfsError::InvalidChunk(chunk.logical));
        }
        if chunk.is_raid56() && chunk.raid56_data_stripes() == 0 {
            return Err(BtrfsError::InvalidChunk(chunk.logical));
        }
        let missing: HashSet<u64> = chunk
            .stripes
            .iter()
            .map(|stripe| stripe.devid)
            .filter(|devid| !device_index.contains_key(devid))
            .collect();
        if !missing.is_empty() && !(chunk.is_raid56() && missing.len() <= chunk.raid56_parity()) {
            let devid = chunk
                .stripes
                .iter()
                .map(|stripe| stripe.devid)
                .find(|devid| missing.contains(devid))
                .unwrap_or(0);
            return Err(BtrfsError::MissingDevice(devid));
        }
        for (index, stripe) in chunk.stripes.iter().enumerate() {
            let Some(&position) = device_index.get(&stripe.devid) else {
                continue;
            };
            let Some(image) = images.get(position) else {
                return Err(BtrfsError::MissingDevice(stripe.devid));
            };
            let span = chunk.stripe_span(index);
            let end = stripe.offset.checked_add(span);
            if end.is_none_or(|end| end > image.len() as u64) {
                return Err(BtrfsError::OutOfBounds {
                    offset: stripe.offset,
                    length: span,
                });
            }
        }
    }
    Ok(())
}

/// True when a pool opened with fewer images than `num_devices` can
/// still be read by reconstruction: at least one chunk names an
/// unsupplied device, and every chunk's unsupplied stripes sit in a
/// RAID56 chunk within its parity count. A pool whose missing devices
/// no chunk references is not degraded-opened; it stays a count
/// mismatch, as before.
fn degraded_open_ok(chunks: &[Chunk], device_index: &HashMap<u64, usize>) -> bool {
    let mut any_missing = false;
    for chunk in chunks {
        let missing: HashSet<u64> = chunk
            .stripes
            .iter()
            .map(|stripe| stripe.devid)
            .filter(|devid| !device_index.contains_key(devid))
            .collect();
        if missing.is_empty() {
            continue;
        }
        any_missing = true;
        if !(chunk.is_raid56() && missing.len() <= chunk.raid56_parity()) {
            return false;
        }
    }
    any_missing
}

/// Copy `length` bytes of a logical address range, splitting it at chunk
/// boundaries. Mirrored chunks are read from their first copy.
fn read_logical(
    images: &[&[u8]],
    device_index: &HashMap<u64, usize>,
    chunks: &[Chunk],
    logical: u64,
    length: usize,
) -> Result<Vec<u8>, BtrfsError> {
    read_logical_with(images, device_index, chunks, logical, length, 0)
}

/// [`read_logical`] with a mirror preference: mirrored (RAID1, DUP and
/// RAID10) chunks serve copy `preference` where they have one, which lets
/// tree block validation fall back to the next copy.
fn read_logical_with(
    images: &[&[u8]],
    device_index: &HashMap<u64, usize>,
    chunks: &[Chunk],
    logical: u64,
    length: usize,
    preference: usize,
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
        let (devid, physical, segment) = chunk.locate(offset, preference)?;
        let take = remaining.min(chunk.length - offset).min(segment);
        // Direct copy when the located device was supplied and holds the
        // range; a RAID56 stripe whose device is absent (degraded pool)
        // or too short is rebuilt from parity instead.
        let direct = device_index
            .get(&devid)
            .and_then(|&device_position| images.get(device_position))
            .and_then(|image| {
                let start = usize::try_from(physical).ok()?;
                let end = start.checked_add(usize::try_from(take).ok()?)?;
                image.get(start..end)
            });
        match direct {
            Some(slice) => out.extend_from_slice(slice),
            None if chunk.is_raid56() => {
                let rebuilt =
                    reconstruct_raid56_segment(images, device_index, chunk, offset, take)?;
                out.extend_from_slice(&rebuilt);
            }
            None if !device_index.contains_key(&devid) => {
                return Err(BtrfsError::MissingDevice(devid));
            }
            None => {
                return Err(BtrfsError::OutOfBounds {
                    offset: physical,
                    length: take,
                });
            }
        }
        position = position
            .checked_add(take)
            .ok_or(BtrfsError::UnmappedAddress(logical))?;
        remaining -= take;
    }
    Ok(out)
}

/// Rebuild `take` bytes of a RAID5/RAID6 data stripe whose device was
/// not supplied (or is too short to hold the range) from the other
/// stripes of its full stripe. P is the XOR of the data stripes; Q is
/// the Reed-Solomon sum `g^i * D_i` over GF(2^8) (`lib/raid6`
/// convention, data stripe 0 first). At most the parity count of
/// stripes may be unavailable, and a Q-based rebuild needs at most 255
/// data stripes so the coefficients `g^i` stay distinct.
fn reconstruct_raid56_segment(
    images: &[&[u8]],
    device_index: &HashMap<u64, usize>,
    chunk: &Chunk,
    offset: u64,
    take: u64,
) -> Result<Vec<u8>, BtrfsError> {
    let logical = chunk.logical.checked_add(offset).unwrap_or(chunk.logical);
    let unrecoverable = || BtrfsError::RaidUnrecoverable { logical };
    let (full, target, within) = chunk.raid56_split(offset);
    let n = chunk.stripes.len();
    let data_stripes = chunk.raid56_data_stripes() as usize;
    let take = usize::try_from(take).map_err(|_| unrecoverable())?;

    // Read the same byte range of every stripe in this full stripe.
    let mut units: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
    for stripe in &chunk.stripes {
        let unit = device_index
            .get(&stripe.devid)
            .and_then(|&position| images.get(position))
            .and_then(|image| {
                let base = stripe
                    .offset
                    .checked_add(full.checked_mul(RAID0_STRIPE_UNIT)?)?
                    .checked_add(within)?;
                let start = usize::try_from(base).ok()?;
                let end = start.checked_add(take)?;
                image.get(start..end).map(|slice| slice.to_vec())
            });
        units.push(unit);
    }

    // Sort the units into data slots and the P/Q parity slots. Device
    // `i` holds data slot `(i + n - full) % n` of this full stripe;
    // slots at or past `data_stripes` are P, then Q.
    let rot = (full % n as u64) as usize;
    let mut data: Vec<Option<Vec<u8>>> = (0..data_stripes).map(|_| None).collect();
    let mut p_unit: Option<Vec<u8>> = None;
    let mut q_unit: Option<Vec<u8>> = None;
    for (index, unit) in units.into_iter().enumerate() {
        let slot = (index + n - rot) % n;
        if slot < data_stripes {
            data[slot] = unit;
        } else if slot == data_stripes {
            p_unit = unit;
        } else {
            q_unit = unit;
        }
    }

    let target = target as usize;
    if let Some(unit) = &data[target] {
        return Ok(unit.clone());
    }
    let missing: Vec<usize> = data
        .iter()
        .enumerate()
        .filter(|(_, unit)| unit.is_none())
        .map(|(index, _)| index)
        .collect();
    if missing.len() + usize::from(p_unit.is_none()) > chunk.raid56_parity()
        || (chunk.profile() == BLOCK_GROUP_RAID6
            && missing.len() + usize::from(p_unit.is_none()) + usize::from(q_unit.is_none()) > 2)
    {
        return Err(unrecoverable());
    }

    // XOR of every present data unit, and the Q syndrome of the
    // present data units, both accumulated bytewise.
    let mut xor = vec![0u8; take];
    let mut q_syndrome = vec![0u8; take];
    for (slot, unit) in data.iter().enumerate() {
        if let Some(bytes) = unit {
            for index in 0..take {
                xor[index] ^= bytes[index];
                q_syndrome[index] ^= gf_mul(gf_pow2(slot as u64), bytes[index]);
            }
        }
    }

    let rebuilt: Vec<u8> = match (&p_unit, &q_unit, missing.len()) {
        // One data stripe gone and P present: XOR of the rest with P
        // (covers a second missing stripe being Q on RAID6).
        (Some(p), _, 1) => (0..take).map(|index| xor[index] ^ p[index]).collect(),
        // Two data stripes gone, P and Q present: with P' the XOR of
        // the missing pair and Q' their Q sum, the target is
        // (Q' ^ g^k P') / (g^m ^ g^k) for the other missing slot k.
        (Some(p), Some(q), 2) => {
            if data_stripes > 255 {
                return Err(unrecoverable());
            }
            let other = missing
                .iter()
                .copied()
                .find(|&slot| slot != target)
                .ok_or_else(unrecoverable)?;
            let gm = gf_pow2(target as u64);
            let gk = gf_pow2(other as u64);
            let inverse = gf_inv(gm ^ gk);
            (0..take)
                .map(|index| {
                    let p_sum = xor[index] ^ p[index];
                    let q_sum = q_syndrome[index] ^ q[index];
                    gf_mul(inverse, q_sum ^ gf_mul(gk, p_sum))
                })
                .collect()
        }
        // P itself is the other missing stripe: Q's syndrome of the
        // present data gives g^m * D_m directly.
        (None, Some(q), 1) => {
            if data_stripes > 255 {
                return Err(unrecoverable());
            }
            let inverse = gf_inv(gf_pow2(target as u64));
            (0..take)
                .map(|index| gf_mul(inverse, q_syndrome[index] ^ q[index]))
                .collect()
        }
        _ => return Err(unrecoverable()),
    };
    Ok(rebuilt)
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
    images: &'a [&'a [u8]],
    device_index: &'a HashMap<u64, usize>,
    fsid: [u8; 16],
    metadata_uuid: [u8; 16],
    nodesize: u32,
    chunks: &'a [Chunk],
}

impl<'a> Image<'a> {
    /// How many mirror copies a tree block at `bytenr` may fall back
    /// through: the widest mirrored chunk overlapping the block, or one
    /// when no mirrored chunk covers it.
    fn mirror_attempts(&self, bytenr: u64) -> usize {
        let end = u128::from(bytenr) + u128::from(self.nodesize);
        self.chunks
            .iter()
            .filter(|chunk| {
                u128::from(chunk.logical) < end
                    && u128::from(bytenr) < u128::from(chunk.logical) + u128::from(chunk.length)
            })
            .filter(|chunk| chunk.is_mirrored())
            .map(|chunk| chunk.stripes.len())
            .max()
            .unwrap_or(1)
            .max(1)
    }

    fn read_tree_block(&self, bytenr: u64, expected_level: u8) -> Result<TreeBlock, BtrfsError> {
        let mut first_error = None;
        for preference in 0..self.mirror_attempts(bytenr) {
            match self.read_tree_block_from(bytenr, expected_level, preference) {
                Ok(block) => return Ok(block),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        Err(first_error.ok_or(BtrfsError::InvalidTreeBlock {
            bytenr,
            reason: "no mirror to read",
        })?)
    }

    fn read_tree_block_from(
        &self,
        bytenr: u64,
        expected_level: u8,
        preference: usize,
    ) -> Result<TreeBlock, BtrfsError> {
        let nodesize = self.nodesize as usize;
        let data = read_logical_with(
            self.images,
            self.device_index,
            self.chunks,
            bytenr,
            nodesize,
            preference,
        )?;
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
    /// Device images in the order they were supplied to
    /// [`Btrfs::parse_devices`]; `device_index` maps a device id to a
    /// position in this vector.
    devices: Vec<Vec<u8>>,
    device_index: HashMap<u64, usize>,
}

impl Btrfs {
    /// Parse `bytes` as a single-device btrfs image.
    pub fn parse(bytes: &[u8]) -> Result<Self, BtrfsError> {
        Self::parse_devices(&[bytes])
    }

    /// Alias for [`Btrfs::parse_devices`], for callers that open a pool by
    /// handing over its device images.
    pub fn open_devices(devices: &[&[u8]]) -> Result<Self, BtrfsError> {
        Self::parse_devices(devices)
    }

    /// Parse a btrfs pool from all of its device images.
    ///
    /// Images may be supplied in any order: each one is identified by the
    /// device id and uuid in its own superblock, and chunk stripes are
    /// resolved through that mapping. The device with the smallest device
    /// id is the primary: its chosen superblock supplies the system chunk
    /// array and the [`Btrfs::superblock_info`] values, and its superblock
    /// mirrors are the ones [`Btrfs::superblock_mirrors`] reports.
    ///
    /// Every supplied image must belong to the same filesystem and the
    /// superblocks must agree on `num_devices`. Supplying more images
    /// than `num_devices`, or fewer when a non-RAID56 chunk (or more
    /// than the parity count of a RAID56 chunk) names an unsupplied
    /// device, is a [`BtrfsError::DeviceCountMismatch`]; a degraded
    /// RAID5/RAID6 pool missing up to its parity count of devices still
    /// opens and reconstructs the missing stripes. A duplicate device
    /// id or a chunk stripe naming a device that was not supplied
    /// outside that tolerance is a typed error.
    pub fn parse_devices(devices: &[&[u8]]) -> Result<Self, BtrfsError> {
        if devices.is_empty() {
            return Err(BtrfsError::InvalidSuperblock("no device images supplied"));
        }
        let mut chosen: Vec<Superblock> = Vec::with_capacity(devices.len());
        let mut mirrors: Vec<Vec<Superblock>> = Vec::with_capacity(devices.len());
        for image in devices {
            let (superblock, device_mirrors) = read_superblocks(image)?;
            chosen.push(superblock);
            mirrors.push(device_mirrors);
        }
        let mut device_index: HashMap<u64, usize> = HashMap::new();
        let mut uuids: HashSet<[u8; 16]> = HashSet::new();
        for (position, superblock) in chosen.iter().enumerate() {
            let devid = superblock.dev_item.devid;
            if device_index.insert(devid, position).is_some() {
                return Err(BtrfsError::DuplicateDevice(devid));
            }
            if !uuids.insert(superblock.dev_item.uuid) {
                return Err(BtrfsError::InvalidSuperblock("duplicate device uuid"));
            }
            if superblock.fsid != chosen[0].fsid {
                return Err(BtrfsError::InvalidSuperblock("device fsid mismatch"));
            }
            if superblock.num_devices != chosen[0].num_devices {
                return Err(BtrfsError::InvalidSuperblock(
                    "inconsistent superblock device count",
                ));
            }
        }
        let primary_position = chosen
            .iter()
            .enumerate()
            .min_by_key(|(_, superblock)| superblock.dev_item.devid)
            .map(|(position, _)| position)
            .ok_or(BtrfsError::InvalidSuperblock("no device images supplied"))?;
        let superblock = chosen[primary_position].clone();
        let superblocks = mirrors[primary_position].clone();
        let primary = devices[primary_position];
        let metadata_uuid = superblock
            .bytenr
            .checked_add(571)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| array16(primary, at))
            .unwrap_or([0; 16]);
        let mut chunks = parse_sys_chunk_array(primary, &superblock)?;

        let chunk_reader = Image {
            images: devices,
            device_index: &device_index,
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
        let expected = chosen[0].num_devices;
        let found = devices.len() as u64;
        if found > expected || (found < expected && !degraded_open_ok(&chunks, &device_index)) {
            return Err(BtrfsError::DeviceCountMismatch { expected, found });
        }
        check_chunks(&chunks, devices, &device_index)?;

        let reader = Image {
            images: devices,
            device_index: &device_index,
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
            devices: devices.iter().map(|image| image.to_vec()).collect(),
            device_index,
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
        let images: Vec<&[u8]> = self.devices.iter().map(|image| image.as_slice()).collect();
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
                        let decoded = decompress_extent(
                            *compression,
                            data,
                            *ram_bytes,
                            self.superblock.sectorsize,
                        )?;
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
                        let data =
                            read_logical(&images, &self.device_index, &self.chunks, logical, take)?;
                        copy_into(&mut out, *file_offset, &data);
                    } else {
                        let compressed_length = usize::try_from(*disk_num_bytes)
                            .map_err(|_| BtrfsError::TooLarge(*disk_num_bytes))?;
                        if *disk_num_bytes > MAX_UNCOMPRESSED_EXTENT {
                            return Err(BtrfsError::TooLarge(*disk_num_bytes));
                        }
                        let compressed = read_logical(
                            &images,
                            &self.device_index,
                            &self.chunks,
                            *disk_bytenr,
                            compressed_length,
                        )?;
                        let decoded = decompress_extent(
                            *compression,
                            &compressed,
                            *ram_bytes,
                            self.superblock.sectorsize,
                        )?;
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

/// Size of a Btrfs LZO length header, in bytes.
const LZO_LEN: usize = 4;
/// Largest output of one block in the simple block framing of
/// [`decompress_lzo_blocks`].
const LZO_BLOCK_MAX: usize = 64 * 1024;

/// Decode a compressed extent through [`crate::compress`]. `ram_bytes` is the
/// uncompressed size and caps the decoder's output.
fn decompress_extent(
    compression: u8,
    data: &[u8],
    ram_bytes: u64,
    sectorsize: u32,
) -> Result<Vec<u8>, BtrfsError> {
    let limit = usize::try_from(ram_bytes)
        .unwrap_or(usize::MAX)
        .min(MAX_UNCOMPRESSED_EXTENT as usize)
        .max(1);
    let decoded = match compression {
        COMPRESS_ZLIB => compress::decompress_as(Compression::Zlib, data, limit),
        COMPRESS_ZSTD => compress::decompress_as(Compression::Zstd, data, limit),
        COMPRESS_LZO => decompress_lzo_extent(data, ram_bytes, sectorsize, limit),
        COMPRESS_LZ4 => match compress::detect(data) {
            Some(Compression::Lz4Frame) => {
                compress::decompress_as(Compression::Lz4Frame, data, limit)
            }
            Some(Compression::Lz4Legacy) => {
                compress::decompress_as(Compression::Lz4Legacy, data, limit)
            }
            _ => return Err(BtrfsError::UnsupportedCompression(COMPRESS_LZ4)),
        },
        other => return Err(BtrfsError::UnsupportedCompression(other)),
    };
    decoded.map_err(|_| BtrfsError::BadCompression(compression))
}

/// The kernel's `lzo1x_worst_compress` bound for one sector, saturating.
fn lzo_worst_compress(sector: usize) -> usize {
    sector.saturating_add(sector / 16).saturating_add(64 + 3)
}

fn lzo_header(data: &[u8], position: usize) -> Result<u32, compress::CompressError> {
    let bytes = data
        .get(
            position..position.checked_add(LZO_LEN).ok_or_else(|| {
                compress::CompressError::Corrupt("LZO block header overflows".into())
            })?,
        )
        .ok_or(compress::CompressError::Truncated)?;
    let header: [u8; 4] = bytes
        .try_into()
        .map_err(|_| compress::CompressError::Corrupt("short LZO block header".into()))?;
    Ok(u32::from_le_bytes(header))
}

/// Decode a Btrfs LZO extent of `expected` uncompressed bytes.
///
/// The kernel framing (`fs/btrfs/lzo.c`) is tried first: a little-endian
/// overall length that includes its own header, then segments of a
/// little-endian payload length and a raw LZO1X stream, each yielding at
/// most one sector, with fewer than four padding bytes skipped at a sector
/// boundary so a segment header never crosses one.
///
/// Some images instead carry the simple framing of a sequence of blocks,
/// each a little-endian length whose top bit marks a stored (uncompressed)
/// block; that is accepted when the kernel framing does not parse. Either
/// way the decoded total must be exactly `expected`, so a stream that the
/// extent header got wrong is rejected rather than silently short.
fn decompress_lzo_extent(
    data: &[u8],
    ram_bytes: u64,
    sectorsize: u32,
    limit: usize,
) -> Result<Vec<u8>, compress::CompressError> {
    use compress::CompressError;

    let expected = usize::try_from(ram_bytes).map_err(|_| CompressError::Limit)?;
    if expected > limit {
        return Err(CompressError::Limit);
    }
    if expected == 0 {
        return if data.is_empty() {
            Ok(Vec::new())
        } else {
            Err(CompressError::Corrupt(
                "LZO extent has data but no uncompressed size".into(),
            ))
        };
    }
    match decompress_lzo_segments(data, expected, sectorsize) {
        Ok(decoded) => Ok(decoded),
        Err(_) => decompress_lzo_blocks(data, expected),
    }
}

/// The kernel segment framing described on [`decompress_lzo_extent`].
fn decompress_lzo_segments(
    data: &[u8],
    expected: usize,
    sectorsize: u32,
) -> Result<Vec<u8>, compress::CompressError> {
    use compress::CompressError;

    let sector = usize::try_from(sectorsize).unwrap_or(0);
    if sector < LZO_LEN {
        return Err(CompressError::Corrupt("LZO sector size is unusable".into()));
    }
    let total = lzo_header(data, 0)? as usize;
    if total < 2 * LZO_LEN || total > data.len() {
        return Err(CompressError::Corrupt(format!(
            "LZO total length {total} does not fit the {}-byte extent",
            data.len()
        )));
    }
    // The on-disk extent may be padded up to the next sector past `total`,
    // as in the kernel's header check.
    let padded = total
        .checked_add(sector - 1)
        .ok_or_else(|| CompressError::Corrupt("LZO total length overflows".into()))?
        / sector
        * sector;
    if padded < data.len() {
        return Err(CompressError::Corrupt(format!(
            "LZO total length {total} leaves {} extent bytes unaccounted for",
            data.len() - total
        )));
    }

    let worst = lzo_worst_compress(sector);
    let mut output = Vec::new();
    let mut position = LZO_LEN;
    while position < total {
        if position % sector > sector - LZO_LEN {
            return Err(CompressError::Corrupt(
                "LZO segment header crosses a sector boundary".into(),
            ));
        }
        let segment = lzo_header(data, position)? as usize;
        position += LZO_LEN;
        if segment == 0 || segment > worst {
            return Err(CompressError::Corrupt(format!(
                "LZO segment of {segment} bytes exceeds the {worst}-byte maximum"
            )));
        }
        let end = position
            .checked_add(segment)
            .ok_or_else(|| CompressError::Corrupt("LZO segment overflows".into()))?;
        if end > total {
            return Err(CompressError::Corrupt(format!(
                "LZO segment ends at {end} bytes, past the {total}-byte total"
            )));
        }
        let remaining = expected
            .checked_sub(output.len())
            .ok_or_else(|| CompressError::Corrupt("LZO output overruns the extent".into()))?;
        let decoded = compress::decompress_as(
            Compression::Lzo1x,
            &data[position..end],
            remaining.min(sector),
        )?;
        if decoded.len() > sector {
            return Err(CompressError::Corrupt(format!(
                "LZO segment produced {} bytes, more than one sector",
                decoded.len()
            )));
        }
        output.extend_from_slice(&decoded);
        position = end;
        if position < total {
            let in_sector = position % sector;
            if in_sector != 0 && sector - in_sector < LZO_LEN {
                position += sector - in_sector;
                if position > total {
                    return Err(CompressError::Corrupt(
                        "LZO sector padding overruns the total length".into(),
                    ));
                }
            }
        }
    }
    if position != total || output.len() != expected {
        return Err(CompressError::Corrupt(format!(
            "LZO extent decoded {} of {expected} bytes",
            output.len()
        )));
    }
    Ok(output)
}

/// The simple block framing described on [`decompress_lzo_extent`]: each
/// block is a little-endian length, with the top bit set for a stored block
/// whose bytes are copied verbatim, and clear for a raw LZO1X stream. One
/// block yields at most [`LZO_BLOCK_MAX`] bytes.
fn decompress_lzo_blocks(data: &[u8], expected: usize) -> Result<Vec<u8>, compress::CompressError> {
    use compress::CompressError;

    if data.is_empty() {
        return Err(CompressError::Truncated);
    }
    let mut output = Vec::new();
    let mut position = 0usize;
    while position < data.len() {
        let header = lzo_header(data, position)?;
        position += LZO_LEN;
        let stored = header & 0x8000_0000 != 0;
        let length = (header & 0x7fff_ffff) as usize;
        if length == 0 {
            return Err(CompressError::Corrupt("empty LZO block".into()));
        }
        if length > lzo_worst_compress(LZO_BLOCK_MAX) {
            return Err(CompressError::Corrupt(format!(
                "LZO block of {length} bytes exceeds the maximum block size"
            )));
        }
        let end = position
            .checked_add(length)
            .ok_or_else(|| CompressError::Corrupt("LZO block overflows".into()))?;
        if end > data.len() {
            return Err(CompressError::Corrupt(format!(
                "LZO block ends at {end} bytes, past the {}-byte extent",
                data.len()
            )));
        }
        let remaining = expected
            .checked_sub(output.len())
            .ok_or_else(|| CompressError::Corrupt("LZO output overruns the extent".into()))?;
        if stored {
            if length > LZO_BLOCK_MAX {
                return Err(CompressError::Corrupt(format!(
                    "stored LZO block of {length} bytes exceeds the maximum block size"
                )));
            }
            if length > remaining {
                return Err(CompressError::Limit);
            }
            output.extend_from_slice(&data[position..end]);
        } else {
            let decoded = compress::decompress_as(
                Compression::Lzo1x,
                &data[position..end],
                remaining.min(LZO_BLOCK_MAX),
            )?;
            if decoded.len() > LZO_BLOCK_MAX {
                return Err(CompressError::Corrupt(format!(
                    "LZO block produced {} bytes, more than the maximum block size",
                    decoded.len()
                )));
            }
            output.extend_from_slice(&decoded);
        }
        position = end;
    }
    if output.len() != expected {
        return Err(CompressError::Corrupt(format!(
            "LZO extent decoded {} of {expected} bytes",
            output.len()
        )));
    }
    Ok(output)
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
