//! Minix filesystem reader (V1, V2 and V3) for an image held in memory.
//!
//! The Minix filesystem is the small Unix filesystem written by Tanenbaum's
//! MINIX and used by early Linux. Its superblock sits at byte 1024, followed
//! by the inode bitmap, the zone bitmap and the inode table. V1 has 32-byte
//! inodes with 16-bit zone pointers and 9 slots (seven direct, one single and
//! one double indirect); V2 has 64-byte inodes with 32-bit pointers and a
//! tenth slot for triple indirection. The two "long name" magics widen
//! directory entries from 14 to 30 characters. V3 widens the superblock
//! counters to 32 bits (magic at offset 24), carries its block size in the
//! superblock, reuses the V2 inode verbatim, and widens directory entries to
//! 64 bytes: a 32-bit inode number and a 60-character name.
//!
//! The superblock magic also gives the byte order of all multi-byte fields:
//! Minix stored metadata in the host order of the machine that made the
//! image, so little- and big-endian images both exist. The reader parses the
//! superblock, maps zones through direct, single, double (and, in V2/V3,
//! triple) indirect blocks, walks the directory tree from inode 1, and lists
//! deleted inodes and free zone ranges from the bitmaps.
//!
//! Every zone, inode and offset read from the image is bounds-checked and
//! capped, so a hostile image yields an error or an unreadable entry instead
//! of a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Byte offset of the superblock: after the fixed 1 KiB boot block, in every
/// version and at every V3 block size.
const SUPERBLOCK_OFFSET: usize = 1024;
/// The 1 KiB block V1/V2 metadata is addressed in (V3 stores its own).
const BLOCK_SIZE: u32 = 1024;
/// Bytes of the V1/V2 superblock this reader needs.
const SUPERBLOCK_SIZE: usize = 24;
/// Bytes of the V3 superblock this reader needs, through `s_blocksize`.
const V3_SUPERBLOCK_SIZE: usize = 32;

/// V1 magic, 14-character names.
const V1_MAGIC: u16 = 0x137F;
/// V1 magic, 30-character names.
const V1_MAGIC_LONG: u16 = 0x138F;
/// V2 magic, 14-character names.
const V2_MAGIC: u16 = 0x2468;
/// V2 magic, 30-character names.
const V2_MAGIC_LONG: u16 = 0x2478;
/// V3 magic, at superblock offset 24 after the 32-bit counters.
const V3_MAGIC: u16 = 0x4D5A;

/// Directory entry size for 14-character names: inode plus fixed name.
const DIR_ENTRY_SHORT: u32 = 16;
/// Directory entry size for 30-character names.
const DIR_ENTRY_LONG: u32 = 32;
/// V3 directory entry size: 32-bit inode plus a 60-character name.
const DIR_ENTRY_V3: u32 = 64;

/// V1 inode size.
const V1_INODE_SIZE: u32 = 32;
/// V2 and V3 inode size (V3 reuses the V2 inode on disk).
const V2_INODE_SIZE: u32 = 64;

/// Direct zone pointers in every inode.
const DIRECT_ZONES: u64 = 7;
/// Zone slots in a V1 inode: seven direct, single, double.
const V1_ZONE_SLOTS: u8 = 9;
/// Zone slots in a V2/V3 inode: the V1 set plus triple indirect.
const V2_ZONE_SLOTS: u8 = 10;

/// Root inode number (`MINIX_ROOT_INO`).
const ROOT_INO: u16 = 1;

/// Directory nesting limit.
const MAX_DEPTH: usize = 32;
/// Entries one tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory data read for one inode.
const MAX_DIR_BYTES: usize = 16 * 1024 * 1024;
/// File data materialized for one inode.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes one [`Minix::read_range`] call returns at most.
const MAX_RANGE_BYTES: usize = 64 * 1024 * 1024;
/// Deleted inodes listed at most.
const MAX_DELETED_INODES: usize = 10_000;
/// Zones examined while listing free ranges.
const MAX_ZONE_SCAN: usize = 1 << 22;
/// Free zone ranges listed at most.
const MAX_FREE_RANGES: usize = 65_536;
/// Longest path kept while walking.
const MAX_PATH_BYTES: usize = 4096;

const IFMT: u16 = 0o170000;
const IFDIR: u16 = 0o040000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a Minix image could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinixError {
    /// The image ends before the superblock.
    TooShort { needed: u64, available: u64 },
    /// No Minix magic at byte 1024.
    BadMagic,
    /// A Minix version this reader does not handle.
    UnsupportedVersion(u16),
    /// A superblock field is missing or inconsistent.
    InvalidSuperblock(&'static str),
}

impl fmt::Display for MinixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "not a Minix filesystem (no magic at 1024)"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported Minix filesystem version: {version}")
            }
            Self::InvalidSuperblock(reason) => {
                write!(f, "invalid Minix superblock: {reason}")
            }
        }
    }
}

impl std::error::Error for MinixError {}

// ---------------------------------------------------------------------------
// Byte order
// ---------------------------------------------------------------------------

/// Byte order of an image's metadata: the order of the machine that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let end = at.checked_add(2)?;
        let raw: [u8; 2] = bytes.get(at..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let end = at.checked_add(4)?;
        let raw: [u8; 4] = bytes.get(at..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        })
    }
}

/// Which Minix layout an image uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinixVersion {
    V1,
    V2,
    V3,
}

impl MinixVersion {
    pub fn name(self) -> &'static str {
        match self {
            Self::V1 => "Minix V1",
            Self::V2 => "Minix V2",
            Self::V3 => "Minix V3",
        }
    }

    /// On-disk inode size.
    fn inode_size(self) -> u32 {
        match self {
            Self::V1 => V1_INODE_SIZE,
            Self::V2 | Self::V3 => V2_INODE_SIZE,
        }
    }

    /// Zone slots in an inode.
    fn zone_slots(self) -> u8 {
        match self {
            Self::V1 => V1_ZONE_SLOTS,
            Self::V2 | Self::V3 => V2_ZONE_SLOTS,
        }
    }

    /// Bytes of a zone pointer.
    fn pointer_size(self) -> u32 {
        match self {
            Self::V1 => 2,
            Self::V2 | Self::V3 => 4,
        }
    }
}

// ---------------------------------------------------------------------------
// Superblock
// ---------------------------------------------------------------------------

/// The superblock summary of an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub version: MinixVersion,
    pub byte_order: ByteOrder,
    pub magic: u16,
    /// Longest name a directory entry stores: 14, 30 or (V3) 60.
    pub name_length: u16,
    /// Block size metadata is addressed in: 1 KiB, or the V3 `s_blocksize`.
    pub block_size: u32,
    /// Bytes in one zone: `block_size << log_zone_size`.
    pub zone_size: u32,
    /// `s_log_zone_size`.
    pub log_zone_size: u16,
    /// `s_ninodes`.
    pub inode_count: u32,
    /// Total zones (`s_nzones` for V1, `s_zones` for V2/V3).
    pub zone_count: u32,
    /// Blocks of the inode bitmap.
    pub inode_map_blocks: u32,
    /// Blocks of the zone bitmap.
    pub zone_map_blocks: u32,
    /// First data zone.
    pub first_data_zone: u32,
    /// Largest file size the superblock declares.
    pub max_file_size: u32,
    /// `s_state` (V1/V2); V3 dropped it and reports `MINIX_VALID_FS` (1).
    pub state: u16,
    /// The filesystem was unmounted cleanly.
    pub clean: bool,
    /// First block of the inode table.
    pub inode_table_block: u32,
    /// On-disk inode size.
    pub inode_size: u32,
    /// Inodes in one 1 KiB block.
    pub inodes_per_block: u32,
    /// Bytes in one directory entry.
    pub directory_entry_size: u32,
    /// The root inode, always 1.
    pub root_inode: u16,
}

fn parse_superblock(image: &[u8]) -> Result<VolumeInfo, MinixError> {
    let available = image.len() as u64;
    let needed = (SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE) as u64;
    if image.len() < SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE {
        return Err(MinixError::TooShort { needed, available });
    }
    let sb = &image[SUPERBLOCK_OFFSET..];
    let detect = |at: usize| {
        ByteOrder::Little
            .u16(sb, at)
            .filter(|&magic| version_of(magic).is_some())
            .map(|magic| (ByteOrder::Little, magic))
            .or_else(|| {
                ByteOrder::Big
                    .u16(sb, at)
                    .filter(|&magic| version_of(magic).is_some())
                    .map(|magic| (ByteOrder::Big, magic))
            })
    };
    // Raw fields, read per version below. V3 layout (from the superblock):
    // s_ninodes u32@0, s_pad0 u16@4, s_imap_blocks u16@6, s_zmap_blocks u16@8,
    // s_firstdatazone u16@10, s_log_zone_size u16@12, s_pad1 u16@14,
    // s_max_size u32@16, s_zones u32@20, s_magic u16@24, s_pad2 u16@26,
    // s_blocksize u16@28, s_disk_version u8@30.
    let (
        version,
        byte_order,
        magic,
        name_length,
        block_size,
        inode_count,
        zone_count,
        inode_map_blocks,
        zone_map_blocks,
        first_data_zone,
        log_zone_size,
        max_file_size,
        state,
    ) = if let Some((byte_order, magic)) = detect(16).or_else(|| detect(24)) {
        let (version, name_length) = version_of(magic).ok_or(MinixError::BadMagic)?;
        let zone_count = match version {
            MinixVersion::V1 => u32::from(byte_order.u16(sb, 2).unwrap_or(0)),
            MinixVersion::V2 | MinixVersion::V3 => byte_order.u32(sb, 20).unwrap_or(0),
        };
        (
            version,
            byte_order,
            magic,
            name_length,
            BLOCK_SIZE,
            u32::from(byte_order.u16(sb, 0).unwrap_or(0)),
            zone_count,
            u32::from(byte_order.u16(sb, 4).unwrap_or(0)),
            u32::from(byte_order.u16(sb, 6).unwrap_or(0)),
            u32::from(byte_order.u16(sb, 8).unwrap_or(0)),
            byte_order.u16(sb, 10).unwrap_or(0),
            byte_order.u32(sb, 12).unwrap_or(0),
            byte_order.u16(sb, 18).unwrap_or(0),
        )
    } else if let Some(byte_order) = [ByteOrder::Little, ByteOrder::Big]
        .into_iter()
        .find(|order| order.u16(sb, 24) == Some(V3_MAGIC))
    {
        let needed = (SUPERBLOCK_OFFSET + V3_SUPERBLOCK_SIZE) as u64;
        if image.len() < SUPERBLOCK_OFFSET + V3_SUPERBLOCK_SIZE {
            return Err(MinixError::TooShort { needed, available });
        }
        let block_size = u32::from(byte_order.u16(sb, 28).unwrap_or(0));
        if !(1024..=32 * 1024).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(MinixError::InvalidSuperblock("block size"));
        }
        (
            MinixVersion::V3,
            byte_order,
            V3_MAGIC,
            60,
            block_size,
            byte_order.u32(sb, 0).unwrap_or(0),
            byte_order.u32(sb, 20).unwrap_or(0),
            u32::from(byte_order.u16(sb, 6).unwrap_or(0)),
            u32::from(byte_order.u16(sb, 8).unwrap_or(0)),
            u32::from(byte_order.u16(sb, 10).unwrap_or(0)),
            byte_order.u16(sb, 12).unwrap_or(0),
            byte_order.u32(sb, 16).unwrap_or(0),
            // No on-disk state in V3 (offset 26 is s_pad2); report valid.
            0x0001,
        )
    } else {
        return Err(MinixError::BadMagic);
    };
    let zone_size = u64::from(block_size)
        .checked_shl(u32::from(log_zone_size))
        .filter(|&size| size != 0 && size <= (1 << 30))
        .and_then(|size| u32::try_from(size).ok())
        .ok_or(MinixError::InvalidSuperblock("zone size"))?;
    if inode_count == 0 {
        return Err(MinixError::InvalidSuperblock("no inodes"));
    }
    if zone_count == 0 || first_data_zone == 0 || first_data_zone >= zone_count {
        return Err(MinixError::InvalidSuperblock(
            "zone count or first data zone",
        ));
    }
    // The bitmaps must be able to cover the inodes and zones they describe.
    let inode_bits = u64::from(inode_map_blocks).saturating_mul(u64::from(block_size) * 8);
    if inode_bits < u64::from(inode_count) + 1 {
        return Err(MinixError::InvalidSuperblock("inode bitmap too small"));
    }
    let zone_bits = u64::from(zone_map_blocks).saturating_mul(u64::from(block_size) * 8);
    if zone_bits < u64::from(zone_count - first_data_zone) + 1 {
        return Err(MinixError::InvalidSuperblock("zone bitmap too small"));
    }
    let inode_size = version.inode_size();
    let inodes_per_block = block_size / inode_size;
    let inode_table_block = 2u32
        .checked_add(inode_map_blocks)
        .and_then(|block| block.checked_add(zone_map_blocks))
        .ok_or(MinixError::InvalidSuperblock("bitmap size"))?;
    Ok(VolumeInfo {
        version,
        byte_order,
        magic,
        name_length,
        block_size,
        zone_size,
        log_zone_size,
        inode_count,
        zone_count,
        inode_map_blocks,
        zone_map_blocks,
        first_data_zone,
        max_file_size,
        state,
        clean: state & 0x0001 != 0,
        inode_table_block,
        inode_size,
        inodes_per_block,
        directory_entry_size: match version {
            MinixVersion::V3 => DIR_ENTRY_V3,
            _ if name_length > 14 => DIR_ENTRY_LONG,
            _ => DIR_ENTRY_SHORT,
        },
        root_inode: ROOT_INO,
    })
}

/// The V1/V2 version and name length a magic at offset 16 selects. V3's
/// magic sits at offset 24 and is matched directly in [`parse_superblock`].
fn version_of(magic: u16) -> Option<(MinixVersion, u16)> {
    match magic {
        V1_MAGIC => Some((MinixVersion::V1, 14)),
        V1_MAGIC_LONG => Some((MinixVersion::V1, 30)),
        V2_MAGIC => Some((MinixVersion::V2, 14)),
        V2_MAGIC_LONG => Some((MinixVersion::V2, 30)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Inodes
// ---------------------------------------------------------------------------

/// An inode read from the inode table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u16,
    pub mode: u16,
    pub uid: u16,
    pub gid: u16,
    /// Links remaining; 0 marks a deleted inode.
    pub links: u16,
    pub size: u32,
    /// Access time; V1 has a single timestamp, which also fills the others.
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    /// Zone pointers: seven direct, then single, double (and triple in V2/V3).
    /// Zero is a hole.
    pub zones: [u32; 10],
    /// How many of `zones` the image version uses.
    pub zone_slots: u8,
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

    /// The non-zero zone pointers of the inode.
    pub fn used_zones(&self) -> Vec<u32> {
        self.zones[..usize::from(self.zone_slots).min(self.zones.len())]
            .iter()
            .copied()
            .filter(|&zone| zone != 0)
            .collect()
    }
}

/// A run of consecutive free zones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneRange {
    pub start: u32,
    pub count: u32,
}

/// An inode the bitmap marks free while its record still holds metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedInode {
    pub ino: u16,
    pub mode: u16,
    pub uid: u16,
    pub gid: u16,
    pub size: u32,
    pub links: u16,
    pub mtime: u32,
    /// Zones the record still points at; their data may survive.
    pub zones: Vec<u32>,
}

/// One file or directory found in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the filesystem root, `/`-separated and starting with `/`.
    pub path: String,
    pub name: String,
    pub ino: u16,
    /// `i_mode` of the inode, 0 when it could not be read.
    pub mode: u16,
    pub is_dir: bool,
    pub size: u32,
    /// Symlink target, when the entry is a symlink.
    pub symlink_target: Option<String>,
}

/// A name read out of a directory inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: String,
    ino: u16,
}

// ---------------------------------------------------------------------------
// The filesystem
// ---------------------------------------------------------------------------

/// A parsed Minix image.
pub struct Minix<'a> {
    image: &'a [u8],
    info: VolumeInfo,
    inode_map: Vec<u8>,
    zone_map: Vec<u8>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Minix<'a> {
    /// Parse the superblock, read the bitmaps and walk the tree.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, MinixError> {
        let info = parse_superblock(bytes)?;
        let inode_map = bitmap_bytes(bytes, 2, info.inode_map_blocks, info.block_size);
        let zone_map = bitmap_bytes(
            bytes,
            2u32.saturating_add(info.inode_map_blocks),
            info.zone_map_blocks,
            info.block_size,
        );
        let mut filesystem = Self {
            image: bytes,
            info,
            inode_map,
            zone_map,
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        if let Some(inode) = filesystem.inode(ROOT_INO) {
            filesystem.index.insert(String::new(), 0);
            filesystem.entries.push(Entry {
                path: "/".to_string(),
                name: String::new(),
                ino: ROOT_INO,
                mode: inode.mode,
                is_dir: inode.is_dir(),
                size: inode.size,
                symlink_target: None,
            });
            if inode.is_dir() {
                let mut visited = BTreeSet::new();
                filesystem.walk(ROOT_INO, "", 0, &mut visited);
            }
        }
        Ok(filesystem)
    }

    /// The parsed superblock.
    pub fn volume_info(&self) -> VolumeInfo {
        self.info.clone()
    }

    /// The raw inode bitmap.
    pub fn inode_map(&self) -> &[u8] {
        &self.inode_map
    }

    /// The raw zone bitmap.
    pub fn zone_map(&self) -> &[u8] {
        &self.zone_map
    }

    /// Whether inode `ino` is marked in use; `None` when outside the bitmap.
    pub fn inode_allocated(&self, ino: u16) -> Option<bool> {
        let index = usize::from(ino);
        if index >= self.inode_map.len().checked_mul(8)? {
            return None;
        }
        Some(bit_set(&self.inode_map, index))
    }

    /// Whether zone `zone` is marked in use; `None` when outside the data
    /// zone range the bitmap covers.
    ///
    /// The zone bitmap starts at the first data zone: bit 0 is reserved and
    /// bit `zone - first_data_zone + 1` describes `zone`.
    pub fn zone_allocated(&self, zone: u32) -> Option<bool> {
        if zone < self.info.first_data_zone || zone >= self.info.zone_count {
            return None;
        }
        let index = usize::try_from(zone - self.info.first_data_zone + 1).ok()?;
        if index >= self.zone_map.len().checked_mul(8)? {
            return None;
        }
        Some(bit_set(&self.zone_map, index))
    }

    /// Read an inode by number.
    pub fn inode(&self, ino: u16) -> Option<Inode> {
        if ino == 0 || u32::from(ino) > self.info.inode_count {
            return None;
        }
        let index = u64::from(ino - 1);
        let offset = u64::from(self.info.inode_table_block)
            .checked_mul(u64::from(self.info.block_size))?
            .checked_add(index.checked_mul(u64::from(self.info.inode_size))?)?;
        let start = usize::try_from(offset).ok()?;
        let bytes = self
            .image
            .get(start..start.checked_add(self.info.inode_size as usize)?)?;
        let order = self.info.byte_order;
        match self.info.version {
            MinixVersion::V1 => Some(Inode {
                ino,
                mode: order.u16(bytes, 0)?,
                uid: order.u16(bytes, 2)?,
                size: order.u32(bytes, 4)?,
                atime: order.u32(bytes, 8)?,
                mtime: order.u32(bytes, 8)?,
                ctime: order.u32(bytes, 8)?,
                gid: u16::from(*bytes.get(12)?),
                links: u16::from(*bytes.get(13)?),
                zones: v1_zones(bytes, order)?,
                zone_slots: self.info.version.zone_slots(),
            }),
            // V3 inodes are byte-identical to V2: mode/nlinks/uid/gid u16,
            // size and atime/mtime/ctime u32, then ten u32 zone pointers.
            MinixVersion::V2 | MinixVersion::V3 => {
                let mut zones = [0u32; 10];
                for (index, slot) in zones.iter_mut().enumerate() {
                    *slot = order.u32(bytes, 24 + index * 4)?;
                }
                Some(Inode {
                    ino,
                    mode: order.u16(bytes, 0)?,
                    links: order.u16(bytes, 2)?,
                    uid: order.u16(bytes, 4)?,
                    gid: order.u16(bytes, 6)?,
                    size: order.u32(bytes, 8)?,
                    atime: order.u32(bytes, 12)?,
                    mtime: order.u32(bytes, 16)?,
                    ctime: order.u32(bytes, 20)?,
                    zones,
                    zone_slots: self.info.version.zone_slots(),
                })
            }
        }
    }

    /// The zone a logical block of a file maps to, following direct, single,
    /// double and (in V2/V3) triple indirect pointers. Zero is a hole.
    pub fn zone_address(&self, inode: &Inode, logical: u64) -> Option<u32> {
        let per_zone = self.pointers_per_zone()?;
        if logical < DIRECT_ZONES {
            return inode.zones.get(logical as usize).copied();
        }
        let mut index = logical - DIRECT_ZONES;
        if index < per_zone {
            return self.indirect_zone(inode.zones[7], index);
        }
        index -= per_zone;
        let double = per_zone.checked_mul(per_zone)?;
        if index < double {
            let first = self.indirect_zone(inode.zones[8], index / per_zone)?;
            return self.indirect_zone(first, index % per_zone);
        }
        index -= double;
        if inode.zone_slots > 9 {
            let triple = double.checked_mul(per_zone)?;
            if index < triple {
                let first = self.indirect_zone(inode.zones[9], index / double)?;
                let second = self.indirect_zone(first, (index / per_zone) % per_zone)?;
                return self.indirect_zone(second, index % per_zone);
            }
        }
        None
    }

    /// Pointer slots in one indirect zone.
    fn pointers_per_zone(&self) -> Option<u64> {
        u64::from(self.info.zone_size)
            .checked_div(u64::from(self.info.version.pointer_size()))
            .filter(|&slots| slots > 0)
    }

    /// One pointer out of an indirect zone; zone 0 is a hole.
    fn indirect_zone(&self, zone: u32, index: u64) -> Option<u32> {
        let per_zone = self.pointers_per_zone()?;
        if index >= per_zone {
            return None;
        }
        if zone == 0 {
            return Some(0);
        }
        let pointer_size = u64::from(self.info.version.pointer_size());
        let offset = u64::from(zone)
            .checked_mul(u64::from(self.info.zone_size))?
            .checked_add(index.checked_mul(pointer_size)?)?;
        let start = usize::try_from(offset).ok()?;
        let bytes = self
            .image
            .get(start..start.checked_add(pointer_size as usize)?)?;
        match pointer_size {
            2 => Some(u32::from(self.info.byte_order.u16(bytes, 0)?)),
            _ => self.info.byte_order.u32(bytes, 0),
        }
    }

    /// The bytes of a file or symlink, all of them. Directories and files
    /// larger than the cap yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let inode = self.inode(entry.ino)?;
        if inode.is_dir() || (!inode.is_file() && !inode.is_symlink()) {
            return None;
        }
        if u64::from(inode.size) > MAX_FILE_BYTES {
            return None;
        }
        self.read_data(&inode, 0, inode.size as usize)
    }

    /// Up to `length` bytes of a file at `offset`, clamped to the file size and
    /// [`MAX_RANGE_BYTES`]. Only the zones the range touches are mapped.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        let inode = self.inode(entry.ino)?;
        if inode.is_dir() || (!inode.is_file() && !inode.is_symlink()) {
            return None;
        }
        self.read_data(&inode, offset, length.min(MAX_RANGE_BYTES))
    }

    fn read_data(&self, inode: &Inode, offset: u64, length: usize) -> Option<Vec<u8>> {
        let size = u64::from(inode.size);
        if length == 0 || offset >= size {
            return Some(Vec::new());
        }
        let want = (length as u64).min(size - offset).min(MAX_FILE_BYTES) as usize;
        let zone_size = u64::from(self.info.zone_size);
        let mut out = Vec::with_capacity(want.min(1 << 20));
        while out.len() < want {
            let position = offset.checked_add(out.len() as u64)?;
            let logical = position / zone_size;
            let within = usize::try_from(position % zone_size).ok()?;
            let take = (zone_size as usize - within).min(want - out.len());
            match self.zone_address(inode, logical)? {
                0 => out.resize(out.len().checked_add(take)?, 0),
                zone => {
                    let start = u64::from(zone)
                        .checked_mul(zone_size)?
                        .checked_add(within as u64)?;
                    let start = usize::try_from(start).ok()?;
                    out.extend_from_slice(self.image.get(start..start.checked_add(take)?)?);
                }
            }
        }
        Some(out)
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

    /// Free inodes whose records still hold metadata, best effort.
    pub fn deleted_inodes(&self) -> Vec<DeletedInode> {
        let mut out = Vec::new();
        let last = self.info.inode_count.min(u32::from(u16::MAX)) as u16;
        for ino in 1..=last {
            if out.len() >= MAX_DELETED_INODES {
                break;
            }
            if self.inode_allocated(ino) != Some(false) {
                continue;
            }
            let Some(inode) = self.inode(ino) else {
                continue;
            };
            let zones = inode.used_zones();
            if inode.mode == 0 && inode.links == 0 && inode.size == 0 && zones.is_empty() {
                continue;
            }
            out.push(DeletedInode {
                ino,
                mode: inode.mode,
                uid: inode.uid,
                gid: inode.gid,
                size: inode.size,
                links: inode.links,
                mtime: inode.mtime,
                zones,
            });
        }
        out
    }

    /// Runs of zones the zone bitmap marks free, up to [`MAX_ZONE_SCAN`] zones
    /// and [`MAX_FREE_RANGES`] runs. Zones before the first data zone are
    /// metadata and are not part of the bitmap.
    pub fn free_zone_ranges(&self) -> Vec<ZoneRange> {
        let mut ranges: Vec<ZoneRange> = Vec::new();
        let capacity = self.zone_map.len().saturating_mul(8);
        let first = self.info.first_data_zone as usize;
        let last = first
            .saturating_add(capacity.saturating_sub(1))
            .min(self.info.zone_count as usize)
            .min(first.saturating_add(MAX_ZONE_SCAN));
        let mut current: Option<ZoneRange> = None;
        for zone in first..last {
            let index = zone - first + 1;
            if bit_set(&self.zone_map, index) {
                if let Some(range) = current.take() {
                    ranges.push(range);
                }
                if ranges.len() >= MAX_FREE_RANGES {
                    return ranges;
                }
            } else {
                match &mut current {
                    Some(range) => range.count = range.count.saturating_add(1),
                    None => {
                        current = Some(ZoneRange {
                            start: zone as u32,
                            count: 1,
                        })
                    }
                }
            }
        }
        if let Some(range) = current {
            ranges.push(range);
        }
        ranges
    }

    fn directory_entries(&self, inode: &Inode) -> Vec<DirEntry> {
        let length = usize::try_from(inode.size)
            .unwrap_or(usize::MAX)
            .min(MAX_DIR_BYTES);
        let Some(data) = self.read_data(inode, 0, length) else {
            return Vec::new();
        };
        let order = self.info.byte_order;
        let entry_size = self.info.directory_entry_size as usize;
        let name_length = self.info.name_length as usize;
        let v3 = self.info.version == MinixVersion::V3;
        let mut out = Vec::new();
        let mut at = 0usize;
        while at
            .checked_add(entry_size)
            .is_some_and(|end| end <= data.len())
        {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            // V1/V2 entries carry a u16 inode; V3 widens it to u32. Entries
            // naming an inode the u16 API cannot address are skipped.
            let ino_wide = if v3 {
                order.u32(&data, at)
            } else {
                order.u16(&data, at).map(u32::from)
            };
            let Some(ino_wide) = ino_wide else {
                break;
            };
            if ino_wide != 0
                && let Ok(ino) = u16::try_from(ino_wide)
            {
                let name_start = at + if v3 { 4 } else { 2 };
                let raw = data
                    .get(name_start..name_start + name_length)
                    .unwrap_or(&[]);
                let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
                if let Some(name) = normalized_name(&raw[..end]) {
                    out.push(DirEntry { name, ino });
                }
            }
            at += entry_size;
        }
        out
    }

    fn walk(&mut self, ino: u16, parent: &str, depth: usize, visited: &mut BTreeSet<u16>) {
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
            let is_dir = mode & IFMT == IFDIR;
            let size = child_inode.as_ref().map(|inode| inode.size).unwrap_or(0);
            let symlink_target = child_inode
                .as_ref()
                .filter(|inode| inode.is_symlink() && !inode.is_dir())
                .and_then(|inode| self.read_data(inode, 0, inode.size as usize))
                .map(|target| String::from_utf8_lossy(&target).into_owned());
            let index = self.entries.len();
            self.index
                .insert(path.trim_start_matches('/').to_string(), index);
            self.entries.push(Entry {
                path: path.clone(),
                name: child.name,
                ino: child.ino,
                mode,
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

/// The V1 zone array: nine 16-bit pointers.
fn v1_zones(bytes: &[u8], order: ByteOrder) -> Option<[u32; 10]> {
    let mut zones = [0u32; 10];
    for (index, slot) in zones.iter_mut().take(9).enumerate() {
        *slot = u32::from(order.u16(bytes, 14 + index * 2)?);
    }
    Some(zones)
}

/// `blocks` bitmap blocks starting at block `first`, as much as the image
/// holds (a truncated bitmap reads as zeros past its end).
fn bitmap_bytes(image: &[u8], first: u32, blocks: u32, block_size: u32) -> Vec<u8> {
    let start = (first as usize).saturating_mul(block_size as usize);
    let length = (blocks as usize)
        .saturating_mul(block_size as usize)
        .min(image.len().saturating_sub(start));
    let mut out = vec![0u8; length];
    if let Some(source) = image.get(start..) {
        let take = source.len().min(length);
        out[..take].copy_from_slice(&source[..take]);
    }
    out
}

/// Whether bit `index` is set in a little-endian bitmap.
fn bit_set(bitmap: &[u8], index: usize) -> bool {
    bitmap
        .get(index / 8)
        .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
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
