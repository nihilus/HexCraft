//! OS/2 HPFS volumes: the boot block and superblock, fnode allocation
//! B+trees and the directory B-tree.
//!
//! [`Hpfs::parse`] reads a volume from an in-memory image, walks the directory
//! tree once and exposes it through [`Hpfs::volume_info`], [`Hpfs::entries`],
//! [`Hpfs::by_path`], [`Hpfs::read_file`] and [`Hpfs::extended_attributes`].
//!
//! What is read:
//!
//! * the HPFS boot block: OEM id, bytes per sector, sectors per cluster,
//!   hidden and total sectors, volume label and serial, the `HPFS`
//!   identifier and the `55AA` signature;
//! * the superblock at sector 16: both magic words, version and functional
//!   version, the root fnode, bitmap and bad-block lists, the directory band
//!   and its bitmap, and the spare list pointers;
//! * fnodes (one sector each): parent fnode, flags, truncated name, ACL and
//!   EA sizes, file size and the allocation B+tree, whose extents may be
//!   sparse (a skipped logical range, or a zero disk sector, reads as zeros);
//! * directory dnodes (four sectors each): the sorted dirent list with the
//!   DOS attributes and the `down`/`up`/`self` pointers of the B-tree;
//! * the allocation bitmaps (free sector count) and the directory band
//!   bitmap (free dnode count), plus the spare block's repair flags, hotfix
//!   pointers and emergency dnodes, and the bad block list.
//!
//! HPFS has no spare-fnode or free-sector field in the superblock: the spare
//! pool lives in the spare block at sector 17 as a list of dnodes, and the
//! free count is derived from the band bitmaps, which is what
//! [`VolumeInfo::spare_dnodes`] and [`VolumeInfo::free_sectors`] report.
//! Fnode allocation has no bitmap of its own, so deleted files cannot be
//! listed; the directory band bitmap does mark free dnodes, and
//! [`Hpfs::deleted_dirents`] reads the stale entries left in them.
//!
//! Timestamps are 32-bit seconds since 1970 and are kept raw. Names are OEM
//! code-page bytes mapped byte for byte to Latin-1; no code-page table is
//! applied. ACL and EA bodies are returned as raw bytes.
//!
//! Every sector, fnode, dnode and extent is bounds-checked, directory and
//! allocation tree walks are cycle-checked with visited sets, and depth,
//! entry, extent and file sizes are capped, so a truncated or hostile image
//! yields an error or a skipped entry, never a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Boot block signature, `55 AA` at offset 510.
pub const HPFS_BOOT_MAGIC: u16 = 0xAA55;
/// Superblock magic at sector 16.
pub const HPFS_SUPER_MAGIC: u32 = 0xF995_E849;
/// Second superblock magic word.
pub const HPFS_SUPER_MAGIC1: u32 = 0xFA53_E9C5;
/// Spare block magic at sector 17.
pub const HPFS_SPARE_MAGIC: u32 = 0xF991_1849;
/// Fnode magic.
pub const HPFS_FNODE_MAGIC: u32 = 0xF7E4_0AAE;
/// Directory node (dnode) magic.
pub const HPFS_DNODE_MAGIC: u32 = 0x77E4_0AAE;
/// Allocation node (anode) magic.
pub const HPFS_ANODE_MAGIC: u32 = 0x37E4_0AAE;

/// The superblock lives in this sector.
const SUPERBLOCK_SECTOR: u32 = 16;
/// The spare block lives in this sector.
const SPARE_BLOCK_SECTOR: u32 = 17;
/// Size of the boot block structure.
const BOOT_SECTOR_BYTES: usize = 512;
/// Size of an fnode; it occupies one sector but only this much is meaningful.
const FNODE_BYTES: usize = 512;
/// A dnode is four sectors long.
const DNODE_SECTORS: u32 = 4;
/// A free-space bitmap is four sectors long.
const BITMAP_SECTORS: u32 = 4;
/// Fnode flag: the EA pointer is an anode tree.
const FNODE_FLAG_EA_ANODE: u16 = 0x0002;
/// Fnode flag: the fnode belongs to a directory.
const FNODE_FLAG_DIRECTORY: u16 = 0x0100;
/// Offset of the dirent area in a dnode.
const DNODE_HEADER_BYTES: usize = 20;
/// Fixed part of a dirent before the name.
const DIRENT_HEADER_BYTES: usize = 31;
/// Smallest dirent, one name byte and no down pointer.
const MIN_DIRENT_BYTES: usize = 32;
/// Offset of the EA area in an fnode.
const FNODE_EA_START: usize = 0xC4;

/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DIRECTORY_DEPTH: usize = 32;
/// Dnode recursion limit inside one directory tree.
const MAX_DNODE_DEPTH: usize = 64;
/// Allocation B+tree depth.
const MAX_BTREE_DEPTH: usize = 8;
/// Allocation B+tree nodes visited for one fnode.
const MAX_BTREE_NODES: usize = 4096;
/// Extents a single file may be split into.
const MAX_EXTENTS: usize = 65_536;
/// Upper bound for one file, so a corrupt size cannot exhaust memory.
const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;
/// Upper bound for one EA or ACL body.
const MAX_EA_SIZE: u64 = 4 * 1024 * 1024;
/// Bitmaps inspected while summing free sectors.
const MAX_BITMAPS: u64 = 4096;
/// Bad-block numbers kept from the bad block list.
const MAX_BAD_BLOCKS: usize = 512;

// ---------------------------------------------------------------------------
// Bounds-checked little-endian readers
// ---------------------------------------------------------------------------

fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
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

/// An HPFS name: OEM code-page bytes, mapped one byte to one character.
fn decode_name(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() || parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// HPFS paths compare case-insensitively and accept `\` as a separator.
fn normalize_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_matches('/')
        .to_ascii_lowercase()
}

fn sector_offset(sector: u32, sector_size: usize) -> Option<usize> {
    to_usize(u64::from(sector).checked_mul(sector_size as u64)?)
}

fn read_sectors(image: &[u8], sector_size: usize, sector: u32, count: u32) -> Option<&[u8]> {
    let offset = sector_offset(sector, sector_size)?;
    let length = to_usize(u64::from(count).checked_mul(sector_size as u64)?)?;
    slice_at(image, offset, length)
}

fn truncated_at(sector: u32, count: u32, sector_size: usize, len: usize) -> HpfsError {
    let offset = sector_offset(sector, sector_size).unwrap_or(usize::MAX);
    HpfsError::Truncated {
        offset,
        needed: (count as usize).saturating_mul(sector_size),
        len,
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why an HPFS image could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HpfsError {
    /// The image ends before the structure at `offset` is complete.
    Truncated {
        offset: usize,
        needed: usize,
        len: usize,
    },
    /// The sector size argument is not a power of two in 512..=65536.
    InvalidSectorSize,
    /// The boot block lacks the HPFS identifier or the 55AA signature, or
    /// declares impossible geometry.
    BadBootSector,
    /// The superblock at sector 16 has the wrong magic.
    BadSuperblockMagic(u32),
    /// An fnode has the wrong magic.
    BadFnodeMagic { fnode: u32, magic: u32 },
    /// A dnode has the wrong magic.
    BadDnodeMagic { dnode: u32, magic: u32 },
    /// An anode has the wrong magic.
    BadAnodeMagic { anode: u32, magic: u32 },
    /// A field or structure is outside its valid range.
    Invalid(&'static str),
}

impl fmt::Display for HpfsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HpfsError::Truncated {
                offset,
                needed,
                len,
            } => write!(
                formatter,
                "truncated HPFS image: {needed} bytes needed at offset {offset}, image is {len} bytes"
            ),
            HpfsError::InvalidSectorSize => write!(formatter, "invalid sector size"),
            HpfsError::BadBootSector => write!(formatter, "not an HPFS boot sector"),
            HpfsError::BadSuperblockMagic(magic) => {
                write!(formatter, "bad HPFS superblock magic 0x{magic:08X}")
            }
            HpfsError::BadFnodeMagic { fnode, magic } => {
                write!(formatter, "bad magic 0x{magic:08X} on fnode {fnode}")
            }
            HpfsError::BadDnodeMagic { dnode, magic } => {
                write!(formatter, "bad magic 0x{magic:08X} on dnode {dnode}")
            }
            HpfsError::BadAnodeMagic { anode, magic } => {
                write!(formatter, "bad magic 0x{magic:08X} on anode {anode}")
            }
            HpfsError::Invalid(reason) => write!(formatter, "invalid HPFS structure: {reason}"),
        }
    }
}

impl std::error::Error for HpfsError {}

// ---------------------------------------------------------------------------
// Boot block
// ---------------------------------------------------------------------------

/// The FAT-shaped HPFS boot block.
#[derive(Clone, Debug, Default)]
struct BootInfo {
    oem: String,
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    reserved_sectors: u16,
    fat_count: u8,
    root_entries: u16,
    media_byte: u8,
    sectors_per_fat: u16,
    sectors_per_track: u16,
    heads: u16,
    hidden_sectors: u32,
    total_sectors: u32,
    drive_number: u8,
    /// The `28h` signature byte HPFS writes where FAT has `29h`.
    signature: u8,
    volume_label: String,
    volume_serial: u32,
    hpfs_id: String,
}

impl BootInfo {
    fn parse(image: &[u8]) -> Result<Self, HpfsError> {
        let boot = slice_at(image, 0, BOOT_SECTOR_BYTES)
            .ok_or_else(|| truncated_at(0, 1, BOOT_SECTOR_BYTES, image.len()))?;
        if le_u16(boot, 510) != Some(HPFS_BOOT_MAGIC) {
            return Err(HpfsError::BadBootSector);
        }
        let hpfs_id = fixed_string(boot.get(0x36..0x3E).unwrap_or(&[]));
        if !hpfs_id.starts_with("HPFS") {
            return Err(HpfsError::BadBootSector);
        }
        let bytes_per_sector = le_u16(boot, 0x0B).ok_or(HpfsError::BadBootSector)?;
        if bytes_per_sector < 512 || !bytes_per_sector.is_power_of_two() {
            return Err(HpfsError::BadBootSector);
        }
        let sectors_per_cluster = *boot.get(0x0D).ok_or(HpfsError::BadBootSector)?;
        if sectors_per_cluster == 0 {
            return Err(HpfsError::BadBootSector);
        }
        let total16 = u32::from(le_u16(boot, 0x13).unwrap_or(0));
        let total32 = le_u32(boot, 0x20).unwrap_or(0);
        let total_sectors = if total32 != 0 { total32 } else { total16 };
        if total_sectors == 0 {
            return Err(HpfsError::BadBootSector);
        }
        Ok(Self {
            oem: fixed_string(boot.get(3..11).unwrap_or(&[])),
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors: le_u16(boot, 0x0E).unwrap_or(0),
            fat_count: *boot.get(0x10).unwrap_or(&0),
            root_entries: le_u16(boot, 0x11).unwrap_or(0),
            media_byte: *boot.get(0x15).unwrap_or(&0),
            sectors_per_fat: le_u16(boot, 0x16).unwrap_or(0),
            sectors_per_track: le_u16(boot, 0x18).unwrap_or(0),
            heads: le_u16(boot, 0x1A).unwrap_or(0),
            hidden_sectors: le_u32(boot, 0x1C).unwrap_or(0),
            total_sectors,
            drive_number: *boot.get(0x24).unwrap_or(&0),
            signature: *boot.get(0x26).unwrap_or(&0),
            volume_label: fixed_string(boot.get(0x2B..0x36).unwrap_or(&[])),
            volume_serial: le_u32(boot, 0x27).unwrap_or(0),
            hpfs_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Volume information
// ---------------------------------------------------------------------------

/// The spare block at sector 17: repair flags and the emergency dnode list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpareBlock {
    pub magic: u32,
    pub magic1: u32,
    /// The volume was not shut down cleanly.
    pub dirty: bool,
    pub spare_dir_used: bool,
    pub hotfixes_used: bool,
    /// A bad sector was found.
    pub bad_sector: bool,
    pub bad_bitmap: bool,
    /// The partition was fast-formatted.
    pub fast_format: bool,
    /// Sector of the hotfix map.
    pub hotfix_map: u32,
    /// Hotfixes in use.
    pub spares_used: u32,
    /// Hotfixes available.
    pub spares: u32,
    /// Spare dnodes still unused.
    pub dnode_spares_free: u32,
    /// Length of the spare dnode list.
    pub dnode_spares: u32,
    /// Sector of the code page directory.
    pub code_page_dir: u32,
    pub code_pages: u32,
    /// Emergency dnodes listed in the spare block.
    pub spare_dnodes: Vec<u32>,
}

/// Volume-level values from the boot block and the superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    /// OEM name from the boot block.
    pub oem: String,
    /// Sector size declared by the boot block.
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub fat_count: u8,
    pub root_entries: u16,
    pub media_byte: u8,
    pub sectors_per_fat: u16,
    pub sectors_per_track: u16,
    pub heads: u16,
    /// Sectors before this partition, from the boot block.
    pub hidden_sectors: u32,
    /// Partition size from the boot block.
    pub boot_total_sectors: u32,
    pub drive_number: u8,
    /// The `28h` signature byte.
    pub boot_signature: u8,
    /// The eight-byte identifier, normally `HPFS`.
    pub hpfs_id: String,
    pub volume_label: String,
    pub volume_serial: u32,
    /// Superblock magic, [`HPFS_SUPER_MAGIC`].
    pub magic: u32,
    /// Second superblock magic word.
    pub magic1: u32,
    pub version: u8,
    /// Oldest filesystem version that can understand this volume.
    pub func_version: u8,
    /// Fnode of the root directory.
    pub root_fnode: u32,
    /// Size of the filesystem in sectors.
    pub total_sectors: u32,
    pub bad_block_count: u32,
    /// Sector of the table of free-space bitmap sectors.
    pub bitmap_list: u32,
    /// Secondary bitmap list pointer, zero on ordinary volumes.
    pub spare_bitmap_list: u32,
    /// Sector of the bad-block list.
    pub bad_block_list: u32,
    /// Secondary bad-block list pointer.
    pub spare_bad_block_list: u32,
    /// Seconds since 1970 of the last CHKDSK /F, zero if never.
    pub last_checked: u32,
    /// Seconds since 1970 of the last optimisation, zero if never.
    pub last_optimized: u32,
    /// Sectors reserved for directory dnodes.
    pub dir_band_sectors: u32,
    pub dir_band_start: u32,
    pub dir_band_end: u32,
    /// Bitmap of the directory band, one bit per four-sector dnode.
    pub dir_band_bitmap: u32,
    /// Free dnodes counted in the directory band bitmap.
    pub dir_band_free_dnodes: Option<u64>,
    /// Volume name stored in the superblock.
    pub volume_name: String,
    /// First sector of the HPFS386 user id table.
    pub user_id_table: u32,
    /// Emergency dnodes listed in the spare block (sector 17).
    pub spare_dnodes: Vec<u32>,
    /// The parsed spare block.
    pub spare: SpareBlock,
    /// Sectors the bad block list names.
    pub bad_blocks: Vec<u32>,
    /// Sectors marked free in the band bitmaps.
    pub free_sectors: Option<u64>,
}

impl VolumeInfo {
    fn parse(image: &[u8], sector_size: usize, boot: BootInfo) -> Result<Self, HpfsError> {
        let sb = read_sectors(image, sector_size, SUPERBLOCK_SECTOR, 1)
            .ok_or_else(|| truncated_at(SUPERBLOCK_SECTOR, 1, sector_size, image.len()))?;
        let magic = le_u32(sb, 0).ok_or(HpfsError::Invalid("superblock is too short"))?;
        if magic != HPFS_SUPER_MAGIC {
            return Err(HpfsError::BadSuperblockMagic(magic));
        }
        let total_sectors =
            le_u32(sb, 0x10).ok_or(HpfsError::Invalid("superblock is too short"))?;
        let root_fnode = le_u32(sb, 0x0C).ok_or(HpfsError::Invalid("superblock is too short"))?;
        if total_sectors == 0 {
            return Err(HpfsError::Invalid("superblock reports zero sectors"));
        }
        if root_fnode == 0 {
            return Err(HpfsError::Invalid("superblock has no root fnode"));
        }
        let bitmap_list = le_u32(sb, 0x18).unwrap_or(0);
        let dir_band_bitmap = le_u32(sb, 0x3C).unwrap_or(0);
        let dir_band_sectors = le_u32(sb, 0x30).unwrap_or(0);
        let bad_block_list = le_u32(sb, 0x20).unwrap_or(0);
        let spare_bad_block_list = le_u32(sb, 0x24).unwrap_or(0);
        let bad_block_count = le_u32(sb, 0x14).unwrap_or(0);
        let spare = SpareBlock::parse(image, sector_size);
        let mut bad_blocks = bad_block_numbers(image, sector_size, bad_block_list, bad_block_count);
        if bad_blocks.is_empty() && spare_bad_block_list != bad_block_list {
            bad_blocks =
                bad_block_numbers(image, sector_size, spare_bad_block_list, bad_block_count);
        }
        Ok(Self {
            oem: boot.oem,
            bytes_per_sector: boot.bytes_per_sector,
            sectors_per_cluster: boot.sectors_per_cluster,
            reserved_sectors: boot.reserved_sectors,
            fat_count: boot.fat_count,
            root_entries: boot.root_entries,
            media_byte: boot.media_byte,
            sectors_per_fat: boot.sectors_per_fat,
            sectors_per_track: boot.sectors_per_track,
            heads: boot.heads,
            hidden_sectors: boot.hidden_sectors,
            boot_total_sectors: boot.total_sectors,
            drive_number: boot.drive_number,
            boot_signature: boot.signature,
            hpfs_id: boot.hpfs_id,
            volume_label: boot.volume_label,
            volume_serial: boot.volume_serial,
            magic,
            magic1: le_u32(sb, 0x04).unwrap_or(0),
            version: *sb.get(0x08).unwrap_or(&0),
            func_version: *sb.get(0x09).unwrap_or(&0),
            root_fnode,
            total_sectors,
            bad_block_count,
            bitmap_list,
            spare_bitmap_list: le_u32(sb, 0x1C).unwrap_or(0),
            bad_block_list,
            spare_bad_block_list,
            last_checked: le_u32(sb, 0x28).unwrap_or(0),
            last_optimized: le_u32(sb, 0x2C).unwrap_or(0),
            dir_band_sectors,
            dir_band_start: le_u32(sb, 0x34).unwrap_or(0),
            dir_band_end: le_u32(sb, 0x38).unwrap_or(0),
            dir_band_bitmap,
            dir_band_free_dnodes: count_free_dnodes(
                image,
                sector_size,
                dir_band_bitmap,
                dir_band_sectors,
            ),
            volume_name: fixed_string(sb.get(0x40..0x60).unwrap_or(&[])),
            user_id_table: le_u32(sb, 0x60).unwrap_or(0),
            spare_dnodes: spare.spare_dnodes.clone(),
            spare,
            bad_blocks,
            free_sectors: count_free_sectors(image, sector_size, bitmap_list, total_sectors),
        })
    }
}

/// Sum the free bits of the band bitmaps, up to [`MAX_BITMAPS`] bands.
fn count_free_sectors(
    image: &[u8],
    sector_size: usize,
    bitmap_list: u32,
    volume_sectors: u32,
) -> Option<u64> {
    if bitmap_list == 0 || volume_sectors == 0 {
        return None;
    }
    let volume = u64::from(volume_sectors);
    // One four-sector bitmap describes 4 * 512 * 8 sectors of 512 bytes.
    let sectors_per_bitmap = (BITMAP_SECTORS as u64) * 512 * 8;
    let needed = volume.div_ceil(sectors_per_bitmap);
    if needed > MAX_BITMAPS {
        return None;
    }
    let table = sector_offset(bitmap_list, sector_size)?;
    let mut free = 0u64;
    for band in 0..needed {
        let entry = table.checked_add(to_usize(band.checked_mul(4)?)?)?;
        let bitmap_sector = le_u32(image, entry)?;
        if bitmap_sector == 0 {
            return None;
        }
        let bitmap = read_sectors(image, sector_size, bitmap_sector, BITMAP_SECTORS)?;
        let band_sectors = (volume - band * sectors_per_bitmap).min(sectors_per_bitmap);
        let whole_bytes = to_usize(band_sectors / 8)?;
        for &byte in bitmap.get(..whole_bytes)? {
            free += u64::from(byte.count_ones());
        }
        let remaining = band_sectors % 8;
        if remaining > 0 {
            let byte = *bitmap.get(whole_bytes)?;
            let mask = (1u8 << remaining) - 1;
            free += u64::from((byte & mask).count_ones());
        }
    }
    Some(free)
}

/// Sum the free bits of the directory band bitmap, one bit per dnode.
fn count_free_dnodes(
    image: &[u8],
    sector_size: usize,
    bitmap_sector: u32,
    dir_band_sectors: u32,
) -> Option<u64> {
    if bitmap_sector == 0 || dir_band_sectors < DNODE_SECTORS {
        return None;
    }
    let dnodes = u64::from(dir_band_sectors / DNODE_SECTORS);
    let bitmap = read_sectors(image, sector_size, bitmap_sector, BITMAP_SECTORS)?;
    let bits = (bitmap.len() as u64 * 8).min(dnodes);
    let whole_bytes = to_usize(bits / 8)?;
    let mut free = 0u64;
    for &byte in bitmap.get(..whole_bytes)? {
        free += u64::from(byte.count_ones());
    }
    let remaining = bits % 8;
    if remaining > 0 {
        let byte = *bitmap.get(whole_bytes)?;
        let mask = (1u8 << remaining) - 1;
        free += u64::from((byte & mask).count_ones());
    }
    Some(free)
}

impl SpareBlock {
    /// Parse sector 17; a missing or unsigned block yields the default.
    fn parse(image: &[u8], sector_size: usize) -> Self {
        let Some(raw) = read_sectors(image, sector_size, SPARE_BLOCK_SECTOR, 1) else {
            return Self::default();
        };
        let magic = le_u32(raw, 0).unwrap_or(0);
        if magic != HPFS_SPARE_MAGIC {
            return Self::default();
        }
        let flags = raw.get(0x08).copied().unwrap_or(0);
        let count = to_usize(u64::from(le_u32(raw, 0x1C).unwrap_or(0))).unwrap_or(0);
        let count = count.min(100).min(raw.len().saturating_sub(0x6C) / 4);
        let dnode_spares = le_u32(raw, 0x1C).unwrap_or(0);
        Self {
            magic,
            magic1: le_u32(raw, 0x04).unwrap_or(0),
            dirty: flags & 0x01 != 0,
            spare_dir_used: flags & 0x02 != 0,
            hotfixes_used: flags & 0x04 != 0,
            bad_sector: flags & 0x08 != 0,
            bad_bitmap: flags & 0x10 != 0,
            fast_format: flags & 0x20 != 0,
            hotfix_map: le_u32(raw, 0x0C).unwrap_or(0),
            spares_used: le_u32(raw, 0x10).unwrap_or(0),
            spares: le_u32(raw, 0x14).unwrap_or(0),
            dnode_spares_free: le_u32(raw, 0x18).unwrap_or(0),
            dnode_spares,
            code_page_dir: le_u32(raw, 0x20).unwrap_or(0),
            code_pages: le_u32(raw, 0x24).unwrap_or(0),
            spare_dnodes: (0..count)
                .filter_map(|index| le_u32(raw, 0x6C + index * 4))
                .filter(|&dnode| dnode != 0)
                .collect(),
        }
    }
}

/// The bad sectors named by a four-sector bad block list: a zero word, then
/// the sector numbers.
fn bad_block_numbers(image: &[u8], sector_size: usize, list_sector: u32, count: u32) -> Vec<u32> {
    let Some(list) = read_sectors(image, sector_size, list_sector, 4) else {
        return Vec::new();
    };
    if le_u32(list, 0) != Some(0) {
        return Vec::new();
    }
    let capacity = (list.len() / 4).saturating_sub(1);
    let wanted = to_usize(u64::from(count)).unwrap_or(0).min(capacity);
    let wanted = wanted.min(MAX_BAD_BLOCKS);
    (0..wanted)
        .filter_map(|index| le_u32(list, 4 + index * 4))
        .filter(|&sector| sector != 0)
        .collect()
}

// ---------------------------------------------------------------------------
// Entries and attributes
// ---------------------------------------------------------------------------

/// The DOS attribute byte of a directory entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attributes(u8);

impl Attributes {
    pub const READ_ONLY: u8 = 0x01;
    pub const HIDDEN: u8 = 0x02;
    pub const SYSTEM: u8 = 0x04;
    pub const DIRECTORY: u8 = 0x10;
    pub const ARCHIVE: u8 = 0x20;

    fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// The raw attribute byte.
    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn read_only(self) -> bool {
        self.0 & Self::READ_ONLY != 0
    }

    pub fn hidden(self) -> bool {
        self.0 & Self::HIDDEN != 0
    }

    pub fn system(self) -> bool {
        self.0 & Self::SYSTEM != 0
    }

    pub fn directory(self) -> bool {
        self.0 & Self::DIRECTORY != 0
    }

    pub fn archive(self) -> bool {
        self.0 & Self::ARCHIVE != 0
    }
}

/// One file or directory in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the volume root, `/`-separated; the root is `/`.
    pub path: String,
    /// The entry's own name; `/` for the root.
    pub name: String,
    pub is_dir: bool,
    /// File size in bytes; zero for directories.
    pub size: u64,
    /// Fnode number of the entry.
    pub fnode: u32,
    /// Parent fnode recorded in the entry's fnode, zero if unreadable.
    pub parent_fnode: u32,
    /// Truncated name stored in the fnode (at most 15 characters).
    pub fnode_name: String,
    /// Seconds since 1970, as recorded in the directory entry.
    pub created: u32,
    pub modified: u32,
    pub accessed: u32,
    /// DOS attribute bits from the directory entry.
    pub attributes: Attributes,
    /// Total EA length recorded by the fnode.
    pub ea_size: u64,
    /// Total ACL length recorded by the fnode.
    pub acl_size: u64,
    extents: Vec<Extent>,
    ea: Vec<u8>,
    acl: Vec<u8>,
}

/// A directory entry found in a dnode the directory band bitmap marks free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedDirent {
    /// Dnode sector the entry was found in.
    pub dnode: u32,
    pub name: String,
    pub fnode: u32,
    pub size: u32,
    pub attributes: Attributes,
    pub modified: u32,
    pub accessed: u32,
    pub created: u32,
}

/// A contiguous run of a file: `length` sectors at `disk_sector`, starting at
/// logical sector `file_sector`. A zero `disk_sector` is a hole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    file_sector: u32,
    length: u32,
    disk_sector: u32,
}

/// A file's allocation run as exposed to callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtent {
    /// First logical sector of the run.
    pub file_sector: u32,
    /// Sectors in the run.
    pub length: u32,
    /// First disk sector; 0 for a hole.
    pub disk_sector: u32,
}

// ---------------------------------------------------------------------------
// Allocation B+tree
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct BTreeHeader {
    flags: u8,
    n_free: u8,
    n_used: u8,
    first_free: u16,
}

impl BTreeHeader {
    fn parse(bytes: &[u8], offset: usize) -> Option<Self> {
        Some(Self {
            flags: *bytes.get(offset)?,
            n_free: *bytes.get(offset.checked_add(4)?)?,
            n_used: *bytes.get(offset.checked_add(5)?)?,
            first_free: le_u16(bytes, offset.checked_add(6)?)?,
        })
    }

    fn is_internal(self) -> bool {
        self.flags & 0x80 != 0
    }
}

// ---------------------------------------------------------------------------
// Fnode
// ---------------------------------------------------------------------------

/// A parsed fnode: the allocation tree root and the inline metadata.
#[derive(Clone, Debug, Default)]
struct Fnode {
    parent: u32,
    flags: u16,
    name: String,
    acl_size: u64,
    acl: Vec<u8>,
    ea_size: u64,
    ea: Vec<u8>,
    file_size: u64,
    extents: Vec<Extent>,
}

impl Fnode {
    fn is_dir(&self) -> bool {
        self.flags & FNODE_FLAG_DIRECTORY != 0
    }

    /// The root dnode of a directory: its first non-hole extent.
    fn root_dnode(&self) -> Option<u32> {
        self.extents
            .iter()
            .find(|extent| extent.disk_sector != 0 && extent.length > 0)
            .map(|extent| extent.disk_sector)
    }
}

// ---------------------------------------------------------------------------
// Directory entries
// ---------------------------------------------------------------------------

/// One dirent of a dnode.
#[derive(Clone, Debug)]
struct Dirent {
    first: bool,
    last: bool,
    down: Option<u32>,
    attributes: Attributes,
    fnode: u32,
    modified: u32,
    size: u32,
    accessed: u32,
    created: u32,
    ea_size: u32,
    name: String,
}

fn parse_dirents(data: &[u8]) -> Result<Vec<Dirent>, HpfsError> {
    let first_free = to_usize(u64::from(
        le_u32(data, 4).ok_or(HpfsError::Invalid("dnode is too short"))?,
    ))
    .ok_or(HpfsError::Invalid("dnode first free out of range"))?;
    if first_free < DNODE_HEADER_BYTES || first_free > data.len() {
        return Err(HpfsError::Invalid("dnode first free out of range"));
    }
    let mut dirents = Vec::new();
    let mut offset = DNODE_HEADER_BYTES;
    // Every dirent is at least MIN_DIRENT_BYTES, so this bounds the loop even
    // when lengths are hostile.
    let limit = data.len() / MIN_DIRENT_BYTES + 1;
    while offset + DIRENT_HEADER_BYTES <= first_free {
        if dirents.len() >= limit {
            break;
        }
        let length =
            usize::from(le_u16(data, offset).ok_or(HpfsError::Invalid("dirent is too short"))?);
        if length < MIN_DIRENT_BYTES {
            break;
        }
        let Some(end) = offset.checked_add(length) else {
            break;
        };
        if end > first_free {
            break;
        }
        let flags = data[offset + 2];
        let attributes = Attributes::from_bits(data[offset + 3]);
        let namelen = usize::from(data[offset + 0x1E]);
        let name_start = offset + DIRENT_HEADER_BYTES;
        let Some(name_end) = name_start.checked_add(namelen) else {
            break;
        };
        if name_end > end {
            break;
        }
        let down = if flags & 0x04 != 0 {
            le_u32(data, end - 4)
        } else {
            None
        };
        dirents.push(Dirent {
            first: flags & 0x01 != 0,
            last: flags & 0x08 != 0,
            down,
            attributes,
            fnode: le_u32(data, offset + 4).unwrap_or(0),
            modified: le_u32(data, offset + 8).unwrap_or(0),
            size: le_u32(data, offset + 12).unwrap_or(0),
            accessed: le_u32(data, offset + 16).unwrap_or(0),
            created: le_u32(data, offset + 20).unwrap_or(0),
            ea_size: le_u32(data, offset + 24).unwrap_or(0),
            name: decode_name(&data[name_start..name_end]),
        });
        offset = end;
    }
    Ok(dirents)
}

// ---------------------------------------------------------------------------
// The volume reader
// ---------------------------------------------------------------------------

/// A parsed HPFS volume over a byte image.
pub struct Hpfs<'a> {
    image: &'a [u8],
    sector_size: usize,
    volume: VolumeInfo,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
}

impl<'a> Hpfs<'a> {
    /// Parse the HPFS volume in `image`.
    ///
    /// `sector_size` is the logical sector size used for every HPFS sector
    /// number in the image; the boot block's own declared value is reported
    /// in [`VolumeInfo::bytes_per_sector`]. The root fnode and its directory
    /// must be readable; a damaged subtree below them is skipped.
    pub fn parse(image: &'a [u8], sector_size: usize) -> Result<Self, HpfsError> {
        if sector_size == 0
            || !sector_size.is_power_of_two()
            || !(512..=65536).contains(&sector_size)
        {
            return Err(HpfsError::InvalidSectorSize);
        }
        let boot = BootInfo::parse(image)?;
        let volume = VolumeInfo::parse(image, sector_size, boot)?;
        let mut hpfs = Self {
            image,
            sector_size,
            volume,
            entries: Vec::new(),
            index: BTreeMap::new(),
        };
        let root = hpfs.volume.root_fnode;
        hpfs.walk(root)?;
        for (slot, entry) in hpfs.entries.iter().enumerate() {
            hpfs.index
                .entry(normalize_path(&entry.path))
                .or_insert(slot);
        }
        Ok(hpfs)
    }

    /// Volume-level values from the boot block and superblock.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.volume
    }

    /// Every entry of the tree, root first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Look an entry up by path.
    ///
    /// A leading slash is optional, `\` counts as a separator, and matching
    /// is ASCII case-insensitive, as HPFS itself is.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let wanted = normalize_path(path);
        self.index
            .get(&wanted)
            .and_then(|slot| self.entries.get(*slot))
    }

    /// The contents of a file entry, assembled from its extents.
    ///
    /// `None` for directories, for files above the size cap, and when an
    /// extent points outside the image. Holes read as zeros.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        assemble_extents(self.image, self.sector_size, &entry.extents, entry.size)
    }

    /// The raw extended-attribute bytes collected for an entry: the
    /// fnode-resident EA list followed by any disk-resident EA data.
    pub fn extended_attributes<'b>(&self, entry: &'b Entry) -> &'b [u8] {
        &entry.ea
    }

    /// The raw access-control-list bytes read for an entry, if its ACL was
    /// stored in a disk run. Fnode-resident ACL bytes are counted in
    /// [`Entry::acl_size`] but not decoded.
    pub fn access_control_list<'b>(&self, entry: &'b Entry) -> &'b [u8] {
        &entry.acl
    }

    /// The allocation runs recorded for an entry's file.
    pub fn extents(&self, entry: &Entry) -> Vec<FileExtent> {
        entry
            .extents
            .iter()
            .map(|extent| FileExtent {
                file_sector: extent.file_sector,
                length: extent.length,
                disk_sector: extent.disk_sector,
            })
            .collect()
    }

    /// Up to `length` bytes of a file at `offset`, clamped to its size.
    ///
    /// Holes (a skipped logical range or a zero disk sector) read as zeros,
    /// and an extent outside the image yields `None`.
    pub fn read_range(&self, entry: &Entry, offset: u64, length: usize) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        read_extent_range(
            self.image,
            self.sector_size,
            &entry.extents,
            entry.size,
            offset,
            length,
        )
    }

    /// Directory entries whose dnode is marked free in the directory band
    /// bitmap but whose bytes still hold a valid dnode.
    ///
    /// HPFS has no fnode allocation marker, so this is the one deleted-entry
    /// list the layout supports; no attempt is made to find deleted fnodes.
    pub fn deleted_dirents(&self) -> Vec<DeletedDirent> {
        let info = &self.volume;
        let mut out = Vec::new();
        if info.dir_band_bitmap == 0 || info.dir_band_sectors < DNODE_SECTORS {
            return out;
        }
        let Some(bitmap) = self.read_sectors(info.dir_band_bitmap, BITMAP_SECTORS) else {
            return out;
        };
        let dnodes = info.dir_band_sectors / DNODE_SECTORS;
        for index in 0..dnodes {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            let bit = bitmap
                .get(index as usize / 8)
                .is_some_and(|byte| byte & (1 << (index % 8)) != 0);
            if !bit {
                continue;
            }
            let Some(step) = index.checked_mul(DNODE_SECTORS) else {
                continue;
            };
            let Some(dno) = info.dir_band_start.checked_add(step) else {
                continue;
            };
            let Ok(data) = self.read_dnode(dno) else {
                continue;
            };
            for dirent in parse_dirents(&data).unwrap_or_default() {
                if dirent.first || dirent.last || dirent.name.is_empty() {
                    continue;
                }
                out.push(DeletedDirent {
                    dnode: dno,
                    name: dirent.name,
                    fnode: dirent.fnode,
                    size: dirent.size,
                    attributes: dirent.attributes,
                    modified: dirent.modified,
                    accessed: dirent.accessed,
                    created: dirent.created,
                });
                if out.len() >= MAX_ENTRIES {
                    break;
                }
            }
        }
        out
    }

    /// Best-effort contents of a deleted dirent's file, through the extents
    /// still recorded in its fnode.
    pub fn read_deleted(&self, deleted: &DeletedDirent) -> Option<Vec<u8>> {
        let fnode = self.parse_fnode(deleted.fnode).ok()?;
        if fnode.is_dir() {
            return None;
        }
        assemble_extents(
            self.image,
            self.sector_size,
            &fnode.extents,
            fnode.file_size,
        )
    }

    fn truncated(&self, sector: u32, count: u32) -> HpfsError {
        truncated_at(sector, count, self.sector_size, self.image.len())
    }

    fn read_sectors(&self, sector: u32, count: u32) -> Option<&'a [u8]> {
        read_sectors(self.image, self.sector_size, sector, count)
    }

    // -- the tree walk ------------------------------------------------------

    fn walk(&mut self, root_fnode: u32) -> Result<(), HpfsError> {
        let fnode = self.parse_fnode(root_fnode)?;
        if !fnode.is_dir() {
            return Err(HpfsError::Invalid("root fnode is not a directory"));
        }
        let dno = fnode
            .root_dnode()
            .ok_or(HpfsError::Invalid("root directory has no dnode"))?;
        let mut visited_fnodes = BTreeSet::new();
        visited_fnodes.insert(root_fnode);
        self.entries.push(Entry {
            path: "/".to_string(),
            name: "/".to_string(),
            is_dir: true,
            size: 0,
            fnode: root_fnode,
            parent_fnode: fnode.parent,
            fnode_name: fnode.name,
            created: 0,
            modified: 0,
            accessed: 0,
            attributes: Attributes::from_bits(Attributes::DIRECTORY),
            ea_size: fnode.ea_size,
            acl_size: fnode.acl_size,
            extents: Vec::new(),
            ea: fnode.ea,
            acl: fnode.acl,
        });
        self.walk_directory(dno, "/", 0, &mut visited_fnodes)
    }

    fn walk_directory(
        &mut self,
        root_dnode: u32,
        parent: &str,
        depth: usize,
        visited_fnodes: &mut BTreeSet<u32>,
    ) -> Result<(), HpfsError> {
        let mut visited_dnodes = BTreeSet::new();
        self.walk_dnode(
            root_dnode,
            parent,
            depth,
            0,
            &mut visited_dnodes,
            visited_fnodes,
        )
    }

    fn walk_dnode(
        &mut self,
        dno: u32,
        parent: &str,
        depth: usize,
        tree_depth: usize,
        visited_dnodes: &mut BTreeSet<u32>,
        visited_fnodes: &mut BTreeSet<u32>,
    ) -> Result<(), HpfsError> {
        if depth > MAX_DIRECTORY_DEPTH
            || tree_depth > MAX_DNODE_DEPTH
            || visited_dnodes.len() >= MAX_BTREE_NODES
        {
            return Ok(());
        }
        if !visited_dnodes.insert(dno) {
            return Ok(());
        }
        let data = self.read_dnode(dno)?;
        for dirent in parse_dirents(&data)? {
            if self.entries.len() >= MAX_ENTRIES {
                return Ok(());
            }
            if let Some(down) = dirent.down {
                // A damaged child must not hide the rest of the directory.
                let _ = self.walk_dnode(
                    down,
                    parent,
                    depth,
                    tree_depth + 1,
                    visited_dnodes,
                    visited_fnodes,
                );
            }
            if dirent.first || dirent.last {
                continue;
            }
            self.add_entry(&dirent, parent, depth, visited_fnodes);
        }
        Ok(())
    }

    fn add_entry(
        &mut self,
        dirent: &Dirent,
        parent: &str,
        depth: usize,
        visited_fnodes: &mut BTreeSet<u32>,
    ) {
        if self.entries.len() >= MAX_ENTRIES || dirent.name.is_empty() {
            return;
        }
        let parsed = self.parse_fnode(dirent.fnode).ok();
        let is_dir = parsed
            .as_ref()
            .map_or_else(|| dirent.attributes.directory(), Fnode::is_dir);
        let root_dnode = parsed
            .as_ref()
            .filter(|fnode| fnode.is_dir())
            .and_then(Fnode::root_dnode);
        let path = join_path(parent, &dirent.name);
        let mut entry = Entry {
            path: path.clone(),
            name: dirent.name.clone(),
            is_dir,
            size: if is_dir { 0 } else { u64::from(dirent.size) },
            fnode: dirent.fnode,
            parent_fnode: 0,
            fnode_name: String::new(),
            created: dirent.created,
            modified: dirent.modified,
            accessed: dirent.accessed,
            attributes: dirent.attributes,
            ea_size: u64::from(dirent.ea_size),
            acl_size: 0,
            extents: Vec::new(),
            ea: Vec::new(),
            acl: Vec::new(),
        };
        if let Some(fnode) = parsed {
            entry.parent_fnode = fnode.parent;
            entry.fnode_name = fnode.name;
            entry.ea_size = fnode.ea_size;
            entry.acl_size = fnode.acl_size;
            entry.ea = fnode.ea;
            entry.acl = fnode.acl;
            if !entry.is_dir {
                entry.size = fnode.file_size;
                entry.extents = fnode.extents;
            }
        }
        self.entries.push(entry);
        if let Some(dno) = root_dnode
            && depth < MAX_DIRECTORY_DEPTH
            && visited_fnodes.insert(dirent.fnode)
        {
            let _ = self.walk_directory(dno, &path, depth + 1, visited_fnodes);
        }
    }

    // -- fnodes and dnodes --------------------------------------------------

    fn read_dnode(&self, dno: u32) -> Result<Vec<u8>, HpfsError> {
        if !dno.is_multiple_of(DNODE_SECTORS) {
            return Err(HpfsError::Invalid("dnode is not four-sector aligned"));
        }
        let bytes = self
            .read_sectors(dno, DNODE_SECTORS)
            .ok_or_else(|| self.truncated(dno, DNODE_SECTORS))?;
        let magic = le_u32(bytes, 0).ok_or(HpfsError::Invalid("dnode is too short"))?;
        if magic != HPFS_DNODE_MAGIC {
            return Err(HpfsError::BadDnodeMagic { dnode: dno, magic });
        }
        let first_free =
            u64::from(le_u32(bytes, 4).ok_or(HpfsError::Invalid("dnode is too short"))?);
        let first_free =
            to_usize(first_free).ok_or(HpfsError::Invalid("dnode first free out of range"))?;
        if first_free < DNODE_HEADER_BYTES || first_free > bytes.len() {
            return Err(HpfsError::Invalid("dnode first free out of range"));
        }
        Ok(bytes.to_vec())
    }

    fn parse_fnode(&self, number: u32) -> Result<Fnode, HpfsError> {
        let sector = self
            .read_sectors(number, 1)
            .ok_or_else(|| self.truncated(number, 1))?;
        let magic = le_u32(sector, 0).ok_or(HpfsError::Invalid("fnode is too short"))?;
        if magic != HPFS_FNODE_MAGIC {
            return Err(HpfsError::BadFnodeMagic {
                fnode: number,
                magic,
            });
        }
        let name_len = usize::from(*sector.get(0x0C).unwrap_or(&0)).min(15);
        let name = decode_name(sector.get(0x0D..0x0D + name_len).unwrap_or(&[]));
        let parent = le_u32(sector, 0x1C).unwrap_or(0);
        let acl_size_l = u64::from(le_u32(sector, 0x20).unwrap_or(0));
        let acl_secno = le_u32(sector, 0x24).unwrap_or(0);
        let acl_size_s = u64::from(le_u16(sector, 0x28).unwrap_or(0));
        let acl_anode = *sector.get(0x2A).unwrap_or(&0) != 0;
        let ea_size_l = u64::from(le_u32(sector, 0x2C).unwrap_or(0));
        let ea_secno = le_u32(sector, 0x30).unwrap_or(0);
        let ea_size_s = u64::from(le_u16(sector, 0x34).unwrap_or(0));
        let flags = le_u16(sector, 0x36).ok_or(HpfsError::Invalid("fnode is too short"))?;
        let file_size = u64::from(le_u32(sector, 0xA0).unwrap_or(0));
        let ea_offs = usize::from(le_u16(sector, 0xB8).unwrap_or(0));
        let acl_size = acl_size_l.saturating_add(acl_size_s);
        let ea_size = ea_size_l.saturating_add(ea_size_s);
        if acl_size > MAX_EA_SIZE || ea_size > MAX_EA_SIZE {
            return Err(HpfsError::Invalid("EA or ACL data is too large"));
        }

        let mut extents = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_btree(sector, 0x38, false, 0, &mut visited, &mut extents)?;

        let mut ea = Vec::new();
        if ea_size_s > 0 {
            let end = ea_offs
                .checked_add(to_usize(ea_size_s).ok_or(HpfsError::Invalid("EA size"))?)
                .ok_or(HpfsError::Invalid("EA area out of range"))?;
            if ea_offs < FNODE_EA_START || end > FNODE_BYTES {
                return Err(HpfsError::Invalid("fnode-resident EA area out of range"));
            }
            ea.extend_from_slice(&sector[ea_offs..end]);
        }
        if ea_size_l > 0 {
            let data = if flags & FNODE_FLAG_EA_ANODE != 0 {
                self.read_anode_run(ea_secno, ea_size_l)
            } else {
                self.read_run(ea_secno, ea_size_l)
            };
            if let Some(data) = data {
                ea.extend_from_slice(&data);
            }
        }

        let mut acl = Vec::new();
        if acl_size_l > 0 {
            let data = if acl_anode {
                self.read_anode_run(acl_secno, acl_size_l)
            } else {
                self.read_run(acl_secno, acl_size_l)
            };
            if let Some(data) = data {
                acl.extend_from_slice(&data);
            }
        }

        Ok(Fnode {
            parent,
            flags,
            name,
            acl_size,
            acl,
            ea_size,
            ea,
            file_size,
            extents,
        })
    }

    /// Read a contiguous run of `length` bytes starting at `start` sectors.
    fn read_run(&self, start: u32, length: u64) -> Option<Vec<u8>> {
        if length == 0 || length > MAX_EA_SIZE {
            return None;
        }
        let sectors = length.div_ceil(self.sector_size as u64);
        let count = u32::try_from(sectors).ok()?;
        let data = self.read_sectors(start, count)?;
        Some(data.get(..to_usize(length)?)?.to_vec())
    }

    /// Read a run described by an anode tree rooted at `root`.
    fn read_anode_run(&self, root: u32, length: u64) -> Option<Vec<u8>> {
        if root == 0 || length == 0 || length > MAX_EA_SIZE {
            return None;
        }
        let anode = self.read_sectors(root, 1)?;
        if le_u32(anode, 0)? != HPFS_ANODE_MAGIC {
            return None;
        }
        let mut extents = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_btree(anode, 0x0C, true, 0, &mut visited, &mut extents)
            .ok()?;
        assemble_extents(self.image, self.sector_size, &extents, length)
    }

    /// Walk an allocation B+tree node, collecting its leaf extents.
    fn collect_btree(
        &self,
        data: &[u8],
        header_offset: usize,
        is_anode: bool,
        depth: usize,
        visited: &mut BTreeSet<u32>,
        extents: &mut Vec<Extent>,
    ) -> Result<(), HpfsError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(HpfsError::Invalid("allocation B+tree is too deep"));
        }
        let header = BTreeHeader::parse(data, header_offset)
            .ok_or(HpfsError::Invalid("allocation B+tree header"))?;
        let internal = header.is_internal();
        let capacity = match (is_anode, internal) {
            (false, false) => 8,
            (false, true) => 12,
            (true, false) => 40,
            (true, true) => 60,
        };
        let entry_size = if internal { 8 } else { 12 };
        let used = usize::from(header.n_used);
        let free = usize::from(header.n_free);
        if used > capacity || used.saturating_add(free) > capacity {
            return Err(HpfsError::Invalid("allocation B+tree entry count"));
        }
        if usize::from(header.first_free) > 8 + capacity * entry_size {
            return Err(HpfsError::Invalid("allocation B+tree first free"));
        }
        let entries = header_offset
            .checked_add(8)
            .ok_or(HpfsError::Invalid("allocation B+tree offset"))?;
        for index in 0..used {
            let at = entries
                .checked_add(index * entry_size)
                .ok_or(HpfsError::Invalid("allocation B+tree offset"))?;
            if at + entry_size > data.len() {
                return Err(HpfsError::Invalid("allocation B+tree entry out of range"));
            }
            if internal {
                let down =
                    le_u32(data, at + 4).ok_or(HpfsError::Invalid("allocation B+tree entry"))?;
                if down == 0 || !visited.insert(down) {
                    continue;
                }
                if visited.len() > MAX_BTREE_NODES {
                    return Err(HpfsError::Invalid("allocation B+tree is too large"));
                }
                let anode = self
                    .read_sectors(down, 1)
                    .ok_or_else(|| self.truncated(down, 1))?;
                let magic = le_u32(anode, 0).ok_or(HpfsError::Invalid("anode is too short"))?;
                if magic != HPFS_ANODE_MAGIC {
                    return Err(HpfsError::BadAnodeMagic { anode: down, magic });
                }
                self.collect_btree(anode, 0x0C, true, depth + 1, visited, extents)?;
            } else {
                let file_sector =
                    le_u32(data, at).ok_or(HpfsError::Invalid("allocation B+tree entry"))?;
                let length =
                    le_u32(data, at + 4).ok_or(HpfsError::Invalid("allocation B+tree entry"))?;
                let disk_sector =
                    le_u32(data, at + 8).ok_or(HpfsError::Invalid("allocation B+tree entry"))?;
                if length == 0 {
                    continue;
                }
                if extents.len() >= MAX_EXTENTS {
                    return Err(HpfsError::Invalid("too many file extents"));
                }
                extents.push(Extent {
                    file_sector,
                    length,
                    disk_sector,
                });
            }
        }
        Ok(())
    }
}

/// Assemble `size` bytes from extents, filling holes with zeros.
///
/// Extents are ordered by logical sector; overlapping extents are trimmed and
/// a missing tail is a hole. Returns `None` for oversized files and when a
/// data extent points outside the image.
fn assemble_extents(
    image: &[u8],
    sector_size: usize,
    extents: &[Extent],
    size: u64,
) -> Option<Vec<u8>> {
    if size > MAX_FILE_SIZE {
        return None;
    }
    let size = to_usize(size)?;
    let mut ordered: Vec<Extent> = extents
        .iter()
        .copied()
        .filter(|extent| extent.length > 0)
        .collect();
    ordered.sort_by_key(|extent| extent.file_sector);
    let mut out = Vec::with_capacity(size.min(1 << 20));
    let mut logical = 0u64;
    let sector_size = sector_size as u64;
    for extent in ordered {
        if out.len() >= size {
            break;
        }
        let start = u64::from(extent.file_sector);
        let mut length = u64::from(extent.length);
        let mut disk = u64::from(extent.disk_sector);
        if start > logical {
            let hole = (start - logical).saturating_mul(sector_size);
            let take = hole.min((size - out.len()) as u64);
            out.resize(out.len() + to_usize(take)?, 0);
            logical = start;
        }
        if start < logical {
            let skip = logical - start;
            if skip >= length {
                continue;
            }
            length -= skip;
            if disk != 0 {
                disk = disk.checked_add(skip)?;
            }
        }
        let bytes = length.saturating_mul(sector_size);
        let take = bytes.min((size - out.len()) as u64);
        let take = to_usize(take)?;
        if disk == 0 {
            out.resize(out.len() + take, 0);
        } else {
            let offset = to_usize(disk.checked_mul(sector_size)?)?;
            let end = offset.checked_add(take)?;
            out.extend_from_slice(image.get(offset..end)?);
        }
        logical = start.max(logical).saturating_add(length);
    }
    if out.len() < size {
        out.resize(size, 0);
    }
    out.truncate(size);
    Some(out)
}

/// Read `length` bytes at `offset` of a file from its extents, filling holes
/// with zeros.
///
/// Extents are ordered by logical sector and overlapping ones are trimmed.
/// Returns `None` when a data extent points outside the image.
fn read_extent_range(
    image: &[u8],
    sector_size: usize,
    extents: &[Extent],
    size: u64,
    offset: u64,
    length: usize,
) -> Option<Vec<u8>> {
    if offset >= size || length == 0 {
        return Some(Vec::new());
    }
    let want = to_usize((size - offset).min(length as u64))?;
    if want == 0 {
        return Some(Vec::new());
    }
    let end = offset.checked_add(want as u64)?;
    let sector = sector_size as u64;
    let mut ordered: Vec<Extent> = extents
        .iter()
        .copied()
        .filter(|extent| extent.length > 0)
        .collect();
    ordered.sort_by_key(|extent| extent.file_sector);
    let mut out = Vec::with_capacity(want.min(1 << 20));
    // Next logical byte not yet accounted for.
    let mut logical = 0u64;
    for extent in ordered {
        if logical >= end {
            break;
        }
        let start = u64::from(extent.file_sector).checked_mul(sector)?;
        let run = u64::from(extent.length).checked_mul(sector)?;
        let disk = u64::from(extent.disk_sector).checked_mul(sector)?;
        if start > logical {
            let from = logical.max(offset);
            let to = start.min(end);
            if to > from {
                out.resize(out.len() + to_usize(to - from)?, 0);
            }
            logical = start;
        }
        let skip = logical.saturating_sub(start).min(run);
        let extent_start = start.checked_add(skip)?;
        let extent_end = start.checked_add(run)?;
        let data_start = if disk == 0 {
            0
        } else {
            disk.checked_add(skip)?
        };
        let from = extent_start.max(offset);
        let to = extent_end.min(end);
        if to > from {
            let take = to_usize(to - from)?;
            if disk == 0 {
                out.resize(out.len() + take, 0);
            } else {
                let at = to_usize(data_start.checked_add(from - extent_start)?)?;
                out.extend_from_slice(image.get(at..at.checked_add(take)?)?);
            }
        }
        logical = logical.max(extent_end);
    }
    if out.len() < want {
        out.resize(want, 0);
    }
    out.truncate(want);
    Some(out)
}
