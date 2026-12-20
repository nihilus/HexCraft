//! HFS+ and HFSX volumes: the volume header, the catalog, extents and
//! attributes B-trees, catalog entries, forks, extended attributes, the
//! allocation bitmap and the journal, including in-memory journal replay.
//!
//! HFS+ is case-insensitive; HFSX (`'HX'` signature, version 5) can be
//! case-sensitive, decided by the catalog B-tree's key compare type
//! ([`HfsPlus::is_case_sensitive`]). Names are decoded from UTF-16BE with a
//! lossy conversion. HFS+ stores names fully decomposed and historically swaps
//! ':' and '/', so path lookups fold case (unless the volume is case-sensitive)
//! and compare a best-effort decomposition of Latin-1 names: a decoded name may
//! not equal the composed form a user typed, and invalid surrogate pairs become
//! U+FFFD. Timestamps are kept as the raw seconds since the HFS+ epoch,
//! 1904-01-01; [`hfsplus_time_to_unix`] converts them.

use crate::encoding::TextEncoding;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::OnceLock;

/// Volume signature of an HFS+ volume, `'H+'`.
pub const HFS_PLUS_SIGNATURE: u16 = 0x482B;
/// Volume signature of an HFSX volume, `'HX'`.
pub const HFSX_SIGNATURE: u16 = 0x4858;
/// Version field of an HFS+ volume header.
pub const HFSPLUS_VERSION: u16 = 4;
/// Version field of an HFSX volume header.
pub const HFSX_VERSION: u16 = 5;
/// Seconds from the HFS+ epoch (1904-01-01) to the Unix epoch (1970-01-01).
pub const HFS_EPOCH_OFFSET: i64 = 2_082_844_800;
/// Volume-header attribute bit: the volume is journaled (`hfs_format.h`).
const VOLUME_JOURNALED_MASK: u32 = 0x0000_2000;
/// Volume-header attribute bit: the volume was not shut down cleanly.
const VOLUME_UNCLEAN_SHUTDOWN_MASK: u32 = 0x0000_0800;

/// Convert an HFS+ timestamp to seconds since the Unix epoch.
pub fn hfsplus_time_to_unix(seconds: u32) -> i64 {
    i64::from(seconds) - HFS_EPOCH_OFFSET
}

const VOLUME_HEADER_OFFSET: usize = 1024;
const VOLUME_HEADER_SIZE: usize = 512;
const FORK_DATA_SIZE: usize = 80;
const EXTENT_DESCRIPTOR_SIZE: usize = 8;
const EXTENT_COUNT: usize = 8;
const BT_NODE_DESC_SIZE: usize = 14;
const BT_HEADER_REC_SIZE: usize = 106;

const NODE_INDEX: u8 = 0x00;
const NODE_HEADER: u8 = 0x01;
const NODE_LEAF: u8 = 0xFF;

const ROOT_CNID: u32 = 2;
const EXTENTS_CNID: u32 = 3;
const CATALOG_CNID: u32 = 4;
const ALLOCATION_CNID: u32 = 6;
const ATTRIBUTES_CNID: u32 = 8;
const DATA_FORK: u8 = 0x00;
const RESOURCE_FORK: u8 = 0xFF;

/// Finder type and creator of a hard link to an indirect node.
const HARD_LINK_TYPE: u32 = 0x686C_6E6B;
const HARD_LINK_CREATOR: u32 = 0x6866_732B;
/// Finder type and creator of a directory hard link to a `dir_<inode>`
/// folder: macOS records a snapshot directory link as a file record of
/// this type, with the inode number in the special field.
const DIR_LINK_TYPE: u32 = 0x6664_7270;
const DIR_LINK_CREATOR: u32 = 0x4D41_4353;
/// Path prefix of the directory holding the indirect nodes of hard links.
const PRIVATE_DATA_PREFIX: &str = "/.HFS+ Private Directory Data";
/// Legacy private-data folder, which holds file indirect nodes
/// (`iNode<inode>`) on volumes where `PRIVATE_DATA_PREFIX` holds the
/// directory links (`dir_<inode>`); both occur on one real volume.
const LEGACY_PRIVATE_DATA_PREFIX: &str = "/HFS+ Private Data";

/// Whether `path` is one of the private-data folders or below it.
fn in_private_data_dir(path: &str) -> bool {
    [PRIVATE_DATA_PREFIX, LEGACY_PRIVATE_DATA_PREFIX]
        .iter()
        .any(|prefix| {
            path == *prefix
                || path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}
/// Magic at the start of a decmpfs compressed-file attribute.
const DECMPFS_MAGIC: u32 = 0x636D_7066;
/// Attribute name of the decmpfs compressed-file header.
const DECMPFS_ATTRIBUTE: &str = "com.apple.decmpfs";
/// Magic at the start of an HFS+ journal header, `'JNLx'`.
const JOURNAL_HEADER_MAGIC: u32 = 0x4A4E_4C78;
/// Magic of a pre-Mac OS X journal header, `'JHDR'`.
const OLD_JOURNAL_HEADER_MAGIC: u32 = 0x4A48_4452;
/// Endian signature: reads as this value in the journal's own byte order.
const JOURNAL_ENDIAN_MAGIC: u32 = 0x1234_5678;
/// Offset of the journal header inside the journal, in bytes. The header is
/// normally the first journal block, but some layouts place it 12 sectors in.
const JOURNAL_HEADER_OFFSET: u64 = 12 * 512;
/// Fixed part of a block list header: `max_blocks`, `num_blocks`,
/// `bytes_used`, `checksum` and `flags`.
const BLHDR_FIXED_SIZE: usize = 16;
/// One block info entry: target block number, byte size and a checksum or
/// the transaction sequence number for the first entry.
const BLOCK_INFO_SIZE: usize = 16;
/// Bytes of a block list header covered by its checksum: the fixed header
/// and the first block info entry.
const BLHDR_CHECKSUM_SIZE: usize = 32;
/// Bytes of the journal header covered by its checksum.
const JOURNAL_HEADER_CKSUM_SIZE: usize = 44;
/// Block list flag: block info entries carry data checksums.
const BLHDR_CHECK_CHECKSUMS: u32 = 0x0001;
/// Block list flag: first block list of a transaction.
const BLHDR_FIRST_HEADER: u32 = 0x0002;
/// Target block number of a block killed before it reached the volume.
const KILLED_BLOCK: u64 = u64::MAX;

/// Safety caps for hostile or corrupt images.
const MAX_BTREE_DEPTH: u16 = 16;
const MAX_BTREE_NODES: usize = 1 << 18;
const MAX_EXTENT_LOOKUPS: usize = 4096;
const MAX_ENTRIES: usize = 100_000;
const MAX_DIRECTORY_DEPTH: usize = 256;
const MAX_PATH_LENGTH: usize = 4096;
const MAX_ATTRIBUTES: usize = 100_000;
const MAX_ATTRIBUTE_NAME: usize = 127;
const MAX_RECOVERED: usize = 4096;
const MAX_BITMAP_BYTES: usize = 64 << 20;
const MAX_FREE_RANGES: usize = 1 << 16;
const MAX_ATTRIBUTE_DATA: u64 = 16 << 20;
const MAX_DECOMPRESSED_SIZE: u64 = 256 << 20;
/// Largest journal replayed. Apple rejects journals above 1 GiB.
const MAX_JOURNAL_SIZE: u64 = 1 << 30;
/// Largest block list header accepted.
const MAX_BLOCK_LIST_SIZE: u64 = 1 << 20;
/// Block list headers walked in one journal.
const MAX_JOURNAL_CHUNKS: usize = 1 << 20;
/// Transactions replayed in one journal.
const MAX_REPLAY_TRANSACTIONS: usize = 1 << 16;
/// Journal bytes replayed over the image.
const MAX_REPLAY_BYTES: u64 = 64 << 20;
/// Largest single block write replayed.
const MAX_REPLAY_BLOCK: u64 = 16 << 20;
/// Warnings kept from one replay.
const MAX_JOURNAL_WARNINGS: usize = 64;

/// Why an HFS+ image could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HfsPlusError {
    /// The image ends before the structure at `offset` is complete.
    Truncated {
        offset: usize,
        needed: usize,
        len: usize,
    },
    /// The volume header signature is neither `'H+'` nor `'HX'`.
    BadSignature(u16),
    /// A field or structure is outside its valid range.
    Invalid(&'static str),
    /// A B-tree header declares a key compare type that is neither binary
    /// (0xBC) nor case folding (0xCF).
    UnknownKeyCompareType(u8),
    /// A fork extent points past the end of the image.
    ExtentOutOfBounds { start_block: u32, block_count: u32 },
}

impl fmt::Display for HfsPlusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HfsPlusError::Truncated {
                offset,
                needed,
                len,
            } => write!(
                f,
                "truncated HFS+ image: {needed} bytes needed at offset {offset}, image is {len} bytes"
            ),
            HfsPlusError::BadSignature(signature) => {
                write!(f, "not an HFS+ volume: signature 0x{signature:04X}")
            }
            HfsPlusError::Invalid(reason) => write!(f, "invalid HFS+ structure: {reason}"),
            HfsPlusError::UnknownKeyCompareType(value) => {
                write!(f, "unknown HFS+ key compare type: 0x{value:02X}")
            }
            HfsPlusError::ExtentOutOfBounds {
                start_block,
                block_count,
            } => write!(
                f,
                "extent {start_block}+{block_count} blocks points outside the image"
            ),
        }
    }
}

impl std::error::Error for HfsPlusError {}

/// How a B-tree orders and matches its keys, from the header record's
/// `keyCompareType` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCompareType {
    /// Binary Unicode comparison (0xBC): names that differ in case are
    /// distinct. HFSX volumes use it for case-sensitive catalogs.
    Binary,
    /// Case folding (0xCF): names that differ only in case match. Every HFS+
    /// catalog uses it, and HFSX may too.
    CaseFolding,
}

impl KeyCompareType {
    /// The on-disk value in the B-tree header record.
    pub fn byte(self) -> u8 {
        match self {
            Self::Binary => 0xBC,
            Self::CaseFolding => 0xCF,
        }
    }

    /// Parse the on-disk value, rejecting any other comparison type.
    pub fn from_byte(byte: u8) -> Result<Self, HfsPlusError> {
        match byte {
            0xBC => Ok(Self::Binary),
            0xCF => Ok(Self::CaseFolding),
            other => Err(HfsPlusError::UnknownKeyCompareType(other)),
        }
    }

    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::CaseFolding => "case-folding",
        }
    }
}

/// Which fork of a catalog file to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkKind {
    /// The data fork, holding the file contents.
    Data,
    /// The resource fork, holding classic Mac OS resources.
    Resource,
}

impl ForkKind {
    /// The fork type byte of an extents overflow key.
    fn record_type(self) -> u8 {
        match self {
            Self::Data => DATA_FORK,
            Self::Resource => RESOURCE_FORK,
        }
    }
}

/// One extent of a fork: allocation blocks are counted from the start of the
/// volume, and a block count of zero marks an unused descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtentDescriptor {
    pub start_block: u32,
    pub block_count: u32,
}

/// A fork's size, clump size and first eight extents (HFSPlusForkData).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkData {
    pub logical_size: u64,
    pub clump_size: u32,
    pub total_blocks: u32,
    pub extents: [ExtentDescriptor; EXTENT_COUNT],
}

impl Default for ForkData {
    fn default() -> Self {
        Self {
            logical_size: 0,
            clump_size: 0,
            total_blocks: 0,
            extents: [ExtentDescriptor::default(); EXTENT_COUNT],
        }
    }
}

impl ForkData {
    fn parse(reader: &mut Reader<'_>) -> Result<Self, HfsPlusError> {
        let logical_size = reader.u64()?;
        let clump_size = reader.u32()?;
        let total_blocks = reader.u32()?;
        let mut extents = [ExtentDescriptor::default(); EXTENT_COUNT];
        for extent in &mut extents {
            extent.start_block = reader.u32()?;
            extent.block_count = reader.u32()?;
        }
        Ok(Self {
            logical_size,
            clump_size,
            total_blocks,
            extents,
        })
    }
}

/// The parsed HFS+ volume header, with its five special-file forks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub signature: u16,
    pub version: u16,
    /// True for the HFSX variant (`'HX'` signature).
    pub is_hfsx: bool,
    pub attributes: u32,
    pub last_mounted_version: u32,
    pub journal_info_block: u32,
    pub create_date: u32,
    pub modify_date: u32,
    pub backup_date: u32,
    pub checked_date: u32,
    pub file_count: u32,
    pub folder_count: u32,
    pub block_size: u32,
    pub total_blocks: u32,
    pub free_blocks: u32,
    pub next_allocation: u32,
    pub rsrc_clump_size: u32,
    pub data_clump_size: u32,
    pub next_catalog_id: u32,
    pub write_count: u32,
    pub encodings_bitmap: u64,
    pub finder_info: [u32; 8],
    pub allocation_file: ForkData,
    pub extents_file: ForkData,
    pub catalog_file: ForkData,
    pub attributes_file: ForkData,
    pub startup_file: ForkData,
}

impl VolumeInfo {
    fn parse(image: &[u8]) -> Result<Self, HfsPlusError> {
        let header = slice_at(image, VOLUME_HEADER_OFFSET, VOLUME_HEADER_SIZE)?;
        let mut reader = Reader::new(header);
        let signature = reader.u16()?;
        let is_hfsx = match signature {
            HFS_PLUS_SIGNATURE => false,
            HFSX_SIGNATURE => true,
            other => return Err(HfsPlusError::BadSignature(other)),
        };
        let version = reader.u16()?;
        let attributes = reader.u32()?;
        let last_mounted_version = reader.u32()?;
        let journal_info_block = reader.u32()?;
        let create_date = reader.u32()?;
        let modify_date = reader.u32()?;
        let backup_date = reader.u32()?;
        let checked_date = reader.u32()?;
        let file_count = reader.u32()?;
        let folder_count = reader.u32()?;
        let block_size = reader.u32()?;
        let total_blocks = reader.u32()?;
        let free_blocks = reader.u32()?;
        let next_allocation = reader.u32()?;
        let rsrc_clump_size = reader.u32()?;
        let data_clump_size = reader.u32()?;
        let next_catalog_id = reader.u32()?;
        let write_count = reader.u32()?;
        let encodings_bitmap = reader.u64()?;
        let mut finder_info = [0u32; 8];
        for value in &mut finder_info {
            *value = reader.u32()?;
        }
        let allocation_file = ForkData::parse(&mut reader)?;
        let extents_file = ForkData::parse(&mut reader)?;
        let catalog_file = ForkData::parse(&mut reader)?;
        let attributes_file = ForkData::parse(&mut reader)?;
        let startup_file = ForkData::parse(&mut reader)?;

        if block_size < 512 || !block_size.is_power_of_two() {
            return Err(HfsPlusError::Invalid("invalid allocation block size"));
        }

        Ok(Self {
            signature,
            version,
            is_hfsx,
            attributes,
            last_mounted_version,
            journal_info_block,
            create_date,
            modify_date,
            backup_date,
            checked_date,
            file_count,
            folder_count,
            block_size,
            total_blocks,
            free_blocks,
            next_allocation,
            rsrc_clump_size,
            data_clump_size,
            next_catalog_id,
            write_count,
            encodings_bitmap,
            finder_info,
            allocation_file,
            extents_file,
            catalog_file,
            attributes_file,
            startup_file,
        })
    }

    /// Whether the version field is the HFSX version (5).
    pub fn has_hfsx_version(&self) -> bool {
        self.version == HFSX_VERSION
    }

    /// Whether the volume-header attributes mark the volume journaled.
    pub fn is_journaled(&self) -> bool {
        self.attributes & VOLUME_JOURNALED_MASK != 0
    }

    /// Whether the volume-header attributes record an unclean shutdown.
    pub fn was_unclean_shutdown(&self) -> bool {
        self.attributes & VOLUME_UNCLEAN_SHUTDOWN_MASK != 0
    }
}

/// The header record of one B-tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BTreeInfo {
    pub depth: u16,
    pub root_node: u32,
    pub leaf_records: u32,
    pub first_leaf_node: u32,
    pub last_leaf_node: u32,
    pub node_size: u16,
    pub max_key_length: u16,
    pub total_nodes: u32,
    pub free_nodes: u32,
    /// 0xBC for binary comparison, 0xCF for case folding.
    pub key_compare_type: u8,
    pub attributes: u32,
    /// Nodes marked in use by the map node's bitmap.
    pub used_nodes: u32,
}

/// One catalog entry: a file or folder with its path and metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the volume root, e.g. `/sub/file.txt`; the root is `/`.
    pub path: String,
    /// The catalog name; `/` for the root.
    pub name: String,
    pub is_dir: bool,
    /// Data fork logical size, zero for folders.
    pub size: u64,
    pub cnid: u32,
    /// Seconds since the HFS+ epoch (1904-01-01).
    pub created: u32,
    /// Content modification time, in the same epoch.
    pub modified: u32,
    pub flags: u16,
    pub owner_id: u32,
    pub group_id: u32,
    pub file_mode: u16,
    /// The BSD `special` field: an inode number for a hard link, a device
    /// number for a device node, or a link id.
    pub special: u32,
    /// Inode number when the entry is a hard link (Finder type `hlnk`,
    /// creator `hfs+`); the real file is `iNode<inode>` in the private data
    /// directory.
    pub hard_link_inode: Option<u32>,
    /// True for an entry recovered from catalog node free space rather than
    /// a live catalog record.
    pub deleted: bool,
    pub data_fork: ForkData,
    pub resource_fork: ForkData,
}

/// One extended attribute stored in the attributes B-tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// CNID of the file or folder the attribute belongs to.
    pub cnid: u32,
    /// Attribute name, such as `com.apple.decmpfs`.
    pub name: String,
    /// Record type: 0x10 fork data, 0x20 extents, 0x30 inline data.
    pub record_type: u32,
    /// Size of the attribute data declared by the record.
    pub size: u64,
    /// The attribute data, when it could be read.
    pub data: Option<Vec<u8>>,
}

/// A file compressed with `decmpfs`, described by its `com.apple.decmpfs`
/// extended attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decmpfs {
    /// decmpfs compression type: 1 stored, 3 zlib in the attribute, 4 zlib
    /// chunks in the resource fork, 7 LZVN in the attribute, 8 LZVN chunks
    /// in the resource fork, and others (not decoded).
    pub compression_type: u32,
    /// Uncompressed size declared in the attribute header.
    pub uncompressed_size: u64,
    /// Decoded contents when the type maps to an available decoder.
    pub data: Option<Vec<u8>>,
}

/// The HFS+ journal described by the volume header's journal info block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalInfo {
    /// Allocation block holding the journal info block.
    pub info_block: u32,
    /// Journal flags: bit 0 in the file system, bit 1 on another device,
    /// bit 2 needs initialization.
    pub flags: u32,
    /// Byte offset of the journal from the start of the volume.
    pub offset: u64,
    /// Journal size in bytes.
    pub size: u64,
    /// The journal header magic when the journal starts with it.
    pub header_magic: Option<u32>,
}

impl JournalInfo {
    /// Whether the journal starts with a journal header magic (`JNLx`,
    /// or the pre-JNLx `JHDR`).
    pub fn header_detected(&self) -> bool {
        matches!(
            self.header_magic,
            Some(JOURNAL_HEADER_MAGIC) | Some(OLD_JOURNAL_HEADER_MAGIC)
        )
    }

    /// Whether the journal lives inside this file system (flag bit 0).
    pub fn in_file_system(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// Byte order of an HFS+ journal, from the endian signature in its header.
///
/// The volume structures are always big-endian, but the journal is written in
/// the native byte order of the machine that created it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEndian {
    Big,
    Little,
}

impl JournalEndian {
    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Big => "big-endian",
            Self::Little => "little-endian",
        }
    }

    fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let slice = bytes.get(offset..offset.checked_add(2)?)?;
        let pair = [slice[0], slice[1]];
        Some(match self {
            Self::Big => u16::from_be_bytes(pair),
            Self::Little => u16::from_le_bytes(pair),
        })
    }

    fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let slice = bytes.get(offset..offset.checked_add(4)?)?;
        let word = [slice[0], slice[1], slice[2], slice[3]];
        Some(match self {
            Self::Big => u32::from_be_bytes(word),
            Self::Little => u32::from_le_bytes(word),
        })
    }

    fn u64(self, bytes: &[u8], offset: usize) -> Option<u64> {
        let slice = bytes.get(offset..offset.checked_add(8)?)?;
        let mut word = [0u8; 8];
        word.copy_from_slice(slice);
        Some(match self {
            Self::Big => u64::from_be_bytes(word),
            Self::Little => u64::from_le_bytes(word),
        })
    }
}

/// The parsed HFS+ journal header (`struct journal_header`).
///
/// It describes the circular journal buffer: `start` is the offset of the
/// oldest transaction and `end` the offset where free space begins, both
/// relative to the start of the journal. When they are equal the journal has
/// nothing to replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalHeader {
    /// `'JNLx'`, or `'JHDR'` on a pre-Mac OS X journal.
    pub magic: u32,
    /// Byte order of every field after the magic.
    pub endian: JournalEndian,
    /// Offset of the first live transaction.
    pub start: u64,
    /// Offset where free space begins.
    pub end: u64,
    /// Journal size in bytes, including the header block.
    pub size: u64,
    /// Size of one block list header region.
    pub blhdr_size: u32,
    /// Checksum of the header as stored.
    pub checksum: u32,
    /// Journal header block size, and the unit of block info block numbers.
    pub jhdr_size: u32,
    /// Sequence number of the last committed transaction.
    pub sequence_num: u32,
    /// Whether the stored checksum matches the header bytes.
    pub checksum_valid: bool,
}

impl JournalHeader {
    /// Whether the journal holds transactions that need replay.
    pub fn is_dirty(&self) -> bool {
        self.normalized_start() != self.normalized_end()
    }

    /// `start`, with the value at the very end of the journal wrapped to the
    /// first byte after the header block.
    fn normalized_start(&self) -> u64 {
        if self.start == self.size {
            u64::from(self.jhdr_size)
        } else {
            self.start
        }
    }

    fn normalized_end(&self) -> u64 {
        if self.end == self.size {
            u64::from(self.jhdr_size)
        } else {
            self.end
        }
    }

    fn parse(raw: &[u8]) -> Result<Self, &'static str> {
        let endian = journal_endian(raw).ok_or("unknown journal endian signature")?;
        let magic = endian.u32(raw, 0).ok_or("journal header is truncated")?;
        if magic != JOURNAL_HEADER_MAGIC && magic != OLD_JOURNAL_HEADER_MAGIC {
            return Err("unknown journal header magic");
        }
        let start = endian.u64(raw, 8).ok_or("journal header is truncated")?;
        let end = endian.u64(raw, 16).ok_or("journal header is truncated")?;
        let size = endian.u64(raw, 24).ok_or("journal header is truncated")?;
        let blhdr_size = endian.u32(raw, 32).ok_or("journal header is truncated")?;
        let checksum = endian.u32(raw, 36).ok_or("journal header is truncated")?;
        let jhdr_size = endian.u32(raw, 40).ok_or("journal header is truncated")?;
        let sequence_num = endian.u32(raw, 44).unwrap_or(0);

        if jhdr_size < 512 || !jhdr_size.is_power_of_two() {
            return Err("invalid journal header block size");
        }
        if u64::from(jhdr_size) > size {
            return Err("journal header block exceeds the journal");
        }
        if blhdr_size < BLHDR_CHECKSUM_SIZE as u32
            || blhdr_size % BLOCK_INFO_SIZE as u32 != 0
            || u64::from(blhdr_size) > MAX_BLOCK_LIST_SIZE
            || u64::from(blhdr_size) > size
        {
            return Err("invalid journal block list size");
        }
        if start > size || end > size {
            return Err("journal start or end is outside the journal");
        }

        // A JHDR (pre-JNLx) header carries no checksum field to verify;
        // report it as unverified rather than valid.
        let checksum_valid = if magic == OLD_JOURNAL_HEADER_MAGIC {
            false
        } else if let Some(head) = raw.get(..JOURNAL_HEADER_CKSUM_SIZE) {
            let mut checked = head.to_vec();
            checked[36..40].fill(0);
            journal_checksum(&checked) == checksum
        } else {
            false
        };

        Ok(Self {
            magic,
            endian,
            start,
            end,
            size,
            blhdr_size,
            checksum,
            jhdr_size,
            sequence_num,
            checksum_valid,
        })
    }
}

/// What replaying the HFS+ journal would apply to the volume image.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalReplay {
    /// A journal header was found and parsed.
    pub present: bool,
    /// The journal needs replay: the header's start and end differ.
    pub dirty: bool,
    /// Committed transactions replayed.
    pub transactions: usize,
    /// Block writes applied.
    pub blocks_replayed: usize,
    /// Bytes of block data applied.
    pub bytes: u64,
    /// Transactions dropped because a block list was incomplete or corrupt.
    pub skipped_transactions: usize,
    /// Problems found while reading or replaying the journal.
    pub warnings: Vec<String>,
}

/// A parsed HFS+ volume, borrowing the image bytes it was parsed from.
pub struct HfsPlus<'a> {
    bytes: &'a [u8],
    header: VolumeInfo,
    catalog: BTree,
    extents: Option<BTree>,
    attributes: Option<BTree>,
    attribute_records: Vec<Attribute>,
    entries: Vec<Entry>,
    deleted: Vec<Entry>,
}

impl<'a> HfsPlus<'a> {
    /// Parse the HFS+ volume in `image` and walk its catalog tree.
    pub fn parse(image: &'a [u8]) -> Result<Self, HfsPlusError> {
        let header = VolumeInfo::parse(image)?;
        // The extents-overflow and attributes trees order keys
        // numerically (fork/CNID/start-block, parent/name), and real
        // images carry keyCompareType 0 there. Apple writes 0xBC/0xCF
        // for the catalog, but other writers leave 0 with
        // binary-ordered keys and fsck_hfs accepts the result, so a
        // zero catalog compare type also reads as binary.
        let extents = if header.extents_file.logical_size > 0 {
            Some(BTree::open(
                image,
                header.block_size,
                &header.extents_file,
                None,
                EXTENTS_CNID,
                true,
            )?)
        } else {
            None
        };
        let catalog = BTree::open(
            image,
            header.block_size,
            &header.catalog_file,
            extents.as_ref(),
            CATALOG_CNID,
            true,
        )?;
        let attributes = if header.attributes_file.logical_size > 0 {
            Some(BTree::open(
                image,
                header.block_size,
                &header.attributes_file,
                extents.as_ref(),
                ATTRIBUTES_CNID,
                true,
            )?)
        } else {
            None
        };
        let mut volume = Self {
            bytes: image,
            header,
            catalog,
            extents,
            attributes,
            attribute_records: Vec::new(),
            entries: Vec::new(),
            deleted: Vec::new(),
        };
        volume.attribute_records = volume.collect_attributes()?;
        volume.entries = volume.collect_entries()?;
        volume.deleted = volume.recover_deleted();
        Ok(volume)
    }

    /// The parsed volume header.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.header
    }

    /// The catalog B-tree's header record.
    pub fn catalog_tree(&self) -> &BTreeInfo {
        &self.catalog.info
    }

    /// The extents overflow B-tree's header record, when the volume has one.
    pub fn extents_tree(&self) -> Option<&BTreeInfo> {
        self.extents.as_ref().map(|tree| &tree.info)
    }

    /// The attributes B-tree's header record, when the volume has one.
    pub fn attributes_tree(&self) -> Option<&BTreeInfo> {
        self.attributes.as_ref().map(|tree| &tree.info)
    }

    /// The catalog B-tree's key compare type.
    pub fn key_compare_type(&self) -> KeyCompareType {
        self.catalog.compare
    }

    /// Whether catalog name comparison distinguishes case.
    ///
    /// Only an HFSX volume whose catalog uses binary comparison is
    /// case-sensitive; HFS+ is always case-insensitive.
    pub fn is_case_sensitive(&self) -> bool {
        self.header.is_hfsx && self.catalog.compare == KeyCompareType::Binary
    }

    /// Every reachable file and folder, root first, then breadth first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Entries recovered from the free space of catalog nodes, with
    /// [`Entry::deleted`] set. They are not part of [`Self::entries`].
    pub fn deleted_entries(&self) -> Vec<Entry> {
        self.deleted.clone()
    }

    /// Find an entry by path. A leading slash is optional, trailing slashes
    /// are ignored, and comparison follows the volume's case sensitivity.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let wanted = normalize_path(path);
        let case_sensitive = self.is_case_sensitive();
        let wanted_key = path_key(&wanted, case_sensitive);
        self.entries
            .iter()
            .find(|entry| path_key(&entry.path, case_sensitive) == wanted_key)
    }

    /// Read a file's data fork through its extents, including the extents
    /// overflow B-tree. A hard link (the ditto/Time Machine case) reads
    /// through to its indirect node's data fork: the link's own fork is
    /// empty on disk, so reading it directly would yield zero bytes.
    /// Returns `None` for folders or unreadable extents.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        let entry = self.resolve_hard_link(entry);
        if entry.is_dir {
            return None;
        }
        self.read_fork(entry, ForkKind::Data, 0, entry.data_fork.logical_size)
            .ok()
    }

    /// Read a file's resource fork. Returns `None` for folders, entries
    /// without a resource fork or unreadable extents. A hard link reads
    /// the indirect node's resource fork.
    pub fn read_resource_fork(&self, entry: &Entry) -> Option<Vec<u8>> {
        let entry = self.resolve_hard_link(entry);
        if entry.is_dir || entry.resource_fork.logical_size == 0 {
            return None;
        }
        self.read_fork(
            entry,
            ForkKind::Resource,
            0,
            entry.resource_fork.logical_size,
        )
        .ok()
    }

    /// Read a range of a file's data or resource fork, following the extents
    /// overflow B-tree. A hard link reads through to its indirect node's
    /// fork, extents overflow included (the overflow records key on the
    /// indirect node's CNID, not the link's).
    pub fn read_fork(
        &self,
        entry: &Entry,
        kind: ForkKind,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, HfsPlusError> {
        let entry = self.resolve_hard_link(entry);
        let fork = match kind {
            ForkKind::Data => &entry.data_fork,
            ForkKind::Resource => &entry.resource_fork,
        };
        let extents = resolve_extents(
            self.bytes,
            self.header.block_size,
            fork,
            self.extents.as_ref(),
            entry.cnid,
            kind.record_type(),
        )?;
        read_fork_range(self.bytes, self.header.block_size, &extents, offset, len)
    }

    /// The file contents, transparently decoded when the file is decmpfs
    /// compressed, otherwise the data fork. A decmpfs file whose payload
    /// cannot be decoded (unknown compression type, corrupt chunks)
    /// returns `None`, never the raw compressed fork bytes.
    pub fn read_contents(&self, entry: &Entry) -> Option<Vec<u8>> {
        if !entry.is_dir
            && let Some(decmpfs) = self.decmpfs(entry)
        {
            return decmpfs.data;
        }
        self.read_file(entry)
    }

    /// Every extended attribute, in B-tree order.
    pub fn attributes(&self) -> &[Attribute] {
        &self.attribute_records
    }

    /// The attribute named `name` of `entry`, such as `com.apple.decmpfs`.
    pub fn attribute(&self, entry: &Entry, name: &str) -> Option<&Attribute> {
        self.attribute_records
            .iter()
            .find(|attribute| attribute.cnid == entry.cnid && attribute.name == name)
    }

    /// The decmpfs compression header of `entry`, with decoded data when the
    /// compression type maps to an available decoder. For a hard link the
    /// attribute may be recorded under the indirect node's CNID, so both
    /// are consulted.
    pub fn decmpfs(&self, entry: &Entry) -> Option<Decmpfs> {
        let (compression_type, uncompressed_size, inline) = self.decmpfs_header(entry)?;
        let data = self.decode_decmpfs(entry, compression_type, uncompressed_size, inline);
        Some(Decmpfs {
            compression_type,
            uncompressed_size,
            data,
        })
    }

    /// The decmpfs compression type of `entry`'s contents, when the entry
    /// carries a decmpfs header. Extraction uses this to tell compression
    /// storage in the resource fork (type 4) from a genuine resource fork.
    pub fn decmpfs_compression_type(&self, entry: &Entry) -> Option<u32> {
        self.decmpfs_header(entry)
            .map(|(compression_type, _, _)| compression_type)
    }

    /// The decmpfs header fields of `entry`: compression type, uncompressed
    /// size and the attribute bytes after the fixed header.
    fn decmpfs_header(&self, entry: &Entry) -> Option<(u32, u64, &[u8])> {
        let resolved = self.resolve_hard_link(entry);
        let attribute = self
            .attribute(entry, DECMPFS_ATTRIBUTE)
            .or_else(|| self.attribute(resolved, DECMPFS_ATTRIBUTE))?;
        parse_decmpfs_header(attribute.data.as_deref()?)
    }

    /// The entry whose forks hold `entry`'s contents: the indirect node
    /// (`iNode<inode>` in the private data directory) for a hard link,
    /// followed through any chain, or `entry` itself for an ordinary file
    /// or a link whose target is missing.
    fn resolve_hard_link<'b>(&'b self, entry: &'b Entry) -> &'b Entry {
        let mut current = entry;
        for _ in 0..16 {
            let Some(inode) = current.hard_link_inode else {
                break;
            };
            let Some(target) = self.indirect_node(inode) else {
                break;
            };
            if target.cnid == current.cnid && target.path == current.path {
                break;
            }
            current = target;
        }
        current
    }

    fn decode_decmpfs(
        &self,
        entry: &Entry,
        compression_type: u32,
        size: u64,
        inline: &[u8],
    ) -> Option<Vec<u8>> {
        if size > MAX_DECOMPRESSED_SIZE {
            return None;
        }
        let limit = usize::try_from(size).ok()?;
        let (compression, payload) = match compression_type {
            // Stored: the attribute already holds the contents.
            1 => return Some(inline.get(..limit.min(inline.len()))?.to_vec()),
            // zlib in the attribute.
            3 => (crate::compress::Compression::Zlib, inline.to_vec()),
            // zlib chunks in the resource fork (chunk table format).
            4 => {
                let resolved = self.resolve_hard_link(entry);
                let resource = self
                    .read_fork(
                        resolved,
                        ForkKind::Resource,
                        0,
                        resolved.resource_fork.logical_size,
                    )
                    .ok()?;
                return Self::decode_type4(&resource, limit);
            }
            // LZVN stream in the attribute.
            7 => return Self::decode_lzvn_chunk(inline, limit),
            // LZVN chunks in the resource fork (offsets table format).
            8 => {
                let resolved = self.resolve_hard_link(entry);
                let resource = self
                    .read_fork(
                        resolved,
                        ForkKind::Resource,
                        0,
                        resolved.resource_fork.logical_size,
                    )
                    .ok()?;
                return Self::decode_type8(&resource, limit);
            }
            _ => return None,
        };
        crate::compress::decompress_as(compression, &payload, limit).ok()
    }

    /// Decode decmpfs type 4: zlib-compressed 64 KiB chunks in the
    /// resource fork. On disk the fork is a resource-fork image (256-byte
    /// header, a big-endian length, then the content); the content starts
    /// with a little-endian chunk count and (offset, size) pairs, offsets
    /// from the content start, each block a zlib stream or `0xFF` plus
    /// raw bytes when compression did not shrink it. A fork holding one
    /// plain zlib stream (no table) is still accepted.
    pub(crate) fn decode_type4(resource: &[u8], limit: usize) -> Option<Vec<u8>> {
        let content = Self::decmpfs_fork_content(resource)?;
        let le_u32 = |offset: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                content.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        let count = le_u32(0)? as usize;
        let table_bytes = 4usize.checked_add(count.checked_mul(8)?)?;
        let table_ok = count > 0
            && count <= limit.max(1)
            && table_bytes <= content.len()
            && le_u32(4) == Some(u32::try_from(table_bytes).ok().unwrap_or(u32::MAX));
        if table_ok {
            let mut out = Vec::with_capacity(limit);
            for index in 0..count {
                let offset = le_u32(4 + index * 8)? as usize;
                let size = le_u32(8 + index * 8)? as usize;
                let block = content.get(offset..offset.checked_add(size)?)?;
                if block.first() == Some(&0xFF) {
                    out.extend_from_slice(&block[1..]);
                } else {
                    let chunk = crate::compress::decompress_as(
                        crate::compress::Compression::Zlib,
                        block,
                        65536,
                    )
                    .ok()?;
                    out.extend_from_slice(&chunk);
                }
                if out.len() > limit {
                    return None;
                }
            }
            return (out.len() == limit).then_some(out);
        }
        let payload = if content.len() >= 16
            && (u32_at(content, 0) == Some(DECMPFS_MAGIC) || content.starts_with(b"fpmc"))
        {
            &content[16..]
        } else {
            content
        };
        crate::compress::decompress_as(crate::compress::Compression::Zlib, payload, limit).ok()
    }

    /// The chunk-table content of a decmpfs resource fork: the bytes after
    /// a resource-fork image header (256-byte header, big-endian length)
    /// when one is present, else the fork bytes themselves.
    fn decmpfs_fork_content(resource: &[u8]) -> Option<&[u8]> {
        if resource.len() >= 260 && u32_at(resource, 0) == Some(256) {
            let len = u32_at(resource, 256)? as usize;
            resource.get(260..260 + len)
        } else {
            Some(resource)
        }
    }

    /// Decode decmpfs type 8: LZVN 64 KiB chunks in the resource fork,
    /// under a plain offsets table (little-endian offsets of every chunk
    /// and of the end, from the content start). Each chunk is an LZVN
    /// stream or `0x06` plus raw bytes.
    fn decode_type8(resource: &[u8], limit: usize) -> Option<Vec<u8>> {
        let content = Self::decmpfs_fork_content(resource)?;
        let le_u32 = |offset: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                content.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        let first = le_u32(0)? as usize;
        if first == 0 || first % 4 != 0 {
            return None;
        }
        let count = first / 4 - 1;
        if count == 0 || count > limit / 65536 + 1 || first > content.len() {
            return None;
        }
        let mut offsets = Vec::with_capacity(count + 1);
        for index in 0..=count {
            offsets.push(le_u32(index * 4)? as usize);
        }
        if offsets[0] != first || offsets.windows(2).any(|pair| pair[1] < pair[0]) {
            return None;
        }
        let mut out = Vec::new();
        for chunk in offsets.windows(2) {
            let block = content.get(chunk[0]..chunk[1])?;
            let expected = (limit - out.len()).min(65536);
            out.extend_from_slice(&Self::decode_lzvn_chunk(block, expected)?);
            if out.len() > limit {
                return None;
            }
        }
        (out.len() == limit).then_some(out)
    }

    /// Decode one LZVN chunk of `expected` bytes: a `0x06` marker plus
    /// raw bytes when compression did not shrink the chunk, else an LZVN
    /// stream (Apple's `lzvn_decode_base` opcode table).
    fn decode_lzvn_chunk(data: &[u8], expected: usize) -> Option<Vec<u8>> {
        if expected > 0 && data.first() == Some(&0x06) && data.len() - 1 == expected {
            return Some(data[1..].to_vec());
        }
        let decoded = Self::decode_lzvn(data, expected)?;
        (decoded.len() == expected).then_some(decoded)
    }

    /// Decode an LZVN stream (Apple `lzvn_decode_base.c` semantics):
    /// literal/match opcodes with a carried previous distance, `0x06`
    /// end-of-stream (8 bytes), `0x0E`/`0x16` no-ops, and the undefined
    /// ranges refused. Output is capped at `limit`; a stream that ends
    /// without its marker or overruns the cap is `None`.
    fn decode_lzvn(data: &[u8], limit: usize) -> Option<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut distance = 0usize;
        let mut src = 0usize;
        loop {
            let op = *data.get(src)?;
            let byte = |at: usize| data.get(src + at).copied();
            // (header bytes, literal length, match length, match distance)
            let (header, literal, matched, at) = match op {
                0x06 => {
                    // End of stream: the marker is 8 bytes in total.
                    if data.len().saturating_sub(src) < 8 {
                        return None;
                    }
                    return Some(out);
                }
                0x0E | 0x16 => {
                    src += 1;
                    continue;
                }
                0x1E | 0x26 | 0x2E | 0x36 | 0x3E | 0x70..=0x7F | 0xD0..=0xDF => return None,
                0xE0 => (2, usize::from(byte(1)?) + 16, 0, distance),
                0xE1..=0xEF => (1, usize::from(op & 0x0F), 0, distance),
                0xF0 => (2, 0, usize::from(byte(1)?) + 16, distance),
                0xF1..=0xFF => (1, 0, usize::from(op & 0x0F), distance),
                0xA0..=0xBF => {
                    let word = usize::from(byte(1)?) | (usize::from(byte(2)?) << 8);
                    let literal = usize::from((op >> 3) & 0x3);
                    let matched = (((usize::from(op & 0x7)) << 2) | (word & 0x3)) + 3;
                    (3, literal, matched, word >> 2)
                }
                _ => {
                    let literal = usize::from(op >> 6);
                    let matched = usize::from((op >> 3) & 0x7) + 3;
                    match op & 0x7 {
                        7 => (
                            3,
                            literal,
                            matched,
                            usize::from(byte(1)?) | (usize::from(byte(2)?) << 8),
                        ),
                        6 => (1, literal, matched, distance),
                        high => (
                            2,
                            literal,
                            matched,
                            (usize::from(high) << 8) | usize::from(byte(1)?),
                        ),
                    }
                }
            };
            let body = src.checked_add(header)?;
            // The literal and the first byte of the next instruction must
            // both fit: a stream ending here was cut short.
            if data.len() <= body.checked_add(literal)? {
                return None;
            }
            if out.len().checked_add(literal)?.checked_add(matched)? > limit {
                return None;
            }
            out.extend_from_slice(data.get(body..body + literal)?);
            src = body + literal;
            if matched > 0 {
                if at == 0 || at > out.len() {
                    return None;
                }
                for _ in 0..matched {
                    let copied = out[out.len() - at];
                    out.push(copied);
                }
                distance = at;
            }
        }
    }

    /// The indirect node a hard link points to, resolved by inode number in
    /// the private data directory. `None` for ordinary entries or when the
    /// target is missing.
    pub fn hard_link_target(&self, entry: &Entry) -> Option<&Entry> {
        self.indirect_node(entry.hard_link_inode?)
    }

    /// Every entry that is a hard link to `inode`.
    pub fn hard_links(&self, inode: u32) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|entry| entry.hard_link_inode == Some(inode))
            .collect()
    }

    fn indirect_node(&self, inode: u32) -> Option<&Entry> {
        let file_name = format!("iNode{inode}");
        let dir_name = format!("dir_{inode}");
        self.entries.iter().find(|entry| {
            (entry.name == file_name || entry.name == dir_name) && in_private_data_dir(&entry.path)
        })
    }

    /// The allocation bitmap, one bit per allocation block with the high bit
    /// of each byte first. `None` when the volume has no allocation file or
    /// it cannot be read.
    pub fn allocation_bitmap(&self) -> Option<Vec<u8>> {
        let fork = &self.header.allocation_file;
        if fork.logical_size == 0 {
            return None;
        }
        let needed = u64::from(self.header.total_blocks).div_ceil(8);
        let len = needed.min(fork.logical_size).min(MAX_BITMAP_BYTES as u64);
        let extents = resolve_extents(
            self.bytes,
            self.header.block_size,
            fork,
            self.extents.as_ref(),
            ALLOCATION_CNID,
            DATA_FORK,
        )
        .ok()?;
        read_fork_range(self.bytes, self.header.block_size, &extents, 0, len).ok()
    }

    /// Whether allocation block `block` is marked allocated in the bitmap.
    /// `None` when `block` is out of range or the bitmap is unreadable.
    pub fn is_block_allocated(&self, block: u32) -> Option<bool> {
        if block >= self.header.total_blocks {
            return None;
        }
        block_is_allocated(&self.allocation_bitmap()?, block)
    }

    /// Contiguous runs of free allocation blocks as (first block, count).
    pub fn free_block_ranges(&self) -> Vec<(u32, u32)> {
        let Some(bitmap) = self.allocation_bitmap() else {
            return Vec::new();
        };
        // Blocks past the bitmap are unknown and treated as allocated.
        let blocks = u64::from(self.header.total_blocks).min(bitmap.len() as u64 * 8) as u32;
        let mut ranges = Vec::new();
        let mut start = None;
        for block in 0..blocks {
            let allocated = block_is_allocated(&bitmap, block).unwrap_or(true);
            if allocated {
                if let Some(start) = start.take() {
                    ranges.push((start, block - start));
                    if ranges.len() >= MAX_FREE_RANGES {
                        return ranges;
                    }
                }
            } else if start.is_none() {
                start = Some(block);
            }
        }
        if let Some(start) = start {
            ranges.push((start, blocks - start));
        }
        ranges
    }

    /// The journal described by the volume header's journal info block.
    pub fn journal_info(&self) -> Option<JournalInfo> {
        if self.header.journal_info_block == 0 {
            return None;
        }
        let base = u64::from(self.header.journal_info_block)
            .checked_mul(u64::from(self.header.block_size))?;
        let info = slice_u64(self.bytes, base, 52).ok()?;
        let flags = u32_at(info, 0)?;
        let offset = u64_at(info, 36)?;
        let size = u64_at(info, 44)?;
        Some(JournalInfo {
            info_block: self.header.journal_info_block,
            flags,
            offset,
            size,
            header_magic: journal_header_magic(self.bytes, offset),
        })
    }

    /// The journal header, when the volume has a readable in-filesystem
    /// journal.
    ///
    /// The header is normally the first journal block; a layout with it 12
    /// sectors in is recognized too.
    pub fn journal_header(&self) -> Option<JournalHeader> {
        let info = self.journal_info()?;
        let available = (self.bytes.len() as u64).checked_sub(info.offset)?;
        let size = info.size.min(available);
        let (_, raw) = journal_header_bytes(self.bytes, info.offset, size)?;
        JournalHeader::parse(&raw).ok()
    }

    /// Replay the committed transactions of the volume's journal over the
    /// image in memory and report what would be applied.
    ///
    /// The walk stops at the first corrupt or incomplete transaction, so the
    /// report covers exactly the transactions a mount would trust. A corrupt
    /// journal is reported through [`JournalReplay::warnings`], never an
    /// error.
    pub fn replay_journal(&self) -> JournalReplay {
        self.replay_writes().0
    }

    /// The volume image with the journal replayed, re-parsed to prove the
    /// result is still a readable HFS+ volume.
    ///
    /// Returns `None` when the replayed image does not parse. With no journal
    /// to replay this is the unchanged image.
    pub fn replayed_image(&self) -> Option<Vec<u8>> {
        let (_, writes) = self.replay_writes();
        let mut image = self.bytes.to_vec();
        for write in &writes {
            let end = write.offset.checked_add(write.data.len())?;
            image
                .get_mut(write.offset..end)?
                .copy_from_slice(&write.data);
        }
        HfsPlus::parse(&image).ok()?;
        Some(image)
    }

    /// Walk the journal from its header's start to its end and collect the
    /// block writes of every committed transaction.
    fn replay_writes(&self) -> (JournalReplay, Vec<JournalWrite>) {
        let mut replay = JournalReplay::default();
        let mut writes = Vec::new();
        if self.header.journal_info_block == 0 {
            return (replay, writes);
        }
        let Some(info) = self.journal_info() else {
            push_warning(
                &mut replay.warnings,
                "the journal info block is outside the image".to_string(),
            );
            return (replay, writes);
        };
        if info.flags & 2 != 0 {
            push_warning(
                &mut replay.warnings,
                "the journal is on another device and cannot be replayed".to_string(),
            );
            return (replay, writes);
        }
        if info.flags & 4 != 0 {
            push_warning(
                &mut replay.warnings,
                "the journal is marked for initialization".to_string(),
            );
            return (replay, writes);
        }
        let image_len = self.bytes.len() as u64;
        if info.offset == 0 || info.size == 0 || info.offset >= image_len {
            push_warning(
                &mut replay.warnings,
                format!(
                    "journal at offset {} size {} is outside the image",
                    info.offset, info.size
                ),
            );
            return (replay, writes);
        }
        let available = image_len - info.offset;
        let mut journal_size = info.size;
        if journal_size > available {
            push_warning(
                &mut replay.warnings,
                format!(
                    "journal is truncated from {} to {available} bytes by the image",
                    info.size
                ),
            );
            journal_size = available;
        }
        if journal_size > MAX_JOURNAL_SIZE {
            push_warning(
                &mut replay.warnings,
                format!("journal size {journal_size} exceeds the {MAX_JOURNAL_SIZE}-byte cap"),
            );
            journal_size = MAX_JOURNAL_SIZE;
        }
        if journal_size < 1024 {
            push_warning(
                &mut replay.warnings,
                format!("journal size {journal_size} is too small"),
            );
            return (replay, writes);
        }
        let Some((header_offset, raw)) =
            journal_header_bytes(self.bytes, info.offset, journal_size)
        else {
            push_warning(
                &mut replay.warnings,
                "no journal header magic was found".to_string(),
            );
            return (replay, writes);
        };
        let header = match JournalHeader::parse(&raw) {
            Ok(header) => header,
            Err(reason) => {
                push_warning(
                    &mut replay.warnings,
                    format!("journal header at offset {header_offset}: {reason}"),
                );
                return (replay, writes);
            }
        };
        replay.present = true;
        if !header.checksum_valid {
            if header.magic == OLD_JOURNAL_HEADER_MAGIC {
                push_warning(
                    &mut replay.warnings,
                    "pre-JNLx (JHDR) journal header carries no checksum to verify".to_string(),
                );
            } else {
                push_warning(
                    &mut replay.warnings,
                    "journal header checksum does not match".to_string(),
                );
            }
        }
        if header.size != info.size {
            push_warning(
                &mut replay.warnings,
                format!(
                    "journal header size {} differs from the journal info block's {}",
                    header.size, info.size
                ),
            );
        }
        let buffer_size = header.size.min(journal_size);
        let jhdr_size = u64::from(header.jhdr_size);
        if buffer_size <= jhdr_size {
            push_warning(
                &mut replay.warnings,
                "journal has no buffer after its header block".to_string(),
            );
            return (replay, writes);
        }
        replay.dirty = header.is_dirty();
        if !replay.dirty {
            return (replay, writes);
        }
        let start = header.normalized_start();
        let end = header.normalized_end();
        if start < jhdr_size || start >= buffer_size || end < jhdr_size || end > buffer_size {
            push_warning(
                &mut replay.warnings,
                format!("journal start {start} or end {end} is outside the buffer"),
            );
            return (replay, writes);
        }
        let buffer = JournalBuffer {
            image: self.bytes,
            base: info.offset,
            size: buffer_size,
            jhdr_size,
        };
        let (transactions, skipped) = collect_journal_transactions(
            &buffer,
            header.endian,
            u64::from(header.blhdr_size),
            start,
            end,
            &mut replay.warnings,
        );
        replay.skipped_transactions = skipped;
        let mut bytes = 0u64;
        for transaction in transactions {
            if replay.transactions >= MAX_REPLAY_TRANSACTIONS {
                push_warning(
                    &mut replay.warnings,
                    format!("replay stopped at the {MAX_REPLAY_TRANSACTIONS}-transaction cap"),
                );
                break;
            }
            if bytes.saturating_add(transaction.bytes) > MAX_REPLAY_BYTES {
                push_warning(
                    &mut replay.warnings,
                    format!("replay stopped at the {MAX_REPLAY_BYTES}-byte cap"),
                );
                break;
            }
            bytes += transaction.bytes;
            replay.transactions += 1;
            replay.blocks_replayed += transaction.writes.len();
            writes.extend(transaction.writes);
        }
        replay.bytes = bytes;
        (replay, writes)
    }

    fn collect_entries(&self) -> Result<Vec<Entry>, HfsPlusError> {
        let mut raw = Vec::new();
        self.catalog
            .walk(self.bytes, self.header.block_size, &mut |key, record| {
                if raw.len() >= MAX_ENTRIES {
                    return Ok(false);
                }
                let Ok((parent, name)) = parse_catalog_key(key) else {
                    return Ok(true);
                };
                let Ok(Some(record)) = parse_catalog_record(record) else {
                    return Ok(true);
                };
                raw.push(RawCatalogEntry {
                    parent,
                    name,
                    record,
                });
                Ok(true)
            })?;
        Ok(build_entries(&raw))
    }

    fn collect_attributes(&self) -> Result<Vec<Attribute>, HfsPlusError> {
        let Some(tree) = self.attributes.as_ref() else {
            return Ok(Vec::new());
        };
        let mut raw = Vec::new();
        tree.walk(self.bytes, self.header.block_size, &mut |key, record| {
            if raw.len() >= MAX_ATTRIBUTES {
                return Ok(false);
            }
            if let Some(attribute) = parse_attribute(key, record) {
                raw.push(attribute);
            }
            Ok(true)
        })?;
        let mut attributes = Vec::new();
        for merged in merge_attributes(&raw) {
            let data = if let Some(inline) = merged.inline {
                Some(inline)
            } else if merged.fork.is_some() && merged.size <= MAX_ATTRIBUTE_DATA {
                read_fork_range(
                    self.bytes,
                    self.header.block_size,
                    &merged.extents,
                    0,
                    merged.size,
                )
                .ok()
            } else {
                None
            };
            attributes.push(Attribute {
                cnid: merged.cnid,
                name: merged.name,
                record_type: merged.record_type,
                size: merged.size,
                data,
            });
        }
        Ok(attributes)
    }

    fn recover_deleted(&self) -> Vec<Entry> {
        let case_sensitive = self.is_case_sensitive();
        let mut live_paths = HashSet::new();
        let mut live_cnids = HashSet::new();
        let mut directories: HashMap<u32, String> = HashMap::new();
        directories.insert(ROOT_CNID, "/".to_string());
        for entry in &self.entries {
            live_paths.insert(path_key(&entry.path, case_sensitive));
            live_cnids.insert(entry.cnid);
            if entry.is_dir {
                directories
                    .entry(entry.cnid)
                    .or_insert_with(|| entry.path.clone());
            }
        }

        // Collect stale catalog and thread records from every leaf and
        // index node's free space (holes between live records, the tail,
        // and freed nodes the leaf chain no longer reaches), then resolve
        // paths through deleted folders as well as live ones.
        let reachable = self
            .catalog
            .reachable_nodes(self.bytes, self.header.block_size);
        let mut candidates: Vec<DeletedCandidate> = Vec::new();
        let mut threads: Vec<DeletedThreadCandidate> = Vec::new();
        let node_limit = self.catalog.info.total_nodes.min(MAX_BTREE_NODES as u32);
        'nodes: for node_index in 0..node_limit {
            if candidates.len() + threads.len() >= MAX_RECOVERED {
                break;
            }
            let Ok(node) = self
                .catalog
                .read_node(self.bytes, self.header.block_size, node_index)
            else {
                continue;
            };
            let kind = node.get(8).copied().unwrap_or(0);
            if kind != NODE_LEAF && kind != NODE_INDEX {
                continue;
            }
            let is_reachable = reachable
                .as_ref()
                .map(|set| set.contains(&node_index))
                .unwrap_or(true);
            for (start, end) in scan_regions(&node, is_reachable, RecordLayout::Catalog) {
                let region = &node[start..end];
                let mut index = 0;
                while index + 2 <= region.len() {
                    if candidates.len() + threads.len() >= MAX_RECOVERED {
                        break 'nodes;
                    }
                    if let Some(candidate) = deleted_candidate(region, index) {
                        index += candidate.length.max(1);
                        candidates.push(candidate);
                        continue;
                    }
                    if let Some(thread) = deleted_thread_candidate(region, index) {
                        index += thread.length.max(1);
                        // Only folder threads reconstruct a parent path;
                        // file threads are skipped over, not stored.
                        if thread.is_folder {
                            threads.push(thread);
                        }
                        continue;
                    }
                    index += 1;
                }
            }
        }

        // Folder paths from deleted folder records first, then from
        // deleted folder thread records for folders whose own record is
        // gone. Resolve to a fixpoint so nested deleted folders and
        // out-of-order candidates resolve regardless of scan order.
        let mut folder_sources: HashMap<u32, (u32, String)> = HashMap::new();
        let mut candidate_folder_cnids = HashSet::new();
        for candidate in &candidates {
            if candidate.record.is_dir() {
                candidate_folder_cnids.insert(candidate.record.cnid());
                folder_sources
                    .entry(candidate.record.cnid())
                    .or_insert_with(|| (candidate.parent, candidate.name.clone()));
            }
        }
        let mut thread_folders: HashMap<u32, (u32, String)> = HashMap::new();
        for thread in &threads {
            if thread.is_folder {
                thread_folders
                    .entry(thread.cnid)
                    .or_insert_with(|| (thread.parent, thread.name.clone()));
            }
        }
        for (cnid, source) in &thread_folders {
            folder_sources
                .entry(*cnid)
                .or_insert_with(|| source.clone());
        }
        loop {
            let mut changed = false;
            for (cnid, (parent, name)) in &folder_sources {
                if directories.contains_key(cnid) {
                    continue;
                }
                if let Some(parent_path) = directories.get(parent) {
                    directories.insert(*cnid, join_path(parent_path, name));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let mut recovered = Vec::new();
        let mut seen = HashSet::new();
        for candidate in candidates {
            if recovered.len() >= MAX_RECOVERED {
                break;
            }
            let Some(parent_path) = directories.get(&candidate.parent) else {
                continue;
            };
            let path = join_path(parent_path, &candidate.name);
            if path.len() > MAX_PATH_LENGTH {
                continue;
            }
            let key = path_key(&path, case_sensitive);
            if live_paths.contains(&key) || !seen.insert(key) {
                continue;
            }
            recovered.push(entry_from_record(
                path,
                candidate.name,
                &candidate.record,
                true,
            ));
        }

        // A deleted folder known only from its thread record still
        // recovers as a folder entry with a zeroed record.
        let mut thread_folder_list: Vec<(u32, (u32, String))> =
            thread_folders.into_iter().collect();
        thread_folder_list.sort_by_key(|(cnid, _)| *cnid);
        for (cnid, (parent, name)) in thread_folder_list {
            if recovered.len() >= MAX_RECOVERED {
                break;
            }
            if candidate_folder_cnids.contains(&cnid) || live_cnids.contains(&cnid) {
                continue;
            }
            let Some(parent_path) = directories.get(&parent) else {
                continue;
            };
            let path = join_path(parent_path, &name);
            if path.len() > MAX_PATH_LENGTH {
                continue;
            }
            let key = path_key(&path, case_sensitive);
            if live_paths.contains(&key) || !seen.insert(key) {
                continue;
            }
            recovered.push(Entry {
                path,
                name,
                is_dir: true,
                size: 0,
                cnid,
                created: 0,
                modified: 0,
                flags: 0,
                owner_id: 0,
                group_id: 0,
                file_mode: 0,
                special: 0,
                hard_link_inode: None,
                deleted: true,
                data_fork: ForkData::default(),
                resource_fork: ForkData::default(),
            });
        }
        recovered
    }
}

fn normalize_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// A comparison key for a path or name.
///
/// HFS+ swaps ':' and '/' in stored names, so both map to '/'. Precomposed
/// Latin-1 characters are split into base and combining mark, matching the
/// decomposed names HFS+ stores, and case is folded unless the volume is
/// case-sensitive. This is a best-effort version of Apple's folding, not a
/// full Unicode normalization.
fn path_key(path: &str, case_sensitive: bool) -> String {
    let mut key = String::with_capacity(path.len());
    for ch in path.chars() {
        let ch = if ch == ':' { '/' } else { ch };
        let (base, mark) = decompose_latin(ch);
        if case_sensitive {
            key.push(base);
        } else {
            key.extend(base.to_lowercase());
        }
        if let Some(mark) = mark {
            key.push(mark);
        }
    }
    key
}

/// Split a precomposed Latin-1 character into its base and combining mark.
fn decompose_latin(ch: char) -> (char, Option<char>) {
    const MARKS: &[(char, char, char)] = &[
        ('À', 'A', '\u{300}'),
        ('Á', 'A', '\u{301}'),
        ('Â', 'A', '\u{302}'),
        ('Ã', 'A', '\u{303}'),
        ('Ä', 'A', '\u{308}'),
        ('Å', 'A', '\u{30A}'),
        ('Ç', 'C', '\u{327}'),
        ('È', 'E', '\u{300}'),
        ('É', 'E', '\u{301}'),
        ('Ê', 'E', '\u{302}'),
        ('Ë', 'E', '\u{308}'),
        ('Ì', 'I', '\u{300}'),
        ('Í', 'I', '\u{301}'),
        ('Î', 'I', '\u{302}'),
        ('Ï', 'I', '\u{308}'),
        ('Ñ', 'N', '\u{303}'),
        ('Ò', 'O', '\u{300}'),
        ('Ó', 'O', '\u{301}'),
        ('Ô', 'O', '\u{302}'),
        ('Õ', 'O', '\u{303}'),
        ('Ö', 'O', '\u{308}'),
        ('Ù', 'U', '\u{300}'),
        ('Ú', 'U', '\u{301}'),
        ('Û', 'U', '\u{302}'),
        ('Ü', 'U', '\u{308}'),
        ('Ý', 'Y', '\u{301}'),
        ('à', 'a', '\u{300}'),
        ('á', 'a', '\u{301}'),
        ('â', 'a', '\u{302}'),
        ('ã', 'a', '\u{303}'),
        ('ä', 'a', '\u{308}'),
        ('å', 'a', '\u{30A}'),
        ('ç', 'c', '\u{327}'),
        ('è', 'e', '\u{300}'),
        ('é', 'e', '\u{301}'),
        ('ê', 'e', '\u{302}'),
        ('ë', 'e', '\u{308}'),
        ('ì', 'i', '\u{300}'),
        ('í', 'i', '\u{301}'),
        ('î', 'i', '\u{302}'),
        ('ï', 'i', '\u{308}'),
        ('ñ', 'n', '\u{303}'),
        ('ò', 'o', '\u{300}'),
        ('ó', 'o', '\u{301}'),
        ('ô', 'o', '\u{302}'),
        ('õ', 'o', '\u{303}'),
        ('ö', 'o', '\u{308}'),
        ('ù', 'u', '\u{300}'),
        ('ú', 'u', '\u{301}'),
        ('û', 'u', '\u{302}'),
        ('ü', 'u', '\u{308}'),
        ('ý', 'y', '\u{301}'),
        ('ÿ', 'y', '\u{308}'),
    ];
    for &(composed, base, mark) in MARKS {
        if composed == ch {
            return (base, Some(mark));
        }
    }
    (ch, None)
}

fn build_entries(raw: &[RawCatalogEntry]) -> Vec<Entry> {
    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    for (index, entry) in raw.iter().enumerate() {
        children.entry(entry.parent).or_default().push(index);
    }

    let root_record = raw
        .iter()
        .find(|entry| entry.record.is_dir() && entry.record.cnid() == ROOT_CNID);
    let root = match root_record {
        Some(entry) => Entry {
            path: "/".to_string(),
            name: "/".to_string(),
            is_dir: true,
            size: 0,
            cnid: ROOT_CNID,
            created: entry.record.created,
            modified: entry.record.modified,
            flags: entry.record.flags,
            owner_id: entry.record.permissions.owner_id,
            group_id: entry.record.permissions.group_id,
            file_mode: entry.record.permissions.file_mode,
            special: entry.record.special,
            hard_link_inode: None,
            deleted: false,
            data_fork: ForkData::default(),
            resource_fork: ForkData::default(),
        },
        None => Entry {
            path: "/".to_string(),
            name: "/".to_string(),
            is_dir: true,
            size: 0,
            cnid: ROOT_CNID,
            created: 0,
            modified: 0,
            flags: 0,
            owner_id: 0,
            group_id: 0,
            file_mode: 0,
            special: 0,
            hard_link_inode: None,
            deleted: false,
            data_fork: ForkData::default(),
            resource_fork: ForkData::default(),
        },
    };

    // Indirect nodes of hard links, by inode number: `iNode<inode>` files
    // and `dir_<inode>` folders in either private-data folder (file
    // inodes are recorded under "HFS+ Private Data", directory links
    // under ".HFS+ Private Directory Data", in the Lehni fixture). A
    // directory hard link appears in a snapshot as a file record pointing
    // at a `dir_` folder, so traversal follows it and lists the folder's
    // children under the link's path.
    let mut folder_names: HashMap<u32, &str> = HashMap::new();
    for raw_entry in raw {
        if raw_entry.record.is_dir() {
            folder_names
                .entry(raw_entry.record.cnid())
                .or_insert(raw_entry.name.as_str());
        }
    }
    let mut inode_targets: HashMap<u32, (u32, bool, u64)> = HashMap::new();
    for raw_entry in raw {
        let private_parent = folder_names.get(&raw_entry.parent).is_some_and(|name| {
            *name == ".HFS+ Private Directory Data" || *name == "HFS+ Private Data"
        });
        if !private_parent {
            continue;
        }
        let inode = raw_entry
            .name
            .strip_prefix("iNode")
            .or_else(|| raw_entry.name.strip_prefix("dir_"))
            .and_then(|digits| digits.parse::<u32>().ok());
        if let Some(inode) = inode {
            let size = match &raw_entry.record.kind {
                CatalogKind::File { data_fork, .. } => data_fork.logical_size,
                CatalogKind::Folder { .. } => 0,
            };
            inode_targets.insert(
                inode,
                (raw_entry.record.cnid(), raw_entry.record.is_dir(), size),
            );
        }
    }

    let mut entries = Vec::new();
    entries.push(root);
    let mut queue = VecDeque::new();
    queue.push_back((ROOT_CNID, "/".to_string(), 0usize));
    // Keyed by (CNID, path), not CNID alone: Time Machine directory hard
    // links give one folder CNID a second catalog entry under another
    // snapshot path, and its children belong under both paths.
    let mut visited_dirs: HashSet<(u32, String)> = HashSet::new();
    visited_dirs.insert((ROOT_CNID, "/".to_string()));

    while let Some((parent, parent_path, depth)) = queue.pop_front() {
        if depth >= MAX_DIRECTORY_DEPTH {
            continue;
        }
        let Some(indices) = children.get(&parent) else {
            continue;
        };
        for &index in indices {
            if entries.len() >= MAX_ENTRIES {
                return entries;
            }
            let raw_entry = &raw[index];
            if raw_entry.name.is_empty() {
                continue;
            }
            let path = join_path(&parent_path, &raw_entry.name);
            if path.len() > MAX_PATH_LENGTH {
                continue;
            }
            let record = &raw_entry.record;
            let mut entry = entry_from_record(path.clone(), raw_entry.name.clone(), record, false);
            let mut child_cnid = entry.cnid;
            let mut is_dir = entry.is_dir;
            // A directory hard link (a file record whose indirect node is
            // a `dir_` folder) lists and traverses as a directory.
            if !is_dir
                && let Some(inode) = entry.hard_link_inode
                && let Some(&(target_cnid, true, _)) = inode_targets.get(&inode)
            {
                entry.is_dir = true;
                entry.size = 0;
                is_dir = true;
                child_cnid = target_cnid;
            }
            entries.push(entry);
            if is_dir && visited_dirs.insert((child_cnid, path.clone())) {
                queue.push_back((child_cnid, path, depth + 1));
            }
        }
    }
    // A hard link's own data fork is empty on disk; its apparent size is
    // the indirect node's, so listings and sizes match what extraction
    // (which reads through the link) delivers.
    for entry in &mut entries {
        if !entry.is_dir
            && let Some(inode) = entry.hard_link_inode
            && let Some(&(_, false, size)) = inode_targets.get(&inode)
        {
            entry.size = size;
        }
    }
    entries
}

/// Parse a decmpfs attribute header: compression type, uncompressed size
/// and the bytes after the fixed header. macOS writes the header in
/// native (little) endian — the magic reads `fpmc` — while synthesised
/// attributes may carry it big-endian (`cmpf`); both field orders are
/// accepted. Shared with the volume layer, which reads the same header
/// from APFS `com.apple.decmpfs` extended attributes.
pub fn parse_decmpfs_header(data: &[u8]) -> Option<(u32, u64, &[u8])> {
    if data.len() < 16 {
        return None;
    }
    let little_endian = if data.starts_with(b"fpmc") {
        true
    } else if u32_at(data, 0) == Some(DECMPFS_MAGIC) {
        false
    } else {
        return None;
    };
    let field = |offset: usize, len: usize| -> Option<u64> {
        let bytes = data.get(offset..offset + len)?;
        let mut value = 0u64;
        if little_endian {
            for (index, byte) in bytes.iter().enumerate() {
                value |= u64::from(*byte) << (8 * index);
            }
        } else {
            for byte in bytes {
                value = (value << 8) | u64::from(*byte);
            }
        }
        Some(value)
    };
    Some((u32::try_from(field(4, 4)?).ok()?, field(8, 8)?, &data[16..]))
}

fn join_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

fn entry_from_record(path: String, name: String, record: &CatalogRecord, deleted: bool) -> Entry {
    let (cnid, is_dir, data_fork, resource_fork) = match &record.kind {
        CatalogKind::Folder { cnid } => (*cnid, true, ForkData::default(), ForkData::default()),
        CatalogKind::File {
            cnid,
            data_fork,
            resource_fork,
        } => (*cnid, false, data_fork.clone(), resource_fork.clone()),
    };
    let size = if is_dir { 0 } else { data_fork.logical_size };
    Entry {
        path,
        name,
        is_dir,
        size,
        cnid,
        created: record.created,
        modified: record.modified,
        flags: record.flags,
        owner_id: record.permissions.owner_id,
        group_id: record.permissions.group_id,
        file_mode: record.permissions.file_mode,
        special: record.special,
        hard_link_inode: record.hard_link_inode,
        deleted,
        data_fork,
        resource_fork,
    }
}

/// A plausible catalog record found in a B-tree node's free space.
struct DeletedCandidate {
    length: usize,
    parent: u32,
    name: String,
    record: CatalogRecord,
}

/// A plausible catalog thread record found in a node's free space. The
/// thread names its object's CNID in the key and gives that object's
/// parent and name in the record; type 3 is a folder, type 4 a file.
struct DeletedThreadCandidate {
    length: usize,
    cnid: u32,
    parent: u32,
    name: String,
    is_folder: bool,
}

/// Which B-tree's record layout a node's gap scan should measure live
/// records against.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordLayout {
    Catalog,
    Extents,
}

/// The regions of a node worth scanning for stale records. A reachable
/// node contributes only its free space: the gaps before, between and
/// after its live records. A node the tree no longer reaches (a freed
/// leaf or index node) contributes its whole body, because its former
/// records still sit where its offset table put them.
fn scan_regions(node: &[u8], reachable: bool, layout: RecordLayout) -> Vec<(usize, usize)> {
    if reachable {
        return node_gap_regions(node, layout);
    }
    let end = node_body_end(node);
    if end > BT_NODE_DESC_SIZE {
        vec![(BT_NODE_DESC_SIZE, end)]
    } else {
        Vec::new()
    }
}

/// The end of a node's record area, before its offset table.
fn node_body_end(node: &[u8]) -> usize {
    let num_records = usize::from(u16_at(node, 10).unwrap_or(0));
    let table_size = num_records * 2;
    node.len()
        .checked_sub(table_size)
        .filter(|&end| end >= BT_NODE_DESC_SIZE)
        .unwrap_or(node.len())
}

/// The free-space gaps of a node: before the first live record, between
/// consecutive live records, and after the last one, up to the offset
/// table. A gap is bounded by the measured length of the live record
/// before it; an unmeasurable record is assumed to run to the next
/// record, so its bytes are never scanned.
fn node_gap_regions(node: &[u8], layout: RecordLayout) -> Vec<(usize, usize)> {
    let Some(num_records) = u16_at(node, 10).map(usize::from) else {
        return Vec::new();
    };
    let Some(table_size) = num_records.checked_mul(2) else {
        return Vec::new();
    };
    let Some(table_start) = node.len().checked_sub(table_size) else {
        return Vec::new();
    };
    if table_start < BT_NODE_DESC_SIZE {
        return Vec::new();
    }
    let node_kind = node.get(8).copied().unwrap_or(0);
    let mut starts = Vec::with_capacity(num_records);
    for index in 0..num_records {
        let position = node.len() - 2 * (index + 1);
        let Some(pair) = node.get(position..position + 2) else {
            return Vec::new();
        };
        let start = usize::from(u16::from_be_bytes([pair[0], pair[1]]));
        if start < BT_NODE_DESC_SIZE || start >= table_start {
            return Vec::new();
        }
        starts.push(start);
    }
    starts.sort_unstable();
    if starts.windows(2).any(|pair| pair[0] == pair[1]) {
        return Vec::new();
    }
    let mut gaps = Vec::new();
    let mut cursor = BT_NODE_DESC_SIZE;
    for (index, &start) in starts.iter().enumerate() {
        if start > cursor {
            gaps.push((cursor, start));
        }
        let limit = if index + 1 < starts.len() {
            starts[index + 1]
        } else {
            table_start
        };
        cursor = match record_length_at(node, start, limit, layout, node_kind) {
            Some(length) => start + length,
            None => limit,
        };
    }
    if cursor < table_start {
        gaps.push((cursor, table_start));
    }
    gaps
}

/// The byte length of the live record at `start` of a node, from its key
/// and record type, bounded by `limit` (the next record or the table).
fn record_length_at(
    node: &[u8],
    start: usize,
    limit: usize,
    layout: RecordLayout,
    node_kind: u8,
) -> Option<usize> {
    let record = node.get(start..limit)?;
    let key_len = usize::from(u16_at(record, 0)?);
    let key_end = 2usize.checked_add(key_len)?;
    let data_start = key_end.checked_add(key_end & 1)?;
    let data_len = match layout {
        RecordLayout::Extents => {
            if node_kind == NODE_INDEX {
                4
            } else {
                EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE
            }
        }
        RecordLayout::Catalog => {
            if node_kind == NODE_INDEX {
                4
            } else {
                match u16_at(record, data_start)? {
                    1 => 88,
                    2 => 248,
                    // Thread records: type, reserved, parent id, then a
                    // length-prefixed name.
                    3 | 4 => {
                        let name_len = usize::from(u16_at(record, data_start.checked_add(8)?)?);
                        if name_len > 255 {
                            return None;
                        }
                        10usize.checked_add(name_len.checked_mul(2)?)?
                    }
                    _ => return None,
                }
            }
        }
    };
    let length = data_start.checked_add(data_len)?;
    (length <= record.len()).then_some(length)
}

/// Look for a stale catalog record at `index` of a node's free space.
fn deleted_candidate(region: &[u8], index: usize) -> Option<DeletedCandidate> {
    let key_len = usize::from(u16_at(region, index)?);
    if !(6..=516).contains(&key_len) {
        return None;
    }
    let key_start = index.checked_add(2)?;
    let key_end = key_start.checked_add(key_len)?;
    let key = region.get(key_start..key_end)?;
    let parent = u32_at(key, 0)?;
    if parent == 0 {
        return None;
    }
    let name_len = usize::from(u16_at(key, 4)?);
    if name_len == 0 || name_len > 255 || key_len != 6 + name_len * 2 {
        return None;
    }
    let name = TextEncoding::Utf16Be.decode(key.get(6..6 + name_len * 2)?);
    if name.is_empty()
        || name.starts_with('\0')
        || name.contains(char::REPLACEMENT_CHARACTER)
        || name == "."
        || name == ".."
    {
        return None;
    }
    let name = sanitize_catalog_name(&name).to_string();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let record_key_end = 2usize.checked_add(key_len)?;
    let data_start = index.checked_add(record_key_end + (record_key_end & 1))?;
    let record_type = u16_at(region, data_start)?;
    let data_len = match record_type {
        1 => 88,
        2 => 248,
        _ => return None,
    };
    let data_end = data_start.checked_add(data_len)?;
    let data = region.get(data_start..data_end)?;
    let record = parse_catalog_record(data).ok()??;
    if record.cnid() == 0 {
        return None;
    }
    if let CatalogKind::File { data_fork, .. } = &record.kind {
        let covered: u64 = data_fork
            .extents
            .iter()
            .map(|extent| u64::from(extent.block_count))
            .sum();
        if covered > u64::from(data_fork.total_blocks) {
            return None;
        }
    }
    Some(DeletedCandidate {
        length: data_end.checked_sub(index)?,
        parent,
        name,
        record,
    })
}

/// Look for a stale catalog thread record at `index` of a node's free
/// space. A thread key is the object's CNID with an empty name; the
/// record carries the object's parent CNID and name.
fn deleted_thread_candidate(region: &[u8], index: usize) -> Option<DeletedThreadCandidate> {
    let key_len = usize::from(u16_at(region, index)?);
    if key_len != 6 {
        return None;
    }
    let key_start = index.checked_add(2)?;
    let key = region.get(key_start..key_start.checked_add(key_len)?)?;
    let cnid = u32_at(key, 0)?;
    if cnid == 0 || u16_at(key, 4)? != 0 {
        return None;
    }
    let data_start = index.checked_add(2 + key_len)?;
    let is_folder = match u16_at(region, data_start)? {
        3 => true,
        4 => false,
        _ => return None,
    };
    let parent = u32_at(region, data_start.checked_add(4)?)?;
    if parent == 0 {
        return None;
    }
    let name_len = usize::from(u16_at(region, data_start.checked_add(8)?)?);
    if name_len == 0 || name_len > 255 {
        return None;
    }
    let name_start = data_start.checked_add(10)?;
    let name_end = name_start.checked_add(name_len.checked_mul(2)?)?;
    let units = region.get(name_start..name_end)?;
    let name = TextEncoding::Utf16Be.decode(units);
    if name.is_empty()
        || name.starts_with('\0')
        || name.contains(char::REPLACEMENT_CHARACTER)
        || name == "."
        || name == ".."
    {
        return None;
    }
    let name = sanitize_catalog_name(&name).to_string();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(DeletedThreadCandidate {
        length: name_end.checked_sub(index)?,
        cnid,
        parent,
        name,
        is_folder,
    })
}

struct RawCatalogEntry {
    parent: u32,
    name: String,
    record: CatalogRecord,
}

struct CatalogRecord {
    kind: CatalogKind,
    flags: u16,
    created: u32,
    modified: u32,
    permissions: Permissions,
    special: u32,
    hard_link_inode: Option<u32>,
}

impl CatalogRecord {
    fn cnid(&self) -> u32 {
        match &self.kind {
            CatalogKind::Folder { cnid } => *cnid,
            CatalogKind::File { cnid, .. } => *cnid,
        }
    }

    fn is_dir(&self) -> bool {
        matches!(&self.kind, CatalogKind::Folder { .. })
    }
}

enum CatalogKind {
    Folder {
        cnid: u32,
    },
    File {
        cnid: u32,
        data_fork: ForkData,
        resource_fork: ForkData,
    },
}

#[derive(Clone, Copy, Default)]
struct Permissions {
    owner_id: u32,
    group_id: u32,
    file_mode: u16,
}

/// Strip control-character padding from the edges of a catalog name.
///
/// Two system folders carry such padding inside their stored name
/// length: `"\0\0\0\0HFS+ Private Data"` and
/// `".HFS+ Private Directory Data\r"` (a trailing U+000D counted in the
/// length). Edge controls have no meaning in a presented path and
/// corrupt listings, so they are not shown; interior characters, even
/// controls, are left untouched.
fn sanitize_catalog_name(name: &str) -> &str {
    name.trim_matches(|ch: char| ch.is_control())
}

fn parse_catalog_key(key: &[u8]) -> Result<(u32, String), HfsPlusError> {
    let parent = u32_at(key, 0).ok_or(HfsPlusError::Invalid("catalog key is too short"))?;
    let name_len =
        usize::from(u16_at(key, 4).ok_or(HfsPlusError::Invalid("catalog key has no name length"))?);
    if name_len > 255 {
        return Err(HfsPlusError::Invalid("catalog name is too long"));
    }
    let name_end = 6 + name_len * 2;
    let units = key
        .get(6..name_end)
        .ok_or(HfsPlusError::Invalid("catalog key name is truncated"))?;
    let name = TextEncoding::Utf16Be.decode(units);
    Ok((parent, sanitize_catalog_name(&name).to_string()))
}

fn parse_catalog_record(record: &[u8]) -> Result<Option<CatalogRecord>, HfsPlusError> {
    let record_type =
        u16_at(record, 0).ok_or(HfsPlusError::Invalid("catalog record is too short"))?;
    let flags = field_u16(record, 2)?;
    match record_type {
        1 => {
            if record.len() < 88 {
                return Err(HfsPlusError::Invalid("folder record is too short"));
            }
            let permissions = Permissions {
                owner_id: field_u32(record, 32)?,
                group_id: field_u32(record, 36)?,
                file_mode: field_u16(record, 42)?,
            };
            Ok(Some(CatalogRecord {
                kind: CatalogKind::Folder {
                    cnid: field_u32(record, 8)?,
                },
                flags,
                created: field_u32(record, 12)?,
                modified: field_u32(record, 16)?,
                permissions,
                special: 0,
                hard_link_inode: None,
            }))
        }
        2 => {
            if record.len() < 248 {
                return Err(HfsPlusError::Invalid("file record is too short"));
            }
            let permissions = Permissions {
                owner_id: field_u32(record, 32)?,
                group_id: field_u32(record, 36)?,
                file_mode: field_u16(record, 42)?,
            };
            let special = field_u32(record, 44)?;
            let file_type = field_u32(record, 48)?;
            let file_creator = field_u32(record, 52)?;
            let hard_link_inode = if (file_type == HARD_LINK_TYPE
                && file_creator == HARD_LINK_CREATOR)
                || (file_type == DIR_LINK_TYPE && file_creator == DIR_LINK_CREATOR)
            {
                Some(special)
            } else {
                None
            };
            Ok(Some(CatalogRecord {
                kind: CatalogKind::File {
                    cnid: field_u32(record, 8)?,
                    data_fork: fork_at(record, 88)?,
                    resource_fork: fork_at(record, 168)?,
                },
                flags,
                created: field_u32(record, 12)?,
                modified: field_u32(record, 16)?,
                permissions,
                special,
                hard_link_inode,
            }))
        }
        // Folder and file thread records carry no entry of their own.
        _ => Ok(None),
    }
}

fn field_u16(bytes: &[u8], offset: usize) -> Result<u16, HfsPlusError> {
    u16_at(bytes, offset).ok_or(HfsPlusError::Invalid("catalog record is too short"))
}

fn field_u32(bytes: &[u8], offset: usize) -> Result<u32, HfsPlusError> {
    u32_at(bytes, offset).ok_or(HfsPlusError::Invalid("catalog record is too short"))
}

fn fork_at(record: &[u8], offset: usize) -> Result<ForkData, HfsPlusError> {
    let bytes = record
        .get(offset..offset + FORK_DATA_SIZE)
        .ok_or(HfsPlusError::Invalid("catalog record fork is truncated"))?;
    ForkData::parse(&mut Reader::new(bytes))
}

/// One attribute record as stored, before extents records are merged in.
struct RawAttribute {
    cnid: u32,
    name: String,
    record_type: u32,
    size: u64,
    fork: Option<ForkData>,
    extents: Vec<ExtentDescriptor>,
    inline: Option<Vec<u8>>,
}

/// An attribute after its extents records were merged.
struct MergedAttribute {
    cnid: u32,
    name: String,
    record_type: u32,
    size: u64,
    fork: Option<ForkData>,
    extents: Vec<ExtentDescriptor>,
    inline: Option<Vec<u8>>,
}

/// Parse one attributes B-tree record. The key is `pad`, the owning CNID, the
/// start block and the UTF-16 attribute name; the record is fork data,
/// extents or inline data.
fn parse_attribute(key: &[u8], record: &[u8]) -> Option<RawAttribute> {
    let _pad = u16_at(key, 0)?;
    let cnid = u32_at(key, 2)?;
    let _start_block = u32_at(key, 6)?;
    let name_len = usize::from(u16_at(key, 10)?);
    if name_len == 0 || name_len > MAX_ATTRIBUTE_NAME {
        return None;
    }
    let name = TextEncoding::Utf16Be.decode(key.get(12..12 + name_len * 2)?);
    if name.is_empty() {
        return None;
    }
    let record_type = u32_at(record, 0)?;
    let mut attribute = RawAttribute {
        cnid,
        name,
        record_type,
        size: 0,
        fork: None,
        extents: Vec::new(),
        inline: None,
    };
    match record_type {
        // Fork data, or the inline data macOS writes for small attributes:
        // type 0x10, two reserved words, a u32 size at offset 12 and the
        // data at offset 16 (measured on a macOS-written Lehni fixture:
        // every decmpfs/provenance record has that shape, with the
        // decmpfs header at offset 16). A fork record instead carries
        // ForkData at offset 4, whose logical size makes the second
        // reserved word nonzero for any nonempty attribute.
        0x10 => {
            let inline_size = u32_at(record, 12).filter(|size| {
                u32_at(record, 4) == Some(0)
                    && u32_at(record, 8) == Some(0)
                    && record.len() >= 16 + *size as usize
            });
            if let Some(size) = inline_size {
                attribute.size = u64::from(size);
                attribute.inline = Some(record[16..16 + size as usize].to_vec());
            } else {
                let bytes = record.get(4..4 + FORK_DATA_SIZE)?;
                let fork = ForkData::parse(&mut Reader::new(bytes)).ok()?;
                attribute.size = fork.logical_size;
                attribute.fork = Some(fork);
            }
        }
        // kHFSPlusAttrExtents
        0x20 => {
            let bytes = record.get(4..4 + EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE)?;
            for index in 0..EXTENT_COUNT {
                attribute.extents.push(ExtentDescriptor {
                    start_block: u32_at(bytes, index * EXTENT_DESCRIPTOR_SIZE)?,
                    block_count: u32_at(bytes, index * EXTENT_DESCRIPTOR_SIZE + 4)?,
                });
            }
        }
        // kHFSPlusAttrInlineData
        0x30 => {
            let size = usize::try_from(u32_at(record, 8)?).ok()?;
            attribute.size = size as u64;
            let data = record.get(12..)?;
            attribute.inline = Some(data.get(..size.min(data.len()))?.to_vec());
        }
        _ => return None,
    }
    Some(attribute)
}

/// Merge extents records into the attribute they extend.
fn merge_attributes(raw: &[RawAttribute]) -> Vec<MergedAttribute> {
    let mut merged: Vec<MergedAttribute> = Vec::new();
    let mut positions: HashMap<(u32, String), usize> = HashMap::new();
    for record in raw {
        if record.record_type == 0x20 {
            if let Some(&position) = positions.get(&(record.cnid, record.name.clone())) {
                merged[position].extents.extend_from_slice(&record.extents);
            }
            continue;
        }
        let mut extents = Vec::new();
        if let Some(fork) = &record.fork {
            append_extents(&mut extents, &fork.extents);
        }
        positions.insert((record.cnid, record.name.clone()), merged.len());
        merged.push(MergedAttribute {
            cnid: record.cnid,
            name: record.name.clone(),
            record_type: record.record_type,
            size: record.size,
            fork: record.fork.clone(),
            extents,
            inline: record.inline.clone(),
        });
    }
    merged
}

struct BTree {
    info: BTreeInfo,
    extents: Vec<ExtentDescriptor>,
    compare: KeyCompareType,
    deleted_extents: OnceLock<HashMap<(u8, u32, u32), [ExtentDescriptor; EXTENT_COUNT]>>,
}

impl BTree {
    fn open(
        image: &[u8],
        block_size: u32,
        fork: &ForkData,
        overflow: Option<&BTree>,
        cnid: u32,
        allow_zero_compare: bool,
    ) -> Result<Self, HfsPlusError> {
        let extents = resolve_extents(image, block_size, fork, overflow, cnid, DATA_FORK)?;
        // The node size lives in the header node, so read the smallest node
        // first and the full header node once its size is known.
        let probe = read_fork_range(image, block_size, &extents, 0, 512)?;
        if probe.get(8).copied() != Some(NODE_HEADER) {
            return Err(HfsPlusError::Invalid(
                "the B-tree does not start with a header node",
            ));
        }
        let node_size =
            u16_at(&probe, 32).ok_or(HfsPlusError::Invalid("B-tree header is truncated"))?;
        if node_size < 512 || !node_size.is_power_of_two() {
            return Err(HfsPlusError::Invalid("invalid B-tree node size"));
        }
        if u64::from(node_size) > fork.logical_size {
            return Err(HfsPlusError::Invalid("B-tree node exceeds its fork"));
        }
        let header_node = read_fork_range(image, block_size, &extents, 0, u64::from(node_size))?;
        let header = header_node
            .get(BT_NODE_DESC_SIZE..BT_NODE_DESC_SIZE + BT_HEADER_REC_SIZE)
            .ok_or(HfsPlusError::Invalid("B-tree header record is truncated"))?;
        let mut reader = Reader::new(header);
        let depth = reader.u16()?;
        let root_node = reader.u32()?;
        let leaf_records = reader.u32()?;
        let first_leaf_node = reader.u32()?;
        let last_leaf_node = reader.u32()?;
        let node_size_field = reader.u16()?;
        let max_key_length = reader.u16()?;
        let total_nodes = reader.u32()?;
        let free_nodes = reader.u32()?;
        let _reserved1 = reader.u16()?;
        let _clump_size = reader.u32()?;
        let _btree_type = reader.u8()?;
        let key_compare_type = reader.u8()?;
        let attributes = reader.u32()?;
        let compare = if allow_zero_compare && key_compare_type == 0 {
            KeyCompareType::Binary
        } else {
            KeyCompareType::from_byte(key_compare_type)?
        };

        if node_size_field != node_size {
            return Err(HfsPlusError::Invalid("inconsistent B-tree node size"));
        }
        if depth > MAX_BTREE_DEPTH {
            return Err(HfsPlusError::Invalid("B-tree is too deep"));
        }
        if total_nodes == 0 {
            return Err(HfsPlusError::Invalid("B-tree has no nodes"));
        }
        let tree_bytes = u64::from(total_nodes)
            .checked_mul(u64::from(node_size))
            .ok_or(HfsPlusError::Invalid("B-tree size overflow"))?;
        if tree_bytes > fork.logical_size {
            return Err(HfsPlusError::Invalid("B-tree nodes exceed their fork"));
        }
        if depth > 0 && (root_node == 0 || root_node >= total_nodes) {
            return Err(HfsPlusError::Invalid("B-tree root node is out of range"));
        }
        if first_leaf_node != 0 && first_leaf_node >= total_nodes {
            return Err(HfsPlusError::Invalid("B-tree leaf node is out of range"));
        }
        if last_leaf_node != 0 && last_leaf_node >= total_nodes {
            return Err(HfsPlusError::Invalid("B-tree leaf node is out of range"));
        }

        let used_nodes = count_used_nodes(
            image,
            block_size,
            &extents,
            node_size,
            total_nodes,
            &header_node,
        )?;

        Ok(Self {
            info: BTreeInfo {
                depth,
                root_node,
                leaf_records,
                first_leaf_node,
                last_leaf_node,
                node_size,
                max_key_length,
                total_nodes,
                free_nodes,
                key_compare_type,
                attributes,
                used_nodes,
            },
            extents,
            compare,
            deleted_extents: OnceLock::new(),
        })
    }

    fn read_node(&self, image: &[u8], block_size: u32, node: u32) -> Result<Vec<u8>, HfsPlusError> {
        if node >= self.info.total_nodes {
            return Err(HfsPlusError::Invalid("B-tree node is out of range"));
        }
        let offset = u64::from(node) * u64::from(self.info.node_size);
        read_fork_range(
            image,
            block_size,
            &self.extents,
            offset,
            u64::from(self.info.node_size),
        )
    }

    fn walk(
        &self,
        image: &[u8],
        block_size: u32,
        visitor: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, HfsPlusError>,
    ) -> Result<(), HfsPlusError> {
        if self.info.depth == 0 || self.info.root_node == 0 {
            return Ok(());
        }
        let mut budget = MAX_BTREE_NODES;
        let mut visited = HashSet::new();
        self.walk_node(
            image,
            block_size,
            self.info.root_node,
            0,
            &mut budget,
            &mut visited,
            visitor,
        )?;
        Ok(())
    }

    /// Every node reachable from the root, or `None` when the index
    /// structure cannot be walked. Bounded by the node cap; a node
    /// visited twice is a loop and ends the walk.
    fn reachable_nodes(&self, image: &[u8], block_size: u32) -> Option<HashSet<u32>> {
        if self.info.depth == 0 || self.info.root_node == 0 {
            return Some(HashSet::new());
        }
        let mut visited = HashSet::new();
        let mut stack = vec![self.info.root_node];
        let mut budget = MAX_BTREE_NODES;
        while let Some(node_index) = stack.pop() {
            if !visited.insert(node_index) {
                continue;
            }
            if budget == 0 {
                return None;
            }
            budget -= 1;
            let node = self.read_node(image, block_size, node_index).ok()?;
            let kind = node.get(8).copied()?;
            let num_records = u16_at(&node, 10)?;
            match kind {
                NODE_LEAF => {}
                NODE_INDEX => {
                    let records = node_record_slices(&node, num_records).ok()?;
                    for record in records {
                        let (_, data) = split_record(record).ok()?;
                        let child = u32_at(data, 0)?;
                        if child >= self.info.total_nodes {
                            return None;
                        }
                        stack.push(child);
                    }
                }
                _ => return None,
            }
        }
        Some(visited)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_node(
        &self,
        image: &[u8],
        block_size: u32,
        node_index: u32,
        depth: u16,
        budget: &mut usize,
        visited: &mut HashSet<u32>,
        visitor: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, HfsPlusError>,
    ) -> Result<bool, HfsPlusError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(HfsPlusError::Invalid("B-tree is too deep"));
        }
        if *budget == 0 {
            return Err(HfsPlusError::Invalid("B-tree has too many nodes"));
        }
        *budget -= 1;
        if !visited.insert(node_index) {
            return Err(HfsPlusError::Invalid("B-tree node is visited twice"));
        }

        let node = self.read_node(image, block_size, node_index)?;
        let kind = node
            .get(8)
            .copied()
            .ok_or(HfsPlusError::Invalid("B-tree node is truncated"))?;
        let num_records =
            u16_at(&node, 10).ok_or(HfsPlusError::Invalid("B-tree node is truncated"))?;
        let records = node_record_slices(&node, num_records)?;
        match kind {
            NODE_LEAF => {
                for record in records {
                    let (key, data) = split_record(record)?;
                    if !visitor(key, data)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            NODE_INDEX => {
                for record in records {
                    let (_, data) = split_record(record)?;
                    let child = u32_at(data, 0)
                        .ok_or(HfsPlusError::Invalid("index record has no child pointer"))?;
                    if child >= self.info.total_nodes {
                        return Err(HfsPlusError::Invalid("B-tree child node is out of range"));
                    }
                    if !self.walk_node(
                        image,
                        block_size,
                        child,
                        depth.saturating_add(1),
                        budget,
                        visited,
                        visitor,
                    )? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Err(HfsPlusError::Invalid("unexpected B-tree node kind")),
        }
    }

    fn find_extent_record(
        &self,
        image: &[u8],
        block_size: u32,
        cnid: u32,
        fork_type: u8,
        start_block: u32,
    ) -> Result<Option<[ExtentDescriptor; EXTENT_COUNT]>, HfsPlusError> {
        let mut found = None;
        self.walk(image, block_size, &mut |key, data| {
            if found.is_some() {
                return Ok(false);
            }
            if key.first().copied() == Some(fork_type)
                && u32_at(key, 2) == Some(cnid)
                && u32_at(key, 6) == Some(start_block)
                && let Some(record) = extent_record_at(data)
            {
                found = Some(record);
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }

    /// A stale extents record for `(fork_type, cnid, start_block)`,
    /// recovered from this tree's node free space. The records found on
    /// the first call are cached for the life of the tree.
    fn deleted_extent_record(
        &self,
        image: &[u8],
        block_size: u32,
        cnid: u32,
        fork_type: u8,
        start_block: u32,
    ) -> Option<[ExtentDescriptor; EXTENT_COUNT]> {
        let cache = self
            .deleted_extents
            .get_or_init(|| self.scan_deleted_extent_records(image, block_size));
        cache.get(&(fork_type, cnid, start_block)).copied()
    }

    /// Every stale extents record in this tree's leaf and index nodes:
    /// free-space gaps of reachable nodes and whole freed nodes.
    fn scan_deleted_extent_records(
        &self,
        image: &[u8],
        block_size: u32,
    ) -> HashMap<(u8, u32, u32), [ExtentDescriptor; EXTENT_COUNT]> {
        let mut found = HashMap::new();
        let reachable = self.reachable_nodes(image, block_size);
        let node_limit = self.info.total_nodes.min(MAX_BTREE_NODES as u32);
        for node_index in 0..node_limit {
            let Ok(node) = self.read_node(image, block_size, node_index) else {
                continue;
            };
            let kind = node.get(8).copied().unwrap_or(0);
            if kind != NODE_LEAF && kind != NODE_INDEX {
                continue;
            }
            let is_reachable = reachable
                .as_ref()
                .map(|set| set.contains(&node_index))
                .unwrap_or(true);
            for (start, end) in scan_regions(&node, is_reachable, RecordLayout::Extents) {
                let region = &node[start..end];
                let mut index = 0;
                while index + 2 <= region.len() {
                    if let Some((key, record, length)) = deleted_extent_candidate(region, index) {
                        found.entry(key).or_insert(record);
                        index += length.max(1);
                    } else {
                        index += 1;
                    }
                }
            }
        }
        found
    }
}

/// Count the nodes marked in use. The first map record is record 2 of the
/// header node; further map nodes follow the header node's forward link.
fn count_used_nodes(
    image: &[u8],
    block_size: u32,
    extents: &[ExtentDescriptor],
    node_size: u16,
    total_nodes: u32,
    header_node: &[u8],
) -> Result<u32, HfsPlusError> {
    const MAX_MAP_NODES: usize = 64;
    let mut node_bytes = header_node.to_vec();
    let mut record_index = 2u16;
    let mut counted = 0u32;
    let mut used = 0u32;
    let mut visited = HashSet::new();
    visited.insert(0u32);
    for _ in 0..MAX_MAP_NODES {
        let num_records =
            u16_at(&node_bytes, 10).ok_or(HfsPlusError::Invalid("map node is truncated"))?;
        let records = node_record_slices(&node_bytes, num_records)?;
        let Some(bitmap) = records.get(usize::from(record_index)) else {
            break;
        };
        let remaining = total_nodes.saturating_sub(counted) as usize;
        let bits = (bitmap.len() * 8).min(remaining);
        for index in 0..bits {
            if bitmap[index / 8] & (0x80 >> (index % 8)) != 0 {
                used += 1;
            }
        }
        counted += bits as u32;
        if counted >= total_nodes {
            break;
        }
        let next = u32_at(&node_bytes, 0).unwrap_or(0);
        if next == 0 || !visited.insert(next) {
            break;
        }
        if next >= total_nodes {
            return Err(HfsPlusError::Invalid("B-tree map node is out of range"));
        }
        let offset = u64::from(next) * u64::from(node_size);
        node_bytes = read_fork_range(image, block_size, extents, offset, u64::from(node_size))?;
        record_index = 0;
    }
    Ok(used)
}

fn node_record_slices(node: &[u8], num_records: u16) -> Result<Vec<&[u8]>, HfsPlusError> {
    let count = usize::from(num_records);
    let table_size = count
        .checked_mul(2)
        .ok_or(HfsPlusError::Invalid("B-tree record count overflow"))?;
    let table_start = node
        .len()
        .checked_sub(table_size)
        .ok_or(HfsPlusError::Invalid(
            "B-tree record offsets exceed the node",
        ))?;
    if table_start < BT_NODE_DESC_SIZE {
        return Err(HfsPlusError::Invalid(
            "B-tree record offsets overlap the node header",
        ));
    }
    let mut starts = Vec::with_capacity(count);
    for index in 0..count {
        let position = node.len() - 2 * (index + 1);
        starts.push(usize::from(u16::from_be_bytes([
            node[position],
            node[position + 1],
        ])));
    }
    let mut records = Vec::with_capacity(count);
    for index in 0..count {
        let start = starts[index];
        let end = if index + 1 < count {
            starts[index + 1]
        } else {
            table_start
        };
        if start < BT_NODE_DESC_SIZE || start >= end || end > table_start {
            return Err(HfsPlusError::Invalid(
                "B-tree record offset is out of range",
            ));
        }
        records.push(&node[start..end]);
    }
    Ok(records)
}

fn split_record(record: &[u8]) -> Result<(&[u8], &[u8]), HfsPlusError> {
    let key_len =
        usize::from(u16_at(record, 0).ok_or(HfsPlusError::Invalid("B-tree record is too short"))?);
    let key_end = 2usize
        .checked_add(key_len)
        .ok_or(HfsPlusError::Invalid("B-tree key length overflow"))?;
    if key_end > record.len() {
        return Err(HfsPlusError::Invalid(
            "B-tree key length exceeds the record",
        ));
    }
    let data_start = key_end + (key_end & 1);
    let data = if data_start <= record.len() {
        &record[data_start..]
    } else {
        &[]
    };
    Ok((&record[2..key_end], data))
}

/// Look for a stale extents record at `index` of a node's free space.
/// The key is the fork type, the file CNID and the starting allocation
/// block; the record is eight extent descriptors, zero padded at the end.
fn deleted_extent_candidate(
    region: &[u8],
    index: usize,
) -> Option<((u8, u32, u32), [ExtentDescriptor; EXTENT_COUNT], usize)> {
    let key_len = usize::from(u16_at(region, index)?);
    if key_len != 10 {
        return None;
    }
    let key_start = index.checked_add(2)?;
    let key = region.get(key_start..key_start.checked_add(key_len)?)?;
    let fork_type = *key.first()?;
    if fork_type != DATA_FORK && fork_type != RESOURCE_FORK {
        return None;
    }
    let cnid = u32_at(key, 2)?;
    if cnid == 0 {
        return None;
    }
    let start_block = u32_at(key, 6)?;
    let data_start = index.checked_add(2 + key_len)?;
    let data_end = data_start.checked_add(EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE)?;
    let data = region.get(data_start..data_end)?;
    let record = extent_record_at(data)?;
    let mut seen_zero = false;
    let mut any = false;
    for extent in &record {
        if extent.block_count == 0 {
            seen_zero = true;
        } else if seen_zero {
            return None;
        } else {
            any = true;
        }
    }
    if !any {
        return None;
    }
    Some((
        (fork_type, cnid, start_block),
        record,
        data_end.checked_sub(index)?,
    ))
}

fn extent_record_at(data: &[u8]) -> Option<[ExtentDescriptor; EXTENT_COUNT]> {
    let bytes = data.get(..EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE)?;
    let mut extents = [ExtentDescriptor::default(); EXTENT_COUNT];
    for (index, extent) in extents.iter_mut().enumerate() {
        extent.start_block = u32_at(bytes, index * EXTENT_DESCRIPTOR_SIZE)?;
        extent.block_count = u32_at(bytes, index * EXTENT_DESCRIPTOR_SIZE + 4)?;
    }
    Some(extents)
}

fn resolve_extents(
    image: &[u8],
    block_size: u32,
    fork: &ForkData,
    overflow: Option<&BTree>,
    cnid: u32,
    fork_type: u8,
) -> Result<Vec<ExtentDescriptor>, HfsPlusError> {
    let mut extents = Vec::new();
    let mut covered = append_extents(&mut extents, &fork.extents);
    let target = u64::from(fork.total_blocks);
    let mut lookups = 0;
    while covered < target {
        let Some(tree) = overflow else {
            break;
        };
        if lookups >= MAX_EXTENT_LOOKUPS {
            return Err(HfsPlusError::Invalid("too many extent overflow records"));
        }
        lookups += 1;
        let start_block = u32::try_from(covered)
            .map_err(|_| HfsPlusError::Invalid("extent block number overflow"))?;
        let Some(record) = tree
            .find_extent_record(image, block_size, cnid, fork_type, start_block)?
            .or_else(|| {
                tree.deleted_extent_record(image, block_size, cnid, fork_type, start_block)
            })
        else {
            break;
        };
        let added = append_extents(&mut extents, &record);
        if added == 0 {
            break;
        }
        covered += added;
    }
    Ok(extents)
}

fn append_extents(target: &mut Vec<ExtentDescriptor>, source: &[ExtentDescriptor]) -> u64 {
    let mut added = 0;
    for extent in source {
        if extent.block_count == 0 {
            break;
        }
        target.push(*extent);
        added += u64::from(extent.block_count);
    }
    added
}

#[doc(hidden)]
pub fn read_fork_range(
    image: &[u8],
    block_size: u32,
    extents: &[ExtentDescriptor],
    mut offset: u64,
    mut len: u64,
) -> Result<Vec<u8>, HfsPlusError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let block_size = u64::from(block_size);
    let mut out = Vec::with_capacity(usize::try_from(len.min(1 << 20)).unwrap_or(0));
    let mut extent_start = 0u64;
    let mut index = 0usize;
    while len > 0 {
        while index < extents.len() {
            let extent_len = u64::from(extents[index].block_count)
                .checked_mul(block_size)
                .ok_or(HfsPlusError::Invalid("extent size overflow"))?;
            let extent_end = extent_start
                .checked_add(extent_len)
                .ok_or(HfsPlusError::Invalid("extent offset overflow"))?;
            if offset < extent_end {
                break;
            }
            extent_start = extent_end;
            index += 1;
        }
        if index >= extents.len() {
            return Err(HfsPlusError::Invalid(
                "fork is too short for the requested range",
            ));
        }
        let extent = extents[index];
        let extent_len = u64::from(extent.block_count)
            .checked_mul(block_size)
            .ok_or(HfsPlusError::Invalid("extent size overflow"))?;
        let within = offset - extent_start;
        let take = (extent_len - within).min(len);
        // HFS+ sparse forks encode unallocated holes with start_block 0;
        // block 0 is the volume header, never file data, so fill the hole
        // with zeros instead of copying header bytes into the fork.
        if extent.start_block == 0 {
            let hole_len = usize::try_from(take)
                .map_err(|_| HfsPlusError::Invalid("sparse hole size overflow"))?;
            out.resize(out.len() + hole_len, 0);
            offset += take;
            len -= take;
            continue;
        }
        let image_start = u64::from(extent.start_block)
            .checked_mul(block_size)
            .and_then(|start| start.checked_add(within))
            .ok_or(HfsPlusError::Invalid("extent offset overflow"))?;
        let image_end = image_start
            .checked_add(take)
            .ok_or(HfsPlusError::Invalid("extent offset overflow"))?;
        let start = usize::try_from(image_start)
            .map_err(|_| HfsPlusError::Invalid("extent offset overflow"))?;
        let end = usize::try_from(image_end)
            .map_err(|_| HfsPlusError::Invalid("extent offset overflow"))?;
        let slice = image
            .get(start..end)
            .ok_or(HfsPlusError::ExtentOutOfBounds {
                start_block: extent.start_block,
                block_count: extent.block_count,
            })?;
        out.extend_from_slice(slice);
        offset += take;
        len -= take;
    }
    Ok(out)
}

fn slice_at(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], HfsPlusError> {
    let end = offset
        .checked_add(len)
        .ok_or(HfsPlusError::Invalid("offset overflow"))?;
    bytes.get(offset..end).ok_or(HfsPlusError::Truncated {
        offset,
        needed: len,
        len: bytes.len(),
    })
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    Some(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn slice_u64(bytes: &[u8], offset: u64, len: u64) -> Result<&[u8], HfsPlusError> {
    let start = usize::try_from(offset).map_err(|_| HfsPlusError::Invalid("offset overflow"))?;
    let len = usize::try_from(len).map_err(|_| HfsPlusError::Invalid("length overflow"))?;
    slice_at(bytes, start, len)
}

/// The journal header magic at the start of the journal at `offset`, or 12
/// sectors in, in either byte order.
fn journal_header_magic(bytes: &[u8], offset: u64) -> Option<u32> {
    for header_offset in [0, JOURNAL_HEADER_OFFSET] {
        let start = usize::try_from(offset.checked_add(header_offset)?).ok()?;
        let Some(value) = u32_at(bytes, start) else {
            continue;
        };
        if value == JOURNAL_HEADER_MAGIC || value.swap_bytes() == JOURNAL_HEADER_MAGIC {
            return Some(JOURNAL_HEADER_MAGIC);
        }
    }
    None
}

/// One block write from a journal transaction: a byte offset into the volume
/// image and the bytes to place there.
struct JournalWrite {
    offset: usize,
    data: Vec<u8>,
}

/// One committed journal transaction, with its block writes.
struct JournalTransaction {
    sequence: u32,
    writes: Vec<JournalWrite>,
    bytes: u64,
}

/// The circular journal buffer, read through wrapping offsets.
struct JournalBuffer<'a> {
    image: &'a [u8],
    /// Byte offset of the journal in the image.
    base: u64,
    /// Journal size in bytes.
    size: u64,
    /// Journal header block size; the circular buffer starts after it.
    jhdr_size: u64,
}

impl JournalBuffer<'_> {
    /// Bytes between the end of the header block and the end of the journal.
    fn capacity(&self) -> u64 {
        self.size.saturating_sub(self.jhdr_size)
    }

    /// Advance `offset` by `delta` bytes, wrapping at the end of the buffer
    /// back to its first byte after the header block.
    fn advance(&self, offset: u64, delta: u64) -> Option<u64> {
        let capacity = self.capacity();
        if capacity == 0 {
            return None;
        }
        let position = offset.checked_sub(self.jhdr_size)?;
        Some(self.jhdr_size + position.checked_add(delta)? % capacity)
    }

    /// Read `len` bytes at `offset` relative to the journal, wrapping at the
    /// end of the buffer.
    fn read(&self, offset: u64, len: u64) -> Option<Vec<u8>> {
        if len == 0 {
            return Some(Vec::new());
        }
        if len > self.capacity() {
            return None;
        }
        let mut position = if offset >= self.size {
            self.jhdr_size + (offset - self.size)
        } else {
            offset
        };
        if position < self.jhdr_size || position >= self.size {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        let mut out = Vec::with_capacity(len.min(4096));
        while out.len() < len {
            if position >= self.size {
                position = self.jhdr_size;
            }
            let take = (self.size - position).min((len - out.len()) as u64);
            let start = usize::try_from(self.base.checked_add(position)?).ok()?;
            let end = start.checked_add(usize::try_from(take).ok()?)?;
            out.extend_from_slice(self.image.get(start..end)?);
            position += take;
        }
        Some(out)
    }

    /// Read `len` bytes at `delta` bytes past `base`.
    fn read_after(&self, base: u64, delta: u64, len: u64) -> Option<Vec<u8>> {
        self.read(self.advance(base, delta)?, len)
    }
}

/// The journal header bytes and their offset inside the journal.
///
/// The header normally opens the journal; a layout with it 12 sectors in is
/// also recognized, which is what [`JOURNAL_HEADER_OFFSET`] names.
fn journal_header_bytes(
    image: &[u8],
    journal_offset: u64,
    journal_size: u64,
) -> Option<(u64, Vec<u8>)> {
    for header_offset in [JOURNAL_HEADER_OFFSET, 0] {
        if header_offset.saturating_add(48) > journal_size {
            continue;
        }
        let start = usize::try_from(journal_offset.checked_add(header_offset)?).ok()?;
        let raw = image.get(start..start.checked_add(48)?)?.to_vec();
        let Some(endian) = journal_endian(&raw) else {
            continue;
        };
        let magic = endian.u32(&raw, 0)?;
        if magic == JOURNAL_HEADER_MAGIC || magic == OLD_JOURNAL_HEADER_MAGIC {
            return Some((header_offset, raw));
        }
    }
    None
}

/// The journal's byte order from its endian signature.
fn journal_endian(raw: &[u8]) -> Option<JournalEndian> {
    let field = raw.get(4..8)?;
    let word = [field[0], field[1], field[2], field[3]];
    if u32::from_be_bytes(word) == JOURNAL_ENDIAN_MAGIC {
        Some(JournalEndian::Big)
    } else if u32::from_le_bytes(word) == JOURNAL_ENDIAN_MAGIC {
        Some(JournalEndian::Little)
    } else {
        None
    }
}

/// The journal checksum used for the header, block list headers and block
/// data: a byte-at-a-time accumulator, bit-inverted at the end (xnu's
/// `calc_checksum`).
fn journal_checksum(bytes: &[u8]) -> u32 {
    let mut checksum = 0u32;
    for &byte in bytes {
        checksum = (checksum << 8) ^ checksum.wrapping_add(u32::from(byte));
    }
    !checksum
}

fn push_warning(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_JOURNAL_WARNINGS {
        warnings.push(warning);
    } else if warnings.len() == MAX_JOURNAL_WARNINGS {
        warnings.push("further journal warnings suppressed".to_string());
    }
}

/// Walk the live journal range and split it into transactions.
///
/// Returns the committed transactions and the number of transactions
/// dropped because a block list was corrupt or incomplete. The walk stops at
/// the first such block list: later entries may depend on the dropped one.
fn collect_journal_transactions(
    buffer: &JournalBuffer<'_>,
    endian: JournalEndian,
    blhdr_size: u64,
    start: u64,
    end: u64,
    warnings: &mut Vec<String>,
) -> (Vec<JournalTransaction>, usize) {
    let image_len = buffer.image.len() as u64;
    let mut transactions = Vec::new();
    let mut skipped = 0usize;
    let mut collected = 0u64;
    let mut current: Option<JournalTransaction> = None;
    let mut last_sequence: Option<u32> = None;
    let mut cursor = start;
    let mut chunks = 0usize;

    'walk: while cursor != end {
        chunks += 1;
        if chunks > MAX_JOURNAL_CHUNKS {
            push_warning(
                warnings,
                format!("journal walk stopped at the {MAX_JOURNAL_CHUNKS}-block-list cap"),
            );
            break;
        }

        // Fixed-header fields, kept for the incomplete-transaction handling
        // below even when the block list turns out to be corrupt.
        let mut chunk_flags = 0u32;
        let mut chunk_sequence = 0u32;
        let mut chunk_bytes = 0u64;
        let mut started_here = false;

        let complete = 'chunk: {
            let Some(head) = buffer.read(cursor, BLHDR_CHECKSUM_SIZE as u64) else {
                push_warning(
                    warnings,
                    format!("block list at {cursor} is outside the journal"),
                );
                break 'chunk false;
            };
            let max_blocks = endian.u16(&head, 0).unwrap_or(0);
            let num_blocks = endian.u16(&head, 2).unwrap_or(0);
            chunk_bytes = u64::from(endian.u32(&head, 4).unwrap_or(0));
            let stored_checksum = endian.u32(&head, 8).unwrap_or(0);
            chunk_flags = endian.u32(&head, 12).unwrap_or(0);
            chunk_sequence = endian.u32(&head, 28).unwrap_or(0);
            let mut checked = head;
            if let Some(slot) = checked.get_mut(8..12) {
                slot.fill(0);
            }
            if journal_checksum(&checked) != stored_checksum {
                push_warning(
                    warnings,
                    format!("block list at {cursor} has a bad checksum"),
                );
                break 'chunk false;
            }
            if num_blocks == 0
                || num_blocks > max_blocks
                || u64::from(num_blocks) * BLOCK_INFO_SIZE as u64 > blhdr_size
            {
                push_warning(
                    warnings,
                    format!("block list at {cursor} has a bad block count {num_blocks}"),
                );
                break 'chunk false;
            }
            if chunk_bytes < blhdr_size || chunk_bytes > buffer.capacity() {
                push_warning(
                    warnings,
                    format!("block list at {cursor} has a bad size {chunk_bytes}"),
                );
                break 'chunk false;
            }

            let mut infos = Vec::with_capacity(usize::from(num_blocks));
            for index in 0..u64::from(num_blocks) {
                let delta = BLHDR_FIXED_SIZE as u64 + index * BLOCK_INFO_SIZE as u64;
                let Some(raw) = buffer.read_after(cursor, delta, BLOCK_INFO_SIZE as u64) else {
                    push_warning(warnings, format!("block list at {cursor} is truncated"));
                    break 'chunk false;
                };
                infos.push((
                    endian.u64(&raw, 0).unwrap_or(0),
                    endian.u32(&raw, 8).unwrap_or(0),
                    endian.u32(&raw, 12).unwrap_or(0),
                ));
            }

            if let Some(last) = last_sequence
                && chunk_sequence != 0
                && last != 0
                && chunk_sequence != last
                && chunk_sequence != last.wrapping_add(1)
            {
                push_warning(
                    warnings,
                    format!("journal sequence number {chunk_sequence} does not follow {last}"),
                );
                break 'chunk false;
            }
            last_sequence = Some(chunk_sequence);

            if chunk_flags & BLHDR_FIRST_HEADER != 0 || current.is_none() {
                if let Some(transaction) = current.take() {
                    collected = collected.saturating_add(transaction.bytes);
                    transactions.push(transaction);
                    if transactions.len() >= MAX_REPLAY_TRANSACTIONS {
                        push_warning(
                            warnings,
                            format!(
                                "journal walk stopped at the {MAX_REPLAY_TRANSACTIONS}-transaction cap"
                            ),
                        );
                        break 'walk;
                    }
                }
                started_here = true;
                current = Some(JournalTransaction {
                    sequence: chunk_sequence,
                    writes: Vec::new(),
                    bytes: 0,
                });
            }

            let mut data_offset = blhdr_size;
            for &(block, size, block_checksum) in infos.iter().skip(1) {
                let size = u64::from(size);
                if size == 0 || size > MAX_REPLAY_BLOCK {
                    push_warning(
                        warnings,
                        format!("block list at {cursor} has a bad block size {size}"),
                    );
                    break 'chunk false;
                }
                let Some(data_end) = data_offset.checked_add(size) else {
                    break 'chunk false;
                };
                if data_end > chunk_bytes {
                    push_warning(
                        warnings,
                        format!("block data at {cursor} exceeds the block list"),
                    );
                    break 'chunk false;
                }
                let Some(data) = buffer.read_after(cursor, data_offset, size) else {
                    push_warning(
                        warnings,
                        format!("block data at {cursor} is outside the journal"),
                    );
                    break 'chunk false;
                };
                data_offset = data_end;
                if block == KILLED_BLOCK {
                    continue;
                }
                if chunk_flags & BLHDR_CHECK_CHECKSUMS != 0
                    && block_checksum != 0
                    && journal_checksum(&data) != block_checksum
                {
                    push_warning(
                        warnings,
                        format!("block data at {cursor} has a bad checksum"),
                    );
                    break 'chunk false;
                }
                let Some(target) = block.checked_mul(buffer.jhdr_size) else {
                    break 'chunk false;
                };
                let Some(target_end) = target.checked_add(size) else {
                    break 'chunk false;
                };
                if target_end > image_len {
                    push_warning(
                        warnings,
                        format!("journal block {block} at {target} is outside the image"),
                    );
                    break 'chunk false;
                }
                let Ok(offset) = usize::try_from(target) else {
                    break 'chunk false;
                };
                let transaction_bytes = current.as_ref().map(|t| t.bytes).unwrap_or(0);
                if collected
                    .saturating_add(transaction_bytes)
                    .saturating_add(size)
                    > MAX_REPLAY_BYTES
                {
                    push_warning(
                        warnings,
                        format!("journal walk stopped at the {MAX_REPLAY_BYTES}-byte cap"),
                    );
                    break 'walk;
                }
                if let Some(transaction) = current.as_mut() {
                    transaction.writes.push(JournalWrite { offset, data });
                    transaction.bytes += size;
                }
            }
            true
        };

        if !complete {
            // Keep the transaction that ended before this block list when
            // the block list itself shows a new transaction starts here;
            // otherwise it may be missing continuation chunks.
            if let Some(transaction) = current.take() {
                let starts_new = !started_here
                    && (chunk_flags & BLHDR_FIRST_HEADER != 0
                        || (chunk_sequence != 0 && chunk_sequence != transaction.sequence));
                if starts_new {
                    transactions.push(transaction);
                }
            }
            skipped += 1;
            break;
        }

        let Some(next) = buffer.advance(cursor, chunk_bytes) else {
            skipped += 1;
            break;
        };
        if next == cursor {
            push_warning(
                warnings,
                format!("journal cursor at {cursor} does not advance"),
            );
            skipped += 1;
            break;
        }
        cursor = next;
    }

    // Only a walk that reached the journal end proves the open transaction
    // complete; a corrupted block list leaves it unfinished.
    if cursor == end
        && let Some(transaction) = current.take()
    {
        transactions.push(transaction);
    }
    (transactions, skipped)
}

/// One allocation bitmap bit, the high bit of each byte first.
fn block_is_allocated(bitmap: &[u8], block: u32) -> Option<bool> {
    let index = usize::try_from(block).ok()?;
    let byte = *bitmap.get(index / 8)?;
    Some(byte & (0x80 >> (index % 8)) != 0)
}

/// A bounds-checked big-endian reader over one structure.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], HfsPlusError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(HfsPlusError::Invalid("offset overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(HfsPlusError::Truncated {
                offset: self.position,
                needed: len,
                len: self.bytes.len(),
            })?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, HfsPlusError> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn u16(&mut self) -> Result<u16, HfsPlusError> {
        let slice = self.take(2)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn u32(&mut self) -> Result<u32, HfsPlusError> {
        let slice = self.take(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn u64(&mut self) -> Result<u64, HfsPlusError> {
        let slice = self.take(8)?;
        Ok(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }
}
