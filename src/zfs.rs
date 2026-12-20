//! OpenZFS pool reader.
//!
//! The reader takes a whole single-device pool image in memory: it scans the
//! four vdev labels for the pool configuration and the uberblock ring, picks
//! the newest uberblock whose MOS block still verifies, and walks the MOS
//! object directory and the DSL directory tree to find every dataset with its
//! name and object set. Within a dataset it walks the ZPL directory tree from
//! the master node, and reads file contents through the dnode indirection
//! tree.
//!
//! Supported on-disk structures: vdev label nvlists, uberblocks, the object
//! set header, dnodes (including large dnodes and spill blocks), block
//! pointers (embedded, single and indirect), micro and fat ZAPs, DSL
//! directories and datasets, legacy znode and System Attribute bonuses, and
//! lzjb, gzip, LZ4 and Zstandard compression, and gang block headers.
//! Checksums are verified for fletcher2, fletcher4 and SHA-256; other
//! algorithms are accepted without verification. RAID-Z/dRAID layouts,
//! device removal and encryption are not followed, and redacted embedded
//! blocks (whose data was intentionally excluded) are reported, not read.
//!
//! Every offset, length and count read from the image is bounds-checked and
//! capped, so a hostile image yields a typed [`ZfsError`] instead of a panic
//! or an oversized allocation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};

use crate::compress::{self, Compression};

// ---------------------------------------------------------------------------
// On-disk constants
// ---------------------------------------------------------------------------

/// Size of one vdev label.
const VDEV_LABEL_SIZE: usize = 256 * 1024;
/// Labels per vdev: two at the start, two at the end.
const VDEV_LABELS: usize = 4;
/// Offset of `vdev_phys_t` within a label (two 8 KiB padding areas).
const VDEV_PHYS_OFFSET: usize = 16 * 1024;
/// Size of `vdev_phys_t`, the packed configuration nvlist plus its trailer.
const VDEV_PHYS_SIZE: usize = 112 * 1024;
/// Offset of the uberblock ring within a label.
const VDEV_UBERBLOCK_OFFSET: usize = 128 * 1024;
/// Size of the uberblock ring.
const VDEV_UBERBLOCK_RING: usize = 128 * 1024;
/// Space reserved in front of the allocatable region, added to every DVA.
const VDEV_LABEL_START_SIZE: u64 = 4 * 1024 * 1024;

/// `UBERBLOCK_MAGIC`, "oo-ba-bloc!".
const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;
/// Smallest uberblock slot; larger ashifts use larger slots.
const UBERBLOCK_SIZE: usize = 1024;
/// The highest pool version this reader understands.
const SPA_VERSION_MAX: u64 = 5000;

/// Shift of a block pointer.
const SPA_BLKPTRSHIFT: u32 = 7;
/// Size of a block pointer in bytes.
const BP_SIZE: usize = 1 << SPA_BLKPTRSHIFT;
/// Shift of the smallest block.
const SPA_MINBLOCKSHIFT: u32 = 9;

/// Dnode slot size.
const DNODE_SHIFT: u32 = 9;
/// Bytes of a dnode before its block pointer array.
const DNODE_CORE_SIZE: usize = 64;
/// Maximum indirection levels of a dnode.
const DN_MAX_LEVELS: usize = 12;
/// Largest dnode size, in 512-byte slots.
const DNODE_MAX_SLOTS: usize = 32;
/// Flag bit: the dnode tail ends in a spill block pointer.
const DNODE_FLAG_SPILL_BLKPTR: u8 = 1 << 2;

/// Smallest `objset_phys_t`.
const OBJSET_PHYS_SIZE_V1: usize = 1024;
/// Offset of `os_type` in `objset_phys_t`, after the metadnode and `zil_header_t`.
const OS_TYPE_OFFSET: usize = 0x2c0;

/// Micro ZAP block type.
const ZBT_MICRO: u64 = (1 << 63) + 3;
/// Fat ZAP header block type.
const ZBT_HEADER: u64 = (1 << 63) + 1;
/// Fat ZAP leaf block type.
const ZBT_LEAF: u64 = 1 << 63;
/// Fat ZAP header magic.
const ZAP_MAGIC: u64 = 0x2_F52A_B2AB;
/// ZAP leaf magic.
const ZAP_LEAF_MAGIC: u32 = 0x02AB_1EAF;
/// Size of one micro ZAP entry.
const MZAP_ENT_LEN: usize = 64;
/// Size of one fat ZAP leaf chunk.
const ZAP_LEAF_CHUNKSIZE: usize = 24;
/// Payload bytes of a ZAP leaf array chunk.
const ZAP_LEAF_ARRAY_BYTES: usize = ZAP_LEAF_CHUNKSIZE - 3;
/// Chunk type: hash entry.
const ZAP_CHUNK_ENTRY: u8 = 252;
/// Chunk type: name or value array.
const ZAP_CHUNK_ARRAY: u8 = 251;
/// End of a chunk chain.
const CHAIN_END: u16 = 0xffff;

/// `ZEC_MAGIC`, the embedded-checksum trailer magic.
const ZEC_MAGIC: u64 = 0x210_da7a_b10c_7a11;

// DMU object types, from the fixed part of `dmu_object_type_t`.
const DMU_OT_OBJECT_DIRECTORY: u8 = 1;
const DMU_OT_DNODE: u8 = 10;
const DMU_OT_OBJSET: u8 = 11;
const DMU_OT_DSL_DIR: u8 = 12;
const DMU_OT_DSL_DIR_CHILD_MAP: u8 = 13;
const DMU_OT_DSL_DATASET: u8 = 16;
const DMU_OT_ZNODE: u8 = 17;
const DMU_OT_PLAIN_FILE_CONTENTS: u8 = 19;
const DMU_OT_DIRECTORY_CONTENTS: u8 = 20;
const DMU_OT_MASTER_NODE: u8 = 21;
const DMU_OT_ZVOL: u8 = 23;
const DMU_OT_SA: u8 = 44;

/// Object set types.
const DMU_OST_META: u64 = 1;
const DMU_OST_ZFS: u64 = 2;
const DMU_OST_ZVOL: u64 = 3;

/// The MOS object directory object.
const DMU_POOL_DIRECTORY_OBJECT: u64 = 1;
/// MOS object directory key of the root DSL directory.
const DMU_POOL_ROOT_DATASET: &str = "root_dataset";
/// Object 1 of a ZPL object set: the master node ZAP.
const MASTER_NODE_OBJ: u64 = 1;
/// Master node key of the root directory object.
const ZFS_ROOT_OBJ: &str = "ROOT";
/// Master node key of the SA object.
const ZFS_SA_ATTRS: &str = "SA_ATTRS";
/// SA object keys of the layout and registration ZAPs.
const SA_LAYOUTS: &str = "LAYOUTS";
const SA_REGISTRY: &str = "REGISTRY";
/// Mask of the attribute number in a registered SA attribute value.
const SA_ATTR_NUM_MASK: u64 = 0xffff;
/// SA header magic.
const SA_MAGIC: u32 = 0x2F_505A;

// Compression functions.
const ZIO_COMPRESS_INHERIT: u8 = 0;
const ZIO_COMPRESS_OFF: u8 = 2;
const ZIO_COMPRESS_LZJB: u8 = 3;
const ZIO_COMPRESS_EMPTY: u8 = 4;
const ZIO_COMPRESS_GZIP1: u8 = 5;
const ZIO_COMPRESS_GZIP9: u8 = 13;
const ZIO_COMPRESS_LZ4: u8 = 15;
const ZIO_COMPRESS_ZSTD: u8 = 16;

// Checksum functions.
const ZIO_CHECKSUM_OFF: u8 = 2;
const ZIO_CHECKSUM_GANG_HEADER: u8 = 4;
const ZIO_CHECKSUM_FLETCHER_2: u8 = 6;
const ZIO_CHECKSUM_FLETCHER_4: u8 = 7;
const ZIO_CHECKSUM_SHA256: u8 = 8;

// Embedded block pointer types (`etype`, in the checksum field's place).
const BP_EMBEDDED_TYPE_DATA: u8 = 0;
const BP_EMBEDDED_TYPE_RESERVED: u8 = 1;
const BP_EMBEDDED_TYPE_REDACTED: u8 = 2;

/// Size of the `zio_eck_t` trailer at the end of a gang header.
const GANG_TRAILER_SIZE: usize = 40;
/// Smallest gang header: the old-style one-sector header.
const GANG_HEADER_MIN_SIZE: usize = 1 << SPA_MINBLOCKSHIFT;
/// Largest gang header: one sector at the maximum shift (dynamic headers
/// are the vdev's minimum allocation, itself a power of two).
const GANG_HEADER_MAX_SIZE: usize = 1 << 16;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Largest logical block the reader materializes (the `large_blocks` cap).
const MAX_BLOCK_SIZE: u64 = 16 << 20;
/// Largest compressed block the reader materializes.
const MAX_ALLOC_SIZE: u64 = 17 << 20;
/// Largest file the reader materializes.
const MAX_FILE_SIZE: u64 = 256 << 20;
/// Block reads one operation may perform.
const MAX_BLOCK_READS: u32 = 1 << 20;
/// Block reads a whole pool parse may perform.
const MAX_PARSE_BLOCKS: u32 = 1 << 20;
/// Entries of one nvlist.
const MAX_NVLIST_PAIRS: usize = 4096;
/// Nesting of nvlists.
const MAX_NVLIST_DEPTH: usize = 16;
/// Length of one nvlist name.
const MAX_NVLIST_NAME: usize = 8192;
/// Leaf blocks visited in one ZAP.
const MAX_ZAP_LEAVES: usize = 8192;
/// Pointer table slots walked in one fat ZAP.
const MAX_ZAP_SLOTS: u64 = 1 << 22;
/// Entries collected from one ZAP.
const MAX_ZAP_ENTRIES: usize = 100_000;
/// Name and value bytes collected from one ZAP.
const MAX_ZAP_BYTES: usize = 64 << 20;
/// Datasets discovered in one pool.
const MAX_DATASETS: usize = 4096;
/// Nesting of DSL directories.
const MAX_DATASET_DEPTH: usize = 64;
/// Entries collected from one dataset directory tree.
const MAX_ENTRIES: usize = 100_000;
/// Nesting of ZPL directories.
const MAX_ENTRY_DEPTH: usize = 64;
/// Length of one file or directory name.
const MAX_NAME_LEN: usize = 4096;
/// Uberblock candidates kept for selection.
const MAX_UBERBLOCK_CANDIDATES: usize = 64;
/// Gang headers nested inside one another along a single chain.
const MAX_GANG_DEPTH: usize = 16;
/// Member block pointers in one gang header.
const MAX_GANG_MEMBERS: usize = 1024;

// ---------------------------------------------------------------------------
// Byte order and primitive reads
// ---------------------------------------------------------------------------

/// Byte order of a structure or block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8], offset: usize) -> Option<u16> {
        let end = offset.checked_add(2)?;
        let raw: [u8; 2] = data.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        })
    }

    fn u32(self, data: &[u8], offset: usize) -> Option<u32> {
        let end = offset.checked_add(4)?;
        let raw: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        })
    }

    fn u64(self, data: &[u8], offset: usize) -> Option<u64> {
        let end = offset.checked_add(8)?;
        let raw: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
        Some(match self {
            Self::Little => u64::from_le_bytes(raw),
            Self::Big => u64::from_be_bytes(raw),
        })
    }

    fn word64(self, value: u64) -> [u8; 8] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

/// Big-endian 32-bit read, the XDR nvlist encoding.
fn xdr_u32(data: &[u8], offset: usize) -> Option<u32> {
    Endian::Big.u32(data, offset)
}

/// Big-endian 64-bit read.
fn xdr_u64(data: &[u8], offset: usize) -> Option<u64> {
    Endian::Big.u64(data, offset)
}

/// Four-byte alignment, checked.
fn align4(value: usize) -> Option<usize> {
    value.checked_add(3).map(|v| v & !3)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a ZFS image could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZfsError {
    /// The image ends before a structure does.
    TooShort { needed: usize, available: usize },
    /// No vdev label or uberblock magic was found.
    BadMagic,
    /// No uberblock with a readable MOS was found.
    NoUberblock,
    /// A packed nvlist is malformed.
    BadNvlist(&'static str),
    /// A block pointer is malformed.
    BadBlockPointer(&'static str),
    /// A block lies outside the image.
    OutOfBounds { offset: u64, length: u64 },
    /// A block checksum does not match.
    BadChecksum { algorithm: &'static str },
    /// A block uses a compression the reader cannot decode.
    UnsupportedCompression(u8),
    /// A compressed block failed to decode.
    BadCompression(u8),
    /// A dnode is malformed.
    InvalidDnode(&'static str),
    /// A ZAP is malformed.
    InvalidZap(&'static str),
    /// A ZAP is larger than the reader walks.
    ZapTooLarge,
    /// An object is not allocated in its object set.
    ObjectNotFound(u64),
    /// An indirection tree is deeper than the format allows.
    TreeTooDeep,
    /// A walk exceeded its block budget.
    TooManyBlocks,
    /// A walk exceeded its entry budget.
    TooManyEntries,
    /// More datasets than the reader accepts.
    TooManyDatasets,
    /// A block or file is larger than the reader materializes.
    TooLarge(u64),
    /// The dataset object set could not be read.
    DatasetUnreadable,
    /// The object is not a filesystem or volume.
    NotADataset,
    /// The entry is not a readable file.
    NotAFile,
    /// A feature or structure the reader does not follow.
    Unsupported(&'static str),
}

impl fmt::Display for ZfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { needed, available } => write!(
                f,
                "image is truncated: need {needed} bytes, have {available}"
            ),
            Self::BadMagic => write!(f, "no ZFS vdev label or uberblock magic found"),
            Self::NoUberblock => write!(f, "no uberblock with a readable MOS"),
            Self::BadNvlist(reason) => write!(f, "malformed ZFS nvlist: {reason}"),
            Self::BadBlockPointer(reason) => write!(f, "malformed block pointer: {reason}"),
            Self::OutOfBounds { offset, length } => write!(
                f,
                "block at {offset:#x} of {length:#x} bytes lies outside the image"
            ),
            Self::BadChecksum { algorithm } => {
                write!(f, "{algorithm} checksum mismatch")
            }
            Self::UnsupportedCompression(kind) => {
                write!(f, "unsupported ZFS compression type {kind}")
            }
            Self::BadCompression(kind) => {
                write!(f, "ZFS compressed block (type {kind}) failed to decode")
            }
            Self::InvalidDnode(reason) => write!(f, "invalid dnode: {reason}"),
            Self::InvalidZap(reason) => write!(f, "invalid ZAP: {reason}"),
            Self::ZapTooLarge => write!(f, "ZAP is larger than the reader walks"),
            Self::ObjectNotFound(object) => write!(f, "object {object} is not allocated"),
            Self::TreeTooDeep => write!(f, "indirection tree is too deep"),
            Self::TooManyBlocks => write!(f, "tree walk exceeded its block budget"),
            Self::TooManyEntries => write!(f, "walk exceeded its entry budget"),
            Self::TooManyDatasets => write!(f, "pool has more datasets than the reader accepts"),
            Self::TooLarge(size) => write!(f, "object of {size} bytes is too large to read"),
            Self::DatasetUnreadable => write!(f, "dataset object set could not be read"),
            Self::NotADataset => write!(f, "object set is not a filesystem or volume"),
            Self::NotAFile => write!(f, "entry is not a readable file"),
            Self::Unsupported(what) => write!(f, "unsupported ZFS structure: {what}"),
        }
    }
}

impl std::error::Error for ZfsError {}

// ---------------------------------------------------------------------------
// Public data
// ---------------------------------------------------------------------------

/// Pool-wide information from the vdev label and the chosen uberblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolInfo {
    /// Pool name.
    pub name: String,
    /// Pool GUID.
    pub guid: u64,
    /// Pool version from the label (5000 for feature-flag pools).
    pub version: u64,
    /// Transaction group of the selected uberblock.
    pub txg: u64,
    /// Transaction group recorded in the label.
    pub label_txg: u64,
    /// Pool state as stored in the label.
    pub state: u64,
    /// Minimum allocation alignment, log2.
    pub ashift: u32,
    /// Type of the vdev this image holds, such as `file` or `disk`.
    pub vdev_type: String,
    /// GUID of the vdev this image holds.
    pub vdev_guid: u64,
    /// Number of children of the top-level vdev.
    pub vdev_children: usize,
    /// Host name recorded in the label, when present.
    pub hostname: Option<String>,
    /// Feature names enabled for reading, from `features_for_read`.
    pub features: Vec<String>,
    /// Whether the pool is stored little-endian.
    pub little_endian: bool,
}

impl PoolInfo {
    /// Human-readable pool state.
    pub fn state_name(&self) -> &'static str {
        match self.state {
            0 => "active",
            1 => "exported",
            2 => "destroyed",
            3 => "spare",
            4 => "l2cache",
            5 => "uninitialized",
            6 => "unavailable",
            7 => "potentially active",
            _ => "unknown",
        }
    }
}

/// What a dataset object set holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatasetKind {
    /// A ZPL filesystem.
    Filesystem,
    /// A snapshot of a filesystem or volume.
    Snapshot,
    /// A ZFS volume (ZVOL).
    Volume,
    /// Another object set type, as stored.
    Other(u64),
}

impl DatasetKind {
    fn label(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Snapshot => "snapshot",
            Self::Volume => "volume",
            Self::Other(_) => "other",
        }
    }
}

/// One dataset found through the DSL directory tree.
#[derive(Clone, Debug)]
pub struct Dataset {
    /// Full dataset name, such as `pool/data`.
    pub name: String,
    /// DSL dataset object number in the MOS.
    pub object: u64,
    /// Dataset GUID.
    pub guid: u64,
    /// What the dataset holds.
    pub kind: DatasetKind,
    /// Creation time, seconds since the Unix epoch.
    pub creation_time: u64,
    /// Transaction group of creation.
    pub creation_txg: u64,
    /// Bytes referenced by the dataset, including shared blocks.
    pub referenced: u64,
    /// Bytes used, from the dataset's space accounting.
    pub used: u64,
    /// Whether the object set is encrypted and therefore unreadable here.
    pub encrypted: bool,
    /// Base dataset name for a snapshot.
    pub snapshot_of: Option<String>,
    objset: Option<Objset>,
    index: usize,
}

impl Dataset {
    /// Whether the dataset's object set was read successfully.
    pub fn readable(&self) -> bool {
        self.objset.is_some()
    }

    /// Short kind name.
    pub fn kind_name(&self) -> &'static str {
        self.kind.label()
    }
}

/// Kind of a directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Symlink,
    /// A block device node.
    BlockDevice,
    /// A character device node.
    CharDevice,
    /// A FIFO.
    Fifo,
    /// A socket.
    Socket,
    /// A ZFS volume.
    Volume,
    /// Another entry type, as stored.
    Other(u8),
}

impl EntryKind {
    /// Whether the entry is a directory.
    pub fn is_dir(self) -> bool {
        self == Self::Directory
    }

    /// Short type name.
    pub fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "dir",
            Self::Symlink => "symlink",
            Self::BlockDevice => "block",
            Self::CharDevice => "char",
            Self::Fifo => "fifo",
            Self::Socket => "socket",
            Self::Volume => "volume",
            Self::Other(_) => "other",
        }
    }
}

/// One file, directory or other object below a dataset's root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path relative to the dataset root.
    pub path: String,
    /// Final path component.
    pub name: String,
    /// DMU object number within the dataset.
    pub object: u64,
    /// Entry type.
    pub kind: EntryKind,
    /// Logical size when the object metadata provides it.
    pub size: Option<u64>,
    dataset: usize,
}

// ---------------------------------------------------------------------------
// nvlist
// ---------------------------------------------------------------------------

/// One value of a packed nvlist.
#[derive(Clone, Debug)]
enum NvValue {
    U64(u64),
    Str(String),
    List(NvList),
    ListArray(Vec<NvList>),
    Other,
}

/// A parsed nvlist.
#[derive(Clone, Debug, Default)]
struct NvList {
    pairs: Vec<(String, NvValue)>,
}

impl NvList {
    fn get(&self, name: &str) -> Option<&NvValue> {
        self.pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    fn u64(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(NvValue::U64(value)) => Some(*value),
            _ => None,
        }
    }

    fn string(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(NvValue::Str(value)) => Some(value),
            _ => None,
        }
    }

    fn list(&self, name: &str) -> Option<&NvList> {
        match self.get(name) {
            Some(NvValue::List(value)) => Some(value),
            _ => None,
        }
    }

    fn list_array_len(&self, name: &str) -> Option<usize> {
        match self.get(name) {
            Some(NvValue::ListArray(values)) => Some(values.len()),
            _ => None,
        }
    }
}

/// Parse an XDR-packed nvlist.
///
/// The top-level buffer starts with the four-byte encoding/endian header;
/// nested nvlists start directly at their version word. Every nvpair is
/// bounded by its own encoded size, which is checked against the buffer.
fn parse_nvlist(
    data: &[u8],
    mut pos: usize,
    top: bool,
    depth: usize,
) -> Result<(NvList, usize), ZfsError> {
    if depth > MAX_NVLIST_DEPTH {
        return Err(ZfsError::BadNvlist("nvlist nesting too deep"));
    }
    if top {
        // Encoding method, host endianness and two reserved bytes.
        pos = pos
            .checked_add(4)
            .ok_or(ZfsError::BadNvlist("header offset"))?;
        data.get(pos..)
            .ok_or(ZfsError::BadNvlist("missing header"))?;
    }
    let _version = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("missing version"))?;
    pos += 4;
    let _flags = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("missing flags"))?;
    pos += 4;

    let mut pairs = Vec::new();
    loop {
        let encoded = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("truncated pair"))? as usize;
        pos += 4;
        let decoded = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("truncated pair"))?;
        pos += 4;
        if encoded == 0 {
            let _ = decoded;
            break;
        }
        if pairs.len() >= MAX_NVLIST_PAIRS {
            return Err(ZfsError::BadNvlist("too many pairs"));
        }
        let pair_start = pos - 8;
        let pair_end = pair_start
            .checked_add(encoded)
            .ok_or(ZfsError::BadNvlist("pair size overflow"))?;
        if pair_end > data.len() || pair_end < pos {
            return Err(ZfsError::BadNvlist("pair exceeds its buffer"));
        }

        let name_len = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("missing name"))? as usize;
        pos += 4;
        if name_len > MAX_NVLIST_NAME {
            return Err(ZfsError::BadNvlist("name too long"));
        }
        let name_end = pos
            .checked_add(name_len)
            .ok_or(ZfsError::BadNvlist("name overflow"))?;
        if name_end > pair_end {
            return Err(ZfsError::BadNvlist("name exceeds its pair"));
        }
        let raw_name = &data[pos..name_end];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();
        pos = align4(name_end).ok_or(ZfsError::BadNvlist("name alignment"))?;
        if pos.checked_add(8).is_none_or(|end| end > pair_end) {
            return Err(ZfsError::BadNvlist("name padding exceeds its pair"));
        }

        let kind = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("missing type"))?;
        pos += 4;
        let nelem = xdr_u32(data, pos).ok_or(ZfsError::BadNvlist("missing element count"))?;
        pos += 4;

        let mut value_pos = pos;
        let value = match kind {
            8 => {
                // uint64
                let value =
                    xdr_u64(data, value_pos).ok_or(ZfsError::BadNvlist("missing uint64"))?;
                NvValue::U64(value)
            }
            9 => {
                // string
                let len = xdr_u32(data, value_pos)
                    .ok_or(ZfsError::BadNvlist("missing string length"))?
                    as usize;
                value_pos += 4;
                let end = value_pos
                    .checked_add(len)
                    .ok_or(ZfsError::BadNvlist("string overflow"))?;
                if end > pair_end {
                    return Err(ZfsError::BadNvlist("string exceeds its pair"));
                }
                NvValue::Str(
                    String::from_utf8_lossy(&data[value_pos..end])
                        .trim_end_matches('\0')
                        .to_string(),
                )
            }
            19 => {
                // nested nvlist
                let (list, _) = parse_nvlist(&data[..pair_end], value_pos, false, depth + 1)?;
                NvValue::List(list)
            }
            20 => {
                // array of nvlists
                let mut lists = Vec::new();
                for _ in 0..nelem.min(MAX_NVLIST_PAIRS as u32) {
                    let (list, next) =
                        parse_nvlist(&data[..pair_end], value_pos, false, depth + 1)?;
                    value_pos = next;
                    lists.push(list);
                }
                NvValue::ListArray(lists)
            }
            _ => NvValue::Other,
        };
        pairs.push((name, value));
        pos = pair_end;
    }
    Ok((NvList { pairs }, pos))
}

// ---------------------------------------------------------------------------
// Block pointers
// ---------------------------------------------------------------------------

/// One data virtual address of a block pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dva {
    vdev: u64,
    offset: u64,
    gang: bool,
}

/// A 128-byte block pointer, decoded with the byte order of the block that
/// contains it.
#[derive(Clone, Copy, Debug)]
struct Blkptr {
    words: [u64; 16],
    endian: Endian,
}

impl Blkptr {
    fn parse(data: &[u8], offset: usize, endian: Endian) -> Result<Self, ZfsError> {
        let end = offset
            .checked_add(BP_SIZE)
            .ok_or(ZfsError::BadBlockPointer("offset overflow"))?;
        let raw = data
            .get(offset..end)
            .ok_or(ZfsError::BadBlockPointer("truncated"))?;
        let mut words = [0u64; 16];
        for (index, word) in words.iter_mut().enumerate() {
            *word = endian
                .u64(raw, index * 8)
                .ok_or(ZfsError::BadBlockPointer("truncated word"))?;
        }
        Ok(Self { words, endian })
    }

    fn prop(&self) -> u64 {
        self.words[6]
    }

    fn is_embedded(&self) -> bool {
        self.prop() & (1 << 39) != 0
    }

    fn is_hole(&self) -> bool {
        !self.is_embedded() && self.words[0] == 0 && self.words[1] == 0
    }

    fn level(&self) -> u8 {
        ((self.prop() >> 56) & 0x1f) as u8
    }

    fn object_type(&self) -> u8 {
        ((self.prop() >> 48) & 0xff) as u8
    }

    fn checksum(&self) -> u8 {
        if self.is_embedded() {
            ZIO_CHECKSUM_OFF
        } else {
            ((self.prop() >> 40) & 0xff) as u8
        }
    }

    fn compression(&self) -> u8 {
        ((self.prop() >> 32) & 0x7f) as u8
    }

    fn embedded_type(&self) -> u8 {
        ((self.prop() >> 40) & 0xff) as u8
    }

    fn uses_crypt(&self) -> bool {
        self.prop() & (1 << 61) != 0
    }

    /// Byte order of the block this pointer references.
    fn data_endian(&self) -> Endian {
        if self.prop() & (1 << 63) != 0 {
            Endian::Little
        } else {
            Endian::Big
        }
    }

    fn lsize(&self) -> u64 {
        if self.is_embedded() {
            self.prop() & ((1 << 25) - 1)
        } else {
            ((self.prop() & 0xffff) + 1) << SPA_MINBLOCKSHIFT
        }
    }

    fn psize(&self) -> u64 {
        if self.is_embedded() {
            (self.prop() >> 25) & 0x7f
        } else {
            (((self.prop() >> 16) & 0xffff) + 1) << SPA_MINBLOCKSHIFT
        }
    }

    /// Physical birth transaction group (the logical one when unset).
    fn physical_birth(&self) -> u64 {
        if self.words[9] != 0 {
            self.words[9]
        } else {
            self.words[10]
        }
    }

    fn stored_checksum(&self) -> [u64; 4] {
        [
            self.words[12],
            self.words[13],
            self.words[14],
            self.words[15],
        ]
    }

    fn dva(&self, index: usize) -> Option<Dva> {
        if index >= 3 {
            return None;
        }
        let word0 = self.words[index * 2];
        let word1 = self.words[index * 2 + 1];
        let asize = (word0 & 0x00ff_ffff) << SPA_MINBLOCKSHIFT;
        if asize == 0 {
            return None;
        }
        Some(Dva {
            vdev: (word0 >> 32) & 0x00ff_ffff,
            offset: (word1 & 0x7fff_ffff_ffff_ffff).checked_mul(1 << SPA_MINBLOCKSHIFT)?,
            gang: word1 >> 63 != 0,
        })
    }

    /// The payload words of an embedded block pointer, in byte order.
    fn embedded_payload(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        for (index, word) in self.words.iter().enumerate() {
            if index == 6 || index == 10 {
                continue;
            }
            out.extend_from_slice(&word.to_le_bytes());
        }
        let size = (self.psize() as usize).min(out.len());
        out.truncate(size);
        out
    }
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

/// Fletcher-4 over 32-bit words in the given byte order.
fn fletcher4(data: &[u8], endian: Endian) -> [u64; 4] {
    let mut a = 0u64;
    let mut b = 0u64;
    let mut c = 0u64;
    let mut d = 0u64;
    for chunk in data.chunks_exact(4) {
        let word = match endian {
            Endian::Little => u32::from_le_bytes(chunk.try_into().unwrap_or([0; 4])),
            Endian::Big => u32::from_be_bytes(chunk.try_into().unwrap_or([0; 4])),
        } as u64;
        a = a.wrapping_add(word);
        b = b.wrapping_add(a);
        c = c.wrapping_add(b);
        d = d.wrapping_add(c);
    }
    [a, b, c, d]
}

/// Fletcher-2 over alternating 64-bit words in the given byte order.
fn fletcher2(data: &[u8], endian: Endian) -> [u64; 4] {
    let mut a0 = 0u64;
    let mut a1 = 0u64;
    let mut b0 = 0u64;
    let mut b1 = 0u64;
    for (index, chunk) in data.chunks_exact(8).enumerate() {
        let word = match endian {
            Endian::Little => u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8])),
            Endian::Big => u64::from_be_bytes(chunk.try_into().unwrap_or([0; 8])),
        };
        if index % 2 == 0 {
            a0 = a0.wrapping_add(word);
            b0 = b0.wrapping_add(a0);
        } else {
            a1 = a1.wrapping_add(word);
            b1 = b1.wrapping_add(a1);
        }
    }
    [a0, a1, b0, b1]
}

/// SHA-256 check of a block with an embedded-checksum trailer.
///
/// As in OpenZFS, the block's trailer holds the expected checksum and the
/// block pointer's checksum field is the verifier written into the trailer
/// before hashing.
fn sha256_matches(raw: &[u8], verifier: [u64; 4], endian: Endian) -> bool {
    if raw.len() < 40 {
        return false;
    }
    let trailer = raw.len() - 40;
    if endian.u64(raw, trailer) != Some(ZEC_MAGIC) {
        // Not a trailer this reader understands; do not claim corruption.
        return true;
    }
    let mut expected = [0u64; 4];
    for (index, word) in expected.iter_mut().enumerate() {
        let Some(value) = endian.u64(raw, trailer + 8 + index * 8) else {
            return false;
        };
        *word = value;
    }
    let mut buf = raw.to_vec();
    for (index, word) in verifier.iter().enumerate() {
        let start = trailer + 8 + index * 8;
        let bytes = endian.word64(*word);
        if let Some(slot) = buf.get_mut(start..start + 8) {
            slot.copy_from_slice(&bytes);
        }
    }
    let digest = Sha256::digest(&buf);
    let mut words = [0u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let hi = u32::from_be_bytes(
            digest[index * 8..index * 8 + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        let lo = u32::from_be_bytes(
            digest[index * 8 + 4..index * 8 + 8]
                .try_into()
                .unwrap_or([0; 4]),
        );
        *word = (u64::from(hi) << 32) | u64::from(lo);
    }
    words == expected
}

/// Verify the checksum of one block.
///
/// Returns `true` when the checksum matches or the algorithm is one the
/// reader cannot compute. Mixed byte order between the block and its block
/// pointer is not judged, since a byteswapped checksum needs the writer's
/// byte order.
fn verify_checksum(bp: &Blkptr, raw: &[u8]) -> bool {
    let stored = bp.stored_checksum();
    let endian = bp.data_endian();
    match bp.checksum() {
        ZIO_CHECKSUM_OFF => true,
        ZIO_CHECKSUM_FLETCHER_2 => endian != bp.endian || fletcher2(raw, endian) == stored,
        ZIO_CHECKSUM_FLETCHER_4 => endian != bp.endian || fletcher4(raw, endian) == stored,
        ZIO_CHECKSUM_SHA256 => sha256_matches(raw, stored, endian),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------------

/// LZJB decompression.
fn lzjb_decompress(src: &[u8], dlen: usize) -> Result<Vec<u8>, ZfsError> {
    const MATCH_BITS: u32 = 6;
    const MATCH_MIN: usize = 3;
    const OFFSET_MASK: usize = (1 << (16 - MATCH_BITS)) - 1;

    let mut dst = Vec::with_capacity(dlen.min(MAX_BLOCK_SIZE as usize));
    let mut pos = 0usize;
    let mut copymap = 0u8;
    let mut copymask = 1u8 << 7;
    while dst.len() < dlen {
        copymask <<= 1;
        if copymask == 0 {
            copymask = 1;
            copymap = *src
                .get(pos)
                .ok_or(ZfsError::BadCompression(ZIO_COMPRESS_LZJB))?;
            pos += 1;
        }
        if pos >= src.len() {
            break;
        }
        if copymap & copymask != 0 {
            let first = src[pos];
            let second = *src
                .get(pos + 1)
                .ok_or(ZfsError::BadCompression(ZIO_COMPRESS_LZJB))?;
            pos += 2;
            let mut length = ((first >> (8 - MATCH_BITS)) as usize) + MATCH_MIN;
            let offset = (((first as usize) << 8) | second as usize) & OFFSET_MASK;
            if offset == 0 || offset > dst.len() {
                return Err(ZfsError::BadCompression(ZIO_COMPRESS_LZJB));
            }
            let mut copy = dst.len() - offset;
            while length > 0 && dst.len() < dlen {
                let byte = dst[copy];
                dst.push(byte);
                copy += 1;
                length -= 1;
            }
        } else {
            dst.push(src[pos]);
            pos += 1;
        }
    }
    if dst.len() < dlen {
        return Err(ZfsError::BadCompression(ZIO_COMPRESS_LZJB));
    }
    Ok(dst)
}

/// LZ4 decompression of a ZFS block.
///
/// ZFS stores the exact compressed length as a big-endian word in front of
/// the LZ4 block; the rest of the allocated block is padding.
fn decompress_lz4(raw: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
    let size = Endian::Big
        .u32(raw, 0)
        .ok_or(ZfsError::BadCompression(ZIO_COMPRESS_LZ4))? as usize;
    let end = size
        .checked_add(4)
        .ok_or(ZfsError::BadCompression(ZIO_COMPRESS_LZ4))?;
    let body = raw
        .get(4..end)
        .ok_or(ZfsError::BadCompression(ZIO_COMPRESS_LZ4))?;
    compress::decompress_lz4_block(body, lsize)
        .map_err(|_| ZfsError::BadCompression(ZIO_COMPRESS_LZ4))
}

/// Decompress one block.
fn decompress(algorithm: u8, raw: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
    match algorithm {
        ZIO_COMPRESS_INHERIT | ZIO_COMPRESS_OFF => {
            if raw.len() < lsize {
                return Err(ZfsError::BadCompression(algorithm));
            }
            Ok(raw[..lsize].to_vec())
        }
        ZIO_COMPRESS_LZJB => lzjb_decompress(raw, lsize),
        ZIO_COMPRESS_EMPTY => Ok(vec![0; lsize]),
        ZIO_COMPRESS_GZIP1..=ZIO_COMPRESS_GZIP9 => {
            compress::decompress_as(Compression::Zlib, raw, lsize)
                .map_err(|_| ZfsError::BadCompression(algorithm))
        }
        ZIO_COMPRESS_LZ4 => decompress_lz4(raw, lsize),
        ZIO_COMPRESS_ZSTD => compress::decompress_as(Compression::Zstd, raw, lsize)
            .map_err(|_| ZfsError::BadCompression(algorithm)),
        other => Err(ZfsError::UnsupportedCompression(other)),
    }
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

/// A logical block read from the image, with the byte order it was written in.
#[derive(Clone, Debug)]
struct Block {
    data: Vec<u8>,
    endian: Endian,
}

/// A budget of block reads, shared by one walk.
#[derive(Clone, Debug)]
struct Budget {
    left: u32,
}

impl Budget {
    fn new(limit: u32) -> Self {
        Self { left: limit }
    }

    fn spend(&mut self) -> Result<(), ZfsError> {
        if self.left == 0 {
            return Err(ZfsError::TooManyBlocks);
        }
        self.left -= 1;
        Ok(())
    }
}

/// The bytes of one pool image, with block-level access.
struct Space<'a> {
    bytes: &'a [u8],
}

impl Space<'_> {
    /// Read and verify a block pointer, returning its logical contents.
    fn read_bp(&self, bp: &Blkptr, budget: &mut Budget) -> Result<Block, ZfsError> {
        self.read_bp_inner(bp, budget, 0)
    }

    fn read_bp_inner(
        &self,
        bp: &Blkptr,
        budget: &mut Budget,
        gang_depth: usize,
    ) -> Result<Block, ZfsError> {
        budget.spend()?;
        let lsize = bp.lsize();
        if lsize > MAX_BLOCK_SIZE {
            return Err(ZfsError::TooLarge(lsize));
        }
        let lsize = lsize as usize;
        let data_endian = bp.data_endian();
        if bp.is_embedded() {
            // spa.h defines exactly three embedded types. DATA carries a
            // compressed payload in the pointer; RESERVED has no defined
            // payload semantics; REDACTED marks data that was deliberately
            // excluded from a redacted send, so reading it is an error in
            // the DMU rather than a zero block. Anything else is unknown.
            match bp.embedded_type() {
                BP_EMBEDDED_TYPE_DATA => {}
                BP_EMBEDDED_TYPE_RESERVED => {
                    return Err(ZfsError::Unsupported(
                        "reserved embedded block pointer type",
                    ));
                }
                BP_EMBEDDED_TYPE_REDACTED => {
                    return Err(ZfsError::Unsupported("redacted embedded block pointer"));
                }
                _ => return Err(ZfsError::Unsupported("embedded block pointer type")),
            }
            let payload = bp.embedded_payload();
            let data = decompress(bp.compression(), &payload, lsize)?;
            return Ok(Block {
                data,
                endian: data_endian,
            });
        }
        if bp.is_hole() {
            return Ok(Block {
                data: vec![0; lsize],
                endian: data_endian,
            });
        }
        let psize = bp.psize();
        if psize == 0 || psize > MAX_ALLOC_SIZE {
            return Err(ZfsError::TooLarge(psize));
        }
        let psize = psize as usize;
        let mut last_error = None;
        for index in 0..3 {
            let Some(dva) = bp.dva(index) else {
                continue;
            };
            if dva.gang {
                match self.read_gang(bp, &dva, psize, lsize, budget, gang_depth) {
                    Ok(block) => return Ok(block),
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                }
            }
            let Some(physical) = dva.offset.checked_add(VDEV_LABEL_START_SIZE) else {
                continue;
            };
            let Some(end) = physical.checked_add(psize as u64) else {
                continue;
            };
            if end > self.bytes.len() as u64 {
                last_error = Some(ZfsError::OutOfBounds {
                    offset: physical,
                    length: psize as u64,
                });
                continue;
            }
            let raw = &self.bytes[physical as usize..end as usize];
            if !verify_checksum(bp, raw) {
                last_error = Some(ZfsError::BadChecksum {
                    algorithm: checksum_name(bp.checksum()),
                });
                continue;
            }
            let data = decompress(bp.compression(), raw, lsize)?;
            return Ok(Block {
                data,
                endian: data_endian,
            });
        }
        Err(last_error.unwrap_or(ZfsError::BadBlockPointer("no readable DVA")))
    }

    /// Read a gang block whose header sits at this DVA copy of `leader`.
    ///
    /// A gang header is an array of member block pointers followed by
    /// padding and a `zio_eck_t` trailer: 512 bytes in old-style headers,
    /// up to the vdev's minimum allocation in dynamic ones. Member data
    /// is read through the ordinary block-pointer path, in slot order, so
    /// members may be compressed or (boundedly) ganged themselves. When
    /// the leader itself is compressed, its members are uncompressed
    /// fragments of the compressed stream and are decompressed here;
    /// otherwise the members' logical data concatenates to the leader's
    /// logical size. Parsing stops once that target is met, so trailing
    /// unused (hole) slots are never followed.
    fn read_gang(
        &self,
        leader: &Blkptr,
        dva: &Dva,
        psize: usize,
        lsize: usize,
        budget: &mut Budget,
        gang_depth: usize,
    ) -> Result<Block, ZfsError> {
        if gang_depth >= MAX_GANG_DEPTH {
            return Err(ZfsError::Unsupported("gang block nesting too deep"));
        }
        let endian = leader.data_endian();
        let physical = dva
            .offset
            .checked_add(VDEV_LABEL_START_SIZE)
            .ok_or(ZfsError::BadBlockPointer("gang offset overflow"))?;
        let physical_usize = usize::try_from(physical).map_err(|_| ZfsError::OutOfBounds {
            offset: physical,
            length: psize as u64,
        })?;
        let remaining = (self.bytes.len() as u64).saturating_sub(physical);

        // A header carrying its trailer magic at a power-of-two size is a
        // real (old-style or dynamic) header; verify its SHA-256 checksum,
        // whose verifier is the <vdev, offset, physical birth> tuple. A
        // header without a trailer is read as a plain pointer array
        // bounded by the leader's physical size.
        let mut header_len = None;
        let mut size = GANG_HEADER_MIN_SIZE;
        while size <= GANG_HEADER_MAX_SIZE {
            if size as u64 > remaining {
                break;
            }
            let at = physical_usize + size - GANG_TRAILER_SIZE;
            if endian.u64(self.bytes, at) == Some(ZEC_MAGIC) {
                header_len = Some(size);
                break;
            }
            size *= 2;
        }
        let (header_len, has_trailer) = match header_len {
            Some(size) => (size, true),
            None => {
                if psize as u64 > remaining {
                    return Err(ZfsError::OutOfBounds {
                        offset: physical,
                        length: psize as u64,
                    });
                }
                (psize, false)
            }
        };
        let header_end = physical_usize
            .checked_add(header_len)
            .ok_or(ZfsError::BadBlockPointer("gang header overflow"))?;
        let header = self
            .bytes
            .get(physical_usize..header_end)
            .ok_or(ZfsError::BadBlockPointer("truncated gang header"))?;
        if has_trailer {
            let verifier = [
                dva.vdev,
                dva.offset >> SPA_MINBLOCKSHIFT,
                leader.physical_birth(),
                0,
            ];
            if !sha256_matches(header, verifier, endian) {
                return Err(ZfsError::BadChecksum {
                    algorithm: checksum_name(ZIO_CHECKSUM_GANG_HEADER),
                });
            }
        }

        let slots = if has_trailer {
            (header_len - GANG_TRAILER_SIZE) / BP_SIZE
        } else {
            header_len / BP_SIZE
        };
        if slots == 0 || slots > MAX_GANG_MEMBERS {
            return Err(ZfsError::BadBlockPointer("gang member count"));
        }

        let leader_compressed = !matches!(
            leader.compression(),
            ZIO_COMPRESS_INHERIT | ZIO_COMPRESS_OFF
        );
        let target = if leader_compressed { psize } else { lsize };
        let mut out = Vec::with_capacity(target.min(MAX_BLOCK_SIZE as usize));
        for slot in 0..slots {
            let member = Blkptr::parse(header, slot * BP_SIZE, endian)?;
            if member.is_hole() {
                continue;
            }
            let block = self.read_bp_inner(&member, budget, gang_depth + 1)?;
            out.extend_from_slice(&block.data);
            if out.len() > target {
                return Err(ZfsError::BadBlockPointer("gang members exceed leader size"));
            }
            if out.len() == target {
                break;
            }
        }
        if out.len() != target {
            return Err(ZfsError::BadBlockPointer("gang block size mismatch"));
        }
        let data = if leader_compressed {
            decompress(leader.compression(), &out, lsize)?
        } else {
            out
        };
        Ok(Block { data, endian })
    }

    /// Read logical block `blkid` of the object described by `dn`.
    fn read_block(&self, dn: &Dnode, blkid: u64, budget: &mut Budget) -> Result<Block, ZfsError> {
        let data_block_size = u64::from(dn.datablkszsec) << SPA_MINBLOCKSHIFT;
        if data_block_size == 0 || data_block_size > MAX_BLOCK_SIZE {
            return Err(ZfsError::InvalidDnode("data block size"));
        }
        if blkid > dn.maxblkid {
            return Err(ZfsError::ObjectNotFound(blkid));
        }
        let nlevels = usize::from(dn.nlevels.max(1));
        if nlevels > DN_MAX_LEVELS {
            return Err(ZfsError::TreeTooDeep);
        }
        let epbs = u32::from(dn.indblkshift)
            .checked_sub(SPA_BLKPTRSHIFT)
            .ok_or(ZfsError::InvalidDnode("indirect block shift"))?;
        if epbs == 0 || epbs > 14 {
            return Err(ZfsError::InvalidDnode("indirect block shift"));
        }
        let mask = (1u64 << epbs) - 1;
        let top_shift = epbs
            .checked_mul(nlevels as u32 - 1)
            .filter(|shift| *shift < 64)
            .ok_or(ZfsError::TreeTooDeep)?;

        let top_index = ((blkid >> top_shift) & mask) as usize;
        let top = *dn
            .blkptr
            .get(top_index)
            .ok_or(ZfsError::ObjectNotFound(blkid))?;
        let mut bp = top;
        let mut level = nlevels - 1;
        loop {
            if bp.is_hole() {
                return Ok(Block {
                    data: vec![0; data_block_size as usize],
                    endian: bp.data_endian(),
                });
            }
            let block = self.read_bp(&bp, budget)?;
            if level == 0 {
                return Ok(block);
            }
            let index = ((blkid >> (epbs * (level as u32 - 1))) & mask) as usize;
            let offset = index
                .checked_mul(BP_SIZE)
                .ok_or(ZfsError::BadBlockPointer("indirect index"))?;
            bp = Blkptr::parse(&block.data, offset, block.endian)?;
            level -= 1;
        }
    }
}

/// Human-readable checksum name.
fn checksum_name(checksum: u8) -> &'static str {
    match checksum {
        ZIO_CHECKSUM_OFF => "off",
        ZIO_CHECKSUM_FLETCHER_2 => "fletcher2",
        ZIO_CHECKSUM_FLETCHER_4 => "fletcher4",
        ZIO_CHECKSUM_SHA256 => "SHA-256",
        3 => "label",
        4 => "gang header",
        5 => "zilog",
        9 => "zilog2",
        10 => "SHA-512",
        11 => "Skein",
        12 => "Edon-R",
        13 => "BLAKE3",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Dnodes
// ---------------------------------------------------------------------------

/// One decoded dnode.
#[derive(Clone, Debug)]
struct Dnode {
    dn_type: u8,
    indblkshift: u8,
    nlevels: u8,
    bonustype: u8,
    datablkszsec: u16,
    maxblkid: u64,
    blkptr: Vec<Blkptr>,
    bonus: Vec<u8>,
    spill: Option<Blkptr>,
    endian: Endian,
}

impl Dnode {
    fn parse(data: &[u8], offset: usize, endian: Endian) -> Result<Self, ZfsError> {
        let core_end = offset
            .checked_add(1 << DNODE_SHIFT)
            .ok_or(ZfsError::InvalidDnode("core offset overflow"))?;
        let core = data
            .get(offset..core_end)
            .ok_or(ZfsError::InvalidDnode("truncated core"))?;
        let dn_type = core[0];
        let indblkshift = core[1];
        let nlevels = core[2];
        let nblkptr = core[3] as usize;
        let bonustype = core[4];
        let flags = core[7];
        let datablkszsec = endian
            .u16(core, 8)
            .ok_or(ZfsError::InvalidDnode("truncated block size"))?;
        let bonuslen = endian
            .u16(core, 10)
            .ok_or(ZfsError::InvalidDnode("truncated bonus length"))?
            as usize;
        let extra_slots = core[14] as usize;
        let maxblkid = endian
            .u64(core, 16)
            .ok_or(ZfsError::InvalidDnode("truncated max block"))?;

        if extra_slots >= DNODE_MAX_SLOTS {
            return Err(ZfsError::InvalidDnode("too many dnode slots"));
        }
        let slots = extra_slots + 1;
        let dnode_size = slots * (1 << DNODE_SHIFT);
        let end = offset
            .checked_add(dnode_size)
            .ok_or(ZfsError::InvalidDnode("dnode offset overflow"))?;
        if end > data.len() {
            return Err(ZfsError::InvalidDnode("dnode beyond its block"));
        }
        if nblkptr > 3 {
            return Err(ZfsError::InvalidDnode("too many block pointers"));
        }
        let bp_bytes = nblkptr * BP_SIZE;
        let has_spill = flags & DNODE_FLAG_SPILL_BLKPTR != 0;
        let tail = dnode_size
            .checked_sub(DNODE_CORE_SIZE + bp_bytes + if has_spill { BP_SIZE } else { 0 })
            .ok_or(ZfsError::InvalidDnode("dnode tail underflow"))?;
        if bonuslen > tail {
            return Err(ZfsError::InvalidDnode("bonus longer than its dnode"));
        }

        let mut blkptr = Vec::with_capacity(nblkptr);
        for index in 0..nblkptr {
            let at = offset + DNODE_CORE_SIZE + index * BP_SIZE;
            blkptr.push(Blkptr::parse(data, at, endian)?);
        }
        let bonus_start = offset + DNODE_CORE_SIZE + bp_bytes;
        let bonus_end = bonus_start
            .checked_add(bonuslen)
            .ok_or(ZfsError::InvalidDnode("bonus offset overflow"))?;
        let bonus = data
            .get(bonus_start..bonus_end)
            .ok_or(ZfsError::InvalidDnode("truncated bonus"))?
            .to_vec();
        let spill = if has_spill {
            Some(Blkptr::parse(data, end - BP_SIZE, endian)?)
        } else {
            None
        };

        Ok(Self {
            dn_type,
            indblkshift,
            nlevels,
            bonustype,
            datablkszsec,
            maxblkid,
            blkptr,
            bonus,
            spill,
            endian,
        })
    }

    /// Data block size in bytes.
    fn data_block_size(&self) -> u64 {
        u64::from(self.datablkszsec) << SPA_MINBLOCKSHIFT
    }

    fn is_dir(&self) -> bool {
        self.dn_type == DMU_OT_DIRECTORY_CONTENTS
    }
}

// ---------------------------------------------------------------------------
// Object sets
// ---------------------------------------------------------------------------

/// A decoded object set: its metadnode and type.
#[derive(Clone, Debug)]
struct Objset {
    meta: Dnode,
    os_type: u64,
}

impl Objset {
    fn parse(block: &Block) -> Result<Self, ZfsError> {
        if block.data.len() < OBJSET_PHYS_SIZE_V1 {
            return Err(ZfsError::InvalidDnode("object set block too small"));
        }
        let meta = Dnode::parse(&block.data, 0, block.endian)?;
        if meta.dn_type != DMU_OT_DNODE && meta.dn_type != 0 {
            return Err(ZfsError::InvalidDnode("object set metadnode type"));
        }
        let os_type = if block.data.len() >= OS_TYPE_OFFSET + 8 {
            block.endian.u64(&block.data, OS_TYPE_OFFSET).unwrap_or(0)
        } else {
            0
        };
        Ok(Self { meta, os_type })
    }
}

// ---------------------------------------------------------------------------
// ZAP
// ---------------------------------------------------------------------------

/// One ZAP value: raw integer bytes in the byte order they were written in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ZapValue {
    bytes: Vec<u8>,
    int_size: usize,
    endian: Endian,
}

impl ZapValue {
    fn u64(&self) -> Option<u64> {
        if self.int_size < 8 {
            return None;
        }
        self.endian.u64(&self.bytes, 0)
    }

    fn u16_at(&self, index: usize) -> Option<u16> {
        if self.int_size != 2 {
            return None;
        }
        self.endian.u16(&self.bytes, index * 2)
    }

    fn u16s(&self) -> Vec<u16> {
        if self.int_size != 2 {
            return Vec::new();
        }
        (0..self.bytes.len() / 2)
            .filter_map(|index| self.u16_at(index))
            .collect()
    }
}

/// One ZAP name/value pair.
#[derive(Clone, Debug)]
struct ZapEntry {
    name: String,
    value: ZapValue,
}

impl Space<'_> {
    /// Read every entry of a ZAP object.
    fn read_zap(&self, dn: &Dnode, budget: &mut Budget) -> Result<Vec<ZapEntry>, ZfsError> {
        let block_size = usize::try_from(dn.data_block_size())
            .map_err(|_| ZfsError::InvalidZap("block size"))?;
        if !(512..=MAX_BLOCK_SIZE as usize).contains(&block_size) {
            return Err(ZfsError::InvalidZap("block size"));
        }
        let header = self.read_block(dn, 0, budget)?;
        let endian = header.endian;
        let block_type = endian
            .u64(&header.data, 0)
            .ok_or(ZfsError::InvalidZap("truncated header"))?;
        match block_type {
            ZBT_MICRO => self.read_micro_zap(&header.data, block_size, endian),
            ZBT_HEADER => self.read_fat_zap(dn, &header, block_size, budget),
            _ => Err(ZfsError::InvalidZap("unknown block type")),
        }
    }

    fn read_micro_zap(
        &self,
        data: &[u8],
        block_size: usize,
        endian: Endian,
    ) -> Result<Vec<ZapEntry>, ZfsError> {
        if block_size < MZAP_ENT_LEN {
            return Err(ZfsError::InvalidZap("micro block too small"));
        }
        let chunks = block_size / MZAP_ENT_LEN - 1;
        let mut entries = Vec::new();
        for index in 0..chunks {
            let at = (index + 1) * MZAP_ENT_LEN;
            let entry = data
                .get(at..at + MZAP_ENT_LEN)
                .ok_or(ZfsError::InvalidZap("truncated micro entry"))?;
            let name_bytes = &entry[14..MZAP_ENT_LEN];
            let name_end = name_bytes
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(name_bytes.len());
            if name_end == 0 {
                continue;
            }
            if entries.len() >= MAX_ZAP_ENTRIES {
                return Err(ZfsError::ZapTooLarge);
            }
            let value = endian
                .u64(entry, 0)
                .ok_or(ZfsError::InvalidZap("truncated micro value"))?;
            entries.push(ZapEntry {
                name: String::from_utf8_lossy(&name_bytes[..name_end]).into_owned(),
                value: ZapValue {
                    bytes: endian.word64(value).to_vec(),
                    int_size: 8,
                    endian,
                },
            });
        }
        Ok(entries)
    }

    fn read_fat_zap(
        &self,
        dn: &Dnode,
        header: &Block,
        block_size: usize,
        budget: &mut Budget,
    ) -> Result<Vec<ZapEntry>, ZfsError> {
        let endian = header.endian;
        let header = &header.data;
        let magic = endian
            .u64(header, 8)
            .ok_or(ZfsError::InvalidZap("truncated magic"))?;
        if magic != ZAP_MAGIC {
            return Err(ZfsError::InvalidZap("bad magic"));
        }
        let shift = endian
            .u64(header, 32)
            .ok_or(ZfsError::InvalidZap("truncated pointer table"))?;
        let numblks = endian
            .u64(header, 24)
            .ok_or(ZfsError::InvalidZap("truncated pointer table"))?;
        let ptrtbl_blk = endian
            .u64(header, 16)
            .ok_or(ZfsError::InvalidZap("truncated pointer table"))?;
        if shift > 40 {
            return Err(ZfsError::ZapTooLarge);
        }
        let slots = 1u64 << shift;
        if slots > MAX_ZAP_SLOTS {
            return Err(ZfsError::ZapTooLarge);
        }

        let mut leaves = BTreeSet::new();
        if numblks == 0 {
            let first = block_size >> 4; // half the block, in words
            for index in 0..slots as usize {
                let at = (first + index) * 8;
                let leaf = endian.u64(header, at).unwrap_or(0);
                if leaf != 0 && leaves.insert(leaf) && leaves.len() > MAX_ZAP_LEAVES {
                    return Err(ZfsError::ZapTooLarge);
                }
            }
        } else {
            let per_block = (block_size / 8) as u64;
            let total = numblks
                .checked_mul(per_block)
                .ok_or(ZfsError::ZapTooLarge)?;
            if total > MAX_ZAP_SLOTS {
                return Err(ZfsError::ZapTooLarge);
            }
            for table in 0..numblks {
                let block_id = ptrtbl_blk.checked_add(table).ok_or(ZfsError::ZapTooLarge)?;
                let block = self.read_block(dn, block_id, budget)?;
                for index in 0..per_block as usize {
                    let leaf = block.endian.u64(&block.data, index * 8).unwrap_or(0);
                    if leaf != 0 && leaves.insert(leaf) && leaves.len() > MAX_ZAP_LEAVES {
                        return Err(ZfsError::ZapTooLarge);
                    }
                }
            }
        }

        let mut entries = Vec::new();
        let mut bytes = 0usize;
        for leaf_blk in leaves {
            let leaf = self.read_block(dn, leaf_blk, budget)?;
            bytes = bytes
                .checked_add(self.read_zap_leaf(&leaf, block_size, &mut entries)?)
                .filter(|bytes| *bytes <= MAX_ZAP_BYTES)
                .ok_or(ZfsError::ZapTooLarge)?;
            if entries.len() >= MAX_ZAP_ENTRIES {
                return Err(ZfsError::ZapTooLarge);
            }
        }
        Ok(entries)
    }

    fn read_zap_leaf(
        &self,
        leaf: &Block,
        block_size: usize,
        entries: &mut Vec<ZapEntry>,
    ) -> Result<usize, ZfsError> {
        let endian = leaf.endian;
        let data = &leaf.data;
        let block_type = endian
            .u64(data, 0)
            .ok_or(ZfsError::InvalidZap("truncated leaf"))?;
        if block_type != ZBT_LEAF {
            return Err(ZfsError::InvalidZap("bad leaf type"));
        }
        let magic = endian
            .u32(data, 16)
            .ok_or(ZfsError::InvalidZap("truncated leaf magic"))?;
        if magic != ZAP_LEAF_MAGIC {
            return Err(ZfsError::InvalidZap("bad leaf magic"));
        }
        let hash_entries = block_size >> 5;
        let chunks = block_size
            .checked_sub(2 * hash_entries)
            .ok_or(ZfsError::InvalidZap("leaf size"))?
            / ZAP_LEAF_CHUNKSIZE;
        let chunks = chunks
            .checked_sub(2)
            .ok_or(ZfsError::InvalidZap("leaf size"))?;
        let chunk_base = 2 * ZAP_LEAF_CHUNKSIZE + hash_entries * 2;
        let mut bytes = 0usize;

        for index in 0..chunks {
            let at = chunk_base + index * ZAP_LEAF_CHUNKSIZE;
            let chunk = data
                .get(at..at + ZAP_LEAF_CHUNKSIZE)
                .ok_or(ZfsError::InvalidZap("truncated chunk"))?;
            if chunk[0] != ZAP_CHUNK_ENTRY {
                continue;
            }
            if entries.len() >= MAX_ZAP_ENTRIES {
                return Err(ZfsError::ZapTooLarge);
            }
            let int_size = chunk[1] as usize;
            let name_chunk = endian.u16(chunk, 4).unwrap_or(CHAIN_END);
            let name_len = endian.u16(chunk, 6).unwrap_or(0) as usize;
            let value_chunk = endian.u16(chunk, 8).unwrap_or(CHAIN_END);
            let value_len = endian.u16(chunk, 10).unwrap_or(0) as usize;

            let mut name =
                self.read_leaf_array(data, endian, chunk_base, name_chunk, name_len, chunks)?;
            while name.last() == Some(&0) {
                name.pop();
            }
            let value_len = value_len
                .checked_mul(int_size)
                .ok_or(ZfsError::InvalidZap("value length"))?;
            let value =
                self.read_leaf_array(data, endian, chunk_base, value_chunk, value_len, chunks)?;
            bytes = bytes
                .checked_add(name.len() + value.len())
                .ok_or(ZfsError::ZapTooLarge)?;
            entries.push(ZapEntry {
                name: String::from_utf8_lossy(&name).into_owned(),
                value: ZapValue {
                    bytes: value,
                    int_size,
                    endian,
                },
            });
        }
        Ok(bytes)
    }

    fn read_leaf_array(
        &self,
        leaf: &[u8],
        endian: Endian,
        chunk_base: usize,
        mut chunk: u16,
        length: usize,
        chunks: usize,
    ) -> Result<Vec<u8>, ZfsError> {
        let mut out = Vec::with_capacity(length.min(4096));
        let mut steps = 0usize;
        while out.len() < length {
            if chunk == CHAIN_END || chunk as usize >= chunks {
                return Err(ZfsError::InvalidZap("bad chunk chain"));
            }
            steps += 1;
            if steps > chunks {
                return Err(ZfsError::InvalidZap("cyclic chunk chain"));
            }
            let at = chunk_base
                .checked_add(chunk as usize * ZAP_LEAF_CHUNKSIZE)
                .ok_or(ZfsError::InvalidZap("chunk offset"))?;
            let data = leaf
                .get(at..at + ZAP_LEAF_CHUNKSIZE)
                .ok_or(ZfsError::InvalidZap("truncated array chunk"))?;
            if data[0] != ZAP_CHUNK_ARRAY {
                return Err(ZfsError::InvalidZap("chunk is not an array"));
            }
            let take = (length - out.len()).min(ZAP_LEAF_ARRAY_BYTES);
            out.extend_from_slice(&data[1..1 + take]);
            chunk = endian.u16(data, 22).unwrap_or(CHAIN_END);
        }
        Ok(out)
    }
}

impl Space<'_> {
    /// Read the dnode of `object` from an object set.
    fn read_dnode(&self, os: &Objset, object: u64, budget: &mut Budget) -> Result<Dnode, ZfsError> {
        if object == 0 {
            return Ok(os.meta.clone());
        }
        let block_size = os.meta.data_block_size();
        if block_size == 0 || !block_size.is_power_of_two() || block_size > (1 << 16) {
            return Err(ZfsError::InvalidDnode("metadnode block size"));
        }
        let epbs = block_size.trailing_zeros() - SPA_MINBLOCKSHIFT;
        if epbs == 0 || epbs > 7 {
            return Err(ZfsError::InvalidDnode("metadnode slot shift"));
        }
        let blkid = object >> epbs;
        let index = (object & ((1 << epbs) - 1)) as usize;
        let block = self.read_block(&os.meta, blkid, budget)?;
        let offset = index
            .checked_mul(1 << DNODE_SHIFT)
            .ok_or(ZfsError::InvalidDnode("dnode slot offset"))?;
        Dnode::parse(&block.data, offset, block.endian)
    }

    /// Look up a 64-bit value in a ZAP object.
    fn zap_lookup_u64(
        &self,
        dn: &Dnode,
        name: &str,
        budget: &mut Budget,
    ) -> Result<Option<u64>, ZfsError> {
        let entries = self.read_zap(dn, budget)?;
        Ok(entries
            .iter()
            .find(|entry| entry.name == name)
            .and_then(|entry| entry.value.u64()))
    }
}

// ---------------------------------------------------------------------------
// Pool metadata
// ---------------------------------------------------------------------------

/// Configuration read from one vdev label.
#[derive(Clone, Debug)]
struct LabelConfig {
    txg: u64,
    name: String,
    version: u64,
    state: u64,
    pool_guid: u64,
    vdev_guid: u64,
    ashift: u32,
    vdev_type: String,
    vdev_children: usize,
    hostname: Option<String>,
    features: Vec<String>,
}

/// Offset of label `label` within a vdev of `psize` bytes.
fn label_offset(psize: u64, label: usize) -> Option<u64> {
    let label_size = VDEV_LABEL_SIZE as u64;
    let base = (label as u64).checked_mul(label_size)?;
    if label < 2 {
        Some(base)
    } else {
        let tail = psize.checked_sub(2 * label_size)?;
        tail.checked_add((label as u64 - 2) * label_size)
    }
}

/// Parse one vdev label's configuration nvlist.
fn parse_label(bytes: &[u8], start: usize) -> Result<LabelConfig, ZfsError> {
    let phys = start
        .checked_add(VDEV_PHYS_OFFSET)
        .ok_or(ZfsError::BadNvlist("label offset"))?;
    let end = phys
        .checked_add(VDEV_PHYS_SIZE)
        .ok_or(ZfsError::BadNvlist("label size"))?;
    let raw = bytes.get(phys..end).ok_or(ZfsError::TooShort {
        needed: end,
        available: bytes.len(),
    })?;
    let (list, _) = parse_nvlist(raw, 0, true, 0)?;

    let name = list
        .string("name")
        .filter(|name| !name.is_empty())
        .ok_or(ZfsError::BadNvlist("missing pool name"))?
        .to_string();
    let version = list.u64("version").unwrap_or(0);
    let state = list.u64("state").unwrap_or(0);
    let txg = list.u64("txg").unwrap_or(0);
    let pool_guid = list.u64("pool_guid").unwrap_or(0);
    let vdev_guid = list.u64("guid").unwrap_or(0);
    let hostname = list.string("hostname").map(str::to_string);
    let tree = list.list("vdev_tree");
    let ashift = tree
        .and_then(|tree| tree.u64("ashift"))
        .unwrap_or(9)
        .clamp(9, 16) as u32;
    let vdev_type = tree
        .and_then(|tree| tree.string("type"))
        .unwrap_or("unknown")
        .to_string();
    let vdev_children = tree
        .and_then(|tree| tree.list_array_len("children"))
        .unwrap_or(0);
    let mut features = Vec::new();
    if let Some(features_list) = list.list("features_for_read") {
        features.extend(features_list.pairs.iter().map(|(name, _)| name.clone()));
    }
    Ok(LabelConfig {
        txg,
        name,
        version,
        state,
        pool_guid,
        vdev_guid,
        ashift,
        vdev_type,
        vdev_children,
        hostname,
        features,
    })
}

/// Parse all four labels and keep the newest valid configuration.
fn parse_labels(bytes: &[u8]) -> Result<LabelConfig, ZfsError> {
    let psize = (bytes.len() & !(VDEV_LABEL_SIZE - 1)) as u64;
    if psize < VDEV_LABEL_SIZE as u64 {
        return Err(ZfsError::TooShort {
            needed: VDEV_LABEL_SIZE,
            available: bytes.len(),
        });
    }
    let mut best: Option<LabelConfig> = None;
    for label in 0..VDEV_LABELS {
        let Some(start) = label_offset(psize, label) else {
            continue;
        };
        let Ok(start) = usize::try_from(start) else {
            continue;
        };
        let Ok(config) = parse_label(bytes, start) else {
            continue;
        };
        if best.as_ref().is_none_or(|best| config.txg > best.txg) {
            best = Some(config);
        }
    }
    best.ok_or(ZfsError::BadNvlist("no valid vdev label"))
}

/// The selected uberblock.
#[derive(Clone, Debug)]
struct Uberblock {
    txg: u64,
    timestamp: u64,
    version: u64,
    endian: Endian,
    rootbp: Blkptr,
}

/// Collect the uberblocks of every label, newest first. The flag reports
/// whether any uberblock magic was seen at all.
fn find_uberblocks(bytes: &[u8]) -> (bool, Vec<Uberblock>) {
    let psize = (bytes.len() & !(VDEV_LABEL_SIZE - 1)) as u64;
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut magic_seen = false;
    for label in 0..VDEV_LABELS {
        let Some(start) = label_offset(psize, label) else {
            continue;
        };
        let Some(ring) = start.checked_add(VDEV_UBERBLOCK_OFFSET as u64) else {
            continue;
        };
        let Ok(ring) = usize::try_from(ring) else {
            continue;
        };
        let Some(ring_end) = ring.checked_add(VDEV_UBERBLOCK_RING) else {
            continue;
        };
        if ring_end > bytes.len() {
            continue;
        }
        for slot in 0..VDEV_UBERBLOCK_RING / UBERBLOCK_SIZE {
            let at = ring + slot * UBERBLOCK_SIZE;
            for endian in [Endian::Little, Endian::Big] {
                if endian.u64(bytes, at) != Some(UBERBLOCK_MAGIC) {
                    continue;
                }
                magic_seen = true;
                let version = endian.u64(bytes, at + 8).unwrap_or(0);
                let txg = endian.u64(bytes, at + 16).unwrap_or(0);
                let timestamp = endian.u64(bytes, at + 32).unwrap_or(0);
                if version == 0 || version > SPA_VERSION_MAX || txg == 0 {
                    continue;
                }
                let Ok(rootbp) = Blkptr::parse(bytes, at + 40, endian) else {
                    continue;
                };
                let key = (txg, timestamp, rootbp.words[0], rootbp.words[1]);
                if !seen.insert(key) {
                    continue;
                }
                found.push(Uberblock {
                    txg,
                    timestamp,
                    version,
                    endian,
                    rootbp,
                });
            }
        }
    }
    found.sort_by(|a, b| b.txg.cmp(&a.txg).then(b.timestamp.cmp(&a.timestamp)));
    found.truncate(MAX_UBERBLOCK_CANDIDATES);
    (magic_seen, found)
}

// ---------------------------------------------------------------------------
// Public pool reader
// ---------------------------------------------------------------------------

/// A parsed OpenZFS pool image.
pub struct Zfs<'a> {
    space: Space<'a>,
    info: PoolInfo,
    uberblock: Uberblock,
    mos: Objset,
    datasets: Vec<Dataset>,
}

impl<'a> Zfs<'a> {
    /// Parse a single-device ZFS pool image.
    ///
    /// The image is the raw contents of one vdev (a whole disk or a
    /// partition), starting with label 0.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ZfsError> {
        let label = parse_labels(bytes)?;
        let (magic_seen, candidates) = find_uberblocks(bytes);
        if !magic_seen {
            return Err(ZfsError::BadMagic);
        }
        if candidates.is_empty() {
            return Err(ZfsError::NoUberblock);
        }
        let space = Space { bytes };
        let mut budget = Budget::new(MAX_PARSE_BLOCKS);
        let mut chosen = None;
        for uberblock in candidates {
            if uberblock.rootbp.object_type() != DMU_OT_OBJSET {
                continue;
            }
            let Ok(root) = space.read_bp(&uberblock.rootbp, &mut budget) else {
                continue;
            };
            let Ok(mos) = Objset::parse(&root) else {
                continue;
            };
            chosen = Some((uberblock, mos));
            break;
        }
        let (uberblock, mos) = chosen.ok_or(ZfsError::NoUberblock)?;
        if mos.os_type != DMU_OST_META && mos.os_type != 0 {
            return Err(ZfsError::NotADataset);
        }
        let info = PoolInfo {
            name: label.name,
            guid: label.pool_guid,
            version: if label.version != 0 {
                label.version
            } else {
                uberblock.version
            },
            txg: uberblock.txg,
            label_txg: label.txg,
            state: label.state,
            ashift: label.ashift,
            vdev_type: label.vdev_type,
            vdev_guid: label.vdev_guid,
            vdev_children: label.vdev_children,
            hostname: label.hostname,
            features: label.features,
            little_endian: uberblock.endian == Endian::Little,
        };
        let mut zfs = Zfs {
            space,
            info,
            uberblock,
            mos,
            datasets: Vec::new(),
        };
        zfs.datasets = zfs.load_datasets()?;
        Ok(zfs)
    }

    /// Pool-wide information.
    pub fn pool_info(&self) -> &PoolInfo {
        &self.info
    }

    /// Transaction group of the selected uberblock.
    pub fn uberblock_txg(&self) -> u64 {
        self.uberblock.txg
    }

    /// Whether a pool feature is enabled for reading.
    pub fn has_feature(&self, name: &str) -> bool {
        self.info.features.iter().any(|feature| feature == name)
    }

    /// Every dataset found through the DSL directory tree.
    pub fn datasets(&self) -> &[Dataset] {
        &self.datasets
    }

    /// Look up a dataset by name.
    pub fn dataset(&self, name: &str) -> Option<&Dataset> {
        self.datasets.iter().find(|dataset| dataset.name == name)
    }

    /// List the entries below a dataset's root directory.
    ///
    /// Entries come back flattened depth-first with paths relative to the
    /// dataset root. A ZVOL dataset yields one volume entry.
    pub fn entries(&self, dataset: &Dataset) -> Result<Vec<Entry>, ZfsError> {
        let objset = dataset.objset.as_ref().ok_or(ZfsError::DatasetUnreadable)?;
        let mut walk = EntryWalk {
            space: &self.space,
            budget: Budget::new(MAX_PARSE_BLOCKS),
            entries: Vec::new(),
            visited: BTreeSet::new(),
            dataset: dataset.index,
        };
        match objset.os_type {
            DMU_OST_ZFS => walk.walk_zfs(objset)?,
            DMU_OST_ZVOL => walk.add_volume(objset, &dataset.name)?,
            _ => return Err(ZfsError::NotADataset),
        }
        Ok(walk.entries)
    }

    /// Read a file entry's contents.
    ///
    /// The result is capped at [`MAX_FILE_SIZE`]; the on-disk metadata must
    /// name a size within that cap.
    pub fn read_file(&self, entry: &Entry) -> Result<Vec<u8>, ZfsError> {
        let dataset = self.datasets.get(entry.dataset).ok_or(ZfsError::NotAFile)?;
        let objset = dataset.objset.as_ref().ok_or(ZfsError::DatasetUnreadable)?;
        if !matches!(entry.kind, EntryKind::File | EntryKind::Volume) {
            return Err(ZfsError::NotAFile);
        }
        let mut budget = Budget::new(MAX_BLOCK_READS);
        let dn = self.space.read_dnode(objset, entry.object, &mut budget)?;
        if dn.dn_type != DMU_OT_PLAIN_FILE_CONTENTS && dn.dn_type != DMU_OT_ZVOL {
            return Err(ZfsError::NotAFile);
        }
        let block_size = dn.data_block_size();
        if block_size == 0 {
            return Err(ZfsError::InvalidDnode("zero data block size"));
        }
        let size = file_size(&self.space, objset, &dn, &mut budget)?.or(entry.size);
        let limit = match size {
            Some(size) => {
                if size > MAX_FILE_SIZE {
                    return Err(ZfsError::TooLarge(size));
                }
                size as usize
            }
            None => {
                let span = dn.maxblkid.saturating_add(1).saturating_mul(block_size);
                if span > MAX_FILE_SIZE {
                    return Err(ZfsError::TooLarge(span));
                }
                span as usize
            }
        };
        let mut out = Vec::new();
        read_object_tree(&self.space, &dn, limit, &mut out, &mut budget)?;
        out.truncate(limit);
        Ok(out)
    }

    fn load_datasets(&self) -> Result<Vec<Dataset>, ZfsError> {
        let mut walk = DatasetWalk {
            space: &self.space,
            mos: &self.mos,
            budget: Budget::new(MAX_PARSE_BLOCKS),
            datasets: Vec::new(),
            visited: BTreeSet::new(),
        };
        let pool_dir =
            walk.space
                .read_dnode(walk.mos, DMU_POOL_DIRECTORY_OBJECT, &mut walk.budget)?;
        if pool_dir.dn_type != DMU_OT_OBJECT_DIRECTORY {
            return Err(ZfsError::InvalidDnode("MOS object directory"));
        }
        let entries = walk.space.read_zap(&pool_dir, &mut walk.budget)?;
        let root = entries
            .iter()
            .find(|entry| entry.name == DMU_POOL_ROOT_DATASET)
            .and_then(|entry| entry.value.u64())
            .ok_or(ZfsError::ObjectNotFound(DMU_POOL_DIRECTORY_OBJECT))?;
        let name = self.info.name.clone();
        walk.walk_dir(root, &name, 0)?;
        Ok(walk.datasets)
    }
}

// ---------------------------------------------------------------------------
// DSL walk
// ---------------------------------------------------------------------------

/// Recursive walk of the DSL directory tree.
struct DatasetWalk<'s, 'a> {
    space: &'s Space<'a>,
    mos: &'s Objset,
    budget: Budget,
    datasets: Vec<Dataset>,
    visited: BTreeSet<u64>,
}

impl DatasetWalk<'_, '_> {
    fn walk_dir(&mut self, dir_obj: u64, name: &str, depth: usize) -> Result<(), ZfsError> {
        if depth > MAX_DATASET_DEPTH {
            return Err(ZfsError::TreeTooDeep);
        }
        if self.datasets.len() >= MAX_DATASETS {
            return Err(ZfsError::TooManyDatasets);
        }
        if self.visited.len() >= MAX_DATASETS {
            return Err(ZfsError::TooManyDatasets);
        }
        if !self.visited.insert(dir_obj) {
            return Ok(());
        }
        let dir = self.space.read_dnode(self.mos, dir_obj, &mut self.budget)?;
        if dir.dn_type != DMU_OT_DSL_DIR {
            return Ok(());
        }
        let endian = dir.endian;
        let Some(head) = endian.u64(&dir.bonus, 8) else {
            return Ok(());
        };
        let Some(child_zap) = endian.u64(&dir.bonus, 32) else {
            return Ok(());
        };
        let used = endian.u64(&dir.bonus, 40).unwrap_or(0);
        if head != 0 {
            self.add_dataset(head, name, None, false, used)?;
        }
        if child_zap != 0 {
            let zap_dn = self
                .space
                .read_dnode(self.mos, child_zap, &mut self.budget)?;
            if zap_dn.dn_type != DMU_OT_DSL_DIR_CHILD_MAP {
                return Ok(());
            }
            let children = self.space.read_zap(&zap_dn, &mut self.budget)?;
            for child in children {
                let Some(object) = child.value.u64() else {
                    continue;
                };
                let child_name = if name.is_empty() {
                    child.name.clone()
                } else {
                    format!("{name}/{}", child.name)
                };
                self.walk_dir(object, &child_name, depth + 1)?;
            }
        }
        Ok(())
    }

    fn add_dataset(
        &mut self,
        ds_obj: u64,
        name: &str,
        snapshot_of: Option<&str>,
        snapshot: bool,
        used: u64,
    ) -> Result<(), ZfsError> {
        if self.datasets.len() >= MAX_DATASETS {
            return Err(ZfsError::TooManyDatasets);
        }
        let ds = self.space.read_dnode(self.mos, ds_obj, &mut self.budget)?;
        if ds.dn_type != DMU_OT_DSL_DATASET {
            return Ok(());
        }
        let endian = ds.endian;
        let Some(snap_zap) = endian.u64(&ds.bonus, 32) else {
            return Ok(());
        };
        let Ok(bp) = Blkptr::parse(&ds.bonus, 128, endian) else {
            return Ok(());
        };
        let guid = endian.u64(&ds.bonus, 112).unwrap_or(0);
        let creation_time = endian.u64(&ds.bonus, 48).unwrap_or(0);
        let creation_txg = endian.u64(&ds.bonus, 56).unwrap_or(0);
        let referenced = endian.u64(&ds.bonus, 72).unwrap_or(0);
        let unique = endian.u64(&ds.bonus, 96).unwrap_or(0);
        let encrypted = bp.uses_crypt();
        let objset = if !encrypted && !bp.is_hole() {
            self.space
                .read_bp(&bp, &mut self.budget)
                .ok()
                .and_then(|block| Objset::parse(&block).ok())
        } else {
            None
        };
        let kind = if snapshot {
            DatasetKind::Snapshot
        } else {
            match objset.as_ref().map(|os| os.os_type) {
                Some(DMU_OST_ZFS) => DatasetKind::Filesystem,
                Some(DMU_OST_ZVOL) => DatasetKind::Volume,
                Some(other) => DatasetKind::Other(other),
                None => DatasetKind::Other(0),
            }
        };
        let index = self.datasets.len();
        self.datasets.push(Dataset {
            name: name.to_string(),
            object: ds_obj,
            guid,
            kind,
            creation_time,
            creation_txg,
            referenced,
            used: if snapshot { unique } else { used },
            encrypted,
            snapshot_of: snapshot_of.map(str::to_string),
            objset,
            index,
        });
        if !snapshot
            && snap_zap != 0
            && let Ok(snap_dn) = self.space.read_dnode(self.mos, snap_zap, &mut self.budget)
            && let Ok(entries) = self.space.read_zap(&snap_dn, &mut self.budget)
        {
            for entry in entries {
                let Some(object) = entry.value.u64() else {
                    continue;
                };
                if self.datasets.len() >= MAX_DATASETS {
                    return Err(ZfsError::TooManyDatasets);
                }
                let snap_name = format!("{name}@{}", entry.name);
                let _ = self.add_dataset(object, &snap_name, Some(name), true, 0);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ZPL walk
// ---------------------------------------------------------------------------

/// Recursive walk of one dataset's directory tree.
struct EntryWalk<'s, 'a> {
    space: &'s Space<'a>,
    budget: Budget,
    entries: Vec<Entry>,
    visited: BTreeSet<u64>,
    dataset: usize,
}

impl EntryWalk<'_, '_> {
    fn walk_zfs(&mut self, os: &Objset) -> Result<(), ZfsError> {
        let master = self
            .space
            .read_dnode(os, MASTER_NODE_OBJ, &mut self.budget)?;
        if master.dn_type != DMU_OT_MASTER_NODE {
            return Err(ZfsError::InvalidDnode("master node"));
        }
        let root = self
            .space
            .zap_lookup_u64(&master, ZFS_ROOT_OBJ, &mut self.budget)?
            .ok_or(ZfsError::ObjectNotFound(MASTER_NODE_OBJ))?;
        self.walk_dir(os, root, "", 0)
    }

    fn add_volume(&mut self, os: &Objset, name: &str) -> Result<(), ZfsError> {
        let dn = self.space.read_dnode(os, 1, &mut self.budget)?;
        let size = dn
            .maxblkid
            .saturating_add(1)
            .saturating_mul(dn.data_block_size());
        self.entries.push(Entry {
            path: name.to_string(),
            name: name.to_string(),
            object: 1,
            kind: EntryKind::Volume,
            size: Some(size),
            dataset: self.dataset,
        });
        Ok(())
    }

    fn walk_dir(
        &mut self,
        os: &Objset,
        dir_obj: u64,
        path: &str,
        depth: usize,
    ) -> Result<(), ZfsError> {
        if depth > MAX_ENTRY_DEPTH {
            return Err(ZfsError::TreeTooDeep);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(ZfsError::TooManyEntries);
        }
        if !self.visited.insert(dir_obj) {
            return Ok(());
        }
        let dir = self.space.read_dnode(os, dir_obj, &mut self.budget)?;
        if !dir.is_dir() {
            return Ok(());
        }
        let children = self.space.read_zap(&dir, &mut self.budget)?;
        for child in children {
            if self.entries.len() >= MAX_ENTRIES {
                return Err(ZfsError::TooManyEntries);
            }
            if child.name.is_empty()
                || child.name == "."
                || child.name == ".."
                || child.name.len() > MAX_NAME_LEN
            {
                continue;
            }
            let Some(raw) = child.value.u64() else {
                continue;
            };
            let object = raw & ((1 << 48) - 1);
            if object == 0 {
                continue;
            }
            let stored_type = ((raw >> 60) & 0xf) as u8;
            let dn = self.space.read_dnode(os, object, &mut self.budget)?;
            let kind = entry_kind(stored_type, &dn);
            let size = file_size(self.space, os, &dn, &mut self.budget)?;
            let child_path = if path.is_empty() {
                child.name.clone()
            } else {
                format!("{path}/{}", child.name)
            };
            self.entries.push(Entry {
                path: child_path.clone(),
                name: child.name.clone(),
                object,
                kind,
                size,
                dataset: self.dataset,
            });
            if kind == EntryKind::Directory {
                self.walk_dir(os, object, &child_path, depth + 1)?;
            }
        }
        Ok(())
    }
}

/// Classify a directory entry from its stored dirent type and the object's
/// dnode type.
fn entry_kind(stored: u8, dn: &Dnode) -> EntryKind {
    match stored {
        1 => EntryKind::Fifo,
        2 => EntryKind::CharDevice,
        4 => EntryKind::Directory,
        6 => EntryKind::BlockDevice,
        8 => EntryKind::File,
        10 => EntryKind::Symlink,
        12 => EntryKind::Socket,
        0 => match dn.dn_type {
            DMU_OT_DIRECTORY_CONTENTS => EntryKind::Directory,
            DMU_OT_PLAIN_FILE_CONTENTS => EntryKind::File,
            _ => EntryKind::Other(0),
        },
        other => EntryKind::Other(other),
    }
}

// ---------------------------------------------------------------------------
// File sizes: legacy znodes and System Attributes
// ---------------------------------------------------------------------------

/// Logical size of an object from its bonus buffer.
fn file_size(
    space: &Space<'_>,
    os: &Objset,
    dn: &Dnode,
    budget: &mut Budget,
) -> Result<Option<u64>, ZfsError> {
    match dn.bonustype {
        DMU_OT_ZNODE => Ok(dn.endian.u64(&dn.bonus, 80)),
        DMU_OT_SA => sa_size(space, os, dn, budget),
        _ => Ok(None),
    }
}

/// Fixed length of a standard ZPL System Attribute, `None` when the length is
/// variable or the attribute is unknown.
fn sa_fixed_length(name: &str) -> Option<usize> {
    Some(match name {
        "ZPL_ATIME" | "ZPL_MTIME" | "ZPL_CTIME" | "ZPL_CRTIME" => 16,
        "ZPL_GEN" | "ZPL_MODE" | "ZPL_SIZE" | "ZPL_PARENT" | "ZPL_LINKS" | "ZPL_XATTR"
        | "ZPL_RDEV" | "ZPL_FLAGS" | "ZPL_UID" | "ZPL_GID" | "ZPL_DACL_COUNT" | "ZPL_PROJID"
        | "ZPL_SEQ" => 8,
        "ZPL_PAD" => 32,
        "ZPL_ZNODE_ACL" => 88,
        "ZPL_SCANSTAMP" => 32,
        _ => return None,
    })
}

/// Whether a standard ZPL attribute has a per-layout variable length.
fn sa_variable_length(name: &str) -> bool {
    matches!(name, "ZPL_SYMLINK" | "ZPL_DACL_ACES" | "ZPL_DXATTR")
}

/// Find the size attribute inside an SA bonus buffer or spill block.
fn sa_size(
    space: &Space<'_>,
    os: &Objset,
    dn: &Dnode,
    budget: &mut Budget,
) -> Result<Option<u64>, ZfsError> {
    let (header, endian) = if !dn.bonus.is_empty() {
        (dn.bonus.clone(), dn.endian)
    } else if let Some(spill) = &dn.spill {
        let block = space.read_bp(spill, budget)?;
        (block.data, block.endian)
    } else {
        return Ok(None);
    };
    if header.len() < 8 || endian.u32(&header, 0) != Some(SA_MAGIC) {
        return Ok(None);
    }
    let Some(layout_info) = endian.u16(&header, 4) else {
        return Ok(None);
    };
    let mut layout_num = u64::from(layout_info & 0x3ff);
    if layout_num == 0 {
        // Layout 0 is the legacy znode layout; the SA framework uses 1.
        layout_num = 1;
    }
    let hdr_size = usize::from((layout_info >> 10) & 0x3f) << 3;

    let master = space.read_dnode(os, MASTER_NODE_OBJ, budget)?;
    if master.dn_type != DMU_OT_MASTER_NODE {
        return Ok(None);
    }
    let Some(sa_obj) = space.zap_lookup_u64(&master, ZFS_SA_ATTRS, budget)? else {
        return Ok(None);
    };
    let sa_dnode = space.read_dnode(os, sa_obj, budget)?;
    let Some(layouts_obj) = space.zap_lookup_u64(&sa_dnode, SA_LAYOUTS, budget)? else {
        return Ok(None);
    };
    let Some(registry_obj) = space.zap_lookup_u64(&sa_dnode, SA_REGISTRY, budget)? else {
        return Ok(None);
    };
    let layouts_dn = space.read_dnode(os, layouts_obj, budget)?;
    let layouts = space.read_zap(&layouts_dn, budget)?;
    let registry_dn = space.read_dnode(os, registry_obj, budget)?;
    let registry = space.read_zap(&registry_dn, budget)?;

    let Some(size_id) = registry
        .iter()
        .find(|entry| entry.name == "ZPL_SIZE")
        .and_then(|entry| entry.value.u64())
        .map(|id| id & SA_ATTR_NUM_MASK)
    else {
        return Ok(None);
    };
    let mut names = BTreeMap::new();
    for entry in &registry {
        if let Some(id) = entry.value.u64() {
            names.insert(id & SA_ATTR_NUM_MASK, entry.name.clone());
        }
    }
    let Some(layout) = layouts
        .iter()
        .find(|entry| entry.name.parse::<u64>().ok() == Some(layout_num))
    else {
        return Ok(None);
    };
    let ids = layout.value.u16s();

    let mut offset = hdr_size;
    let mut variable = 0usize;
    for id in ids {
        let id = u64::from(id);
        if id == size_id {
            return Ok(endian.u64(&header, offset));
        }
        let Some(name) = names.get(&id) else {
            return Ok(None);
        };
        let length = if sa_variable_length(name) {
            variable += 1;
            match endian.u16(&header, 6 + 2 * (variable - 1)) {
                Some(length) => usize::from(length),
                None => return Ok(None),
            }
        } else if let Some(length) = sa_fixed_length(name) {
            length
        } else {
            return Ok(None);
        };
        let Some(next) = offset.checked_add(length) else {
            return Ok(None);
        };
        offset = next;
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Object data
// ---------------------------------------------------------------------------

/// Read every block of an object in logical order, capped at `limit` bytes.
fn read_object_tree(
    space: &Space<'_>,
    dn: &Dnode,
    limit: usize,
    out: &mut Vec<u8>,
    budget: &mut Budget,
) -> Result<(), ZfsError> {
    let block_size = dn.data_block_size();
    if block_size == 0 || !block_size.is_power_of_two() {
        return Err(ZfsError::InvalidDnode("data block size"));
    }
    let nlevels = usize::from(dn.nlevels.max(1));
    if nlevels > DN_MAX_LEVELS {
        return Err(ZfsError::TreeTooDeep);
    }
    let epbs = u32::from(dn.indblkshift)
        .checked_sub(SPA_BLKPTRSHIFT)
        .ok_or(ZfsError::InvalidDnode("indirect block shift"))?;
    if epbs == 0 || epbs > 14 {
        return Err(ZfsError::InvalidDnode("indirect block shift"));
    }
    let shift = epbs
        .checked_mul(nlevels as u32 - 1)
        .ok_or(ZfsError::TreeTooDeep)?;
    let span = if shift >= 127 {
        u64::MAX
    } else {
        u64::try_from((block_size as u128) << shift).unwrap_or(u64::MAX)
    };
    for bp in &dn.blkptr {
        read_tree(space, bp, span, limit, out, budget)?;
        if out.len() >= limit {
            break;
        }
    }
    Ok(())
}

/// Read one subtree of an object.
fn read_tree(
    space: &Space<'_>,
    bp: &Blkptr,
    span: u64,
    limit: usize,
    out: &mut Vec<u8>,
    budget: &mut Budget,
) -> Result<(), ZfsError> {
    if out.len() >= limit {
        return Ok(());
    }
    if bp.is_hole() {
        let take = span.min((limit - out.len()) as u64) as usize;
        out.resize(out.len() + take, 0);
        return Ok(());
    }
    let block = space.read_bp(bp, budget)?;
    let level = bp.level();
    if level == 0 {
        let take = block.data.len().min(limit - out.len());
        out.extend_from_slice(&block.data[..take]);
        return Ok(());
    }
    let slots = block.data.len() / BP_SIZE;
    if slots == 0 {
        return Err(ZfsError::BadBlockPointer("empty indirect block"));
    }
    let child_span = span / slots as u64;
    for index in 0..slots {
        let child = Blkptr::parse(&block.data, index * BP_SIZE, block.endian)?;
        if child.level() >= level {
            return Err(ZfsError::BadBlockPointer("indirection does not decrease"));
        }
        read_tree(space, &child, child_span, limit, out, budget)?;
        if out.len() >= limit {
            break;
        }
    }
    Ok(())
}
