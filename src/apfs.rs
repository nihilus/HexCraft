//! APFS (Apple File System) container and volume reader.
//!
//! This is a read-only subset of APFS, enough to inspect a container image:
//!
//! - object headers (`Fletcher-64` checksum, oid, xid, type, subtype) and
//!   checksum verification;
//! - the container superblock (`NXSB`): block size and count, features, uuid,
//!   checkpoint descriptor area, spaceman/reaper/omap oids, volume oids;
//! - the checkpoint descriptor area: the latest valid `NXSB` is selected by
//!   transaction id, and the checkpoint map of that transaction resolves
//!   ephemeral objects;
//! - the container object map (an omap B-tree) used to find volume
//!   superblocks;
//! - volume superblocks (`APSB`): fs index, features, uuid, volume name,
//!   case/normalization flags, root tree and extent-ref tree oids, snapshot
//!   count, allocated block count and file/directory counts;
//! - the volume object map and a bounded walk of the volume fs-tree, from
//!   which inodes, directory records, file extents and extended attributes
//!   are read. The root directory and its direct children are listed, files
//!   whose extents are present can be read back, and each inode's inline or
//!   data-stream xattrs are exposed with their value bytes. A symlink's
//!   target is the `com.apple.fs.symlink` xattr (NUL-terminated as stored):
//!   symlink entries carry its length as their size and
//!   [`ApfsContainer::read_file`] returns the target bytes, as for a file;
//! - the snapshot metadata tree (`apfs_snap_meta_tree_oid`), walked through
//!   the volume object map like the fs-tree, listing each snapshot's oid,
//!   transaction-id range, flags and name where the record carries one.
//!
//! Encryption is parsed at the keybag level: the container keybag behind
//! `nx_keylocker` and each volume's keybag are AES-XTS decrypted (keyed by the
//! container or volume UUID), their entries (wrapped volume key, unlock
//! records, passphrase hint) are exposed per volume, and
//! [`ApfsContainer::unlock_volume`] unwraps a volume key from a passphrase with
//! PBKDF2-HMAC-SHA256 and AES key wrap.
//!
//! Volume data of an encrypted volume is decrypted on read when the
//! volume key is supplied ([`ApfsContainer::parse_with_volume_keys`]):
//! volume omap, fs-tree, snapshot-tree and extent blocks are
//! AES-XTS-decrypted with tweak = absolute 512-sector index (with a
//! plaintext fallback for blocks stored unencrypted), and
//! [`ApfsContainer::decrypted_image`] produces an in-place-decrypted
//! container copy. Without a key an encrypted volume yields no
//! entries.
//!
//! Not parsed (documented limits):
//! extent-ref trees, the spaceman and reaper objects, extended fields
//! other than the inode data stream, compressed or sealed-volume file info
//! trees, hard links and sibling records, and Unicode normalization (names are
//! returned as stored). Objects whose `BTNODE_NOHEADER` flag is set are
//! skipped.
//!
//! Every read is bounds-checked, and B-tree walks are capped in depth, node
//! count and entry count, so hostile input yields warnings or an empty result,
//! never a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::luks::{HashAlgorithm, aes_key_unwrap, aes_xts_decrypt, pbkdf2_hmac_sha256};

const NX_MAGIC: u32 = 0x4253_584E; // "NXSB"
const APFS_MAGIC: u32 = 0x4253_5041; // "APSB"

const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
const OBJ_NOHEADER: u32 = 0x2000_0000;

const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x1;
/// B-tree root object; non-root nodes use [`OBJECT_TYPE_BTREE_NODE`].
const OBJECT_TYPE_BTREE: u32 = 0x2;
const OBJECT_TYPE_BTREE_NODE: u32 = 0x3;
const OBJECT_TYPE_OMAP: u32 = 0xB;
const OBJECT_TYPE_CHECKPOINT_MAP: u32 = 0xC;
const OBJECT_TYPE_FS: u32 = 0xD;

const OBJ_HEADER_SIZE: usize = 32;
const BTREE_NODE_HEADER_SIZE: usize = 56;
const BTREE_INFO_SIZE: usize = 40;

const BTNODE_ROOT: u16 = 0x0001;
const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
const BTNODE_HASHED: u16 = 0x0008;

const MIN_BLOCK_SIZE: u32 = 4096;
const MAX_BLOCK_SIZE: u32 = 65536;
const MAX_VOLUMES: usize = 100;
const MAX_CHECKPOINT_BLOCKS: u32 = 4096;
const MAX_BTREE_LEVELS: u16 = 16;
const MAX_BTREE_NODES: usize = 4096;
const MAX_BTREE_ENTRIES: usize = 65536;
const MAX_NODE_KEYS: u32 = 4096;
const MAX_KEY_SIZE: usize = 1024;
const MAX_VALUE_SIZE: usize = 4096;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NAME_CHARS: usize = 1024;
const MAX_XATTR_NAME_BYTES: usize = 1024;
const MAX_XATTR_VALUE_BYTES: u64 = 4 * 1024 * 1024;

const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const OBJ_TYPE_SHIFT: u32 = 60;

const APFS_TYPE_INODE: u64 = 3;
const APFS_TYPE_XATTR: u64 = 4;
const APFS_TYPE_FILE_EXTENT: u64 = 8;
const APFS_TYPE_DIR_REC: u64 = 9;
/// Packed key type of a snapshot record in the snapshot metadata tree.
const APFS_TYPE_SNAPSHOT: u64 = 11;

/// Size of the fixed part of a snapshot record value: the xid range, the
/// flags and the name length, followed by the name bytes.
const SNAPSHOT_VALUE_HEADER_SIZE: usize = 24;
const MAX_SNAPSHOT_NAME_BYTES: usize = 1024;

const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 1;
const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 8;

const J_DREC_LEN_MASK: u32 = 0x0000_03FF;
const J_FILE_EXTENT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
const J_FILE_EXTENT_FLAG_MASK: u64 = 0xFF00_0000_0000_0000;
/// `j_file_extent_val_t` flag: allocated but unwritten, reads as zeros.
const J_FILE_EXTENT_ALLOCATED_UNWRITTEN: u64 = 0x02 << 56;

const INO_EXT_TYPE_DSTREAM: u8 = 8;

/// Name of the filesystem-owned xattr holding a symlink's target path,
/// NUL-terminated as stored (inline, or through a data-stream xattr).
const SYMLINK_XATTR_NAME: &str = "com.apple.fs.symlink";

const APFS_FS_UNENCRYPTED: u64 = 0x01;

/// Container keybag object type "keys" (0x6B657973), as `kind()` sees it:
/// the low 16 bits of the on-disk little-endian type value.
const OBJECT_TYPE_CONTAINER_KEYBAG: u32 = 0x7973;
/// Volume keybag object type "recs" (0x72656373), low 16 bits likewise.
const OBJECT_TYPE_VOLUME_KEYBAG: u32 = 0x6373;

const KEYBAG_LOCKER_HEADER_SIZE: usize = 16;
const KEYBAG_ENTRY_HEADER_SIZE: usize = 24;
const KEYBAG_ENTRY_ALIGN: usize = 16;
/// APFS encrypts keybags in 512-byte AES-XTS units, whatever the block size.
const KEYBAG_SECTOR_SIZE: usize = 512;
const MAX_KEYBAG_ENTRIES: usize = 4096;
const MAX_KEYBAG_BLOCKS: u64 = 4096;
const MAX_KEYBAG_BYTES: usize = 16 * 1024 * 1024;
const MAX_WRAPPED_KEY_BYTES: usize = 128;
/// PBKDF2 iterations are attacker-controlled; real FileVault uses 40k-600k.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_HINT_CHARS: usize = 1024;
/// BER lengths here are at most 2 bytes on disk; a few more are tolerated.
const MAX_BER_LENGTH_BYTES: usize = 4;

const BER_SEQUENCE: u8 = 0x30;
const BER_KEYBLOB: u8 = 0xA3;
const BER_KEY_UUID: u8 = 0x81;
const BER_KEY_FLAGS: u8 = 0x82;
const BER_WRAPPED_KEY: u8 = 0x83;
const BER_ITERATIONS: u8 = 0x84;
const BER_SALT: u8 = 0x85;

// ---------------------------------------------------------------------------
// Public data model
// ---------------------------------------------------------------------------

/// Why a container could not be parsed at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApfsError {
    /// The input does not even hold a complete first block.
    TooSmall,
    /// Block 0 does not start with the `NXSB` magic.
    NotApfs,
    /// The declared block size is not a power of two in 4096..=65536.
    UnsupportedBlockSize(u32),
}

impl fmt::Display for ApfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApfsError::TooSmall => write!(f, "the input is too small for an APFS container"),
            ApfsError::NotApfs => {
                write!(f, "block 0 does not contain an NXSB container superblock")
            }
            ApfsError::UnsupportedBlockSize(size) => {
                write!(f, "unsupported APFS block size {size}")
            }
        }
    }
}

impl std::error::Error for ApfsError {}

/// A non-fatal problem found while parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApfsWarning {
    /// A Fletcher-64 checksum did not match the block contents.
    ChecksumMismatch { paddr: u64 },
    /// The container declares more blocks than the input holds.
    TruncatedContainer { expected: u64, available: u64 },
    /// A block in the checkpoint descriptor area was not a usable object.
    InvalidCheckpointBlock { paddr: u64 },
    /// No checkpoint map could be read for the selected checkpoint.
    MissingCheckpointMap,
    /// A B-tree node was malformed or had an unsupported type.
    BtreeNodeRejected { paddr: u64 },
    /// A B-tree walk stopped at the depth, node or entry cap.
    BtreeLimitReached,
    /// A volume oid from the container superblock has no object map entry.
    UnmappedVolume { oid: u64 },
    /// A volume superblock was malformed or had a bad checksum.
    InvalidVolumeSuperblock { paddr: u64 },
    /// The volume object map is missing or unreadable.
    MissingVolumeOmap { oid: u64 },
    /// The fs-tree root oid has no object map entry.
    MissingFsTree { oid: u64 },
    /// The snapshot metadata tree oid has no object map entry.
    MissingSnapshotTree { oid: u64 },
    /// A snapshot record was malformed, or repeated an oid or xid start
    /// already listed. `oid` is the record's snapshot oid, or 0 when the
    /// key was too short to hold one.
    InvalidSnapshotRecord { oid: u64 },
    /// A file extent points outside the image.
    ExtentOutOfRange { inode: u64 },
    /// An extended attribute record for an inode was malformed.
    InvalidXattrRecord { inode: u64 },
    /// The key locker extent is outside the image.
    KeybagUnreadable { paddr: u64 },
    /// The key locker did not decrypt to a valid keybag.
    InvalidKeybag { paddr: u64 },
}

impl fmt::Display for ApfsWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApfsWarning::ChecksumMismatch { paddr } => {
                write!(f, "checksum mismatch in block {paddr}")
            }
            ApfsWarning::TruncatedContainer {
                expected,
                available,
            } => write!(
                f,
                "container declares {expected} blocks but only {available} are present"
            ),
            ApfsWarning::InvalidCheckpointBlock { paddr } => {
                write!(f, "invalid checkpoint descriptor block {paddr}")
            }
            ApfsWarning::MissingCheckpointMap => write!(f, "no checkpoint map found"),
            ApfsWarning::BtreeNodeRejected { paddr } => {
                write!(f, "rejected B-tree node in block {paddr}")
            }
            ApfsWarning::BtreeLimitReached => write!(f, "B-tree walk stopped at a limit"),
            ApfsWarning::UnmappedVolume { oid } => {
                write!(f, "volume oid {oid} is not in the container object map")
            }
            ApfsWarning::InvalidVolumeSuperblock { paddr } => {
                write!(f, "invalid volume superblock in block {paddr}")
            }
            ApfsWarning::MissingVolumeOmap { oid } => {
                write!(f, "volume object map at oid {oid} is unreadable")
            }
            ApfsWarning::MissingFsTree { oid } => {
                write!(f, "fs-tree root oid {oid} is not in the volume object map")
            }
            ApfsWarning::MissingSnapshotTree { oid } => write!(
                f,
                "snapshot metadata tree oid {oid} is not in the volume object map"
            ),
            ApfsWarning::InvalidSnapshotRecord { oid } => {
                write!(f, "snapshot record for oid {oid} is malformed")
            }
            ApfsWarning::ExtentOutOfRange { inode } => {
                write!(f, "an extent of inode {inode} points outside the image")
            }
            ApfsWarning::InvalidXattrRecord { inode } => write!(
                f,
                "an extended attribute record for inode {inode} is malformed"
            ),
            ApfsWarning::KeybagUnreadable { paddr } => {
                write!(f, "the key locker at block {paddr} is outside the image")
            }
            ApfsWarning::InvalidKeybag { paddr } => {
                write!(f, "block {paddr} did not yield a valid keybag")
            }
        }
    }
}

/// The 32-byte header every APFS metadata object starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectHeader {
    pub checksum: u64,
    pub oid: u64,
    pub xid: u64,
    pub object_type: u32,
    pub subtype: u32,
}

impl ObjectHeader {
    /// Parse the header from the start of a block.
    pub fn parse(block: &[u8]) -> Option<ObjectHeader> {
        if block.len() < OBJ_HEADER_SIZE {
            return None;
        }
        Some(ObjectHeader {
            checksum: le_u64(block, 0)?,
            oid: le_u64(block, 8)?,
            xid: le_u64(block, 16)?,
            object_type: le_u32(block, 24)?,
            subtype: le_u32(block, 28)?,
        })
    }

    /// The object type without the storage/flag bits.
    pub fn kind(&self) -> u32 {
        self.object_type & OBJECT_TYPE_MASK
    }

    /// Whether the object has no header (and therefore no checksum).
    pub fn is_noheader(&self) -> bool {
        self.object_type & OBJ_NOHEADER != 0
    }
}

/// What a directory entry points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File,
    Symlink,
    Socket,
    Fifo,
    CharacterDevice,
    BlockDevice,
    Other,
}

impl EntryKind {
    fn from_mode(mode: u16) -> EntryKind {
        match mode & 0o170_000 {
            0o040_000 => EntryKind::Directory,
            0o100_000 => EntryKind::File,
            0o120_000 => EntryKind::Symlink,
            0o140_000 => EntryKind::Socket,
            0o010_000 => EntryKind::Fifo,
            0o020_000 => EntryKind::CharacterDevice,
            0o060_000 => EntryKind::BlockDevice,
            _ => EntryKind::Other,
        }
    }

    fn from_drec_flags(flags: u16) -> EntryKind {
        match flags & 0xF {
            0x1 => EntryKind::Fifo,
            0x2 => EntryKind::CharacterDevice,
            0x4 => EntryKind::Directory,
            0x6 => EntryKind::BlockDevice,
            0x8 => EntryKind::File,
            0xA => EntryKind::Symlink,
            0xC => EntryKind::Socket,
            _ => EntryKind::Other,
        }
    }
}

/// One directory entry (or the root directory itself).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub inode: u64,
    pub parent: u64,
    pub name: String,
    pub kind: EntryKind,
    pub mode: u16,
    pub size: u64,
    pub created: u64,
    pub modified: u64,
}

/// One physical extent of a file: `length` bytes at byte `logical`,
/// stored from block `block` onwards. Block 0 is a sparse or
/// allocated-but-unwritten hole: it has no physical blocks and the
/// bytes read as zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub logical: u64,
    pub length: u64,
    pub block: u64,
}

/// Xattr value flags (`j_xattr_val_t.flags`): the data is in a data stream.
pub const XATTR_DATA_STREAM: u16 = 0x0001;
/// Xattr value flags: the data is stored directly in the record.
pub const XATTR_DATA_EMBEDDED: u16 = 0x0002;
/// Xattr value flags: the record is owned by the file system.
pub const XATTR_FILE_SYSTEM_OWNED: u16 = 0x0004;

/// One extended attribute of an inode.
///
/// `value` is the attribute data: copied from the record for an inline
/// xattr, or read through the data stream's extents for a
/// [`XATTR_DATA_STREAM`] xattr. Names are held once per inode; a later
/// record repeating a name is dropped (see [`ApfsWarning::InvalidXattrRecord`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    /// Inode the attribute belongs to.
    pub inode: u64,
    /// Attribute name, without its on-disk NUL terminator.
    pub name: String,
    /// `j_xattr_val_t.flags`, as stored.
    pub flags: u16,
    /// Attribute data.
    pub value: Vec<u8>,
}

/// One snapshot of a volume, from its snapshot metadata tree.
///
/// The record layout assumed here (no real APFS image was available to
/// measure it against): the tree is a virtual B-tree named by
/// `apfs_snap_meta_tree_oid` and resolved through the volume object map,
/// like the fs-tree; a leaf key is at least 8 bytes, its first `u64` the
/// packed snapshot oid and type [`APFS_TYPE_SNAPSHOT`] in the top nibble;
/// a leaf value is a 24-byte header (`xid_min`, `xid_max`, `flags`,
/// `name_len` as `u16` plus padding) followed by `name_len` name bytes.
/// Names are returned as stored up to the first NUL; a zero or empty name
/// is `None`, never an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// Snapshot oid: the low 60 bits of the record key.
    pub oid: u64,
    /// Transaction id at which the snapshot was taken; equal to `xid_min`.
    pub xid: u64,
    /// First transaction id the snapshot covers.
    pub xid_min: u64,
    /// Last transaction id the snapshot covers.
    pub xid_max: u64,
    /// Flags of the record, as stored.
    pub flags: u32,
    /// Snapshot name, when the record carries a non-empty one.
    pub name: Option<String>,
}

/// A volume superblock together with what the fs-tree walk found in it.
#[derive(Clone, Debug)]
pub struct ApfsVolume {
    pub index: u32,
    pub name: String,
    pub uuid: [u8; 16],
    pub case_sensitive: bool,
    pub normalization_insensitive: bool,
    pub features: u64,
    pub readonly_compatible_features: u64,
    pub incompatible_features: u64,
    pub last_mod_time: u64,
    pub fs_flags: u64,
    pub role: u16,
    pub alloc_count: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub file_count: u64,
    pub directory_count: u64,
    pub symlink_count: u64,
    pub other_object_count: u64,
    pub snapshot_count: u64,
    pub block_size: u32,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub omap_oid: u64,
    pub root_directory_id: u64,
    /// Crypto state from the superblock and the keybag records that protect it.
    pub encryption: VolumeEncryption,
    entries: Vec<Entry>,
    files: BTreeMap<u64, FileRecord>,
    xattrs: BTreeMap<u64, Vec<Xattr>>,
    snapshots: Vec<Snapshot>,
    keybag: Option<Keybag>,
    /// Volume key supplied at parse time, when the volume was read
    /// decrypted; `None` for a locked/plaintext parse.
    volume_key: Option<[u8; 32]>,
    /// Volume-owned tree blocks (omap + fs-tree + snapshot-tree
    /// nodes) and data blocks, for in-place decryption.
    owned_blocks: Vec<u64>,
    data_blocks: Vec<u64>,
}

#[derive(Clone, Debug)]
struct FileRecord {
    size: u64,
    extents: Vec<Extent>,
    /// Symlink target bytes from the `com.apple.fs.symlink` xattr, when
    /// this inode is a symlink carrying one; `size` is then its length.
    symlink_target: Option<Vec<u8>>,
}

impl ApfsVolume {
    /// The root directory and every directory entry, nested entries
    /// included (parent inode ids give the hierarchy).
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The logical size recorded for an inode, if the fs-tree had it.
    pub fn file_size(&self, inode: u64) -> Option<u64> {
        self.files.get(&inode).map(|file| file.size)
    }

    /// The extents recorded for an inode.
    pub fn extents(&self, inode: u64) -> &[Extent] {
        self.files
            .get(&inode)
            .map(|file| file.extents.as_slice())
            .unwrap_or(&[])
    }

    /// The extended attributes recorded for an inode, sorted by name.
    /// Empty when the inode has none or is unknown.
    pub fn xattrs(&self, inode: u64) -> &[Xattr] {
        self.xattrs.get(&inode).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The named extended attribute of an inode, if present.
    pub fn xattr(&self, inode: u64, name: &str) -> Option<&Xattr> {
        self.xattrs(inode).iter().find(|xattr| xattr.name == name)
    }

    /// The snapshots recorded in the volume's snapshot metadata tree,
    /// sorted by xid range then oid. Empty when the volume declares no
    /// snapshot tree or none could be read.
    pub fn snapshots(&self) -> &[Snapshot] {
        &self.snapshots
    }
}

/// A parsed APFS container over an in-memory image.
#[derive(Clone, Debug)]
pub struct ApfsContainer<'a> {
    data: &'a [u8],
    block_size: u32,
    block_count: u64,
    uuid: [u8; 16],
    features: u64,
    readonly_compatible_features: u64,
    incompatible_features: u64,
    xid: u64,
    checkpoint_block: u64,
    next_oid: u64,
    next_xid: u64,
    spaceman_oid: u64,
    reaper_oid: u64,
    omap_oid: u64,
    checkpoint_desc_base: u64,
    checkpoint_desc_blocks: u32,
    keylocker_block: u64,
    keylocker_blocks: u64,
    keybag: Option<Keybag>,
    volumes: Vec<ApfsVolume>,
    warnings: Vec<ApfsWarning>,
}

impl<'a> ApfsContainer<'a> {
    /// Parse a container image. Only fatal problems (no `NXSB` at all) are
    /// errors; damaged or unsupported parts are reported through
    /// [`Self::warnings`] and simply yield fewer volumes or entries.
    pub fn parse(bytes: &'a [u8]) -> Result<ApfsContainer<'a>, ApfsError> {
        Self::parse_inner(bytes, &[])
    }

    /// Parse with volume keys (by `volumes()` index) for encrypted
    /// volumes: volume-owned blocks (volume omap, fs-tree, snapshot
    /// tree, extents) are decrypted on read, with plaintext fallback
    /// for blocks that were stored unencrypted.
    pub fn parse_with_volume_keys(
        bytes: &'a [u8],
        volume_keys: &[(usize, [u8; 32])],
    ) -> Result<ApfsContainer<'a>, ApfsError> {
        Self::parse_inner(bytes, volume_keys)
    }

    /// A copy of the container image with every volume-owned block
    /// of the given volumes decrypted in place (container metadata
    /// untouched): the result parses as a plaintext container.
    pub fn decrypted_image(bytes: &'a [u8], volume_keys: &[(usize, [u8; 32])]) -> Option<Vec<u8>> {
        let container = Self::parse_with_volume_keys(bytes, volume_keys).ok()?;
        let mut out = bytes.to_vec();
        let block_size = container.block_size as usize;
        for (index, volume) in container.volumes.iter().enumerate() {
            let Some(key) = volume_keys
                .iter()
                .find(|(i, _)| *i == index)
                .map(|(_, k)| k)
            else {
                continue;
            };
            let mut tree_blocks = volume.owned_blocks.clone();
            tree_blocks.sort_unstable();
            tree_blocks.dedup();
            for &paddr in &tree_blocks {
                let start = (paddr as usize).checked_mul(block_size)?;
                let end = start.checked_add(block_size)?;
                let raw = out.get(start..end)?.to_vec();
                let mut dec = raw.clone();
                decrypt_block_sectors(key, paddr, block_size, &mut dec)?;
                let dec_ok = verify_object_checksum(&dec)
                    || (ObjectHeader::parse(&dec).is_some_and(|h| h.kind() <= 0x20)
                        && !verify_object_checksum(&raw));
                if dec_ok {
                    out[start..end].copy_from_slice(&dec);
                }
            }
            let mut data_blocks = volume.data_blocks.clone();
            data_blocks.sort_unstable();
            data_blocks.dedup();
            for &paddr in &data_blocks {
                let start = (paddr as usize).checked_mul(block_size)?;
                let end = start.checked_add(block_size)?;
                let buf = out.get_mut(start..end)?;
                decrypt_block_sectors(key, paddr, block_size, buf)?;
            }
        }
        Some(out)
    }

    fn parse_inner(
        bytes: &'a [u8],
        volume_keys: &[(usize, [u8; 32])],
    ) -> Result<ApfsContainer<'a>, ApfsError> {
        if bytes.len() < 48 {
            return Err(ApfsError::TooSmall);
        }
        if le_u32(bytes, 32) != Some(NX_MAGIC) {
            return Err(ApfsError::NotApfs);
        }
        let block_size = le_u32(bytes, 36).ok_or(ApfsError::TooSmall)?;
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two()
        {
            return Err(ApfsError::UnsupportedBlockSize(block_size));
        }
        if bytes.len() < block_size as usize {
            return Err(ApfsError::TooSmall);
        }
        let primary = parse_nxsb(bytes, Some(block_size)).ok_or(ApfsError::NotApfs)?;
        let available_blocks = (bytes.len() / block_size as usize) as u64;
        let image = Image {
            data: bytes,
            block_size: block_size as usize,
            block_count: available_blocks,
        };
        let mut warnings = Vec::new();
        if primary.block_count > available_blocks {
            warnings.push(ApfsWarning::TruncatedContainer {
                expected: primary.block_count,
                available: available_blocks,
            });
        }
        if !verify_object_checksum(&bytes[..block_size as usize]) {
            warnings.push(ApfsWarning::ChecksumMismatch { paddr: 0 });
        }

        let (nx, checkpoint_block) = select_checkpoint(&image, &primary);
        let checkpoint_map = read_checkpoint_map(&image, &nx, &mut warnings);

        let omap_paddr = checkpoint_map
            .iter()
            .find(|mapping| mapping.oid == nx.omap_oid)
            .map(|mapping| mapping.paddr)
            .filter(|paddr| *paddr != 0)
            .or_else(|| image.block(nx.omap_oid).is_some().then_some(nx.omap_oid));
        let container_omap = omap_paddr
            .and_then(|paddr| parse_object_map(&image, paddr, None, &mut warnings))
            .unwrap_or_default();

        let keybag = read_keybag_area(
            &image,
            nx.keylocker_block,
            nx.keylocker_blocks,
            &nx.uuid,
            &mut warnings,
        );

        let mut volumes = Vec::new();
        for oid in &nx.fs_oids {
            if *oid == 0 {
                continue;
            }
            let Some(mapping) = container_omap.lookup(*oid, nx.header.xid) else {
                warnings.push(ApfsWarning::UnmappedVolume { oid: *oid });
                continue;
            };
            let dek = volume_keys
                .iter()
                .find(|(index, _)| *index == volumes.len())
                .map(|(_, key)| key);
            match parse_volume(
                &image,
                mapping.paddr,
                keybag.as_ref(),
                &container_omap,
                dek,
                &mut warnings,
            ) {
                Some(volume) => volumes.push(volume),
                None => warnings.push(ApfsWarning::InvalidVolumeSuperblock {
                    paddr: mapping.paddr,
                }),
            }
        }

        Ok(ApfsContainer {
            data: bytes,
            block_size,
            block_count: nx.block_count,
            uuid: nx.uuid,
            features: nx.features,
            readonly_compatible_features: nx.readonly_compatible_features,
            incompatible_features: nx.incompatible_features,
            xid: nx.header.xid,
            checkpoint_block,
            next_oid: nx.next_oid,
            next_xid: nx.next_xid,
            spaceman_oid: nx.spaceman_oid,
            reaper_oid: nx.reaper_oid,
            omap_oid: nx.omap_oid,
            checkpoint_desc_base: nx.xp_desc_base,
            checkpoint_desc_blocks: nx.xp_desc_blocks,
            keylocker_block: nx.keylocker_block,
            keylocker_blocks: nx.keylocker_blocks,
            keybag,
            volumes,
            warnings,
        })
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    pub fn uuid(&self) -> [u8; 16] {
        self.uuid
    }

    pub fn features(&self) -> u64 {
        self.features
    }

    pub fn readonly_compatible_features(&self) -> u64 {
        self.readonly_compatible_features
    }

    pub fn incompatible_features(&self) -> u64 {
        self.incompatible_features
    }

    /// Transaction id of the checkpoint that was selected.
    pub fn xid(&self) -> u64 {
        self.xid
    }

    /// Block address the selected checkpoint superblock was read from
    /// (0 when block 0 itself is the newest).
    pub fn checkpoint_block(&self) -> u64 {
        self.checkpoint_block
    }

    /// The oid the container would assign to its next object.
    pub fn next_oid(&self) -> u64 {
        self.next_oid
    }

    /// The next transaction id.
    pub fn next_xid(&self) -> u64 {
        self.next_xid
    }

    /// Oid of the spaceman object (not parsed here).
    pub fn spaceman_oid(&self) -> u64 {
        self.spaceman_oid
    }

    /// Oid of the reaper object (not parsed here).
    pub fn reaper_oid(&self) -> u64 {
        self.reaper_oid
    }

    /// Oid of the container object map.
    pub fn omap_oid(&self) -> u64 {
        self.omap_oid
    }

    /// Start block and block count of the checkpoint descriptor area.
    pub fn checkpoint_descriptor_area(&self) -> (u64, u32) {
        (self.checkpoint_desc_base, self.checkpoint_desc_blocks)
    }

    /// Block address and block count of the key locker (`nx_keylocker`).
    pub fn keylocker_extent(&self) -> (u64, u64) {
        (self.keylocker_block, self.keylocker_blocks)
    }

    /// The decrypted container keybag, when one could be read.
    pub fn keybag(&self) -> Option<&Keybag> {
        self.keybag.as_ref()
    }

    /// The decrypted keybag of a volume, when the container keybag located one.
    pub fn volume_keybag(&self, volume_index: usize) -> Option<&Keybag> {
        self.volumes.get(volume_index)?.keybag.as_ref()
    }

    /// The parsed key hierarchy of a volume: its crypto user records and the
    /// wrapped volume key, without a passphrase.
    ///
    /// This is the report/UI view: no key is derived and
    /// [`KeyHierarchy::unlocked_index`] is `None`. Every offset comes from the
    /// keybag parser, which caps the entry count.
    pub fn key_hierarchy(&self, volume_index: usize) -> Result<KeyHierarchy, KeybagError> {
        let volume = self
            .volumes
            .get(volume_index)
            .ok_or(KeybagError::UnknownVolume)?;
        let container_keybag = self
            .keybag
            .as_ref()
            .ok_or(KeybagError::MissingContainerKeybag)?;
        let wrapped_vek = find_wrapped_volume_key(container_keybag, &volume.uuid)
            .ok_or(KeybagError::MissingVolumeKey)?;
        let volume_keybag = volume
            .keybag
            .as_ref()
            .ok_or(KeybagError::MissingVolumeKeybag)?;
        let records = parse_volume_key_records(volume_keybag);
        Ok(KeyHierarchy::new(records, &wrapped_vek))
    }

    /// Unwrap a volume's encryption key and return the whole key hierarchy.
    ///
    /// Every passphrase-protected user record is tried, not just the first:
    /// PBKDF2-HMAC-SHA256 stretches the passphrase with that record's salt and
    /// iteration count, AES key unwrap (RFC 3394) checks it and recovers the
    /// KEK, and a second unwrap recovers the volume key. Records protected by
    /// the Secure Enclave cannot be opened this way and yield
    /// [`KeybagError::SeKeyRequired`] when no passphrase record exists.
    pub fn unlock_hierarchy(
        &self,
        volume_index: usize,
        passphrase: &[u8],
    ) -> Result<KeyHierarchy, KeybagError> {
        let mut hierarchy = self.key_hierarchy(volume_index)?;
        let volume = self
            .volumes
            .get(volume_index)
            .ok_or(KeybagError::UnknownVolume)?;
        let container_keybag = self
            .keybag
            .as_ref()
            .ok_or(KeybagError::MissingContainerKeybag)?;
        let wrapped_vek = find_wrapped_volume_key(container_keybag, &volume.uuid)
            .ok_or(KeybagError::MissingVolumeKey)?;
        hierarchy.unlock(passphrase, &wrapped_vek, &volume.uuid)?;
        Ok(hierarchy)
    }

    /// Unwrap a volume's encryption key from a passphrase.
    ///
    /// The container keybag names the volume's wrapped key and its own keybag;
    /// the volume keybag holds the passphrase-wrapped KEK. PBKDF2-HMAC-SHA256
    /// stretches the passphrase, AES key unwrap (RFC 3394) checks it and
    /// recovers the KEK, and a second unwrap recovers the volume key. A wrong
    /// passphrase fails the key-wrap integrity check rather than returning
    /// plausible garbage.
    pub fn unlock_volume(
        &self,
        volume_index: usize,
        passphrase: &[u8],
    ) -> Result<VolumeKey, KeybagError> {
        let mut hierarchy = self.unlock_hierarchy(volume_index, passphrase)?;
        hierarchy
            .take_volume_key()
            .ok_or(KeybagError::KeyUnwrap { what: "volume key" })
    }

    pub fn warnings(&self) -> &[ApfsWarning] {
        &self.warnings
    }

    pub fn volumes(&self) -> Vec<ApfsVolume> {
        self.volumes.clone()
    }

    pub fn volume(&self, index: usize) -> Option<&ApfsVolume> {
        self.volumes.get(index)
    }

    /// The root directory and its direct children of a volume.
    pub fn entries(&self, volume_index: usize) -> Vec<Entry> {
        self.volumes
            .get(volume_index)
            .map(|volume| volume.entries.clone())
            .unwrap_or_default()
    }

    /// The extended attributes recorded for an inode of a volume.
    /// Empty when the volume or inode is unknown, or it has none.
    pub fn xattrs(&self, volume_index: usize, inode: u64) -> Vec<Xattr> {
        self.volumes
            .get(volume_index)
            .map(|volume| volume.xattrs(inode).to_vec())
            .unwrap_or_default()
    }

    /// The snapshots of a volume, sorted by xid range then oid.
    /// Empty when the volume is unknown or its snapshot tree is absent
    /// or unreadable.
    pub fn snapshots(&self, volume_index: usize) -> Vec<Snapshot> {
        self.volumes
            .get(volume_index)
            .map(|volume| volume.snapshots().to_vec())
            .unwrap_or_default()
    }

    /// Read a file from its recorded extents. Returns `None` when the inode
    /// is unknown, its extents are missing or out of range, or the file is
    /// larger than the read cap. For a symlink inode carrying a
    /// `com.apple.fs.symlink` xattr, the target bytes are returned instead
    /// of extent data.
    pub fn read_file(&self, volume_index: usize, file_id: u64) -> Option<Vec<u8>> {
        let volume = self.volumes.get(volume_index)?;
        let file = volume.files.get(&file_id)?;
        if file.size > MAX_FILE_BYTES {
            return None;
        }
        if let Some(target) = &file.symlink_target {
            if u64::try_from(target.len()).ok()? > MAX_FILE_BYTES {
                return None;
            }
            return Some(target.clone());
        }
        let size = usize::try_from(file.size).ok()?;
        let mut out = vec![0u8; size];
        let block_size = self.block_size as u64;
        let image = Image {
            data: self.data,
            block_size: self.block_size as usize,
            block_count: self.block_count,
        };
        for extent in &file.extents {
            if extent.block == 0 {
                // Sparse / allocated-but-unwritten hole: no physical
                // blocks to copy, the bytes are zeros. Fill explicitly
                // (the buffer starts zeroed, but a hole must not leave
                // an earlier overlapping extent's bytes behind, and
                // block 0 must never be read as file data).
                let hole_end = extent.logical.saturating_add(extent.length).min(file.size);
                if extent.logical < hole_end {
                    let start = usize::try_from(extent.logical).ok()?;
                    let end = usize::try_from(hole_end).ok()?;
                    out.get_mut(start..end)?.fill(0);
                }
                continue;
            }
            let extent_end = extent.logical.checked_add(extent.length)?;
            if extent.logical >= file.size {
                continue;
            }
            let copy_end = extent_end.min(file.size);
            let mut done = extent.logical;
            while done < copy_end {
                let rel = done - extent.logical;
                let block_paddr = extent.block + rel / block_size;
                let within = (rel % block_size) as usize;
                let take = ((block_size - within as u64).min(copy_end - done)) as usize;
                let src_block = image.block_volume_data(block_paddr, volume.volume_key.as_ref())?;
                let dst_start = usize::try_from(done).ok()?;
                out.get_mut(dst_start..dst_start + take)?
                    .copy_from_slice(&src_block[within..within + take]);
                done += take as u64;
            }
        }
        Some(out)
    }
}

/// Format a 16-byte APFS uuid the way macOS does.
pub fn uuid_string(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Fletcher-64
// ---------------------------------------------------------------------------

/// APFS's Fletcher-64: 32-bit little-endian words, modulus 2^32 - 1.
pub fn fletcher64(data: &[u8]) -> u64 {
    fletcher64_with(data, 0)
}

fn fletcher64_with(data: &[u8], init: u64) -> u64 {
    let mut sum1 = u128::from(init & 0xFFFF_FFFF);
    let mut sum2 = u128::from(init >> 32);
    for chunk in data.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        sum1 += u128::from(word);
        sum2 += sum1;
    }
    let modulus = 0xFFFF_FFFFu128;
    (((sum2 % modulus) as u64) << 32) | (sum1 % modulus) as u64
}

/// Whether the Fletcher-64 checksum stored at the start of an APFS block is
/// valid. A zero or all-ones checksum is treated as absent.
///
/// APFS verifies a block by summing the body first and then folding in the
/// two checksum words, so this is not a plain single-pass Fletcher over the
/// block in storage order.
pub fn verify_object_checksum(block: &[u8]) -> bool {
    if block.len() < 8 || !block.len().is_multiple_of(4) {
        return false;
    }
    let Some(stored) = le_u64(block, 0) else {
        return false;
    };
    if stored == 0 || stored == u64::MAX {
        return false;
    }
    let body = &block[8..];
    let sums = fletcher64_with(body, 0);
    fletcher64_with(&block[..8], sums) == 0
}

/// The checksum to store in an APFS object header, computed over a block
/// whose checksum field is ignored. Write it little-endian at offset 0.
pub fn object_checksum(block: &[u8]) -> u64 {
    let body = block.get(8..).unwrap_or(&[]);
    let sums = fletcher64_with(body, 0);
    let sum1 = sums & 0xFFFF_FFFF;
    let sum2 = sums >> 32;
    let modulus = 0xFFFF_FFFFu64;
    let low = (modulus - ((sum1 + sum2) % modulus)) % modulus;
    (sum2 % modulus) << 32 | low
}

// ---------------------------------------------------------------------------
// Bounds-checked little-endian reads
// ---------------------------------------------------------------------------

fn le_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn le_uuid(data: &[u8], offset: usize) -> Option<[u8; 16]> {
    let bytes = data.get(offset..offset.checked_add(16)?)?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(bytes);
    Some(uuid)
}

// ---------------------------------------------------------------------------
// Block image
// ---------------------------------------------------------------------------

struct Image<'a> {
    data: &'a [u8],
    block_size: usize,
    /// Blocks actually present in `data` (the superblock may declare more).
    block_count: u64,
}

/// Decrypt one 4096-style block in place: AES-XTS over 512-byte
/// sectors, tweak = absolute sector index within the container.
fn decrypt_block_sectors(
    key: &[u8; 32],
    paddr: u64,
    block_size: usize,
    buf: &mut [u8],
) -> Option<()> {
    let sectors_per_block = (block_size / 512) as u64;
    if sectors_per_block == 0 {
        return None;
    }
    for (index, sector) in buf.chunks_exact_mut(512).enumerate() {
        let tweak = paddr
            .checked_mul(sectors_per_block)?
            .checked_add(index as u64)?;
        aes_xts_decrypt(key, tweak, sector).ok()?;
    }
    Some(())
}

impl<'a> Image<'a> {
    fn block(&self, paddr: u64) -> Option<&'a [u8]> {
        if paddr >= self.block_count {
            return None;
        }
        let start = usize::try_from(paddr).ok()?.checked_mul(self.block_size)?;
        let end = start.checked_add(self.block_size)?;
        self.data.get(start..end)
    }

    /// Block read for volume-owned tree structures: with a volume
    /// key, decrypt the block, falling back to the raw bytes when
    /// the decrypted form is not a plausible object header (some
    /// writers leave volume trees plaintext). Without a key this is
    /// the raw block.
    fn block_volume(
        &self,
        paddr: u64,
        dek: Option<&[u8; 32]>,
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        let raw = self.block(paddr)?;
        let Some(key) = dek else {
            return Some(std::borrow::Cow::Borrowed(raw));
        };
        let mut dec = raw.to_vec();
        if decrypt_block_sectors(key, paddr, self.block_size, &mut dec).is_none() {
            return Some(std::borrow::Cow::Borrowed(raw));
        }
        let dec_ok = verify_object_checksum(&dec)
            || (ObjectHeader::parse(&dec).is_some_and(|h| h.kind() <= 0x20)
                && !verify_object_checksum(raw));
        Some(if dec_ok {
            std::borrow::Cow::Owned(dec)
        } else {
            std::borrow::Cow::Borrowed(raw)
        })
    }

    /// Block read for file/data-stream extents: with a volume key,
    /// decrypt unconditionally (extent data has no header to sanity
    /// check); without one, the raw block.
    fn block_volume_data(
        &self,
        paddr: u64,
        dek: Option<&[u8; 32]>,
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        let raw = self.block(paddr)?;
        let Some(key) = dek else {
            return Some(std::borrow::Cow::Borrowed(raw));
        };
        let mut dec = raw.to_vec();
        decrypt_block_sectors(key, paddr, self.block_size, &mut dec)?;
        Some(std::borrow::Cow::Owned(dec))
    }
}

// ---------------------------------------------------------------------------
// Container superblock
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct NxSuperblock {
    header: ObjectHeader,
    block_size: u32,
    block_count: u64,
    features: u64,
    readonly_compatible_features: u64,
    incompatible_features: u64,
    uuid: [u8; 16],
    next_oid: u64,
    next_xid: u64,
    xp_desc_blocks: u32,
    xp_desc_base: u64,
    xp_desc_index: u32,
    xp_desc_len: u32,
    spaceman_oid: u64,
    omap_oid: u64,
    reaper_oid: u64,
    keylocker_block: u64,
    keylocker_blocks: u64,
    fs_oids: Vec<u64>,
}

fn parse_nxsb(block: &[u8], expected_block_size: Option<u32>) -> Option<NxSuperblock> {
    if block.len() < 0xB8 {
        return None;
    }
    let header = ObjectHeader::parse(block)?;
    if header.kind() != OBJECT_TYPE_NX_SUPERBLOCK || le_u32(block, 32)? != NX_MAGIC {
        return None;
    }
    let block_size = le_u32(block, 36)?;
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
        return None;
    }
    if expected_block_size.is_some_and(|expected| expected != block_size) {
        return None;
    }
    let max_file_systems = le_u32(block, 180)?;
    let fs_count = (max_file_systems as usize).min(MAX_VOLUMES);
    let mut fs_oids = Vec::with_capacity(fs_count);
    for index in 0..fs_count {
        fs_oids.push(le_u64(block, 184 + index * 8)?);
    }
    Some(NxSuperblock {
        header,
        block_size,
        block_count: le_u64(block, 40)?,
        features: le_u64(block, 48)?,
        readonly_compatible_features: le_u64(block, 56)?,
        incompatible_features: le_u64(block, 64)?,
        uuid: le_uuid(block, 72)?,
        next_oid: le_u64(block, 88)?,
        next_xid: le_u64(block, 96)?,
        xp_desc_blocks: le_u32(block, 104)?,
        xp_desc_base: le_u64(block, 112)?,
        xp_desc_index: le_u32(block, 136)?,
        xp_desc_len: le_u32(block, 140)?,
        spaceman_oid: le_u64(block, 152)?,
        omap_oid: le_u64(block, 160)?,
        reaper_oid: le_u64(block, 168)?,
        // nx_keylocker follows nx_fusion_uuid; a short block simply has none.
        keylocker_block: le_u64(block, 0x510).unwrap_or(0),
        keylocker_blocks: le_u64(block, 0x518).unwrap_or(0),
        fs_oids,
    })
}

/// Pick the newest checksummed `NXSB` in the checkpoint descriptor area,
/// falling back to block 0.
fn select_checkpoint(image: &Image, primary: &NxSuperblock) -> (NxSuperblock, u64) {
    let mut best = primary.clone();
    let mut best_paddr = 0;
    let desc_blocks = primary.xp_desc_blocks.min(MAX_CHECKPOINT_BLOCKS) as u64;
    let end = primary
        .xp_desc_base
        .saturating_add(desc_blocks)
        .min(image.block_count);
    for paddr in primary.xp_desc_base..end {
        let Some(block) = image.block(paddr) else {
            continue;
        };
        if !verify_object_checksum(block) {
            continue;
        }
        let Some(header) = ObjectHeader::parse(block) else {
            continue;
        };
        if header.kind() != OBJECT_TYPE_NX_SUPERBLOCK {
            continue;
        }
        let Some(candidate) = parse_nxsb(block, Some(primary.block_size)) else {
            continue;
        };
        if candidate.header.xid > best.header.xid {
            best = candidate;
            best_paddr = paddr;
        }
    }
    (best, best_paddr)
}

#[derive(Clone, Copy, Debug)]
struct CheckpointMapping {
    oid: u64,
    paddr: u64,
}

/// Read the checkpoint map blocks belonging to the selected checkpoint.
fn read_checkpoint_map(
    image: &Image,
    nx: &NxSuperblock,
    warnings: &mut Vec<ApfsWarning>,
) -> Vec<CheckpointMapping> {
    let mut mappings = Vec::new();
    if nx.xp_desc_blocks == 0 || nx.xp_desc_len == 0 {
        warnings.push(ApfsWarning::MissingCheckpointMap);
        return mappings;
    }
    let desc_blocks = u64::from(nx.xp_desc_blocks);
    let len = nx
        .xp_desc_len
        .min(nx.xp_desc_blocks)
        .min(MAX_CHECKPOINT_BLOCKS);
    for index in 0..len {
        let slot = (u64::from(nx.xp_desc_index) + u64::from(index)) % desc_blocks;
        let paddr = nx.xp_desc_base.saturating_add(slot);
        let Some(block) = image.block(paddr) else {
            warnings.push(ApfsWarning::InvalidCheckpointBlock { paddr });
            continue;
        };
        let Some(header) = ObjectHeader::parse(block) else {
            warnings.push(ApfsWarning::InvalidCheckpointBlock { paddr });
            continue;
        };
        if header.kind() != OBJECT_TYPE_CHECKPOINT_MAP {
            continue;
        }
        if !verify_object_checksum(block) {
            warnings.push(ApfsWarning::ChecksumMismatch { paddr });
            continue;
        }
        if header.xid != nx.header.xid {
            continue;
        }
        let count = le_u32(block, 36).unwrap_or(0);
        let capacity = ((block.len().saturating_sub(40)) / 40) as u32;
        for entry in 0..count.min(capacity) {
            let offset = 40 + entry as usize * 40;
            mappings.push(CheckpointMapping {
                oid: le_u64(block, offset + 24).unwrap_or(0),
                paddr: le_u64(block, offset + 32).unwrap_or(0),
            });
        }
    }
    if mappings.is_empty() {
        warnings.push(ApfsWarning::MissingCheckpointMap);
    }
    mappings
}

// ---------------------------------------------------------------------------
// Object map
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct OmapEntry {
    oid: u64,
    xid: u64,
    paddr: u64,
}

#[derive(Clone, Debug, Default)]
struct ObjectMap {
    entries: Vec<OmapEntry>,
    /// Physical blocks holding this map's object and tree nodes.
    blocks: Vec<u64>,
}

impl ObjectMap {
    /// The newest mapping for `oid` whose transaction id is at most `xid`.
    fn lookup(&self, oid: u64, xid: u64) -> Option<&OmapEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.oid == oid && entry.xid <= xid)
            .max_by_key(|entry| entry.xid)
    }
}

fn parse_object_map(
    image: &Image,
    omap_paddr: u64,
    dek: Option<&[u8; 32]>,
    warnings: &mut Vec<ApfsWarning>,
) -> Option<ObjectMap> {
    let block_owned = image.block_volume(omap_paddr, dek)?;
    let block: &[u8] = &block_owned;
    let header = ObjectHeader::parse(block)?;
    if header.kind() != OBJECT_TYPE_OMAP {
        warnings.push(ApfsWarning::BtreeNodeRejected { paddr: omap_paddr });
        return None;
    }
    if !header.is_noheader() && !verify_object_checksum(block) {
        warnings.push(ApfsWarning::ChecksumMismatch { paddr: omap_paddr });
        return None;
    }
    let tree_oid = le_u64(block, 48)?;
    if tree_oid == 0 {
        return None;
    }
    let mut map = ObjectMap::default();
    {
        let mut visitor = |key: &[u8], value: &[u8]| {
            if map.entries.len() >= MAX_BTREE_ENTRIES {
                return;
            }
            let (Some(oid), Some(xid)) = (le_u64(key, 0), le_u64(key, 8)) else {
                return;
            };
            let (Some(flags), Some(paddr)) = (le_u32(value, 0), le_u64(value, 8)) else {
                return;
            };
            // OMAP_VAL_DELETED: the mapping is no longer live.
            if flags & 1 != 0 {
                return;
            }
            map.entries.push(OmapEntry { oid, xid, paddr });
        };
        let resolve_physical = |oid: u64| Some(oid);
        let mut visited_blocks = vec![omap_paddr];
        walk_btree(
            image,
            tree_oid,
            tree_oid,
            &resolve_physical,
            warnings,
            &mut visitor,
            dek,
            &mut visited_blocks,
        );
        map.blocks = visited_blocks;
    }
    Some(map)
}

// ---------------------------------------------------------------------------
// B-tree nodes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct NodeHeader {
    flags: u16,
    level: u16,
    nkeys: u32,
    table_len: u16,
}

impl NodeHeader {
    fn parse(block: &[u8]) -> Option<NodeHeader> {
        if block.len() < BTREE_NODE_HEADER_SIZE {
            return None;
        }
        let flags = le_u16(block, 32)?;
        let level = le_u16(block, 34)?;
        let nkeys = le_u32(block, 36)?;
        let table_offset = le_u16(block, 40)?;
        let table_len = le_u16(block, 42)?;
        if table_offset != 0 || level > MAX_BTREE_LEVELS || nkeys > MAX_NODE_KEYS {
            return None;
        }
        let entry_size = if flags & BTNODE_FIXED_KV_SIZE != 0 {
            4usize
        } else {
            8
        };
        let toc_end =
            BTREE_NODE_HEADER_SIZE.checked_add((nkeys as usize).checked_mul(entry_size)?)?;
        if toc_end > block.len() || table_len as usize > block.len() - BTREE_NODE_HEADER_SIZE {
            return None;
        }
        Some(NodeHeader {
            flags,
            level,
            nkeys,
            table_len,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct TreeShape {
    fixed: bool,
    key_size: usize,
    val_size: usize,
    hashed: bool,
}

fn tree_shape(root: &[u8], header: &NodeHeader) -> Option<TreeShape> {
    if header.flags & BTNODE_ROOT == 0 {
        return None;
    }
    let info = root.get(root.len().checked_sub(BTREE_INFO_SIZE)?..)?;
    let node_size = le_u32(info, 4)? as usize;
    if node_size != 0 && node_size != root.len() {
        return None;
    }
    let key_size = le_u32(info, 8)? as usize;
    let val_size = le_u32(info, 12)? as usize;
    let fixed = header.flags & BTNODE_FIXED_KV_SIZE != 0;
    // For fixed-size nodes the key/value sizes drive entry extraction; for
    // variable nodes they are informational and may be zero.
    if fixed && (key_size > MAX_KEY_SIZE || val_size > MAX_VALUE_SIZE) {
        return None;
    }
    Some(TreeShape {
        fixed,
        key_size,
        val_size,
        hashed: header.flags & BTNODE_HASHED != 0,
    })
}

/// One key/value pair of a node, borrowed from the block.
fn node_entry<'b>(
    block: &'b [u8],
    header: &NodeHeader,
    shape: &TreeShape,
    index: usize,
) -> Option<(&'b [u8], &'b [u8])> {
    if index >= header.nkeys as usize {
        return None;
    }
    let keys_start = BTREE_NODE_HEADER_SIZE.checked_add(header.table_len as usize)?;
    let values_start = if header.flags & BTNODE_ROOT != 0 {
        block.len().checked_sub(BTREE_INFO_SIZE)?
    } else {
        block.len()
    };
    if keys_start > values_start {
        return None;
    }
    let toc = BTREE_NODE_HEADER_SIZE;
    if shape.fixed {
        let entry = toc.checked_add(index.checked_mul(4)?)?;
        let key_offset = le_u16(block, entry)? as usize;
        let value_offset = le_u16(block, entry + 2)?;
        let key_start = keys_start.checked_add(key_offset)?;
        let key = block.get(key_start..key_start.checked_add(shape.key_size)?)?;
        if value_offset == 0xFFFF {
            return Some((key, &[]));
        }
        let value_start = values_start.checked_sub(value_offset as usize)?;
        if value_start < keys_start {
            return None;
        }
        let value_len = if header.level == 0 { shape.val_size } else { 8 };
        let value = block.get(value_start..value_start.checked_add(value_len)?)?;
        Some((key, value))
    } else {
        let entry = toc.checked_add(index.checked_mul(8)?)?;
        let key_offset = le_u16(block, entry)? as usize;
        let key_len = le_u16(block, entry + 2)? as usize;
        let value_offset = le_u16(block, entry + 4)? as usize;
        let value_len = le_u16(block, entry + 6)? as usize;
        let key_start = keys_start.checked_add(key_offset)?;
        let key_end = key_start.checked_add(key_len)?;
        if key_end > values_start {
            return None;
        }
        let key = block.get(key_start..key_end)?;
        if value_offset == 0xFFFF {
            return Some((key, &[]));
        }
        let value_start = values_start.checked_sub(value_offset)?;
        if value_start < keys_start {
            return None;
        }
        let value = block.get(value_start..value_start.checked_add(value_len)?)?;
        Some((key, value))
    }
}

fn node_is_usable(
    block: &[u8],
    paddr: u64,
    warnings: &mut Vec<ApfsWarning>,
) -> Option<ObjectHeader> {
    let header = ObjectHeader::parse(block)?;
    // Root nodes carry type 2 (OBJECT_TYPE_BTREE) and non-root nodes
    // type 3 (OBJECT_TYPE_BTREE_NODE); both are B-tree node objects.
    if header.kind() != OBJECT_TYPE_BTREE && header.kind() != OBJECT_TYPE_BTREE_NODE {
        warnings.push(ApfsWarning::BtreeNodeRejected { paddr });
        return None;
    }
    if !header.is_noheader() && !verify_object_checksum(block) {
        warnings.push(ApfsWarning::ChecksumMismatch { paddr });
        return None;
    }
    Some(header)
}

/// Walk a B-tree from its root, handing every leaf key/value pair to
/// `visitor`. Child oids are translated with `resolver` (identity for
/// physical trees, the volume object map for the fs-tree).
fn walk_btree(
    image: &Image,
    root_paddr: u64,
    root_oid: u64,
    resolver: &dyn Fn(u64) -> Option<u64>,
    warnings: &mut Vec<ApfsWarning>,
    visitor: &mut dyn FnMut(&[u8], &[u8]),
    dek: Option<&[u8; 32]>,
    visited_blocks: &mut Vec<u64>,
) {
    let Some(root_block_owned) = image.block_volume(root_paddr, dek) else {
        return;
    };
    let root_block: &[u8] = &root_block_owned;
    let Some(root_header) = node_is_usable(root_block, root_paddr, warnings) else {
        return;
    };
    if root_header.is_noheader() {
        warnings.push(ApfsWarning::BtreeNodeRejected { paddr: root_paddr });
        return;
    }
    let Some(root_node) = NodeHeader::parse(root_block) else {
        warnings.push(ApfsWarning::BtreeNodeRejected { paddr: root_paddr });
        return;
    };
    let Some(shape) = tree_shape(root_block, &root_node) else {
        warnings.push(ApfsWarning::BtreeNodeRejected { paddr: root_paddr });
        return;
    };

    let mut stack = vec![root_paddr];
    let mut visited = 0usize;
    let mut entries = 0usize;
    while let Some(paddr) = stack.pop() {
        if visited >= MAX_BTREE_NODES {
            warnings.push(ApfsWarning::BtreeLimitReached);
            break;
        }
        visited += 1;
        let Some(block_owned) = image.block_volume(paddr, dek) else {
            continue;
        };
        visited_blocks.push(paddr);
        let block: &[u8] = &block_owned;
        if paddr != root_paddr && node_is_usable(block, paddr, warnings).is_none() {
            continue;
        }
        let Some(node) = NodeHeader::parse(block) else {
            warnings.push(ApfsWarning::BtreeNodeRejected { paddr });
            continue;
        };
        if node.level == 0 {
            for index in 0..node.nkeys as usize {
                if entries >= MAX_BTREE_ENTRIES {
                    warnings.push(ApfsWarning::BtreeLimitReached);
                    break;
                }
                if let Some((key, value)) = node_entry(block, &node, &shape, index) {
                    if key.is_empty() || value.is_empty() {
                        continue;
                    }
                    visitor(key, value);
                    entries += 1;
                }
            }
        } else {
            // Collect children first so they can be pushed in reverse and
            // visited left to right.
            let mut children = Vec::new();
            for index in 0..node.nkeys as usize {
                let Some((_, value)) = node_entry(block, &node, &shape, index) else {
                    continue;
                };
                let Some(child_oid) = le_u64(value, 0) else {
                    continue;
                };
                let child_oid = if shape.hashed {
                    child_oid.saturating_add(root_oid)
                } else {
                    child_oid
                };
                if let Some(child_paddr) = resolver(child_oid)
                    && child_paddr != 0
                {
                    children.push(child_paddr);
                }
            }
            for child in children.into_iter().rev() {
                if stack.len() >= MAX_BTREE_NODES {
                    warnings.push(ApfsWarning::BtreeLimitReached);
                    break;
                }
                stack.push(child);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Volume superblock and fs-tree
// ---------------------------------------------------------------------------

struct ApfsSuperblock {
    fs_index: u32,
    features: u64,
    readonly_compatible_features: u64,
    incompatible_features: u64,
    omap_oid: u64,
    root_tree_oid: u64,
    extentref_tree_oid: u64,
    snap_meta_tree_oid: u64,
    alloc_count: u64,
    num_files: u64,
    num_directories: u64,
    num_symlinks: u64,
    num_other_fsobjects: u64,
    num_snapshots: u64,
    total_blocks_alloced: u64,
    total_blocks_freed: u64,
    uuid: [u8; 16],
    last_mod_time: u64,
    fs_flags: u64,
    role: u16,
    name: String,
    meta_crypto_major: u16,
    meta_crypto_minor: u16,
    crypto_flags: u32,
    persistent_class: u32,
    key_os_version: u32,
    key_revision: u16,
}

fn parse_apsb(block: &[u8]) -> Option<ApfsSuperblock> {
    if block.len() < 0x3C0 {
        return None;
    }
    if le_u32(block, 32)? != APFS_MAGIC {
        return None;
    }
    let raw_name = block.get(704..960)?;
    let name_end = raw_name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(raw_name.len());
    let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
    Some(ApfsSuperblock {
        fs_index: le_u32(block, 36)?,
        features: le_u64(block, 40)?,
        readonly_compatible_features: le_u64(block, 48)?,
        incompatible_features: le_u64(block, 56)?,
        alloc_count: le_u64(block, 88)?,
        omap_oid: le_u64(block, 128)?,
        root_tree_oid: le_u64(block, 136)?,
        extentref_tree_oid: le_u64(block, 144)?,
        snap_meta_tree_oid: le_u64(block, 152)?,
        num_files: le_u64(block, 184)?,
        num_directories: le_u64(block, 192)?,
        num_symlinks: le_u64(block, 200)?,
        num_other_fsobjects: le_u64(block, 208)?,
        num_snapshots: le_u64(block, 216)?,
        total_blocks_alloced: le_u64(block, 224)?,
        total_blocks_freed: le_u64(block, 232)?,
        uuid: le_uuid(block, 240)?,
        last_mod_time: le_u64(block, 256)?,
        fs_flags: le_u64(block, 264)?,
        role: le_u16(block, 964)?,
        name,
        meta_crypto_major: le_u16(block, 0x60)?,
        meta_crypto_minor: le_u16(block, 0x62)?,
        crypto_flags: le_u32(block, 0x64)?,
        persistent_class: le_u32(block, 0x68)?,
        key_os_version: le_u32(block, 0x6C)?,
        key_revision: le_u16(block, 0x70)?,
    })
}

fn parse_volume(
    image: &Image,
    apsb_paddr: u64,
    container_keybag: Option<&Keybag>,
    container_omap: &ObjectMap,
    dek: Option<&[u8; 32]>,
    warnings: &mut Vec<ApfsWarning>,
) -> Option<ApfsVolume> {
    let block = image.block(apsb_paddr)?;
    let header = ObjectHeader::parse(block)?;
    if header.kind() != OBJECT_TYPE_FS || !verify_object_checksum(block) {
        if !verify_object_checksum(block) {
            warnings.push(ApfsWarning::ChecksumMismatch { paddr: apsb_paddr });
        }
        return None;
    }
    let sb = parse_apsb(block)?;
    let block_size = image.block_size as u32;

    let mut encryption = VolumeEncryption {
        meta_crypto_major: sb.meta_crypto_major,
        meta_crypto_minor: sb.meta_crypto_minor,
        crypto_flags: sb.crypto_flags,
        persistent_class: sb.persistent_class,
        key_os_version: sb.key_os_version,
        key_revision: sb.key_revision,
        encrypted: sb.fs_flags & APFS_FS_UNENCRYPTED == 0,
        ..VolumeEncryption::default()
    };
    let mut keybag = None;
    let mut container_hint = None;
    if let Some(container) = container_keybag {
        for entry in container.entries() {
            if entry.uuid != sb.uuid {
                continue;
            }
            encryption.keybag_present = true;
            match entry.tag {
                KeybagTag::VolumeKey => {
                    if let Some(wrapped) = parse_wrapped_key(&entry.data) {
                        encryption.wrapped_volume_key_len = Some(wrapped.wrapped_key.len());
                    }
                }
                KeybagTag::VolumeUnlockRecords => {
                    if let (Some(block), Some(count)) =
                        (le_u64(&entry.data, 0), le_u64(&entry.data, 8))
                    {
                        encryption.keybag_extent = Some((block, count));
                    }
                }
                KeybagTag::VolumePassphraseHint => {
                    let hint = hint_string(&entry.data);
                    if !hint.is_empty() {
                        container_hint = Some(hint);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some((block, count)) = encryption.keybag_extent
        && let Some(volume_keybag) = read_keybag_area(image, block, count, &sb.uuid, warnings)
    {
        let records = parse_volume_key_records(&volume_keybag);
        encryption.kek_records = records
            .users
            .iter()
            .filter(|user| user.wrapped_kek_len > 0)
            .count();
        encryption.se_protected_records = records
            .users
            .iter()
            .filter(|user| user.protection == KekProtection::SecureEnclave)
            .count();
        encryption.corrupt_records = records
            .users
            .iter()
            .filter(|user| user.protection == KekProtection::Corrupt)
            .count();
        encryption.pbkdf2_iterations = records
            .users
            .iter()
            .find(|user| user.protection == KekProtection::Passphrase)
            .and_then(|user| user.iterations);
        encryption.pbkdf2_salt = records
            .users
            .iter()
            .find(|user| user.protection == KekProtection::Passphrase)
            .and_then(|user| user.salt.clone());
        if encryption.passphrase_hint.is_none() {
            encryption.passphrase_hint = records.hint.clone();
        }
        encryption.users = records.users;
        keybag = Some(volume_keybag);
    }
    if encryption.passphrase_hint.is_none() {
        encryption.passphrase_hint = container_hint;
    }

    // The volume omap object is located through the container omap
    // (its oid is virtual); fall back to treating the oid as a
    // physical address for images whose writers stored it that way.
    let volume_omap = if sb.omap_oid != 0 {
        let omap_paddr = container_omap
            .lookup(sb.omap_oid, header.xid)
            .map(|entry| entry.paddr)
            .filter(|paddr| *paddr != 0)
            .or(Some(sb.omap_oid));
        match omap_paddr.and_then(|paddr| parse_object_map(image, paddr, dek, warnings)) {
            Some(map) => map,
            None => {
                warnings.push(ApfsWarning::MissingVolumeOmap { oid: sb.omap_oid });
                ObjectMap::default()
            }
        }
    } else {
        ObjectMap::default()
    };
    let mut owned_blocks: Vec<u64> = volume_omap.blocks.clone();
    let mut data_blocks: Vec<u64> = Vec::new();

    let mut entries = Vec::new();
    let mut files = BTreeMap::new();
    let mut xattrs = BTreeMap::new();
    let mut root_directory_id = 2;
    if sb.root_tree_oid != 0 {
        // The fs-tree is a virtual-object tree: node oids are mapped to
        // blocks by the volume object map.
        match volume_omap.lookup(sb.root_tree_oid, header.xid) {
            Some(root) => {
                let hashed_names = sb.incompatible_features
                    & (APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE)
                    != 0;
                let mut collector = FsTreeCollector::default();
                {
                    let mut visitor = |key: &[u8], value: &[u8]| {
                        collector.collect(key, value, hashed_names);
                    };
                    let resolver =
                        |oid: u64| volume_omap.lookup(oid, header.xid).map(|entry| entry.paddr);
                    let mut fs_visited: Vec<u64> = Vec::new();
                    walk_btree(
                        image,
                        root.paddr,
                        sb.root_tree_oid,
                        &resolver,
                        warnings,
                        &mut visitor,
                        dek,
                        &mut fs_visited,
                    );
                    owned_blocks.extend(fs_visited);
                }
                if collector.truncated {
                    warnings.push(ApfsWarning::BtreeLimitReached);
                }
                data_blocks = collector
                    .extents
                    .values()
                    .flat_map(|extents| {
                        extents
                            .iter()
                            .filter(|extent| extent.block != 0)
                            .flat_map(|extent| {
                                let count = extent.length.div_ceil(image.block_size as u64);
                                // Clamp to blocks actually present: a hostile
                                // extent length (56-bit field) would otherwise
                                // make the range reserve castrophically more
                                // memory than the image holds (allocation abort).
                                let end = extent.block.saturating_add(count).min(image.block_count);
                                extent.block..end
                            })
                    })
                    .collect();
                let built = collector.finish(image, dek);
                if let Some(inode) = built.invalid_xattr {
                    warnings.push(ApfsWarning::InvalidXattrRecord { inode });
                }
                entries = built.entries;
                files = built.files;
                xattrs = built.xattrs;
                root_directory_id = built.root_directory_id;
            }
            None => warnings.push(ApfsWarning::MissingFsTree {
                oid: sb.root_tree_oid,
            }),
        }
    }

    // The snapshot metadata tree is a virtual-object tree like the fs-tree:
    // it is resolved through the same volume object map and walked with the
    // same checksum-gated walker, so an encrypted volume yields no snapshots
    // (and the usual node warnings) rather than a separate decryption path.
    // A zero tree oid is the absence of a tree, not an error.
    let mut snapshots = Vec::new();
    if sb.snap_meta_tree_oid != 0 {
        match volume_omap.lookup(sb.snap_meta_tree_oid, header.xid) {
            Some(root) => {
                let mut collector = SnapshotCollector::default();
                {
                    let mut visitor = |key: &[u8], value: &[u8]| {
                        collector.collect(key, value);
                    };
                    let resolver =
                        |oid: u64| volume_omap.lookup(oid, header.xid).map(|entry| entry.paddr);
                    let mut snap_visited: Vec<u64> = Vec::new();
                    walk_btree(
                        image,
                        root.paddr,
                        sb.snap_meta_tree_oid,
                        &resolver,
                        warnings,
                        &mut visitor,
                        dek,
                        &mut snap_visited,
                    );
                    owned_blocks.extend(snap_visited);
                }
                let (built, invalid) = collector.finish();
                if let Some(oid) = invalid {
                    warnings.push(ApfsWarning::InvalidSnapshotRecord { oid });
                }
                snapshots = built;
            }
            None => warnings.push(ApfsWarning::MissingSnapshotTree {
                oid: sb.snap_meta_tree_oid,
            }),
        }
    }

    Some(ApfsVolume {
        index: sb.fs_index,
        name: sb.name,
        uuid: sb.uuid,
        case_sensitive: sb.incompatible_features & APFS_INCOMPAT_CASE_INSENSITIVE == 0,
        normalization_insensitive: sb.incompatible_features
            & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
            != 0,
        features: sb.features,
        readonly_compatible_features: sb.readonly_compatible_features,
        incompatible_features: sb.incompatible_features,
        last_mod_time: sb.last_mod_time,
        fs_flags: sb.fs_flags,
        role: sb.role,
        total_blocks_alloced: sb.total_blocks_alloced,
        total_blocks_freed: sb.total_blocks_freed,
        alloc_count: sb.alloc_count,
        file_count: sb.num_files,
        directory_count: sb.num_directories,
        symlink_count: sb.num_symlinks,
        other_object_count: sb.num_other_fsobjects,
        snapshot_count: sb.num_snapshots,
        block_size,
        root_tree_oid: sb.root_tree_oid,
        extentref_tree_oid: sb.extentref_tree_oid,
        snap_meta_tree_oid: sb.snap_meta_tree_oid,
        omap_oid: sb.omap_oid,
        root_directory_id,
        encryption,
        entries,
        files,
        xattrs,
        snapshots,
        keybag,
        volume_key: dek.copied(),
        owned_blocks,
        data_blocks,
    })
}

#[derive(Clone, Debug)]
struct InodeRecord {
    parent: u64,
    mode: u16,
    size: u64,
    created: u64,
    modified: u64,
}

#[derive(Clone, Debug)]
struct DirRecord {
    parent: u64,
    name: String,
    file_id: u64,
    flags: u16,
}

#[derive(Clone, Debug)]
struct XattrRecord {
    name: String,
    flags: u16,
    /// Inline value bytes, or the 48-byte data-stream record.
    data: Vec<u8>,
}

#[derive(Default)]
struct FsTreeCollector {
    inodes: BTreeMap<u64, InodeRecord>,
    dir_records: Vec<DirRecord>,
    extents: BTreeMap<u64, Vec<Extent>>,
    xattrs: BTreeMap<u64, Vec<XattrRecord>>,
    invalid_xattr: Option<u64>,
    collected: usize,
    truncated: bool,
}

struct BuiltEntries {
    entries: Vec<Entry>,
    files: BTreeMap<u64, FileRecord>,
    xattrs: BTreeMap<u64, Vec<Xattr>>,
    invalid_xattr: Option<u64>,
    root_directory_id: u64,
}

impl FsTreeCollector {
    fn collect(&mut self, key: &[u8], value: &[u8], hashed_names: bool) {
        if self.collected >= MAX_BTREE_ENTRIES {
            self.truncated = true;
            return;
        }
        let Some(id_and_type) = le_u64(key, 0) else {
            return;
        };
        let object_id = id_and_type & OBJ_ID_MASK;
        match id_and_type >> OBJ_TYPE_SHIFT {
            APFS_TYPE_INODE => {
                if let Some(inode) = parse_inode(value) {
                    self.collected += 1;
                    self.inodes.insert(object_id, inode);
                }
            }
            APFS_TYPE_DIR_REC => {
                if let Some(record) = parse_dir_record(key, value, hashed_names) {
                    self.collected += 1;
                    self.dir_records.push(record);
                }
            }
            APFS_TYPE_FILE_EXTENT => {
                if let Some((inode, extent)) = parse_file_extent(key, value) {
                    self.collected += 1;
                    self.extents.entry(inode).or_default().push(extent);
                }
            }
            APFS_TYPE_XATTR => match parse_xattr(key, value) {
                Some((record_inode, record)) => {
                    let records = self.xattrs.entry(record_inode).or_default();
                    if records.iter().any(|existing| existing.name == record.name) {
                        self.invalid_xattr.get_or_insert(record_inode);
                    } else {
                        self.collected += 1;
                        records.push(record);
                    }
                }
                None => {
                    self.invalid_xattr.get_or_insert(object_id);
                }
            },
            _ => {}
        }
    }

    fn finish(self, image: &Image, dek: Option<&[u8; 32]>) -> BuiltEntries {
        // The root directory is inode 2 in APFS; fall back to the first inode
        // whose parent is the reserved inode 1.
        let root_directory_id = if self.inodes.contains_key(&2) {
            2
        } else {
            self.inodes
                .iter()
                .find(|(_, inode)| inode.parent == 1)
                .map(|(id, _)| *id)
                .unwrap_or(2)
        };
        // Resolve xattrs first: a symlink's target comes from its
        // `com.apple.fs.symlink` xattr, so entry and file sizes below are
        // set from the resolved value rather than the inode's (zero) size.
        let mut invalid_xattr = self.invalid_xattr;
        let mut xattrs = BTreeMap::new();
        for (inode, records) in &self.xattrs {
            let mut resolved = Vec::new();
            for record in records {
                match resolve_xattr(image, &self.extents, *inode, record, dek) {
                    Some(xattr) => resolved.push(xattr),
                    None => {
                        invalid_xattr.get_or_insert(*inode);
                    }
                }
            }
            resolved.sort_by(|left, right| left.name.cmp(&right.name));
            if !resolved.is_empty() {
                xattrs.insert(*inode, resolved);
            }
        }
        // The stored target is NUL-terminated; bytes from the first NUL on
        // are not part of the path.
        let symlink_target = |inode_id: u64| -> Option<Vec<u8>> {
            let value = &xattrs
                .get(&inode_id)?
                .iter()
                .find(|xattr| xattr.name == SYMLINK_XATTR_NAME)?
                .value;
            let end = value
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(value.len());
            Some(value[..end].to_vec())
        };
        let mut entries = Vec::new();
        if let Some(root) = self.inodes.get(&root_directory_id) {
            entries.push(Entry {
                inode: root_directory_id,
                parent: 1,
                name: "/".to_string(),
                kind: EntryKind::from_mode(root.mode),
                mode: root.mode,
                size: root.size,
                created: root.created,
                modified: root.modified,
            });
        }
        for record in &self.dir_records {
            let inode = self.inodes.get(&record.file_id);
            let kind = inode
                .map(|inode| EntryKind::from_mode(inode.mode))
                .unwrap_or_else(|| EntryKind::from_drec_flags(record.flags));
            let size = if kind == EntryKind::Symlink {
                symlink_target(record.file_id)
                    .map(|target| target.len() as u64)
                    .unwrap_or_else(|| inode.map(|inode| inode.size).unwrap_or(0))
            } else {
                inode.map(|inode| inode.size).unwrap_or(0)
            };
            entries.push(Entry {
                inode: record.file_id,
                parent: record.parent,
                name: record.name.clone(),
                kind,
                mode: inode.map(|inode| inode.mode).unwrap_or(0),
                size,
                created: inode.map(|inode| inode.created).unwrap_or(0),
                modified: inode.map(|inode| inode.modified).unwrap_or(0),
            });
        }
        let mut files: BTreeMap<u64, FileRecord> = self
            .inodes
            .iter()
            .map(|(id, inode)| {
                let mut extents = self.extents.get(id).cloned().unwrap_or_default();
                extents.sort_by_key(|extent| extent.logical);
                let target = if EntryKind::from_mode(inode.mode) == EntryKind::Symlink {
                    symlink_target(*id)
                } else {
                    None
                };
                let size = target
                    .as_ref()
                    .map_or(inode.size, |target| target.len() as u64);
                (
                    *id,
                    FileRecord {
                        size,
                        extents,
                        symlink_target: target,
                    },
                )
            })
            .collect();
        // A symlink directory record whose inode record is missing still
        // gets a file record for its target, so `read_file` finds it.
        for record in &self.dir_records {
            if self.inodes.contains_key(&record.file_id)
                || EntryKind::from_drec_flags(record.flags) != EntryKind::Symlink
            {
                continue;
            }
            let Some(target) = symlink_target(record.file_id) else {
                continue;
            };
            let mut extents = self
                .extents
                .get(&record.file_id)
                .cloned()
                .unwrap_or_default();
            extents.sort_by_key(|extent| extent.logical);
            files.insert(
                record.file_id,
                FileRecord {
                    size: target.len() as u64,
                    extents,
                    symlink_target: Some(target),
                },
            );
        }
        BuiltEntries {
            entries,
            files,
            xattrs,
            invalid_xattr,
            root_directory_id,
        }
    }
}

/// Collects snapshot records from a snapshot metadata tree walk.
///
/// Records of other packed key types are ignored, as the fs-tree walk
/// ignores them. A malformed snapshot record, or one repeating an oid or
/// an xid start already collected, is dropped and remembered by the oid
/// of its first occurrence, for one `InvalidSnapshotRecord` warning.
#[derive(Default)]
struct SnapshotCollector {
    snapshots: Vec<Snapshot>,
    invalid: Option<u64>,
}

impl SnapshotCollector {
    fn collect(&mut self, key: &[u8], value: &[u8]) {
        let Some(packed) = le_u64(key, 0) else {
            self.invalid.get_or_insert(0);
            return;
        };
        if packed >> OBJ_TYPE_SHIFT != APFS_TYPE_SNAPSHOT {
            return;
        }
        let oid = packed & OBJ_ID_MASK;
        match parse_snapshot(oid, value) {
            Some(snapshot) => self.snapshots.push(snapshot),
            None => {
                self.invalid.get_or_insert(oid);
            }
        }
    }

    /// Sort by xid range then oid, and drop later records repeating an
    /// oid or an xid start. Returns the listing and the first invalid oid.
    fn finish(mut self) -> (Vec<Snapshot>, Option<u64>) {
        self.snapshots.sort_by(|left, right| {
            (left.xid_min, left.xid_max, left.oid).cmp(&(right.xid_min, right.xid_max, right.oid))
        });
        let mut seen_xids = BTreeSet::new();
        let mut seen_oids = BTreeSet::new();
        let mut snapshots = Vec::with_capacity(self.snapshots.len());
        for snapshot in self.snapshots {
            if !seen_xids.insert(snapshot.xid_min) || !seen_oids.insert(snapshot.oid) {
                self.invalid.get_or_insert(snapshot.oid);
                continue;
            }
            snapshots.push(snapshot);
        }
        (snapshots, self.invalid)
    }
}

/// Parse one snapshot record value for `oid`.
///
/// The name length bounds the name bytes present; trailing bytes past
/// the name (padding) are tolerated, as in a variable-size B-tree value.
/// An empty name decodes to `None`.
fn parse_snapshot(oid: u64, value: &[u8]) -> Option<Snapshot> {
    if value.len() < SNAPSHOT_VALUE_HEADER_SIZE {
        return None;
    }
    let xid_min = le_u64(value, 0)?;
    let xid_max = le_u64(value, 8)?;
    if xid_min == 0 || xid_min > xid_max || xid_max == u64::MAX {
        return None;
    }
    let name_len = le_u16(value, 20)? as usize;
    if name_len > MAX_SNAPSHOT_NAME_BYTES {
        return None;
    }
    let name_end = SNAPSHOT_VALUE_HEADER_SIZE.checked_add(name_len)?;
    let raw_name = value.get(SNAPSHOT_VALUE_HEADER_SIZE..name_end)?;
    let name = decode_snapshot_name(raw_name);
    Some(Snapshot {
        oid,
        xid: xid_min,
        xid_min,
        xid_max,
        flags: le_u32(value, 16)?,
        name,
    })
}

fn decode_snapshot_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    if end == 0 {
        return None;
    }
    let name: String = String::from_utf8_lossy(&raw[..end])
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    if name.is_empty() { None } else { Some(name) }
}

fn parse_inode(value: &[u8]) -> Option<InodeRecord> {
    if value.len() < 92 {
        return None;
    }
    let mode = le_u16(value, 80)?;
    let mut size = le_u64(value, 84)?;
    parse_xfields(&value[92..], |field_type, data| {
        if field_type == INO_EXT_TYPE_DSTREAM
            && let Some(stream_size) = le_u64(data, 0)
        {
            size = stream_size;
        }
    });
    Some(InodeRecord {
        parent: le_u64(value, 0)?,
        mode,
        size,
        created: le_u64(value, 16)?,
        modified: le_u64(value, 24)?,
    })
}

fn parse_dir_record(key: &[u8], value: &[u8], hashed: bool) -> Option<DirRecord> {
    let header = le_u64(key, 0)?;
    let parent = header & OBJ_ID_MASK;
    let name = if hashed {
        let len_and_hash = le_u32(key, 8)?;
        let len = (len_and_hash & J_DREC_LEN_MASK) as usize;
        key.get(12..12usize.checked_add(len)?)?
    } else {
        let len = le_u16(key, 8)? as usize;
        key.get(10..10usize.checked_add(len)?)?
    };
    let name = String::from_utf8_lossy(name);
    let name: String = name
        .trim_end_matches('\0')
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    Some(DirRecord {
        parent,
        name,
        file_id: le_u64(value, 0)?,
        flags: if value.len() >= 18 {
            le_u16(value, 16)?
        } else {
            0
        },
    })
}

fn parse_file_extent(key: &[u8], value: &[u8]) -> Option<(u64, Extent)> {
    let inode = le_u64(key, 0)? & OBJ_ID_MASK;
    let logical = le_u64(key, 8)?;
    let len_and_flags = le_u64(value, 0)?;
    let length = len_and_flags & J_FILE_EXTENT_LEN_MASK;
    if length == 0 {
        return None;
    }
    // A zero physical block number, or an allocated-unwritten extent,
    // is a sparse hole: keep it as block 0 so readers zero-fill it
    // instead of copying the container's first blocks.
    let block = le_u64(value, 8)?;
    let hole = block == 0
        || len_and_flags & J_FILE_EXTENT_FLAG_MASK & J_FILE_EXTENT_ALLOCATED_UNWRITTEN != 0;
    Some((
        inode,
        Extent {
            logical,
            length,
            block: if hole { 0 } else { block },
        },
    ))
}

/// Size of `j_xattr_dstream_t`: the data-stream object id plus its
/// 40-byte `apfs_dstream` (size first).
const XATTR_DSTREAM_SIZE: usize = 48;

/// Parse one xattr record (`j_xattr_key_t` / `j_xattr_val_t`).
///
/// The key is the packed inode id and type, a `u16` name length that
/// includes the trailing NUL, and the NUL-terminated name. The value is
/// flags, a `u16` data length and the data: inline bytes, or for a
/// [`XATTR_DATA_STREAM`] record exactly one `j_xattr_dstream_t`, whose
/// bytes [`resolve_xattr`] reads through its extents. Any length that
/// does not match the bytes present is rejected, never trusted.
fn parse_xattr(key: &[u8], value: &[u8]) -> Option<(u64, XattrRecord)> {
    let inode = le_u64(key, 0)? & OBJ_ID_MASK;
    let name_len = le_u16(key, 8)? as usize;
    if name_len == 0 || name_len > MAX_XATTR_NAME_BYTES + 1 {
        return None;
    }
    let name_end = 10usize.checked_add(name_len)?;
    let raw_name = key.get(10..name_end)?;
    let name_bytes = raw_name.strip_suffix(&[0])?;
    if name_bytes.is_empty() || name_bytes.contains(&0) {
        return None;
    }
    let name: String = String::from_utf8_lossy(name_bytes)
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    if name.is_empty() {
        return None;
    }

    let flags = le_u16(value, 0)?;
    let xdata_len = le_u16(value, 2)? as usize;
    let data = value.get(4..)?;
    if flags & XATTR_DATA_STREAM != 0 {
        if data.len() != XATTR_DSTREAM_SIZE {
            return None;
        }
    } else {
        if data.len() != xdata_len || u64::try_from(data.len()).ok()? > MAX_XATTR_VALUE_BYTES {
            return None;
        }
    }
    Some((
        inode,
        XattrRecord {
            name,
            flags,
            data: data.to_vec(),
        },
    ))
}

/// Turn a collected xattr record into its value bytes. Inline data is
/// already at hand; a data-stream record names the object whose extents
/// hold the bytes, sized by the stream's `size` field. Logical ranges no
/// extent covers stay zero, as in [`ApfsContainer::read_file`]; an extent
/// pointing outside the image drops the record.
fn resolve_xattr(
    image: &Image,
    extents: &BTreeMap<u64, Vec<Extent>>,
    inode: u64,
    record: &XattrRecord,
    dek: Option<&[u8; 32]>,
) -> Option<Xattr> {
    let value = if record.flags & XATTR_DATA_STREAM == 0 {
        record.data.clone()
    } else {
        let stream_id = le_u64(&record.data, 0)?;
        let size = le_u64(&record.data, 8)?;
        if size > MAX_XATTR_VALUE_BYTES {
            return None;
        }
        let size = usize::try_from(size).ok()?;
        let mut stream_extents = extents.get(&stream_id).cloned().unwrap_or_default();
        stream_extents.sort_by_key(|extent| extent.logical);
        let mut value = vec![0u8; size];
        for extent in &stream_extents {
            if extent.block == 0 {
                continue;
            }
            let from = extent.logical;
            if from >= size as u64 {
                continue;
            }
            let end = extent.logical.checked_add(extent.length)?.min(size as u64);
            let mut done = from;
            while done < end {
                let rel = done - extent.logical;
                let block_paddr = extent.block + rel / image.block_size as u64;
                let within = (rel % image.block_size as u64) as usize;
                let take = ((image.block_size - within) as u64).min(end - done) as usize;
                let src_block = image.block_volume_data(block_paddr, dek)?;
                let dst = usize::try_from(done).ok()?;
                value
                    .get_mut(dst..dst + take)?
                    .copy_from_slice(&src_block[within..within + take]);
                done += take as u64;
            }
        }
        value
    };
    Some(Xattr {
        inode,
        name: record.name.clone(),
        flags: record.flags,
        value,
    })
}

/// Iterate the fields of an APFS `xf_blob_t`. Each field's data is 8-byte
/// aligned, as the on-disk format stores it.
fn parse_xfields(data: &[u8], mut field: impl FnMut(u8, &[u8])) {
    let Some(count) = le_u16(data, 0) else {
        return;
    };
    let Some(fields_end) = (count as usize)
        .checked_mul(4)
        .and_then(|n| n.checked_add(4))
    else {
        return;
    };
    if fields_end > data.len() {
        return;
    }
    let mut offset = fields_end;
    for index in 0..count as usize {
        let Some(base) = index.checked_mul(4).and_then(|n| n.checked_add(4)) else {
            return;
        };
        let Some(field_type) = data.get(base).copied() else {
            return;
        };
        let Some(field_size) = le_u16(data, base + 2).map(usize::from) else {
            return;
        };
        let Some(end) = offset.checked_add(field_size) else {
            return;
        };
        let Some(bytes) = data.get(offset..end) else {
            return;
        };
        field(field_type, bytes);
        // Field data is 8-byte aligned relative to the start of the data area.
        let relative_end = end - fields_end;
        offset = fields_end + ((relative_end + 7) & !7);
        if offset > data.len() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Keybags and volume encryption
// ---------------------------------------------------------------------------

/// Entry type of a keybag record (`ke_tag`).
///
/// The meaning of a tag depends on the keybag: in a container keybag
/// [`KeybagTag::VolumeKey`] is a wrapped volume key and
/// [`KeybagTag::VolumeUnlockRecords`] points at the volume keybag; in a volume
/// keybag [`KeybagTag::VolumeUnlockRecords`] is a passphrase-wrapped KEK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeybagTag {
    /// Tag 0, never found on disk.
    Unknown,
    /// Tag 1: a wrapping key.
    WrappingKey,
    /// Tag 2: a wrapped volume key.
    VolumeKey,
    /// Tag 3: volume unlock records (a keybag extent or a wrapped KEK).
    VolumeUnlockRecords,
    /// Tag 4: a passphrase hint, as plain text.
    VolumePassphraseHint,
    /// Tag 0xF8: a user payload.
    UserPayload,
    /// Any other tag, kept as stored.
    Other(u16),
}

impl KeybagTag {
    /// Name a stored tag value.
    pub fn from_raw(raw: u16) -> KeybagTag {
        match raw {
            0 => KeybagTag::Unknown,
            1 => KeybagTag::WrappingKey,
            2 => KeybagTag::VolumeKey,
            3 => KeybagTag::VolumeUnlockRecords,
            4 => KeybagTag::VolumePassphraseHint,
            0xF8 => KeybagTag::UserPayload,
            other => KeybagTag::Other(other),
        }
    }

    /// The value as stored.
    pub fn raw(self) -> u16 {
        match self {
            KeybagTag::Unknown => 0,
            KeybagTag::WrappingKey => 1,
            KeybagTag::VolumeKey => 2,
            KeybagTag::VolumeUnlockRecords => 3,
            KeybagTag::VolumePassphraseHint => 4,
            KeybagTag::UserPayload => 0xF8,
            KeybagTag::Other(raw) => raw,
        }
    }

    /// Short human-readable name.
    pub fn name(self) -> &'static str {
        match self {
            KeybagTag::Unknown => "unknown",
            KeybagTag::WrappingKey => "wrapping key",
            KeybagTag::VolumeKey => "volume key",
            KeybagTag::VolumeUnlockRecords => "unlock records",
            KeybagTag::VolumePassphraseHint => "passphrase hint",
            KeybagTag::UserPayload => "user payload",
            KeybagTag::Other(_) => "other",
        }
    }
}

/// One `keybag_entry_t`: a UUID, a tag and its data.
#[derive(Clone, PartialEq, Eq)]
pub struct KeybagEntry {
    /// `ke_uuid`: context-dependent (a volume UUID, a user UUID, ...).
    pub uuid: [u8; 16],
    /// `ke_tag`, named where the format is known.
    pub tag: KeybagTag,
    /// `ke_keydata`: wrapped keys, an extent, a hint string, ...
    pub data: Vec<u8>,
}

impl KeybagEntry {
    /// Length of the entry data.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the entry data is empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl fmt::Debug for KeybagEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeybagEntry")
            .field("uuid", &uuid_string(&self.uuid))
            .field("tag", &self.tag)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// A parsed `media_keybag_t`: a `kb_locker_t` and its entries.
#[derive(Clone, Debug)]
pub struct Keybag {
    pub version: u16,
    /// `kl_nbytes`: the locker size including its 16-byte header.
    pub declared_size: u32,
    entries: Vec<KeybagEntry>,
}

impl Keybag {
    /// Parse a decrypted keybag area.
    ///
    /// The area starts with the 32-byte object header, then the
    /// `kb_locker_t` header (`kl_version`, `kl_nkeys`, `kl_nbytes`, padding)
    /// and the 16-byte aligned entries. `kl_nbytes` bounds the entries, so a
    /// truncated or lying size yields no keybag rather than an over-read.
    pub fn parse(data: &[u8]) -> Option<Keybag> {
        if data.len() < OBJ_HEADER_SIZE + KEYBAG_LOCKER_HEADER_SIZE {
            return None;
        }
        let version = le_u16(data, OBJ_HEADER_SIZE)?;
        let nkeys = le_u16(data, OBJ_HEADER_SIZE + 2)?;
        let nbytes = le_u32(data, OBJ_HEADER_SIZE + 4)? as usize;
        if nbytes < KEYBAG_LOCKER_HEADER_SIZE {
            return None;
        }
        let entries_end = OBJ_HEADER_SIZE.checked_add(nbytes)?;
        if entries_end > data.len() {
            return None;
        }

        let mut entries = Vec::new();
        let mut offset = OBJ_HEADER_SIZE + KEYBAG_LOCKER_HEADER_SIZE;
        for _ in 0..(nkeys as usize).min(MAX_KEYBAG_ENTRIES) {
            if offset.checked_add(KEYBAG_ENTRY_HEADER_SIZE)? > entries_end {
                break;
            }
            let Some(uuid) = le_uuid(data, offset) else {
                break;
            };
            let Some(raw_tag) = le_u16(data, offset + 16) else {
                break;
            };
            let Some(keylen) = le_u16(data, offset + 18) else {
                break;
            };
            let keylen = keylen as usize;
            let data_start = offset + KEYBAG_ENTRY_HEADER_SIZE;
            let Some(data_end) = data_start.checked_add(keylen) else {
                break;
            };
            if data_end > entries_end {
                break;
            }
            let Some(keydata) = data.get(data_start..data_end) else {
                break;
            };
            entries.push(KeybagEntry {
                uuid,
                tag: KeybagTag::from_raw(raw_tag),
                data: keydata.to_vec(),
            });
            let entry_len = KEYBAG_ENTRY_HEADER_SIZE
                .checked_add(keylen)?
                .checked_add(KEYBAG_ENTRY_ALIGN - 1)?
                & !(KEYBAG_ENTRY_ALIGN - 1);
            offset = offset.checked_add(entry_len.max(KEYBAG_ENTRY_ALIGN))?;
        }
        Some(Keybag {
            version,
            declared_size: nbytes as u32,
            entries,
        })
    }

    /// All entries, in on-disk order.
    pub fn entries(&self) -> &[KeybagEntry] {
        &self.entries
    }

    /// The first entry with this UUID and tag.
    pub fn find(&self, uuid: &[u8; 16], tag: KeybagTag) -> Option<&KeybagEntry> {
        self.entries
            .iter()
            .find(|entry| entry.uuid == *uuid && entry.tag == tag)
    }

    /// Every entry with this UUID.
    pub fn entries_for<'b>(&'b self, uuid: &'b [u8; 16]) -> impl Iterator<Item = &'b KeybagEntry> {
        self.entries.iter().filter(move |entry| entry.uuid == *uuid)
    }
}

/// The inner keyblob of a wrapped key record.
///
/// Both the wrapped KEK (in a volume keybag) and the wrapped volume key (in a
/// container keybag) are BER-encoded `SEQUENCE { ..., [3] { ..., [3] wrapped
/// key, [4] iterations, [5] salt } }`. Fields this chain does not need are
/// skipped, and a `[4]`/`[5]` of an unexpected size is left uninterpreted
/// rather than guessed at.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WrappedKey {
    /// `[1]`: the UUID the key belongs to, when present.
    pub uuid: Option<[u8; 16]>,
    /// `[2]` metadata flags: the first little-endian `u32` of the value
    /// (a 22-byte value forces 0), when present.
    pub flags: Option<u64>,
    /// `[3]`: the RFC 3394 wrapped key.
    pub wrapped_key: Vec<u8>,
    /// `[4]`: the PBKDF2 iteration count, when it fits an integer.
    pub iterations: Option<u32>,
    /// `[5]`: the 16-byte PBKDF2 salt, when present.
    pub salt: Option<Vec<u8>>,
}

impl fmt::Debug for WrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedKey")
            .field("uuid", &self.uuid.map(|uuid| uuid_string(&uuid)))
            .field("flags", &self.flags)
            .field(
                "wrapped_key",
                &format_args!("<redacted, {} bytes>", self.wrapped_key.len()),
            )
            .field("iterations", &self.iterations)
            .field("salt", &self.salt)
            .finish()
    }
}

/// Parse a wrapped key record (KEK or volume key) into its unwrap inputs.
pub fn parse_wrapped_key(data: &[u8]) -> Option<WrappedKey> {
    let sequence = ber_find(data, BER_SEQUENCE).unwrap_or(data);
    let keyblob = ber_find(sequence, BER_KEYBLOB)?;
    let mut wrapped = WrappedKey::default();
    let mut offset = 0;
    while offset < keyblob.len() {
        let Some((field, next)) = ber_field(keyblob, offset) else {
            break;
        };
        match field.tag {
            BER_KEY_UUID => {
                if field.value.len() == 16 {
                    let mut uuid = [0u8; 16];
                    uuid.copy_from_slice(field.value);
                    wrapped.uuid = Some(uuid);
                }
            }
            BER_KEY_FLAGS => {
                // The metadata value is a raw struct, not a BER integer:
                // flags are its first little-endian u32, and a 22-byte
                // value's first four bytes are not flags at all.
                wrapped.flags = if field.value.len() == 22 {
                    Some(0)
                } else if field.value.len() >= 4 {
                    le_u32(field.value, 0).map(u64::from)
                } else {
                    None
                };
            }
            BER_WRAPPED_KEY => {
                if field.value.len() > MAX_WRAPPED_KEY_BYTES {
                    return None;
                }
                wrapped.wrapped_key = field.value.to_vec();
            }
            BER_ITERATIONS => {
                if field.value.len() <= 8
                    && let Some(value) = ber_integer(field.value)
                    && value != 0
                    && value <= u64::from(u32::MAX)
                {
                    wrapped.iterations = Some(value as u32);
                }
            }
            BER_SALT if field.value.len() == 16 => {
                wrapped.salt = Some(field.value.to_vec());
            }
            _ => {}
        }
        offset = next;
    }
    if wrapped.wrapped_key.is_empty() {
        None
    } else {
        Some(wrapped)
    }
}

/// The first wrapped volume key for `volume_uuid` in a container keybag.
fn find_wrapped_volume_key(keybag: &Keybag, volume_uuid: &[u8; 16]) -> Option<WrappedKey> {
    keybag
        .entries()
        .iter()
        .filter(|entry| entry.uuid == *volume_uuid && entry.tag == KeybagTag::VolumeKey)
        .find_map(|entry| parse_wrapped_key(&entry.data))
}

/// How a wrapped KEK is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KekProtection {
    /// Wrapped by a key derived from the user passphrase: PBKDF2 parameters
    /// are present.
    Passphrase,
    /// Wrapped by a Secure Enclave key: the record carries no PBKDF2
    /// parameters, so a passphrase alone cannot open it.
    SecureEnclave,
    /// The record is malformed or incomplete.
    Corrupt,
}

impl KekProtection {
    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            KekProtection::Passphrase => "passphrase",
            KekProtection::SecureEnclave => "Secure Enclave",
            KekProtection::Corrupt => "corrupt",
        }
    }
}

/// One crypto user of a volume keybag: a wrapped KEK and how it is protected.
///
/// This is a summary: the wrapped KEK bytes stay inside [`KeyHierarchy`] and
/// are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptoUserRecord {
    /// Position in the user list, which [`KeyHierarchy::unlocked_index`]
    /// reports.
    pub index: usize,
    /// User record UUID (the keybag entry's UUID).
    pub uuid: [u8; 16],
    /// UUID inside the wrapped KEK record, when it is present.
    pub kek_uuid: Option<[u8; 16]>,
    /// How the KEK is protected.
    pub protection: KekProtection,
    /// PBKDF2 salt, when the KEK is passphrase-wrapped (not secret).
    pub salt: Option<Vec<u8>>,
    /// PBKDF2 iteration count, when the KEK is passphrase-wrapped.
    pub iterations: Option<u32>,
    /// Length of the wrapped KEK.
    pub wrapped_kek_len: usize,
    /// Metadata flags of the wrapped record.
    pub flags: Option<u64>,
    /// Passphrase hint the keybag gives for this user.
    pub hint: Option<String>,
}

impl fmt::Debug for CryptoUserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoUserRecord")
            .field("index", &self.index)
            .field("uuid", &uuid_string(&self.uuid))
            .field("kek_uuid", &self.kek_uuid.map(|uuid| uuid_string(&uuid)))
            .field("protection", &self.protection)
            .field("iterations", &self.iterations)
            .field("salt", &self.salt)
            .field("wrapped_kek_len", &self.wrapped_kek_len)
            .field("flags", &self.flags)
            .field("hint", &self.hint)
            .finish()
    }
}

/// A wrapped KEK held for a passphrase attempt; wiped on drop.
struct WrappedKek {
    user: usize,
    bytes: Vec<u8>,
}

impl Drop for WrappedKek {
    fn drop(&mut self) {
        wipe_bytes(&mut self.bytes);
    }
}

/// Crypto user records and wrapped KEKs parsed from one volume keybag.
struct VolumeKeyRecords {
    users: Vec<CryptoUserRecord>,
    wrapped_keks: Vec<WrappedKek>,
    hint: Option<String>,
}

/// Walk a volume keybag and classify every unlock record.
///
/// A record with both a salt and an iteration count is passphrase-protected;
/// one with neither is Secure Enclave protected; anything else is corrupt.
fn parse_volume_key_records(keybag: &Keybag) -> VolumeKeyRecords {
    let mut users = Vec::new();
    let mut wrapped_keks = Vec::new();
    let mut hints: Vec<([u8; 16], String)> = Vec::new();
    for entry in keybag.entries() {
        match entry.tag {
            // In a volume keybag only tag 3 carries a wrapped KEK;
            // tag 1 (a wrapping key) is a container-keybag entry type.
            KeybagTag::VolumeUnlockRecords => {
                let index = users.len();
                match parse_wrapped_key(&entry.data) {
                    Some(wrapped) => {
                        let WrappedKey {
                            uuid,
                            flags,
                            wrapped_key,
                            iterations,
                            salt,
                        } = wrapped;
                        let wrapped_kek_len = wrapped_key.len();
                        let well_formed = wrapped_kek_len >= 16 && wrapped_kek_len % 8 == 0;
                        let protection = if !well_formed || salt.is_some() != iterations.is_some() {
                            KekProtection::Corrupt
                        } else if salt.is_some() {
                            KekProtection::Passphrase
                        } else {
                            KekProtection::SecureEnclave
                        };
                        if !wrapped_key.is_empty() {
                            wrapped_keks.push(WrappedKek {
                                user: index,
                                bytes: wrapped_key,
                            });
                        }
                        users.push(CryptoUserRecord {
                            index,
                            uuid: entry.uuid,
                            kek_uuid: uuid,
                            protection,
                            salt,
                            iterations,
                            wrapped_kek_len,
                            flags,
                            hint: None,
                        });
                    }
                    None => users.push(CryptoUserRecord {
                        index,
                        uuid: entry.uuid,
                        kek_uuid: None,
                        protection: KekProtection::Corrupt,
                        salt: None,
                        iterations: None,
                        wrapped_kek_len: 0,
                        flags: None,
                        hint: None,
                    }),
                }
            }
            KeybagTag::VolumePassphraseHint => {
                let hint = hint_string(&entry.data);
                if !hint.is_empty() {
                    hints.push((entry.uuid, hint));
                }
            }
            _ => {}
        }
    }
    for (uuid, hint) in hints {
        if let Some(user) = users
            .iter_mut()
            .find(|user| user.uuid == uuid && user.hint.is_none())
        {
            user.hint = Some(hint);
        }
    }
    let hint = users.iter().find_map(|user| user.hint.clone());
    VolumeKeyRecords {
        users,
        wrapped_keks,
        hint,
    }
}

fn corrupt_reason(user: &CryptoUserRecord) -> &'static str {
    if user.wrapped_kek_len == 0 {
        "no wrapped KEK"
    } else if user.wrapped_kek_len < 16 || !user.wrapped_kek_len.is_multiple_of(8) {
        "wrapped KEK is not an AES key wrap blob"
    } else if user.salt.is_some() != user.iterations.is_some() {
        "incomplete PBKDF2 parameters"
    } else {
        "malformed key record"
    }
}

/// The key hierarchy of one volume, as the UI or a report sees it.
///
/// It holds the wrapped KEKs and, after a successful unlock, the volume key,
/// all wiped on drop. `Debug` prints only the user summaries, the record that
/// unlocked, the key strength and the hint, never key bytes.
pub struct KeyHierarchy {
    users: Vec<CryptoUserRecord>,
    wrapped_keks: Vec<WrappedKek>,
    unlocked: Option<usize>,
    vek: Option<[u8; 32]>,
    vek_strength: Option<u16>,
    hint: Option<String>,
    wrapped_volume_key_len: Option<usize>,
}

impl KeyHierarchy {
    fn new(records: VolumeKeyRecords, wrapped_vek: &WrappedKey) -> Self {
        let vek_strength = match wrapped_vek.wrapped_key.len() {
            24 => Some(128),
            40 => Some(256),
            _ => None,
        };
        Self {
            users: records.users,
            wrapped_keks: records.wrapped_keks,
            unlocked: None,
            vek: None,
            vek_strength,
            hint: records.hint,
            wrapped_volume_key_len: Some(wrapped_vek.wrapped_key.len()),
        }
    }

    fn unlock(
        &mut self,
        passphrase: &[u8],
        wrapped_vek: &WrappedKey,
        volume_uuid: &[u8; 16],
    ) -> Result<(), KeybagError> {
        let mut saw_kek = false;
        let mut unwrap_error = None;
        let mut unsupported_iterations = None;
        let mut passphrase_records = 0usize;
        let mut se_records = 0usize;
        let mut first_corrupt = None;
        for user in &self.users {
            match user.protection {
                KekProtection::SecureEnclave => {
                    se_records += 1;
                    continue;
                }
                KekProtection::Corrupt => {
                    first_corrupt.get_or_insert(user.index);
                    continue;
                }
                KekProtection::Passphrase => passphrase_records += 1,
            }
            let (Some(salt), Some(iterations)) = (user.salt.as_deref(), user.iterations) else {
                first_corrupt.get_or_insert(user.index);
                continue;
            };
            if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                unsupported_iterations = Some(iterations);
                continue;
            }
            let Some(slot) = self
                .wrapped_keks
                .iter()
                .find(|slot| slot.user == user.index)
            else {
                first_corrupt.get_or_insert(user.index);
                continue;
            };
            // Flags 2 (AES-128 CoreStorage-compatible mode) derives a
            // 16-byte password key and unwraps only the first 24 bytes
            // of the wrapped KEK; every other record derives 32 bytes
            // and unwraps the whole blob.
            let (derived_len, wrapped_kek) = if user.flags == Some(2) {
                let Some(wrapped_kek) = slot.bytes.get(..24) else {
                    first_corrupt.get_or_insert(user.index);
                    continue;
                };
                (16, wrapped_kek)
            } else {
                (32, slot.bytes.as_slice())
            };
            let mut derived = vec![0u8; derived_len];
            pbkdf2_hmac_sha256(passphrase, salt, iterations, &mut derived)
                .map_err(|error| KeybagError::Crypto(error.to_string()))?;
            match aes_key_unwrap(&derived, wrapped_kek) {
                Ok(kek) => {
                    saw_kek = true;
                    let result = unwrap_volume_key(&kek, wrapped_vek, volume_uuid);
                    wipe_bytes(&mut derived);
                    match result {
                        Ok(key) => {
                            self.unlocked = Some(user.index);
                            self.vek = Some(*key.as_bytes());
                            return Ok(());
                        }
                        Err(error) => unwrap_error = Some(error),
                    }
                }
                Err(_) => wipe_bytes(&mut derived),
            }
        }
        if saw_kek {
            Err(unwrap_error.unwrap_or(KeybagError::KeyUnwrap { what: "volume key" }))
        } else if let Some(iterations) = unsupported_iterations {
            Err(KeybagError::Unsupported {
                feature: format!("PBKDF2 iteration count {iterations}"),
            })
        } else if passphrase_records == 0 && se_records > 0 {
            Err(KeybagError::SeKeyRequired)
        } else if passphrase_records == 0 {
            match first_corrupt {
                Some(index) => Err(KeybagError::CorruptRecord {
                    index,
                    reason: self
                        .users
                        .get(index)
                        .map(corrupt_reason)
                        .unwrap_or("malformed record"),
                }),
                None => Err(KeybagError::WrongPassphrase),
            }
        } else {
            Err(KeybagError::WrongPassphrase)
        }
    }

    /// Every crypto user record, in keybag order.
    pub fn users(&self) -> &[CryptoUserRecord] {
        &self.users
    }

    /// Number of crypto user records.
    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    /// Index (into [`Self::users`]) of the record that unlocked, if any.
    pub fn unlocked_index(&self) -> Option<usize> {
        self.unlocked
    }

    /// The record that unlocked, if any.
    pub fn unlocked_user(&self) -> Option<&CryptoUserRecord> {
        self.unlocked.and_then(|index| self.users.get(index))
    }

    /// Strength of the volume key in bits (128 or 256), when the wrapped key
    /// length is one this reader understands.
    pub fn vek_strength(&self) -> Option<u16> {
        self.vek_strength
    }

    /// Length of the wrapped volume key record.
    pub fn wrapped_volume_key_len(&self) -> Option<usize> {
        self.wrapped_volume_key_len
    }

    /// Passphrase hint, when the keybag carries one.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Whether a volume key has been recovered.
    pub fn is_unlocked(&self) -> bool {
        self.vek.is_some()
    }

    /// Number of records whose KEK is Secure Enclave protected.
    pub fn se_protected_users(&self) -> usize {
        self.users
            .iter()
            .filter(|user| user.protection == KekProtection::SecureEnclave)
            .count()
    }

    /// Number of malformed records.
    pub fn corrupt_users(&self) -> usize {
        self.users
            .iter()
            .filter(|user| user.protection == KekProtection::Corrupt)
            .count()
    }

    /// Take the recovered volume key out, leaving no copy behind.
    pub fn take_volume_key(&mut self) -> Option<VolumeKey> {
        self.vek.take().map(|vek| VolumeKey { key: vek })
    }
}

impl fmt::Debug for KeyHierarchy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHierarchy")
            .field("users", &self.users)
            .field("unlocked", &self.unlocked)
            .field("vek_strength", &self.vek_strength)
            .field("hint", &self.hint)
            .field("wrapped_volume_key_len", &self.wrapped_volume_key_len)
            .finish_non_exhaustive()
    }
}

impl Drop for KeyHierarchy {
    fn drop(&mut self) {
        if let Some(vek) = self.vek.as_mut() {
            wipe_bytes(vek);
        }
    }
}

/// Crypto state and keybag records of one volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeEncryption {
    /// `apfs_meta_crypto` version.
    pub meta_crypto_major: u16,
    pub meta_crypto_minor: u16,
    /// `apfs_meta_crypto` flags.
    pub crypto_flags: u32,
    /// Protection class of the metadata key.
    pub persistent_class: u32,
    pub key_os_version: u32,
    pub key_revision: u16,
    /// `APFS_FS_UNENCRYPTED` is clear in the volume flags.
    pub encrypted: bool,
    /// The container keybag has an entry named this volume.
    pub keybag_present: bool,
    /// Block address and block count of the volume keybag.
    pub keybag_extent: Option<(u64, u64)>,
    /// Size of the wrapped volume key record.
    pub wrapped_volume_key_len: Option<usize>,
    /// PBKDF2 iteration count of the first passphrase-protected KEK.
    pub pbkdf2_iterations: Option<u32>,
    /// PBKDF2 salt of that KEK.
    pub pbkdf2_salt: Option<Vec<u8>>,
    /// Passphrase hint, from the volume or container keybag.
    pub passphrase_hint: Option<String>,
    /// Number of wrapped-KEK records in the volume keybag.
    pub kek_records: usize,
    /// Every crypto user record of the volume keybag.
    pub users: Vec<CryptoUserRecord>,
    /// Records whose KEK is Secure Enclave protected.
    pub se_protected_records: usize,
    /// Records that were malformed.
    pub corrupt_records: usize,
}

/// A volume encryption key recovered by [`ApfsContainer::unlock_volume`].
///
/// The 32 bytes are the two AES-128 keys of AES-XTS (data key then tweak key).
/// The key is wiped on drop and never printed by `Debug`.
pub struct VolumeKey {
    key: [u8; 32],
}

impl VolumeKey {
    /// The raw AES-XTS key pair.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VolumeKey(<redacted>)")
    }
}

impl Drop for VolumeKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
    }
}

/// Why a keybag could not be decrypted, parsed or unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeybagError {
    /// The volume index does not name a parsed volume.
    UnknownVolume,
    /// The container keybag was not found or could not be read.
    MissingContainerKeybag,
    /// The container keybag has no wrapped key for the volume.
    MissingVolumeKey,
    /// The container keybag has no keybag extent for the volume.
    MissingVolumeKeybag,
    /// A length or offset read from the keybag is implausible.
    OutOfRange { what: &'static str },
    /// A key size or algorithm is recognised but not supported.
    Unsupported { feature: String },
    /// PBKDF2 or AES failed.
    Crypto(String),
    /// The passphrase opened no wrapped KEK.
    WrongPassphrase,
    /// The passphrase opened a KEK but the volume key integrity check failed.
    KeyUnwrap { what: &'static str },
    /// The KEK is protected by the Secure Enclave, not by a passphrase.
    SeKeyRequired,
    /// A key record is malformed.
    CorruptRecord { index: usize, reason: &'static str },
}

impl fmt::Display for KeybagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeybagError::UnknownVolume => write!(f, "no such APFS volume"),
            KeybagError::MissingContainerKeybag => write!(f, "no container keybag was found"),
            KeybagError::MissingVolumeKey => {
                write!(f, "the container keybag has no wrapped key for the volume")
            }
            KeybagError::MissingVolumeKeybag => {
                write!(
                    f,
                    "the container keybag has no keybag extent for the volume"
                )
            }
            KeybagError::OutOfRange { what } => write!(f, "{what} is out of range"),
            KeybagError::Unsupported { feature } => write!(f, "unsupported {feature}"),
            KeybagError::Crypto(reason) => write!(f, "cryptographic failure: {reason}"),
            KeybagError::WrongPassphrase => write!(f, "wrong passphrase"),
            KeybagError::KeyUnwrap { what } => {
                write!(f, "AES key wrap integrity check failed for {what}")
            }
            KeybagError::SeKeyRequired => write!(
                f,
                "the KEK is protected by the Secure Enclave; a passphrase alone cannot unlock it"
            ),
            KeybagError::CorruptRecord { index, reason } => {
                write!(f, "key record {index} is corrupt: {reason}")
            }
        }
    }
}

impl std::error::Error for KeybagError {}

/// AES-XTS decrypt a keybag area in 512-byte sectors.
///
/// APFS keys a container keybag with the container UUID and a volume keybag
/// with the volume UUID, using the UUID as both the data and tweak key. The
/// tweak of each sector is its absolute sector index in the container.
pub fn decrypt_keybag_area(
    ciphertext: &[u8],
    uuid: &[u8; 16],
    first_sector: u64,
) -> Result<Vec<u8>, KeybagError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(KEYBAG_SECTOR_SIZE) {
        return Err(KeybagError::OutOfRange {
            what: "keybag area length",
        });
    }
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(uuid);
    key[16..].copy_from_slice(uuid);
    let mut plain = ciphertext.to_vec();
    for (index, sector) in plain.chunks_exact_mut(KEYBAG_SECTOR_SIZE).enumerate() {
        let sector_index =
            first_sector
                .checked_add(index as u64)
                .ok_or(KeybagError::OutOfRange {
                    what: "keybag sector index",
                })?;
        aes_xts_decrypt(&key, sector_index, sector)
            .map_err(|error| KeybagError::Crypto(error.to_string()))?;
    }
    wipe_bytes(&mut key);
    Ok(plain)
}

/// Read, decrypt and parse one keybag extent. `block` 0 means there is none.
fn read_keybag_area(
    image: &Image,
    block: u64,
    blocks: u64,
    uuid: &[u8; 16],
    warnings: &mut Vec<ApfsWarning>,
) -> Option<Keybag> {
    if block == 0 || blocks == 0 {
        return None;
    }
    let Some(length) = blocks.checked_mul(image.block_size as u64) else {
        warnings.push(ApfsWarning::InvalidKeybag { paddr: block });
        return None;
    };
    if blocks > MAX_KEYBAG_BLOCKS || length > MAX_KEYBAG_BYTES as u64 {
        warnings.push(ApfsWarning::InvalidKeybag { paddr: block });
        return None;
    }
    let start = usize::try_from(block).ok()?.checked_mul(image.block_size)?;
    let end = start.checked_add(length as usize)?;
    let Some(stored) = image.data.get(start..end) else {
        warnings.push(ApfsWarning::KeybagUnreadable { paddr: block });
        return None;
    };
    // A plaintext keybag is recognised by its first block's own checksum and
    // object type; the checksum covers one block, not the whole extent.
    let first_block = stored.get(..image.block_size).unwrap_or(stored);
    let plain = if is_plaintext_keybag(first_block) {
        stored.to_vec()
    } else {
        let first_sector = u64::try_from(start).ok()? / KEYBAG_SECTOR_SIZE as u64;
        match decrypt_keybag_area(stored, uuid, first_sector) {
            Ok(plain) => plain,
            Err(_) => {
                warnings.push(ApfsWarning::InvalidKeybag { paddr: block });
                return None;
            }
        }
    };
    match Keybag::parse(&plain) {
        Some(keybag) => Some(keybag),
        None => {
            warnings.push(ApfsWarning::InvalidKeybag { paddr: block });
            None
        }
    }
}

/// Whether a keybag extent is stored unencrypted (macOS does this on some
/// versions): a valid object checksum and a keybag object type.
fn is_plaintext_keybag(block: &[u8]) -> bool {
    let Some(header) = ObjectHeader::parse(block) else {
        return false;
    };
    let kind = header.kind();
    (kind == OBJECT_TYPE_CONTAINER_KEYBAG || kind == OBJECT_TYPE_VOLUME_KEYBAG)
        && verify_object_checksum(block)
}

/// Unwrap a volume key from a KEK. A 128-bit volume key is extended to the
/// AES-XTS key pair with `SHA256(VEK || volume UUID)[0..16]`.
fn unwrap_volume_key(
    kek: &[u8],
    wrapped: &WrappedKey,
    volume_uuid: &[u8; 16],
) -> Result<VolumeKey, KeybagError> {
    let mut key = [0u8; 32];
    match wrapped.wrapped_key.len() {
        24 => {
            let short_kek = kek.get(..16).ok_or_else(|| KeybagError::Unsupported {
                feature: format!("{}-byte KEK for a 128-bit volume key", kek.len()),
            })?;
            let unwrapped = aes_key_unwrap(short_kek, &wrapped.wrapped_key)
                .map_err(|_| KeybagError::KeyUnwrap { what: "volume key" })?;
            if unwrapped.len() != 16 {
                return Err(KeybagError::Unsupported {
                    feature: format!("{}-byte volume key", unwrapped.len()),
                });
            }
            key[..16].copy_from_slice(&unwrapped);
            let mut input = [0u8; 32];
            input[..16].copy_from_slice(&unwrapped);
            input[16..].copy_from_slice(&wrapped.uuid.unwrap_or(*volume_uuid));
            let digest = HashAlgorithm::Sha256.digest(&input);
            key[16..].copy_from_slice(&digest[..16]);
        }
        40 => {
            if kek.len() != 32 {
                return Err(KeybagError::Unsupported {
                    feature: format!("{}-byte KEK for a 256-bit volume key", kek.len()),
                });
            }
            let unwrapped = aes_key_unwrap(kek, &wrapped.wrapped_key)
                .map_err(|_| KeybagError::KeyUnwrap { what: "volume key" })?;
            if unwrapped.len() != 32 {
                return Err(KeybagError::Unsupported {
                    feature: format!("{}-byte volume key", unwrapped.len()),
                });
            }
            key.copy_from_slice(&unwrapped);
        }
        other => {
            return Err(KeybagError::Unsupported {
                feature: format!("{other}-byte wrapped volume key"),
            });
        }
    }
    Ok(VolumeKey { key })
}

/// A hint string: UTF-8 up to the first NUL, capped in length.
fn hint_string(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(data.len());
    String::from_utf8_lossy(&data[..end])
        .chars()
        .take(MAX_HINT_CHARS)
        .collect()
}

/// One BER definite-length field.
struct BerField<'a> {
    tag: u8,
    value: &'a [u8],
}

/// Read the BER field at `offset`, returning it and the next field's offset.
fn ber_field(data: &[u8], offset: usize) -> Option<(BerField<'_>, usize)> {
    let tag = *data.get(offset)?;
    let first = *data.get(offset.checked_add(1)?)?;
    let (length, value_start) = if first & 0x80 == 0 {
        (first as usize, offset.checked_add(2)?)
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > MAX_BER_LENGTH_BYTES {
            return None;
        }
        let mut length = 0usize;
        for index in 0..count {
            let byte = *data.get(offset.checked_add(2)?.checked_add(index)?)?;
            length = length.checked_shl(8)?.checked_add(byte as usize)?;
        }
        (length, offset.checked_add(2)?.checked_add(count)?)
    };
    let end = value_start.checked_add(length)?;
    let value = data.get(value_start..end)?;
    Some((BerField { tag, value }, end))
}

/// The value of the first top-level BER field with `tag`.
fn ber_find(data: &[u8], tag: u8) -> Option<&[u8]> {
    let mut offset = 0;
    while offset < data.len() {
        let (field, next) = ber_field(data, offset)?;
        if field.tag == tag {
            return Some(field.value);
        }
        offset = next;
    }
    None
}

/// A BER integer (big-endian, at most 8 bytes) as a u64.
fn ber_integer(data: &[u8]) -> Option<u64> {
    if data.is_empty() || data.len() > 8 {
        return None;
    }
    let mut value = 0u64;
    for &byte in data {
        value = value.checked_shl(8)?.checked_add(u64::from(byte))?;
    }
    Some(value)
}

fn wipe_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}
