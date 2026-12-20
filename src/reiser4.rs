//! Reiser4 volumes: the superblocks, the status block and the semantic tree.
//!
//! Layouts are taken from the Reiser4 kernel sources: `dformat.h` for the
//! master superblock, `plugin/disk_format/disk_format40.h` for the format40
//! superblock, `plugin/node/node40.h` and `node41.h` for the nodes,
//! `status_flags.h` for the status block and `wander.h` for the journal.
//! reiser4progs declares the same structures in `include/reiser4` and the
//! item layouts in `plugin/item`. Everything is little-endian.
//!
//! The master superblock sits at 64 KiB. The format40 superblock follows one
//! block later, at `64 KiB + blocksize`: Reiser4 requires the filesystem block
//! size to equal the page size, and the kernel places the format superblock in
//! the page after the master one. The status block is five blocks after the
//! master offset. The journal header and footer are three and four blocks
//! after it; they carry no magic or checksum, so they are not interpreted.
//!
//! The format superblock points at the root of the dancing tree. A node40 or
//! node41 block holds a header, packed item bodies growing up from the header
//! and an item header table growing down from the end of the block. Keys are
//! three 64-bit elements (four with the large-key flag): locality and minor
//! type, object id (and ordering for large keys), and offset. Item plugin ids
//! name the payload: stat data, compound directory entries, node pointers, file
//! extents and file tails. This reader follows node pointers, reads the three
//! kinds of leaf items, and builds the path tree, file contents included.
//!
//! The tree walk is bounded in depth, blocks, items and entries, every node
//! offset is checked against the block and its neighbours, and a block is
//! visited at most once. A corrupt tree therefore yields a typed error, never
//! a panic or an unbounded walk.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;

/// Offset of the master superblock from the start of the volume, 64 KiB.
pub const MASTER_OFFSET: usize = 64 * 1024;
/// Magic at the start of the master superblock.
pub const MASTER_MAGIC: &[u8] = b"ReIsEr4";
/// Magic of the format40 superblock.
pub const FORMAT40_MAGIC: &[u8] = b"ReIsEr40FoRmAt";
/// Magic of the filesystem status block.
pub const STATUS_MAGIC: &[u8] = b"ReiSeR4StATusBl";
/// Disk format plugin id of format40.
pub const FORMAT40_PLUGIN_ID: u16 = 0;
/// Object id of the root directory in a format40 root key.
pub const ROOT_DIRECTORY_OBJECTID: u64 = 42;

/// Major number of the Reiser4 format family, printed as `4.0.<release>`.
pub const FORMAT_MAJOR: u16 = 4;
/// Minor number of the Reiser4 format family.
pub const FORMAT_MINOR: u16 = 0;

/// Filesystem is consistent.
pub const STATUS_OK: u64 = 0;
/// Filesystem needs repair, mount warns.
pub const STATUS_CORRUPTED: u64 = 1;
/// Filesystem is damaged.
pub const STATUS_DAMAGED: u64 = 2;
/// Filesystem is destroyed.
pub const STATUS_DESTROYED: u64 = 4;
/// An I/O error was recorded.
pub const STATUS_IO_ERROR: u64 = 8;

/// Length of the master superblock that is common to every Reiser4 release.
const MASTER_SIZE: usize = 52;
/// Length of the format40 superblock.
const FORMAT40_SIZE: usize = 512;
/// Length of the status block.
const STATUS_SIZE: usize = 368;

/// Magic of a node40 block, `R4FS`.
pub const NODE40_MAGIC: u32 = 0x5234_4653;
/// Magic of a node41 block.
pub const NODE41_MAGIC: u32 = 0x1905_1966;
/// Node plugin id of node40.
pub const NODE40_PLUGIN_ID: u16 = 0;
/// Node plugin id of node41.
pub const NODE41_PLUGIN_ID: u16 = 1;

/// Size of a node40 header.
const NODE40_HEADER_SIZE: usize = 28;
/// Size of a node41 header: node40 plus a 32-bit checksum, which this reader
/// skips rather than verifying.
const NODE41_HEADER_SIZE: usize = 32;
/// Fields of an item header that follow the key: offset, flags, plugin id.
const ITEM_HEADER_TAIL: usize = 6;

/// Key element holding the locality and the minor item type.
const KEY_LOCALITY_TYPE: usize = 0;
/// Object id mask of the second key element (or third for large keys).
const OBJECTID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
/// Fibre bits of a hashed name, above the object id.
const FIBRE_MASK: u64 = 0xFF00_0000_0000_0000;
/// Bit of a hashed name's object id marking that the name follows it.
const HASHED_NAME_MASK: u64 = 0x0100_0000_0000_0000;

/// Minor key type of a directory entry.
const MINOR_FILE_NAME: u8 = 0;
/// Minor key type of stat data.
const MINOR_STAT_DATA: u8 = 1;
/// Minor key type of a file body.
const MINOR_BODY: u8 = 4;

/// Item plugin id of stat data.
const ITEM_STAT40_ID: u16 = 0;
/// Item plugin id of compound directory entries.
const ITEM_CDE40_ID: u16 = 2;
/// Item plugin id of internal node pointers.
const ITEM_NODEPTR40_ID: u16 = 3;
/// Item plugin id of file extents.
const ITEM_EXTENT40_ID: u16 = 5;
/// Item plugin id of plain file tails.
const ITEM_PLAIN40_ID: u16 = 6;
/// Item plugin id of compressed file tails.
const ITEM_CTAIL40_ID: u16 = 7;

/// Compression plugin id of LZRWKP, the default Reiser4 compression plugin.
const COMPRESS_LZRWKP_ID: u16 = 0;
/// Compression plugin id of LZVN; recognised here but not decoded.
const COMPRESS_LZVN_ID: u16 = 1;
/// Compression plugin id of gzip1; recognised here but not decoded.
const COMPRESS_GZIP1_ID: u16 = 2;
/// Compression plugin id of lzo1; recognised here but not decoded.
const COMPRESS_LZO1_ID: u16 = 3;

/// Size of the header at the start of a compressed tail item body:
/// cluster shift (1), compression plugin id (2), unpacked length (4) and
/// compressed length (4), followed by the compressed stream.
const CTAIL40_HEADER_SIZE: usize = 11;
/// `cluster_shift` value of an unprepped disk cluster, which reads as a hole.
const UCTAIL_SHIFT: u8 = 0xFF;
/// Largest cluster shift the kernel accepts: a 64 KiB disk cluster.
const MAX_CLUSTER_SHIFT: u32 = 16;

/// Stat data extension id of the basic fields (mode, links, size).
const SDEXT_LW: u16 = 0;
/// Stat data extension id of the Unix fields (owner, times, bytes).
const SDEXT_UNIX: u16 = 1;
/// Stat data extension id of the large timestamps.
const SDEXT_LT: u16 = 2;
/// Stat data extension id of an inline symlink target.
const SDEXT_SYMLINK: u16 = 3;

/// Deepest tree followed; the kernel allows ten levels.
const MAX_TREE_LEVEL: u16 = 10;
/// Most tree blocks one walk may visit.
const MAX_BLOCKS: usize = 1 << 20;
/// Most items one image may yield.
const MAX_ITEMS: usize = 1 << 20;
/// Most directory entries one image may yield.
const MAX_ENTRIES: usize = 1 << 20;
/// Most bytes of paths kept for the entry tree.
const MAX_TREE_BYTES: usize = 64 << 20;
/// Longest name Reiser4 stores.
const MAX_NAME: usize = 255;
/// Longest path kept, in bytes.
const MAX_PATH_BYTES: usize = 4096;
/// Deepest directory nesting followed.
const MAX_DEPTH: usize = 64;
/// Largest file [`Reiser4::read_file`] will materialize.
const MAX_FILE_BYTES: u64 = 256 << 20;

const MODE_TYPE_MASK: u16 = 0o170000;
const MODE_DIR: u16 = 0o040000;
const MODE_CHAR: u16 = 0o020000;
const MODE_BLOCK: u16 = 0o060000;
const MODE_LINK: u16 = 0o120000;

/// Why a Reiser4 image could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reiser4Error {
    /// The image ends before the structure at `offset` is complete.
    Truncated {
        offset: usize,
        needed: usize,
        len: usize,
    },
    /// A superblock magic string is wrong; the argument names the structure.
    BadMagic(&'static str),
    /// A field or structure is outside its valid range.
    Invalid(&'static str),
    /// The requested metadata needs a reader that is not implemented.
    Unsupported(&'static str),
    /// A tree node failed validation.
    InvalidNode { block: u64, reason: &'static str },
    /// A tree item failed validation.
    InvalidItem {
        block: u64,
        index: u16,
        reason: &'static str,
    },
    /// The tree is deeper than the reader follows.
    TreeTooDeep(u16),
    /// A tree walk exceeded its block budget.
    TooManyBlocks,
    /// A tree walk produced more items than the budget allows.
    TooManyItems,
    /// The directory tree produced more entries than the budget allows.
    TooManyEntries,
}

impl fmt::Display for Reiser4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Reiser4Error::Truncated {
                offset,
                needed,
                len,
            } => write!(
                f,
                "truncated Reiser4 image: {needed} bytes needed at offset {offset}, image is {len} bytes"
            ),
            Reiser4Error::BadMagic(structure) => {
                write!(f, "not a Reiser4 volume: bad {structure} magic")
            }
            Reiser4Error::Invalid(reason) => write!(f, "invalid Reiser4 metadata: {reason}"),
            Reiser4Error::Unsupported(feature) => {
                write!(f, "unsupported Reiser4 feature: {feature}")
            }
            Reiser4Error::InvalidNode { block, reason } => {
                write!(f, "invalid Reiser4 node {block}: {reason}")
            }
            Reiser4Error::InvalidItem {
                block,
                index,
                reason,
            } => write!(f, "invalid Reiser4 item {index} in node {block}: {reason}"),
            Reiser4Error::TreeTooDeep(level) => {
                write!(
                    f,
                    "Reiser4 tree level {level} is deeper than {MAX_TREE_LEVEL}"
                )
            }
            Reiser4Error::TooManyBlocks => {
                write!(f, "Reiser4 tree walk exceeded its block budget")
            }
            Reiser4Error::TooManyItems => write!(f, "Reiser4 image has too many items"),
            Reiser4Error::TooManyEntries => {
                write!(f, "Reiser4 directory tree has too many entries")
            }
        }
    }
}

impl std::error::Error for Reiser4Error {}

/// On-disk format version, printed by Reiser4 as `4.0.<release>`.
///
/// The `4.0` family is fixed for format40; `release` is the `version` field of
/// the format40 superblock, the plugin library version that last wrote it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub release: u32,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.release)
    }
}

/// The master superblock at 64 KiB, common to every Reiser4 release.
///
/// The fixed-width string fields are NUL-padded and may fill their whole
/// field without a terminator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterSuperblock {
    /// `ReIsEr4` followed by zero padding.
    pub magic: [u8; 16],
    /// Disk format plugin id; 0 is format40.
    pub disk_format_plugin_id: u16,
    /// Filesystem block size in bytes.
    pub blocksize: u16,
    /// Filesystem UUID, 16 raw bytes in on-disk order.
    pub uuid: [u8; 16],
    /// Filesystem label, decoded from its fixed-width field.
    pub label: String,
    /// Location of the diskmap; zero means the diskmap is not present.
    pub diskmap: u64,
}

impl MasterSuperblock {
    fn parse(image: &[u8]) -> Result<Self, Reiser4Error> {
        let block = slice_at(image, MASTER_OFFSET, MASTER_SIZE)?;
        let mut reader = Reader::at(block, MASTER_OFFSET);
        let magic = reader.array::<16>()?;
        if magic.get(..MASTER_MAGIC.len()) != Some(MASTER_MAGIC) {
            return Err(Reiser4Error::BadMagic("master superblock"));
        }
        let disk_format_plugin_id = reader.u16()?;
        let blocksize = reader.u16()?;
        if !valid_blocksize(blocksize) {
            return Err(Reiser4Error::Invalid("block size"));
        }
        let uuid = reader.array::<16>()?;
        let label = fixed_string(&reader.array::<16>()?);
        // Older master superblocks end here; the diskmap was appended.
        let diskmap = image
            .get(MASTER_OFFSET + MASTER_SIZE..MASTER_OFFSET + MASTER_SIZE + 8)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0);
        Ok(Self {
            magic,
            disk_format_plugin_id,
            blocksize,
            uuid,
            label,
            diskmap,
        })
    }

    /// Name of the disk format plugin, as far as it is known.
    pub fn format_name(&self) -> &'static str {
        match self.disk_format_plugin_id {
            FORMAT40_PLUGIN_ID => "format40",
            _ => "unknown",
        }
    }

    /// Whether a diskmap is recorded.
    pub fn has_diskmap(&self) -> bool {
        self.diskmap != 0
    }
}

/// The format40 superblock, one block after the master superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format40Superblock {
    /// Number of blocks in the filesystem.
    pub block_count: u64,
    /// Number of free blocks.
    pub free_blocks: u64,
    /// Block number of the filesystem tree root.
    pub root_block: u64,
    /// Smallest free object id.
    pub oid: u64,
    /// Number of files.
    pub file_count: u64,
    /// Number of times the superblock was flushed.
    pub flushes: u64,
    /// Unique identifier of the filesystem, set by mkfs.
    pub mkfs_id: u32,
    /// `ReIsEr40FoRmAt` followed by zero padding.
    pub magic: [u8; 16],
    /// Height of the filesystem tree.
    pub tree_height: u16,
    /// Obsolete formatting policy.
    pub formatting_policy: u16,
    /// Format flags; bit 0 is the large-key flag.
    pub flags: u64,
    /// On-disk format release, the `4.0.<release>` version number.
    pub version: u32,
    /// Id of the node plugin.
    pub node_plugin_id: u32,
}

impl Format40Superblock {
    fn parse_at(image: &[u8], offset: usize) -> Result<Option<Self>, Reiser4Error> {
        let Some(block) = slice_opt(image, offset, FORMAT40_SIZE) else {
            return Ok(None);
        };
        let mut reader = Reader::at(block, offset);
        let block_count = reader.u64()?;
        let free_blocks = reader.u64()?;
        let root_block = reader.u64()?;
        if block_count == 0 {
            return Err(Reiser4Error::Invalid("block count is zero"));
        }
        if root_block >= block_count {
            return Err(Reiser4Error::Invalid("root block is outside the volume"));
        }
        let oid = reader.u64()?;
        let file_count = reader.u64()?;
        let flushes = reader.u64()?;
        let mkfs_id = reader.u32()?;
        let magic = reader.array::<16>()?;
        if magic.get(..FORMAT40_MAGIC.len()) != Some(FORMAT40_MAGIC) {
            return Err(Reiser4Error::Invalid("format40 superblock magic"));
        }
        let tree_height = reader.u16()?;
        let formatting_policy = reader.u16()?;
        let flags = reader.u64()?;
        let version = reader.u32()?;
        let node_plugin_id = reader.u32()?;
        Ok(Some(Self {
            block_count,
            free_blocks,
            root_block,
            oid,
            file_count,
            flushes,
            mkfs_id,
            magic,
            tree_height,
            formatting_policy,
            flags,
            version,
            node_plugin_id,
        }))
    }

    /// Whether the large-key format is in use (format flag bit 0).
    pub fn has_large_keys(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// The filesystem status block, five blocks after the master offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusBlock {
    /// State flags, one of the `STATUS_*` constants or a combination.
    pub status: u64,
    /// Additional information, such as the sector of an I/O error.
    pub extended_status: u64,
    /// Up to ten addresses of the calls active at the last error.
    pub stacktrace: [u64; 10],
    /// Error message, decoded from its fixed-width field.
    pub message: String,
}

impl StatusBlock {
    fn parse_at(image: &[u8], offset: usize) -> Result<Option<Self>, Reiser4Error> {
        let Some(block) = slice_opt(image, offset, STATUS_SIZE) else {
            return Ok(None);
        };
        let mut reader = Reader::at(block, offset);
        let magic = reader.array::<16>()?;
        if magic.get(..STATUS_MAGIC.len()) != Some(STATUS_MAGIC) {
            // Older filesystems have no status block; the kernel ignores it too.
            return Ok(None);
        }
        let status = reader.u64()?;
        let extended_status = reader.u64()?;
        let mut stacktrace = [0u64; 10];
        for address in &mut stacktrace {
            *address = reader.u64()?;
        }
        let message = fixed_string(&reader.array::<256>()?);
        Ok(Some(Self {
            status,
            extended_status,
            stacktrace,
            message,
        }))
    }

    /// Whether the recorded state is the clean one.
    pub fn is_clean(&self) -> bool {
        self.status == STATUS_OK
    }
}

/// Metadata read from one Reiser4 volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub master: MasterSuperblock,
    /// The format40 superblock, when it lies inside the image.
    pub format: Option<Format40Superblock>,
    /// The status block, when it is present and carries its magic.
    pub status: Option<StatusBlock>,
}

impl VolumeInfo {
    /// Block size in bytes.
    pub fn blocksize(&self) -> u16 {
        self.master.blocksize
    }

    /// Filesystem label.
    pub fn label(&self) -> &str {
        &self.master.label
    }

    /// Filesystem UUID bytes.
    pub fn uuid(&self) -> [u8; 16] {
        self.master.uuid
    }

    /// Disk format version, when the format40 superblock was read.
    pub fn version(&self) -> Option<Version> {
        self.format.as_ref().map(|format| Version {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            release: format.version,
        })
    }

    /// Block number of the tree root, when the format40 superblock was read.
    pub fn root_block(&self) -> Option<u64> {
        self.format.as_ref().map(|format| format.root_block)
    }

    /// Height of the filesystem tree, when the format40 superblock was read.
    pub fn tree_height(&self) -> Option<u16> {
        self.format.as_ref().map(|format| format.tree_height)
    }

    /// Node plugin id, when the format40 superblock was read.
    pub fn node_plugin_id(&self) -> Option<u32> {
        self.format.as_ref().map(|format| format.node_plugin_id)
    }

    /// Number of blocks in the volume, when the format40 superblock was read.
    pub fn block_count(&self) -> Option<u64> {
        self.format.as_ref().map(|format| format.block_count)
    }

    /// mkfs identifier, when the format40 superblock was read.
    pub fn mkfs_id(&self) -> Option<u32> {
        self.format.as_ref().map(|format| format.mkfs_id)
    }

    /// Recorded filesystem state flags, when the status block was read.
    pub fn fs_state(&self) -> Option<u64> {
        self.status.as_ref().map(|status| status.status)
    }
}

/// Locality of the root directory, as format40 builds its root key.
const ROOT_LOCALITY: u64 = 41;

/// One file or directory of the Reiser4 semantic tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Path from the volume root, `/`-separated.
    pub path: String,
    /// Final name component; `/` for the root entry.
    pub name: String,
    /// Object id from the item key.
    pub objectid: u64,
    /// Packing locality of the object, normally its parent directory id.
    pub locality: u64,
    pub is_dir: bool,
    /// Unix mode bits from stat data.
    pub mode: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    /// File size in bytes from stat data.
    pub size: u64,
    /// Bytes the object occupies, from stat data.
    pub bytes: u64,
    /// Device number for device nodes.
    pub rdev: u64,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
}

impl Entry {
    fn new(
        path: String,
        name: String,
        locality: u64,
        objectid: u64,
        stat: Option<&StatData>,
    ) -> Self {
        let stat = stat.cloned().unwrap_or_default();
        Self {
            path,
            name,
            objectid,
            locality,
            is_dir: stat.is_dir(),
            mode: stat.mode,
            nlink: stat.nlink,
            uid: stat.uid,
            gid: stat.gid,
            size: stat.size,
            bytes: stat.bytes,
            rdev: stat.rdev,
            atime: stat.atime,
            mtime: stat.mtime,
            ctime: stat.ctime,
        }
    }

    /// Whether the entry is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_LINK
    }
}

/// Counts collected while walking the Reiser4 tree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    /// Tree blocks visited.
    pub blocks: u64,
    /// Leaf nodes.
    pub leaves: u64,
    /// Internal nodes.
    pub internal: u64,
    /// Items read.
    pub items: u64,
    /// Stat data items.
    pub stat_data: u64,
    /// Directory entry items.
    pub directory: u64,
    /// Directory entries stored in them.
    pub directory_entries: u64,
    /// File body items.
    pub body: u64,
    /// Items of any other key type.
    pub other: u64,
    /// Items whose plugin this reader does not interpret.
    pub unsupported: u64,
}

/// A parsed Reiser4 volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reiser4 {
    image: Vec<u8>,
    info: VolumeInfo,
    /// The walked semantic tree, or why it could not be walked.
    tree: Result<Tree, Reiser4Error>,
}

impl Reiser4 {
    /// Parse the superblocks and status block of a Reiser4 volume.
    ///
    /// Only the master superblock is required. The format40 and status
    /// blocks are read when they lie inside `bytes`, so a truncated image
    /// that still holds the 64 KiB master block is identified. The tree is
    /// walked when the format40 superblock is present; a tree that fails to
    /// parse is reported by [`Reiser4::entries`], not here.
    pub fn parse(bytes: &[u8]) -> Result<Self, Reiser4Error> {
        let master = MasterSuperblock::parse(bytes)?;
        let (format, status) = if master.disk_format_plugin_id == FORMAT40_PLUGIN_ID {
            (
                Format40Superblock::parse_at(bytes, block_offset(master.blocksize, 1)?)?,
                StatusBlock::parse_at(bytes, block_offset(master.blocksize, 5)?)?,
            )
        } else {
            (None, None)
        };
        let mut volume = Self {
            image: bytes.to_vec(),
            info: VolumeInfo {
                master,
                format,
                status,
            },
            tree: Err(Reiser4Error::Unsupported("no format40 superblock")),
        };
        let tree = volume.walk();
        volume.tree = tree;
        Ok(volume)
    }

    /// The metadata read from the volume.
    pub fn volume_info(&self) -> &VolumeInfo {
        &self.info
    }

    /// Disk format version, when the format40 superblock was read.
    pub fn version(&self) -> Option<Version> {
        self.info.version()
    }

    /// Filesystem label.
    pub fn label(&self) -> &str {
        self.info.label()
    }

    /// Filesystem UUID bytes.
    pub fn uuid(&self) -> [u8; 16] {
        self.info.uuid()
    }

    /// Object id of the root directory, always 42 for a format40 volume.
    ///
    /// The superblock's root pointer is a block number, see
    /// [`Reiser4::root_block`].
    pub fn root_objectid(&self) -> u64 {
        ROOT_DIRECTORY_OBJECTID
    }

    /// Block number of the tree root, when the format40 superblock was read.
    pub fn root_block(&self) -> Option<u64> {
        self.info.root_block()
    }

    /// Files and directories of the semantic tree, depth-first.
    ///
    /// Fails with the walk's error when the tree could not be read, and with
    /// [`Reiser4Error::Unsupported`] when the image has no format40
    /// superblock.
    pub fn entries(&self) -> Result<Vec<Entry>, Reiser4Error> {
        match &self.tree {
            Ok(tree) => Ok(tree.entries.clone()),
            Err(error) => Err(*error),
        }
    }

    /// Look an entry up by path, with or without a leading slash.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let tree = self.tree.as_ref().ok()?;
        let normalized = normalize_path(path);
        tree.index
            .get(&normalized)
            .and_then(|&index| tree.entries.get(index))
    }

    /// The bytes of a file, bounded by its stat data size. Directories and
    /// objects without stat data yield `None`.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        self.read_file_checked(entry).ok()
    }

    /// The bytes of a file, with a typed error instead of `None`.
    ///
    /// Extents with a zero start block are holes and read as zeroes;
    /// overlapping body items are an error. Compressed tails are
    /// decompressed with the LZRWKP decoder; tails using any other
    /// compression plugin are reported as unsupported.
    pub fn read_file_checked(&self, entry: &Entry) -> Result<Vec<u8>, Reiser4Error> {
        let tree = self.tree.as_ref().map_err(|error| *error)?;
        if entry.is_dir {
            return Err(Reiser4Error::Invalid("object is a directory"));
        }
        let stat = tree
            .stats
            .get(&(entry.locality, entry.objectid))
            .ok_or(Reiser4Error::Invalid("object has no stat data"))?;
        if let Some(target) = &stat.symlink {
            return Ok(target.clone());
        }
        if stat.size > MAX_FILE_BYTES {
            return Err(Reiser4Error::Invalid("file is larger than the read limit"));
        }
        let size = usize::try_from(stat.size)
            .map_err(|_| Reiser4Error::Invalid("file size does not fit in memory"))?;
        let mut out = vec![0u8; size];
        let blocksize = usize::from(self.info.master.blocksize);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        if let Some(pieces) = tree.bodies.get(&(entry.locality, entry.objectid)) {
            for piece in pieces {
                match piece {
                    BodyPiece::Inline { offset, data } => {
                        let start = usize::try_from(*offset)
                            .map_err(|_| Reiser4Error::Invalid("body item offset overflow"))?;
                        if start >= size {
                            continue;
                        }
                        let take = data.len().min(size - start);
                        out[start..start + take].copy_from_slice(&data[..take]);
                        if take > 0 {
                            ranges.push((start, start + take));
                        }
                    }
                    BodyPiece::Extent { offset, extents } => {
                        let mut position = *offset;
                        for &(start_block, width) in extents {
                            let mut index = 0u64;
                            while index < width && position < stat.size {
                                let start = usize::try_from(position)
                                    .map_err(|_| Reiser4Error::Invalid("extent offset overflow"))?;
                                let take = blocksize.min(size - start);
                                if start_block != 0 {
                                    let number = start_block.checked_add(index).ok_or(
                                        Reiser4Error::Invalid("extent block number overflow"),
                                    )?;
                                    let block = self.block(number)?;
                                    out[start..start + take].copy_from_slice(&block[..take]);
                                }
                                ranges.push((start, start + take));
                                position = position
                                    .checked_add(blocksize as u64)
                                    .ok_or(Reiser4Error::Invalid("extent offset overflow"))?;
                                index += 1;
                            }
                        }
                    }
                    BodyPiece::Compressed { offset, data } => {
                        let start = usize::try_from(*offset)
                            .map_err(|_| Reiser4Error::Invalid("body item offset overflow"))?;
                        if start >= size {
                            continue;
                        }
                        let decoded = decode_ctail40(data, blocksize)?;
                        if decoded.len() > size - start {
                            return Err(Reiser4Error::Invalid(
                                "compressed tail unpacks past the end of the file",
                            ));
                        }
                        out[start..start + decoded.len()].copy_from_slice(&decoded);
                        if !decoded.is_empty() {
                            ranges.push((start, start + decoded.len()));
                        }
                    }
                }
            }
        }
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                return Err(Reiser4Error::Invalid("file body items overlap"));
            }
        }
        Ok(out)
    }

    /// Counts collected while walking the tree, when the walk succeeded.
    pub fn tree_stats(&self) -> Option<TreeStats> {
        self.tree.as_ref().ok().map(|tree| tree.summary)
    }

    /// Whether this reader could walk the filesystem tree.
    pub fn is_supported(&self) -> bool {
        self.tree.is_ok()
    }

    fn block(&self, number: u64) -> Result<&[u8], Reiser4Error> {
        if let Some(format) = &self.info.format
            && number >= format.block_count
        {
            return Err(Reiser4Error::InvalidNode {
                block: number,
                reason: "block number past the end of the volume",
            });
        }
        let blocksize = u64::from(self.info.master.blocksize);
        let offset = number
            .checked_mul(blocksize)
            .ok_or(Reiser4Error::Invalid("block offset overflow"))?;
        let start =
            usize::try_from(offset).map_err(|_| Reiser4Error::Invalid("block offset overflow"))?;
        let length = usize::from(self.info.master.blocksize);
        let end = start
            .checked_add(length)
            .ok_or(Reiser4Error::Invalid("block offset overflow"))?;
        self.image.get(start..end).ok_or(Reiser4Error::Truncated {
            offset: start,
            needed: length,
            len: self.image.len(),
        })
    }

    /// Walk the semantic tree from the format40 root.
    fn walk(&self) -> Result<Tree, Reiser4Error> {
        let format = self
            .info
            .format
            .as_ref()
            .ok_or(Reiser4Error::Unsupported("no format40 superblock"))?;
        if format.tree_height == 0 || format.tree_height > MAX_TREE_LEVEL {
            return Err(Reiser4Error::TreeTooDeep(format.tree_height));
        }
        let layout = match format.node_plugin_id {
            id if id == u32::from(NODE40_PLUGIN_ID) => NodeLayout {
                plugin_id: NODE40_PLUGIN_ID,
                header_size: NODE40_HEADER_SIZE,
                magic: NODE40_MAGIC,
            },
            id if id == u32::from(NODE41_PLUGIN_ID) => NodeLayout {
                plugin_id: NODE41_PLUGIN_ID,
                header_size: NODE41_HEADER_SIZE,
                magic: NODE41_MAGIC,
            },
            _ => return Err(Reiser4Error::Unsupported("node plugin")),
        };
        let key_width = if format.has_large_keys() { 4 } else { 3 };

        let mut tree = Tree::default();
        let mut visited = HashSet::new();
        let mut stack = vec![(format.root_block, format.tree_height)];
        while let Some((number, expected_level)) = stack.pop() {
            if !visited.insert(number) {
                return Err(Reiser4Error::InvalidNode {
                    block: number,
                    reason: "node is referenced twice",
                });
            }
            if visited.len() > MAX_BLOCKS {
                return Err(Reiser4Error::TooManyBlocks);
            }
            let block = self.block(number)?;
            let node = Node::parse(block, number, &layout, key_width)?;
            if u16::from(node.level) != expected_level {
                return Err(Reiser4Error::InvalidNode {
                    block: number,
                    reason: "unexpected node level",
                });
            }
            tree.summary.blocks += 1;
            if node.level == 1 {
                tree.summary.leaves += 1;
            } else {
                tree.summary.internal += 1;
            }
            for (index, item) in node.items.iter().enumerate() {
                tree.summary.items += 1;
                if tree.summary.items > MAX_ITEMS as u64 {
                    return Err(Reiser4Error::TooManyItems);
                }
                if item.plugin_id == ITEM_NODEPTR40_ID {
                    if node.level <= 1 {
                        return Err(Reiser4Error::InvalidNode {
                            block: number,
                            reason: "node pointer on a leaf",
                        });
                    }
                    if item.body.len() != 8 {
                        return Err(Reiser4Error::InvalidItem {
                            block: number,
                            index: index as u16,
                            reason: "node pointer is not eight bytes",
                        });
                    }
                    let child = le_u64(item.body, 0).ok_or(Reiser4Error::InvalidItem {
                        block: number,
                        index: index as u16,
                        reason: "short node pointer",
                    })?;
                    if child == 0 || child >= format.block_count {
                        return Err(Reiser4Error::InvalidNode {
                            block: number,
                            reason: "child pointer outside the volume",
                        });
                    }
                    if expected_level <= 1 {
                        return Err(Reiser4Error::TreeTooDeep(0));
                    }
                    if stack.len() >= MAX_BLOCKS {
                        return Err(Reiser4Error::TooManyBlocks);
                    }
                    stack.push((child, expected_level - 1));
                } else if node.level == 1 || (node.level == 2 && item.plugin_id == ITEM_EXTENT40_ID)
                {
                    tree.add_item(number, index, item, key_width)?;
                } else {
                    return Err(Reiser4Error::InvalidNode {
                        block: number,
                        reason: "unexpected item on an internal node",
                    });
                }
            }
        }
        tree.build_entries()?;
        Ok(tree)
    }
}

// ---- tree internals -------------------------------------------------------

/// Object identity: packing locality and object id.
type ObjectKey = (u64, u64);

/// One key of the Reiser4 tree: three elements, or four with large keys.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Key {
    elements: [u64; 4],
    width: u8,
}

impl Key {
    fn parse(data: &[u8], width: usize) -> Option<Self> {
        if !(3..=4).contains(&width) {
            return None;
        }
        let mut elements = [0u64; 4];
        for (index, element) in elements.iter_mut().take(width).enumerate() {
            *element = le_u64(data, index * 8)?;
        }
        Some(Self {
            elements,
            width: width as u8,
        })
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let width = usize::from(self.width.min(other.width));
        self.elements[..width].cmp(&other.elements[..width])
    }

    /// Major packing locality, the high 60 bits of the first element.
    fn locality(&self) -> u64 {
        self.elements[KEY_LOCALITY_TYPE] >> 4
    }

    /// Minor item type, the low nibble of the first element.
    fn minor(&self) -> u8 {
        (self.elements[KEY_LOCALITY_TYPE] & 0xF) as u8
    }

    /// Index of the element holding the object id.
    fn objectid_index(&self) -> usize {
        if self.width == 4 { 2 } else { 1 }
    }

    /// Object id, without the band bits.
    fn objectid(&self) -> u64 {
        self.elements[self.objectid_index()] & OBJECTID_MASK
    }

    /// Offset element, the last one.
    fn offset(&self) -> u64 {
        self.elements[usize::from(self.width) - 1]
    }
}

/// On-disk header shape of the node plugin in use.
#[derive(Clone, Copy)]
struct NodeLayout {
    plugin_id: u16,
    header_size: usize,
    magic: u32,
}

/// One item of a node, with its body borrowed from the block.
struct ItemHeader<'a> {
    key: Key,
    plugin_id: u16,
    body: &'a [u8],
}

/// A parsed node40 or node41 block.
struct Node<'a> {
    level: u8,
    items: Vec<ItemHeader<'a>>,
}

impl<'a> Node<'a> {
    fn parse(
        block: &'a [u8],
        number: u64,
        layout: &NodeLayout,
        key_width: usize,
    ) -> Result<Self, Reiser4Error> {
        let blocksize = block.len();
        let plugin_id = le_u16(block, 0).ok_or(Reiser4Error::InvalidNode {
            block: number,
            reason: "short node header",
        })?;
        if plugin_id != layout.plugin_id {
            return Err(Reiser4Error::InvalidNode {
                block: number,
                reason: "wrong node plugin id",
            });
        }
        let count = usize::from(le_u16(block, 2).ok_or(Reiser4Error::InvalidNode {
            block: number,
            reason: "short node header",
        })?);
        let free_space_start = usize::from(le_u16(block, 6).ok_or(Reiser4Error::InvalidNode {
            block: number,
            reason: "short node header",
        })?);
        let magic = le_u32(block, 8).ok_or(Reiser4Error::InvalidNode {
            block: number,
            reason: "short node header",
        })?;
        if magic != layout.magic {
            return Err(Reiser4Error::InvalidNode {
                block: number,
                reason: "bad node magic",
            });
        }
        let level = *block.get(26).ok_or(Reiser4Error::InvalidNode {
            block: number,
            reason: "short node header",
        })?;
        if level == 0 || u16::from(level) > MAX_TREE_LEVEL {
            return Err(Reiser4Error::TreeTooDeep(u16::from(level)));
        }

        let key_size = key_width * 8;
        let ih_size = key_size + ITEM_HEADER_TAIL;
        let headers_start = count
            .checked_mul(ih_size)
            .and_then(|headers| blocksize.checked_sub(headers))
            .ok_or(Reiser4Error::InvalidNode {
                block: number,
                reason: "item header count overflow",
            })?;
        if headers_start < layout.header_size {
            return Err(Reiser4Error::InvalidNode {
                block: number,
                reason: "item headers overlap the node header",
            });
        }
        if free_space_start < layout.header_size || free_space_start > headers_start {
            return Err(Reiser4Error::InvalidNode {
                block: number,
                reason: "free space overlaps the item headers",
            });
        }

        struct RawHeader {
            key: Key,
            plugin_id: u16,
            offset: usize,
        }
        let mut raw = Vec::with_capacity(count);
        let mut previous_offset = 0usize;
        let mut previous_key: Option<Key> = None;
        for index in 0..count {
            // Item headers are stored in reverse order from the end of the
            // block: item 0's header is the last one.
            let at = blocksize - ih_size * (index + 1);
            let key = Key::parse(&block[at..], key_width).ok_or(Reiser4Error::InvalidItem {
                block: number,
                index: index as u16,
                reason: "short key",
            })?;
            let offset = usize::from(le_u16(block, at + key_size).ok_or(
                Reiser4Error::InvalidItem {
                    block: number,
                    index: index as u16,
                    reason: "short item header",
                },
            )?);
            let _flags = le_u16(block, at + key_size + 2).ok_or(Reiser4Error::InvalidItem {
                block: number,
                index: index as u16,
                reason: "short item header",
            })?;
            let plugin_id = le_u16(block, at + key_size + 4).ok_or(Reiser4Error::InvalidItem {
                block: number,
                index: index as u16,
                reason: "short item header",
            })?;
            if offset < layout.header_size || offset > free_space_start {
                return Err(Reiser4Error::InvalidItem {
                    block: number,
                    index: index as u16,
                    reason: "item body outside the used area",
                });
            }
            if index == 0 && offset != layout.header_size {
                return Err(Reiser4Error::InvalidNode {
                    block: number,
                    reason: "first item does not start after the node header",
                });
            }
            if index > 0 && offset <= previous_offset {
                return Err(Reiser4Error::InvalidNode {
                    block: number,
                    reason: "item offsets are out of order",
                });
            }
            if previous_key.is_some_and(|previous| previous.cmp(&key).is_gt()) {
                return Err(Reiser4Error::InvalidNode {
                    block: number,
                    reason: "item keys are out of order",
                });
            }
            previous_offset = offset;
            previous_key = Some(key);
            raw.push(RawHeader {
                key,
                plugin_id,
                offset,
            });
        }

        let mut items = Vec::with_capacity(count);
        for (index, header) in raw.iter().enumerate() {
            let end = if index + 1 == count {
                free_space_start
            } else {
                raw[index + 1].offset
            };
            let body = block
                .get(header.offset..end)
                .ok_or(Reiser4Error::InvalidItem {
                    block: number,
                    index: index as u16,
                    reason: "item body past the end of the node",
                })?;
            items.push(ItemHeader {
                key: header.key,
                plugin_id: header.plugin_id,
                body,
            });
        }
        Ok(Self { level, items })
    }
}

/// Stat data of one object, from the extensions this reader understands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct StatData {
    mode: u16,
    nlink: u32,
    size: u64,
    uid: u32,
    gid: u32,
    atime: u32,
    mtime: u32,
    ctime: u32,
    bytes: u64,
    rdev: u64,
    symlink: Option<Vec<u8>>,
}

impl StatData {
    fn is_dir(&self) -> bool {
        self.mode & MODE_TYPE_MASK == MODE_DIR
    }

    fn is_device(&self) -> bool {
        matches!(self.mode & MODE_TYPE_MASK, MODE_CHAR | MODE_BLOCK)
    }
}

/// One name in a Reiser4 directory.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DirEntry {
    name: Vec<u8>,
    locality: u64,
    objectid: u64,
}

/// One file body item.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BodyPiece {
    /// Bytes stored inline, starting at `offset`.
    Inline { offset: u64, data: Vec<u8> },
    /// Extent pointers starting at `offset`, each `(first block, block count)`.
    Extent {
        offset: u64,
        extents: Vec<(u64, u64)>,
    },
    /// A compressed tail: its item body (header and stream) at `offset`.
    Compressed { offset: u64, data: Vec<u8> },
}

/// Everything the tree walk collected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Tree {
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    stats: HashMap<ObjectKey, StatData>,
    bodies: HashMap<ObjectKey, Vec<BodyPiece>>,
    /// Directory entries by directory object id.
    dirs: HashMap<u64, Vec<DirEntry>>,
    summary: TreeStats,
}

impl Tree {
    fn add_item(
        &mut self,
        block: u64,
        index: usize,
        item: &ItemHeader<'_>,
        key_width: usize,
    ) -> Result<(), Reiser4Error> {
        let key = item.key;
        match key.minor() {
            MINOR_FILE_NAME => {
                self.summary.directory += 1;
                if item.plugin_id != ITEM_CDE40_ID {
                    self.summary.unsupported += 1;
                    return Ok(());
                }
                let entries = parse_cde40(item.body, key_width).map_err(|reason| {
                    Reiser4Error::InvalidItem {
                        block,
                        index: index as u16,
                        reason,
                    }
                })?;
                self.summary.directory_entries = self
                    .summary
                    .directory_entries
                    .saturating_add(entries.len() as u64);
                if self.summary.directory_entries > MAX_ENTRIES as u64 {
                    return Err(Reiser4Error::TooManyEntries);
                }
                self.dirs.entry(key.locality()).or_default().extend(entries);
            }
            MINOR_STAT_DATA => {
                self.summary.stat_data += 1;
                if item.plugin_id != ITEM_STAT40_ID {
                    self.summary.unsupported += 1;
                    return Ok(());
                }
                let stat = parse_stat40(item.body).map_err(|reason| Reiser4Error::InvalidItem {
                    block,
                    index: index as u16,
                    reason,
                })?;
                self.stats
                    .entry((key.locality(), key.objectid()))
                    .or_insert(stat);
            }
            MINOR_BODY => {
                self.summary.body += 1;
                let object = (key.locality(), key.objectid());
                let offset = key.offset();
                let piece = match item.plugin_id {
                    ITEM_EXTENT40_ID => BodyPiece::Extent {
                        offset,
                        extents: parse_extent40(item.body).map_err(|reason| {
                            Reiser4Error::InvalidItem {
                                block,
                                index: index as u16,
                                reason,
                            }
                        })?,
                    },
                    ITEM_PLAIN40_ID => BodyPiece::Inline {
                        offset,
                        data: item.body.to_vec(),
                    },
                    ITEM_CTAIL40_ID => BodyPiece::Compressed {
                        offset,
                        data: item.body.to_vec(),
                    },
                    _ => {
                        self.summary.unsupported += 1;
                        return Ok(());
                    }
                };
                self.bodies.entry(object).or_default().push(piece);
            }
            _ => self.summary.other += 1,
        }
        Ok(())
    }

    /// Build the path tree from the directory entries.
    fn build_entries(&mut self) -> Result<(), Reiser4Error> {
        let root_objectid = ROOT_DIRECTORY_OBJECTID;
        let root_stat = self.stats.get(&(ROOT_LOCALITY, root_objectid));
        let root = Entry::new(
            "/".to_owned(),
            "/".to_owned(),
            ROOT_LOCALITY,
            root_objectid,
            root_stat,
        );
        let mut tree_bytes = root.path.len();
        self.index.insert(root.path.clone(), 0);
        self.entries.push(root);

        let mut visited = HashSet::new();
        visited.insert(root_objectid);
        let mut queue = VecDeque::new();
        queue.push_back((root_objectid, "/".to_owned(), 0usize));
        while let Some((objectid, parent_path, depth)) = queue.pop_front() {
            let children = self.dirs.get(&objectid).cloned().unwrap_or_default();
            for child in children {
                if child.name == b"." || child.name == b".." {
                    continue;
                }
                let name = String::from_utf8_lossy(&child.name).into_owned();
                if name.is_empty() {
                    continue;
                }
                let path = if parent_path == "/" {
                    format!("/{name}")
                } else {
                    format!("{parent_path}/{name}")
                };
                if path.len() > MAX_PATH_BYTES {
                    continue;
                }
                let stat = self.stats.get(&(child.locality, child.objectid));
                let entry = Entry::new(path.clone(), name, child.locality, child.objectid, stat);
                let is_dir = entry.is_dir;
                tree_bytes = tree_bytes.saturating_add(entry.path.len());
                if self.entries.len() >= MAX_ENTRIES || tree_bytes > MAX_TREE_BYTES {
                    return Err(Reiser4Error::TooManyEntries);
                }
                let index = self.entries.len();
                self.index.entry(entry.path.clone()).or_insert(index);
                self.entries.push(entry);
                if is_dir && depth + 1 < MAX_DEPTH && visited.insert(child.objectid) {
                    queue.push_back((child.objectid, path, depth + 1));
                }
            }
        }
        Ok(())
    }
}

/// Parse a stat data item body: an extension mask, then each set extension in
/// plugin id order.
fn parse_stat40(body: &[u8]) -> Result<StatData, &'static str> {
    let extmask = le_u16(body, 0).ok_or("stat data is shorter than its extension mask")?;
    if extmask & (1 << SDEXT_LW) == 0 {
        return Err("stat data has no basic fields");
    }
    let mut stat = StatData::default();
    let mut at = 2usize;
    if extmask & (1 << SDEXT_LW) != 0 {
        let ext = body.get(at..at + 14).ok_or("short basic stat data")?;
        stat.mode = le_u16(ext, 0).ok_or("short basic stat data")?;
        stat.nlink = le_u32(ext, 2).ok_or("short basic stat data")?;
        stat.size = le_u64(ext, 6).ok_or("short basic stat data")?;
        at += 14;
    }
    if extmask & (1 << SDEXT_UNIX) != 0 {
        let ext = body.get(at..at + 28).ok_or("short Unix stat data")?;
        stat.uid = le_u32(ext, 0).ok_or("short Unix stat data")?;
        stat.gid = le_u32(ext, 4).ok_or("short Unix stat data")?;
        stat.atime = le_u32(ext, 8).ok_or("short Unix stat data")?;
        stat.mtime = le_u32(ext, 12).ok_or("short Unix stat data")?;
        stat.ctime = le_u32(ext, 16).ok_or("short Unix stat data")?;
        let value = le_u64(ext, 20).ok_or("short Unix stat data")?;
        // One field serves as the block count for files and as the device
        // number for device nodes.
        if stat.is_device() {
            stat.rdev = value;
        } else {
            stat.bytes = value;
        }
        at += 28;
    }
    if extmask & (1 << SDEXT_LT) != 0 {
        let ext = body.get(at..at + 12).ok_or("short large time stat data")?;
        stat.atime = le_u32(ext, 0).ok_or("short large time stat data")?;
        stat.mtime = le_u32(ext, 4).ok_or("short large time stat data")?;
        stat.ctime = le_u32(ext, 8).ok_or("short large time stat data")?;
        at += 12;
    }
    if extmask & (1 << SDEXT_SYMLINK) != 0 {
        let rest = body.get(at..).ok_or("short symlink stat data")?;
        let end = rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or("unterminated symlink target")?;
        stat.symlink = Some(rest[..end].to_vec());
    }
    Ok(stat)
}

/// Parse a compound directory entry item body.
fn parse_cde40(body: &[u8], key_width: usize) -> Result<Vec<DirEntry>, &'static str> {
    let units = usize::from(le_u16(body, 0).ok_or("directory item is shorter than its count")?);
    let entry_size = if key_width == 4 { 26 } else { 18 };
    let objid_size = if key_width == 4 { 24 } else { 16 };
    let objectid_offset = if key_width == 4 { 16 } else { 8 };
    let headers = units
        .checked_mul(entry_size)
        .and_then(|size| 2usize.checked_add(size))
        .ok_or("directory entry count overflow")?;
    if headers > body.len() {
        return Err("directory entry headers past the end of the item");
    }
    let mut entries = Vec::new();
    for index in 0..units {
        let at = 2 + index * entry_size;
        // The name hash is laid out as the name key: ordering (large keys
        // only), object id, offset.
        let hash_ordering = if key_width == 4 {
            le_u64(body, at).ok_or("short directory entry")?
        } else {
            0
        };
        let hash_objectid =
            le_u64(body, at + if key_width == 4 { 8 } else { 0 }).ok_or("short directory entry")?;
        let hash_offset = le_u64(body, at + if key_width == 4 { 16 } else { 8 })
            .ok_or("short directory entry")?;
        let offset = usize::from(le_u16(body, at + entry_size - 2).ok_or("short directory entry")?);
        // The unit data of an entry runs up to the next entry's unit.
        let limit = if index + 1 < units {
            let next = 2 + (index + 1) * entry_size;
            usize::from(le_u16(body, next + entry_size - 2).ok_or("short directory entry")?)
        } else {
            body.len()
        };
        let unit_end = offset
            .checked_add(objid_size)
            .ok_or("directory entry offset overflow")?;
        if offset < headers || offset > limit || unit_end > limit {
            return Err("directory entry points outside the unit area");
        }
        let locality = le_u64(body, offset).ok_or("short directory object key")?;
        let objectid =
            le_u64(body, offset + objectid_offset).ok_or("short directory object key")?;
        let hashed = if key_width == 4 {
            hash_ordering & HASHED_NAME_MASK != 0
        } else {
            hash_objectid & HASHED_NAME_MASK != 0
        };
        let name = if hashed {
            let name_bytes = body
                .get(unit_end..limit)
                .ok_or("directory entry name outside the unit area")?;
            let end = name_bytes
                .iter()
                .position(|&byte| byte == 0)
                .ok_or("unterminated directory entry name")?;
            name_bytes[..end].to_vec()
        } else if hash_objectid == 0 && hash_offset == 0 && hash_ordering == 0 {
            b".".to_vec()
        } else {
            let mut name = Vec::new();
            if key_width == 4 {
                unpack_string(hash_ordering & !FIBRE_MASK, &mut name);
                unpack_string(hash_objectid, &mut name);
            } else {
                unpack_string(hash_objectid & !FIBRE_MASK, &mut name);
            }
            unpack_string(hash_offset, &mut name);
            name
        };
        if name.len() > MAX_NAME {
            return Err("directory entry name is too long");
        }
        entries.push(DirEntry {
            name,
            locality,
            objectid,
        });
    }
    Ok(entries)
}

/// Decode one element of a packed short name, the inverse of
/// `aux_pack_string`.
fn unpack_string(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value >> 56) as u8;
        if byte != 0 {
            out.push(byte);
        }
        value <<= 8;
        if value == 0 {
            break;
        }
    }
}

/// Parse an extent item body: `(first block, block count)` pairs.
fn parse_extent40(body: &[u8]) -> Result<Vec<(u64, u64)>, &'static str> {
    if !body.len().is_multiple_of(16) {
        return Err("extent item is not a whole number of units");
    }
    let mut extents = Vec::with_capacity(body.len() / 16);
    for chunk in body.chunks_exact(16) {
        let start = le_u64(chunk, 0).ok_or("short extent unit")?;
        let width = le_u64(chunk, 8).ok_or("short extent unit")?;
        extents.push((start, width));
    }
    Ok(extents)
}

/// Decode one compressed tail item body.
///
/// The body is the ctail40 header documented at [`CTAIL40_HEADER_SIZE`]:
/// the on-disk `cluster_shift` byte of ctail40, then the compression plugin
/// id, the unpacked length of this disk cluster and the compressed length
/// of the stream that follows the header. An unprepped cluster
/// (`cluster_shift` is [`UCTAIL_SHIFT`]) decodes to nothing, leaving a hole.
/// Only LZRWKP is decoded; the other known plugin ids and unknown ids are
/// [`Reiser4Error::Unsupported`].
fn decode_ctail40(body: &[u8], blocksize: usize) -> Result<Vec<u8>, Reiser4Error> {
    let shift = *body
        .first()
        .ok_or(Reiser4Error::Invalid("compressed tail item is empty"))?;
    if shift == UCTAIL_SHIFT {
        return Ok(Vec::new());
    }
    if body.len() < CTAIL40_HEADER_SIZE {
        return Err(Reiser4Error::Invalid(
            "compressed tail shorter than its header",
        ));
    }
    // The kernel accepts cluster shifts from the page size up to 2^16; the
    // block size is the page size here, and it was validated as a power of
    // two when the master superblock was parsed.
    let min_shift = blocksize.trailing_zeros();
    if u32::from(shift) < min_shift || u32::from(shift) > MAX_CLUSTER_SHIFT {
        return Err(Reiser4Error::Invalid(
            "bad cluster shift in compressed tail",
        ));
    }
    let plugin_id = le_u16(body, 1).ok_or(Reiser4Error::Invalid(
        "compressed tail shorter than its header",
    ))?;
    let unpacked_len = usize::try_from(le_u32(body, 3).ok_or(Reiser4Error::Invalid(
        "compressed tail shorter than its header",
    ))?)
    .map_err(|_| Reiser4Error::Invalid("compressed tail length overflow"))?;
    let compressed_len = usize::try_from(le_u32(body, 7).ok_or(Reiser4Error::Invalid(
        "compressed tail shorter than its header",
    ))?)
    .map_err(|_| Reiser4Error::Invalid("compressed tail length overflow"))?;
    if unpacked_len > (1usize << shift) {
        return Err(Reiser4Error::Invalid(
            "compressed tail unpacks past its disk cluster",
        ));
    }
    match plugin_id {
        COMPRESS_LZRWKP_ID => {}
        COMPRESS_LZVN_ID => {
            return Err(Reiser4Error::Unsupported("LZVN compressed tail"));
        }
        COMPRESS_GZIP1_ID => {
            return Err(Reiser4Error::Unsupported("gzip1 compressed tail"));
        }
        COMPRESS_LZO1_ID => {
            return Err(Reiser4Error::Unsupported("lzo1 compressed tail"));
        }
        _ => {
            return Err(Reiser4Error::Unsupported(
                "unknown compression plugin in compressed tail",
            ));
        }
    }
    let stream = body
        .get(CTAIL40_HEADER_SIZE..)
        .ok_or(Reiser4Error::Invalid(
            "compressed tail shorter than its header",
        ))?;
    if stream.len() != compressed_len {
        return Err(Reiser4Error::Invalid(
            "compressed tail length does not match its header",
        ));
    }
    lzrwkp_decompress(stream, unpacked_len)
}

/// Decompress one LZRWKP stream, an LZRW1-A-family token stream.
///
/// The stream starts with four flag bytes whose first byte selects the
/// form: 1 stores the remainder verbatim, 0 is a token stream. A token
/// stream is groups of a 16-bit little-endian control word, least
/// significant bit first, followed by up to sixteen items: a zero bit is a
/// literal byte, a one bit is a copy item of two bytes whose low nibble is
/// the length minus three (3 to 18 bytes) and whose high nibble and second
/// byte form the offset (1 to 4095) back into the output produced so far.
///
/// The output is capped at `unpacked_len`, every read is checked against
/// the stream, and the stream must be consumed exactly.
fn lzrwkp_decompress(stream: &[u8], unpacked_len: usize) -> Result<Vec<u8>, Reiser4Error> {
    if unpacked_len > (1usize << MAX_CLUSTER_SHIFT) {
        return Err(Reiser4Error::Invalid(
            "compressed tail unpacks past its disk cluster",
        ));
    }
    let flag = *stream.first().ok_or(Reiser4Error::Invalid(
        "compressed tail shorter than its flag",
    ))?;
    if stream.len() < 4 {
        return Err(Reiser4Error::Invalid(
            "compressed tail shorter than its flag",
        ));
    }
    match flag {
        1 => {
            let stored = stream.get(4..).ok_or(Reiser4Error::Invalid(
                "compressed tail shorter than its flag",
            ))?;
            if stored.len() != unpacked_len {
                return Err(Reiser4Error::Invalid(
                    "stored compressed tail length mismatch",
                ));
            }
            return Ok(stored.to_vec());
        }
        0 => {}
        _ => {
            return Err(Reiser4Error::Invalid("bad LZRWKP flag byte"));
        }
    }
    let mut out = Vec::with_capacity(unpacked_len);
    let mut ip = 4usize;
    let mut control: u16 = 0;
    let mut control_bits: u32 = 0;
    while out.len() < unpacked_len {
        if control_bits == 0 {
            let end = ip
                .checked_add(2)
                .ok_or(Reiser4Error::Invalid("compressed tail offset overflow"))?;
            let word = stream
                .get(ip..end)
                .ok_or(Reiser4Error::Invalid("truncated compressed tail"))?;
            control = u16::from_le_bytes([word[0], word[1]]);
            ip = end;
            control_bits = 16;
        }
        let is_copy = control & 1 == 1;
        control >>= 1;
        control_bits -= 1;
        if is_copy {
            let end = ip
                .checked_add(2)
                .ok_or(Reiser4Error::Invalid("compressed tail offset overflow"))?;
            let pair = stream
                .get(ip..end)
                .ok_or(Reiser4Error::Invalid("truncated compressed tail"))?;
            let (first, second) = (pair[0], pair[1]);
            ip = end;
            let len = usize::from(first & 0x0F) + 3;
            let offset = (usize::from(first & 0xF0) << 4) | usize::from(second);
            if offset == 0 || offset > out.len() {
                return Err(Reiser4Error::Invalid(
                    "compressed tail copy offset outside the output",
                ));
            }
            if len > unpacked_len - out.len() {
                return Err(Reiser4Error::Invalid(
                    "compressed tail copy overruns its unpacked length",
                ));
            }
            let start = out.len() - offset;
            for index in 0..len {
                let byte = *out.get(start + index).ok_or(Reiser4Error::Invalid(
                    "compressed tail copy offset outside the output",
                ))?;
                out.push(byte);
            }
        } else {
            let byte = *stream
                .get(ip)
                .ok_or(Reiser4Error::Invalid("truncated compressed tail"))?;
            ip += 1;
            out.push(byte);
        }
    }
    if ip != stream.len() {
        return Err(Reiser4Error::Invalid("trailing bytes in compressed tail"));
    }
    Ok(out)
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

fn normalize_path(path: &str) -> String {
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            other => components.push(other),
        }
    }
    let mut normalized = String::new();
    for component in components {
        normalized.push('/');
        normalized.push_str(component);
    }
    if normalized.is_empty() {
        normalized.push('/');
    }
    normalized
}

/// Reiser4 requires the block size to be the page size; any power-of-two
/// value from 512 bytes up fits a page, and the field is 16 bits wide.
fn valid_blocksize(blocksize: u16) -> bool {
    blocksize >= 512 && blocksize.is_power_of_two()
}

/// Byte offset of block `index` counted from the 64 KiB master offset.
fn block_offset(blocksize: u16, index: usize) -> Result<usize, Reiser4Error> {
    index
        .checked_mul(usize::from(blocksize))
        .and_then(|delta| MASTER_OFFSET.checked_add(delta))
        .ok_or(Reiser4Error::Invalid("block offset overflow"))
}

fn slice_at(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], Reiser4Error> {
    slice_opt(bytes, offset, len).ok_or(Reiser4Error::Truncated {
        offset,
        needed: len,
        len: bytes.len(),
    })
}

fn slice_opt(bytes: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    bytes.get(offset..end)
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

/// A bounds-checked little-endian reader over one on-disk structure.
///
/// `base` is the structure's offset in the image, so a truncation error
/// reports an image offset rather than a structure-relative one.
struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    fn at(bytes: &'a [u8], base: usize) -> Self {
        Self {
            bytes,
            position: 0,
            base,
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Reiser4Error> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(Reiser4Error::Invalid("offset overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(Reiser4Error::Truncated {
                offset: self.base.saturating_add(self.position),
                needed: len,
                len: self.base.saturating_add(self.bytes.len()),
            })?;
        self.position = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, Reiser4Error> {
        let slice = self.take(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn u32(&mut self) -> Result<u32, Reiser4Error> {
        let slice = self.take(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn u64(&mut self) -> Result<u64, Reiser4Error> {
        let slice = self.take(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(slice);
        Ok(u64::from_le_bytes(value))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Reiser4Error> {
        let slice = self.take(N)?;
        let mut value = [0u8; N];
        value.copy_from_slice(slice);
        Ok(value)
    }
}
