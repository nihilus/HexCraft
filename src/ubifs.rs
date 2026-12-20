//! UBIFS (UBI File System) reader/parser.
//!
//! Follows the Linux on-flash format (`fs/ubifs/ubifs-media.h`): every node
//! starts with the 24-byte common header (magic `0x06101831`, little-endian,
//! CRC-32 over bytes 8..len with the kernel's `UBIFS_CRC32_INIT`, i.e. no
//! final XOR), and keyed nodes carry a simple key (`inum` then
//! `(type << 29) | block_or_hash`).
//!
//! Supported nodes: superblock, master, inode, directory entry, extended
//! attribute entry, truncation, padding, LEB reference, index, commit start,
//! orphan, authentication and signature. Data nodes decode all four UBIFS
//! compressors (none, LZO1X, zlib, Zstandard) and files are rebuilt by block
//! number. Index nodes are validated and the index tree is walked from the
//! master node's root LEB/offset/length; the journal log area is scanned for
//! commit-start and reference nodes. Nodes are also found by magic and CRC
//! check rather than only by walking the index tree, so deleted and
//! unreferenced nodes are recovered too and damaged images still yield what
//! survived.

use crate::compress::{self, Compression};
use crate::hashes::HashAlgorithm;
use crate::inflate;
use sha1::Digest as _;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// UBIFS block size: the unit of data-node keys, 4 KiB.
pub const BLOCK_SIZE: usize = 4096;
/// Inode number of the UBIFS root directory.
pub const ROOT_INO: u64 = 1;
/// Largest file rebuilt by [`Image::read_file`].
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Node magic, little-endian `0x06101831`.
const NODE_MAGIC: [u8; 4] = [0x31, 0x18, 0x10, 0x06];
/// Common header size.
const CH_SIZE: usize = 24;
/// Minimum bytes of the superblock fields read after the common header.
const SB_FIELDS_SIZE: usize = 96;
/// Total on-flash size of an inode node without inline data.
const INO_NODE_SIZE: usize = 160;
/// Offset of the name in a directory entry node: header, key, inum, pad, type,
/// nlen and cookie.
const DENT_NAME_OFFSET: usize = CH_SIZE + 32;
/// Offset of the payload in a data node: header, key, size, compr_type and
/// padding.
const DATA_PAYLOAD_OFFSET: usize = CH_SIZE + 24;
/// Width of a simple key on flash.
const KEY_LEN: usize = 8;
/// Fixed part of an index branch: lnum, offs and len.
const BRANCH_FIXED_SIZE: usize = 12;
/// Maximum index tree level.
const MAX_INDEX_LEVELS: usize = 512;
/// Most index nodes walked from a master root.
const MAX_INDEX_NODES: usize = 8192;
/// Most log LEBs scanned for commit-start and reference nodes.
const MAX_LOG_LEBS: usize = 1024;
/// Superblock flag: the big LPT model is used.
const UBIFS_FLG_BIGLPT: u32 = 0x02;
/// LPT node fanout.
const LPT_FANOUT: usize = 4;
/// LPT node type: leaf (properties) node.
const LPT_PNODE: u32 = 0;
/// LPT node type: internal node.
const LPT_NNODE: u32 = 1;
/// LPT node type: the LPT's own properties table.
const LPT_LTAB: u32 = 2;
/// LPT node type: save table (big model only).
const LPT_LSAVE: u32 = 3;
/// Most LPT nodes visited while walking the tree.
const MAX_LPT_NODES: usize = 100_000;

/// Node type: inode.
const INO_NODE: u8 = 0;
/// Node type: data.
const DATA_NODE: u8 = 1;
/// Node type: directory entry.
const DENT_NODE: u8 = 2;
/// Node type: extended attribute entry (same layout as a directory entry).
const XENT_NODE: u8 = 3;
/// Node type: truncation.
const TRUN_NODE: u8 = 4;
/// Node type: padding.
const PAD_NODE: u8 = 5;
/// Node type: superblock.
const SB_NODE: u8 = 6;
/// Node type: master.
const MST_NODE: u8 = 7;
/// Node type: LEB reference.
const REF_NODE: u8 = 8;
/// Node type: index.
const IDX_NODE: u8 = 9;
/// Node type: commit start.
const CS_NODE: u8 = 10;
/// Node type: orphan.
const ORPH_NODE: u8 = 11;
/// Node type: authentication.
const AUTH_NODE: u8 = 12;
/// Node type: signature.
const SIG_NODE: u8 = 13;

/// Key type: inode.
const INO_KEY: u32 = 0;
/// Key type: data.
const DATA_KEY: u32 = 1;
/// Key type: directory entry.
const DENT_KEY: u32 = 2;
/// Key type: extended attribute entry.
const XENT_KEY: u32 = 3;
/// The key type sits in the top bits of the second key word.
const KEY_TYPE_SHIFT: u32 = 29;
/// Mask of the block number in a data key.
const KEY_BLOCK_MASK: u32 = 0x1FFF_FFFF;

/// UBIFS compression type: none.
const COMPR_NONE: u16 = 0;
/// UBIFS compression type: LZO1X.
const COMPR_LZO: u16 = 1;
/// UBIFS compression type: zlib.
const COMPR_ZLIB: u16 = 2;
/// UBIFS compression type: Zstandard.
const COMPR_ZSTD: u16 = 3;

/// Inode type of a directory in a directory entry.
const ITYPE_DIR: u8 = 1;
/// `st_mode` file type mask, directory and symbolic link values.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// Superblock flag: filesystem contains authentication hashes.
const UBIFS_FLG_AUTHENTICATION: u32 = 0x20;

/// Most nodes scanned from one image.
const MAX_SCAN_NODES: usize = 200_000;
/// Most directory entries kept.
const MAX_DENTS: usize = 8192;
/// Most files listed.
const MAX_FILES: usize = 8192;

/// The parsed UBIFS superblock fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Key hash function (0 = R5, 1 = test).
    pub key_hash: u8,
    /// Key format (0 = simple).
    pub key_fmt: u8,
    /// Minimum I/O unit size in bytes.
    pub min_io_size: u32,
    /// Logical eraseblock size in bytes.
    pub leb_size: u32,
    /// Count of logical eraseblocks used.
    pub leb_cnt: u32,
    /// Maximum count of logical eraseblocks.
    pub max_leb_cnt: u32,
    /// Number of LEBs for the commit log.
    pub log_lebs: u32,
    /// Number of LEBs for the LEB properties tree.
    pub lpt_lebs: u32,
    /// Number of LEBs for orphan records.
    pub orph_lebs: u32,
    /// Index tree fanout.
    pub fanout: u32,
    /// Format version.
    pub fmt_version: u32,
    /// Default compression algorithm (0 none, 1 LZO, 2 zlib, 3 Zstandard).
    pub default_compr: u16,
    /// Superblock flags.
    pub flags: u32,
    /// Maximum bytes stored in buds.
    pub max_bud_bytes: u64,
    /// Number of journal heads.
    pub jhead_cnt: u32,
    /// Number of LEB numbers in the LPT save table.
    pub lsave_cnt: u32,
    /// Reserved pool UID.
    pub rp_uid: u32,
    /// Reserved pool GID.
    pub rp_gid: u32,
    /// Reserved pool size in bytes.
    pub rp_size: u64,
    /// Time granularity in nanoseconds.
    pub time_gran: u32,
    /// Filesystem UUID.
    pub uuid: [u8; 16],
    /// Read-only compatibility version.
    pub ro_compat_version: u32,
    /// Authentication hash algorithm (`0xFFFF` when authentication is off).
    pub hash_algo: u16,
    /// Superblock HMAC (authentication key check value), when present.
    pub hmac: [u8; 64],
    /// HMAC of the well-known message "UBIFS", when present.
    pub hmac_wkm: [u8; 64],
    /// Hash of the master node for signed images, when present.
    pub hash_mst: [u8; 64],
}

/// The parsed UBIFS master node fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Master {
    /// Highest inode number in the committed index.
    pub highest_inum: u64,
    /// Commit number.
    pub cmt_no: u64,
    /// LEB number of the root index node.
    pub root_lnum: u32,
    /// Offset of the root index node within its LEB.
    pub root_offs: u32,
    /// Length of the root index node.
    pub root_len: u32,
    /// Common header sequence number.
    pub sqnum: u64,
    /// Master flags.
    pub flags: u32,
    /// Start LEB of the log.
    pub log_lnum: u32,
    /// LEB reserved for garbage collection.
    pub gc_lnum: u32,
    /// LEB number of the index head.
    pub ihead_lnum: u32,
    /// Offset of the index head.
    pub ihead_offs: u32,
    /// Size of the index on flash.
    pub index_size: u64,
    /// Total free space in bytes.
    pub total_free: u64,
    /// Total dirty space in bytes.
    pub total_dirty: u64,
    /// Total used space in bytes.
    pub total_used: u64,
    /// Total dead space in bytes.
    pub total_dead: u64,
    /// Total dark space in bytes.
    pub total_dark: u64,
    /// LEB number of the LPT root node.
    pub lpt_lnum: u32,
    /// Offset of the LPT root node.
    pub lpt_offs: u32,
    /// LEB number of the LPT head.
    pub nhead_lnum: u32,
    /// Offset of the LPT head.
    pub nhead_offs: u32,
    /// LEB number of the LPT's own properties table.
    pub ltab_lnum: u32,
    /// Offset of the LPT's own properties table.
    pub ltab_offs: u32,
    /// LEB number of the LPT's save table.
    pub lsave_lnum: u32,
    /// Offset of the LPT's save table.
    pub lsave_offs: u32,
    /// LEB number of the last LPT scan.
    pub lscan_lnum: u32,
    /// Number of empty LEBs.
    pub empty_lebs: u32,
    /// Number of indexing LEBs.
    pub idx_lebs: u32,
    /// Count of LEBs used by the filesystem.
    pub leb_cnt: u32,
    /// Hash of the root index node (authenticated images).
    pub hash_root_idx: [u8; 64],
    /// Hash of the LPT pnodes (authenticated images).
    pub hash_lpt: [u8; 64],
    /// HMAC authenticating the master node.
    pub hmac: [u8; 64],
}

/// A directory entry node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DentEntry {
    /// Inode of the directory holding the entry.
    pub parent: u64,
    /// Target inode number.
    pub inode: u64,
    /// File name.
    pub name: String,
    /// UBIFS inode type of the target (0 regular, 1 directory, 2 symlink).
    pub node_type: u8,
}

/// A parsed inode node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InodeInfo {
    pub ino: u64,
    /// File size in bytes.
    pub size: u64,
    /// `st_mode` including the file type bits.
    pub mode: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Compression type for future writes to this inode.
    pub compr_type: u16,
    /// Target of a symbolic link, stored inline in the inode node.
    pub symlink_target: Option<String>,
    /// Last modification time in Unix seconds.
    pub mtime: u64,
    /// Owner id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
}

/// One file or directory found in an image, with its path relative to the
/// root directory (no leading slash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub inode: u64,
    pub size: u64,
    pub is_dir: bool,
    /// Last modification time in Unix seconds, when the inode node was found.
    pub modified: Option<i64>,
    /// Owner id.
    pub uid: u32,
    /// Group id.
    pub gid: u32,
    /// `st_mode` including the file type bits.
    pub mode: u32,
    /// Hard link count.
    pub nlink: u32,
}

/// One branch of a UBIFS index node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexBranch {
    /// LEB number of the target node.
    pub lnum: u32,
    /// Offset of the target node within its LEB.
    pub offs: u32,
    /// Length of the target node.
    pub len: u32,
    /// Inode number of the branch key.
    pub key_ino: u32,
    /// Type and block/hash word of the branch key.
    pub key_rest: u32,
    /// Authentication hash of the target node (empty when authentication is off).
    pub hash: Vec<u8>,
}

/// A parsed UBIFS index node (`struct ubifs_idx_node`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexNode {
    /// Number of child branches in the node header.
    pub child_cnt: u16,
    /// Tree level: 0 for leaves pointing at data/metadata nodes.
    pub level: u16,
    /// Branches as stored in the node.
    pub branches: Vec<IndexBranch>,
}

/// A UBIFS commit-start node from the log area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitStart {
    /// Commit number.
    pub cmt_no: u64,
    /// Common header sequence number.
    pub sqnum: u64,
}

/// A UBIFS LEB reference node from the log area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogRef {
    /// LEB number of the bud.
    pub lnum: u32,
    /// Offset within the bud LEB.
    pub offs: u32,
    /// Journal head number.
    pub jhead: u32,
    /// Common header sequence number.
    pub sqnum: u64,
}

/// Basic contents of the UBIFS log area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogInfo {
    /// Commit-start nodes found in the log LEBs.
    pub commit_starts: Vec<CommitStart>,
    /// LEB reference nodes found in the log LEBs.
    pub refs: Vec<LogRef>,
}

/// Properties of one logical eraseblock, from an LPT pnode or the LPT table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LptProperties {
    pub lnum: u32,
    /// Free bytes in the LEB.
    pub free: u32,
    /// Dirty bytes in the LEB.
    pub dirty: u32,
    /// The LEB belongs to the index area.
    pub index: bool,
}

/// Geometry of the LEB Properties Tree, derived from the superblock the way
/// the kernel's `do_calc_lpt_geom` derives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LptGeometry {
    pub big_lpt: bool,
    pub height: usize,
    pub pnode_count: usize,
    pub nnode_count: usize,
    pub pnode_size: usize,
    pub nnode_size: usize,
    pub ltab_size: usize,
    pub lsave_size: usize,
    pub main_lebs: u32,
    pub main_first: u32,
    pub lpt_first: u32,
    pub lpt_last: u32,
}

/// The parsed LEB Properties Tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LptInfo {
    pub geometry: Option<LptGeometry>,
    /// LEB number of the root node, from the master node.
    pub root_lnum: u32,
    /// Offset of the root node within its LEB.
    pub root_offs: u32,
    /// Per-LEB properties from the walked pnodes, in tree order.
    pub properties: Vec<LptProperties>,
    /// Properties of the LPT's own LEBs from the ltab node.
    pub ltab: Vec<LptProperties>,
    /// Saved LEB numbers from the lsave node (big model only).
    pub lsave: Vec<u32>,
    /// `(offset, length)` of every valid pnode in walk order, for hashing.
    pub pnode_locations: Vec<(usize, usize)>,
    /// LPT nodes examined while walking.
    pub nodes_seen: usize,
    /// Nodes skipped for a bad type, CRC or out-of-bounds location.
    pub crc_failures: usize,
}

/// Best-effort scan result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanResult {
    pub superblock: Option<Superblock>,
    pub master: Option<Master>,
    pub dents: Vec<DentEntry>,
    pub inode_count: usize,
    pub data_node_count: usize,
    pub index_node_count: usize,
    pub xattr_node_count: usize,
    pub files: Vec<FileEntry>,
    /// Index nodes reached from the master node's root.
    pub index_nodes: Vec<IndexNode>,
    /// Commit-start and reference nodes from the log LEBs.
    pub log: LogInfo,
    pub pad_node_count: usize,
    pub ref_node_count: usize,
    pub cs_node_count: usize,
    pub orph_node_count: usize,
    pub trun_node_count: usize,
    pub auth_node_count: usize,
    pub sig_node_count: usize,
    /// Parsed LEB Properties Tree, when a master node names one.
    pub lpt: Option<LptInfo>,
    /// HMAC payloads of authentication nodes, in scan order.
    pub auth_hmacs: Vec<Vec<u8>>,
}

/// One candidate data node location for an inode block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DataBlock {
    offset: usize,
    len: usize,
    size: u32,
    compr_type: u16,
    sqnum: u64,
}

/// Everything found by one pass over the image.
#[derive(Clone, Debug, Default)]
struct Parsed {
    superblock: Option<Superblock>,
    master: Option<Master>,
    master_sqnum: u64,
    /// inode number -> (highest sqnum, info)
    inodes: BTreeMap<u64, (u64, InodeInfo)>,
    /// (parent inode, name) -> (highest sqnum, entry)
    dents: BTreeMap<(u64, String), (u64, DentEntry)>,
    /// inode number -> block number -> newest data block
    data: BTreeMap<u64, BTreeMap<u32, DataBlock>>,
    inode_count: usize,
    data_node_count: usize,
    index_node_count: usize,
    xattr_node_count: usize,
    pad_node_count: usize,
    ref_node_count: usize,
    cs_node_count: usize,
    orph_node_count: usize,
    trun_node_count: usize,
    auth_node_count: usize,
    sig_node_count: usize,
    index_nodes: Vec<IndexNode>,
    log: LogInfo,
    lpt: Option<LptInfo>,
    auth_hmacs: Vec<Vec<u8>>,
}

/// One parsed node common header.
#[derive(Clone, Copy, Debug)]
struct Ch {
    len: usize,
    node_type: u8,
    sqnum: u64,
}

/// Parse the UBIFS superblock node at the start of `bytes`.
pub fn parse_superblock(bytes: &[u8]) -> Option<Superblock> {
    parse_superblock_at(bytes, 0)
}

fn parse_superblock_at(bytes: &[u8], at: usize) -> Option<Superblock> {
    let ch = parse_ch(bytes, at)?;
    if ch.node_type != SB_NODE || ch.len < CH_SIZE + SB_FIELDS_SIZE {
        return None;
    }
    let node = &bytes[at..at + ch.len];
    let base = CH_SIZE;
    let (uuid, ro_compat_version) = if node.len() >= CH_SIZE + 104 {
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&node[base + 84..base + 100]);
        (uuid, get_u32(node, base + 100))
    } else {
        ([0u8; 16], 0)
    };
    let hash_algo = if node.len() >= CH_SIZE + 234 {
        get_u16(node, base + 232)
    } else {
        0xFFFF
    };
    let array64 = |offset: usize| -> [u8; 64] {
        let mut value = [0u8; 64];
        if node.len() >= base + offset + 64 {
            value.copy_from_slice(&node[base + offset..base + offset + 64]);
        }
        value
    };
    let hmac = array64(104);
    let hmac_wkm = array64(168);
    let hash_mst = array64(234);
    Some(Superblock {
        key_hash: node[base + 2],
        key_fmt: node[base + 3],
        min_io_size: get_u32(node, base + 8),
        leb_size: get_u32(node, base + 12),
        leb_cnt: get_u32(node, base + 16),
        max_leb_cnt: get_u32(node, base + 20),
        log_lebs: get_u32(node, base + 32),
        lpt_lebs: get_u32(node, base + 36),
        orph_lebs: get_u32(node, base + 40),
        fanout: get_u32(node, base + 48),
        fmt_version: get_u32(node, base + 56),
        default_compr: get_u16(node, base + 60),
        flags: get_u32(node, base + 4),
        max_bud_bytes: get_u64(node, base + 24),
        jhead_cnt: get_u32(node, base + 44),
        lsave_cnt: get_u32(node, base + 52),
        rp_uid: get_u32(node, base + 64),
        rp_gid: get_u32(node, base + 68),
        rp_size: get_u64(node, base + 72),
        time_gran: get_u32(node, base + 80),
        uuid,
        ro_compat_version,
        hash_algo,
        hmac,
        hmac_wkm,
        hash_mst,
    })
}

/// Parse the UBIFS master node at the start of `bytes`.
pub fn parse_master(bytes: &[u8]) -> Option<Master> {
    let ch = parse_ch(bytes, 0)?;
    if ch.node_type != MST_NODE {
        return None;
    }
    parse_master_at(bytes, 0, ch.len, ch.sqnum)
}

fn parse_master_at(bytes: &[u8], at: usize, len: usize, sqnum: u64) -> Option<Master> {
    // highest_inum, cmt_no, flags, log_lnum, root_lnum, root_offs, root_len,
    // gc_lnum: 40 bytes after the common header.
    if len < CH_SIZE + 40 {
        return None;
    }
    let node = &bytes[at..at + len];
    let base = CH_SIZE;
    let mut master = Master {
        highest_inum: get_u64(node, base),
        cmt_no: get_u64(node, base + 8),
        root_lnum: get_u32(node, base + 24),
        root_offs: get_u32(node, base + 28),
        root_len: get_u32(node, base + 32),
        sqnum,
        flags: get_u32(node, base + 16),
        log_lnum: get_u32(node, base + 20),
        gc_lnum: get_u32(node, base + 36),
        ihead_lnum: 0,
        ihead_offs: 0,
        index_size: 0,
        total_free: 0,
        total_dirty: 0,
        total_used: 0,
        total_dead: 0,
        total_dark: 0,
        lpt_lnum: 0,
        lpt_offs: 0,
        nhead_lnum: 0,
        nhead_offs: 0,
        ltab_lnum: 0,
        ltab_offs: 0,
        lsave_lnum: 0,
        lsave_offs: 0,
        lscan_lnum: 0,
        empty_lebs: 0,
        idx_lebs: 0,
        leb_cnt: 0,
        hash_root_idx: [0u8; 64],
        hash_lpt: [0u8; 64],
        hmac: [0u8; 64],
    };
    // Remaining fields up to leb_cnt (payload offset 144).
    if len >= CH_SIZE + 144 {
        master.ihead_lnum = get_u32(node, base + 40);
        master.ihead_offs = get_u32(node, base + 44);
        master.index_size = get_u64(node, base + 48);
        master.total_free = get_u64(node, base + 56);
        master.total_dirty = get_u64(node, base + 64);
        master.total_used = get_u64(node, base + 72);
        master.total_dead = get_u64(node, base + 80);
        master.total_dark = get_u64(node, base + 88);
        master.lpt_lnum = get_u32(node, base + 96);
        master.lpt_offs = get_u32(node, base + 100);
        master.nhead_lnum = get_u32(node, base + 104);
        master.nhead_offs = get_u32(node, base + 108);
        master.ltab_lnum = get_u32(node, base + 112);
        master.ltab_offs = get_u32(node, base + 116);
        master.lsave_lnum = get_u32(node, base + 120);
        master.lsave_offs = get_u32(node, base + 124);
        master.lscan_lnum = get_u32(node, base + 128);
        master.empty_lebs = get_u32(node, base + 132);
        master.idx_lebs = get_u32(node, base + 136);
        master.leb_cnt = get_u32(node, base + 140);
    }
    if len >= CH_SIZE + 336 {
        master
            .hash_root_idx
            .copy_from_slice(&node[base + 144..base + 208]);
        master
            .hash_lpt
            .copy_from_slice(&node[base + 208..base + 272]);
        master.hmac.copy_from_slice(&node[base + 272..base + 336]);
    }
    Some(master)
}

fn parse_ch(bytes: &[u8], at: usize) -> Option<Ch> {
    if bytes.len() < CH_SIZE || at > bytes.len() - CH_SIZE {
        return None;
    }
    if bytes[at..at + 4] != NODE_MAGIC {
        return None;
    }
    let len = get_u32(bytes, at + 16) as usize;
    if len < CH_SIZE {
        return None;
    }
    if at.saturating_add(len) > bytes.len() {
        return None;
    }
    let node_type = bytes[at + 20];
    let stored_crc = get_u32(bytes, at + 4);
    if stored_crc != crc32(&bytes[at + 8..at + len]) {
        return None;
    }
    Some(Ch {
        len,
        node_type,
        sqnum: get_u64(bytes, at + 8),
    })
}

fn parse_inode(bytes: &[u8], at: usize, len: usize) -> Option<InodeInfo> {
    if len < INO_NODE_SIZE || at.saturating_add(INO_NODE_SIZE) > bytes.len() {
        return None;
    }
    let base = at + CH_SIZE;
    let ino = get_u32(bytes, base);
    let key_rest = get_u32(bytes, base + 4);
    if key_rest >> KEY_TYPE_SHIFT != INO_KEY {
        return None;
    }
    let size = get_u64(bytes, base + 24);
    let mtime = get_u64(bytes, base + 48);
    let nlink = get_u32(bytes, base + 68);
    let uid = get_u32(bytes, base + 72);
    let gid = get_u32(bytes, base + 76);
    let mode = get_u32(bytes, base + 80);
    let data_len = get_u32(bytes, base + 88) as usize;
    let compr_type = get_u16(bytes, base + 108);
    if data_len > len - INO_NODE_SIZE {
        return None;
    }
    let symlink_target = if mode & S_IFMT == S_IFLNK && data_len > 0 {
        let start = at + INO_NODE_SIZE;
        let end = start + data_len;
        let text = String::from_utf8_lossy(&bytes[start..end])
            .trim_end_matches('\0')
            .to_string();
        (!text.is_empty()).then_some(text)
    } else {
        None
    };
    Some(InodeInfo {
        ino: ino as u64,
        size,
        mode,
        nlink,
        compr_type,
        symlink_target,
        mtime,
        uid,
        gid,
    })
}

fn parse_dent(bytes: &[u8], at: usize, len: usize) -> Option<DentEntry> {
    if len < DENT_NAME_OFFSET - CH_SIZE {
        return None;
    }
    let base = at + CH_SIZE;
    let parent = get_u32(bytes, base);
    let key_rest = get_u32(bytes, base + 4);
    if key_rest >> KEY_TYPE_SHIFT != DENT_KEY {
        return None;
    }
    let inode = get_u64(bytes, base + 16);
    let node_type = bytes[base + 25];
    let nlen = get_u16(bytes, base + 26) as usize;
    if nlen == 0 {
        return None;
    }
    let name_start = at + DENT_NAME_OFFSET;
    let name_end = name_start.saturating_add(nlen);
    if name_end > at.saturating_add(len) {
        return None;
    }
    let name = String::from_utf8_lossy(&bytes[name_start..name_end])
        .trim_end_matches('\0')
        .to_string();
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(DentEntry {
        parent: parent as u64,
        inode,
        name,
        node_type,
    })
}

/// Parse a data node header, returning the block it holds and where its
/// compressed payload is.
fn parse_data(bytes: &[u8], at: usize, len: usize) -> Option<(u64, u32, DataBlock)> {
    if len < DATA_PAYLOAD_OFFSET {
        return None;
    }
    let base = at + CH_SIZE;
    let key_ino = get_u32(bytes, base);
    let key_rest = get_u32(bytes, base + 4);
    if key_rest >> KEY_TYPE_SHIFT != DATA_KEY {
        return None;
    }
    let block = key_rest & KEY_BLOCK_MASK;
    let size = get_u32(bytes, base + 16);
    if size == 0 || size as usize > BLOCK_SIZE {
        return None;
    }
    let compr_type = get_u16(bytes, base + 20);
    let payload_len = len - DATA_PAYLOAD_OFFSET;
    if payload_len > BLOCK_SIZE {
        return None;
    }
    Some((
        key_ino as u64,
        block,
        DataBlock {
            offset: at + DATA_PAYLOAD_OFFSET,
            len: payload_len,
            size,
            compr_type,
            sqnum: 0,
        },
    ))
}

/// Parse an index node at the start of `bytes` (no authentication hash).
pub fn parse_index(bytes: &[u8]) -> Option<IndexNode> {
    parse_index_at(bytes, 0, 0)
}

fn parse_index_at(bytes: &[u8], at: usize, hash_len: usize) -> Option<IndexNode> {
    let ch = parse_ch(bytes, at)?;
    if ch.node_type != IDX_NODE || ch.len < CH_SIZE + 4 {
        return None;
    }
    let base = at + CH_SIZE;
    let child_cnt = get_u16(bytes, base);
    let level = get_u16(bytes, base + 2);
    if level as usize > MAX_INDEX_LEVELS {
        return None;
    }
    let branch_size = BRANCH_FIXED_SIZE + KEY_LEN + hash_len;
    let needed = (CH_SIZE + 4).saturating_add((child_cnt as usize).saturating_mul(branch_size));
    if needed > ch.len {
        return None;
    }
    let mut branches = Vec::with_capacity(child_cnt as usize);
    for index in 0..child_cnt as usize {
        let branch = base + 4 + index * branch_size;
        let hash_start = branch + 20;
        let hash = if hash_len == 0 {
            Vec::new()
        } else {
            bytes[hash_start..hash_start + hash_len].to_vec()
        };
        branches.push(IndexBranch {
            lnum: get_u32(bytes, branch),
            offs: get_u32(bytes, branch + 4),
            len: get_u32(bytes, branch + 8),
            key_ino: get_u32(bytes, branch + 12),
            key_rest: get_u32(bytes, branch + 16),
            hash,
        });
    }
    Some(IndexNode {
        child_cnt,
        level,
        branches,
    })
}

/// Length of the per-branch authentication hash for this superblock, zero
/// when authentication is off or the hash algorithm is unknown.
fn index_hash_len(superblock: &Superblock) -> usize {
    if superblock.flags & UBIFS_FLG_AUTHENTICATION == 0 {
        return 0;
    }
    // enum hash_algo order: MD4, MD5, SHA1, RMD160, SHA256, SHA384, SHA512,
    // SHA224.
    const HASH_LENS: [usize; 8] = [16, 16, 20, 20, 32, 48, 64, 28];
    HASH_LENS
        .get(superblock.hash_algo as usize)
        .copied()
        .unwrap_or(0)
}

/// Whether a branch fits the geometry of the filesystem and the image.
fn branch_fits(
    branch: &IndexBranch,
    superblock: &Superblock,
    leb_size: usize,
    bytes_len: usize,
) -> bool {
    let offs = branch.offs as usize;
    let len = branch.len as usize;
    if branch.offs % 8 != 0 || len == 0 || offs.saturating_add(len) > leb_size {
        return false;
    }
    if superblock.leb_cnt != 0 && branch.lnum >= superblock.leb_cnt {
        return false;
    }
    let start = (branch.lnum as usize)
        .saturating_mul(leb_size)
        .saturating_add(offs);
    if start.saturating_add(len) > bytes_len {
        return false;
    }
    (branch.key_rest >> KEY_TYPE_SHIFT) <= XENT_KEY
}

/// Walk the index tree starting at the master node's root.
fn walk_index_tree(bytes: &[u8], superblock: &Superblock, master: &Master) -> Vec<IndexNode> {
    let mut nodes = Vec::new();
    let leb_size = superblock.leb_size as usize;
    if leb_size == 0 {
        return nodes;
    }
    let hash_len = index_hash_len(superblock);
    let mut stack = vec![(master.root_lnum, master.root_offs, master.root_len)];
    let mut visited: BTreeSet<(u32, u32)> = BTreeSet::new();
    while let Some((lnum, offs, len)) = stack.pop() {
        if nodes.len() >= MAX_INDEX_NODES {
            break;
        }
        let offs_usize = offs as usize;
        let len_usize = len as usize;
        if offs % 8 != 0 || len_usize == 0 || offs_usize.saturating_add(len_usize) > leb_size {
            continue;
        }
        if superblock.leb_cnt != 0 && lnum >= superblock.leb_cnt {
            continue;
        }
        let base = (lnum as usize)
            .saturating_mul(leb_size)
            .saturating_add(offs_usize);
        if base.saturating_add(len_usize) > bytes.len() {
            continue;
        }
        let Some(ch) = parse_ch(bytes, base) else {
            continue;
        };
        if ch.node_type != IDX_NODE || ch.len != len_usize {
            continue;
        }
        if !visited.insert((lnum, offs)) {
            continue;
        }
        let Some(node) = parse_index_at(bytes, base, hash_len) else {
            continue;
        };
        if !node
            .branches
            .iter()
            .all(|branch| branch_fits(branch, superblock, leb_size, bytes.len()))
        {
            continue;
        }
        let children: Vec<(u32, u32, u32)> = if node.level > 0 {
            node.branches
                .iter()
                .map(|branch| (branch.lnum, branch.offs, branch.len))
                .collect()
        } else {
            Vec::new()
        };
        nodes.push(node);
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    nodes
}

/// Scan the log LEBs starting at `master.log_lnum` for commit-start and LEB
/// reference nodes.
fn parse_log_area(
    bytes: &[u8],
    superblock: Option<&Superblock>,
    master: Option<&Master>,
) -> LogInfo {
    let mut log = LogInfo::default();
    let (Some(superblock), Some(master)) = (superblock, master) else {
        return log;
    };
    let leb_size = superblock.leb_size as usize;
    if leb_size < CH_SIZE {
        return log;
    }
    let log_lebs = (superblock.log_lebs as usize).min(MAX_LOG_LEBS);
    for index in 0..log_lebs {
        let lnum = master.log_lnum.saturating_add(index as u32);
        let base = (lnum as usize).saturating_mul(leb_size);
        if base >= bytes.len() {
            break;
        }
        let end = base.saturating_add(leb_size).min(bytes.len());
        let mut at = base;
        while at + CH_SIZE <= end {
            let Some(ch) = parse_ch(bytes, at) else {
                break;
            };
            if at.saturating_add(ch.len) > end {
                break;
            }
            match ch.node_type {
                CS_NODE if ch.len >= CH_SIZE + 8 => {
                    log.commit_starts.push(CommitStart {
                        cmt_no: get_u64(bytes, at + CH_SIZE),
                        sqnum: ch.sqnum,
                    });
                }
                REF_NODE if ch.len >= CH_SIZE + 12 => {
                    log.refs.push(LogRef {
                        lnum: get_u32(bytes, at + CH_SIZE),
                        offs: get_u32(bytes, at + CH_SIZE + 4),
                        jhead: get_u32(bytes, at + CH_SIZE + 8),
                        sqnum: ch.sqnum,
                    });
                }
                _ => {}
            }
            at = next_node_offset(bytes, at, &ch, end);
        }
    }
    log
}

/// Offset of the node following `ch`, past a padding node's pad bytes and
/// rounded up to the 8-byte UBIFS alignment.
fn next_node_offset(bytes: &[u8], at: usize, ch: &Ch, limit: usize) -> usize {
    let mut span = ch.len;
    if ch.node_type == PAD_NODE && ch.len >= CH_SIZE + 4 {
        let pad_len = get_u32(bytes, at + CH_SIZE) as usize;
        let total = ch.len.saturating_add(pad_len);
        if total % 8 == 0 && at.saturating_add(total) <= limit {
            span = total;
        }
    }
    let mut next = at.saturating_add(span);
    let remainder = next % 8;
    if remainder != 0 {
        next += 8 - remainder;
    }
    next
}

impl Parsed {
    fn from_bytes(bytes: &[u8]) -> Self {
        let mut parsed = Parsed::default();
        let mut at = 0usize;
        let mut seen = 0usize;
        while at + CH_SIZE <= bytes.len() && seen < MAX_SCAN_NODES {
            let Some(relative) = bytes[at..].iter().position(|&b| b == NODE_MAGIC[0]) else {
                break;
            };
            at += relative;
            if at + CH_SIZE > bytes.len() {
                break;
            }
            if bytes[at..at + 4] != NODE_MAGIC {
                at += 1;
                continue;
            }
            let Some(ch) = parse_ch(bytes, at) else {
                at += 1;
                continue;
            };
            seen += 1;
            match ch.node_type {
                SB_NODE => {
                    if parsed.superblock.is_none() {
                        parsed.superblock = parse_superblock_at(bytes, at);
                    }
                }
                MST_NODE => {
                    if let Some(master) = parse_master_at(bytes, at, ch.len, ch.sqnum) {
                        if parsed.master.is_none() || ch.sqnum >= parsed.master_sqnum {
                            parsed.master = Some(master);
                            parsed.master_sqnum = ch.sqnum;
                        }
                    }
                }
                INO_NODE => {
                    if let Some(info) = parse_inode(bytes, at, ch.len) {
                        let replace = parsed
                            .inodes
                            .get(&info.ino)
                            .is_none_or(|(sqnum, _)| ch.sqnum >= *sqnum);
                        if replace {
                            parsed.inodes.insert(info.ino, (ch.sqnum, info));
                        }
                        parsed.inode_count += 1;
                    }
                }
                DENT_NODE => {
                    if let Some(dent) = parse_dent(bytes, at, ch.len) {
                        let key = (dent.parent, dent.name.clone());
                        let replace = parsed
                            .dents
                            .get(&key)
                            .is_none_or(|(sqnum, _)| ch.sqnum >= *sqnum);
                        if replace
                            && (parsed.dents.contains_key(&key) || parsed.dents.len() < MAX_DENTS)
                        {
                            parsed.dents.insert(key, (ch.sqnum, dent));
                        }
                    }
                }
                XENT_NODE => parsed.xattr_node_count += 1,
                DATA_NODE => {
                    if let Some((ino, block, mut data)) = parse_data(bytes, at, ch.len) {
                        data.sqnum = ch.sqnum;
                        let entry = parsed.data.entry(ino).or_default();
                        let replace = entry.get(&block).is_none_or(|old| ch.sqnum >= old.sqnum);
                        if replace {
                            entry.insert(block, data);
                        }
                        parsed.data_node_count += 1;
                    }
                }
                IDX_NODE => parsed.index_node_count += 1,
                PAD_NODE => parsed.pad_node_count += 1,
                REF_NODE => parsed.ref_node_count += 1,
                CS_NODE => parsed.cs_node_count += 1,
                ORPH_NODE => parsed.orph_node_count += 1,
                TRUN_NODE => parsed.trun_node_count += 1,
                AUTH_NODE => {
                    parsed.auth_node_count += 1;
                    let start = at + CH_SIZE;
                    let end = (at + ch.len).min(bytes.len());
                    if end > start && parsed.auth_hmacs.len() < 1024 {
                        parsed
                            .auth_hmacs
                            .push(bytes[start..end.min(start + 64)].to_vec());
                    }
                }
                SIG_NODE => parsed.sig_node_count += 1,
                _ => {}
            }
            at = next_node_offset(bytes, at, &ch, bytes.len());
        }
        if let (Some(superblock), Some(master)) = (&parsed.superblock, &parsed.master) {
            parsed.index_nodes = walk_index_tree(bytes, superblock, master);
        }
        parsed.log = parse_log_area(bytes, parsed.superblock.as_ref(), parsed.master.as_ref());
        if let (Some(superblock), Some(master)) = (&parsed.superblock, &parsed.master) {
            parsed.lpt = parse_lpt(bytes, superblock, master);
        }
        parsed
    }

    fn dents(&self) -> Vec<DentEntry> {
        self.dents.values().map(|(_, dent)| dent.clone()).collect()
    }

    fn files(&self) -> Vec<FileEntry> {
        let dents = self.dents();
        // Resolve directory inodes to their paths, starting at the root. The
        // pass cap keeps a cyclic image from looping forever.
        let mut dirs: BTreeMap<u64, String> = BTreeMap::new();
        dirs.insert(ROOT_INO, String::new());
        for _ in 0..256 {
            let mut changed = false;
            for dent in &dents {
                if dirs.contains_key(&dent.inode) {
                    continue;
                }
                let is_dir = match self.inodes.get(&dent.inode) {
                    Some((_, info)) => info.mode & S_IFMT == S_IFDIR,
                    None => dent.node_type == ITYPE_DIR,
                };
                if !is_dir {
                    continue;
                }
                if let Some(parent) = dirs.get(&dent.parent).cloned() {
                    let path = if parent.is_empty() {
                        dent.name.clone()
                    } else {
                        format!("{parent}/{}", dent.name)
                    };
                    dirs.insert(dent.inode, path);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut files = Vec::new();
        for dent in dents.iter().take(MAX_FILES) {
            let path = match dirs.get(&dent.parent) {
                Some(parent) if parent.is_empty() => dent.name.clone(),
                Some(parent) => format!("{parent}/{}", dent.name),
                None => format!("<ino:{}>/{}", dent.parent, dent.name),
            };
            let (size, is_dir, modified, uid, gid, mode, nlink) = match self.inodes.get(&dent.inode)
            {
                Some((_, info)) => (
                    info.size,
                    info.mode & S_IFMT == S_IFDIR,
                    Some(info.mtime as i64),
                    info.uid,
                    info.gid,
                    info.mode,
                    info.nlink,
                ),
                None => (0, dent.node_type == ITYPE_DIR, None, 0, 0, 0, 0),
            };
            files.push(FileEntry {
                path,
                inode: dent.inode,
                size,
                is_dir,
                modified,
                uid,
                gid,
                mode,
                nlink,
            });
        }
        // Inodes without a name (unlinked or orphan files in a damaged image)
        // are still reachable by inode number.
        let named: BTreeSet<u64> = dents.iter().map(|dent| dent.inode).collect();
        for (ino, (_, info)) in &self.inodes {
            if files.len() >= MAX_FILES {
                break;
            }
            if named.contains(ino) || *ino == ROOT_INO {
                continue;
            }
            files.push(FileEntry {
                path: format!("<ino:{ino}>"),
                inode: *ino,
                size: info.size,
                is_dir: info.mode & S_IFMT == S_IFDIR,
                modified: Some(info.mtime as i64),
                uid: info.uid,
                gid: info.gid,
                mode: info.mode,
                nlink: info.nlink,
            });
        }
        files
    }

    fn read_file(&self, bytes: &[u8], ino: u64, max_size: usize) -> Option<Vec<u8>> {
        let (_, info) = self.inodes.get(&ino)?;
        if info.mode & S_IFMT == S_IFLNK {
            let target = info.symlink_target.as_ref()?;
            let mut out = target.as_bytes().to_vec();
            if out.len() > max_size {
                out.truncate(max_size);
            }
            return Some(out);
        }
        let size = usize::try_from(info.size)
            .unwrap_or(usize::MAX)
            .min(max_size);
        if size == 0 {
            return Some(Vec::new());
        }
        let Some(blocks) = self.data.get(&ino) else {
            // Sparse file: every byte is a hole (zero).
            return Some(vec![0u8; size]);
        };
        let mut out = vec![0u8; size];
        let mut any = false;
        for (&block, data) in blocks {
            let Some(decoded) = decode_block(bytes, data) else {
                continue;
            };
            let start = (block as u64).saturating_mul(BLOCK_SIZE as u64);
            if start >= size as u64 {
                continue;
            }
            let start = start as usize;
            let take = decoded.len().min(size - start);
            out[start..start + take].copy_from_slice(&decoded[..take]);
            any = true;
        }
        any.then_some(out)
    }

    fn scan_result(&self) -> ScanResult {
        ScanResult {
            superblock: self.superblock.clone(),
            master: self.master.clone(),
            dents: self.dents(),
            inode_count: self.inode_count,
            data_node_count: self.data_node_count,
            index_node_count: self.index_node_count,
            xattr_node_count: self.xattr_node_count,
            files: self.files(),
            index_nodes: self.index_nodes.clone(),
            log: self.log.clone(),
            pad_node_count: self.pad_node_count,
            ref_node_count: self.ref_node_count,
            cs_node_count: self.cs_node_count,
            orph_node_count: self.orph_node_count,
            trun_node_count: self.trun_node_count,
            auth_node_count: self.auth_node_count,
            sig_node_count: self.sig_node_count,
            lpt: self.lpt.clone(),
            auth_hmacs: self.auth_hmacs.clone(),
        }
    }
}

/// UBIFS `UBIFS_COMPR_ZLIB` is the kernel crypto `"deflate"` algorithm, which
/// wraps raw DEFLATE without a zlib header. Some images and older fixtures
/// carry an RFC 1950 zlib stream instead; that is accepted as a fallback.
fn decode_deflate(payload: &[u8], expected: usize) -> Option<Vec<u8>> {
    if let Ok(out) = inflate::inflate_with_limit(payload, expected)
        && out.len() == expected
    {
        return Some(out);
    }
    inflate::zlib_decompress(payload).ok()
}

/// Decompress one data node payload.
fn decode_block(bytes: &[u8], data: &DataBlock) -> Option<Vec<u8>> {
    let payload = &bytes[data.offset..data.offset + data.len];
    let expected = data.size as usize;
    let out = match data.compr_type {
        COMPR_NONE => payload.to_vec(),
        COMPR_LZO => compress::decompress_lzo(payload, expected).ok()?,
        COMPR_ZLIB => decode_deflate(payload, expected)?,
        COMPR_ZSTD => compress::decompress_as(Compression::Zstd, payload, expected).ok()?,
        _ => return None,
    };
    if out.len() < expected {
        return None;
    }
    let mut out = out;
    if out.len() > expected {
        out.truncate(expected);
    }
    Some(out)
}

/// Best-effort scan for UBIFS nodes.
pub fn scan(bytes: &[u8]) -> ScanResult {
    Parsed::from_bytes(bytes).scan_result()
}

/// Extract best-effort file content for an inode by scanning data nodes.
pub fn read_inode_data(bytes: &[u8], ino: u64, max_size: usize) -> Option<Vec<u8>> {
    let parsed = Parsed::from_bytes(bytes);
    parsed.read_file(bytes, ino, max_size)
}

/// A UBIFS image parsed once, so several files can be listed and read without
/// rescanning the image each time.
pub struct Image {
    bytes: Vec<u8>,
    parsed: Parsed,
    files: Vec<FileEntry>,
}

impl Image {
    /// Parse an owned image.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let parsed = Parsed::from_bytes(&bytes);
        let files = parsed.files();
        Self {
            bytes,
            parsed,
            files,
        }
    }

    /// Parse a borrowed image into an owned copy.
    pub fn parse(bytes: &[u8]) -> Self {
        Self::from_bytes(bytes.to_vec())
    }

    /// The parsed superblock, if any.
    pub fn superblock(&self) -> Option<&Superblock> {
        self.parsed.superblock.as_ref()
    }

    /// The parsed master node, if any.
    pub fn master(&self) -> Option<&Master> {
        self.parsed.master.as_ref()
    }

    /// Directory entries found in the image.
    pub fn dents(&self) -> Vec<DentEntry> {
        self.parsed.dents()
    }

    /// Files and directories with their paths relative to the root.
    pub fn files(&self) -> &[FileEntry] {
        &self.files
    }

    /// The parsed inode, if any.
    pub fn inode(&self, ino: u64) -> Option<&InodeInfo> {
        self.parsed.inodes.get(&ino).map(|(_, info)| info)
    }

    /// Index nodes reached from the master node's root.
    pub fn index_nodes(&self) -> &[IndexNode] {
        &self.parsed.index_nodes
    }

    /// Commit-start and reference nodes from the log area.
    pub fn log(&self) -> &LogInfo {
        &self.parsed.log
    }

    /// The parsed LEB Properties Tree, if the master node names one.
    pub fn lpt(&self) -> Option<&LptInfo> {
        self.parsed.lpt.as_ref()
    }

    /// HMAC payloads of authentication nodes found in the image.
    pub fn auth_hmacs(&self) -> &[Vec<u8>] {
        &self.parsed.auth_hmacs
    }

    /// Parsed LEB Properties Tree, if the master node names one.
    pub fn lpt_info(&self) -> Option<&LptInfo> {
        self.parsed.lpt.as_ref()
    }

    /// Verify authentication hashes (root index, LPT and per-branch) when the
    /// superblock enables authentication.
    pub fn verify_authentication(&self) -> Option<AuthReport> {
        let superblock = self.parsed.superblock.as_ref()?;
        let master = self.parsed.master.as_ref()?;
        Some(verify_authentication(
            &self.bytes,
            superblock,
            master,
            &self.parsed.index_nodes,
            self.parsed.lpt.as_ref(),
        ))
    }

    /// Verify authentication nodes against the volume `key` (see
    /// [`verify_auth_nodes`]).
    pub fn verify_auth_nodes(&self, key: &[u8]) -> Option<AuthNodeReport> {
        let superblock = self.parsed.superblock.as_ref()?;
        let master = self.parsed.master.as_ref()?;
        verify_auth_nodes(&self.bytes, superblock, master, key)
    }

    /// Content of the file with inode `ino`, at most [`MAX_FILE_BYTES`].
    pub fn read_file(&self, ino: u64) -> Option<Vec<u8>> {
        self.parsed.read_file(&self.bytes, ino, MAX_FILE_BYTES)
    }

    /// Content of the file with inode `ino`, at most `max_size` bytes.
    pub fn read_file_limited(&self, ino: u64, max_size: usize) -> Option<Vec<u8>> {
        self.parsed.read_file(&self.bytes, ino, max_size)
    }

    /// Content of the file at `path` (relative to the root, no leading slash).
    pub fn read_path(&self, path: &str) -> Option<Vec<u8>> {
        let entry = self.files.iter().find(|file| file.path == path)?;
        if entry.is_dir {
            return None;
        }
        self.read_file(entry.inode)
    }
}

// ---------------------------------------------------------------------------
// LEB Properties Tree (LPT)
// ---------------------------------------------------------------------------

/// Position of the highest set bit (the kernel's `fls`): `fls(0) == 0`.
fn bits_fls(value: u32) -> usize {
    (32 - value.leading_zeros()) as usize
}

fn div_ceil_u32(value: u32, divisor: u32) -> usize {
    value.div_ceil(divisor.max(1)) as usize
}

/// Derive the LPT geometry from the superblock, mirroring the kernel's
/// `do_calc_lpt_geom`. Returns `None` for an unusable geometry.
fn lpt_geometry(superblock: &Superblock) -> Option<LptGeometry> {
    let leb_size = superblock.leb_size;
    if leb_size == 0 || superblock.lpt_lebs == 0 || superblock.max_leb_cnt == 0 {
        return None;
    }
    let main_lebs = superblock
        .leb_cnt
        .checked_sub(1 + 2 + superblock.log_lebs + superblock.lpt_lebs + superblock.orph_lebs)?;
    if main_lebs == 0 {
        return None;
    }
    let big_lpt = superblock.flags & UBIFS_FLG_BIGLPT != 0;
    let space_bits = bits_fls(leb_size).checked_sub(3)?;
    let lpt_lnum_bits = bits_fls(superblock.lpt_lebs);
    let lpt_offs_bits = bits_fls(leb_size - 1);
    let lpt_spc_bits = bits_fls(leb_size);
    let pcnt_bits = bits_fls(div_ceil_u32(superblock.max_leb_cnt, 4).saturating_sub(1) as u32);
    let lnum_bits = bits_fls(superblock.max_leb_cnt - 1);

    // Tree shape.
    let total = main_lebs
        .saturating_add(superblock.max_leb_cnt)
        .saturating_sub(superblock.leb_cnt);
    let max_pnode_cnt = div_ceil_u32(total, LPT_FANOUT as u32);
    let mut height = 1usize;
    let mut covered = LPT_FANOUT;
    while covered < max_pnode_cnt {
        height += 1;
        covered = covered.saturating_mul(LPT_FANOUT);
    }
    let pnode_count = div_ceil_u32(main_lebs, LPT_FANOUT as u32);
    let mut nnode_count = div_ceil_u32(pnode_count as u32, LPT_FANOUT as u32);
    let mut level_count = nnode_count;
    for _ in 1..height {
        level_count = div_ceil_u32(level_count as u32, LPT_FANOUT as u32);
        nnode_count = nnode_count.saturating_add(level_count);
    }

    let node_bytes = |bits: usize| bits.div_ceil(8);
    let pnode_size =
        node_bytes(16 + 4 + (big_lpt as usize * pcnt_bits) + (2 * space_bits + 1) * LPT_FANOUT);
    let nnode_size = node_bytes(
        16 + 4 + (big_lpt as usize * pcnt_bits) + (lpt_lnum_bits + lpt_offs_bits) * LPT_FANOUT,
    );
    let ltab_size = node_bytes(16 + 4 + superblock.lpt_lebs as usize * lpt_spc_bits * 2);
    let lsave_size = node_bytes(16 + 4 + lnum_bits * superblock.lsave_cnt as usize);
    let lpt_first = 3 + superblock.log_lebs;
    Some(LptGeometry {
        big_lpt,
        height,
        pnode_count,
        nnode_count,
        pnode_size,
        nnode_size,
        ltab_size,
        lsave_size,
        main_lebs,
        main_first: superblock.leb_cnt - main_lebs,
        lpt_first,
        lpt_last: lpt_first + superblock.lpt_lebs - 1,
    })
}

/// The kernel's `crc16` (reflected polynomial 0x8005) with initial value
/// `0xFFFF`, as used for LPT node CRCs.
fn crc16_kernel(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn lpt_crc_ok(node: &[u8]) -> bool {
    node.len() >= 2 && u16::from_le_bytes([node[0], node[1]]) == crc16_kernel(&node[2..])
}

/// Little-endian bit stream over an LPT node body (after its 2 CRC bytes),
/// matching the kernel's `ubifs_unpack_bits`.
struct LptBits<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> LptBits<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    fn unpack(&mut self, nrbits: u32) -> u32 {
        let mut value: u32 = 0;
        for shift in 0..nrbits {
            let at = self.bit + shift as usize;
            let byte = self.bytes.get(at / 8).copied().unwrap_or(0);
            if (byte >> (at % 8)) & 1 == 1 {
                value |= 1u32.checked_shl(shift).unwrap_or(0);
            }
        }
        self.bit += nrbits as usize;
        value
    }
}

fn lpt_bit_counts(superblock: &Superblock) -> (usize, usize, usize, usize, usize, usize) {
    // (space_bits, pcnt_bits, lpt_lnum_bits, lpt_offs_bits, lpt_spc_bits, lnum_bits)
    (
        bits_fls(superblock.leb_size).saturating_sub(3),
        bits_fls(div_ceil_u32(superblock.max_leb_cnt, 4).saturating_sub(1) as u32),
        bits_fls(superblock.lpt_lebs),
        bits_fls(superblock.leb_size.saturating_sub(1)),
        bits_fls(superblock.leb_size),
        bits_fls(superblock.max_leb_cnt.saturating_sub(1)),
    )
}

/// Parse a pnode body, returning its properties.
fn parse_pnode(node: &[u8], geometry: &LptGeometry, superblock: &Superblock) -> Vec<LptProperties> {
    let (space_bits, pcnt_bits, _, _, _, _) = lpt_bit_counts(superblock);
    let mut reader = LptBits::new(&node[2..]);
    let _ = reader.unpack(4);
    let num = if geometry.big_lpt {
        reader.unpack(pcnt_bits as u32)
    } else {
        0
    };
    let mut props = Vec::with_capacity(LPT_FANOUT);
    for index in 0..LPT_FANOUT {
        let free = reader.unpack(space_bits as u32) << 3;
        let dirty = reader.unpack(space_bits as u32) << 3;
        let is_index = reader.unpack(1) != 0;
        let lnum = if geometry.big_lpt {
            geometry.main_first + num * LPT_FANOUT as u32 + index as u32
        } else {
            // Provisional: the caller renumbers by walk sequence.
            index as u32
        };
        props.push(LptProperties {
            lnum,
            free,
            dirty,
            index: is_index,
        });
    }
    props
}

/// Parse an nnode body, returning its branches as `(lnum, offs)` pairs.
fn parse_nnode(node: &[u8], geometry: &LptGeometry, superblock: &Superblock) -> Vec<(u32, u32)> {
    let (_, pcnt_bits, lpt_lnum_bits, lpt_offs_bits, _, _) = lpt_bit_counts(superblock);
    let mut reader = LptBits::new(&node[2..]);
    let _ = reader.unpack(4);
    if geometry.big_lpt {
        let _ = reader.unpack(pcnt_bits as u32);
    }
    let mut branches = Vec::with_capacity(LPT_FANOUT);
    for _ in 0..LPT_FANOUT {
        let mut lnum = reader.unpack(lpt_lnum_bits as u32) + geometry.lpt_first;
        if lnum == geometry.lpt_last + 1 {
            lnum = 0;
        }
        let offs = reader.unpack(lpt_offs_bits as u32);
        branches.push((lnum, offs));
    }
    branches
}

fn parse_ltab(
    node: &[u8],
    geometry: &LptGeometry,
    superblock: &Superblock,
) -> Option<Vec<LptProperties>> {
    let (_, _, _, _, lpt_spc_bits, _) = lpt_bit_counts(superblock);
    let mut reader = LptBits::new(&node[2..]);
    if reader.unpack(4) != LPT_LTAB {
        return None;
    }
    let mut props = Vec::with_capacity(superblock.lpt_lebs as usize);
    for index in 0..superblock.lpt_lebs {
        let free = reader.unpack(lpt_spc_bits as u32);
        let dirty = reader.unpack(lpt_spc_bits as u32);
        if free > superblock.leb_size
            || dirty > superblock.leb_size
            || free + dirty > superblock.leb_size
        {
            return None;
        }
        props.push(LptProperties {
            lnum: geometry.lpt_first + index,
            free,
            dirty,
            index: false,
        });
    }
    Some(props)
}

fn parse_lsave(node: &[u8], superblock: &Superblock) -> Option<Vec<u32>> {
    let (_, _, _, _, _, lnum_bits) = lpt_bit_counts(superblock);
    let mut reader = LptBits::new(&node[2..]);
    if reader.unpack(4) != LPT_LSAVE {
        return None;
    }
    let mut entries = Vec::with_capacity(superblock.lsave_cnt as usize);
    for _ in 0..superblock.lsave_cnt {
        entries.push(reader.unpack(lnum_bits as u32));
    }
    Some(entries)
}

fn lpt_node_at<'a>(
    bytes: &'a [u8],
    superblock: &Superblock,
    _geometry: &LptGeometry,
    lnum: u32,
    offs: u32,
) -> Option<&'a [u8]> {
    let leb_size = superblock.leb_size as usize;
    let start = (lnum as usize)
        .saturating_mul(leb_size)
        .saturating_add(offs as usize);
    if offs as usize >= leb_size || start >= bytes.len() {
        return None;
    }
    Some(&bytes[start..])
}

fn lpt_walk(
    bytes: &[u8],
    superblock: &Superblock,
    geometry: &LptGeometry,
    lnum: u32,
    offs: u32,
    info: &mut LptInfo,
    visited: &mut BTreeSet<(u32, u32)>,
    pnode_seq: &mut usize,
    depth: usize,
) {
    if depth > geometry.height + 1 || info.nodes_seen >= MAX_LPT_NODES {
        return;
    }
    if lnum < geometry.lpt_first || lnum > geometry.lpt_last {
        return;
    }
    if !visited.insert((lnum, offs)) {
        return;
    }
    let Some(rest) = lpt_node_at(bytes, superblock, geometry, lnum, offs) else {
        info.crc_failures += 1;
        return;
    };
    if rest.len() < 3 {
        info.crc_failures += 1;
        return;
    }
    // The node type sits in the low nibble of the byte after the CRC.
    let node_type = u32::from(rest[2] & 0x0F);
    let size = match node_type {
        LPT_PNODE => geometry.pnode_size,
        LPT_NNODE => geometry.nnode_size,
        _ => {
            info.crc_failures += 1;
            return;
        }
    };
    if (offs as usize).saturating_add(size) > superblock.leb_size as usize || rest.len() < size {
        info.crc_failures += 1;
        return;
    }
    let node = &rest[..size];
    info.nodes_seen += 1;
    // Reserve this pnode's sequence slot even if its CRC fails, so later
    // pnodes keep their LEB numbering.
    let mut node_seq = 0usize;
    if node_type == LPT_PNODE {
        node_seq = *pnode_seq;
        *pnode_seq += 1;
    }
    if !lpt_crc_ok(node) {
        info.crc_failures += 1;
        return;
    }
    if node_type == LPT_PNODE {
        let mut props = parse_pnode(node, geometry, superblock);
        if !geometry.big_lpt {
            let base = geometry.main_first + (node_seq as u32) * LPT_FANOUT as u32;
            for (index, prop) in props.iter_mut().enumerate() {
                prop.lnum = base + index as u32;
            }
        }
        let main_end = geometry.main_first + geometry.main_lebs;
        props.retain(|prop| prop.lnum >= geometry.main_first && prop.lnum < main_end);
        info.properties.extend(props);
        let start = (lnum as usize) * superblock.leb_size as usize + offs as usize;
        info.pnode_locations.push((start, size));
    } else {
        let branches = parse_nnode(node, geometry, superblock);
        for (child_lnum, child_offs) in branches {
            if child_lnum != 0 {
                lpt_walk(
                    bytes,
                    superblock,
                    geometry,
                    child_lnum,
                    child_offs,
                    info,
                    visited,
                    pnode_seq,
                    depth + 1,
                );
            }
        }
    }
}

/// Parse the LPT rooted at the master node's LPT pointer, plus its ltab (and
/// lsave in the big model). Returns `None` when the geometry is unusable.
fn parse_lpt(bytes: &[u8], superblock: &Superblock, master: &Master) -> Option<LptInfo> {
    let geometry = lpt_geometry(superblock)?;
    let mut info = LptInfo {
        geometry: Some(geometry),
        root_lnum: master.lpt_lnum,
        root_offs: master.lpt_offs,
        ..LptInfo::default()
    };
    let mut visited = BTreeSet::new();
    let mut pnode_seq = 0usize;
    lpt_walk(
        bytes,
        superblock,
        &geometry,
        master.lpt_lnum,
        master.lpt_offs,
        &mut info,
        &mut visited,
        &mut pnode_seq,
        0,
    );
    // The LPT's own properties table.
    if let Some(rest) = lpt_node_at(
        bytes,
        superblock,
        &geometry,
        master.ltab_lnum,
        master.ltab_offs,
    ) {
        let size = geometry.ltab_size;
        if (master.ltab_offs as usize).saturating_add(size) <= superblock.leb_size as usize
            && rest.len() >= size
            && lpt_crc_ok(&rest[..size])
        {
            if let Some(ltab) = parse_ltab(&rest[..size], &geometry, superblock) {
                info.ltab = ltab;
            }
        } else {
            info.crc_failures += 1;
        }
    }
    // The save table (big model only).
    if geometry.big_lpt && superblock.lsave_cnt > 0 {
        if let Some(rest) = lpt_node_at(
            bytes,
            superblock,
            &geometry,
            master.lsave_lnum,
            master.lsave_offs,
        ) {
            let size = geometry.lsave_size;
            if (master.lsave_offs as usize).saturating_add(size) <= superblock.leb_size as usize
                && rest.len() >= size
                && lpt_crc_ok(&rest[..size])
            {
                if let Some(lsave) = parse_lsave(&rest[..size], superblock) {
                    info.lsave = lsave;
                }
            } else {
                info.crc_failures += 1;
            }
        }
    }
    Some(info)
}

// ---------------------------------------------------------------------------
// Authentication hash verification
// ---------------------------------------------------------------------------

/// Hash `data` with the UBIFS authentication hash algorithm named by the
/// superblock (`hash_algo` enum from `linux/hash_info.h`). Returns `None`
/// for algorithms this reader does not implement.
pub fn node_hash(hash_algo: u16, data: &[u8]) -> Option<Vec<u8>> {
    match hash_algo {
        0 => Some(HashAlgorithm::Md4.digest(data)),
        1 => Some(crate::checksums::Algorithm::Md5.raw(data)),
        2 => Some(sha1::Sha1::digest(data).to_vec()),
        3 => Some(HashAlgorithm::Ripemd160.digest(data)),
        4 => Some(sha2::Sha256::digest(data).to_vec()),
        5 => Some(sha2::Sha384::digest(data).to_vec()),
        6 => Some(sha2::Sha512::digest(data).to_vec()),
        7 => Some(sha2::Sha224::digest(data).to_vec()),
        _ => None,
    }
}

/// Outcome of checking an authenticated UBIFS image's hashes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthReport {
    /// The superblock carries the authentication flag.
    pub authenticated: bool,
    /// Digest length of the configured hash algorithm (0 when off/unknown).
    pub hash_len: usize,
    /// Master root-index hash matches the root node, when checked.
    pub root_hash_ok: Option<bool>,
    /// Master LPT hash matches the walked pnodes, when checked.
    pub lpt_hash_ok: Option<bool>,
    /// Index branches carrying a hash that were checked.
    pub branches_checked: usize,
    /// Of those, how many matched.
    pub branches_ok: usize,
    /// Signature nodes checked against the authentication root hash.
    pub sig_nodes_checked: usize,
    /// Of those, how many verified.
    pub sig_nodes_ok: usize,
    /// Of those, how many failed verification or did not parse.
    pub sig_nodes_failed: usize,
}

fn node_bytes_at<'a>(
    bytes: &'a [u8],
    superblock: &Superblock,
    lnum: u32,
    offs: u32,
    len: u32,
) -> Option<&'a [u8]> {
    let leb_size = superblock.leb_size as usize;
    let start = (lnum as usize)
        .saturating_mul(leb_size)
        .saturating_add(offs as usize);
    let end = start.saturating_add(len as usize);
    if end > bytes.len() || (len as usize) > leb_size {
        return None;
    }
    bytes.get(start..end)
}

/// Verify the keyless authentication hashes of an image: the master node's
/// root-index hash, the LPT hash over the packed pnodes in walk order, every
/// per-branch index hash, and every signature node's PKCS#7 over the stored
/// authentication root hash when authentication is on (see
/// [`verify_pkcs7_signature`]). HMAC authentication nodes are verified
/// separately by [`verify_auth_nodes`] with the volume key.
pub fn verify_authentication(
    bytes: &[u8],
    superblock: &Superblock,
    master: &Master,
    index_nodes: &[IndexNode],
    lpt: Option<&LptInfo>,
) -> AuthReport {
    let authenticated = superblock.flags & UBIFS_FLG_AUTHENTICATION != 0;
    let hash_len = index_hash_len(superblock);
    let mut report = AuthReport {
        authenticated,
        hash_len,
        ..AuthReport::default()
    };
    if !authenticated || hash_len == 0 {
        return report;
    }
    let hash_of = |data: &[u8]| node_hash(superblock.hash_algo, data);
    // Root index hash from the master node.
    if master.root_len > 0 {
        if let Some(root) = node_bytes_at(
            bytes,
            superblock,
            master.root_lnum,
            master.root_offs,
            master.root_len,
        ) {
            report.root_hash_ok =
                hash_of(root).map(|calc| calc[..] == master.hash_root_idx[..hash_len]);
        }
    }
    // Per-branch index hashes.
    for node in index_nodes {
        for branch in &node.branches {
            if branch.hash.len() != hash_len {
                continue;
            }
            report.branches_checked += 1;
            if let Some(target) =
                node_bytes_at(bytes, superblock, branch.lnum, branch.offs, branch.len)
            {
                let calc = hash_of(target).unwrap_or_default();
                if calc[..] == branch.hash[..] {
                    report.branches_ok += 1;
                }
            }
        }
    }
    // LPT hash over the packed pnodes in walk order.
    if let Some(lpt) = lpt {
        if !lpt.pnode_locations.is_empty() {
            let mut concat: Vec<u8> = Vec::new();
            let mut complete = true;
            for &(offset, len) in &lpt.pnode_locations {
                match bytes.get(offset..offset.saturating_add(len)) {
                    Some(slice) => concat.extend_from_slice(slice),
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                report.lpt_hash_ok =
                    hash_of(&concat).map(|calc| calc[..] == master.hash_lpt[..hash_len]);
            }
        }
    }
    verify_signature_nodes(bytes, &master.hash_root_idx[..hash_len], &mut report);
    report
}

/// HMAC of `data` under `key` with the UBIFS authentication hash algorithm
/// (`hash_algo` enum from `linux/hash_info.h`), as used for authentication
/// nodes. Returns `None` for algorithms this reader does not implement.
pub fn auth_hmac(hash_algo: u16, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let block_size = match hash_algo {
        0 | 1 | 2 | 3 | 4 | 7 => 64,
        5 | 6 => 128,
        _ => return None,
    };
    let mut key_block = if key.len() > block_size {
        node_hash(hash_algo, key).unwrap_or_default()
    } else {
        key.to_vec()
    };
    key_block.resize(block_size, 0);
    let mut inner: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_hash = node_hash(hash_algo, &inner).unwrap_or_default();
    let mut outer: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x5C).collect();
    outer.extend_from_slice(&inner_hash);
    node_hash(hash_algo, &outer)
}

/// Outcome of verifying authentication nodes against a volume key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthNodeReport {
    /// Buds replayed from the log area.
    pub buds_processed: usize,
    /// Authentication nodes checked.
    pub checked: usize,
    /// Authentication nodes whose HMAC matched.
    pub ok: usize,
    /// Non-authentication nodes after the last authentication node (the
    /// kernel tolerates these only on the last bud, e.g. after a powercut).
    pub unauthenticated_tail: usize,
}

/// Greatest hash-input size accumulated while verifying auth nodes.
const MAX_AUTH_HASH_INPUT: usize = 256 * 1024 * 1024;

/// Verify authentication nodes the way kernel replay does: start from each
/// commit-start node's hash, fold in each log reference node, then scan the
/// bud's nodes in order, updating the running hash with every non-auth node
/// and checking each authentication node's HMAC over the current hash.
/// Returns `None` when authentication is off, the hash algorithm is unknown,
/// or the accumulated input exceeds the safety cap.
pub fn verify_auth_nodes(
    bytes: &[u8],
    superblock: &Superblock,
    master: &Master,
    key: &[u8],
) -> Option<AuthNodeReport> {
    if superblock.flags & UBIFS_FLG_AUTHENTICATION == 0 {
        return None;
    }
    let hash_len = index_hash_len(superblock);
    if hash_len == 0 {
        return None;
    }
    let leb_size = superblock.leb_size as usize;
    if leb_size < CH_SIZE {
        return None;
    }
    let mut report = AuthNodeReport::default();
    let mut hash_input: Vec<u8> = Vec::new();
    let mut since_auth = 0usize;
    let log_lebs = (superblock.log_lebs as usize).min(MAX_LOG_LEBS);
    for index in 0..log_lebs {
        let lnum = master.log_lnum.saturating_add(index as u32);
        let base = (lnum as usize).saturating_mul(leb_size);
        if base >= bytes.len() {
            break;
        }
        let end = base.saturating_add(leb_size).min(bytes.len());
        let mut at = base;
        while at + CH_SIZE <= end {
            let Some(ch) = parse_ch(bytes, at) else { break };
            if at.saturating_add(ch.len) > end {
                break;
            }
            let raw = &bytes[at..at + ch.len];
            match ch.node_type {
                CS_NODE => {
                    // A commit start resets the running hash.
                    hash_input.clear();
                    hash_input.extend_from_slice(raw);
                    since_auth = 0;
                }
                REF_NODE if ch.len >= CH_SIZE + 12 => {
                    if hash_input.len().saturating_add(raw.len()) > MAX_AUTH_HASH_INPUT {
                        return None;
                    }
                    hash_input.extend_from_slice(raw);
                    let bud_lnum = get_u32(bytes, at + CH_SIZE);
                    let bud_offs = get_u32(bytes, at + CH_SIZE + 4);
                    report.buds_processed += 1;
                    verify_bud(
                        bytes,
                        superblock,
                        hash_len,
                        bud_lnum,
                        bud_offs,
                        key,
                        &mut hash_input,
                        &mut report,
                        &mut since_auth,
                    );
                }
                _ => {}
            }
            at = next_node_offset(bytes, at, &ch, end);
        }
    }
    report.unauthenticated_tail = since_auth;
    Some(report)
}

#[allow(clippy::too_many_arguments)]
fn verify_bud(
    bytes: &[u8],
    superblock: &Superblock,
    hash_len: usize,
    bud_lnum: u32,
    bud_offs: u32,
    key: &[u8],
    hash_input: &mut Vec<u8>,
    report: &mut AuthNodeReport,
    since_auth: &mut usize,
) {
    let leb_size = superblock.leb_size as usize;
    let base = (bud_lnum as usize).saturating_mul(leb_size);
    let end = base.saturating_add(leb_size).min(bytes.len());
    let mut at = base.saturating_add(bud_offs as usize);
    while at + CH_SIZE <= end {
        let Some(ch) = parse_ch(bytes, at) else { break };
        if at.saturating_add(ch.len) > end {
            break;
        }
        if ch.node_type == AUTH_NODE {
            report.checked += 1;
            let stored = &bytes[at + CH_SIZE..at + ch.len];
            let expected = node_hash(superblock.hash_algo, hash_input)
                .and_then(|hash| auth_hmac(superblock.hash_algo, key, &hash))
                .unwrap_or_default();
            if expected.len() >= hash_len
                && stored.len() >= hash_len
                && stored[..hash_len] == expected[..hash_len]
            {
                report.ok += 1;
            }
            *since_auth = 0;
        } else {
            if hash_input.len().saturating_add(ch.len) > MAX_AUTH_HASH_INPUT {
                return;
            }
            hash_input.extend_from_slice(&bytes[at..at + ch.len]);
            *since_auth += 1;
        }
        at = next_node_offset(bytes, at, &ch, end);
    }
}

// ---------------------------------------------------------------------------
// Signature nodes: PKCS#7/CMS SignedData over the authentication root hash
// ---------------------------------------------------------------------------
//
// The DER walking and RSA PKCS#1 v1.5 verification below follow the
// Authenticode verification in `pe.rs` (the tree's other PKCS#7 code);
// that code is module-private, so the pieces this reader needs are adapted
// here with `sig_` names rather than widening `pe.rs`.

/// Most signature nodes checked from one image.
const MAX_SIG_NODES: usize = 1024;
/// Most certificates taken from one SignedData.
const MAX_SIG_CERTIFICATES: usize = 32;
/// Most signer infos taken from one SignedData.
const MAX_SIG_SIGNERS: usize = 32;
/// Largest RSA modulus or RSA signature accepted, in bytes (4096-bit RSA).
const MAX_SIG_RSA_BYTES: usize = 512;
/// Largest message digest accepted, in bytes (SHA-512).
const MAX_SIG_DIGEST_BYTES: usize = 64;

/// Verify a PKCS#7/CMS SignedData blob (the payload of a UBIFS signature
/// node) over `expected_content`: the encapsulated content must equal
/// `expected_content`, every signer info's digest must match the content
/// (or the signed attributes must carry that digest), and every signature
/// must verify with the RSA public key of the embedded certificate matching
/// the signer. Returns `None` when the blob does not parse as a SignedData,
/// `Some(true)` or `Some(false)` for the verification outcome otherwise.
pub fn verify_pkcs7_signature(pkcs7: &[u8], expected_content: &[u8]) -> Option<bool> {
    let parsed = parse_sig_signed_data(pkcs7)?;
    Some(parsed.verifies(expected_content))
}

/// Check every signature node in `bytes` against `root_hash`.
fn verify_signature_nodes(bytes: &[u8], root_hash: &[u8], report: &mut AuthReport) {
    let mut at = 0usize;
    let mut seen = 0usize;
    while at + CH_SIZE <= bytes.len() && seen < MAX_SCAN_NODES {
        let Some(relative) = bytes[at..].iter().position(|&b| b == NODE_MAGIC[0]) else {
            break;
        };
        at += relative;
        if at + CH_SIZE > bytes.len() {
            break;
        }
        if bytes[at..at + 4] != NODE_MAGIC {
            at += 1;
            continue;
        }
        let Some(ch) = parse_ch(bytes, at) else {
            at += 1;
            continue;
        };
        seen += 1;
        if ch.node_type == SIG_NODE {
            if report.sig_nodes_checked >= MAX_SIG_NODES {
                break;
            }
            report.sig_nodes_checked += 1;
            if verify_pkcs7_signature(&bytes[at + CH_SIZE..at + ch.len], root_hash) == Some(true) {
                report.sig_nodes_ok += 1;
            } else {
                report.sig_nodes_failed += 1;
            }
        }
        at = next_node_offset(bytes, at, &ch, bytes.len());
    }
}

/// One DER element: its tag and value bytes.
#[derive(Clone, Copy)]
struct SigDerElement<'a> {
    tag: u8,
    value: &'a [u8],
}

impl<'a> SigDerElement<'a> {
    fn children(&self) -> SigDerIter<'a> {
        SigDerIter {
            data: self.value,
            pos: 0,
        }
    }
}

/// Iterates the DER elements that fill a slice.
struct SigDerIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for SigDerIter<'a> {
    type Item = SigDerElement<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (element, next) = sig_der_element(self.data, self.pos)?;
        self.pos = next;
        Some(element)
    }
}

/// Read one DER element at `offset`, with its end offset.
fn sig_der_element(data: &[u8], offset: usize) -> Option<(SigDerElement<'_>, usize)> {
    let tag = *data.get(offset)?;
    let first = *data.get(offset.checked_add(1)?)? as usize;
    let (length, length_bytes) = if first & 0x80 == 0 {
        (first, 1)
    } else {
        let count = first & 0x7F;
        if count == 0 || count > 4 {
            return None;
        }
        let mut length = 0usize;
        for index in 0..count {
            length = length
                .checked_mul(256)?
                .checked_add(*data.get(offset + 2 + index)? as usize)?;
        }
        (length, 1 + count)
    };
    let start = offset.checked_add(1)?.checked_add(length_bytes)?;
    let end = start.checked_add(length)?;
    let value = data.get(start..end)?;
    Some((SigDerElement { tag, value }, end))
}

fn sig_der_child<'a>(element: &SigDerElement<'a>, index: usize) -> Option<SigDerElement<'a>> {
    element.children().nth(index)
}

/// Decode an OBJECT IDENTIFIER value into dotted form.
fn sig_der_oid(value: &[u8]) -> Option<String> {
    let (&first, rest) = value.split_first()?;
    let first_component = (first / 40).min(2);
    let mut parts = vec![
        u64::from(first_component),
        u64::from(first - first_component * 40),
    ];
    let mut current: u64 = 0;
    let mut pending = false;
    for &byte in rest {
        current = current
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7F))?;
        pending = byte & 0x80 != 0;
        if !pending {
            if parts.len() >= 64 {
                return None;
            }
            parts.push(current);
            current = 0;
        }
    }
    if pending {
        return None;
    }
    Some(
        parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// The dotted OID of an AlgorithmIdentifier's contents.
fn sig_algorithm_oid(value: &[u8]) -> Option<String> {
    let oid_element = SigDerIter {
        data: value,
        pos: 0,
    }
    .next()?;
    if oid_element.tag != 0x06 {
        return None;
    }
    sig_der_oid(oid_element.value)
}

/// Re-encode an element's tag and value as canonical DER.
fn sig_der_encode(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(value.len() + 6);
    encoded.push(tag);
    let length = value.len();
    if length < 0x80 {
        encoded.push(length as u8);
    } else {
        let bytes = (length as u64).to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        encoded.push(0x80 | (bytes.len() - first) as u8);
        encoded.extend_from_slice(&bytes[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

/// Digest `data` with the algorithm named by a PKCS#7 digest OID.
fn pkcs7_digest(oid: &str, data: &[u8]) -> Option<Vec<u8>> {
    match oid {
        "1.2.840.113549.2.5" => Some(crate::checksums::Algorithm::Md5.raw(data)),
        "1.3.14.3.2.26" => Some(sha1::Sha1::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.4" => Some(sha2::Sha224::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.1" => Some(sha2::Sha256::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.2" => Some(sha2::Sha384::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.3" => Some(sha2::Sha512::digest(data).to_vec()),
        _ => None,
    }
}

/// One X.509 certificate embedded in a SignedData, with the fields signer
/// matching and RSA verification need.
struct SigCertificate {
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject_key_identifier: Option<Vec<u8>>,
    rsa_key: Option<SigRsaPublicKey>,
}

/// One SignerInfo of a SignedData, with its verification fields.
#[derive(Default)]
struct SigSigner {
    issuer: Option<Vec<u8>>,
    serial: Option<Vec<u8>>,
    subject_key_identifier: Option<Vec<u8>>,
    digest_algorithm_oid: Option<String>,
    /// The authenticated attributes re-tagged as a SET, the form the
    /// signature hashes.
    signed_attributes: Option<Vec<u8>>,
    message_digest: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
}

/// The parsed pieces of one PKCS#7 SignedData.
struct SigSignedData<'a> {
    content: Option<&'a [u8]>,
    certificates: Vec<SigCertificate>,
    signers: Vec<SigSigner>,
}

impl SigSignedData<'_> {
    /// Whether the encapsulated content is `expected` and every signer
    /// verifies over it.
    fn verifies(&self, expected: &[u8]) -> bool {
        let Some(content) = self.content else {
            return false;
        };
        if content != expected {
            return false;
        }
        !self.signers.is_empty()
            && self
                .signers
                .iter()
                .all(|signer| self.signer_verifies(signer, content))
    }

    /// The embedded certificate matching `signer` by issuer and serial, or
    /// by subject key identifier. No match, no verification.
    fn signer_certificate(&self, signer: &SigSigner) -> Option<&SigCertificate> {
        if let (Some(issuer), Some(serial)) = (&signer.issuer, &signer.serial)
            && let Some(certificate) = self
                .certificates
                .iter()
                .find(|certificate| &certificate.issuer == issuer && &certificate.serial == serial)
        {
            return Some(certificate);
        }
        if let Some(identifier) = &signer.subject_key_identifier
            && let Some(certificate) = self
                .certificates
                .iter()
                .find(|certificate| certificate.subject_key_identifier.as_ref() == Some(identifier))
        {
            return Some(certificate);
        }
        None
    }

    /// Whether `signer`'s signature verifies over `content` (or over its
    /// signed attributes, which must carry the digest of `content`).
    fn signer_verifies(&self, signer: &SigSigner, content: &[u8]) -> bool {
        let Some(key) = self
            .signer_certificate(signer)
            .and_then(|certificate| certificate.rsa_key.as_ref())
        else {
            return false;
        };
        let Some(signature) = signer.signature.as_deref() else {
            return false;
        };
        let Some(oid) = signer.digest_algorithm_oid.as_deref() else {
            return false;
        };
        if let Some(attributes) = &signer.signed_attributes {
            let Some(message_digest) = signer.message_digest.as_deref() else {
                return false;
            };
            if pkcs7_digest(oid, content).as_deref() != Some(message_digest) {
                return false;
            }
            let attributes_digest = pkcs7_digest(oid, attributes).unwrap_or_default();
            sig_rsa_pkcs1_verify(key, signature, oid, &attributes_digest)
        } else {
            let content_digest = pkcs7_digest(oid, content).unwrap_or_default();
            sig_rsa_pkcs1_verify(key, signature, oid, &content_digest)
        }
    }
}

/// Parse the parts of a PKCS#7 SignedData blob that verification needs.
/// Every offset and length is checked by the DER walker.
fn parse_sig_signed_data(blob: &[u8]) -> Option<SigSignedData<'_>> {
    let (content_info, _) = sig_der_element(blob, 0)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let content_type = sig_der_child(&content_info, 0)?;
    if sig_der_oid(content_type.value).as_deref() != Some("1.2.840.113549.1.7.2") {
        return None;
    }
    let explicit = sig_der_child(&content_info, 1)?;
    if explicit.tag != 0xA0 {
        return None;
    }
    let signed_data = sig_der_child(&explicit, 0)?;
    if signed_data.tag != 0x30 {
        return None;
    }

    let mut parsed = SigSignedData {
        content: None,
        certificates: Vec::new(),
        signers: Vec::new(),
    };
    if let Some(encapsulated) = sig_der_child(&signed_data, 2)
        && let Some(explicit_content) = sig_der_child(&encapsulated, 1)
        && explicit_content.tag == 0xA0
        && let Some(content) = sig_der_child(&explicit_content, 0)
        && content.tag == 0x04
    {
        parsed.content = Some(content.value);
    }

    // Certificates come in a [0] element, signer infos in the final SET.
    for child in signed_data.children().skip(3) {
        if child.tag == 0xA0 {
            for certificate in child.children() {
                if parsed.certificates.len() >= MAX_SIG_CERTIFICATES {
                    break;
                }
                if let Some(certificate) = parse_sig_certificate(&certificate) {
                    parsed.certificates.push(certificate);
                }
            }
        } else if child.tag == 0x31 {
            for signer in child.children() {
                if parsed.signers.len() >= MAX_SIG_SIGNERS {
                    break;
                }
                if let Some(signer) = parse_sig_signer(&signer) {
                    parsed.signers.push(signer);
                }
            }
        }
    }
    Some(parsed)
}

/// Parse an embedded X.509 certificate's identifier and RSA public key.
fn parse_sig_certificate(element: &SigDerElement<'_>) -> Option<SigCertificate> {
    if element.tag != 0x30 {
        return None;
    }
    let tbs = sig_der_child(element, 0)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let first = sig_der_child(&tbs, 0)?;
    let index = if first.tag == 0xA0 { 1 } else { 0 };
    let serial = sig_der_child(&tbs, index)?;
    if serial.tag != 0x02 {
        return None;
    }
    let issuer = sig_der_child(&tbs, index + 2)?;
    let rsa_key = sig_der_child(&tbs, index + 5).and_then(|spki| parse_sig_rsa_public_key(&spki));
    Some(SigCertificate {
        issuer: issuer.value.to_vec(),
        serial: serial.value.to_vec(),
        subject_key_identifier: parse_sig_subject_key_identifier(&tbs, index + 6),
        rsa_key,
    })
}

/// Parse one SignerInfo's identifier, digest algorithm, signed attributes
/// and signature.
fn parse_sig_signer(element: &SigDerElement<'_>) -> Option<SigSigner> {
    if element.tag != 0x30 {
        return None;
    }
    let mut signer = SigSigner::default();
    match sig_der_child(element, 1) {
        Some(identifier) if identifier.tag == 0x30 => {
            if let Some(issuer) = sig_der_child(&identifier, 0) {
                signer.issuer = Some(issuer.value.to_vec());
            }
            if let Some(serial) = sig_der_child(&identifier, 1) {
                signer.serial = Some(serial.value.iter().copied().take(64).collect());
            }
        }
        Some(identifier) if identifier.tag == 0x80 => {
            signer.subject_key_identifier =
                Some(identifier.value.iter().copied().take(64).collect());
        }
        _ => {}
    }
    if let Some(digest) = sig_der_child(element, 2) {
        signer.digest_algorithm_oid = sig_algorithm_oid(digest.value);
    }
    let mut index = 3;
    let mut next = sig_der_child(element, index)?;
    if next.tag == 0xA0 {
        signer.signed_attributes = Some(sig_der_encode(0x31, next.value));
        for attribute in next.children() {
            let Some(kind) = sig_der_child(&attribute, 0) else {
                continue;
            };
            if sig_der_oid(kind.value).as_deref() != Some("1.2.840.113549.1.9.4") {
                continue;
            }
            let Some(values) = sig_der_child(&attribute, 1) else {
                continue;
            };
            if let Some(value) = values.children().next()
                && value.tag == 0x04
                && value.value.len() <= MAX_SIG_DIGEST_BYTES
            {
                signer.message_digest = Some(value.value.to_vec());
            }
            break;
        }
        index += 1;
        next = sig_der_child(element, index)?;
    }
    if next.tag != 0x30 {
        return None;
    }
    if let Some(signature) = sig_der_child(element, index + 1)
        && signature.tag == 0x04
        && signature.value.len() <= MAX_SIG_RSA_BYTES
    {
        signer.signature = Some(signature.value.to_vec());
    }
    Some(signer)
}

/// The subjectKeyIdentifier extension of a TBSCertificate, when present.
fn parse_sig_subject_key_identifier(tbs: &SigDerElement<'_>, start: usize) -> Option<Vec<u8>> {
    let extensions = tbs.children().skip(start).find(|child| child.tag == 0xA3)?;
    let sequence = sig_der_child(&extensions, 0)?;
    for extension in sequence.children() {
        let Some(oid) = sig_der_child(&extension, 0) else {
            continue;
        };
        if sig_der_oid(oid.value).as_deref() != Some("2.5.29.14") {
            continue;
        }
        let mut value = sig_der_child(&extension, 1)?;
        if value.tag == 0x01 {
            value = sig_der_child(&extension, 2)?;
        }
        if value.tag != 0x04 {
            return None;
        }
        let (identifier, _) = sig_der_element(value.value, 0)?;
        if identifier.tag != 0x04 {
            return None;
        }
        return Some(identifier.value.iter().copied().take(64).collect());
    }
    None
}

/// Strip the DER INTEGER sign padding, rejecting a negative value.
fn sig_positive_integer(value: &[u8]) -> Option<&[u8]> {
    if value.first()? & 0x80 != 0 {
        return None;
    }
    let start = value.iter().position(|byte| *byte != 0)?;
    Some(&value[start..])
}

/// An RSA public key from a signer certificate.
struct SigRsaPublicKey {
    /// Little-endian 64-bit limbs of the modulus.
    modulus: Vec<u64>,
    /// Little-endian 64-bit limbs of the public exponent.
    exponent: Vec<u64>,
    /// The modulus length in bytes.
    modulus_len: usize,
}

/// The RSA public key of a SubjectPublicKeyInfo, when it holds one.
/// Non-RSA keys (for example ECDSA) yield `None`.
fn parse_sig_rsa_public_key(spki: &SigDerElement<'_>) -> Option<SigRsaPublicKey> {
    if spki.tag != 0x30 {
        return None;
    }
    let algorithm = sig_der_child(spki, 0)?;
    if sig_algorithm_oid(algorithm.value).as_deref() != Some("1.2.840.113549.1.1.1") {
        return None;
    }
    let bit_string = sig_der_child(spki, 1)?;
    if bit_string.tag != 0x03 || bit_string.value.first() != Some(&0) {
        return None;
    }
    let (key, _) = sig_der_element(bit_string.value, 1)?;
    if key.tag != 0x30 {
        return None;
    }
    let modulus = sig_der_child(&key, 0)?;
    let exponent = sig_der_child(&key, 1)?;
    if modulus.tag != 0x02 || exponent.tag != 0x02 {
        return None;
    }
    let modulus = sig_positive_integer(modulus.value)?;
    let exponent = sig_positive_integer(exponent.value)?;
    if modulus.len() > MAX_SIG_RSA_BYTES {
        return None;
    }
    let modulus = sig_limbs_from_be_bytes(modulus);
    let exponent = sig_limbs_from_be_bytes(exponent);
    let modulus_bits = sig_bit_length(&modulus);
    if modulus_bits < 512 || modulus.first().is_none_or(|limb| limb & 1 == 0) {
        return None;
    }
    if exponent.is_empty()
        || exponent[0] & 1 == 0
        || (exponent.len() == 1 && exponent[0] == 1)
        || exponent.len() > modulus.len()
        || sig_bit_length(&exponent) > modulus_bits
        || sig_compare_limbs(&exponent, &modulus) != Ordering::Less
    {
        return None;
    }
    Some(SigRsaPublicKey {
        modulus,
        exponent,
        modulus_len: modulus_bits.div_ceil(8),
    })
}

/// Verify an RSA PKCS#1 v1.5 signature over `digest`, made with `oid`.
fn sig_rsa_pkcs1_verify(key: &SigRsaPublicKey, signature: &[u8], oid: &str, digest: &[u8]) -> bool {
    if signature.len() != key.modulus_len {
        return false;
    }
    let value = sig_limbs_from_be_bytes(signature);
    if sig_compare_limbs(&value, &key.modulus) != Ordering::Less {
        return false;
    }
    let Some(montgomery) = SigMontgomery::new(key.modulus.clone()) else {
        return false;
    };
    let message = montgomery.pow(&value, &key.exponent);
    let encoded = sig_limbs_to_be_bytes(&message, key.modulus_len);
    if encoded.len() != key.modulus_len || encoded.first() != Some(&0) || encoded.get(1) != Some(&1)
    {
        return false;
    }
    let mut index = 2;
    while encoded.get(index) == Some(&0xFF) {
        index += 1;
    }
    if index < 10 || encoded.get(index) != Some(&0) {
        return false;
    }
    let Some((digest_info, end)) = sig_der_element(&encoded, index + 1) else {
        return false;
    };
    if end != encoded.len() || digest_info.tag != 0x30 {
        return false;
    }
    let Some(algorithm) = sig_der_child(&digest_info, 0) else {
        return false;
    };
    if sig_algorithm_oid(algorithm.value).as_deref() != Some(oid) {
        return false;
    }
    let Some(signed) = sig_der_child(&digest_info, 1) else {
        return false;
    };
    signed.tag == 0x04 && signed.value == digest
}

/// Montgomery arithmetic modulo an odd modulus, over little-endian 64-bit
/// limbs: `mul` computes `a * b * R^-1 mod n` for `R = 2^(64 * limbs)`.
struct SigMontgomery {
    modulus: Vec<u64>,
    /// `-n^-1 mod 2^64`.
    inverse: u64,
}

impl SigMontgomery {
    fn new(modulus: Vec<u64>) -> Option<Self> {
        let lowest = *modulus.first()?;
        if lowest & 1 == 0 || modulus.len() > MAX_SIG_RSA_BYTES / 8 {
            return None;
        }
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(lowest.wrapping_mul(inverse)));
        }
        Some(Self {
            modulus,
            inverse: inverse.wrapping_neg(),
        })
    }

    fn length(&self) -> usize {
        self.modulus.len()
    }

    /// `R^2 mod n`, by doubling one bit at a time.
    fn r2(&self) -> Vec<u64> {
        let mut value = vec![0u64; self.length()];
        value[0] = 1;
        for _ in 0..128 * self.length() {
            let mut doubled = value.clone();
            sig_add_limbs(&mut doubled, &value);
            if sig_compare_limbs(&doubled, &self.modulus) != Ordering::Less {
                sig_sub_limbs(&mut doubled, &self.modulus);
                sig_normalize_limbs(&mut doubled);
            }
            value = doubled;
        }
        value
    }

    /// Coarsely integrated operand scanning (CIOS) Montgomery product.
    fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let modulus = &self.modulus;
        let length = modulus.len();
        let mut accumulator = vec![0u64; length + 2];
        for index in 0..length {
            let factor = b.get(index).copied().unwrap_or(0);
            let mut carry = 0u128;
            for (position, word) in accumulator[..length].iter_mut().enumerate() {
                let limb = a.get(position).copied().unwrap_or(0);
                let sum = *word as u128 + (limb as u128) * (factor as u128) + carry;
                *word = sum as u64;
                carry = sum >> 64;
            }
            let sum = accumulator[length] as u128 + carry;
            accumulator[length] = sum as u64;
            accumulator[length + 1] = (sum >> 64) as u64;

            let multiplier = accumulator[0].wrapping_mul(self.inverse);
            let sum = accumulator[0] as u128 + (multiplier as u128) * (modulus[0] as u128);
            let mut carry = sum >> 64;
            for position in 1..length {
                let sum = accumulator[position] as u128
                    + (multiplier as u128) * (modulus[position] as u128)
                    + carry;
                accumulator[position - 1] = sum as u64;
                carry = sum >> 64;
            }
            let sum = accumulator[length] as u128 + carry;
            accumulator[length - 1] = sum as u64;
            accumulator[length] = accumulator[length + 1] + (sum >> 64) as u64;
        }
        let mut result = accumulator[..=length].to_vec();
        if sig_compare_limbs(&result, modulus) != Ordering::Less {
            sig_sub_limbs(&mut result, modulus);
            sig_normalize_limbs(&mut result);
        }
        result.truncate(length);
        result
    }

    /// `base^exponent mod n`; `base` must be below the modulus.
    fn pow(&self, base: &[u64], exponent: &[u64]) -> Vec<u64> {
        let length = self.length();
        let r2 = self.r2();
        let mut one = vec![0u64; length];
        one[0] = 1;
        let base = self.mul(&sig_pad_limbs(base, length), &r2);
        let mut accumulator = self.mul(&one, &r2);
        for bit in (0..sig_bit_length(exponent)).rev() {
            accumulator = self.mul(&accumulator, &accumulator);
            if sig_bit_set(exponent, bit) {
                accumulator = self.mul(&accumulator, &base);
            }
        }
        self.mul(&accumulator, &one)
    }
}

/// `left += right`, growing `left` by a limb on carry.
fn sig_add_limbs(left: &mut Vec<u64>, right: &[u64]) {
    let length = left.len().max(right.len());
    left.resize(length, 0);
    let mut carry = 0u64;
    for index in 0..length {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (sum, first) = left[index].overflowing_add(rhs);
        let (sum, second) = sum.overflowing_add(carry);
        left[index] = sum;
        carry = u64::from(first) + u64::from(second);
    }
    if carry != 0 {
        left.push(carry);
    }
}

/// `left -= right`; the caller has checked that `left >= right`.
fn sig_sub_limbs(left: &mut [u64], right: &[u64]) {
    let mut borrow = 0u64;
    for (index, limb) in left.iter_mut().enumerate() {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (difference, first) = limb.overflowing_sub(rhs);
        let (difference, second) = difference.overflowing_sub(borrow);
        *limb = difference;
        borrow = u64::from(first) + u64::from(second);
    }
    debug_assert_eq!(borrow, 0);
}

/// Drop high zero limbs.
fn sig_normalize_limbs(limbs: &mut Vec<u64>) {
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
}

/// Compare two limb slices by value.
fn sig_compare_limbs(left: &[u64], right: &[u64]) -> Ordering {
    let left_length = left
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    let right_length = right
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |index| index + 1);
    match left_length.cmp(&right_length) {
        Ordering::Equal => left[..left_length]
            .iter()
            .rev()
            .cmp(right[..right_length].iter().rev()),
        other => other,
    }
}

/// The bit length of a limb slice.
fn sig_bit_length(limbs: &[u64]) -> usize {
    match limbs.iter().rposition(|limb| *limb != 0) {
        Some(index) => index * 64 + (64 - limbs[index].leading_zeros() as usize),
        None => 0,
    }
}

/// Whether bit `index` is set.
fn sig_bit_set(limbs: &[u64], index: usize) -> bool {
    limbs
        .get(index / 64)
        .is_some_and(|limb| (limb >> (index % 64)) & 1 != 0)
}

/// Big-endian bytes to little-endian 64-bit limbs without high zero limbs.
fn sig_limbs_from_be_bytes(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
    for chunk in bytes.rchunks(8) {
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        limbs.push(value);
    }
    sig_normalize_limbs(&mut limbs);
    limbs
}

/// Big-endian bytes of `length` bytes, left-padded with zeros.
fn sig_limbs_to_be_bytes(limbs: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(limbs.len() * 8);
    for limb in limbs.iter().rev() {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    let bytes = &bytes[first..];
    if bytes.len() > length {
        return bytes.to_vec();
    }
    let mut padded = vec![0u8; length - bytes.len()];
    padded.extend_from_slice(bytes);
    padded
}

/// `limbs` as exactly `length` limbs.
fn sig_pad_limbs(limbs: &[u64], length: usize) -> Vec<u64> {
    let mut padded = vec![0u64; length];
    let copy = limbs.len().min(length);
    padded[..copy].copy_from_slice(&limbs[..copy]);
    padded
}

fn get_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn get_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn get_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

fn crc32(data: &[u8]) -> u32 {
    !crc32fast::hash(data)
}
