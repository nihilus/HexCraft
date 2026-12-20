//! JFFS2 reader.
//!
//! JFFS2 is the log-structured filesystem OpenWrt and other embedded systems
//! use on raw NOR and NAND flash. Every change appends a node to the free
//! space of an erase block, so the current state is replayed from the node
//! versions: [`Jffs2::parse`] scans the image for nodes, verifies their CRCs
//! and replays dirents and inode fragments into a directory tree.
//!
//! Multi-byte fields are stored in the byte order of the machine that wrote
//! the image. The magic `0x1985` identifies it: `19 85` is big-endian, `85 19`
//! little-endian. Both are accepted, per node.
//!
//! # Erase block size
//!
//! [`Jffs2::parse`] takes the erase block size as a parameter when the caller
//! knows it. Otherwise it is inferred from the cleanmarker nodes, which the
//! writer places at the start of each erase block it uses: every distance
//! between two cleanmarkers is a multiple of the erase block size, so the
//! largest power of two dividing all of them (at least 4 KiB) is a safe
//! candidate, possibly a multiple of the real size when whole blocks were
//! skipped. Without two cleanmarkers it falls back to 64 KiB with a warning.
//!
//! # Compression
//!
//! Inode data is stored with NONE, ZERO (a run of zeros) or ZLIB compression,
//! the last decoded through [`crate::inflate`]. Every other compressor
//! (RTIME, RUBIN, LZO, LZMA, ...) is reported in [`Jffs2::warnings`] and its
//! fragment is left out rather than returned as garbage.
//!
//! # Extended attributes and summaries
//!
//! XATTR nodes hold attribute datums keyed by an xid; XREF nodes link a datum
//! to an inode. The highest datum version wins, the live XREF with the
//! highest sequence number per `(ino, xid)` wins, and a delete-marked XREF
//! (`xseqno` bit 0) withdraws the attribute. Effective attributes are
//! exposed on [`Entry::xattrs`] and through [`Jffs2::xattrs`].
//!
//! A SUMMARY node carries a per-erase-block index of its nodes. Its header
//! and payload CRCs are verified and, when the summary marker at the end of
//! a full erase block validates, the block is scanned by jumping from
//! summary entry to node instead of resynchronising through the block body;
//! the payload CRCs of the listed nodes are still checked. Any mismatch
//! falls back to the sequential scan. Nodes whose ACCURATE bit was cleared
//! (obsolete) are skipped, as in the kernel.
//!
//! Every node length, offset and fragment is bounds-checked, directory walks
//! are cycle-checked and depth-limited, and node, entry, warning and file
//! sizes are capped, so a truncated or hostile image yields fewer nodes and
//! warnings instead of a panic.

use std::collections::{BTreeMap, BTreeSet};

/// Legacy "node is accurate" bit of `nodetype`; obsolete nodes clear it.
const NODE_ACCURATE: u16 = 0x2000;

/// Directory entry node.
const NODETYPE_DIRENT: u16 = 0xE001;
/// File data and metadata node.
const NODETYPE_INODE: u16 = 0xE002;
/// Marks an erase block as erased.
const NODETYPE_CLEANMARKER: u16 = 0x2003;
/// Fills space between nodes.
const NODETYPE_PADDING: u16 = 0x2004;
/// Per-erase-block index of the nodes it holds.
const NODETYPE_SUMMARY: u16 = 0x2006;
/// Extended-attribute datum node.
const NODETYPE_XATTR: u16 = 0xE008;
/// Inode-to-xattr reference node.
const NODETYPE_XREF: u16 = 0xE009;
/// Magic of the summary marker at the end of a summarised erase block.
const SUM_MAGIC: u32 = 0x0285_1885;

/// `magic`, `nodetype`, `totlen` and `hdr_crc`.
const COMMON_HEADER_SIZE: usize = 12;
/// Common header plus the dirent fields up to `name_crc`.
const DIRENT_HEADER_SIZE: usize = 40;
/// Common header plus the inode fields up to `node_crc`.
const INODE_HEADER_SIZE: usize = 68;
/// The whole raw xattr header, including `node_crc`.
const XATTR_HEADER_SIZE: usize = 32;
/// The whole raw xref node, including `node_crc`.
const XREF_HEADER_SIZE: usize = 28;
/// The whole raw summary header, including `node_crc`.
const SUMMARY_HEADER_SIZE: usize = 32;
/// The summary marker trailing a summarised erase block.
const SUMMARY_MARKER_SIZE: usize = 8;

/// Xattr prefix for `user.` names.
const XPREFIX_USER: u8 = 1;
/// Xattr prefix for `security.` names.
const XPREFIX_SECURITY: u8 = 2;
/// Xattr prefix for `system.posix_acl_access`.
const XPREFIX_ACL_ACCESS: u8 = 3;
/// Xattr prefix for `system.posix_acl_default`.
const XPREFIX_ACL_DEFAULT: u8 = 4;
/// Xattr prefix for `trusted.` names.
const XPREFIX_TRUSTED: u8 = 5;
/// Low bit of an xref sequence number: the reference was deleted.
const XREF_DELETE_MARKER: u32 = 1;

/// The JFFS2 root directory inode.
const ROOT_INO: u32 = 1;
/// Mask of the file type bits of a Unix mode.
const MODE_TYPE_MASK: u32 = 0o170000;
/// Unix mode of a directory.
const MODE_DIRECTORY: u32 = 0o040000;
/// DT_DIR file type of a dirent.
const FILE_TYPE_DIRECTORY: u8 = 4;

/// Uncompressed inode data.
const COMPR_NONE: u8 = 0;
/// A run of `dsize` zero bytes.
const COMPR_ZERO: u8 = 1;
/// RFC 1950 zlib data.
const COMPR_ZLIB: u8 = 6;

/// Smallest plausible erase block size.
const MIN_ERASE_BLOCK: usize = 4 * 1024;
/// Assumed erase block size when none can be inferred.
const DEFAULT_ERASE_BLOCK: usize = 64 * 1024;
/// Upper bound for one file, so a corrupt size cannot exhaust memory.
const MAX_FILE_SIZE: usize = 64 * 1024 * 1024;
/// Upper bound for the contents of all files together.
const MAX_TOTAL_FILE_BYTES: usize = 256 * 1024 * 1024;
/// Nodes one image may yield.
const MAX_NODES: usize = 1_000_000;
/// Total entries a tree walk may collect.
const MAX_ENTRIES: usize = 100_000;
/// Directory nesting limit, guarding against loops in malformed images.
const MAX_DEPTH: usize = 32;
/// Warnings kept before the rest are suppressed.
const MAX_WARNINGS: usize = 100;
/// Cleanmarkers the erase block size inference looks at.
const MAX_CLEANMARKERS: usize = 4096;

// ---------------------------------------------------------------------------
// CRC-32
// ---------------------------------------------------------------------------

/// Reflected CRC-32 polynomial, as in the kernel's `crc32_le`.
const CRC32_POLYNOMIAL: u32 = 0xEDB8_8320;

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ CRC32_POLYNOMIAL
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = crc32_table();

/// JFFS2's CRC-32: the standard reflected polynomial with an initial value of
/// zero and no final XOR, unlike zlib's CRC-32.
fn crc32(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

// ---------------------------------------------------------------------------
// Byte order and bounds-checked readers
// ---------------------------------------------------------------------------

/// Byte order of the multi-byte fields, taken from the magic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endian {
    Big,
    Little,
}

impl Endian {
    /// The byte order of a magic at the start of a node, if it is one.
    fn from_magic(bytes: &[u8], offset: usize) -> Option<Self> {
        match bytes.get(offset..offset.checked_add(2)?)? {
            [0x19, 0x85] => Some(Self::Big),
            [0x85, 0x19] => Some(Self::Little),
            _ => None,
        }
    }

    fn u16(self, raw: [u8; 2]) -> u16 {
        match self {
            Self::Big => u16::from_be_bytes(raw),
            Self::Little => u16::from_le_bytes(raw),
        }
    }

    fn u32(self, raw: [u8; 4]) -> u32 {
        match self {
            Self::Big => u32::from_be_bytes(raw),
            Self::Little => u32::from_le_bytes(raw),
        }
    }

    fn encode_u16(self, value: u16) -> [u8; 2] {
        match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        }
    }
}

/// Whether the stored `hdr_crc` matches the first eight bytes, with the
/// ACCURATE bit forced set, as the kernel computes it: clearing that bit to
/// mark a node obsolete must not invalidate its header CRC.
fn header_crc_matches(
    bytes: &[u8],
    offset: usize,
    endian: Endian,
    nodetype: u16,
    stored_crc: u32,
) -> bool {
    let Some(header) = slice_at(bytes, offset, 8) else {
        return false;
    };
    let Ok(mut header) = <[u8; 8]>::try_from(header) else {
        return false;
    };
    header[2..4].copy_from_slice(&endian.encode_u16(nodetype | NODE_ACCURATE));
    crc32(0, &header) == stored_crc
}

fn read_u16(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(endian.u16(raw))
}

fn read_u32(bytes: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let raw: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(endian.u32(raw))
}

fn slice_at(bytes: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    bytes.get(offset..end)
}

/// Offset of the next magic at or after `start`, in either byte order.
fn find_magic(bytes: &[u8], start: usize) -> Option<usize> {
    let mut position = start;
    while position + 1 < bytes.len() {
        if Endian::from_magic(bytes, position).is_some() {
            return Some(position);
        }
        position += 1;
    }
    None
}

/// Round a node length up to the 4-byte alignment JFFS2 writes nodes at.
fn align4(length: usize) -> usize {
    length.saturating_add(3) & !3
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

/// One node found in the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Offset from the start of the image.
    pub offset: usize,
    /// `totlen` as recorded, before padding to the 4-byte boundary.
    pub total_length: u32,
    /// The decoded node.
    pub kind: NodeKind,
}

impl Node {
    /// The decoded dirent, when this is a dirent node.
    pub fn dirent(&self) -> Option<&Dirent> {
        match &self.kind {
            NodeKind::Dirent(dirent) => Some(dirent),
            _ => None,
        }
    }

    /// The decoded inode, when this is an inode node.
    pub fn inode(&self) -> Option<&Inode> {
        match &self.kind {
            NodeKind::Inode(inode) => Some(inode),
            _ => None,
        }
    }

    /// The decoded xattr datum, when this is an xattr node.
    pub fn xattr(&self) -> Option<&Xattr> {
        match &self.kind {
            NodeKind::Xattr(xattr) => Some(xattr),
            _ => None,
        }
    }

    /// The decoded xref, when this is an xref node.
    pub fn xref(&self) -> Option<&Xref> {
        match &self.kind {
            NodeKind::Xref(xref) => Some(xref),
            _ => None,
        }
    }

    /// The decoded summary, when this is a summary node.
    pub fn summary(&self) -> Option<&Summary> {
        match &self.kind {
            NodeKind::Summary(summary) => Some(summary),
            _ => None,
        }
    }
}

/// The payload of a [`Node`], by JFFS2 node type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// A directory entry.
    Dirent(Dirent),
    /// A file data or metadata fragment.
    Inode(Inode),
    /// An erase block cleanmarker.
    Cleanmarker,
    /// Padding between nodes.
    Padding,
    /// The per-erase-block summary.
    Summary(Summary),
    /// An extended-attribute datum.
    Xattr(Xattr),
    /// A reference from an inode to an xattr datum.
    Xref(Xref),
    /// Another node type, kept but not decoded.
    Unknown(u16),
}

/// A decoded dirent node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirent {
    /// Inode of the parent directory.
    pub pino: u32,
    /// Version of this name in the parent directory; the highest wins.
    pub version: u32,
    /// Inode the name refers to; zero marks a deletion or whiteout.
    pub ino: u32,
    /// Creation time, in Unix seconds.
    pub mctime: u32,
    /// Name length.
    pub nsize: u8,
    /// DT_* file type.
    pub file_type: u8,
    /// The entry's name, without a terminating NUL.
    pub name: String,
    /// CRC of the node header and metadata.
    pub node_crc: u32,
    /// CRC of the name.
    pub name_crc: u32,
}

/// A decoded inode node: metadata plus one fragment of file data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    pub ino: u32,
    /// Version of this fragment; the highest version at an offset wins.
    pub version: u32,
    /// Unix mode.
    pub mode: u32,
    pub uid: u16,
    pub gid: u16,
    /// File size at the time the node was written.
    pub isize: u32,
    /// Access, modification and change times, in Unix seconds.
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    /// Position of this fragment in the file.
    pub offset: u32,
    /// Stored (compressed) length.
    pub csize: u32,
    /// Uncompressed length.
    pub dsize: u32,
    /// Compression of the stored data.
    pub compr: u8,
    /// Compression requested by the user.
    pub usercompr: u8,
    /// The fragment's data exactly as stored, still compressed.
    pub data: Vec<u8>,
}

/// A decoded xattr datum, keyed by `xid` until an xref links it to an inode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xattr {
    /// Xattr identifier number.
    pub xid: u32,
    /// Datum version; the highest version of one xid wins.
    pub version: u32,
    /// Namespace prefix byte as stored: 1 `user.`, 2 `security.`,
    /// 3 POSIX ACL access, 4 POSIX ACL default, 5 `trusted.`.
    pub prefix: u8,
    /// Attribute name without its namespace prefix and without the on-flash
    /// NUL separator. Empty for the ACL prefixes.
    pub name: String,
    /// Attribute value bytes.
    pub value: Vec<u8>,
    /// CRC of the header fields before `node_crc`.
    pub node_crc: u32,
    /// CRC of the name, its NUL separator and the value, as stored.
    pub data_crc: u32,
}

impl Xattr {
    /// Namespace implied by `prefix`: `system` for the ACL prefixes and
    /// `unknown` for any other byte.
    pub fn namespace(&self) -> &'static str {
        match self.prefix {
            XPREFIX_USER => "user",
            XPREFIX_SECURITY => "security",
            XPREFIX_ACL_ACCESS | XPREFIX_ACL_DEFAULT => "system",
            XPREFIX_TRUSTED => "trusted",
            _ => "unknown",
        }
    }

    /// The full attribute name with its namespace prefix.
    pub fn full_name(&self) -> String {
        match self.prefix {
            XPREFIX_USER => format!("user.{}", self.name),
            XPREFIX_SECURITY => format!("security.{}", self.name),
            XPREFIX_TRUSTED => format!("trusted.{}", self.name),
            XPREFIX_ACL_ACCESS if self.name.is_empty() => "system.posix_acl_access".to_string(),
            XPREFIX_ACL_DEFAULT if self.name.is_empty() => "system.posix_acl_default".to_string(),
            XPREFIX_ACL_ACCESS | XPREFIX_ACL_DEFAULT => format!("system.{}", self.name),
            _ => self.name.clone(),
        }
    }
}

/// A decoded xref node: a reference from an inode to an xattr datum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xref {
    /// Inode the datum is (or was) attached to.
    pub ino: u32,
    /// Xattr identifier number of the datum.
    pub xid: u32,
    /// Reference sequence number as stored; bit 0 is the delete marker.
    pub xseqno: u32,
    /// CRC of the fields before `node_crc`.
    pub node_crc: u32,
}

impl Xref {
    /// Whether this reference deletes the link instead of creating it.
    pub fn is_deleted(&self) -> bool {
        self.xseqno & XREF_DELETE_MARKER != 0
    }
}

/// A decoded summary node: the per-erase-block index of its nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// One entry per indexed node, in the order stored.
    pub entries: Vec<SummaryEntry>,
    /// Length of the block's cleanmarker node, or zero when it has none.
    pub cleanmarker_length: u32,
    /// Total length of the block's padding nodes.
    pub padded_length: u32,
    /// CRC of the entry bytes following the summary header.
    pub sum_crc: u32,
    /// CRC of the summary header before `sum_crc`.
    pub node_crc: u32,
}

/// One entry of a [`Summary`]; offsets are relative to their erase block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SummaryEntry {
    /// An inode node.
    Inode {
        inode: u32,
        version: u32,
        offset: u32,
        totlen: u32,
    },
    /// A dirent node.
    Dirent {
        pino: u32,
        version: u32,
        ino: u32,
        offset: u32,
        totlen: u32,
        file_type: u8,
        name: String,
    },
    /// An xattr node.
    Xattr {
        xid: u32,
        version: u32,
        offset: u32,
        totlen: u32,
    },
    /// An xref node; its length is fixed at the xref header size.
    Xref { offset: u32 },
}

impl SummaryEntry {
    fn offset(&self) -> u32 {
        match self {
            Self::Inode { offset, .. }
            | Self::Dirent { offset, .. }
            | Self::Xattr { offset, .. }
            | Self::Xref { offset } => *offset,
        }
    }

    fn total_length(&self) -> u32 {
        match self {
            Self::Inode { totlen, .. }
            | Self::Dirent { totlen, .. }
            | Self::Xattr { totlen, .. } => *totlen,
            Self::Xref { .. } => XREF_HEADER_SIZE as u32,
        }
    }

    fn node_type(&self) -> u16 {
        match self {
            Self::Inode { .. } => NODETYPE_INODE & !NODE_ACCURATE,
            Self::Dirent { .. } => NODETYPE_DIRENT & !NODE_ACCURATE,
            Self::Xattr { .. } => NODETYPE_XATTR & !NODE_ACCURATE,
            Self::Xref { .. } => NODETYPE_XREF & !NODE_ACCURATE,
        }
    }
}

/// One file or directory of the replayed tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Full path from the root, `/`-separated; the root itself is `/`.
    pub path: String,
    /// The entry's own name; `/` for the root.
    pub name: String,
    pub is_dir: bool,
    /// Declared file size in bytes.
    pub size: u64,
    /// Unix mode of the newest inode node.
    pub mode: u32,
    pub uid: u16,
    pub gid: u16,
    /// Access, modification and change times, in Unix seconds.
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    /// Inode number, the key [`Jffs2::read_file`] resolves.
    pub ino: u32,
    /// Effective extended attributes linked to this inode by xref nodes,
    /// sorted by full name. Empty when none survive replay.
    pub xattrs: Vec<Xattr>,
}

// ---------------------------------------------------------------------------
// Public reader
// ---------------------------------------------------------------------------

/// A parsed JFFS2 image.
#[derive(Clone, Debug)]
pub struct Jffs2 {
    erase_block_size: usize,
    nodes: Vec<Node>,
    entries: Vec<Entry>,
    index: BTreeMap<String, usize>,
    contents: BTreeMap<u32, Vec<u8>>,
    xattrs: BTreeMap<u32, Vec<Xattr>>,
    warnings: Vec<String>,
}

impl Jffs2 {
    /// Scan and replay a JFFS2 image.
    ///
    /// `erase_block_size` overrides the inference described in the module
    /// documentation when it is a power of two of at least 4 KiB; any other
    /// value is reported in [`Jffs2::warnings`] and ignored. Parsing never
    /// fails: an image that is not JFFS2 simply yields no nodes and entries.
    pub fn parse(bytes: &[u8], erase_block_size: Option<usize>) -> Self {
        let mut warnings = Vec::new();
        let erase_block_size = resolve_erase_block_size(bytes, erase_block_size, &mut warnings);
        let mut jffs2 = Self {
            erase_block_size,
            nodes: Vec::new(),
            entries: Vec::new(),
            index: BTreeMap::new(),
            contents: BTreeMap::new(),
            xattrs: BTreeMap::new(),
            warnings,
        };
        jffs2.scan(bytes);
        jffs2.replay();
        for (slot, entry) in jffs2.entries.iter().enumerate() {
            jffs2.index.entry(entry.path.clone()).or_insert(slot);
        }
        jffs2
    }

    /// The erase block size used, in bytes.
    pub fn erase_block_size(&self) -> usize {
        self.erase_block_size
    }

    /// Every node with a valid header and payload CRC, in image order.
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// The replayed directory tree, the root first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// The contents of a file entry, or `None` for directories, for files
    /// whose fragments could not be decoded and for anything above the caps.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        self.contents.get(&entry.ino).cloned()
    }

    /// The effective extended attributes of an entry's inode, as stored on
    /// the entry. Datums no live xref references are not included.
    pub fn xattrs(&self, entry: &Entry) -> &[Xattr] {
        self.xattrs_for_inode(entry.ino)
    }

    /// The effective extended attributes recorded for an inode number,
    /// whether or not a replayed entry carries that inode.
    pub fn xattrs_for_inode(&self, ino: u32) -> &[Xattr] {
        self.xattrs.get(&ino).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Look an entry up by path; a leading `/` is optional.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let trimmed = path.trim_matches('/');
        let key = if trimmed.is_empty() {
            "/".to_string()
        } else {
            format!("/{trimmed}")
        };
        self.index
            .get(&key)
            .and_then(|&slot| self.entries.get(slot))
    }

    /// Problems found while scanning and replaying; the image is still
    /// parsed as far as it could be.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    // -- scanning -----------------------------------------------------------

    fn warn(&mut self, message: String) {
        push_warning(&mut self.warnings, message);
    }

    /// Walk the image erase block by erase block: a block whose summary
    /// validates is scanned through its summary, every other block by
    /// resynchronising on node magics.
    fn scan(&mut self, bytes: &[u8]) {
        let mut block_start = 0;
        while block_start < bytes.len() {
            if self.nodes.len() >= MAX_NODES {
                self.warn(format!(
                    "node limit of {MAX_NODES} reached; the rest is skipped"
                ));
                return;
            }
            let block_end = block_start
                .saturating_add(self.erase_block_size)
                .min(bytes.len());
            if !self.scan_summary_block(bytes, block_start, block_end)
                && self.scan_sequential(bytes, block_start, block_end)
            {
                return;
            }
            block_start = block_end;
        }
    }

    /// Scan one erase-block range without a usable summary. Returns true
    /// when the node limit ended the scan.
    fn scan_sequential(&mut self, bytes: &[u8], start: usize, end: usize) -> bool {
        let mut position = start;
        while position < end && position + COMMON_HEADER_SIZE <= bytes.len() {
            if self.nodes.len() >= MAX_NODES {
                self.warn(format!(
                    "node limit of {MAX_NODES} reached; the rest is skipped"
                ));
                return true;
            }
            let Some(endian) = Endian::from_magic(bytes, position) else {
                match find_magic(bytes, position + 1) {
                    Some(next) => position = next,
                    None => return false,
                }
                continue;
            };
            let (Some(nodetype), Some(total_length), Some(header_crc)) = (
                read_u16(bytes, position + 2, endian),
                read_u32(bytes, position + 4, endian),
                read_u32(bytes, position + 8, endian),
            ) else {
                return false;
            };
            if !header_crc_matches(bytes, position, endian, nodetype, header_crc) {
                self.warn(format!(
                    "node at {position:#x}: header CRC mismatch; resynchronising"
                ));
                position = find_magic(bytes, position + 2).unwrap_or(bytes.len());
                continue;
            }
            let total = total_length as usize;
            if total < COMMON_HEADER_SIZE || total > bytes.len() - position {
                self.warn(format!(
                    "node at {position:#x}: truncated, {total_length} bytes declared but {} remain",
                    bytes.len() - position
                ));
                position = find_magic(bytes, position + 2).unwrap_or(bytes.len());
                continue;
            }
            if nodetype & NODE_ACCURATE == 0 {
                position += align4(total);
                continue;
            }
            if position / self.erase_block_size != (position + total - 1) / self.erase_block_size {
                self.warn(format!(
                    "node at {position:#x} spans an erase block boundary"
                ));
            }
            self.parse_node(bytes, position, nodetype, total, endian);
            position += align4(total);
        }
        false
    }

    /// Scan one full erase block through its summary, when the trailing
    /// marker and the summary node itself fully validate. Returns false
    /// without touching the reader when they do not, so the sequential
    /// scan reports any corruption exactly once.
    fn scan_summary_block(&mut self, bytes: &[u8], start: usize, end: usize) -> bool {
        if end - start != self.erase_block_size
            || end - start < SUMMARY_HEADER_SIZE + SUMMARY_MARKER_SIZE
        {
            return false;
        }
        for endian in [Endian::Little, Endian::Big] {
            let (Some(relative), Some(magic)) = (
                read_u32(bytes, end - SUMMARY_MARKER_SIZE, endian),
                read_u32(bytes, end - SUMMARY_MARKER_SIZE + 4, endian),
            ) else {
                continue;
            };
            if magic != SUM_MAGIC {
                continue;
            }
            let relative = relative as usize;
            if relative < SUMMARY_HEADER_SIZE || !relative.is_multiple_of(4) {
                continue;
            }
            let Some(summary_offset) = start.checked_add(relative) else {
                continue;
            };
            if Endian::from_magic(bytes, summary_offset) != Some(endian) {
                continue;
            }
            let (Some(nodetype), Some(total_length), Some(header_crc)) = (
                read_u16(bytes, summary_offset + 2, endian),
                read_u32(bytes, summary_offset + 4, endian),
                read_u32(bytes, summary_offset + 8, endian),
            ) else {
                continue;
            };
            if nodetype & !NODE_ACCURATE != NODETYPE_SUMMARY & !NODE_ACCURATE
                || total_length as usize != end - summary_offset
                || nodetype & NODE_ACCURATE == 0
                || !header_crc_matches(bytes, summary_offset, endian, nodetype, header_crc)
            {
                continue;
            }
            let node = &bytes[summary_offset..end];
            let Ok(summary) = decode_summary(node, endian) else {
                continue;
            };
            if !summary_fits_block(&summary, relative) {
                continue;
            }
            if summary.cleanmarker_length > 0
                && !summary.entries.iter().any(|entry| entry.offset() == 0)
            {
                if self.nodes.len() >= MAX_NODES {
                    return true;
                }
                self.push_node(start, summary.cleanmarker_length, NodeKind::Cleanmarker);
            }
            for entry in &summary.entries {
                if self.nodes.len() >= MAX_NODES {
                    break;
                }
                self.parse_summary_entry_node(bytes, start, entry);
            }
            if self.nodes.len() < MAX_NODES {
                self.push_node(summary_offset, total_length, NodeKind::Summary(summary));
            }
            return true;
        }
        false
    }

    /// Parse the node a validated summary entry points at, re-checking its
    /// header against the entry before decoding its payload.
    fn parse_summary_entry_node(&mut self, bytes: &[u8], block_start: usize, entry: &SummaryEntry) {
        let Some(offset) = block_start.checked_add(entry.offset() as usize) else {
            return;
        };
        let Some(endian) = Endian::from_magic(bytes, offset) else {
            self.warn(format!(
                "node at {offset:#x}: summary points at non-node data"
            ));
            return;
        };
        let (Some(nodetype), Some(total_length), Some(header_crc)) = (
            read_u16(bytes, offset + 2, endian),
            read_u32(bytes, offset + 4, endian),
            read_u32(bytes, offset + 8, endian),
        ) else {
            return;
        };
        if !header_crc_matches(bytes, offset, endian, nodetype, header_crc) {
            self.warn(format!("node at {offset:#x}: header CRC mismatch"));
            return;
        }
        if nodetype & !NODE_ACCURATE != entry.node_type() {
            self.warn(format!("node at {offset:#x}: summary entry type mismatch"));
            return;
        }
        if total_length != entry.total_length() {
            self.warn(format!(
                "node at {offset:#x}: summary length {} does not match node length {total_length}",
                entry.total_length()
            ));
            return;
        }
        if nodetype & NODE_ACCURATE == 0 {
            return;
        }
        let total = total_length as usize;
        if slice_at(bytes, offset, total).is_none() {
            self.warn(format!(
                "node at {offset:#x}: truncated, {total_length} bytes declared but {} remain",
                bytes.len() - offset
            ));
            return;
        }
        self.parse_node(bytes, offset, nodetype, total, endian);
    }

    fn parse_node(
        &mut self,
        bytes: &[u8],
        offset: usize,
        nodetype: u16,
        total: usize,
        endian: Endian,
    ) {
        let node = &bytes[offset..offset + total];
        match nodetype & !NODE_ACCURATE {
            base if base == NODETYPE_DIRENT & !NODE_ACCURATE => {
                self.parse_dirent(node, offset, total_length_u32(node, endian), endian);
            }
            base if base == NODETYPE_INODE & !NODE_ACCURATE => {
                self.parse_inode(node, offset, total_length_u32(node, endian), endian);
            }
            base if base == NODETYPE_CLEANMARKER & !NODE_ACCURATE => {
                self.push_node(
                    offset,
                    total_length_u32(node, endian),
                    NodeKind::Cleanmarker,
                );
            }
            base if base == NODETYPE_PADDING & !NODE_ACCURATE => {
                self.push_node(offset, total_length_u32(node, endian), NodeKind::Padding);
            }
            base if base == NODETYPE_SUMMARY & !NODE_ACCURATE => {
                self.parse_summary(node, offset, total_length_u32(node, endian), endian);
            }
            base if base == NODETYPE_XATTR & !NODE_ACCURATE => {
                self.parse_xattr(node, offset, total_length_u32(node, endian), endian);
            }
            base if base == NODETYPE_XREF & !NODE_ACCURATE => {
                self.parse_xref(node, offset, total_length_u32(node, endian), endian);
            }
            _ => self.push_node(
                offset,
                total_length_u32(node, endian),
                NodeKind::Unknown(nodetype),
            ),
        }
    }

    fn push_node(&mut self, offset: usize, total_length: u32, kind: NodeKind) {
        self.nodes.push(Node {
            offset,
            total_length,
            kind,
        });
    }

    fn parse_dirent(&mut self, node: &[u8], offset: usize, total_length: u32, endian: Endian) {
        if node.len() < DIRENT_HEADER_SIZE {
            self.warn(format!(
                "dirent at {offset:#x}: only {} bytes, shorter than its header",
                node.len()
            ));
            return;
        }
        let nsize = usize::from(node[28]);
        let Some(name) = slice_at(node, DIRENT_HEADER_SIZE, nsize) else {
            self.warn(format!(
                "dirent at {offset:#x}: the {nsize}-byte name runs past the node"
            ));
            return;
        };
        let node_crc = read_u32(node, 32, endian).unwrap_or(0);
        if crc32(0, &node[..32]) != node_crc {
            self.warn(format!("dirent at {offset:#x}: node CRC mismatch"));
            return;
        }
        let name_crc = read_u32(node, 36, endian).unwrap_or(0);
        if crc32(0, name) != name_crc {
            self.warn(format!("dirent at {offset:#x}: name CRC mismatch"));
            return;
        }
        let name = String::from_utf8_lossy(name).into_owned();
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            self.warn(format!("dirent at {offset:#x}: unusable name {name:?}"));
            return;
        }
        let dirent = Dirent {
            pino: read_u32(node, 12, endian).unwrap_or(0),
            version: read_u32(node, 16, endian).unwrap_or(0),
            ino: read_u32(node, 20, endian).unwrap_or(0),
            mctime: read_u32(node, 24, endian).unwrap_or(0),
            nsize: node[28],
            file_type: node[29],
            name,
            node_crc,
            name_crc,
        };
        self.push_node(offset, total_length, NodeKind::Dirent(dirent));
    }

    fn parse_inode(&mut self, node: &[u8], offset: usize, total_length: u32, endian: Endian) {
        if node.len() < INODE_HEADER_SIZE {
            self.warn(format!(
                "inode at {offset:#x}: only {} bytes, shorter than its header",
                node.len()
            ));
            return;
        }
        let Some(node_crc) = read_u32(node, 64, endian) else {
            return;
        };
        if crc32(0, &node[..60]) != node_crc {
            self.warn(format!("inode at {offset:#x}: node CRC mismatch"));
            return;
        }
        let csize = read_u32(node, 48, endian).unwrap_or(0);
        let Some(data_length) = usize::try_from(csize).ok() else {
            self.warn(format!(
                "inode at {offset:#x}: stored length {csize} does not fit in memory"
            ));
            return;
        };
        let Some(data) = slice_at(node, INODE_HEADER_SIZE, data_length) else {
            self.warn(format!(
                "inode at {offset:#x}: {csize} data bytes run past the node"
            ));
            return;
        };
        let data_crc = read_u32(node, 60, endian).unwrap_or(0);
        if crc32(0, data) != data_crc {
            self.warn(format!("inode at {offset:#x}: data CRC mismatch"));
            return;
        }
        let inode = Inode {
            ino: read_u32(node, 12, endian).unwrap_or(0),
            version: read_u32(node, 16, endian).unwrap_or(0),
            mode: read_u32(node, 20, endian).unwrap_or(0),
            uid: read_u16(node, 24, endian).unwrap_or(0),
            gid: read_u16(node, 26, endian).unwrap_or(0),
            isize: read_u32(node, 28, endian).unwrap_or(0),
            atime: read_u32(node, 32, endian).unwrap_or(0),
            mtime: read_u32(node, 36, endian).unwrap_or(0),
            ctime: read_u32(node, 40, endian).unwrap_or(0),
            offset: read_u32(node, 44, endian).unwrap_or(0),
            csize,
            dsize: read_u32(node, 52, endian).unwrap_or(0),
            compr: node[56],
            usercompr: node[57],
            data: data.to_vec(),
        };
        self.push_node(offset, total_length, NodeKind::Inode(inode));
    }

    fn parse_xattr(&mut self, node: &[u8], offset: usize, total_length: u32, endian: Endian) {
        if node.len() < XATTR_HEADER_SIZE {
            self.warn(format!(
                "xattr at {offset:#x}: only {} bytes, shorter than its header",
                node.len()
            ));
            return;
        }
        let node_crc = read_u32(node, 28, endian).unwrap_or(0);
        if crc32(0, &node[..28]) != node_crc {
            self.warn(format!("xattr at {offset:#x}: node CRC mismatch"));
            return;
        }
        let name_len = usize::from(node[21]);
        let value_len = read_u16(node, 22, endian).unwrap_or(0) as usize;
        let Some(data_len) = name_len
            .checked_add(1)
            .and_then(|len| len.checked_add(value_len))
        else {
            self.warn(format!(
                "xattr at {offset:#x}: name and value lengths overflow"
            ));
            return;
        };
        if align4(XATTR_HEADER_SIZE + data_len) != node.len() {
            self.warn(format!(
                "xattr at {offset:#x}: declared length {total_length} does not match the name and value lengths"
            ));
            return;
        }
        let Some(data) = slice_at(node, XATTR_HEADER_SIZE, data_len) else {
            self.warn(format!(
                "xattr at {offset:#x}: {data_len} data bytes run past the node"
            ));
            return;
        };
        let data_crc = read_u32(node, 24, endian).unwrap_or(0);
        // The kernel forces the separator byte to zero before checking.
        let mut computed = crc32(0, &data[..name_len]);
        computed = crc32(computed, &[0]);
        computed = crc32(computed, &data[name_len + 1..]);
        if computed != data_crc {
            self.warn(format!("xattr at {offset:#x}: data CRC mismatch"));
            return;
        }
        let name = String::from_utf8_lossy(&data[..name_len]).into_owned();
        if name.contains('\0') {
            self.warn(format!("xattr at {offset:#x}: unusable name {name:?}"));
            return;
        }
        let xattr = Xattr {
            xid: read_u32(node, 12, endian).unwrap_or(0),
            version: read_u32(node, 16, endian).unwrap_or(0),
            prefix: node[20],
            name,
            value: data[name_len + 1..].to_vec(),
            node_crc,
            data_crc,
        };
        self.push_node(offset, total_length, NodeKind::Xattr(xattr));
    }

    fn parse_xref(&mut self, node: &[u8], offset: usize, total_length: u32, endian: Endian) {
        if node.len() < XREF_HEADER_SIZE {
            self.warn(format!(
                "xref at {offset:#x}: only {} bytes, shorter than its header",
                node.len()
            ));
            return;
        }
        let node_crc = read_u32(node, 24, endian).unwrap_or(0);
        if crc32(0, &node[..24]) != node_crc {
            self.warn(format!("xref at {offset:#x}: node CRC mismatch"));
            return;
        }
        if total_length as usize != XREF_HEADER_SIZE {
            self.warn(format!(
                "xref at {offset:#x}: declared length {total_length} does not match the xref header"
            ));
            return;
        }
        let xref = Xref {
            ino: read_u32(node, 12, endian).unwrap_or(0),
            xid: read_u32(node, 16, endian).unwrap_or(0),
            xseqno: read_u32(node, 20, endian).unwrap_or(0),
            node_crc,
        };
        self.push_node(offset, total_length, NodeKind::Xref(xref));
    }

    fn parse_summary(&mut self, node: &[u8], offset: usize, total_length: u32, endian: Endian) {
        match decode_summary(node, endian) {
            Ok(summary) => self.push_node(offset, total_length, NodeKind::Summary(summary)),
            Err(message) => self.warn(format!("summary at {offset:#x}: {message}")),
        }
    }

    // -- replay -------------------------------------------------------------

    fn replay(&mut self) {
        let mut warnings = std::mem::take(&mut self.warnings);
        let (entries, contents, xattrs) = replay_nodes(&self.nodes, &mut warnings);
        self.warnings = warnings;
        self.entries = entries;
        self.contents = contents;
        self.xattrs = xattrs;
    }
}

/// `totlen` of a node whose header was already validated.
fn total_length_u32(node: &[u8], endian: Endian) -> u32 {
    read_u32(node, 4, endian).unwrap_or(0)
}

/// Whether a decoded summary's entries sit inside the block before the
/// summary node, in order and without overlap, as the writer stored them.
fn summary_fits_block(summary: &Summary, summary_offset: usize) -> bool {
    let cleanmarker = summary.cleanmarker_length as usize;
    if cleanmarker != 0 && (cleanmarker < COMMON_HEADER_SIZE || cleanmarker > summary_offset) {
        return false;
    }
    let mut next_allowed = 0usize;
    for entry in &summary.entries {
        let offset = entry.offset() as usize;
        let total = entry.total_length() as usize;
        if total == 0 || offset < next_allowed {
            return false;
        }
        let Some(end) = offset.checked_add(total) else {
            return false;
        };
        if end > summary_offset {
            return false;
        }
        next_allowed = end;
    }
    true
}

/// Decode a summary node, verifying its node and sum CRCs first. The error
/// is the warning suffix used by [`Jffs2::parse_summary`].
fn decode_summary(node: &[u8], endian: Endian) -> Result<Summary, String> {
    if node.len() < SUMMARY_HEADER_SIZE {
        return Err(format!(
            "only {} bytes, shorter than its header",
            node.len()
        ));
    }
    let node_crc = read_u32(node, 28, endian).unwrap_or(0);
    if crc32(0, &node[..24]) != node_crc {
        return Err("node CRC mismatch".to_string());
    }
    let sum_crc = read_u32(node, 24, endian).unwrap_or(0);
    if crc32(0, &node[SUMMARY_HEADER_SIZE..]) != sum_crc {
        return Err("sum CRC mismatch".to_string());
    }
    let sum_num = read_u32(node, 12, endian).unwrap_or(0);
    let runs_past = |index: u32| format!("entry {index} runs past the summary node");
    let mut entries = Vec::new();
    let mut cursor = SUMMARY_HEADER_SIZE;
    for index in 0..sum_num {
        let Some(raw_type) = read_u16(node, cursor, endian) else {
            return Err(runs_past(index));
        };
        let entry = match raw_type & !NODE_ACCURATE {
            base if base == NODETYPE_INODE & !NODE_ACCURATE => {
                let Some(record) = slice_at(node, cursor, 18) else {
                    return Err(runs_past(index));
                };
                let _ = record;
                let entry = SummaryEntry::Inode {
                    inode: read_u32(node, cursor + 2, endian).ok_or_else(|| runs_past(index))?,
                    version: read_u32(node, cursor + 6, endian).ok_or_else(|| runs_past(index))?,
                    offset: read_u32(node, cursor + 10, endian).ok_or_else(|| runs_past(index))?,
                    totlen: read_u32(node, cursor + 14, endian).ok_or_else(|| runs_past(index))?,
                };
                cursor += 18;
                entry
            }
            base if base == NODETYPE_DIRENT & !NODE_ACCURATE => {
                let Some(_record) = slice_at(node, cursor, 24) else {
                    return Err(runs_past(index));
                };
                let nsize = usize::from(node[cursor + 22]);
                let record_len = 24usize.checked_add(nsize).ok_or_else(|| runs_past(index))?;
                let Some(name) = slice_at(node, cursor + 24, nsize) else {
                    return Err(runs_past(index));
                };
                let name = String::from_utf8_lossy(name).into_owned();
                if name.is_empty() || name.contains('/') || name.contains('\0') {
                    return Err(format!("entry {index} has an unusable name"));
                }
                let entry = SummaryEntry::Dirent {
                    pino: read_u32(node, cursor + 10, endian).ok_or_else(|| runs_past(index))?,
                    version: read_u32(node, cursor + 14, endian).ok_or_else(|| runs_past(index))?,
                    ino: read_u32(node, cursor + 18, endian).ok_or_else(|| runs_past(index))?,
                    offset: read_u32(node, cursor + 6, endian).ok_or_else(|| runs_past(index))?,
                    totlen: read_u32(node, cursor + 2, endian).ok_or_else(|| runs_past(index))?,
                    file_type: node[cursor + 23],
                    name,
                };
                cursor += record_len;
                entry
            }
            base if base == NODETYPE_XATTR & !NODE_ACCURATE => {
                let Some(_record) = slice_at(node, cursor, 18) else {
                    return Err(runs_past(index));
                };
                let entry = SummaryEntry::Xattr {
                    xid: read_u32(node, cursor + 2, endian).ok_or_else(|| runs_past(index))?,
                    version: read_u32(node, cursor + 6, endian).ok_or_else(|| runs_past(index))?,
                    offset: read_u32(node, cursor + 10, endian).ok_or_else(|| runs_past(index))?,
                    totlen: read_u32(node, cursor + 14, endian).ok_or_else(|| runs_past(index))?,
                };
                cursor += 18;
                entry
            }
            base if base == NODETYPE_XREF & !NODE_ACCURATE => {
                let Some(_record) = slice_at(node, cursor, 6) else {
                    return Err(runs_past(index));
                };
                let entry = SummaryEntry::Xref {
                    offset: read_u32(node, cursor + 2, endian).ok_or_else(|| runs_past(index))?,
                };
                cursor += 6;
                entry
            }
            _ => return Err(format!("entry {index} has unsupported type {raw_type:#x}")),
        };
        entries.push(entry);
        if entries.len() >= MAX_NODES {
            return Err("entry count exceeds the node limit".to_string());
        }
    }
    Ok(Summary {
        entries,
        cleanmarker_length: read_u32(node, 16, endian).unwrap_or(0),
        padded_length: read_u32(node, 20, endian).unwrap_or(0),
        sum_crc,
        node_crc,
    })
}

/// Keep the first [`MAX_WARNINGS`] warnings and note once that more follow.
fn push_warning(warnings: &mut Vec<String>, message: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message);
    } else if warnings.len() == MAX_WARNINGS {
        warnings.push("further warnings suppressed".to_string());
    }
}

// ---------------------------------------------------------------------------
// Erase block size
// ---------------------------------------------------------------------------

fn is_valid_erase_block_size(size: usize) -> bool {
    size.is_power_of_two() && size >= MIN_ERASE_BLOCK
}

fn gcd(mut a: usize, mut b: usize) -> usize {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// The largest power of two dividing `value`.
fn power_of_two_divisor(value: usize) -> usize {
    if value == 0 {
        0
    } else {
        1usize << value.trailing_zeros()
    }
}

fn resolve_erase_block_size(
    bytes: &[u8],
    requested: Option<usize>,
    warnings: &mut Vec<String>,
) -> usize {
    match requested {
        Some(size) if is_valid_erase_block_size(size) => size,
        Some(size) => {
            push_warning(
                warnings,
                format!(
                    "erase block size {size} is not a power of two of at least {MIN_ERASE_BLOCK} bytes; inferring it instead"
                ),
            );
            infer_erase_block_size(bytes).unwrap_or(DEFAULT_ERASE_BLOCK)
        }
        None => match infer_erase_block_size(bytes) {
            Some(size) => size,
            None => {
                push_warning(
                    warnings,
                    format!("erase block size not found; assuming {DEFAULT_ERASE_BLOCK} bytes"),
                );
                DEFAULT_ERASE_BLOCK
            }
        },
    }
}

/// Infer the erase block size from cleanmarker spacing.
///
/// Cleanmarkers sit at the start of their erase blocks, so the distance
/// between two of them is a multiple of the erase block size. The largest
/// power of two dividing every distance is therefore a multiple of the real
/// size (equal when cleanmarkers are dense), which keeps block boundaries
/// aligned even when the inference is coarse.
fn infer_erase_block_size(bytes: &[u8]) -> Option<usize> {
    let mut spacing = 0usize;
    let mut previous: Option<usize> = None;
    let mut count = 0usize;
    let mut position = 0usize;
    while position + COMMON_HEADER_SIZE <= bytes.len() && count < MAX_CLEANMARKERS {
        let at = find_magic(bytes, position)?;
        if at + COMMON_HEADER_SIZE > bytes.len() {
            break;
        }
        let endian = Endian::from_magic(bytes, at)?;
        let (Some(nodetype), Some(total), Some(header_crc)) = (
            read_u16(bytes, at + 2, endian),
            read_u32(bytes, at + 4, endian),
            read_u32(bytes, at + 8, endian),
        ) else {
            break;
        };
        let is_cleanmarker = nodetype & !NODE_ACCURATE == NODETYPE_CLEANMARKER & !NODE_ACCURATE;
        if is_cleanmarker
            && total as usize >= COMMON_HEADER_SIZE
            && header_crc_matches(bytes, at, endian, nodetype, header_crc)
        {
            if let Some(previous) = previous {
                spacing = gcd(spacing, at - previous);
            }
            previous = Some(at);
            count += 1;
            position = at + COMMON_HEADER_SIZE;
        } else {
            position = at + 2;
        }
    }
    if count < 2 {
        return None;
    }
    let candidate = power_of_two_divisor(spacing);
    (candidate >= MIN_ERASE_BLOCK).then_some(candidate)
}

// ---------------------------------------------------------------------------
// Replay
// ---------------------------------------------------------------------------

/// The winning dirent of one `(parent, name)` pair.
struct DirentWinner {
    version: u32,
    ino: u32,
    file_type: u8,
}

/// One inode fragment, referring to the [`Node`] that held it.
#[derive(Clone, Copy)]
struct FragmentRef {
    offset: u32,
    version: u32,
    node: usize,
}

fn node_inode(nodes: &[Node], index: usize) -> Option<&Inode> {
    nodes.get(index)?.inode()
}

/// Replay the node versions into the directory tree and the file contents.
fn replay_nodes(
    nodes: &[Node],
    warnings: &mut Vec<String>,
) -> (
    Vec<Entry>,
    BTreeMap<u32, Vec<u8>>,
    BTreeMap<u32, Vec<Xattr>>,
) {
    let mut dirents: BTreeMap<(u32, String), DirentWinner> = BTreeMap::new();
    let mut fragments: BTreeMap<u32, Vec<FragmentRef>> = BTreeMap::new();
    // Newest inode node per inode, for the entry metadata.
    let mut metadata: BTreeMap<u32, usize> = BTreeMap::new();
    // Highest-version datum per xid, and winning xref per (ino, xid).
    let mut xdatums: BTreeMap<u32, &Xattr> = BTreeMap::new();
    let mut xref_winners: BTreeMap<(u32, u32), &Xref> = BTreeMap::new();

    for (index, node) in nodes.iter().enumerate() {
        match &node.kind {
            NodeKind::Dirent(dirent) => {
                let key = (dirent.pino, dirent.name.clone());
                let winner = DirentWinner {
                    version: dirent.version,
                    ino: dirent.ino,
                    file_type: dirent.file_type,
                };
                match dirents.get(&key) {
                    Some(existing) if existing.version >= winner.version => {}
                    _ => {
                        dirents.insert(key, winner);
                    }
                }
            }
            NodeKind::Inode(inode) => {
                fragments.entry(inode.ino).or_default().push(FragmentRef {
                    offset: inode.offset,
                    version: inode.version,
                    node: index,
                });
                match metadata
                    .get(&inode.ino)
                    .and_then(|&slot| node_inode(nodes, slot))
                {
                    Some(existing) if existing.version >= inode.version => {}
                    _ => {
                        metadata.insert(inode.ino, index);
                    }
                }
            }
            NodeKind::Xattr(xattr) => match xdatums.get(&xattr.xid) {
                Some(existing) if existing.version > xattr.version => {}
                _ => {
                    xdatums.insert(xattr.xid, xattr);
                }
            },
            NodeKind::Xref(xref) => {
                let key = (xref.ino, xref.xid);
                match xref_winners.get(&key) {
                    Some(existing) if existing.xseqno >= xref.xseqno => {}
                    _ => {
                        xref_winners.insert(key, xref);
                    }
                }
            }
            _ => {}
        }
    }

    // Effective xattrs per inode: live winning xrefs only, deduplicated by
    // (prefix, name) in favour of the highest xref sequence number.
    let mut candidates: BTreeMap<u32, Vec<(u32, u32, Xattr)>> = BTreeMap::new();
    for ((ino, xid), xref) in &xref_winners {
        if xref.is_deleted() {
            continue;
        }
        if let Some(xattr) = xdatums.get(xid) {
            candidates
                .entry(*ino)
                .or_default()
                .push((xref.xseqno, *xid, (*xattr).clone()));
        }
    }
    let mut xattrs: BTreeMap<u32, Vec<Xattr>> = BTreeMap::new();
    for (ino, list) in candidates {
        let mut best: BTreeMap<(u8, String), (u32, u32, Xattr)> = BTreeMap::new();
        for (xseqno, xid, xattr) in list {
            let key = (xattr.prefix, xattr.name.clone());
            match best.get(&key) {
                Some(existing)
                    if existing.0 > xseqno || (existing.0 == xseqno && existing.1 >= xid) => {}
                _ => {
                    best.insert(key, (xseqno, xid, xattr));
                }
            }
        }
        let mut effective: Vec<Xattr> = best.into_values().map(|(_, _, xattr)| xattr).collect();
        effective.sort_by_key(|a| a.full_name());
        xattrs.insert(ino, effective);
    }

    // Children per directory, in name order thanks to the BTreeMap.
    let mut children: BTreeMap<u32, Vec<(&str, &DirentWinner)>> = BTreeMap::new();
    for ((pino, name), winner) in &dirents {
        if winner.ino != 0 {
            children.entry(*pino).or_default().push((name, winner));
        }
    }

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    visited.insert(ROOT_INO);
    if !dirents.is_empty() || metadata.contains_key(&ROOT_INO) {
        entries.push(make_entry(
            "/", "/", ROOT_INO, true, nodes, &metadata, &xattrs,
        ));
    }
    walk_directory(
        ROOT_INO,
        "/",
        0,
        &children,
        nodes,
        &metadata,
        &xattrs,
        &mut visited,
        &mut entries,
        warnings,
    );

    let mut contents = BTreeMap::new();
    let mut total = 0usize;
    let mut budget_warned = false;
    for entry in &entries {
        if entry.is_dir || contents.contains_key(&entry.ino) {
            continue;
        }
        let Some(&metadata_node) = metadata.get(&entry.ino) else {
            continue;
        };
        let Some(inode) = node_inode(nodes, metadata_node) else {
            continue;
        };
        let ino_fragments = fragments.get(&entry.ino).map(Vec::as_slice).unwrap_or(&[]);
        let Some(data) = assemble_file(nodes, entry.ino, ino_fragments, inode.isize, warnings)
        else {
            continue;
        };
        if total.saturating_add(data.len()) > MAX_TOTAL_FILE_BYTES {
            if !budget_warned {
                push_warning(
                    warnings,
                    format!(
                        "file contents exceed the {MAX_TOTAL_FILE_BYTES}-byte total cap; the rest is skipped"
                    ),
                );
                budget_warned = true;
            }
            continue;
        }
        total += data.len();
        contents.insert(entry.ino, data);
    }

    (entries, contents, xattrs)
}

fn make_entry(
    path: &str,
    name: &str,
    ino: u32,
    is_dir: bool,
    nodes: &[Node],
    metadata: &BTreeMap<u32, usize>,
    xattrs: &BTreeMap<u32, Vec<Xattr>>,
) -> Entry {
    let inode = metadata.get(&ino).and_then(|&slot| node_inode(nodes, slot));
    Entry {
        path: path.to_string(),
        name: name.to_string(),
        is_dir,
        size: inode.map_or(0, |inode| u64::from(inode.isize)),
        mode: inode.map_or(0, |inode| inode.mode),
        uid: inode.map_or(0, |inode| inode.uid),
        gid: inode.map_or(0, |inode| inode.gid),
        atime: inode.map_or(0, |inode| inode.atime),
        mtime: inode.map_or(0, |inode| inode.mtime),
        ctime: inode.map_or(0, |inode| inode.ctime),
        ino,
        xattrs: xattrs.get(&ino).cloned().unwrap_or_default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_directory(
    pino: u32,
    parent_path: &str,
    depth: usize,
    children: &BTreeMap<u32, Vec<(&str, &DirentWinner)>>,
    nodes: &[Node],
    metadata: &BTreeMap<u32, usize>,
    xattrs: &BTreeMap<u32, Vec<Xattr>>,
    visited: &mut BTreeSet<u32>,
    entries: &mut Vec<Entry>,
    warnings: &mut Vec<String>,
) {
    if depth >= MAX_DEPTH {
        push_warning(
            warnings,
            format!("directory {parent_path}: depth limit of {MAX_DEPTH} reached"),
        );
        return;
    }
    let Some(list) = children.get(&pino) else {
        return;
    };
    for (name, winner) in list {
        if entries.len() >= MAX_ENTRIES {
            push_warning(
                warnings,
                format!("entry limit of {MAX_ENTRIES} reached; the rest is skipped"),
            );
            return;
        }
        let path = if parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{parent_path}/{name}")
        };
        let inode = metadata
            .get(&winner.ino)
            .and_then(|&slot| node_inode(nodes, slot));
        let is_dir = winner.file_type == FILE_TYPE_DIRECTORY
            || inode.is_some_and(|inode| inode.mode & MODE_TYPE_MASK == MODE_DIRECTORY);
        entries.push(make_entry(
            &path, name, winner.ino, is_dir, nodes, metadata, xattrs,
        ));
        if !is_dir {
            continue;
        }
        if !visited.insert(winner.ino) {
            push_warning(
                warnings,
                format!(
                    "directory {path}: inode {} was already visited, not descending again",
                    winner.ino
                ),
            );
        } else {
            walk_directory(
                winner.ino,
                &path,
                depth + 1,
                children,
                nodes,
                metadata,
                xattrs,
                visited,
                entries,
                warnings,
            );
        }
    }
}

/// Assemble one file from its inode fragments, newest version per offset.
fn assemble_file(
    nodes: &[Node],
    ino: u32,
    fragments: &[FragmentRef],
    isize: u32,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let mut best: BTreeMap<u32, FragmentRef> = BTreeMap::new();
    for &fragment in fragments {
        match best.get(&fragment.offset) {
            Some(existing) if existing.version >= fragment.version => {}
            _ => {
                best.insert(fragment.offset, fragment);
            }
        }
    }

    let declared = usize::try_from(isize).unwrap_or(usize::MAX);
    let target = declared.min(MAX_FILE_SIZE);
    if declared > MAX_FILE_SIZE {
        push_warning(
            warnings,
            format!("inode {ino}: size {declared} exceeds the {MAX_FILE_SIZE}-byte cap; truncated"),
        );
    }

    let mut output = Vec::new();
    let mut decoded_any = false;
    for (offset, fragment) in best {
        let Some(inode) = node_inode(nodes, fragment.node) else {
            continue;
        };
        let Some(data) = decode_fragment(inode, ino, warnings) else {
            continue;
        };
        decoded_any = true;
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let Some(end) = offset.checked_add(data.len()) else {
            continue;
        };
        if end > MAX_FILE_SIZE {
            push_warning(
                warnings,
                format!("inode {ino}: fragment at {offset} runs past the {MAX_FILE_SIZE}-byte cap"),
            );
            continue;
        }
        if output.len() < offset {
            output.resize(offset, 0);
        }
        if end > output.len() {
            output.resize(end, 0);
        }
        output[offset..end].copy_from_slice(&data);
    }

    if !decoded_any && target > 0 {
        return None;
    }
    if output.len() < target {
        output.resize(target, 0);
    } else if target > 0 && output.len() > target {
        output.truncate(target);
    }
    Some(output)
}

/// The decompressed bytes of one inode fragment, or `None` with a warning.
fn decode_fragment(inode: &Inode, ino: u32, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
    let dsize = usize::try_from(inode.dsize).ok()?;
    if dsize > MAX_FILE_SIZE {
        push_warning(
            warnings,
            format!(
                "inode {ino}: fragment at {} declares {dsize} bytes, above the {MAX_FILE_SIZE}-byte cap",
                inode.offset
            ),
        );
        return None;
    }
    let data = match inode.compr {
        COMPR_NONE => inode.data.clone(),
        COMPR_ZERO => vec![0u8; dsize],
        COMPR_ZLIB => match crate::inflate::zlib_decompress(&inode.data) {
            Ok(data) => data,
            Err(error) => {
                push_warning(
                    warnings,
                    format!(
                        "inode {ino}: fragment at {}: zlib decompression failed: {error}",
                        inode.offset
                    ),
                );
                return None;
            }
        },
        other => {
            push_warning(
                warnings,
                format!(
                    "inode {ino}: fragment at {}: unsupported compression {other} ({})",
                    inode.offset,
                    compression_name(other)
                ),
            );
            return None;
        }
    };
    if data.len() != dsize {
        push_warning(
            warnings,
            format!(
                "inode {ino}: fragment at {} decoded to {} bytes, expected {dsize}",
                inode.offset,
                data.len()
            ),
        );
        return None;
    }
    Some(data)
}

/// The compressor names JFFS2 records by id.
fn compression_name(id: u8) -> &'static str {
    match id {
        0 => "none",
        1 => "zero",
        2 => "rtime",
        3 => "rubinmips",
        4 => "copy",
        5 => "dynrubin",
        6 => "zlib",
        7 => "lzo",
        8 => "lzma",
        _ => "unknown",
    }
}
