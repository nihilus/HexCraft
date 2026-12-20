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

/// `magic`, `nodetype`, `totlen` and `hdr_crc`.
const COMMON_HEADER_SIZE: usize = 12;
/// Common header plus the dirent fields up to `name_crc`.
const DIRENT_HEADER_SIZE: usize = 40;
/// Common header plus the inode fields up to `node_crc`.
const INODE_HEADER_SIZE: usize = 68;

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
    Summary,
    /// Another node type, such as xattr or xref, kept but not decoded.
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

    /// Walk the image, parsing nodes and resynchronising on the next magic
    /// after anything that is not a valid node.
    fn scan(&mut self, bytes: &[u8]) {
        let mut position = 0;
        while position + COMMON_HEADER_SIZE <= bytes.len() {
            if self.nodes.len() >= MAX_NODES {
                self.warn(format!(
                    "node limit of {MAX_NODES} reached; the rest is skipped"
                ));
                return;
            }
            let Some(endian) = Endian::from_magic(bytes, position) else {
                match find_magic(bytes, position + 1) {
                    Some(next) => position = next,
                    None => return,
                }
                continue;
            };
            let (Some(nodetype), Some(total_length), Some(header_crc)) = (
                read_u16(bytes, position + 2, endian),
                read_u32(bytes, position + 4, endian),
                read_u32(bytes, position + 8, endian),
            ) else {
                return;
            };
            let header = &bytes[position..position + 8];
            if crc32(0, header) != header_crc {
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
            if position / self.erase_block_size != (position + total - 1) / self.erase_block_size {
                self.warn(format!(
                    "node at {position:#x} spans an erase block boundary"
                ));
            }
            self.parse_node(bytes, position, nodetype, total, endian);
            position += align4(total);
        }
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
                self.push_node(offset, total_length_u32(node, endian), NodeKind::Summary);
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

    // -- replay -------------------------------------------------------------

    fn replay(&mut self) {
        let mut warnings = std::mem::take(&mut self.warnings);
        let (entries, contents) = replay_nodes(&self.nodes, &mut warnings);
        self.warnings = warnings;
        self.entries = entries;
        self.contents = contents;
    }
}

/// `totlen` of a node whose header was already validated.
fn total_length_u32(node: &[u8], endian: Endian) -> u32 {
    read_u32(node, 4, endian).unwrap_or(0)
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
            && crc32(0, &bytes[at..at + 8]) == header_crc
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
) -> (Vec<Entry>, BTreeMap<u32, Vec<u8>>) {
    let mut dirents: BTreeMap<(u32, String), DirentWinner> = BTreeMap::new();
    let mut fragments: BTreeMap<u32, Vec<FragmentRef>> = BTreeMap::new();
    // Newest inode node per inode, for the entry metadata.
    let mut metadata: BTreeMap<u32, usize> = BTreeMap::new();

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
            _ => {}
        }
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
        entries.push(make_entry("/", "/", ROOT_INO, true, nodes, &metadata));
    }
    walk_directory(
        ROOT_INO,
        "/",
        0,
        &children,
        nodes,
        &metadata,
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

    (entries, contents)
}

fn make_entry(
    path: &str,
    name: &str,
    ino: u32,
    is_dir: bool,
    nodes: &[Node],
    metadata: &BTreeMap<u32, usize>,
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
        entries.push(make_entry(&path, name, winner.ino, is_dir, nodes, metadata));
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
