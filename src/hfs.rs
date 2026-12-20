//! Classic HFS (Mac OS Standard) volumes: the Master Directory Block, the
//! catalog and extents B-trees, catalog entries, file and resource forks, and
//! recovery of deleted catalog records.
//!
//! Classic HFS uses 512-byte B-tree nodes with 2-byte node offsets at the end
//! of each node, Mac Roman names and timestamps counted from 1904-01-01;
//! [`hfs_time_to_unix`] converts a timestamp to Unix seconds.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

/// Volume signature of a classic HFS volume, `'BD'`.
pub const HFS_SIGNATURE: u16 = 0x4244;
/// Seconds from the HFS epoch (1904-01-01) to the Unix epoch (1970-01-01).
pub const HFS_EPOCH_OFFSET: i64 = 2_082_844_800;

/// Convert a classic HFS timestamp (Mac epoch seconds) to Unix seconds.
pub fn hfs_time_to_unix(seconds: u32) -> i64 {
    i64::from(seconds) - HFS_EPOCH_OFFSET
}

const MDB_OFFSET: usize = 1024;
const MDB_SIZE: usize = 162;
const SECTOR_SIZE: u64 = 512;
const EXTENT_COUNT: usize = 3;
const EXTENT_DESCRIPTOR_SIZE: usize = 4;
const BT_NODE_DESC_SIZE: usize = 14;
const BT_HEADER_REC_SIZE: usize = 106;

const NODE_INDEX: u8 = 0x00;
const NODE_HEADER: u8 = 0x01;
const NODE_LEAF: u8 = 0xFF;

const ROOT_CNID: u32 = 2;
const DATA_FORK: u8 = 0x00;
const RESOURCE_FORK: u8 = 0xFF;

const CATALOG_FOLDER: u16 = 0x0100;
const CATALOG_FILE: u16 = 0x0200;

/// Safety caps for hostile or corrupt images.
const MAX_BTREE_DEPTH: u16 = 16;
const MAX_BTREE_NODES: usize = 1 << 18;
const MAX_EXTENT_LOOKUPS: usize = 4096;
const MAX_ENTRIES: usize = 100_000;
const MAX_DIRECTORY_DEPTH: usize = 256;
const MAX_PATH_LENGTH: usize = 4096;
const MAX_RECOVERED: usize = 4096;

/// Why an HFS image could not be parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HfsError {
    /// The image ends before the structure at `offset` is complete.
    Truncated {
        offset: usize,
        needed: usize,
        len: usize,
    },
    /// The Master Directory Block signature is not `'BD'`.
    BadSignature(u16),
    /// A field or structure is outside its valid range.
    Invalid(&'static str),
    /// A fork extent points past the end of the image.
    ExtentOutOfBounds { start_block: u16, block_count: u16 },
}

impl fmt::Display for HfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HfsError::Truncated {
                offset,
                needed,
                len,
            } => write!(
                f,
                "truncated HFS image: {needed} bytes needed at offset {offset}, image is {len} bytes"
            ),
            HfsError::BadSignature(signature) => {
                write!(f, "not an HFS volume: signature 0x{signature:04X}")
            }
            HfsError::Invalid(reason) => write!(f, "invalid HFS structure: {reason}"),
            HfsError::ExtentOutOfBounds {
                start_block,
                block_count,
            } => write!(
                f,
                "extent {start_block}+{block_count} blocks points outside the image"
            ),
        }
    }
}

impl std::error::Error for HfsError {}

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

/// One extent of a fork: allocation blocks are counted from the first
/// allocation block of the volume, and a block count of zero marks an unused
/// descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtentDescriptor {
    pub start_block: u16,
    pub block_count: u16,
}

/// A fork's logical size and first three extents (classic HFS has no more
/// fork fields in the Master Directory Block or catalog record).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkData {
    pub logical_size: u32,
    pub extents: [ExtentDescriptor; EXTENT_COUNT],
}

impl ForkData {
    fn parse(reader: &mut Reader<'_>) -> Result<Self, HfsError> {
        let logical_size = reader.u32()?;
        let mut extents = [ExtentDescriptor::default(); EXTENT_COUNT];
        for extent in &mut extents {
            extent.start_block = reader.u16()?;
            extent.block_count = reader.u16()?;
        }
        Ok(Self {
            logical_size,
            extents,
        })
    }
}

/// The parsed Master Directory Block (volume header) of a classic HFS volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub signature: u16,
    /// Volume creation time, seconds since the Mac epoch (1904-01-01).
    pub create_date: u32,
    /// Volume modification time, seconds since the Mac epoch.
    pub modify_date: u32,
    pub attributes: u16,
    pub root_file_count: u16,
    pub bitmap_start_block: u16,
    pub allocation_ptr: u16,
    pub allocation_block_count: u16,
    pub allocation_block_size: u32,
    pub clump_size: u32,
    /// First allocation block, in 512-byte sectors from the start of the volume.
    pub allocation_start_block: u16,
    pub next_catalog_id: u32,
    pub free_blocks: u16,
    pub volume_name: String,
    pub backup_date: u32,
    pub backup_sequence: u16,
    pub write_count: u32,
    pub extents_clump_size: u32,
    pub catalog_clump_size: u32,
    pub root_folder_count: u16,
    pub file_count: u32,
    pub folder_count: u32,
    pub finder_info: [u32; 8],
    pub extents_file: ForkData,
    pub catalog_file: ForkData,
}

impl VolumeInfo {
    fn parse(image: &[u8]) -> Result<Self, HfsError> {
        let mdb = slice_at(image, MDB_OFFSET, MDB_SIZE)?;
        let mut reader = Reader::new(mdb);
        let signature = reader.u16()?;
        if signature != HFS_SIGNATURE {
            return Err(HfsError::BadSignature(signature));
        }
        let create_date = reader.u32()?;
        let modify_date = reader.u32()?;
        let attributes = reader.u16()?;
        let root_file_count = reader.u16()?;
        let bitmap_start_block = reader.u16()?;
        let allocation_ptr = reader.u16()?;
        let allocation_block_count = reader.u16()?;
        let allocation_block_size = reader.u32()?;
        let clump_size = reader.u32()?;
        let allocation_start_block = reader.u16()?;
        let next_catalog_id = reader.u32()?;
        let free_blocks = reader.u16()?;
        let volume_name = pascal_name(reader.take(28)?);
        let backup_date = reader.u32()?;
        let backup_sequence = reader.u16()?;
        let write_count = reader.u32()?;
        let extents_clump_size = reader.u32()?;
        let catalog_clump_size = reader.u32()?;
        let root_folder_count = reader.u16()?;
        let file_count = reader.u32()?;
        let folder_count = reader.u32()?;
        let mut finder_info = [0u32; 8];
        for value in &mut finder_info {
            *value = reader.u32()?;
        }
        let _embedded_signature = reader.u16()?;
        let _embedded_extent = reader.u32()?;
        let extents_file = ForkData::parse(&mut reader)?;
        let catalog_file = ForkData::parse(&mut reader)?;

        if allocation_block_size == 0 {
            return Err(HfsError::Invalid("invalid allocation block size"));
        }

        Ok(Self {
            signature,
            create_date,
            modify_date,
            attributes,
            root_file_count,
            bitmap_start_block,
            allocation_ptr,
            allocation_block_count,
            allocation_block_size,
            clump_size,
            allocation_start_block,
            next_catalog_id,
            free_blocks,
            volume_name,
            backup_date,
            backup_sequence,
            write_count,
            extents_clump_size,
            catalog_clump_size,
            root_folder_count,
            file_count,
            folder_count,
            finder_info,
            extents_file,
            catalog_file,
        })
    }

    /// The volume creation time as Unix seconds.
    pub fn create_time_unix(&self) -> i64 {
        hfs_time_to_unix(self.create_date)
    }

    /// The volume modification time as Unix seconds.
    pub fn modify_time_unix(&self) -> i64 {
        hfs_time_to_unix(self.modify_date)
    }

    /// Byte offset of allocation block `block` in the image.
    fn block_offset(&self, block: u32) -> Option<u64> {
        u64::from(self.allocation_start_block)
            .checked_mul(SECTOR_SIZE)?
            .checked_add(u64::from(block).checked_mul(u64::from(self.allocation_block_size))?)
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
    /// Creation time, seconds since the Mac epoch (1904-01-01).
    pub created: u32,
    /// Content modification time, in the same epoch.
    pub modified: u32,
    /// Last backup time, in the same epoch.
    pub backup: u32,
    pub flags: u16,
    /// True for an entry recovered from catalog node free space rather than
    /// a live catalog record.
    pub deleted: bool,
    pub data_fork: ForkData,
    pub resource_fork: ForkData,
}

impl Entry {
    /// The creation time as Unix seconds.
    pub fn created_unix(&self) -> i64 {
        hfs_time_to_unix(self.created)
    }

    /// The modification time as Unix seconds.
    pub fn modified_unix(&self) -> i64 {
        hfs_time_to_unix(self.modified)
    }
}

/// A parsed classic HFS volume.
pub struct Hfs {
    bytes: Vec<u8>,
    header: VolumeInfo,
    catalog: BTree,
    extents: Option<BTree>,
    entries: Vec<Entry>,
    deleted: Vec<Entry>,
}

impl Hfs {
    /// Parse the classic HFS volume in `bytes` and walk its catalog tree.
    pub fn parse(bytes: &[u8]) -> Result<Self, HfsError> {
        let header = VolumeInfo::parse(bytes)?;
        if header.catalog_file.logical_size == 0 {
            return Err(HfsError::Invalid("catalog file is empty"));
        }
        let extents = if header.extents_file.logical_size > 0 {
            Some(BTree::open(bytes, &header, &header.extents_file)?)
        } else {
            None
        };
        let catalog = BTree::open(bytes, &header, &header.catalog_file)?;
        let mut volume = Self {
            bytes: bytes.to_vec(),
            header,
            catalog,
            extents,
            entries: Vec::new(),
            deleted: Vec::new(),
        };
        volume.entries = volume.collect_entries()?;
        volume.deleted = volume.recover_deleted();
        Ok(volume)
    }

    /// The parsed Master Directory Block.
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

    /// Every reachable file and folder, root first, then breadth first.
    pub fn entries(&self) -> Vec<Entry> {
        self.entries.clone()
    }

    /// Find an entry by path. A leading slash is optional and trailing slashes
    /// are ignored.
    pub fn by_path(&self, path: &str) -> Option<&Entry> {
        let wanted = normalize_path(path);
        self.entries.iter().find(|entry| entry.path == wanted)
    }

    /// Read a file's data fork through its extents, including the extents
    /// overflow B-tree. Returns `None` for folders or unreadable extents.
    pub fn read_file(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir {
            return None;
        }
        self.read_fork(
            entry,
            ForkKind::Data,
            0,
            u64::from(entry.data_fork.logical_size),
        )
        .ok()
    }

    /// Read a file's resource fork. Returns `None` for folders, entries
    /// without a resource fork or unreadable extents.
    pub fn read_resource_fork(&self, entry: &Entry) -> Option<Vec<u8>> {
        if entry.is_dir || entry.resource_fork.logical_size == 0 {
            return None;
        }
        self.read_fork(
            entry,
            ForkKind::Resource,
            0,
            u64::from(entry.resource_fork.logical_size),
        )
        .ok()
    }

    /// Read a range of a file's data or resource fork, following the extents
    /// overflow B-tree.
    pub fn read_fork(
        &self,
        entry: &Entry,
        kind: ForkKind,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, HfsError> {
        let fork = match kind {
            ForkKind::Data => &entry.data_fork,
            ForkKind::Resource => &entry.resource_fork,
        };
        let extents = self.resolve_extents(fork, kind.record_type(), entry.cnid)?;
        read_fork_range(&self.bytes, &self.header, &extents, offset, len)
    }

    /// Entries recovered from the free space of catalog nodes, with
    /// [`Entry::deleted`] set. They are not part of [`Self::entries`].
    pub fn deleted_entries(&self) -> Vec<Entry> {
        self.deleted.clone()
    }

    fn recover_deleted(&self) -> Vec<Entry> {
        let mut live_paths = HashSet::new();
        let mut directories = HashMap::new();
        directories.insert(ROOT_CNID, "/".to_string());
        for entry in &self.entries {
            live_paths.insert(entry.path.clone());
            if entry.is_dir {
                directories
                    .entry(entry.cnid)
                    .or_insert_with(|| entry.path.clone());
            }
        }
        let mut recovered = Vec::new();
        let mut seen = HashSet::new();
        let Ok(leaves) = self.catalog.leaf_nodes(&self.bytes, &self.header) else {
            return recovered;
        };
        for leaf in leaves {
            if recovered.len() >= MAX_RECOVERED {
                break;
            }
            let Ok(node) = self.catalog.read_node(&self.bytes, &self.header, leaf) else {
                continue;
            };
            let Some((start, end)) = node_free_space(&node) else {
                continue;
            };
            let region = &node[start..end];
            let mut index = 0;
            while index + 2 <= region.len() {
                let Some(candidate) = deleted_candidate(region, index) else {
                    index += 1;
                    continue;
                };
                index += candidate.length;
                let Some(parent_path) = directories.get(&candidate.parent) else {
                    continue;
                };
                let path = join_path(parent_path, &candidate.name);
                if path.len() > MAX_PATH_LENGTH
                    || live_paths.contains(&path)
                    || !seen.insert(path.clone())
                {
                    continue;
                }
                recovered.push(entry_from_record(
                    path,
                    candidate.name,
                    &candidate.record,
                    true,
                ));
                if recovered.len() >= MAX_RECOVERED {
                    break;
                }
            }
        }
        recovered
    }

    fn collect_entries(&self) -> Result<Vec<Entry>, HfsError> {
        let mut raw = Vec::new();
        self.catalog
            .walk(&self.bytes, &self.header, &mut |key, record| {
                if raw.len() >= MAX_ENTRIES {
                    return Ok(false);
                }
                let Some((parent, name)) = parse_catalog_key(key) else {
                    return Ok(true);
                };
                let Some(record) = parse_catalog_record(record) else {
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

    fn resolve_extents(
        &self,
        fork: &ForkData,
        fork_type: u8,
        cnid: u32,
    ) -> Result<Vec<ExtentDescriptor>, HfsError> {
        let mut extents = Vec::new();
        let mut covered = append_extents(&mut extents, &fork.extents);
        let block_size = u64::from(self.header.allocation_block_size);
        if block_size == 0 {
            return Err(HfsError::Invalid("invalid allocation block size"));
        }
        let needed = u64::from(fork.logical_size).div_ceil(block_size);
        let mut lookups = 0;
        while covered < needed {
            let Some(tree) = self.extents.as_ref() else {
                break;
            };
            if lookups >= MAX_EXTENT_LOOKUPS {
                return Err(HfsError::Invalid("too many extent overflow records"));
            }
            let Ok(start_block) = u16::try_from(covered) else {
                break;
            };
            lookups += 1;
            let Some(record) =
                tree.find_extent_record(&self.bytes, &self.header, fork_type, cnid, start_block)?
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
            backup: entry.record.backup,
            flags: entry.record.flags,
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
            backup: 0,
            flags: 0,
            deleted: false,
            data_fork: ForkData::default(),
            resource_fork: ForkData::default(),
        },
    };

    let mut entries = Vec::new();
    entries.push(root);
    let mut queue = VecDeque::new();
    queue.push_back((ROOT_CNID, "/".to_string(), 0usize));
    let mut visited_dirs = HashSet::new();
    visited_dirs.insert(ROOT_CNID);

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
            let entry = entry_from_record(path.clone(), raw_entry.name.clone(), record, false);
            let (cnid, is_dir) = (entry.cnid, entry.is_dir);
            entries.push(entry);
            if is_dir && visited_dirs.insert(cnid) {
                queue.push_back((cnid, path, depth + 1));
            }
        }
    }
    entries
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
    let size = if is_dir {
        0
    } else {
        u64::from(data_fork.logical_size)
    };
    Entry {
        path,
        name,
        is_dir,
        size,
        cnid,
        created: record.created,
        modified: record.modified,
        backup: record.backup,
        flags: record.flags,
        deleted,
        data_fork,
        resource_fork,
    }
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
    backup: u32,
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

/// Parse a catalog key (the part after the key length byte).
///
/// The real key has a reserved byte between the key length and the parent
/// CNID; keys without it are accepted when their length fits exactly.
fn parse_catalog_key(key: &[u8]) -> Option<(u32, String)> {
    catalog_key_at(key, 1, 5).or_else(|| catalog_key_at(key, 0, 4))
}

fn catalog_key_at(
    key: &[u8],
    parent_offset: usize,
    name_len_offset: usize,
) -> Option<(u32, String)> {
    let parent = u32_at(key, parent_offset)?;
    let name_len = usize::from(*key.get(name_len_offset)?);
    if name_len > 31 || key.len() != name_len_offset + 1 + name_len {
        return None;
    }
    let name = key.get(name_len_offset + 1..name_len_offset + 1 + name_len)?;
    Some((parent, mac_roman(name)))
}

fn parse_catalog_record(record: &[u8]) -> Option<CatalogRecord> {
    let record_type = u16_at(record, 0)?;
    match record_type {
        CATALOG_FOLDER => Some(CatalogRecord {
            kind: CatalogKind::Folder {
                cnid: u32_at(record, 6)?,
            },
            flags: u16_at(record, 2)?,
            created: u32_at(record, 10)?,
            modified: u32_at(record, 14)?,
            backup: u32_at(record, 18)?,
        }),
        CATALOG_FILE => Some(CatalogRecord {
            kind: CatalogKind::File {
                cnid: u32_at(record, 20)?,
                data_fork: fork_at(record, 74, u32_at(record, 26)?)?,
                resource_fork: fork_at(record, 86, u32_at(record, 36)?)?,
            },
            flags: u16::from(*record.get(2)?),
            created: u32_at(record, 44)?,
            modified: u32_at(record, 48)?,
            backup: u32_at(record, 52)?,
        }),
        // Folder and file thread records carry no entry of their own.
        _ => None,
    }
}

fn fork_at(record: &[u8], offset: usize, logical_size: u32) -> Option<ForkData> {
    let bytes = record.get(offset..offset + 4 + EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE)?;
    let mut extents = [ExtentDescriptor::default(); EXTENT_COUNT];
    for (index, extent) in extents.iter_mut().enumerate() {
        extent.start_block = u16_at(bytes, index * EXTENT_DESCRIPTOR_SIZE)?;
        extent.block_count = u16_at(bytes, index * EXTENT_DESCRIPTOR_SIZE + 2)?;
    }
    Some(ForkData {
        logical_size,
        extents,
    })
}

struct BTree {
    info: BTreeInfo,
    extents: Vec<ExtentDescriptor>,
}

impl BTree {
    fn open(image: &[u8], volume: &VolumeInfo, fork: &ForkData) -> Result<Self, HfsError> {
        let extents = fork.extents.to_vec();
        // The node size lives in the header node, so read the smallest node
        // first and the full header node once its size is known.
        let probe = read_fork_range(image, volume, &extents, 0, 512)?;
        if probe.get(8).copied() != Some(NODE_HEADER) {
            return Err(HfsError::Invalid(
                "the B-tree does not start with a header node",
            ));
        }
        let node_size = u16_at(&probe, BT_NODE_DESC_SIZE + 18)
            .ok_or(HfsError::Invalid("B-tree header is truncated"))?;
        if node_size < 512 || !node_size.is_power_of_two() {
            return Err(HfsError::Invalid("invalid B-tree node size"));
        }
        if u64::from(node_size) > u64::from(fork.logical_size) {
            return Err(HfsError::Invalid("B-tree node exceeds its fork"));
        }
        let header_node = read_fork_range(image, volume, &extents, 0, u64::from(node_size))?;
        let header = header_node
            .get(BT_NODE_DESC_SIZE..BT_NODE_DESC_SIZE + BT_HEADER_REC_SIZE)
            .ok_or(HfsError::Invalid("B-tree header record is truncated"))?;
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

        if node_size_field != node_size {
            return Err(HfsError::Invalid("inconsistent B-tree node size"));
        }
        if depth > MAX_BTREE_DEPTH {
            return Err(HfsError::Invalid("B-tree is too deep"));
        }
        if total_nodes == 0 {
            return Err(HfsError::Invalid("B-tree has no nodes"));
        }
        let tree_bytes = u64::from(total_nodes)
            .checked_mul(u64::from(node_size))
            .ok_or(HfsError::Invalid("B-tree size overflow"))?;
        if tree_bytes > u64::from(fork.logical_size) {
            return Err(HfsError::Invalid("B-tree nodes exceed their fork"));
        }
        if depth > 0 && (root_node == 0 || root_node >= total_nodes) {
            return Err(HfsError::Invalid("B-tree root node is out of range"));
        }
        if first_leaf_node != 0 && first_leaf_node >= total_nodes {
            return Err(HfsError::Invalid("B-tree leaf node is out of range"));
        }
        if last_leaf_node != 0 && last_leaf_node >= total_nodes {
            return Err(HfsError::Invalid("B-tree leaf node is out of range"));
        }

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
            },
            extents,
        })
    }

    fn read_node(&self, image: &[u8], volume: &VolumeInfo, node: u32) -> Result<Vec<u8>, HfsError> {
        if node >= self.info.total_nodes {
            return Err(HfsError::Invalid("B-tree node is out of range"));
        }
        let offset = u64::from(node) * u64::from(self.info.node_size);
        read_fork_range(
            image,
            volume,
            &self.extents,
            offset,
            u64::from(self.info.node_size),
        )
    }

    fn walk(
        &self,
        image: &[u8],
        volume: &VolumeInfo,
        visitor: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, HfsError>,
    ) -> Result<(), HfsError> {
        if self.info.depth == 0 || self.info.root_node == 0 {
            return Ok(());
        }
        let mut budget = MAX_BTREE_NODES;
        let mut visited = HashSet::new();
        self.walk_node(
            image,
            volume,
            self.info.root_node,
            0,
            &mut budget,
            &mut visited,
            visitor,
        )?;
        Ok(())
    }

    /// The leaf nodes, following the first-leaf pointer and each leaf's
    /// forward link. Bounded by the node cap and a loop check.
    fn leaf_nodes(&self, image: &[u8], volume: &VolumeInfo) -> Result<Vec<u32>, HfsError> {
        let mut leaves = Vec::new();
        let mut visited = HashSet::new();
        let mut current = self.info.first_leaf_node;
        while current != 0 {
            if leaves.len() >= MAX_BTREE_NODES {
                return Err(HfsError::Invalid("B-tree has too many nodes"));
            }
            if !visited.insert(current) {
                return Err(HfsError::Invalid("B-tree leaf chain loops"));
            }
            let node = self.read_node(image, volume, current)?;
            if node.get(8).copied() != Some(NODE_LEAF) {
                break;
            }
            leaves.push(current);
            current = u32_at(&node, 0).unwrap_or(0);
        }
        Ok(leaves)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_node(
        &self,
        image: &[u8],
        volume: &VolumeInfo,
        node_index: u32,
        depth: u16,
        budget: &mut usize,
        visited: &mut HashSet<u32>,
        visitor: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, HfsError>,
    ) -> Result<bool, HfsError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(HfsError::Invalid("B-tree is too deep"));
        }
        if *budget == 0 {
            return Err(HfsError::Invalid("B-tree has too many nodes"));
        }
        *budget -= 1;
        if !visited.insert(node_index) {
            return Err(HfsError::Invalid("B-tree node is visited twice"));
        }

        let node = self.read_node(image, volume, node_index)?;
        let kind = node
            .get(8)
            .copied()
            .ok_or(HfsError::Invalid("B-tree node is truncated"))?;
        let num_records = u16_at(&node, 10).ok_or(HfsError::Invalid("B-tree node is truncated"))?;
        let records = node_record_slices(&node, num_records)?;
        match kind {
            NODE_LEAF => {
                for record in records {
                    let Some((key, data)) = split_record(record) else {
                        continue;
                    };
                    if !visitor(key, data)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            NODE_INDEX => {
                for record in records {
                    let (_, data) = split_record(record)
                        .ok_or(HfsError::Invalid("malformed B-tree index record"))?;
                    let child = u32_at(data, 0)
                        .ok_or(HfsError::Invalid("index record has no child pointer"))?;
                    if child >= self.info.total_nodes {
                        return Err(HfsError::Invalid("B-tree child node is out of range"));
                    }
                    if !self.walk_node(
                        image,
                        volume,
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
            _ => Err(HfsError::Invalid("unexpected B-tree node kind")),
        }
    }

    fn find_extent_record(
        &self,
        image: &[u8],
        volume: &VolumeInfo,
        fork_type: u8,
        cnid: u32,
        start_block: u16,
    ) -> Result<Option<[ExtentDescriptor; EXTENT_COUNT]>, HfsError> {
        let mut found = None;
        self.walk(image, volume, &mut |key, data| {
            if found.is_some() {
                return Ok(false);
            }
            if key.first().copied() != Some(fork_type) {
                return Ok(true);
            }
            let matches = (u32_at(key, 1) == Some(cnid) && u16_at(key, 5) == Some(start_block))
                || (u32_at(key, 2) == Some(cnid) && u16_at(key, 6) == Some(start_block));
            if matches && let Some(record) = extent_record_at(data) {
                found = Some(record);
                return Ok(false);
            }
            Ok(true)
        })?;
        Ok(found)
    }
}

fn node_record_slices(node: &[u8], num_records: u16) -> Result<Vec<&[u8]>, HfsError> {
    let count = usize::from(num_records);
    let table_size = count
        .checked_mul(2)
        .ok_or(HfsError::Invalid("B-tree record count overflow"))?;
    let table_start = node
        .len()
        .checked_sub(table_size)
        .ok_or(HfsError::Invalid("B-tree record offsets exceed the node"))?;
    if table_start < BT_NODE_DESC_SIZE {
        return Err(HfsError::Invalid(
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
            return Err(HfsError::Invalid("B-tree record offset is out of range"));
        }
        records.push(&node[start..end]);
    }
    Ok(records)
}

/// Split one B-tree record into its key and data, both after the key length
/// byte. Classic HFS records have no alignment padding between the two.
fn split_record(record: &[u8]) -> Option<(&[u8], &[u8])> {
    let key_len = usize::from(*record.first()?);
    let key_end = 1usize.checked_add(key_len)?;
    if key_end > record.len() {
        return None;
    }
    Some((&record[1..key_end], &record[key_end..]))
}

fn extent_record_at(data: &[u8]) -> Option<[ExtentDescriptor; EXTENT_COUNT]> {
    let bytes = data.get(..EXTENT_COUNT * EXTENT_DESCRIPTOR_SIZE)?;
    let mut extents = [ExtentDescriptor::default(); EXTENT_COUNT];
    for (index, extent) in extents.iter_mut().enumerate() {
        extent.start_block = u16_at(bytes, index * EXTENT_DESCRIPTOR_SIZE)?;
        extent.block_count = u16_at(bytes, index * EXTENT_DESCRIPTOR_SIZE + 2)?;
    }
    Some(extents)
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

fn read_fork_range(
    image: &[u8],
    volume: &VolumeInfo,
    extents: &[ExtentDescriptor],
    mut offset: u64,
    mut len: u64,
) -> Result<Vec<u8>, HfsError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let block_size = u64::from(volume.allocation_block_size);
    if block_size == 0 {
        return Err(HfsError::Invalid("invalid allocation block size"));
    }
    let mut out = Vec::with_capacity(usize::try_from(len.min(1 << 20)).unwrap_or(0));
    let mut extent_start = 0u64;
    let mut index = 0usize;
    while len > 0 {
        while index < extents.len() {
            let extent_len = u64::from(extents[index].block_count)
                .checked_mul(block_size)
                .ok_or(HfsError::Invalid("extent size overflow"))?;
            let extent_end = extent_start
                .checked_add(extent_len)
                .ok_or(HfsError::Invalid("extent offset overflow"))?;
            if offset < extent_end {
                break;
            }
            extent_start = extent_end;
            index += 1;
        }
        if index >= extents.len() {
            return Err(HfsError::Invalid(
                "fork is too short for the requested range",
            ));
        }
        let extent = extents[index];
        let extent_len = u64::from(extent.block_count)
            .checked_mul(block_size)
            .ok_or(HfsError::Invalid("extent size overflow"))?;
        let within = offset - extent_start;
        let take = (extent_len - within).min(len);
        let image_start = volume
            .block_offset(u32::from(extent.start_block))
            .and_then(|start| start.checked_add(within))
            .ok_or(HfsError::Invalid("extent offset overflow"))?;
        let image_end = image_start
            .checked_add(take)
            .ok_or(HfsError::Invalid("extent offset overflow"))?;
        let start = usize::try_from(image_start)
            .map_err(|_| HfsError::Invalid("extent offset overflow"))?;
        let end =
            usize::try_from(image_end).map_err(|_| HfsError::Invalid("extent offset overflow"))?;
        let slice = image.get(start..end).ok_or(HfsError::ExtentOutOfBounds {
            start_block: extent.start_block,
            block_count: extent.block_count,
        })?;
        out.extend_from_slice(slice);
        offset += take;
        len -= take;
    }
    Ok(out)
}

fn slice_at(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], HfsError> {
    let end = offset
        .checked_add(len)
        .ok_or(HfsError::Invalid("offset overflow"))?;
    bytes.get(offset..end).ok_or(HfsError::Truncated {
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

fn pascal_name(bytes: &[u8]) -> String {
    let Some(&length) = bytes.first() else {
        return String::new();
    };
    let length = usize::from(length).min(bytes.len().saturating_sub(1));
    mac_roman(bytes.get(1..1 + length).unwrap_or(&[]))
}

/// Decode a Mac Roman string (the HFS name encoding).
fn mac_roman(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| mac_roman_char(byte)).collect()
}

fn mac_roman_char(byte: u8) -> char {
    const HIGH: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{00A0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{F8FF}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";
    if byte < 0x80 {
        return char::from(byte);
    }
    HIGH.chars()
        .nth(usize::from(byte) - 0x80)
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// A plausible catalog record found in a B-tree node's free space.
struct DeletedCandidate {
    length: usize,
    parent: u32,
    name: String,
    record: CatalogRecord,
}

/// The free-space region of a catalog node: after the last live record's
/// content and before the record offset table.
fn node_free_space(node: &[u8]) -> Option<(usize, usize)> {
    let num_records = usize::from(u16_at(node, 10)?);
    let table_size = num_records.checked_mul(2)?;
    let table_start = node.len().checked_sub(table_size)?;
    if table_start < BT_NODE_DESC_SIZE {
        return None;
    }
    if num_records == 0 {
        return Some((BT_NODE_DESC_SIZE, table_start));
    }
    let entry = node.len().checked_sub(table_size)?;
    let last_start = usize::from(u16::from_be_bytes([
        *node.get(entry)?,
        *node.get(entry + 1)?,
    ]));
    let record = node.get(last_start..table_start)?;
    let record_end = last_start.checked_add(catalog_record_length(record)?)?;
    if record_end > table_start {
        return None;
    }
    Some((record_end, table_start))
}

/// The byte length of a catalog leaf record, from its key and record type.
fn catalog_record_length(record: &[u8]) -> Option<usize> {
    let key_len = usize::from(*record.first()?);
    let data_start = 1usize.checked_add(key_len)?;
    let record_type = u16_at(record, data_start)?;
    let data_len = match record_type {
        CATALOG_FOLDER => 70,
        CATALOG_FILE => 102,
        // Thread records: type, reserved, parent id and a 31-byte name.
        3 | 4 => 42,
        _ => return None,
    };
    data_start.checked_add(data_len)
}

/// Look for a stale catalog record at `index` of a node's free space.
fn deleted_candidate(region: &[u8], index: usize) -> Option<DeletedCandidate> {
    let key_len = usize::from(*region.get(index)?);
    if !(5..=38).contains(&key_len) {
        return None;
    }
    let key_start = index.checked_add(1)?;
    let key_end = key_start.checked_add(key_len)?;
    let key = region.get(key_start..key_end)?;
    let (parent, name) = parse_catalog_key(key)?;
    if parent == 0 || name.is_empty() || name.starts_with('\0') || name == "." || name == ".." {
        return None;
    }
    let record_type = u16_at(region, key_end)?;
    let data_len = match record_type {
        CATALOG_FOLDER => 70,
        CATALOG_FILE => 102,
        _ => return None,
    };
    let data_end = key_end.checked_add(data_len)?;
    let record = parse_catalog_record(region.get(key_end..data_end)?)?;
    Some(DeletedCandidate {
        length: data_end.checked_sub(index)?,
        parent,
        name,
        record,
    })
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

    fn take(&mut self, len: usize) -> Result<&'a [u8], HfsError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(HfsError::Invalid("offset overflow"))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or(HfsError::Truncated {
                offset: self.position,
                needed: len,
                len: self.bytes.len(),
            })?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, HfsError> {
        let slice = self.take(1)?;
        Ok(slice[0])
    }

    fn u16(&mut self) -> Result<u16, HfsError> {
        let slice = self.take(2)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn u32(&mut self) -> Result<u32, HfsError> {
        let slice = self.take(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }
}
