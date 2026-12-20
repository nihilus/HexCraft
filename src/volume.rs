//! One face for every filesystem reader: detect a volume, list it and read its
//! files, whichever format it is, with or without a partition table around it.

use crate::{
    apfs, btrfs, f2fs, filesystem, hfs, hfsplus, hpfs, iso9660, jffs2, jfs, ldm, lvm, minix, ntfs,
    partition, qnx, raid, reiser4, reiserfs, squashfs, ubi, ubifs, udf, ufs, vss, xfs, zfs,
};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// Deepest directory chain followed when a path has to be put together.
const PATH_DEPTH_MAX: usize = 128;

/// One file or directory of a [`Volume`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// Path from the volume root, `/`-separated.
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    /// Last modification as Unix seconds, when the format records one. Formats
    /// that store local time (FAT, HFS) give that time unconverted.
    pub modified: Option<i64>,
    /// Recovered from the remains of a deleted file: its content is what the
    /// disk holds there now, which may belong to another file.
    pub deleted: bool,
}

impl Item {
    fn new(path: impl Into<String>, size: u64, is_dir: bool) -> Self {
        Self {
            path: path.into(),
            size,
            is_dir,
            modified: None,
            deleted: false,
        }
    }

    fn at(mut self, modified: impl Into<Option<i64>>) -> Self {
        self.modified = modified.into();
        self
    }
}

/// One node of a [`RecoveredTree`]: a directory, a deleted file or directory
/// that has one, or a directory synthesised from a path prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredNode {
    /// This node's single path component; empty for the root.
    pub name: String,
    /// Normalised path from the volume root (`/` for the root).
    pub path: String,
    /// Index of [`Item`] in the slice the tree was built from, when known.
    pub index: Option<usize>,
    /// The deleted entry at this path, when one was listed there. `None` for
    /// a directory that exists only as the prefix of a child's path.
    pub item: Option<Item>,
    /// Child entries, directories first then by name.
    pub children: Vec<RecoveredNode>,
}

impl RecoveredNode {
    /// Whether this node is a directory: an explicit directory, a
    /// synthesised prefix, or a node other entries nest beneath (some
    /// readers list a deleted directory with `is_dir` clear).
    pub fn is_dir(&self) -> bool {
        !self.children.is_empty() || self.item.as_ref().is_none_or(|item| item.is_dir)
    }

    /// Whether no listed entry sits at this path.
    pub fn is_implicit(&self) -> bool {
        self.item.is_none()
    }

    /// Listed entries in this subtree, this node included. Iterative, so a
    /// hostile path cannot overflow the stack here.
    pub fn item_count(&self) -> usize {
        let mut count = 0usize;
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            if node.item.is_some() {
                count += 1;
            }
            stack.extend(node.children.iter());
        }
        count
    }

    /// This subtree in pre-order: the node, then each child's subtree in
    /// child order. Iterative.
    pub fn flatten(&self) -> Vec<&RecoveredNode> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            out.push(node);
            stack.extend(node.children.iter().rev());
        }
        out
    }
}

/// The deleted entries of a volume grouped into a directory tree.
///
/// Built by [`RecoveredTree::from_items`] (or [`Volume::recovered_tree`])
/// from the [`Item`]s with `deleted` set. Paths are normalised before
/// grouping: splitting is on `/` only (a backslash is an ordinary name
/// character), empty and `.` components are dropped, `..` pops the previous
/// component lexically and is ignored at the root, and a relative path
/// groups exactly like the same absolute one. A path deeper than
/// `PATH_DEPTH_MAX` (128) components is collapsed: the first 127 components
/// stay nodes and the rest join into the leaf name, so neither construction
/// nor dropping the tree recurses deeper than that. A deleted parent
/// directory merges with the prefix its children synthesised, in any order;
/// extra items at one path stay as sibling duplicates in input order, the
/// first of them carrying any children. Items at the root path attach to
/// the root; further root duplicates land in [`RecoveredTree::unplaced`]
/// rather than being lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredTree {
    /// The volume root, path `/`.
    pub root: RecoveredNode,
    /// Top-level nodes for entries whose parent chain is unknown: a first
    /// component of exactly `<unknown>` (the NTFS `path_guess` sentinel,
    /// e.g. `/<unknown>/gone/lost.txt`) is stripped into this bucket, while
    /// node paths keep the `/<unknown>` prefix. Chains under one unknown
    /// ancestor group together by their known suffix.
    pub unknown: Vec<RecoveredNode>,
    /// Deleted root-path duplicates beyond the first, in input order.
    pub unplaced: Vec<Item>,
}

/// Path components of a deleted entry, normalised as documented on
/// [`RecoveredTree`]: at most `PATH_DEPTH_MAX`, the leaf joining any excess.
fn recovered_components(path: &str) -> Vec<String> {
    let mut components: Vec<String> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            name => components.push(name.to_string()),
        }
    }
    if components.len() > PATH_DEPTH_MAX {
        let tail = components.split_off(PATH_DEPTH_MAX - 1).join("/");
        components.push(tail);
    }
    components
}

fn recovered_join(prefix: &str, name: &str) -> String {
    match prefix {
        "" | "/" => format!("/{name}"),
        _ => format!("{prefix}/{name}"),
    }
}

/// Insert one entry under `children`. Recursion depth is the component
/// count, capped by [`recovered_components`] at `PATH_DEPTH_MAX`.
fn insert_recovered(
    children: &mut Vec<RecoveredNode>,
    prefix: &str,
    components: &[String],
    index: usize,
    item: &Item,
) {
    let name = &components[0];
    let path = recovered_join(prefix, name);
    let position = match children.iter().position(|node| node.name == *name) {
        Some(position) => position,
        None => {
            children.push(RecoveredNode {
                name: name.clone(),
                path: path.clone(),
                index: None,
                item: None,
                children: Vec::new(),
            });
            children.len() - 1
        }
    };
    if components.len() == 1 {
        if children[position].item.is_none() {
            children[position].index = Some(index);
            children[position].item = Some(item.clone());
        } else {
            children.push(RecoveredNode {
                name: name.clone(),
                path,
                index: Some(index),
                item: Some(item.clone()),
                children: Vec::new(),
            });
        }
        return;
    }
    let prefix = children[position].path.clone();
    insert_recovered(
        &mut children[position].children,
        &prefix,
        &components[1..],
        index,
        item,
    );
}

/// Directories first, then name; the stable sort keeps duplicate leaves in
/// input order. Depth is capped like [`insert_recovered`]'s.
fn sort_recovered(children: &mut Vec<RecoveredNode>) {
    children.sort_by(|left, right| {
        (!left.is_dir())
            .cmp(&(!right.is_dir()))
            .then_with(|| left.name.cmp(&right.name))
    });
    for child in children {
        sort_recovered(&mut child.children);
    }
}

fn find_recovered<'a>(
    forest: &'a [RecoveredNode],
    components: &[String],
) -> Option<&'a RecoveredNode> {
    let mut level = forest;
    let mut found: Option<&RecoveredNode> = None;
    for component in components {
        found = level.iter().find(|node| node.name == *component);
        level = &found?.children;
    }
    found
}

impl RecoveredTree {
    /// Group the deleted entries of `items` (their positions become each
    /// node's [`RecoveredNode::index`]) into a tree. See the type docs for
    /// the normalisation rules; every deleted entry is either placed in the
    /// tree or, for root duplicates, kept in `unplaced`.
    pub fn from_items(items: &[Item]) -> Self {
        let mut tree = Self {
            root: RecoveredNode {
                name: String::new(),
                path: "/".to_string(),
                index: None,
                item: None,
                children: Vec::new(),
            },
            unknown: Vec::new(),
            unplaced: Vec::new(),
        };
        for (index, item) in items.iter().enumerate() {
            if !item.deleted {
                continue;
            }
            let components = recovered_components(&item.path);
            if components.is_empty() {
                if tree.root.item.is_none() {
                    tree.root.index = Some(index);
                    tree.root.item = Some(item.clone());
                } else {
                    tree.unplaced.push(item.clone());
                }
            } else if components[0] == "<unknown>" {
                if components.len() == 1 {
                    insert_recovered(&mut tree.unknown, "", &components, index, item);
                } else {
                    insert_recovered(
                        &mut tree.unknown,
                        "/<unknown>",
                        &components[1..],
                        index,
                        item,
                    );
                }
            } else {
                insert_recovered(&mut tree.root.children, "/", &components, index, item);
            }
        }
        sort_recovered(&mut tree.root.children);
        sort_recovered(&mut tree.unknown);
        tree
    }

    /// Placed deleted entries, root and unknown bucket together; root
    /// duplicates in `unplaced` are not counted.
    pub fn len(&self) -> usize {
        self.root.item_count()
            + self
                .unknown
                .iter()
                .map(RecoveredNode::item_count)
                .sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Placed entries whose parent chain is unknown.
    pub fn unknown_len(&self) -> usize {
        self.unknown
            .iter()
            .map(RecoveredNode::item_count)
            .sum::<usize>()
    }

    /// Every node in tree order: the root subtree, then the unknown bucket.
    pub fn flatten(&self) -> Vec<&RecoveredNode> {
        let mut out = self.root.flatten();
        for node in &self.unknown {
            out.extend(node.flatten());
        }
        out
    }

    /// The nodes carrying a listed entry, sorted by path then input index
    /// (duplicate paths keep input order).
    pub fn entries(&self) -> Vec<&RecoveredNode> {
        let mut entries: Vec<&RecoveredNode> = self
            .flatten()
            .into_iter()
            .filter(|node| node.item.is_some())
            .collect();
        entries.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.index.cmp(&right.index))
        });
        entries
    }

    /// The first node at `path`, normalised like entry paths (so
    /// `find("a//b")` and `find("/a/./b")` agree); `None` when absent.
    pub fn find(&self, path: &str) -> Option<&RecoveredNode> {
        let components = recovered_components(path);
        if components.is_empty() {
            return Some(&self.root);
        }
        if components[0] == "<unknown>" {
            if components.len() == 1 {
                return self.unknown.iter().find(|node| node.name == "<unknown>");
            }
            return find_recovered(&self.unknown, &components[1..]);
        }
        find_recovered(&self.root.children, &components)
    }
}

/// Seconds from 1601 to 1970, the difference between FILETIME and Unix time.
const FILETIME_UNIX_SECONDS: i64 = 11_644_473_600;
/// Seconds from 1904, the classic Mac epoch, to 1970.
const MAC_UNIX_SECONDS: i64 = 2_082_844_800;

fn filetime_seconds(filetime: u64) -> i64 {
    (filetime / 10_000_000) as i64 - FILETIME_UNIX_SECONDS
}

fn mac_seconds(mac: u32) -> Option<i64> {
    (mac != 0).then(|| i64::from(mac) - MAC_UNIX_SECONDS)
}

/// Unix seconds of a calendar date and time, `None` for a blank one.
fn civil_seconds(date: (u16, u8, u8), time: (u8, u8, u8)) -> Option<i64> {
    let (year, month, day) = (i64::from(date.0), i64::from(date.1), i64::from(date.2));
    if year == 0 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days since 1970-01-01, with years starting in March.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + i64::from(time.0) * 3600 + i64::from(time.1) * 60 + i64::from(time.2))
}

enum Reader<'a> {
    Basic(Box<filesystem::Filesystem<'a>>, Vec<filesystem::FsEntry>),
    Ntfs(
        Box<ntfs::Ntfs<'a>>,
        Vec<ntfs::Entry>,
        Vec<ntfs::DeletedEntry>,
    ),
    Hfs(Box<hfs::Hfs>, Vec<hfs::Entry>),
    HfsPlus(Box<hfsplus::HfsPlus<'a>>, Vec<hfsplus::Entry>),
    Apfs(Box<apfs::ApfsContainer<'a>>, Vec<(usize, u64)>),
    Btrfs(Box<btrfs::Btrfs>, Vec<btrfs::Entry>),
    Xfs(Box<xfs::Xfs<'a>>, Vec<xfs::Entry>, Vec<xfs::DeletedInode>),
    Iso(Box<iso9660::Iso9660<'a>>, Vec<iso9660::Entry>),
    Udf(Box<udf::Udf<'a>>, Vec<udf::Entry>),
    Squashfs(Box<squashfs::Squashfs<'a>>, Vec<squashfs::Entry>),
    Jfs(Box<jfs::Jfs<'a>>, Vec<jfs::Entry>, Vec<jfs::DeletedInode>),
    Hpfs(Box<hpfs::Hpfs<'a>>, Vec<hpfs::Entry>),
    ReiserFs(Box<reiserfs::ReiserFs>, Vec<reiserfs::Entry>),
    Reiser4(Box<reiser4::Reiser4>, Vec<reiser4::Entry>),
    Ufs(Box<ufs::Ufs<'a>>, Vec<ufs::Entry>, Vec<ufs::DeletedInode>),
    Qnx(Box<qnx::Qnx<'a>>, Vec<qnx::Entry>, Vec<qnx::DeletedInode>),
    Jffs2(Box<jffs2::Jffs2>, Vec<jffs2::Entry>),
    F2fs(Box<f2fs::F2fs<'a>>, Vec<f2fs::Entry>),
    Minix(Box<minix::Minix<'a>>, Vec<minix::Entry>),
    Zfs(Box<zfs::Zfs<'a>>, Vec<(usize, zfs::Entry)>),
    Ubi {
        reader: Box<ubi::Reader<'a>>,
    },
    Ubifs(Box<ubifs::Image>),
    /// A volume assembled from LVM, LDM or md RAID metadata. The assembled
    /// bytes are owned here; the filesystem inside them is re-opened from
    /// these bytes on every read, at the assembly depth that recognised it.
    Assembled {
        bytes: Vec<u8>,
        sector_size: usize,
        depth: usize,
    },
}

/// Deepest nesting of assembled volumes [`Volume::open`] unpacks: an LV may
/// hold an md member, and so on, but hostile self-similar metadata must stop.
const ASSEMBLED_DEPTH_MAX: usize = 4;

/// Largest shadow-copy volume [`Volume::open_shadow`] materializes: 1 GiB,
/// the reconstruction cap forensic tools document for a snapshot.
const MAX_SHADOW_VOLUME_BYTES: u64 = 1024 * 1024 * 1024;

/// A filesystem opened from the bytes of one volume.
pub struct Volume<'a> {
    kind: String,
    items: Vec<Item>,
    reader: Reader<'a>,
}

fn has(bytes: &[u8], at: usize, magic: &[u8]) -> bool {
    bytes.get(at..at + magic.len()) == Some(magic)
}

/// List the entries of a reader whose entry type has `path`, `size` and
/// `is_dir`; `$time` gives an entry's modification time.
macro_rules! listed {
    ($variant:ident, $reader:expr, $entries:expr, $kind:expr, $time:expr) => {{
        let entries = $entries;
        let items = entries
            .iter()
            .map(|entry| Item::new(entry.path.clone(), entry.size, entry.is_dir).at($time(entry)))
            .collect();
        Some(Volume {
            kind: $kind.to_string(),
            items,
            reader: Reader::$variant(Box::new($reader), entries),
        })
    }};
}

/// An md array's label: level and set name, for the volume kind string.
fn md_label(superblock: &raid::MdSuperblock) -> String {
    match superblock.level() {
        -1 => "md linear".to_string(),
        level if superblock.set_name().is_empty() => format!("md RAID{level}"),
        level => format!("md RAID{level} {}", superblock.set_name()),
    }
}

/// An LVM identifier without dashes or case, so a label UUID matches the
/// dashed form the metadata carries.
fn normalised_id(id: &str) -> String {
    id.chars()
        .filter(|character| *character != '-')
        .flat_map(|character| character.to_lowercase())
        .collect()
}

/// Name shown for a UBI volume: its name, or `vol-<id>` when it has none.
fn volume_name(record: &ubi::VolumeRecord) -> String {
    if record.name.is_empty() {
        format!("vol-{}", record.vol_id)
    } else {
        record.name.clone()
    }
}

/// Find the first UBI volume whose payload starts with a UBIFS superblock and
/// open it.
fn ubifs_volume(reader: &ubi::Reader<'_>) -> Option<(String, ubifs::Image)> {
    for record in reader.records() {
        let Some(payload) = reader.read_volume(record.vol_id) else {
            continue;
        };
        if !payload.starts_with(&[0x31, 0x18, 0x10, 0x06]) {
            continue;
        }
        let image = ubifs::Image::from_bytes(payload);
        if image.superblock().is_some() {
            return Some((volume_name(record), image));
        }
    }
    None
}

/// Volume items for the files and directories of a UBIFS image.
fn ubifs_items(files: &[ubifs::FileEntry]) -> Vec<Item> {
    let mut items: Vec<Item> = files
        .iter()
        .map(|entry| Item::new(entry.path.clone(), entry.size, entry.is_dir).at(entry.modified))
        .collect();
    if items.is_empty() {
        items.push(Item::new("/".to_string(), 0, true));
    }
    items
}

/// Item for a deleted inode record that carries no name: the inode number
/// is all that survives, so the path is built from it.
fn deleted_inode_item(inode: u64, size: u64, is_dir: bool, modified: Option<i64>) -> Item {
    Item {
        deleted: true,
        ..Item::new(format!("/.deleted-inode-{inode}"), size, is_dir).at(modified)
    }
}

impl<'a> Volume<'a> {
    /// Open the filesystem that starts at `bytes[0]`, recognised by its magic.
    ///
    /// When `bytes` is not itself a filesystem but carries storage metadata
    /// — an LVM2 physical volume, a Windows dynamic (LDM) disk, or one
    /// member of an md RAID array — the volumes that metadata describes are
    /// assembled read-only from these bytes and the first of them holding a
    /// recognised filesystem is opened instead. Assembly never writes to the
    /// source: the assembled bytes are a fresh buffer.
    pub fn open(bytes: &'a [u8], sector_size: usize) -> Option<Self> {
        Self::open_at(bytes, sector_size, 0)
    }

    /// Open an assembled volume from one image per member disk.
    ///
    /// `images` are the member images in any order for md RAID (roles come
    /// from the superblocks) and matched to their physical volumes or LDM
    /// disks by UUID/GUID for LVM and LDM. Single-disk cases behave like
    /// [`Self::open`]; multi-disk cases (a striped LV, a spanned LDM volume,
    /// RAID 0/5/6, nested RAID 50/60) become browsable here even though the
    /// file-at-a-time `fs` and GUI paths see only one image. The first
    /// assembled volume holding a recognised filesystem wins; `None` when
    /// none does. Read-only, and bounded by the assemblers' own caps.
    pub fn open_assembled(images: &[&[u8]], sector_size: usize) -> Option<Self> {
        Self::open_lvm_many(images, sector_size, 0)
            .or_else(|| Self::open_ldm_many(images, sector_size, 0))
            .or_else(|| Self::open_md_many(images, sector_size, 0))
            .or_else(|| Self::open_btrfs_many(images))
    }

    /// Open a multi-device Btrfs filesystem from its member devices, in
    /// any order: the chunk mapping (single, RAID0, RAID1, RAID10,
    /// RAID1C3/C4, RAID5, RAID6) is applied by
    /// the Btrfs reader itself, which owns copies of the device images.
    fn open_btrfs_many<'b>(images: &[&[u8]]) -> Option<Volume<'b>> {
        if images.len() < 2 {
            return None;
        }
        let reader = btrfs::Btrfs::parse_devices(images).ok()?;
        let entries = reader.entries();
        listed!(Btrfs, reader, entries, "btrfs", |e: &btrfs::Entry| {
            i64::try_from(e.mtime.seconds).ok()
        })
    }

    /// Open the filesystem of one VSS shadow copy, as it was when the copy
    /// was taken.
    ///
    /// The copy's logical volume is read through its
    /// [`ShadowSectorSource`](vss::ShadowSectorSource) — stored diff-area
    /// blocks over the live volume in `image` — into a bounded buffer
    /// (at most [`MAX_SHADOW_VOLUME_BYTES`]), then opened like any other
    /// assembled volume. `None` when the copy is empty or over the cap,
    /// when backing data is missing from `image`, or when no filesystem
    /// is recognised in the result. Unlike
    /// [`Vss::materialize`](vss::Vss::materialize) this refuses a volume
    /// whose backing is incomplete instead of zero-filling it, and unlike
    /// [`vss::open_shadow`] it is not NTFS-only: every filesystem
    /// [`Self::open`] knows is browsable through a shadow copy. Read-only.
    pub fn open_shadow(image: &[u8], copy: &vss::ShadowCopy, sector_size: usize) -> Option<Self> {
        use std::io::Read as _;
        let length = copy.original_length;
        if length == 0 || length > MAX_SHADOW_VOLUME_BYTES {
            return None;
        }
        let total = usize::try_from(length).ok()?;
        let sector = u32::try_from(sector_size).unwrap_or(512);
        let mut source = copy.sector_source(image, sector);
        let mut bytes = vec![0u8; total];
        source.read_exact(&mut bytes).ok()?;
        Self::wrap_assembled(bytes, sector_size, 0, copy.label())
    }

    /// Open the layered volume of a shadow-copy diff chain (oldest copy
    /// first, newest stored blocks win), like [`Self::open_shadow`] but for
    /// [`ShadowChain::materialize`](vss::ShadowChain::materialize)'s layered
    /// view. Missing backing bytes in the chain materialisation read as
    /// zeros (the kernel's layered semantics); an empty chain, a head over
    /// the reconstruction cap, or no recognised filesystem yields `None`.
    pub fn open_shadow_chain(
        image: &[u8],
        chain: &vss::ShadowChain<'_>,
        sector_size: usize,
    ) -> Option<Self> {
        let head = chain.head()?;
        let label = format!(
            "shadow chain ({} copies) of {}",
            chain.len(),
            head.device_name
        );
        let bytes = chain
            .materialize(image, MAX_SHADOW_VOLUME_BYTES as usize)
            .ok()?;
        Self::wrap_assembled(bytes, sector_size, 0, label)
    }

    /// [`Self::open`] at an assembly nesting depth; assembled volumes are
    /// only unpacked while `depth` is below [`ASSEMBLED_DEPTH_MAX`].
    fn open_at<'b>(bytes: &'b [u8], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        if depth < ASSEMBLED_DEPTH_MAX {
            if let Some(volume) = Self::open_lvm(bytes, sector_size, depth) {
                return Some(volume);
            }
            if let Some(volume) = Self::open_ldm(bytes, sector_size, depth) {
                return Some(volume);
            }
            if let Some(volume) = Self::open_md(bytes, sector_size, depth) {
                return Some(volume);
            }
        }
        Self::open_bare(bytes, sector_size, depth)
    }

    /// Wrap assembled `bytes`: open the filesystem inside them (one depth
    /// deeper), keep its listing, and own the bytes for later reads.
    fn wrap_assembled<'b>(
        bytes: Vec<u8>,
        sector_size: usize,
        depth: usize,
        label: String,
    ) -> Option<Volume<'b>> {
        let (kind, items) = {
            let inner = Self::open_at(&bytes, sector_size, depth + 1)?;
            (inner.kind().to_string(), inner.items.clone())
        };
        Some(Volume {
            kind: format!("{kind} ({label})"),
            items,
            reader: Reader::Assembled {
                bytes,
                sector_size,
                depth: depth + 1,
            },
        })
    }

    /// The first LV of the physical volume in `bytes` that assembles from
    /// this image alone and holds a recognised filesystem.
    fn open_lvm<'b>(bytes: &'b [u8], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        if !has(bytes, lvm::LABEL_OFFSET, lvm::LABEL_ID) {
            return None;
        }
        let pv = lvm::Lvm::parse(bytes).ok()?;
        for lv in pv.logical_volumes() {
            let data = pv
                .read_lv(bytes, &lv.name)
                .or_else(|| pv.read_thin_lv(bytes, &lv.name));
            if let Some(data) = data
                && let Some(volume) =
                    Self::wrap_assembled(data, sector_size, depth, format!("LVM {}", lv.name))
            {
                return Some(volume);
            }
        }
        None
    }

    /// The first LVM LV assembled from `images`, matched to their physical
    /// volumes by the UUID in each image's label.
    fn open_lvm_many<'b>(images: &[&[u8]], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        let mut carrier: Option<lvm::Lvm> = None;
        let mut uuids: Vec<String> = Vec::with_capacity(images.len());
        for image in images {
            match lvm::Lvm::parse(image) {
                Ok(parsed) => {
                    uuids.push(normalised_id(parsed.pv_uuid()));
                    if carrier.is_none() {
                        carrier = Some(parsed);
                    }
                }
                Err(_) => uuids.push(String::new()),
            }
        }
        let pv = carrier?;
        let pvs = pv.physical_volumes();
        let mut mapped: Vec<Option<&[u8]>> = Vec::with_capacity(pvs.len());
        for physical in pvs {
            let id = normalised_id(&physical.id);
            mapped.push(
                uuids
                    .iter()
                    .zip(images.iter())
                    .find(|(uuid, _)| !uuid.is_empty() && **uuid == id)
                    .map(|(_, image)| *image),
            );
        }
        for lv in pv.logical_volumes() {
            let data = pv
                .read_lv_from(&mapped, &lv.name)
                .filter(|_| mapped.iter().any(Option::is_some))
                .or_else(|| pv.read_thin_lv_from(&mapped, &lv.name));
            if let Some(data) = data
                && let Some(volume) =
                    Self::wrap_assembled(data, sector_size, depth, format!("LVM {}", lv.name))
            {
                return Some(volume);
            }
        }
        None
    }

    /// The first LDM volume of the dynamic disk in `bytes` that assembles
    /// from this image alone and holds a recognised filesystem.
    fn open_ldm<'b>(bytes: &'b [u8], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        for member_sector in [sector_size, ldm::LDM_SECTOR_SIZE] {
            let Ok(database) = ldm::Ldm::parse(bytes, member_sector) else {
                continue;
            };
            for volume in database.volumes() {
                let Some(data) = database.read_volume(bytes, &volume) else {
                    continue;
                };
                if let Some(wrapped) =
                    Self::wrap_assembled(data, sector_size, depth, format!("LDM {}", volume.name))
                {
                    return Some(wrapped);
                }
            }
            return None;
        }
        None
    }

    /// The first LDM volume assembled from `images`, matched to their disk
    /// objects by the GUID in each image's private header.
    fn open_ldm_many<'b>(images: &[&[u8]], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        for member_sector in [sector_size, ldm::LDM_SECTOR_SIZE] {
            let mut carrier: Option<ldm::Ldm> = None;
            let mut guids: Vec<String> = Vec::with_capacity(images.len());
            for image in images {
                match ldm::Ldm::parse(image, member_sector) {
                    Ok(parsed) => {
                        guids.push(parsed.private_header().disk_guid.clone());
                        if carrier.is_none() {
                            carrier = Some(parsed);
                        }
                    }
                    Err(_) => guids.push(String::new()),
                }
            }
            let Some(database) = carrier else {
                continue;
            };
            let disks = database.disks();
            let mut mapped: Vec<&[u8]> = Vec::with_capacity(disks.len());
            for disk in disks {
                mapped.push(
                    guids
                        .iter()
                        .zip(images.iter())
                        .find(|(guid, _)| !guid.is_empty() && guid.eq_ignore_ascii_case(&disk.guid))
                        .map(|(_, image)| *image)
                        .unwrap_or(&[]),
                );
            }
            if mapped.iter().all(|image| image.is_empty()) && images.len() == disks.len() {
                mapped.copy_from_slice(images);
            }
            for volume in database.volumes() {
                let Some(data) = database.read_volume_across(&mapped, &volume) else {
                    continue;
                };
                if let Some(wrapped) =
                    Self::wrap_assembled(data, sector_size, depth, format!("LDM {}", volume.name))
                {
                    return Some(wrapped);
                }
            }
            return None;
        }
        None
    }

    /// The md array assembled from the single member in `bytes`, when one
    /// member alone is a complete (possibly degraded) array: linear and
    /// RAID1. Other levels need their other members; see
    /// [`Self::open_assembled`].
    fn open_md<'b>(bytes: &'b [u8], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        let superblock = raid::MdSuperblock::parse(bytes)?;
        let data = raid::assemble(&[bytes]).ok()?;
        let label = md_label(&superblock);
        Self::wrap_assembled(data, sector_size, depth, label)
    }

    /// The md array assembled from all `images`, nested arrays included.
    fn open_md_many<'b>(images: &[&[u8]], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        let Some(superblock) = images
            .iter()
            .filter_map(|image| raid::MdSuperblock::parse(image))
            .next()
        else {
            return None;
        };
        let label = md_label(&superblock);
        if let Ok(data) = raid::assemble(images)
            && let Some(volume) = Self::wrap_assembled(data, sector_size, depth, label.clone())
        {
            return Some(volume);
        }
        for data in raid::assemble_nested(images).ok()? {
            if let Some(volume) = Self::wrap_assembled(data, sector_size, depth, label.clone()) {
                return Some(volume);
            }
        }
        None
    }

    /// Open the filesystem that starts at `bytes[0]`, recognised by its magic.
    fn open_bare<'b>(bytes: &'b [u8], sector_size: usize, depth: usize) -> Option<Volume<'b>> {
        if has(bytes, 0, b"UBI#")
            && let Ok(reader) = ubi::Reader::parse(bytes)
        {
            if let Some((vname, image)) = ubifs_volume(&reader) {
                let items = ubifs_items(image.files());
                return Some(Volume {
                    kind: format!("UBIFS (UBI volume {vname})"),
                    items,
                    reader: Reader::Ubifs(Box::new(image)),
                });
            }
            let items = reader
                .records()
                .iter()
                .map(|record| Item::new(volume_name(record), 0, false))
                .collect();
            return Some(Volume {
                kind: "UBI".to_string(),
                items,
                reader: Reader::Ubi {
                    reader: Box::new(reader),
                },
            });
        }
        if has(bytes, 0, &[0x31, 0x18, 0x10, 0x06]) {
            let image = ubifs::Image::parse(bytes);
            if image.superblock().is_some() {
                let items = ubifs_items(image.files());
                return Some(Volume {
                    kind: "UBIFS".to_string(),
                    items,
                    reader: Reader::Ubifs(Box::new(image)),
                });
            }
        }
        if has(bytes, 3, b"NTFS    ") {
            return Self::open_ntfs(bytes);
        }
        if has(bytes, 1024, b"H+") || has(bytes, 1024, b"HX") {
            let reader = hfsplus::HfsPlus::parse(bytes).ok()?;
            // A journaled volume with a dirty journal (a crashed or
            // in-progress Time Machine backup) must not silently present
            // its stale catalog: replay the committed transactions in
            // memory and open the replayed image (owned bytes, re-opened
            // at depth+1 so the replay is not applied twice). A clean
            // journal (start == end) is a no-op identical open.
            if depth == 0
                && bytes.len() as u64 <= MAX_SHADOW_VOLUME_BYTES
                && reader.replay_journal().dirty
                && let Some(replayed) = reader.replayed_image()
                && let Some(volume) = Self::wrap_assembled(
                    replayed,
                    sector_size,
                    depth,
                    "journal replayed".to_string(),
                )
            {
                return Some(volume);
            }
            let kind = if reader.volume_info().is_hfsx {
                "HFSX"
            } else {
                "HFS+"
            };
            let mut entries = reader.entries();
            let live = entries.len();
            entries.extend(reader.deleted_entries());
            let mut volume = listed!(HfsPlus, reader, entries, kind, |e: &hfsplus::Entry| {
                mac_seconds(e.modified)
            })?;
            volume.mark_deleted(live);
            return Some(volume);
        }
        if has(bytes, 1024, b"BD") {
            let reader = hfs::Hfs::parse(bytes).ok()?;
            let mut entries = reader.entries();
            let live = entries.len();
            entries.extend(reader.deleted_entries());
            let items = entries
                .iter()
                .map(|entry| {
                    Item::new(entry.path.clone(), entry.size, entry.is_dir)
                        .at(mac_seconds(entry.modified))
                })
                .collect();
            let mut volume = Volume {
                kind: "HFS".to_string(),
                items,
                reader: Reader::Hfs(Box::new(reader), entries),
            };
            volume.mark_deleted(live);
            return Some(volume);
        }
        if has(bytes, 32, b"NXSB") {
            return Self::open_apfs(bytes);
        }
        if has(bytes, 0x10040, b"_BHRfS_M") {
            let reader = btrfs::Btrfs::parse(bytes).ok()?;
            let entries = reader.entries();
            return listed!(Btrfs, reader, entries, "btrfs", |e: &btrfs::Entry| {
                i64::try_from(e.mtime.seconds).ok()
            });
        }
        if has(bytes, 0, b"XFSB") {
            let reader = xfs::Xfs::parse(bytes).ok()?;
            let entries = reader.entries();
            let deleted = reader.deleted_inodes().to_vec();
            let mut items: Vec<Item> = entries
                .iter()
                .map(|entry| {
                    Item::new(entry.path.clone(), entry.size, entry.is_dir).at(entry.mtime.secs)
                })
                .collect();
            items.extend(deleted.iter().map(|entry| {
                deleted_inode_item(
                    entry.inode.ino,
                    entry.inode.size,
                    entry.inode.is_dir(),
                    Some(entry.inode.mtime.secs),
                )
            }));
            return Some(Volume {
                kind: "XFS".to_string(),
                items,
                reader: Reader::Xfs(Box::new(reader), entries, deleted),
            });
        }
        if has(bytes, 0, b"hsqs") || has(bytes, 0, b"sqsh") {
            let reader = squashfs::Squashfs::parse(bytes).ok()?;
            let entries = reader.entries();
            return listed!(
                Squashfs,
                reader,
                entries,
                "SquashFS",
                |e: &squashfs::Entry| { Some(i64::from(e.mtime)) }
            );
        }
        // Bridge discs carry both; UDF has the longer names and sizes.
        let udf_recognised = (16..32).any(|sector| {
            has(bytes, sector * 2048 + 1, b"NSR02") || has(bytes, sector * 2048 + 1, b"NSR03")
        });
        if udf_recognised && let Ok(reader) = udf::Udf::parse(bytes, 2048) {
            let entries = reader.entries();
            return listed!(Udf, reader, entries, "UDF", |e: &udf::Entry| {
                let time = e.timestamps.modification?;
                civil_seconds(
                    (time.year, time.month, time.day),
                    (time.hour, time.minute, time.second),
                )
            });
        }
        if has(bytes, 32769, b"CD001") {
            let reader = iso9660::Iso9660::parse(bytes).ok()?;
            let entries = reader.entries();
            return listed!(Iso, reader, entries, "ISO 9660", |e: &iso9660::Entry| {
                let time = e.timestamp?;
                civil_seconds(
                    (time.year, time.month, time.day),
                    (time.hour, time.minute, time.second),
                )
            });
        }
        if has(bytes, 32768, b"JFS1") {
            let reader = jfs::Jfs::parse(bytes).ok()?;
            let entries = reader.entries();
            let deleted = reader.deleted_inodes();
            let mut items: Vec<Item> = entries
                .iter()
                .map(|entry| {
                    Item::new(entry.path.clone(), entry.size, entry.is_dir)
                        .at(i64::from(entry.mtime.secs))
                })
                .collect();
            items.extend(deleted.iter().map(|entry| {
                deleted_inode_item(
                    u64::from(entry.ino),
                    entry.size,
                    entry.mode & 0xf000 == 0x4000,
                    Some(i64::from(entry.mtime.secs)),
                )
            }));
            return Some(Volume {
                kind: "JFS".to_string(),
                items,
                reader: Reader::Jfs(Box::new(reader), entries, deleted),
            });
        }
        if has(bytes, 16 * 512, &0xF995_E849u32.to_le_bytes()) {
            let reader = hpfs::Hpfs::parse(bytes, sector_size).ok()?;
            let entries = reader.entries();
            return listed!(Hpfs, reader, entries, "HPFS", |e: &hpfs::Entry| Some(
                i64::from(e.modified)
            ));
        }
        if has(bytes, 65536 + 52, b"ReIsEr4") || has(bytes, 65536, b"ReIsEr4") {
            let reader = reiser4::Reiser4::parse(bytes).ok()?;
            let entries = reader.entries().ok()?;
            return listed!(Reiser4, reader, entries, "Reiser4", |e: &reiser4::Entry| {
                Some(i64::from(e.mtime))
            });
        }
        if has(bytes, 65536 + 52, b"ReIsEr") || has(bytes, 8192 + 52, b"ReIsEr") {
            let reader = reiserfs::ReiserFs::parse(bytes).ok()?;
            let entries = reader.entries();
            return listed!(
                ReiserFs,
                reader,
                entries,
                "ReiserFS",
                |e: &reiserfs::Entry| { Some(i64::from(e.mtime)) }
            );
        }
        if has(bytes, 0, &[0x85, 0x19]) || has(bytes, 0, &[0x19, 0x85]) {
            let reader = jffs2::Jffs2::parse(bytes, None);
            let entries = reader.entries();
            return listed!(Jffs2, reader, entries, "JFFS2", |e: &jffs2::Entry| Some(
                i64::from(e.mtime)
            ));
        }
        if has(bytes, 1024, &f2fs::F2FS_MAGIC.to_le_bytes())
            && let Ok(reader) = f2fs::F2fs::parse(bytes)
        {
            let entries = reader.entries();
            let items = entries
                .iter()
                .map(|entry| Item::new(entry.path.clone(), entry.size, entry.is_dir))
                .collect();
            return Some(Volume {
                kind: "F2FS".to_string(),
                items,
                reader: Reader::F2fs(Box::new(reader), entries),
            });
        }
        if let Ok(reader) = minix::Minix::parse(bytes) {
            let entries = reader.entries();
            let deleted = reader.deleted_inodes();
            let mut items: Vec<Item> = entries
                .iter()
                .map(|entry| Item::new(entry.path.clone(), u64::from(entry.size), entry.is_dir))
                .collect();
            // Minix deleted inodes have no content reader (their zones may
            // already be reused), so they are listed as metadata only.
            items.extend(deleted.iter().map(|entry| {
                deleted_inode_item(
                    u64::from(entry.ino),
                    u64::from(entry.size),
                    entry.mode & 0o170000 == 0o040000,
                    (entry.mtime != 0).then_some(i64::from(entry.mtime)),
                )
            }));
            return Some(Volume {
                kind: "Minix".to_string(),
                items,
                reader: Reader::Minix(Box::new(reader), entries),
            });
        }
        if bytes.len() >= 256 * 1024
            && let Ok(reader) = zfs::Zfs::parse(bytes)
        {
            let mut items = Vec::new();
            let mut keys = Vec::new();
            for (index, dataset) in reader.datasets().iter().enumerate() {
                let Ok(entries) = reader.entries(dataset) else {
                    continue;
                };
                let prefix = if reader.datasets().len() > 1 {
                    format!("/{}/", dataset.name)
                } else {
                    "/".to_string()
                };
                for entry in entries {
                    let path = format!("{prefix}{}", entry.path.trim_start_matches('/'));
                    items.push(Item::new(
                        path,
                        entry.size.unwrap_or(0),
                        entry.kind.is_dir(),
                    ));
                    keys.push((index, entry));
                }
            }
            if !items.is_empty() {
                return Some(Volume {
                    kind: "ZFS".to_string(),
                    items,
                    reader: Reader::Zfs(Box::new(reader), keys),
                });
            }
        }
        if let Ok(reader) = filesystem::Filesystem::open(bytes, sector_size) {
            let entries = reader.entries();
            let items = entries
                .iter()
                .map(|entry| {
                    let modified = entry.modified.and_then(|time| {
                        civil_seconds(
                            (time.year, time.month, time.day),
                            (time.hour, time.minute, time.second),
                        )
                    });
                    Item {
                        deleted: entry.deleted,
                        ..Item::new(entry.path.clone(), entry.size, entry.is_dir).at(modified)
                    }
                })
                .collect();
            return Some(Volume {
                kind: reader.kind().label().to_string(),
                items,
                reader: Reader::Basic(Box::new(reader), entries),
            });
        }
        // These have no magic at a fixed place that is cheap to test.
        if let Ok(reader) = ufs::Ufs::parse(bytes) {
            let entries = reader.entries();
            let deleted = reader.deleted_inodes();
            let mut items: Vec<Item> = entries
                .iter()
                .map(|entry| Item::new(entry.path.clone(), entry.size, entry.is_dir))
                .collect();
            items.extend(deleted.iter().map(|entry| {
                deleted_inode_item(
                    u64::from(entry.inode),
                    entry.size,
                    entry.mode & 0o170000 == 0o040000,
                    (entry.mtime.secs != 0).then_some(entry.mtime.secs),
                )
            }));
            return Some(Volume {
                kind: "UFS".to_string(),
                items,
                reader: Reader::Ufs(Box::new(reader), entries, deleted),
            });
        }
        let reader = qnx::Qnx::parse(bytes).ok()?;
        let entries = reader.entries();
        let deleted = reader.deleted_inodes();
        let mut items: Vec<Item> = entries
            .iter()
            .map(|entry| {
                Item::new(entry.path.clone(), entry.size, entry.is_dir)
                    .at(entry.modified.map(i64::from))
            })
            .collect();
        items.extend(deleted.iter().map(|entry| {
            deleted_inode_item(
                entry.inode,
                entry.size,
                entry.mode & 0xf000 == 0x4000,
                entry.modified.map(i64::from),
            )
        }));
        Some(Volume {
            kind: "QNX".to_string(),
            items,
            reader: Reader::Qnx(Box::new(reader), entries, deleted),
        })
    }

    fn mark_deleted(&mut self, live: usize) {
        for item in &mut self.items[live..] {
            item.deleted = true;
        }
    }

    fn open_ntfs<'b>(bytes: &'b [u8]) -> Option<Volume<'b>> {
        let reader = ntfs::Ntfs::parse(bytes).ok()?;
        let entries = reader.entries();
        let deleted = reader.deleted_entries().to_vec();
        let mut items: Vec<Item> = entries
            .iter()
            .map(|entry| {
                Item::new(entry.path.clone(), entry.size, entry.is_dir)
                    .at(entry.modified.map(filetime_seconds))
            })
            .collect();
        items.extend(deleted.iter().map(|entry| Item {
            deleted: true,
            ..Item::new(entry.path_guess.clone(), entry.size, entry.is_dir)
        }));
        Some(Volume {
            kind: "NTFS".to_string(),
            items,
            reader: Reader::Ntfs(Box::new(reader), entries, deleted),
        })
    }

    fn open_apfs<'b>(bytes: &'b [u8]) -> Option<Volume<'b>> {
        let container = apfs::ApfsContainer::parse(bytes).ok()?;
        let volumes = container.volumes();
        let mut items = Vec::new();
        let mut keys = Vec::new();
        for (index, volume) in volumes.iter().enumerate() {
            let entries = container.entries(index);
            let by_inode: HashMap<u64, &apfs::Entry> =
                entries.iter().map(|entry| (entry.inode, entry)).collect();
            for entry in &entries {
                let mut names = vec![entry.name.as_str()];
                let mut parent = entry.parent;
                while let Some(above) = by_inode.get(&parent)
                    && above.parent != above.inode
                    && names.len() < PATH_DEPTH_MAX
                {
                    // The root directory is inode 2 and has no path component.
                    if above.inode == 2 {
                        break;
                    }
                    names.push(above.name.as_str());
                    parent = above.parent;
                }
                if entry.inode == 2 {
                    continue;
                }
                if volumes.len() > 1 {
                    names.push(volume.name.as_str());
                }
                names.reverse();
                items.push(
                    Item::new(
                        format!("/{}", names.join("/")),
                        entry.size,
                        entry.kind == apfs::EntryKind::Directory,
                    )
                    .at((entry.modified / 1_000_000_000) as i64),
                );
                keys.push((index, entry.inode));
            }
        }
        Some(Volume {
            kind: "APFS".to_string(),
            items,
            reader: Reader::Apfs(Box::new(container), keys),
        })
    }

    /// The filesystem's name, such as `NTFS`.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Every file and directory, deleted ones included.
    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// The deleted entries grouped into a directory tree; see
    /// [`RecoveredTree::from_items`] for the grouping and normalisation
    /// rules. Node indices are positions in [`Self::items`].
    pub fn recovered_tree(&self) -> RecoveredTree {
        RecoveredTree::from_items(&self.items)
    }

    /// The content of the file at `index` in [`Self::items`], `None` for a
    /// directory or a file that cannot be read.
    pub fn read(&self, index: usize) -> Option<Vec<u8>> {
        if self.items.get(index)?.is_dir {
            return None;
        }
        match &self.reader {
            Reader::Basic(reader, entries) => reader.read_file(&entries[index]),
            Reader::Ntfs(reader, live, deleted) => match live.get(index) {
                Some(entry) => reader.read_file(entry).ok(),
                None => reader.recover_data(&deleted[index - live.len()]),
            },
            Reader::Hfs(reader, entries) => reader.read_file(&entries[index]),
            Reader::HfsPlus(reader, entries) => reader.read_contents(&entries[index]),
            Reader::Apfs(reader, keys) => {
                let (volume_index, inode) = keys[index];
                apfs_decmpfs_contents(reader, volume_index, inode)
                    .or_else(|| reader.read_file(volume_index, inode))
            }
            Reader::Btrfs(reader, entries) => reader.read_file(&entries[index]),
            Reader::Xfs(reader, entries, deleted) => match entries.get(index) {
                Some(entry) => reader.read_file(entry),
                None => deleted
                    .get(index - entries.len())
                    .and_then(|entry| reader.read_deleted(entry)),
            },
            Reader::Iso(reader, entries) => reader.read_file(&entries[index]).map(<[u8]>::to_vec),
            Reader::Udf(reader, entries) => reader.read_file(&entries[index]),
            Reader::Squashfs(reader, entries) => reader.read_file(&entries[index]),
            Reader::Jfs(reader, entries, deleted) => match entries.get(index) {
                Some(entry) => reader.read_file(entry),
                None => deleted
                    .get(index - entries.len())
                    .and_then(|entry| reader.read_deleted(entry)),
            },
            Reader::Hpfs(reader, entries) => reader.read_file(&entries[index]),
            Reader::ReiserFs(reader, entries) => reader.read_file(&entries[index]),
            Reader::Reiser4(reader, entries) => reader.read_file(&entries[index]),
            Reader::Ufs(reader, entries, deleted) => match entries.get(index) {
                Some(entry) => reader.read_file(entry),
                None => deleted
                    .get(index - entries.len())
                    .and_then(|entry| reader.read_deleted(entry)),
            },
            Reader::Qnx(reader, entries, deleted) => match entries.get(index) {
                Some(entry) => reader.read_file(entry),
                None => deleted
                    .get(index - entries.len())
                    .and_then(|entry| reader.read_deleted(entry)),
            },
            Reader::Jffs2(reader, entries) => reader.read_file(&entries[index]),
            Reader::F2fs(reader, entries) => reader.read_file(&entries[index]),
            // Deleted Minix inodes are metadata only: no content read.
            Reader::Minix(reader, entries) => match entries.get(index) {
                Some(entry) => reader.read_file(entry),
                None => None,
            },
            Reader::Zfs(reader, keys) => reader.read_file(&keys[index].1).ok(),
            Reader::Ubi { reader } => {
                let record = reader.records().get(index)?;
                reader.read_volume(record.vol_id)
            }
            Reader::Ubifs(image) => {
                let entry = image.files().get(index)?;
                if entry.is_dir {
                    return None;
                }
                image.read_file(entry.inode)
            }
            Reader::Assembled {
                bytes,
                sector_size,
                depth,
            } => Self::open_at(bytes, *sector_size, *depth)?.read(index),
        }
    }

    /// The journal replay state of an HFS+ volume presented as stored on
    /// disk (not replay-applied: those volumes come back as assembled
    /// readers, for which this is `None`). Callers warn from a dirty
    /// result instead of presenting a stale catalog silently.
    pub fn hfsplus_journal_replay(&self) -> Option<hfsplus::JournalReplay> {
        match &self.reader {
            Reader::HfsPlus(reader, _) => Some(reader.replay_journal()),
            _ => None,
        }
    }

    /// `(journaled bit, unclean-shutdown bit, journal info block present)`
    /// of an HFS+ volume, following an assembled reader to the volume
    /// inside it. `None` for other filesystems.
    pub fn hfsplus_journal_state(&self) -> Option<(bool, bool, bool)> {
        match &self.reader {
            Reader::HfsPlus(reader, _) => {
                let info = reader.volume_info();
                Some((
                    info.is_journaled(),
                    info.was_unclean_shutdown(),
                    info.journal_info_block != 0,
                ))
            }
            Reader::Assembled {
                bytes,
                sector_size,
                depth,
            } => Self::open_at(bytes, *sector_size, *depth)
                .and_then(|inner| inner.hfsplus_journal_state()),
            _ => None,
        }
    }

    /// The APFS snapshots of every volume in an APFS container, with the
    /// volume index each belongs to. Empty for other filesystems and for
    /// volumes without a snapshot tree.
    pub fn apfs_snapshots(&self) -> Vec<(usize, apfs::Snapshot)> {
        match &self.reader {
            Reader::Apfs(reader, _) => (0..reader.volumes().len())
                .flat_map(|index| {
                    reader
                        .snapshots(index)
                        .into_iter()
                        .map(move |snapshot| (index, snapshot))
                })
                .collect(),
            Reader::Assembled {
                bytes,
                sector_size,
                depth,
            } => Self::open_at(bytes, *sector_size, *depth)
                .map(|inner| inner.apfs_snapshots())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// The resource fork of the file at `index`, for extraction mirroring.
    /// HFS+ carries one in the resource fork; a decmpfs type-4/8 file's
    /// resource fork holds compressed payload (compression storage, not
    /// a resource fork), so it is not reported there. APFS stores the
    /// fork in the `com.apple.ResourceFork` extended attribute, mirrored
    /// as recorded. `None` for directories, other filesystems and files
    /// without a readable resource fork.
    pub fn resource_fork(&self, index: usize) -> Option<Vec<u8>> {
        if self.items.get(index)?.is_dir {
            return None;
        }
        match &self.reader {
            Reader::HfsPlus(reader, entries) => {
                let entry = entries.get(index)?;
                if matches!(reader.decmpfs_compression_type(entry), Some(4) | Some(8)) {
                    return None;
                }
                reader.read_resource_fork(entry)
            }
            Reader::Apfs(reader, keys) => {
                let &(volume_index, inode) = keys.get(index)?;
                let xattr = reader
                    .xattrs(volume_index, inode)
                    .into_iter()
                    .find(|xattr| xattr.name == "com.apple.ResourceFork")?;
                (!xattr.value.is_empty()).then_some(xattr.value)
            }
            _ => None,
        }
    }
}

/// Largest APFS decmpfs payload decoded at the volume layer, matching
/// the HFS+ reader's decompression cap.
const MAX_APFS_DECMPFS_BYTES: usize = 256 << 20;

/// The decompressed contents of an APFS file carrying a
/// `com.apple.decmpfs` extended attribute (types 1/3/4, as on HFS+:
/// stored, zlib in the attribute, zlib chunks in the
/// `com.apple.ResourceFork` attribute). `None` when the file is not
/// decmpfs-compressed or the payload does not decode, so the caller
/// falls back to the raw extent read.
fn apfs_decmpfs_contents(
    reader: &apfs::ApfsContainer,
    volume_index: usize,
    inode: u64,
) -> Option<Vec<u8>> {
    let xattrs = reader.xattrs(volume_index, inode);
    let header = xattrs
        .iter()
        .find(|xattr| xattr.name == "com.apple.decmpfs")?;
    let (compression_type, uncompressed_size, inline) =
        hfsplus::parse_decmpfs_header(&header.value)?;
    if uncompressed_size > MAX_APFS_DECMPFS_BYTES as u64 {
        return None;
    }
    let limit = usize::try_from(uncompressed_size).ok()?;
    match compression_type {
        1 => Some(inline.get(..limit.min(inline.len()))?.to_vec()),
        3 => crate::compress::decompress_as(crate::compress::Compression::Zlib, inline, limit).ok(),
        4 => {
            let fork = xattrs
                .iter()
                .find(|xattr| xattr.name == "com.apple.ResourceFork")?;
            hfsplus::HfsPlus::decode_type4(&fork.value, limit)
        }
        _ => None,
    }
}

/// What became of one item [`Volume::extract`] was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extracted {
    File(PathBuf),
    Directory,
    /// The root, or a name that would lead outside the output directory.
    Skipped,
    Unreadable,
}

/// Truncate one path component to the 255-byte per-component limit of
/// common filesystems (ext4/NTFS), at a UTF-8 char boundary: HFS+ names
/// can be 255 UTF-16 units (up to 765 UTF-8 bytes), which creation on the
/// host filesystem would reject with ENAMETOOLONG and lose the whole
/// file. Mirrors the CLI's `truncate_path_component`.
fn truncate_path_component(name: &str) -> &str {
    if name.len() <= 255 {
        return name;
    }
    let mut end = 255;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// `path` as a relative path that stays below the directory it is joined to.
fn relative_path(path: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => continue,
            ".." => return None,
            // A drive letter or stream name would be read as a prefix on Windows.
            name if cfg!(windows) && name.contains(':') => return None,
            name => out.push(truncate_path_component(name)),
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Best-effort POSIX user-xattr write for an extracted file.
#[doc(hidden)]
pub fn set_xattr(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        let cname = std::ffi::CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "xattr name contains NUL"))?;
        let rc = unsafe {
            libc::setxattr(
                cpath.as_ptr(),
                cname.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, name, value);
        Ok(())
    }
}

/// Best-effort mtime/atime update for an extracted file.
#[doc(hidden)]
pub fn set_modified_time(path: &Path, unix_seconds: i64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let seconds = libc::time_t::try_from(unix_seconds)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timestamp out of range"))?;
        let times = [
            libc::timespec {
                tv_sec: seconds,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: seconds,
                tv_nsec: 0,
            },
        ];
        let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, unix_seconds);
        Ok(())
    }
}

impl Volume<'_> {
    /// Write the item at `index` to its path below `directory`. A deleted file
    /// never replaces a file already there.
    pub fn extract(&self, index: usize, directory: &Path) -> io::Result<Extracted> {
        let Some(item) = self.items.get(index) else {
            return Ok(Extracted::Skipped);
        };
        let Some(relative) = relative_path(&item.path) else {
            return Ok(Extracted::Skipped);
        };
        let mut target = directory.join(relative);
        if item.is_dir {
            std::fs::create_dir_all(&target)?;
            return Ok(Extracted::Directory);
        }
        let Some(data) = self.read(index) else {
            return Ok(Extracted::Unreadable);
        };
        if item.deleted && target.exists() {
            let mut name = target.file_name().unwrap_or_default().to_os_string();
            name.push(format!(".deleted-{index}"));
            target.set_file_name(name);
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::fileio::write_file(&target, data)?;
        // Surface the recorded modification time when the filesystem has one;
        // a POSIX host cannot represent creation/access times portably here.
        if let Some(modified) = item.modified {
            let _ = set_modified_time(&target, modified);
        }
        // Mirror a resource fork beside the data fork as
        // `<name>..namedfork/rsrc`. macOS spells this
        // `<name>/..namedfork/rsrc` and traverses it in place; on a
        // POSIX host `<name>` is a regular file, so that path cannot
        // exist alongside it and the namedfork directory sits beside
        // the file instead.
        if let Some(resource) = self.resource_fork(index) {
            let name = target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let mut fork_target = target.clone();
            // The suffix counts toward the 255-byte component limit: a
            // file extracted under a truncated 255-byte name would
            // otherwise overflow it here.
            let fork_name = format!("{name}..namedfork");
            fork_target.set_file_name(truncate_path_component(&fork_name).to_string());
            let fork_target = fork_target.join("rsrc");
            if let Some(parent) = fork_target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            crate::fileio::write_file(&fork_target, &resource)?;
            // Also mirror the fork as a Linux user xattr where supported,
            // capped so a large resource fork cannot double disk usage.
            if resource.len() <= 1024 * 1024 {
                let _ = set_xattr(&target, "user.com.apple.ResourceFork", &resource);
            }
        }
        Ok(Extracted::File(target))
    }
}

/// Where a filesystem was found on a disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeRange {
    /// Byte offset of the volume.
    pub start: usize,
    /// Length in bytes, cut to the end of the disk.
    pub length: usize,
    /// Partition slot, `None` for a disk that is one volume.
    pub partition: Option<usize>,
}

/// The volumes of a disk: the disk itself when a filesystem starts at its
/// first byte, otherwise each partition of its table.
pub fn volume_ranges(disk: &[u8], sector_size: usize) -> Vec<VolumeRange> {
    let whole = VolumeRange {
        start: 0,
        length: disk.len(),
        partition: None,
    };
    if Volume::open(disk, sector_size).is_some() {
        return vec![whole];
    }
    partition::parse(disk, sector_size)
        .partitions
        .iter()
        .filter_map(|entry| {
            let start = usize::try_from(entry.start_lba)
                .ok()?
                .checked_mul(sector_size)?;
            let size = usize::try_from(entry.size_bytes(sector_size)).unwrap_or(usize::MAX);
            (start < disk.len() && !partition::is_extended(entry.type_id)).then(|| VolumeRange {
                start,
                length: size.min(disk.len() - start),
                partition: Some(entry.index),
            })
        })
        .collect()
}
