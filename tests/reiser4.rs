//! Reiser4 superblock and semantic-tree tests over hand-built images.

use hexcraft::reiser4::{
    FORMAT_MAJOR, FORMAT_MINOR, FORMAT40_MAGIC, MASTER_MAGIC, ROOT_DIRECTORY_OBJECTID, Reiser4,
    Reiser4Error, STATUS_CORRUPTED, STATUS_MAGIC, Version,
};

const BLOCK: usize = 4096;
const MASTER: usize = 64 * 1024;
const FORMAT: usize = MASTER + BLOCK;
const STATUS: usize = MASTER + 5 * BLOCK;
const IMAGE: usize = 256 * 1024;

// Blocks 16..21 hold the master, format and journal metadata.
const ROOT_BLOCK: u64 = 22;
const LEAF_BLOCK: u64 = 23;
const DATA_A: u64 = 30;
const DATA_B: u64 = 31;
const MKFS_ID: u32 = 0xDEAD_BEEF;

const ROOT_LOCALITY: u64 = 41;
const FILE_OID: u64 = 100;
const EXTENT_OID: u64 = 200;

const NODE40_MAGIC: u32 = 0x5234_4653;
const NODE41_MAGIC: u32 = 0x1905_1966;
const HASHED_NAME_MASK: u64 = 0x0100_0000_0000_0000;

const UUID: [u8; 16] = [
    0x30, 0x06, 0xce, 0xd1, 0x74, 0x90, 0x4e, 0xa8, 0xa9, 0xb8, 0xd8, 0x21, 0x43, 0xc6, 0xbe, 0xde,
];

const FILE_CONTENT: &[u8] = b"hello\n";

// ---- low-level writers ----------------------------------------------------

fn put(target: &mut [u8], at: usize, data: &[u8]) {
    target[at..at + data.len()].copy_from_slice(data);
}

fn le16(target: &mut [u8], at: usize, value: u16) {
    put(target, at, &value.to_le_bytes());
}

fn le32(target: &mut [u8], at: usize, value: u32) {
    put(target, at, &value.to_le_bytes());
}

fn le64(target: &mut [u8], at: usize, value: u64) {
    put(target, at, &value.to_le_bytes());
}

/// A 16-byte on-disk magic field: the text followed by zero padding.
fn magic(text: &[u8]) -> [u8; 16] {
    let mut field = [0u8; 16];
    field[..text.len()].copy_from_slice(text);
    field
}

// ---- superblocks ----------------------------------------------------------

struct FormatSpec {
    block_count: u64,
    root_block: u64,
    tree_height: u16,
    large_keys: bool,
    node_plugin_id: u32,
}

fn default_format() -> FormatSpec {
    FormatSpec {
        block_count: 2048,
        root_block: ROOT_BLOCK,
        tree_height: 2,
        large_keys: false,
        node_plugin_id: 0,
    }
}

fn write_master(image: &mut [u8], blocksize: u16, label: &[u8]) {
    put(image, MASTER, &magic(MASTER_MAGIC));
    le16(image, MASTER + 16, 0); // format40
    le16(image, MASTER + 18, blocksize);
    put(image, MASTER + 20, &UUID);
    put(image, MASTER + 36, label);
}

fn write_format(image: &mut [u8], at: usize, spec: &FormatSpec) {
    le64(image, at, spec.block_count);
    le64(image, at + 8, 1024); // free blocks
    le64(image, at + 16, spec.root_block);
    le64(image, at + 24, 5000); // smallest free object id
    le64(image, at + 32, 321); // file count
    le64(image, at + 40, 7); // flush count
    le32(image, at + 48, MKFS_ID);
    put(image, at + 52, &magic(FORMAT40_MAGIC));
    le16(image, at + 68, spec.tree_height);
    le16(image, at + 70, 2); // formatting policy
    le64(image, at + 72, u64::from(spec.large_keys));
    le32(image, at + 80, 1); // format version
    le32(image, at + 84, spec.node_plugin_id);
}

fn write_status(image: &mut [u8], at: usize) {
    put(image, at, &magic(STATUS_MAGIC));
    le64(image, at + 16, STATUS_CORRUPTED);
    le64(image, at + 24, 0x99);
    for index in 0..10 {
        le64(image, at + 32 + index * 8, 0x1000 + index as u64);
    }
    put(image, at + 112, b"needs fsck");
}

// ---- tree structures ------------------------------------------------------

struct Item {
    key: Vec<u8>,
    plugin: u16,
    body: Vec<u8>,
}

impl Item {
    fn new(key: Vec<u8>, plugin: u16, body: Vec<u8>) -> Self {
        Self { key, plugin, body }
    }
}

/// A short key: locality and minor type, object id, offset.
fn key(minor: u8, locality: u64, objectid: u64, offset: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(24);
    key.extend_from_slice(&((locality << 4) | u64::from(minor)).to_le_bytes());
    key.extend_from_slice(&objectid.to_le_bytes());
    key.extend_from_slice(&offset.to_le_bytes());
    key
}

/// A large key: locality and minor type, ordering, object id, offset.
fn key4(minor: u8, locality: u64, ordering: u64, objectid: u64, offset: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(32);
    key.extend_from_slice(&((locality << 4) | u64::from(minor)).to_le_bytes());
    key.extend_from_slice(&ordering.to_le_bytes());
    key.extend_from_slice(&objectid.to_le_bytes());
    key.extend_from_slice(&offset.to_le_bytes());
    key
}

fn node(
    level: u8,
    plugin_id: u16,
    magic: u32,
    header_size: usize,
    key_width: usize,
    items: &[Item],
) -> Vec<u8> {
    let mut block = vec![0u8; BLOCK];
    le16(&mut block, 0, plugin_id);
    le16(&mut block, 2, items.len() as u16);
    le32(&mut block, 8, magic);
    le32(&mut block, 12, MKFS_ID);
    block[26] = level;

    let mut at = header_size;
    let mut offsets = Vec::with_capacity(items.len());
    for item in items {
        block[at..at + item.body.len()].copy_from_slice(&item.body);
        offsets.push(at);
        at += item.body.len();
    }
    le16(&mut block, 6, at as u16);

    let ih_size = key_width * 8 + 6;
    for (index, item) in items.iter().enumerate() {
        let header = BLOCK - ih_size * (index + 1);
        put(&mut block, header, &item.key);
        le16(&mut block, header + key_width * 8, offsets[index] as u16);
        le16(&mut block, header + key_width * 8 + 2, 0);
        le16(&mut block, header + key_width * 8 + 4, item.plugin);
    }
    block
}

fn node40(level: u8, key_width: usize, items: &[Item]) -> Vec<u8> {
    node(level, 0, NODE40_MAGIC, 28, key_width, items)
}

fn node41(level: u8, key_width: usize, items: &[Item]) -> Vec<u8> {
    node(level, 1, NODE41_MAGIC, 32, key_width, items)
}

/// Stat data: extension mask, the basic fields, then the Unix fields.
fn stat40(mode: u16, nlink: u32, size: u64, uid: u32, gid: u32, mtime: u32) -> Vec<u8> {
    let mut body = vec![0u8; 2];
    le16(&mut body, 0, (1 << 0) | (1 << 1));
    let mut basic = [0u8; 14];
    le16(&mut basic, 0, mode);
    le32(&mut basic, 2, nlink);
    le64(&mut basic, 6, size);
    body.extend_from_slice(&basic);
    let mut unix = [0u8; 28];
    le32(&mut unix, 0, uid);
    le32(&mut unix, 4, gid);
    le32(&mut unix, 8, 0x1111_1111);
    le32(&mut unix, 12, mtime);
    le32(&mut unix, 16, 0x3333_3333);
    le64(&mut unix, 20, size);
    body.extend_from_slice(&unix);
    body
}

fn symlink_stat(target: &[u8]) -> Vec<u8> {
    let mut body = stat40(0o120777, 1, target.len() as u64, 0, 0, 0);
    le16(&mut body, 0, (1 << 0) | (1 << 1) | (1 << 3));
    body.extend_from_slice(target);
    body.push(0);
    body
}

/// Pack a name the way the short-key plugin does.
fn pack(name: &[u8], start: usize) -> u64 {
    let mut value = 0u64;
    let mut index = 0;
    while index < 8 - start && index < name.len() && name[index] != 0 {
        value = (value << 8) | u64::from(name[index]);
        index += 1;
    }
    value
        .checked_shl(((8 - index - start) * 8) as u32)
        .unwrap_or(0)
}

struct De<'a> {
    name: &'a [u8],
    locality: u64,
    objectid: u64,
    hashed: bool,
}

/// A compound directory entry item body.
fn cde_body(key_width: usize, entries: &[De<'_>]) -> Vec<u8> {
    let entry_size = if key_width == 4 { 26 } else { 18 };
    let mut body = vec![0u8; 2 + entries.len() * entry_size];
    le16(&mut body, 0, entries.len() as u16);
    for (index, entry) in entries.iter().enumerate() {
        let at = 2 + index * entry_size;
        let unit_at = body.len();
        body.extend_from_slice(&entry.locality.to_le_bytes());
        if key_width == 4 {
            body.extend_from_slice(&0u64.to_le_bytes());
        }
        body.extend_from_slice(&entry.objectid.to_le_bytes());
        if entry.hashed {
            body.extend_from_slice(entry.name);
            body.push(0);
        }
        let rest = |skip: usize| -> &[u8] { &entry.name[entry.name.len().min(skip)..] };
        if key_width == 4 {
            let (ordering, objectid, offset) = if entry.hashed {
                (HASHED_NAME_MASK, 0, 0)
            } else {
                (pack(entry.name, 1), pack(rest(7), 0), pack(rest(15), 0))
            };
            le64(&mut body, at, ordering);
            le64(&mut body, at + 8, objectid);
            le64(&mut body, at + 16, offset);
        } else {
            let (objectid, offset) = if entry.hashed {
                (HASHED_NAME_MASK, 0)
            } else {
                (pack(entry.name, 1), pack(rest(7), 0))
            };
            le64(&mut body, at, objectid);
            le64(&mut body, at + 8, offset);
        }
        le16(&mut body, at + entry_size - 2, unit_at as u16);
    }
    body
}

// ---- images ---------------------------------------------------------------

fn synthetic() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE];
    write_master(&mut image, BLOCK as u16, b"hexcraft");
    write_format(&mut image, FORMAT, &default_format());
    write_status(&mut image, STATUS);

    let root_entries = [
        De {
            name: b".",
            locality: ROOT_LOCALITY,
            objectid: ROOT_DIRECTORY_OBJECTID,
            hashed: false,
        },
        De {
            name: b"file.txt",
            locality: ROOT_DIRECTORY_OBJECTID,
            objectid: FILE_OID,
            hashed: false,
        },
        De {
            name: b"a-long-file-name.bin",
            locality: ROOT_DIRECTORY_OBJECTID,
            objectid: FILE_OID + 1,
            hashed: true,
        },
    ];
    let leaf = node40(
        1,
        3,
        &[
            Item::new(
                key(1, ROOT_LOCALITY, ROOT_DIRECTORY_OBJECTID, 0),
                0,
                stat40(0o40755, 3, 40, 0, 0, 0),
            ),
            Item::new(
                key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
                2,
                cde_body(3, &root_entries),
            ),
            Item::new(
                key(1, ROOT_DIRECTORY_OBJECTID, FILE_OID, 0),
                0,
                stat40(
                    0o100644,
                    1,
                    FILE_CONTENT.len() as u64,
                    1000,
                    1000,
                    0x2222_2222,
                ),
            ),
            Item::new(
                key(4, ROOT_DIRECTORY_OBJECTID, FILE_OID, 0),
                6,
                FILE_CONTENT.to_vec(),
            ),
        ],
    );
    let root = node40(
        2,
        3,
        &[Item::new(
            key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
            3,
            LEAF_BLOCK.to_le_bytes().to_vec(),
        )],
    );
    put(&mut image, ROOT_BLOCK as usize * BLOCK, &root);
    put(&mut image, LEAF_BLOCK as usize * BLOCK, &leaf);
    image
}

/// A one-leaf volume with an extent file: three blocks, the middle one a hole.
fn extent_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE];
    write_master(&mut image, BLOCK as u16, b"extent");
    write_format(
        &mut image,
        FORMAT,
        &FormatSpec {
            block_count: 2048,
            root_block: ROOT_BLOCK,
            tree_height: 1,
            large_keys: false,
            node_plugin_id: 0,
        },
    );
    let root_entries = [De {
        name: b"big.bin",
        locality: ROOT_DIRECTORY_OBJECTID,
        objectid: EXTENT_OID,
        hashed: false,
    }];
    let mut extents = Vec::new();
    for (start, width) in [(DATA_A, 1u64), (0, 1), (DATA_B, 1)] {
        extents.extend_from_slice(&start.to_le_bytes());
        extents.extend_from_slice(&width.to_le_bytes());
    }
    let leaf = node40(
        1,
        3,
        &[
            Item::new(
                key(1, ROOT_LOCALITY, ROOT_DIRECTORY_OBJECTID, 0),
                0,
                stat40(0o40755, 2, 40, 0, 0, 0),
            ),
            Item::new(
                key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
                2,
                cde_body(3, &root_entries),
            ),
            Item::new(
                key(1, ROOT_DIRECTORY_OBJECTID, EXTENT_OID, 0),
                0,
                stat40(0o100644, 1, 3 * BLOCK as u64, 0, 0, 0),
            ),
            Item::new(key(4, ROOT_DIRECTORY_OBJECTID, EXTENT_OID, 0), 5, extents),
        ],
    );
    put(&mut image, ROOT_BLOCK as usize * BLOCK, &leaf);
    image[DATA_A as usize * BLOCK..(DATA_A as usize + 1) * BLOCK].fill(0xAA);
    image[DATA_B as usize * BLOCK..(DATA_B as usize + 1) * BLOCK].fill(0xBB);
    image
}

/// A one-leaf volume using node41 headers.
fn node41_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE];
    write_master(&mut image, BLOCK as u16, b"node41");
    write_format(
        &mut image,
        FORMAT,
        &FormatSpec {
            block_count: 2048,
            root_block: ROOT_BLOCK,
            tree_height: 1,
            large_keys: false,
            node_plugin_id: 1,
        },
    );
    let root_entries = [De {
        name: b"sym",
        locality: ROOT_DIRECTORY_OBJECTID,
        objectid: FILE_OID,
        hashed: false,
    }];
    let leaf = node41(
        1,
        3,
        &[
            Item::new(
                key(1, ROOT_LOCALITY, ROOT_DIRECTORY_OBJECTID, 0),
                0,
                stat40(0o40755, 2, 40, 0, 0, 0),
            ),
            Item::new(
                key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
                2,
                cde_body(3, &root_entries),
            ),
            Item::new(
                key(1, ROOT_DIRECTORY_OBJECTID, FILE_OID, 0),
                0,
                symlink_stat(b"/target/path"),
            ),
        ],
    );
    put(&mut image, ROOT_BLOCK as usize * BLOCK, &leaf);
    image
}

/// A one-leaf volume with large keys.
fn large_key_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE];
    write_master(&mut image, BLOCK as u16, b"large");
    write_format(
        &mut image,
        FORMAT,
        &FormatSpec {
            block_count: 2048,
            root_block: ROOT_BLOCK,
            tree_height: 1,
            large_keys: true,
            node_plugin_id: 0,
        },
    );
    let root_entries = [De {
        name: b"large-name-entry.txt",
        locality: ROOT_DIRECTORY_OBJECTID,
        objectid: FILE_OID,
        hashed: true,
    }];
    let leaf = node40(
        1,
        4,
        &[
            Item::new(
                key4(1, ROOT_LOCALITY, 0, ROOT_DIRECTORY_OBJECTID, 0),
                0,
                stat40(0o40755, 2, 40, 0, 0, 0),
            ),
            Item::new(
                key4(0, ROOT_DIRECTORY_OBJECTID, 0, 0, 0),
                2,
                cde_body(4, &root_entries),
            ),
        ],
    );
    put(&mut image, ROOT_BLOCK as usize * BLOCK, &leaf);
    image
}

fn paths(volume: &Reiser4) -> Vec<String> {
    volume
        .entries()
        .expect("tree")
        .into_iter()
        .map(|entry| entry.path)
        .collect()
}

// ---- superblock tests -----------------------------------------------------

#[test]
fn parses_superblock_metadata() {
    let image = synthetic();
    let volume = Reiser4::parse(&image).expect("valid Reiser4 image");
    let info = volume.volume_info();

    assert_eq!(info.master.magic, magic(MASTER_MAGIC));
    assert_eq!(info.master.disk_format_plugin_id, 0);
    assert_eq!(info.master.format_name(), "format40");
    assert_eq!(info.master.blocksize, BLOCK as u16);
    assert_eq!(info.master.uuid, UUID);
    assert_eq!(info.master.label, "hexcraft");
    assert_eq!(info.master.diskmap, 0);
    assert!(!info.master.has_diskmap());
    assert_eq!(info.blocksize(), BLOCK as u16);

    let format = info.format.as_ref().expect("format40 superblock");
    assert_eq!(format.block_count, 2048);
    assert_eq!(format.free_blocks, 1024);
    assert_eq!(format.root_block, ROOT_BLOCK);
    assert_eq!(format.oid, 5000);
    assert_eq!(format.file_count, 321);
    assert_eq!(format.flushes, 7);
    assert_eq!(format.mkfs_id, MKFS_ID);
    assert_eq!(format.magic, magic(FORMAT40_MAGIC));
    assert_eq!(format.tree_height, 2);
    assert_eq!(format.formatting_policy, 2);
    assert_eq!(format.flags, 0);
    assert!(!format.has_large_keys());
    assert_eq!(format.version, 1);
    assert_eq!(format.node_plugin_id, 0);

    let status = info.status.as_ref().expect("status block");
    assert_eq!(status.status, STATUS_CORRUPTED);
    assert_eq!(status.extended_status, 0x99);
    assert_eq!(status.stacktrace[0], 0x1000);
    assert_eq!(status.stacktrace[9], 0x1009);
    assert_eq!(status.message, "needs fsck");
    assert!(!status.is_clean());

    assert_eq!(
        volume.version(),
        Some(Version {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            release: 1,
        })
    );
    assert_eq!(volume.version().unwrap().to_string(), "4.0.1");
    assert_eq!(volume.label(), "hexcraft");
    assert_eq!(volume.uuid(), UUID);
    assert_eq!(volume.root_objectid(), ROOT_DIRECTORY_OBJECTID);
    assert_eq!(volume.root_objectid(), 42);
    assert_eq!(volume.root_block(), Some(ROOT_BLOCK));
    assert_eq!(info.tree_height(), Some(2));
    assert_eq!(info.node_plugin_id(), Some(0));
    assert_eq!(info.block_count(), Some(2048));
    assert_eq!(info.mkfs_id(), Some(MKFS_ID));
    assert_eq!(info.fs_state(), Some(STATUS_CORRUPTED));

    assert!(volume.is_supported());
}

#[test]
fn reads_the_diskmap_when_present() {
    let mut image = synthetic();
    le64(&mut image, MASTER + 52, 0x1234_5678);
    let volume = Reiser4::parse(&image).expect("valid volume");
    assert_eq!(volume.volume_info().master.diskmap, 0x1234_5678);
    assert!(volume.volume_info().master.has_diskmap());
}

#[test]
fn rejects_bad_master_magic() {
    let mut image = synthetic();
    put(&mut image, MASTER, b"XeIsEr4");
    assert_eq!(
        Reiser4::parse(&image),
        Err(Reiser4Error::BadMagic("master superblock"))
    );
}

#[test]
fn rejects_truncated_master_superblock() {
    let image = vec![0u8; MASTER + 10];
    assert_eq!(
        Reiser4::parse(&image),
        Err(Reiser4Error::Truncated {
            offset: MASTER,
            needed: 52,
            len: MASTER + 10,
        })
    );
}

#[test]
fn rejects_empty_image() {
    assert!(matches!(
        Reiser4::parse(&[]),
        Err(Reiser4Error::Truncated { offset: MASTER, .. })
    ));
}

#[test]
fn rejects_absurd_block_size() {
    for blocksize in [0u16, 1, 256, 1000, 0x8001] {
        let mut image = synthetic();
        le16(&mut image, MASTER + 18, blocksize);
        assert_eq!(
            Reiser4::parse(&image),
            Err(Reiser4Error::Invalid("block size")),
            "block size {blocksize}"
        );
    }
}

#[test]
fn identifies_volume_from_master_superblock_alone() {
    let mut image = vec![0u8; MASTER + 52];
    write_master(&mut image, BLOCK as u16, b"only-master");
    let volume = Reiser4::parse(&image).expect("master superblock is complete");

    assert_eq!(volume.volume_info().format, None);
    assert_eq!(volume.volume_info().status, None);
    assert_eq!(volume.version(), None);
    assert_eq!(volume.root_block(), None);
    assert_eq!(volume.root_objectid(), ROOT_DIRECTORY_OBJECTID);
    assert_eq!(volume.label(), "only-master");
    assert!(!volume.is_supported());
    assert!(matches!(
        volume.entries(),
        Err(Reiser4Error::Unsupported(_))
    ));
}

#[test]
fn rejects_bad_format40_magic() {
    let mut image = synthetic();
    image[FORMAT + 52] = b'X';
    assert_eq!(
        Reiser4::parse(&image),
        Err(Reiser4Error::Invalid("format40 superblock magic"))
    );
}

#[test]
fn rejects_a_root_outside_the_volume() {
    let mut image = synthetic();
    le64(&mut image, FORMAT + 16, 9999);
    assert_eq!(
        Reiser4::parse(&image),
        Err(Reiser4Error::Invalid("root block is outside the volume"))
    );
}

#[test]
fn ignores_status_block_without_magic() {
    let mut image = synthetic();
    image[STATUS..STATUS + 16].fill(0);
    let volume = Reiser4::parse(&image).expect("valid volume");

    assert_eq!(volume.volume_info().status, None);
    assert_eq!(volume.volume_info().fs_state(), None);
    assert!(volume.version().is_some());
}

#[test]
fn decodes_fixed_width_labels() {
    let mut image = vec![0u8; MASTER + 52];
    write_master(&mut image, BLOCK as u16, b"0123456789abcdef");
    assert_eq!(Reiser4::parse(&image).unwrap().label(), "0123456789abcdef");

    let mut image = vec![0u8; MASTER + 52];
    write_master(&mut image, BLOCK as u16, b"trail   ");
    assert_eq!(Reiser4::parse(&image).unwrap().label(), "trail");
}

#[test]
fn large_block_size_with_short_image_is_safe() {
    let mut image = vec![0u8; MASTER + 52];
    write_master(&mut image, 32768, b"short");
    let volume = Reiser4::parse(&image).expect("master superblock is complete");

    assert_eq!(volume.volume_info().format, None);
    assert_eq!(volume.volume_info().status, None);
}

// ---- tree tests -----------------------------------------------------------

#[test]
fn walks_internal_nodes_and_counts_items() {
    let image = synthetic();
    let volume = Reiser4::parse(&image).expect("parse");
    let stats = volume.tree_stats().expect("tree");
    assert_eq!(stats.blocks, 2);
    assert_eq!(stats.leaves, 1);
    assert_eq!(stats.internal, 1);
    assert_eq!(stats.items, 5);
    assert_eq!(stats.stat_data, 2);
    assert_eq!(stats.directory, 1);
    assert_eq!(stats.directory_entries, 3);
    assert_eq!(stats.body, 1);
    assert_eq!(stats.other, 0);
    assert_eq!(stats.unsupported, 0);
}

#[test]
fn reads_directories_and_files() {
    let image = synthetic();
    let volume = Reiser4::parse(&image).expect("parse");

    assert_eq!(
        paths(&volume),
        vec![
            "/".to_owned(),
            "/file.txt".to_owned(),
            "/a-long-file-name.bin".to_owned(),
        ]
    );

    let root = volume.by_path("/").expect("root");
    assert!(root.is_dir);
    assert_eq!(root.objectid, ROOT_DIRECTORY_OBJECTID);
    assert_eq!(root.locality, ROOT_LOCALITY);
    assert_eq!(root.mode, 0o40755);

    let file = volume.by_path("/file.txt").expect("file.txt");
    assert!(!file.is_dir);
    assert_eq!(file.objectid, FILE_OID);
    assert_eq!(file.locality, ROOT_DIRECTORY_OBJECTID);
    assert_eq!(file.size, FILE_CONTENT.len() as u64);
    assert_eq!(file.uid, 1000);
    assert_eq!(file.gid, 1000);
    assert_eq!(file.mtime, 0x2222_2222);
    assert_eq!(volume.read_file(file).as_deref(), Some(FILE_CONTENT));

    let long = volume.by_path("/a-long-file-name.bin").expect("long name");
    assert_eq!(long.objectid, FILE_OID + 1);
    assert!(!long.is_dir);

    assert_eq!(volume.by_path("file.txt"), Some(file));
    assert_eq!(volume.by_path("/file.txt/"), Some(file));
    assert_eq!(volume.by_path(""), Some(root));
    assert!(volume.by_path("/missing").is_none());
}

#[test]
fn reads_extent_files_with_holes() {
    let image = extent_image();
    let volume = Reiser4::parse(&image).expect("parse");
    let entry = volume.by_path("/big.bin").expect("big.bin");
    let content = volume.read_file(entry).expect("content");
    assert_eq!(content.len(), 3 * BLOCK);
    assert!(content[..BLOCK].iter().all(|&byte| byte == 0xAA));
    assert!(content[BLOCK..2 * BLOCK].iter().all(|&byte| byte == 0));
    assert!(content[2 * BLOCK..].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn reads_node41_headers() {
    let image = node41_image();
    let volume = Reiser4::parse(&image).expect("parse");
    assert!(volume.is_supported());
    let entry = volume.by_path("/sym").expect("sym");
    assert!(entry.is_symlink());
    assert_eq!(
        volume.read_file(entry).as_deref(),
        Some(b"/target/path".as_slice())
    );
}

#[test]
fn reads_large_keys() {
    let image = large_key_image();
    let volume = Reiser4::parse(&image).expect("parse");
    let entry = volume
        .by_path("/large-name-entry.txt")
        .expect("large name entry");
    assert_eq!(entry.objectid, FILE_OID);
    assert_eq!(entry.locality, ROOT_DIRECTORY_OBJECTID);
}

#[test]
fn walks_a_three_level_tree() {
    let mut image = synthetic();
    let root = node40(
        3,
        3,
        &[Item::new(
            key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
            3,
            ROOT_BLOCK.to_le_bytes().to_vec(),
        )],
    );
    put(&mut image, 24 * BLOCK, &root);
    le64(&mut image, FORMAT + 16, 24);
    le16(&mut image, FORMAT + 68, 3);

    let volume = Reiser4::parse(&image).expect("parse");
    assert!(volume.is_supported());
    assert_eq!(volume.tree_stats().expect("tree").blocks, 3);
    assert_eq!(
        volume.by_path("/file.txt").expect("file.txt").objectid,
        FILE_OID
    );
}

#[test]
fn rejects_bad_node_magic() {
    let mut image = synthetic();
    le32(&mut image, ROOT_BLOCK as usize * BLOCK + 8, 0xDEAD_BEEF);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::InvalidNode { .. })
    ));
}

#[test]
fn rejects_item_offsets_out_of_order() {
    let mut image = synthetic();
    let leaf = LEAF_BLOCK as usize * BLOCK;
    // Second item header is 30 bytes before the first; make its offset larger.
    let first = u16::from_le_bytes([image[leaf + BLOCK - 30 + 24], image[leaf + BLOCK - 30 + 25]]);
    le16(&mut image, leaf + BLOCK - 60 + 24, first);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::InvalidNode { .. })
    ));
}

#[test]
fn rejects_a_child_pointer_outside_the_volume() {
    let mut image = synthetic();
    le64(&mut image, ROOT_BLOCK as usize * BLOCK + 28, 9000);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::InvalidNode { .. })
    ));
}

#[test]
fn rejects_a_cycle_of_nodes() {
    let mut image = synthetic();
    // The leaf is level 1, so a pointer there is already invalid; instead make
    // the root point to itself, which only a level check can catch.
    le64(&mut image, ROOT_BLOCK as usize * BLOCK + 28, ROOT_BLOCK);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::InvalidNode { .. })
    ));
}

#[test]
fn rejects_a_tree_deeper_than_the_limit() {
    let mut image = synthetic();
    le16(&mut image, FORMAT + 68, 99);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::TreeTooDeep(99))
    ));
}

#[test]
fn rejects_a_malformed_directory_item() {
    let mut image = synthetic();
    let leaf = LEAF_BLOCK as usize * BLOCK;
    // The directory item is the second item: its body starts after the root
    // stat data. Point its unit count past the item.
    let header = leaf + BLOCK - 2 * 30;
    let offset = usize::from(u16::from_le_bytes([image[header + 24], image[header + 25]]));
    le16(&mut image, leaf + offset, 0xFFFF);
    assert!(matches!(
        Reiser4::parse(&image).unwrap().entries(),
        Err(Reiser4Error::InvalidItem { .. })
    ));
}

#[test]
fn survives_corrupted_images() {
    let base = synthetic();
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for _ in 0..200 {
        let mut image = base.clone();
        for _ in 0..4 {
            let at = (next() as usize) % image.len();
            image[at] ^= (next() >> 56) as u8 | 1;
        }
        if let Ok(volume) = Reiser4::parse(&image)
            && let Ok(entries) = volume.entries()
        {
            for entry in &entries {
                if entry.size <= (1 << 20) {
                    let _ = volume.read_file(entry);
                }
            }
        }
    }
}

#[test]
fn never_panics_on_truncated_images() {
    let full = synthetic();
    for len in [
        0,
        1,
        MASTER - 1,
        MASTER,
        MASTER + 1,
        MASTER + 51,
        MASTER + 52,
        MASTER + 59,
        FORMAT - 1,
        FORMAT,
        FORMAT + 511,
        FORMAT + 512,
        STATUS,
        STATUS + 367,
        STATUS + 368,
        ROOT_BLOCK as usize * BLOCK,
        ROOT_BLOCK as usize * BLOCK + BLOCK - 1,
        ROOT_BLOCK as usize * BLOCK + BLOCK,
        LEAF_BLOCK as usize * BLOCK,
        LEAF_BLOCK as usize * BLOCK + BLOCK,
        IMAGE - 1,
    ] {
        let _ = Reiser4::parse(&full[..len]);
    }
}

// ---- compressed tail tests --------------------------------------------------
//
// Compressed tail bodies built here follow the layout the reader implements:
// a ctail40 cluster-shift byte, the compression plugin id (u16 LE), the
// unpacked length (u32 LE), the compressed length (u32 LE), then the
// LZRWKP stream. LZRWKP streams are LZRW1-A token streams: four flag bytes
// (first byte 0 = token stream, 1 = stored verbatim), then groups of a
// 16-bit LE control word (LSB first; 1 = copy item, 0 = literal) followed
// by up to sixteen items. A copy item is two bytes: the low nibble is the
// length minus three (3..=18), the high nibble and second byte are the
// offset (1..=4095).

const COMPRESSED_OID: u64 = 300;
const LZRWKP_ID: u16 = 0;
const LZVN_ID: u16 = 1;
const CTAIL_SHIFT: u8 = 12; // a 4096-byte disk cluster, matching BLOCK

enum Tok {
    Lit(u8),
    Copy { offset: u16, len: u8 },
}

/// A small scratch LZRWKP encoder: longest previous match of at least
/// three bytes within 4095 bytes, capped at eighteen, else a literal.
fn lzrwkp_encode(data: &[u8]) -> Vec<u8> {
    let mut toks = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let (mut best_offset, mut best_len) = (0u16, 0usize);
        if at + 3 <= data.len() {
            for cand in at.saturating_sub(4095)..at {
                let mut len = 0usize;
                while len < 18 && at + len < data.len() && data[cand + len] == data[at + len] {
                    len += 1;
                }
                if len > best_len {
                    best_offset = (at - cand) as u16;
                    best_len = len;
                    if best_len == 18 {
                        break;
                    }
                }
            }
        }
        if best_len >= 3 {
            toks.push(Tok::Copy {
                offset: best_offset,
                len: best_len as u8,
            });
            at += best_len;
        } else {
            toks.push(Tok::Lit(data[at]));
            at += 1;
        }
    }
    lzrwkp_pack(&toks)
}

/// A literal-only LZRWKP token stream for `data`.
fn lzrwkp_literal(data: &[u8]) -> Vec<u8> {
    let toks: Vec<Tok> = data.iter().map(|&byte| Tok::Lit(byte)).collect();
    lzrwkp_pack(&toks)
}

fn lzrwkp_pack(toks: &[Tok]) -> Vec<u8> {
    let mut stream = vec![0u8, 0, 0, 0];
    for group in toks.chunks(16) {
        let mut control: u16 = 0;
        for (index, tok) in group.iter().enumerate() {
            if matches!(tok, Tok::Copy { .. }) {
                control |= 1 << index;
            }
        }
        stream.extend_from_slice(&control.to_le_bytes());
        for tok in group {
            match tok {
                Tok::Lit(byte) => stream.push(*byte),
                Tok::Copy { offset, len } => {
                    stream.push((((offset >> 8) as u8) << 4) | (*len - 3));
                    stream.push((*offset & 0xFF) as u8);
                }
            }
        }
    }
    stream
}

/// A stored (flag 1) LZRWKP stream holding `data` verbatim.
fn lzrwkp_stored(data: &[u8]) -> Vec<u8> {
    let mut stream = vec![1u8, 0, 0, 0];
    stream.extend_from_slice(data);
    stream
}

fn ctail_body(plugin: u16, unpacked_len: u32, stream: &[u8]) -> Vec<u8> {
    ctail_body_len(plugin, unpacked_len, stream.len() as u32, stream)
}

fn ctail_body_len(plugin: u16, unpacked_len: u32, compressed_len: u32, stream: &[u8]) -> Vec<u8> {
    let mut body = vec![CTAIL_SHIFT];
    body.extend_from_slice(&plugin.to_le_bytes());
    body.extend_from_slice(&unpacked_len.to_le_bytes());
    body.extend_from_slice(&compressed_len.to_le_bytes());
    body.extend_from_slice(stream);
    body
}

/// A one-leaf volume with a compressed-tail file made of `pieces`
/// (key offset, ctail body) and the given stat size.
fn compressed_image(pieces: &[(u64, Vec<u8>)], size: u64) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE];
    write_master(&mut image, BLOCK as u16, b"packed");
    write_format(
        &mut image,
        FORMAT,
        &FormatSpec {
            block_count: 2048,
            root_block: ROOT_BLOCK,
            tree_height: 1,
            large_keys: false,
            node_plugin_id: 0,
        },
    );
    let root_entries = [De {
        name: b"packed.bin",
        locality: ROOT_DIRECTORY_OBJECTID,
        objectid: COMPRESSED_OID,
        hashed: false,
    }];
    let mut items = vec![
        Item::new(
            key(1, ROOT_LOCALITY, ROOT_DIRECTORY_OBJECTID, 0),
            0,
            stat40(0o40755, 2, 40, 0, 0, 0),
        ),
        Item::new(
            key(0, ROOT_DIRECTORY_OBJECTID, 0, 0),
            2,
            cde_body(3, &root_entries),
        ),
        Item::new(
            key(1, ROOT_DIRECTORY_OBJECTID, COMPRESSED_OID, 0),
            0,
            stat40(0o100644, 1, size, 0, 0, 0),
        ),
    ];
    for (offset, body) in pieces {
        items.push(Item::new(
            key(4, ROOT_DIRECTORY_OBJECTID, COMPRESSED_OID, *offset),
            7,
            body.clone(),
        ));
    }
    let leaf = node40(1, 3, &items);
    put(&mut image, ROOT_BLOCK as usize * BLOCK, &leaf);
    image
}

fn packed_entry(image: &[u8]) -> (Reiser4, hexcraft::reiser4::Entry) {
    let volume = Reiser4::parse(image).expect("parse");
    let entry = volume.by_path("/packed.bin").expect("packed.bin").clone();
    (volume, entry)
}

#[test]
fn reads_lzrwkp_compressed_tails() {
    let mut payload = Vec::new();
    while payload.len() < 5000 {
        payload.extend_from_slice(b"Reiser4 compressed tail! ");
    }
    payload.truncate(5000);
    let pieces = vec![
        (
            0,
            ctail_body(LZRWKP_ID, BLOCK as u32, &lzrwkp_encode(&payload[..BLOCK])),
        ),
        (
            BLOCK as u64,
            ctail_body(
                LZRWKP_ID,
                (payload.len() - BLOCK) as u32,
                &lzrwkp_encode(&payload[BLOCK..]),
            ),
        ),
    ];
    let image = compressed_image(&pieces, payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert_eq!(volume.tree_stats().expect("tree").body, 2);
    assert_eq!(
        volume.read_file(&entry).as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(volume.read_file_checked(&entry).expect("read"), payload);
}

#[test]
fn reads_literal_only_and_stored_lzrwkp_tails() {
    let payload: Vec<u8> = (0..300u32).map(|value| (value % 251) as u8).collect();
    let literal = ctail_body(LZRWKP_ID, payload.len() as u32, &lzrwkp_literal(&payload));
    let image = compressed_image(&[(0, literal)], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert_eq!(
        volume.read_file(&entry).as_deref(),
        Some(payload.as_slice())
    );

    let stored = ctail_body(LZRWKP_ID, payload.len() as u32, &lzrwkp_stored(&payload));
    let image = compressed_image(&[(0, stored)], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert_eq!(
        volume.read_file(&entry).as_deref(),
        Some(payload.as_slice())
    );
}

#[test]
fn rejects_other_compression_plugins() {
    let payload = b"some compressed content";
    for plugin in [LZVN_ID, 2, 3, 0xFFFF] {
        let body = ctail_body(plugin, payload.len() as u32, &lzrwkp_literal(payload));
        let image = compressed_image(&[(0, body)], payload.len() as u64);
        let (volume, entry) = packed_entry(&image);
        assert!(
            volume.entries().is_ok(),
            "plugin {plugin} must not fail the tree walk"
        );
        assert!(
            matches!(
                volume.read_file_checked(&entry),
                Err(Reiser4Error::Unsupported(_))
            ),
            "plugin {plugin}"
        );
        assert_eq!(volume.read_file(&entry), None, "plugin {plugin}");
    }
}

#[test]
fn rejects_truncated_compressed_tails() {
    let payload = b"hello compressed world, hello!";
    let stream = lzrwkp_literal(payload);

    // The stream ends before the unpacked length is produced.
    let short_stream = &stream[..stream.len() - 1];
    let body = ctail_body(LZRWKP_ID, payload.len() as u32, short_stream);
    let image = compressed_image(&[(0, body)], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert!(matches!(
        volume.read_file_checked(&entry),
        Err(Reiser4Error::Invalid(_))
    ));
    assert_eq!(volume.read_file(&entry), None);

    // The item body ends inside the header.
    let body = ctail_body(LZRWKP_ID, payload.len() as u32, &stream);
    let image = compressed_image(&[(0, body[..5].to_vec())], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert!(matches!(
        volume.read_file_checked(&entry),
        Err(Reiser4Error::Invalid(_))
    ));
}

#[test]
fn rejects_compressed_tail_length_overruns() {
    let payload = b"0123456789";

    // The compressed length in the header runs past the item body.
    let stream = lzrwkp_literal(payload);
    let body = ctail_body_len(
        LZRWKP_ID,
        payload.len() as u32,
        stream.len() as u32 + 8,
        &stream,
    );
    let image = compressed_image(&[(0, body)], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert!(matches!(
        volume.read_file_checked(&entry),
        Err(Reiser4Error::Invalid(_))
    ));

    // The unpacked length exceeds one 4096-byte disk cluster.
    let body = ctail_body(LZRWKP_ID, BLOCK as u32 + 1, &stream);
    let image = compressed_image(&[(0, body)], payload.len() as u64);
    let (volume, entry) = packed_entry(&image);
    assert!(matches!(
        volume.read_file_checked(&entry),
        Err(Reiser4Error::Invalid(_))
    ));

    // The tail decodes cleanly but runs past the end of the file.
    let body = ctail_body(LZRWKP_ID, payload.len() as u32, &stream);
    let image = compressed_image(&[(0, body)], 5);
    let (volume, entry) = packed_entry(&image);
    assert!(matches!(
        volume.read_file_checked(&entry),
        Err(Reiser4Error::Invalid(_))
    ));
}

#[test]
fn rejects_bad_lzrwkp_tokens() {
    let mut bad_flag = lzrwkp_literal(b"abc");
    bad_flag[0] = 7;
    // Copy item with offset 5 before anything was output.
    let copy_before_output = vec![0u8, 0, 0, 0, 0x01, 0x00, 0x00, 0x05];
    // Literal, then a copy item with offset zero.
    let zero_offset = vec![0u8, 0, 0, 0, 0x03, 0x00, b'A', 0x00, 0x00];
    // Literal, then an 18-byte copy at offset 1 with only room for four.
    let copy_overrun = vec![0u8, 0, 0, 0, 0x02, 0x00, b'A', 0x0F, 0x01];
    let mut trailing = lzrwkp_literal(b"abc");
    trailing.push(0xFF);

    let cases: Vec<(Vec<u8>, u32)> = vec![
        (bad_flag, 3),
        (copy_before_output, 3),
        (zero_offset, 4),
        (copy_overrun, 5),
        (trailing, 3),
    ];
    for (stream, unpacked_len) in cases {
        let body = ctail_body(LZRWKP_ID, unpacked_len, &stream);
        let image = compressed_image(&[(0, body)], u64::from(unpacked_len));
        let (volume, entry) = packed_entry(&image);
        assert!(matches!(
            volume.read_file_checked(&entry),
            Err(Reiser4Error::Invalid(_))
        ));
        assert_eq!(volume.read_file(&entry), None);
    }
}
