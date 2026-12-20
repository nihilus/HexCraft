//! Tests for the classic HFS reader, against a synthetic volume image.

use hexcraft::hfs::{ForkKind, Hfs, HfsError, hfs_time_to_unix};

const BLOCK_SIZE: u32 = 512;
const IMAGE_BLOCKS: usize = 200;
const ALLOCATION_START: u16 = 3;
const NODE_SIZE: u16 = 512;

const CATALOG_START: u32 = 4;
const CATALOG_NODES: u32 = 5;
const EXTENTS_START: u32 = 20;
const EXTENTS_NODES: u32 = 3;

const HELLO_BLOCK: u32 = 30;
const INNER_START: u32 = 32;
const MULTI_START: u32 = 40;

const HELLO_CONTENT: &[u8] = b"Hello, HFS!\n";

fn inner_content() -> Vec<u8> {
    (0..700).map(|index| (index * 7 + 3) as u8).collect()
}

fn multi_block(index: usize) -> Vec<u8> {
    vec![0xA0 + index as u8; BLOCK_SIZE as usize]
}

fn multi_content() -> Vec<u8> {
    (0..4).flat_map(multi_block).collect()
}

fn image() -> Vec<u8> {
    TestImage::new().bytes
}

#[test]
fn parses_the_master_directory_block() {
    let image = image();
    let hfs = Hfs::parse(&image).unwrap();
    let info = hfs.volume_info();
    assert_eq!(info.signature, 0x4244);
    assert_eq!(info.volume_name, "Test");
    assert_eq!(info.create_date, 0x1111_1111);
    assert_eq!(info.modify_date, 0x2222_2222);
    assert_eq!(info.create_time_unix(), hfs_time_to_unix(0x1111_1111));
    assert_eq!(info.modify_time_unix(), hfs_time_to_unix(0x2222_2222));
    assert_eq!(info.allocation_block_size, BLOCK_SIZE);
    assert_eq!(info.allocation_block_count, 190);
    assert_eq!(info.allocation_start_block, ALLOCATION_START);
    assert_eq!(info.next_catalog_id, 20);
    assert_eq!(info.file_count, 3);
    assert_eq!(info.folder_count, 2);
    assert_eq!(info.free_blocks, 100);
    assert_eq!(info.write_count, 42);
    assert_eq!(info.backup_sequence, 7);
    assert_eq!(
        info.catalog_file.logical_size,
        CATALOG_NODES * u32::from(NODE_SIZE)
    );
    assert_eq!(
        info.catalog_file.extents[0].start_block,
        CATALOG_START as u16
    );
    assert_eq!(
        info.catalog_file.extents[0].block_count,
        CATALOG_NODES as u16
    );
    assert_eq!(
        info.extents_file.logical_size,
        EXTENTS_NODES * u32::from(NODE_SIZE)
    );
    assert_eq!(
        info.extents_file.extents[0].start_block,
        EXTENTS_START as u16
    );
    assert_eq!(
        info.extents_file.extents[0].block_count,
        EXTENTS_NODES as u16
    );
}

#[test]
fn parses_the_btree_headers() {
    let image = image();
    let hfs = Hfs::parse(&image).unwrap();

    let catalog = hfs.catalog_tree();
    assert_eq!(catalog.depth, 2);
    assert_eq!(catalog.root_node, 2);
    assert_eq!(catalog.leaf_records, 5);
    assert_eq!(catalog.first_leaf_node, 3);
    assert_eq!(catalog.last_leaf_node, 4);
    assert_eq!(catalog.node_size, NODE_SIZE);
    assert_eq!(catalog.max_key_length, 37);
    assert_eq!(catalog.total_nodes, CATALOG_NODES);
    assert_eq!(catalog.key_compare_type, 0xBC);

    let extents = hfs.extents_tree().unwrap();
    assert_eq!(extents.depth, 1);
    assert_eq!(extents.root_node, 2);
    assert_eq!(extents.leaf_records, 1);
    assert_eq!(extents.node_size, NODE_SIZE);
    assert_eq!(extents.total_nodes, EXTENTS_NODES);
}

#[test]
fn builds_the_entry_tree() {
    let image = image();
    let hfs = Hfs::parse(&image).unwrap();
    let entries = hfs.entries();
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[0].path, "/");

    let root = hfs.by_path("/").unwrap();
    assert!(root.is_dir);
    assert_eq!(root.cnid, 2);
    assert_eq!(root.created, 0x100);
    assert_eq!(root.modified, 0x200);

    let hello = hfs.by_path("/hello.txt").unwrap();
    assert_eq!(hello.name, "hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, HELLO_CONTENT.len() as u64);
    assert_eq!(hello.cnid, 17);
    assert_eq!(hello.created, 0x300);
    assert_eq!(hello.modified, 0x400);
    assert_eq!(hello.created_unix(), hfs_time_to_unix(0x300));
    assert_eq!(hello.modified_unix(), hfs_time_to_unix(0x400));

    let sub = hfs.by_path("/sub").unwrap();
    assert!(sub.is_dir);
    assert_eq!(sub.cnid, 16);
    assert_eq!(sub.size, 0);
    assert!(hfs.by_path("/sub/inner.bin").is_some());
    assert!(hfs.by_path("sub/inner.bin").is_some());
    assert!(hfs.by_path("/sub/inner.bin/").is_some());
    assert!(hfs.by_path("/missing").is_none());
    assert!(hfs.by_path("missing").is_none());
}

#[test]
fn reads_file_contents() {
    let image = image();
    let hfs = Hfs::parse(&image).unwrap();

    let hello = hfs.by_path("/hello.txt").unwrap();
    assert_eq!(hfs.read_file(hello).unwrap(), HELLO_CONTENT);

    let inner = hfs.by_path("/sub/inner.bin").unwrap();
    assert_eq!(inner.size, 700);
    assert_eq!(hfs.read_file(inner).unwrap(), inner_content());

    // Four extents: three in the catalog record, one in the extents B-tree.
    let multi = hfs.by_path("/multi.bin").unwrap();
    assert_eq!(multi.size, 4 * u64::from(BLOCK_SIZE));
    assert_eq!(hfs.read_file(multi).unwrap(), multi_content());

    let root = hfs.by_path("/").unwrap();
    assert!(hfs.read_file(root).is_none());
}

#[test]
fn rejects_a_bad_signature() {
    let mut image = image();
    put_u16(&mut image, 1024, 0x1234);
    assert!(matches!(
        Hfs::parse(&image),
        Err(HfsError::BadSignature(0x1234))
    ));
}

#[test]
fn rejects_truncated_images() {
    assert!(matches!(Hfs::parse(&[]), Err(HfsError::Truncated { .. })));
    let image = image();
    assert!(matches!(
        Hfs::parse(&image[..1024]),
        Err(HfsError::Truncated { .. })
    ));
    // The MDB itself is cut short.
    assert!(matches!(
        Hfs::parse(&image[..1100]),
        Err(HfsError::Truncated { .. })
    ));
    // The MDB is complete, but the catalog tree is not.
    assert!(Hfs::parse(&image[..block_offset(CATALOG_START)]).is_err());
    assert!(Hfs::parse(&image[..block_offset(CATALOG_START) + 512]).is_err());
}

#[test]
fn rejects_a_catalog_node_out_of_bounds() {
    let mut image = image();
    let header_record = block_offset(CATALOG_START) + 14;
    put_u32(&mut image, header_record + 2, 99);
    assert!(matches!(Hfs::parse(&image), Err(HfsError::Invalid(_))));
}

#[test]
fn rejects_a_catalog_child_out_of_bounds() {
    let mut image = image();
    let index_record = block_offset(CATALOG_START) + 2 * NODE_SIZE as usize + 14;
    let key_len = usize::from(image[index_record]);
    put_u32(&mut image, index_record + 1 + key_len, 99);
    assert!(matches!(Hfs::parse(&image), Err(HfsError::Invalid(_))));
}

#[test]
fn rejects_a_catalog_cycle() {
    let mut image = image();
    let index_record = block_offset(CATALOG_START) + 2 * NODE_SIZE as usize + 14;
    let key_len = usize::from(image[index_record]);
    put_u32(&mut image, index_record + 1 + key_len, 2);
    assert!(matches!(Hfs::parse(&image), Err(HfsError::Invalid(_))));
}

#[test]
fn rejects_a_zero_allocation_block_size() {
    let mut image = image();
    put_u32(&mut image, 1024 + 20, 0);
    assert!(matches!(Hfs::parse(&image), Err(HfsError::Invalid(_))));
}

#[test]
fn reads_resource_forks() {
    const RESOURCE_BLOCK: u32 = 60;
    const RESOURCE_CONTENT: &[u8] = b"resource fork";
    let mut image = TestImage::with_extras(vec![(
        catalog_key(2, "rsrc.bin"),
        file_record_with_resource(
            21,
            HELLO_CONTENT.len() as u32,
            &[(HELLO_BLOCK as u16, 1)],
            RESOURCE_CONTENT.len() as u32,
            &[(RESOURCE_BLOCK as u16, 1)],
        ),
    )]);
    image.put(block_offset(RESOURCE_BLOCK), RESOURCE_CONTENT);
    let hfs = Hfs::parse(&image.bytes).unwrap();

    let entry = hfs.by_path("/rsrc.bin").unwrap();
    assert_eq!(
        entry.resource_fork.logical_size,
        RESOURCE_CONTENT.len() as u32
    );
    assert_eq!(hfs.read_resource_fork(entry).unwrap(), RESOURCE_CONTENT);
    assert_eq!(
        hfs.read_fork(entry, ForkKind::Resource, 9, 4).unwrap(),
        b"fork"
    );
    assert_eq!(hfs.read_file(entry).unwrap(), HELLO_CONTENT);
    let hello = hfs.by_path("/hello.txt").unwrap();
    assert!(hfs.read_resource_fork(hello).is_none());
}

#[test]
fn recovers_deleted_catalog_records() {
    let stale = catalog_record(
        catalog_key(2, "lost.txt"),
        file_record(50, 7, &[(HELLO_BLOCK as u16, 1)], 0x1000, 0x1000),
    );
    let image = TestImage::with_stale(vec![stale]).bytes;
    let hfs = Hfs::parse(&image).unwrap();

    assert!(hfs.by_path("/lost.txt").is_none());
    let deleted = hfs.deleted_entries();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].path, "/lost.txt");
    assert_eq!(deleted[0].cnid, 50);
    assert_eq!(deleted[0].size, 7);
    assert!(deleted[0].deleted);
}

#[test]
fn truncated_images_never_panic() {
    let image = image();
    for length in (0..image.len()).step_by(1013) {
        let _ = Hfs::parse(&image[..length]);
    }
}

// ---------------------------------------------------------------------------
// Synthetic image builder
// ---------------------------------------------------------------------------

fn block_offset(block: u32) -> usize {
    (u32::from(ALLOCATION_START) + block) as usize * BLOCK_SIZE as usize
}

struct TestImage {
    bytes: Vec<u8>,
    extras: Vec<(Vec<u8>, Vec<u8>)>,
    stale: Vec<Vec<u8>>,
}

impl TestImage {
    fn new() -> Self {
        Self::custom(Vec::new(), Vec::new())
    }

    fn with_extras(extras: Vec<(Vec<u8>, Vec<u8>)>) -> Self {
        Self::custom(extras, Vec::new())
    }

    fn with_stale(stale: Vec<Vec<u8>>) -> Self {
        Self::custom(Vec::new(), stale)
    }

    fn custom(extras: Vec<(Vec<u8>, Vec<u8>)>, stale: Vec<Vec<u8>>) -> Self {
        let mut image = Self {
            bytes: vec![0; IMAGE_BLOCKS * BLOCK_SIZE as usize],
            extras,
            stale,
        };
        image.write_mdb();
        image.write_catalog_tree();
        image.write_extents_tree();
        image.write_file_data();
        image
    }

    fn put(&mut self, offset: usize, data: &[u8]) {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    fn put_node(&mut self, base_block: u32, index: u32, node: &[u8]) {
        let offset = block_offset(base_block) + index as usize * NODE_SIZE as usize;
        self.put(offset, node);
    }

    fn write_mdb(&mut self) {
        let mut mdb = vec![0u8; 162];
        put_u16(&mut mdb, 0, 0x4244);
        put_u32(&mut mdb, 2, 0x1111_1111);
        put_u32(&mut mdb, 6, 0x2222_2222);
        put_u16(&mut mdb, 10, 0);
        put_u16(&mut mdb, 12, 1);
        put_u16(&mut mdb, 14, 3);
        put_u16(&mut mdb, 16, 0);
        put_u16(&mut mdb, 18, 190);
        put_u32(&mut mdb, 20, BLOCK_SIZE);
        put_u32(&mut mdb, 24, 1024);
        put_u16(&mut mdb, 28, ALLOCATION_START);
        put_u32(&mut mdb, 30, 20);
        put_u16(&mut mdb, 34, 100);
        mdb[36] = 4;
        mdb[37..41].copy_from_slice(b"Test");
        put_u32(&mut mdb, 64, 0x3333_3333);
        put_u16(&mut mdb, 68, 7);
        put_u32(&mut mdb, 70, 42);
        put_u32(&mut mdb, 74, 512);
        put_u32(&mut mdb, 78, 512);
        put_u16(&mut mdb, 82, 1);
        put_u32(&mut mdb, 84, 3);
        put_u32(&mut mdb, 88, 2);
        put_fork(
            &mut mdb,
            130,
            EXTENTS_NODES * u32::from(NODE_SIZE),
            &[(EXTENTS_START as u16, EXTENTS_NODES as u16)],
        );
        put_fork(
            &mut mdb,
            146,
            CATALOG_NODES * u32::from(NODE_SIZE),
            &[(CATALOG_START as u16, CATALOG_NODES as u16)],
        );
        self.put(1024, &mdb);
    }

    fn write_catalog_tree(&mut self) {
        let mut header_node = NodeBuilder::new(NODE_SIZE as usize, NODE_HEADER, 0);
        header_node.record(btree_header(
            2,
            2,
            5 + self.extras.len() as u32,
            3,
            4,
            NODE_SIZE,
            37,
            CATALOG_NODES,
            0xBC,
        ));
        header_node.record(vec![0u8; 128]);
        header_node.record(vec![0xF8]);
        self.put_node(CATALOG_START, 0, &header_node.finish());

        let mut map_node = NodeBuilder::new(NODE_SIZE as usize, NODE_MAP, 0);
        map_node.record(vec![0xF8]);
        self.put_node(CATALOG_START, 1, &map_node.finish());

        let mut index_node = NodeBuilder::new(NODE_SIZE as usize, NODE_INDEX, 1);
        let mut index_record = catalog_key(1, "");
        index_record.extend(3u32.to_be_bytes());
        index_node.record(index_record);
        let mut index_record = catalog_key(2, "sub");
        index_record.extend(4u32.to_be_bytes());
        index_node.record(index_record);
        self.put_node(CATALOG_START, 2, &index_node.finish());

        let mut leaf = NodeBuilder::new(NODE_SIZE as usize, NODE_LEAF, 0);
        leaf.record(catalog_record(
            catalog_key(1, ""),
            folder_record(2, 3, 0x100, 0x200),
        ));
        leaf.record(catalog_record(
            catalog_key(2, "hello.txt"),
            file_record(
                17,
                HELLO_CONTENT.len() as u32,
                &[(HELLO_BLOCK as u16, 1)],
                0x300,
                0x400,
            ),
        ));
        leaf.record(catalog_record(
            catalog_key(2, "multi.bin"),
            file_record(
                19,
                4 * BLOCK_SIZE,
                &[
                    (MULTI_START as u16, 1),
                    (MULTI_START as u16 + 1, 1),
                    (MULTI_START as u16 + 2, 1),
                ],
                0x900,
                0xA00,
            ),
        ));
        leaf.forward_link(4);
        self.put_node(CATALOG_START, 3, &leaf.finish());

        let mut leaf = NodeBuilder::new(NODE_SIZE as usize, NODE_LEAF, 0);
        leaf.record(catalog_record(
            catalog_key(2, "sub"),
            folder_record(16, 1, 0x500, 0x600),
        ));
        leaf.record(catalog_record(
            catalog_key(16, "inner.bin"),
            file_record(18, 700, &[(INNER_START as u16, 2)], 0x700, 0x800),
        ));
        for (key, data) in &self.extras {
            leaf.record(catalog_record(key.clone(), data.clone()));
        }
        for record in &self.stale {
            leaf.stale(record.clone());
        }
        self.put_node(CATALOG_START, 4, &leaf.finish());
    }

    fn write_extents_tree(&mut self) {
        let mut header_node = NodeBuilder::new(NODE_SIZE as usize, NODE_HEADER, 0);
        header_node.record(btree_header(
            1,
            2,
            1,
            2,
            2,
            NODE_SIZE,
            7,
            EXTENTS_NODES,
            0xBC,
        ));
        header_node.record(vec![0u8; 128]);
        header_node.record(vec![0xE0]);
        self.put_node(EXTENTS_START, 0, &header_node.finish());

        let mut map_node = NodeBuilder::new(NODE_SIZE as usize, NODE_MAP, 0);
        map_node.record(vec![0xE0]);
        self.put_node(EXTENTS_START, 1, &map_node.finish());

        let mut leaf = NodeBuilder::new(NODE_SIZE as usize, NODE_LEAF, 0);
        let mut record = extents_key(0, 19, 3);
        let mut extents = vec![0u8; 12];
        put_u16(&mut extents, 0, (MULTI_START + 3) as u16);
        put_u16(&mut extents, 2, 1);
        record.extend(extents);
        leaf.record(record);
        self.put_node(EXTENTS_START, 2, &leaf.finish());
    }

    fn write_file_data(&mut self) {
        self.put(block_offset(HELLO_BLOCK), HELLO_CONTENT);
        self.put(block_offset(INNER_START), &inner_content());
        for index in 0..4 {
            self.put(
                block_offset(MULTI_START + index as u32),
                &multi_block(index),
            );
        }
    }
}

const NODE_INDEX: u8 = 0x00;
const NODE_HEADER: u8 = 0x01;
const NODE_MAP: u8 = 0x02;
const NODE_LEAF: u8 = 0xFF;

struct NodeBuilder {
    node: Vec<u8>,
    records: Vec<Vec<u8>>,
    stale: Vec<Vec<u8>>,
    kind: u8,
    height: u8,
}

impl NodeBuilder {
    fn new(size: usize, kind: u8, height: u8) -> Self {
        Self {
            node: vec![0; size],
            records: Vec::new(),
            stale: Vec::new(),
            kind,
            height,
        }
    }

    fn record(&mut self, record: Vec<u8>) {
        self.records.push(record);
    }

    /// Bytes of a deleted record left in the node's free space.
    fn stale(&mut self, record: Vec<u8>) {
        self.stale.push(record);
    }

    /// Set the node's forward link to the next node.
    fn forward_link(&mut self, next: u32) {
        self.node[..4].copy_from_slice(&next.to_be_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        self.node[8] = self.kind;
        self.node[9] = self.height;
        put_u16(&mut self.node, 10, self.records.len() as u16);
        let table_start = self.node.len() - 2 * self.records.len();
        let mut offset = 14;
        for (index, record) in self.records.iter().enumerate() {
            assert!(offset + record.len() <= table_start);
            self.node[offset..offset + record.len()].copy_from_slice(record);
            let table_position = self.node.len() - 2 * (index + 1);
            put_u16(&mut self.node, table_position, offset as u16);
            offset += record.len();
        }
        for record in &self.stale {
            assert!(offset + record.len() <= table_start);
            self.node[offset..offset + record.len()].copy_from_slice(record);
            offset += record.len();
        }
        self.node
    }
}

fn btree_header(
    depth: u16,
    root: u32,
    leaf_records: u32,
    first_leaf: u32,
    last_leaf: u32,
    node_size: u16,
    max_key: u16,
    total_nodes: u32,
    key_compare: u8,
) -> Vec<u8> {
    let mut record = vec![0u8; 106];
    put_u16(&mut record, 0, depth);
    put_u32(&mut record, 2, root);
    put_u32(&mut record, 6, leaf_records);
    put_u32(&mut record, 10, first_leaf);
    put_u32(&mut record, 14, last_leaf);
    put_u16(&mut record, 18, node_size);
    put_u16(&mut record, 20, max_key);
    put_u32(&mut record, 22, total_nodes);
    put_u32(&mut record, 26, 0);
    put_u16(&mut record, 30, 0);
    put_u32(&mut record, 32, 0);
    record[36] = 0;
    record[37] = key_compare;
    put_u32(&mut record, 38, 0);
    record
}

fn catalog_key(parent: u32, name: &str) -> Vec<u8> {
    let name = name.as_bytes();
    let mut key = Vec::new();
    key.push((6 + name.len()) as u8);
    key.push(0);
    key.extend(parent.to_be_bytes());
    key.push(name.len() as u8);
    key.extend_from_slice(name);
    key
}

fn extents_key(fork_type: u8, cnid: u32, start_block: u16) -> Vec<u8> {
    let mut key = Vec::new();
    key.push(7);
    key.push(fork_type);
    key.extend(cnid.to_be_bytes());
    key.extend(start_block.to_be_bytes());
    key
}

fn catalog_record(key: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    let mut record = key;
    record.extend(data);
    record
}

fn folder_record(cnid: u32, valence: u16, created: u32, modified: u32) -> Vec<u8> {
    let mut record = vec![0u8; 70];
    put_u16(&mut record, 0, 0x0100);
    put_u16(&mut record, 2, 0x0010);
    put_u16(&mut record, 4, valence);
    put_u32(&mut record, 6, cnid);
    put_u32(&mut record, 10, created);
    put_u32(&mut record, 14, modified);
    put_u32(&mut record, 18, modified);
    record
}

fn file_record(
    cnid: u32,
    size: u32,
    extents: &[(u16, u16)],
    created: u32,
    modified: u32,
) -> Vec<u8> {
    let mut record = vec![0u8; 102];
    put_u16(&mut record, 0, 0x0200);
    record[2] = 0x02;
    put_u32(&mut record, 20, cnid);
    put_u32(&mut record, 26, size);
    let blocks: u32 = extents.iter().map(|&(_, count)| u32::from(count)).sum();
    put_u32(&mut record, 30, blocks * BLOCK_SIZE);
    put_u32(&mut record, 44, created);
    put_u32(&mut record, 48, modified);
    put_u32(&mut record, 52, modified);
    put_extents(&mut record, 74, extents);
    record
}

fn put_extents(buffer: &mut [u8], offset: usize, extents: &[(u16, u16)]) {
    for (index, &(start, count)) in extents.iter().enumerate() {
        put_u16(buffer, offset + index * 4, start);
        put_u16(buffer, offset + index * 4 + 2, count);
    }
}

fn put_fork(buffer: &mut [u8], offset: usize, logical_size: u32, extents: &[(u16, u16)]) {
    put_u32(buffer, offset, logical_size);
    put_extents(buffer, offset + 4, extents);
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn file_record_with_resource(
    cnid: u32,
    size: u32,
    extents: &[(u16, u16)],
    resource_size: u32,
    resource_extents: &[(u16, u16)],
) -> Vec<u8> {
    let mut record = file_record(cnid, size, extents, 0x1000, 0x1000);
    put_u32(&mut record, 36, resource_size);
    put_extents(&mut record, 86, resource_extents);
    record
}
