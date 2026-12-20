//! Tests for the HFS+ reader, against a synthetic volume image.

use hexcraft::hfsplus::{
    ForkKind, HfsPlus, HfsPlusError, JournalEndian, KeyCompareType, hfsplus_time_to_unix,
};

const BLOCK_SIZE: u32 = 512;
const IMAGE_BLOCKS: usize = 160;

const CATALOG_START: u32 = 4;
const CATALOG_NODE_SIZE: u16 = 2048;
const CATALOG_NODES: u32 = 4;

const EXTENTS_START: u32 = 20;
const EXTENTS_NODE_SIZE: u16 = 512;
const EXTENTS_NODES: u32 = 3;

const HELLO_BLOCK: u32 = 30;
const INNER_START: u32 = 32;
const MULTI_START: u32 = 40;
const CAFE_BLOCK: u32 = 50;

const ATTRIBUTES_START: u32 = 60;
const ATTRIBUTES_NODE_SIZE: u16 = 512;
const ATTRIBUTES_NODES: u32 = 3;
const BITMAP_START: u32 = 70;
const JOURNAL_BLOCK: u32 = 80;
const JOURNAL_DATA: u32 = 100;
const RESOURCE_BLOCK: u32 = 101;
const ATTRIBUTE_FORK_BLOCK: u32 = 110;

const JOURNAL_OFFSET: u64 = JOURNAL_DATA as u64 * BLOCK_SIZE as u64;
const JOURNAL_SIZE: u64 = 16384;
const JOURNAL_BLOCK_LIST_SIZE: usize = 512;

const HELLO_CONTENT: &[u8] = b"Hello, HFS+!\n";
const CAFE_CONTENT: &[u8] = b"ok";
const COMPRESSED_CONTENT: &[u8] = b"decmpfs compressed contents\n";
const RESOURCE_CONTENT: &[u8] = b"resource!!";
const ATTRIBUTE_FORK_CONTENT: &[u8] = b"fork attribute data";

fn inner_content() -> Vec<u8> {
    (0..700).map(|index| (index * 7 + 3) as u8).collect()
}

fn multi_block(index: usize) -> Vec<u8> {
    vec![0xA0 + index as u8; BLOCK_SIZE as usize]
}

fn multi_content() -> Vec<u8> {
    (0..9).flat_map(multi_block).collect()
}

fn image() -> Vec<u8> {
    TestImage::new().bytes
}

#[test]
fn parses_the_volume_header() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();
    let info = fs.volume_info();
    assert_eq!(info.signature, 0x482B);
    assert!(!info.is_hfsx);
    assert_eq!(info.version, 4);
    assert_eq!(info.attributes, 0x0000_0100);
    assert_eq!(info.last_mounted_version, 0x3130_2E30);
    assert_eq!(info.journal_info_block, 0);
    assert_eq!(info.create_date, 0x1111_1111);
    assert_eq!(info.modify_date, 0x2222_2222);
    assert_eq!(info.block_size, BLOCK_SIZE);
    assert_eq!(info.total_blocks, IMAGE_BLOCKS as u32);
    assert_eq!(info.free_blocks, 100);
    assert_eq!(info.file_count, 4);
    assert_eq!(info.folder_count, 2);
    assert_eq!(info.next_catalog_id, 21);
    assert_eq!(info.write_count, 42);
    assert_eq!(info.encodings_bitmap, 0);
    assert_eq!(info.catalog_file.logical_size, 8192);
    assert_eq!(info.catalog_file.total_blocks, 16);
    assert_eq!(info.catalog_file.extents[0].start_block, CATALOG_START);
    assert_eq!(info.catalog_file.extents[0].block_count, 16);
    assert_eq!(info.extents_file.logical_size, 1536);
    assert_eq!(info.extents_file.extents[0].start_block, EXTENTS_START);
    assert!(
        info.allocation_file
            .extents
            .iter()
            .all(|extent| extent.block_count == 0)
    );
    assert_eq!(info.startup_file.logical_size, 0);
}

#[test]
fn parses_the_btree_headers() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();

    let catalog = fs.catalog_tree();
    assert_eq!(catalog.depth, 2);
    assert_eq!(catalog.root_node, 2);
    assert_eq!(catalog.leaf_records, 6);
    assert_eq!(catalog.first_leaf_node, 3);
    assert_eq!(catalog.last_leaf_node, 3);
    assert_eq!(catalog.node_size, CATALOG_NODE_SIZE);
    assert_eq!(catalog.total_nodes, CATALOG_NODES);
    assert_eq!(catalog.free_nodes, 0);
    assert_eq!(catalog.key_compare_type, 0xCF);
    assert_eq!(catalog.used_nodes, 4);

    let extents = fs.extents_tree().unwrap();
    assert_eq!(extents.depth, 1);
    assert_eq!(extents.root_node, 2);
    assert_eq!(extents.leaf_records, 1);
    assert_eq!(extents.node_size, EXTENTS_NODE_SIZE);
    assert_eq!(extents.used_nodes, 3);
    assert_eq!(extents.key_compare_type, 0xBC);
}

#[test]
fn builds_the_entry_tree() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();
    let entries = fs.entries();
    assert_eq!(entries.len(), 6);

    let root = fs.by_path("/").unwrap();
    assert!(root.is_dir);
    assert_eq!(root.cnid, 2);
    assert_eq!(root.created, 0x100);
    assert_eq!(root.modified, 0x200);

    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(hello.name, "hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, HELLO_CONTENT.len() as u64);
    assert_eq!(hello.cnid, 16);
    assert_eq!(hello.created, 0x300);
    assert_eq!(hello.modified, 0x400);
    assert_eq!(hello.flags, 0x0002);
    assert_eq!(hello.owner_id, 501);
    assert_eq!(hello.group_id, 20);
    assert_eq!(hello.file_mode, 0o100644);

    let sub = fs.by_path("/sub").unwrap();
    assert!(sub.is_dir);
    assert_eq!(sub.cnid, 17);
    assert_eq!(sub.size, 0);
    assert!(fs.by_path("/sub/inner.bin").is_some());
    assert!(fs.by_path("sub/inner.bin").is_some());
    assert!(fs.by_path("/sub/inner.bin/").is_some());
    assert!(fs.by_path("/café.txt").is_some());
    assert!(fs.by_path("/missing").is_none());
    assert!(fs.by_path("missing").is_none());
}

#[test]
fn reads_file_contents() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();

    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_file(hello).unwrap(), HELLO_CONTENT);

    let inner = fs.by_path("/sub/inner.bin").unwrap();
    assert_eq!(inner.size, 700);
    assert_eq!(fs.read_file(inner).unwrap(), inner_content());

    let cafe = fs.by_path("/café.txt").unwrap();
    assert_eq!(fs.read_file(cafe).unwrap(), CAFE_CONTENT);

    // Nine extents: eight in the catalog record, one in the extents B-tree.
    let multi = fs.by_path("/multi.bin").unwrap();
    assert_eq!(multi.size, 9 * u64::from(BLOCK_SIZE));
    assert_eq!(fs.read_file(multi).unwrap(), multi_content());

    let root = fs.by_path("/").unwrap();
    assert!(fs.read_file(root).is_none());
}

#[test]
fn accepts_the_hfsx_signature() {
    let mut image = image();
    image[1024..1026].copy_from_slice(&0x4858u16.to_be_bytes());
    let fs = HfsPlus::parse(&image).unwrap();
    assert_eq!(fs.volume_info().signature, 0x4858);
    assert!(fs.volume_info().is_hfsx);
    assert_eq!(fs.entries().len(), 6);
}

#[test]
fn rejects_a_bad_signature() {
    let mut image = image();
    image[1024..1026].copy_from_slice(&0x1234u16.to_be_bytes());
    assert!(matches!(
        HfsPlus::parse(&image),
        Err(HfsPlusError::BadSignature(0x1234))
    ));
}

#[test]
fn rejects_truncated_images() {
    assert!(matches!(
        HfsPlus::parse(&[]),
        Err(HfsPlusError::Truncated { .. })
    ));
    let image = image();
    assert!(matches!(
        HfsPlus::parse(&image[..1024]),
        Err(HfsPlusError::Truncated { .. })
    ));
    // The volume header is present, but the B-trees are not.
    assert!(HfsPlus::parse(&image[..1536]).is_err());
    assert!(HfsPlus::parse(&image[..4096]).is_err());
    // Cut inside the catalog file.
    assert!(HfsPlus::parse(&image[..CATALOG_START as usize * 512 + 1024]).is_err());
}

#[test]
fn rejects_corrupt_node_offsets() {
    let mut image = image();
    let leaf = CATALOG_START as usize * 512 + 3 * CATALOG_NODE_SIZE as usize;
    let node_end = leaf + CATALOG_NODE_SIZE as usize;
    // Record 0's offset is the last two bytes of the node.
    image[node_end - 2..node_end].copy_from_slice(&0xFFFFu16.to_be_bytes());
    assert!(HfsPlus::parse(&image).is_err());
}

#[test]
fn converts_hfs_timestamps() {
    assert_eq!(hfsplus_time_to_unix(2_082_844_800), 0);
    assert_eq!(hfsplus_time_to_unix(2_082_844_801), 1);
    assert_eq!(hfsplus_time_to_unix(0), -2_082_844_800);
}

#[test]
fn hfsx_with_binary_compare_is_case_sensitive() {
    let mut image = TestImage::with_extras(vec![
        (
            catalog_key(2, "File"),
            file_record(40, 0, 0, &[], 0x1000, 0x1000),
        ),
        (
            catalog_key(2, "file"),
            file_record(41, 0, 0, &[], 0x1000, 0x1000),
        ),
    ]);
    image.set_hfsx(0xBC);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    assert!(fs.is_case_sensitive());
    assert_eq!(fs.key_compare_type(), KeyCompareType::Binary);
    assert_eq!(fs.by_path("/File").unwrap().cnid, 40);
    assert_eq!(fs.by_path("/file").unwrap().cnid, 41);
    assert!(fs.by_path("/FILE").is_none());
    assert!(fs.by_path("/fILE").is_none());
}

#[test]
fn hfsx_with_folding_compare_is_case_insensitive() {
    let mut image = TestImage::with_extras(vec![(
        catalog_key(2, "File"),
        file_record(40, 0, 0, &[], 0x1000, 0x1000),
    )]);
    image.set_hfsx(0xCF);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    assert!(!fs.is_case_sensitive());
    assert_eq!(fs.key_compare_type(), KeyCompareType::CaseFolding);
    assert_eq!(fs.by_path("/file").unwrap().cnid, 40);
}

#[test]
fn hfs_plus_folds_case() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();
    assert!(!fs.is_case_sensitive());
    assert_eq!(fs.key_compare_type(), KeyCompareType::CaseFolding);
    assert_eq!(fs.by_path("/HELLO.TXT").unwrap().cnid, 16);
    // A composed 'É' matches the stored name after decomposition.
    assert_eq!(fs.by_path("/CAFÉ.TXT").unwrap().cnid, 20);
}

#[test]
fn hfsx_version_and_signature_are_recognized() {
    let mut image = TestImage::new();
    image.set_hfsx(0xBC);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    assert_eq!(fs.volume_info().signature, 0x4858);
    assert!(fs.volume_info().is_hfsx);
    assert_eq!(fs.volume_info().version, 5);
    assert!(fs.volume_info().has_hfsx_version());
}

#[test]
fn rejects_an_unknown_key_compare_type() {
    let mut image = TestImage::new();
    let header_record = CATALOG_START as usize * 512 + 14;
    image.bytes[header_record + 37] = 0x42;
    assert!(matches!(
        HfsPlus::parse(&image.bytes),
        Err(HfsPlusError::UnknownKeyCompareType(0x42))
    ));
}

#[test]
fn hfsx_hostile_inputs_are_rejected() {
    let mut image = TestImage::new();
    image.set_hfsx(0xBC);
    // Truncated catalog tree.
    assert!(HfsPlus::parse(&image.bytes[..4096]).is_err());
    // Depth beyond the safety cap.
    let mut deep = image.bytes.clone();
    put_u16(&mut deep, CATALOG_START as usize * 512 + 14, 1000);
    assert!(matches!(
        HfsPlus::parse(&deep),
        Err(HfsPlusError::Invalid(_))
    ));
    // A catalog node whose record offsets point past the node.
    let mut offsets = image.bytes.clone();
    let leaf = CATALOG_START as usize * 512 + 3 * CATALOG_NODE_SIZE as usize;
    let node_end = leaf + CATALOG_NODE_SIZE as usize;
    offsets[node_end - 2..node_end].copy_from_slice(&0xFFFFu16.to_be_bytes());
    assert!(HfsPlus::parse(&offsets).is_err());
}

#[test]
fn reads_extended_attributes_and_decmpfs() {
    let mut image = TestImage::with_extras(vec![(
        catalog_key(2, "compressed.txt"),
        file_record(30, 0, 0, &[], 0x1000, 0x1000),
    )]);
    let header = decmpfs_header(
        3,
        COMPRESSED_CONTENT.len() as u64,
        &zlib_store(COMPRESSED_CONTENT),
    );
    image.add_attributes(&[
        attribute_inline_record(30, "com.apple.decmpfs", &header),
        attribute_fork_record(
            30,
            "com.example.fork",
            ATTRIBUTE_FORK_CONTENT.len() as u64,
            &[],
        ),
        attribute_extents_record(30, "com.example.fork", 1, &[(ATTRIBUTE_FORK_BLOCK, 1)]),
    ]);
    image.put_block_data(ATTRIBUTE_FORK_BLOCK, ATTRIBUTE_FORK_CONTENT);
    let fs = HfsPlus::parse(&image.bytes).unwrap();

    assert_eq!(fs.attributes().len(), 2);
    assert!(fs.attributes_tree().is_some());
    let entry = fs.by_path("/compressed.txt").unwrap();
    let attribute = fs.attribute(entry, "com.apple.decmpfs").unwrap();
    assert_eq!(attribute.size, header.len() as u64);
    assert_eq!(attribute.record_type, 0x30);

    let decmpfs = fs.decmpfs(entry).unwrap();
    assert_eq!(decmpfs.compression_type, 3);
    assert_eq!(decmpfs.uncompressed_size, COMPRESSED_CONTENT.len() as u64);
    assert_eq!(decmpfs.data.as_deref(), Some(COMPRESSED_CONTENT));
    assert_eq!(fs.read_contents(entry).as_deref(), Some(COMPRESSED_CONTENT));

    // The fork-data attribute's only extent came from an extents record.
    let fork = fs.attribute(entry, "com.example.fork").unwrap();
    assert_eq!(fork.data.as_deref(), Some(ATTRIBUTE_FORK_CONTENT));
}

#[test]
fn reads_resource_forks() {
    let mut image = TestImage::with_extras(vec![(
        catalog_key(2, "rsrc.bin"),
        file_record_with_resource(
            21,
            b"ok",
            &[(RESOURCE_BLOCK + 2, 1)],
            u64::from(BLOCK_SIZE) + RESOURCE_CONTENT.len() as u64,
            2,
            &[(RESOURCE_BLOCK, 1)],
        ),
    )]);
    image.put_block_data(RESOURCE_BLOCK, RESOURCE_CONTENT);
    image.put_block_data(RESOURCE_BLOCK + 1, RESOURCE_CONTENT);
    image.put_block_data(RESOURCE_BLOCK + 2, b"ok");
    image.add_extent_record(0xFF, 21, 1, (RESOURCE_BLOCK + 1, 1));
    let fs = HfsPlus::parse(&image.bytes).unwrap();

    let entry = fs.by_path("/rsrc.bin").unwrap();
    assert_eq!(
        entry.resource_fork.logical_size,
        u64::from(BLOCK_SIZE) + RESOURCE_CONTENT.len() as u64
    );
    let resource = fs.read_resource_fork(entry).unwrap();
    assert_eq!(&resource[..RESOURCE_CONTENT.len()], RESOURCE_CONTENT);
    assert_eq!(&resource[BLOCK_SIZE as usize..], RESOURCE_CONTENT);
    assert_eq!(
        fs.read_fork(entry, ForkKind::Resource, 4, 6).unwrap(),
        b"urce!!"
    );
    assert_eq!(fs.read_file(entry).unwrap(), b"ok");
}

#[test]
fn resolves_hard_links() {
    let private = ".HFS+ Private Directory Data\r";
    let mut link = file_record(27, 0, 0, &[], 0x1000, 0x1000);
    put_u32(&mut link, 44, 42);
    put_u32(&mut link, 48, 0x686C_6E6B);
    put_u32(&mut link, 52, 0x6866_732B);
    let image = TestImage::with_extras(vec![
        (catalog_key(2, private), folder_record(25, 0x1000, 0x1000)),
        (
            catalog_key(25, "iNode42"),
            file_record(26, 0, 0, &[], 0x1000, 0x1000),
        ),
        (catalog_key(2, "link.txt"), link),
    ])
    .bytes;
    let fs = HfsPlus::parse(&image).unwrap();

    let link = fs.by_path("/link.txt").unwrap();
    assert_eq!(link.special, 42);
    assert_eq!(link.hard_link_inode, Some(42));
    let target = fs.hard_link_target(link).unwrap();
    assert_eq!(target.cnid, 26);
    assert_eq!(target.name, "iNode42");
    assert_eq!(fs.hard_links(42).len(), 1);
    let hello = fs.by_path("/hello.txt").unwrap();
    assert!(fs.hard_link_target(hello).is_none());
}

#[test]
fn lists_free_blocks_from_the_allocation_bitmap() {
    let mut bitmap = vec![0xFFu8; IMAGE_BLOCKS.div_ceil(8)];
    bitmap[3] = 0x0F;
    let mut image = TestImage::new();
    image.add_allocation_bitmap(&bitmap);
    let fs = HfsPlus::parse(&image.bytes).unwrap();

    assert_eq!(fs.allocation_bitmap().unwrap(), bitmap);
    assert_eq!(fs.is_block_allocated(24), Some(false));
    assert_eq!(fs.is_block_allocated(28), Some(true));
    assert_eq!(fs.free_block_ranges(), vec![(24, 4)]);
    assert_eq!(fs.is_block_allocated(IMAGE_BLOCKS as u32), None);
}

#[test]
fn detects_the_journal_header() {
    let offset = u64::from(JOURNAL_DATA) * u64::from(BLOCK_SIZE);
    let mut image = TestImage::new();
    image.add_journal(offset, 4096, true);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    let journal = fs.journal_info().unwrap();
    assert_eq!(journal.info_block, JOURNAL_BLOCK);
    assert_eq!(journal.offset, offset);
    assert_eq!(journal.size, 4096);
    assert!(journal.header_detected());
    assert!(journal.in_file_system());

    let mut image = TestImage::new();
    image.add_journal(offset, 4096, false);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    assert!(!fs.journal_info().unwrap().header_detected());
}

#[test]
fn journal_header_without_a_journal_is_absent() {
    let image = image();
    let fs = HfsPlus::parse(&image).unwrap();
    assert!(fs.journal_header().is_none());
    let replay = fs.replay_journal();
    assert!(!replay.present);
    assert!(!replay.dirty);
    assert_eq!(replay.transactions, 0);
    assert!(replay.warnings.is_empty());
}

#[test]
fn parses_the_journal_header_twelve_sectors_in() {
    let fixture = journaled_image(12 * 512, TestEndian::Big, 8192, &[]);
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    // The journal info block finds the magic at either location.
    assert!(fs.journal_info().unwrap().header_detected());
    let header = fs.journal_header().unwrap();
    assert_eq!(header.magic, 0x4A4E_4C78);
    assert_eq!(header.endian, JournalEndian::Big);
    assert_eq!(header.endian.label(), "big-endian");
    assert_eq!(header.jhdr_size, 8192);
    assert_eq!(header.blhdr_size, JOURNAL_BLOCK_LIST_SIZE as u32);
    assert_eq!(header.size, JOURNAL_SIZE);
    assert_eq!(header.start, 8192);
    assert_eq!(header.end, 8192);
    assert!(header.checksum_valid);
    assert!(!header.is_dirty());
    let replay = fs.replay_journal();
    assert!(replay.present);
    assert!(!replay.dirty);
    assert!(replay.warnings.is_empty());
}

#[test]
fn parses_a_little_endian_journal() {
    let content = b"journaled hi!\n".to_vec();
    let fixture = journaled_image(
        0,
        TestEndian::Little,
        512,
        &[JournalTxn::new(
            1,
            vec![(u64::from(HELLO_BLOCK) * 512, content.clone())],
        )],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let header = fs.journal_header().unwrap();
    assert_eq!(header.endian, JournalEndian::Little);
    assert_eq!(header.endian.label(), "little-endian");
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.blocks_replayed, 1);
    assert_eq!(replay.bytes, content.len() as u64);
}

#[test]
fn replays_a_committed_transaction() {
    let content = b"journaled hi!\n".to_vec();
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[JournalTxn::new(
            1,
            vec![(u64::from(HELLO_BLOCK) * 512, content.clone())],
        )],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").unwrap()).unwrap(),
        HELLO_CONTENT
    );

    let replay = fs.replay_journal();
    assert!(replay.present);
    assert!(replay.dirty);
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.blocks_replayed, 1);
    assert_eq!(replay.bytes, content.len() as u64);
    assert_eq!(replay.skipped_transactions, 0);
    assert!(replay.warnings.is_empty());
}

#[test]
fn replayed_image_reparses_with_the_journal_contents() {
    // The file's catalog record keeps its size across the replay, so the
    // journaled bytes must not be longer than the hello block's file.
    let content = b"journaled hi!".to_vec();
    assert_eq!(content.len(), HELLO_CONTENT.len());
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[JournalTxn::new(
            1,
            vec![(u64::from(HELLO_BLOCK) * 512, content.clone())],
        )],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replayed = fs.replayed_image().unwrap();
    let after = HfsPlus::parse(&replayed).unwrap();
    assert_eq!(
        after
            .read_file(after.by_path("/hello.txt").unwrap())
            .unwrap(),
        content
    );
    // The volume the replay was computed from is untouched.
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").unwrap()).unwrap(),
        HELLO_CONTENT
    );
}

#[test]
fn replays_with_the_header_twelve_sectors_in() {
    let content = b"journaled hi!\n".to_vec();
    // The header sits 12 sectors into the journal, so the journal's block
    // size is 8192 and a block number addresses 8192 bytes. Aim at the
    // first block of /sub/inner.bin, which is 8192-aligned.
    let target = u64::from(INNER_START) * u64::from(BLOCK_SIZE);
    let fixture = journaled_image(
        12 * 512,
        TestEndian::Big,
        8192,
        &[JournalTxn::new(1, vec![(target, content.clone())])],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replay = fs.replay_journal();
    assert!(replay.present);
    assert!(replay.dirty);
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.bytes, content.len() as u64);
    let replayed = fs.replayed_image().unwrap();
    let after = HfsPlus::parse(&replayed).unwrap();
    let inner = after.by_path("/sub/inner.bin").unwrap();
    let mut expected = inner_content();
    expected[..content.len()].copy_from_slice(&content);
    assert_eq!(after.read_file(inner).unwrap(), expected);
}

#[test]
fn skips_a_transaction_with_a_bad_block_list_checksum() {
    let first = b"first block!!!\n".to_vec();
    let second = b"second block!!\n".to_vec();
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[
            JournalTxn::new(1, vec![(u64::from(HELLO_BLOCK) * 512, first.clone())]),
            JournalTxn::new(2, vec![(u64::from(CAFE_BLOCK) * 512, second)]),
        ],
    );
    let mut bytes = fixture.bytes.clone();
    let second_start = fixture.starts[1] as usize;
    let checksum = JOURNAL_OFFSET as usize + second_start + 8;
    bytes[checksum] ^= 0xFF;

    let fs = HfsPlus::parse(&bytes).unwrap();
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.blocks_replayed, 1);
    assert_eq!(replay.bytes, first.len() as u64);
    assert_eq!(replay.skipped_transactions, 1);
    assert!(
        replay
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum"))
    );
}

#[test]
fn skips_a_transaction_with_bad_block_data() {
    let first = b"first block!!!\n".to_vec();
    let second = b"second block!!\n".to_vec();
    let mut records = vec![
        JournalTxn::new(1, vec![(u64::from(HELLO_BLOCK) * 512, first.clone())]),
        JournalTxn::new(2, vec![(u64::from(CAFE_BLOCK) * 512, second)]),
    ];
    records[1].checksums = true;
    let fixture = journaled_image(0, TestEndian::Big, 512, &records);
    let mut bytes = fixture.bytes.clone();
    // The data of the second transaction follows its 512-byte block list.
    let second_data = JOURNAL_OFFSET as usize + fixture.starts[1] as usize + 512;
    bytes[second_data] ^= 0xFF;

    let fs = HfsPlus::parse(&bytes).unwrap();
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.bytes, first.len() as u64);
    assert_eq!(replay.skipped_transactions, 1);
    assert!(
        replay
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum"))
    );
}

#[test]
fn replays_across_the_journal_wrap() {
    let mut image = TestImage::new();
    image.set_journal(JOURNAL_OFFSET, JOURNAL_SIZE, 1);
    let jhdr_size = 512u64;
    let start = JOURNAL_SIZE - 100;
    let mut cursor = start;
    let content = vec![0xC7u8; 200];
    write_journal_transaction(
        &mut image.bytes,
        JOURNAL_OFFSET,
        JOURNAL_SIZE,
        jhdr_size,
        JOURNAL_BLOCK_LIST_SIZE,
        TestEndian::Big,
        &mut cursor,
        &JournalTxn::new(1, vec![(u64::from(HELLO_BLOCK) * 512, content.clone())]),
    );
    write_journal_header(
        &mut image.bytes,
        JOURNAL_OFFSET,
        &JournalHeaderSpec {
            header_offset: 0,
            endian: TestEndian::Big,
            jhdr_size: jhdr_size as u32,
            blhdr_size: JOURNAL_BLOCK_LIST_SIZE as u32,
            start,
            end: cursor,
            size: JOURNAL_SIZE,
            sequence_num: 1,
        },
    );
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.blocks_replayed, 1);
    assert_eq!(replay.bytes, content.len() as u64);
    let replayed = fs.replayed_image().unwrap();
    let start = HELLO_BLOCK as usize * BLOCK_SIZE as usize;
    assert_eq!(&replayed[start..start + content.len()], &content[..]);
}

#[test]
fn skips_killed_blocks() {
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[JournalTxn::new(1, vec![(u64::MAX, vec![0xAA; 512])])],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 1);
    assert_eq!(replay.blocks_replayed, 0);
    assert_eq!(replay.bytes, 0);
    assert_eq!(replay.skipped_transactions, 0);
}

#[test]
fn stops_at_blocks_outside_the_image() {
    let target = IMAGE_BLOCKS as u64 * u64::from(BLOCK_SIZE);
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[JournalTxn::new(1, vec![(target, b"past the end".to_vec())])],
    );
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replay = fs.replay_journal();
    assert_eq!(replay.transactions, 0);
    assert_eq!(replay.blocks_replayed, 0);
    assert_eq!(replay.skipped_transactions, 1);
    assert!(
        replay
            .warnings
            .iter()
            .any(|warning| warning.contains("outside the image"))
    );
    // The replayed image is still the unchanged, readable image.
    assert!(fs.replayed_image().is_some());
}

#[test]
fn tolerates_a_corrupt_journal() {
    // No journal header at all.
    let mut image = TestImage::new();
    image.set_journal(JOURNAL_OFFSET, JOURNAL_SIZE, 1);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    let replay = fs.replay_journal();
    assert!(!replay.present);
    assert!(
        replay
            .warnings
            .iter()
            .any(|warning| warning.contains("header magic"))
    );

    // A journal offset past the end of the image.
    let mut image = TestImage::new();
    image.set_journal(1 << 40, JOURNAL_SIZE, 1);
    let fs = HfsPlus::parse(&image.bytes).unwrap();
    let replay = fs.replay_journal();
    assert!(!replay.present);
    assert_eq!(replay.warnings.len(), 1);

    // An unknown endian signature.
    let mut fixture = journaled_image(0, TestEndian::Big, 512, &[]);
    fixture.bytes[JOURNAL_OFFSET as usize + 4..JOURNAL_OFFSET as usize + 8]
        .copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replay = fs.replay_journal();
    assert!(!replay.present);
    assert!(!replay.warnings.is_empty());

    // Start and end outside the buffer.
    let mut fixture = journaled_image(0, TestEndian::Big, 512, &[]);
    let header = JOURNAL_OFFSET as usize;
    fixture.bytes[header + 8..header + 16].copy_from_slice(&u64::MAX.to_be_bytes());
    let fs = HfsPlus::parse(&fixture.bytes).unwrap();
    let replay = fs.replay_journal();
    assert!(!replay.dirty);
    assert!(!replay.warnings.is_empty());
}

#[test]
fn corrupt_journals_never_panic() {
    let content = b"journaled hi!\n".to_vec();
    let fixture = journaled_image(
        0,
        TestEndian::Big,
        512,
        &[JournalTxn::new(
            1,
            vec![(u64::from(HELLO_BLOCK) * 512, content)],
        )],
    );
    for position in (0..JOURNAL_SIZE as usize).step_by(257) {
        let mut bytes = fixture.bytes.clone();
        bytes[JOURNAL_OFFSET as usize + position] ^= 0xFF;
        if let Ok(fs) = HfsPlus::parse(&bytes) {
            let _ = fs.replay_journal();
            let _ = fs.replayed_image();
        }
    }
    for length in (0..fixture.bytes.len()).step_by(2039) {
        let bytes = &fixture.bytes[..length];
        if let Ok(fs) = HfsPlus::parse(bytes) {
            let _ = fs.replay_journal();
            let _ = fs.replayed_image();
        }
    }
}

#[test]
fn recovers_deleted_catalog_records() {
    let stale = catalog_record(
        catalog_key(2, "lost.txt"),
        file_record(50, 7, 1, &[(HELLO_BLOCK, 1)], 0x1000, 0x1000),
    );
    let image = TestImage::with_stale(vec![stale]).bytes;
    let fs = HfsPlus::parse(&image).unwrap();

    assert!(fs.by_path("/lost.txt").is_none());
    let deleted = fs.deleted_entries();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].path, "/lost.txt");
    assert_eq!(deleted[0].cnid, 50);
    assert_eq!(deleted[0].size, 7);
    assert!(deleted[0].deleted);
}

#[test]
fn decodes_decmpfs_from_the_resource_fork() {
    let compressed = zlib_store(COMPRESSED_CONTENT);
    let mut image = TestImage::with_extras(vec![(
        catalog_key(2, "packed.bin"),
        file_record_with_resource(
            31,
            b"",
            &[],
            compressed.len() as u64,
            1,
            &[(RESOURCE_BLOCK + 3, 1)],
        ),
    )]);
    let header = decmpfs_header(4, COMPRESSED_CONTENT.len() as u64, &[]);
    image.add_attributes(&[attribute_inline_record(31, "com.apple.decmpfs", &header)]);
    image.put_block_data(RESOURCE_BLOCK + 3, &compressed);
    let fs = HfsPlus::parse(&image.bytes).unwrap();

    let entry = fs.by_path("/packed.bin").unwrap();
    let decmpfs = fs.decmpfs(entry).unwrap();
    assert_eq!(decmpfs.compression_type, 4);
    assert_eq!(decmpfs.data.as_deref(), Some(COMPRESSED_CONTENT));
    assert_eq!(fs.read_contents(entry).as_deref(), Some(COMPRESSED_CONTENT));
}

#[test]
fn truncated_attributes_tree_is_an_error() {
    let mut image = TestImage::new();
    image.add_attributes(&[attribute_inline_record(2, "com.example", b"data")]);
    let truncate = ATTRIBUTES_START as usize * BLOCK_SIZE as usize;
    assert!(HfsPlus::parse(&image.bytes[..truncate]).is_err());
}

#[test]
fn truncated_images_never_panic() {
    let image = image();
    for length in (0..image.len()).step_by(1013) {
        let _ = HfsPlus::parse(&image[..length]);
    }
}

// ---------------------------------------------------------------------------
// Synthetic image builder
// ---------------------------------------------------------------------------

struct TestImage {
    bytes: Vec<u8>,
    extras: Vec<(Vec<u8>, Vec<u8>)>,
    stale: Vec<Vec<u8>>,
    extent_extras: Vec<(u8, u32, u32, (u32, u32))>,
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
            extent_extras: Vec::new(),
        };
        image.write_volume_header();
        image.write_catalog_tree();
        image.write_extents_tree();
        image.write_file_data();
        image
    }

    fn put(&mut self, offset: usize, data: &[u8]) {
        self.bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    fn put_node(&mut self, base_block: u32, node_size: u16, index: u32, node: &[u8]) {
        let offset =
            base_block as usize * BLOCK_SIZE as usize + index as usize * node_size as usize;
        self.put(offset, node);
    }

    fn put_block_data(&mut self, block: u32, data: &[u8]) {
        self.put(block as usize * BLOCK_SIZE as usize, data);
    }

    /// Add an extents overflow record and rebuild the extents leaf.
    fn add_extent_record(
        &mut self,
        fork_type: u8,
        cnid: u32,
        start_block: u32,
        extent: (u32, u32),
    ) {
        self.extent_extras
            .push((fork_type, cnid, start_block, extent));
        self.write_extents_tree();
    }

    /// Make the volume HFSX with the given catalog key compare type.
    fn set_hfsx(&mut self, compare: u8) {
        put_u16(&mut self.bytes, 1024, 0x4858);
        put_u16(&mut self.bytes, 1026, 5);
        let header_record = CATALOG_START as usize * 512 + 14;
        self.bytes[header_record + 37] = compare;
    }

    fn add_attributes(&mut self, records: &[(Vec<u8>, Vec<u8>)]) {
        let node_size = ATTRIBUTES_NODE_SIZE as usize;
        let mut header_node = NodeBuilder::new(node_size, NODE_HEADER, 0);
        header_node.record(btree_header(
            1,
            2,
            records.len() as u32,
            2,
            2,
            ATTRIBUTES_NODE_SIZE,
            ATTRIBUTES_NODES,
            0xBC,
        ));
        header_node.record(vec![0u8; 128]);
        header_node.record(vec![0xE0]);
        self.put_node(
            ATTRIBUTES_START,
            ATTRIBUTES_NODE_SIZE,
            0,
            &header_node.finish(),
        );

        let mut map_node = NodeBuilder::new(node_size, NODE_MAP, 0);
        map_node.record(vec![0xE0]);
        self.put_node(
            ATTRIBUTES_START,
            ATTRIBUTES_NODE_SIZE,
            1,
            &map_node.finish(),
        );

        let mut leaf = NodeBuilder::new(node_size, NODE_LEAF, 1);
        for (key, record) in records {
            let mut combined = key.clone();
            combined.extend_from_slice(record);
            leaf.record(combined);
        }
        self.put_node(ATTRIBUTES_START, ATTRIBUTES_NODE_SIZE, 2, &leaf.finish());

        let mut header = self.bytes[1024..1536].to_vec();
        put_fork(
            &mut header,
            352,
            u64::from(ATTRIBUTES_NODES) * u64::from(ATTRIBUTES_NODE_SIZE),
            u32::from(ATTRIBUTES_NODE_SIZE),
            ATTRIBUTES_NODES,
            &[(ATTRIBUTES_START, ATTRIBUTES_NODES)],
        );
        self.put(1024, &header);
    }

    fn add_allocation_bitmap(&mut self, bitmap: &[u8]) {
        self.put_block_data(BITMAP_START, bitmap);
        let mut header = self.bytes[1024..1536].to_vec();
        put_fork(
            &mut header,
            112,
            bitmap.len() as u64,
            0,
            1,
            &[(BITMAP_START, 1)],
        );
        self.put(1024, &header);
    }

    fn add_journal(&mut self, offset: u64, size: u64, magic: bool) {
        self.set_journal(offset, size, 1);
        if magic
            && let Some(start) = usize::try_from(offset).ok()
            && let Some(slot) = self.bytes.get_mut(start..start + 4)
        {
            slot.copy_from_slice(&0x4A4E_4C78u32.to_be_bytes());
        }
    }

    /// Point the volume header at a journal info block describing a journal
    /// at `offset` with `size` bytes and the given flags.
    fn set_journal(&mut self, offset: u64, size: u64, flags: u32) {
        let base = JOURNAL_BLOCK as usize * BLOCK_SIZE as usize;
        let mut info = vec![0u8; 52];
        put_u32(&mut info, 0, flags);
        put_u64(&mut info, 36, offset);
        put_u64(&mut info, 44, size);
        self.put(base, &info);
        let mut header = self.bytes[1024..1536].to_vec();
        put_u32(&mut header, 12, JOURNAL_BLOCK);
        self.put(1024, &header);
    }

    fn write_volume_header(&mut self) {
        let mut header = vec![0u8; 512];
        put_u16(&mut header, 0, 0x482B);
        put_u16(&mut header, 2, 4);
        put_u32(&mut header, 4, 0x0000_0100);
        put_u32(&mut header, 8, 0x3130_2E30);
        put_u32(&mut header, 12, 0);
        put_u32(&mut header, 16, 0x1111_1111);
        put_u32(&mut header, 20, 0x2222_2222);
        put_u32(&mut header, 24, 0x3333_3333);
        put_u32(&mut header, 28, 0x4444_4444);
        put_u32(&mut header, 32, 4);
        put_u32(&mut header, 36, 2);
        put_u32(&mut header, 40, BLOCK_SIZE);
        put_u32(&mut header, 44, IMAGE_BLOCKS as u32);
        put_u32(&mut header, 48, 100);
        put_u32(&mut header, 64, 21);
        put_u32(&mut header, 68, 42);

        let catalog_blocks = CATALOG_NODES * u32::from(CATALOG_NODE_SIZE) / BLOCK_SIZE;
        put_fork(
            &mut header,
            192,
            u64::from(EXTENTS_NODES) * u64::from(EXTENTS_NODE_SIZE),
            u32::from(EXTENTS_NODE_SIZE),
            EXTENTS_NODES,
            &[(EXTENTS_START, EXTENTS_NODES)],
        );
        put_fork(
            &mut header,
            272,
            u64::from(CATALOG_NODES) * u64::from(CATALOG_NODE_SIZE),
            u32::from(CATALOG_NODE_SIZE),
            catalog_blocks,
            &[(CATALOG_START, catalog_blocks)],
        );
        self.put(1024, &header);
    }

    fn write_catalog_tree(&mut self) {
        let node_size = CATALOG_NODE_SIZE as usize;

        let mut header_node = NodeBuilder::new(node_size, NODE_HEADER, 0);
        header_node.record(btree_header(
            2,
            2,
            6 + self.extras.len() as u32,
            3,
            3,
            CATALOG_NODE_SIZE,
            CATALOG_NODES,
            0xCF,
        ));
        header_node.record(vec![0u8; 128]);
        header_node.record(vec![0xF0]);
        self.put_node(CATALOG_START, CATALOG_NODE_SIZE, 0, &header_node.finish());

        let mut map_node = NodeBuilder::new(node_size, NODE_MAP, 0);
        map_node.record(vec![0xF0]);
        self.put_node(CATALOG_START, CATALOG_NODE_SIZE, 1, &map_node.finish());

        let mut index_node = NodeBuilder::new(node_size, NODE_INDEX, 2);
        let mut index_record = catalog_key(1, "");
        index_record.extend(3u32.to_be_bytes());
        index_node.record(index_record);
        self.put_node(CATALOG_START, CATALOG_NODE_SIZE, 2, &index_node.finish());

        let mut leaf = NodeBuilder::new(node_size, NODE_LEAF, 1);
        leaf.record(catalog_record(
            catalog_key(1, ""),
            folder_record(2, 0x100, 0x200),
        ));
        leaf.record(catalog_record(
            catalog_key(2, "hello.txt"),
            file_record(
                16,
                HELLO_CONTENT.len() as u64,
                1,
                &[(HELLO_BLOCK, 1)],
                0x300,
                0x400,
            ),
        ));
        leaf.record(catalog_record(
            catalog_key(2, "sub"),
            folder_record(17, 0x500, 0x600),
        ));
        leaf.record(catalog_record(
            catalog_key(17, "inner.bin"),
            file_record(18, 700, 2, &[(INNER_START, 2)], 0x700, 0x800),
        ));
        let multi_extents: Vec<(u32, u32)> = (0..8).map(|i| (MULTI_START + i, 1)).collect();
        leaf.record(catalog_record(
            catalog_key(2, "multi.bin"),
            file_record(
                19,
                9 * u64::from(BLOCK_SIZE),
                9,
                &multi_extents,
                0x900,
                0xA00,
            ),
        ));
        leaf.record(catalog_record(
            catalog_key(2, "café.txt"),
            file_record(
                20,
                CAFE_CONTENT.len() as u64,
                1,
                &[(CAFE_BLOCK, 1)],
                0xB00,
                0xC00,
            ),
        ));
        for (key, data) in &self.extras {
            leaf.record(catalog_record(key.clone(), data.clone()));
        }
        for record in &self.stale {
            leaf.stale(record.clone());
        }
        self.put_node(CATALOG_START, CATALOG_NODE_SIZE, 3, &leaf.finish());
    }

    fn write_extents_tree(&mut self) {
        let node_size = EXTENTS_NODE_SIZE as usize;

        let mut header_node = NodeBuilder::new(node_size, NODE_HEADER, 0);
        header_node.record(btree_header(
            1,
            2,
            1 + self.extent_extras.len() as u32,
            2,
            2,
            EXTENTS_NODE_SIZE,
            EXTENTS_NODES,
            0xBC,
        ));
        header_node.record(vec![0u8; 128]);
        header_node.record(vec![0xE0]);
        self.put_node(EXTENTS_START, EXTENTS_NODE_SIZE, 0, &header_node.finish());

        let mut map_node = NodeBuilder::new(node_size, NODE_MAP, 0);
        map_node.record(vec![0xE0]);
        self.put_node(EXTENTS_START, EXTENTS_NODE_SIZE, 1, &map_node.finish());

        let mut leaf = NodeBuilder::new(node_size, NODE_LEAF, 1);
        let mut record = extents_key(0, 19, 8);
        let mut extents = vec![0u8; 64];
        put_u32(&mut extents, 0, MULTI_START + 8);
        put_u32(&mut extents, 4, 1);
        record.extend(extents);
        leaf.record(record);
        for &(fork_type, cnid, start_block, (start, count)) in &self.extent_extras {
            let mut record = extents_key(fork_type, cnid, start_block);
            let mut extents = vec![0u8; 64];
            put_u32(&mut extents, 0, start);
            put_u32(&mut extents, 4, count);
            record.extend(extents);
            leaf.record(record);
        }
        self.put_node(EXTENTS_START, EXTENTS_NODE_SIZE, 2, &leaf.finish());
    }

    fn write_file_data(&mut self) {
        self.put(HELLO_BLOCK as usize * 512, HELLO_CONTENT);
        self.put(INNER_START as usize * 512, &inner_content());
        for index in 0..9 {
            self.put((MULTI_START as usize + index) * 512, &multi_block(index));
        }
        self.put(CAFE_BLOCK as usize * 512, CAFE_CONTENT);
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
    put_u16(&mut record, 20, 516);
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
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut key = Vec::new();
    key.extend(((4 + 2 + units.len() * 2) as u16).to_be_bytes());
    key.extend(parent.to_be_bytes());
    key.extend((units.len() as u16).to_be_bytes());
    for unit in units {
        key.extend(unit.to_be_bytes());
    }
    key
}

fn extents_key(fork_type: u8, cnid: u32, start_block: u32) -> Vec<u8> {
    let mut key = Vec::new();
    key.extend(10u16.to_be_bytes());
    key.push(fork_type);
    key.push(0);
    key.extend(cnid.to_be_bytes());
    key.extend(start_block.to_be_bytes());
    key
}

fn catalog_record(mut key: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    if key.len() % 2 == 1 {
        key.push(0);
    }
    key.extend(data);
    key
}

fn folder_record(cnid: u32, created: u32, modified: u32) -> Vec<u8> {
    let mut record = vec![0u8; 88];
    put_u16(&mut record, 0, 1);
    put_u16(&mut record, 2, 0x0010);
    put_u32(&mut record, 4, 4);
    put_u32(&mut record, 8, cnid);
    put_u32(&mut record, 12, created);
    put_u32(&mut record, 16, modified);
    put_u32(&mut record, 20, modified);
    put_u32(&mut record, 24, modified);
    put_u32(&mut record, 28, modified);
    put_u32(&mut record, 32, 501);
    put_u32(&mut record, 36, 20);
    put_u16(&mut record, 42, 0o040755);
    record
}

fn file_record(
    cnid: u32,
    size: u64,
    total_blocks: u32,
    extents: &[(u32, u32)],
    created: u32,
    modified: u32,
) -> Vec<u8> {
    let mut record = vec![0u8; 248];
    put_u16(&mut record, 0, 2);
    put_u16(&mut record, 2, 0x0002);
    put_u32(&mut record, 8, cnid);
    put_u32(&mut record, 12, created);
    put_u32(&mut record, 16, modified);
    put_u32(&mut record, 20, modified);
    put_u32(&mut record, 24, modified);
    put_u32(&mut record, 28, modified);
    put_u32(&mut record, 32, 501);
    put_u32(&mut record, 36, 20);
    put_u16(&mut record, 42, 0o100644);
    put_fork(&mut record, 88, size, 0, total_blocks, extents);
    record
}

fn put_fork(
    buffer: &mut [u8],
    offset: usize,
    logical_size: u64,
    clump_size: u32,
    total_blocks: u32,
    extents: &[(u32, u32)],
) {
    put_u64(buffer, offset, logical_size);
    put_u32(buffer, offset + 8, clump_size);
    put_u32(buffer, offset + 12, total_blocks);
    for (index, &(start, count)) in extents.iter().enumerate() {
        put_u32(buffer, offset + 16 + index * 8, start);
        put_u32(buffer, offset + 20 + index * 8, count);
    }
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

fn file_record_with_resource(
    cnid: u32,
    data: &[u8],
    data_extents: &[(u32, u32)],
    resource_size: u64,
    resource_total_blocks: u32,
    resource_extents: &[(u32, u32)],
) -> Vec<u8> {
    let mut record = file_record(
        cnid,
        data.len() as u64,
        data_extents.iter().map(|&(_, count)| count).sum(),
        data_extents,
        0x1000,
        0x1000,
    );
    put_fork(
        &mut record,
        168,
        resource_size,
        0,
        resource_total_blocks,
        resource_extents,
    );
    record
}

fn attribute_key(cnid: u32, name: &str, start_block: u32) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let key_len = 2 + 4 + 4 + 2 + units.len() * 2;
    let mut key = Vec::new();
    key.extend((key_len as u16).to_be_bytes());
    key.extend(0u16.to_be_bytes());
    key.extend(cnid.to_be_bytes());
    key.extend(start_block.to_be_bytes());
    key.extend((units.len() as u16).to_be_bytes());
    for unit in units {
        key.extend(unit.to_be_bytes());
    }
    key
}

fn attribute_inline_record(cnid: u32, name: &str, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut record = Vec::new();
    record.extend(0x30u32.to_be_bytes());
    record.extend(0u32.to_be_bytes());
    record.extend((data.len() as u32).to_be_bytes());
    record.extend_from_slice(data);
    (attribute_key(cnid, name, 0), record)
}

fn attribute_fork_record(
    cnid: u32,
    name: &str,
    size: u64,
    extents: &[(u32, u32)],
) -> (Vec<u8>, Vec<u8>) {
    let mut fork = vec![0u8; 80];
    put_fork(
        &mut fork,
        0,
        size,
        0,
        extents.iter().map(|&(_, count)| count).sum(),
        extents,
    );
    let mut record = Vec::new();
    record.extend(0x10u32.to_be_bytes());
    record.extend(fork);
    (attribute_key(cnid, name, 0), record)
}

fn attribute_extents_record(
    cnid: u32,
    name: &str,
    start_block: u32,
    extents: &[(u32, u32)],
) -> (Vec<u8>, Vec<u8>) {
    let mut bytes = vec![0u8; 64];
    for (index, &(start, count)) in extents.iter().enumerate() {
        put_u32(&mut bytes, index * 8, start);
        put_u32(&mut bytes, index * 8 + 4, count);
    }
    let mut record = Vec::new();
    record.extend(0x20u32.to_be_bytes());
    record.extend(bytes);
    (attribute_key(cnid, name, start_block), record)
}

fn decmpfs_header(compression_type: u32, size: u64, payload: &[u8]) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend(0x636D_7066u32.to_be_bytes());
    header.extend(compression_type.to_be_bytes());
    header.extend(size.to_be_bytes());
    header.extend_from_slice(payload);
    header
}

/// A zlib stream holding `data` as one stored DEFLATE block.
fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01, 0x01];
    let len = data.len() as u16;
    out.extend(len.to_le_bytes());
    out.extend((!len).to_le_bytes());
    out.extend_from_slice(data);
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    out.extend(((b << 16) | a).to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Synthetic journal builder
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum TestEndian {
    Big,
    Little,
}

impl TestEndian {
    fn put_u16(self, bytes: &mut [u8], offset: usize, value: u16) {
        let raw = match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        };
        bytes[offset..offset + 2].copy_from_slice(&raw);
    }

    fn put_u32(self, bytes: &mut [u8], offset: usize, value: u32) {
        let raw = match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        };
        bytes[offset..offset + 4].copy_from_slice(&raw);
    }

    fn put_u64(self, bytes: &mut [u8], offset: usize, value: u64) {
        let raw = match self {
            Self::Big => value.to_be_bytes(),
            Self::Little => value.to_le_bytes(),
        };
        bytes[offset..offset + 8].copy_from_slice(&raw);
    }
}

/// The xnu journal checksum, duplicated from the reader on purpose: the test
/// image must be checksummed independently of the code under test.
fn journal_checksum(bytes: &[u8]) -> u32 {
    let mut checksum = 0u32;
    for &byte in bytes {
        checksum = (checksum << 8) ^ checksum.wrapping_add(u32::from(byte));
    }
    !checksum
}

/// One transaction to write into a synthetic journal. A block target of
/// `u64::MAX` marks a killed block.
struct JournalTxn {
    sequence: u32,
    first: bool,
    checksums: bool,
    blocks: Vec<(u64, Vec<u8>)>,
}

impl JournalTxn {
    fn new(sequence: u32, blocks: Vec<(u64, Vec<u8>)>) -> Self {
        Self {
            sequence,
            first: true,
            checksums: false,
            blocks,
        }
    }
}

/// The fields of a synthetic journal header.
struct JournalHeaderSpec {
    /// Header offset inside the journal.
    header_offset: u64,
    endian: TestEndian,
    jhdr_size: u32,
    blhdr_size: u32,
    start: u64,
    end: u64,
    size: u64,
    sequence_num: u32,
}

/// A volume image with a journal and the journal-relative start of each
/// transaction written into it.
struct JournalImage {
    bytes: Vec<u8>,
    starts: Vec<u64>,
}

/// Build the default test volume with a journal holding `transactions`.
fn journaled_image(
    header_offset: u64,
    endian: TestEndian,
    jhdr_size: u32,
    transactions: &[JournalTxn],
) -> JournalImage {
    let mut image = TestImage::new();
    image.set_journal(JOURNAL_OFFSET, JOURNAL_SIZE, 1);
    let mut cursor = u64::from(jhdr_size);
    let start = cursor;
    let mut starts = Vec::new();
    for transaction in transactions {
        starts.push(cursor);
        write_journal_transaction(
            &mut image.bytes,
            JOURNAL_OFFSET,
            JOURNAL_SIZE,
            u64::from(jhdr_size),
            JOURNAL_BLOCK_LIST_SIZE,
            endian,
            &mut cursor,
            transaction,
        );
    }
    let end = cursor;
    write_journal_header(
        &mut image.bytes,
        JOURNAL_OFFSET,
        &JournalHeaderSpec {
            header_offset,
            endian,
            jhdr_size,
            blhdr_size: JOURNAL_BLOCK_LIST_SIZE as u32,
            start,
            end,
            size: JOURNAL_SIZE,
            sequence_num: transactions.len() as u32,
        },
    );
    JournalImage {
        bytes: image.bytes,
        starts,
    }
}

/// Write a journal header with a valid checksum.
fn write_journal_header(image: &mut [u8], journal_offset: u64, spec: &JournalHeaderSpec) {
    let base = (journal_offset + spec.header_offset) as usize;
    let mut raw = [0u8; 48];
    let endian = spec.endian;
    endian.put_u32(&mut raw, 0, 0x4A4E_4C78);
    endian.put_u32(&mut raw, 4, 0x1234_5678);
    endian.put_u64(&mut raw, 8, spec.start);
    endian.put_u64(&mut raw, 16, spec.end);
    endian.put_u64(&mut raw, 24, spec.size);
    endian.put_u32(&mut raw, 32, spec.blhdr_size);
    endian.put_u32(&mut raw, 36, 0);
    endian.put_u32(&mut raw, 40, spec.jhdr_size);
    endian.put_u32(&mut raw, 44, spec.sequence_num);
    let checksum = journal_checksum(&raw[..44]);
    endian.put_u32(&mut raw, 36, checksum);
    image[base..base + raw.len()].copy_from_slice(&raw);
}

/// Write one block list header and its block data at `cursor`, wrapping
/// around the journal buffer, and advance `cursor`. Returns `bytes_used`.
#[allow(clippy::too_many_arguments)]
fn write_journal_transaction(
    image: &mut [u8],
    journal_offset: u64,
    journal_size: u64,
    jhdr_size: u64,
    blhdr_size: usize,
    endian: TestEndian,
    cursor: &mut u64,
    transaction: &JournalTxn,
) -> u64 {
    let num_blocks = 1 + transaction.blocks.len();
    let mut chunk = vec![0x5Au8; blhdr_size];
    endian.put_u16(&mut chunk, 0, num_blocks as u16);
    endian.put_u16(&mut chunk, 2, num_blocks as u16);
    endian.put_u32(&mut chunk, 16 + 12, transaction.sequence);
    let mut data = Vec::new();
    for (index, (target, bytes)) in transaction.blocks.iter().enumerate() {
        let info = 16 + (index + 1) * 16;
        let block = if *target == u64::MAX {
            u64::MAX
        } else {
            // Block numbers count jhdr_size bytes, so an unaligned target
            // cannot be represented and would silently move the write.
            assert_eq!(
                *target % jhdr_size,
                0,
                "journal target {target} is not a multiple of {jhdr_size}"
            );
            target / jhdr_size
        };
        endian.put_u64(&mut chunk, info, block);
        endian.put_u32(&mut chunk, info + 8, bytes.len() as u32);
        let checksum = if transaction.checksums {
            journal_checksum(bytes)
        } else {
            0
        };
        endian.put_u32(&mut chunk, info + 12, checksum);
        data.extend_from_slice(bytes);
    }
    let bytes_used = (blhdr_size + data.len()) as u32;
    endian.put_u32(&mut chunk, 4, bytes_used);
    let flags = (if transaction.first { 0x0002 } else { 0 })
        | (if transaction.checksums { 0x0001 } else { 0 });
    endian.put_u32(&mut chunk, 12, flags);
    endian.put_u32(&mut chunk, 8, 0);
    let checksum = journal_checksum(&chunk[..32]);
    endian.put_u32(&mut chunk, 8, checksum);
    chunk.extend_from_slice(&data);
    write_wrapped(
        image,
        journal_offset,
        journal_size,
        jhdr_size,
        *cursor,
        &chunk,
    );
    *cursor = wrap_offset(*cursor + chunk.len() as u64, journal_size, jhdr_size);
    bytes_used as u64
}

/// Copy `data` into the journal at `position`, wrapping at the end of the
/// journal buffer back to the first byte after the header block.
fn write_wrapped(
    image: &mut [u8],
    journal_offset: u64,
    journal_size: u64,
    jhdr_size: u64,
    mut position: u64,
    data: &[u8],
) {
    let mut written = 0;
    while written < data.len() {
        if position >= journal_size {
            position = jhdr_size;
        }
        let take = ((journal_size - position) as usize).min(data.len() - written);
        let start = (journal_offset + position) as usize;
        image[start..start + take].copy_from_slice(&data[written..written + take]);
        written += take;
        position += take as u64;
    }
}

fn wrap_offset(offset: u64, journal_size: u64, jhdr_size: u64) -> u64 {
    if offset >= journal_size {
        jhdr_size + (offset - journal_size)
    } else {
        offset
    }
}
