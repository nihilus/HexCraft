//! Tests for the read-only btrfs reader, against a synthetic single-device
//! image built in memory.

use hexcraft::btrfs::{Btrfs, BtrfsError, ChecksumType, ExtentRefKind, Subvolume, Timestamp};

const NODESIZE: usize = 4096;
const SECTORSIZE: usize = 4096;
const IMAGE_SIZE: usize = 0x40_0000;
const SUPER_OFFSET: usize = 0x1_0000;
const SUPER_SIZE: usize = 4096;

const SYSTEM_CHUNK_START: u64 = 0x10_0000;
const METADATA_CHUNK_START: u64 = 0x20_0000;
const DATA_CHUNK_START: u64 = 0x30_0000;
const CHUNK_LENGTH: u64 = 0x10_0000;

const CHUNK_TREE_BYTENR: u64 = 0x10_0000;
const ROOT_TREE_BYTENR: u64 = 0x20_0000;
const FS_TREE_BYTENR: u64 = 0x21_0000;
const FILE_DATA_BYTENR: u64 = 0x30_0000;

const FSID: [u8; 16] = [0x11; 16];
const DEV_UUID: [u8; 16] = [0x22; 16];

const INLINE_CONTENT: &[u8] = b"Hello, btrfs!";
const REGULAR_CONTENT: &[u8] = b"BTRFSDATA";

const BLOCK_GROUP_DATA: u64 = 1 << 0;
const BLOCK_GROUP_SYSTEM: u64 = 1 << 1;
const BLOCK_GROUP_METADATA: u64 = 1 << 2;
const BLOCK_GROUP_RAID1: u64 = 1 << 4;

const INODE_ITEM_KEY: u8 = 1;
const INODE_REF_KEY: u8 = 12;
const DIR_ITEM_KEY: u8 = 84;
const DIR_INDEX_KEY: u8 = 96;
const EXTENT_DATA_KEY: u8 = 108;
const ROOT_ITEM_KEY: u8 = 132;
const CHUNK_ITEM_KEY: u8 = 228;

/// Independent bitwise CRC-32C, used to checksum the synthetic image.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn put_u16(buffer: &mut [u8], at: usize, value: u16) {
    buffer[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buffer: &mut [u8], at: usize, value: u32) {
    buffer[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buffer: &mut [u8], at: usize, value: u64) {
    buffer[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

#[derive(Clone, Copy)]
struct Key {
    objectid: u64,
    kind: u8,
    offset: u64,
}

impl Key {
    fn new(objectid: u64, kind: u8, offset: u64) -> Self {
        Self {
            objectid,
            kind,
            offset,
        }
    }

    fn write(&self, buffer: &mut [u8], at: usize) {
        put_u64(buffer, at, self.objectid);
        buffer[at + 8] = self.kind;
        put_u64(buffer, at + 9, self.offset);
    }
}

/// Build a level-0 tree block holding `items`.
fn leaf(bytenr: u64, owner: u64, generation: u64, items: &[(Key, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; NODESIZE];
    block[32..48].copy_from_slice(&FSID);
    put_u64(&mut block, 48, bytenr);
    put_u64(&mut block, 56, 1); // header flag WRITTEN
    put_u64(&mut block, 80, generation);
    put_u64(&mut block, 88, owner);
    put_u32(&mut block, 96, items.len() as u32);
    block[100] = 0; // level

    let mut data_end = NODESIZE;
    for (index, (key, data)) in items.iter().enumerate() {
        data_end -= data.len();
        block[data_end..data_end + data.len()].copy_from_slice(data);
        let item = 101 + index * 25;
        key.write(&mut block, item);
        put_u32(&mut block, item + 17, data_end as u32);
        put_u32(&mut block, item + 21, data.len() as u32);
    }
    assert!(data_end >= 101 + items.len() * 25);

    let checksum = crc32c(&block[32..]);
    block[..4].copy_from_slice(&checksum.to_le_bytes());
    block
}

/// A chunk item: disk key plus chunk payload.
fn chunk_entry(logical: u64, length: u64, kind: u64, devid: u64, physical: u64) -> Vec<u8> {
    let mut entry = vec![0u8; 17 + 48 + 32];
    Key::new(256, CHUNK_ITEM_KEY, logical).write(&mut entry, 0);
    let payload = 17;
    put_u64(&mut entry, payload, length);
    put_u64(&mut entry, payload + 8, 2); // owner: extent tree
    put_u64(&mut entry, payload + 16, 0x1_0000); // stripe length
    put_u64(&mut entry, payload + 24, kind);
    put_u32(&mut entry, payload + 32, SECTORSIZE as u32); // io_align
    put_u32(&mut entry, payload + 36, SECTORSIZE as u32); // io_width
    put_u32(&mut entry, payload + 40, SECTORSIZE as u32); // sector size
    put_u16(&mut entry, payload + 44, 1); // stripes
    put_u16(&mut entry, payload + 46, 1); // sub-stripes
    put_u64(&mut entry, payload + 48, devid);
    put_u64(&mut entry, payload + 56, physical);
    entry[payload + 64..payload + 80].copy_from_slice(&DEV_UUID);
    entry
}

fn root_item(bytenr: u64, level: u8, root_dirid: u64, generation: u64) -> Vec<u8> {
    let mut item = vec![0u8; 439];
    put_u64(&mut item, 0, generation); // inode generation
    put_u64(&mut item, 160, generation);
    put_u64(&mut item, 168, root_dirid);
    put_u64(&mut item, 176, bytenr);
    item[238] = level;
    item
}

fn inode_item(mode: u32, size: u64, generation: u64, times: [u64; 4]) -> Vec<u8> {
    let mut item = vec![0u8; 160];
    put_u64(&mut item, 0, generation);
    put_u64(&mut item, 8, generation); // transid
    put_u64(&mut item, 16, size);
    put_u64(&mut item, 24, size); // nbytes
    put_u32(&mut item, 40, 1); // nlink
    put_u32(&mut item, 52, mode);
    for (index, seconds) in times.iter().enumerate() {
        put_u64(&mut item, 112 + index * 12, *seconds);
        put_u32(&mut item, 120 + index * 12, 0);
    }
    item
}

fn dir_item(target: u64, target_kind: u8, file_type: u8, name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 30 + name.len()];
    Key::new(target, target_kind, 0).write(&mut item, 0);
    put_u64(&mut item, 17, 1); // transid
    put_u16(&mut item, 25, 0); // data length
    put_u16(&mut item, 27, name.len() as u16);
    item[29] = file_type;
    item[30..].copy_from_slice(name.as_bytes());
    item
}

fn inode_ref(name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 8 + name.len()];
    put_u64(&mut item, 0, 1); // directory index
    item[8..].copy_from_slice(name.as_bytes());
    item
}

fn inline_extent(data: &[u8]) -> Vec<u8> {
    let mut item = vec![0u8; 21 + data.len()];
    put_u64(&mut item, 0, 1); // generation
    put_u64(&mut item, 8, data.len() as u64); // ram bytes
    item[20] = 0; // inline
    item[21..].copy_from_slice(data);
    item
}

fn regular_extent(disk_bytenr: u64, disk_num_bytes: u64, offset: u64, num_bytes: u64) -> Vec<u8> {
    let mut item = vec![0u8; 53];
    put_u64(&mut item, 0, 1); // generation
    put_u64(&mut item, 8, num_bytes); // ram bytes
    item[20] = 1; // regular
    put_u64(&mut item, 21, disk_bytenr);
    put_u64(&mut item, 29, disk_num_bytes);
    put_u64(&mut item, 37, offset);
    put_u64(&mut item, 45, num_bytes);
    item
}

fn superblock(sys_chunk: &[u8], num_devices: u64) -> Vec<u8> {
    superblock_at(sys_chunk, num_devices, SUPER_OFFSET as u64, 1)
}

fn superblock_at(sys_chunk: &[u8], num_devices: u64, bytenr: u64, generation: u64) -> Vec<u8> {
    let mut block = vec![0u8; SUPER_SIZE];
    block[32..48].copy_from_slice(&FSID);
    put_u64(&mut block, 48, bytenr);
    put_u64(&mut block, 56, 1); // flags
    block[64..72].copy_from_slice(b"_BHRfS_M");
    put_u64(&mut block, 72, generation); // generation
    put_u64(&mut block, 80, ROOT_TREE_BYTENR);
    put_u64(&mut block, 88, CHUNK_TREE_BYTENR);
    put_u64(&mut block, 96, 0); // log root
    put_u64(&mut block, 112, IMAGE_SIZE as u64);
    put_u64(&mut block, 120, 0x20_0000); // bytes used
    put_u64(&mut block, 128, 6); // root dir objectid
    put_u64(&mut block, 136, num_devices);
    put_u32(&mut block, 144, SECTORSIZE as u32);
    put_u32(&mut block, 148, NODESIZE as u32);
    put_u32(&mut block, 152, NODESIZE as u32);
    put_u32(&mut block, 156, SECTORSIZE as u32);
    put_u32(&mut block, 160, sys_chunk.len() as u32);
    put_u64(&mut block, 164, 1); // chunk root generation
    put_u16(&mut block, 196, 0); // checksum type CRC32C
    // dev_item at 201
    put_u64(&mut block, 201, 1); // devid
    put_u64(&mut block, 209, IMAGE_SIZE as u64);
    put_u64(&mut block, 217, 0x20_0000); // bytes used
    put_u32(&mut block, 225, SECTORSIZE as u32); // io_align
    put_u32(&mut block, 229, SECTORSIZE as u32); // io_width
    put_u32(&mut block, 233, SECTORSIZE as u32); // sector size
    block[267..283].copy_from_slice(&DEV_UUID);
    block[283..299].copy_from_slice(&FSID);
    block[299..305].copy_from_slice(b"testfs");
    block[811..811 + sys_chunk.len()].copy_from_slice(sys_chunk);

    let checksum = crc32c(&block[32..]);
    block[..4].copy_from_slice(&checksum.to_le_bytes());
    block
}

fn put_block(image: &mut [u8], bytenr: u64, block: &[u8]) {
    let start = bytenr as usize;
    image[start..start + block.len()].copy_from_slice(block);
}

fn build_image_with(metadata_kind: u64, num_devices: u64) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];

    let system = chunk_entry(
        SYSTEM_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_SYSTEM,
        1,
        SYSTEM_CHUNK_START,
    );
    let metadata = chunk_entry(
        METADATA_CHUNK_START,
        CHUNK_LENGTH,
        metadata_kind,
        1,
        METADATA_CHUNK_START,
    );
    let data = chunk_entry(
        DATA_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_DATA,
        1,
        DATA_CHUNK_START,
    );

    let chunk_leaf = leaf(
        CHUNK_TREE_BYTENR,
        3,
        1,
        &[
            (
                Key::new(256, CHUNK_ITEM_KEY, SYSTEM_CHUNK_START),
                system[17..].to_vec(),
            ),
            (
                Key::new(256, CHUNK_ITEM_KEY, METADATA_CHUNK_START),
                metadata[17..].to_vec(),
            ),
            (
                Key::new(256, CHUNK_ITEM_KEY, DATA_CHUNK_START),
                data[17..].to_vec(),
            ),
        ],
    );
    put_block(&mut image, CHUNK_TREE_BYTENR, &chunk_leaf);

    let root_leaf = leaf(
        ROOT_TREE_BYTENR,
        1,
        1,
        &[
            (
                Key::new(5, ROOT_ITEM_KEY, 0),
                root_item(FS_TREE_BYTENR, 0, 256, 1),
            ),
            (Key::new(256, ROOT_ITEM_KEY, 0), root_item(0, 0, 256, 2)),
            (
                Key::new(6, DIR_ITEM_KEY, 0),
                dir_item(256, ROOT_ITEM_KEY, 2, "subvol1"),
            ),
        ],
    );
    put_block(&mut image, ROOT_TREE_BYTENR, &root_leaf);

    let fs_leaf = leaf(
        FS_TREE_BYTENR,
        5,
        1,
        &[
            (
                Key::new(256, INODE_ITEM_KEY, 0),
                inode_item(0o040755, 0, 1, [10, 11, 12, 13]),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 0),
                dir_item(257, INODE_ITEM_KEY, 1, "hello.txt"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 1),
                dir_item(258, INODE_ITEM_KEY, 1, "data.bin"),
            ),
            (
                Key::new(256, DIR_INDEX_KEY, 2),
                dir_item(257, INODE_ITEM_KEY, 1, "hello.txt"),
            ),
            (
                Key::new(256, DIR_INDEX_KEY, 3),
                dir_item(258, INODE_ITEM_KEY, 1, "data.bin"),
            ),
            (
                Key::new(257, INODE_ITEM_KEY, 0),
                inode_item(0o100644, INLINE_CONTENT.len() as u64, 3, [20, 21, 22, 23]),
            ),
            (Key::new(257, INODE_REF_KEY, 256), inode_ref("hello.txt")),
            (
                Key::new(257, EXTENT_DATA_KEY, 0),
                inline_extent(INLINE_CONTENT),
            ),
            (
                Key::new(258, INODE_ITEM_KEY, 0),
                inode_item(0o100644, REGULAR_CONTENT.len() as u64, 4, [30, 31, 32, 33]),
            ),
            (
                Key::new(258, EXTENT_DATA_KEY, 0),
                regular_extent(
                    FILE_DATA_BYTENR,
                    CHUNK_LENGTH,
                    0,
                    REGULAR_CONTENT.len() as u64,
                ),
            ),
        ],
    );
    put_block(&mut image, FS_TREE_BYTENR, &fs_leaf);

    put_block(&mut image, FILE_DATA_BYTENR, REGULAR_CONTENT);

    let superblock = superblock(&system, num_devices);
    put_block(&mut image, SUPER_OFFSET as u64, &superblock);

    image
}

fn build_image() -> Vec<u8> {
    build_image_with(BLOCK_GROUP_METADATA, 1)
}

#[test]
fn parses_superblock_fields() {
    let image = build_image();
    let btrfs = Btrfs::parse(&image).unwrap();
    let info = btrfs.superblock_info();

    assert_eq!(info.fsid, FSID);
    assert_eq!(info.bytenr, SUPER_OFFSET as u64);
    assert_eq!(info.flags, 1);
    assert_eq!(info.generation, 1);
    assert_eq!(info.root, ROOT_TREE_BYTENR);
    assert_eq!(info.chunk_root, CHUNK_TREE_BYTENR);
    assert_eq!(info.log_root, 0);
    assert_eq!(info.total_bytes, IMAGE_SIZE as u64);
    assert_eq!(info.bytes_used, 0x20_0000);
    assert_eq!(info.root_dir_objectid, 6);
    assert_eq!(info.num_devices, 1);
    assert_eq!(info.sectorsize, SECTORSIZE as u32);
    assert_eq!(info.nodesize, NODESIZE as u32);
    assert_eq!(info.leafsize, NODESIZE as u32);
    assert_eq!(info.stripesize, SECTORSIZE as u32);
    assert!(info.sys_chunk_array_size > 0);
    assert_eq!(info.label, "testfs");
    assert_eq!(info.checksum_type, ChecksumType::Crc32c);

    assert_eq!(info.dev_item.devid, 1);
    assert_eq!(info.dev_item.total_bytes, IMAGE_SIZE as u64);
    assert_eq!(info.dev_item.bytes_used, 0x20_0000);
    assert_eq!(info.dev_item.sector_size, SECTORSIZE as u32);
    assert_eq!(info.dev_item.uuid, DEV_UUID);
    assert_eq!(info.dev_item.fsid, FSID);
}

#[test]
fn lists_entries_with_metadata() {
    let image = build_image();
    let btrfs = Btrfs::parse(&image).unwrap();
    let entries = btrfs.entries();
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert!(paths.contains(&"/"));
    assert!(paths.contains(&"/hello.txt"));
    assert!(paths.contains(&"/data.bin"));
    assert_eq!(entries.len(), 3);

    let root = btrfs.by_path("/").unwrap();
    assert!(root.is_dir);
    assert_eq!(root.objectid, 256);

    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(hello.name, "hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, INLINE_CONTENT.len() as u64);
    assert_eq!(hello.generation, 3);
    assert_eq!(
        hello.mtime,
        Timestamp {
            seconds: 22,
            nanoseconds: 0
        }
    );
    assert_eq!(hello.atime.seconds, 20);
    assert_eq!(hello.ctime.seconds, 21);
    assert_eq!(hello.otime.seconds, 23);

    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(data.size, REGULAR_CONTENT.len() as u64);
    assert_eq!(data.generation, 4);

    // Paths without the leading slash and with a trailing one resolve too.
    assert!(btrfs.by_path("hello.txt").is_some());
    assert!(btrfs.by_path("/hello.txt/").is_some());
    assert!(btrfs.by_path("/missing").is_none());
}

#[test]
fn reads_inline_and_regular_file_contents() {
    let image = build_image();
    let btrfs = Btrfs::parse(&image).unwrap();

    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));

    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(REGULAR_CONTENT.to_vec()));

    let root = btrfs.by_path("/").unwrap();
    assert_eq!(btrfs.read_file(root), None);
}

#[test]
fn lists_subvolumes() {
    let image = build_image();
    let btrfs = Btrfs::parse(&image).unwrap();
    assert_eq!(
        btrfs.subvolumes(),
        vec![Subvolume {
            id: 256,
            name: String::from("subvol1"),
            generation: 2,
        }]
    );
}

#[test]
fn rejects_a_bad_superblock_checksum() {
    let mut image = build_image();
    image[SUPER_OFFSET + 120] ^= 0xFF;
    assert!(matches!(
        Btrfs::parse(&image),
        Err(BtrfsError::BadChecksum { .. })
    ));
}

#[test]
fn rejects_bad_magic() {
    let mut image = build_image();
    image[SUPER_OFFSET + 64] ^= 0xFF;
    assert!(matches!(Btrfs::parse(&image), Err(BtrfsError::BadMagic)));
}

#[test]
fn rejects_a_corrupt_tree_block() {
    let mut image = build_image();
    image[FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    assert!(matches!(
        Btrfs::parse(&image),
        Err(BtrfsError::BadChecksum { bytenr }) if bytenr == FS_TREE_BYTENR
    ));
}

#[test]
fn rejects_truncated_images() {
    let image = build_image();
    let truncated = &image[..SUPER_OFFSET + SUPER_SIZE - 1];
    assert!(matches!(
        Btrfs::parse(truncated),
        Err(BtrfsError::TooShort { .. })
    ));
    assert!(matches!(
        Btrfs::parse(&[]),
        Err(BtrfsError::TooShort { .. })
    ));
}

#[test]
fn rejects_raid_and_multi_device_images() {
    let raid = build_image_with(BLOCK_GROUP_METADATA | BLOCK_GROUP_RAID1, 1);
    assert!(matches!(
        Btrfs::parse(&raid),
        Err(BtrfsError::UnsupportedRaid(_))
    ));

    let multi = build_image_with(BLOCK_GROUP_METADATA, 2);
    assert!(matches!(
        Btrfs::parse(&multi),
        Err(BtrfsError::UnsupportedMultiDevice(_))
    ));
}

// ---- compressed extents, the extent tree and superblock mirrors ----------

const COMPRESS_ZLIB: u8 = 1;
const COMPRESS_LZO: u8 = 2;
const COMPRESS_ZSTD: u8 = 3;

const EXTENT_ITEM_KEY: u8 = 168;
const METADATA_ITEM_KEY: u8 = 169;
const TREE_BLOCK_REF_KEY: u8 = 176;
const EXTENT_DATA_REF_KEY: u8 = 178;
const SHARED_DATA_REF_KEY: u8 = 184;
const ROOT_REF_KEY: u8 = 156;
const EXTENT_FLAG_DATA: u64 = 1;
const EXTENT_FLAG_TREE_BLOCK: u64 = 2;

const ZLIB_PAYLOAD: &[u8] = b"compressed with zlib\n";
const ZLIB_DATA: &[u8] = &[
    0x78, 0x9c, 0x4b, 0xce, 0xcf, 0x2d, 0x28, 0x4a, 0x2d, 0x2e, 0x4e, 0x4d, 0x51, 0x28, 0xcf, 0x2c,
    0xc9, 0x50, 0xa8, 0xca, 0xc9, 0x4c, 0xe2, 0x02, 0x00, 0x5c, 0x9b, 0x07, 0xed,
];
const ZSTD_PAYLOAD: &[u8] = b"compressed with zstd\n";
const ZSTD_DATA: &[u8] = &[
    0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0xa9, 0x00, 0x00, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73,
    0x73, 0x65, 0x64, 0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x7a, 0x73, 0x74, 0x64, 0x0a, 0x47, 0xae,
    0xe2, 0x68,
];
const INLINE_PAYLOAD: &[u8] = b"inline zlib\n";
const INLINE_DATA: &[u8] = &[
    0x78, 0x9c, 0xcb, 0xcc, 0xcb, 0xc9, 0xcc, 0x4b, 0x55, 0xa8, 0xca, 0xc9, 0x4c, 0xe2, 0x02, 0x00,
    0x1e, 0xa9, 0x04, 0x5b,
];

const EXTENT_TREE_BYTENR: u64 = 0x22_0000;
const ZLIB_EXTENT: u64 = 0x31_0000;
const ZSTD_EXTENT: u64 = 0x31_2000;
const LZO_EXTENT: u64 = 0x31_4000;
const BAD_EXTENT: u64 = 0x31_6000;

fn compressed_regular_extent(
    compression: u8,
    ram_bytes: u64,
    disk_bytenr: u64,
    disk_num_bytes: u64,
    offset: u64,
    num_bytes: u64,
) -> Vec<u8> {
    let mut item = regular_extent(disk_bytenr, disk_num_bytes, offset, num_bytes);
    item[16] = compression;
    put_u64(&mut item, 8, ram_bytes);
    item
}

fn compressed_inline_extent(compression: u8, ram_bytes: u64, data: &[u8]) -> Vec<u8> {
    let mut item = inline_extent(data);
    item[16] = compression;
    put_u64(&mut item, 8, ram_bytes);
    item
}

fn extent_item(refs: u64, generation: u64, flags: u64, inline_refs: &[u8]) -> Vec<u8> {
    let mut item = vec![0u8; 24];
    put_u64(&mut item, 0, refs);
    put_u64(&mut item, 8, generation);
    put_u64(&mut item, 16, flags);
    item.extend_from_slice(inline_refs);
    item
}

fn inline_data_ref(root: u64, objectid: u64, offset: u64, count: u32) -> Vec<u8> {
    let mut item = vec![EXTENT_DATA_REF_KEY];
    item.extend_from_slice(&root.to_le_bytes());
    item.extend_from_slice(&objectid.to_le_bytes());
    item.extend_from_slice(&offset.to_le_bytes());
    item.extend_from_slice(&count.to_le_bytes());
    item
}

fn inline_shared_data_ref(count: u32) -> Vec<u8> {
    let mut item = vec![SHARED_DATA_REF_KEY];
    item.extend_from_slice(&count.to_le_bytes());
    item
}

fn inline_tree_block_ref(root: u64) -> Vec<u8> {
    let mut item = vec![TREE_BLOCK_REF_KEY];
    item.extend_from_slice(&root.to_le_bytes());
    item
}

fn data_ref_item(root: u64, objectid: u64, offset: u64, count: u32) -> Vec<u8> {
    let mut item = Vec::new();
    item.extend_from_slice(&root.to_le_bytes());
    item.extend_from_slice(&objectid.to_le_bytes());
    item.extend_from_slice(&offset.to_le_bytes());
    item.extend_from_slice(&count.to_le_bytes());
    item
}

fn root_ref(dirid: u64, sequence: u64, name: &str) -> Vec<u8> {
    let mut item = vec![0u8; 18];
    put_u64(&mut item, 0, dirid);
    put_u64(&mut item, 8, sequence);
    put_u16(&mut item, 16, name.len() as u16);
    item.extend_from_slice(name.as_bytes());
    item
}

/// An image with compressed file extents, a second subvolume named by a root
/// reference, and an extent tree holding back-references.
fn build_extent_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];

    let system = chunk_entry(
        SYSTEM_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_SYSTEM,
        1,
        SYSTEM_CHUNK_START,
    );
    let metadata = chunk_entry(
        METADATA_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_METADATA,
        1,
        METADATA_CHUNK_START,
    );
    let data = chunk_entry(
        DATA_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_DATA,
        1,
        DATA_CHUNK_START,
    );

    let chunk_leaf = leaf(
        CHUNK_TREE_BYTENR,
        3,
        1,
        &[
            (
                Key::new(256, CHUNK_ITEM_KEY, SYSTEM_CHUNK_START),
                system[17..].to_vec(),
            ),
            (
                Key::new(256, CHUNK_ITEM_KEY, METADATA_CHUNK_START),
                metadata[17..].to_vec(),
            ),
            (
                Key::new(256, CHUNK_ITEM_KEY, DATA_CHUNK_START),
                data[17..].to_vec(),
            ),
        ],
    );
    put_block(&mut image, CHUNK_TREE_BYTENR, &chunk_leaf);

    let root_leaf = leaf(
        ROOT_TREE_BYTENR,
        1,
        1,
        &[
            (
                Key::new(5, ROOT_ITEM_KEY, 0),
                root_item(FS_TREE_BYTENR, 0, 256, 1),
            ),
            (
                Key::new(2, ROOT_ITEM_KEY, 0),
                root_item(EXTENT_TREE_BYTENR, 0, 0, 1),
            ),
            (Key::new(256, ROOT_ITEM_KEY, 0), root_item(0, 0, 256, 2)),
            (Key::new(257, ROOT_ITEM_KEY, 0), root_item(0, 0, 256, 3)),
            (
                Key::new(6, DIR_ITEM_KEY, 0),
                dir_item(256, ROOT_ITEM_KEY, 2, "subvol1"),
            ),
            (Key::new(6, ROOT_REF_KEY, 257), root_ref(256, 1, "snap1")),
        ],
    );
    put_block(&mut image, ROOT_TREE_BYTENR, &root_leaf);

    let fs_leaf = leaf(
        FS_TREE_BYTENR,
        5,
        1,
        &[
            (
                Key::new(256, INODE_ITEM_KEY, 0),
                inode_item(0o040755, 0, 1, [10, 11, 12, 13]),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 0),
                dir_item(257, INODE_ITEM_KEY, 1, "zlib.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 1),
                dir_item(258, INODE_ITEM_KEY, 1, "zstd.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 2),
                dir_item(259, INODE_ITEM_KEY, 1, "inline.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 3),
                dir_item(260, INODE_ITEM_KEY, 1, "lzo.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 4),
                dir_item(261, INODE_ITEM_KEY, 1, "bad.bin"),
            ),
            (
                Key::new(257, INODE_ITEM_KEY, 0),
                inode_item(0o100644, ZLIB_PAYLOAD.len() as u64, 3, [20; 4]),
            ),
            (
                Key::new(257, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(
                    COMPRESS_ZLIB,
                    ZLIB_PAYLOAD.len() as u64,
                    ZLIB_EXTENT,
                    ZLIB_DATA.len() as u64,
                    0,
                    ZLIB_PAYLOAD.len() as u64,
                ),
            ),
            (
                Key::new(258, INODE_ITEM_KEY, 0),
                inode_item(0o100644, ZSTD_PAYLOAD.len() as u64, 4, [21; 4]),
            ),
            (
                Key::new(258, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(
                    COMPRESS_ZSTD,
                    ZSTD_PAYLOAD.len() as u64,
                    ZSTD_EXTENT,
                    ZSTD_DATA.len() as u64,
                    0,
                    ZSTD_PAYLOAD.len() as u64,
                ),
            ),
            (
                Key::new(259, INODE_ITEM_KEY, 0),
                inode_item(0o100644, INLINE_PAYLOAD.len() as u64, 5, [22; 4]),
            ),
            (
                Key::new(259, EXTENT_DATA_KEY, 0),
                compressed_inline_extent(COMPRESS_ZLIB, INLINE_PAYLOAD.len() as u64, INLINE_DATA),
            ),
            (
                Key::new(260, INODE_ITEM_KEY, 0),
                inode_item(0o100644, 8, 6, [23; 4]),
            ),
            (
                Key::new(260, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(COMPRESS_LZO, 8, LZO_EXTENT, 4, 0, 8),
            ),
            (
                Key::new(261, INODE_ITEM_KEY, 0),
                inode_item(0o100644, 8, 7, [24; 4]),
            ),
            (
                Key::new(261, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(COMPRESS_ZLIB, 8, BAD_EXTENT, 4, 0, 8),
            ),
        ],
    );
    put_block(&mut image, FS_TREE_BYTENR, &fs_leaf);

    let extent_leaf = leaf(
        EXTENT_TREE_BYTENR,
        2,
        1,
        &[
            (
                Key::new(ZLIB_EXTENT, EXTENT_ITEM_KEY, ZLIB_DATA.len() as u64),
                extent_item(
                    1,
                    5,
                    EXTENT_FLAG_DATA,
                    &[inline_data_ref(5, 257, 0, 1), inline_shared_data_ref(2)].concat(),
                ),
            ),
            (
                Key::new(ZLIB_EXTENT, EXTENT_DATA_REF_KEY, 0),
                data_ref_item(5, 257, 0, 1),
            ),
            (
                Key::new(METADATA_CHUNK_START, METADATA_ITEM_KEY, 0),
                extent_item(1, 5, EXTENT_FLAG_TREE_BLOCK, &inline_tree_block_ref(5)),
            ),
        ],
    );
    put_block(&mut image, EXTENT_TREE_BYTENR, &extent_leaf);

    put_block(&mut image, ZLIB_EXTENT, ZLIB_DATA);
    put_block(&mut image, ZSTD_EXTENT, ZSTD_DATA);
    put_block(&mut image, LZO_EXTENT, b"lzo?");
    put_block(&mut image, BAD_EXTENT, b"nope");

    let superblock = superblock(&system, 1);
    put_block(&mut image, SUPER_OFFSET as u64, &superblock);
    image
}

#[test]
fn reads_compressed_file_extents() {
    let image = build_extent_image();
    let btrfs = Btrfs::parse(&image).unwrap();

    let zlib = btrfs.by_path("/zlib.bin").unwrap();
    assert_eq!(btrfs.read_file(zlib), Some(ZLIB_PAYLOAD.to_vec()));

    let zstd = btrfs.by_path("/zstd.bin").unwrap();
    assert_eq!(btrfs.read_file(zstd), Some(ZSTD_PAYLOAD.to_vec()));

    let inline = btrfs.by_path("/inline.bin").unwrap();
    assert_eq!(btrfs.read_file(inline), Some(INLINE_PAYLOAD.to_vec()));

    let lzo = btrfs.by_path("/lzo.bin").unwrap();
    assert_eq!(btrfs.read_file(lzo), None);
    assert!(matches!(
        btrfs.read_file_result(lzo),
        Err(BtrfsError::UnsupportedCompression(COMPRESS_LZO))
    ));

    let bad = btrfs.by_path("/bad.bin").unwrap();
    assert_eq!(btrfs.read_file(bad), None);
    assert!(matches!(
        btrfs.read_file_result(bad),
        Err(BtrfsError::BadCompression(COMPRESS_ZLIB))
    ));
}

#[test]
fn lists_chunks_and_roots() {
    let image = build_extent_image();
    let btrfs = Btrfs::parse(&image).unwrap();

    let chunks = btrfs.chunks();
    let logical: Vec<u64> = chunks.iter().map(|chunk| chunk.logical).collect();
    assert_eq!(
        logical,
        [SYSTEM_CHUNK_START, METADATA_CHUNK_START, DATA_CHUNK_START]
    );
    assert_eq!(chunks[0].stripes.len(), 1);
    assert_eq!(chunks[0].stripes[0].offset, SYSTEM_CHUNK_START);

    let roots = btrfs.roots();
    let ids: Vec<u64> = roots.iter().map(|root| root.id).collect();
    assert!(ids.contains(&2));
    assert!(ids.contains(&5));
    assert!(ids.contains(&256));
    assert!(ids.contains(&257));
    let fs = roots.iter().find(|root| root.id == 5).unwrap();
    assert_eq!(fs.bytenr, FS_TREE_BYTENR);
    assert!(!fs.is_subvolume);
    let snap = roots.iter().find(|root| root.id == 257).unwrap();
    assert_eq!(snap.name, "snap1");
    assert!(snap.is_subvolume);

    let subvolumes = btrfs.subvolumes();
    assert_eq!(subvolumes.len(), 2);
    assert_eq!(subvolumes[0].name, "subvol1");
    assert_eq!(subvolumes[1].name, "snap1");
}

#[test]
fn extent_tree_back_references() {
    let image = build_extent_image();
    let btrfs = Btrfs::parse(&image).unwrap();

    let extents = btrfs.extents();
    let data = extents
        .iter()
        .find(|extent| extent.bytenr == ZLIB_EXTENT)
        .unwrap();
    assert_eq!(data.length, ZLIB_DATA.len() as u64);
    assert!(data.is_data());
    assert!(!data.is_tree_block());
    let meta = extents
        .iter()
        .find(|extent| extent.bytenr == METADATA_CHUNK_START)
        .unwrap();
    assert!(meta.is_tree_block());
    assert_eq!(meta.length, 0);

    let refs = btrfs.refs_for(ZLIB_EXTENT);
    assert!(refs.iter().any(|reference| matches!(
        &reference.kind,
        ExtentRefKind::Data {
            root: 5,
            objectid: 257,
            offset: 0,
            count: 1
        }
    )));
    assert!(
        refs.iter()
            .any(|reference| matches!(&reference.kind, ExtentRefKind::SharedData { count: 2 }))
    );
    let meta_refs = btrfs.refs_for(METADATA_CHUNK_START);
    assert_eq!(meta_refs.len(), 1);
    assert!(matches!(
        &meta_refs[0].kind,
        ExtentRefKind::TreeBlock { root: 5 }
    ));
}

#[test]
fn superblock_mirrors() {
    let base = build_image();
    let mirror = 0x400_0000usize;
    let mut image = base.clone();
    image.resize(mirror + SUPER_SIZE, 0);
    let system = chunk_entry(
        SYSTEM_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_SYSTEM,
        1,
        SYSTEM_CHUNK_START,
    );
    let second = superblock_at(&system, 1, mirror as u64, 2);
    put_block(&mut image, mirror as u64, &second);

    // Both mirrors are valid: the newer generation wins.
    let btrfs = Btrfs::parse(&image).unwrap();
    assert_eq!(btrfs.superblock_info().bytenr, mirror as u64);
    assert_eq!(btrfs.superblock_info().generation, 2);
    assert_eq!(btrfs.superblock_mirrors().len(), 2);
    assert_eq!(btrfs.superblock_mirrors()[0].bytenr, SUPER_OFFSET as u64);

    // A corrupt primary falls back to the mirror.
    let mut broken = image.clone();
    broken[SUPER_OFFSET + 120] ^= 0xFF;
    let btrfs = Btrfs::parse(&broken).unwrap();
    assert_eq!(btrfs.superblock_info().bytenr, mirror as u64);
    assert_eq!(btrfs.superblock_mirrors().len(), 1);

    // A corrupt primary without a mirror still reports the primary error.
    let mut alone = base;
    alone[SUPER_OFFSET + 120] ^= 0xFF;
    assert!(matches!(
        Btrfs::parse(&alone),
        Err(BtrfsError::BadChecksum { bytenr }) if bytenr == SUPER_OFFSET as u64
    ));
}

#[test]
fn rejects_out_of_bounds_item_data() {
    let mut image = build_image();
    // Point the first item's data offset past the end of the filesystem leaf,
    // then repair the checksum so the item check is what rejects it.
    let leaf_start = FS_TREE_BYTENR as usize;
    put_u32(&mut image, leaf_start + 101 + 17, 0xffff_fff0);
    let checksum = crc32c(&image[leaf_start + 32..leaf_start + NODESIZE]);
    image[leaf_start..leaf_start + 4].copy_from_slice(&checksum.to_le_bytes());
    assert!(matches!(
        Btrfs::parse(&image),
        Err(BtrfsError::InvalidTreeBlock { bytenr, .. }) if bytenr == FS_TREE_BYTENR
    ));
}
