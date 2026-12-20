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
const DEV2_UUID: [u8; 16] = [0x33; 16];

const INLINE_CONTENT: &[u8] = b"Hello, btrfs!";
const REGULAR_CONTENT: &[u8] = b"BTRFSDATA";

const BLOCK_GROUP_DATA: u64 = 1 << 0;
const BLOCK_GROUP_SYSTEM: u64 = 1 << 1;
const BLOCK_GROUP_METADATA: u64 = 1 << 2;
const BLOCK_GROUP_RAID0: u64 = 1 << 3;
const BLOCK_GROUP_RAID1: u64 = 1 << 4;
const BLOCK_GROUP_DUP: u64 = 1 << 5;
const BLOCK_GROUP_RAID10: u64 = 1 << 6;
const BLOCK_GROUP_RAID5: u64 = 1 << 7;
const BLOCK_GROUP_RAID6: u64 = 1 << 8;
const BLOCK_GROUP_RAID1C3: u64 = 1 << 9;
const BLOCK_GROUP_RAID1C4: u64 = 1 << 10;
/// The 64 KiB RAID0 sub-stripe unit the reader assumes.
const RAID0_UNIT: usize = 64 * 1024;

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

fn device_uuid(devid: u64) -> [u8; 16] {
    match devid {
        1 => DEV_UUID,
        2 => DEV2_UUID,
        other => [other as u8; 16],
    }
}

/// A chunk item: disk key plus chunk payload.
fn chunk_entry(logical: u64, length: u64, kind: u64, devid: u64, physical: u64) -> Vec<u8> {
    chunk_entry_multi(logical, length, kind, &[(devid, physical)])
}

/// A chunk item with several stripes, each a (devid, physical offset) pair.
fn chunk_entry_multi(logical: u64, length: u64, kind: u64, stripes: &[(u64, u64)]) -> Vec<u8> {
    assert!(!stripes.is_empty());
    let mut entry = vec![0u8; 17 + 48 + 32 * stripes.len()];
    Key::new(256, CHUNK_ITEM_KEY, logical).write(&mut entry, 0);
    let payload = 17;
    put_u64(&mut entry, payload, length);
    put_u64(&mut entry, payload + 8, 2); // owner: extent tree
    put_u64(&mut entry, payload + 16, 0x1_0000); // stripe length
    put_u64(&mut entry, payload + 24, kind);
    put_u32(&mut entry, payload + 32, SECTORSIZE as u32); // io_align
    put_u32(&mut entry, payload + 36, SECTORSIZE as u32); // io_width
    put_u32(&mut entry, payload + 40, SECTORSIZE as u32); // sector size
    put_u16(&mut entry, payload + 44, stripes.len() as u16); // stripes
    put_u16(&mut entry, payload + 46, 1); // sub-stripes
    for (index, &(devid, physical)) in stripes.iter().enumerate() {
        let stripe = payload + 48 + index * 32;
        put_u64(&mut entry, stripe, devid);
        put_u64(&mut entry, stripe + 8, physical);
        entry[stripe + 16..stripe + 32].copy_from_slice(&device_uuid(devid));
    }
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
    superblock_device(sys_chunk, num_devices, bytenr, generation, 1, DEV_UUID)
}

fn superblock_device(
    sys_chunk: &[u8],
    num_devices: u64,
    bytenr: u64,
    generation: u64,
    devid: u64,
    dev_uuid: [u8; 16],
) -> Vec<u8> {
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
    put_u64(&mut block, 201, devid);
    put_u64(&mut block, 209, IMAGE_SIZE as u64);
    put_u64(&mut block, 217, 0x20_0000); // bytes used
    put_u32(&mut block, 225, SECTORSIZE as u32); // io_align
    put_u32(&mut block, 229, SECTORSIZE as u32); // io_width
    put_u32(&mut block, 233, SECTORSIZE as u32); // sector size
    block[267..283].copy_from_slice(&dev_uuid);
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
    // A RAID1 chunk with a single stripe is malformed now that RAID1 is
    // supported: it needs at least two mirror stripes.
    let raid = build_image_with(BLOCK_GROUP_METADATA | BLOCK_GROUP_RAID1, 1);
    assert!(matches!(
        Btrfs::parse(&raid),
        Err(BtrfsError::InvalidChunk(logical)) if logical == METADATA_CHUNK_START
    ));

    // A RAID5/RAID6 chunk needs at least one data stripe plus parity;
    // a single stripe is malformed now that both profiles are read.
    for profile in [BLOCK_GROUP_RAID5, BLOCK_GROUP_RAID6] {
        let image = build_image_with(BLOCK_GROUP_METADATA | profile, 1);
        assert!(matches!(
            Btrfs::parse(&image),
            Err(BtrfsError::InvalidChunk(logical)) if logical == METADATA_CHUNK_START
        ));
    }

    // A single image of a two-device pool, read through the single-device
    // entry point, is a device count mismatch.
    let multi = build_image_with(BLOCK_GROUP_METADATA, 2);
    assert!(matches!(
        Btrfs::parse(&multi),
        Err(BtrfsError::DeviceCountMismatch {
            expected: 2,
            found: 1
        })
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

/// Kernel-framed LZO extent for `LZO_PAYLOAD`: the overall LE32 length (33,
/// including the header), one segment header (25), then a literal-only
/// LZO1X stream (`00 02`, the 20 payload bytes, `11 00 00` end marker),
/// hand-encoded from the LZO1X token rules and checked against the decoder.
const LZO_PAYLOAD: &[u8] = b"compressed with lzo\n";
const LZO_STREAM: &[u8] = &[
    0x00, 0x02, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65, 0x73, 0x73, 0x65, 0x64, 0x20, 0x77, 0x69, 0x74,
    0x68, 0x20, 0x6c, 0x7a, 0x6f, 0x0a, 0x11, 0x00, 0x00,
];
const LZO_DATA: &[u8] = &[
    0x21, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x00, 0x02, 0x63, 0x6f, 0x6d, 0x70, 0x72, 0x65,
    0x73, 0x73, 0x65, 0x64, 0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x6c, 0x7a, 0x6f, 0x0a, 0x11, 0x00,
    0x00,
];

/// Payload of the simple block-framed LZO file: a compressed block, a stored
/// block and another compressed block, concatenated.
const LZO_BLOCKS_PAYLOAD: &[u8] = b"block-stream\nblock-stored\nblock-tail\n";

const EXTENT_TREE_BYTENR: u64 = 0x22_0000;
const ZLIB_EXTENT: u64 = 0x31_0000;
const ZSTD_EXTENT: u64 = 0x31_2000;
const LZO_EXTENT: u64 = 0x31_4000;
const BAD_EXTENT: u64 = 0x31_6000;
const LZO_SECTORS_EXTENT: u64 = 0x31_8000;
const LZO_BLOCKS_EXTENT: u64 = 0x31_a000;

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

/// A literal-only LZO1X stream for `data`: a literal-run token (with its
/// zero-byte length extension for long runs), the bytes themselves, and the
/// `11 00 00` end marker. No matches, so the encoding stays transparent.
fn lzo1x_literal_stream(data: &[u8]) -> Vec<u8> {
    let mut stream = Vec::new();
    if data.is_empty() {
        return vec![0x11, 0x00, 0x00];
    }
    if data.len() < 3 {
        stream.push(17 + data.len() as u8);
    } else {
        let excess = data.len() - 3;
        if excess <= 15 {
            stream.push(excess as u8);
        } else {
            stream.push(0);
            let remainder = excess - 15;
            let zeros = (remainder - 1) / 255;
            stream.extend(std::iter::repeat_n(0, zeros));
            stream.push((remainder - 255 * zeros) as u8);
        }
    }
    stream.extend_from_slice(data);
    stream.extend_from_slice(&[0x11, 0x00, 0x00]);
    stream
}

/// Kernel LZO framing (`fs/btrfs/lzo.c`): an overall LE32 length including
/// its header, then per segment an LE32 payload length and the stream, with
/// zero padding before a segment header that would cross a sector boundary.
fn lzo_kernel_extent(streams: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for stream in streams {
        let position = 4 + body.len();
        let in_sector = position % SECTORSIZE;
        if in_sector != 0 && SECTORSIZE - in_sector < 4 {
            body.extend(std::iter::repeat_n(0, SECTORSIZE - in_sector));
        }
        body.extend_from_slice(&(stream.len() as u32).to_le_bytes());
        body.extend_from_slice(stream);
    }
    let mut extent = ((body.len() + 4) as u32).to_le_bytes().to_vec();
    extent.extend_from_slice(&body);
    extent
}

/// A two-segment kernel-framed extent whose first segment ends 1-3 bytes
/// before a sector boundary, so the second segment header needs the padding
/// skip. Returns the plaintext and the framed extent.
fn lzo_sector_payload_and_extent() -> (Vec<u8>, Vec<u8>) {
    let mut first_stream = Vec::new();
    let mut payload = Vec::new();
    for length in 0..=SECTORSIZE {
        let plain: Vec<u8> = (0..length).map(|i| b'A' + (i % 26) as u8).collect();
        let stream = lzo1x_literal_stream(&plain);
        let position = 8 + stream.len();
        if position < SECTORSIZE && SECTORSIZE - position < 4 {
            payload = plain;
            first_stream = stream;
            break;
        }
    }
    assert!(!first_stream.is_empty(), "no sector-padding length found");
    let second = b"second sector\n";
    payload.extend_from_slice(second);
    let extent = lzo_kernel_extent(&[first_stream, lzo1x_literal_stream(second)]);
    (payload, extent)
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

    let (lzo_sector_payload, lzo_sector_extent) = lzo_sector_payload_and_extent();
    // Simple block framing: compressed, stored (top bit set), compressed.
    let mut lzo_blocks_extent = Vec::new();
    let block_stream = lzo1x_literal_stream(b"block-stream\n");
    lzo_blocks_extent.extend_from_slice(&(block_stream.len() as u32).to_le_bytes());
    lzo_blocks_extent.extend_from_slice(&block_stream);
    lzo_blocks_extent.extend_from_slice(&0x8000_000du32.to_le_bytes());
    lzo_blocks_extent.extend_from_slice(b"block-stored\n");
    let block_tail = lzo1x_literal_stream(b"block-tail\n");
    lzo_blocks_extent.extend_from_slice(&(block_tail.len() as u32).to_le_bytes());
    lzo_blocks_extent.extend_from_slice(&block_tail);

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
                Key::new(256, DIR_ITEM_KEY, 5),
                dir_item(262, INODE_ITEM_KEY, 1, "lzo-sectors.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 6),
                dir_item(263, INODE_ITEM_KEY, 1, "lzo-inline.bin"),
            ),
            (
                Key::new(256, DIR_ITEM_KEY, 7),
                dir_item(264, INODE_ITEM_KEY, 1, "lzo-blocks.bin"),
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
                inode_item(0o100644, LZO_PAYLOAD.len() as u64, 6, [23; 4]),
            ),
            (
                Key::new(260, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(
                    COMPRESS_LZO,
                    LZO_PAYLOAD.len() as u64,
                    LZO_EXTENT,
                    LZO_DATA.len() as u64,
                    0,
                    LZO_PAYLOAD.len() as u64,
                ),
            ),
            (
                Key::new(261, INODE_ITEM_KEY, 0),
                inode_item(0o100644, 8, 7, [24; 4]),
            ),
            (
                Key::new(261, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(COMPRESS_ZLIB, 8, BAD_EXTENT, 4, 0, 8),
            ),
            (
                Key::new(262, INODE_ITEM_KEY, 0),
                inode_item(0o100644, lzo_sector_payload.len() as u64, 8, [25; 4]),
            ),
            (
                Key::new(262, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(
                    COMPRESS_LZO,
                    lzo_sector_payload.len() as u64,
                    LZO_SECTORS_EXTENT,
                    lzo_sector_extent.len() as u64,
                    0,
                    lzo_sector_payload.len() as u64,
                ),
            ),
            (
                Key::new(263, INODE_ITEM_KEY, 0),
                inode_item(0o100644, LZO_PAYLOAD.len() as u64, 9, [26; 4]),
            ),
            (
                Key::new(263, EXTENT_DATA_KEY, 0),
                compressed_inline_extent(COMPRESS_LZO, LZO_PAYLOAD.len() as u64, LZO_DATA),
            ),
            (
                Key::new(264, INODE_ITEM_KEY, 0),
                inode_item(0o100644, LZO_BLOCKS_PAYLOAD.len() as u64, 10, [27; 4]),
            ),
            (
                Key::new(264, EXTENT_DATA_KEY, 0),
                compressed_regular_extent(
                    COMPRESS_LZO,
                    LZO_BLOCKS_PAYLOAD.len() as u64,
                    LZO_BLOCKS_EXTENT,
                    lzo_blocks_extent.len() as u64,
                    0,
                    LZO_BLOCKS_PAYLOAD.len() as u64,
                ),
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
    put_block(&mut image, LZO_EXTENT, LZO_DATA);
    put_block(&mut image, BAD_EXTENT, b"nope");
    put_block(&mut image, LZO_SECTORS_EXTENT, &lzo_sector_extent);
    put_block(&mut image, LZO_BLOCKS_EXTENT, &lzo_blocks_extent);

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
    assert_eq!(btrfs.read_file(lzo), Some(LZO_PAYLOAD.to_vec()));

    let (lzo_sector_payload, _) = lzo_sector_payload_and_extent();
    let lzo_sectors = btrfs.by_path("/lzo-sectors.bin").unwrap();
    assert_eq!(btrfs.read_file(lzo_sectors), Some(lzo_sector_payload));

    let lzo_inline = btrfs.by_path("/lzo-inline.bin").unwrap();
    assert_eq!(btrfs.read_file(lzo_inline), Some(LZO_PAYLOAD.to_vec()));

    let lzo_blocks = btrfs.by_path("/lzo-blocks.bin").unwrap();
    assert_eq!(
        btrfs.read_file(lzo_blocks),
        Some(LZO_BLOCKS_PAYLOAD.to_vec())
    );

    let bad = btrfs.by_path("/bad.bin").unwrap();
    assert_eq!(btrfs.read_file(bad), None);
    assert!(matches!(
        btrfs.read_file_result(bad),
        Err(BtrfsError::BadCompression(COMPRESS_ZLIB))
    ));
}

#[test]
fn rejects_hostile_lzo_block_headers() {
    // Each case fills the 33-byte LZO extent of lzo.bin; none of them is a
    // valid framing under either the kernel segment layout or the simple
    // block layout, so every one must come back as BadCompression.
    let mut cases: Vec<Vec<u8>> = Vec::new();

    // Overall length with every bit set.
    let mut case = vec![0u8; LZO_DATA.len()];
    case[..4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    cases.push(case);

    // Segment header with the top bit set, sized like the real stream.
    let mut case = Vec::new();
    case.extend_from_slice(&(LZO_DATA.len() as u32).to_le_bytes());
    case.extend_from_slice(&0x8000_0019u32.to_le_bytes());
    case.extend_from_slice(LZO_STREAM);
    cases.push(case);

    // Segment header one byte past the end of the framed total.
    let mut case = Vec::new();
    case.extend_from_slice(&(LZO_DATA.len() as u32).to_le_bytes());
    case.extend_from_slice(&26u32.to_le_bytes());
    case.extend_from_slice(LZO_STREAM);
    cases.push(case);

    // Zero-length segment.
    let mut case = Vec::new();
    case.extend_from_slice(&(LZO_DATA.len() as u32).to_le_bytes());
    case.extend_from_slice(&0u32.to_le_bytes());
    case.extend_from_slice(LZO_STREAM);
    cases.push(case);

    // All zero: no overall length, no blocks.
    cases.push(vec![0u8; LZO_DATA.len()]);

    // Stored block header claiming more than the extent holds, in the
    // simple framing.
    let mut case = vec![0u8; LZO_DATA.len()];
    case[..4].copy_from_slice(&0x8000_0064u32.to_le_bytes());
    cases.push(case);

    // A well-formed frame whose stream decodes to fewer bytes than the
    // extent's ram_bytes, followed by zero padding on disk.
    let mut case = lzo_kernel_extent(&[lzo1x_literal_stream(b"short\n")]);
    case.resize(LZO_DATA.len(), 0);
    cases.push(case);

    for case in cases {
        assert_eq!(case.len(), LZO_DATA.len());
        let mut image = build_extent_image();
        put_block(&mut image, LZO_EXTENT, &case);
        let btrfs = Btrfs::parse(&image).unwrap();
        let lzo = btrfs.by_path("/lzo.bin").unwrap();
        assert_eq!(btrfs.read_file(lzo), None, "case {case:02x?}");
        assert!(
            matches!(
                btrfs.read_file_result(lzo),
                Err(BtrfsError::BadCompression(COMPRESS_LZO))
            ),
            "case {case:02x?}"
        );
    }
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

// ---- two-device pools -----------------------------------------------------

/// Put `block` on every device listed in `stripes` at the physical offset
/// the chunk mapping gives for `logical`.
fn put_on_stripes(
    dev1: &mut [u8],
    dev2: &mut [u8],
    stripes: &[(u64, u64)],
    chunk_logical: u64,
    logical: u64,
    block: &[u8],
) {
    for &(devid, offset) in stripes {
        let physical = offset + (logical - chunk_logical);
        match devid {
            1 => put_block(dev1, physical, block),
            2 => put_block(dev2, physical, block),
            other => panic!("test stripe on unknown device {other}"),
        }
    }
}

/// Place a regular file's bytes, which start at the data chunk's logical
/// start, according to the data chunk profile: RAID0 units round-robin
/// across the stripes, RAID10 units round-robin across adjacent mirror
/// pairs (each unit on both stripes of its pair), RAID1 copies on every
/// stripe, anything else on the first stripe only.
fn place_file_data(
    dev1: &mut [u8],
    dev2: &mut [u8],
    kind: u64,
    stripes: &[(u64, u64)],
    content: &[u8],
) {
    if kind & BLOCK_GROUP_RAID0 != 0 {
        for (unit, slice) in content.chunks(RAID0_UNIT).enumerate() {
            let (devid, offset) = stripes[unit % stripes.len()];
            let physical = offset + (unit / stripes.len() * RAID0_UNIT) as u64;
            match devid {
                1 => put_block(dev1, physical, slice),
                2 => put_block(dev2, physical, slice),
                other => panic!("test stripe on unknown device {other}"),
            }
        }
    } else if kind & BLOCK_GROUP_RAID10 != 0 {
        let pairs = stripes.len() / 2;
        assert!(pairs >= 1, "RAID10 placement needs a stripe pair");
        for (unit, slice) in content.chunks(RAID0_UNIT).enumerate() {
            let pair = unit % pairs;
            let within = (unit / pairs * RAID0_UNIT) as u64;
            for &(devid, offset) in &stripes[pair * 2..pair * 2 + 2] {
                let physical = offset + within;
                match devid {
                    1 => put_block(dev1, physical, slice),
                    2 => put_block(dev2, physical, slice),
                    other => panic!("test stripe on unknown device {other}"),
                }
            }
        }
    } else if kind & BLOCK_GROUP_RAID1 != 0 {
        put_on_stripes(
            dev1,
            dev2,
            stripes,
            DATA_CHUNK_START,
            DATA_CHUNK_START,
            content,
        );
    } else {
        put_on_stripes(
            dev1,
            dev2,
            &stripes[..1],
            DATA_CHUNK_START,
            DATA_CHUNK_START,
            content,
        );
    }
}

/// Build a two-device pool: the system chunk and the chunk tree live on
/// device 1, the chunk tree describes the metadata and data chunks from
/// `metadata_stripes` and `data_stripes`, and `data.bin` holds `content`
/// through a regular extent at the data chunk start. Returns the device 1
/// and device 2 images.
fn build_two_device_pool(
    metadata_kind: u64,
    metadata_stripes: &[(u64, u64)],
    data_kind: u64,
    data_stripes: &[(u64, u64)],
    content: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut dev1 = vec![0u8; IMAGE_SIZE];
    let mut dev2 = vec![0u8; IMAGE_SIZE];

    let system = chunk_entry(
        SYSTEM_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_SYSTEM,
        1,
        SYSTEM_CHUNK_START,
    );
    let metadata = chunk_entry_multi(
        METADATA_CHUNK_START,
        CHUNK_LENGTH,
        metadata_kind,
        metadata_stripes,
    );
    let data = chunk_entry_multi(DATA_CHUNK_START, CHUNK_LENGTH, data_kind, data_stripes);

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
    put_block(&mut dev1, CHUNK_TREE_BYTENR, &chunk_leaf);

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
    put_on_stripes(
        &mut dev1,
        &mut dev2,
        metadata_stripes,
        METADATA_CHUNK_START,
        ROOT_TREE_BYTENR,
        &root_leaf,
    );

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
                inode_item(0o100644, content.len() as u64, 4, [30, 31, 32, 33]),
            ),
            (
                Key::new(258, EXTENT_DATA_KEY, 0),
                regular_extent(
                    FILE_DATA_BYTENR,
                    content.len() as u64,
                    0,
                    content.len() as u64,
                ),
            ),
        ],
    );
    put_on_stripes(
        &mut dev1,
        &mut dev2,
        metadata_stripes,
        METADATA_CHUNK_START,
        FS_TREE_BYTENR,
        &fs_leaf,
    );

    place_file_data(&mut dev1, &mut dev2, data_kind, data_stripes, content);

    let super1 = superblock_device(&system, 2, SUPER_OFFSET as u64, 1, 1, DEV_UUID);
    put_block(&mut dev1, SUPER_OFFSET as u64, &super1);
    let super2 = superblock_device(&system, 2, SUPER_OFFSET as u64, 1, 2, DEV2_UUID);
    put_block(&mut dev2, SUPER_OFFSET as u64, &super2);

    (dev1, dev2)
}

/// Content longer than two RAID0 units, with a value that depends on both
/// the position inside a unit and the unit index.
fn spanning_content() -> Vec<u8> {
    let len = 3 * RAID0_UNIT + 1234;
    (0..len)
        .map(|i| ((i / 4096 + i % 256) % 256) as u8)
        .collect()
}

/// Rewrite a device image's superblock devid and uuid, repairing the
/// superblock checksum.
fn set_superblock_device(image: &mut [u8], devid: u64, uuid: [u8; 16]) {
    put_u64(image, SUPER_OFFSET + 201, devid);
    image[SUPER_OFFSET + 267..SUPER_OFFSET + 283].copy_from_slice(&uuid);
    let checksum = crc32c(&image[SUPER_OFFSET + 32..SUPER_OFFSET + SUPER_SIZE]);
    image[SUPER_OFFSET..SUPER_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());
}

fn fix_leaf_checksum(image: &mut [u8], bytenr: u64) {
    let start = bytenr as usize;
    let checksum = crc32c(&image[start + 32..start + NODESIZE]);
    image[start..start + 4].copy_from_slice(&checksum.to_le_bytes());
}

#[test]
fn two_device_single_pool_reads() {
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA,
        &[(1, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA,
        &[(1, DATA_CHUNK_START)],
        REGULAR_CONTENT,
    );

    let btrfs = Btrfs::open_devices(&[&dev1, &dev2]).unwrap();
    assert_eq!(btrfs.superblock_info().num_devices, 2);
    assert_eq!(btrfs.superblock_info().dev_item.devid, 1);
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(REGULAR_CONTENT.to_vec()));

    // Images may be supplied in any order; mapping is by device id.
    let reversed = Btrfs::parse_devices(&[&dev2, &dev1]).unwrap();
    let data = reversed.by_path("/data.bin").unwrap();
    assert_eq!(reversed.read_file(data), Some(REGULAR_CONTENT.to_vec()));
    assert_eq!(reversed.superblock_info().dev_item.devid, 1);
}

#[test]
fn two_device_pool_opens_as_assembled_volume() {
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA,
        &[(1, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA,
        &[(1, DATA_CHUNK_START)],
        REGULAR_CONTENT,
    );

    // One member alone is not an assembled volume.
    assert!(hexcraft::volume::Volume::open_assembled(&[&dev1], 512).is_none());

    let volume = hexcraft::volume::Volume::open_assembled(&[&dev2, &dev1], 512).expect("assembled");
    assert_eq!(volume.kind(), "btrfs");
    let index = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("data.bin"))
        .expect("data.bin listed");
    assert_eq!(volume.read(index).unwrap(), REGULAR_CONTENT);
}

#[test]
fn two_device_raid0_file_spans_stripes() {
    let content = spanning_content();
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA,
        &[(1, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID0,
        &[(1, DATA_CHUNK_START), (2, DATA_CHUNK_START)],
        &content,
    );

    // Reversed supply order: stripes resolve by device id, not position.
    let btrfs = Btrfs::parse_devices(&[&dev2, &dev1]).unwrap();
    let data_chunk = btrfs
        .chunks()
        .into_iter()
        .find(|chunk| chunk.logical == DATA_CHUNK_START)
        .unwrap();
    let devids: Vec<u64> = data_chunk
        .stripes
        .iter()
        .map(|stripe| stripe.devid)
        .collect();
    assert_eq!(devids, [1, 2]);

    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
}

#[test]
fn two_device_raid1_mirror_fallback() {
    let content = spanning_content();
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA | BLOCK_GROUP_RAID1,
        &[(1, METADATA_CHUNK_START), (2, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID1,
        &[(1, DATA_CHUNK_START), (2, DATA_CHUNK_START)],
        &content,
    );

    let btrfs = Btrfs::parse_devices(&[&dev1, &dev2]).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));

    // Damage the device 1 copy of the filesystem tree block: the tree
    // block checksum check fails there, and the read falls back to the
    // device 2 mirror.
    let mut damaged = dev1.clone();
    damaged[FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    let btrfs = Btrfs::parse_devices(&[&damaged, &dev2]).unwrap();
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));

    // With both copies damaged there is nothing to fall back to.
    let mut damaged2 = dev2.clone();
    damaged2[FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    assert!(matches!(
        Btrfs::parse_devices(&[&damaged, &damaged2]),
        Err(BtrfsError::BadChecksum { bytenr }) if bytenr == FS_TREE_BYTENR
    ));
}

#[test]
fn two_device_raid10_reads_and_falls_back_to_mirror() {
    let content = spanning_content();
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA | BLOCK_GROUP_RAID10,
        &[(1, METADATA_CHUNK_START), (2, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID10,
        &[(1, DATA_CHUNK_START), (2, DATA_CHUNK_START)],
        &content,
    );

    let btrfs = Btrfs::parse_devices(&[&dev2, &dev1]).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));

    // Damage the primary mirror of the filesystem tree block on device 1:
    // the checksum fails there and the read falls back to device 2.
    let mut damaged = dev1.clone();
    damaged[FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    let btrfs = Btrfs::parse_devices(&[&damaged, &dev2]).unwrap();
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));

    // With both mirrors damaged there is nothing to fall back to.
    let mut damaged2 = dev2.clone();
    damaged2[FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    assert!(matches!(
        Btrfs::parse_devices(&[&damaged, &damaged2]),
        Err(BtrfsError::BadChecksum { bytenr }) if bytenr == FS_TREE_BYTENR
    ));

    // An odd stripe count cannot form mirror pairs.
    let (odd1, odd2) = build_two_device_pool(
        BLOCK_GROUP_METADATA,
        &[(1, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID10,
        &[
            (1, DATA_CHUNK_START),
            (2, DATA_CHUNK_START),
            (1, DATA_CHUNK_START),
        ],
        REGULAR_CONTENT,
    );
    assert!(matches!(
        Btrfs::parse_devices(&[&odd1, &odd2]),
        Err(BtrfsError::InvalidChunk(logical)) if logical == DATA_CHUNK_START
    ));
}

#[test]
fn dup_profile_reads_first_stripe() {
    let image = build_image_with(BLOCK_GROUP_METADATA | BLOCK_GROUP_DUP, 1);
    let btrfs = Btrfs::parse(&image).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(REGULAR_CONTENT.to_vec()));
}

#[test]
fn hostile_device_sets_are_typed_errors() {
    let (dev1, dev2) = build_two_device_pool(
        BLOCK_GROUP_METADATA,
        &[(1, METADATA_CHUNK_START)],
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID0,
        &[(1, DATA_CHUNK_START), (2, DATA_CHUNK_START)],
        REGULAR_CONTENT,
    );

    // No images at all.
    assert!(matches!(
        Btrfs::parse_devices(&[]),
        Err(BtrfsError::InvalidSuperblock(_))
    ));

    // One image of a two-device pool.
    assert!(matches!(
        Btrfs::parse_devices(&[&dev1]),
        Err(BtrfsError::DeviceCountMismatch {
            expected: 2,
            found: 1
        })
    ));

    // An extra, distinct device image.
    let mut extra = dev2.clone();
    set_superblock_device(&mut extra, 3, [0x44; 16]);
    assert!(matches!(
        Btrfs::parse_devices(&[&dev1, &dev2, &extra]),
        Err(BtrfsError::DeviceCountMismatch {
            expected: 2,
            found: 3
        })
    ));

    // The same device twice.
    assert!(matches!(
        Btrfs::parse_devices(&[&dev1, &dev1]),
        Err(BtrfsError::DuplicateDevice(1))
    ));

    // The right count, but no image carries the device id the stripes name.
    let mut wrong = dev2.clone();
    set_superblock_device(&mut wrong, 3, [0x44; 16]);
    assert!(matches!(
        Btrfs::parse_devices(&[&dev1, &wrong]),
        Err(BtrfsError::MissingDevice(2))
    ));

    // A stripe pointing past the end of its device image. The data chunk
    // is the third item of the chunk tree leaf on device 1; its second
    // stripe's offset field is rewritten and the leaf checksum repaired.
    let mut past = dev1.clone();
    let leaf_start = CHUNK_TREE_BYTENR as usize;
    let item = leaf_start + 101 + 2 * 25;
    let data_offset = u32::from_le_bytes(past[item + 17..item + 21].try_into().unwrap()) as usize;
    let bad_offset = IMAGE_SIZE as u64 + 0x1_0000;
    put_u64(
        &mut past,
        leaf_start + data_offset + 48 + 32 + 8,
        bad_offset,
    );
    fix_leaf_checksum(&mut past, CHUNK_TREE_BYTENR);
    assert!(matches!(
        Btrfs::parse_devices(&[&past, &dev2]),
        Err(BtrfsError::OutOfBounds { offset, .. }) if offset == bad_offset
    ));
}

// ---- RAID5/RAID6 and RAID1C3/C4 pools ------------------------------------

/// Bitwise GF(2^8) multiplication with the kernel RAID6 polynomial
/// x^8 + x^4 + x^3 + x^2 + 1, written independently of the reader.
fn gf_mul(a: u8, b: u8) -> u8 {
    let mut product = 0u8;
    let mut aa = a;
    let mut bb = b;
    while bb != 0 {
        if bb & 1 != 0 {
            product ^= aa;
        }
        let carry = aa & 0x80;
        aa <<= 1;
        if carry != 0 {
            aa ^= 0x1D;
        }
        bb >>= 1;
    }
    product
}

fn gf_pow2(exponent: u64) -> u8 {
    let mut value = 1u8;
    for _ in 0..exponent {
        value = gf_mul(value, 2);
    }
    value
}

/// Lay `content` across the data chunk stripes by the kernel RAID56
/// mapping: data unit `n` sits on device `(n / data_stripes +
/// n % data_stripes) % num_stripes` at the stripe offset plus
/// `n / data_stripes` units; P (XOR of the data units, zero-padded)
/// and, for RAID6, Q (`sum g^k D_k`) sit on the next devices after the
/// data rotation.
fn place_raid56_data(devices: &mut [Vec<u8>], stripes: &[(u64, u64)], kind: u64, content: &[u8]) {
    let n = stripes.len();
    let parity = if kind & BLOCK_GROUP_RAID6 != 0 { 2 } else { 1 };
    let data_stripes = n - parity;
    let unit = RAID0_UNIT;
    let units = content.chunks(unit).count();
    let full_stripes = units.div_ceil(data_stripes);
    for full in 0..full_stripes {
        let mut data_units: Vec<Vec<u8>> = Vec::with_capacity(data_stripes);
        for slot in 0..data_stripes {
            let index = full * data_stripes + slot;
            let mut padded = vec![0u8; unit];
            if let Some(slice) = content.chunks(unit).nth(index) {
                padded[..slice.len()].copy_from_slice(slice);
            }
            data_units.push(padded);
        }
        let mut p_unit = vec![0u8; unit];
        let mut q_unit = vec![0u8; unit];
        for (slot, data_unit) in data_units.iter().enumerate() {
            for i in 0..unit {
                p_unit[i] ^= data_unit[i];
                q_unit[i] ^= gf_mul(gf_pow2(slot as u64), data_unit[i]);
            }
        }
        let physical = DATA_CHUNK_START + (full * unit) as u64;
        for (slot, data_unit) in data_units.iter().enumerate() {
            let device = (full + slot) % n;
            let (devid, _offset) = stripes[device];
            put_block(&mut devices[(devid - 1) as usize], physical, data_unit);
        }
        let p_device = (full + data_stripes) % n;
        let (p_devid, _) = stripes[p_device];
        put_block(&mut devices[(p_devid - 1) as usize], physical, &p_unit);
        if parity == 2 {
            let q_device = (full + data_stripes + 1) % n;
            let (q_devid, _) = stripes[q_device];
            put_block(&mut devices[(q_devid - 1) as usize], physical, &q_unit);
        }
    }
}

/// Build a pool of `num_devices` devices: the system chunk, the chunk
/// tree and the metadata chunk live on device 1, and `data.bin` holds
/// `content` through a data chunk of profile `data_kind` striped over
/// every device. For a mirrored `metadata_kind` the metadata leaves
/// are copied onto every device instead.
fn build_raid_pool(
    metadata_kind: u64,
    num_devices: u64,
    data_kind: u64,
    content: &[u8],
) -> Vec<Vec<u8>> {
    let mut devices: Vec<Vec<u8>> = (0..num_devices).map(|_| vec![0u8; IMAGE_SIZE]).collect();
    let stripes: Vec<(u64, u64)> = (1..=num_devices)
        .map(|devid| (devid, DATA_CHUNK_START))
        .collect();

    let system = chunk_entry(
        SYSTEM_CHUNK_START,
        CHUNK_LENGTH,
        BLOCK_GROUP_SYSTEM,
        1,
        SYSTEM_CHUNK_START,
    );
    let metadata_stripes: Vec<(u64, u64)> =
        if metadata_kind & BLOCK_GROUP_RAID1C3 != 0 || metadata_kind & BLOCK_GROUP_RAID1C4 != 0 {
            (1..=num_devices)
                .map(|devid| (devid, METADATA_CHUNK_START))
                .collect()
        } else {
            vec![(1, METADATA_CHUNK_START)]
        };
    let metadata = chunk_entry_multi(
        METADATA_CHUNK_START,
        CHUNK_LENGTH,
        metadata_kind,
        &metadata_stripes,
    );
    let data = chunk_entry_multi(DATA_CHUNK_START, CHUNK_LENGTH, data_kind, &stripes);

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
    put_block(&mut devices[0], CHUNK_TREE_BYTENR, &chunk_leaf);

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
                inode_item(0o100644, content.len() as u64, 4, [30, 31, 32, 33]),
            ),
            (
                Key::new(258, EXTENT_DATA_KEY, 0),
                regular_extent(
                    FILE_DATA_BYTENR,
                    content.len() as u64,
                    0,
                    content.len() as u64,
                ),
            ),
        ],
    );
    for &(devid, _offset) in &metadata_stripes {
        put_block(
            &mut devices[(devid - 1) as usize],
            ROOT_TREE_BYTENR,
            &root_leaf,
        );
        put_block(&mut devices[(devid - 1) as usize], FS_TREE_BYTENR, &fs_leaf);
    }

    if data_kind & BLOCK_GROUP_RAID1C3 != 0 || data_kind & BLOCK_GROUP_RAID1C4 != 0 {
        for &(devid, offset) in &stripes {
            put_block(&mut devices[(devid - 1) as usize], offset, content);
        }
    } else {
        place_raid56_data(&mut devices, &stripes, data_kind, content);
    }

    for (index, device) in devices.iter_mut().enumerate() {
        let devid = index as u64 + 1;
        let superblock = superblock_device(
            &system,
            num_devices,
            SUPER_OFFSET as u64,
            1,
            devid,
            device_uuid(devid),
        );
        put_block(device, SUPER_OFFSET as u64, &superblock);
    }
    devices
}

#[test]
fn raid6_field_known_answers() {
    // The published exp table of GF(2^8)/0x11d with generator 2 starts
    // 1, 2, 4, ..., 128, 29 (2^8 reduces by the polynomial).
    let expected: [u8; 9] = [1, 2, 4, 8, 16, 32, 64, 128, 29];
    for (exponent, want) in expected.iter().enumerate() {
        assert_eq!(gf_pow2(exponent as u64), *want, "2^{exponent}");
    }
    assert_eq!(gf_mul(2, 128), 29);
    assert_eq!(gf_mul(0, 200), 0);
}

#[test]
fn raid5_pool_reads_file_across_devices() {
    let content = spanning_content();
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        3,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID5,
        &content,
    );
    let refs: Vec<&[u8]> = devices.iter().map(|d| d.as_slice()).collect();
    let btrfs = Btrfs::parse_devices(&refs).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
}

#[test]
fn raid6_pool_reads_file_across_devices() {
    let content = spanning_content();
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        4,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID6,
        &content,
    );
    let refs: Vec<&[u8]> = devices.iter().map(|d| d.as_slice()).collect();
    let btrfs = Btrfs::parse_devices(&refs).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
}

#[test]
fn raid5_degraded_pool_reconstructs_missing_device() {
    let content = spanning_content();
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        3,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID5,
        &content,
    );
    // Device 2 withheld: its data stripes come back from P and the
    // surviving data.
    let btrfs = Btrfs::parse_devices(&[&devices[2], &devices[0]]).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
}

#[test]
fn raid6_degraded_pool_reconstructs_two_missing_devices() {
    let content = spanning_content();
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        4,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID6,
        &content,
    );
    // Devices 2 and 3 withheld. Full stripe 0 loses its second data
    // stripe and P (rebuilt from Q); full stripe 1 loses both data
    // stripes (rebuilt from P and Q together).
    let btrfs = Btrfs::parse_devices(&[&devices[3], &devices[0]]).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
}

#[test]
fn raid56_degraded_beyond_parity_is_typed_error() {
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        3,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID5,
        REGULAR_CONTENT,
    );
    // Two of three devices withheld: RAID5 tolerates only one.
    assert!(matches!(
        Btrfs::parse_devices(&[&devices[0]]),
        Err(BtrfsError::DeviceCountMismatch {
            expected: 3,
            found: 1
        })
    ));
}

#[test]
fn raid1c3_pool_reads_and_falls_back_to_mirror() {
    let content = spanning_content();
    let mut devices = build_raid_pool(
        BLOCK_GROUP_METADATA | BLOCK_GROUP_RAID1C3,
        3,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID1C3,
        &content,
    );
    let refs: Vec<&[u8]> = devices.iter().map(|d| d.as_slice()).collect();
    let btrfs = Btrfs::parse_devices(&refs).unwrap();
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));

    // Damage the device 1 copy of the filesystem tree block: the next
    // of the three copies serves the read.
    devices[0][FS_TREE_BYTENR as usize + 200] ^= 0xFF;
    let refs: Vec<&[u8]> = devices.iter().map(|d| d.as_slice()).collect();
    let btrfs = Btrfs::parse_devices(&refs).unwrap();
    let hello = btrfs.by_path("/hello.txt").unwrap();
    assert_eq!(btrfs.read_file(hello), Some(INLINE_CONTENT.to_vec()));
    let data = btrfs.by_path("/data.bin").unwrap();
    assert_eq!(btrfs.read_file(data), Some(content.clone()));
}

#[test]
fn raid1c4_needs_four_stripes() {
    let devices = build_raid_pool(
        BLOCK_GROUP_METADATA,
        3,
        BLOCK_GROUP_DATA | BLOCK_GROUP_RAID1C4,
        REGULAR_CONTENT,
    );
    let refs: Vec<&[u8]> = devices.iter().map(|d| d.as_slice()).collect();
    assert!(matches!(
        Btrfs::parse_devices(&refs),
        Err(BtrfsError::InvalidChunk(logical)) if logical == DATA_CHUNK_START
    ));
}
