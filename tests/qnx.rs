//! Tests for the QNX4 and QNX6 readers, against synthetic volume images.

use hexcraft::qnx::{Qnx, QnxError, QnxKind};

const BLOCK: usize = 512;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn u16le(bytes: &mut [u8], at: usize, value: u16) {
    put(bytes, at, &value.to_le_bytes());
}

fn u32le(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

fn u64le(bytes: &mut [u8], at: usize, value: u64) {
    put(bytes, at, &value.to_le_bytes());
}

/// CRC-32 as QNX6 records it: polynomial 0x04C11DB7, MSB first, initial 0.
fn crc32_be(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in data {
        crc ^= u32::from(byte) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// QNX4 image builders
// ---------------------------------------------------------------------------

const QNX4_MAGIC: u32 = 0x0001_1954;

/// A 64-byte QNX4 inode record.
#[allow(clippy::too_many_arguments)]
fn qnx4_inode_record(
    name: &[u8],
    size: u32,
    first_block: u32,
    first_blocks: u32,
    xblk: u32,
    extent_count: u16,
    mode: u16,
    nlink: u16,
) -> [u8; 64] {
    let mut raw = [0u8; 64];
    put(&mut raw, 0, &name[..name.len().min(16)]);
    u32le(&mut raw, 16, size);
    u32le(&mut raw, 20, first_block);
    u32le(&mut raw, 24, first_blocks);
    u32le(&mut raw, 28, xblk);
    u32le(&mut raw, 32, 100); // creation
    u32le(&mut raw, 36, 200); // modification
    u32le(&mut raw, 40, 300); // access
    u32le(&mut raw, 44, 400); // change
    u16le(&mut raw, 48, extent_count);
    u16le(&mut raw, 50, mode);
    u16le(&mut raw, 52, 10); // uid
    u16le(&mut raw, 54, 20); // gid
    u16le(&mut raw, 56, nlink);
    raw[62] = 1; // file type
    raw[63] = 0x01; // used
    raw
}

/// A 64-byte QNX4 link record pointing at (block, index).
fn qnx4_link_record(name: &str, block: u32, index: u8) -> [u8; 64] {
    let mut raw = [0u8; 64];
    put(&mut raw, 0, name.as_bytes());
    u32le(&mut raw, 48, block);
    raw[52] = index;
    raw[63] = 0x08; // link
    raw
}

fn write_qnx4_inode(image: &mut [u8], block: u32, slot: usize, record: &[u8; 64]) {
    let at = (block as usize - 1) * BLOCK + slot * 64;
    put(image, at, record);
}

fn write_qnx4_dir(image: &mut [u8], first_block: u32, slot: usize, record: &[u8; 64]) {
    let at = (first_block as usize - 1) * BLOCK + slot * 64;
    put(image, at, record);
}

/// A QNX4 image using the `0x00011954` signature header.
///
/// QNX blocks (1-based) 1 loader, 2 superblock, 3-4 inode table, 5-6 root
/// directory, 7 subdirectory, 8 extent block, 9 hello data, 10-11 big file
/// extents, 12 nested data, 13 bitmap.
fn qnx4_extended_image() -> Vec<u8> {
    let mut image = vec![0u8; 14 * BLOCK];

    {
        let sb = &mut image[BLOCK..2 * BLOCK];
        u32le(sb, 0, QNX4_MAGIC);
        u32le(sb, 4, 4); // version
        u32le(sb, 8, 0x11); // flags
        u32le(sb, 12, 1234); // free blocks
        u32le(sb, 16, 16); // root directory inode
        u32le(sb, 20, 3); // inode table block
        u32le(sb, 24, 3); // root inode block
        u32le(sb, 28, 1); // bitmap blocks
        u32le(sb, 32, 2); // inode blocks
        u32le(sb, 36, 48); // name length
    }

    write_qnx4_inode(
        &mut image,
        3,
        0,
        &qnx4_inode_record(b"/", 1024, 5, 2, 0, 1, 0o040755, 3),
    );
    write_qnx4_inode(
        &mut image,
        3,
        1,
        &qnx4_inode_record(b"", 1024, 10, 1, 8, 2, 0o100644, 1),
    );

    write_qnx4_dir(&mut image, 5, 0, &qnx4_link_record(".", 3, 0));
    write_qnx4_dir(&mut image, 5, 1, &qnx4_link_record("..", 3, 0));
    write_qnx4_dir(
        &mut image,
        5,
        2,
        &qnx4_inode_record(b"hello.txt", 12, 9, 1, 0, 1, 0o100644, 1),
    );
    write_qnx4_dir(
        &mut image,
        5,
        3,
        &qnx4_inode_record(b"subdir", 512, 7, 1, 0, 1, 0o040755, 2),
    );
    write_qnx4_dir(&mut image, 5, 4, &qnx4_link_record("big.bin", 3, 1));
    write_qnx4_dir(
        &mut image,
        5,
        5,
        &qnx4_inode_record(b"empty.txt", 0, 0, 0, 0, 0, 0o100644, 1),
    );

    write_qnx4_dir(&mut image, 7, 0, &qnx4_link_record(".", 5, 3));
    write_qnx4_dir(&mut image, 7, 1, &qnx4_link_record("..", 3, 0));
    write_qnx4_dir(
        &mut image,
        7,
        2,
        &qnx4_inode_record(b"nested.txt", 5, 12, 1, 0, 1, 0o100644, 1),
    );

    {
        let xblk = &mut image[7 * BLOCK..8 * BLOCK];
        u32le(xblk, 8, 1); // one extent
        u32le(xblk, 16, 11); // extent block
        u32le(xblk, 20, 1); // extent length
        put(xblk, 496, b"IamXblk");
    }

    put(&mut image, 8 * BLOCK, b"Hello, QNX4!");
    image[9 * BLOCK..10 * BLOCK].fill(0xAA);
    image[10 * BLOCK..11 * BLOCK].fill(0xBB);
    put(&mut image, 11 * BLOCK, b"inner");
    image[12 * BLOCK..13 * BLOCK].fill(0xFF);
    image
}

/// A QNX4 image in the native layout: no signature, root inode named `/`.
fn qnx4_native_image() -> Vec<u8> {
    let mut image = vec![0u8; 6 * BLOCK];
    put(
        &mut image,
        BLOCK,
        &qnx4_inode_record(b"/", 512, 4, 1, 0, 1, 0o040755, 2),
    );
    put(
        &mut image,
        BLOCK + 64,
        &qnx4_inode_record(b"", 1024, 3, 2, 0, 1, 0o100444, 1),
    );
    put(&mut image, BLOCK + 0x1C0, b"NATIVEQNX4");

    let dir = 3 * BLOCK; // QNX block 4
    put(&mut image, dir, &qnx4_link_record(".", 2, 0));
    put(&mut image, dir + 64, &qnx4_link_record("..", 2, 0));
    put(
        &mut image,
        dir + 128,
        &qnx4_inode_record(b"file.txt", 6, 6, 1, 0, 1, 0o100644, 1),
    );
    put(&mut image, 5 * BLOCK, b"native");
    image
}

// ---------------------------------------------------------------------------
// QNX6 image builders
// ---------------------------------------------------------------------------

const QNX6_MAGIC: u32 = 0x6819_1122;
const QNX6_SUPERBLOCK: usize = 0x2000;
const QNX6_DATA: usize = 0x3000;
const QNX6_BLOCK: usize = 512;
const QNX6_BLOCKS: u32 = 64;
const LONG_NAME: &str = "this_is_a_long_file_name.bin";

fn long_name_510() -> String {
    "a".repeat(510)
}

fn qnx6_root_node(sb: &mut [u8], at: usize, size: u64, blocks: &[u32], levels: u8) {
    u64le(sb, at, size);
    for index in 0..16 {
        u32le(
            sb,
            at + 8 + index * 4,
            blocks.get(index).copied().unwrap_or(u32::MAX),
        );
    }
    sb[at + 72] = levels;
}

fn qnx6_superblock(serial: u64) -> [u8; 512] {
    let mut sb = [0u8; 512];
    u32le(&mut sb, 0, QNX6_MAGIC);
    u64le(&mut sb, 8, serial);
    u32le(&mut sb, 16, 1_700_000_000); // created
    u32le(&mut sb, 20, 1_700_000_100); // accessed
    u32le(&mut sb, 24, 1); // flags
    u16le(&mut sb, 28, 1); // version 1
    u16le(&mut sb, 30, 0); // version 2
    put(&mut sb, 32, b"HEXCRAFT");
    u32le(&mut sb, 48, QNX6_BLOCK as u32);
    u32le(&mut sb, 52, 4); // inodes
    u32le(&mut sb, 56, 0); // free inodes
    u32le(&mut sb, 60, QNX6_BLOCKS);
    u32le(&mut sb, 64, 40); // free blocks
    u32le(&mut sb, 68, 16); // allocation group
    qnx6_root_node(&mut sb, 72, 512, &[0], 0); // inode table
    qnx6_root_node(&mut sb, 152, 512, &[9], 0); // bitmap
    qnx6_root_node(&mut sb, 232, 1024, &[2, 10], 0); // long names
    qnx6_root_node(&mut sb, 312, 256, &[11], 0); // unknown tree
    let checksum = crc32_be(&sb[8..512]);
    u32le(&mut sb, 4, checksum);
    sb
}

fn qnx6_inode(size: u64, mode: u16, ptr: &[u32], levels: u8) -> [u8; 128] {
    let mut raw = [0u8; 128];
    u64le(&mut raw, 0, size);
    u32le(&mut raw, 8, 0); // uid
    u32le(&mut raw, 12, 0); // gid
    u32le(&mut raw, 16, 1000); // creation
    u32le(&mut raw, 20, 2000); // modification
    u32le(&mut raw, 24, 3000); // access
    u32le(&mut raw, 28, 4000); // change
    u16le(&mut raw, 32, mode);
    for index in 0..16 {
        u32le(
            &mut raw,
            36 + index * 4,
            ptr.get(index).copied().unwrap_or(u32::MAX),
        );
    }
    raw[100] = levels;
    raw[101] = 1; // in use
    raw
}

fn qnx6_dir_entry(ino: u32, name: &str) -> [u8; 32] {
    let mut raw = [0u8; 32];
    u32le(&mut raw, 0, ino);
    raw[4] = name.len() as u8;
    put(&mut raw, 5, name.as_bytes());
    raw
}

fn qnx6_name_checksum(name: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &byte in name {
        crc = ((crc >> 1) + u32::from(byte)) ^ if crc & 1 != 0 { 0x8000_0000 } else { 0 };
    }
    crc
}

fn qnx6_long_entry(ino: u32, long_block: u32, name: &str) -> [u8; 32] {
    let mut raw = [0u8; 32];
    u32le(&mut raw, 0, ino);
    raw[4] = 0xFF;
    u32le(&mut raw, 8, long_block);
    u32le(&mut raw, 12, qnx6_name_checksum(name.as_bytes()));
    raw
}

fn write_qnx6_inode(image: &mut [u8], ino: u32, inode: &[u8; 128]) {
    let at = QNX6_DATA + (ino as usize - 1) * 128;
    put(image, at, inode);
}

fn write_long_name(image: &mut [u8], at: usize, name: &str) {
    u16le(image, at, name.len() as u16);
    put(image, at + 2, name.as_bytes());
}

/// A QNX6 image with 512-byte blocks: inodes in block 0, root directory in
/// block 1, long names in blocks 2 and 10, hello data in 3, subdirectory in 4,
/// deep data in 6 and 7 behind indirect block 8, bitmap in 9.
fn qnx6_image() -> Vec<u8> {
    let mut image = vec![0u8; QNX6_DATA + QNX6_BLOCKS as usize * QNX6_BLOCK + 512];
    put(&mut image, QNX6_SUPERBLOCK, &qnx6_superblock(2));
    put(
        &mut image,
        QNX6_DATA + QNX6_BLOCKS as usize * QNX6_BLOCK,
        &qnx6_superblock(1),
    );

    let fs = |block: usize| QNX6_DATA + block * QNX6_BLOCK;

    write_qnx6_inode(&mut image, 1, &qnx6_inode(160, 0o040755, &[1], 0));
    write_qnx6_inode(&mut image, 2, &qnx6_inode(128, 0o040755, &[4], 0));
    write_qnx6_inode(&mut image, 3, &qnx6_inode(12, 0o100644, &[3], 0));
    write_qnx6_inode(&mut image, 4, &qnx6_inode(1024, 0o100644, &[8], 1));

    let root = fs(1);
    put(&mut image, root, &qnx6_dir_entry(1, "."));
    put(&mut image, root + 32, &qnx6_dir_entry(1, ".."));
    put(&mut image, root + 64, &qnx6_dir_entry(3, "hello.txt"));
    put(&mut image, root + 96, &qnx6_dir_entry(2, "subdir"));
    put(&mut image, root + 128, &qnx6_long_entry(4, 0, LONG_NAME));

    write_long_name(&mut image, fs(2), LONG_NAME);
    let long = long_name_510();
    write_long_name(&mut image, fs(10), &long);

    put(&mut image, fs(3), b"Hello, QNX6!");

    let sub = fs(4);
    put(&mut image, sub, &qnx6_dir_entry(2, "."));
    put(&mut image, sub + 32, &qnx6_dir_entry(1, ".."));
    put(&mut image, sub + 64, &qnx6_dir_entry(3, "nested.txt"));
    put(&mut image, sub + 96, &qnx6_long_entry(3, 1, &long));

    image[fs(6)..fs(6) + QNX6_BLOCK].fill(0x60);
    image[fs(7)..fs(7) + QNX6_BLOCK].fill(0x70);
    u32le(&mut image, fs(8), 6);
    u32le(&mut image, fs(8) + 4, 7);

    image[fs(9)..fs(9) + QNX6_BLOCK].fill(0xFF);
    image
}

// ---------------------------------------------------------------------------
// QNX4 tests
// ---------------------------------------------------------------------------

#[test]
fn qnx4_volume_info() {
    let image = qnx4_extended_image();
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.version(), QnxKind::Qnx4);
    let info = fs.volume_info();
    assert_eq!(info.kind, QnxKind::Qnx4);
    assert_eq!(info.block_size, 512);
    assert_eq!(info.version, 4);
    assert_eq!(info.flags, 0x11);
    assert_eq!(info.free_blocks, 1234);
    assert_eq!(info.root_dir_inode, 16);
    assert_eq!(info.inodes, 3);
    assert_eq!(info.root_block, 3);
    assert_eq!(info.bitmap_blocks, 1);
    assert_eq!(info.inode_blocks, 2);
    assert_eq!(info.name_len, 48);
}

#[test]
fn qnx4_tree_names_and_metadata() {
    let image = qnx4_extended_image();
    let fs = Qnx::parse(&image).unwrap();
    let entries = fs.entries();
    assert_eq!(entries.len(), 6);
    for path in [
        "/",
        "/hello.txt",
        "/subdir",
        "/subdir/nested.txt",
        "/big.bin",
        "/empty.txt",
    ] {
        assert!(fs.by_path(path).is_some(), "missing {path}");
    }

    let root = fs.by_path("/").unwrap();
    assert!(root.is_dir);
    assert_eq!(root.inode, 16);

    let hello = fs.by_path("hello.txt").unwrap();
    assert_eq!(hello.name, "hello.txt");
    assert!(!hello.is_dir);
    assert_eq!(hello.size, 12);
    assert_eq!(hello.inode, 34); // 0-based directory block 4 * 8 + slot 2
    assert_eq!(hello.mode, 0o100644);
    assert_eq!(hello.uid, 10);
    assert_eq!(hello.gid, 20);
    assert_eq!(hello.links, 1);
    assert_eq!(hello.created, Some(100));
    assert_eq!(hello.modified, Some(200));
    assert_eq!(hello.accessed, Some(300));
    assert_eq!(hello.changed, Some(400));

    let subdir = fs.by_path("/subdir").unwrap();
    assert!(subdir.is_dir);
    assert_eq!(subdir.links, 2);
    let nested = fs.by_path("/subdir/nested.txt").unwrap();
    assert_eq!(nested.size, 5);

    let big = fs.by_path("/big.bin").unwrap();
    assert_eq!(big.inode, 17);
    assert_eq!(big.size, 1024);

    assert!(fs.by_path("/missing").is_none());
}

#[test]
fn qnx4_file_contents() {
    let image = qnx4_extended_image();
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_file(hello).unwrap(), b"Hello, QNX4!");

    // Two extents: the first in the inode, the second in the extent block.
    let big = fs.by_path("/big.bin").unwrap();
    let data = fs.read_file(big).unwrap();
    assert_eq!(data.len(), 1024);
    assert!(data[..512].iter().all(|&byte| byte == 0xAA));
    assert!(data[512..].iter().all(|&byte| byte == 0xBB));

    let nested = fs.by_path("/subdir/nested.txt").unwrap();
    assert_eq!(fs.read_file(nested).unwrap(), b"inner");

    let empty = fs.by_path("/empty.txt").unwrap();
    assert_eq!(fs.read_file(empty).unwrap(), Vec::<u8>::new());

    assert!(fs.read_file(fs.by_path("/").unwrap()).is_none());
    assert!(fs.read_file(fs.by_path("/subdir").unwrap()).is_none());
}

#[test]
fn qnx4_native_root_block() {
    let image = qnx4_native_image();
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.version(), QnxKind::Qnx4);
    let info = fs.volume_info();
    assert_eq!(info.version, 4);
    assert_eq!(info.root_dir_inode, 8);
    assert_eq!(info.root_block, 2);
    assert_eq!(info.inodes, 3);
    assert_eq!(info.inode_blocks, 2);
    assert_eq!(info.name_len, 48);
    assert_eq!(info.label, "NATIVEQNX4");

    assert_eq!(fs.entries().len(), 2); // root and file.txt; . and .. skipped
    let file = fs.by_path("/file.txt").unwrap();
    assert_eq!(file.size, 6);
    assert_eq!(fs.read_file(file).unwrap(), b"native");
}

// ---------------------------------------------------------------------------
// QNX6 tests
// ---------------------------------------------------------------------------

#[test]
fn qnx6_volume_info() {
    let image = qnx6_image();
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.version(), QnxKind::Qnx6);
    let info = fs.volume_info();
    assert_eq!(info.kind, QnxKind::Qnx6);
    assert_eq!(info.block_size, 512);
    assert_eq!(info.version, 1 << 16);
    assert_eq!(info.flags, 1);
    assert_eq!(info.free_blocks, 40);
    assert_eq!(info.root_dir_inode, 1);
    assert_eq!(info.inodes, 0);
    assert_eq!(info.root_block, 1);
    assert_eq!(info.bitmap_blocks, 1);
    assert_eq!(info.inode_blocks, 1);
    assert_eq!(info.name_len, 510);
    assert_eq!(info.label, "HEXCRAFT");
    // The first superblock has the higher serial, so it is the active one.
    assert_eq!(info.serial, Some(2));
    assert_eq!(info.checksum, Some(crc32_be(&qnx6_superblock(2)[8..])));
    assert_eq!(info.created, Some(1_700_000_000));
    assert_eq!(info.accessed, Some(1_700_000_100));
    assert_eq!(info.num_inodes, Some(4));
    assert_eq!(info.free_inodes, Some(0));
    assert_eq!(info.num_blocks, Some(QNX6_BLOCKS));
    assert_eq!(info.allocgroup, Some(16));
    assert_eq!(info.root_node, Some(0));
    assert_eq!(info.bitmap, Some(9));
    assert_eq!(info.longfile, Some(2));
    assert_eq!(info.root_node_size, Some(512));
    assert_eq!(info.bitmap_size, Some(512));
    assert_eq!(info.longfile_size, Some(1024));
    assert_eq!(info.unknown_node, Some(11));
    assert_eq!(info.unknown_node_size, Some(256));
}

#[test]
fn qnx6_tree_and_long_names() {
    let image = qnx6_image();
    let fs = Qnx::parse(&image).unwrap();
    let entries = fs.entries();
    assert_eq!(entries.len(), 6);
    assert!(fs.by_path("/").unwrap().is_dir);
    assert_eq!(fs.by_path("/hello.txt").unwrap().size, 12);
    assert!(fs.by_path("/subdir").unwrap().is_dir);
    assert_eq!(fs.by_path("/subdir/nested.txt").unwrap().size, 12);

    let long = fs.by_path("/this_is_a_long_file_name.bin").unwrap();
    assert_eq!(long.name, LONG_NAME);
    assert_eq!(long.inode, 4);
    assert_eq!(long.size, 1024);

    // A 510-byte name is the on-disk maximum.
    let name = long_name_510();
    let max = fs.by_path(&format!("/subdir/{name}")).unwrap();
    assert_eq!(max.name.len(), 510);
    assert_eq!(max.inode, 3);
}

#[test]
fn qnx6_file_contents() {
    let image = qnx6_image();
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_file(hello).unwrap(), b"Hello, QNX6!");

    // One indirect block pointing at two data blocks.
    let long = fs.by_path("/this_is_a_long_file_name.bin").unwrap();
    let data = fs.read_file(long).unwrap();
    assert_eq!(data.len(), 1024);
    assert!(data[..512].iter().all(|&byte| byte == 0x60));
    assert!(data[512..].iter().all(|&byte| byte == 0x70));

    let nested = fs.by_path("/subdir/nested.txt").unwrap();
    assert_eq!(fs.read_file(nested).unwrap(), b"Hello, QNX6!");

    assert!(fs.read_file(fs.by_path("/").unwrap()).is_none());
    assert!(fs.read_file(fs.by_path("/subdir").unwrap()).is_none());
}

// ---------------------------------------------------------------------------
// Damaged and hostile images
// ---------------------------------------------------------------------------

#[test]
fn bad_magic_is_rejected() {
    let mut qnx4 = qnx4_extended_image();
    put(&mut qnx4, BLOCK, &[0x78, 0x56, 0x34, 0x12]);
    assert_eq!(Qnx::parse(&qnx4).unwrap_err(), QnxError::BadMagic);

    let mut qnx6 = qnx6_image();
    qnx6[QNX6_SUPERBLOCK..QNX6_SUPERBLOCK + 4].fill(0);
    assert_eq!(Qnx::parse(&qnx6).unwrap_err(), QnxError::BadMagic);

    assert_eq!(Qnx::parse(&[0u8; 1024]).unwrap_err(), QnxError::BadMagic);
    assert_eq!(Qnx::parse(&[]).unwrap_err(), QnxError::TooShort);
    assert_eq!(
        Qnx::parse(&qnx4_extended_image()[..100]).unwrap_err(),
        QnxError::TooShort
    );
}

#[test]
fn truncated_images_never_panic() {
    let images = [qnx4_extended_image(), qnx4_native_image(), qnx6_image()];
    for image in &images {
        for len in (0..image.len()).step_by(97) {
            let _ = Qnx::parse(&image[..len]);
        }
    }

    let qnx6 = qnx6_image();
    assert!(Qnx::parse(&qnx6[..QNX6_SUPERBLOCK]).is_err());
    assert!(Qnx::parse(&qnx6[..QNX6_SUPERBLOCK + 256]).is_err());
    // The superblock alone parses, but the inode table is out of reach.
    assert!(Qnx::parse(&qnx6[..QNX6_SUPERBLOCK + 512]).is_err());
}

#[test]
fn hostile_qnx4_structures_are_bounded() {
    // An extent chain that loops back on itself.
    let mut image = qnx4_extended_image();
    let big = (3 - 1) * BLOCK + 64; // inode table block 3, slot 1
    u32le(&mut image, big + 28, 8); // xblk points at extent block 8
    u16le(&mut image, big + 48, 0xFFFF); // absurd extent count
    u32le(&mut image, 7 * BLOCK, 8); // extent block 8 points back at itself
    let fs = Qnx::parse(&image).unwrap();
    let big = fs.by_path("/big.bin").unwrap();
    let data = fs.read_file(big).unwrap();
    assert_eq!(data.len(), 1024);

    // A root inode whose size and first extent are impossible.
    let mut image = qnx4_extended_image();
    u32le(&mut image, 2 * BLOCK, 0xFFFF_FFFF); // size
    u32le(&mut image, 2 * BLOCK + 20, 0xFFFF_FFFF); // first extent block
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.entries().len(), 1);
    assert_eq!(fs.entries()[0].path, "/");
}

#[test]
fn hostile_qnx6_structures_are_bounded() {
    let mut image = qnx6_image();

    // The long-named inode: an impossible size behind five indirect levels
    // whose first pointer runs past the end of the image.
    let deep = QNX6_DATA + 3 * 128;
    u64le(&mut image, deep, 1024);
    image[deep + 100] = 5;
    u32le(&mut image, deep + 36, 0x00FF_FFFF);

    // The root directory claims a huge size.
    u64le(&mut image, QNX6_DATA, 0xFFFF_FFFF);

    // A subdirectory entry that names the subdirectory itself.
    let sub = QNX6_DATA + 4 * QNX6_BLOCK;
    put(&mut image, sub + 64, &qnx6_dir_entry(2, "self"));

    let fs = Qnx::parse(&image).unwrap();
    // The self-reference is listed once and not followed.
    assert!(fs.by_path("/subdir/self").is_some());
    // The broken deep inode cannot supply its data.
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    assert!(fs.read_file(long).is_none());
}

#[test]
fn qnx4_plain_inode_entries() {
    let mut image = qnx4_extended_image();
    let at = 4 * BLOCK + 6 * 64; // root directory block 5, slot 6
    u32le(&mut image, at, 17);
    put(&mut image, at + 4, b"simple.txt");
    let fs = Qnx::parse(&image).unwrap();
    let entry = fs.by_path("/simple.txt").unwrap();
    assert_eq!(entry.inode, 17);
    assert_eq!(fs.read_file(entry).unwrap().len(), 1024);
}

#[test]
fn qnx6_second_superblock_wins_on_higher_serial() {
    let mut image = qnx6_image();
    let second = QNX6_DATA + QNX6_BLOCKS as usize * QNX6_BLOCK;
    put(&mut image, second, &qnx6_superblock(7));
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.volume_info().serial, Some(7));
}

#[test]
fn qnx6_superblock_is_validated() {
    let mut image = qnx6_image();
    image[QNX6_SUPERBLOCK + 100] ^= 0xFF;
    assert_eq!(Qnx::parse(&image).unwrap_err(), QnxError::InvalidSuperblock);

    let mut image = qnx6_image();
    u32le(&mut image, QNX6_SUPERBLOCK + 48, 123);
    assert_eq!(Qnx::parse(&image).unwrap_err(), QnxError::InvalidBlockSize);
}

#[test]
fn extents_are_exposed() {
    // QNX4: the first extent and the extent block are contiguous, so the
    // two runs merge.
    let image = qnx4_extended_image();
    let fs = Qnx::parse(&image).unwrap();
    let big = fs.by_path("/big.bin").unwrap();
    let extents = fs.extents(big);
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].offset, 9 * BLOCK as u64);
    assert_eq!(extents[0].length, 1024);

    // QNX6: two contiguous data blocks merge into one extent.
    let image = qnx6_image();
    let fs = Qnx::parse(&image).unwrap();
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    let extents = fs.extents(long);
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].offset, (QNX6_DATA + 6 * QNX6_BLOCK) as u64);
    assert_eq!(extents[0].length, 1024);
}

#[test]
fn reads_ranges() {
    let image = qnx4_extended_image();
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_range(hello, 7, 5).unwrap(), b"QNX4!");
    assert!(fs.read_range(hello, 12, 5).unwrap().is_empty());
    let big = fs.by_path("/big.bin").unwrap();
    let data = fs.read_range(big, 500, 24).unwrap();
    assert_eq!(data[..12], [0xAA; 12]);
    assert_eq!(data[12..], [0xBB; 12]);
    assert!(
        fs.read_range(fs.by_path("/subdir").unwrap(), 0, 4)
            .is_none()
    );

    let image = qnx6_image();
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_range(hello, 7, 5).unwrap(), b"QNX6!");
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    let data = fs.read_range(long, 500, 24).unwrap();
    assert_eq!(data[..12], [0x60; 12]);
    assert_eq!(data[12..], [0x70; 12]);
}

#[test]
fn deleted_qnx4_inodes() {
    let mut image = qnx4_extended_image();
    // Inode-table block 3, slot 2 (record 18): a record whose used bit is
    // clear but whose extent fields survive.
    let at = 2 * BLOCK + 2 * 64;
    let record = qnx4_inode_record(b"gone.txt", 5, 12, 1, 0, 1, 0o100644, 1);
    put(&mut image, at, &record);
    image[at + 63] = 0;
    let fs = Qnx::parse(&image).unwrap();
    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].inode, 18);
    assert_eq!(deleted[0].status, 0);
    assert_eq!(deleted[0].mode, 0o100644);
    assert_eq!(deleted[0].size, 5);
    assert_eq!(fs.read_deleted(&deleted[0]).unwrap(), b"inner");
}

/// The QNX6 image with a second inode-table block holding a deleted inode.
fn qnx6_deleted_image() -> Vec<u8> {
    let mut image = qnx6_image();
    let start = QNX6_SUPERBLOCK;
    qnx6_root_node(&mut image[start..start + 512], 72, 1024, &[0, 5], 0);
    let checksum = crc32_be(&image[start + 8..start + 512]);
    u32le(&mut image, start + 4, checksum);
    let mut inode = qnx6_inode(8, 0o100644, &[3], 0);
    inode[101] = 2; // QNX6_FILE_DELETED
    put(&mut image, QNX6_DATA + 5 * QNX6_BLOCK, &inode);
    image
}

#[test]
fn deleted_qnx6_inodes() {
    let image = qnx6_deleted_image();
    let fs = Qnx::parse(&image).unwrap();
    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].inode, 5);
    assert_eq!(deleted[0].status, 2);
    assert_eq!(deleted[0].mode, 0o100644);
    assert_eq!(deleted[0].size, 8);
    assert_eq!(fs.read_deleted(&deleted[0]).unwrap(), b"Hello, Q");
}

#[test]
fn hostile_deleted_inode_is_bounded() {
    let mut image = qnx6_deleted_image();
    let at = QNX6_DATA + 5 * QNX6_BLOCK;
    u64le(&mut image, at, u64::MAX); // impossible size
    let fs = Qnx::parse(&image).unwrap();
    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert!(fs.read_deleted(&deleted[0]).is_none());

    let mut image = qnx4_extended_image();
    u32le(&mut image, BLOCK + 32, 0xFFFF_FFFF); // inode blocks
    let fs = Qnx::parse(&image).unwrap();
    let _ = fs.deleted_inodes();
}

// ---------------------------------------------------------------------------
// QNX6 extent trees, sparse files, links and byte orders
// ---------------------------------------------------------------------------

#[test]
fn qnx6_sparse_hole_reads_as_zeros() {
    let mut image = qnx6_image();
    // Inode 3 (hello.txt): block 0 is a hole, block 1 carries the data.
    let at = QNX6_DATA + 2 * 128;
    u64le(&mut image, at, 1024);
    u32le(&mut image, at + 36, u32::MAX);
    u32le(&mut image, at + 40, 12);
    image[QNX6_DATA + 12 * QNX6_BLOCK..QNX6_DATA + 13 * QNX6_BLOCK].fill(0x5A);
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    let data = fs.read_file(hello).unwrap();
    assert_eq!(data.len(), 1024);
    assert!(data[..512].iter().all(|&byte| byte == 0));
    assert!(data[512..].iter().all(|&byte| byte == 0x5A));

    let extents = fs.extents(hello);
    assert_eq!(extents.len(), 2);
    assert_eq!(extents[0].offset, u64::MAX);
    assert_eq!(extents[0].length, 512);
    assert_eq!(extents[1].offset, (QNX6_DATA + 12 * QNX6_BLOCK) as u64);
    assert_eq!(extents[1].length, 512);

    let range = fs.read_range(hello, 500, 24).unwrap();
    assert!(range[..12].iter().all(|&byte| byte == 0));
    assert!(range[12..].iter().all(|&byte| byte == 0x5A));
}

#[test]
fn qnx6_two_level_file_and_directory() {
    let mut image = qnx6_image();
    // Inode 4 (the long-named file): level 2 over its old indirect block 8.
    let at = QNX6_DATA + 3 * 128;
    u32le(&mut image, at + 36, 12);
    image[at + 100] = 2;
    u32le(&mut image, QNX6_DATA + 12 * QNX6_BLOCK, 8);
    // Inode 2 (subdir): level 2 over its old data block 4.
    let at = QNX6_DATA + 128;
    u32le(&mut image, at + 36, 13);
    image[at + 100] = 2;
    u32le(&mut image, QNX6_DATA + 13 * QNX6_BLOCK, 14);
    u32le(&mut image, QNX6_DATA + 14 * QNX6_BLOCK, 4);

    let fs = Qnx::parse(&image).unwrap();
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    let data = fs.read_file(long).unwrap();
    assert!(data[..512].iter().all(|&byte| byte == 0x60));
    assert!(data[512..].iter().all(|&byte| byte == 0x70));
    assert!(fs.by_path("/subdir/nested.txt").is_some());
}

#[test]
fn qnx6_five_level_file() {
    let mut image = qnx6_image();
    // Inode 4 behind five indirect blocks (12..16) and one data block (17):
    // at 512-byte blocks the level shift here passes the 32-bit width.
    let at = QNX6_DATA + 3 * 128;
    u64le(&mut image, at, 512);
    u32le(&mut image, at + 36, 12);
    image[at + 100] = 5;
    for block in 12..16 {
        u32le(
            &mut image,
            QNX6_DATA + block * QNX6_BLOCK,
            (block + 1) as u32,
        );
    }
    u32le(&mut image, QNX6_DATA + 16 * QNX6_BLOCK, 17);
    image[QNX6_DATA + 17 * QNX6_BLOCK..QNX6_DATA + 18 * QNX6_BLOCK].fill(0x77);

    let fs = Qnx::parse(&image).unwrap();
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    let data = fs.read_file(long).unwrap();
    assert_eq!(data.len(), 512);
    assert!(data.iter().all(|&byte| byte == 0x77));
}

#[test]
fn qnx6_inode_table_and_longfile_indirect() {
    // Inode table behind one indirect block holding blocks 0 and 5.
    let mut image = qnx6_deleted_image();
    let start = QNX6_SUPERBLOCK;
    qnx6_root_node(&mut image[start..start + 512], 72, 1024, &[12], 1);
    let checksum = crc32_be(&image[start + 8..start + 512]);
    u32le(&mut image, start + 4, checksum);
    u32le(&mut image, QNX6_DATA + 12 * QNX6_BLOCK, 0);
    u32le(&mut image, QNX6_DATA + 12 * QNX6_BLOCK + 4, 5);
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(
        fs.read_file(fs.by_path("/hello.txt").unwrap()).unwrap(),
        b"Hello, QNX6!"
    );
    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].inode, 5);

    // Longfile tree behind one indirect block holding blocks 2 and 10.
    let mut image = qnx6_image();
    qnx6_root_node(&mut image[start..start + 512], 232, 1024, &[12], 1);
    let checksum = crc32_be(&image[start + 8..start + 512]);
    u32le(&mut image, start + 4, checksum);
    u32le(&mut image, QNX6_DATA + 12 * QNX6_BLOCK, 2);
    u32le(&mut image, QNX6_DATA + 12 * QNX6_BLOCK + 4, 10);
    let fs = Qnx::parse(&image).unwrap();
    assert!(fs.by_path(&format!("/{LONG_NAME}")).is_some());
    assert!(
        fs.by_path(&format!("/subdir/{}", long_name_510()))
            .is_some()
    );
}

#[test]
fn qnx6_hardlink_and_nlink() {
    let mut image = qnx6_image();
    // Inode 3 is named by both hello.txt and subdir/nested.txt; record both.
    u16le(&mut image, QNX6_DATA + 2 * 128 + 34, 2);
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    let nested = fs.by_path("/subdir/nested.txt").unwrap();
    assert_eq!(hello.inode, nested.inode);
    assert_eq!(hello.links, 2);
    assert_eq!(nested.links, 2);
    assert_eq!(fs.read_file(hello).unwrap(), fs.read_file(nested).unwrap());
}

#[test]
fn qnx6_symlink_reads_its_target() {
    let mut image = qnx6_image();
    // A second inode-table block (5) holding the symlink inode, a seventh
    // root entry naming it, and the target in block 12.
    let start = QNX6_SUPERBLOCK;
    qnx6_root_node(&mut image[start..start + 512], 72, 1024, &[0, 5], 0);
    let checksum = crc32_be(&image[start + 8..start + 512]);
    u32le(&mut image, start + 4, checksum);
    let inode = qnx6_inode(7, 0o120777, &[12], 0);
    put(&mut image, QNX6_DATA + 5 * QNX6_BLOCK, &inode);
    put(&mut image, QNX6_DATA + 12 * QNX6_BLOCK, b"/subdir");
    u64le(&mut image, QNX6_DATA, 192); // root inode size: one more entry
    put(
        &mut image,
        QNX6_DATA + QNX6_BLOCK + 160,
        &qnx6_dir_entry(5, "linkdir"),
    );

    let fs = Qnx::parse(&image).unwrap();
    let link = fs.by_path("/linkdir").unwrap();
    assert_eq!(link.mode & 0xF000, 0xA000);
    assert!(!link.is_dir);
    assert_eq!(fs.read_file(link).unwrap(), b"/subdir");
    assert!(fs.by_path("/linkdir/nested.txt").is_none());
}

#[test]
fn qnx6_unused_inode_hidden_from_tree_but_deleted() {
    // Inode 3 with its used bit clear: no longer listed, still recoverable.
    let mut image = qnx6_image();
    image[QNX6_DATA + 2 * 128 + 101] = 0;
    let fs = Qnx::parse(&image).unwrap();
    assert!(fs.by_path("/hello.txt").is_none());
    assert!(fs.by_path("/subdir/nested.txt").is_none());
    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].inode, 3);
    assert_eq!(deleted[0].status, 0);
    assert_eq!(fs.read_deleted(&deleted[0]).unwrap(), b"Hello, QNX6!");

    // The same record with used|modified set is a live file again.
    let mut image = qnx6_image();
    image[QNX6_DATA + 2 * 128 + 101] = 3;
    let fs = Qnx::parse(&image).unwrap();
    assert!(fs.by_path("/hello.txt").is_some());
    assert!(fs.deleted_inodes().is_empty());
}

#[test]
fn qnx6_large_size_listed_but_read_capped() {
    let mut image = qnx6_image();
    u64le(&mut image, QNX6_DATA + 2 * 128, 5_000_000_000);
    let fs = Qnx::parse(&image).unwrap();
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(hello.size, 5_000_000_000);
    assert!(fs.read_file(hello).is_none());
    assert!(fs.extents(hello).is_empty());
}

#[test]
fn qnx6_invalid_name_length_entry_skipped() {
    let mut image = qnx6_image();
    // hello.txt's record claims a 28-byte name: neither short nor long.
    image[QNX6_DATA + QNX6_BLOCK + 64 + 4] = 28;
    let fs = Qnx::parse(&image).unwrap();
    assert!(fs.by_path("/hello.txt").is_none());
    assert!(fs.by_path("/subdir").is_some());
    assert!(fs.by_path(&format!("/{LONG_NAME}")).is_some());
}

fn swap16(bytes: &mut [u8], at: usize) {
    bytes[at..at + 2].reverse();
}

fn swap32(bytes: &mut [u8], at: usize) {
    bytes[at..at + 4].reverse();
}

fn swap64(bytes: &mut [u8], at: usize) {
    bytes[at..at + 8].reverse();
}

/// The standard QNX6 image with every multi-byte field byte-swapped.
fn qnx6_image_big_endian() -> Vec<u8> {
    let mut image = qnx6_image();
    let second = QNX6_DATA + QNX6_BLOCKS as usize * QNX6_BLOCK;
    for sb in [QNX6_SUPERBLOCK, second] {
        image[sb..sb + 4].copy_from_slice(&QNX6_MAGIC.to_be_bytes());
        swap64(&mut image, sb + 8);
        for at in [16, 20, 24] {
            swap32(&mut image, sb + at);
        }
        swap16(&mut image, sb + 28);
        swap16(&mut image, sb + 30);
        for at in [48, 52, 56, 60, 64, 68] {
            swap32(&mut image, sb + at);
        }
        for root in [72, 152, 232, 312] {
            swap64(&mut image, sb + root);
            for index in 0..16 {
                swap32(&mut image, sb + root + 8 + index * 4);
            }
        }
        let checksum = crc32_be(&image[sb + 8..sb + 512]);
        image[sb + 4..sb + 8].copy_from_slice(&checksum.to_be_bytes());
    }
    for ino in 1..=4u32 {
        let at = QNX6_DATA + (ino as usize - 1) * 128;
        swap64(&mut image, at);
        for offset in [8, 12, 16, 20, 24, 28] {
            swap32(&mut image, at + offset);
        }
        swap16(&mut image, at + 32);
        swap16(&mut image, at + 34);
        for index in 0..16 {
            swap32(&mut image, at + 36 + index * 4);
        }
    }
    let dir_block = |image: &mut Vec<u8>, block: usize, count: usize| {
        for index in 0..count {
            let at = QNX6_DATA + block * QNX6_BLOCK + index * 32;
            swap32(image, at);
            if image[at + 4] == 0xFF {
                swap32(image, at + 8);
                swap32(image, at + 12);
            }
        }
    };
    dir_block(&mut image, 1, 5);
    dir_block(&mut image, 4, 4);
    swap16(&mut image, QNX6_DATA + 2 * QNX6_BLOCK);
    swap16(&mut image, QNX6_DATA + 10 * QNX6_BLOCK);
    swap32(&mut image, QNX6_DATA + 8 * QNX6_BLOCK);
    swap32(&mut image, QNX6_DATA + 8 * QNX6_BLOCK + 4);
    image
}

#[test]
fn qnx6_big_endian_volume() {
    let image = qnx6_image_big_endian();
    let fs = Qnx::parse(&image).unwrap();
    assert_eq!(fs.version(), QnxKind::Qnx6);
    let info = fs.volume_info();
    assert_eq!(info.serial, Some(2));
    assert_eq!(info.block_size, 512);
    assert_eq!(info.num_blocks, Some(QNX6_BLOCKS));
    assert_eq!(info.label, "HEXCRAFT");
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(hello.mode, 0o100644);
    assert_eq!(fs.read_file(hello).unwrap(), b"Hello, QNX6!");
    let long = fs.by_path(&format!("/{LONG_NAME}")).unwrap();
    let data = fs.read_file(long).unwrap();
    assert!(data[..512].iter().all(|&byte| byte == 0x60));
    assert!(data[512..].iter().all(|&byte| byte == 0x70));
    assert!(
        fs.by_path(&format!("/subdir/{}", long_name_510()))
            .is_some()
    );
}

/// A minimal QNX6 image with 8192-byte blocks (data area at 0x4000).
fn qnx6_wide_image() -> Vec<u8> {
    const BS: usize = 8192;
    const DATA: usize = 0x4000;
    let mut image = vec![0u8; DATA + 5 * BS];
    let mut sb = [0u8; 512];
    u32le(&mut sb, 0, QNX6_MAGIC);
    u64le(&mut sb, 8, 1);
    u32le(&mut sb, 16, 1_700_000_000);
    u32le(&mut sb, 20, 1_700_000_100);
    u32le(&mut sb, 24, 1);
    u16le(&mut sb, 28, 1);
    put(&mut sb, 32, b"WIDE");
    u32le(&mut sb, 48, BS as u32);
    u32le(&mut sb, 52, 2);
    u32le(&mut sb, 60, 5);
    u32le(&mut sb, 64, 2);
    u32le(&mut sb, 68, 16);
    qnx6_root_node(&mut sb, 72, BS as u64, &[0], 0);
    qnx6_root_node(&mut sb, 152, BS as u64, &[3], 0);
    qnx6_root_node(&mut sb, 232, BS as u64, &[4], 0);
    qnx6_root_node(&mut sb, 312, 0, &[], 0);
    let checksum = crc32_be(&sb[8..512]);
    u32le(&mut sb, 4, checksum);
    put(&mut image, QNX6_SUPERBLOCK, &sb);

    let blk = |n: usize| DATA + n * BS;
    put(&mut image, blk(0), &qnx6_inode(96, 0o040755, &[1], 0));
    put(&mut image, blk(0) + 128, &qnx6_inode(6, 0o100644, &[2], 0));
    put(&mut image, blk(1), &qnx6_dir_entry(1, "."));
    put(&mut image, blk(1) + 32, &qnx6_dir_entry(1, ".."));
    put(&mut image, blk(1) + 64, &qnx6_dir_entry(2, "hello.txt"));
    put(&mut image, blk(2), b"wide64");
    image
}

#[test]
fn qnx6_wide_block_volume() {
    let image = qnx6_wide_image();
    let fs = Qnx::parse(&image).unwrap();
    let info = fs.volume_info();
    assert_eq!(info.block_size, 8192);
    assert_eq!(info.root_block, 1);
    assert_eq!(info.label, "WIDE");
    let hello = fs.by_path("/hello.txt").unwrap();
    assert_eq!(fs.read_file(hello).unwrap(), b"wide64");
}
