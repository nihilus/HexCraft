//! Tests for the read-only ReiserFS reader, against synthetic 3.5 and 3.6
//! images built in memory.

use hexcraft::reiserfs::{Format, HashFunction, ReiserFs, ReiserFsError};

const BLOCKSIZE: usize = 4096;
const BLOCK_COUNT: u32 = 64;
const SUPER_OFFSET: usize = 0x1_0000;
const SUPER_SIZE: usize = 204;

const ROOT_BLOCK: u32 = 20;
const LEAF_A: u32 = 21;
const LEAF_B: u32 = 22;
const DATA_A: u32 = 30;
const DATA_B: u32 = 31;

const LABEL: &str = "HEXCRAFT";
const UUID: [u8; 16] = [0x5A; 16];

const FILE_CONTENT: &[u8] = b"Hello, ReiserFS!\n";
const INNER_SIZE: usize = 5000;
const OLD_CONTENT: &[u8] = b"old body";

/// Hash values produced by the kernel's C implementation of the three
/// ReiserFS hash functions, for the names used in these images.
const R5_FILE_TXT: u32 = 0x2E2E_ABF3;
const R5_SUBDIR: u32 = 0xD695_15C7;
const R5_INNER_BIN: u32 = 0x82F1_1709;
const TEA_OLD_TXT: u32 = 0xBA2F_EE78;

const HASH_MASK: u32 = 0x7FFF_FF80;

const DEH_VISIBLE: u16 = 1 << 2;

const MAGIC_35: &[u8] = b"ReIsErFs";
const MAGIC_36: &[u8] = b"ReIsEr2Fs";

// ---- image builders -------------------------------------------------------

fn put(buffer: &mut [u8], at: usize, data: &[u8]) {
    buffer[at..at + data.len()].copy_from_slice(data);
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

/// A 3.5 key: the type lives in the uniqueness field.
fn key_v1(dir_id: u32, objectid: u32, offset: u32, uniqueness: u32) -> [u8; 16] {
    let mut key = [0u8; 16];
    put_u32(&mut key, 0, dir_id);
    put_u32(&mut key, 4, objectid);
    put_u32(&mut key, 8, offset);
    put_u32(&mut key, 12, uniqueness);
    key
}

/// A 3.6 key: 60-bit offset and 4-bit type.
fn key_v2(dir_id: u32, objectid: u32, offset: u64, kind: u8) -> [u8; 16] {
    let mut key = [0u8; 16];
    put_u32(&mut key, 0, dir_id);
    put_u32(&mut key, 4, objectid);
    put_u64(
        &mut key,
        8,
        (offset & (u64::MAX >> 4)) | (u64::from(kind) << 60),
    );
    key
}

struct Item {
    key: [u8; 16],
    union: u16,
    version: u16,
    body: Vec<u8>,
}

impl Item {
    fn new(key: [u8; 16], union: u16, version: u16, body: Vec<u8>) -> Self {
        Self {
            key,
            union,
            version,
            body,
        }
    }

    fn v2(key: [u8; 16], body: Vec<u8>) -> Self {
        Self::new(key, 0xFFFF, 1, body)
    }

    fn v1(key: [u8; 16], body: Vec<u8>) -> Self {
        Self::new(key, 0xFFFF, 0, body)
    }
}

/// A formatted block: header, item headers, and bodies packed from the end.
fn leaf(level: u16, items: &[Item]) -> Vec<u8> {
    let mut block = vec![0u8; BLOCKSIZE];
    let mut end = BLOCKSIZE;
    let mut locations = Vec::with_capacity(items.len());
    for item in items {
        end -= item.body.len();
        block[end..end + item.body.len()].copy_from_slice(&item.body);
        locations.push(end);
    }
    let mut at = 24;
    for (item, location) in items.iter().zip(&locations) {
        put(&mut block, at, &item.key);
        put_u16(&mut block, at + 16, item.union);
        put_u16(&mut block, at + 18, item.body.len() as u16);
        put_u16(&mut block, at + 20, *location as u16);
        put_u16(&mut block, at + 22, item.version);
        at += 24;
    }
    put_u16(&mut block, 0, level);
    put_u16(&mut block, 2, items.len() as u16);
    put_u16(&mut block, 4, (end - at) as u16);
    block
}

/// An internal node: `keys.len() + 1` children.
fn internal(level: u16, keys: &[[u8; 16]], children: &[u32]) -> Vec<u8> {
    assert_eq!(keys.len() + 1, children.len());
    let mut block = vec![0u8; BLOCKSIZE];
    put_u16(&mut block, 0, level);
    put_u16(&mut block, 2, keys.len() as u16);
    let mut at = 24;
    for key in keys {
        put(&mut block, at, key);
        at += 16;
    }
    for child in children {
        put_u32(&mut block, at, *child);
        put_u16(&mut block, at + 4, BLOCKSIZE as u16);
        at += 8;
    }
    put_u16(&mut block, 4, (BLOCKSIZE - at) as u16);
    block
}

struct SuperSpec {
    magic: &'static [u8],
    blocksize: u16,
    block_count: u32,
    free_blocks: u32,
    root_block: u32,
    tree_height: u16,
    hash: u32,
    version: u16,
}

fn write_superblock(image: &mut [u8], spec: &SuperSpec) {
    let mut block = [0u8; SUPER_SIZE];
    put_u32(&mut block, 0, spec.block_count);
    put_u32(&mut block, 4, spec.free_blocks);
    put_u32(&mut block, 8, spec.root_block);
    put_u32(&mut block, 12, 18); // journal first block
    put_u32(&mut block, 16, 0); // journal device
    put_u32(&mut block, 20, 8192); // journal size
    put_u32(&mut block, 24, 1024); // journal transaction max
    put_u32(&mut block, 28, 0x1234_5678); // journal magic
    put_u32(&mut block, 32, 900); // journal max batch
    put_u32(&mut block, 36, 5); // journal max commit age
    put_u32(&mut block, 40, 30); // journal max trans age
    put_u16(&mut block, 44, spec.blocksize);
    put_u16(&mut block, 46, 800); // objectid map max size
    put_u16(&mut block, 48, 16); // objectid map current size
    put_u16(&mut block, 50, 2); // umount state: not cleanly
    put(&mut block, 52, spec.magic);
    put_u16(&mut block, 62, 0); // fs state
    put_u32(&mut block, 64, spec.hash);
    put_u16(&mut block, 68, spec.tree_height);
    put_u16(&mut block, 70, 1); // bitmap blocks
    put_u16(&mut block, 72, spec.version);
    put_u16(&mut block, 74, 0); // reserved for journal
    put_u32(&mut block, 76, 7); // inode generation
    put_u32(&mut block, 80, 0); // flags
    put(&mut block, 84, &UUID);
    put(&mut block, 100, LABEL.as_bytes());
    put_u16(&mut block, 116, 3); // mount count
    put_u16(&mut block, 118, 30); // max mount count
    put_u32(&mut block, 120, 0x6543_2100); // last check
    put_u32(&mut block, 124, 180); // check interval
    put(image, SUPER_OFFSET, &block);
}

fn stat_v2(mode: u16, nlink: u32, size: u64, generation: u32) -> Vec<u8> {
    let mut body = vec![0u8; 44];
    put_u16(&mut body, 0, mode);
    put_u16(&mut body, 2, 0); // attributes
    put_u32(&mut body, 4, nlink);
    put_u64(&mut body, 8, size);
    put_u32(&mut body, 16, 1000); // uid
    put_u32(&mut body, 20, 1000); // gid
    put_u32(&mut body, 24, 0x1111_1111); // atime
    put_u32(&mut body, 28, 0x2222_2222); // mtime
    put_u32(&mut body, 32, 0x3333_3333); // ctime
    put_u32(&mut body, 36, 8); // blocks
    put_u32(&mut body, 40, generation);
    body
}

fn stat_v1(mode: u16, nlink: u16, size: u32) -> Vec<u8> {
    let mut body = vec![0u8; 32];
    put_u16(&mut body, 0, mode);
    put_u16(&mut body, 2, nlink);
    put_u16(&mut body, 4, 500); // uid
    put_u16(&mut body, 6, 500); // gid
    put_u32(&mut body, 8, size);
    put_u32(&mut body, 12, 0x1111_1111); // atime
    put_u32(&mut body, 16, 0x2222_2222); // mtime
    put_u32(&mut body, 20, 0x3333_3333); // ctime
    put_u32(&mut body, 24, 4); // blocks
    put_u32(&mut body, 28, u32::MAX); // no direct item
    body
}

#[derive(Clone, Copy)]
struct De<'a> {
    name: &'a [u8],
    objectid: u32,
    dir_id: u32,
    offset: u32,
    state: u16,
}

/// A directory item body: entry headers first, then names padded to four
/// bytes and packed towards the end, first entry last.
fn dir_body(entries: &[De<'_>]) -> Vec<u8> {
    let padded: Vec<usize> = entries
        .iter()
        .map(|entry| (entry.name.len() + 3) & !3)
        .collect();
    let length = entries.len() * 16 + padded.iter().sum::<usize>();
    let mut body = vec![0u8; length];
    let mut following = length;
    for (index, entry) in entries.iter().enumerate() {
        let location = following - padded[index];
        put_u32(&mut body, index * 16, entry.offset);
        put_u32(&mut body, index * 16 + 4, entry.dir_id);
        put_u32(&mut body, index * 16 + 8, entry.objectid);
        put_u16(&mut body, index * 16 + 12, location as u16);
        put_u16(&mut body, index * 16 + 14, entry.state);
        put(&mut body, location, entry.name);
        following = location;
    }
    body
}

fn v36_super(root_block: u32) -> SuperSpec {
    v36_super_with(root_block, 2)
}

fn v36_super_with(root_block: u32, tree_height: u16) -> SuperSpec {
    SuperSpec {
        magic: MAGIC_36,
        blocksize: BLOCKSIZE as u16,
        block_count: BLOCK_COUNT,
        free_blocks: 40,
        root_block,
        tree_height,
        hash: 3, // r5
        version: 2,
    }
}

/// A 3.6 image with a two-level tree: root directory, a file with a direct
/// item and a subdirectory holding a file with an indirect item.
fn build_v36_image(root_objectid: u32, root_parent: u32) -> Vec<u8> {
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];

    let root_entries = [
        De {
            name: b".",
            objectid: root_objectid,
            dir_id: root_parent,
            offset: 1,
            state: DEH_VISIBLE,
        },
        De {
            name: b"..",
            objectid: root_parent,
            dir_id: root_parent,
            offset: 2,
            state: DEH_VISIBLE,
        },
        De {
            name: b"file.txt",
            objectid: 3,
            dir_id: root_objectid,
            offset: (R5_FILE_TXT & HASH_MASK) | 3,
            state: DEH_VISIBLE,
        },
        De {
            name: b"subdir",
            objectid: 4,
            dir_id: root_objectid,
            offset: R5_SUBDIR,
            state: DEH_VISIBLE,
        },
        De {
            name: b"hidden",
            objectid: 6,
            dir_id: root_objectid,
            offset: 0x1234_5605,
            state: 0,
        },
    ];
    let sub_entries = [
        De {
            name: b".",
            objectid: 4,
            dir_id: root_objectid,
            offset: 1,
            state: DEH_VISIBLE,
        },
        De {
            name: b"..",
            objectid: root_objectid,
            dir_id: root_parent,
            offset: 2,
            state: DEH_VISIBLE,
        },
        De {
            name: b"inner.bin",
            objectid: 5,
            dir_id: 4,
            offset: R5_INNER_BIN,
            state: DEH_VISIBLE,
        },
    ];
    let root_dir = dir_body(&root_entries);
    let sub_dir = dir_body(&sub_entries);

    let leaf_a = leaf(
        1,
        &[
            Item::v2(
                key_v2(root_parent, root_objectid, 0, 0),
                stat_v2(0o40755, 3, 80, 100),
            ),
            Item::new(
                key_v2(root_parent, root_objectid, 1, 3),
                root_entries.len() as u16,
                1,
                root_dir,
            ),
            Item::v2(
                key_v2(root_objectid, 3, 0, 0),
                stat_v2(0o100644, 1, 17, 101),
            ),
            Item::v2(key_v2(root_objectid, 3, 1, 2), FILE_CONTENT.to_vec()),
            Item::v2(key_v2(root_objectid, 4, 0, 0), stat_v2(0o40755, 2, 40, 102)),
            Item::new(
                key_v2(root_objectid, 4, 1, 3),
                sub_entries.len() as u16,
                1,
                sub_dir,
            ),
        ],
    );
    let leaf_b = leaf(
        1,
        &[
            Item::v2(
                key_v2(4, 5, 0, 0),
                stat_v2(0o100644, 1, INNER_SIZE as u64, 103),
            ),
            Item::new(
                key_v2(4, 5, 1, 1),
                0,
                1,
                [DATA_A, DATA_B]
                    .iter()
                    .flat_map(|block| block.to_le_bytes())
                    .collect(),
            ),
        ],
    );
    let root = internal(2, &[key_v2(root_objectid, 4, 1, 3)], &[LEAF_A, LEAF_B]);

    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &root);
    put(&mut image, LEAF_A as usize * BLOCKSIZE, &leaf_a);
    put(&mut image, LEAF_B as usize * BLOCKSIZE, &leaf_b);
    image[DATA_A as usize * BLOCKSIZE..(DATA_A as usize + 1) * BLOCKSIZE].fill(0xAA);
    image[DATA_B as usize * BLOCKSIZE..(DATA_B as usize + 1) * BLOCKSIZE].fill(0xBB);
    write_superblock(&mut image, &v36_super(ROOT_BLOCK));
    image
}

/// A 3.5 image: one root leaf with old-format keys and stat data.
fn build_v35_image() -> Vec<u8> {
    let mut image = vec![0u8; 32 * BLOCKSIZE];
    let entries = [
        De {
            name: b".",
            objectid: 2,
            dir_id: 1,
            offset: 1,
            state: DEH_VISIBLE,
        },
        De {
            name: b"..",
            objectid: 1,
            dir_id: 1,
            offset: 2,
            state: DEH_VISIBLE,
        },
        De {
            name: b"old.txt",
            objectid: 3,
            dir_id: 2,
            offset: TEA_OLD_TXT & HASH_MASK,
            state: DEH_VISIBLE,
        },
    ];
    let dir = dir_body(&entries);
    let block = leaf(
        1,
        &[
            Item::v1(key_v1(1, 2, 0, 0), stat_v1(0o40755, 2, 40)),
            Item::new(key_v1(1, 2, 1, 500), entries.len() as u16, 0, dir),
            Item::v1(
                key_v1(2, 3, 0, 0),
                stat_v1(0o100644, 1, OLD_CONTENT.len() as u32),
            ),
            Item::v1(key_v1(2, 3, 1, u32::MAX), OLD_CONTENT.to_vec()),
        ],
    );
    put(&mut image, 17 * BLOCKSIZE, &block);
    write_superblock(
        &mut image,
        &SuperSpec {
            magic: MAGIC_35,
            blocksize: BLOCKSIZE as u16,
            block_count: 32,
            free_blocks: 20,
            root_block: 17,
            tree_height: 1,
            hash: 1, // tea
            version: 0,
        },
    );
    image
}

fn paths(reader: &ReiserFs) -> Vec<String> {
    reader
        .entries()
        .into_iter()
        .map(|entry| entry.path)
        .collect()
}

// ---- 3.6 tree -------------------------------------------------------------

#[test]
fn reads_a_36_volume() {
    let image = build_v36_image(2, 1);
    let reader = ReiserFs::parse(&image).expect("parse");

    let volume = reader.volume_info();
    assert_eq!(volume.magic, "ReIsEr2Fs");
    assert_eq!(volume.format, Format::V36);
    assert_eq!(volume.block_count, BLOCK_COUNT);
    assert_eq!(volume.free_blocks, 40);
    assert_eq!(volume.root_block, ROOT_BLOCK);
    assert_eq!(volume.blocksize, BLOCKSIZE as u16);
    assert_eq!(volume.tree_height, 2);
    assert_eq!(volume.bitmap_blocks, 1);
    assert_eq!(volume.version, 2);
    assert_eq!(volume.hash, HashFunction::R5);
    assert_eq!(volume.label, LABEL);
    assert_eq!(volume.uuid, UUID);
    assert_eq!(volume.journal_block, 18);
    assert_eq!(volume.journal_size, 8192);
    assert_eq!(reader.hash_function(), HashFunction::R5);

    assert_eq!(
        paths(&reader),
        vec![
            "/".to_owned(),
            "/file.txt".to_owned(),
            "/subdir".to_owned(),
            "/subdir/inner.bin".to_owned(),
        ]
    );

    let root = reader.by_path("/").expect("root");
    assert!(root.is_dir);
    assert_eq!(root.objectid, 2);
    assert_eq!(root.parent_id, 1);
    assert_eq!(root.generation, 100);

    let file = reader.by_path("/file.txt").expect("file.txt");
    assert!(!file.is_dir);
    assert_eq!(file.objectid, 3);
    assert_eq!(file.parent_id, 2);
    assert_eq!(file.size, FILE_CONTENT.len() as u64);
    assert_eq!(file.mode, 0o100644);
    assert_eq!(file.uid, 1000);
    assert_eq!(file.gid, 1000);
    assert_eq!(file.mtime, 0x2222_2222);
    assert_eq!(file.hash, R5_FILE_TXT & HASH_MASK);
    assert_eq!(file.dir_generation, 3);
    assert_eq!(file.generation, 101);

    let subdir = reader.by_path("/subdir").expect("subdir");
    assert!(subdir.is_dir);
    assert_eq!(subdir.objectid, 4);
    assert_eq!(subdir.size, 40);

    let inner = reader.by_path("/subdir/inner.bin").expect("inner.bin");
    assert_eq!(inner.objectid, 5);
    assert_eq!(inner.parent_id, 4);
    assert_eq!(inner.size, INNER_SIZE as u64);

    assert_eq!(reader.by_path("subdir/inner.bin"), Some(inner));
    assert_eq!(reader.by_path("/subdir/"), Some(subdir));
    assert_eq!(reader.by_path(""), Some(root));
    assert!(reader.by_path("/missing").is_none());
    assert!(reader.by_path("/subdir/missing").is_none());

    let names: Vec<String> = reader
        .entries()
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert!(!names.iter().any(|name| name == "hidden"));
    assert!(!names.iter().any(|name| name == "." || name == ".."));
}

#[test]
fn reads_36_file_contents() {
    let image = build_v36_image(2, 1);
    let reader = ReiserFs::parse(&image).expect("parse");

    let file = reader.by_path("/file.txt").expect("file.txt");
    assert_eq!(reader.read_file(file).as_deref(), Some(FILE_CONTENT));

    let inner = reader.by_path("/subdir/inner.bin").expect("inner.bin");
    let content = reader.read_file(inner).expect("inner content");
    assert_eq!(content.len(), INNER_SIZE);
    assert!(content[..BLOCKSIZE].iter().all(|&byte| byte == 0xAA));
    let tail = INNER_SIZE - BLOCKSIZE;
    assert!(content[BLOCKSIZE..].iter().all(|&byte| byte == 0xBB));
    assert_eq!(tail, 904);

    let subdir = reader.by_path("/subdir").expect("subdir");
    assert!(reader.read_file(subdir).is_none());
}

#[test]
fn follows_a_root_with_object_id_one() {
    let image = build_v36_image(1, 0);
    let reader = ReiserFs::parse(&image).expect("parse");
    assert_eq!(reader.by_path("/").expect("root").objectid, 1);
    assert_eq!(
        reader.by_path("/subdir/inner.bin").expect("inner").objectid,
        5
    );
}

// ---- 3.5 tree -------------------------------------------------------------

#[test]
fn reads_a_35_volume() {
    let image = build_v35_image();
    let reader = ReiserFs::parse(&image).expect("parse");

    let volume = reader.volume_info();
    assert_eq!(volume.magic, "ReIsErFs");
    assert_eq!(volume.format, Format::V35);
    assert_eq!(volume.hash, HashFunction::Tea);
    assert_eq!(volume.tree_height, 1);
    assert_eq!(volume.version, 0);
    assert_eq!(reader.hash_function(), HashFunction::Tea);

    assert_eq!(paths(&reader), vec!["/".to_owned(), "/old.txt".to_owned()]);
    let old = reader.by_path("/old.txt").expect("old.txt");
    assert_eq!(old.objectid, 3);
    assert_eq!(old.size, OLD_CONTENT.len() as u64);
    assert_eq!(old.uid, 500);
    assert_eq!(old.gid, 500);
    assert_eq!(reader.read_file(old).as_deref(), Some(OLD_CONTENT));
}

#[test]
fn reads_a_35_entry_that_carries_stat_data() {
    // One visible entry with 3.5 stat data stored right after its name.
    let mut body = vec![0u8; 16 + 4 + 32];
    put_u32(&mut body, 0, 0x1234_0002);
    put_u32(&mut body, 4, 2);
    put_u32(&mut body, 8, 3);
    put_u16(&mut body, 12, 16);
    put_u16(&mut body, 14, DEH_VISIBLE | 1);
    put(&mut body, 16, b"x\0\0\0");
    put(&mut body, 20, &stat_v1(0o100644, 1, 3));

    let mut image = vec![0u8; 32 * BLOCKSIZE];
    let block = leaf(
        1,
        &[
            Item::v1(key_v1(1, 2, 0, 0), stat_v1(0o40755, 2, 40)),
            Item::new(key_v1(1, 2, 1, 500), 1, 0, body),
            Item::v1(key_v1(2, 3, 0, 0), stat_v1(0o100644, 1, 3)),
            Item::v1(key_v1(2, 3, 1, u32::MAX), b"abc".to_vec()),
        ],
    );
    put(&mut image, 17 * BLOCKSIZE, &block);
    write_superblock(
        &mut image,
        &SuperSpec {
            magic: MAGIC_35,
            blocksize: BLOCKSIZE as u16,
            block_count: 32,
            free_blocks: 20,
            root_block: 17,
            tree_height: 1,
            hash: 1,
            version: 0,
        },
    );

    let reader = ReiserFs::parse(&image).expect("parse");
    let entry = reader.by_path("/x").expect("entry with stat data");
    assert_eq!(entry.objectid, 3);
    assert_eq!(reader.read_file(entry).as_deref(), Some(b"abc".as_slice()));
}

// ---- hashing --------------------------------------------------------------

#[test]
fn hash_functions_match_the_kernel() {
    // Values from the C implementations in fs/reiserfs/hashes.c.
    let cases: &[(&[u8], u32, u32, u32)] = &[
        (b"A", 0x5172_F6DB, 0x003E_4280, 0x0000_2CDC),
        (b"AB", 0x3D8C_AF85, 0x003E_9800, 0x0002_1B00),
        (b"file.txt", 0xC742_6D64, 0xFCDA_AC00, 0x2E2E_ABF3),
        (b"subdir", 0xEADF_EADE, 0x390C_E000, 0xD695_15C7),
        (b"inner.bin", 0xF733_8C69, 0x6089_B200, 0x82F1_1709),
        (b"old.txt", 0xBA2F_EE78, 0x12AE_6400, 0xDD29_54BD),
        // Non-ASCII bytes exercise the sign extension of the C code.
        (b"\xc3\xa9", 0x65CF_CAA1, 0x003B_D580, 0xFFFD_F4BA),
        (b"\xff\x80x", 0x26C5_60E9, 0x0031_5C00, 0xFFFC_2EA2),
    ];
    for &(name, tea, yura, r5) in cases {
        assert_eq!(HashFunction::Tea.hash(name), Some(tea), "tea {name:?}");
        assert_eq!(HashFunction::Yura.hash(name), Some(yura), "yura {name:?}");
        assert_eq!(HashFunction::R5.hash(name), Some(r5), "r5 {name:?}");
    }
    // Multi-block TEA input, where the reference is well defined.
    let long = b"a-very-long-name-for-hashing-checks";
    assert_eq!(HashFunction::Tea.hash(long), Some(0xCBEF_71D8));
    assert_eq!(HashFunction::R5.hash(long), Some(0xF2E9_A7A6));
    assert_eq!(HashFunction::Unknown(9).hash(b"x"), None);
}

// ---- detection and hostile input -----------------------------------------

#[test]
fn detects_reiser4_as_unsupported() {
    let mut image = vec![0u8; SUPER_OFFSET + SUPER_SIZE];
    put(&mut image, SUPER_OFFSET + 52, b"ReIsEr4");
    put_u16(&mut image, SUPER_OFFSET + 16, 1); // disk format plugin
    put_u16(&mut image, SUPER_OFFSET + 18, 4096); // block size
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::Reiser4 {
            disk_plugin_id: 1,
            blocksize: 4096
        })
    ));
}

#[test]
fn rejects_bad_magic() {
    let image = vec![0u8; SUPER_OFFSET + SUPER_SIZE];
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::BadMagic)
    ));
}

#[test]
fn rejects_truncated_superblock() {
    assert!(matches!(
        ReiserFs::parse(&[]),
        Err(ReiserFsError::TooShort { .. })
    ));
    let image = vec![0u8; SUPER_OFFSET + 40];
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::TooShort { .. })
    ));
    // The magic is readable at 76 bytes, but a 3.6 superblock is 204.
    let mut image = vec![0u8; SUPER_OFFSET + 76];
    put(&mut image, SUPER_OFFSET + 52, MAGIC_36);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::TooShort { .. })
    ));
}

#[test]
fn rejects_a_root_block_outside_the_volume() {
    let mut image = build_v36_image(2, 1);
    put_u32(&mut image, SUPER_OFFSET + 8, 999);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidSuperblock(_))
    ));
}

#[test]
fn rejects_a_child_pointer_outside_the_volume() {
    let mut image = build_v36_image(2, 1);
    // First child pointer of the root node.
    put_u32(&mut image, ROOT_BLOCK as usize * BLOCKSIZE + 24 + 16, 9999);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidBlock { .. })
    ));
}

#[test]
fn rejects_an_item_location_past_the_block() {
    let mut image = build_v36_image(2, 1);
    // Location field of the first item of the first leaf.
    put_u16(&mut image, LEAF_A as usize * BLOCKSIZE + 24 + 20, 0xFFFF);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidItem { .. })
    ));
}

#[test]
fn rejects_a_truncated_tree() {
    let image = build_v36_image(2, 1);
    // Both leaves are needed; the image stops before the second one.
    assert!(matches!(
        ReiserFs::parse(&image[..LEAF_B as usize * BLOCKSIZE]),
        Err(ReiserFsError::OutOfBounds { .. })
    ));
}

#[test]
fn survives_corrupted_images() {
    let base = build_v36_image(2, 1);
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
        if let Ok(reader) = ReiserFs::parse(&image) {
            for entry in reader.entries() {
                if entry.size <= (1 << 20) {
                    let _ = reader.read_file(&entry);
                }
            }
        }
    }
}

#[test]
fn rejects_a_blocksize_that_is_not_a_power_of_two() {
    let mut image = build_v36_image(2, 1);
    put_u16(&mut image, SUPER_OFFSET + 44, 4000);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidSuperblock(_))
    ));
}

// ---- superblock variants --------------------------------------------------

/// A 3.5 image whose superblock ends at the 76-byte 3.5 structure.
fn short_v35_image() -> Vec<u8> {
    let mut image = vec![0u8; SUPER_OFFSET + 204];
    let entries = [
        De {
            name: b".",
            objectid: 2,
            dir_id: 1,
            offset: 1,
            state: DEH_VISIBLE,
        },
        De {
            name: b"..",
            objectid: 1,
            dir_id: 1,
            offset: 2,
            state: DEH_VISIBLE,
        },
        De {
            name: b"tiny.txt",
            objectid: 3,
            dir_id: 2,
            offset: TEA_OLD_TXT & HASH_MASK,
            state: DEH_VISIBLE,
        },
    ];
    let dir = dir_body(&entries);
    let block = leaf(
        1,
        &[
            Item::v1(key_v1(1, 2, 0, 0), stat_v1(0o40755, 2, 40)),
            Item::new(key_v1(1, 2, 1, 500), entries.len() as u16, 0, dir),
            Item::v1(
                key_v1(2, 3, 0, 0),
                stat_v1(0o100644, 1, OLD_CONTENT.len() as u32),
            ),
            Item::v1(key_v1(2, 3, 1, u32::MAX), OLD_CONTENT.to_vec()),
        ],
    );
    put(&mut image, 3 * BLOCKSIZE, &block);
    write_superblock(
        &mut image,
        &SuperSpec {
            magic: MAGIC_35,
            blocksize: BLOCKSIZE as u16,
            block_count: BLOCK_COUNT,
            free_blocks: 20,
            root_block: 3,
            tree_height: 1,
            hash: 1, // tea
            version: 0,
        },
    );
    image.truncate(SUPER_OFFSET + 76);
    image
}

#[test]
fn reads_a_35_volume_from_the_76_byte_superblock() {
    let image = short_v35_image();
    let reader = ReiserFs::parse(&image).expect("parse a 3.5 superblock");

    let volume = reader.volume_info();
    assert_eq!(volume.format, Format::V35);
    assert!(!volume.extended);
    assert_eq!(volume.label, "");
    assert_eq!(volume.uuid, [0u8; 16]);
    assert_eq!(volume.inode_generation, 0);
    assert_eq!(volume.mount_count, 0);
    assert!(volume.is_35());
    assert!(!volume.is_36());

    let file = reader.by_path("/tiny.txt").expect("tiny.txt");
    assert_eq!(reader.read_file(file).as_deref(), Some(OLD_CONTENT));
}

#[test]
fn rejects_a_36_superblock_short_of_its_extension() {
    let mut image = build_v36_image(2, 1);
    image.truncate(SUPER_OFFSET + 100);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::TooShort {
            needed,
            available,
        }) if needed == (SUPER_OFFSET + 204) as u64 && available == image.len() as u64
    ));
}

#[test]
fn relocated_journal_magic_uses_the_version_field() {
    let mut image = build_v35_image();
    put(&mut image, SUPER_OFFSET + 52, b"ReIsEr3Fs");
    put_u16(&mut image, SUPER_OFFSET + 72, 0);
    let reader = ReiserFs::parse(&image).expect("3.5 with a relocated journal");
    assert_eq!(reader.volume_info().format, Format::V36JournalRelocated);
    assert!(reader.volume_info().is_35());
    assert!(!reader.volume_info().is_36());

    let mut image = build_v36_image(2, 1);
    put(&mut image, SUPER_OFFSET + 52, b"ReIsEr3Fs");
    put_u16(&mut image, SUPER_OFFSET + 72, 2);
    let reader = ReiserFs::parse(&image).expect("3.6 with a relocated journal");
    assert!(reader.volume_info().is_36());
    assert!(!reader.volume_info().is_35());
}

#[test]
fn reads_the_36_superblock_extension() {
    let image = build_v36_image(2, 1);
    let volume = ReiserFs::parse(&image)
        .expect("parse")
        .volume_info()
        .clone();
    assert!(volume.extended);
    assert_eq!(volume.oid_maxsize, 800);
    assert_eq!(volume.oid_cursize, 16);
    assert_eq!(volume.mount_count, 3);
    assert_eq!(volume.max_mount_count, 30);
    assert_eq!(volume.last_check, 0x6543_2100);
    assert_eq!(volume.check_interval, 180);
}

#[test]
fn rejects_an_object_id_map_larger_than_its_size() {
    let mut image = build_v36_image(2, 1);
    put_u16(&mut image, SUPER_OFFSET + 46, 16);
    put_u16(&mut image, SUPER_OFFSET + 48, 32);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidSuperblock(_))
    ));
}

#[test]
fn rejects_a_zero_filled_short_image_as_bad_magic() {
    let image = vec![0u8; SUPER_OFFSET + 100];
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::BadMagic)
    ));
}

// ---- tree shape -----------------------------------------------------------

#[test]
fn counts_the_tree_it_walked() {
    let image = build_v36_image(2, 1);
    let reader = ReiserFs::parse(&image).expect("parse");
    let stats = reader.tree_stats();
    assert_eq!(stats.blocks, 3);
    assert_eq!(stats.leaves, 2);
    assert_eq!(stats.internal, 1);
    assert_eq!(stats.items, 8);
    assert_eq!(stats.stat_data, 4);
    assert_eq!(stats.directory, 2);
    assert_eq!(stats.direct, 1);
    assert_eq!(stats.indirect, 1);
    assert_eq!(stats.other, 0);
}

#[test]
fn walks_a_three_level_tree() {
    let mut image = build_v36_image(2, 1);
    // Wrap the two-level tree in a new root one level higher.
    let root = internal(3, &[], &[ROOT_BLOCK]);
    put(&mut image, 19 * BLOCKSIZE, &root);
    write_superblock(&mut image, &v36_super_with(19, 3));

    let reader = ReiserFs::parse(&image).expect("parse");
    assert_eq!(reader.tree_stats().blocks, 4);
    assert_eq!(reader.tree_stats().internal, 2);
    assert_eq!(
        reader.by_path("/subdir/inner.bin").expect("inner").objectid,
        5
    );
}

#[test]
fn stops_at_directory_cycles() {
    let mut image = build_v36_image(2, 1);
    // Point the subdirectory's "inner.bin" entry back at the root.
    let leaf = LEAF_A as usize * BLOCKSIZE;
    let header = leaf + 24 + 5 * 24;
    let body = usize::from(u16::from_le_bytes([image[header + 20], image[header + 21]]));
    put_u32(&mut image, leaf + body + 2 * 16 + 8, 2);

    let reader = ReiserFs::parse(&image).expect("parse");
    let looped = reader.by_path("/subdir/inner.bin").expect("cycle entry");
    assert_eq!(looped.objectid, 2);
    assert!(looped.is_dir);
    // The root is only walked once, so nothing hangs off the cycle.
    assert!(
        paths(&reader)
            .iter()
            .all(|path| !path.starts_with("/subdir/inner.bin/"))
    );
}

#[test]
fn rejects_a_block_referenced_twice() {
    let mut image = build_v36_image(2, 1);
    let root = internal(2, &[key_v2(1, 2, 0, 0)], &[LEAF_A, LEAF_A]);
    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &root);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidBlock { .. })
    ));
}

#[test]
fn rejects_internal_keys_out_of_order() {
    let mut image = build_v36_image(2, 1);
    let root = internal(
        2,
        &[key_v2(2, 9, 0, 0), key_v2(1, 2, 0, 0)],
        &[LEAF_A, LEAF_B, LEAF_A],
    );
    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &root);
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidBlock { .. })
    ));
}

#[test]
fn rejects_overlapping_item_bodies() {
    let mut block = leaf(
        1,
        &[
            Item::v2(key_v2(1, 2, 0, 0), stat_v2(0o40755, 2, 40, 1)),
            Item::v2(key_v2(1, 2, 1, 2), vec![0xAA; 8]),
        ],
    );
    let first = u16::from_le_bytes([block[24 + 20], block[24 + 21]]) as usize;
    put_u16(&mut block, 24 + 24 + 20, (first + 4) as u16);
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];
    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &block);
    write_superblock(&mut image, &v36_super_with(ROOT_BLOCK, 1));
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidBlock { .. })
    ));
}

#[test]
fn rejects_an_unknown_item_version() {
    let mut block = leaf(
        1,
        &[Item::v2(key_v2(1, 2, 0, 0), stat_v2(0o40755, 2, 40, 1))],
    );
    put_u16(&mut block, 24 + 22, 7);
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];
    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &block);
    write_superblock(&mut image, &v36_super_with(ROOT_BLOCK, 1));
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidItem { .. })
    ));
}

#[test]
fn rejects_a_directory_name_inside_the_entry_headers() {
    let entries = [De {
        name: b"file",
        objectid: 3,
        dir_id: 2,
        offset: 0x1234,
        state: DEH_VISIBLE,
    }];
    let mut block = leaf(
        1,
        &[
            Item::v2(key_v2(1, 2, 0, 0), stat_v2(0o40755, 2, 40, 1)),
            Item::new(
                key_v2(1, 2, 1, 3),
                entries.len() as u16,
                1,
                dir_body(&entries),
            ),
        ],
    );
    let location = u16::from_le_bytes([block[24 + 24 + 20], block[24 + 24 + 21]]) as usize;
    put_u16(&mut block, location + 12, 0);
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];
    put(&mut image, ROOT_BLOCK as usize * BLOCKSIZE, &block);
    write_superblock(&mut image, &v36_super_with(ROOT_BLOCK, 1));
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidItem { .. })
    ));
}

#[test]
fn unknown_hash_falls_back_to_a_linear_lookup() {
    let mut image = build_v36_image(2, 1);
    put_u32(&mut image, SUPER_OFFSET + 64, 9);
    let reader = ReiserFs::parse(&image).expect("parse");
    assert_eq!(reader.hash_function(), HashFunction::Unknown(9));
    assert_eq!(reader.hash_function().label(), "unknown");
    assert_eq!(
        reader.by_path("/subdir/inner.bin").expect("inner").objectid,
        5
    );
}

// ---- file bodies ----------------------------------------------------------

/// A one-leaf 3.6 image with a tail-packed file, a sparse file and a file
/// whose body items overlap.
fn piece_image() -> Vec<u8> {
    let root_entries = [
        De {
            name: b".",
            objectid: 2,
            dir_id: 1,
            offset: 1,
            state: DEH_VISIBLE,
        },
        De {
            name: b"..",
            objectid: 1,
            dir_id: 1,
            offset: 2,
            state: DEH_VISIBLE,
        },
        De {
            name: b"tail.bin",
            objectid: 3,
            dir_id: 2,
            offset: 0x1000_0003,
            state: DEH_VISIBLE,
        },
        De {
            name: b"sparse.bin",
            objectid: 4,
            dir_id: 2,
            offset: 0x2000_0003,
            state: DEH_VISIBLE,
        },
        De {
            name: b"overlap.bin",
            objectid: 5,
            dir_id: 2,
            offset: 0x3000_0003,
            state: DEH_VISIBLE,
        },
    ];
    let pointers = |blocks: &[u32]| {
        blocks
            .iter()
            .flat_map(|block| block.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let items = [
        Item::v2(key_v2(1, 2, 0, 0), stat_v2(0o40755, 4, 80, 100)),
        Item::new(
            key_v2(1, 2, 1, 3),
            root_entries.len() as u16,
            1,
            dir_body(&root_entries),
        ),
        Item::v2(key_v2(2, 3, 0, 0), stat_v2(0o100644, 1, 4100, 101)),
        Item::v2(key_v2(2, 3, 1, 1), pointers(&[DATA_A])),
        Item::v2(key_v2(2, 3, 4097, 2), b"TAIL".to_vec()),
        Item::v2(
            key_v2(2, 4, 0, 0),
            stat_v2(0o100644, 1, 3 * BLOCKSIZE as u64, 102),
        ),
        Item::v2(key_v2(2, 4, 1, 1), pointers(&[DATA_A, 0, DATA_B])),
        Item::v2(
            key_v2(2, 5, 0, 0),
            stat_v2(0o100644, 1, BLOCKSIZE as u64, 103),
        ),
        Item::v2(key_v2(2, 5, 1, 1), pointers(&[DATA_A])),
        Item::v2(key_v2(2, 5, 1, 2), b"x".to_vec()),
    ];
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];
    put(
        &mut image,
        ROOT_BLOCK as usize * BLOCKSIZE,
        &leaf(1, &items),
    );
    image[DATA_A as usize * BLOCKSIZE..(DATA_A as usize + 1) * BLOCKSIZE].fill(0xAA);
    image[DATA_B as usize * BLOCKSIZE..(DATA_B as usize + 1) * BLOCKSIZE].fill(0xBB);
    write_superblock(&mut image, &v36_super_with(ROOT_BLOCK, 1));
    image
}

#[test]
fn reads_a_tail_packed_file() {
    let image = piece_image();
    let reader = ReiserFs::parse(&image).expect("parse");
    let entry = reader.by_path("/tail.bin").expect("tail.bin");
    let content = reader.read_file(entry).expect("content");
    assert_eq!(content.len(), 4100);
    assert!(content[..BLOCKSIZE].iter().all(|&byte| byte == 0xAA));
    assert_eq!(&content[BLOCKSIZE..], b"TAIL");
}

#[test]
fn reads_holes_as_zeroes() {
    let image = piece_image();
    let reader = ReiserFs::parse(&image).expect("parse");
    let entry = reader.by_path("/sparse.bin").expect("sparse.bin");
    let content = reader.read_file(entry).expect("content");
    assert_eq!(content.len(), 3 * BLOCKSIZE);
    assert!(content[..BLOCKSIZE].iter().all(|&byte| byte == 0xAA));
    assert!(
        content[BLOCKSIZE..2 * BLOCKSIZE]
            .iter()
            .all(|&byte| byte == 0)
    );
    assert!(content[2 * BLOCKSIZE..].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn rejects_overlapping_file_pieces() {
    let image = piece_image();
    let reader = ReiserFs::parse(&image).expect("parse");
    let entry = reader.by_path("/overlap.bin").expect("overlap.bin");
    assert_eq!(reader.read_file(entry), None);
    assert!(matches!(
        reader.read_file_checked(entry),
        Err(ReiserFsError::InvalidContents(_))
    ));
}

#[test]
fn rejects_a_zero_offset_indirect_item() {
    let items = [
        Item::v2(key_v2(1, 2, 0, 0), stat_v2(0o40755, 2, 40, 1)),
        Item::v2(key_v2(2, 3, 0, 0), stat_v2(0o100644, 1, 4096, 2)),
        Item::v2(key_v2(2, 3, 0, 1), DATA_A.to_le_bytes().to_vec()),
    ];
    let mut image = vec![0u8; BLOCK_COUNT as usize * BLOCKSIZE];
    put(
        &mut image,
        ROOT_BLOCK as usize * BLOCKSIZE,
        &leaf(1, &items),
    );
    write_superblock(&mut image, &v36_super_with(ROOT_BLOCK, 1));
    assert!(matches!(
        ReiserFs::parse(&image),
        Err(ReiserFsError::InvalidItem { .. })
    ));
}
