//! XFS reader tests over a hand-built image.

use hexcraft::xfs::{DeletedSource, XATTR_LOCAL, XATTR_ROOT, Xfs, XfsError};

const BLOCK: usize = 4096;
const SECT: usize = 512;
const INODE: usize = 256;
const INOPB: usize = BLOCK / INODE;
const AGBLOCKS: u32 = 64;
const IMAGE_SIZE: usize = BLOCK * AGBLOCKS as usize;

// Inode numbers: one allocation group, inode at (block, index).
const fn ino(block: u64, index: u64) -> u64 {
    (block << 4) | index
}

const ROOT_INO: u64 = ino(4, 0);
const FILE_INO: u64 = ino(4, 1);
const SUB_INO: u64 = ino(4, 2);
const EXTENT_INO: u64 = ino(4, 3);
const BIG_INO: u64 = ino(4, 4);
const INNER_INO: u64 = ino(4, 5);
const LEAF_FILE_INO: u64 = ino(4, 6);

const FT_REG: u8 = 1;
const FT_DIR: u8 = 2;

// ---- image builders -------------------------------------------------------

fn put(target: &mut [u8], at: usize, data: &[u8]) {
    target[at..at + data.len()].copy_from_slice(data);
}

fn be16(target: &mut [u8], at: usize, value: u16) {
    put(target, at, &value.to_be_bytes());
}

fn be32(target: &mut [u8], at: usize, value: u32) {
    put(target, at, &value.to_be_bytes());
}

fn be64(target: &mut [u8], at: usize, value: u64) {
    put(target, at, &value.to_be_bytes());
}

fn write_superblock(image: &mut [u8], v5: bool) {
    be32(image, 0, 0x5846_5342); // XFSB
    be32(image, 4, BLOCK as u32);
    be64(image, 8, u64::from(AGBLOCKS)); // dblocks
    be64(image, 16, 0); // rblocks
    be64(image, 24, 0); // rextents
    put(image, 32, &[0xAB; 16]); // uuid
    be64(image, 48, 50); // logstart
    be64(image, 56, ROOT_INO);
    be64(image, 64, 0); // rbmino
    be64(image, 72, 0); // rsumino
    be32(image, 80, 1); // rextsize
    be32(image, 84, AGBLOCKS);
    be32(image, 88, 1); // agcount
    be32(image, 92, 0); // rbmblocks
    be32(image, 96, 4); // logblocks
    be16(image, 100, if v5 { 0xb4a5 } else { 0x34b4 });
    be16(image, 102, SECT as u16);
    be16(image, 104, INODE as u16);
    be16(image, 106, INOPB as u16);
    put(image, 108, b"HEXCRAFT");
    image[120] = 12; // blocklog
    image[121] = 9; // sectlog
    image[122] = 8; // inodelog
    image[123] = 4; // inopblog
    image[124] = 6; // agblklog
    image[125] = 0; // rextslog
    image[127] = 25; // imax_pct
    be64(image, 128, 7); // icount
    be64(image, 136, 0); // ifree
    be64(image, 144, 40); // fdblocks
    be64(image, 152, 0); // frextents
    image[193] = 9; // logsectlog
    be16(image, 194, 512); // logsectsize
    let feature2 = if v5 { 0x38a } else { 0 };
    be32(image, 200, feature2);
    be32(image, 204, feature2);
    if v5 {
        be32(image, 208, 0); // features_compat
        be32(image, 212, 0); // features_ro_compat
        be32(image, 216, 0x3); // ftype | sparse inodes
        be32(image, 220, 0); // features_log_incompat
        put(image, 248, &[0xAB; 16]); // meta uuid
    }
}

fn write_ag_headers(image: &mut [u8], v5: bool) {
    let agf = SECT;
    be32(image, agf, 0x5841_4746); // XAGF
    be32(image, agf + 4, 1);
    be32(image, agf + 8, 0); // seqno
    be32(image, agf + 12, AGBLOCKS);
    be32(image, agf + 16, 3); // bnobt root
    be32(image, agf + 20, 2); // cntbt root
    be32(image, agf + 28, 1); // bnobt level
    be32(image, agf + 32, 1); // cntbt level
    be32(image, agf + 52, 40); // freeblks
    be32(image, agf + 56, 20); // longest

    let agi = 2 * SECT;
    be32(image, agi, 0x5841_4749); // XAGI
    be32(image, agi + 4, 1);
    be32(image, agi + 8, 0); // seqno
    be32(image, agi + 12, AGBLOCKS);
    be32(image, agi + 16, 7); // count
    be32(image, agi + 20, 2); // inobt root
    be32(image, agi + 24, 1); // inobt level
    be32(image, agi + 32, ROOT_INO as u32); // newino
    be32(image, agi + 36, ROOT_INO as u32); // dirino
    for bucket in 0..64 {
        be32(image, agi + 40 + bucket * 4, 0xffff_ffff);
    }
    be32(image, agi + 40, ROOT_INO as u32); // first unlinked bucket

    let agfl = 3 * SECT;
    let start = if v5 {
        be32(image, agfl, 0x5841_464c); // XAFL
        be32(image, agfl + 4, 0);
        put(image, agfl + 8, &[0xAB; 16]);
        36
    } else {
        0
    };
    for slot in 0..(SECT - start) / 4 {
        be32(image, agfl + start + slot * 4, 0xffff_ffff);
    }
    be32(image, agfl + start, 7);
}

fn put_inode(image: &mut [u8], block: usize, index: usize, bytes: &[u8]) {
    put(image, block * BLOCK + index * INODE, bytes);
}

#[allow(clippy::too_many_arguments)]
fn inode(
    v5: bool,
    mode: u16,
    format: u8,
    size: u64,
    nextents: u32,
    fork: &[u8],
    mtime: i32,
) -> Vec<u8> {
    let mut out = vec![0u8; INODE];
    be16(&mut out, 0, 0x494e); // IN
    be16(&mut out, 2, mode);
    out[4] = if v5 { 3 } else { 2 }; // version
    out[5] = format;
    be32(&mut out, 8, 1000); // uid
    be32(&mut out, 12, 1000); // gid
    be32(&mut out, 16, 2); // nlink
    be32(&mut out, 32, 1_600_000_000); // atime secs
    be32(&mut out, 36, 111); // atime nsecs
    be32(&mut out, 40, mtime as u32); // mtime secs
    be32(&mut out, 44, 222); // mtime nsecs
    be32(&mut out, 48, 1_500_000_000); // ctime secs
    be32(&mut out, 52, 333); // ctime nsecs
    be64(&mut out, 56, size);
    be64(&mut out, 64, 1); // nblocks
    be32(&mut out, 76, nextents);
    let core = if v5 { 176 } else { 100 };
    put(&mut out, core, fork);
    out
}

/// Shortform directory header and entries.
fn shortform(entries: &[(&str, u64, u8)], v5: bool) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(entries.len() as u8); // count
    out.push(0); // no 8-byte inode numbers
    out.extend_from_slice(&(ROOT_INO as u32).to_be_bytes()); // parent
    for (name, ino, ftype) in entries {
        out.push(name.len() as u8);
        out.extend_from_slice(&[0, 0]); // offset
        out.extend_from_slice(name.as_bytes());
        if v5 {
            out.push(*ftype);
        }
        out.extend_from_slice(&(*ino as u32).to_be_bytes());
    }
    out
}

/// Write data entries into a block and return the position after them.
fn write_dir_entries(
    out: &mut [u8],
    mut position: usize,
    entries: &[(&str, u64, u8)],
    v5: bool,
) -> usize {
    for (name, ino, ftype) in entries {
        be64(out, position, *ino);
        out[position + 8] = name.len() as u8;
        put(out, position + 9, name.as_bytes());
        let mut used = 9 + name.len();
        if v5 {
            out[position + used] = *ftype;
            used += 1;
        }
        let record = (used + 2 + 7) & !7;
        be16(out, position + record - 2, position as u16); // entry tag
        position += record;
    }
    position
}

fn write_unused(out: &mut [u8], position: usize, end: usize) {
    let length = end - position;
    be16(out, position, 0xffff); // free tag
    be16(out, position + 2, length as u16);
    be16(out, position + length - 2, position as u16);
}

/// Single-block directory: data entries with the leaf array and tail packed
/// at the end of the block.
fn block_dir(v5: bool, entries: &[(&str, u64, u8)]) -> Vec<u8> {
    let mut out = vec![0u8; BLOCK];
    be32(
        &mut out,
        0,
        if v5 {
            0x5844_4233 // XDB3
        } else {
            0x5844_3242 // XD2B
        },
    );
    let header = if v5 { 64 } else { 16 };
    let position = write_dir_entries(&mut out, header, entries, v5);
    be32(&mut out, BLOCK - 8, 0); // leaf entry count
    be32(&mut out, BLOCK - 4, 0); // stale count
    write_unused(&mut out, position, BLOCK - 8);
    out
}

/// Pure data block of a multi-block directory.
fn data_dir(v5: bool, entries: &[(&str, u64, u8)]) -> Vec<u8> {
    let mut out = vec![0u8; BLOCK];
    be32(
        &mut out,
        0,
        if v5 {
            0x5844_4433 // XDD3
        } else {
            0x5844_3244 // XD2D
        },
    );
    let header = if v5 { 64 } else { 16 };
    let position = write_dir_entries(&mut out, header, entries, v5);
    write_unused(&mut out, position, BLOCK);
    out
}

fn leaf_block(v5: bool) -> Vec<u8> {
    let mut out = vec![0u8; BLOCK];
    be16(
        &mut out,
        8,
        if v5 {
            0x3df1 // v3 leaf1
        } else {
            0xd2f1 // v2 leaf1
        },
    );
    out
}

fn extent(logical: u64, start: u64, blocks: u32, unwritten: bool) -> [u8; 16] {
    let flag = if unwritten { 1u64 << 63 } else { 0 };
    let l0 = flag | (logical << 9) | (start >> 43);
    let l1 = ((start & ((1 << 43) - 1)) << 21) | u64::from(blocks);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&l0.to_be_bytes());
    out[8..].copy_from_slice(&l1.to_be_bytes());
    out
}

fn build_image(v5: bool) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];
    write_superblock(&mut image, v5);
    write_ag_headers(&mut image, v5);

    // Root directory, shortform: a file, a subdirectory, a sparse file and a
    // leaf-format directory.
    let root_fork = shortform(
        &[
            ("file.txt", FILE_INO, FT_REG),
            ("sub", SUB_INO, FT_DIR),
            ("extent.bin", EXTENT_INO, FT_REG),
            ("big", BIG_INO, FT_DIR),
        ],
        v5,
    );
    let root = inode(
        v5,
        0o040755,
        1,
        root_fork.len() as u64,
        0,
        &root_fork,
        1_700_000_000,
    );
    put_inode(&mut image, 4, 0, &root);

    // file.txt: two extents in blocks 8 and 9.
    let file_extents = [extent(0, 8, 1, false), extent(1, 9, 1, false)].concat();
    let file = inode(
        v5,
        0o100644,
        2,
        2 * BLOCK as u64,
        2,
        &file_extents,
        1_700_000_100,
    );
    put_inode(&mut image, 4, 1, &file);
    put(&mut image, 8 * BLOCK, b"first block\n");
    put(&mut image, 9 * BLOCK, b"second block\n");

    // sub: block-format directory in block 10.
    let sub_extent = extent(0, 10, 1, false);
    let sub = inode(v5, 0o040755, 2, BLOCK as u64, 1, &sub_extent, 1_700_000_200);
    put_inode(&mut image, 4, 2, &sub);
    let sub_data = block_dir(
        v5,
        &[
            (".", SUB_INO, FT_DIR),
            ("..", ROOT_INO, FT_DIR),
            ("inner.bin", INNER_INO, FT_REG),
        ],
    );
    put(&mut image, 10 * BLOCK, &sub_data);

    // extent.bin: extents with a hole in the middle.
    let extent_file_extents = [extent(0, 13, 1, false), extent(2, 14, 1, false)].concat();
    let extent_file = inode(
        v5,
        0o100644,
        2,
        3 * BLOCK as u64,
        2,
        &extent_file_extents,
        1_700_000_300,
    );
    put_inode(&mut image, 4, 3, &extent_file);
    put(&mut image, 13 * BLOCK, b"extent one\n");
    put(&mut image, 14 * BLOCK, b"extent three\n");

    // big: leaf-format directory, data in block 11, leaf far away in block 12.
    let leaf_logical = (1u64 << 35) / BLOCK as u64;
    let big_extents = [extent(0, 11, 1, false), extent(leaf_logical, 12, 1, false)].concat();
    let big = inode(
        v5,
        0o040755,
        2,
        BLOCK as u64,
        2,
        &big_extents,
        1_700_000_400,
    );
    put_inode(&mut image, 4, 4, &big);
    let big_data = data_dir(v5, &[("a.txt", LEAF_FILE_INO, FT_REG)]);
    put(&mut image, 11 * BLOCK, &big_data);
    put(&mut image, 12 * BLOCK, &leaf_block(v5));

    // sub/inner.bin: local-format file.
    let inner = inode(v5, 0o100644, 1, 6, 0, b"inner\n", 1_700_000_500);
    put_inode(&mut image, 4, 5, &inner);

    // big/a.txt: one extent in block 15.
    let leaf_file_extent = extent(0, 15, 1, false);
    let leaf_file = inode(v5, 0o100644, 2, 14, 1, &leaf_file_extent, 1_700_000_600);
    put_inode(&mut image, 4, 6, &leaf_file);
    put(&mut image, 15 * BLOCK, b"leaf dir file\n");

    image
}

// ---- tests ----------------------------------------------------------------

#[test]
fn superblock_fields() {
    let image = build_image(true);
    let xfs = Xfs::parse(&image).expect("parse image");
    let sb = xfs.superblock_info();
    assert_eq!(sb.blocksize, BLOCK as u32);
    assert_eq!(sb.dblocks, u64::from(AGBLOCKS));
    assert_eq!(sb.rblocks, 0);
    assert_eq!(sb.rextents, 0);
    assert_eq!(sb.uuid, [0xAB; 16]);
    assert_eq!(sb.logstart, 50);
    assert_eq!(sb.rootino, ROOT_INO);
    assert_eq!(sb.rbmino, 0);
    assert_eq!(sb.rsumino, 0);
    assert_eq!(sb.rextsize, 1);
    assert_eq!(sb.agblocks, AGBLOCKS);
    assert_eq!(sb.agcount, 1);
    assert_eq!(sb.rbmblocks, 0);
    assert_eq!(sb.logblocks, 4);
    assert_eq!(sb.version, 5);
    assert_eq!(sb.versionnum, 0xb4a5);
    assert_eq!(sb.sectsize, SECT as u16);
    assert_eq!(sb.inodesize, INODE as u16);
    assert_eq!(sb.inopblock, INOPB as u16);
    assert_eq!(sb.fname, "HEXCRAFT");
    assert_eq!(sb.blocklog, 12);
    assert_eq!(sb.sectlog, 9);
    assert_eq!(sb.inodelog, 8);
    assert_eq!(sb.inopblog, 4);
    assert_eq!(sb.agblklog, 6);
    assert!(sb.features.crc);
    assert!(sb.features.ftype);
    assert!(sb.features.sparse_inodes);
    assert!(!sb.features.reflink);
    assert_eq!(sb.features2, 0x38a);
    assert_eq!(sb.bad_features2, 0x38a);
}

#[test]
fn ag_headers() {
    let image = build_image(true);
    let xfs = Xfs::parse(&image).expect("parse image");
    let headers = xfs.ag_headers();
    assert_eq!(headers.len(), 1);
    let ag = &headers[0];
    assert_eq!(ag.agno, 0);

    let agf = ag.agf.as_ref().expect("AGF");
    assert_eq!(agf.seqno, 0);
    assert_eq!(agf.length, AGBLOCKS);
    assert_eq!(agf.bno_root, 3);
    assert_eq!(agf.cnt_root, 2);
    assert_eq!(agf.bno_level, 1);
    assert_eq!(agf.cnt_level, 1);
    assert_eq!(agf.freeblks, 40);
    assert_eq!(agf.longest, 20);

    let agi = ag.agi.as_ref().expect("AGI");
    assert_eq!(agi.count, 7);
    assert_eq!(agi.root, 2);
    assert_eq!(agi.level, 1);
    assert_eq!(agi.unlinked[0], ROOT_INO as u32);
    assert_eq!(agi.unlinked[1], 0xffff_ffff);

    let agfl = ag.agfl.as_ref().expect("AGFL");
    assert_eq!(agfl.seqno, Some(0));
    assert_eq!(agfl.entries.len(), (SECT - 36) / 4);
    assert_eq!(agfl.entries[0], 7);
    assert_eq!(agfl.entries[1], 0xffff_ffff);
}

#[test]
fn directory_tree() {
    let image = build_image(true);
    let xfs = Xfs::parse(&image).expect("parse image");
    let entries = xfs.entries();
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "file.txt",
            "sub",
            "sub/inner.bin",
            "extent.bin",
            "big",
            "big/a.txt",
        ]
    );

    let file = xfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.name, "file.txt");
    assert!(!file.is_dir);
    assert_eq!(file.size, 2 * BLOCK as u64);
    assert_eq!(file.inode, FILE_INO);
    assert_eq!(file.ftype, FT_REG);
    assert_eq!(file.mtime.secs, 1_700_000_100);
    assert_eq!(file.mtime.nsecs, 222);
    assert_eq!(file.atime.secs, 1_600_000_000);
    assert_eq!(file.ctime.secs, 1_500_000_000);

    let sub = xfs.by_path("/sub").expect("sub");
    assert!(sub.is_dir);
    assert_eq!(sub.size, BLOCK as u64);
    assert_eq!(sub.inode, SUB_INO);

    let big = xfs.by_path("big").expect("big");
    assert!(big.is_dir);
    let leaf_file = xfs.by_path("big/a.txt").expect("big/a.txt");
    assert_eq!(leaf_file.inode, LEAF_FILE_INO);
}

#[test]
fn read_file_contents() {
    let image = build_image(true);
    let xfs = Xfs::parse(&image).expect("parse image");

    let file = xfs.by_path("file.txt").expect("file.txt");
    let data = xfs.read_file(file).expect("file data");
    assert_eq!(data.len(), 2 * BLOCK);
    assert_eq!(&data[..12], b"first block\n");
    assert_eq!(&data[BLOCK..BLOCK + 13], b"second block\n");
    assert!(data[12..BLOCK].iter().all(|&byte| byte == 0));

    let extent_file = xfs.by_path("extent.bin").expect("extent.bin");
    let data = xfs.read_file(extent_file).expect("extent data");
    assert_eq!(data.len(), 3 * BLOCK);
    assert_eq!(&data[..11], b"extent one\n");
    assert!(data[BLOCK..2 * BLOCK].iter().all(|&byte| byte == 0));
    assert_eq!(&data[2 * BLOCK..2 * BLOCK + 13], b"extent three\n");

    let inner = xfs.by_path("sub/inner.bin").expect("inner.bin");
    assert_eq!(xfs.read_file(inner).as_deref(), Some(&b"inner\n"[..]));

    let sub = xfs.by_path("sub").expect("sub");
    assert!(xfs.read_file(sub).is_none());
}

#[test]
fn bad_magic() {
    let mut image = build_image(true);
    image[0] = b'Y';
    assert!(matches!(Xfs::parse(&image), Err(XfsError::BadMagic)));
}

#[test]
fn truncated_images() {
    let image = build_image(true);
    assert!(matches!(Xfs::parse(&[]), Err(XfsError::TooShort)));
    assert!(matches!(Xfs::parse(&image[..100]), Err(XfsError::TooShort)));
    // The superblock and AG headers fit; the root inode does not.
    let xfs = Xfs::parse(&image[..4 * BLOCK]).expect("truncated after AG headers");
    assert!(xfs.entries().is_empty());
}

#[test]
fn bad_geometry() {
    let mut image = build_image(true);
    be16(&mut image, 106, 8); // inopblock disagrees with blocksize/inodesize
    assert!(matches!(Xfs::parse(&image), Err(XfsError::BadGeometry)));

    let mut image = build_image(true);
    image[124] = 5; // agblklog is not log2(agblocks) rounded up
    assert!(matches!(Xfs::parse(&image), Err(XfsError::BadGeometry)));
}

#[test]
fn features_mirror_is_not_authoritative() {
    let mut image = build_image(true);
    be32(&mut image, 204, 0x1); // stale bad_features2
    let xfs = Xfs::parse(&image).expect("parse image");
    let sb = xfs.superblock_info();
    assert_eq!(sb.bad_features2, 0x1);
    assert!(sb.features.ftype);
}

#[test]
fn version4_image() {
    let image = build_image(false);
    let xfs = Xfs::parse(&image).expect("parse v4 image");
    let sb = xfs.superblock_info();
    assert_eq!(sb.version, 4);
    assert_eq!(sb.versionnum, 0x34b4);
    assert!(!sb.features.ftype);

    let file = xfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.ftype, 0);
    assert_eq!(xfs.read_file(file).expect("file data").len(), 2 * BLOCK);

    let inner = xfs.by_path("sub/inner.bin").expect("inner.bin");
    assert_eq!(xfs.read_file(inner).as_deref(), Some(&b"inner\n"[..]));
}

// ---- inode B-trees and deleted inode recovery -----------------------------

const INOBT_MAGIC: u32 = 0x4941_4254;
const INOBT_MAGIC_V5: u32 = 0x4941_4233;
const FINOBT_MAGIC_V5: u32 = 0x4649_4233;
const BMBT_MAGIC: u32 = 0x424d_4150;
const BMBT_MAGIC_V5: u32 = 0x424d_4133;

/// One inode B-tree record as the reader stores it on disk.
struct InobtRec {
    startino: u32,
    holemask: u16,
    count: u32,
    freecount: u32,
    free: u64,
}

fn write_inobt_block(
    image: &mut [u8],
    block: usize,
    v5: bool,
    magic: u32,
    level: u32,
    records: &[InobtRec],
) {
    let base = block * BLOCK;
    be32(image, base, magic);
    be32(image, base + 4, level);
    be16(image, base + 8, records.len() as u16);
    let header = if v5 { 56 } else { 16 };
    for (index, record) in records.iter().enumerate() {
        let at = base + header + index * 16;
        be32(image, at, record.startino);
        if v5 {
            let word = (u32::from(record.holemask) << 16)
                | ((record.count & 0xff) << 8)
                | (record.freecount & 0xff);
            be32(image, at + 4, word);
        } else {
            be32(image, at + 4, record.freecount);
        }
        be64(image, at + 8, record.free);
    }
}

/// Write an inode at `(block, index)` with a chosen link count and unlinked
/// pointer.
fn put_stale_inode(
    image: &mut [u8],
    v5: bool,
    block: usize,
    index: usize,
    nlink: u32,
    next_unlinked: u32,
) {
    let stale = inode(v5, 0o100644, 1, 5, 0, b"stale", 1_650_000_000);
    put_inode(image, block, index, &stale);
    let at = block * BLOCK + index * INODE;
    be32(image, at + 16, nlink);
    be32(image, at + 96, next_unlinked);
}

/// Add an inode B-tree, a free inode B-tree and an unlinked list to a built
/// image. Free-chunk slots 0..6 hold stale inodes; slots 5 and 6 are on the
/// unlinked list.
fn add_btrees(image: &mut [u8], v5: bool) {
    let agi = 2 * SECT;
    be32(image, agi + 20, 5); // inobt root
    be32(image, agi + 24, 0); // inobt level
    for bucket in 0..64 {
        be32(image, agi + 40 + bucket * 4, 0xffff_ffff);
    }
    be32(image, agi + 44, 101); // second unlinked bucket: inode (6, 5)
    for slot in 0..7 {
        put_stale_inode(image, v5, 6, slot, 0, 0xffff_ffff);
    }
    be32(image, 6 * BLOCK + 5 * INODE + 96, 102); // (6, 5) -> (6, 6)

    let record = InobtRec {
        startino: 96,
        holemask: 1, // inodes 0..3 are a sparse hole
        count: 60,
        freecount: 2,
        free: 0b1_0001, // slots 0 and 4
    };
    write_inobt_block(
        image,
        5,
        v5,
        if v5 { INOBT_MAGIC_V5 } else { INOBT_MAGIC },
        0,
        &[record],
    );

    if v5 {
        // Enable the free inode B-tree feature and write its block.
        let ro_compat = u32::from_be_bytes(image[212..216].try_into().unwrap()) | 1;
        be32(image, 212, ro_compat);
        be32(image, agi + 328, 7); // finobt root
        be32(image, agi + 332, 0); // finobt level
        write_inobt_block(
            image,
            7,
            v5,
            FINOBT_MAGIC_V5,
            0,
            &[InobtRec {
                startino: 96,
                holemask: 0,
                count: 64,
                freecount: 1,
                free: 0b1_0000,
            }],
        );
    }
}

#[test]
fn inode_btree_records() {
    let mut image = build_image(true);
    add_btrees(&mut image, true);
    let xfs = Xfs::parse(&image).expect("parse image");
    let records = xfs.inobt_records();
    assert_eq!(records.len(), 2);
    let inobt = &records[0];
    assert_eq!(inobt.agno, 0);
    assert_eq!(inobt.startino, 96);
    assert_eq!(inobt.count, 60);
    assert_eq!(inobt.freecount, 2);
    assert_eq!(inobt.holemask, 1);
    assert!(inobt.is_hole(0));
    assert!(!inobt.is_hole(4));
    assert!(inobt.is_free(0));
    assert!(inobt.is_free(4));
    assert!(!inobt.is_free(1));
    assert!(!inobt.from_free_btree);
    let sb = xfs.superblock_info();
    assert_eq!(inobt.inode_number(sb), 96);
    assert_eq!(inobt.inode_at(0, sb), None); // sparse hole
    assert_eq!(inobt.inode_at(4, sb), Some(100));

    let finobt = &records[1];
    assert!(finobt.from_free_btree);
    assert_eq!(finobt.free, 0b1_0000);
}

#[test]
fn version4_inode_btree() {
    let mut image = build_image(false);
    add_btrees(&mut image, false);
    let xfs = Xfs::parse(&image).expect("parse v4 image");
    let records = xfs.inobt_records();
    // No finobt on v4, and the record uses the full 64-inode format.
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].holemask, 0);
    assert_eq!(records[0].count, 64);
    assert_eq!(records[0].freecount, 2);
    assert_eq!(xfs.ag_headers()[0].agi.as_ref().unwrap().free_root, 0);
}

#[test]
fn recovers_deleted_inodes() {
    let mut image = build_image(true);
    add_btrees(&mut image, true);
    let xfs = Xfs::parse(&image).expect("parse image");
    let recovered = xfs.deleted_inodes();
    let found: Vec<(u64, DeletedSource)> = recovered
        .iter()
        .map(|deleted| (deleted.inode.ino, deleted.source))
        .collect();
    // Slot 0 is a sparse hole and slots 1..3 are not free, so only slot 4
    // comes from the inode B-tree; (6, 5) and (6, 6) come from the unlinked
    // list.
    assert_eq!(
        found,
        [
            (100, DeletedSource::FreeInodeBtree),
            (101, DeletedSource::UnlinkedList),
            (102, DeletedSource::UnlinkedList),
        ]
    );
    assert_eq!(recovered[0].inode.format, 1);
    assert_eq!(
        xfs.read_deleted(&recovered[0]).as_deref(),
        Some(&b"stale"[..])
    );
    assert_eq!(recovered[1].inode.next_unlinked, 102);
    assert_eq!(recovered[2].inode.next_unlinked, 0xffff_ffff);
}

#[test]
fn unlinked_chain_cycles_terminate() {
    let mut image = build_image(true);
    add_btrees(&mut image, true);
    // Point the last inode back at the head: the walk must stop.
    be32(&mut image, 6 * BLOCK + 6 * INODE + 96, 101);
    let xfs = Xfs::parse(&image).expect("parse image");
    let unlinked = xfs
        .deleted_inodes()
        .iter()
        .filter(|deleted| deleted.source == DeletedSource::UnlinkedList)
        .count();
    assert_eq!(unlinked, 2);
}

// ---- B-tree data forks ----------------------------------------------------

/// The inode-root form of a block-mapping B-tree: level, record count, keys
/// and pointers, with the pointer array at the fork's maximum record count.
fn bmbt_root(v5: bool, level: u16, pointers: &[(u64, u64)]) -> Vec<u8> {
    let core = if v5 { 176 } else { 100 };
    let fork_size = INODE - core;
    let maxrecs = (fork_size - 4) / 16;
    let mut out = vec![0u8; 4 + maxrecs * 16];
    be16(&mut out, 0, level);
    be16(&mut out, 2, pointers.len() as u16);
    for (index, (key, pointer)) in pointers.iter().enumerate() {
        be64(&mut out, 4 + index * 8, *key);
        be64(&mut out, 4 + maxrecs * 8 + index * 8, *pointer);
    }
    out
}

/// Write a block-mapping B-tree leaf holding extent records.
fn write_bmbt_leaf(image: &mut [u8], block: usize, v5: bool, records: &[[u8; 16]]) {
    let base = block * BLOCK;
    be32(image, base, if v5 { BMBT_MAGIC_V5 } else { BMBT_MAGIC });
    be16(image, base + 4, 0);
    be16(image, base + 6, records.len() as u16);
    let header = if v5 { 72 } else { 24 };
    for (index, record) in records.iter().enumerate() {
        put(image, base + header + index * 16, record);
    }
}

/// Write a block-mapping B-tree node holding child pointers.
fn write_bmbt_node(image: &mut [u8], block: usize, v5: bool, level: u16, children: &[u64]) {
    let base = block * BLOCK;
    be32(image, base, if v5 { BMBT_MAGIC_V5 } else { BMBT_MAGIC });
    be16(image, base + 4, level);
    be16(image, base + 6, children.len() as u16);
    let header = if v5 { 72 } else { 24 };
    let maxrecs = (BLOCK - header) / 16;
    for (index, child) in children.iter().enumerate() {
        be64(image, base + header + index * 8, index as u64);
        be64(image, base + header + maxrecs * 8 + index * 8, *child);
    }
}

#[test]
fn btree_data_fork() {
    let mut image = build_image(true);
    let root_fork = bmbt_root(true, 1, &[(0, 16)]);
    put_inode(
        &mut image,
        4,
        7,
        &inode(
            true,
            0o100644,
            3,
            2 * BLOCK as u64,
            2,
            &root_fork,
            1_700_000_700,
        ),
    );
    write_bmbt_leaf(
        &mut image,
        16,
        true,
        &[extent(0, 17, 1, false), extent(1, 18, 1, false)],
    );
    put(&mut image, 17 * BLOCK, b"btree one\n");
    put(&mut image, 18 * BLOCK, b"btree two\n");

    // Two levels: inode root -> node block 19 -> leaf block 20.
    let deep_fork = bmbt_root(true, 2, &[(0, 19)]);
    put_inode(
        &mut image,
        4,
        8,
        &inode(
            true,
            0o100644,
            3,
            b"deep btree\n".len() as u64,
            1,
            &deep_fork,
            1_700_000_800,
        ),
    );
    write_bmbt_node(&mut image, 19, true, 1, &[20]);
    write_bmbt_leaf(&mut image, 20, true, &[extent(0, 21, 1, false)]);
    put(&mut image, 21 * BLOCK, b"deep btree\n");

    let xfs = Xfs::parse(&image).expect("parse image");

    let flat = xfs.inode(ino(4, 7)).expect("btree inode");
    assert_eq!(flat.format, 3);
    assert_eq!(flat.format_name(), "btree");
    assert_eq!(flat.extents.len(), 2);
    let data = xfs.read_inode(&flat).expect("btree data");
    assert_eq!(&data[..10], b"btree one\n");
    assert_eq!(&data[BLOCK..BLOCK + 10], b"btree two\n");

    let deep = xfs.inode(ino(4, 8)).expect("deep btree inode");
    assert_eq!(deep.extents.len(), 1);
    assert_eq!(xfs.read_inode(&deep).as_deref(), Some(&b"deep btree\n"[..]));
}

#[test]
fn btree_loops_and_limits_terminate() {
    let mut image = build_image(true);

    // Root level 2 -> block 22 level 1 -> block 22 level 0: the second visit
    // of block 22 is skipped.
    let loop_fork = bmbt_root(true, 2, &[(0, 22)]);
    put_inode(
        &mut image,
        4,
        7,
        &inode(true, 0o100644, 3, BLOCK as u64, 1, &loop_fork, 1),
    );
    write_bmbt_node(&mut image, 22, true, 1, &[22]);

    // A root level no real tree reaches is rejected.
    let deep_fork = bmbt_root(true, 100, &[(0, 22)]);
    put_inode(
        &mut image,
        4,
        8,
        &inode(true, 0o100644, 3, BLOCK as u64, 1, &deep_fork, 2),
    );

    // A leaf whose record count overflows its capacity is ignored.
    let huge_fork = bmbt_root(true, 1, &[(0, 23)]);
    put_inode(
        &mut image,
        4,
        9,
        &inode(true, 0o100644, 3, BLOCK as u64, 1, &huge_fork, 3),
    );
    be32(&mut image, 23 * BLOCK, BMBT_MAGIC_V5);
    be16(&mut image, 23 * BLOCK + 4, 0);
    be16(&mut image, 23 * BLOCK + 6, 0xffff);

    let xfs = Xfs::parse(&image).expect("parse image");
    let looping = xfs.inode(ino(4, 7)).expect("loop inode");
    assert!(looping.extents.is_empty());
    let too_deep = xfs.inode(ino(4, 8)).expect("deep inode");
    assert!(too_deep.extents.is_empty());
    let oversized = xfs.inode(ino(4, 9)).expect("oversized inode");
    assert!(oversized.extents.is_empty());
}

#[test]
fn btree_directory_entries() {
    let mut image = build_image(true);
    // sub: btree-format directory whose extent maps block 10, the existing
    // block-format directory data.
    let sub_fork = bmbt_root(true, 1, &[(0, 24)]);
    put_inode(
        &mut image,
        4,
        2,
        &inode(true, 0o040755, 3, BLOCK as u64, 1, &sub_fork, 4),
    );
    write_bmbt_leaf(&mut image, 24, true, &[extent(0, 10, 1, false)]);

    let xfs = Xfs::parse(&image).expect("parse image");
    let sub = xfs.by_path("sub").expect("sub");
    let inode = xfs.inode(sub.inode).expect("sub inode");
    assert!(inode.is_dir());
    let inner = xfs.by_path("sub/inner.bin").expect("inner.bin");
    assert_eq!(xfs.read_file(inner).as_deref(), Some(&b"inner\n"[..]));
}

// ---- secondary superblocks -------------------------------------------------

#[test]
fn secondary_superblocks() {
    let mut image = build_image(true);
    image.resize(2 * IMAGE_SIZE, 0);
    be32(&mut image, 88, 2); // agcount
    let second = IMAGE_SIZE;
    let primary: Vec<u8> = image[..264].to_vec();
    put(&mut image, second, &primary);
    let xfs = Xfs::parse(&image).expect("parse two AGs");
    assert_eq!(xfs.superblock_info().agcount, 2);
    let copies = xfs.ag_superblocks();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].as_ref().expect("primary").version, 5);
    assert_eq!(copies[1].as_ref().expect("secondary").version_name(), "v5");
    assert_eq!(
        copies[1].as_ref().expect("secondary").rootino,
        xfs.superblock_info().rootino
    );
}

// ---- extended attributes ---------------------------------------------------

/// An inode with a data fork padded to 8 bytes, then an attribute fork:
/// `di_forkoff` (byte 82) is the padded data size in 8-byte units from the
/// start of the literal area, `di_aformat` byte 83, `di_anextents` be16 at 80.
#[allow(clippy::too_many_arguments)]
fn inode_with_attr(
    v5: bool,
    mode: u16,
    format: u8,
    size: u64,
    nextents: u32,
    data_fork: &[u8],
    attr_fork: Option<&[u8]>,
    aformat: u8,
    anextents: u32,
    mtime: i32,
) -> Vec<u8> {
    let mut padded = (data_fork.len() + 7) & !7;
    if padded == 0 && attr_fork.is_some() {
        padded = 8;
    }
    let mut combined = data_fork.to_vec();
    combined.resize(padded, 0);
    if let Some(attr) = attr_fork {
        combined.extend_from_slice(attr);
    }
    let mut out = inode(v5, mode, format, size, nextents, &combined, mtime);
    if attr_fork.is_some() {
        out[82] = (padded / 8) as u8;
        out[83] = aformat;
        be16(&mut out, 80, anextents as u16);
    }
    out
}

/// Shortform attribute fork: totsize be16, count, pad, packed entries.
fn attr_shortform(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, value, flags) in entries {
        body.push(name.len() as u8);
        body.push(value.len() as u8);
        body.push(*flags);
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(value);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    out.push(entries.len() as u8);
    out.push(0);
    out.extend_from_slice(&body);
    out
}

/// One entry of a synthetic attribute leaf block.
struct LeafAttr<'a> {
    name: &'a str,
    flags: u8,
    local: Option<&'a [u8]>,
    remote: Option<(u32, u32)>, // logical value block, declared value length
}

/// Attribute leaf block at filesystem block `fsb`, names packed at the tail.
fn attr_leaf_block(v5: bool, owner: u64, fsb: usize, entries: &[LeafAttr<'_>]) -> Vec<u8> {
    let mut names = Vec::new();
    let mut offsets = Vec::new();
    for entry in entries {
        offsets.push(names.len());
        let mut record = Vec::new();
        if let Some(value) = entry.local {
            record.extend_from_slice(&(value.len() as u16).to_be_bytes());
            record.push(entry.name.len() as u8);
            record.extend_from_slice(entry.name.as_bytes());
            record.extend_from_slice(value);
        } else if let Some((valueblk, valuelen)) = entry.remote {
            record.extend_from_slice(&valueblk.to_be_bytes());
            record.extend_from_slice(&valuelen.to_be_bytes());
            record.push(entry.name.len() as u8);
            record.extend_from_slice(entry.name.as_bytes());
        }
        while record.len() % 4 != 0 {
            record.push(0);
        }
        names.extend_from_slice(&record);
    }
    let firstused = BLOCK - names.len();
    let header = if v5 { 80 } else { 32 };
    let mut out = vec![0u8; BLOCK];
    be16(&mut out, 8, if v5 { 0x3bee } else { 0xfbee });
    if v5 {
        be64(&mut out, 16, (fsb * (BLOCK / SECT)) as u64); // blkno, in 512B units
        put(&mut out, 32, &[0xAB; 16]);
        be64(&mut out, 48, owner);
        be16(&mut out, 56, entries.len() as u16);
        be16(&mut out, 58, names.len() as u16);
        be16(&mut out, 60, firstused as u16);
        be16(&mut out, 64, header as u16);
        be16(&mut out, 66, (firstused - header) as u16);
    } else {
        be16(&mut out, 12, entries.len() as u16);
        be16(&mut out, 14, names.len() as u16);
        be16(&mut out, 16, firstused as u16);
        be16(&mut out, 20, header as u16);
        be16(&mut out, 22, (firstused - header) as u16);
    }
    for (index, entry) in entries.iter().enumerate() {
        let at = header + index * 8;
        be32(&mut out, at, 0x1000 * (index as u32 + 1));
        be16(&mut out, at + 4, (firstused + offsets[index]) as u16);
        out[at + 6] = entry.flags;
    }
    put(&mut out, firstused, &names);
    out
}

/// Attribute node block at `fsb`, level 1, pointing at `children` logical blocks.
fn attr_node_block(v5: bool, owner: u64, fsb: usize, children: &[(u32, u32)]) -> Vec<u8> {
    let header = if v5 { 64 } else { 16 };
    let mut out = vec![0u8; BLOCK];
    be16(&mut out, 8, if v5 { 0x3ebe } else { 0xfebe });
    if v5 {
        be64(&mut out, 16, (fsb * (BLOCK / SECT)) as u64);
        put(&mut out, 32, &[0xAB; 16]);
        be64(&mut out, 48, owner);
        be16(&mut out, 56, children.len() as u16);
        be16(&mut out, 58, 1);
    } else {
        be16(&mut out, 12, children.len() as u16);
        be16(&mut out, 14, 1);
    }
    for (index, (hash, child)) in children.iter().enumerate() {
        be32(&mut out, header + index * 8, *hash);
        be32(&mut out, header + index * 8 + 4, *child);
    }
    out
}

/// Remote value blocks at consecutive filesystem blocks from `start_fsb`:
/// an `XARM` header per block on v5, bare bytes on v4.
fn write_remote_value(image: &mut [u8], start_fsb: usize, value: &[u8], v5: bool, owner: u64) {
    if v5 {
        let capacity = BLOCK - 56;
        for (index, chunk) in value.chunks(capacity).enumerate() {
            let base = (start_fsb + index) * BLOCK;
            be32(image, base, 0x5841_524d);
            be32(image, base + 4, (index * capacity) as u32);
            be32(image, base + 8, chunk.len() as u32);
            put(image, base + 16, &[0xAB; 16]);
            be64(image, base + 32, owner);
            be64(
                image,
                base + 40,
                ((start_fsb + index) * (BLOCK / SECT)) as u64,
            );
            put(image, base + 56, chunk);
        }
    } else {
        put(image, start_fsb * BLOCK, value);
    }
}

/// BMBT root for an attribute fork of `fork_len` bytes (keys, then pointers).
fn attr_bmbt_root(fork_len: usize, level: u16, pointers: &[(u64, u64)]) -> Vec<u8> {
    let maxrecs = (fork_len - 4) / 16;
    let mut out = vec![0u8; 4 + maxrecs * 16];
    be16(&mut out, 0, level);
    be16(&mut out, 2, pointers.len() as u16);
    for (index, (key, pointer)) in pointers.iter().enumerate() {
        be64(&mut out, 4 + index * 8, *key);
        be64(&mut out, 4 + maxrecs * 8 + index * 8, *pointer);
    }
    out
}

/// Base image with `file.txt` carrying shortform attributes.
fn shortform_attr_image(v5: bool, entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let mut image = build_image(v5);
    let attrs = attr_shortform(entries);
    let data = [extent(0, 8, 1, false), extent(1, 9, 1, false)].concat();
    let file = inode_with_attr(
        v5,
        0o100644,
        2,
        2 * BLOCK as u64,
        2,
        &data,
        Some(&attrs),
        1,
        0,
        1_700_001_000,
    );
    put_inode(&mut image, 4, 1, &file);
    image
}

/// Base image with `file.txt` carrying a leaf block at block 30 holding one
/// local and one remote (logical block 5, filesystem blocks 31..) attribute.
fn leaf_attr_image(v5: bool, declared_remote_len: u32, remote_value: &[u8]) -> Vec<u8> {
    let mut image = build_image(v5);
    let data = [extent(0, 8, 1, false), extent(1, 9, 1, false)].concat();
    let attr_extents = [extent(0, 30, 1, false), extent(5, 31, 2, false)].concat();
    let file = inode_with_attr(
        v5,
        0o100644,
        2,
        2 * BLOCK as u64,
        2,
        &data,
        Some(&attr_extents),
        2,
        2,
        1_700_001_100,
    );
    put_inode(&mut image, 4, 1, &file);
    let leaf = attr_leaf_block(
        v5,
        FILE_INO,
        30,
        &[
            LeafAttr {
                name: "comment",
                flags: XATTR_LOCAL,
                local: Some(b"local value"),
                remote: None,
            },
            LeafAttr {
                name: "blob",
                flags: 0,
                local: None,
                remote: Some((5, declared_remote_len)),
            },
        ],
    );
    put(&mut image, 30 * BLOCK, &leaf);
    write_remote_value(&mut image, 31, remote_value, v5, FILE_INO);
    image
}

#[test]
fn shortform_xattrs() {
    for v5 in [true, false] {
        let mut image = shortform_attr_image(
            v5,
            &[
                ("comment", b"hello attr", 0),
                ("token", b"secret", XATTR_ROOT),
            ],
        );
        // A directory goes through the same attribute fork code path.
        let sub_attrs = attr_shortform(&[("desc", b"directory", 0)]);
        let sub = inode_with_attr(
            v5,
            0o040755,
            2,
            BLOCK as u64,
            1,
            &extent(0, 10, 1, false),
            Some(&sub_attrs),
            1,
            0,
            1_700_001_050,
        );
        put_inode(&mut image, 4, 2, &sub);

        let xfs = Xfs::parse(&image).expect("parse image");
        let file = xfs.by_path("file.txt").expect("file.txt");
        assert_eq!(file.xattrs.len(), 2);
        assert_eq!(file.xattrs[0].name, "comment");
        assert_eq!(file.xattrs[0].value, b"hello attr");
        assert_eq!(file.xattrs[0].flags, 0);
        assert_eq!(file.xattrs[0].namespace(), "user");
        assert_eq!(file.xattrs[1].name, "token");
        assert_eq!(file.xattrs[1].value, b"secret");
        assert_eq!(file.xattrs[1].flags, XATTR_ROOT);
        assert_eq!(file.xattrs[1].namespace(), "trusted");
        assert_eq!(xfs.xattrs(file), file.xattrs);
        assert_eq!(xfs.inode(FILE_INO).expect("inode").xattrs, file.xattrs);
        // The data fork still reads through the shortened literal area.
        assert_eq!(xfs.read_file(file).expect("data").len(), 2 * BLOCK);

        let sub = xfs.by_path("sub").expect("sub");
        assert_eq!(sub.xattrs.len(), 1);
        assert_eq!(sub.xattrs[0].name, "desc");
        assert_eq!(sub.xattrs[0].value, b"directory");
        assert!(xfs.by_path("sub/inner.bin").is_some());
    }
}

#[test]
fn leaf_xattrs_with_remote_values() {
    let remote_value: Vec<u8> = (0..5000u32).map(|index| (index % 251) as u8).collect();
    for v5 in [true, false] {
        let image = leaf_attr_image(v5, remote_value.len() as u32, &remote_value);
        let xfs = Xfs::parse(&image).expect("parse image");
        let file = xfs.by_path("file.txt").expect("file.txt");
        assert_eq!(file.xattrs.len(), 2, "v5={v5}");
        assert_eq!(file.xattrs[0].name, "comment");
        assert_eq!(file.xattrs[0].value, b"local value");
        assert_eq!(file.xattrs[0].flags, XATTR_LOCAL);
        assert_eq!(file.xattrs[1].name, "blob");
        assert_eq!(file.xattrs[1].flags, 0);
        assert_eq!(file.xattrs[1].value, remote_value);
    }
}

#[test]
fn node_xattrs_btree_fork() {
    let mut image = build_image(true);
    let data = [extent(0, 8, 1, false), extent(1, 9, 1, false)].concat();
    // v5 literal area is 80 bytes; the data fork takes 32, leaving 48.
    let root = attr_bmbt_root(48, 1, &[(0, 40)]);
    let file = inode_with_attr(
        true,
        0o100644,
        2,
        2 * BLOCK as u64,
        2,
        &data,
        Some(&root),
        3,
        3,
        1_700_001_200,
    );
    put_inode(&mut image, 4, 1, &file);
    write_bmbt_leaf(
        &mut image,
        40,
        true,
        &[
            extent(0, 41, 1, false),
            extent(1, 42, 1, false),
            extent(2, 43, 1, false),
        ],
    );
    put(
        &mut image,
        41 * BLOCK,
        &attr_node_block(true, FILE_INO, 41, &[(0x1000, 1), (0x2000, 2)]),
    );
    put(
        &mut image,
        42 * BLOCK,
        &attr_leaf_block(
            true,
            FILE_INO,
            42,
            &[LeafAttr {
                name: "comment",
                flags: XATTR_LOCAL,
                local: Some(b"node local"),
                remote: None,
            }],
        ),
    );
    put(
        &mut image,
        43 * BLOCK,
        &attr_leaf_block(
            true,
            FILE_INO,
            43,
            &[LeafAttr {
                name: "token",
                flags: XATTR_LOCAL | XATTR_ROOT,
                local: Some(b"root secret"),
                remote: None,
            }],
        ),
    );

    let xfs = Xfs::parse(&image).expect("parse image");
    let file = xfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.xattrs.len(), 2);
    assert_eq!(file.xattrs[0].name, "comment");
    assert_eq!(file.xattrs[0].value, b"node local");
    assert_eq!(file.xattrs[1].name, "token");
    assert_eq!(file.xattrs[1].value, b"root secret");
    assert_eq!(file.xattrs[1].flags, XATTR_LOCAL | XATTR_ROOT);
    assert_eq!(file.xattrs[1].namespace(), "trusted");
}

#[test]
fn no_xattrs() {
    let image = build_image(true);
    let xfs = Xfs::parse(&image).expect("parse image");
    for entry in xfs.entries() {
        assert!(entry.xattrs.is_empty(), "{}", entry.path);
        assert!(xfs.xattrs(&entry).is_empty(), "{}", entry.path);
    }
    assert!(xfs.inode(FILE_INO).expect("inode").xattrs.is_empty());
}

#[test]
fn hostile_attr_forks_are_rejected() {
    // A forkoff past the end of the literal area rejects the whole inode,
    // as it always has for the data fork.
    let mut image = build_image(true);
    image[4 * BLOCK + INODE + 82] = 0xff;
    let xfs = Xfs::parse(&image).expect("parse image");
    assert!(xfs.inode(FILE_INO).is_none());
    assert!(xfs.by_path("file.txt").expect("file.txt").xattrs.is_empty());

    // A leaf count that runs the entry array off the block loses the leaf,
    // but the inode and its data fork still parse.
    let mut image = leaf_attr_image(true, 3, b"abc");
    be16(&mut image, 30 * BLOCK + 56, 0xffff);
    let xfs = Xfs::parse(&image).expect("parse image");
    assert!(xfs.inode(FILE_INO).is_some());
    assert!(xfs.by_path("file.txt").expect("file.txt").xattrs.is_empty());

    // A remote value longer than any XFS value may be is dropped; the
    // local entry in the same leaf survives.
    let image = leaf_attr_image(true, 0x20_0000, b"abc");
    let xfs = Xfs::parse(&image).expect("parse image");
    let file = xfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.xattrs.len(), 1);
    assert_eq!(file.xattrs[0].name, "comment");

    // A remote block outside the attribute fork extent map is dropped.
    let mut image = leaf_attr_image(true, 3, b"abc");
    // The remote record is the second name struct at the tail of block 30:
    // local record is 24 bytes, names start at BLOCK - 24 - 16.
    be32(&mut image, 30 * BLOCK + BLOCK - 16, 99);
    let xfs = Xfs::parse(&image).expect("parse image");
    let file = xfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.xattrs.len(), 1);
    assert_eq!(file.xattrs[0].name, "comment");

    // A shortform entry whose name overruns the shortform total is dropped.
    let mut image = shortform_attr_image(true, &[("comment", b"value", 0)]);
    // First entry namelen, past the 4-byte header at the attr fork start
    // (core 176 + data fork 32) of file.txt's inode.
    image[4 * BLOCK + INODE + 176 + 32 + 4] = 250;
    let xfs = Xfs::parse(&image).expect("parse image");
    assert!(xfs.by_path("file.txt").expect("file.txt").xattrs.is_empty());
}
