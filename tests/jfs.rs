//! JFS reader tests over a hand-built image.

use hexcraft::jfs::{Jfs, JfsError};

const BLOCK: usize = 4096;
const BLOCKS: usize = 64;
const IMAGE_SIZE: usize = BLOCK * BLOCKS;

// Fixed aggregate layout: superblock, inode map, inode table, replicated
// superblock, then inode map pages and the fileset inode extent.
const SB1: usize = 0x8000;
const SB2: usize = 0xF000;
const AIT: usize = 0xB000;
const IMAP_INODE: usize = AIT + 2 * BLOCK;
const IMAP_CONTROL: usize = 20 * BLOCK;
const IMAP_IAG: usize = 21 * BLOCK;
const INODE_EXTENT: usize = 22 * BLOCK;
const SUB_PAGE: usize = 26 * BLOCK;
const INNER_DATA: usize = 27 * BLOCK;
const FILE_DATA0: usize = 30 * BLOCK;
const FILE_DATA1: usize = 31 * BLOCK;
const LONG_DATA: usize = 32 * BLOCK;
const XT_PAGE: usize = 33 * BLOCK;
const BIG_DATA0: usize = 34 * BLOCK;
const BIG_DATA1: usize = 35 * BLOCK;

const ROOT_INO: u32 = 2;
const FILE_INO: u32 = 4;
const SUB_INO: u32 = 5;
const INLINE_INO: u32 = 6;
const INNER_INO: u32 = 7;
const LONG_INO: u32 = 8;
const BIG_INO: u32 = 9;

const STAMP: u32 = 0x1234_5678;
const JFS_LINUX: u32 = 0x1000_0000;
const JFS_DIR_INDEX: u32 = 0x0020_0000;

const INLINE_DATA: &[u8] = b"inline contents\n";
const LONG_NAME: &str = "a-very-long-file-name.txt";

// ---- image builders -------------------------------------------------------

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

/// A `pxd_t`: 24-bit length and 40-bit address in filesystem blocks.
fn pxd(target: &mut [u8], at: usize, address: u64, length: u32) {
    le32(
        target,
        at,
        ((address >> 32) as u32) << 24 | (length & 0x00ff_ffff),
    );
    le32(target, at + 4, address as u32);
}

/// An `xad_t`: logical offset, extent descriptor and flags.
fn xad(target: &mut [u8], at: usize, logical: u64, address: u64, length: u32) {
    target[at + 3] = (logical >> 32) as u8;
    le32(target, at + 4, logical as u32);
    pxd(target, at + 8, address, length);
}

fn write_superblock(image: &mut [u8], at: usize, flags: u32) {
    put(image, at, b"JFS1");
    le32(image, at + 4, 2); // version
    le64(image, at + 8, (IMAGE_SIZE / 512) as u64); // s_size, 512-byte units
    le32(image, at + 16, BLOCK as u32);
    le16(image, at + 20, 12); // l2bsize
    le16(image, at + 22, 3); // l2bfactor
    le32(image, at + 24, 512); // pbsize
    le16(image, at + 28, 9); // l2pbsize
    le32(image, at + 32, 8); // agsize
    le32(image, at + 36, flags);
    le32(image, at + 40, 0); // FM_CLEAN
    le32(image, at + 44, 0); // no compression
    pxd(image, at + 48, 11, 4); // secondary AIT
    pxd(image, at + 56, 9, 2); // secondary AIM
    le32(image, at + 64, 0); // log device
    le32(image, at + 68, 0); // log serial
    pxd(image, at + 72, 40, 1); // inline log
    pxd(image, at + 80, 44, 1); // fsck workspace
    le32(image, at + 88, 1_700_000_000); // s_time.tv_sec
    le32(image, at + 92, 123); // s_time.tv_nsec
    le32(image, at + 96, 4); // fsck log length
    image[at + 100] = 1; // most recent fsck log
    put(image, at + 101, b"JFS-TEST\0\0\0"); // s_fpack, 11 bytes
    le64(image, at + 112, 123_456); // s_xsize
    pxd(image, at + 120, 50, 2); // s_xfsckpxd
    pxd(image, at + 128, 52, 3); // s_xlogpxd
    put(image, at + 136, &[0x11; 16]); // uuid
    put(image, at + 152, b"HexCraft JFS\0\0\0\0"); // label, 16 bytes
    put(image, at + 168, &[0x22; 16]); // log uuid
}

fn inode_offset(ino: u32) -> usize {
    INODE_EXTENT + (ino as usize >> 3) * BLOCK + (ino as usize & 7) * 512
}

#[allow(clippy::too_many_arguments)]
fn write_inode_at(
    image: &mut [u8],
    at: usize,
    ino: u32,
    mode: u32,
    nlink: u32,
    size: u64,
    nblocks: u64,
    root: &[u8],
    inline: &[u8],
) {
    le32(image, at, STAMP);
    le32(image, at + 4, 16); // fileset
    le32(image, at + 8, ino);
    le32(image, at + 12, 1); // generation
    pxd(image, at + 16, 22, 4); // inode extent descriptor
    le64(image, at + 24, size);
    le64(image, at + 32, nblocks);
    le32(image, at + 40, nlink);
    le32(image, at + 44, 1000); // uid
    le32(image, at + 48, 1000); // gid
    le32(image, at + 52, mode);
    le32(image, at + 56, 1_600_000_000); // atime
    le32(image, at + 60, 111);
    le32(image, at + 64, 1_500_000_000); // ctime
    le32(image, at + 68, 222);
    le32(image, at + 72, 1_700_000_000); // mtime
    le32(image, at + 76, 333);
    le32(image, at + 80, 1_400_000_000); // otime
    le32(image, at + 84, 444);
    le32(image, at + 120, 2); // next directory index
    put(image, at + 224, root);
    put(image, at + 256, inline);
}

#[allow(clippy::too_many_arguments)]
fn write_inode(
    image: &mut [u8],
    ino: u32,
    mode: u32,
    nlink: u32,
    size: u64,
    nblocks: u64,
    root: &[u8],
    inline: &[u8],
) {
    write_inode_at(
        image,
        inode_offset(ino),
        ino,
        mode,
        nlink,
        size,
        nblocks,
        root,
        inline,
    );
}

/// An xtree root or page: header, then `xad` entries from slot 2.
fn xtree_page(entries: &[(u64, u64, u32)], internal: bool, size: usize) -> Vec<u8> {
    let mut page = vec![0u8; size];
    page[16] = 0x80 | 0x01 | if internal { 0x04 } else { 0x02 };
    le16(&mut page, 18, (2 + entries.len()) as u16);
    le16(&mut page, 20, (size / 16) as u16);
    for (index, (logical, address, length)) in entries.iter().enumerate() {
        xad(&mut page, (2 + index) * 16, *logical, *address, *length);
    }
    page
}

fn write_ldtentry(
    page: &mut [u8],
    name: &str,
    ino: u32,
    indexed: bool,
    next_slot: &mut usize,
) -> usize {
    let head_slot = *next_slot;
    *next_slot += 1;
    let at = head_slot * 32;
    let units: Vec<u16> = name.encode_utf16().take(255).collect();
    let namlen = units.len();
    le32(page, at, ino);
    page[at + 5] = namlen as u8;
    let head = if indexed { 11 } else { 13 };
    for (index, unit) in units.iter().take(head).enumerate() {
        let unit = unit.to_le_bytes();
        page[at + 6 + 2 * index] = unit[0];
        page[at + 6 + 2 * index + 1] = unit[1];
    }
    if indexed {
        le32(page, at + 28, 2); // dir_table index
    }
    let mut consumed = head.min(namlen);
    let mut next_at = at + 4;
    while consumed < namlen {
        let slot = *next_slot;
        *next_slot += 1;
        page[next_at] = slot as i8 as u8;
        let base = slot * 32;
        let take = (namlen - consumed).min(15);
        page[base + 1] = take as i8 as u8;
        for index in 0..take {
            let unit = units[consumed + index].to_le_bytes();
            page[base + 2 + 2 * index] = unit[0];
            page[base + 2 + 2 * index + 1] = unit[1];
        }
        consumed += take;
        next_at = base;
    }
    page[next_at] = 0xff; // end of the slot chain
    head_slot
}

fn dtroot_leaf(entries: &[(&str, u32)], indexed: bool) -> Vec<u8> {
    let mut root = vec![0u8; 288];
    root[16] = 0x80 | 0x01 | 0x02; // DXD_INDEX | BT_ROOT | BT_LEAF
    le32(&mut root, 20, ROOT_INO); // parent
    let mut next_slot = 1usize;
    let mut stbl = [0u8; 8];
    for (index, (name, ino)) in entries.iter().enumerate() {
        stbl[index] = write_ldtentry(&mut root, name, *ino, indexed, &mut next_slot) as u8;
    }
    root[17] = entries.len() as u8;
    root[18] = (9 - next_slot) as u8; // freecnt
    root[19] = next_slot as u8; // freelist
    root[24..32].copy_from_slice(&stbl);
    root
}

fn dtroot_internal(child: u64) -> Vec<u8> {
    let mut root = vec![0u8; 288];
    root[16] = 0x80 | 0x01 | 0x04; // DXD_INDEX | BT_ROOT | BT_INTERNAL
    root[17] = 1; // nextindex
    root[18] = 8; // freecnt
    root[19] = 2; // freelist
    le32(&mut root, 20, ROOT_INO); // parent
    root[24] = 1; // stbl[0] -> slot 1
    pxd(&mut root, 32, child, 1); // idtentry child extent
    root[32 + 8] = 0xff; // next = -1
    root
}

fn dtpage_leaf(entries: &[(&str, u32)], indexed: bool, self_addr: u64) -> Vec<u8> {
    let mut page = vec![0u8; BLOCK];
    page[16] = 0x02 | 0x10 | 0x20; // BT_LEAF, leftmost and rightmost
    page[20] = 128; // maxslot
    page[21] = 127; // stblindex
    pxd(&mut page, 24, self_addr, 1); // self
    let mut next_slot = 1usize;
    let mut stbl = Vec::new();
    for (name, ino) in entries {
        stbl.push(write_ldtentry(&mut page, name, *ino, indexed, &mut next_slot) as u8);
    }
    page[17] = entries.len() as u8;
    page[18] = (128 - next_slot - 1) as u8; // freecnt
    page[19] = next_slot as u8; // freelist
    for (index, slot) in stbl.iter().enumerate() {
        page[127 * 32 + index] = *slot;
    }
    page
}

fn write_dinomap(image: &mut [u8]) {
    let at = IMAP_CONTROL;
    le32(image, at, 0xffff_ffff); // free iag list
    le32(image, at + 4, 1); // next iag
    le32(image, at + 8, 32); // backed inodes
    le32(image, at + 12, 4096 - 7); // free inodes
    le32(image, at + 16, 4); // blocks per inode extent
    le32(image, at + 20, 2); // l2 of the above
    le32(image, at + 28, 128); // max AG
    le32(image, at + 2048, 0xffff_ffff); // AG 0 free inode list
    le32(image, at + 2052, 0xffff_ffff); // AG 0 free extent list
    le32(image, at + 2056, 32); // AG 0 backed inodes
    le32(image, at + 2060, 4096 - 7); // AG 0 free inodes
}

fn write_iag(image: &mut [u8]) {
    let at = IMAP_IAG;
    le64(image, at, 0); // AG start block
    le32(image, at + 8, 0); // iag number
    le32(image, at + 12, 0xffff_ffff); // inode free list
    le32(image, at + 16, 0xffff_ffff);
    le32(image, at + 20, 0xffff_ffff); // extent free list
    le32(image, at + 24, 0xffff_ffff);
    le32(image, at + 28, 0xffff_ffff);
    le32(image, at + 64, 4096 - 7); // free inodes
    le32(image, at + 68, 127); // free extents
    let mut mask = 0u32;
    for ino in [
        ROOT_INO, FILE_INO, SUB_INO, INLINE_INO, INNER_INO, LONG_INO, BIG_INO,
    ] {
        mask |= 1 << (31 - ino);
    }
    le32(image, at + 2048, mask); // wmap[0]
    le32(image, at + 2560, mask); // pmap[0]
    pxd(image, at + 3072, 22, 4); // inoext[0]
}

fn build_image(indexed: bool) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];
    let flags = JFS_LINUX | if indexed { JFS_DIR_INDEX } else { 0 };
    write_superblock(&mut image, SB1, flags);
    write_superblock(&mut image, SB2, flags);

    // Fileset inode map inode at the fixed aggregate inode table: its data
    // holds the dinomap control page (logical block 0) and IAG 0 (block 1).
    let imap_root = xtree_page(&[(0, 20, 2)], false, 288);
    write_inode_at(
        &mut image,
        IMAP_INODE,
        16,
        0o100600,
        1,
        (2 * BLOCK) as u64,
        2,
        &imap_root,
        &[],
    );
    write_dinomap(&mut image);
    write_iag(&mut image);

    // Root directory, inline dtree: dot, dotdot, a file, an inline file and
    // a subdirectory.
    let dir_size = if indexed { 1 } else { 256 };
    let root_dir = dtroot_leaf(
        &[
            (".", ROOT_INO),
            ("..", ROOT_INO),
            ("file.txt", FILE_INO),
            ("inline.txt", INLINE_INO),
            ("sub", SUB_INO),
        ],
        indexed,
    );
    write_inode(
        &mut image,
        ROOT_INO,
        0o040755,
        3,
        dir_size,
        0,
        &root_dir,
        &[],
    );

    // file.txt: two extents with a hole in the middle.
    let file_root = xtree_page(&[(0, 30, 1), (2, 31, 1)], false, 288);
    write_inode(
        &mut image,
        FILE_INO,
        0o100644,
        2,
        (3 * BLOCK) as u64,
        2,
        &file_root,
        &[],
    );
    put(&mut image, FILE_DATA0, b"first block\n");
    put(&mut image, FILE_DATA1, b"third block\n");

    // sub: root dtree is internal and points at one leaf page.
    let sub_root = dtroot_internal((SUB_PAGE / BLOCK) as u64);
    write_inode(
        &mut image,
        SUB_INO,
        0o040755,
        2,
        dir_size,
        0,
        &sub_root,
        &[],
    );
    let sub_page = dtpage_leaf(
        &[
            ("inner.txt", INNER_INO),
            (LONG_NAME, LONG_INO),
            ("big.bin", BIG_INO),
        ],
        indexed,
        (SUB_PAGE / BLOCK) as u64,
    );
    put(&mut image, SUB_PAGE, &sub_page);

    // inline.txt: data in the inode, empty xtree.
    let inline_root = xtree_page(&[], false, 288);
    write_inode(
        &mut image,
        INLINE_INO,
        0o100644,
        1,
        INLINE_DATA.len() as u64,
        0,
        &inline_root,
        INLINE_DATA,
    );

    // sub/inner.txt: one data extent.
    let inner_root = xtree_page(&[(0, 27, 1)], false, 288);
    write_inode(&mut image, INNER_INO, 0o100644, 1, 6, 1, &inner_root, &[]);
    put(&mut image, INNER_DATA, b"inner\n");

    // sub/a-very-long-file-name.txt: reached through a continuation slot.
    let long_root = xtree_page(&[(0, 32, 1)], false, 288);
    write_inode(&mut image, LONG_INO, 0o100644, 1, 15, 1, &long_root, &[]);
    put(&mut image, LONG_DATA, b"long name file\n");

    // sub/big.bin: xtree root is internal, the extents live in a leaf page.
    let big_root = xtree_page(&[(0, 33, 1)], true, 288);
    write_inode(
        &mut image,
        BIG_INO,
        0o100644,
        1,
        (2 * BLOCK) as u64,
        2,
        &big_root,
        &[],
    );
    let big_page = xtree_page(&[(0, 34, 1), (1, 35, 1)], false, BLOCK);
    put(&mut image, XT_PAGE, &big_page);
    put(&mut image, BIG_DATA0, b"big one\n");
    put(&mut image, BIG_DATA1, b"big two\n");

    image
}

// ---- tests ----------------------------------------------------------------

#[test]
fn volume_info() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");
    let volume = jfs.volume_info();
    assert_eq!(volume.version, 2);
    assert_eq!(volume.block_size, BLOCK as u32);
    assert_eq!(volume.l2bsize, 12);
    assert_eq!(volume.l2bfactor, 3);
    assert_eq!(volume.physical_block_size, 512);
    assert_eq!(volume.l2pbsize, 9);
    assert_eq!(volume.aggregate_size, (IMAGE_SIZE / 512) as u64);
    assert_eq!(volume.aggregate_blocks(), BLOCKS as u64);
    assert_eq!(volume.aggregate_bytes(), IMAGE_SIZE as u64);
    assert_eq!(volume.allocation_group_size, 8);
    assert_eq!(volume.flags & JFS_DIR_INDEX, JFS_DIR_INDEX);
    assert_eq!(volume.state, 0);
    assert!(volume.is_clean());
    assert_eq!(volume.compress, 0);
    assert_eq!(volume.aim2.address, 9);
    assert_eq!(volume.aim2.length, 2);
    assert_eq!(volume.ait2.address, 11);
    assert_eq!(volume.ait2.length, 4);
    assert_eq!(volume.log_extent.address, 40);
    assert_eq!(volume.fsck_extent.address, 44);
    assert_eq!(volume.time.secs, 1_700_000_000);
    assert_eq!(volume.time.nsecs, 123);
    assert_eq!(volume.fsck_log_length, 4);
    assert_eq!(volume.fsck_log, 1);
    assert_eq!(volume.fpack, "JFS-TEST");
    assert_eq!(volume.uuid, [0x11; 16]);
    assert_eq!(volume.log_uuid, [0x22; 16]);
    assert_eq!(volume.label, "HexCraft JFS");
    assert_eq!(volume.extend_size, 123_456);
    assert_eq!(volume.extend_fsck_extent.address, 50);
    assert_eq!(volume.extend_fsck_extent.length, 2);
    assert_eq!(volume.extend_log_extent.address, 52);
    assert_eq!(volume.extend_log_extent.length, 3);
    assert_eq!(volume.root_inode, ROOT_INO);
    assert_eq!(volume.block_map_inode, 2);
    assert_eq!(volume.inode_map_inode, 16);
    assert_eq!(volume.offset, SB1);
}

#[test]
fn inode_map_and_iag() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");
    let map = jfs.inode_map().expect("inode map");
    assert_eq!(map.free_iag, 0xffff_ffff);
    assert_eq!(map.next_iag, 1);
    assert_eq!(map.inodes, 32);
    assert_eq!(map.free_inodes, 4096 - 7);
    assert_eq!(map.blocks_per_extent, 4);
    assert_eq!(map.l2_blocks_per_extent, 2);
    assert_eq!(map.max_ag, 128);

    let iag = jfs.iag(0).expect("IAG 0");
    assert_eq!(iag.iagnum, 0);
    assert_eq!(iag.agstart, 0);
    assert_eq!(iag.free_inodes, 4096 - 7);
    assert_eq!(iag.free_extents, 127);
    assert_eq!(iag.inode_extents.len(), 128);
    assert_eq!(iag.inode_extents[0].address, 22);
    assert_eq!(iag.inode_extents[0].length, 4);
    assert_eq!(iag.inode_extents[1].length, 0);
    assert!(iag.is_allocated(ROOT_INO));
    assert!(iag.is_allocated(FILE_INO));
    assert!(iag.is_allocated(BIG_INO));
    assert!(!iag.is_allocated(3));
    assert!(!iag.is_allocated(31));
    assert!(jfs.iag(1).is_none()); // IAG 1 is not mapped
}

#[test]
fn directory_tree() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");
    let mut paths: Vec<String> = jfs.entries().into_iter().map(|entry| entry.path).collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "file.txt",
            "inline.txt",
            "sub",
            "sub/a-very-long-file-name.txt",
            "sub/big.bin",
            "sub/inner.txt",
        ]
    );

    let file = jfs.by_path("file.txt").expect("file.txt");
    assert_eq!(file.name, "file.txt");
    assert_eq!(file.inode, FILE_INO);
    assert!(!file.is_dir);
    assert_eq!(file.size, (3 * BLOCK) as u64);
    assert_eq!(file.atime.secs, 1_600_000_000);
    assert_eq!(file.atime.nsecs, 111);
    assert_eq!(file.ctime.secs, 1_500_000_000);
    assert_eq!(file.mtime.secs, 1_700_000_000);
    assert_eq!(file.mtime.nsecs, 333);
    assert_eq!(file.otime.secs, 1_400_000_000);

    let sub = jfs.by_path("/sub").expect("sub");
    assert!(sub.is_dir);
    assert_eq!(sub.inode, SUB_INO);
    assert_eq!(sub.size, 1);

    let long = jfs
        .by_path("sub/a-very-long-file-name.txt")
        .expect("long name");
    assert_eq!(long.inode, LONG_INO);
    assert_eq!(long.name, LONG_NAME);
}

#[test]
fn read_file_contents() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");

    let file = jfs.by_path("file.txt").expect("file.txt");
    let data = jfs.read_file(file).expect("file data");
    assert_eq!(data.len(), 3 * BLOCK);
    assert_eq!(&data[..12], b"first block\n");
    assert!(data[BLOCK..2 * BLOCK].iter().all(|&byte| byte == 0));
    assert_eq!(&data[2 * BLOCK..2 * BLOCK + 12], b"third block\n");

    let inline = jfs.by_path("inline.txt").expect("inline.txt");
    assert_eq!(jfs.read_file(inline).as_deref(), Some(INLINE_DATA));

    let inner = jfs.by_path("sub/inner.txt").expect("inner.txt");
    assert_eq!(jfs.read_file(inner).as_deref(), Some(&b"inner\n"[..]));

    let long = jfs
        .by_path("sub/a-very-long-file-name.txt")
        .expect("long name");
    assert_eq!(
        jfs.read_file(long).as_deref(),
        Some(&b"long name file\n"[..])
    );

    // The xtree root of big.bin is internal.
    let big = jfs.by_path("sub/big.bin").expect("big.bin");
    let data = jfs.read_file(big).expect("big data");
    assert_eq!(&data[..8], b"big one\n");
    assert_eq!(&data[BLOCK..BLOCK + 8], b"big two\n");

    // Directories have no file data.
    let sub = jfs.by_path("sub").expect("sub");
    assert!(jfs.read_file(sub).is_none());
}

#[test]
fn inode_access() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");

    let inode = jfs.inode(FILE_INO).expect("file inode");
    assert_eq!(inode.ino, FILE_INO);
    assert_eq!(inode.inostamp, STAMP);
    assert_eq!(inode.fileset, 16);
    assert_eq!(inode.nlink, 2);
    assert_eq!(inode.uid, 1000);
    assert_eq!(inode.gid, 1000);
    assert!(inode.is_file());
    assert!(!inode.is_dir());
    assert_eq!(inode.file_type_name(), "file");
    assert_eq!(inode.extents.len(), 2);
    assert_eq!(inode.extents[0].logical, 0);
    assert_eq!(inode.extents[0].address, 30);
    assert_eq!(inode.extents[1].logical, 2);
    assert_eq!(inode.extents[1].address, 31);

    let root = jfs.inode(ROOT_INO).expect("root inode");
    assert!(root.is_dir());
    assert_eq!(root.file_type_name(), "directory");

    // Inode 3 is not allocated: its slot is all zeroes.
    assert!(jfs.inode(3).is_none());
    // Inodes beyond the inode extent are not described by the IAG.
    assert!(jfs.inode(32).is_none());
}

#[test]
fn legacy_directory_format() {
    let image = build_image(false);
    let jfs = Jfs::parse(&image).expect("parse image");
    assert_eq!(jfs.volume_info().flags & JFS_DIR_INDEX, 0);
    let long = jfs
        .by_path("sub/a-very-long-file-name.txt")
        .expect("long name");
    assert_eq!(long.inode, LONG_INO);
    assert_eq!(
        jfs.read_file(long).as_deref(),
        Some(&b"long name file\n"[..])
    );
    let sub = jfs.by_path("sub").expect("sub");
    assert_eq!(sub.size, 256);
}

#[test]
fn secondary_superblock() {
    let mut image = build_image(true);
    image[SB1] = b'X';
    let jfs = Jfs::parse(&image).expect("secondary superblock");
    assert_eq!(jfs.volume_info().offset, SB2);
    assert!(!jfs.entries().is_empty());
}

#[test]
fn trailing_superblock() {
    let mut image = build_image(true);
    image[SB1] = b'X';
    image[SB2..SB2 + 184].fill(0);
    let last = (BLOCKS - 1) * BLOCK;
    write_superblock(&mut image, last, JFS_LINUX | JFS_DIR_INDEX);
    let jfs = Jfs::parse(&image).expect("trailing superblock");
    assert_eq!(jfs.volume_info().offset, last);
}

#[test]
fn bad_magic() {
    let mut image = build_image(true);
    image[SB1] = b'X';
    image[SB2] = b'X';
    assert!(matches!(Jfs::parse(&image), Err(JfsError::BadMagic)));
}

#[test]
fn truncated_image() {
    let image = build_image(true);
    assert!(matches!(Jfs::parse(&[]), Err(JfsError::TooShort)));
    assert!(matches!(
        Jfs::parse(&image[..SB1 + 100]),
        Err(JfsError::TooShort)
    ));

    // The superblock and the inode table inode fit, but its data pages do
    // not: the tree is simply empty.
    let jfs = Jfs::parse(&image[..IMAP_CONTROL]).expect("truncated after superblock");
    assert!(jfs.inode_map().is_none());
    assert!(jfs.entries().is_empty());
    assert!(jfs.by_path("file.txt").is_none());
}

#[test]
fn extent_beyond_image() {
    // First extent of file.txt points past the end of the image.
    let mut image = build_image(true);
    let addr2 = inode_offset(FILE_INO) + 224 + 2 * 16 + 12;
    le32(&mut image, addr2, 0xffff_fff0);
    let jfs = Jfs::parse(&image).expect("parse image");
    let file = jfs.by_path("file.txt").expect("file.txt");
    assert!(jfs.read_file(file).is_none());

    // A 24-bit length reaching past the image is rejected too.
    let mut image = build_image(true);
    let len_addr = inode_offset(FILE_INO) + 224 + 2 * 16 + 8;
    le32(&mut image, len_addr, 0x00ff_ffff);
    let jfs = Jfs::parse(&image).expect("parse image");
    let file = jfs.by_path("file.txt").expect("file.txt");
    assert!(jfs.read_file(file).is_none());

    // An inode extent address beyond the image leaves the tree empty.
    let mut image = build_image(true);
    let inoext = IMAP_IAG + 3072 + 4;
    le32(&mut image, inoext, 0xffff_fff0);
    let jfs = Jfs::parse(&image).expect("parse image");
    assert!(jfs.entries().is_empty());
    assert!(jfs.inode(ROOT_INO).is_none());
}

#[test]
fn hostile_mutations_do_not_panic() {
    let base = build_image(true);
    let root = inode_offset(ROOT_INO);
    let file = inode_offset(FILE_INO);
    let positions = [
        SB1 + 8,           // aggregate size
        SB1 + 16,          // block size
        SB1 + 20,          // l2bsize
        SB1 + 22,          // l2bfactor
        SB1 + 32,          // agsize
        SB1 + 40,          // state
        IMAP_CONTROL + 4,  // next IAG
        IMAP_CONTROL + 16, // blocks per extent
        IMAP_IAG + 3072,   // inode extent address
        IMAP_IAG + 3076,
        root,                 // inode number
        root + 24,            // size
        root + 52,            // mode
        root + 224 + 16,      // dtree flag
        root + 224 + 17,      // dtree nextindex
        root + 224 + 24,      // dtree stbl
        file + 24,            // size
        file + 224 + 32 + 8,  // first extent length/address high
        file + 224 + 32 + 12, // first extent address low
    ];
    for at in positions {
        for value in [0x00u8, 0x7f, 0x80, 0xff] {
            let mut image = base.clone();
            image[at] = value;
            if let Ok(jfs) = Jfs::parse(&image) {
                for entry in jfs.entries() {
                    if entry.size <= 8192 {
                        let _ = jfs.read_file(&entry);
                    }
                }
            }
        }
    }
}

/// Clear the persistent allocation bit of one inode in IAG 0.
fn free_inode_bit(image: &mut [u8], ino: u32) {
    let at = IMAP_IAG + 2560 + (ino as usize >> 5) * 4;
    let mut word = u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    word &= !(1 << (31 - (ino & 31)));
    le32(image, at, word);
}

#[test]
fn exposes_extents_and_ranges() {
    let image = build_image(true);
    let jfs = Jfs::parse(&image).expect("parse image");

    let file = jfs.by_path("file.txt").expect("file.txt");
    let extents = jfs.extents(file);
    assert_eq!(extents.len(), 2);
    assert_eq!(extents[0].logical, 0);
    assert_eq!(extents[0].address, 30);
    assert_eq!(extents[1].logical, 2);
    assert_eq!(extents[1].address, 31);

    // The hole between the two extents reads as zeros.
    let data = jfs
        .read_range(file, BLOCK as u64 + 10, 100)
        .expect("range in a hole");
    assert_eq!(data, vec![0u8; 100]);
    let data = jfs.read_range(file, 2 * BLOCK as u64, 20).expect("range");
    assert_eq!(&data[..12], b"third block\n");
    assert!(data[12..].iter().all(|&byte| byte == 0));

    let inline = jfs.by_path("inline.txt").expect("inline.txt");
    assert_eq!(jfs.read_range(inline, 3, 5).unwrap(), b"ine c");
    assert!(
        jfs.read_range(inline, INLINE_DATA.len() as u64, 5)
            .unwrap()
            .is_empty()
    );

    let sub = jfs.by_path("sub").expect("sub");
    assert_eq!(jfs.read_range(sub, 0, 4), None);
    assert!(jfs.read_range(file, 0, 0).unwrap().is_empty());
}

#[test]
fn lists_deleted_inodes() {
    let mut image = build_image(true);
    free_inode_bit(&mut image, FILE_INO);
    free_inode_bit(&mut image, INLINE_INO);
    // A deleted inode has no links left.
    le32(&mut image, inode_offset(INLINE_INO) + 40, 0);

    let jfs = Jfs::parse(&image).expect("parse image");
    let deleted = jfs.deleted_inodes();
    let numbers: Vec<u32> = deleted.iter().map(|inode| inode.ino).collect();
    assert_eq!(numbers, [FILE_INO, INLINE_INO]);
    assert_eq!(deleted[0].size, (3 * BLOCK) as u64);
    assert_eq!(deleted[1].nlink, 0);

    let data = jfs.read_deleted(&deleted[0]).expect("deleted data");
    assert_eq!(&data[..12], b"first block\n");
    assert!(data[BLOCK..2 * BLOCK].iter().all(|&byte| byte == 0));
    assert_eq!(jfs.read_deleted(&deleted[1]).unwrap(), INLINE_DATA);
}

#[test]
fn hostile_deleted_scan_is_bounded() {
    let mut image = build_image(true);
    free_inode_bit(&mut image, FILE_INO);
    // An impossible size cannot be read.
    le64(&mut image, inode_offset(FILE_INO) + 24, u64::MAX);
    // A huge IAG count only makes the scan longer, not unbounded.
    le32(&mut image, IMAP_CONTROL + 4, 0xFFFF_FFFF);

    let jfs = Jfs::parse(&image).expect("parse image");
    let deleted = jfs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].ino, FILE_INO);
    assert!(jfs.read_deleted(&deleted[0]).is_none());
}
