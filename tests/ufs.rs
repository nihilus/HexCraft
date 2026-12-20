//! UFS1/UFS2 reader tests over hand-built images.
//!
//! Each image is one cylinder group with a 4 KiB block / 1 KiB fragment
//! geometry, a root directory holding a file, a subdirectory, a symlink and a
//! 13-block file whose last block comes through an indirect block.

use hexcraft::ufs::{ByteOrder, Ufs, UfsError, UfsKind};

const FRAG: usize = 1024;
const BLOCK: usize = 4096;
const FRAGS_PER_BLOCK: u64 = 4;
const FPG: u32 = 512;
const IPG: u32 = 64;
const IMAGE_SIZE: usize = FPG as usize * FRAG;

// Superblock geometry, in fragments.
const SBLKNO: u32 = 8; // 8192
const CBLKNO: u32 = 10;
const IBLKNO: u32 = 16;
const DBLKNO: u32 = 64;

const ROOT_INO: u32 = 2;
const FILE_INO: u32 = 3;
const SUB_INO: u32 = 4;
const INNER_INO: u32 = 5;
const LINK_INO: u32 = 6;
const BIG_INO: u32 = 7;

// Data fragment addresses.
const ROOT_DATA: u64 = 100;
const SUB_DATA: u64 = 101;
const FILE_DATA: u64 = 102;
const INNER_DATA: u64 = 104;
const BIG_DIRECT: u64 = 128;
const BIG_LAST: u64 = 176;
const BIG_INDIRECT: u64 = 180;
const BIG_BLOCKS: usize = 13;

const FILE_LEN: usize = 1500;
const INNER_TEXT: &str = "inner\n";
const LINK_TARGET: &str = "sub/inner.txt";
const VOLUME: &str = "HEXCRAFTUFS";
const TIME: i64 = 1_700_000_000;
const FSOKAY: u32 = 0x7c26_9d38;

const IFDIR: u16 = 0o040000;
const IFREG: u16 = 0o100000;
const IFLNK: u16 = 0o120000;

const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
const DT_LNK: u8 = 10;
const DT_WHT: u8 = 14;

const DIRBLKSIZ: usize = 512;

#[derive(Clone, Copy)]
struct Layout {
    kind: UfsKind,
    order: ByteOrder,
    old_dirs: bool,
}

impl Layout {
    fn inode_size(self) -> usize {
        match self.kind {
            UfsKind::Ufs1 => 128,
            UfsKind::Ufs2 => 256,
        }
    }

    fn inopb(self) -> u32 {
        BLOCK as u32 / self.inode_size() as u32
    }

    fn addr_size(self) -> usize {
        match self.kind {
            UfsKind::Ufs1 => 4,
            UfsKind::Ufs2 => 8,
        }
    }

    fn max_symlink(self) -> u32 {
        if self.old_dirs {
            0
        } else {
            match self.kind {
                UfsKind::Ufs1 => 60,
                UfsKind::Ufs2 => 120,
            }
        }
    }

    fn inode_format(self) -> i32 {
        if self.old_dirs { -1 } else { 2 }
    }

    fn magic(self) -> u32 {
        match self.kind {
            UfsKind::Ufs1 => 0x0001_1954,
            UfsKind::Ufs2 => 0x1954_0119,
        }
    }
}

// ---- byte helpers ---------------------------------------------------------

fn put(target: &mut [u8], at: usize, data: &[u8]) {
    target[at..at + data.len()].copy_from_slice(data);
}

fn set16(target: &mut [u8], at: usize, value: u16, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    put(target, at, &bytes);
}

fn set32(target: &mut [u8], at: usize, value: u32, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    put(target, at, &bytes);
}

fn set64(target: &mut [u8], at: usize, value: u64, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    put(target, at, &bytes);
}

// ---- image builders -------------------------------------------------------

fn write_superblock(image: &mut [u8], layout: Layout, at: usize) {
    let o = layout.order;
    set32(image, at + 8, SBLKNO, o); // fs_sblkno
    set32(image, at + 12, CBLKNO, o); // fs_cblkno
    set32(image, at + 16, IBLKNO, o); // fs_iblkno
    set32(image, at + 20, DBLKNO, o); // fs_dblkno
    set32(image, at + 32, TIME as u32, o); // fs_old_time
    set32(image, at + 36, FPG, o); // fs_old_size
    set32(image, at + 40, 400, o); // fs_old_dsize
    set32(image, at + 44, 1, o); // fs_ncg
    set32(image, at + 48, BLOCK as u32, o); // fs_bsize
    set32(image, at + 52, FRAG as u32, o); // fs_fsize
    set32(image, at + 56, FRAGS_PER_BLOCK as u32, o); // fs_frag
    set32(image, at + 60, 8, o); // fs_minfree
    set32(image, at + 80, 12, o); // fs_bshift
    set32(image, at + 84, 10, o); // fs_fshift
    set32(image, at + 96, 2, o); // fs_fragshift
    set32(image, at + 100, 1, o); // fs_fsbtodb
    set32(image, at + 104, 8192, o); // fs_sbsize
    set32(image, at + 116, (BLOCK / layout.addr_size()) as u32, o); // fs_nindir
    set32(image, at + 120, layout.inopb(), o); // fs_inopb
    set32(image, at + 128, 0, o); // fs_optim
    set32(image, at + 144, 0x1234_5678, o); // fs_id[0]
    set32(image, at + 148, 0x9abc_def0, o); // fs_id[1]
    set32(image, at + 156, 2048, o); // fs_cssize
    set32(image, at + 160, 2048, o); // fs_cgsize
    set32(image, at + 168, 32, o); // fs_old_nsect
    set32(image, at + 172, 512, o); // fs_old_spc
    set32(image, at + 176, 8, o); // fs_old_ncyl
    set32(image, at + 180, 1, o); // fs_old_cpg
    set32(image, at + 184, IPG, o); // fs_ipg
    set32(image, at + 188, FPG, o); // fs_fpg
    // Old cylinder summary.
    set32(image, at + 192, 2, o); // cs_ndir
    set32(image, at + 196, 300, o); // cs_nbfree
    set32(image, at + 200, 50, o); // cs_nifree
    set32(image, at + 204, 12, o); // cs_nffree
    image[at + 209] = 1; // fs_clean
    image[at + 211] = 0; // fs_old_flags
    put(image, at + 680, VOLUME.as_bytes()); // fs_volname
    set64(image, at + 864, 2, o); // fs_unrefs
    set64(image, at + 872, FPG as u64, o); // fs_providersize
    set64(image, at + 880, 16, o); // fs_metaspace
    set64(image, at + 992, at as u64, o); // fs_sblockactualloc
    set64(image, at + 1000, at as u64, o); // fs_sblockloc
    // 64-bit cylinder summary.
    set64(image, at + 1008, 2, o);
    set64(image, at + 1016, 300, o);
    set64(image, at + 1024, 50, o);
    set64(image, at + 1032, 12, o);
    set64(image, at + 1072, TIME as u64, o); // fs_time
    set64(image, at + 1080, FPG as u64, o); // fs_size
    set64(image, at + 1088, 400, o); // fs_dsize
    set64(image, at + 1208, TIME as u64, o); // fs_mtime
    set32(image, at + 1196, 16384, o); // fs_avgfilesize
    set32(image, at + 1200, 64, o); // fs_avgfpdir
    set32(image, at + 1312, 0x2, o); // fs_flags
    set32(image, at + 1320, layout.max_symlink(), o); // fs_maxsymlinklen
    set32(image, at + 1324, layout.inode_format() as u32, o); // fs_old_inodefmt
    set64(image, at + 1328, 1 << 40, o); // fs_maxfilesize
    set32(image, at + 1352, FSOKAY.wrapping_sub(TIME as u32), o); // fs_state
    set32(image, at + 1372, layout.magic(), o); // fs_magic
}

fn write_cylinder_group(image: &mut [u8], layout: Layout) {
    let at = CBLKNO as usize * FRAG;
    let o = layout.order;
    set32(image, at + 4, 0x090255, o); // cg_magic
    set32(image, at + 8, TIME as u32, o); // cg_old_time
    set32(image, at + 12, 0, o); // cg_cgx
    set16(image, at + 18, (IPG / layout.inopb()) as u16, o); // cg_old_niblk
    set32(image, at + 20, 400, o); // cg_ndblk
    set32(image, at + 24, 2, o); // cg_cs.cs_ndir
    set32(image, at + 28, 300, o); // cg_cs.cs_nbfree
    set32(image, at + 32, 50, o); // cg_cs.cs_nifree
    set32(image, at + 36, 12, o); // cg_cs.cs_nffree
    let iused = 168u32;
    let free = iused + IPG / 8;
    set32(image, at + 92, iused, o); // cg_iusedoff
    set32(image, at + 96, free, o); // cg_freeoff
    set32(image, at + 100, free + FPG / 8, o); // cg_nextfreeoff
    set32(image, at + 116, IPG / layout.inopb(), o); // cg_niblk
    set32(image, at + 120, IPG / layout.inopb(), o); // cg_initediblk
    // Inodes 0..=7 are allocated: the reserved ones and the tree's.
    for ino in 0..=7u32 {
        image[at + iused as usize + ino as usize / 8] |= 1 << (ino % 8);
    }
}

fn inode_offset(layout: Layout, ino: u32) -> usize {
    let inopb = layout.inopb() as usize;
    let block = ino as usize / inopb;
    let index = ino as usize % inopb;
    (IBLKNO as usize + block * FRAGS_PER_BLOCK as usize) * FRAG + index * layout.inode_size()
}

#[derive(Clone)]
struct Spec {
    mode: u16,
    nlink: u16,
    uid: u32,
    gid: u32,
    size: u64,
    blocks: u64,
    db: [u64; 12],
    ib: [u64; 3],
    /// Bytes stored in the symlink area of the inode body.
    shortlink: Vec<u8>,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            mode: 0,
            nlink: 1,
            uid: 1000,
            gid: 1000,
            size: 0,
            blocks: 0,
            db: [0; 12],
            ib: [0; 3],
            shortlink: Vec::new(),
        }
    }
}

fn write_inode(image: &mut [u8], layout: Layout, ino: u32, spec: &Spec) {
    let at = inode_offset(layout, ino);
    let size = layout.inode_size();
    image[at..at + size].fill(0);
    let o = layout.order;
    set16(image, at, spec.mode, o);
    set16(image, at + 2, spec.nlink, o);
    match layout.kind {
        UfsKind::Ufs1 => {
            set16(image, at + 4, spec.uid as u16, o); // old ids
            set16(image, at + 6, spec.gid as u16, o);
            set64(image, at + 8, spec.size, o);
            set32(image, at + 16, TIME as u32, o); // atime
            set32(image, at + 24, TIME as u32, o); // mtime
            set32(image, at + 32, TIME as u32, o); // ctime
            for (slot, addr) in spec.db.iter().enumerate() {
                set32(image, at + 40 + slot * 4, *addr as u32, o);
            }
            for (slot, addr) in spec.ib.iter().enumerate() {
                set32(image, at + 88 + slot * 4, *addr as u32, o);
            }
            set32(image, at + 104, spec.blocks as u32, o); // di_blocks
            set32(image, at + 108, 1, o); // di_gen
            set32(image, at + 112, spec.uid, o);
            set32(image, at + 116, spec.gid, o);
        }
        UfsKind::Ufs2 => {
            set32(image, at + 4, spec.uid, o);
            set32(image, at + 8, spec.gid, o);
            set32(image, at + 12, BLOCK as u32, o); // di_blksize
            set64(image, at + 16, spec.size, o);
            set64(image, at + 24, spec.blocks, o);
            set64(image, at + 32, TIME as u64, o); // atime
            set64(image, at + 40, TIME as u64, o); // mtime
            set64(image, at + 48, TIME as u64, o); // ctime
            set64(image, at + 56, TIME as u64, o); // birthtime
            set32(image, at + 80, 1, o); // di_gen
            for (slot, addr) in spec.db.iter().enumerate() {
                set64(image, at + 112 + slot * 8, *addr, o);
            }
            for (slot, addr) in spec.ib.iter().enumerate() {
                set64(image, at + 208 + slot * 8, *addr, o);
            }
        }
    }
    if !spec.shortlink.is_empty() {
        let short = match layout.kind {
            UfsKind::Ufs1 => 40,
            UfsKind::Ufs2 => 112,
        };
        put(image, at + short, &spec.shortlink);
    }
}

struct DirSpec<'a> {
    ino: u32,
    ftype: u8,
    name: &'a str,
}

fn dirent_size(name_len: usize) -> usize {
    (8 + name_len + 1 + 3) & !3
}

fn build_directory(entries: &[DirSpec], v2: bool, order: ByteOrder) -> Vec<u8> {
    let mut block = vec![0u8; DIRBLKSIZ];
    let mut at = 0;
    for (index, entry) in entries.iter().enumerate() {
        let mut reclen = dirent_size(entry.name.len());
        if index + 1 == entries.len() {
            reclen = DIRBLKSIZ - at;
        }
        set32(&mut block, at, entry.ino, order);
        set16(&mut block, at + 4, reclen as u16, order);
        if v2 {
            block[at + 6] = entry.ftype;
            block[at + 7] = entry.name.len() as u8;
        } else {
            set16(&mut block, at + 6, entry.name.len() as u16, order);
        }
        put(&mut block, at + 8, entry.name.as_bytes());
        at += reclen;
    }
    block
}

fn root_entries(v2: bool) -> Vec<DirSpec<'static>> {
    let mut entries = vec![
        DirSpec {
            ino: ROOT_INO,
            ftype: DT_DIR,
            name: ".",
        },
        DirSpec {
            ino: ROOT_INO,
            ftype: DT_DIR,
            name: "..",
        },
        DirSpec {
            ino: FILE_INO,
            ftype: DT_REG,
            name: "file.txt",
        },
        DirSpec {
            ino: SUB_INO,
            ftype: DT_DIR,
            name: "sub",
        },
        DirSpec {
            ino: LINK_INO,
            ftype: DT_LNK,
            name: "link",
        },
        DirSpec {
            ino: BIG_INO,
            ftype: DT_REG,
            name: "big.bin",
        },
    ];
    if v2 {
        entries.push(DirSpec {
            ino: 1,
            ftype: DT_WHT,
            name: "gone",
        });
    }
    entries.push(DirSpec {
        ino: 0,
        ftype: 0,
        name: "",
    });
    entries
}

fn sub_entries() -> Vec<DirSpec<'static>> {
    vec![
        DirSpec {
            ino: SUB_INO,
            ftype: DT_DIR,
            name: ".",
        },
        DirSpec {
            ino: ROOT_INO,
            ftype: DT_DIR,
            name: "..",
        },
        DirSpec {
            ino: INNER_INO,
            ftype: DT_REG,
            name: "inner.txt",
        },
        DirSpec {
            ino: 0,
            ftype: 0,
            name: "",
        },
    ]
}

fn file_content() -> Vec<u8> {
    (0..FILE_LEN).map(|i| (i % 251) as u8).collect()
}

fn build(kind: UfsKind, order: ByteOrder, old_dirs: bool) -> Vec<u8> {
    let layout = Layout {
        kind,
        order,
        old_dirs,
    };
    let v2 = !old_dirs;
    let mut image = vec![0u8; IMAGE_SIZE];
    write_superblock(&mut image, layout, 8192);
    write_cylinder_group(&mut image, layout);

    put(
        &mut image,
        ROOT_DATA as usize * FRAG,
        &build_directory(&root_entries(v2), v2, order),
    );
    put(
        &mut image,
        SUB_DATA as usize * FRAG,
        &build_directory(&sub_entries(), v2, order),
    );
    put(&mut image, FILE_DATA as usize * FRAG, &file_content());
    put(
        &mut image,
        INNER_DATA as usize * FRAG,
        INNER_TEXT.as_bytes(),
    );
    for block in 0..BIG_BLOCKS {
        let frag = if block < 12 {
            BIG_DIRECT + block as u64 * FRAGS_PER_BLOCK
        } else {
            BIG_LAST
        };
        let data = vec![block as u8; BLOCK];
        put(&mut image, frag as usize * FRAG, &data);
    }
    match kind {
        UfsKind::Ufs1 => set32(
            &mut image,
            BIG_INDIRECT as usize * FRAG,
            BIG_LAST as u32,
            order,
        ),
        UfsKind::Ufs2 => set64(&mut image, BIG_INDIRECT as usize * FRAG, BIG_LAST, order),
    }

    let mut root = Spec {
        mode: IFDIR | 0o755,
        nlink: 2,
        size: DIRBLKSIZ as u64,
        blocks: 1,
        ..Spec::default()
    };
    root.db[0] = ROOT_DATA;
    write_inode(&mut image, layout, ROOT_INO, &root);

    let mut file = Spec {
        mode: IFREG | 0o644,
        size: FILE_LEN as u64,
        blocks: 2,
        ..Spec::default()
    };
    file.db[0] = FILE_DATA;
    write_inode(&mut image, layout, FILE_INO, &file);

    let mut sub = Spec {
        mode: IFDIR | 0o755,
        nlink: 2,
        size: DIRBLKSIZ as u64,
        blocks: 1,
        ..Spec::default()
    };
    sub.db[0] = SUB_DATA;
    write_inode(&mut image, layout, SUB_INO, &sub);

    let mut inner = Spec {
        mode: IFREG | 0o644,
        size: INNER_TEXT.len() as u64,
        blocks: 1,
        ..Spec::default()
    };
    inner.db[0] = INNER_DATA;
    write_inode(&mut image, layout, INNER_INO, &inner);

    let link = Spec {
        mode: IFLNK | 0o777,
        size: LINK_TARGET.len() as u64,
        shortlink: LINK_TARGET.as_bytes().to_vec(),
        ..Spec::default()
    };
    write_inode(&mut image, layout, LINK_INO, &link);

    let mut big = Spec {
        mode: IFREG | 0o644,
        size: (BIG_BLOCKS * BLOCK) as u64,
        blocks: BIG_BLOCKS as u64,
        ..Spec::default()
    };
    for block in 0..12 {
        big.db[block] = BIG_DIRECT + block as u64 * FRAGS_PER_BLOCK;
    }
    big.ib[0] = BIG_INDIRECT;
    write_inode(&mut image, layout, BIG_INO, &big);

    image
}

// ---- shared assertions ----------------------------------------------------

fn check_tree(ufs: &Ufs<'_>) {
    let mut paths: Vec<String> = ufs.entries().into_iter().map(|entry| entry.path).collect();
    paths.sort();
    assert_eq!(
        paths,
        ["big.bin", "file.txt", "link", "sub", "sub/inner.txt"]
    );

    let file = ufs.by_path("/file.txt").expect("file.txt is indexed");
    assert_eq!(file.size, FILE_LEN as u64);
    assert!(!file.is_dir);
    assert_eq!(ufs.read_file(file).unwrap(), file_content());

    let inner = ufs.by_path("sub/inner.txt").expect("nested path resolves");
    assert_eq!(inner.size, INNER_TEXT.len() as u64);
    assert_eq!(ufs.read_file(inner).unwrap(), INNER_TEXT.as_bytes());

    let sub = ufs.by_path("/sub").expect("sub is indexed");
    assert!(sub.is_dir);
    assert_eq!(ufs.read_file(sub), None, "directories have no file data");

    let link = ufs.by_path("link").expect("symlink is indexed");
    assert!(!link.is_dir);
    assert_eq!(link.symlink_target.as_deref(), Some(LINK_TARGET));
    assert_eq!(ufs.read_file(link).unwrap(), LINK_TARGET.as_bytes());

    let big = ufs.by_path("big.bin").expect("big.bin is indexed");
    assert_eq!(big.size, (BIG_BLOCKS * BLOCK) as u64);
    let data = ufs.read_file(big).expect("indirect block is followed");
    assert_eq!(data.len(), BIG_BLOCKS * BLOCK);
    for block in 0..BIG_BLOCKS {
        assert!(
            data[block * BLOCK..(block + 1) * BLOCK]
                .iter()
                .all(|&byte| byte == block as u8),
            "block {block} content"
        );
    }

    assert!(ufs.by_path("/").is_none());
    assert!(ufs.by_path("missing").is_none());
}

// ---- tests ----------------------------------------------------------------

#[test]
fn ufs1_image() {
    let image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let ufs = Ufs::parse(&image).expect("UFS1 image parses");
    assert_eq!(ufs.kind(), UfsKind::Ufs1);
    let info = ufs.volume_info();
    assert_eq!(info.kind, UfsKind::Ufs1);
    assert_eq!(info.byte_order, ByteOrder::Little);
    assert_eq!(info.superblock_offset, 8192);
    assert_eq!(info.magic, 0x0001_1954);
    assert_eq!(info.block_size, BLOCK as u32);
    assert_eq!(info.fragment_size, FRAG as u32);
    assert_eq!(info.fragments_per_block, 4);
    assert_eq!(info.cylinder_groups, 1);
    assert_eq!(info.inodes_per_group, IPG);
    assert_eq!(info.inode_count, u64::from(IPG));
    assert_eq!(info.root_inode, 2);
    assert_eq!(info.volume_name, VOLUME);
    assert_eq!(info.max_symlink_length, 60);
    assert_eq!(info.free_blocks, 300);
    assert_eq!(info.free_inodes, 50);
    assert_eq!(info.free_fragments, 12);
    assert_eq!(info.time.secs, TIME);
    assert_eq!(info.state as u32, FSOKAY.wrapping_sub(TIME as u32));
    assert!(info.clean);

    let groups = ufs.cylinder_groups();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].magic_ok);
    assert_eq!(groups[0].free_blocks, 300);
    assert_eq!(groups[0].iused_offset, 168);
    assert_eq!(groups[0].inode_table, u64::from(IBLKNO));

    check_tree(&ufs);
}

#[test]
fn ufs2_image() {
    let image = build(UfsKind::Ufs2, ByteOrder::Little, false);
    let ufs = Ufs::parse(&image).expect("UFS2 image parses");
    assert_eq!(ufs.kind(), UfsKind::Ufs2);
    let info = ufs.volume_info();
    assert_eq!(info.kind, UfsKind::Ufs2);
    assert_eq!(info.magic, 0x1954_0119);
    assert_eq!(info.max_symlink_length, 120);
    assert_eq!(info.inode_count, u64::from(IPG));
    assert_eq!(info.volume_name, VOLUME);
    check_tree(&ufs);
}

#[test]
fn ufs1_old_directory_format() {
    let image = build(UfsKind::Ufs1, ByteOrder::Little, true);
    let ufs = Ufs::parse(&image).expect("old-format UFS1 image parses");
    let info = ufs.volume_info();
    assert_eq!(info.max_symlink_length, 0);
    assert_eq!(info.inode_format, -1);
    // The old format has no type byte, so types come from the inodes.
    let file = ufs.by_path("file.txt").expect("file.txt is indexed");
    assert_eq!(file.ftype, 0);
    check_tree(&ufs);
}

#[test]
fn ufs1_big_endian() {
    let image = build(UfsKind::Ufs1, ByteOrder::Big, false);
    let ufs = Ufs::parse(&image).expect("big-endian UFS1 image parses");
    assert_eq!(ufs.volume_info().byte_order, ByteOrder::Big);
    assert_eq!(ufs.kind(), UfsKind::Ufs1);
    check_tree(&ufs);
}

#[test]
fn ufs2_superblock_at_standard_location() {
    let mut image = build(UfsKind::Ufs2, ByteOrder::Little, false);
    let superblock = image[8192..8192 + 1376].to_vec();
    image[8192..8192 + 1376].fill(0);
    put(&mut image, 65536, &superblock);
    let ufs = Ufs::parse(&image).expect("UFS2 superblock at 64 KiB parses");
    assert_eq!(ufs.volume_info().superblock_offset, 65536);
    check_tree(&ufs);
}

#[test]
fn alternate_superblock_is_found() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let superblock = image[8192..8192 + 1376].to_vec();
    image[8192..8192 + 1376].fill(0);
    // Not a standard location: only the fallback scan can find this copy.
    put(&mut image, 300 * 1024, &superblock);
    let ufs = Ufs::parse(&image).expect("alternate superblock copy is found");
    assert_eq!(ufs.volume_info().superblock_offset, 300 * 1024);
    check_tree(&ufs);
}

#[test]
fn bad_magic_is_rejected() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    set32(&mut image, 8192 + 1372, 0xdead_beef, ByteOrder::Little);
    assert!(matches!(Ufs::parse(&image), Err(UfsError::BadMagic)));
}

#[test]
fn truncated_images_do_not_panic() {
    let image = build(UfsKind::Ufs2, ByteOrder::Little, false);
    assert!(matches!(
        Ufs::parse(&image[..4096]),
        Err(UfsError::TooShort)
    ));
    assert!(matches!(
        Ufs::parse(&image[..8192 + 100]),
        Err(UfsError::TooShort)
    ));

    // The superblock alone parses, but no inode or cylinder group is
    // reachable, so the tree is empty rather than an error.
    let head = &image[..8192 + 1376];
    let ufs = Ufs::parse(head).expect("superblock-only image parses");
    assert!(ufs.entries().is_empty());
    assert!(ufs.cylinder_groups().is_empty());
}

#[test]
fn hostile_indirect_address_is_ignored() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    // Point the big file's indirect block outside the image.
    let at = inode_offset(
        Layout {
            kind: UfsKind::Ufs1,
            order: ByteOrder::Little,
            old_dirs: false,
        },
        BIG_INO,
    );
    set32(&mut image, at + 88, 0x7fff_ffff, ByteOrder::Little);
    let ufs = Ufs::parse(&image).expect("image still parses");
    let big = ufs.by_path("big.bin").expect("big.bin is indexed");
    assert_eq!(ufs.read_file(big), None, "out-of-range block is refused");
}

#[test]
fn superblock_details_are_parsed() {
    let image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let ufs = Ufs::parse(&image).expect("UFS1 image parses");
    let info = ufs.volume_info();
    assert_eq!(info.superblock_location, 8192);
    assert_eq!(info.superblock_actual, 8192);
    assert_eq!(info.block_shift, 12);
    assert_eq!(info.fragment_shift, 10);
    assert_eq!(info.frag_shift, 2);
    assert_eq!(info.fragment_to_disk_shift, 1);
    assert_eq!(info.minfree, 8);
    assert_eq!(info.optimization, 0);
    assert_eq!(info.sectors_per_track, 32);
    assert_eq!(info.sectors_per_cylinder, 512);
    assert_eq!(info.cylinders, 8);
    assert_eq!(info.cylinders_per_group, 1);
    assert_eq!(info.superblock_size, 8192);
    assert_eq!(info.summary_size, 2048);
    assert_eq!(info.filesystem_id, [0x1234_5678, 0x9abc_def0]);
    assert_eq!(info.max_file_size, 1 << 40);
    assert_eq!(info.average_file_size, 16384);
    assert_eq!(info.average_files_per_directory, 64);
    assert_eq!(info.unreferenced_inodes, 2);
    assert_eq!(info.provider_size, i64::from(FPG));
    assert_eq!(info.metadata_space, 16);
    assert_eq!(info.size_fragments, u64::from(FPG));
    assert_eq!(info.data_fragments, 400);
    assert_eq!(ufs.cylinder_groups()[0].initialized_inodes, IPG);
}

#[test]
fn extents_merge_direct_and_indirect_runs() {
    let image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let ufs = Ufs::parse(&image).expect("UFS1 image parses");

    // The twelfth direct block is followed by the first indirect block at
    // the next fragment, so the whole file is one extent.
    let big = ufs.by_path("big.bin").expect("big.bin is indexed");
    let extents = ufs.extents(big);
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].logical_block, 0);
    assert_eq!(extents[0].fragment, BIG_DIRECT);
    assert_eq!(extents[0].blocks, BIG_BLOCKS as u64);

    let file = ufs.by_path("file.txt").expect("file.txt is indexed");
    let extents = ufs.extents(file);
    assert_eq!(extents.len(), 1);
    assert_eq!(extents[0].fragment, FILE_DATA);
    assert_eq!(extents[0].blocks, 1);

    // Directories have no file block map.
    let sub = ufs.by_path("sub").expect("sub is indexed");
    assert!(ufs.extents(sub).is_empty());
}

#[test]
fn holes_read_as_zero() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let layout = Layout {
        kind: UfsKind::Ufs1,
        order: ByteOrder::Little,
        old_dirs: false,
    };
    // Turn big.bin's first direct block into a hole.
    let at = inode_offset(layout, BIG_INO);
    set32(&mut image, at + 40, 0, ByteOrder::Little);
    let ufs = Ufs::parse(&image).expect("UFS1 image parses");
    let big = ufs.by_path("big.bin").expect("big.bin is indexed");

    let extents = ufs.extents(big);
    assert_eq!(extents.len(), 2);
    assert_eq!(extents[0].logical_block, 0);
    assert_eq!(extents[0].fragment, 0);
    assert_eq!(extents[0].blocks, 1);
    // Blocks 1..=12 are contiguous across the direct and indirect ranges.
    assert_eq!(extents[1].logical_block, 1);
    assert_eq!(extents[1].fragment, BIG_DIRECT + FRAGS_PER_BLOCK);
    assert_eq!(extents[1].blocks, 12);

    assert_eq!(ufs.read_range(big, 0, 10).unwrap(), vec![0u8; 10]);
    assert_eq!(
        ufs.read_range(big, BLOCK as u64, 10).unwrap(),
        vec![1u8; 10]
    );
}

#[test]
fn reads_ranges() {
    let image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    let ufs = Ufs::parse(&image).expect("UFS1 image parses");
    let big = ufs.by_path("big.bin").expect("big.bin is indexed");
    // Inside block 1, which holds byte value 1.
    let data = ufs
        .read_range(big, BLOCK as u64 + 100, 200)
        .expect("range inside a block");
    assert_eq!(data, vec![1u8; 200]);
    // The last block comes through the indirect block.
    let data = ufs
        .read_range(big, 12 * BLOCK as u64, BLOCK)
        .expect("range through the indirect block");
    assert_eq!(data, vec![12u8; BLOCK]);

    let file = ufs.by_path("file.txt").expect("file.txt is indexed");
    let content = file_content();
    let data = ufs.read_range(file, 1490, 100).expect("range at EOF");
    assert_eq!(data, content[1490..]);
    assert!(
        ufs.read_range(file, FILE_LEN as u64, 10)
            .expect("range past EOF")
            .is_empty()
    );
    assert!(ufs.read_range(file, 0, 0).expect("empty range").is_empty());
    let sub = ufs.by_path("sub").expect("sub is indexed");
    assert_eq!(ufs.read_range(sub, 0, 10), None);
}

#[test]
fn lists_deleted_inodes() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    // Free big.bin's inode in the cylinder group bitmap.
    let bitmap = CBLKNO as usize * FRAG + 168;
    image[bitmap + BIG_INO as usize / 8] &= !(1 << (BIG_INO % 8));
    // A second deleted inode in a slot the tree never referenced.
    let mut ghost = Spec {
        mode: IFREG | 0o600,
        size: INNER_TEXT.len() as u64,
        blocks: 1,
        ..Spec::default()
    };
    ghost.db[0] = INNER_DATA;
    let layout = Layout {
        kind: UfsKind::Ufs1,
        order: ByteOrder::Little,
        old_dirs: false,
    };
    write_inode(&mut image, layout, 10, &ghost);

    let ufs = Ufs::parse(&image).expect("UFS1 image parses");
    let deleted = ufs.deleted_inodes();
    let numbers: Vec<u32> = deleted.iter().map(|inode| inode.inode).collect();
    assert_eq!(numbers, [BIG_INO, 10]);

    let big = &deleted[0];
    assert_eq!(big.mode, IFREG | 0o644);
    assert_eq!(big.size, (BIG_BLOCKS * BLOCK) as u64);
    let data = ufs.read_deleted(big).expect("deleted data survives");
    assert_eq!(data.len(), BIG_BLOCKS * BLOCK);
    assert!(data[..BLOCK].iter().all(|&byte| byte == 0));

    assert_eq!(
        ufs.read_deleted(&deleted[1]).unwrap(),
        INNER_TEXT.as_bytes()
    );
}

#[test]
fn hostile_inode_bitmap_is_bounded() {
    let mut image = build(UfsKind::Ufs1, ByteOrder::Little, false);
    // cg_iusedoff points past the image.
    set32(
        &mut image,
        CBLKNO as usize * FRAG + 92,
        0xffff_ff00,
        ByteOrder::Little,
    );
    let ufs = Ufs::parse(&image).expect("image still parses");
    assert!(ufs.deleted_inodes().is_empty());
}
