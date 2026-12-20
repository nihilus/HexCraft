//! Minix V1/V2 reader tests over hand-built images.
//!
//! Each image has 200 zones of 1 KiB, one bitmap block each and the inode
//! table at block 4. It holds a root directory, a regular file, a
//! subdirectory with a symlink and a loop entry, a big sparse file that
//! reaches single, double (and, in V2, triple) indirect zones, and a deleted
//! inode whose record survives in the inode table.

use hexcraft::minix::{ByteOrder, Minix, MinixError, MinixVersion};

const BLOCK: usize = 1024;
const TOTAL_ZONES: u32 = 200;
const NINODES: u16 = 64;
const IMAP_BLOCKS: u16 = 1;
const ZMAP_BLOCKS: u16 = 1;
const FIRST_DATA_ZONE: u16 = 8;
const INODE_TABLE_BLOCK: usize = 4;

const ROOT_INO: u16 = 1;
const FILE_INO: u16 = 2;
const SUB_INO: u16 = 3;
const BIG_INO: u16 = 4;
const LINK_INO: u16 = 5;
const DELETED_INO: u16 = 6;

const ROOT_ZONE: u32 = 8;
const FILE_ZONE: u32 = 9;
const SUB_ZONE: u32 = 10;
const LINK_ZONE: u32 = 11;
const INNER_DIRECT: u32 = 12;
const SINGLE_IND: u32 = 13;
const SINGLE_DATA: u32 = 14;
const DOUBLE_IND1: u32 = 15;
const DOUBLE_IND2: u32 = 16;
const DOUBLE_DATA: u32 = 17;
const TRIPLE_IND1: u32 = 18;
const TRIPLE_IND2: u32 = 19;
const TRIPLE_IND3: u32 = 20;
const TRIPLE_DATA: u32 = 21;
const DELETED_ZONE: u32 = 22;
/// Zones 0 through this one are marked used in the zone bitmap.
const LAST_USED_ZONE: u32 = 21;

const FILE_TEXT: &[u8] = b"file contents\n";
const LINK_TARGET: &str = "sub/inner.txt";

const MODE_DIR: u16 = 0o040000;
const MODE_REG: u16 = 0o100000;
const MODE_LNK: u16 = 0o120000;

// ---- byte helpers ---------------------------------------------------------

fn put_u16(target: &mut [u8], at: usize, value: u16, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    target[at..at + 2].copy_from_slice(&bytes);
}

fn put_u32(target: &mut [u8], at: usize, value: u32, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    target[at..at + 4].copy_from_slice(&bytes);
}

fn set_bit(image: &mut [u8], block: usize, bit: usize) {
    image[block + bit / 8] |= 1 << (bit % 8);
}

// ---- image builders -------------------------------------------------------

#[derive(Clone, Copy)]
struct Layout {
    version: MinixVersion,
    order: ByteOrder,
    name_length: usize,
}

impl Layout {
    fn v1() -> Self {
        Self {
            version: MinixVersion::V1,
            order: ByteOrder::Little,
            name_length: 14,
        }
    }

    fn v2() -> Self {
        Self {
            version: MinixVersion::V2,
            order: ByteOrder::Little,
            name_length: 14,
        }
    }

    fn inode_size(self) -> usize {
        match self.version {
            MinixVersion::V1 => 32,
            MinixVersion::V2 => 64,
        }
    }

    fn pointer_size(self) -> usize {
        match self.version {
            MinixVersion::V1 => 2,
            MinixVersion::V2 => 4,
        }
    }

    fn entry_size(self) -> usize {
        2 + self.name_length
    }

    fn magic(self) -> u16 {
        match (self.version, self.name_length) {
            (MinixVersion::V1, 14) => 0x137F,
            (MinixVersion::V1, _) => 0x138F,
            (MinixVersion::V2, 14) => 0x2468,
            (MinixVersion::V2, _) => 0x2478,
        }
    }

    fn inode_offset(self, ino: u16) -> usize {
        INODE_TABLE_BLOCK * BLOCK + (ino as usize - 1) * self.inode_size()
    }

    fn zones_per_indirect(self) -> u64 {
        (BLOCK / self.pointer_size()) as u64
    }
}

fn write_superblock(image: &mut [u8], layout: Layout) {
    let order = layout.order;
    let sb = &mut image[BLOCK..];
    put_u16(sb, 0, NINODES, order);
    put_u16(sb, 2, TOTAL_ZONES as u16, order);
    put_u16(sb, 4, IMAP_BLOCKS, order);
    put_u16(sb, 6, ZMAP_BLOCKS, order);
    put_u16(sb, 8, FIRST_DATA_ZONE, order);
    put_u16(sb, 10, 0, order);
    put_u32(sb, 12, 0x7FFF_FFFF, order);
    put_u16(sb, 16, layout.magic(), order);
    put_u16(sb, 18, 1, order);
    put_u32(sb, 20, TOTAL_ZONES, order);
}

#[derive(Default)]
struct InodeSpec {
    mode: u16,
    uid: u16,
    gid: u16,
    links: u16,
    size: u32,
    mtime: u32,
    zones: Vec<(usize, u32)>,
}

fn write_inode(image: &mut [u8], ino: u16, spec: &InodeSpec, layout: Layout) {
    let at = layout.inode_offset(ino);
    let order = layout.order;
    let bytes = &mut image[at..at + layout.inode_size()];
    match layout.version {
        MinixVersion::V1 => {
            put_u16(bytes, 0, spec.mode, order);
            put_u16(bytes, 2, spec.uid, order);
            put_u32(bytes, 4, spec.size, order);
            put_u32(bytes, 8, spec.mtime, order);
            bytes[12] = spec.gid as u8;
            bytes[13] = spec.links as u8;
            for (index, zone) in &spec.zones {
                put_u16(bytes, 14 + index * 2, *zone as u16, order);
            }
        }
        MinixVersion::V2 => {
            put_u16(bytes, 0, spec.mode, order);
            put_u16(bytes, 2, spec.links, order);
            put_u16(bytes, 4, spec.uid, order);
            put_u16(bytes, 6, spec.gid, order);
            put_u32(bytes, 8, spec.size, order);
            put_u32(bytes, 12, spec.mtime, order);
            put_u32(bytes, 16, spec.mtime + 1, order);
            put_u32(bytes, 20, spec.mtime + 2, order);
            for (index, zone) in &spec.zones {
                put_u32(bytes, 24 + index * 4, *zone, order);
            }
        }
    }
}

fn write_directory(image: &mut [u8], zone: u32, entries: &[(&str, u16)], layout: Layout) {
    let at = zone as usize * BLOCK;
    for (index, (name, ino)) in entries.iter().enumerate() {
        let entry = at + index * layout.entry_size();
        put_u16(image, entry, *ino, layout.order);
        let name = name.as_bytes();
        image[entry + 2..entry + 2 + name.len()].copy_from_slice(name);
    }
}

fn write_pointer(image: &mut [u8], zone: u32, index: usize, target: u32, layout: Layout) {
    let at = zone as usize * BLOCK + index * layout.pointer_size();
    match layout.pointer_size() {
        2 => put_u16(image, at, target as u16, layout.order),
        _ => put_u32(image, at, target, layout.order),
    }
}

fn write_bytes(image: &mut [u8], zone: u32, data: &[u8]) {
    let at = zone as usize * BLOCK;
    image[at..at + data.len()].copy_from_slice(data);
}

fn build(layout: Layout) -> Vec<u8> {
    let mut image = vec![0u8; TOTAL_ZONES as usize * BLOCK];
    write_superblock(&mut image, layout);
    // Inode 0 and zones 0.. are reserved; the entries below are allocated.
    for ino in 0..=LINK_INO {
        set_bit(&mut image, 2 * BLOCK, ino as usize);
    }
    // The zone bitmap starts at the first data zone: bit 0 is reserved and
    // bit `zone - first_data_zone + 1` describes a zone.
    set_bit(&mut image, 3 * BLOCK, 0);
    for zone in u32::from(FIRST_DATA_ZONE)..=LAST_USED_ZONE {
        let bit = (zone - u32::from(FIRST_DATA_ZONE) + 1) as usize;
        set_bit(&mut image, 3 * BLOCK, bit);
    }

    // Root directory: five ordinary entries.
    write_inode(
        &mut image,
        ROOT_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            links: 2,
            size: (7 * layout.entry_size()) as u32,
            zones: vec![(0, ROOT_ZONE)],
            ..Default::default()
        },
        layout,
    );
    write_directory(
        &mut image,
        ROOT_ZONE,
        &[
            (".", ROOT_INO),
            ("..", ROOT_INO),
            ("file.txt", FILE_INO),
            ("sub", SUB_INO),
            ("big.bin", BIG_INO),
            ("link", LINK_INO),
            ("deleted.txt", DELETED_INO),
        ],
        layout,
    );

    // Small file.
    write_inode(
        &mut image,
        FILE_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            links: 1,
            size: FILE_TEXT.len() as u32,
            zones: vec![(0, FILE_ZONE)],
            ..Default::default()
        },
        layout,
    );
    write_bytes(&mut image, FILE_ZONE, FILE_TEXT);

    // Subdirectory with a loop entry back to the root.
    write_inode(
        &mut image,
        SUB_INO,
        &InodeSpec {
            mode: MODE_DIR | 0o755,
            links: 2,
            size: (4 * layout.entry_size()) as u32,
            zones: vec![(0, SUB_ZONE)],
            ..Default::default()
        },
        layout,
    );
    write_directory(
        &mut image,
        SUB_ZONE,
        &[
            (".", SUB_INO),
            ("..", ROOT_INO),
            ("inner.txt", FILE_INO),
            ("loop", ROOT_INO),
        ],
        layout,
    );

    // Symlink target stored as ordinary data.
    write_inode(
        &mut image,
        LINK_INO,
        &InodeSpec {
            mode: MODE_LNK | 0o777,
            links: 1,
            size: LINK_TARGET.len() as u32,
            zones: vec![(0, LINK_ZONE)],
            ..Default::default()
        },
        layout,
    );
    write_bytes(&mut image, LINK_ZONE, LINK_TARGET.as_bytes());

    // Big sparse file: direct, single, double and (V2) triple indirect.
    let per = layout.zones_per_indirect();
    let (size, triple_index) = match layout.version {
        MinixVersion::V1 => (((7 + per + 1) * BLOCK as u64) as u32, None),
        MinixVersion::V2 => {
            let triple = 7 + per + per * per;
            (((triple + 1) * BLOCK as u64) as u32, Some(triple))
        }
    };
    let mut zones = vec![(0usize, INNER_DIRECT), (7, SINGLE_IND), (8, DOUBLE_IND1)];
    if layout.version == MinixVersion::V2 {
        zones.push((9, TRIPLE_IND1));
    }
    write_inode(
        &mut image,
        BIG_INO,
        &InodeSpec {
            mode: MODE_REG | 0o644,
            links: 1,
            size,
            zones,
            ..Default::default()
        },
        layout,
    );
    write_bytes(&mut image, INNER_DIRECT, b"DIRECT");
    write_pointer(&mut image, SINGLE_IND, 0, SINGLE_DATA, layout);
    write_bytes(&mut image, SINGLE_DATA, b"SINGLE");
    write_pointer(&mut image, DOUBLE_IND1, 0, DOUBLE_IND2, layout);
    write_pointer(&mut image, DOUBLE_IND2, 0, DOUBLE_DATA, layout);
    write_bytes(&mut image, DOUBLE_DATA, b"DOUBLE");
    if layout.version == MinixVersion::V2 {
        write_pointer(&mut image, TRIPLE_IND1, 0, TRIPLE_IND2, layout);
        write_pointer(&mut image, TRIPLE_IND2, 0, TRIPLE_IND3, layout);
        write_pointer(&mut image, TRIPLE_IND3, 0, TRIPLE_DATA, layout);
        write_bytes(&mut image, TRIPLE_DATA, b"TRIPLE");
        assert!(triple_index.is_some());
    }

    // A deleted inode: its bitmap bit stays clear but the record survives.
    write_inode(
        &mut image,
        DELETED_INO,
        &InodeSpec {
            mode: MODE_REG | 0o600,
            links: 1,
            size: 100,
            mtime: 1234,
            zones: vec![(0, DELETED_ZONE)],
            ..Default::default()
        },
        layout,
    );

    image
}

// ---- tests ----------------------------------------------------------------

fn both_layouts() -> [Layout; 2] {
    [Layout::v1(), Layout::v2()]
}

#[test]
fn v1_superblock() {
    let image = build(Layout::v1());
    let fs = Minix::parse(&image).expect("parses");
    let info = fs.volume_info();
    assert_eq!(info.version, MinixVersion::V1);
    assert_eq!(info.byte_order, ByteOrder::Little);
    assert_eq!(info.magic, 0x137F);
    assert_eq!(info.name_length, 14);
    assert_eq!(info.block_size, 1024);
    assert_eq!(info.zone_size, 1024);
    assert_eq!(info.inode_count, u32::from(NINODES));
    assert_eq!(info.zone_count, TOTAL_ZONES);
    assert_eq!(info.inode_map_blocks, u32::from(IMAP_BLOCKS));
    assert_eq!(info.zone_map_blocks, u32::from(ZMAP_BLOCKS));
    assert_eq!(info.first_data_zone, u32::from(FIRST_DATA_ZONE));
    assert_eq!(info.inode_table_block, INODE_TABLE_BLOCK as u32);
    assert_eq!(info.inode_size, 32);
    assert_eq!(info.inodes_per_block, 32);
    assert_eq!(info.directory_entry_size, 16);
    assert!(info.clean);
    assert_eq!(info.root_inode, ROOT_INO);
}

#[test]
fn v2_superblock_uses_the_wide_zone_count() {
    let image = build(Layout::v2());
    let fs = Minix::parse(&image).expect("parses");
    let info = fs.volume_info();
    assert_eq!(info.version, MinixVersion::V2);
    assert_eq!(info.magic, 0x2468);
    assert_eq!(info.zone_count, TOTAL_ZONES);
    assert_eq!(info.inode_size, 64);
    assert_eq!(info.inodes_per_block, 16);
}

#[test]
fn directory_tree_and_contents() {
    for layout in both_layouts() {
        let image = build(layout);
        let fs = Minix::parse(&image).expect("parses");
        let version = layout.version;
        assert_eq!(fs.by_path("/").expect("root").ino, ROOT_INO, "{version:?}");
        assert_eq!(fs.by_path("").expect("root").ino, ROOT_INO);
        let file = fs.by_path("/file.txt").expect("file.txt");
        assert_eq!(file.ino, FILE_INO);
        assert_eq!(
            fs.read_file(file).as_deref(),
            Some(FILE_TEXT),
            "{version:?}"
        );
        assert_eq!(fs.by_path("/sub/inner.txt").expect("inner").ino, FILE_INO);
        assert_eq!(fs.by_path("/sub/loop").expect("loop").ino, ROOT_INO);
        assert!(fs.by_path("/missing").is_none());
        // Root, five root entries, two subdirectory entries.
        assert_eq!(fs.entries().len(), 8, "{version:?}");
    }
}

#[test]
fn symlink_target() {
    let image = build(Layout::v1());
    let fs = Minix::parse(&image).expect("parses");
    let link = fs.by_path("/link").expect("link");
    assert_eq!(link.symlink_target.as_deref(), Some(LINK_TARGET));
    assert_eq!(fs.read_file(link).as_deref(), Some(LINK_TARGET.as_bytes()));
}

#[test]
fn zone_pointers_reach_every_indirect_level() {
    // V1: single and double indirect.
    let image = build(Layout::v1());
    let fs = Minix::parse(&image).expect("parses");
    let inode = fs.inode(BIG_INO).expect("big inode");
    let per = 512;
    assert_eq!(fs.zone_address(&inode, 0), Some(INNER_DIRECT));
    assert_eq!(fs.zone_address(&inode, 7), Some(SINGLE_DATA));
    assert_eq!(fs.zone_address(&inode, 7 + per), Some(DOUBLE_DATA));
    assert_eq!(fs.zone_address(&inode, 1), Some(0));
    let entry = fs.by_path("/big.bin").expect("big");
    assert_eq!(
        fs.read_range(entry, 7 * BLOCK as u64, 6).as_deref(),
        Some(b"SINGLE".as_slice())
    );
    assert_eq!(
        fs.read_range(entry, (7 + per) * BLOCK as u64, 6).as_deref(),
        Some(b"DOUBLE".as_slice())
    );

    // V2: the same plus triple indirect.
    let image = build(Layout::v2());
    let fs = Minix::parse(&image).expect("parses");
    let inode = fs.inode(BIG_INO).expect("big inode");
    let per = 256;
    let triple = 7 + per + per * per;
    assert_eq!(fs.zone_address(&inode, 7), Some(SINGLE_DATA));
    assert_eq!(fs.zone_address(&inode, 7 + per), Some(DOUBLE_DATA));
    assert_eq!(fs.zone_address(&inode, triple), Some(TRIPLE_DATA));
    let entry = fs.by_path("/big.bin").expect("big");
    assert_eq!(
        fs.read_range(entry, triple * BLOCK as u64, 6).as_deref(),
        Some(b"TRIPLE".as_slice())
    );
}

#[test]
fn bitmaps_and_deleted_records() {
    let image = build(Layout::v1());
    let fs = Minix::parse(&image).expect("parses");
    assert_eq!(fs.inode_allocated(ROOT_INO), Some(true));
    assert_eq!(fs.inode_allocated(FILE_INO), Some(true));
    assert_eq!(fs.inode_allocated(DELETED_INO), Some(false));
    assert_eq!(fs.zone_allocated(ROOT_ZONE), Some(true));
    assert_eq!(fs.zone_allocated(DELETED_ZONE), Some(false));
    assert_eq!(fs.zone_allocated(TOTAL_ZONES), None);

    let deleted = fs.deleted_inodes();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].ino, DELETED_INO);
    assert_eq!(deleted[0].size, 100);
    assert_eq!(deleted[0].zones, vec![DELETED_ZONE]);

    let ranges = fs.free_zone_ranges();
    assert_eq!(
        ranges,
        vec![hexcraft::minix::ZoneRange {
            start: DELETED_ZONE,
            count: TOTAL_ZONES - DELETED_ZONE,
        }]
    );
    assert!(!fs.inode_map().is_empty());
    assert!(!fs.zone_map().is_empty());
}

#[test]
fn big_endian_image() {
    let layout = Layout {
        version: MinixVersion::V2,
        order: ByteOrder::Big,
        name_length: 14,
    };
    let image = build(layout);
    let fs = Minix::parse(&image).expect("parses");
    assert_eq!(fs.volume_info().byte_order, ByteOrder::Big);
    assert_eq!(fs.volume_info().zone_count, TOTAL_ZONES);
    let file = fs.by_path("/file.txt").expect("file.txt");
    assert_eq!(fs.read_file(file).as_deref(), Some(FILE_TEXT));
    let inode = fs.inode(BIG_INO).expect("big inode");
    assert_eq!(fs.zone_address(&inode, 7), Some(SINGLE_DATA));
}

#[test]
fn long_names_widen_directory_entries() {
    let layout = Layout {
        version: MinixVersion::V1,
        order: ByteOrder::Little,
        name_length: 30,
    };
    let image = build(layout);
    let fs = Minix::parse(&image).expect("parses");
    let info = fs.volume_info();
    assert_eq!(info.magic, 0x138F);
    assert_eq!(info.name_length, 30);
    assert_eq!(info.directory_entry_size, 32);
    assert_eq!(fs.by_path("/file.txt").expect("file").ino, FILE_INO);
    assert_eq!(fs.by_path("/sub/inner.txt").expect("inner").ino, FILE_INO);
}

#[test]
fn truncated_and_bad_images() {
    let image = build(Layout::v1());
    assert!(matches!(
        Minix::parse(&[]),
        Err(MinixError::TooShort { .. })
    ));
    assert!(matches!(
        Minix::parse(&image[..1024]),
        Err(MinixError::TooShort { .. })
    ));
    assert!(matches!(
        Minix::parse(&image[..1024 + 4]),
        Err(MinixError::TooShort { .. })
    ));

    // Superblock only: parses, but no inode or bitmap is reachable.
    let fs = Minix::parse(&image[..1024 + 24]).expect("superblock-only parses");
    assert!(fs.entries().is_empty());

    let mut bad = image.clone();
    bad[1024 + 16] ^= 0xFF;
    bad[1024 + 17] ^= 0xFF;
    assert!(matches!(Minix::parse(&bad), Err(MinixError::BadMagic)));

    // A V3 superblock is recognized and refused: no V1/V2 magic, the V3 one
    // after the 32-bit counters.
    let mut v3 = image.clone();
    put_u16(&mut v3, 1024 + 16, 0, ByteOrder::Little);
    put_u16(&mut v3, 1024 + 24, 0x4D5A, ByteOrder::Little);
    assert!(matches!(
        Minix::parse(&v3),
        Err(MinixError::UnsupportedVersion(3))
    ));

    // Zero inode count.
    let mut empty = image.clone();
    put_u16(&mut empty, 1024, 0, ByteOrder::Little);
    assert!(matches!(
        Minix::parse(&empty),
        Err(MinixError::InvalidSuperblock(_))
    ));
}

#[test]
fn hostile_pointers_are_bounded() {
    // A direct zone pointer outside the image.
    let mut image = build(Layout::v1());
    put_u16(
        &mut image,
        Layout::v1().inode_offset(BIG_INO) + 14,
        0xFFFF,
        ByteOrder::Little,
    );
    let fs = Minix::parse(&image).expect("parses");
    let inode = fs.inode(BIG_INO).expect("inode still reads");
    assert_eq!(fs.zone_address(&inode, 0), Some(0xFFFF));
    let entry = fs.by_path("/big.bin").expect("entry");
    assert!(fs.read_range(entry, 0, 4).is_none());

    // An indirect pointer outside the image.
    let mut image = build(Layout::v1());
    write_pointer(&mut image, SINGLE_IND, 0, 0xFFFF, Layout::v1());
    let fs = Minix::parse(&image).expect("parses");
    let entry = fs.by_path("/big.bin").expect("entry");
    assert!(fs.read_range(entry, 7 * BLOCK as u64, 4).is_none());

    // An enormous size is over the read cap.
    let mut image = build(Layout::v1());
    put_u32(
        &mut image,
        Layout::v1().inode_offset(FILE_INO) + 4,
        u32::MAX,
        ByteOrder::Little,
    );
    let fs = Minix::parse(&image).expect("parses");
    let entry = fs.by_path("/file.txt").expect("entry");
    assert_eq!(entry.size, u32::MAX);
    assert!(fs.read_file(entry).is_none());
    // A short range still maps only the touched zone.
    assert!(fs.read_range(entry, 0, 4).is_some());
}

#[test]
fn cyclic_directory_is_bounded() {
    let image = build(Layout::v2());
    let fs = Minix::parse(&image).expect("parses");
    assert_eq!(fs.by_path("/sub/loop").expect("loop").ino, ROOT_INO);
    let files = fs
        .entries()
        .into_iter()
        .filter(|entry| entry.path == "/file.txt")
        .count();
    assert_eq!(files, 1);
}
