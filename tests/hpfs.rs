//! Tests for the HPFS reader, against a synthetic volume image.

use hexcraft::hpfs::{
    Attributes, FileExtent, HPFS_DNODE_MAGIC, HPFS_FNODE_MAGIC, HPFS_SPARE_MAGIC, HPFS_SUPER_MAGIC,
    HPFS_SUPER_MAGIC1, Hpfs, HpfsError,
};

const SECTOR: usize = 512;
const IMAGE_SECTORS: usize = 256;

const SUPERBLOCK: u32 = 16;
const SPARE_BLOCK: u32 = 17;
const BITMAP_TABLE: u32 = 18;
const BITMAP: u32 = 20;
const ROOT_FNODE: u32 = 24;
const ROOT_DNODE: u32 = 28;
const FILE_FNODE: u32 = 32;
const SUB_FNODE: u32 = 36;
const SUB_DNODE: u32 = 40;
const INNER_FNODE: u32 = 44;
const SPARSE_FNODE: u32 = 48;
const FILE_EXTENT1: u32 = 52;
const FILE_EXTENT2: u32 = 56;
const INNER_DATA: u32 = 60;
const SPARSE_EXTENT1: u32 = 64;
const SPARSE_EXTENT2: u32 = 68;
const DIRBAND_START: u32 = 192;
const DIRBAND_SECTORS: u32 = 8;
const DIRBAND_BITMAP: u32 = 196;
const SPARE_DNODE1: u32 = 220;
const SPARE_DNODE2: u32 = 224;

const FILE_SIZE: u32 = 1500;
const SPARSE_SIZE: u32 = 3 * 512 + 100;
const EA_BLOB: &[u8] = b".LONGNAME\x00hello world\x00";
const FILE_MTIME: u32 = 1_700_000_000;
const FILE_ATIME: u32 = 1_700_000_100;
const FILE_CTIME: u32 = 1_699_000_000;

fn image() -> Vec<u8> {
    build_image(SUB_FNODE, None)
}

fn build_image(sub_fnode: u32, root_first_down: Option<u32>) -> Vec<u8> {
    let mut bytes = vec![0u8; IMAGE_SECTORS * SECTOR];
    write_boot(&mut bytes);
    write_superblock(&mut bytes);
    write_spare_block(&mut bytes);
    write_bitmaps(&mut bytes);
    write_bad_blocks(&mut bytes);
    write_fnode(
        &mut bytes,
        ROOT_FNODE,
        "ROOT",
        0,
        0x0100,
        &[(0, 4, ROOT_DNODE)],
        2048,
        &[],
    );
    write_fnode(
        &mut bytes,
        FILE_FNODE,
        "FILE.TXT",
        ROOT_FNODE,
        0,
        &[(0, 2, FILE_EXTENT1), (2, 1, FILE_EXTENT2)],
        FILE_SIZE,
        EA_BLOB,
    );
    write_fnode(
        &mut bytes,
        SUB_FNODE,
        "SUB",
        ROOT_FNODE,
        0x0100,
        &[(0, 4, SUB_DNODE)],
        2048,
        &[],
    );
    write_fnode(
        &mut bytes,
        INNER_FNODE,
        "INNER.BIN",
        SUB_FNODE,
        0,
        &[(0, 1, INNER_DATA)],
        10,
        &[],
    );
    write_fnode(
        &mut bytes,
        SPARSE_FNODE,
        "SPARSE.BIN",
        ROOT_FNODE,
        0,
        &[(0, 1, SPARSE_EXTENT1), (3, 1, SPARSE_EXTENT2)],
        SPARSE_SIZE,
        &[],
    );
    write_root_dnode(&mut bytes, sub_fnode, root_first_down);
    write_sub_dnode(&mut bytes);
    write_data(&mut bytes);
    bytes
}

fn file_content() -> Vec<u8> {
    let mut data = vec![0xAA; 512];
    data.extend(vec![0xBB; 512]);
    data.extend(vec![0xCC; 476]);
    data
}

fn sparse_content() -> Vec<u8> {
    let mut data = vec![0x5A; 512];
    data.extend(vec![0; 1024]);
    data.extend(vec![0x5B; 100]);
    data
}

#[test]
fn parses_volume_information() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();
    let info = fs.volume_info();
    assert_eq!(info.oem, "IBM  4.5");
    assert_eq!(info.bytes_per_sector, 512);
    assert_eq!(info.sectors_per_cluster, 1);
    assert_eq!(info.reserved_sectors, 1);
    assert_eq!(info.fat_count, 1);
    assert_eq!(info.root_entries, 0);
    assert_eq!(info.media_byte, 0xF8);
    assert_eq!(info.sectors_per_fat, 0);
    assert_eq!(info.sectors_per_track, 63);
    assert_eq!(info.heads, 255);
    assert_eq!(info.drive_number, 0x80);
    assert_eq!(info.boot_signature, 0x28);
    assert_eq!(info.hidden_sectors, 63);
    assert_eq!(info.boot_total_sectors, IMAGE_SECTORS as u32);
    assert_eq!(info.hpfs_id, "HPFS");
    assert_eq!(info.volume_label, "TESTVOL");
    assert_eq!(info.volume_serial, 0x1234_5678);
    assert_eq!(info.magic, HPFS_SUPER_MAGIC);
    assert_eq!(info.magic1, HPFS_SUPER_MAGIC1);
    assert_eq!(info.version, 2);
    assert_eq!(info.func_version, 2);
    assert_eq!(info.root_fnode, ROOT_FNODE);
    assert_eq!(info.total_sectors, IMAGE_SECTORS as u32);
    assert_eq!(info.bad_block_count, 3);
    assert_eq!(info.bitmap_list, BITMAP_TABLE);
    assert_eq!(info.spare_bitmap_list, 0);
    assert_eq!(info.bad_block_list, 240);
    assert_eq!(info.spare_bad_block_list, 0);
    assert_eq!(info.last_checked, 1_600_000_000);
    assert_eq!(info.last_optimized, 1_600_000_500);
    assert_eq!(info.dir_band_sectors, DIRBAND_SECTORS);
    assert_eq!(info.dir_band_start, DIRBAND_START);
    assert_eq!(info.dir_band_end, DIRBAND_START + DIRBAND_SECTORS);
    assert_eq!(info.dir_band_bitmap, DIRBAND_BITMAP);
    assert_eq!(info.volume_name, "HPFSTEST");
    assert_eq!(info.user_id_table, 0);
    assert_eq!(info.spare_dnodes, vec![SPARE_DNODE1, SPARE_DNODE2]);
    assert_eq!(info.spare.magic, HPFS_SPARE_MAGIC);
    assert_eq!(info.spare.magic1, 0xFA52_29C5);
    assert!(info.spare.dirty);
    assert!(!info.spare.spare_dir_used);
    assert!(info.spare.hotfixes_used);
    assert!(!info.spare.bad_sector);
    assert!(!info.spare.fast_format);
    assert_eq!(info.spare.hotfix_map, 0x1234);
    assert_eq!(info.spare.spares_used, 1);
    assert_eq!(info.spare.spares, 8);
    assert_eq!(info.spare.dnode_spares_free, 98);
    assert_eq!(info.spare.dnode_spares, 2);
    assert_eq!(info.spare.code_page_dir, 0x5678);
    assert_eq!(info.spare.code_pages, 3);
    assert_eq!(info.bad_blocks, vec![100, 200, 300]);
    // Sectors 0..64 are marked used, the other 192 of the 256 are free.
    assert_eq!(info.free_sectors, Some(192));
    // The eight-sector directory band holds two dnodes, both free.
    assert_eq!(info.dir_band_free_dnodes, Some(2));
}

#[test]
fn builds_the_entry_tree() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();
    let entries = fs.entries();
    assert_eq!(entries.len(), 5);

    let root = fs.by_path("/").unwrap();
    assert!(root.is_dir);
    assert_eq!(root.fnode, ROOT_FNODE);

    let file = fs.by_path("/FILE.TXT").unwrap();
    assert_eq!(file.name, "FILE.TXT");
    assert!(!file.is_dir);
    assert_eq!(file.size, u64::from(FILE_SIZE));
    assert_eq!(file.fnode, FILE_FNODE);
    assert_eq!(file.parent_fnode, ROOT_FNODE);
    assert_eq!(file.fnode_name, "FILE.TXT");
    assert_eq!(file.modified, FILE_MTIME);
    assert_eq!(file.accessed, FILE_ATIME);
    assert_eq!(file.created, FILE_CTIME);
    assert!(file.attributes.read_only());
    assert!(file.attributes.archive());
    assert!(!file.attributes.directory());
    assert_eq!(file.ea_size, EA_BLOB.len() as u64);
    assert_eq!(file.acl_size, 0);

    let sub = fs.by_path("/SUB").unwrap();
    assert!(sub.is_dir);
    assert_eq!(sub.size, 0);
    assert!(sub.attributes.directory());

    let inner = fs.by_path("/SUB/INNER.BIN").unwrap();
    assert_eq!(inner.name, "INNER.BIN");
    assert_eq!(inner.size, 10);
    assert_eq!(inner.fnode, INNER_FNODE);
    assert_eq!(inner.parent_fnode, SUB_FNODE);

    let sparse = fs.by_path("/SPARSE.BIN").unwrap();
    assert!(sparse.attributes.hidden());
    assert!(sparse.attributes.system());
    assert_eq!(sparse.size, u64::from(SPARSE_SIZE));
}

#[test]
fn looks_up_paths() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();
    assert!(fs.by_path("/FILE.TXT").is_some());
    assert!(fs.by_path("FILE.TXT").is_some());
    assert!(fs.by_path("file.txt").is_some());
    assert!(fs.by_path("\\SUB\\INNER.BIN").is_some());
    assert!(fs.by_path("/SUB/").is_some());
    assert!(fs.by_path("/missing").is_none());
    assert!(fs.by_path("SUB/missing").is_none());
}

#[test]
fn reads_file_contents() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();

    let file = fs.by_path("/FILE.TXT").unwrap();
    assert_eq!(fs.read_file(file).unwrap(), file_content());

    let inner = fs.by_path("/SUB/INNER.BIN").unwrap();
    assert_eq!(fs.read_file(inner).unwrap(), b"0123456789".to_vec());

    let sparse = fs.by_path("/SPARSE.BIN").unwrap();
    assert_eq!(fs.read_file(sparse).unwrap(), sparse_content());

    let sub = fs.by_path("/SUB").unwrap();
    assert!(fs.read_file(sub).is_none());
}

#[test]
fn returns_extended_attributes() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();
    let file = fs.by_path("/FILE.TXT").unwrap();
    assert_eq!(fs.extended_attributes(file), EA_BLOB);
    assert!(fs.access_control_list(file).is_empty());
    let sub = fs.by_path("/SUB").unwrap();
    assert!(fs.extended_attributes(sub).is_empty());
}

#[test]
fn exposes_extents_and_ranges() {
    let image = image();
    let fs = Hpfs::parse(&image, 512).unwrap();
    let file = fs.by_path("/FILE.TXT").unwrap();
    assert_eq!(
        fs.extents(file),
        [
            FileExtent {
                file_sector: 0,
                length: 2,
                disk_sector: FILE_EXTENT1,
            },
            FileExtent {
                file_sector: 2,
                length: 1,
                disk_sector: FILE_EXTENT2,
            },
        ]
    );

    let data = fs.read_range(file, 500, 100).unwrap();
    assert_eq!(data[..12], [0xAA; 12]);
    assert_eq!(data[12..], [0xBB; 88]);
    assert!(
        fs.read_range(file, u64::from(FILE_SIZE), 10)
            .unwrap()
            .is_empty()
    );
    assert!(fs.read_range(file, 0, 0).unwrap().is_empty());
    assert_eq!(fs.read_range(fs.by_path("/SUB").unwrap(), 0, 10), None);

    // Holes read as zeros, in the middle and at the tail.
    let sparse = fs.by_path("/SPARSE.BIN").unwrap();
    let data = fs.read_range(sparse, 400, 200).unwrap();
    assert_eq!(data[..112], [0x5A; 112]);
    assert!(data[112..].iter().all(|&byte| byte == 0));
    let data = fs.read_range(sparse, 1500, 1000).unwrap();
    assert_eq!(data.len(), SPARSE_SIZE as usize - 1500);
    assert!(data[..36].iter().all(|&byte| byte == 0));
    assert!(data[36..].iter().all(|&byte| byte == 0x5B));
}

#[test]
fn lists_deleted_dirents() {
    let mut bytes = image();
    let mut dnode = DnodeBuilder::new(DIRBAND_START, ROOT_FNODE, true);
    dnode.entry(b"\x00", 0, 0, 0, 0, 0, 0, None, true, false);
    dnode.entry(
        b"LOST.TXT",
        FILE_FNODE,
        Attributes::ARCHIVE,
        FILE_SIZE,
        FILE_MTIME,
        FILE_ATIME,
        FILE_CTIME,
        None,
        false,
        false,
    );
    dnode.entry(b"\xFF", 0, 0, 0, 0, 0, 0, None, false, true);
    write_dnode(&mut bytes, DIRBAND_START, &dnode.finish());

    let fs = Hpfs::parse(&bytes, 512).unwrap();
    let deleted = fs.deleted_dirents();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].dnode, DIRBAND_START);
    assert_eq!(deleted[0].name, "LOST.TXT");
    assert_eq!(deleted[0].fnode, FILE_FNODE);
    assert_eq!(deleted[0].size, FILE_SIZE);
    assert_eq!(fs.read_deleted(&deleted[0]).unwrap(), file_content());
}

#[test]
fn hostile_deleted_dirents_are_bounded() {
    // The directory band bitmap points outside the image.
    let mut bytes = image();
    put_u32(&mut bytes, SUPERBLOCK as usize * SECTOR + 0x3C, 0xFFFF_FFFF);
    let fs = Hpfs::parse(&bytes, 512).unwrap();
    assert!(fs.deleted_dirents().is_empty());

    // A stale dirent whose fnode cannot be read.
    let mut bytes = image();
    let mut dnode = DnodeBuilder::new(DIRBAND_START, ROOT_FNODE, true);
    dnode.entry(b"LOST.TXT", 0xFFFF, 0, 10, 0, 0, 0, None, false, false);
    write_dnode(&mut bytes, DIRBAND_START, &dnode.finish());
    let fs = Hpfs::parse(&bytes, 512).unwrap();
    let deleted = fs.deleted_dirents();
    assert_eq!(deleted.len(), 1);
    assert!(fs.read_deleted(&deleted[0]).is_none());
}

#[test]
fn rejects_a_bad_boot_sector() {
    let mut bad = image();
    bad[510] = 0;
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadBootSector)
    ));

    let mut bad = image();
    bad[0x36] = b'X';
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadBootSector)
    ));

    let mut bad = image();
    bad[0x0B] = 0;
    bad[0x0C] = 0;
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadBootSector)
    ));
}

#[test]
fn rejects_bad_magic() {
    let mut bad = image();
    bad[SUPERBLOCK as usize * SECTOR] ^= 0xFF;
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadSuperblockMagic(_))
    ));

    let mut bad = image();
    bad[ROOT_FNODE as usize * SECTOR] ^= 0xFF;
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadFnodeMagic {
            fnode: ROOT_FNODE,
            ..
        })
    ));

    let mut bad = image();
    bad[ROOT_DNODE as usize * SECTOR] ^= 0xFF;
    assert!(matches!(
        Hpfs::parse(&bad, 512),
        Err(HpfsError::BadDnodeMagic {
            dnode: ROOT_DNODE,
            ..
        })
    ));
}

#[test]
fn rejects_truncated_images() {
    assert!(matches!(
        Hpfs::parse(&[], 512),
        Err(HpfsError::Truncated { .. })
    ));
    let image = image();
    assert!(matches!(
        Hpfs::parse(&image[..SECTOR], 512),
        Err(HpfsError::Truncated { .. })
    ));
    // The superblock is present, the root fnode is not.
    assert!(matches!(
        Hpfs::parse(&image[..ROOT_FNODE as usize * SECTOR], 512),
        Err(HpfsError::Truncated { .. })
    ));
    // The root fnode is present, its dnode is not.
    assert!(matches!(
        Hpfs::parse(&image[..ROOT_DNODE as usize * SECTOR], 512),
        Err(HpfsError::Truncated { .. })
    ));
    assert!(matches!(
        Hpfs::parse(&image, 0),
        Err(HpfsError::InvalidSectorSize)
    ));
}

#[test]
fn terminates_on_cyclic_chains() {
    // SUB's dirent points back at the root fnode.
    let loop_image = build_image(ROOT_FNODE, None);
    let fs = Hpfs::parse(&loop_image, 512).unwrap();
    assert_eq!(fs.entries().len(), 4);
    assert!(fs.by_path("/SUB").unwrap().is_dir);
    assert!(fs.by_path("/SUB/SUB").is_none());

    // The root dnode's first sentinel points down at the root dnode itself.
    let dnode_loop = build_image(SUB_FNODE, Some(ROOT_DNODE));
    let fs = Hpfs::parse(&dnode_loop, 512).unwrap();
    assert_eq!(fs.entries().len(), 5);
}

#[test]
fn survives_hostile_fields() {
    // A B+tree entry count beyond the fnode's capacity.
    let mut bad = image();
    bad[ROOT_FNODE as usize * SECTOR + 0x3D] = 200;
    assert!(Hpfs::parse(&bad, 512).is_err());

    // A dnode first-free pointer past the block.
    let mut bad = image();
    poke_u32(&mut bad, ROOT_DNODE as usize * SECTOR + 4, 0xFFFF_FFFF);
    assert!(Hpfs::parse(&bad, 512).is_err());

    // An extent pointing outside the image: the tree still lists the file,
    // but its contents cannot be read.
    let mut bad = image();
    poke_u32(
        &mut bad,
        FILE_FNODE as usize * SECTOR + 0x40 + 8,
        0xFFFF_FFFF,
    );
    let fs = Hpfs::parse(&bad, 512).unwrap();
    assert!(fs.by_path("/FILE.TXT").is_some());
    assert!(fs.read_file(fs.by_path("/FILE.TXT").unwrap()).is_none());

    // Random bytes are rejected, never panicked on.
    assert!(Hpfs::parse(&vec![0xFF; 4096], 512).is_err());
    assert!(Hpfs::parse(&vec![0x00; 4096], 512).is_err());
}

// ---------------------------------------------------------------------------
// Synthetic image builder
// ---------------------------------------------------------------------------

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn poke_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn sector_mut(bytes: &mut [u8], sector: u32) -> &mut [u8] {
    let offset = sector as usize * SECTOR;
    &mut bytes[offset..offset + SECTOR]
}

fn write_boot(bytes: &mut [u8]) {
    let boot = sector_mut(bytes, 0);
    boot[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    boot[3..11].copy_from_slice(b"IBM  4.5");
    put_u16(boot, 0x0B, 512);
    boot[0x0D] = 1;
    put_u16(boot, 0x0E, 1);
    boot[0x10] = 1;
    put_u16(boot, 0x11, 0);
    put_u16(boot, 0x13, IMAGE_SECTORS as u16);
    boot[0x15] = 0xF8;
    put_u16(boot, 0x16, 0);
    put_u16(boot, 0x18, 63);
    put_u16(boot, 0x1A, 255);
    put_u32(boot, 0x1C, 63);
    put_u32(boot, 0x20, IMAGE_SECTORS as u32);
    boot[0x24] = 0x80;
    boot[0x26] = 0x28;
    put_u32(boot, 0x27, 0x1234_5678);
    boot[0x2B..0x36].copy_from_slice(b"TESTVOL    ");
    boot[0x36..0x3E].copy_from_slice(b"HPFS    ");
    put_u16(boot, 510, 0xAA55);
}

fn write_superblock(bytes: &mut [u8]) {
    let sb = sector_mut(bytes, SUPERBLOCK);
    put_u32(sb, 0x00, HPFS_SUPER_MAGIC);
    put_u32(sb, 0x04, HPFS_SUPER_MAGIC1);
    sb[0x08] = 2;
    sb[0x09] = 2;
    put_u32(sb, 0x0C, ROOT_FNODE);
    put_u32(sb, 0x10, IMAGE_SECTORS as u32);
    put_u32(sb, 0x14, 3);
    put_u32(sb, 0x18, BITMAP_TABLE);
    put_u32(sb, 0x1C, 0);
    put_u32(sb, 0x20, 240);
    put_u32(sb, 0x24, 0);
    put_u32(sb, 0x28, 1_600_000_000);
    put_u32(sb, 0x2C, 1_600_000_500);
    put_u32(sb, 0x30, DIRBAND_SECTORS);
    put_u32(sb, 0x34, DIRBAND_START);
    put_u32(sb, 0x38, DIRBAND_START + DIRBAND_SECTORS);
    put_u32(sb, 0x3C, DIRBAND_BITMAP);
    sb[0x40..0x48].copy_from_slice(b"HPFSTEST");
    put_u32(sb, 0x60, 0);
}

fn write_spare_block(bytes: &mut [u8]) {
    let spare = sector_mut(bytes, SPARE_BLOCK);
    put_u32(spare, 0x00, 0xF991_1849);
    put_u32(spare, 0x04, 0xFA52_29C5);
    spare[0x08] = 0x05; // dirty and hotfixes used
    put_u32(spare, 0x0C, 0x1234);
    put_u32(spare, 0x10, 1); // spares used
    put_u32(spare, 0x14, 8); // spares
    put_u32(spare, 0x18, 98); // spare dnodes free
    put_u32(spare, 0x1C, 2);
    put_u32(spare, 0x20, 0x5678); // code page dir
    put_u32(spare, 0x24, 3); // code pages
    put_u32(spare, 0x6C, SPARE_DNODE1);
    put_u32(spare, 0x70, SPARE_DNODE2);
}

fn write_bad_blocks(bytes: &mut [u8]) {
    let list = sector_mut(bytes, 240);
    put_u32(list, 0, 0);
    put_u32(list, 4, 100);
    put_u32(list, 8, 200);
    put_u32(list, 12, 300);
}

fn write_bitmaps(bytes: &mut [u8]) {
    let table = sector_mut(bytes, BITMAP_TABLE);
    put_u32(table, 0, BITMAP);

    // The first 64 sectors are used, the rest of the 256 are free.
    let bitmap = sector_mut(bytes, BITMAP);
    bitmap.fill(0xFF);
    for sector in 0..64usize {
        bitmap[sector / 8] &= !(1u8 << (sector % 8));
    }

    // Two dnodes in the directory band, both free.
    sector_mut(bytes, DIRBAND_BITMAP).fill(0xFF);
}

fn write_fnode(
    bytes: &mut [u8],
    number: u32,
    name: &str,
    parent: u32,
    flags: u16,
    extents: &[(u32, u32, u32)],
    file_size: u32,
    ea: &[u8],
) {
    let fnode = sector_mut(bytes, number);
    put_u32(fnode, 0x00, HPFS_FNODE_MAGIC);
    fnode[0x0C] = name.len() as u8;
    fnode[0x0D..0x0D + name.len()].copy_from_slice(name.as_bytes());
    put_u32(fnode, 0x1C, parent);
    put_u16(fnode, 0x36, flags);

    fnode[0x38] = 0; // leaf node
    fnode[0x3C] = (8 - extents.len()) as u8;
    fnode[0x3D] = extents.len() as u8;
    put_u16(fnode, 0x3E, (8 + extents.len() * 12) as u16);
    for (index, &(file_sector, length, disk_sector)) in extents.iter().enumerate() {
        let at = 0x40 + index * 12;
        put_u32(fnode, at, file_sector);
        put_u32(fnode, at + 4, length);
        put_u32(fnode, at + 8, disk_sector);
    }

    put_u32(fnode, 0xA0, file_size);
    if !ea.is_empty() {
        put_u16(fnode, 0x34, ea.len() as u16);
        put_u16(fnode, 0xB8, 0xC4);
        fnode[0xC4..0xC4 + ea.len()].copy_from_slice(ea);
    }
}

struct DnodeBuilder {
    bytes: Vec<u8>,
    first_free: usize,
}

impl DnodeBuilder {
    fn new(dnode: u32, up: u32, root: bool) -> Self {
        let mut bytes = vec![0u8; 4 * SECTOR];
        put_u32(&mut bytes, 0x00, HPFS_DNODE_MAGIC);
        bytes[0x08] = u8::from(root);
        put_u32(&mut bytes, 0x0C, up);
        put_u32(&mut bytes, 0x10, dnode);
        Self {
            bytes,
            first_free: 20,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        name: &[u8],
        fnode: u32,
        attributes: u8,
        size: u32,
        modified: u32,
        accessed: u32,
        created: u32,
        down: Option<u32>,
        first: bool,
        last: bool,
    ) {
        let extra = usize::from(down.is_some()) * 4;
        let length = (31 + name.len() + extra + 3) & !3;
        let at = self.first_free;
        let bytes = &mut self.bytes;
        put_u16(bytes, at, length as u16);
        let mut flags = 0u8;
        if first {
            flags |= 0x01;
        }
        if down.is_some() {
            flags |= 0x04;
        }
        if last {
            flags |= 0x08;
        }
        bytes[at + 2] = flags;
        bytes[at + 3] = attributes;
        put_u32(bytes, at + 4, fnode);
        put_u32(bytes, at + 8, modified);
        put_u32(bytes, at + 12, size);
        put_u32(bytes, at + 16, accessed);
        put_u32(bytes, at + 20, created);
        bytes[at + 0x1E] = name.len() as u8;
        bytes[at + 0x1F..at + 0x1F + name.len()].copy_from_slice(name);
        if let Some(pointer) = down {
            put_u32(bytes, at + length - 4, pointer);
        }
        self.first_free += length;
    }

    fn finish(mut self) -> Vec<u8> {
        put_u32(&mut self.bytes, 0x04, self.first_free as u32);
        self.bytes
    }
}

fn write_dnode(bytes: &mut [u8], dnode: u32, data: &[u8]) {
    let offset = dnode as usize * SECTOR;
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

fn write_root_dnode(bytes: &mut [u8], sub_fnode: u32, first_down: Option<u32>) {
    let mut dnode = DnodeBuilder::new(ROOT_DNODE, ROOT_FNODE, true);
    dnode.entry(b"\x00", 0, 0, 0, 0, 0, 0, first_down, true, false);
    dnode.entry(
        b"FILE.TXT",
        FILE_FNODE,
        Attributes::READ_ONLY | Attributes::ARCHIVE,
        FILE_SIZE,
        FILE_MTIME,
        FILE_ATIME,
        FILE_CTIME,
        None,
        false,
        false,
    );
    dnode.entry(
        b"SPARSE.BIN",
        SPARSE_FNODE,
        Attributes::HIDDEN | Attributes::SYSTEM,
        SPARSE_SIZE,
        1_650_000_000,
        1_650_000_100,
        1_640_000_000,
        None,
        false,
        false,
    );
    dnode.entry(
        b"SUB",
        sub_fnode,
        Attributes::DIRECTORY,
        0,
        1_660_000_000,
        1_660_000_100,
        1_650_000_000,
        None,
        false,
        false,
    );
    dnode.entry(b"\xFF", 0, 0, 0, 0, 0, 0, None, false, true);
    write_dnode(bytes, ROOT_DNODE, &dnode.finish());
}

fn write_sub_dnode(bytes: &mut [u8]) {
    let mut dnode = DnodeBuilder::new(SUB_DNODE, SUB_FNODE, true);
    dnode.entry(b"\x00", 0, 0, 0, 0, 0, 0, None, true, false);
    dnode.entry(
        b"INNER.BIN",
        INNER_FNODE,
        Attributes::ARCHIVE,
        10,
        1_670_000_000,
        1_670_000_100,
        1_660_000_000,
        None,
        false,
        false,
    );
    dnode.entry(b"\xFF", 0, 0, 0, 0, 0, 0, None, false, true);
    write_dnode(bytes, SUB_DNODE, &dnode.finish());
}

fn write_data(bytes: &mut [u8]) {
    sector_mut(bytes, FILE_EXTENT1).fill(0xAA);
    sector_mut(bytes, FILE_EXTENT1 + 1).fill(0xBB);
    sector_mut(bytes, FILE_EXTENT2).fill(0xCC);
    sector_mut(bytes, INNER_DATA)[..10].copy_from_slice(b"0123456789");
    sector_mut(bytes, SPARSE_EXTENT1).fill(0x5A);
    sector_mut(bytes, SPARSE_EXTENT2).fill(0x5B);
}
