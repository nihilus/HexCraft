//! Tests for opening any filesystem, with or without a partition table.

use hexcraft::volume::{
    Item, RecoveredNode, RecoveredTree, Volume, set_modified_time, volume_ranges,
};

const SECTOR: usize = 512;

/// A FAT12 volume with a live file `A.TXT` and a deleted one.
fn fat12_image() -> Vec<u8> {
    let mut image = vec![0u8; 2880 * SECTOR];
    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    image[11..13].copy_from_slice(&512u16.to_le_bytes());
    image[13] = 1; // sectors per cluster
    image[14] = 1; // reserved sectors
    image[16] = 2; // FATs
    image[17..19].copy_from_slice(&224u16.to_le_bytes());
    image[19..21].copy_from_slice(&2880u16.to_le_bytes());
    image[21] = 0xF0;
    image[22] = 9; // sectors per FAT
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;
    for copy in 0..2 {
        let base = (1 + copy * 9) * SECTOR;
        image[base..base + 5].copy_from_slice(&[0xF0, 0xFF, 0xFF, 0xFF, 0x0F]);
    }
    let root = 19 * SECTOR;
    let data = root + 14 * SECTOR;
    for (slot, name, cluster, content) in [
        (0, b"A       TXT", 2u16, &b"fat12"[..]),
        (1, b"\xE5LD     TXT", 3, b"gone!"),
    ] {
        let entry = root + slot * 32;
        image[entry..entry + 11].copy_from_slice(name);
        image[entry + 11] = 0x20;
        image[entry + 26..entry + 28].copy_from_slice(&cluster.to_le_bytes());
        image[entry + 28..entry + 32].copy_from_slice(&(content.len() as u32).to_le_bytes());
        let start = data + usize::from(cluster - 2) * SECTOR;
        image[start..start + content.len()].copy_from_slice(content);
    }
    image
}

/// An MBR disk whose second slot holds `volume` from sector 4.
fn mbr_disk(volume: &[u8]) -> Vec<u8> {
    let mut disk = vec![0u8; 4 * SECTOR];
    let entry = 446 + 16;
    disk[entry + 4] = 0x01;
    disk[entry + 8..entry + 12].copy_from_slice(&4u32.to_le_bytes());
    let sectors = (volume.len() / SECTOR) as u32;
    disk[entry + 12..entry + 16].copy_from_slice(&sectors.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk.extend_from_slice(volume);
    disk
}

#[test]
fn a_volume_lists_and_reads_its_files() {
    let image = fat12_image();
    let volume = Volume::open(&image, SECTOR).unwrap();
    assert_eq!(volume.kind(), "FAT12");
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert!(!volume.items()[live].deleted);
    assert_eq!(volume.read(live).unwrap(), b"fat12");
    let deleted = volume.items().iter().position(|item| item.deleted).unwrap();
    assert_eq!(volume.read(deleted).unwrap(), b"gone!");
    assert_eq!(volume.read(volume.items().len()), None);
}

#[test]
fn volumes_are_found_behind_a_partition_table() {
    let volume = fat12_image();
    let whole = volume_ranges(&volume, SECTOR);
    assert_eq!((whole[0].start, whole[0].partition), (0, None));

    let disk = mbr_disk(&volume);
    let ranges = volume_ranges(&disk, SECTOR);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].start, 4 * SECTOR);
    assert_eq!(ranges[0].length, volume.len());
    assert_eq!(ranges[0].partition, Some(2));
    assert!(Volume::open(&disk[ranges[0].start..], SECTOR).is_some());
}

#[test]
fn noise_is_no_volume() {
    let noise: Vec<u8> = (0..200_000u32).map(|i| (i * 7 + 3) as u8).collect();
    assert!(Volume::open(&noise, SECTOR).is_none());
    assert!(volume_ranges(&noise, SECTOR).is_empty());
    assert!(Volume::open(b"", SECTOR).is_none());
}

#[test]
fn the_browser_lists_partitions_and_recovers_files() {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-volume-{}-recover", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut app = hexcraft::app::HexCraftApp::default();
    app.list_volumes(mbr_disk(&fat12_image()), SECTOR);
    assert!(
        app.fs_kinds.contains("partition 2: FAT12"),
        "{}",
        app.fs_kinds
    );
    assert!(app.fs_error.is_none());

    let all: Vec<usize> = (0..app.fs_entries.len()).collect();
    app.extract_fs_entries(&all, &directory);
    assert_eq!(
        std::fs::read(directory.join("partition2/A.TXT")).unwrap(),
        b"fat12"
    );
    assert!(app.status.contains("Recovered 2 file(s)"), "{}", app.status);
    std::fs::remove_dir_all(&directory).unwrap();

    app.list_volumes(vec![0; 4096], SECTOR);
    assert!(app.fs_entries.is_empty());
    assert!(app.fs_error.is_some());
}

#[test]
fn extraction_stays_below_the_output_directory() {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-volume-{}-escape", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let mut image = fat12_image();
    // A directory entry whose name is `..` must not climb out.
    let entry = 19 * SECTOR;
    image[entry..entry + 11].copy_from_slice(b"..         ");
    let volume = Volume::open(&image, SECTOR).unwrap();
    for index in 0..volume.items().len() {
        if let hexcraft::volume::Extracted::File(path) = volume.extract(index, &directory).unwrap()
        {
            assert!(path.starts_with(&directory), "{path:?}");
        }
    }
    let _ = std::fs::remove_dir_all(&directory);
}

// ---------------------------------------------------------------------------
// Deleted inodes surfaced by Volume (builders mirror tests/qnx.rs and
// tests/minix.rs, trimmed to a live file and one deleted inode)
// ---------------------------------------------------------------------------

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// A QNX4 volume: `hello.txt` is live, inode 18 is a deleted file whose
/// record still points at its data (`inner`).
fn qnx4_volume_image() -> Vec<u8> {
    const BLOCK: usize = 512;
    fn inode_record(
        name: &[u8],
        size: u32,
        first_block: u32,
        xblk: u32,
        mode: u16,
        nlink: u16,
    ) -> [u8; 64] {
        let mut raw = [0u8; 64];
        raw[..name.len().min(16)].copy_from_slice(&name[..name.len().min(16)]);
        put32(&mut raw, 16, size);
        put32(&mut raw, 20, first_block);
        put32(&mut raw, 24, 1);
        put32(&mut raw, 28, xblk);
        put32(&mut raw, 32, 100);
        put32(&mut raw, 36, 200);
        put32(&mut raw, 40, 300);
        put32(&mut raw, 44, 400);
        put16(&mut raw, 48, 1);
        put16(&mut raw, 50, mode);
        put16(&mut raw, 52, 10);
        put16(&mut raw, 54, 20);
        put16(&mut raw, 56, nlink);
        raw[62] = 1;
        raw[63] = 0x01;
        raw
    }
    fn link_record(name: &str, block: u32, index: u8) -> [u8; 64] {
        let mut raw = [0u8; 64];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        put32(&mut raw, 48, block);
        raw[52] = index;
        raw[63] = 0x08;
        raw
    }

    let mut image = vec![0u8; 13 * BLOCK];
    let sb = BLOCK;
    put32(&mut image, sb, 0x0001_1954);
    put32(&mut image, sb + 4, 4);
    put32(&mut image, sb + 8, 0x11);
    put32(&mut image, sb + 12, 1234);
    put32(&mut image, sb + 16, 16);
    put32(&mut image, sb + 20, 3);
    put32(&mut image, sb + 24, 3);
    put32(&mut image, sb + 28, 1);
    put32(&mut image, sb + 32, 2);
    put32(&mut image, sb + 36, 48);

    let table = 2 * BLOCK;
    image[table..table + 64].copy_from_slice(&inode_record(b"/", 1024, 5, 0, 0o040755, 3));
    let dir = 4 * BLOCK;
    image[dir..dir + 64].copy_from_slice(&link_record(".", 3, 0));
    image[dir + 64..dir + 128].copy_from_slice(&link_record("..", 3, 0));
    image[dir + 128..dir + 192].copy_from_slice(&inode_record(b"hello.txt", 12, 9, 0, 0o100644, 1));
    image[8 * BLOCK..8 * BLOCK + 12].copy_from_slice(b"Hello, QNX4!");

    let mut deleted = inode_record(b"gone.txt", 5, 12, 0, 0o100644, 1);
    deleted[63] = 0;
    image[table + 128..table + 192].copy_from_slice(&deleted);
    image[11 * BLOCK..11 * BLOCK + 5].copy_from_slice(b"inner");
    image
}

#[test]
fn a_volume_surfaces_deleted_qnx_inodes_with_their_contents() {
    let image = qnx4_volume_image();
    let volume = Volume::open(&image, SECTOR).unwrap();
    assert_eq!(volume.kind(), "QNX");
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("hello.txt"))
        .unwrap();
    assert!(!volume.items()[live].deleted);
    assert_eq!(volume.read(live).unwrap(), b"Hello, QNX4!");

    let deleted = volume
        .items()
        .iter()
        .position(|item| item.deleted)
        .expect("deleted inode listed");
    assert_eq!(volume.items()[deleted].path, "/.deleted-inode-18");
    assert_eq!(volume.items()[deleted].size, 5);
    assert!(!volume.items()[deleted].is_dir);
    assert_eq!(volume.read(deleted).unwrap(), b"inner");
}

/// A Minix V1 volume: `file.txt` is live, inode 6 is a deleted file whose
/// record survives with size and zone.
fn minix_volume_image() -> Vec<u8> {
    const BLOCK: usize = 1024;
    let mut image = vec![0u8; 200 * BLOCK];
    let sb = BLOCK;
    put16(&mut image, sb, 64);
    put16(&mut image, sb + 2, 200);
    put16(&mut image, sb + 4, 1);
    put16(&mut image, sb + 6, 1);
    put16(&mut image, sb + 8, 8);
    put16(&mut image, sb + 16, 0x137F);
    put16(&mut image, sb + 18, 1);
    put32(&mut image, sb + 20, 200);

    for ino in 0..=2usize {
        image[2 * BLOCK + ino / 8] |= 1 << (ino % 8);
    }
    image[3 * BLOCK] |= 0x07; // reserved bit plus zones 8 and 9

    fn inode(image: &mut [u8], ino: usize, mode: u16, size: u32, mtime: u32, links: u8, zone: u16) {
        let at = 4 * BLOCK + (ino - 1) * 32;
        put16(image, at, mode);
        put32(image, at + 4, size);
        put32(image, at + 8, mtime);
        image[at + 13] = links;
        put16(image, at + 14, zone);
    }
    inode(&mut image, 1, 0o040755, 3 * 16, 0, 2, 8);
    inode(&mut image, 2, 0o100644, 5, 0, 1, 9);
    inode(&mut image, 6, 0o100644, 100, 123_456, 1, 22);

    for (slot, name, ino) in [(0usize, ".", 1u16), (1, "..", 1), (2, "file.txt", 2)] {
        let entry = 8 * BLOCK + slot * 16;
        put16(&mut image, entry, ino);
        image[entry + 2..entry + 2 + name.len()].copy_from_slice(name.as_bytes());
    }
    image[9 * BLOCK..9 * BLOCK + 5].copy_from_slice(b"hello");
    image
}

#[test]
fn a_volume_surfaces_deleted_minix_inodes_as_metadata_only() {
    let image = minix_volume_image();
    let volume = Volume::open(&image, SECTOR).unwrap();
    assert_eq!(volume.kind(), "Minix");
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("file.txt"))
        .unwrap();
    assert!(!volume.items()[live].deleted);
    assert_eq!(volume.read(live).unwrap(), b"hello");

    let deleted = volume
        .items()
        .iter()
        .position(|item| item.deleted)
        .expect("deleted inode listed");
    assert_eq!(volume.items()[deleted].path, "/.deleted-inode-6");
    assert_eq!(volume.items()[deleted].size, 100);
    assert_eq!(volume.items()[deleted].modified, Some(123_456));
    // No content reader exists for Minix deleted inodes: metadata only.
    assert_eq!(volume.read(deleted), None);
}

// ---------------------------------------------------------------------------
// Assembled storage volumes: LVM, LDM and md RAID through Volume::open.
// Builders are trimmed copies of the ones in tests/lvm.rs, tests/ldm.rs and
// tests/raid.rs, with the FAT12 volume above as the assembled payload.
// ---------------------------------------------------------------------------

fn asm_put(image: &mut [u8], at: usize, data: &[u8]) {
    image[at..at + data.len()].copy_from_slice(data);
}

fn asm_le16(image: &mut [u8], at: usize, value: u16) {
    asm_put(image, at, &value.to_le_bytes());
}

fn asm_le32(image: &mut [u8], at: usize, value: u32) {
    asm_put(image, at, &value.to_le_bytes());
}

fn asm_le64(image: &mut [u8], at: usize, value: u64) {
    asm_put(image, at, &value.to_le_bytes());
}

/// One LVM2 physical volume: label in sector 1, simple metadata layout at
/// byte 4096, payload `fills` at absolute byte offsets.
fn asm_lvm_pv(
    uuid: &str,
    metadata: &str,
    pe_start_sector: u64,
    image_sectors: usize,
    fills: &[(usize, &[u8])],
) -> Vec<u8> {
    assert_eq!(uuid.len(), 32);
    let mut image = vec![0u8; image_sectors * SECTOR];
    let label = SECTOR;
    asm_put(&mut image, label, hexcraft::lvm::LABEL_ID);
    asm_le64(&mut image, label + 8, 1);
    asm_le32(&mut image, label + 20, 4096);
    asm_put(&mut image, label + 24, b"LVM2 001");
    asm_put(&mut image, label + 32, uuid.as_bytes());
    asm_le64(&mut image, label + 64, image_sectors as u64);
    asm_le64(&mut image, label + 72, pe_start_sector);
    asm_le64(&mut image, label + 80, 400);
    asm_le64(&mut image, label + 104, 8);
    asm_le64(&mut image, label + 112, 8);
    asm_put(&mut image, 4096, hexcraft::lvm::MDA_MAGIC);
    asm_put(&mut image, 4096 + 32, metadata.as_bytes());
    for &(at, data) in fills {
        asm_put(&mut image, at, data);
    }
    let crc = hexcraft::lvm::lvm_crc32(&image[label + 20..label + SECTOR]);
    asm_le32(&mut image, label + 16, crc);
    image
}

fn asm_lvm_metadata(pvs: &str, lv_body: &str) -> String {
    format!(
        "contents = \"Text Format Volume Group\"\nversion = 1\nvgtest {{\n\
         id = \"vgid-0000-0000-0000-0000-0000-0000\"\nseqno = 3\n\
         extent_size = 8\nextent_count = 400\nmax_lv = 4\nmax_pv = 2\n\
         physical_volumes {{\n{pvs}}}\nlogical_volumes {{\n{lv_body}}}\n}}"
    )
}

fn asm_lvm_pv_entry(name: &str, uuid: &str, pe_start: u64) -> String {
    format!(
        "{name} {{\n id = \"{uuid}\"\n device = \"/dev/loop0\"\n\
         status = [\"ALLOCATABLE\"]\n pe_start = {pe_start}\n pe_count = 400\n}}\n"
    )
}

/// Metadata of a volume group whose single linear LV holds `fat` on pv0.
fn asm_lvm_single_metadata(fat_len: usize) -> String {
    let extents = fat_len / (8 * SECTOR);
    let pvs = asm_lvm_pv_entry("pv0", &"a".repeat(32), 16);
    let lv = format!(
        "lv0 {{\n id = \"lvid-0000-0000-0000-0000-0000-0000\"\n\
         status = [\"READ\", \"WRITE\", \"VISIBLE\"]\n flags = []\n segment_count = 1\n\
         segment1 {{\n start_extent = 0\n extent_count = {extents}\n type = \"linear\"\n\
         stripe_count = 1\n stripes = [\"pv0\", 0]\n}}\n}}\n"
    );
    asm_lvm_metadata(&pvs, &lv)
}

/// An MBR disk holding `volume` (of partition type `type_id`) from sector 4.
fn asm_mbr(volume: &[u8], type_id: u8) -> Vec<u8> {
    let mut disk = vec![0u8; 4 * SECTOR];
    let entry = 446 + 16;
    disk[entry + 4] = type_id;
    disk[entry + 8..entry + 12].copy_from_slice(&4u32.to_le_bytes());
    disk[entry + 12..entry + 16].copy_from_slice(&((volume.len() / SECTOR) as u32).to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk.extend_from_slice(volume);
    disk
}

#[test]
fn an_lvm_lv_is_browsable_through_volume_open() {
    let fat = fat12_image();
    let pv = asm_lvm_pv(
        &"a".repeat(32),
        &asm_lvm_single_metadata(fat.len()),
        16,
        16 + fat.len() / SECTOR,
        &[(16 * SECTOR, &fat)],
    );
    let volume = Volume::open(&pv, SECTOR).expect("assembled LV volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("LVM lv0"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"fat12");

    // The whole PV is one range, like a superfloppy.
    let ranges = volume_ranges(&pv, SECTOR);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].partition, None);
}

#[test]
fn an_lvm_pv_behind_a_partition_table_is_browsable() {
    let fat = fat12_image();
    let pv = asm_lvm_pv(
        &"a".repeat(32),
        &asm_lvm_single_metadata(fat.len()),
        16,
        16 + fat.len() / SECTOR,
        &[(16 * SECTOR, &fat)],
    );
    let disk = asm_mbr(&pv, 0x8E);
    let ranges = volume_ranges(&disk, SECTOR);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].partition, Some(2));
    let slice = &disk[ranges[0].start..ranges[0].start + ranges[0].length];
    let volume = Volume::open(slice, SECTOR).expect("assembled LV volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("LVM lv0"), "{}", volume.kind());
}

#[test]
fn a_striped_lvm_lv_is_browsable_across_two_pvs() {
    let fat = fat12_image();
    let extent_bytes = 8 * SECTOR;
    let extents = fat.len() / extent_bytes;
    let pvs = format!(
        "{}{}",
        asm_lvm_pv_entry("pv0", &"a".repeat(32), 16),
        asm_lvm_pv_entry("pv1", &"b".repeat(32), 16)
    );
    let lv = format!(
        "lv0 {{\n id = \"lvid-0000-0000-0000-0000-0000-0000\"\n\
         status = [\"READ\", \"WRITE\", \"VISIBLE\"]\n flags = []\n segment_count = 1\n\
         segment1 {{\n start_extent = 0\n extent_count = {extents}\n type = \"striped\"\n\
         stripe_count = 2\n stripes = [\"pv0\", 0, \"pv1\", 0]\n}}\n}}\n"
    );
    let metadata = asm_lvm_metadata(&pvs, &lv);
    let data_sectors = 16 + extents / 2 * 8;
    let mut fills0: Vec<(usize, &[u8])> = Vec::new();
    let mut fills1: Vec<(usize, &[u8])> = Vec::new();
    for k in 0..extents {
        let chunk = &fat[k * extent_bytes..(k + 1) * extent_bytes];
        if k % 2 == 0 {
            fills0.push((16 * SECTOR + (k / 2) * extent_bytes, chunk));
        } else {
            fills1.push((16 * SECTOR + (k / 2) * extent_bytes, chunk));
        }
    }
    let pv0 = asm_lvm_pv(&"a".repeat(32), &metadata, 16, data_sectors, &fills0);
    let pv1 = asm_lvm_pv(&"b".repeat(32), &metadata, 16, data_sectors, &fills1);

    // One PV alone cannot assemble the striped LV.
    assert!(Volume::open(&pv0, SECTOR).is_none());
    // Image order does not matter: PVs are matched by label UUID.
    let volume = Volume::open_assembled(&[&pv1, &pv0], SECTOR).expect("striped LV volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("LVM lv0"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"fat12");
}

#[test]
fn corrupt_or_truncated_lvm_metadata_is_no_volume() {
    let fat = fat12_image();
    let pv = asm_lvm_pv(
        &"a".repeat(32),
        &asm_lvm_single_metadata(fat.len()),
        16,
        16 + fat.len() / SECTOR,
        &[(16 * SECTOR, &fat)],
    );
    let mut bad_crc = pv.clone();
    bad_crc[SECTOR + 16] ^= 0xFF;
    assert!(Volume::open(&bad_crc, SECTOR).is_none());
    assert!(Volume::open(&pv[..9000], SECTOR).is_none());
    assert!(Volume::open(&pv[..600], SECTOR).is_none());
}

#[test]
fn the_browser_lists_and_recovers_an_assembled_lvm_volume() {
    let directory =
        std::env::temp_dir().join(format!("hexcraft-volume-{}-lvm", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let fat = fat12_image();
    let pv = asm_lvm_pv(
        &"a".repeat(32),
        &asm_lvm_single_metadata(fat.len()),
        16,
        16 + fat.len() / SECTOR,
        &[(16 * SECTOR, &fat)],
    );
    let mut app = hexcraft::app::HexCraftApp::default();
    app.list_volumes(pv, SECTOR);
    assert!(app.fs_kinds.contains("FAT12"), "{}", app.fs_kinds);
    assert!(app.fs_kinds.contains("LVM lv0"), "{}", app.fs_kinds);
    assert!(app.fs_error.is_none());
    let all: Vec<usize> = (0..app.fs_entries.len()).collect();
    app.extract_fs_entries(&all, &directory);
    assert_eq!(std::fs::read(directory.join("A.TXT")).unwrap(), b"fat12");
    assert!(app.status.contains("Recovered 2 file(s)"), "{}", app.status);
    std::fs::remove_dir_all(&directory).unwrap();
}

// ---- LDM builder (one simple volume on one dynamic disk) -------------------

const ASM_LDM_SECTORS: usize = 8192;
const ASM_LDM_PRIVATE: usize = 2048;
const ASM_LDM_PRIVATE_START: usize = (ASM_LDM_SECTORS - ASM_LDM_PRIVATE) * SECTOR;
const ASM_LDM_FAT_SECTORS: u64 = 2880;

fn asm_be16(image: &mut [u8], at: usize, value: u16) {
    asm_put(image, at, &value.to_be_bytes());
}

fn asm_be32(image: &mut [u8], at: usize, value: u32) {
    asm_put(image, at, &value.to_be_bytes());
}

fn asm_be64(image: &mut [u8], at: usize, value: u64) {
    asm_put(image, at, &value.to_be_bytes());
}

fn asm_var(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|&byte| byte != 0).unwrap_or(7);
    let mut out = vec![(8 - first) as u8];
    out.extend_from_slice(&bytes[first..]);
    out
}

fn asm_ldm_string(text: &str) -> Vec<u8> {
    let mut out = vec![text.len() as u8];
    out.extend_from_slice(text.as_bytes());
    out
}

fn asm_padded(value: u64) -> Vec<u8> {
    let mut out = vec![8u8];
    out.extend_from_slice(&value.to_be_bytes());
    out
}

fn asm_ldm_record(kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(flags);
    out.push(kind);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn asm_vblk(seq: u32, group: u32, data: &[u8]) -> [u8; 128] {
    assert!(data.len() <= 112);
    let mut out = [0u8; 128];
    out[..4].copy_from_slice(b"VBLK");
    out[4..8].copy_from_slice(&seq.to_be_bytes());
    out[8..12].copy_from_slice(&group.to_be_bytes());
    out[14..16].copy_from_slice(&1u16.to_be_bytes());
    out[16..16 + data.len()].copy_from_slice(data);
    out
}

/// A dynamic disk whose single simple volume holds `fat` at sector 72.
fn asm_ldm_disk(fat: &[u8]) -> Vec<u8> {
    let mut image = vec![0u8; ASM_LDM_SECTORS * SECTOR];
    asm_put(&mut image, 72 * SECTOR, fat);
    let privhead = ASM_LDM_PRIVATE_START + 0x200;
    asm_put(&mut image, privhead, b"PRIVHEAD");
    asm_be16(&mut image, privhead + 0x0C, 2);
    asm_be16(&mut image, privhead + 0x0E, 12);
    asm_put(
        &mut image,
        privhead + 0x30,
        b"00112233-4455-6677-8899-aabbccddeeff",
    );
    asm_put(
        &mut image,
        privhead + 0x70,
        b"11223344-5566-7788-99aa-bbccddeeff00",
    );
    asm_put(
        &mut image,
        privhead + 0xB0,
        b"aabbccdd-eeff-0011-2233-445566778899",
    );
    asm_put(&mut image, privhead + 0xF0, b"TestDg0");
    asm_be32(&mut image, privhead + 0x10F, SECTOR as u32);
    asm_be64(&mut image, privhead + 0x11B, 8);
    asm_be64(
        &mut image,
        privhead + 0x123,
        (ASM_LDM_SECTORS - ASM_LDM_PRIVATE) as u64 - 8,
    );
    asm_be64(
        &mut image,
        privhead + 0x12B,
        (ASM_LDM_SECTORS - ASM_LDM_PRIVATE) as u64,
    );
    asm_be64(&mut image, privhead + 0x133, ASM_LDM_PRIVATE as u64);
    asm_be64(&mut image, privhead + 0x13B, 2);
    asm_be64(&mut image, privhead + 0x143, 2046);

    let toc = ASM_LDM_PRIVATE_START + 0x400;
    asm_put(&mut image, toc, b"TOCBLOCK");
    asm_put(&mut image, toc + 0x24, b"config");
    asm_be64(&mut image, toc + 0x24 + 0x0A, 3);
    asm_be64(&mut image, toc + 0x24 + 0x12, 2000);

    let vmdb = ASM_LDM_PRIVATE_START + 0x600;
    asm_put(&mut image, vmdb, b"VMDB");
    asm_be32(&mut image, vmdb + 0x04, 7);
    asm_be32(&mut image, vmdb + 0x08, 128);
    asm_be32(&mut image, vmdb + 0x0C, 0x200);

    let mut disk_body = Vec::new();
    disk_body.extend(asm_var(1));
    disk_body.extend(asm_ldm_string("disk1"));
    disk_body.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
    disk_body.extend_from_slice(&[0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    disk_body.extend_from_slice(&[0xAA; 16]);
    disk_body.extend(asm_ldm_string("\\Device\\Harddisk0\\DR0"));
    disk_body.extend_from_slice(&0u32.to_be_bytes());
    disk_body.extend_from_slice(&0u64.to_be_bytes());

    let mut part_body = Vec::new();
    part_body.extend(asm_var(2));
    part_body.extend(asm_ldm_string("part1"));
    part_body.extend_from_slice(&0u32.to_be_bytes());
    part_body.extend_from_slice(&0u64.to_be_bytes());
    part_body.extend_from_slice(&64u64.to_be_bytes());
    part_body.extend_from_slice(&0u64.to_be_bytes());
    part_body.extend(asm_padded(ASM_LDM_FAT_SECTORS));
    part_body.extend(asm_var(10));
    part_body.extend(asm_var(1));
    part_body.extend(asm_var(0));

    let mut comp_body = Vec::new();
    comp_body.extend(asm_var(10));
    comp_body.extend(asm_ldm_string("vol1-01"));
    comp_body.extend(asm_ldm_string("ACTIVE"));
    comp_body.push(2);
    comp_body.extend_from_slice(&0u32.to_be_bytes());
    comp_body.extend(asm_var(1));
    comp_body.extend_from_slice(&0u64.to_be_bytes());
    comp_body.extend_from_slice(&0u64.to_be_bytes());
    comp_body.extend(asm_var(20));
    comp_body.extend(asm_var(0));

    let mut vol_body = Vec::new();
    vol_body.extend(asm_var(20));
    vol_body.extend(asm_ldm_string("vol1"));
    vol_body.extend(asm_ldm_string("gen"));
    vol_body.extend(asm_ldm_string(""));
    let mut state = [0u8; 14];
    state[..6].copy_from_slice(b"ACTIVE");
    vol_body.extend_from_slice(&state);
    vol_body.push(1);
    vol_body.extend(asm_var(5));
    vol_body.extend_from_slice(&0u32.to_be_bytes());
    vol_body.extend(asm_var(1));
    vol_body.extend_from_slice(&0u64.to_be_bytes());
    vol_body.extend_from_slice(&0u64.to_be_bytes());
    vol_body.extend(asm_padded(ASM_LDM_FAT_SECTORS));
    vol_body.extend_from_slice(&0u32.to_be_bytes());
    vol_body.push(0x07);
    vol_body.extend_from_slice(&[0x11; 16]);

    let records = [
        asm_ldm_record(0x44, 0, &disk_body),
        asm_ldm_record(0x33, 0x08, &part_body),
        asm_ldm_record(0x32, 0, &comp_body),
        asm_ldm_record(0x51, 0, &vol_body),
    ];
    let mut at = vmdb + 0x200;
    for (index, entry) in records.iter().enumerate() {
        let block = asm_vblk(4 + index as u32, 1 + index as u32, entry);
        asm_put(&mut image, at, &block);
        at += block.len();
    }
    image
}

#[test]
fn an_ldm_volume_is_browsable_through_volume_open() {
    let disk = asm_ldm_disk(&fat12_image());
    let volume = Volume::open(&disk, SECTOR).expect("assembled LDM volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("LDM vol1"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"fat12");
    let ranges = volume_ranges(&disk, SECTOR);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].partition, None);

    let mut bad = disk.clone();
    bad[ASM_LDM_PRIVATE_START + 0x200] = b'X';
    assert!(Volume::open(&bad, SECTOR).is_none());
    assert!(Volume::open(&disk[..2000], SECTOR).is_none());
}

// ---- md RAID builders -------------------------------------------------------

const ASM_MD_CHUNK: usize = 1024;
const ASM_MD_DATA_OFFSET: usize = 8192;

/// One md 1.2 member: superblock at 4 KiB, `data` at [`ASM_MD_DATA_OFFSET`].
fn asm_md_member(level: i32, raid_disks: u32, dev: u32, roles: &[u16], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % SECTOR, 0);
    let mut image = vec![0u8; ASM_MD_DATA_OFFSET + data.len()];
    asm_put(&mut image, ASM_MD_DATA_OFFSET, data);
    let block = 4096;
    asm_le32(&mut image, block, hexcraft::raid::MD_MAGIC);
    asm_le32(&mut image, block + 4, 1);
    image[block + 16..block + 32].copy_from_slice(&[0x42; 16]);
    asm_put(&mut image, block + 32, b"test:0");
    asm_le32(&mut image, block + 72, level as u32);
    asm_le64(&mut image, block + 80, (data.len() / SECTOR) as u64);
    asm_le32(&mut image, block + 88, (ASM_MD_CHUNK / SECTOR) as u32);
    asm_le32(&mut image, block + 92, raid_disks);
    asm_le64(
        &mut image,
        block + 128,
        (ASM_MD_DATA_OFFSET / SECTOR) as u64,
    );
    asm_le64(&mut image, block + 136, (data.len() / SECTOR) as u64);
    asm_le64(&mut image, block + 144, 8);
    asm_le32(&mut image, block + 160, dev);
    asm_le64(&mut image, block + 200, 1);
    asm_le32(&mut image, block + 220, roles.len() as u32);
    for (index, role) in roles.iter().enumerate() {
        asm_le16(&mut image, block + 256 + index * 2, *role);
    }
    image
}

#[test]
fn an_md_raid0_is_browsable_across_its_members() {
    let fat = fat12_image();
    assert_eq!(fat.len() % (2 * ASM_MD_CHUNK), 0);
    let mut datas = [vec![0u8; fat.len() / 2], vec![0u8; fat.len() / 2]];
    for (chunk_index, chunk) in fat.chunks(ASM_MD_CHUNK).enumerate() {
        let role = chunk_index % 2;
        let stripe = chunk_index / 2;
        datas[role][stripe * ASM_MD_CHUNK..stripe * ASM_MD_CHUNK + chunk.len()]
            .copy_from_slice(chunk);
    }
    let m0 = asm_md_member(0, 2, 0, &[0, 1], &datas[0]);
    let m1 = asm_md_member(0, 2, 1, &[0, 1], &datas[1]);
    assert!(Volume::open(&m0, SECTOR).is_none());
    // Member order does not matter: roles come from the superblocks.
    let volume = Volume::open_assembled(&[&m1, &m0], SECTOR).expect("assembled RAID0");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("md RAID0"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"fat12");
}

#[test]
fn a_single_md_raid1_member_is_browsable_through_volume_open() {
    let fat = fat12_image();
    let member = asm_md_member(1, 2, 0, &[0, 1], &fat);
    let volume = Volume::open(&member, SECTOR).expect("degraded RAID1 volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("md RAID1"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"fat12");
}

// ---- VSS shadow-copy builder (trimmed from tests/vss.rs) --------------------
// One store, one volume record, a three-entry catalog and a diff area holding
// a single stored block: FAT block 4, which contains both file clusters.

use hexcraft::vss::{ENTRY_DIFF_AREA, ENTRY_STORE, ENTRY_VOLUME, Vss};

const ASM_VSS_STORE: usize = 0x1000;
const ASM_VSS_VOLUME_REC: usize = ASM_VSS_STORE + 0x200;
const ASM_VSS_CATALOG: usize = ASM_VSS_STORE + 0x400;
const ASM_VSS_DIFF: usize = 0x8000;
const ASM_VSS_ORIGINAL: usize = 0x4_0000;
const ASM_VSS_BLOCK: usize = 0x1000;
const ASM_VSS_CHANGED_BLOCK: u64 = 4;
const ASM_VSS_VOLUME_NAME: &str = r"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\";

const fn asm_vss_guid(seed: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        bytes[index] = seed.wrapping_add(index as u8);
        index += 1;
    }
    bytes
}

const ASM_VSS_STORE_GUID: [u8; 16] = asm_vss_guid(0x10);
const ASM_VSS_STORE_NAME_GUID: [u8; 16] = asm_vss_guid(0x20);
const ASM_VSS_SET_GUID: [u8; 16] = asm_vss_guid(0x30);
const ASM_VSS_COPY_GUID: [u8; 16] = asm_vss_guid(0x40);
const ASM_VSS_COPY_NAME_GUID: [u8; 16] = asm_vss_guid(0x50);
const ASM_VSS_VOLUME_GUID: [u8; 16] = asm_vss_guid(0x60);
const ASM_VSS_VOLUME_NAME_GUID: [u8; 16] = asm_vss_guid(0x70);
const ASM_VSS_DIFF_GUID: [u8; 16] = asm_vss_guid(0x80);
const ASM_VSS_DIFF_NAME_GUID: [u8; 16] = asm_vss_guid(0x90);

fn asm_vss_put_guid(bytes: &mut [u8], offset: usize, guid: [u8; 16]) {
    bytes[offset..offset + 16].copy_from_slice(&guid);
}

fn asm_vss_put_utf16z(bytes: &mut [u8], offset: usize, text: &str) {
    let units: Vec<u16> = text.encode_utf16().collect();
    for (index, unit) in units.iter().enumerate() {
        put16(bytes, offset + index * 2, *unit);
    }
    put16(bytes, offset + units.len() * 2, 0);
}

fn asm_vss_catalog_entry(
    image: &mut [u8],
    offset: usize,
    entry_type: u32,
    id: [u8; 16],
    name: [u8; 16],
) {
    put32(image, offset, entry_type);
    put32(image, offset + 4, 0x100);
    asm_vss_put_guid(image, offset + 8, id);
    asm_vss_put_guid(image, offset + 24, name);
}

/// A disk image whose live volume at [`ASM_VSS_ORIGINAL`] is `fat`, with one
/// shadow copy storing `stored_block` (one [`ASM_VSS_BLOCK`] block) over
/// block [`ASM_VSS_CHANGED_BLOCK`].
fn asm_vss_image(fat: &[u8], stored_block: &[u8]) -> Vec<u8> {
    assert_eq!(stored_block.len(), ASM_VSS_BLOCK);
    let mut image = vec![0u8; ASM_VSS_ORIGINAL + fat.len()];
    asm_put(&mut image, ASM_VSS_ORIGINAL, fat);

    let store = ASM_VSS_STORE;
    asm_put(&mut image, store, b"vss");
    image[store + 3] = 1;
    put32(&mut image, store + 4, 1);
    put32(&mut image, store + 8, 0x200);
    put32(&mut image, store + 12, 0x1);
    asm_vss_put_guid(&mut image, store + 16, ASM_VSS_STORE_GUID);
    asm_le64(&mut image, store + 32, 133_485_000_000_000_000);
    asm_vss_put_guid(&mut image, store + 40, ASM_VSS_SET_GUID);
    put32(&mut image, store + 56, 3);
    asm_le64(&mut image, store + 64, 0x400);
    asm_le64(&mut image, store + 72, 0x300);
    asm_vss_put_guid(&mut image, store + 80, ASM_VSS_STORE_NAME_GUID);

    let volume = ASM_VSS_VOLUME_REC;
    asm_put(&mut image, volume, b"SIVI");
    put32(&mut image, volume + 4, 2);
    put32(&mut image, volume + 8, 1);
    put32(&mut image, volume + 12, 0x0000_0001);
    put32(&mut image, volume + 16, SECTOR as u32);
    asm_le64(&mut image, volume + 24, 133_485_111_000_000_000);
    asm_vss_put_guid(&mut image, volume + 32, ASM_VSS_COPY_GUID);
    asm_vss_put_guid(&mut image, volume + 48, ASM_VSS_VOLUME_GUID);
    asm_vss_put_utf16z(&mut image, volume + 64, ASM_VSS_VOLUME_NAME);

    let mut at = ASM_VSS_CATALOG;
    asm_vss_catalog_entry(
        &mut image,
        at,
        ENTRY_VOLUME,
        ASM_VSS_VOLUME_GUID,
        ASM_VSS_VOLUME_NAME_GUID,
    );
    asm_le64(&mut image, at + 40, ASM_VSS_ORIGINAL as u64);
    asm_le64(&mut image, at + 48, fat.len() as u64);
    asm_le64(&mut image, at + 56, 0x0000_0005_0000_0007);
    asm_vss_put_utf16z(&mut image, at + 88, ASM_VSS_VOLUME_NAME);
    at += 0x100;
    asm_vss_catalog_entry(
        &mut image,
        at,
        ENTRY_STORE,
        ASM_VSS_COPY_GUID,
        ASM_VSS_COPY_NAME_GUID,
    );
    asm_le64(&mut image, at + 80, 133_485_222_000_000_000);
    at += 0x100;
    asm_vss_catalog_entry(
        &mut image,
        at,
        ENTRY_DIFF_AREA,
        ASM_VSS_DIFF_GUID,
        ASM_VSS_DIFF_NAME_GUID,
    );
    asm_le64(&mut image, at + 64, ASM_VSS_DIFF as u64);
    asm_le64(&mut image, at + 72, 0x4000);

    let diff = ASM_VSS_DIFF;
    asm_put(&mut image, diff, b"vss");
    image[diff + 3] = 1;
    put32(&mut image, diff + 4, 3);
    asm_le64(&mut image, diff + 8, ASM_VSS_BLOCK as u64);
    asm_le64(&mut image, diff + 16, 0x200);
    asm_le64(&mut image, diff + 24, 1);
    asm_le64(&mut image, diff + 32, 0x300);
    asm_le64(&mut image, diff + 40, 24);
    asm_le64(&mut image, diff + 48, 0x1000);
    let block = ASM_VSS_CHANGED_BLOCK as usize;
    image[diff + 0x200 + block / 8] |= 1 << ((block % 8) as u32);
    asm_le64(&mut image, diff + 0x300, ASM_VSS_CHANGED_BLOCK);
    asm_le64(&mut image, diff + 0x300 + 8, 0);
    asm_le64(&mut image, diff + 0x300 + 16, 1);
    asm_put(&mut image, diff + 0x1000, stored_block);
    image
}

#[test]
fn a_vss_shadow_copy_is_browsable_through_volume_open_shadow() {
    let fat = fat12_image();
    // The snapshot's version of FAT block 4: the same live block with both
    // file contents replaced, so reads prove the stored block is served.
    let start = ASM_VSS_CHANGED_BLOCK as usize * ASM_VSS_BLOCK;
    let mut stored = fat[start..start + ASM_VSS_BLOCK].to_vec();
    // Cluster 2 (`A.TXT`) sits at FAT data byte 33*512, cluster 3 (deleted)
    // one sector later; both fall inside block 4.
    asm_put(&mut stored, 33 * SECTOR - start, b"snap!");
    asm_put(&mut stored, 34 * SECTOR - start, b"back!");
    let image = asm_vss_image(&fat, &stored);

    let scan = Vss::scan(&image, SECTOR);
    let copies = scan.shadow_copies();
    assert_eq!(copies.len(), 1);
    let volume = Volume::open_shadow(&image, copies[0], SECTOR).expect("shadow volume");
    assert!(volume.kind().contains("FAT12"), "{}", volume.kind());
    assert!(volume.kind().contains("shadow copy"), "{}", volume.kind());
    let live = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(live).unwrap(), b"snap!");
    let deleted = volume.items().iter().position(|item| item.deleted).unwrap();
    assert_eq!(volume.read(deleted).unwrap(), b"back!");

    // The live volume in the same image still reads its current bytes.
    let live_volume = Volume::open(&image[ASM_VSS_ORIGINAL..], SECTOR).unwrap();
    let live = live_volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(live_volume.read(live).unwrap(), b"fat12");
}

#[test]
fn missing_or_absurd_shadow_backing_is_no_volume() {
    use hexcraft::vss::ShadowCopy;
    let absurd = ShadowCopy {
        original_length: u64::MAX / 2,
        ..ShadowCopy::default()
    };
    assert!(Volume::open_shadow(b"", &absurd, SECTOR).is_none());
    assert!(Volume::open_shadow(b"", &ShadowCopy::default(), SECTOR).is_none());

    let fat = fat12_image();
    let stored = fat[ASM_VSS_CHANGED_BLOCK as usize * ASM_VSS_BLOCK
        ..(ASM_VSS_CHANGED_BLOCK as usize + 1) * ASM_VSS_BLOCK]
        .to_vec();
    let image = asm_vss_image(&fat, &stored);
    let scan = Vss::scan(&image, SECTOR);
    let copy = scan.shadow_copies()[0].clone();
    // The live backing is cut short: the sector source refuses the volume
    // rather than padding it.
    let trunc = &image[..ASM_VSS_ORIGINAL + 100];
    assert!(Volume::open_shadow(trunc, &copy, SECTOR).is_none());
}

#[test]
fn a_vss_diff_chain_is_browsable_through_volume_open_shadow_chain() {
    use hexcraft::partition::Guid;
    use hexcraft::vss::{BlockMapping, ShadowChain};

    let fat = fat12_image();
    let start = ASM_VSS_CHANGED_BLOCK as usize * ASM_VSS_BLOCK;
    let mut stored_new = fat[start..start + ASM_VSS_BLOCK].to_vec();
    asm_put(&mut stored_new, 33 * SECTOR - start, b"new!!");
    asm_put(&mut stored_new, 34 * SECTOR - start, b"back!");
    let mut image = asm_vss_image(&fat, &stored_new);

    let scan = Vss::scan(&image, SECTOR);
    let base = scan.shadow_copies()[0].clone();
    // Write an older stored block right after the newer one in the diff area.
    let mut stored_old = fat[start..start + ASM_VSS_BLOCK].to_vec();
    asm_put(&mut stored_old, 33 * SECTOR - start, b"old!!");
    asm_put(&mut stored_old, 34 * SECTOR - start, b"back!");
    let old_at = (base.data_offset + ASM_VSS_BLOCK as u64) as usize;
    image[old_at..old_at + ASM_VSS_BLOCK].copy_from_slice(&stored_old);

    let mut old = base.clone();
    old.id = Guid::from_bytes(asm_vss_guid(0x41));
    old.previous = Guid::NIL;
    old.mappings = vec![BlockMapping {
        original_block: ASM_VSS_CHANGED_BLOCK,
        stored_block: 1,
        block_count: 1,
    }];
    let mut new = base;
    new.id = Guid::from_bytes(asm_vss_guid(0x42));
    new.previous = old.id;
    new.mappings = vec![BlockMapping {
        original_block: ASM_VSS_CHANGED_BLOCK,
        stored_block: 0,
        block_count: 1,
    }];

    // The older copy alone reads the older bytes.
    let old_volume = Volume::open_shadow(&image, &old, SECTOR).expect("old shadow");
    let at = old_volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(old_volume.read(at).unwrap(), b"old!!");

    // The chain layers newest over oldest: the head's block wins.
    let copies: Vec<&hexcraft::vss::ShadowCopy> = vec![&old, &new];
    let chain = ShadowChain::resolve(&copies, &new).expect("chain");
    assert_eq!(chain.len(), 2);
    let volume = Volume::open_shadow_chain(&image, &chain, SECTOR).expect("chain volume");
    assert!(volume.kind().contains("shadow chain"), "{}", volume.kind());
    let at = volume
        .items()
        .iter()
        .position(|item| item.path.ends_with("A.TXT"))
        .unwrap();
    assert_eq!(volume.read(at).unwrap(), b"new!!");
}

// ---------------------------------------------------------------------------
// Recovered directory tree: deleted entries grouped by directory path
// ---------------------------------------------------------------------------

fn deleted_item(path: &str, size: u64, is_dir: bool) -> Item {
    Item {
        path: path.to_string(),
        size,
        is_dir,
        modified: None,
        deleted: true,
    }
}

fn live_item(path: &str) -> Item {
    Item {
        path: path.to_string(),
        deleted: false,
        ..Item::default()
    }
}

fn entry_paths(tree: &RecoveredTree) -> Vec<&str> {
    tree.entries()
        .iter()
        .map(|node| node.path.as_str())
        .collect()
}

fn child_names(node: &RecoveredNode) -> Vec<&str> {
    node.children
        .iter()
        .map(|child| child.name.as_str())
        .collect()
}

#[test]
fn recovered_tree_groups_deleted_entries_by_directory() {
    let items = vec![
        live_item("/docs/live.txt"),
        deleted_item("/docs/sub/c.txt", 3, false),
        deleted_item("/docs/a.txt", 1, false),
        deleted_item("/top.txt", 9, false),
        deleted_item("/docs/b.txt", 2, false),
        // Explicit deleted directories listed after their children merge
        // with the prefixes those children synthesised.
        deleted_item("/docs/sub", 0, true),
        deleted_item("/docs", 0, true),
        deleted_item("/empty-dir", 0, true),
        deleted_item("/implicit/only.txt", 4, false),
    ];
    let tree = RecoveredTree::from_items(&items);

    assert_eq!(tree.len(), 8);
    assert_eq!(tree.unknown_len(), 0);
    assert!(tree.unplaced.is_empty());
    assert_eq!(tree.root.path, "/");
    assert_eq!(tree.root.name, "");
    assert_eq!(
        child_names(&tree.root),
        ["docs", "empty-dir", "implicit", "top.txt"]
    );

    let docs = tree.find("/docs").unwrap();
    assert!(docs.item.as_ref().unwrap().is_dir);
    assert!(!docs.is_implicit());
    assert_eq!(child_names(docs), ["sub", "a.txt", "b.txt"]);

    let sub = tree.find("/docs/sub").unwrap();
    assert!(!sub.is_implicit());
    assert_eq!(child_names(sub), ["c.txt"]);

    let implicit = tree.find("/implicit").unwrap();
    assert!(implicit.is_implicit());
    assert!(implicit.is_dir());
    assert_eq!(implicit.index, None);

    assert_eq!(
        tree.find("docs/sub/c.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        3
    );
    assert_eq!(tree.find("/docs/").unwrap().path, "/docs");
    assert!(tree.find("/missing").is_none());
    assert_eq!(tree.find("/").unwrap().path, "/");

    assert_eq!(
        entry_paths(&tree),
        [
            "/docs",
            "/docs/a.txt",
            "/docs/b.txt",
            "/docs/sub",
            "/docs/sub/c.txt",
            "/empty-dir",
            "/implicit/only.txt",
            "/top.txt",
        ]
    );
    // Node indices are positions in the slice the tree was built from.
    assert_eq!(tree.find("/docs/a.txt").unwrap().index, Some(2));
    assert_eq!(tree.flatten()[0].path, "/");
}

#[test]
fn recovered_tree_buckets_unknown_parent_entries() {
    let items = vec![
        deleted_item("/<unknown>/orphan.txt", 1, false),
        deleted_item("/known.txt", 2, false),
        deleted_item("/<unknown>/chain/inner.txt", 3, false),
        deleted_item("/<unknown>/chain/other.txt", 4, false),
        // A deleted directory in an unknown chain is listed with is_dir
        // clear, as Volume does for NTFS deleted records.
        deleted_item("/<unknown>/chain", 0, false),
    ];
    let tree = RecoveredTree::from_items(&items);

    assert_eq!(tree.len(), 5);
    assert_eq!(tree.unknown_len(), 4);
    assert_eq!(child_names(&tree.root), ["known.txt"]);

    let bucket: Vec<&str> = tree.unknown.iter().map(|node| node.name.as_str()).collect();
    assert_eq!(bucket, ["chain", "orphan.txt"]);

    let chain = tree.find("/<unknown>/chain").unwrap();
    assert!(chain.item.is_some());
    assert!(chain.is_dir());
    assert_eq!(child_names(chain), ["inner.txt", "other.txt"]);
    assert_eq!(
        tree.find("<unknown>/chain/inner.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        3
    );
    assert!(tree.find("/<unknown>").is_none());
    assert_eq!(
        tree.find("/<unknown>/orphan.txt").unwrap().path,
        "/<unknown>/orphan.txt"
    );

    assert_eq!(
        entry_paths(&tree),
        [
            "/<unknown>/chain",
            "/<unknown>/chain/inner.txt",
            "/<unknown>/chain/other.txt",
            "/<unknown>/orphan.txt",
            "/known.txt",
        ]
    );
}

#[test]
fn recovered_tree_of_a_real_volume_lists_only_its_deleted_entries() {
    let image = fat12_image();
    let volume = Volume::open(&image, SECTOR).unwrap();
    let deleted_at = volume.items().iter().position(|item| item.deleted).unwrap();

    let tree = volume.recovered_tree();
    assert_eq!(tree.len(), 1);
    assert_eq!(tree.unknown_len(), 0);
    assert!(tree.unplaced.is_empty());
    assert_eq!(tree.root.children.len(), 1);

    let node = &tree.root.children[0];
    // Tree paths are normalised absolute; the FAT reader's deleted-entry
    // path is relative, so the grouping adds the leading slash.
    assert_eq!(
        node.path,
        format!(
            "/{}",
            volume.items()[deleted_at].path.trim_start_matches('/')
        )
    );
    assert_eq!(node.index, Some(deleted_at));
    assert!(node.item.as_ref().unwrap().deleted);
    // The node index reads the recovered content through the volume.
    assert_eq!(volume.read(node.index.unwrap()).unwrap(), b"gone!");
    assert!(
        tree.entries()
            .iter()
            .all(|entry| !entry.path.ends_with("A.TXT"))
    );
}

#[test]
fn an_empty_deleted_set_is_an_empty_tree() {
    for items in [Vec::new(), vec![live_item("/alive.txt")]] {
        let tree = RecoveredTree::from_items(&items);
        assert_eq!(tree.len(), 0);
        assert!(tree.is_empty());
        assert_eq!(tree.unknown_len(), 0);
        assert!(tree.unplaced.is_empty());
        assert!(tree.root.children.is_empty());
        assert!(tree.unknown.is_empty());
        assert!(tree.entries().is_empty());
        assert_eq!(tree.flatten().len(), 1);
        assert_eq!(tree.find("/").unwrap().path, "/");
        assert!(tree.find("/anything").is_none());
    }
}

#[test]
fn recovered_tree_keeps_duplicate_paths_as_sibling_leaves() {
    let items = vec![
        deleted_item("/dup.txt", 1, false),
        live_item("/dup.txt"),
        deleted_item("/dup.txt", 2, false),
        deleted_item("/d/a.txt", 3, false),
        deleted_item("/d", 0, true),
        deleted_item("/d", 0, true),
    ];
    let tree = RecoveredTree::from_items(&items);

    assert_eq!(tree.len(), 5);
    assert_eq!(child_names(&tree.root), ["d", "d", "dup.txt", "dup.txt"]);
    assert_eq!(
        entry_paths(&tree),
        ["/d", "/d", "/d/a.txt", "/dup.txt", "/dup.txt"]
    );

    let dups: Vec<u64> = tree
        .entries()
        .iter()
        .filter(|node| node.path == "/dup.txt")
        .map(|node| node.item.as_ref().unwrap().size)
        .collect();
    assert_eq!(dups, [1, 2]);
    assert_eq!(
        tree.find("/dup.txt").unwrap().item.as_ref().unwrap().size,
        1
    );

    // The first "/d" carries the child; the duplicate stays childless.
    let dirs: Vec<&RecoveredNode> = tree
        .root
        .children
        .iter()
        .filter(|node| node.name == "d")
        .collect();
    assert_eq!(dirs.len(), 2);
    assert_eq!(dirs[0].children.len(), 1);
    assert_eq!(dirs[0].index, Some(4));
    assert!(dirs[1].children.is_empty());
    assert_eq!(dirs[1].index, Some(5));
    assert_eq!(
        tree.find("/d/a.txt").unwrap().item.as_ref().unwrap().size,
        3
    );
}

#[test]
fn recovered_tree_normalises_hostile_paths() {
    // One root-path item attaches to the root; the other two are kept, in
    // order, in `unplaced` (sizes 70 and 71) instead of being lost.
    let items = vec![
        deleted_item("relative/no-slash.txt", 1, false),
        deleted_item("//double//slash.txt", 2, false),
        deleted_item("/a/./b/../c.txt", 3, false),
        deleted_item("/../escape.txt", 4, false),
        deleted_item("/a/../../escape2.txt", 5, false),
        deleted_item("/trailing/", 0, true),
        deleted_item("/win\\path.txt", 6, false),
        deleted_item("", 60, true),
        deleted_item("/", 70, true),
        deleted_item("/.", 71, true),
    ];
    let tree = RecoveredTree::from_items(&items);

    assert_eq!(tree.len(), 8);
    assert_eq!(tree.len() + tree.unplaced.len(), 10);
    assert_eq!(tree.root.item.as_ref().unwrap().size, 60);
    assert_eq!(tree.root.index, Some(7));
    let unplaced_sizes: Vec<u64> = tree.unplaced.iter().map(|item| item.size).collect();
    assert_eq!(unplaced_sizes, [70, 71]);

    assert_eq!(
        entry_paths(&tree),
        [
            "/",
            "/a/c.txt",
            "/double/slash.txt",
            "/escape.txt",
            "/escape2.txt",
            "/relative/no-slash.txt",
            "/trailing",
            r"/win\path.txt",
        ]
    );
    for node in tree.flatten() {
        assert_ne!(node.name, "..");
        assert_ne!(node.name, ".");
        if node.path != "/" {
            assert!(!node.name.is_empty(), "{}", node.path);
        }
    }

    assert_eq!(
        tree.find("/a/c.txt").unwrap().item.as_ref().unwrap().size,
        3
    );
    assert_eq!(
        tree.find("a//./b/../c.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        3
    );
    assert_eq!(
        tree.find("/../escape.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        4
    );
    assert_eq!(
        tree.find("/escape2.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        5
    );
    assert_eq!(
        tree.find(r"/win\path.txt")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .size,
        6
    );
    assert!(tree.find("/a").unwrap().is_implicit());
    assert!(
        tree.find("/trailing")
            .unwrap()
            .item
            .as_ref()
            .unwrap()
            .is_dir
    );
}

#[test]
fn recovered_tree_caps_very_deep_paths_without_recursion() {
    let mut path = String::new();
    for index in 0..5000 {
        path.push_str(&format!("/d{index}"));
    }
    path.push_str("/leaf.txt");
    let items = vec![
        deleted_item(&path, 42, false),
        deleted_item("/shallow.txt", 1, false),
    ];
    let tree = RecoveredTree::from_items(&items);

    assert_eq!(tree.len(), 2);
    let leaf = tree.find(&path).unwrap();
    assert_eq!(leaf.path, path);
    assert_eq!(leaf.item.as_ref().unwrap().size, 42);
    assert!(leaf.name.starts_with("d127/d128/"), "{}", leaf.name);
    assert!(leaf.name.ends_with("/leaf.txt"), "{}", leaf.name);

    // Root plus 128 capped levels, plus the shallow sibling.
    assert_eq!(tree.flatten().len(), 130);
    // Children sort directories first, so the deep chain is the first child
    // at the root; every level below it has that one child.
    assert_eq!(tree.root.children.len(), 2);
    let mut node = &tree.root.children[0];
    let mut depth = 1usize;
    while !node.children.is_empty() {
        assert_eq!(node.children.len(), 1);
        node = &node.children[0];
        depth += 1;
    }
    assert_eq!(depth, 128);
    assert_eq!(node.path, path);

    // `..` on a deep path resolves lexically before the cap applies.
    let mut deep = String::new();
    for _ in 0..3000 {
        deep.push_str("/a");
    }
    deep.push_str("/../x.txt");
    let mut expected = String::new();
    for _ in 0..2999 {
        expected.push_str("/a");
    }
    expected.push_str("/x.txt");
    let deep_tree = RecoveredTree::from_items(&[deleted_item(&deep, 7, false)]);
    assert_eq!(deep_tree.len(), 1);
    let leaf = deep_tree.find(&deep).unwrap();
    assert_eq!(leaf.path, expected);
    assert_eq!(leaf.item.as_ref().unwrap().size, 7);
    assert_eq!(deep_tree.flatten().len(), 129);
}

// ---- Trimmed NTFS builder (helpers trimmed from tests/ntfs.rs) --------------
// One live file, a deleted directory with a deleted file under it, a deleted
// root file, and a deleted file whose parent record is gone.

use hexcraft::ntfs::{ATTR_DATA, ATTR_FILE_NAME, ATTR_INDEX_ROOT};

const REC_RECORD: usize = 512;
const REC_SECTORS: usize = 64;
const REC_MFT_LCN: u64 = 2;
const REC_MFT_RECORDS: usize = 24;
const REC_TIME: u64 = 133_000_000_000_000_000;

fn rec_put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn rec_align8(value: usize) -> usize {
    (value + 7) & !7
}

fn rec_child_ref(index: u64) -> u64 {
    (1u64 << 48) | index
}

fn rec_write_boot(image: &mut [u8]) {
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    put16(image, 11, SECTOR as u16);
    image[13] = 1;
    image[21] = 0xF8;
    put16(image, 24, 63);
    put16(image, 26, 255);
    rec_put64(image, 40, REC_SECTORS as u64);
    rec_put64(image, 48, REC_MFT_LCN);
    rec_put64(image, 56, 63);
    image[64] = 1;
    image[68] = 1;
    rec_put64(image, 72, 0x1234_5678_9ABC_DEF0);
    image[510] = 0x55;
    image[511] = 0xAA;
}

fn rec_build_record(flags: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut record: Vec<u8> = Vec::new();
    record.extend_from_slice(b"FILE");
    record.extend_from_slice(&48u16.to_le_bytes());
    record.extend_from_slice(&2u16.to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&1u16.to_le_bytes());
    record.extend_from_slice(&1u16.to_le_bytes());
    record.extend_from_slice(&56u16.to_le_bytes());
    record.extend_from_slice(&flags.to_le_bytes());
    record.extend_from_slice(&0u32.to_le_bytes());
    record.extend_from_slice(&(REC_RECORD as u32).to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes());
    record.extend_from_slice(&0u16.to_le_bytes());
    record.resize(56, 0);
    for attribute in attributes {
        record.extend_from_slice(attribute);
    }
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len();
    assert!(used <= REC_RECORD, "MFT record overflows: {used}");
    put32(&mut record, 24, used as u32);
    put32(&mut record, 28, REC_RECORD as u32);
    record.resize(REC_RECORD, 0);
    let saved = [record[REC_RECORD - 2], record[REC_RECORD - 1]];
    put16(&mut record, 48, usn);
    put16(&mut record, 50, u16::from_le_bytes(saved));
    put16(&mut record, REC_RECORD - 2, usn);
    record
}

fn rec_resident_attr(type_code: u32, value: &[u8]) -> Vec<u8> {
    let name_offset = 24usize;
    let value_offset = 24usize;
    let total = rec_align8(value_offset + value.len());
    let mut attribute: Vec<u8> = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
    attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.resize(name_offset, 0);
    attribute.resize(value_offset, 0);
    attribute.extend_from_slice(value);
    attribute.resize(total, 0);
    attribute
}

fn rec_minimal_unsigned(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    while remaining > 0 {
        bytes.push(remaining as u8);
        remaining >>= 8;
    }
    if bytes.is_empty() {
        bytes.push(0);
    }
    bytes
}

fn rec_minimal_signed(value: i64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut remaining = value;
    loop {
        bytes.push(remaining as u8);
        remaining >>= 8;
        let last = *bytes.last().expect("just pushed");
        if (remaining == 0 && last & 0x80 == 0) || (remaining == -1 && last & 0x80 != 0) {
            break;
        }
    }
    bytes
}

fn rec_mapping_pairs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut mapping = Vec::new();
    let mut previous: i64 = 0;
    for &(length, lcn) in runs {
        let length_bytes = rec_minimal_unsigned(length);
        match lcn {
            Some(lcn) => {
                let delta = lcn as i64 - previous;
                previous = lcn as i64;
                let offset_bytes = rec_minimal_signed(delta);
                mapping.push(length_bytes.len() as u8 | ((offset_bytes.len() as u8) << 4));
                mapping.extend_from_slice(&length_bytes);
                mapping.extend_from_slice(&offset_bytes);
            }
            None => {
                mapping.push(length_bytes.len() as u8);
                mapping.extend_from_slice(&length_bytes);
            }
        }
    }
    mapping.push(0);
    mapping
}

fn rec_nonresident_attr(type_code: u32, runs: &[(u64, Option<u64>)], real_size: u64) -> Vec<u8> {
    let mapping = rec_mapping_pairs(runs);
    let name_offset = 64usize;
    let mapping_offset = 64usize;
    let total = rec_align8(mapping_offset + mapping.len());
    let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
    let mut attribute: Vec<u8> = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(1);
    attribute.push(0);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u64.to_le_bytes());
    attribute.extend_from_slice(&clusters.saturating_sub(1).to_le_bytes());
    attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u32.to_le_bytes());
    attribute.extend_from_slice(&(clusters * SECTOR as u64).to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.resize(name_offset, 0);
    attribute.resize(mapping_offset, 0);
    attribute.extend_from_slice(&mapping);
    attribute.resize(total, 0);
    attribute
}

fn rec_file_name_value(parent: u64, name: &str, real_size: u64) -> Vec<u8> {
    let mut value = vec![0u8; 66];
    rec_put64(&mut value, 0, rec_child_ref(parent));
    for at in [8usize, 16, 24, 32] {
        rec_put64(&mut value, at, REC_TIME);
    }
    rec_put64(&mut value, 40, real_size);
    rec_put64(&mut value, 48, real_size);
    value[64] = name.encode_utf16().count() as u8;
    value[65] = 1;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    value
}

fn rec_index_entry(file_reference: u64, key: &[u8]) -> Vec<u8> {
    let length = rec_align8(16 + key.len());
    let mut entry = vec![0u8; length];
    rec_put64(&mut entry, 0, file_reference);
    put16(&mut entry, 8, length as u16);
    put16(&mut entry, 10, key.len() as u16);
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

fn rec_index_end() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    put16(&mut entry, 8, 16);
    put16(&mut entry, 12, 2);
    entry
}

fn rec_index_root_attr(entries: &[u8]) -> Vec<u8> {
    let mut value: Vec<u8> = Vec::new();
    value.extend_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&(REC_RECORD as u32).to_le_bytes());
    value.push(1);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(&16u32.to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&0u32.to_le_bytes());
    value.extend_from_slice(entries);
    rec_resident_attr(ATTR_INDEX_ROOT, &value)
}

/// NTFS image: live `/hello.txt`; deleted `/gone` (a directory record),
/// `/gone/lost.txt` under it, `/big-gone.bin` at the root, and
/// `/<unknown>/orphan.txt` whose parent MFT record 20 does not exist.
fn rec_ntfs_image() -> Vec<u8> {
    const ROOT: u64 = 5;
    const HELLO: u64 = 6;
    const GONE: u64 = 1;
    const LOST: u64 = 2;
    const ORPHAN: u64 = 3;
    const BIG_GONE: u64 = 4;

    let mut image = vec![0u8; REC_SECTORS * SECTOR];
    rec_write_boot(&mut image);

    let mut root_entries = rec_index_entry(
        rec_child_ref(HELLO),
        &rec_file_name_value(ROOT, "hello.txt", 5),
    );
    root_entries.extend(rec_index_end());

    let records: Vec<(usize, Vec<u8>)> = vec![
        (
            0,
            rec_build_record(
                1,
                &[rec_nonresident_attr(
                    ATTR_DATA,
                    &[(REC_MFT_RECORDS as u64, Some(REC_MFT_LCN))],
                    REC_MFT_RECORDS as u64 * REC_RECORD as u64,
                )],
                1,
            ),
        ),
        (
            ROOT as usize,
            rec_build_record(3, &[rec_index_root_attr(&root_entries)], 3),
        ),
        (
            HELLO as usize,
            rec_build_record(
                1,
                &[
                    rec_resident_attr(ATTR_FILE_NAME, &rec_file_name_value(ROOT, "hello.txt", 5)),
                    rec_resident_attr(ATTR_DATA, b"Hello"),
                ],
                4,
            ),
        ),
        (
            GONE as usize,
            rec_build_record(
                2,
                &[rec_resident_attr(
                    ATTR_FILE_NAME,
                    &rec_file_name_value(ROOT, "gone", 0),
                )],
                8,
            ),
        ),
        (
            LOST as usize,
            rec_build_record(
                0,
                &[
                    rec_resident_attr(ATTR_FILE_NAME, &rec_file_name_value(GONE, "lost.txt", 9)),
                    rec_resident_attr(ATTR_DATA, b"lost data"),
                ],
                9,
            ),
        ),
        (
            ORPHAN as usize,
            rec_build_record(
                0,
                &[
                    rec_resident_attr(ATTR_FILE_NAME, &rec_file_name_value(20, "orphan.txt", 7)),
                    rec_resident_attr(ATTR_DATA, b"orphan!"),
                ],
                11,
            ),
        ),
        (
            BIG_GONE as usize,
            rec_build_record(
                0,
                &[
                    rec_resident_attr(
                        ATTR_FILE_NAME,
                        &rec_file_name_value(ROOT, "big-gone.bin", 4),
                    ),
                    rec_resident_attr(ATTR_DATA, b"big!"),
                ],
                10,
            ),
        ),
    ];
    let mft_offset = REC_MFT_LCN as usize * SECTOR;
    for (index, record) in records {
        let at = mft_offset + index * REC_RECORD;
        image[at..at + REC_RECORD].copy_from_slice(&record);
    }
    image
}

#[test]
fn recovered_tree_of_an_ntfs_volume_groups_its_path_guesses() {
    let image = rec_ntfs_image();
    let volume = Volume::open(&image, SECTOR).expect("NTFS volume");
    assert_eq!(volume.kind(), "NTFS");

    let deleted_paths: Vec<&str> = volume
        .items()
        .iter()
        .filter(|item| item.deleted)
        .map(|item| item.path.as_str())
        .collect();
    assert_eq!(
        deleted_paths,
        [
            "/gone",
            "/gone/lost.txt",
            "/<unknown>/orphan.txt",
            "/big-gone.bin",
        ]
    );

    let tree = volume.recovered_tree();
    assert_eq!(tree.len(), 4);
    assert_eq!(tree.unknown_len(), 1);
    assert!(tree.unplaced.is_empty());
    assert_eq!(child_names(&tree.root), ["gone", "big-gone.bin"]);

    let gone = tree.find("/gone").unwrap();
    // The deleted NTFS directory record lists with is_dir set (record
    // flags bit 0x2), and the node is a directory structurally too: the
    // file beneath it nests under it.
    assert!(gone.item.as_ref().unwrap().is_dir);
    assert!(gone.is_dir());
    assert_eq!(child_names(gone), ["lost.txt"]);

    let bucket: Vec<&str> = tree.unknown.iter().map(|node| node.name.as_str()).collect();
    assert_eq!(bucket, ["orphan.txt"]);
    assert_eq!(
        tree.find("/<unknown>/orphan.txt").unwrap().path,
        "/<unknown>/orphan.txt"
    );

    assert_eq!(
        entry_paths(&tree),
        [
            "/<unknown>/orphan.txt",
            "/big-gone.bin",
            "/gone",
            "/gone/lost.txt",
        ]
    );
    let lost = tree.find("/gone/lost.txt").unwrap();
    assert_eq!(volume.read(lost.index.unwrap()).unwrap(), b"lost data");
    assert!(
        tree.entries()
            .iter()
            .all(|node| !node.path.ends_with("hello.txt"))
    );
}

#[test]
fn extracted_file_surfaces_modified_timestamp() {
    let dir = std::env::temp_dir().join(format!("hexcraft-vol-mtime-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mtime.bin");
    std::fs::write(&path, b"data").unwrap();
    let stamp = 1_600_000_000i64;
    set_modified_time(&path, stamp).unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    let got = meta
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(got, stamp);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn extracting_resource_fork_writes_user_xattr() {
    let dir = std::env::temp_dir().join(format!("hexcraft-vol-xattr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("xattr.bin");
    std::fs::write(&path, b"data").unwrap();
    let fork = b"resource bytes";
    set_xattr(&path, "user.com.apple.ResourceFork", fork).unwrap();
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let cname = std::ffi::CString::new("user.com.apple.ResourceFork").unwrap();
    let mut buf = [0u8; 64];
    let len = unsafe {
        libc::getxattr(
            cpath.as_ptr(),
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
        )
    };
    assert!(len >= 0);
    assert_eq!(&buf[..len as usize], fork);
    std::fs::remove_dir_all(&dir).unwrap();
}
