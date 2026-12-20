//! Tests for the unified filesystem reader.
//!
//! Each builder lays out a minimal but structurally valid image: a FAT16
//! volume with a subdirectory, a long name and a deleted entry; small FAT12
//! and FAT32 volumes; an exFAT volume with a contiguous and a chained file;
//! and an ext4 volume with an extent-mapped directory, a file and a symlink.

use hexcraft::filesystem::{
    BootRecordFamily, BootRecordSource, Filesystem, FsError, FsKind, RecoveryFilter, Timestamp,
    find_boot_record, repair_boot_record,
};

const SECTOR: usize = 512;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(image: &mut [u8], offset: usize, value: u64) {
    image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// FAT images
// ---------------------------------------------------------------------------

/// A FAT date and time word pair.
fn fat_datetime(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
) -> (u16, u16) {
    let date = ((year - 1980) << 9) | (month << 5) | day;
    let time = (hour << 11) | (minute << 5) | (second / 2);
    (date, time)
}

fn put_short_entry(
    image: &mut [u8],
    offset: usize,
    name: &[u8; 11],
    attribute: u8,
    cluster: u16,
    size: u32,
    write_date: u16,
    write_time: u16,
) {
    image[offset..offset + 11].copy_from_slice(name);
    image[offset + 11] = attribute;
    put_u16(image, offset + 16, 0);
    put_u16(image, offset + 18, 0);
    put_u16(image, offset + 22, write_time);
    put_u16(image, offset + 24, write_date);
    put_u16(image, offset + 26, cluster);
    put_u32(image, offset + 28, size);
}

fn lfn_checksum(name: &[u8; 11]) -> u8 {
    name.iter()
        .fold(0u8, |sum, &byte| sum.rotate_left(1).wrapping_add(byte))
}

/// One VFAT long-name entry; `name` is cut to the 13 units of this entry.
fn put_lfn_entry(
    image: &mut [u8],
    offset: usize,
    sequence: u8,
    last: bool,
    name: &str,
    checksum: u8,
) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut entry = [0u8; 32];
    entry[0] = sequence | if last { 0x40 } else { 0 };
    entry[11] = 0x0F;
    entry[13] = checksum;
    let positions = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (index, position) in positions.into_iter().enumerate() {
        let unit = units.get(index).copied().unwrap_or(0xFFFF);
        entry[position..position + 2].copy_from_slice(&unit.to_le_bytes());
    }
    image[offset..offset + 32].copy_from_slice(&entry);
}

/// A FAT16 volume: 4085 data clusters, two FATs, a root file, a subdirectory,
/// a deleted file and one VFAT long name.
fn fat16_image() -> Vec<u8> {
    let bytes_per_sector = SECTOR;
    let sectors_per_cluster: usize = 1;
    let reserved: usize = 1;
    let fat_count: usize = 2;
    let root_entries: usize = 16;
    let root_dir_sectors = root_entries * 32 / bytes_per_sector;
    let fat_sectors: usize = 16;
    // 4119 - (1 + 32 + 1) = 4085 clusters, the FAT16 lower bound.
    let total_sectors = 4119usize;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSWIN4.1");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = sectors_per_cluster as u8;
    put_u16(&mut image, 14, reserved as u16);
    image[16] = fat_count as u8;
    put_u16(&mut image, 17, root_entries as u16);
    put_u16(&mut image, 19, 0);
    image[21] = 0xF8;
    put_u16(&mut image, 22, fat_sectors as u16);
    put_u16(&mut image, 24, 32);
    put_u16(&mut image, 26, 64);
    put_u32(&mut image, 32, total_sectors as u32);
    image[36] = 0x80;
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x1234_ABCD);
    image[43..54].copy_from_slice(b"TESTVOL    ");
    image[54..62].copy_from_slice(b"FAT16   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    // Two identical FATs; clusters 2..=6 are single-cluster chains.
    let fat_base = reserved * bytes_per_sector;
    for copy in 0..fat_count {
        let base = fat_base + copy * fat_sectors * bytes_per_sector;
        put_u16(&mut image, base, 0xFFF8);
        put_u16(&mut image, base + 2, 0xFFFF);
        for cluster in 2..=6 {
            put_u16(&mut image, base + cluster * 2, 0xFFFF);
        }
    }

    let root = (reserved + fat_count * fat_sectors) * bytes_per_sector;
    let (write_date, write_time) = fat_datetime(2024, 5, 6, 7, 8, 10);
    put_short_entry(
        &mut image,
        root,
        b"HELLO   TXT",
        0x20,
        2,
        12,
        write_date,
        write_time,
    );
    put_short_entry(&mut image, root + 32, b"SUB        ", 0x10, 3, 0, 0, 0);
    // Deleted file: the first name byte is 0xE5.
    put_short_entry(&mut image, root + 64, b"GONE    BIN", 0x20, 6, 3, 0, 0);
    image[root + 64] = 0xE5;
    // One long-name entry for LONGNA~1.TXT.
    let long_short = b"LONGNA~1TXT";
    put_lfn_entry(
        &mut image,
        root + 96,
        1,
        true,
        "Long Name.txt",
        lfn_checksum(long_short),
    );
    put_short_entry(&mut image, root + 128, long_short, 0x20, 5, 4, 0, 0);
    // A volume label entry in the root overrides the boot sector label.
    put_short_entry(&mut image, root + 160, b"ROOTLABEL  ", 0x08, 0, 0, 0, 0);

    let data = (reserved + fat_count * fat_sectors + root_dir_sectors) * bytes_per_sector;
    let cluster = |number: usize| data + (number - 2) * bytes_per_sector;
    image[cluster(2)..cluster(2) + 12].copy_from_slice(b"hello world\n");
    image[cluster(4)..cluster(4) + 5].copy_from_slice(b"inner");
    image[cluster(5)..cluster(5) + 4].copy_from_slice(b"long");
    image[cluster(6)..cluster(6) + 3].copy_from_slice(b"bye");

    let sub = cluster(3);
    put_short_entry(&mut image, sub, b".          ", 0x10, 3, 0, 0, 0);
    put_short_entry(&mut image, sub + 32, b"..         ", 0x10, 0, 0, 0, 0);
    put_short_entry(&mut image, sub + 64, b"INNER   TXT", 0x20, 4, 5, 0, 0);
    image
}

/// A 1.44 MB floppy-style FAT12 volume with one file.
fn fat12_image() -> Vec<u8> {
    let bytes_per_sector = SECTOR;
    let total_sectors = 2880usize;
    let fat_sectors = 9u16;
    let root_entries = 224u16;
    let root_dir_sectors = usize::from(root_entries) * 32 / bytes_per_sector;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = 1;
    put_u16(&mut image, 14, 1);
    image[16] = 2;
    put_u16(&mut image, 17, root_entries);
    put_u16(&mut image, 19, total_sectors as u16);
    image[21] = 0xF0;
    put_u16(&mut image, 22, fat_sectors);
    put_u16(&mut image, 24, 18);
    put_u16(&mut image, 26, 2);
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x0BAD_F00D);
    image[43..54].copy_from_slice(b"FLOPPY     ");
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    // FAT12 packs two 12-bit entries in three bytes: 0/1 then 2/3.
    for copy in 0..2 {
        let base = (1 + copy * usize::from(fat_sectors)) * bytes_per_sector;
        image[base..base + 3].copy_from_slice(&[0xF0, 0xFF, 0xFF]);
        image[base + 3..base + 5].copy_from_slice(&[0xFF, 0xFF]);
    }

    let root = (1 + 2 * usize::from(fat_sectors)) * bytes_per_sector;
    put_short_entry(&mut image, root, b"A       TXT", 0x20, 2, 5, 0, 0);

    let data = root + root_dir_sectors * bytes_per_sector;
    image[data..data + 5].copy_from_slice(b"fat12");
    image
}

/// A FAT32 volume: 65525 data clusters, the root directory in a cluster
/// chain, and one file.
fn fat32_image() -> Vec<u8> {
    let bytes_per_sector = SECTOR;
    let reserved = 32usize;
    let fat_count = 2usize;
    let fat_sectors = 512usize;
    let cluster_count = 65_525usize;
    let total_sectors = reserved + fat_count * fat_sectors + cluster_count;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    image[3..11].copy_from_slice(b"MSWIN4.1");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = 1;
    put_u16(&mut image, 14, reserved as u16);
    image[16] = fat_count as u8;
    put_u16(&mut image, 17, 0);
    put_u16(&mut image, 19, 0);
    image[21] = 0xF8;
    put_u16(&mut image, 22, 0);
    put_u16(&mut image, 24, 32);
    put_u16(&mut image, 26, 64);
    put_u32(&mut image, 32, total_sectors as u32);
    put_u32(&mut image, 36, fat_sectors as u32);
    put_u16(&mut image, 44, 2);
    put_u16(&mut image, 48, 1);
    put_u16(&mut image, 50, 6);
    image[64] = 0x80;
    image[66] = 0x29;
    put_u32(&mut image, 67, 0xFEED_BEEF);
    image[71..82].copy_from_slice(b"FAT32VOL   ");
    image[82..90].copy_from_slice(b"FAT32   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    let fat_base = reserved * bytes_per_sector;
    for copy in 0..fat_count {
        let base = fat_base + copy * fat_sectors * bytes_per_sector;
        put_u32(&mut image, base, 0x0FFF_FFF8);
        put_u32(&mut image, base + 4, 0x0FFF_FFFF);
        put_u32(&mut image, base + 8, 0x0FFF_FFFF);
        put_u32(&mut image, base + 12, 0x0FFF_FFFF);
    }

    let data = (reserved + fat_count * fat_sectors) * bytes_per_sector;
    let root = data;
    put_short_entry(&mut image, root, b"F32     TXT", 0x20, 3, 8, 0, 0);
    image[data + SECTOR..data + SECTOR + 8].copy_from_slice(b"fat32 ok");
    image
}

/// A FAT16 TFAT volume: the first FAT is stale and its cluster-1 entry is
/// zero, the TFAT marker that the second FAT is the valid copy. The file
/// spans two clusters, so it only reads completely through the second FAT.
fn tfat16_image() -> Vec<u8> {
    let mut image = fat16_image();
    image[54..62].copy_from_slice(b"TFAT16  ");
    let first = SECTOR;
    let second = first + 16 * SECTOR;
    put_u16(&mut image, first + 2, 0); // the second FAT is the valid copy
    put_u16(&mut image, first + 2 * 2, 0); // stale chain, cut after one cluster
    put_u16(&mut image, second + 2 * 2, 7);
    put_u16(&mut image, second + 7 * 2, 0xFFFF);

    let root = 33 * SECTOR;
    put_u32(&mut image, root + 28, 600);
    let data = 34 * SECTOR;
    image[data..data + SECTOR].fill(0xAA); // cluster 2
    image[data + 5 * SECTOR..data + 6 * SECTOR].fill(0xBB); // cluster 7
    image
}

/// The same committed layout with the FAT count zeroed, as TFAT leaves it
/// while a transaction is open; readers then use the second FAT.
fn tfat16_zero_fat_count_image() -> Vec<u8> {
    let mut image = fat16_image();
    image[16] = 0;
    image[54..62].copy_from_slice(b"TFAT16  ");
    let first = SECTOR;
    let second = first + 16 * SECTOR;
    put_u16(&mut image, first + 2 * 2, 0);
    put_u16(&mut image, second + 2 * 2, 7);
    put_u16(&mut image, second + 7 * 2, 0xFFFF);

    let root = 33 * SECTOR;
    put_u32(&mut image, root + 28, 600);
    let data = 34 * SECTOR;
    image[data..data + SECTOR].fill(0xAA);
    image[data + 5 * SECTOR..data + 6 * SECTOR].fill(0xBB);
    image
}

// ---------------------------------------------------------------------------
// exFAT image
// ---------------------------------------------------------------------------

fn exfat_timestamp(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> u32 {
    ((year - 1980) << 25)
        | (month << 21)
        | (day << 16)
        | (hour << 11)
        | (minute << 5)
        | (second / 2)
}

/// Write an in-use exFAT file entry set and return its byte length.
#[allow(clippy::too_many_arguments)]
fn put_exfat_file(
    image: &mut [u8],
    offset: usize,
    name: &str,
    first_cluster: u32,
    size: u64,
    valid_size: u64,
    no_fat_chain: bool,
) -> usize {
    let timestamp = exfat_timestamp(2024, 3, 4, 5, 6, 8);
    let mut file = [0u8; 32];
    file[0] = 0x85;
    file[1] = 2;
    put_u16(&mut file, 4, 0x20);
    put_u32(&mut file, 8, timestamp);
    put_u32(&mut file, 12, timestamp);
    put_u32(&mut file, 16, timestamp);

    let mut stream = [0u8; 32];
    stream[0] = 0xC0;
    stream[1] = if no_fat_chain { 0x03 } else { 0x01 };
    stream[3] = name.encode_utf16().count() as u8;
    put_u64(&mut stream, 5, valid_size);
    put_u32(&mut stream, 13, first_cluster);
    put_u64(&mut stream, 17, size);

    let mut name_entry = [0u8; 32];
    name_entry[0] = 0xC1;
    for (index, unit) in name.encode_utf16().enumerate() {
        put_u16(&mut name_entry, 2 + index * 2, unit);
    }

    image[offset..offset + 32].copy_from_slice(&file);
    image[offset + 32..offset + 64].copy_from_slice(&stream);
    image[offset + 64..offset + 96].copy_from_slice(&name_entry);
    96
}

/// A minimal exFAT volume: root directory with a contiguous file, a
/// FAT-chained file, a deleted file set, a volume label and a bitmap entry.
fn exfat_image() -> Vec<u8> {
    exfat_image_with_fats(1, 0)
}

/// The same volume with `fat_count` FAT copies and allocation bitmaps;
/// `active` selects the copy holding the valid chains, the others are stale.
fn exfat_image_with_fats(fat_count: u8, active: u8) -> Vec<u8> {
    let bytes_per_sector = SECTOR;
    let total_sectors = 64u64;
    let fat_offset = 24u32;
    let fat_length = 1u32;
    let heap_offset = fat_offset + fat_length * u32::from(fat_count);
    let cluster_count = total_sectors as u32 - heap_offset;
    let mut image = vec![0u8; total_sectors as usize * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    image[3..11].copy_from_slice(b"EXFAT   ");
    put_u64(&mut image, 64, 0);
    put_u64(&mut image, 72, total_sectors);
    put_u32(&mut image, 80, fat_offset);
    put_u32(&mut image, 84, fat_length);
    put_u32(&mut image, 88, heap_offset);
    put_u32(&mut image, 92, cluster_count);
    put_u32(&mut image, 96, 2);
    put_u32(&mut image, 100, 0xCAFE_1234);
    put_u16(&mut image, 104, 0x0100);
    // VolumeFlags: ActiveFat chooses between the FAT copies of a TexFAT volume.
    put_u16(&mut image, 106, u16::from(active));
    image[108] = 9;
    image[109] = 0;
    image[110] = fat_count;
    image[111] = 0x80;
    image[510] = 0x55;
    image[511] = 0xAA;

    for copy in 0..fat_count {
        let fat = (fat_offset + u32::from(copy) * fat_length) as usize * bytes_per_sector;
        put_u32(&mut image, fat, 0xFFFF_FFF8);
        put_u32(&mut image, fat + 4, 0xFFFF_FFFF);
        if copy == active {
            put_u32(&mut image, fat + 8, 0xFFFF_FFFF);
            put_u32(&mut image, fat + 12, 0xFFFF_FFFF);
            put_u32(&mut image, fat + 16, 5);
            put_u32(&mut image, fat + 20, 0xFFFF_FFFF);
            put_u32(&mut image, fat + 24, 0xFFFF_FFFF);
        }
    }

    let cluster = |number: u32| (heap_offset as usize + number as usize - 2) * bytes_per_sector;
    let mut cursor = cluster(2);
    cursor += put_exfat_file(&mut image, cursor, "HELLO.TXT", 3, 12, 12, true);
    cursor += put_exfat_file(&mut image, cursor, "CHAIN.BIN", 4, 600, 600, false);
    cursor += put_exfat_file(&mut image, cursor, "VALID.BIN", 6, 8, 4, true);

    // A deleted file set: entry types without the in-use bit.
    let mut file = [0u8; 32];
    file[0] = 0x05;
    file[1] = 2;
    put_u16(&mut file, 4, 0x20);
    let mut stream = [0u8; 32];
    stream[0] = 0x40;
    stream[3] = 7;
    put_u64(&mut stream, 5, 12);
    put_u32(&mut stream, 13, 3);
    put_u64(&mut stream, 17, 12);
    let mut name_entry = [0u8; 32];
    name_entry[0] = 0x41;
    for (index, unit) in "DEL.TXT".encode_utf16().enumerate() {
        put_u16(&mut name_entry, 2 + index * 2, unit);
    }
    image[cursor..cursor + 32].copy_from_slice(&file);
    image[cursor + 32..cursor + 64].copy_from_slice(&stream);
    image[cursor + 64..cursor + 96].copy_from_slice(&name_entry);
    cursor += 96;

    // Volume label entry.
    let mut label = [0u8; 32];
    label[0] = 0x82;
    label[1] = 6;
    for (index, unit) in "EXAVOL".encode_utf16().enumerate() {
        put_u16(&mut label, 2 + index * 2, unit);
    }
    image[cursor..cursor + 32].copy_from_slice(&label);
    cursor += 32;

    // Allocation bitmap entries: metadata, not files. TexFAT carries one per
    // FAT, identified by bit 0 of the flags.
    for identifier in 0..fat_count {
        let mut bitmap = [0u8; 32];
        bitmap[0] = 0x81;
        bitmap[1] = identifier;
        put_u32(&mut bitmap, 20, 7 + u32::from(identifier));
        put_u64(&mut bitmap, 24, 8);
        image[cursor..cursor + 32].copy_from_slice(&bitmap);
        cursor += 32;
    }

    let hello = cluster(3);
    image[hello..hello + 12].copy_from_slice(b"hello exfat\n");
    let chain = cluster(4);
    image[chain..chain + bytes_per_sector].fill(0xAA);
    let second = cluster(5);
    image[second..second + 88].fill(0xBB);
    let valid = cluster(6);
    image[valid..valid + 8].copy_from_slice(b"ABCDEFGH");
    image
}

// ---------------------------------------------------------------------------
// ext4 image
// ---------------------------------------------------------------------------

const EXT_UUID: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
];

fn put_dir_entry(
    image: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    name: &[u8],
    file_type: u8,
) {
    put_u32(image, offset, inode);
    put_u16(image, offset + 4, rec_len);
    image[offset + 6] = name.len() as u8;
    image[offset + 7] = file_type;
    image[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

/// Write an inode whose `i_block` is a one-entry extent tree.
fn put_extent_inode(
    image: &mut [u8],
    offset: usize,
    mode: u16,
    size: u32,
    links: u16,
    logical_block: u32,
    data_block: u32,
) {
    put_u16(image, offset, mode);
    put_u32(image, offset + 4, size);
    put_u32(image, offset + 8, 1_700_000_000);
    put_u32(image, offset + 12, 1_700_000_001);
    put_u32(image, offset + 16, 1_700_000_002);
    put_u16(image, offset + 26, links);
    put_u32(image, offset + 32, 0x0008_0000);
    put_u16(image, offset + 128, 32);
    put_u32(image, offset + 144, 1_699_000_000);

    let tree = offset + 40;
    put_u16(image, tree, 0xF30A);
    put_u16(image, tree + 2, 1);
    put_u16(image, tree + 4, 4);
    put_u16(image, tree + 6, 0);
    put_u32(image, tree + 12, logical_block);
    put_u16(image, tree + 16, 1);
    put_u32(image, tree + 20, data_block);
}

/// A 64-block ext4 volume with 1 KiB blocks: root directory, one file with an
/// extent and one fast symlink.
fn ext4_image() -> Vec<u8> {
    let block_size = 1024usize;
    let blocks = 64usize;
    let mut image = vec![0u8; blocks * block_size];
    let sb = 1024;

    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, blocks as u32);
    put_u32(&mut image, sb + 12, 50);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 44, 1_600_000_000);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 52, 3);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 84, 11);
    put_u16(&mut image, sb + 88, 256);
    put_u32(&mut image, sb + 96, 0x42);
    image[sb + 104..sb + 120].copy_from_slice(&EXT_UUID);
    image[sb + 120..sb + 128].copy_from_slice(b"TESTEXT4");
    put_u32(&mut image, sb + 224, 8);

    // Group 0 descriptor at block 2.
    let group = 2 * block_size;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);
    put_u16(&mut image, group + 12, 50);
    put_u16(&mut image, group + 14, 12);
    put_u16(&mut image, group + 16, 1);

    // Inode table at block 5, 256-byte inodes: 2 is the root, 3 a file,
    // 4 a symlink, 5 a sparse file.
    let table = 5 * block_size;
    put_extent_inode(&mut image, table + 256, 0x41ED, 1024, 2, 0, 9);
    put_extent_inode(&mut image, table + 512, 0x81A4, 11, 1, 0, 10);
    let symlink = table + 768;
    put_u16(&mut image, symlink, 0xA1FF);
    put_u32(&mut image, symlink + 4, 10);
    put_u16(&mut image, symlink + 26, 1);
    image[symlink + 40..symlink + 50].copy_from_slice(b"target.txt");
    // Logical block 2 only: blocks 0 and 1 are holes.
    put_extent_inode(&mut image, table + 1024, 0x81A4, 3 * 1024, 1, 2, 11);

    // Root directory in block 9.
    let dir = 9 * block_size;
    put_dir_entry(&mut image, dir, 2, 12, b".", 2);
    put_dir_entry(&mut image, dir + 12, 2, 12, b"..", 2);
    put_dir_entry(&mut image, dir + 24, 3, 16, b"FILE.TXT", 1);
    put_dir_entry(&mut image, dir + 40, 4, 12, b"LINK", 7);
    put_dir_entry(&mut image, dir + 52, 5, 972, b"SPARSE.TXT", 1);

    image[10 * block_size..10 * block_size + 11].copy_from_slice(b"hello ext4\n");
    image[11 * block_size..12 * block_size].fill(b'Z');
    image
}

/// The ext4 image with the 64-bit feature and 64-byte group descriptors.
fn ext4_64bit_image() -> Vec<u8> {
    let mut image = ext4_image();
    let sb = 1024;
    let incompat = u32::from_le_bytes(image[sb + 96..sb + 100].try_into().unwrap());
    put_u32(&mut image, sb + 96, incompat | 0x80);
    put_u16(&mut image, sb + 254, 64);
    image
}

/// A 64-block ext2 volume (1 KiB blocks, 128-byte inodes) whose only file uses
/// two direct blocks and a single indirect block.
fn ext2_image() -> Vec<u8> {
    let block_size = 1024usize;
    let blocks = 64usize;
    let mut image = vec![0u8; blocks * block_size];
    let sb = 1024;

    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, blocks as u32);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 88, 128);
    put_u32(&mut image, sb + 96, 0x02);
    image[sb + 120..sb + 127].copy_from_slice(b"TESTEXT");

    let group = 2 * block_size;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);

    // Inode table at block 5, 128-byte inodes.
    let table = 5 * block_size;
    let root = table + 128;
    put_u16(&mut image, root, 0x41ED);
    put_u32(&mut image, root + 4, 1024);
    put_u32(&mut image, root + 16, 1_700_000_002);
    put_u16(&mut image, root + 26, 2);
    put_u32(&mut image, root + 40, 9);

    let file = table + 256;
    put_u16(&mut image, file, 0x81A4);
    put_u32(&mut image, file + 4, 14 * 1024);
    put_u32(&mut image, file + 16, 1_700_000_003);
    put_u16(&mut image, file + 26, 1);
    put_u32(&mut image, file + 40, 10);
    put_u32(&mut image, file + 44, 11);
    // i_block[12] is the single indirect pointer, covering logical blocks
    // 12 and up; logical blocks 2..11 stay holes.
    put_u32(&mut image, file + 88, 12);

    // Single indirect block 12 points at data blocks 13 and 14.
    put_u32(&mut image, 12 * block_size, 13);
    put_u32(&mut image, 12 * block_size + 4, 14);

    let dir = 9 * block_size;
    put_dir_entry(&mut image, dir, 2, 12, b".", 2);
    put_dir_entry(&mut image, dir + 12, 2, 12, b"..", 2);
    put_dir_entry(&mut image, dir + 24, 3, 1000, b"FILE.TXT", 1);

    image[10 * block_size..11 * block_size].fill(b'A');
    image[11 * block_size..12 * block_size].fill(b'B');
    image[13 * block_size..14 * block_size].fill(b'C');
    image[14 * block_size..15 * block_size].fill(b'D');
    image
}

/// Deterministic inline-file contents: a sequence that differs on both sides
/// of the 60-byte `i_block` boundary, so a swapped or repeated part shows.
fn inline_pattern(length: usize) -> Vec<u8> {
    (0..length).map(|i| ((i * 37 + 11) % 251) as u8).collect()
}

/// A symlink target longer than the 60 bytes of `i_block`.
fn inline_long_symlink_target() -> Vec<u8> {
    b"some/long/path/to/a/file/that/is/the/target/of/this/inline/symlink/with/more".to_vec()
}

/// Image offset of an inode in the inline-data builder below (1 KiB blocks,
/// inode table at block 5, 256-byte inodes).
fn inline_inode_offset(inode: usize) -> usize {
    5 * 1024 + (inode - 1) * 256
}

/// Write a 256-byte inline-data inode: `data` beyond the first 60 bytes is
/// left to the caller to place in an xattr.
fn put_inline_inode(
    image: &mut [u8],
    offset: usize,
    mode: u16,
    size: u32,
    links: u16,
    data: &[u8],
) {
    put_u16(image, offset, mode);
    put_u32(image, offset + 4, size);
    put_u32(image, offset + 8, 1_700_000_100);
    put_u32(image, offset + 12, 1_700_000_101);
    put_u32(image, offset + 16, 1_700_000_102);
    put_u16(image, offset + 26, links);
    put_u32(image, offset + 32, 0x1000_0000);
    put_u16(image, offset + 128, 32);
    put_u32(image, offset + 144, 1_699_000_100);
    let first = data.len().min(60);
    image[offset + 40..offset + 40 + first].copy_from_slice(&data[..first]);
}

/// Write the `system.data` ibody xattr of a 256-byte inode with
/// `i_extra_isize = 32`: header at offset 160, one entry, then the value at
/// offset 188 (24 bytes after the first entry).
fn put_ibody_system_data(image: &mut [u8], inode_offset: usize, value: &[u8]) {
    let header = inode_offset + 160;
    put_u32(image, header, 0xEA02_0000);
    let entry = header + 4;
    image[entry] = 4;
    image[entry + 1] = 8;
    put_u16(image, entry + 2, 24);
    put_u32(image, entry + 4, 0);
    put_u32(image, entry + 8, value.len() as u32);
    image[entry + 16..entry + 20].copy_from_slice(b"data");
    let value_offset = entry + 24;
    image[value_offset..value_offset + value.len()].copy_from_slice(value);
}

/// Write the `system.data` entry of an external xattr block: 32-byte header,
/// one entry, then the value at block offset 56.
fn put_external_system_data(image: &mut [u8], block: usize, block_size: usize, value: &[u8]) {
    let base = block * block_size;
    put_u32(image, base, 0xEA02_0000);
    put_u32(image, base + 4, 1);
    put_u32(image, base + 8, 1);
    let entry = base + 32;
    image[entry] = 4;
    image[entry + 1] = 8;
    put_u16(image, entry + 2, 56);
    put_u32(image, entry + 4, 0);
    put_u32(image, entry + 8, value.len() as u32);
    image[entry + 16..entry + 20].copy_from_slice(b"data");
    image[base + 56..base + 56 + value.len()].copy_from_slice(value);
}

/// A 64-block ext4 volume (1 KiB blocks, 256-byte inodes) whose files use the
/// three inline-data placements, plus an inline symlink and an inline
/// directory: inode 3 entirely in `i_block` (with a zero-length `system.data`
/// entry, as the kernel creates), inode 4 spilling into the inode-body
/// xattr, inode 5 spilling into an external xattr block (block 13) pointed
/// to by `i_file_acl_lo`, inode 6/9 ordinary extent files inside the inline
/// directory of inode 8, and inode 7 a long inline symlink.
fn ext4_inline_data_image() -> Vec<u8> {
    let block_size = 1024usize;
    let blocks = 64usize;
    let mut image = vec![0u8; blocks * block_size];
    let sb = 1024;

    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, blocks as u32);
    put_u32(&mut image, sb + 12, 50);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 44, 1_600_000_000);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 52, 3);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 84, 11);
    put_u16(&mut image, sb + 88, 256);
    put_u32(&mut image, sb + 96, 0x42);
    image[sb + 104..sb + 120].copy_from_slice(&EXT_UUID);
    image[sb + 120..sb + 128].copy_from_slice(b"TESTEXT4");
    put_u32(&mut image, sb + 224, 8);

    let group = 2 * block_size;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);
    put_u16(&mut image, group + 12, 50);
    put_u16(&mut image, group + 14, 12);
    put_u16(&mut image, group + 16, 1);

    let table = 5 * block_size;
    put_extent_inode(&mut image, table + 256, 0x41ED, 1024, 2, 0, 9);

    let small = b"tiny-inline!";
    put_inline_inode(
        &mut image,
        table + 2 * 256,
        0x81A4,
        small.len() as u32,
        1,
        small,
    );
    put_ibody_system_data(&mut image, table + 2 * 256, &[]);

    let medium = inline_pattern(100);
    put_inline_inode(&mut image, table + 3 * 256, 0x81A4, 100, 1, &medium);
    put_ibody_system_data(&mut image, table + 3 * 256, &medium[60..]);

    let big = inline_pattern(200);
    put_inline_inode(&mut image, table + 4 * 256, 0x81A4, 200, 1, &big);
    put_u32(&mut image, table + 4 * 256 + 104, 13);
    put_external_system_data(&mut image, 13, block_size, &big[60..]);

    // Ordinary extent files reached through the inline directory below.
    put_extent_inode(&mut image, table + 5 * 256, 0x81A4, 11, 1, 0, 14);
    put_extent_inode(&mut image, table + 8 * 256, 0x81A4, 12, 1, 0, 15);

    let target = inline_long_symlink_target();
    put_inline_inode(
        &mut image,
        table + 6 * 256,
        0xA1FF,
        target.len() as u32,
        1,
        &target,
    );
    put_ibody_system_data(&mut image, table + 6 * 256, &target[60..]);

    // Inline directory: `..` and one entry in `i_block`, one entry in the
    // `system.data` value. Its size is the inline size, 60 + 24.
    let mut second_chunk = vec![0u8; 24];
    put_dir_entry(&mut second_chunk, 0, 9, 24, b"SECOND.TXT", 1);
    let dir_inode = table + 7 * 256;
    put_inline_inode(&mut image, dir_inode, 0x41ED, 84, 2, &[0u8; 60]);
    put_u32(&mut image, dir_inode + 40, 2);
    put_dir_entry(&mut image, dir_inode + 44, 6, 56, b"INNER.TXT", 1);
    put_ibody_system_data(&mut image, dir_inode, &second_chunk);

    let dir = 9 * block_size;
    let mut cursor = dir;
    put_dir_entry(&mut image, cursor, 2, 12, b".", 2);
    cursor += 12;
    put_dir_entry(&mut image, cursor, 2, 12, b"..", 2);
    cursor += 12;
    put_dir_entry(&mut image, cursor, 3, 20, b"SMALL.TXT", 1);
    cursor += 20;
    put_dir_entry(&mut image, cursor, 4, 20, b"MEDIUM.TXT", 1);
    cursor += 20;
    put_dir_entry(&mut image, cursor, 5, 16, b"BIG.TXT", 1);
    cursor += 16;
    put_dir_entry(&mut image, cursor, 7, 16, b"LINKLONG", 7);
    cursor += 16;
    let last_rec = (block_size - (cursor - dir)) as u16;
    put_dir_entry(&mut image, cursor, 8, last_rec, b"INLINE_DIR", 2);

    image[14 * block_size..14 * block_size + 11].copy_from_slice(b"inner-data\n");
    image[15 * block_size..15 * block_size + 12].copy_from_slice(b"second-data\n");
    image
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn fat16_volume_tree_and_files() {
    let image = fat16_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();

    assert_eq!(filesystem.kind(), FsKind::Fat16);
    let volume = filesystem.volume_info();
    assert_eq!(volume.label, "ROOTLABEL");
    assert_eq!(volume.fs_type, "FAT16");
    assert_eq!(volume.oem.as_deref(), Some("MSWIN4.1"));
    assert_eq!(volume.serial, Some(0x1234_ABCD));
    assert_eq!(volume.bytes_per_sector, Some(512));
    assert_eq!(volume.sectors_per_cluster, Some(1));
    assert_eq!(volume.cluster_size, Some(512));
    assert_eq!(volume.fat_count, Some(2));
    assert_eq!(volume.root_entries, Some(16));
    assert_eq!(volume.fat_size_sectors, Some(16));
    assert_eq!(volume.root_cluster, None);
    assert_eq!(volume.total_clusters, Some(4085));
    assert_eq!(volume.data_offset_sectors, Some(34));

    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    assert!(!hello.is_dir);
    assert_eq!(hello.size, 12);
    assert_eq!(hello.first_block, 2);
    assert_eq!(
        hello.modified,
        Some(Timestamp {
            year: 2024,
            month: 5,
            day: 6,
            hour: 7,
            minute: 8,
            second: 10,
        })
    );
    assert_eq!(hello.modified.unwrap().to_string(), "2024-05-06 07:08:10");
    assert_eq!(filesystem.read_file(hello).unwrap(), b"hello world\n");

    let inner = filesystem.by_path("SUB/INNER.TXT").unwrap();
    assert_eq!(inner.size, 5);
    assert_eq!(filesystem.read_file(inner).unwrap(), b"inner");
    // FAT names are case-insensitive, with either separator.
    assert!(filesystem.by_path("sub\\inner.txt").is_some());

    let long = filesystem.by_path("Long Name.txt").unwrap();
    assert_eq!(long.size, 4);
    assert_eq!(filesystem.read_file(long).unwrap(), b"long");

    let deleted = filesystem
        .entries()
        .into_iter()
        .find(|entry| entry.deleted)
        .unwrap();
    assert_eq!(deleted.name, "?ONE.BIN");
    assert_eq!(deleted.size, 3);
    // The deleted cluster chain was still intact, so its data is readable.
    assert_eq!(filesystem.read_file(&deleted).unwrap(), b"bye");

    let sub = filesystem.by_path("SUB").unwrap();
    assert!(sub.is_dir);
    assert_eq!(filesystem.read_file(sub), None);
    assert_eq!(filesystem.by_path("MISSING"), None);
}

#[test]
fn fat12_volume_is_detected() {
    let image = fat12_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Fat12);
    assert_eq!(filesystem.volume_info().total_clusters, Some(2847));
    let entry = filesystem.by_path("A.TXT").unwrap();
    assert_eq!(entry.size, 5);
    assert_eq!(filesystem.read_file(entry).unwrap(), b"fat12");
}

#[test]
fn fat32_root_cluster_chain() {
    let image = fat32_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Fat32);
    let volume = filesystem.volume_info();
    assert_eq!(volume.root_cluster, Some(2));
    assert_eq!(volume.root_entries, Some(0));
    assert_eq!(volume.total_clusters, Some(65_525));
    assert_eq!(volume.serial, Some(0xFEED_BEEF));
    let entry = filesystem.by_path("F32.TXT").unwrap();
    assert_eq!(entry.size, 8);
    assert_eq!(filesystem.read_file(entry).unwrap(), b"fat32 ok");
}

#[test]
fn fat32_ext_flags_select_the_active_fat() {
    let mut image = fat32_image();
    // Mirroring disabled, second FAT active.
    put_u16(&mut image, 40, 0x0081);
    let first = 32 * SECTOR;
    let second = first + 512 * SECTOR;
    put_u32(&mut image, first + 3 * 4, 0); // stale chain
    put_u32(&mut image, second + 3 * 4, 4);
    put_u32(&mut image, second + 4 * 4, 0x0FFF_FFFF);

    let root = (32 + 2 * 512) * SECTOR;
    put_u32(&mut image, root + 28, 600);
    image[root + SECTOR..root + 2 * SECTOR].fill(0xAA); // cluster 3
    image[root + 2 * SECTOR..root + 3 * SECTOR].fill(0xBB); // cluster 4

    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    let volume = filesystem.volume_info();
    assert_eq!(volume.active_fat, Some(1));
    assert_eq!(volume.fat_offset_sectors, Some(32 + 512));
    let entry = filesystem.by_path("F32.TXT").unwrap();
    assert_eq!(entry.size, 600);
    let data = filesystem.read_file(entry).unwrap();
    assert_eq!(data.len(), 600);
    assert!(data[..512].iter().all(|&byte| byte == 0xAA));
    assert!(data[512..].iter().all(|&byte| byte == 0xBB));

    // With mirroring back on, the first FAT is read and the chain is cut.
    put_u16(&mut image, 40, 0);
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.volume_info().active_fat, None);
    let entry = filesystem.by_path("F32.TXT").unwrap();
    assert_eq!(filesystem.read_file(entry), None);
}

#[test]
fn tfat_uses_the_committed_fat_copy() {
    let image = tfat16_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Fat16);
    let volume = filesystem.volume_info();
    assert_eq!(volume.fs_type, "TFAT16");
    assert_eq!(volume.fat_count, Some(2));
    assert_eq!(volume.active_fat, Some(1));

    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    assert_eq!(hello.size, 600);
    let data = filesystem.read_file(hello).unwrap();
    assert_eq!(data.len(), 600);
    assert!(data[..512].iter().all(|&byte| byte == 0xAA));
    assert!(data[512..].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn tfat_zero_fat_count_points_at_the_second_copy() {
    let image = tfat16_zero_fat_count_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Fat16);
    let volume = filesystem.volume_info();
    assert_eq!(volume.fat_count, Some(2));
    assert_eq!(volume.active_fat, Some(1));
    assert_eq!(volume.data_offset_sectors, Some(34));

    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    let data = filesystem.read_file(hello).unwrap();
    assert_eq!(data.len(), 600);
    assert!(data[..512].iter().all(|&byte| byte == 0xAA));
    assert!(data[512..].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn exfat_volume_tree_and_files() {
    let image = exfat_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();

    assert_eq!(filesystem.kind(), FsKind::ExFat);
    let volume = filesystem.volume_info();
    assert_eq!(volume.label, "EXAVOL");
    assert_eq!(volume.serial, Some(0xCAFE_1234));
    assert_eq!(volume.revision, Some((1, 0)));
    assert_eq!(volume.bytes_per_sector, Some(512));
    assert_eq!(volume.sectors_per_cluster, Some(1));
    assert_eq!(volume.cluster_size, Some(512));
    assert_eq!(volume.fat_offset_sectors, Some(24));
    assert_eq!(volume.fat_size_sectors, Some(1));
    assert_eq!(volume.data_offset_sectors, Some(25));
    assert_eq!(volume.root_cluster, Some(2));
    assert_eq!(volume.total_clusters, Some(39));
    assert_eq!(volume.volume_length, Some(64));
    assert_eq!(volume.partition_offset, Some(0));

    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    assert_eq!(hello.size, 12);
    assert_eq!(hello.first_block, 3);
    assert!(hello.modified.is_some());
    assert_eq!(filesystem.read_file(hello).unwrap(), b"hello exfat\n");

    let chain = filesystem.by_path("CHAIN.BIN").unwrap();
    assert_eq!(chain.size, 600);
    let data = filesystem.read_file(chain).unwrap();
    assert_eq!(data.len(), 600);
    assert!(data[..512].iter().all(|&byte| byte == 0xAA));
    assert!(data[512..].iter().all(|&byte| byte == 0xBB));

    let deleted = filesystem
        .entries()
        .into_iter()
        .find(|entry| entry.deleted)
        .unwrap();
    assert_eq!(deleted.name, "DEL.TXT");

    // Bytes past the valid data length read as zero.
    let valid = filesystem.by_path("VALID.BIN").unwrap();
    assert_eq!(valid.size, 8);
    assert_eq!(filesystem.read_file(valid).unwrap(), b"ABCD\0\0\0\0");

    // The allocation bitmap entry is metadata, not a file.
    assert_eq!(filesystem.entries().len(), 4);
    assert!(filesystem.by_path("/chain.bin").is_some());
}

#[test]
fn texfat_reads_the_active_fat_and_bitmap() {
    for active in [0u8, 1] {
        let image = exfat_image_with_fats(2, active);
        let filesystem = Filesystem::open(&image, SECTOR).unwrap();
        assert_eq!(filesystem.kind(), FsKind::TexFat);
        let volume = filesystem.volume_info();
        assert_eq!(volume.fs_type, "TexFAT");
        assert_eq!(volume.fat_count, Some(2));
        assert_eq!(volume.active_fat, Some(active));
        assert_eq!(volume.fat_offset_sectors, Some(24 + u64::from(active)));

        let chain = filesystem.by_path("CHAIN.BIN").unwrap();
        let data = filesystem.read_file(chain).unwrap();
        assert_eq!(data.len(), 600);
        assert!(data[..512].iter().all(|&byte| byte == 0xAA));
        assert!(data[512..].iter().all(|&byte| byte == 0xBB));
        // Both allocation bitmaps are metadata, not files.
        assert_eq!(filesystem.entries().len(), 4);
    }
}

#[test]
fn texfat_boot_fields_are_validated() {
    // ActiveFat cannot select a second FAT that does not exist.
    let mut image = exfat_image();
    put_u16(&mut image, 106, 1);
    assert_eq!(
        Filesystem::open(&image, SECTOR).unwrap_err(),
        FsError::InvalidBootSector
    );
    // NumberOfFats is 1 or 2.
    let mut image = exfat_image();
    image[110] = 3;
    assert_eq!(
        Filesystem::open(&image, SECTOR).unwrap_err(),
        FsError::InvalidBootSector
    );
}

#[test]
fn ext4_volume_tree_and_files() {
    let image = ext4_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();

    assert_eq!(filesystem.kind(), FsKind::Ext4);
    let volume = filesystem.volume_info();
    assert_eq!(volume.label, "TESTEXT4");
    assert_eq!(volume.uuid, Some(EXT_UUID));
    assert_eq!(volume.inode_count, Some(16));
    assert_eq!(volume.block_count, Some(64));
    assert_eq!(volume.first_data_block, Some(1));
    assert_eq!(volume.block_size, Some(1024));
    assert_eq!(volume.inodes_per_group, Some(16));
    assert_eq!(volume.blocks_per_group, Some(8192));
    assert_eq!(volume.inode_size, Some(256));
    assert_eq!(volume.feature_incompat, Some(0x42));
    assert_eq!(volume.mount_count, Some(3));
    assert_eq!(volume.journal_inode, Some(8));
    assert_eq!(volume.last_mount, Timestamp::from_unix(1_600_000_000));
    assert_eq!(volume.last_write, Timestamp::from_unix(1_700_000_000));
    assert_eq!(volume.block_bitmap, Some(3));
    assert_eq!(volume.inode_bitmap, Some(4));
    assert_eq!(volume.inode_table, Some(5));

    assert_eq!(filesystem.entries().len(), 3);
    let file = filesystem.by_path("FILE.TXT").unwrap();
    assert!(!file.is_dir);
    assert_eq!(file.size, 11);
    assert_eq!(file.inode, Some(3));
    assert_eq!(file.first_block, 10);
    assert_eq!(file.modified, Timestamp::from_unix(1_700_000_002));
    assert_eq!(file.created, Timestamp::from_unix(1_699_000_000));
    assert_eq!(filesystem.read_file(file).unwrap(), b"hello ext4\n");

    let link = filesystem.by_path("LINK").unwrap();
    assert_eq!(link.symlink.as_deref(), Some("target.txt"));
    assert_eq!(filesystem.read_file(link).unwrap(), b"target.txt");

    // A sparse extent: the first two logical blocks are holes.
    let sparse = filesystem.by_path("SPARSE.TXT").unwrap();
    assert_eq!(sparse.size, 3 * 1024);
    let data = filesystem.read_file(sparse).unwrap();
    assert_eq!(data.len(), 3 * 1024);
    assert!(data[..2 * 1024].iter().all(|&byte| byte == 0));
    assert!(data[2 * 1024..].iter().all(|&byte| byte == b'Z'));

    // ext names are case-sensitive.
    assert!(filesystem.by_path("/FILE.TXT").is_some());
    assert!(filesystem.by_path("file.txt").is_none());
}

#[test]
fn ext4_64bit_group_descriptors() {
    let image = ext4_64bit_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Ext4);
    let volume = filesystem.volume_info();
    assert!(volume.feature_incompat.unwrap() & 0x80 != 0);
    assert_eq!(volume.inode_table, Some(5));
    assert_eq!(
        filesystem
            .read_file(filesystem.by_path("FILE.TXT").unwrap())
            .unwrap(),
        b"hello ext4\n"
    );
}

#[test]
fn ext2_indirect_block_map() {
    let image = ext2_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Ext2);
    assert_eq!(filesystem.volume_info().inode_size, Some(128));
    assert_eq!(filesystem.volume_info().label, "TESTEXT");

    let file = filesystem.by_path("FILE.TXT").unwrap();
    assert_eq!(file.size, 14 * 1024);
    assert_eq!(file.first_block, 10);
    let data = filesystem.read_file(file).unwrap();
    assert_eq!(data.len(), 14 * 1024);
    assert!(data[..1024].iter().all(|&byte| byte == b'A'));
    assert!(data[1024..2048].iter().all(|&byte| byte == b'B'));
    // Direct pointers 2..11 are holes.
    assert!(data[2048..12 * 1024].iter().all(|&byte| byte == 0));
    assert!(data[12 * 1024..13 * 1024].iter().all(|&byte| byte == b'C'));
    assert!(data[13 * 1024..].iter().all(|&byte| byte == b'D'));

    // A journal without ext4-only features classifies as ext3.
    let mut ext3 = ext2_image();
    put_u32(&mut ext3, 1024 + 92, 0x4);
    assert_eq!(
        Filesystem::open(&ext3, SECTOR).unwrap().kind(),
        FsKind::Ext3
    );
}

#[test]
fn ext4_inline_data_files_round_trip() {
    let image = ext4_inline_data_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Ext4);

    // Entirely in i_block, with a zero-length system.data entry.
    let small = filesystem.by_path("SMALL.TXT").unwrap();
    assert_eq!(small.size, 12);
    assert_eq!(small.inode, Some(3));
    assert_eq!(small.first_block, 0);
    assert_eq!(filesystem.read_file(small).unwrap(), b"tiny-inline!");

    // The first 60 bytes in i_block, the rest in the inode-body xattr.
    let medium = filesystem.by_path("MEDIUM.TXT").unwrap();
    assert_eq!(medium.size, 100);
    assert_eq!(medium.inode, Some(4));
    assert_eq!(medium.first_block, 0);
    assert_eq!(filesystem.read_file(medium).unwrap(), inline_pattern(100));
    assert_eq!(
        filesystem.read_file_bounded(medium, 70).unwrap(),
        inline_pattern(100)[..70]
    );

    // The rest in an external xattr block named by i_file_acl_lo.
    let big = filesystem.by_path("BIG.TXT").unwrap();
    assert_eq!(big.size, 200);
    assert_eq!(big.inode, Some(5));
    assert_eq!(big.first_block, 0);
    assert_eq!(filesystem.read_file(big).unwrap(), inline_pattern(200));
}

#[test]
fn ext4_inline_data_symlink_and_directory() {
    let image = ext4_inline_data_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();

    // A symlink target longer than i_block: the rest is in its ibody xattr.
    let target = inline_long_symlink_target();
    assert!(target.len() > 60);
    let link = filesystem.by_path("LINKLONG").unwrap();
    assert_eq!(link.size, target.len() as u64);
    assert_eq!(link.symlink.as_deref(), Some(std::str::from_utf8(&target).unwrap()));
    assert_eq!(filesystem.read_file(link).unwrap(), target);

    // An inline directory: one child from i_block, one from the xattr value.
    let dir = filesystem.by_path("INLINE_DIR").unwrap();
    assert!(dir.is_dir);
    assert_eq!(dir.size, 84);
    let inner = filesystem.by_path("INLINE_DIR/INNER.TXT").unwrap();
    assert_eq!(filesystem.read_file(inner).unwrap(), b"inner-data\n");
    let second = filesystem.by_path("INLINE_DIR/SECOND.TXT").unwrap();
    assert_eq!(filesystem.read_file(second).unwrap(), b"second-data\n");
}

#[test]
fn ext4_inline_data_hostile_xattr_is_rejected_without_panicking() {
    // MEDIUM.TXT is inode 4: its ibody entry is at inode offset 164, so its
    // value_offs/value_inum/value_size fields are 2/4/8 bytes into it.
    let medium_entry = inline_inode_offset(4) + 164;
    let medium_inode = inline_inode_offset(4);
    // BIG.TXT is inode 5 with its xattr block at block 13, entry at +32.
    let big_inode = inline_inode_offset(5);
    let big_entry = 13 * 1024 + 32;
    let cases: Vec<(&str, &str, Box<dyn Fn(&mut Vec<u8>)>)> = vec![
        (
            "value offset past the inode",
            "MEDIUM.TXT",
            Box::new(move |image| put_u16(image, medium_entry + 2, 0xFFE0)),
        ),
        (
            "value size past the inode",
            "MEDIUM.TXT",
            Box::new(move |image| put_u32(image, medium_entry + 8, 0xFFFF_FFFF)),
        ),
        (
            "value size short of i_size",
            "MEDIUM.TXT",
            Box::new(move |image| put_u32(image, medium_entry + 8, 10)),
        ),
        (
            "value overlapping the xattr entries",
            "MEDIUM.TXT",
            Box::new(move |image| put_u16(image, medium_entry + 2, 0)),
        ),
        (
            "value in a separate ea inode",
            "MEDIUM.TXT",
            Box::new(move |image| put_u32(image, medium_entry + 4, 9)),
        ),
        (
            "ibody header magic destroyed",
            "MEDIUM.TXT",
            Box::new(move |image| put_u32(image, medium_inode + 160, 0)),
        ),
        (
            "i_size beyond i_block plus the xattr value",
            "MEDIUM.TXT",
            Box::new(move |image| put_u32(image, medium_inode + 4, 200)),
        ),
        (
            "external xattr block past the image",
            "BIG.TXT",
            Box::new(move |image| put_u32(image, big_inode + 104, 9999)),
        ),
        (
            "external value offset past the block",
            "BIG.TXT",
            Box::new(move |image| put_u16(image, big_entry + 2, 0xFFE0)),
        ),
        (
            "external value size past the block",
            "BIG.TXT",
            Box::new(move |image| put_u32(image, big_entry + 8, 0xFFFF_FFFF)),
        ),
    ];
    for (label, name, tamper) in cases {
        let mut image = ext4_inline_data_image();
        tamper(&mut image);
        let filesystem = Filesystem::open(&image, SECTOR)
            .unwrap_or_else(|error| panic!("{label}: open failed: {error}"));
        // The entry is still listed with its recorded size, but its contents
        // are not supplied from the hostile lengths.
        let entry = filesystem
            .by_path(name)
            .unwrap_or_else(|| panic!("{label}: {name} missing"));
        assert_eq!(filesystem.read_file(entry), None, "{label}");
    }
}

#[test]
fn bad_magic_and_truncated_images_are_errors() {
    assert_eq!(
        Filesystem::open(&[0u8; 100], SECTOR).unwrap_err(),
        FsError::TooShort
    );
    let good = fat16_image();
    assert_eq!(
        Filesystem::open(&good, 0).unwrap_err(),
        FsError::InvalidSectorSize
    );
    assert_eq!(
        Filesystem::open(&good, 513).unwrap_err(),
        FsError::InvalidSectorSize
    );
    let zeros = vec![0u8; 4096];
    assert_eq!(
        Filesystem::open(&zeros, SECTOR).unwrap_err(),
        FsError::UnknownFilesystem
    );

    // exFAT signature without a valid boot sector.
    let mut exfat = vec![0u8; SECTOR];
    exfat[3..11].copy_from_slice(b"EXFAT   ");
    assert_eq!(
        Filesystem::open(&exfat, SECTOR).unwrap_err(),
        FsError::InvalidBootSector
    );

    // ext magic with an otherwise empty superblock.
    let mut ext = vec![0u8; 2048];
    ext[1024 + 56..1024 + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
    assert_eq!(
        Filesystem::open(&ext, SECTOR).unwrap_err(),
        FsError::InvalidSuperblock
    );

    // A boot signature without a BPB is not claimed as FAT.
    let mut bare = vec![0u8; SECTOR];
    bare[510] = 0x55;
    bare[511] = 0xAA;
    assert_eq!(
        Filesystem::open(&bare, SECTOR).unwrap_err(),
        FsError::UnknownFilesystem
    );
}

#[test]
fn truncated_fat_image_lists_what_fits_without_panicking() {
    let mut image = fat16_image();
    // Keep the boot sector, both FATs and the root directory, drop the data.
    image.truncate(34 * SECTOR);
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    let entries = filesystem.entries();
    assert!(entries.iter().any(|entry| entry.name == "HELLO.TXT"));
    assert!(entries.iter().any(|entry| entry.name == "SUB"));
    assert!(!entries.iter().any(|entry| entry.path == "SUB/INNER.TXT"));
    // The file's clusters are now past the end of the image.
    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    assert_eq!(filesystem.read_file(hello), None);
}

// ---------------------------------------------------------------------------
// Recovery: builders
// ---------------------------------------------------------------------------

/// The FAT16 volume with a deleted directory, a deleted long name, a nested
/// live directory and a deleted file whose chain was freed.
fn fat16_recovery_image() -> Vec<u8> {
    let mut image = fat16_image();
    let root = 33 * SECTOR;
    let data = 34 * SECTOR;
    let cluster = |number: usize| data + (number - 2) * SECTOR;

    // A deleted directory with a salvaged long name at the root.
    put_lfn_entry(
        &mut image,
        root + 192,
        1,
        true,
        "LostDir",
        lfn_checksum(b"LOSTDIR    "),
    );
    image[root + 192] = 0xE5;
    put_short_entry(&mut image, root + 224, b"LOSTDIR    ", 0x10, 8, 0, 0, 0);
    image[root + 224] = 0xE5;

    // Its directory contents: files, a nested directory, a deleted long name
    // and a deleted file whose FAT chain is free.
    let lost = cluster(8);
    put_short_entry(&mut image, lost, b".          ", 0x10, 8, 0, 0, 0);
    put_short_entry(&mut image, lost + 32, b"..         ", 0x10, 0, 0, 0, 0);
    put_short_entry(&mut image, lost + 64, b"INNER   TXT", 0x20, 9, 5, 0, 0);
    put_short_entry(&mut image, lost + 96, b"OLD     BIN", 0x20, 10, 8, 0, 0);
    put_short_entry(&mut image, lost + 128, b"DEEP       ", 0x10, 11, 0, 0, 0);
    put_lfn_entry(
        &mut image,
        lost + 160,
        1,
        true,
        "Secret.txt",
        lfn_checksum(b"SECRET  TXT"),
    );
    image[lost + 160] = 0xE5;
    put_short_entry(&mut image, lost + 192, b"SECRET  TXT", 0x20, 13, 6, 0, 0);
    image[lost + 192] = 0xE5;
    put_short_entry(&mut image, lost + 224, b"FREED   DAT", 0x20, 14, 1000, 0, 0);
    image[lost + 224] = 0xE5;

    let deep = cluster(11);
    put_short_entry(&mut image, deep, b".          ", 0x10, 11, 0, 0, 0);
    put_short_entry(&mut image, deep + 32, b"..         ", 0x10, 8, 0, 0, 0);
    put_short_entry(&mut image, deep + 64, b"DEEPFIL TXT", 0x20, 12, 9, 0, 0);

    image[cluster(9)..cluster(9) + 5].copy_from_slice(b"inner");
    image[cluster(10)..cluster(10) + 8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    image[cluster(12)..cluster(12) + 9].copy_from_slice(b"deep file");
    image[cluster(13)..cluster(13) + 6].copy_from_slice(b"secret");
    // FREED.DAT: 1000 bytes over two contiguous clusters.
    image[cluster(14)..cluster(15) + SECTOR].fill(0xEE);

    // An orphaned directory: no parent entry survives, but `.` and `..` still
    // name cluster 16 and the deleted directory at 8.
    let orphan = cluster(16);
    put_short_entry(&mut image, orphan, b".          ", 0x10, 16, 0, 0, 0);
    put_short_entry(&mut image, orphan + 32, b"..         ", 0x10, 8, 0, 0, 0);
    put_short_entry(&mut image, orphan + 64, b"ORPHANEDTXT", 0x20, 17, 7, 0, 0);
    image[cluster(17)..cluster(17) + 7].copy_from_slice(b"orphan!");

    for copy in 0..2 {
        let base = SECTOR + copy * 16 * SECTOR;
        for entry in [8usize, 9, 10, 11, 12, 13, 16, 17] {
            put_u16(&mut image, base + entry * 2, 0xFFFF);
        }
    }
    image
}

/// The exFAT volume with the deleted file set turned into a deleted directory
/// holding a live and a deleted file.
fn exfat_recovery_image() -> Vec<u8> {
    let mut image = exfat_image();
    let heap = 25usize;
    let cluster = |number: usize| (heap + number - 2) * SECTOR;
    let deleted = cluster(2) + 3 * 96;

    let mut file = [0u8; 32];
    file[0] = 0x05;
    file[1] = 2;
    put_u16(&mut file, 4, 0x10);
    let mut stream = [0u8; 32];
    stream[0] = 0x40;
    stream[3] = 7;
    put_u32(&mut stream, 13, 8);
    let mut name_entry = [0u8; 32];
    name_entry[0] = 0x41;
    for (index, unit) in "LOSTDIR".encode_utf16().enumerate() {
        put_u16(&mut name_entry, 2 + index * 2, unit);
    }
    image[deleted..deleted + 32].copy_from_slice(&file);
    image[deleted + 32..deleted + 64].copy_from_slice(&stream);
    image[deleted + 64..deleted + 96].copy_from_slice(&name_entry);

    // Children of the deleted directory at cluster 8.
    let dir = cluster(8);
    let mut child = [0u8; 32];
    child[0] = 0x85;
    child[1] = 2;
    put_u16(&mut child, 4, 0x20);
    let mut child_stream = [0u8; 32];
    child_stream[0] = 0xC0;
    child_stream[1] = 0x03;
    child_stream[3] = 10;
    put_u64(&mut child_stream, 5, 6);
    put_u32(&mut child_stream, 13, 9);
    put_u64(&mut child_stream, 17, 6);
    let mut child_name = [0u8; 32];
    child_name[0] = 0xC1;
    for (index, unit) in "ORPHAN.TXT".encode_utf16().enumerate() {
        put_u16(&mut child_name, 2 + index * 2, unit);
    }
    image[dir..dir + 32].copy_from_slice(&child);
    image[dir + 32..dir + 64].copy_from_slice(&child_stream);
    image[dir + 64..dir + 96].copy_from_slice(&child_name);

    let mut gone = [0u8; 32];
    gone[0] = 0x05;
    gone[1] = 2;
    put_u16(&mut gone, 4, 0x20);
    let mut gone_stream = [0u8; 32];
    gone_stream[0] = 0x40;
    gone_stream[3] = 8;
    put_u64(&mut gone_stream, 5, 600);
    put_u32(&mut gone_stream, 13, 10);
    put_u64(&mut gone_stream, 17, 600);
    let mut gone_name = [0u8; 32];
    gone_name[0] = 0x41;
    for (index, unit) in "GONE.DAT".encode_utf16().enumerate() {
        put_u16(&mut gone_name, 2 + index * 2, unit);
    }
    image[dir + 96..dir + 128].copy_from_slice(&gone);
    image[dir + 128..dir + 160].copy_from_slice(&gone_stream);
    image[dir + 160..dir + 192].copy_from_slice(&gone_name);

    // Cluster 8 and 9 are allocated; 10 was freed with GONE.DAT.
    let fat = 24 * SECTOR;
    put_u32(&mut image, fat + 8 * 4, 0xFFFF_FFFF);
    put_u32(&mut image, fat + 9 * 4, 0xFFFF_FFFF);
    image[cluster(9)..cluster(9) + 6].copy_from_slice(b"orphan");
    image[cluster(10)..cluster(11) + SECTOR].fill(0xDD);
    image
}

/// The ext4 image with a deleted directory, a deleted inode left in directory
/// slack, and a live child inside the deleted directory.
fn ext4_recovery_image() -> Vec<u8> {
    let block_size = 1024usize;
    let mut image = ext4_image();
    let dir = 9 * block_size;
    // SPARSE keeps its record; OLDDIR takes the rest of the block.
    put_u16(&mut image, dir + 52 + 4, 32);
    put_dir_entry(&mut image, dir + 84, 6, 940, b"OLDDIR", 2);
    // An unlinked entry survives in OLDDIR's slack.
    put_dir_entry(&mut image, dir + 100, 7, 24, b"DELETED.TXT", 1);

    let table = 5 * block_size;
    // Inode 6: a deleted directory pointing at block 12.
    put_extent_inode(&mut image, table + 5 * 256, 0x41ED, 1024, 0, 0, 12);
    put_u32(&mut image, table + 5 * 256 + 20, 1_700_000_100);
    // Inode 7: the deleted file of the slack entry, data in block 13.
    put_extent_inode(&mut image, table + 6 * 256, 0x81A4, 5, 0, 0, 13);
    put_u32(&mut image, table + 6 * 256 + 20, 1_700_000_101);
    // Inode 8: a live file inside the deleted directory, data in block 14.
    put_extent_inode(&mut image, table + 7 * 256, 0x81A4, 5, 1, 0, 14);

    let old = 12 * block_size;
    put_dir_entry(&mut image, old, 6, 12, b".", 2);
    put_dir_entry(&mut image, old + 12, 2, 12, b"..", 2);
    put_dir_entry(&mut image, old + 24, 8, 1000, b"CHILD.TXT", 1);

    // Inode 9: an orphaned deleted directory whose `..` points at OLDDIR.
    put_extent_inode(&mut image, table + 8 * 256, 0x41ED, 1024, 0, 0, 15);
    put_u32(&mut image, table + 8 * 256 + 20, 1_700_000_102);
    // Inode 10: a file inside it.
    put_extent_inode(&mut image, table + 9 * 256, 0x81A4, 6, 1, 0, 16);
    let orphan = 15 * block_size;
    put_dir_entry(&mut image, orphan, 9, 12, b".", 2);
    put_dir_entry(&mut image, orphan + 12, 6, 12, b"..", 2);
    put_dir_entry(&mut image, orphan + 24, 10, 1000, b"ORPHCH.TXT", 1);

    image[13 * block_size..13 * block_size + 5].copy_from_slice(b"slack");
    image[14 * block_size..14 * block_size + 5].copy_from_slice(b"child");
    image[16 * block_size..16 * block_size + 6].copy_from_slice(b"orphan");
    image
}

/// A synthetic NTFS boot sector with the fields the locator validates.
fn ntfs_boot_sector(total_sectors: usize) -> Vec<u8> {
    let mut boot = vec![0u8; SECTOR];
    boot[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    boot[3..11].copy_from_slice(b"NTFS    ");
    put_u16(&mut boot, 11, SECTOR as u16);
    boot[13] = 8;
    boot[21] = 0xF8;
    put_u64(&mut boot, 40, total_sectors as u64);
    put_u64(&mut boot, 48, 4);
    put_u64(&mut boot, 56, 32);
    boot[64] = 0xF6;
    boot[68] = 1;
    put_u64(&mut boot, 72, 0x1234_5678);
    boot[510] = 0x55;
    boot[511] = 0xAA;
    boot
}

// ---------------------------------------------------------------------------
// Recovery: tests
// ---------------------------------------------------------------------------

#[test]
fn deleted_directory_tree_is_rebuilt() {
    let image = fat16_recovery_image();
    // The strict walk lists the deleted directory but does not descend.
    let strict = Filesystem::open(&image, SECTOR).unwrap();
    assert!(strict.by_path("?OSTDIR").is_some());
    assert!(strict.by_path("LostDir/INNER.TXT").is_none());

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Fat16);
    assert!(filesystem.boot_record().is_primary());

    // The deleted long name is salvaged and its children keep the path.
    let lost = filesystem.by_path("LostDir").unwrap();
    assert!(lost.is_dir);
    assert!(lost.deleted);
    let inner = filesystem.by_path("LostDir/INNER.TXT").unwrap();
    assert!(inner.recovered);
    assert_eq!(filesystem.read_file(inner).unwrap(), b"inner");
    let deep = filesystem.by_path("LostDir/DEEP/DEEPFIL.TXT").unwrap();
    assert!(deep.recovered);
    assert_eq!(filesystem.read_file(deep).unwrap(), b"deep file");
    let secret = filesystem.by_path("LostDir/Secret.txt").unwrap();
    assert!(secret.deleted && secret.recovered);
    assert_eq!(filesystem.read_file(secret).unwrap(), b"secret");

    // A directory with no surviving parent entry is reattached through `..`.
    let adopted = filesystem
        .by_path("LostDir/ORPHAN_16/ORPHANED.TXT")
        .unwrap();
    assert!(adopted.recovered);
    assert_eq!(filesystem.read_file(adopted).unwrap(), b"orphan!");
}

#[test]
fn exfat_deleted_directory_is_rebuilt() {
    let image = exfat_recovery_image();
    let strict = Filesystem::open(&image, SECTOR).unwrap();
    assert!(strict.by_path("LOSTDIR").is_some());
    assert!(strict.by_path("LOSTDIR/ORPHAN.TXT").is_none());

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::ExFat);
    let orphan = filesystem.by_path("LOSTDIR/ORPHAN.TXT").unwrap();
    assert!(orphan.recovered);
    assert_eq!(filesystem.read_file(orphan).unwrap(), b"orphan");

    // GONE.DAT's chain was freed; recovery extends it over free clusters.
    let gone = filesystem.by_path("LOSTDIR/GONE.DAT").unwrap();
    assert_eq!(gone.size, 600);
    let data = filesystem.read_file(gone).unwrap();
    assert_eq!(data.len(), 600);
    assert!(data.iter().all(|&byte| byte == 0xDD));
}

#[test]
fn ext_deleted_directory_and_slack_entries_are_recovered() {
    let image = ext4_recovery_image();
    let strict = Filesystem::open(&image, SECTOR).unwrap();
    assert!(strict.by_path("OLDDIR").is_some());
    assert!(strict.by_path("OLDDIR/CHILD.TXT").is_none());
    assert!(strict.by_path("DELETED.TXT").is_none());

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    assert_eq!(filesystem.kind(), FsKind::Ext4);
    let old = filesystem.by_path("OLDDIR").unwrap();
    assert!(old.is_dir && old.deleted);
    let child = filesystem.by_path("OLDDIR/CHILD.TXT").unwrap();
    assert!(child.recovered);
    assert_eq!(filesystem.read_file(child).unwrap(), b"child");

    // The unlinked entry buried in OLDDIR's slack is found, with its data.
    let slack = filesystem.by_path("DELETED.TXT").unwrap();
    assert!(slack.recovered && slack.deleted);
    assert_eq!(slack.inode, Some(7));
    assert_eq!(filesystem.read_file(slack).unwrap(), b"slack");

    // An unlinked directory inode is reattached through its `..` entry.
    let adopted = filesystem.by_path("OLDDIR/ORPHAN_9/ORPHCH.TXT").unwrap();
    assert!(adopted.recovered);
    assert_eq!(filesystem.read_file(adopted).unwrap(), b"orphan");
}

#[test]
fn fat32_boot_sector_is_recovered_from_its_backup() {
    let mut image = fat32_image();
    image.copy_within(0..SECTOR, 6 * SECTOR);
    image[..SECTOR].fill(0);
    assert_eq!(
        Filesystem::open(&image, SECTOR).unwrap_err(),
        FsError::UnknownFilesystem
    );

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    let boot = filesystem.boot_record();
    assert_eq!(boot.source, BootRecordSource::BackupBootSector);
    assert_eq!(boot.offset, 6 * SECTOR as u64);
    assert_eq!(boot.family, BootRecordFamily::Fat);
    assert_eq!(filesystem.kind(), FsKind::Fat32);
    let entry = filesystem.by_path("F32.TXT").unwrap();
    assert_eq!(filesystem.read_file(entry).unwrap(), b"fat32 ok");

    // With the BPB intact but its signature damaged, BPB_BkBootSec names the
    // backup sector to use instead of the default sector 6.
    let mut image = fat32_image();
    image.copy_within(0..SECTOR, 8 * SECTOR);
    put_u16(&mut image, 50, 8);
    image[510] = 0;
    image[511] = 0;
    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    assert_eq!(filesystem.boot_record().offset, 8 * SECTOR as u64);
    assert_eq!(
        filesystem
            .read_file(filesystem.by_path("F32.TXT").unwrap())
            .unwrap(),
        b"fat32 ok"
    );
}

#[test]
fn recovery_falls_back_to_the_other_fat_copy() {
    let mut image = fat16_image();
    let root = 33 * SECTOR;
    put_u32(&mut image, root + 28, 700); // HELLO.TXT now spans two clusters
    // The first FAT is cut after cluster 2, the second chains 2 -> 7.
    put_u16(&mut image, SECTOR + 2 * 2, 0);
    let second = SECTOR + 16 * SECTOR;
    put_u16(&mut image, second + 2 * 2, 7);
    put_u16(&mut image, second + 7 * 2, 0xFFFF);
    image[34 * SECTOR..35 * SECTOR].fill(0xAA); // cluster 2
    image[39 * SECTOR..40 * SECTOR].fill(0xBB); // cluster 7

    let strict = Filesystem::open(&image, SECTOR).unwrap();
    let hello = strict.by_path("HELLO.TXT").unwrap();
    assert_eq!(strict.read_file(hello), None);
    // The bounded read still yields what the damaged chain supplies.
    assert_eq!(strict.read_file_bounded(hello, 600).unwrap().len(), SECTOR);

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    let hello = filesystem.by_path("HELLO.TXT").unwrap();
    let data = filesystem.read_file(hello).unwrap();
    assert_eq!(data.len(), 700);
    assert!(data[..SECTOR].iter().all(|&byte| byte == 0xAA));
    assert!(data[SECTOR..].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn exfat_boot_sector_is_recovered_from_its_backup_region() {
    let mut image = exfat_image();
    image.copy_within(0..SECTOR, 12 * SECTOR);
    image[..SECTOR].fill(0);
    assert!(Filesystem::open(&image, SECTOR).is_err());

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    assert_eq!(
        filesystem.boot_record().source,
        BootRecordSource::ExfatBackupBootSector
    );
    assert_eq!(filesystem.kind(), FsKind::ExFat);
    let entry = filesystem.by_path("HELLO.TXT").unwrap();
    assert_eq!(filesystem.read_file(entry).unwrap(), b"hello exfat\n");
}

#[test]
fn ext_superblock_is_recovered_from_a_backup() {
    let mut image = ext2_image();
    put_u32(&mut image, 1024 + 32, 16);
    let backup = 17 * 1024;
    image.copy_within(1024..2048, backup);
    image.copy_within(2 * 1024..3 * 1024, 18 * 1024);
    image[1024 + 56..1024 + 58].fill(0);
    assert!(Filesystem::open(&image, SECTOR).is_err());

    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    let boot = filesystem.boot_record();
    assert_eq!(boot.source, BootRecordSource::ExtBackupSuperblock);
    assert_eq!(boot.offset, backup as u64);
    assert_eq!(filesystem.kind(), FsKind::Ext2);
    let file = filesystem.by_path("FILE.TXT").unwrap();
    assert_eq!(filesystem.read_file(file).unwrap().len(), 14 * 1024);
}

#[test]
fn ntfs_backup_boot_sector_is_found_in_the_last_sector() {
    let sectors = 64usize;
    let boot = ntfs_boot_sector(sectors);
    let mut image = vec![0u8; sectors * SECTOR];
    image[(sectors - 1) * SECTOR..].copy_from_slice(&boot);

    let record = find_boot_record(&image, SECTOR).unwrap();
    assert_eq!(record.source, BootRecordSource::LastSector);
    assert_eq!(record.family, BootRecordFamily::Ntfs);
    assert_eq!(record.offset, ((sectors - 1) * SECTOR) as u64);
    assert_eq!(
        Filesystem::recover(&image, SECTOR).unwrap_err(),
        FsError::UnsupportedBootRecord
    );

    // Repairing copies the backup over the damaged primary location, which
    // is what an NTFS parser outside this module needs.
    assert!(record.repair(&mut image, SECTOR));
    assert_eq!(&image[..SECTOR], &boot[..]);

    let mut fresh = vec![0u8; sectors * SECTOR];
    fresh[(sectors - 1) * SECTOR..].copy_from_slice(&boot);
    let repaired = repair_boot_record(&mut fresh, SECTOR).unwrap();
    assert_eq!(repaired.source, BootRecordSource::LastSector);
    assert_eq!(&fresh[..SECTOR], &boot[..]);
}

#[test]
fn recovery_filters_by_name_extension_and_magic() {
    let image = fat16_recovery_image();
    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();

    let recovered = filesystem.recover_entries(&RecoveryFilter::recovered());
    assert!(!recovered.is_empty());
    assert!(recovered.iter().all(|entry| entry.is_recovered()));

    let txt = filesystem.recover_entries(&RecoveryFilter::default().with_name("*.TXT"));
    assert!(txt.iter().any(|entry| entry.name == "DEEPFIL.TXT"));
    assert!(txt.iter().any(|entry| entry.name == "Secret.txt"));
    assert!(
        txt.iter()
            .all(|entry| entry.name.to_ascii_lowercase().ends_with(".txt"))
    );

    let binaries = filesystem.recover_entries(&RecoveryFilter::default().with_extension("bin"));
    assert!(binaries.iter().any(|entry| entry.name == "OLD.BIN"));

    let png =
        filesystem.recover_entries(&RecoveryFilter::default().with_magic(b"\x89PNG".to_vec()));
    assert_eq!(png.len(), 1);
    assert_eq!(png[0].name, "OLD.BIN");
}

#[test]
fn recovered_entries_expose_data_runs_and_a_bounded_read() {
    let image = fat16_recovery_image();
    let filesystem = Filesystem::recover(&image, SECTOR).unwrap();
    // The deleted short name lost its first byte, so it reads with a `?`.
    let freed = filesystem.by_path("LostDir/?REED.DAT").unwrap();
    assert_eq!(freed.size, 1000);
    let ranges = freed.data_ranges();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].end - ranges[0].start, 2 * SECTOR as u64);
    assert_eq!(filesystem.read_file(freed).unwrap().len(), 1000);
    let bounded = filesystem.read_file_bounded(freed, 600).unwrap();
    assert_eq!(bounded.len(), 600);
    assert!(bounded.iter().all(|&byte| byte == 0xEE));
    assert_eq!(
        filesystem.read_file_bounded(freed, 10 * SECTOR),
        filesystem.read_file(freed)
    );
}

#[test]
fn implausible_boot_records_are_rejected() {
    assert_eq!(
        Filesystem::recover(&fat16_image(), 0).unwrap_err(),
        FsError::InvalidSectorSize
    );
    assert_eq!(
        Filesystem::recover(&[0u8; 100], SECTOR).unwrap_err(),
        FsError::TooShort
    );

    // A FAT32 backup whose volume no longer fits the image is not used.
    let mut image = fat32_image();
    image.copy_within(0..SECTOR, 6 * SECTOR);
    image[..SECTOR].fill(0);
    image.truncate(100 * SECTOR);
    assert_eq!(find_boot_record(&image, SECTOR), None);
    assert_eq!(
        Filesystem::recover(&image, SECTOR).unwrap_err(),
        FsError::UnknownFilesystem
    );

    // Neither is a boot sector among arbitrary bytes.
    assert_eq!(find_boot_record(&vec![0xA5u8; 64 * SECTOR], SECTOR), None);
}

#[test]
fn corrupted_recovery_images_do_not_panic() {
    for base in [
        fat16_recovery_image(),
        exfat_recovery_image(),
        ext4_recovery_image(),
    ] {
        for seed in 0..32u32 {
            let mut image = base.clone();
            let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
            for _ in 0..24 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let index = (state as usize) % image.len();
                image[index] ^= (state >> 24) as u8 | 1;
            }
            let _ = find_boot_record(&image, SECTOR);
            let _ = Filesystem::recover(&image, SECTOR);
        }
    }
}

// --- Regression and panic-safety coverage (moved from bugs_filesystems.rs) ---
use std::fs;
use std::path::PathBuf;

fn fixture(name: &str) -> Option<Vec<u8>> {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    let path = base.join("bugfs").join(name);
    fs::read(path).ok()
}

#[test]
fn real_ext_images_open_and_list() {
    for name in ["ext2.img", "ext3.img", "ext4.img"] {
        let Some(bytes) = fixture(name) else {
            eprintln!("skipping {name}: fixture missing");
            continue;
        };
        let fs = hexcraft::filesystem::Filesystem::open(&bytes, 512)
            .unwrap_or_else(|e| panic!("{name}: open failed: {e}"));
        assert!(
            fs.kind().is_ext(),
            "{name}: expected ext, got {:?}",
            fs.kind()
        );
        let entries = fs.entries();
        assert!(
            entries.iter().any(|e| e.path.ends_with("hello.txt")),
            "{name}: hello.txt missing: {:?}",
            entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
        );
        let hello = fs.by_path("hello.txt").expect("hello.txt");
        let data = fs.read_file(hello).expect("read hello.txt");
        assert!(
            data.starts_with(b"hello hexcraft"),
            "{name}: unexpected content: {:?}",
            String::from_utf8_lossy(&data)
        );
    }
}

fn make_fat32_small_cluster_image() -> Vec<u8> {
    // FAT32 BPB layout, but only 164 data clusters (FAT16 range). mkfs.vfat
    // -F 32 can produce this shape on a small volume.
    let mut img = vec![0u8; 200 * 512];
    img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    img[3..11].copy_from_slice(b"mkfs.fat");
    img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
    img[13] = 1; // sectors/cluster
    img[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved
    img[16] = 2; // fats
    img[17..19].copy_from_slice(&0u16.to_le_bytes()); // root entries (FAT32)
    img[19..21].copy_from_slice(&200u16.to_le_bytes()); // total16
    img[21] = 0xF8; // media
    img[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat16
    img[36..40].copy_from_slice(&2u32.to_le_bytes()); // fat32 sectors
    img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    img[48..50].copy_from_slice(&1u16.to_le_bytes()); // fsinfo
    img[50..52].copy_from_slice(&6u16.to_le_bytes()); // backup boot
    img[82..90].copy_from_slice(b"FAT32   ");
    img[510] = 0x55;
    img[511] = 0xAA;
    // FAT[0] and FAT[1]
    let fat0 = 32 * 512;
    img[fat0..fat0 + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
    img[fat0 + 4..fat0 + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    // Mirror FAT1
    let fat1 = (32 + 2) * 512;
    let mut fat_bytes = [0u8; 8];
    fat_bytes.copy_from_slice(&img[fat0..fat0 + 8]);
    img[fat1..fat1 + 8].copy_from_slice(&fat_bytes);
    img
}

#[test]
fn fat32_layout_with_small_cluster_count_is_accepted() {
    let bytes = make_fat32_small_cluster_image();
    let fs = hexcraft::filesystem::Filesystem::open(&bytes, 512)
        .expect("FAT32 BPB layout must be accepted");
    assert_eq!(fs.kind(), hexcraft::filesystem::FsKind::Fat32);
    let _ = fs.entries();
}

#[test]
fn real_vfat_image_open_and_list() {
    let Some(bytes) = fixture("vfat.img") else {
        eprintln!("skipping vfat.img: fixture missing");
        return;
    };
    // mkfs.vfat -F 32 on a small volume can produce a FAT32 BPB whose cluster
    // count falls in the FAT16 range. The parser must trust the BPB layout.
    let fs = hexcraft::filesystem::Filesystem::open(&bytes, 512).expect("open vfat");
    assert_eq!(fs.kind(), hexcraft::filesystem::FsKind::Fat32);
    let _ = fs.entries();
}

#[test]
fn real_ntfs_image_open_and_list() {
    let Some(bytes) = fixture("ntfs.img") else {
        eprintln!("skipping ntfs.img: fixture missing");
        return;
    };
    let ntfs = hexcraft::ntfs::Ntfs::parse(&bytes).expect("open ntfs");
    let _ = ntfs.entries();
}

#[test]
fn real_minix_image_open() {
    let Some(bytes) = fixture("minix1.img").or_else(|| fixture("minix.img")) else {
        eprintln!("skipping minix image: fixture missing");
        return;
    };
    match hexcraft::minix::Minix::parse(&bytes) {
        Ok(fs) => {
            let _ = fs.entries();
        }
        Err(hexcraft::minix::MinixError::UnsupportedVersion(3)) => {
            // V3 is not supported by this reader; the error must be clean.
        }
        Err(e) => panic!("open minix: {e}"),
    }
}

#[test]
fn real_squashfs_image_open_and_read() {
    let Some(bytes) = fixture("squashfs.img") else {
        eprintln!("skipping squashfs.img: fixture missing");
        return;
    };
    let fs = hexcraft::squashfs::Squashfs::parse(&bytes).expect("open squashfs");
    let entries = fs.entries();
    assert!(
        entries.iter().any(|e| e.name == "hello.txt"),
        "hello.txt missing: {:?}",
        entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
    );
    let hello = fs.by_path("hello.txt").expect("hello.txt");
    let data = fs.read_file(hello).expect("read hello.txt");
    assert!(data.starts_with(b"hello hexcraft"));
}

#[test]
fn real_jffs2_image_open_and_read() {
    let Some(bytes) = fixture("jffs2.img") else {
        eprintln!("skipping jffs2.img: fixture missing");
        return;
    };
    let fs = hexcraft::jffs2::Jffs2::parse(&bytes, None);
    let entries = fs.entries();
    assert!(
        entries.iter().any(|e| e.name == "hello.txt"),
        "hello.txt missing: {:?}",
        entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
    );
    if let Some(hello) = fs.by_path("hello.txt") {
        let data = fs.read_file(hello).expect("read hello.txt");
        assert!(data.starts_with(b"hello hexcraft"));
    }
}

macro_rules! truncation_smoke {
    ($name:ident, $parse:expr) => {
        #[test]
        fn $name() {
            let bytes = vec![0u8; 4096];
            let _ = $parse(&bytes);
            let bytes = vec![0xffu8; 4096];
            let _ = $parse(&bytes);
            for len in [
                0usize, 1, 2, 3, 4, 7, 8, 15, 16, 63, 64, 127, 128, 255, 256, 511, 512, 1023, 1024,
            ] {
                let mut b = vec![0u8; len];
                let _ = $parse(&b);
                for i in 0..b.len() {
                    b[i] = 0xff;
                }
                let _ = $parse(&b);
            }
        }
    };
}

truncation_smoke!(minix_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::minix::Minix::parse(b);
});
truncation_smoke!(qnx_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::qnx::Qnx::parse(b);
});
truncation_smoke!(hfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::hfs::Hfs::parse(b);
});
truncation_smoke!(hfsplus_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::hfsplus::HfsPlus::parse(b);
});
truncation_smoke!(btrfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::btrfs::Btrfs::parse(b);
});
truncation_smoke!(xfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::xfs::Xfs::parse(b);
});
truncation_smoke!(iso9660_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::iso9660::Iso9660::parse(b);
});
truncation_smoke!(squashfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::squashfs::Squashfs::parse(b);
});
truncation_smoke!(jfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::jfs::Jfs::parse(b);
});
truncation_smoke!(reiserfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::reiserfs::ReiserFs::parse(b);
});
truncation_smoke!(reiser4_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::reiser4::Reiser4::parse(b);
});
truncation_smoke!(f2fs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::f2fs::F2fs::parse(b);
});
truncation_smoke!(zfs_truncated_no_panic, |b: &[u8]| {
    let _ = hexcraft::zfs::Zfs::parse(b);
});

#[test]
fn udf_truncated_no_panic() {
    for len in [0usize, 1, 512, 1023, 2048, 4096] {
        let b = vec![0u8; len];
        let _ = hexcraft::udf::Udf::parse(&b, 2048);
        let b = vec![0xffu8; len];
        let _ = hexcraft::udf::Udf::parse(&b, 2048);
    }
}

#[test]
fn hpfs_truncated_no_panic() {
    for len in [0usize, 1, 512, 1023, 2048, 4096] {
        let b = vec![0u8; len];
        let _ = hexcraft::hpfs::Hpfs::parse(&b, 512);
        let b = vec![0xffu8; len];
        let _ = hexcraft::hpfs::Hpfs::parse(&b, 512);
    }
}

#[test]
fn jffs2_truncated_no_panic() {
    for len in [0usize, 1, 64, 512, 4096] {
        let b = vec![0u8; len];
        let _ = hexcraft::jffs2::Jffs2::parse(&b, None);
        let b = vec![0xffu8; len];
        let _ = hexcraft::jffs2::Jffs2::parse(&b, None);
    }
}

#[test]
fn ntfs_truncated_no_panic() {
    for len in [0usize, 1, 512, 1023, 2048, 4096, 8192] {
        let b = vec![0u8; len];
        let _ = hexcraft::ntfs::Ntfs::parse(&b);
        let b = vec![0xffu8; len];
        let _ = hexcraft::ntfs::Ntfs::parse(&b);
    }
}

#[test]
fn filesystem_truncated_no_panic() {
    for len in [0usize, 1, 512, 1023, 2048, 4096] {
        let b = vec![0u8; len];
        let _ = hexcraft::filesystem::Filesystem::open(&b, 512);
        let b = vec![0xffu8; len];
        let _ = hexcraft::filesystem::Filesystem::open(&b, 512);
        let _ = hexcraft::filesystem::Filesystem::recover(&b, 512);
    }
}

#[test]
fn real_images_truncated_and_corrupted_no_panic() {
    let cases: Vec<(&str, fn(&[u8]))> = vec![
        ("ext4.img", |b: &[u8]| {
            if let Ok(fs) = hexcraft::filesystem::Filesystem::open(b, 512) {
                for e in fs.entries().iter().take(16) {
                    let _ = fs.read_file(e);
                    let _ = fs.read_file_bounded(e, 64);
                    let _ = e.data_ranges();
                }
            }
            let _ = hexcraft::filesystem::Filesystem::recover(b, 512);
        }),
        ("vfat.img", |b: &[u8]| {
            if let Ok(fs) = hexcraft::filesystem::Filesystem::open(b, 512) {
                for e in fs.entries().iter().take(16) {
                    let _ = fs.read_file(e);
                }
            }
            let _ = hexcraft::filesystem::Filesystem::recover(b, 512);
        }),
        ("ntfs.img", |b: &[u8]| {
            if let Ok(fs) = hexcraft::ntfs::Ntfs::parse(b) {
                for e in fs.entries().iter().take(16) {
                    let _ = fs.read_file(&e);
                }
            }
        }),
        ("minix1.img", |b: &[u8]| {
            if let Ok(fs) = hexcraft::minix::Minix::parse(b) {
                for e in fs.entries().iter().take(16) {
                    let _ = fs.read_file(&e);
                }
            }
        }),
        ("squashfs.img", |b: &[u8]| {
            if let Ok(fs) = hexcraft::squashfs::Squashfs::parse(b) {
                for e in fs.entries().iter().take(16) {
                    let _ = fs.read_file(&e);
                }
            }
        }),
        ("jffs2.img", |b: &[u8]| {
            let fs = hexcraft::jffs2::Jffs2::parse(b, None);
            for e in fs.entries().iter().take(16) {
                let _ = fs.read_file(&e);
            }
        }),
    ];
    for (name, parse) in cases {
        let Some(bytes) = fixture(name) else {
            eprintln!("skipping {name}: fixture missing");
            continue;
        };
        for &len in &[0usize, 1, 2, 64, 512, 1024, 2048, 4096, bytes.len() / 2] {
            if len <= bytes.len() {
                parse(&bytes[..len]);
            }
        }
        let mut c = bytes.clone();
        for off in [0usize, 1, 10, 63, 64, 127, 128, 512, 1023, 2048] {
            if off < c.len() {
                c[off] ^= 0xFF;
            }
        }
        parse(&c);
    }
}

#[test]
fn ntfs_backup_in_the_last_sector_is_found_at_any_sector_size() {
    let sectors = 64usize;
    let boot = ntfs_boot_sector(sectors);
    let mut image = vec![0u8; sectors * SECTOR];
    // Only the backup copy in the last sector survives; the primary is gone.
    image[(sectors - 1) * SECTOR..].copy_from_slice(&boot);

    // The caller-assumed size need not be the volume's: 512-byte sectors in
    // a 4096-byte probe, and the other way round below.
    for sector_size in [SECTOR, 1024, 2048, 4096] {
        let record = find_boot_record(&image, sector_size)
            .unwrap_or_else(|| panic!("no boot record found with sector size {sector_size}"));
        assert_eq!(
            record.family,
            BootRecordFamily::Ntfs,
            "sector {sector_size}"
        );
        assert_eq!(
            record.source,
            BootRecordSource::LastSector,
            "sector {sector_size}"
        );
        assert_eq!(
            record.offset,
            ((sectors - 1) * SECTOR) as u64,
            "sector {sector_size}"
        );
    }

    // Without the backup copy there is no NTFS record to find.
    let mut image = vec![0u8; sectors * SECTOR];
    image[(sectors - 1) * SECTOR..].copy_from_slice(&boot);
    image[(sectors - 1) * SECTOR + 40..(sectors - 1) * SECTOR + 48]
        .copy_from_slice(&999u64.to_le_bytes());
    assert_eq!(find_boot_record(&image, SECTOR), None);
}
