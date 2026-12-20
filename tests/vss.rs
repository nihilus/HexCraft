//! A synthetic VSS store, catalog, volume record and diff area, built by hand.
//!
//! The layout mirrors the constants documented in `src/vss.rs`: a store header
//! at 0x1000, the volume record one sector later, the catalog at 0x1400, a diff
//! area at 0x8000 and the original volume data at 0x10000. Fields the module
//! marks as best-effort are written in that best-effort layout, so the tests
//! exercise the parser's own documented format rather than a real Windows
//! store (no binary fixture is shipped).

use std::io::{Read, Seek, SeekFrom};

use hexcraft::ntfs::{ATTR_DATA, ATTR_FILE_NAME, ATTR_INDEX_ROOT};
use hexcraft::partition::Guid;
use hexcraft::vss::{
    BlockBitmap, BlockMapping, CatalogEntry, DiffArea, DiffEntry, DiffKind, ENTRY_DIFF_AREA,
    ENTRY_STORE, ENTRY_VOLUME, FileChange, RECORD_DIFF_AREA, RECORD_STORE, RECORD_VOLUME,
    ShadowChain, ShadowCopy, ShadowFile, ShadowFilesystem, ShadowLimits, ShadowReader, VolumeInfo,
    Vss, VssError, VssParseError, VssStore, changed_since, compare_snapshots, diff, open_shadow,
};

const SECTOR: usize = 512;
const STORE_OFFSET: usize = 0x1000;
const VOLUME_OFFSET: usize = STORE_OFFSET + 0x200;
const CATALOG_OFFSET: usize = STORE_OFFSET + 0x400;
const CATALOG_LENGTH: usize = 3 * 0x100;
const DIFF_AREA_OFFSET: usize = 0x8000;
const BITMAP_OFFSET: usize = DIFF_AREA_OFFSET + 0x200;
const MAPPING_OFFSET: usize = DIFF_AREA_OFFSET + 0x300;
const BLOCK_DATA: usize = DIFF_AREA_OFFSET + 0x1000;
const ORIGINAL_OFFSET: usize = 0x10000;
const ORIGINAL_LENGTH: u64 = 0x8000;
const IMAGE_SIZE: usize = 0x20000;

const BLOCK_SIZE: usize = 0x1000;

const STORE_CREATION: u64 = 133_485_000_000_000_000;
const COPY_CREATION: u64 = 133_485_222_000_000_000;
const VOLUME_CREATION: u64 = 133_485_111_000_000_000;
const FILE_REFERENCE: u64 = 0x0000_0005_0000_0007;

const VOLUME_NAME: &str = r"\\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\";

/// A deterministic, distinct GUID per seed.
const fn guid(seed: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    let mut index = 0;
    while index < 16 {
        bytes[index] = seed.wrapping_add(index as u8);
        index += 1;
    }
    bytes
}

const STORE_GUID: [u8; 16] = guid(0x10);
const STORE_NAME_GUID: [u8; 16] = guid(0x20);
const SET_GUID: [u8; 16] = guid(0x30);
const COPY_GUID: [u8; 16] = guid(0x40);
const COPY_NAME_GUID: [u8; 16] = guid(0x50);
const VOLUME_GUID: [u8; 16] = guid(0x60);
const VOLUME_NAME_GUID: [u8; 16] = guid(0x70);
const DIFF_AREA_GUID: [u8; 16] = guid(0x80);
const DIFF_AREA_NAME_GUID: [u8; 16] = guid(0x90);

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_guid(bytes: &mut [u8], offset: usize, guid: [u8; 16]) {
    bytes[offset..offset + 16].copy_from_slice(&guid);
}

fn put_utf16z(bytes: &mut [u8], offset: usize, text: &str) {
    let units: Vec<u16> = text.encode_utf16().collect();
    for (index, unit) in units.iter().enumerate() {
        put_u16(bytes, offset + index * 2, *unit);
    }
    put_u16(bytes, offset + units.len() * 2, 0);
}

fn build_store(image: &mut [u8]) {
    let offset = STORE_OFFSET;
    image[offset..offset + 3].copy_from_slice(b"vss");
    image[offset + 3] = 1;
    put_u32(image, offset + 4, 1); // record type: store
    put_u32(image, offset + 8, 0x200); // header size
    put_u32(image, offset + 12, 0x1); // flags
    put_guid(image, offset + 16, STORE_GUID);
    put_u64(image, offset + 32, STORE_CREATION);
    put_guid(image, offset + 40, SET_GUID);
    put_u32(image, offset + 56, 3); // context
    put_u64(image, offset + 64, 0x400); // catalog offset, relative to the store
    put_u64(image, offset + 72, CATALOG_LENGTH as u64);
    put_guid(image, offset + 80, STORE_NAME_GUID);
}

fn build_volume(image: &mut [u8]) {
    let offset = VOLUME_OFFSET;
    image[offset..offset + 4].copy_from_slice(b"SIVI");
    put_u32(image, offset + 4, 2); // record type: volume
    put_u32(image, offset + 8, 1); // version
    put_u32(image, offset + 12, 0x0000_0001); // attributes
    put_u32(image, offset + 16, SECTOR as u32);
    put_u64(image, offset + 24, VOLUME_CREATION);
    put_guid(image, offset + 32, COPY_GUID);
    put_guid(image, offset + 48, VOLUME_GUID);
    put_utf16z(image, offset + 64, VOLUME_NAME);
}

fn catalog_entry(image: &mut [u8], offset: usize, entry_type: u32, id: [u8; 16], name: [u8; 16]) {
    put_u32(image, offset, entry_type);
    put_u32(image, offset + 4, 0x100);
    put_guid(image, offset + 8, id);
    put_guid(image, offset + 24, name);
}

fn build_catalog(image: &mut [u8]) {
    let mut offset = CATALOG_OFFSET;

    catalog_entry(image, offset, ENTRY_VOLUME, VOLUME_GUID, VOLUME_NAME_GUID);
    put_u64(image, offset + 40, ORIGINAL_OFFSET as u64);
    put_u64(image, offset + 48, ORIGINAL_LENGTH);
    put_u64(image, offset + 56, FILE_REFERENCE);
    put_utf16z(image, offset + 88, VOLUME_NAME);
    offset += 0x100;

    catalog_entry(image, offset, ENTRY_STORE, COPY_GUID, COPY_NAME_GUID);
    put_u64(image, offset + 80, COPY_CREATION);
    offset += 0x100;

    catalog_entry(
        image,
        offset,
        ENTRY_DIFF_AREA,
        DIFF_AREA_GUID,
        DIFF_AREA_NAME_GUID,
    );
    put_u64(image, offset + 64, DIFF_AREA_OFFSET as u64);
    put_u64(image, offset + 72, 0x4000);
}

fn mapping(image: &mut [u8], offset: usize, original: u64, stored: u64, count: u64) {
    put_u64(image, offset, original);
    put_u64(image, offset + 8, stored);
    put_u64(image, offset + 16, count);
}

fn build_diff_area(image: &mut [u8]) {
    let offset = DIFF_AREA_OFFSET;
    image[offset..offset + 3].copy_from_slice(b"vss");
    image[offset + 3] = 1;
    put_u32(image, offset + 4, 3); // record type: diff area
    put_u64(image, offset + 8, BLOCK_SIZE as u64);
    put_u64(image, offset + 16, 0x200); // bitmap, relative
    put_u64(image, offset + 24, 1); // bitmap length
    put_u64(image, offset + 32, 0x300); // mapping pairs, relative
    put_u64(image, offset + 40, (3 * 24) as u64);
    put_u64(image, offset + 48, 0x1000); // stored block data, relative

    // Blocks 1, 2 and 5 are stored. Block 6 has a mapping but no bit, so it
    // must fall back to the original data.
    image[BITMAP_OFFSET] = 0b0010_0110;

    mapping(image, MAPPING_OFFSET, 1, 0, 2);
    mapping(image, MAPPING_OFFSET + 24, 5, 2, 1);
    mapping(image, MAPPING_OFFSET + 48, 6, 3, 1);

    image[BLOCK_DATA..BLOCK_DATA + BLOCK_SIZE].fill(0xAA);
    image[BLOCK_DATA + BLOCK_SIZE..BLOCK_DATA + 2 * BLOCK_SIZE].fill(0xBB);
    image[BLOCK_DATA + 2 * BLOCK_SIZE..BLOCK_DATA + 3 * BLOCK_SIZE].fill(0xCC);
    image[BLOCK_DATA + 3 * BLOCK_SIZE..BLOCK_DATA + 4 * BLOCK_SIZE].fill(0xDD);
}

fn build_image() -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];
    let original = pattern(ORIGINAL_LENGTH as usize);
    image[ORIGINAL_OFFSET..ORIGINAL_OFFSET + original.len()].copy_from_slice(&original);
    build_store(&mut image);
    build_volume(&mut image);
    build_catalog(&mut image);
    build_diff_area(&mut image);
    image
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

/// The logical volume a copy should materialize to: `original` padded to the
/// volume length, with the stored blocks written over it.
fn expected_volume(original: &[u8], stored: &[(u64, &[u8])]) -> Vec<u8> {
    let mut expected = vec![0u8; ORIGINAL_LENGTH as usize];
    let length = original.len().min(expected.len());
    expected[..length].copy_from_slice(&original[..length]);
    for (block, data) in stored {
        let start = *block as usize * BLOCK_SIZE;
        expected[start..start + BLOCK_SIZE].copy_from_slice(&data[..BLOCK_SIZE]);
    }
    expected
}

fn build_image_from_original(original: &[u8], stored: &[(u64, &[u8])]) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];
    let length = original.len().min(ORIGINAL_LENGTH as usize);
    image[ORIGINAL_OFFSET..ORIGINAL_OFFSET + length].copy_from_slice(&original[..length]);
    build_store(&mut image);
    build_volume(&mut image);
    build_catalog(&mut image);
    build_diff_area_from(&mut image, stored);
    image
}

fn build_diff_area_from(image: &mut [u8], stored: &[(u64, &[u8])]) {
    write_diff_area(image, DIFF_AREA_OFFSET, stored);
}

/// Write a diff area header at `offset` whose stored blocks are `stored`:
/// one mapping and one bitmap bit per entry, the data blocks in order.
fn write_diff_area(image: &mut [u8], offset: usize, stored: &[(u64, &[u8])]) {
    image[offset..offset + 3].copy_from_slice(b"vss");
    image[offset + 3] = 1;
    put_u32(image, offset + 4, 3); // record type: diff area
    put_u64(image, offset + 8, BLOCK_SIZE as u64);
    let bitmap_length = stored
        .iter()
        .map(|(block, _)| block / 8 + 1)
        .max()
        .unwrap_or(0);
    put_u64(image, offset + 16, 0x200); // bitmap, relative
    put_u64(image, offset + 24, bitmap_length);
    put_u64(image, offset + 32, 0x300); // mapping pairs, relative
    put_u64(image, offset + 40, (stored.len() * 24) as u64);
    put_u64(image, offset + 48, 0x1000); // stored block data, relative
    for (index, (block, data)) in stored.iter().enumerate() {
        assert_eq!(data.len(), BLOCK_SIZE);
        let byte = (block / 8) as usize;
        image[offset + 0x200 + byte] |= 1 << ((block % 8) as u32);
        mapping(image, offset + 0x300 + index * 24, *block, index as u64, 1);
        let start = offset + 0x1000 + index * BLOCK_SIZE;
        image[start..start + BLOCK_SIZE].copy_from_slice(&data[..BLOCK_SIZE]);
    }
}

fn scan(image: &[u8]) -> Vss {
    Vss::scan(image, SECTOR)
}

// --- A minimal synthetic NTFS volume, in the style of tests/ntfs.rs. ---
//
// The MFT starts at cluster 4, so the root record (5) and the file record (6)
// both land inside VSS block 1: a shadow copy can change them by storing that
// one block.

const NTFS_SECTOR: usize = 512;
const NTFS_CLUSTER: usize = 512;
const NTFS_RECORD: usize = 512;
const NTFS_TOTAL_SECTORS: u64 = 32;
const NTFS_MFT_LCN: u64 = 4;
const NTFS_MFT_RECORDS: usize = 10;
const NTFS_ROOT: u64 = 5;
const NTFS_HELLO: u64 = 6;
const NTFS_SEQ: u16 = 1;

fn ntfs_build_image(name: &str) -> Vec<u8> {
    let mut image = vec![0u8; NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR];
    ntfs_write_boot(&mut image);

    let mut root_entries = Vec::new();
    root_entries.extend(ntfs_index_entry(
        ntfs_child_ref(NTFS_HELLO),
        &ntfs_file_name_value(NTFS_ROOT, name, 1, 5),
    ));
    root_entries.extend(ntfs_index_end());

    let records = [
        (
            0usize,
            ntfs_build_record(
                1,
                &[ntfs_nonresident_attr(
                    ATTR_DATA,
                    &[(NTFS_MFT_RECORDS as u64, NTFS_MFT_LCN)],
                    NTFS_MFT_RECORDS as u64 * NTFS_RECORD as u64,
                )],
                0x0001,
            ),
        ),
        (
            NTFS_ROOT as usize,
            ntfs_build_record(3, &[ntfs_index_root_attr(&root_entries)], 0x0002),
        ),
        (
            NTFS_HELLO as usize,
            ntfs_build_record(
                1,
                &[
                    ntfs_resident_attr(
                        ATTR_FILE_NAME,
                        &ntfs_file_name_value(NTFS_ROOT, name, 1, 5),
                    ),
                    ntfs_resident_attr(ATTR_DATA, b"Hello"),
                ],
                0x0003,
            ),
        ),
    ];
    for (index, record) in records {
        let offset = NTFS_MFT_LCN as usize * NTFS_CLUSTER + index * NTFS_RECORD;
        image[offset..offset + NTFS_RECORD].copy_from_slice(&record);
    }
    image
}

fn ntfs_write_boot(image: &mut [u8]) {
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    put_u16(image, 11, NTFS_SECTOR as u16);
    image[13] = 1;
    put_u64(image, 40, NTFS_TOTAL_SECTORS);
    put_u64(image, 48, NTFS_MFT_LCN);
    put_u64(image, 56, 10);
    image[64] = 1;
    image[68] = 1;
    put_u64(image, 72, 0x1234_5678_9ABC_DEF0);
    image[510] = 0x55;
    image[511] = 0xAA;
}

fn ntfs_build_record(flags: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(b"FILE");
    record.extend_from_slice(&48u16.to_le_bytes()); // USA offset
    record.extend_from_slice(&2u16.to_le_bytes()); // USA count
    record.extend_from_slice(&0u64.to_le_bytes()); // LSN
    record.extend_from_slice(&NTFS_SEQ.to_le_bytes());
    record.extend_from_slice(&1u16.to_le_bytes()); // hard links
    record.extend_from_slice(&56u16.to_le_bytes()); // first attribute
    record.extend_from_slice(&flags.to_le_bytes());
    record.extend_from_slice(&0u32.to_le_bytes()); // used size, fixed below
    record.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
    record.extend_from_slice(&0u64.to_le_bytes()); // base record
    record.extend_from_slice(&0u16.to_le_bytes()); // next attribute id
    record.resize(56, 0);
    for attribute in attributes {
        record.extend_from_slice(attribute);
    }
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len();
    put_u32(&mut record, 24, used as u32);
    record.resize(NTFS_RECORD, 0);

    let saved = [record[NTFS_RECORD - 2], record[NTFS_RECORD - 1]];
    put_u16(&mut record, 48, usn);
    put_u16(&mut record, 50, u16::from_le_bytes(saved));
    put_u16(&mut record, NTFS_RECORD - 2, usn);
    record
}

fn ntfs_resident_attr(type_code: u32, value: &[u8]) -> Vec<u8> {
    let value_offset = 24usize;
    let total = ntfs_align8(value_offset + value.len());
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(0); // resident
    attribute.push(0); // name length
    attribute.extend_from_slice(&24u16.to_le_bytes()); // name offset
    attribute.extend_from_slice(&0u16.to_le_bytes()); // flags
    attribute.extend_from_slice(&0u16.to_le_bytes()); // attribute id
    attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
    attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.resize(value_offset, 0);
    attribute.extend_from_slice(value);
    attribute.resize(total, 0);
    attribute
}

fn ntfs_nonresident_attr(type_code: u32, runs: &[(u64, u64)], real_size: u64) -> Vec<u8> {
    let mapping = ntfs_mapping_pairs(runs);
    let mapping_offset = 64usize;
    let total = ntfs_align8(mapping_offset + mapping.len());
    let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(1); // non-resident
    attribute.push(0);
    attribute.extend_from_slice(&64u16.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u64.to_le_bytes()); // lowest VCN
    attribute.extend_from_slice(&clusters.saturating_sub(1).to_le_bytes());
    attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&0u32.to_le_bytes());
    attribute.extend_from_slice(&(clusters * NTFS_CLUSTER as u64).to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&mapping);
    attribute.resize(total, 0);
    attribute
}

fn ntfs_mapping_pairs(runs: &[(u64, u64)]) -> Vec<u8> {
    let mut mapping = Vec::new();
    let mut previous: i64 = 0;
    for &(length, lcn) in runs {
        let length_bytes = ntfs_minimal_unsigned(length);
        let delta = lcn as i64 - previous;
        previous = lcn as i64;
        let offset_bytes = ntfs_minimal_signed(delta);
        mapping.push(length_bytes.len() as u8 | ((offset_bytes.len() as u8) << 4));
        mapping.extend_from_slice(&length_bytes);
        mapping.extend_from_slice(&offset_bytes);
    }
    mapping.push(0);
    mapping
}

fn ntfs_minimal_unsigned(value: u64) -> Vec<u8> {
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

fn ntfs_minimal_signed(value: i64) -> Vec<u8> {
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

fn ntfs_file_name_value(parent: u64, name: &str, namespace: u8, real_size: u64) -> Vec<u8> {
    let mut value = vec![0u8; 66];
    put_u64(&mut value, 0, (u64::from(NTFS_SEQ) << 48) | parent);
    put_u64(&mut value, 40, real_size);
    put_u64(&mut value, 48, real_size);
    value[64] = name.encode_utf16().count() as u8;
    value[65] = namespace;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    value
}

fn ntfs_index_entry(file_reference: u64, key: &[u8]) -> Vec<u8> {
    let length = ntfs_align8(16 + key.len());
    let mut entry = vec![0u8; length];
    put_u64(&mut entry, 0, file_reference);
    put_u16(&mut entry, 8, length as u16);
    put_u16(&mut entry, 10, key.len() as u16);
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

fn ntfs_index_end() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    put_u16(&mut entry, 8, 16);
    put_u16(&mut entry, 12, 2);
    entry
}

fn ntfs_index_root_attr(entries: &[u8]) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&(NTFS_RECORD as u32).to_le_bytes());
    value.push(1);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(&16u32.to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    value.push(0);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(entries);
    ntfs_resident_attr(ATTR_INDEX_ROOT, &value)
}

fn ntfs_child_ref(index: u64) -> u64 {
    (u64::from(NTFS_SEQ) << 48) | index
}

fn ntfs_align8(value: usize) -> usize {
    (value + 7) & !7
}

/// A synthetic NTFS volume with several files in the root directory.
fn ntfs_tree_image(files: &[(&str, &[u8])]) -> Vec<u8> {
    ntfs_snapshot_image(files, &[])
}

/// Like [`ntfs_tree_image`], plus deleted MFT records (in-use flag clear)
/// after the live file records, each with a $FILE_NAME and resident $DATA.
fn ntfs_snapshot_image(files: &[(&str, &[u8])], deleted: &[(&str, &[u8])]) -> Vec<u8> {
    assert!(
        files.len() <= 3,
        "the synthetic MFT record has room for three files"
    );
    let mft_records = NTFS_HELLO as usize + files.len() + deleted.len();
    let mut image = vec![0u8; NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR];
    ntfs_write_boot(&mut image);

    let mut root_entries = Vec::new();
    for (index, (name, data)) in files.iter().enumerate() {
        root_entries.extend(ntfs_index_entry(
            ntfs_child_ref(NTFS_HELLO + index as u64),
            &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
        ));
    }
    root_entries.extend(ntfs_index_end());

    let mut records = vec![
        (
            0usize,
            ntfs_build_record(
                1,
                &[ntfs_nonresident_attr(
                    ATTR_DATA,
                    &[(mft_records as u64, NTFS_MFT_LCN)],
                    mft_records as u64 * NTFS_RECORD as u64,
                )],
                0x0001,
            ),
        ),
        (
            NTFS_ROOT as usize,
            ntfs_build_record(3, &[ntfs_index_root_attr(&root_entries)], 0x0002),
        ),
    ];
    for (index, (name, data)) in files.iter().enumerate() {
        records.push((
            NTFS_HELLO as usize + index,
            ntfs_build_record(
                1,
                &[
                    ntfs_resident_attr(
                        ATTR_FILE_NAME,
                        &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
                    ),
                    ntfs_resident_attr(ATTR_DATA, data),
                ],
                0x0003 + index as u16,
            ),
        ));
    }
    for (index, (name, data)) in deleted.iter().enumerate() {
        records.push((
            NTFS_HELLO as usize + files.len() + index,
            ntfs_build_record(
                0, // not in use: a deleted record
                &[
                    ntfs_resident_attr(
                        ATTR_FILE_NAME,
                        &ntfs_file_name_value(NTFS_ROOT, name, 1, data.len() as u64),
                    ),
                    ntfs_resident_attr(ATTR_DATA, data),
                ],
                0x0100 + index as u16,
            ),
        ));
    }
    for (index, record) in records {
        let offset = NTFS_MFT_LCN as usize * NTFS_CLUSTER + index * NTFS_RECORD;
        image[offset..offset + NTFS_RECORD].copy_from_slice(&record);
    }
    image
}

fn shadow_filesystem(ntfs: &[u8]) -> ShadowFilesystem {
    shadow_filesystem_with_limits(ntfs, ShadowLimits::default())
}

fn shadow_filesystem_with_limits(ntfs: &[u8], limits: ShadowLimits) -> ShadowFilesystem {
    let image = build_image_from_original(ntfs, &[]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    ShadowFilesystem::open_with_limits(&image, copy, 0, limits).expect("open shadow filesystem")
}

#[test]
fn formats_guids_canonically() {
    let guid = Guid::from_bytes(STORE_GUID);
    assert_eq!(guid.to_string(), "13121110-1514-1716-1819-1a1b1c1d1e1f");
    assert!(!guid.is_nil());
    assert!(Guid::NIL.is_nil());
}

#[test]
fn parses_store_header_and_catalog() {
    let image = build_image();
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    assert!(vss.warnings().is_empty(), "{:?}", vss.warnings());

    let store = &vss.stores()[0];
    assert_eq!(store.offset, STORE_OFFSET as u64);
    assert_eq!(store.version, 1);
    assert_eq!(store.record_type, RECORD_STORE);
    assert_eq!(store.guid, Guid::from_bytes(STORE_GUID));
    assert_eq!(store.name, Guid::from_bytes(STORE_NAME_GUID));
    assert_eq!(store.creation_time, STORE_CREATION);
    assert_eq!(store.creation_time_unix(), 1_704_026_400);
    assert_eq!(store.shadow_copy_set_id, Guid::from_bytes(SET_GUID));
    assert_eq!(store.context, 3);
    assert_eq!(store.catalog_offset, 0x400);
    assert_eq!(store.flags, 1);
    assert_eq!(store.catalog_entries.len(), 3);
    assert!(store.warnings.is_empty(), "{:?}", store.warnings);

    let volume = &store.catalog_entries[0];
    assert_eq!(volume.entry_type, ENTRY_VOLUME);
    assert_eq!(volume.type_name(), "volume");
    assert_eq!(volume.length, 0x100);
    assert_eq!(volume.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(volume.name, Guid::from_bytes(VOLUME_NAME_GUID));
    assert_eq!(volume.volume_offset, ORIGINAL_OFFSET as u64);
    assert_eq!(volume.volume_length, ORIGINAL_LENGTH);
    assert_eq!(volume.file_reference, FILE_REFERENCE);
    assert_eq!(volume.device_name, VOLUME_NAME);
    assert_eq!(
        store.volume_ranges(),
        vec![(ORIGINAL_OFFSET as u64, ORIGINAL_LENGTH)]
    );

    let copy_entry = &store.catalog_entries[1];
    assert_eq!(copy_entry.entry_type, ENTRY_STORE);
    assert_eq!(copy_entry.type_name(), "store");
    assert_eq!(copy_entry.id, Guid::from_bytes(COPY_GUID));
    assert_eq!(copy_entry.name, Guid::from_bytes(COPY_NAME_GUID));
    assert_eq!(copy_entry.creation_time, COPY_CREATION);

    let diff_entry = &store.catalog_entries[2];
    assert_eq!(diff_entry.entry_type, ENTRY_DIFF_AREA);
    assert_eq!(diff_entry.type_name(), "diff area");
    assert_eq!(diff_entry.id, Guid::from_bytes(DIFF_AREA_GUID));
    assert_eq!(diff_entry.diff_area_offset, DIFF_AREA_OFFSET as u64);
    assert_eq!(diff_entry.diff_area_length, 0x4000);
}

#[test]
fn parses_volume_information() {
    let vss = scan(&build_image());
    let volume = vss.stores()[0].volume.as_ref().expect("volume record");
    assert_eq!(volume.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(volume.name, VOLUME_NAME);
    assert_eq!(volume.version, 1);
    assert_eq!(volume.attributes, 1);
    assert_eq!(volume.sector_size, SECTOR as u32);
    assert_eq!(volume.creation_time, VOLUME_CREATION);
    assert_eq!(volume.shadow_copy_id, Guid::from_bytes(COPY_GUID));
    assert_eq!(volume.offset, VOLUME_OFFSET as u64);
}

#[test]
fn parses_diff_area_mappings() {
    let vss = scan(&build_image());
    let store = &vss.stores()[0];
    let diff = store.diff_area.as_ref().expect("diff area");
    assert_eq!(diff.offset, DIFF_AREA_OFFSET as u64);
    assert_eq!(diff.block_size, BLOCK_SIZE as u64);
    assert_eq!(diff.bitmap_offset, BITMAP_OFFSET as u64);
    assert_eq!(diff.mapping_offset, MAPPING_OFFSET as u64);
    assert_eq!(diff.data_offset, BLOCK_DATA as u64);
    assert_eq!(diff.bitmap, vec![0b0010_0110]);
    assert_eq!(
        diff.mappings,
        vec![
            BlockMapping {
                original_block: 1,
                stored_block: 0,
                block_count: 2,
            },
            BlockMapping {
                original_block: 5,
                stored_block: 2,
                block_count: 1,
            },
            BlockMapping {
                original_block: 6,
                stored_block: 3,
                block_count: 1,
            },
        ]
    );
    assert!(diff.warnings.is_empty(), "{:?}", diff.warnings);

    assert_eq!(store.shadow_copies().len(), 1);
    let copy = &store.shadow_copies()[0];
    assert_eq!(copy.id, Guid::from_bytes(COPY_GUID));
    assert_eq!(copy.set_id, Guid::from_bytes(SET_GUID));
    assert_eq!(copy.name, Guid::from_bytes(COPY_NAME_GUID));
    assert_eq!(copy.creation_time, COPY_CREATION);
    assert_eq!(copy.volume_id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(copy.device_name, VOLUME_NAME);
    assert_eq!(copy.original_offset, ORIGINAL_OFFSET as u64);
    assert_eq!(copy.original_length, ORIGINAL_LENGTH);
    assert_eq!(copy.file_reference, FILE_REFERENCE);
    assert_eq!(copy.block_size, BLOCK_SIZE as u64);
    assert_eq!(copy.block_count(), ORIGINAL_LENGTH / BLOCK_SIZE as u64);
    assert_eq!(copy.stored_for(1), Some(0));
    assert_eq!(copy.stored_for(2), Some(1));
    assert_eq!(copy.stored_for(5), Some(2));
    // The mapping exists but the bitmap bit is clear.
    assert_eq!(copy.stored_for(6), None);
    assert_eq!(copy.stored_for(7), None);
    assert_eq!(copy.creation_time(), COPY_CREATION);
    assert_eq!(
        copy.volume_range(),
        (ORIGINAL_OFFSET as u64, ORIGINAL_LENGTH)
    );
    assert_eq!(copy.store_id(), Guid::from_bytes(STORE_GUID));
    assert_eq!(copy.shadow_copy_id(), Guid::from_bytes(COPY_GUID));
    assert!(copy.label().contains("shadow copy"));
    assert!(
        copy.label()
            .contains(&Guid::from_bytes(COPY_GUID).to_string())
    );
}

#[test]
fn reads_stored_blocks_and_falls_back() {
    let image = build_image();
    let vss = scan(&image);
    assert_eq!(vss.shadow_copies().len(), 1);
    let copy = vss.shadow_copies()[0];
    let mut buffer = [0u8; 16];

    // Block 1 is stored as diff block 0.
    assert_eq!(
        vss.read_shadow(&image, copy, BLOCK_SIZE as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(buffer, [0xAA; 16]);

    // Block 2 is stored as diff block 1.
    assert_eq!(
        vss.read_shadow(&image, copy, (2 * BLOCK_SIZE) as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(buffer, [0xBB; 16]);

    // Block 5 is stored as diff block 2.
    assert_eq!(
        vss.read_shadow(&image, copy, (5 * BLOCK_SIZE) as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(buffer, [0xCC; 16]);

    // Block 6 has a mapping but no bitmap bit: the original data is served.
    let offset = 6 * BLOCK_SIZE;
    assert_eq!(
        vss.read_shadow(&image, copy, offset as u64, &mut buffer),
        Some(16)
    );
    for (index, byte) in buffer.iter().enumerate() {
        assert_eq!(*byte, ((offset + index) % 251) as u8);
    }

    // A read crossing a block boundary continues in the next stored block:
    // the tail of block 1 and the head of block 2.
    let offset = 2 * BLOCK_SIZE - 4;
    assert_eq!(
        vss.read_shadow(&image, copy, offset as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(&buffer[..4], &[0xAA; 4]);
    assert!(buffer[4..].iter().all(|byte| *byte == 0xBB));

    // Past the end of the original volume.
    assert_eq!(
        vss.read_shadow(&image, copy, ORIGINAL_LENGTH, &mut buffer),
        None
    );
}

#[test]
fn read_shadow_rejects_missing_sources() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let mut buffer = [0u8; 16];

    // Truncated image: the original fallback is not there.
    let truncated = &image[..ORIGINAL_OFFSET + 16];
    assert_eq!(
        vss.read_shadow(truncated, copy, (7 * BLOCK_SIZE) as u64, &mut buffer),
        None
    );

    // Truncated image: a stored block is not there either.
    let truncated = &image[..BLOCK_DATA + 8];
    assert_eq!(
        vss.read_shadow(truncated, copy, BLOCK_SIZE as u64, &mut buffer),
        None
    );

    // A copy without a diff area still reads the original range.
    let mut bare = copy.clone();
    bare.block_size = 0;
    assert_eq!(vss.read_shadow(&image, &bare, 0, &mut buffer), Some(16));
    assert_eq!(buffer, &pattern(16)[..]);
}

#[test]
fn materializes_original_and_changed_blocks() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let original = pattern(ORIGINAL_LENGTH as usize);
    let stored = [
        (1u64, vec![0xAAu8; BLOCK_SIZE]),
        (2, vec![0xBB; BLOCK_SIZE]),
        (5, vec![0xCC; BLOCK_SIZE]),
    ];
    let stored_refs: Vec<(u64, &[u8])> = stored
        .iter()
        .map(|(block, data)| (*block, data.as_slice()))
        .collect();
    let expected = expected_volume(&original, &stored_refs);

    let (data, warnings) = vss
        .materialize_with_warnings(&image, copy, 0)
        .expect("materialize");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(data.len(), ORIGINAL_LENGTH as usize);
    assert_eq!(data, expected);
    assert_eq!(
        vss.materialize(&image, copy, 0).expect("materialize"),
        expected
    );

    // A mapping without its bitmap bit falls back to the original data.
    assert_eq!(
        &data[6 * BLOCK_SIZE..7 * BLOCK_SIZE],
        &original[6 * BLOCK_SIZE..7 * BLOCK_SIZE]
    );
}

#[test]
fn materializes_an_ntfs_volume_from_a_shadow_copy() {
    let original = ntfs_build_image("hello.txt");
    let modified = ntfs_build_image("shadow.txt");
    assert_eq!(original.len(), NTFS_TOTAL_SECTORS as usize * NTFS_SECTOR);
    // The rename lives entirely in VSS block 1.
    assert_eq!(&original[..BLOCK_SIZE], &modified[..BLOCK_SIZE]);
    assert_eq!(&original[2 * BLOCK_SIZE..], &modified[2 * BLOCK_SIZE..]);
    assert_ne!(
        &original[BLOCK_SIZE..2 * BLOCK_SIZE],
        &modified[BLOCK_SIZE..2 * BLOCK_SIZE]
    );

    let changed = &modified[BLOCK_SIZE..2 * BLOCK_SIZE];
    let image = build_image_from_original(&original, &[(1, changed)]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];

    let expected = expected_volume(&modified, &[]);
    assert_eq!(
        vss.materialize(&image, copy, 0).expect("materialize"),
        expected
    );

    let (data, entries) = open_shadow(&image, copy, 0).expect("open shadow");
    assert_eq!(data, expected);
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(paths, ["/", "/shadow.txt"]);
    assert!(entries.iter().all(|entry| entry.path != "/hello.txt"));
}

#[test]
fn materialize_reports_limits_and_missing_backing() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];

    assert_eq!(
        vss.materialize(&image, copy, 0x1000),
        Err(VssError::LimitExceeded {
            length: ORIGINAL_LENGTH,
            limit: 0x1000,
        })
    );
    // A limit exactly at the volume length is enough.
    assert_eq!(
        vss.materialize(&image, copy, ORIGINAL_LENGTH as usize)
            .map(|data| data.len()),
        Ok(ORIGINAL_LENGTH as usize)
    );

    let mut empty = copy.clone();
    empty.original_length = 0;
    assert_eq!(vss.materialize(&image, &empty, 0), Err(VssError::NoVolume));

    // No stored blocks and no original data: nothing can be read.
    let mut bare = copy.clone();
    bare.mappings.clear();
    bare.bitmap.clear();
    let truncated = &image[..ORIGINAL_OFFSET];
    assert_eq!(
        vss.materialize(truncated, &bare, 0),
        Err(VssError::MissingBacking)
    );
}

#[test]
fn materialize_zero_fills_missing_backing() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let truncated = &image[..ORIGINAL_OFFSET];

    let (data, warnings) = vss
        .materialize_with_warnings(truncated, copy, 0)
        .expect("the stored blocks are still readable");
    assert_eq!(&data[BLOCK_SIZE..2 * BLOCK_SIZE], &[0xAA; BLOCK_SIZE]);
    assert_eq!(&data[2 * BLOCK_SIZE..3 * BLOCK_SIZE], &[0xBB; BLOCK_SIZE]);
    assert_eq!(&data[5 * BLOCK_SIZE..6 * BLOCK_SIZE], &[0xCC; BLOCK_SIZE]);
    // Blocks without stored data have no original bytes in the image.
    assert!(data[..BLOCK_SIZE].iter().all(|byte| *byte == 0));
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("original data")),
        "{warnings:?}"
    );
}

#[test]
fn hostile_mappings_are_rejected_or_zero_filled() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];

    // Overlapping ranges: what the parser rejects as cyclic.
    let mut overlapping = copy.clone();
    overlapping.mappings = vec![
        BlockMapping {
            original_block: 0,
            stored_block: 0,
            block_count: 4,
        },
        BlockMapping {
            original_block: 2,
            stored_block: 4,
            block_count: 4,
        },
    ];
    assert!(matches!(
        vss.materialize(&image, &overlapping, 0),
        Err(VssError::BadMapping { index: 1, .. })
    ));

    // A range whose end overflows.
    let mut overflowing = copy.clone();
    overflowing.mappings = vec![BlockMapping {
        original_block: u64::MAX,
        stored_block: 0,
        block_count: 2,
    }];
    assert!(matches!(
        vss.materialize(&image, &overflowing, 0),
        Err(VssError::BadMapping { index: 0, .. })
    ));

    // An empty range.
    let mut empty = copy.clone();
    empty.mappings = vec![BlockMapping {
        original_block: 0,
        stored_block: 0,
        block_count: 0,
    }];
    assert!(matches!(
        vss.materialize(&image, &empty, 0),
        Err(VssError::BadMapping { index: 0, .. })
    ));

    // A stored block far past the image is zero-filled, never a panic.
    let mut far = copy.clone();
    far.mappings = vec![BlockMapping {
        original_block: 0,
        stored_block: u64::MAX - 1,
        block_count: 1,
    }];
    far.bitmap = vec![0xFF];
    let (data, warnings) = vss
        .materialize_with_warnings(&image, &far, 0)
        .expect("only block 0 is unreadable");
    assert!(data[..BLOCK_SIZE].iter().all(|byte| *byte == 0));
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("stored data")),
        "{warnings:?}"
    );
}

#[test]
fn bad_magic_is_ignored() {
    let mut image = build_image();
    image[STORE_OFFSET] = b'x';
    let vss = scan(&image);
    assert!(vss.stores().is_empty());
}

#[test]
fn short_or_implausible_store_headers_are_ignored() {
    // A signature without a full header.
    let mut image = vec![0u8; SECTOR];
    image[..3].copy_from_slice(b"vss");
    image[3] = 1;
    put_u32(&mut image, 4, 1);
    assert!(scan(&image).stores().is_empty());

    // A plausible header with a nil store GUID.
    let mut image = build_image();
    image[STORE_OFFSET + 16..STORE_OFFSET + 32].fill(0);
    assert!(scan(&image).stores().is_empty());

    // An unknown version.
    let mut image = build_image();
    image[STORE_OFFSET + 3] = 0xFF;
    assert!(scan(&image).stores().is_empty());
}

#[test]
fn truncated_catalog_stops_with_a_warning() {
    let mut image = build_image();
    // The recorded catalog length ends inside the second entry.
    put_u64(&mut image, STORE_OFFSET + 72, 0x180);
    let vss = scan(&image);
    let store = &vss.stores()[0];
    assert_eq!(store.catalog_entries.len(), 1);
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("runs past the catalog")),
        "{:?}",
        store.warnings
    );
}

#[test]
fn absurd_catalog_lengths_do_not_panic() {
    // An entry length far past the catalog.
    let mut image = build_image();
    put_u32(&mut image, CATALOG_OFFSET + 4, u32::MAX);
    let vss = scan(&image);
    let store = &vss.stores()[0];
    assert!(store.catalog_entries.is_empty());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("runs past the catalog")),
        "{:?}",
        store.warnings
    );

    // A catalog offset that overflows.
    let mut image = build_image();
    put_u64(&mut image, STORE_OFFSET + 64, u64::MAX);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    assert!(vss.stores()[0].catalog_entries.is_empty());
    assert!(
        vss.stores()[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("outside the image")),
        "{:?}",
        vss.stores()[0].warnings
    );
}

#[test]
fn overlapping_mapping_is_rejected() {
    let mut image = build_image();
    // The first range covers original blocks 1..5, the second starts at 2.
    mapping(&mut image, MAPPING_OFFSET, 1, 0, 4);
    mapping(&mut image, MAPPING_OFFSET + 24, 2, 4, 4);

    let vss = scan(&image);
    let diff = vss.stores()[0].diff_area.as_ref().expect("diff area");
    assert_eq!(diff.mappings.len(), 1);
    assert!(
        diff.warnings
            .iter()
            .any(|warning| warning.contains("cyclic")),
        "{:?}",
        diff.warnings
    );
}

#[test]
fn duplicate_store_guids_are_reported_once() {
    let mut image = build_image();
    let second = 0x4000;
    let header = image[STORE_OFFSET..STORE_OFFSET + 0x200].to_vec();
    image[second..second + 0x200].copy_from_slice(&header);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("duplicate store GUID")),
        "{:?}",
        vss.warnings()
    );
}

#[test]
fn honours_sector_size_and_defaults() {
    let image = build_image();

    // The store and diff area start on 4 KiB boundaries, but the volume
    // record at 0x1200 does not.
    let vss = Vss::scan(&image, 4096);
    assert_eq!(vss.sector_size(), 4096);
    assert_eq!(vss.stores().len(), 1);
    assert!(vss.stores()[0].volume.is_none());

    // An implausible sector size falls back to 512.
    let vss = Vss::scan(&image, 1);
    assert_eq!(vss.sector_size(), 512);
    assert!(vss.stores()[0].volume.is_some());
}

#[test]
fn garbage_does_not_panic() {
    for image in [
        Vec::new(),
        vec![0u8; 3],
        vec![0xFFu8; 4096],
        b"vssvssvss".to_vec(),
        b"SIVISIVI".to_vec(),
    ] {
        let vss = Vss::scan(&image, 512);
        assert!(vss.stores().is_empty());
    }
}

#[test]
fn describes_the_scan() {
    let vss = scan(&build_image());
    let text = vss.describe();
    assert!(
        text.contains("VSS: 1 store(s), 1 shadow copy(ies)"),
        "{text}"
    );
    assert!(
        text.contains("13121110-1514-1716-1819-1a1b1c1d1e1f"),
        "{text}"
    );
    assert!(text.contains("diff area"), "{text}");
    assert!(text.contains("catalog volume entry"), "{text}");
}

// --- Typed record parsing and block-level reading ---

#[test]
fn parses_block_bitmap() {
    let image = build_image();
    let bitmap = BlockBitmap::parse(&image, BITMAP_OFFSET as u64, 1).expect("bitmap");
    assert_eq!(bitmap.bytes(), &[0b0010_0110]);
    assert_eq!(bitmap.len(), 1);
    assert!(!bitmap.is_empty());
    assert_eq!(bitmap.contains(0), Some(false));
    assert_eq!(bitmap.contains(1), Some(true));
    assert_eq!(bitmap.contains(2), Some(true));
    assert_eq!(bitmap.contains(5), Some(true));
    assert_eq!(bitmap.contains(6), Some(false));
    // Past the end of a one-byte bitmap.
    assert_eq!(bitmap.contains(8), None);
    assert!(!bitmap.is_set(8));
    assert_eq!(bitmap.stored_blocks(), 3);
    assert_eq!(bitmap.iter().collect::<Vec<_>>(), vec![1, 2, 5]);

    let empty = BlockBitmap::from_bytes(&[]);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty.contains(0), None);
    assert_eq!(empty.stored_blocks(), 0);
    assert_eq!(empty.iter().count(), 0);
}

#[test]
fn block_bitmap_checks_bounds_and_caps() {
    let image = build_image();
    assert!(matches!(
        BlockBitmap::parse(&image, BITMAP_OFFSET as u64, u64::MAX),
        Err(VssParseError::LimitExceeded {
            what: "block bitmap",
            ..
        })
    ));
    assert!(matches!(
        BlockBitmap::parse(&image, u64::MAX, 1),
        Err(VssParseError::OutOfRange {
            what: "block bitmap",
            ..
        })
    ));
    assert!(matches!(
        BlockBitmap::parse(&image, (IMAGE_SIZE - 1) as u64, 2),
        Err(VssParseError::OutOfRange { .. })
    ));
    // Offset + length overflows.
    assert!(matches!(
        BlockBitmap::parse(&image, u64::MAX - 1, 4),
        Err(VssParseError::OutOfRange { .. })
    ));
}

#[test]
fn parses_volume_header_strictly() {
    let image = build_image();
    let volume = VolumeInfo::parse(&image, VOLUME_OFFSET).expect("volume");
    assert_eq!(volume.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(volume.name, VOLUME_NAME);
    assert_eq!(volume.version, 1);
    assert_eq!(volume.attributes, 1);
    assert_eq!(volume.sector_size, SECTOR as u32);
    assert_eq!(volume.creation_time, VOLUME_CREATION);
    assert_eq!(volume.shadow_copy_id, Guid::from_bytes(COPY_GUID));
    assert_eq!(volume.offset, VOLUME_OFFSET as u64);

    // Truncated record.
    assert!(matches!(
        VolumeInfo::parse(&image[..VOLUME_OFFSET + 0x100], VOLUME_OFFSET),
        Err(VssParseError::Truncated {
            offset: VOLUME_OFFSET,
            length: 0x200,
            available: 0x100,
        })
    ));
    // Wrong signature.
    let mut bad = image.clone();
    bad[VOLUME_OFFSET] = b'x';
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::BadMagic {
            offset: VOLUME_OFFSET
        })
    );
    // Wrong record type.
    let mut bad = image.clone();
    put_u32(&mut bad, VOLUME_OFFSET + 4, 1);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_VOLUME,
            found: 1,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    put_u32(&mut bad, VOLUME_OFFSET + 8, 3);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 2,
        })
    );
    // Implausible sector size.
    let mut bad = image.clone();
    put_u32(&mut bad, VOLUME_OFFSET + 16, 1000);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::BadSectorSize { size: 1000 })
    );
    // Nil volume GUID.
    let mut bad = image.clone();
    bad[VOLUME_OFFSET + 48..VOLUME_OFFSET + 64].fill(0);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::NilGuid)
    );
}

#[test]
fn parses_diff_area_header_strictly() {
    let image = build_image();
    let diff = DiffArea::parse(&image, DIFF_AREA_OFFSET).expect("diff area");
    assert_eq!(diff.offset, DIFF_AREA_OFFSET as u64);
    assert_eq!(diff.version, 1);
    assert_eq!(diff.block_size, BLOCK_SIZE as u64);
    assert_eq!(diff.bitmap_offset, BITMAP_OFFSET as u64);
    assert_eq!(diff.mapping_offset, MAPPING_OFFSET as u64);
    assert_eq!(diff.data_offset, BLOCK_DATA as u64);
    assert_eq!(diff.mappings.len(), 3);
    assert_eq!(diff.bitmap_bit(1), Some(true));
    assert_eq!(diff.bitmap_bit(0), Some(false));
    assert_eq!(diff.bitmap_bit(1000), None);
    assert_eq!(diff.stored_block_count(), 3);
    assert!(diff.warnings.is_empty(), "{:?}", diff.warnings);

    // Truncated record.
    assert!(matches!(
        DiffArea::parse(&image[..DIFF_AREA_OFFSET + 0x100], DIFF_AREA_OFFSET),
        Err(VssParseError::Truncated { .. })
    ));
    // Wrong signature.
    let mut bad = image.clone();
    bad[DIFF_AREA_OFFSET] = b'x';
    assert_eq!(
        DiffArea::parse(&bad, DIFF_AREA_OFFSET),
        Err(VssParseError::BadMagic {
            offset: DIFF_AREA_OFFSET
        })
    );
    // Wrong record type.
    let mut bad = image.clone();
    put_u32(&mut bad, DIFF_AREA_OFFSET + 4, 1);
    assert_eq!(
        DiffArea::parse(&bad, DIFF_AREA_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_DIFF_AREA,
            found: 1,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    bad[DIFF_AREA_OFFSET + 3] = 3;
    assert_eq!(
        DiffArea::parse(&bad, DIFF_AREA_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 2,
        })
    );
    // Implausible block size.
    let mut bad = image.clone();
    put_u64(&mut bad, DIFF_AREA_OFFSET + 8, 1000);
    assert_eq!(
        DiffArea::parse(&bad, DIFF_AREA_OFFSET),
        Err(VssParseError::BadBlockSize { size: 1000 })
    );
}

#[test]
fn parses_catalog_entries_strictly() {
    let image = build_image();
    let raw = &image[CATALOG_OFFSET..CATALOG_OFFSET + 0x100];
    let entry = CatalogEntry::parse(raw).expect("entry");
    assert_eq!(entry.entry_type, ENTRY_VOLUME);
    assert_eq!(entry.length, 0x100);
    assert_eq!(entry.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(entry.name, Guid::from_bytes(VOLUME_NAME_GUID));
    assert_eq!(entry.volume_offset, ORIGINAL_OFFSET as u64);
    assert_eq!(entry.volume_length, ORIGINAL_LENGTH);
    assert_eq!(entry.file_reference, FILE_REFERENCE);
    assert_eq!(entry.device_name, VOLUME_NAME);

    // A length below the entry header.
    let mut short = raw.to_vec();
    put_u32(&mut short, 4, 4);
    assert_eq!(
        CatalogEntry::parse(&short),
        Err(VssParseError::BadCatalogEntry {
            length: 4,
            available: 0x100,
        })
    );
    // A length past the input.
    let mut long = raw.to_vec();
    put_u32(&mut long, 4, 0x200);
    assert_eq!(
        CatalogEntry::parse(&long),
        Err(VssParseError::BadCatalogEntry {
            length: 0x200,
            available: 0x100,
        })
    );
    // The type and length fields are always required.
    assert!(matches!(
        CatalogEntry::parse(&raw[..4]),
        Err(VssParseError::Truncated { .. })
    ));
    assert!(matches!(
        CatalogEntry::parse(&[]),
        Err(VssParseError::Truncated { .. })
    ));
}

#[test]
fn parses_one_store_without_scanning() {
    let image = build_image();
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    assert_eq!(store.offset, STORE_OFFSET as u64);
    assert_eq!(store.version, 1);
    assert_eq!(store.record_type, RECORD_STORE);
    assert_eq!(store.guid, Guid::from_bytes(STORE_GUID));
    assert_eq!(store.shadow_copy_set_id, Guid::from_bytes(SET_GUID));
    assert_eq!(store.catalog_entries.len(), 3);
    assert_eq!(
        store.volume.as_ref().map(|volume| volume.id),
        Some(Guid::from_bytes(VOLUME_GUID))
    );
    assert_eq!(
        store.diff_area.as_ref().map(|diff| diff.offset),
        Some(DIFF_AREA_OFFSET as u64)
    );
    assert_eq!(store.shadow_copies.len(), 1);
    assert_eq!(store.shadow_copies[0].id, Guid::from_bytes(COPY_GUID));
    assert!(store.warnings.is_empty(), "{:?}", store.warnings);

    // A header that does not fit.
    assert!(matches!(
        VssStore::parse(&image[..STORE_OFFSET + 0x100], STORE_OFFSET),
        Err(VssParseError::Truncated { .. })
    ));
    // Wrong signature.
    let mut bad = image.clone();
    bad[STORE_OFFSET] = b'x';
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadMagic {
            offset: STORE_OFFSET
        })
    );
    // Wrong record type.
    let mut bad = image.clone();
    put_u32(&mut bad, STORE_OFFSET + 4, 2);
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_STORE,
            found: 2,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    bad[STORE_OFFSET + 3] = 3;
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 2,
        })
    );
    // Implausible header size.
    let mut bad = image.clone();
    put_u32(&mut bad, STORE_OFFSET + 8, 0x10);
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadHeaderSize { size: 0x10 })
    );
    // Nil store GUID.
    let mut bad = image.clone();
    bad[STORE_OFFSET + 16..STORE_OFFSET + 32].fill(0);
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::NilGuid)
    );
}

#[test]
fn store_parse_keeps_going_past_catalog_problems() {
    // A catalog offset outside the image.
    let mut image = build_image();
    put_u64(&mut image, STORE_OFFSET + 64, u64::MAX);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("the header is fine");
    assert!(store.catalog_entries.is_empty());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("outside the image")),
        "{:?}",
        store.warnings
    );
    assert!(store.shadow_copies.is_empty());

    // The catalog names a diff area that is not there.
    let mut image = build_image();
    put_u64(&mut image, CATALOG_OFFSET + 2 * 0x100 + 64, 0x1F000);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    assert!(store.diff_area.is_none());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("diff area")),
        "{:?}",
        store.warnings
    );

    // A truncated catalog keeps the complete entry and warns.
    let mut image = build_image();
    put_u64(&mut image, STORE_OFFSET + 72, 0x180);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    assert_eq!(store.catalog_entries.len(), 1);
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("runs past the catalog")),
        "{:?}",
        store.warnings
    );
}

#[test]
fn caps_catalog_entry_count() {
    let mut image = build_image();
    put_u64(&mut image, STORE_OFFSET + 72, 0x3000);
    let mut offset = CATALOG_OFFSET;
    for _ in 0..1025 {
        put_u32(&mut image, offset, 0x99);
        put_u32(&mut image, offset + 4, 8);
        offset += 8;
    }
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    assert_eq!(store.catalog_entries.len(), 1024);
    assert!(
        store
            .catalog_entries
            .iter()
            .all(|entry| entry.entry_type == 0x99)
    );
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("limit")),
        "{:?}",
        store.warnings
    );
}

#[test]
fn reads_blocks_with_the_shadow_reader() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let stored = [
        (1u64, vec![0xAAu8; BLOCK_SIZE]),
        (2, vec![0xBB; BLOCK_SIZE]),
        (5, vec![0xCC; BLOCK_SIZE]),
    ];
    let stored_refs: Vec<(u64, &[u8])> = stored
        .iter()
        .map(|(block, data)| (*block, data.as_slice()))
        .collect();
    let expected = expected_volume(&pattern(ORIGINAL_LENGTH as usize), &stored_refs);

    let mut reader = ShadowReader::new(&image, copy);
    assert_eq!(reader.len(), ORIGINAL_LENGTH);
    assert!(!reader.is_empty());
    assert_eq!(reader.position(), 0);
    assert_eq!(reader.copy().id, copy.id);

    // read_at does not move the position.
    let mut block = [0u8; BLOCK_SIZE];
    assert_eq!(
        reader.read_at(BLOCK_SIZE as u64, &mut block).expect("read"),
        BLOCK_SIZE
    );
    assert_eq!(block, [0xAA; BLOCK_SIZE]);
    assert_eq!(reader.position(), 0);
    assert_eq!(reader.read_at(ORIGINAL_LENGTH, &mut []).expect("eof"), 0);
    assert!(matches!(
        reader.read_at(ORIGINAL_LENGTH + 1, &mut block),
        Err(VssError::OutOfRange { .. })
    ));

    // Read walks the whole logical volume.
    let mut data = vec![0u8; ORIGINAL_LENGTH as usize];
    reader.read_exact(&mut data).expect("read the whole volume");
    assert_eq!(data, expected);
    assert_eq!(reader.position(), ORIGINAL_LENGTH);
    assert_eq!(reader.read(&mut block).expect("eof"), 0);

    // Seek across a stored-block boundary: the tail of block 1 and the head
    // of block 2.
    assert_eq!(
        reader
            .seek(SeekFrom::Start((2 * BLOCK_SIZE - 4) as u64))
            .expect("seek"),
        (2 * BLOCK_SIZE - 4) as u64
    );
    let mut head = [0u8; 8];
    reader.read_exact(&mut head).expect("read");
    assert_eq!(&head[..4], &[0xAA; 4]);
    assert_eq!(&head[4..], &[0xBB; 4]);

    // Relative and end-relative seeks.
    assert_eq!(
        reader.seek(SeekFrom::Current(-4)).expect("seek"),
        (2 * BLOCK_SIZE) as u64
    );
    assert_eq!(
        reader
            .seek(SeekFrom::End(-(BLOCK_SIZE as i64)))
            .expect("seek"),
        ORIGINAL_LENGTH - BLOCK_SIZE as u64
    );
    // Seeks outside the volume are refused.
    assert!(reader.seek(SeekFrom::End(1)).is_err());
    assert!(reader.seek(SeekFrom::Start(ORIGINAL_LENGTH + 1)).is_err());
    assert!(
        reader
            .seek(SeekFrom::Current(-(ORIGINAL_LENGTH as i64) - 1))
            .is_err()
    );
}

#[test]
fn reads_individual_blocks() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let mut buffer = [0u8; BLOCK_SIZE];
    assert_eq!(
        copy.read_block(&image, 1, &mut buffer).expect("stored"),
        BLOCK_SIZE
    );
    assert_eq!(buffer, [0xAA; BLOCK_SIZE]);
    assert_eq!(
        copy.read_block(&image, 0, &mut buffer).expect("original"),
        BLOCK_SIZE
    );
    assert_eq!(&buffer[..], &pattern(BLOCK_SIZE)[..]);
    // A short buffer gets a short read.
    let mut short = [0u8; 8];
    assert_eq!(copy.read_block(&image, 1, &mut short).expect("short"), 8);
    assert_eq!(short, [0xAA; 8]);
    // The last block is short when the volume is not a block multiple.
    let mut partial = copy.clone();
    partial.original_length -= 1;
    assert_eq!(
        partial
            .read_block(&image, partial.block_count() - 1, &mut buffer)
            .expect("partial"),
        BLOCK_SIZE - 1
    );
    // Past the end and overflowing blocks.
    assert!(matches!(
        copy.read_block(&image, copy.block_count(), &mut buffer),
        Err(VssError::OutOfRange { .. })
    ));
    assert!(matches!(
        copy.read_block(&image, u64::MAX, &mut buffer),
        Err(VssError::BlockOverflow { .. })
    ));
    let mut bare = copy.clone();
    bare.block_size = 0;
    assert_eq!(
        bare.read_block(&image, 0, &mut buffer),
        Err(VssError::NoDiffArea)
    );
}

#[test]
fn reader_reports_missing_backing() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    // The original data is cut off; stored blocks are still readable.
    let truncated = &image[..ORIGINAL_OFFSET];
    let mut reader = ShadowReader::new(truncated, copy);
    let mut block = [0u8; BLOCK_SIZE];
    assert_eq!(
        reader
            .read_at(BLOCK_SIZE as u64, &mut block)
            .expect("stored"),
        BLOCK_SIZE
    );
    assert_eq!(block, [0xAA; BLOCK_SIZE]);
    let error = reader
        .read_at(0, &mut block)
        .expect_err("the original block is missing");
    assert!(
        matches!(error, VssError::MissingBackingRange { .. }),
        "{error:?}"
    );
    let error = reader.read(&mut block).expect_err("io error");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn reader_without_a_diff_area_reads_the_original_range() {
    let image = build_image();
    let vss = scan(&image);
    let mut bare = vss.shadow_copies()[0].clone();
    bare.block_size = 0;

    let mut reader = ShadowReader::new(&image, &bare);
    let mut data = vec![0u8; ORIGINAL_LENGTH as usize];
    reader.read_exact(&mut data).expect("read original volume");
    assert_eq!(data, pattern(ORIGINAL_LENGTH as usize));
    assert_eq!(reader.read_at(ORIGINAL_LENGTH, &mut []).unwrap(), 0);
    assert!(matches!(
        reader.read_at(ORIGINAL_LENGTH + 1, &mut [0u8; 4]),
        Err(VssError::OutOfRange { .. })
    ));

    let mut head = [0u8; 16];
    assert_eq!(vss.read_shadow(&image, &bare, 0x100, &mut head), Some(16));
    let expected_head = &pattern(0x100 + 16)[0x100..];
    assert_eq!(head, expected_head);
    assert_eq!(
        vss.read_shadow(&image, &bare, ORIGINAL_LENGTH + 1, &mut head),
        None
    );
    // The original range lies past the image: the typed read names the gap.
    let truncated = &image[..ORIGINAL_OFFSET];
    let cut_reader = ShadowReader::new(truncated, &bare);
    assert!(matches!(
        cut_reader.read_at(0, &mut head),
        Err(VssError::MissingBackingRange { .. })
    ));
    assert_eq!(vss.read_shadow(truncated, &bare, 0, &mut head), None);
}

#[test]
fn hostile_records_never_panic() {
    let image = build_image();
    for base in [
        STORE_OFFSET,
        VOLUME_OFFSET,
        DIFF_AREA_OFFSET,
        CATALOG_OFFSET,
    ] {
        for byte in [0usize, 3, 4, 8, 12, 16, 24, 32, 40, 64, 72] {
            let mut corrupt = image.clone();
            corrupt[base + byte] ^= 0xFF;
            let _ = VssStore::parse(&corrupt, STORE_OFFSET);
            let _ = VolumeInfo::parse(&corrupt, VOLUME_OFFSET);
            let _ = DiffArea::parse(&corrupt, DIFF_AREA_OFFSET);
            let _ = BlockBitmap::parse(&corrupt, BITMAP_OFFSET as u64, 1);
            let _ = Vss::scan(&corrupt, SECTOR);
        }
    }
    // Every prefix of the records is rejected or salvaged without a panic.
    for length in 0..=STORE_OFFSET + 0x300 {
        let prefix = &image[..length];
        let _ = VssStore::parse(prefix, STORE_OFFSET.min(length));
        let _ = VolumeInfo::parse(prefix, VOLUME_OFFSET.min(length));
        let _ = DiffArea::parse(prefix, DIFF_AREA_OFFSET.min(length));
        let _ = BlockBitmap::parse(prefix, 0, length as u64);
        let _ = Vss::scan(prefix, SECTOR);
    }
}

// --- File-level extraction from a shadow copy ---

#[test]
fn lists_files_of_a_shadow_copy() {
    let snapshot = ntfs_tree_image(&[("b.txt", b"beta"), ("a.txt", b"alpha")]);
    let shadow = shadow_filesystem(&snapshot);
    assert_eq!(shadow.len(), ORIGINAL_LENGTH as usize);
    assert!(!shadow.is_empty());
    assert_eq!(&shadow.data()[..snapshot.len()], &snapshot[..]);
    assert_eq!(shadow.volume_info().bytes_per_sector, NTFS_SECTOR as u16);
    assert_eq!(shadow.volume_info().cluster_size, NTFS_CLUSTER as u64);
    assert_eq!(shadow.limits(), ShadowLimits::default());

    let files = shadow.list_files().expect("files");
    assert_eq!(
        files,
        vec![
            ShadowFile {
                path: "/a.txt".into(),
                size: 5,
            },
            ShadowFile {
                path: "/b.txt".into(),
                size: 4,
            },
        ]
    );
}

#[test]
fn extracts_files_from_a_shadow_copy() {
    let snapshot = ntfs_tree_image(&[("hello.txt", b"Hello"), ("other.bin", b"data")]);
    let shadow = shadow_filesystem(&snapshot);

    assert_eq!(shadow.extract_file("/hello.txt").expect("file"), b"Hello");
    // NTFS path matching: optional leading slash, either separator, any case.
    assert_eq!(shadow.extract_file("hello.txt").expect("file"), b"Hello");
    assert_eq!(shadow.extract_file(r"\HELLO.TXT").expect("file"), b"Hello");
    assert_eq!(
        shadow
            .extract_file("/")
            .expect_err("the root is a directory"),
        VssError::NotAFile { path: "/".into() }
    );
    assert!(matches!(
        shadow.extract_file("/missing.txt"),
        Err(VssError::FileNotFound { .. })
    ));
}

#[test]
fn compares_a_live_volume_with_a_snapshot() {
    let current = ntfs_tree_image(&[
        ("same.txt", b"same"),
        ("changed.txt", b"new"),
        ("added.txt", b"hi"),
    ]);
    let snapshot = ntfs_tree_image(&[
        ("same.txt", b"same"),
        ("changed.txt", b"old"),
        ("removed.txt", b"bye"),
    ]);
    let shadow = shadow_filesystem(&snapshot);

    assert_eq!(
        changed_since(&current, &shadow, "/same.txt"),
        Ok(FileChange::Unchanged)
    );
    // Same size, different contents.
    assert_eq!(
        changed_since(&current, &shadow, "/changed.txt"),
        Ok(FileChange::Modified)
    );
    // In the live volume only: added since the snapshot was taken.
    assert_eq!(
        changed_since(&current, &shadow, "/added.txt"),
        Ok(FileChange::Added)
    );
    // In the snapshot only: removed since it was taken.
    assert_eq!(
        changed_since(&current, &shadow, "/removed.txt"),
        Ok(FileChange::Removed)
    );
    assert!(matches!(
        changed_since(&current, &shadow, "/nope.txt"),
        Err(VssError::FileNotFound { .. })
    ));
    assert_eq!(
        changed_since(&current, &shadow, "/").expect_err("the root is a directory"),
        VssError::NotAFile { path: "/".into() }
    );

    // A different size is a change without reading the contents.
    let sized = ntfs_tree_image(&[("sized.txt", b"longer")]);
    let snapshot = ntfs_tree_image(&[("sized.txt", b"x")]);
    let shadow = shadow_filesystem(&snapshot);
    assert_eq!(
        changed_since(&sized, &shadow, "/sized.txt"),
        Ok(FileChange::Modified)
    );
}

#[test]
fn diffs_a_base_image_against_a_snapshot() {
    let base = ntfs_tree_image(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"old"),
        ("gone.txt", b"bye"),
    ]);
    let snapshot = ntfs_tree_image(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"newer"),
        ("new.txt", b"hi"),
    ]);
    let shadow = shadow_filesystem(&snapshot);

    assert_eq!(
        diff(&base, &shadow).expect("diff"),
        vec![
            DiffEntry {
                path: "/change.txt".into(),
                kind: DiffKind::Changed,
                base_size: Some(3),
                snapshot_size: Some(5),
            },
            DiffEntry {
                path: "/gone.txt".into(),
                kind: DiffKind::Deleted,
                base_size: Some(3),
                snapshot_size: None,
            },
            DiffEntry {
                path: "/new.txt".into(),
                kind: DiffKind::Added,
                base_size: None,
                snapshot_size: Some(2),
            },
        ]
    );

    // Same size, different contents: still a change.
    let base = ntfs_tree_image(&[("same.txt", b"abc")]);
    let snapshot = ntfs_tree_image(&[("same.txt", b"xyz")]);
    let shadow = shadow_filesystem(&snapshot);
    assert_eq!(
        diff(&base, &shadow).expect("diff"),
        vec![DiffEntry {
            path: "/same.txt".into(),
            kind: DiffKind::Changed,
            base_size: Some(3),
            snapshot_size: Some(3),
        }]
    );
}

#[test]
fn file_limits_are_enforced() {
    let snapshot = ntfs_tree_image(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);

    let limits = ShadowLimits {
        max_files: 1,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(
        shadow.list_files(),
        Err(VssError::FileLimitExceeded { count: 2, limit: 1 })
    );

    let limits = ShadowLimits {
        max_file_bytes: 4,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(
        shadow.extract_file("/a.txt"),
        Err(VssError::FileTooLarge {
            path: "/a.txt".into(),
            length: 5,
            limit: 4,
        })
    );
    assert_eq!(shadow.extract_file("/b.txt").expect("fits"), b"beta");

    // Zero fields fall back to the defaults.
    let shadow = shadow_filesystem_with_limits(
        &snapshot,
        ShadowLimits {
            max_files: 0,
            max_total_bytes: 0,
            max_file_bytes: 0,
        },
    );
    assert_eq!(shadow.limits(), ShadowLimits::default());
    assert_eq!(shadow.list_files().expect("files").len(), 2);
}

#[test]
fn comparison_budgets_are_enforced() {
    // Comparing two 4-byte files reads 8 bytes in total.
    let current = ntfs_tree_image(&[("a.txt", b"aaaa")]);
    let snapshot = ntfs_tree_image(&[("a.txt", b"bbbb")]);
    let limits = ShadowLimits {
        max_total_bytes: 5,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(
        changed_since(&current, &shadow, "/a.txt"),
        Err(VssError::TotalLimitExceeded {
            length: 8,
            limit: 5,
        })
    );

    // The union of both sides is bounded by the file cap.
    let base = ntfs_tree_image(&[("a.txt", b"a"), ("b.txt", b"b")]);
    let snapshot = ntfs_tree_image(&[("c.txt", b"c"), ("d.txt", b"d")]);
    let limits = ShadowLimits {
        max_files: 3,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(
        diff(&base, &shadow),
        Err(VssError::FileLimitExceeded { count: 4, limit: 3 })
    );
}

#[test]
fn shadow_filesystem_reports_typed_open_errors() {
    // Not NTFS: the original volume is all zeros.
    let image = build_image_from_original(&[], &[]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert!(matches!(
        ShadowFilesystem::open(&image, copy, 0),
        Err(VssError::Ntfs(_))
    ));

    // The materialization limit applies before the filesystem is parsed.
    let snapshot = ntfs_tree_image(&[("a.txt", b"a")]);
    let image = build_image_from_original(&snapshot, &[]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert_eq!(
        ShadowFilesystem::open(&image, copy, 0x1000).map(|_| ()),
        Err(VssError::LimitExceeded {
            length: ORIGINAL_LENGTH,
            limit: 0x1000,
        })
    );

    // Missing backing data is a typed error, not a panic.
    let truncated = &image[..ORIGINAL_OFFSET];
    assert!(matches!(
        ShadowFilesystem::open(truncated, copy, 0),
        Err(VssError::MissingBackingRange { .. })
    ));
}

#[test]
fn opens_a_copy_without_a_diff_area() {
    let snapshot = ntfs_tree_image(&[("a.txt", b"alpha")]);
    let image = build_image_from_original(&snapshot, &[]);
    let vss = scan(&image);
    // The reader has no block size to map without a diff area; the original
    // volume range is still readable.
    let mut copy = vss.shadow_copies()[0].clone();
    copy.block_size = 0;
    copy.mappings.clear();
    copy.bitmap.clear();

    let shadow = ShadowFilesystem::open(&image, &copy, 0).expect("open without a diff area");
    assert_eq!(shadow.extract_file("/a.txt").expect("file"), b"alpha");
}

#[test]
fn extreme_limits_do_not_panic() {
    let snapshot = ntfs_tree_image(&[("a.txt", b"alpha")]);
    let limits = ShadowLimits {
        max_files: usize::MAX,
        max_total_bytes: u64::MAX,
        max_file_bytes: u64::MAX,
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(shadow.list_files().expect("files").len(), 1);
    assert_eq!(shadow.extract_file("/a.txt").expect("file"), b"alpha");

    // Garbage on either side is a typed error, never a panic.
    assert!(matches!(
        changed_since(&[], &shadow, "/a.txt"),
        Err(VssError::Ntfs(_))
    ));
    assert!(matches!(diff(&[0u8; 128], &shadow), Err(VssError::Ntfs(_))));
}

// --- Sector-addressed reads of a shadow copy ---

#[test]
fn sector_source_overlays_changed_blocks() {
    let image = build_image();
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let mut source = copy.sector_source(&image, SECTOR as u32);
    assert_eq!(source.sector_size(), SECTOR as u32);
    assert_eq!(source.len(), ORIGINAL_LENGTH);
    assert!(!source.is_empty());
    assert_eq!(source.sector_count(), ORIGINAL_LENGTH / SECTOR as u64);
    assert_eq!(source.position(), 0);
    assert_eq!(source.copy().id, copy.id);
    assert!(format!("{source:?}").contains("ShadowSectorSource"));

    // Block 1, stored as diff block 0, overlays the original.
    let mut sector = vec![0u8; SECTOR];
    assert_eq!(source.read_sector(8, &mut sector).expect("sector"), SECTOR);
    assert!(sector.iter().all(|byte| *byte == 0xAA));

    // An unaligned read across a block boundary: the tail of block 0 comes
    // from the original and the head of block 1 from the diff area.
    let offset = BLOCK_SIZE as u64 - 4;
    let mut crossing = [0u8; 16];
    assert_eq!(source.read_at(offset, &mut crossing).expect("read"), 16);
    for (index, byte) in crossing[..4].iter().enumerate() {
        assert_eq!(*byte, ((offset as usize + index) % 251) as u8);
    }
    assert_eq!(&crossing[4..], &[0xAA; 12]);

    // Reads stop at the end of the volume.
    let mut tail = [0u8; 16];
    assert_eq!(
        source
            .read_at(ORIGINAL_LENGTH - 4, &mut tail)
            .expect("short"),
        4
    );
    assert_eq!(source.read_at(ORIGINAL_LENGTH, &mut tail).expect("eof"), 0);
    assert_eq!(
        source
            .read_at(ORIGINAL_LENGTH + 100, &mut tail)
            .expect("past"),
        0
    );

    // The standard Read/Seek view walks the same bytes.
    let mut source = copy.sector_source(&image, SECTOR as u32);
    let mut head = [0u8; 8];
    source.read_exact(&mut head).expect("read");
    assert_eq!(head, [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(source.position(), 8);
    assert_eq!(
        source
            .seek(SeekFrom::Start(BLOCK_SIZE as u64 + 8))
            .expect("seek"),
        BLOCK_SIZE as u64 + 8
    );
    let mut stored = [0u8; 4];
    source.read_exact(&mut stored).expect("read");
    assert_eq!(stored, [0xAA; 4]);
    assert!(source.seek(SeekFrom::Start(ORIGINAL_LENGTH + 1)).is_err());

    // An implausible sector size falls back to 512.
    assert_eq!(copy.sector_source(&image, 0).sector_size(), SECTOR as u32);
}

#[test]
fn suppresses_stored_blocks_identical_to_the_backing() {
    let original = pattern(ORIGINAL_LENGTH as usize);

    // A stored block whose bytes equal the backing block is suppressed.
    let unchanged = original[BLOCK_SIZE..2 * BLOCK_SIZE].to_vec();
    let image = build_image_from_original(&original, &[(1, &unchanged)]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert_eq!(copy.stored_for(1), Some(0));
    assert_eq!(copy.distinct_stored_for(&image, 1), None);
    // A block with no mapping stays unstored.
    assert_eq!(copy.distinct_stored_for(&image, 2), None);

    let mut source = copy.sector_source(&image, SECTOR as u32);
    let mut buffer = vec![0u8; BLOCK_SIZE];
    assert_eq!(
        source
            .read_at(BLOCK_SIZE as u64, &mut buffer)
            .expect("read"),
        BLOCK_SIZE
    );
    assert_eq!(buffer, original[BLOCK_SIZE..2 * BLOCK_SIZE]);
    // Suppression does not change the materialized bytes.
    let expected = expected_volume(&original, &[(1, &unchanged)]);
    assert_eq!(
        vss.materialize(&image, copy, 0).expect("materialize"),
        expected
    );

    // A stored block that differs from the backing is kept.
    let changed = vec![0xEEu8; BLOCK_SIZE];
    let image = build_image_from_original(&original, &[(1, &changed)]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert_eq!(copy.stored_for(1), Some(0));
    assert_eq!(copy.distinct_stored_for(&image, 1), Some(0));
    let mut source = copy.sector_source(&image, SECTOR as u32);
    let mut buffer = vec![0u8; BLOCK_SIZE];
    assert_eq!(
        source
            .read_at(BLOCK_SIZE as u64, &mut buffer)
            .expect("read"),
        BLOCK_SIZE
    );
    assert_eq!(buffer, changed);
}

fn probe_sector_source(copy: &ShadowCopy, image: &[u8]) {
    let _ = copy.distinct_stored_for(image, 0);
    let _ = copy.distinct_stored_for(image, 1);
    let _ = copy.distinct_stored_for(image, u64::MAX);
    let mut source = copy.sector_source(image, SECTOR as u32);
    let mut buffer = [0u8; 64];
    let _ = source.read_at(0, &mut buffer);
    let _ = source.read_at(BLOCK_SIZE as u64, &mut buffer);
    let _ = source.read_at(ORIGINAL_LENGTH - 1, &mut buffer);
    let _ = source.read_at(u64::MAX - 1, &mut buffer);
    let _ = source.read_sector(u64::MAX, &mut buffer);
    let _ = source.seek(SeekFrom::Start(u64::MAX));
    let _ = source.seek(SeekFrom::End(-8));
    let _ = source.read(&mut buffer);
}

#[test]
fn hostile_bitmaps_and_backing_never_panic() {
    let image = build_image();
    for base in [DIFF_AREA_OFFSET, BITMAP_OFFSET, MAPPING_OFFSET, BLOCK_DATA] {
        for byte in [0usize, 1, 3, 8, 16, 24, 32] {
            let mut corrupt = image.clone();
            corrupt[base + byte] ^= 0xFF;
            let vss = scan(&corrupt);
            for copy in vss.shadow_copies() {
                probe_sector_source(copy, &corrupt);
            }
        }
    }
    // Every truncation of the image, the backing data included.
    for length in (0..=ORIGINAL_OFFSET).step_by(1024) {
        let prefix = &image[..length];
        let vss = scan(prefix);
        for copy in vss.shadow_copies() {
            probe_sector_source(copy, prefix);
        }
    }
}

// --- Multi-store images, diff chains, deleted recovery and snapshot diffs ---
//
// Each store lives in its own window: the store header at the window start,
// the volume record one sector in, the catalog 0x400 in, the diff area at
// 0x2000 and the original volume at 0x10000. `misalign` shifts a whole window
// off the scan's sector grid, so only a catalog reference can find it.

const MULTI_BASE: usize = 0x2000;
const MULTI_STRIDE: usize = 0x20000;
const MULTI_VOLUME: usize = 0x200;
const MULTI_CATALOG: usize = 0x400;
const MULTI_DIFF: usize = 0x2000;
const MULTI_ORIGINAL: usize = 0x10000;

const SNAPSHOT_STORE: usize = 0;
const SNAPSHOT_STORE_NAME: usize = 1;
const SNAPSHOT_COPY: usize = 2;
const SNAPSHOT_COPY_NAME: usize = 3;
const SNAPSHOT_VOLUME: usize = 4;
const SNAPSHOT_VOLUME_NAME: usize = 5;
const SNAPSHOT_SET: usize = 6;
const SNAPSHOT_DIFF: usize = 7;
const SNAPSHOT_DIFF_NAME: usize = 8;
const SNAPSHOT_KINDS: usize = 9;

/// A distinct GUID for each store and role.
fn snapshot_guid(index: usize, kind: usize) -> [u8; 16] {
    guid(0x10u8.wrapping_add((index * SNAPSHOT_KINDS + kind) as u8))
}

/// One store of a multi-store image.
#[derive(Clone)]
struct SnapshotSpec {
    machine: &'static str,
    creation: u64,
    /// The snapshot this copy's diff chain builds on.
    previous: [u8; 16],
    /// A store offset written into this store's catalog entry.
    store_reference: u64,
    /// Stored blocks of the diff area: original block, block bytes.
    stored: Vec<(u64, Vec<u8>)>,
    /// Bytes of the original volume; the rest of its range stays zero.
    original: Vec<u8>,
    /// Shifts the whole window off the sector grid.
    misalign: usize,
}

fn snapshot_spec(original: Vec<u8>) -> SnapshotSpec {
    SnapshotSpec {
        machine: "TEST-MACHINE",
        creation: COPY_CREATION,
        previous: [0u8; 16],
        store_reference: 0,
        stored: Vec::new(),
        original,
        misalign: 0,
    }
}

/// Where one store of a built multi-store image ended up.
struct SnapshotRef {
    store_offset: usize,
    store_id: Guid,
    copy_id: Guid,
    volume_id: Guid,
}

/// Build an image with one VSS store per spec, each with its own volume
/// record, catalog, diff area and original volume range.
fn build_snapshots(specs: &[SnapshotSpec]) -> (Vec<u8>, Vec<SnapshotRef>) {
    assert!(!specs.is_empty());
    let mut image = vec![0u8; MULTI_BASE + specs.len() * MULTI_STRIDE];
    let mut refs = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let base = MULTI_BASE + index * MULTI_STRIDE + spec.misalign;
        let store_guid = snapshot_guid(index, SNAPSHOT_STORE);
        let store_name = snapshot_guid(index, SNAPSHOT_STORE_NAME);
        let copy_guid = snapshot_guid(index, SNAPSHOT_COPY);
        let copy_name = snapshot_guid(index, SNAPSHOT_COPY_NAME);
        let volume_guid = snapshot_guid(index, SNAPSHOT_VOLUME);
        let volume_name = snapshot_guid(index, SNAPSHOT_VOLUME_NAME);
        let set_guid = snapshot_guid(index, SNAPSHOT_SET);

        let original_start = base + MULTI_ORIGINAL;
        let length = spec.original.len().min(ORIGINAL_LENGTH as usize);
        image[original_start..original_start + length].copy_from_slice(&spec.original[..length]);

        // Store header, with the originating machine after its fixed fields.
        let store = base;
        image[store..store + 3].copy_from_slice(b"vss");
        image[store + 3] = 1;
        put_u32(&mut image, store + 4, RECORD_STORE);
        put_u32(&mut image, store + 8, 0x200);
        put_u32(&mut image, store + 12, 1);
        put_guid(&mut image, store + 16, store_guid);
        put_u64(&mut image, store + 32, spec.creation);
        put_guid(&mut image, store + 40, set_guid);
        put_u32(&mut image, store + 56, 3);
        put_u64(&mut image, store + 64, MULTI_CATALOG as u64);
        put_u64(&mut image, store + 72, (3 * 0x100) as u64);
        put_guid(&mut image, store + 80, store_name);
        put_utf16z(&mut image, store + 0x100, spec.machine);

        // The volume record follows the store header.
        let volume = base + MULTI_VOLUME;
        image[volume..volume + 4].copy_from_slice(b"SIVI");
        put_u32(&mut image, volume + 4, RECORD_VOLUME);
        put_u32(&mut image, volume + 8, 1);
        put_u32(&mut image, volume + 12, 1);
        put_u32(&mut image, volume + 16, SECTOR as u32);
        put_u64(&mut image, volume + 24, spec.creation);
        put_guid(&mut image, volume + 32, copy_guid);
        put_guid(&mut image, volume + 48, volume_guid);
        put_utf16z(&mut image, volume + 64, VOLUME_NAME);

        // Catalog: the original volume, the shadow copy and its diff area.
        let catalog = base + MULTI_CATALOG;
        catalog_entry(&mut image, catalog, ENTRY_VOLUME, volume_guid, volume_name);
        put_u64(&mut image, catalog + 40, original_start as u64);
        put_u64(&mut image, catalog + 48, ORIGINAL_LENGTH);
        put_u64(&mut image, catalog + 56, FILE_REFERENCE);
        put_utf16z(&mut image, catalog + 88, VOLUME_NAME);

        let copy = catalog + 0x100;
        catalog_entry(&mut image, copy, ENTRY_STORE, copy_guid, copy_name);
        put_u64(&mut image, copy + 80, spec.creation);
        put_guid(&mut image, copy + 88, spec.previous);
        put_u64(&mut image, copy + 104, spec.store_reference);

        let diff_entry = catalog + 0x200;
        catalog_entry(
            &mut image,
            diff_entry,
            ENTRY_DIFF_AREA,
            snapshot_guid(index, SNAPSHOT_DIFF),
            snapshot_guid(index, SNAPSHOT_DIFF_NAME),
        );
        put_u64(&mut image, diff_entry + 64, (base + MULTI_DIFF) as u64);
        put_u64(&mut image, diff_entry + 72, 0x4000);

        let stored: Vec<(u64, &[u8])> = spec
            .stored
            .iter()
            .map(|(block, data)| (*block, data.as_slice()))
            .collect();
        write_diff_area(&mut image, base + MULTI_DIFF, &stored);

        refs.push(SnapshotRef {
            store_offset: base,
            store_id: Guid::from_bytes(store_guid),
            copy_id: Guid::from_bytes(copy_guid),
            volume_id: Guid::from_bytes(volume_guid),
        });
    }
    (image, refs)
}

fn copy_refs(copies: &[ShadowCopy]) -> Vec<&ShadowCopy> {
    copies.iter().collect()
}

#[test]
fn scans_multiple_stores() {
    let mut first = snapshot_spec(Vec::new());
    first.machine = "ALPHA";
    first.creation = 133_485_000_000_000_000;
    let mut second = snapshot_spec(Vec::new());
    second.machine = "BETA";
    second.creation = 133_485_222_000_000_000;
    let (image, refs) = build_snapshots(&[first, second]);
    let vss = scan(&image);

    assert_eq!(vss.stores().len(), 2);
    assert!(vss.warnings().is_empty(), "{:?}", vss.warnings());
    assert_eq!(vss.machines(), vec!["ALPHA", "BETA"]);

    let copies = vss.shadow_copies();
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[0].id, refs[0].copy_id);
    assert_eq!(copies[1].id, refs[1].copy_id);
    assert_eq!(copies[0].machine, "ALPHA");
    assert_eq!(copies[1].machine, "BETA");
    assert_eq!(copies[0].creation_time, 133_485_000_000_000_000);
    assert_eq!(copies[1].creation_time, 133_485_222_000_000_000);
    assert!(copies[0].creation_time_unix() < copies[1].creation_time_unix());

    for (store, reference) in vss.stores().iter().zip(&refs) {
        assert_eq!(store.guid, reference.store_id);
        assert_eq!(store.offset, reference.store_offset as u64);
        assert_eq!(store.shadow_copies.len(), 1);
        assert_eq!(store.shadow_copies[0].volume_id, reference.volume_id);
        assert!(store.volume.is_some());
        assert!(store.diff_area.is_some());
        assert!(vss.store_by_guid(reference.store_id).is_some());
        assert!(vss.shadow_copy_by_id(reference.copy_id).is_some());
    }
    assert!(vss.store_by_guid(Guid::from_bytes(guid(0xEE))).is_none());
    assert!(
        vss.shadow_copy_by_id(Guid::from_bytes(guid(0xEF)))
            .is_none()
    );
}

#[test]
fn follows_store_offsets_from_the_catalog() {
    let mut front = snapshot_spec(Vec::new());
    let mut hidden = snapshot_spec(Vec::new());
    hidden.machine = "HIDDEN";
    hidden.misalign = 0x10;
    let hidden_offset = MULTI_BASE + MULTI_STRIDE + hidden.misalign;
    front.store_reference = hidden_offset as u64;
    let (image, refs) = build_snapshots(&[front.clone(), hidden.clone()]);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 2);
    assert_eq!(vss.stores()[1].offset, hidden_offset as u64);
    assert_eq!(vss.stores()[1].machine, "HIDDEN");
    assert_eq!(vss.stores()[1].shadow_copies.len(), 1);
    assert_eq!(vss.stores()[1].shadow_copies[0].id, refs[1].copy_id);

    // Without the catalog reference the misaligned store is invisible.
    let reference = MULTI_BASE + MULTI_CATALOG + 0x100 + 104;
    let mut unreferenced = image.clone();
    unreferenced[reference..reference + 8].fill(0);
    assert_eq!(scan(&unreferenced).stores().len(), 1);

    // A reference to nothing is a warning, not a store.
    let mut broken = image.clone();
    put_u64(&mut broken, reference, 0x1F000);
    let vss = scan(&broken);
    assert_eq!(vss.stores().len(), 1);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("catalog store offset")),
        "{:?}",
        vss.warnings()
    );

    // Self and mutual references terminate: nothing is parsed twice.
    let mut looping = image.clone();
    let back = MULTI_BASE + MULTI_STRIDE + MULTI_CATALOG + 0x100 + 104;
    put_u64(&mut looping, back, MULTI_BASE as u64);
    assert_eq!(scan(&looping).stores().len(), 2);
    put_u64(&mut looping, reference, MULTI_BASE as u64);
    assert_eq!(scan(&looping).stores().len(), 1);
}

#[test]
fn caps_the_store_count() {
    let specs: Vec<SnapshotSpec> = (0..65).map(|_| snapshot_spec(Vec::new())).collect();
    let (image, _) = build_snapshots(&specs);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 64);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("store limit")),
        "{:?}",
        vss.warnings()
    );
}

fn chain_specs() -> (Vec<SnapshotSpec>, [Guid; 3]) {
    let original = pattern(ORIGINAL_LENGTH as usize);
    let mut first = snapshot_spec(original.clone());
    first.stored = vec![(2, vec![0x11; BLOCK_SIZE])];
    let mut second = snapshot_spec(original.clone());
    second.stored = vec![(2, vec![0x22; BLOCK_SIZE]), (3, vec![0x23; BLOCK_SIZE])];
    second.previous = snapshot_guid(0, SNAPSHOT_COPY);
    let mut third = snapshot_spec(original);
    third.stored = vec![(3, vec![0x33; BLOCK_SIZE])];
    third.previous = snapshot_guid(1, SNAPSHOT_COPY);
    let ids = [
        Guid::from_bytes(snapshot_guid(0, SNAPSHOT_COPY)),
        Guid::from_bytes(snapshot_guid(1, SNAPSHOT_COPY)),
        Guid::from_bytes(snapshot_guid(2, SNAPSHOT_COPY)),
    ];
    (vec![first, second, third], ids)
}

#[test]
fn resolves_and_layers_a_diff_chain() {
    let (specs, ids) = chain_specs();
    let (image, _) = build_snapshots(&specs);
    let vss = scan(&image);
    let head = vss.shadow_copy_by_id(ids[2]).expect("head");

    let chain = vss.shadow_chain(head).expect("chain");
    assert_eq!(chain.len(), 3);
    assert!(!chain.is_empty());
    let chain_ids: Vec<Guid> = chain.copies().iter().map(|copy| copy.id).collect();
    assert_eq!(chain_ids, ids.to_vec());
    assert_eq!(chain.base().map(|copy| copy.id), Some(ids[0]));
    assert_eq!(chain.head().map(|copy| copy.id), Some(ids[2]));
    // The links come from the catalog's previous snapshot ids.
    assert_eq!(
        vss.shadow_copy_by_id(ids[1]).expect("middle").previous,
        ids[0]
    );
    assert_eq!(
        vss.shadow_copy_by_id(ids[0]).expect("old").previous,
        Guid::NIL
    );

    // Block 2 is stored by the two older copies and block 3 by the two newer
    // ones: the newest stored version of each block wins.
    let mut expected = pattern(ORIGINAL_LENGTH as usize);
    expected[2 * BLOCK_SIZE..3 * BLOCK_SIZE].fill(0x22);
    expected[3 * BLOCK_SIZE..4 * BLOCK_SIZE].fill(0x33);
    assert_eq!(chain.materialize(&image, 0).expect("materialize"), expected);
    assert_eq!(
        vss.materialize_chain(&image, head, 0).expect("chain"),
        expected
    );

    // A chain of one is just that copy, oldest stored block included.
    let oldest = vss.shadow_copy_by_id(ids[0]).expect("old");
    let single = vss.shadow_chain(oldest).expect("single");
    assert_eq!(single.len(), 1);
    let mut alone = pattern(ORIGINAL_LENGTH as usize);
    alone[2 * BLOCK_SIZE..3 * BLOCK_SIZE].fill(0x11);
    assert_eq!(single.materialize(&image, 0).expect("materialize"), alone);
}

#[test]
fn chain_errors_are_typed() {
    let (specs, _) = chain_specs();
    let (image, _) = build_snapshots(&specs);
    let vss = scan(&image);
    let copies: Vec<ShadowCopy> = vss.shadow_copies().into_iter().cloned().collect();

    // A head that is not in the copy set.
    let mut stranger = copies[2].clone();
    stranger.id = Guid::from_bytes(guid(0xEE));
    assert!(matches!(
        ShadowChain::resolve(&copy_refs(&copies), &stranger),
        Err(VssError::MissingSnapshot { .. })
    ));

    // A previous id that names no copy.
    let mut missing_copies = copies.clone();
    missing_copies[2].previous = Guid::from_bytes(guid(0xEF));
    assert!(matches!(
        ShadowChain::resolve(&copy_refs(&missing_copies), &missing_copies[2]),
        Err(VssError::MissingSnapshot { .. })
    ));

    // A cycle.
    let mut cyclic = copies.clone();
    cyclic[0].previous = cyclic[2].id;
    assert!(matches!(
        ShadowChain::resolve(&copy_refs(&cyclic), &cyclic[2]),
        Err(VssError::ChainCycle { .. })
    ));

    // More copies than the chain cap.
    let mut many = Vec::new();
    for index in 0..65u8 {
        let mut copy = copies[0].clone();
        copy.id = Guid::from_bytes(guid(0xD0u8.wrapping_add(index)));
        copy.previous = many
            .last()
            .map(|copy: &ShadowCopy| copy.id)
            .unwrap_or(Guid::NIL);
        many.push(copy);
    }
    assert!(matches!(
        ShadowChain::resolve(&copy_refs(&many), &many[64]),
        Err(VssError::ChainTooLong { limit: 64 })
    ));

    // An empty chain has nothing to materialize.
    let empty = ShadowChain::default();
    assert!(empty.is_empty());
    assert_eq!(empty.head(), None);
    assert_eq!(empty.base(), None);
    assert_eq!(empty.materialize(&image, 0), Err(VssError::EmptyChain));

    // An empty copy set cannot resolve a head.
    assert!(matches!(
        ShadowChain::resolve(&[], &copies[0]),
        Err(VssError::MissingSnapshot { .. })
    ));
}

#[test]
fn chain_materialize_bounds_and_backing() {
    let (specs, ids) = chain_specs();
    let (image, _) = build_snapshots(&specs);
    let vss = scan(&image);
    let chain = vss
        .shadow_chain(vss.shadow_copy_by_id(ids[2]).expect("head"))
        .expect("chain");

    assert_eq!(
        chain.materialize(&image, 0x1000),
        Err(VssError::LimitExceeded {
            length: ORIGINAL_LENGTH,
            limit: 0x1000,
        })
    );
    // Nothing of the original volume or the diff areas is in this prefix.
    let truncated = &image[..0x100];
    assert_eq!(
        chain.materialize(truncated, 0),
        Err(VssError::MissingBacking)
    );
}

#[test]
fn recovers_deleted_files_from_a_snapshot() {
    let snapshot = ntfs_snapshot_image(&[("kept.txt", b"keep")], &[("deleted.txt", b"gone")]);
    let live = ntfs_tree_image(&[("kept.txt", b"keep")]);
    let shadow = shadow_filesystem(&snapshot);

    let files = shadow.deleted_files(&live).expect("deleted files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "deleted.txt");
    assert_eq!(files[0].path, "/deleted.txt");
    assert_eq!(files[0].size, 4);
    assert_eq!(files[0].mft_index, NTFS_HELLO + 1);
    assert_eq!(files[0].data.as_deref(), Some(&b"gone"[..]));

    // A path that still exists in the live volume is not deleted.
    let live = ntfs_tree_image(&[("kept.txt", b"keep"), ("deleted.txt", b"still")]);
    assert!(shadow.deleted_files(&live).expect("files").is_empty());

    // A live volume that is not NTFS is a typed error.
    assert!(matches!(
        shadow.deleted_files(&[0xFF; 64]),
        Err(VssError::Ntfs(_))
    ));
}

#[test]
fn deleted_recovery_respects_caps() {
    let snapshot = ntfs_snapshot_image(
        &[("live.txt", b"x")],
        &[("one.txt", b"12"), ("two.txt", b"34")],
    );
    let live = ntfs_tree_image(&[("live.txt", b"x")]);

    // The total cap leaves the second file listed but without data.
    let limits = ShadowLimits {
        max_total_bytes: 3,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    let files = shadow.deleted_files(&live).expect("files");
    assert_eq!(files.len(), 2);
    assert_eq!(files[0].data.as_deref(), Some(&b"12"[..]));
    assert_eq!(files[1].data, None);

    // The per-file cap drops every data.
    let limits = ShadowLimits {
        max_file_bytes: 1,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    let files = shadow.deleted_files(&live).expect("files");
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|file| file.data.is_none()));

    // The entry cap is an error.
    let limits = ShadowLimits {
        max_files: 1,
        ..ShadowLimits::default()
    };
    let shadow = shadow_filesystem_with_limits(&snapshot, limits);
    assert_eq!(
        shadow.deleted_files(&live),
        Err(VssError::FileLimitExceeded { count: 2, limit: 1 })
    );
}

#[test]
fn deleted_recovery_keeps_unrecoverable_entries() {
    let mut snapshot = ntfs_snapshot_image(&[("live.txt", b"x")], &[("lost.bin", b"")]);
    let record_offset =
        NTFS_MFT_LCN as usize * NTFS_CLUSTER + (NTFS_HELLO as usize + 1) * NTFS_RECORD;
    let record = ntfs_build_record(
        0,
        &[
            ntfs_resident_attr(
                ATTR_FILE_NAME,
                &ntfs_file_name_value(NTFS_ROOT, "lost.bin", 1, 512),
            ),
            // Clusters far past the volume: listed, but not recoverable.
            ntfs_nonresident_attr(ATTR_DATA, &[(1, 1000)], 512),
        ],
        0x0100,
    );
    snapshot[record_offset..record_offset + NTFS_RECORD].copy_from_slice(&record);
    let shadow = shadow_filesystem(&snapshot);
    let live = ntfs_tree_image(&[("live.txt", b"x")]);
    let files = shadow.deleted_files(&live).expect("files");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "lost.bin");
    assert_eq!(files[0].size, 512);
    assert_eq!(files[0].data, None);
}

#[test]
fn compares_two_snapshots() {
    let base = ntfs_tree_image(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"old"),
        ("gone.txt", b"bye"),
    ]);
    let newer = ntfs_tree_image(&[
        ("keep.txt", b"keep"),
        ("change.txt", b"newer"),
        ("new.txt", b"hi"),
    ]);
    let (image, refs) = build_snapshots(&[snapshot_spec(base), snapshot_spec(newer)]);
    let vss = scan(&image);
    let base_copy = vss.shadow_copy_by_id(refs[0].copy_id).expect("base");
    let newer_copy = vss.shadow_copy_by_id(refs[1].copy_id).expect("newer");

    assert_eq!(
        compare_snapshots(&image, base_copy, newer_copy, 0).expect("compare"),
        vec![
            DiffEntry {
                path: "/change.txt".into(),
                kind: DiffKind::Changed,
                base_size: Some(3),
                snapshot_size: Some(5),
            },
            DiffEntry {
                path: "/gone.txt".into(),
                kind: DiffKind::Deleted,
                base_size: Some(3),
                snapshot_size: None,
            },
            DiffEntry {
                path: "/new.txt".into(),
                kind: DiffKind::Added,
                base_size: None,
                snapshot_size: Some(2),
            },
        ]
    );

    // The materialization limit applies to either side.
    assert_eq!(
        compare_snapshots(&image, base_copy, newer_copy, 0x1000),
        Err(VssError::LimitExceeded {
            length: ORIGINAL_LENGTH,
            limit: 0x1000,
        })
    );

    // Non-NTFS copies are a typed error.
    let (image, refs) = build_snapshots(&[snapshot_spec(Vec::new()), snapshot_spec(Vec::new())]);
    let vss = scan(&image);
    assert!(matches!(
        compare_snapshots(
            &image,
            vss.shadow_copy_by_id(refs[0].copy_id).expect("base"),
            vss.shadow_copy_by_id(refs[1].copy_id).expect("newer"),
            0,
        ),
        Err(VssError::Ntfs(_))
    ));
}

#[test]
fn hostile_multistore_input_never_panics() {
    let (specs, _) = chain_specs();
    let (image, _) = build_snapshots(&specs);
    let reference = MULTI_BASE + MULTI_CATALOG + 0x100 + 104;
    let previous = reference - 104 + 88;
    for field in [reference, previous] {
        for byte in [0usize, 1, 7, 15] {
            let mut corrupt = image.clone();
            corrupt[field + byte] ^= 0xFF;
            let vss = scan(&corrupt);
            for copy in vss.shadow_copies() {
                let _ = vss.shadow_chain(copy);
            }
        }
    }

    // Every truncation: what resolves is materialized against the prefix.
    for length in (0..=0x3000).step_by(0x200) {
        let prefix = &image[..length];
        let vss = scan(prefix);
        for copy in vss.shadow_copies() {
            if let Ok(chain) = vss.shadow_chain(copy) {
                let _ = chain.materialize(prefix, 0x10000);
            }
        }
    }

    // Corrupted deleted MFT records and live volumes never panic either.
    let snapshot = ntfs_snapshot_image(&[("live.txt", b"x")], &[("gone.txt", b"y")]);
    let record_offset =
        NTFS_MFT_LCN as usize * NTFS_CLUSTER + (NTFS_HELLO as usize + 1) * NTFS_RECORD;
    for byte in [0usize, 8, 16, 20, 24, 56] {
        let mut corrupt = snapshot.clone();
        corrupt[record_offset + byte] ^= 0xFF;
        let image = build_image_from_original(&corrupt, &[]);
        let vss = scan(&image);
        if let Some(copy) = vss.shadow_copies().first()
            && let Ok(shadow) = ShadowFilesystem::open(&image, copy, 0)
        {
            let _ = shadow.deleted_files(&ntfs_tree_image(&[("live.txt", b"x")]));
        }
    }
    let shadow = shadow_filesystem(&snapshot);
    for live in [&[][..], &[0u8; 64][..], &snapshot[..1024]] {
        let _ = shadow.deleted_files(live);
    }
}
