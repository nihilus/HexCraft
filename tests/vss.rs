//! A synthetic VSS volume in the real Windows layout, built by hand.
//!
//! The layout mirrors libvshadow's format as implemented in `src/vss.rs`:
//! the volume header at 0x1e00 naming the catalog at [`CATALOG_OFFSET`], one
//! store (header, block list, range list, bitmaps, stored blocks) after it,
//! and the live volume occupying the first [`ORIGINAL_LENGTH`] bytes (with
//! the volume header spliced over its bytes at 0x1e00, as on real media).
//! Multi-store images reuse the same blocks per store behind one catalog.
//! No binary fixture is shipped; one legacy-layout test at the bottom pins
//! the fallback parser.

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
const VOLUME_OFFSET: usize = 0x1e00;
const CATALOG_OFFSET: usize = 0x20000;
const STORE_OFFSET: usize = 0x28000;
const BLOCKLIST_OFFSET: usize = 0x2c000;
const RANGELIST_OFFSET: usize = 0x30000;
const BITMAP_OFFSET: usize = 0x34000;
const PREVBITMAP_OFFSET: usize = 0x38000;
const DATA_OFFSET: usize = 0x3c000;
const ORIGINAL_LENGTH: u64 = 0x20000;
const IMAGE_SIZE: usize = 0x60000;

const BLOCK_SIZE: usize = 0x4000;

const COPY_CREATION: u64 = 133_485_222_000_000_000;
const FILE_REFERENCE: u64 = 0x0000_0005_0000_0007;

const VSS_SIG: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];

/// The device name a scan synthesizes from the volume header GUID.
fn volume_name() -> String {
    format!(r"\?\Volume{{{}}}\", Guid::from_bytes(VOLUME_GUID))
}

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
const SET_GUID: [u8; 16] = guid(0x30);
const COPY_GUID: [u8; 16] = guid(0x40);
const VOLUME_GUID: [u8; 16] = guid(0x60);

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

fn put_utf16(bytes: &mut [u8], offset: usize, text: &str) -> usize {
    let units: Vec<u16> = text.encode_utf16().collect();
    for (index, unit) in units.iter().enumerate() {
        put_u16(bytes, offset + index * 2, *unit);
    }
    units.len() * 2
}

/// A 128-byte real block header: identifier, version 1, type, and the
/// relative/current/next/information-size offsets at +24..+56.
fn put_block_header(
    image: &mut [u8],
    offset: usize,
    record_type: u32,
    relative: u64,
    current: u64,
    next: u64,
    info_size: u64,
) {
    image[offset..offset + 16].copy_from_slice(&VSS_SIG);
    put_u32(image, offset + 16, 1);
    put_u32(image, offset + 20, record_type);
    put_u64(image, offset + 24, relative);
    put_u64(image, offset + 32, current);
    put_u64(image, offset + 40, next);
    put_u64(image, offset + 48, info_size);
}

fn build_volume_header(image: &mut [u8], catalog_offset: u64) {
    let offset = VOLUME_OFFSET;
    put_block_header(
        image,
        offset,
        RECORD_VOLUME,
        VOLUME_OFFSET as u64,
        VOLUME_OFFSET as u64,
        0,
        0,
    );
    put_u64(image, offset + 48, catalog_offset);
    put_guid(image, offset + 64, VOLUME_GUID);
    put_guid(image, offset + 80, VOLUME_GUID);
}

/// One block descriptor for the builders below.
#[derive(Clone, Copy)]
struct DescSpec {
    orig: u64,
    rel: u64,
    store: u64,
    flags: u32,
    alloc: u32,
}

fn desc_full(block: u64, store_abs: u64, store_base: u64) -> DescSpec {
    DescSpec {
        orig: block * BLOCK_SIZE as u64,
        rel: store_abs - store_base,
        store: store_abs,
        flags: 0,
        alloc: 0,
    }
}

fn put_descriptors(image: &mut [u8], blocklist_offset: usize, descs: &[DescSpec]) {
    for (index, desc) in descs.iter().enumerate() {
        let at = blocklist_offset + 128 + index * 32;
        put_u64(image, at, desc.orig);
        put_u64(image, at + 8, desc.rel);
        put_u64(image, at + 16, desc.store);
        put_u32(image, at + 24, desc.flags);
        put_u32(image, at + 28, desc.alloc);
    }
}

/// A store header block (type 4) with its store information.
fn build_store_header(
    image: &mut [u8],
    offset: usize,
    copy_id: [u8; 16],
    set_id: [u8; 16],
    context: u32,
    attrs: u32,
    machine: &str,
    service_machine: &str,
) {
    let op_bytes = machine.encode_utf16().count() * 2;
    let svc_bytes = service_machine.encode_utf16().count() * 2;
    let info_size = (64 + 2 + op_bytes + 2 + svc_bytes) as u64;
    put_block_header(image, offset, RECORD_STORE, 0, offset as u64, 0, info_size);
    let info = offset + 128;
    put_guid(image, info + 16, copy_id);
    put_guid(image, info + 32, set_id);
    put_u32(image, info + 48, context);
    put_u32(image, info + 52, 1); // provider
    put_u32(image, info + 56, attrs);
    put_u16(image, info + 64, op_bytes as u16);
    let after = info + 66 + put_utf16(image, info + 66, machine);
    put_u16(image, after, svc_bytes as u16);
    put_utf16(image, after + 2, service_machine);
}

fn build_bitmap_block(
    image: &mut [u8],
    offset: usize,
    relative: u64,
    next: u64,
    free_blocks: &[u64],
) {
    put_block_header(image, offset, 6, relative, offset as u64, next, 0);
    for block in free_blocks {
        image[offset + 128 + (*block / 8) as usize] |= 1 << ((*block % 8) as u32);
    }
}

fn build_range_block(image: &mut [u8], offset: usize, relative: u64, entry: (u64, u64, u64)) {
    put_block_header(image, offset, 5, relative, offset as u64, 0, 0);
    put_u64(image, offset + 128, entry.0);
    put_u64(image, offset + 136, entry.1);
    put_u64(image, offset + 144, entry.2);
}

fn put_catalog_copy_entry(
    image: &mut [u8],
    offset: usize,
    identifier: [u8; 16],
    volume_size: u64,
    creation: u64,
) {
    put_u64(image, offset, ENTRY_STORE as u64);
    put_u64(image, offset + 8, volume_size);
    put_guid(image, offset + 16, identifier);
    put_u64(image, offset + 48, creation);
}

fn put_catalog_store_entry(
    image: &mut [u8],
    offset: usize,
    identifier: [u8; 16],
    block_list: u64,
    header: u64,
    range_list: u64,
    bitmap: u64,
    file_reference: u64,
    previous_bitmap: u64,
) {
    put_u64(image, offset, ENTRY_DIFF_AREA as u64);
    put_u64(image, offset + 8, block_list);
    put_guid(image, offset + 16, identifier);
    put_u64(image, offset + 32, header);
    put_u64(image, offset + 40, range_list);
    put_u64(image, offset + 48, bitmap);
    put_u64(image, offset + 56, file_reference);
    put_u64(image, offset + 72, previous_bitmap);
}

/// Build a one-store image: `live` padded to the volume size at offset 0,
/// the volume header spliced over it at 0x1e00, then catalog and store.
/// `data_blocks` are `(absolute offset, bytes)` pairs for stored data.
fn build_single(
    live: &[u8],
    descs: &[DescSpec],
    data_blocks: &[(usize, &[u8])],
    bitmap_free: &[u64],
) -> Vec<u8> {
    let mut image = vec![0u8; IMAGE_SIZE];
    let length = live.len().min(ORIGINAL_LENGTH as usize);
    image[..length].copy_from_slice(&live[..length]);
    build_volume_header(&mut image, CATALOG_OFFSET as u64);
    put_block_header(
        &mut image,
        CATALOG_OFFSET,
        2,
        0,
        CATALOG_OFFSET as u64,
        0,
        0,
    );
    put_catalog_copy_entry(
        &mut image,
        CATALOG_OFFSET + 128,
        STORE_GUID,
        ORIGINAL_LENGTH,
        COPY_CREATION,
    );
    put_catalog_store_entry(
        &mut image,
        CATALOG_OFFSET + 256,
        STORE_GUID,
        BLOCKLIST_OFFSET as u64,
        STORE_OFFSET as u64,
        RANGELIST_OFFSET as u64,
        BITMAP_OFFSET as u64,
        FILE_REFERENCE,
        PREVBITMAP_OFFSET as u64,
    );
    build_store_header(&mut image, STORE_OFFSET, COPY_GUID, SET_GUID, 3, 1, "", "");
    put_block_header(
        &mut image,
        BLOCKLIST_OFFSET,
        RECORD_DIFF_AREA,
        0x4000,
        BLOCKLIST_OFFSET as u64,
        0,
        0,
    );
    put_descriptors(&mut image, BLOCKLIST_OFFSET, descs);
    build_range_block(
        &mut image,
        RANGELIST_OFFSET,
        0x8000,
        (
            DATA_OFFSET as u64,
            (DATA_OFFSET - STORE_OFFSET) as u64,
            BLOCK_SIZE as u64,
        ),
    );
    build_bitmap_block(&mut image, BITMAP_OFFSET, 0xc000, 0, bitmap_free);
    build_bitmap_block(&mut image, PREVBITMAP_OFFSET, 0x10000, 0, &[]);
    for &(at, data) in data_blocks {
        image[at..at + data.len()].copy_from_slice(data);
    }
    image
}

fn build_image() -> Vec<u8> {
    let data0 = vec![0xAAu8; BLOCK_SIZE];
    let data1 = vec![0xBB; BLOCK_SIZE];
    let data2 = vec![0xCC; BLOCK_SIZE];
    let data3 = vec![0xDD; BLOCK_SIZE];
    let descs = vec![
        desc_full(1, DATA_OFFSET as u64, STORE_OFFSET as u64),
        desc_full(2, (DATA_OFFSET + BLOCK_SIZE) as u64, STORE_OFFSET as u64),
        desc_full(
            5,
            (DATA_OFFSET + 2 * BLOCK_SIZE) as u64,
            STORE_OFFSET as u64,
        ),
        // Block 6's descriptor is marked not used, so the block must fall
        // back to the live volume.
        DescSpec {
            orig: 6 * BLOCK_SIZE as u64,
            rel: (DATA_OFFSET + 3 * BLOCK_SIZE - STORE_OFFSET) as u64,
            store: (DATA_OFFSET + 3 * BLOCK_SIZE) as u64,
            flags: 0x04,
            alloc: 0,
        },
    ];
    build_single(
        &pattern(ORIGINAL_LENGTH as usize),
        &descs,
        &[
            (DATA_OFFSET, &data0),
            (DATA_OFFSET + BLOCK_SIZE, &data1),
            (DATA_OFFSET + 2 * BLOCK_SIZE, &data2),
            (DATA_OFFSET + 3 * BLOCK_SIZE, &data3),
        ],
        &[1, 2, 5],
    )
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

/// The logical volume a copy should materialize to: the built image's live
/// region (volume header splice included), with stored blocks over it.
fn expected_volume(image: &[u8], stored: &[(u64, &[u8])]) -> Vec<u8> {
    let mut expected = image[..ORIGINAL_LENGTH as usize].to_vec();
    for (block, data) in stored {
        let start = *block as usize * BLOCK_SIZE;
        expected[start..start + BLOCK_SIZE].copy_from_slice(&data[..BLOCK_SIZE]);
    }
    expected
}

fn build_image_from_original(original: &[u8], stored: &[(u64, &[u8])]) -> Vec<u8> {
    let descs: Vec<DescSpec> = stored
        .iter()
        .enumerate()
        .map(|(index, (block, _))| {
            desc_full(
                *block,
                (DATA_OFFSET + index * BLOCK_SIZE) as u64,
                STORE_OFFSET as u64,
            )
        })
        .collect();
    let data_blocks: Vec<(usize, &[u8])> = stored
        .iter()
        .enumerate()
        .map(|(index, (_, data))| {
            assert_eq!(data.len(), BLOCK_SIZE);
            (DATA_OFFSET + index * BLOCK_SIZE, *data)
        })
        .collect();
    build_single(original, &descs, &data_blocks, &[])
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
    assert_eq!(store.name, Guid::NIL);
    assert_eq!(store.creation_time, COPY_CREATION);
    assert_eq!(store.creation_time_unix(), 1_704_048_600);
    assert_eq!(store.shadow_copy_set_id, Guid::from_bytes(SET_GUID));
    assert_eq!(store.context, 3);
    assert_eq!(store.catalog_offset, CATALOG_OFFSET as u64);
    assert_eq!(store.flags, 1);
    assert_eq!(store.catalog_entries.len(), 2);
    assert!(store.warnings.is_empty(), "{:?}", store.warnings);

    // The type-2 entry names the shadow copy and the volume size.
    let copy_entry = &store.catalog_entries[0];
    assert_eq!(copy_entry.entry_type, ENTRY_STORE);
    assert_eq!(copy_entry.type_name(), "store");
    assert_eq!(copy_entry.length, 128);
    assert_eq!(copy_entry.id, Guid::from_bytes(STORE_GUID));
    assert_eq!(copy_entry.name, Guid::NIL);
    assert_eq!(copy_entry.volume_offset, 0);
    assert_eq!(copy_entry.volume_length, ORIGINAL_LENGTH);
    assert_eq!(copy_entry.creation_time, COPY_CREATION);
    assert_eq!(copy_entry.device_name, volume_name());
    // The real catalog has no type-1 volume entries.
    assert!(store.volume_ranges().is_empty());

    // The type-3 entry locates the store's blocks.
    let diff_entry = &store.catalog_entries[1];
    assert_eq!(diff_entry.entry_type, ENTRY_DIFF_AREA);
    assert_eq!(diff_entry.type_name(), "diff area");
    assert_eq!(diff_entry.id, Guid::from_bytes(STORE_GUID));
    assert_eq!(diff_entry.diff_area_offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(diff_entry.store_offset, STORE_OFFSET as u64);
    assert_eq!(diff_entry.store_block_range_offset, RANGELIST_OFFSET as u64);
    assert_eq!(diff_entry.store_bitmap_offset, BITMAP_OFFSET as u64);
    assert_eq!(
        diff_entry.store_previous_bitmap_offset,
        PREVBITMAP_OFFSET as u64
    );
    assert_eq!(diff_entry.file_reference, FILE_REFERENCE);
}

#[test]
fn parses_volume_information() {
    let image = build_image();
    // The standalone header parse fills only what the header carries.
    let header = VolumeInfo::parse(&image, VOLUME_OFFSET).expect("volume header");
    assert_eq!(header.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(header.name, volume_name());
    assert_eq!(header.version, 1);
    assert_eq!(header.attributes, 0);
    assert_eq!(header.sector_size, 0);
    assert_eq!(header.creation_time, 0);
    assert_eq!(header.shadow_copy_id, Guid::NIL);
    assert_eq!(header.offset, VOLUME_OFFSET as u64);

    // A scan attaches it to the store with sector size and copy id filled.
    let vss = scan(&image);
    let volume = vss.stores()[0].volume.as_ref().expect("volume record");
    assert_eq!(volume.id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(volume.sector_size, SECTOR as u32);
    assert_eq!(volume.shadow_copy_id, Guid::from_bytes(COPY_GUID));
}

#[test]
fn parses_diff_area_mappings() {
    let vss = scan(&build_image());
    let store = &vss.stores()[0];
    let diff = store.diff_area.as_ref().expect("diff area");
    assert_eq!(diff.offset, STORE_OFFSET as u64);
    assert_eq!(diff.block_size, BLOCK_SIZE as u64);
    assert_eq!(diff.bitmap_offset, BITMAP_OFFSET as u64);
    assert_eq!(diff.mapping_offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(diff.data_offset, 0);
    // The store bitmap marks blocks 1, 2 and 5 free (set = not in use).
    assert_eq!(diff.bitmap.len(), BLOCK_SIZE - 128);
    assert_eq!(diff.bitmap[0], 0b0010_0110);
    assert_eq!(
        diff.mappings,
        vec![
            BlockMapping {
                original_block: 1,
                stored_block: (DATA_OFFSET / BLOCK_SIZE) as u64,
                block_count: 1,
            },
            BlockMapping {
                original_block: 2,
                stored_block: (DATA_OFFSET / BLOCK_SIZE) as u64 + 1,
                block_count: 1,
            },
            BlockMapping {
                original_block: 5,
                stored_block: (DATA_OFFSET / BLOCK_SIZE) as u64 + 2,
                block_count: 1,
            },
        ]
    );
    assert!(diff.warnings.is_empty(), "{:?}", diff.warnings);

    assert_eq!(store.shadow_copies().len(), 1);
    let copy = &store.shadow_copies()[0];
    assert_eq!(copy.id, Guid::from_bytes(COPY_GUID));
    assert_eq!(copy.set_id, Guid::from_bytes(SET_GUID));
    assert_eq!(copy.name, Guid::NIL);
    assert_eq!(copy.creation_time, COPY_CREATION);
    assert_eq!(copy.volume_id, Guid::from_bytes(VOLUME_GUID));
    assert_eq!(copy.device_name, volume_name());
    assert_eq!(copy.original_offset, 0);
    assert_eq!(copy.original_length, ORIGINAL_LENGTH);
    assert_eq!(copy.file_reference, FILE_REFERENCE);
    assert_eq!(copy.block_size, BLOCK_SIZE as u64);
    assert_eq!(copy.block_count(), ORIGINAL_LENGTH / BLOCK_SIZE as u64);
    assert_eq!(copy.stored_for(1), Some((DATA_OFFSET / BLOCK_SIZE) as u64));
    assert_eq!(
        copy.stored_for(2),
        Some((DATA_OFFSET / BLOCK_SIZE) as u64 + 1)
    );
    assert_eq!(
        copy.stored_for(5),
        Some((DATA_OFFSET / BLOCK_SIZE) as u64 + 2)
    );
    // Block 6's descriptor is marked not used.
    assert_eq!(copy.stored_for(6), None);
    assert_eq!(copy.stored_for(7), None);
    // Real layout: the count is blocks actually stored (chunk-covered),
    // not the store bitmap's free bits (3 free: blocks 1, 2 and 5 are the
    // stored ones here).
    assert!(copy.real_layout);
    assert!(diff.real_layout);
    assert_eq!(copy.stored_block_count(), 3);
    assert_eq!(diff.stored_block_count(), 3);
    assert_eq!(copy.creation_time(), COPY_CREATION);
    assert_eq!(copy.volume_range(), (0, ORIGINAL_LENGTH));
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

    // Block 6's descriptor is marked not used: the live data is served.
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

    // Truncated image: the live fallback is not there.
    let truncated = &[][..];
    assert_eq!(
        vss.read_shadow(truncated, copy, (7 * BLOCK_SIZE) as u64, &mut buffer),
        None
    );

    // Truncated image: a stored block is not there either.
    let truncated = &image[..DATA_OFFSET + 8];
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
    let expected = expected_volume(&image, &stored_refs);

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

    // Block 6's descriptor is marked not used: live data falls back.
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
    // The whole synthetic NTFS volume is one 16 KiB VSS block, and the
    // rename lives inside it.
    assert_ne!(&original[..BLOCK_SIZE], &modified[..BLOCK_SIZE]);

    let changed = &modified[..BLOCK_SIZE];
    let image = build_image_from_original(&original, &[(0, changed)]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];

    let expected = expected_volume(&image, &[(0, changed)]);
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

    // No stored blocks and no live data: nothing can be read.
    let mut bare = copy.clone();
    bare.mappings.clear();
    bare.bitmap.clear();
    bare.blocks.clear();
    assert_eq!(
        vss.materialize(&[][..], &bare, 0),
        Err(VssError::MissingBacking)
    );
}

#[test]
fn materialize_zero_fills_missing_backing() {
    let image = build_image();
    let vss = scan(&image);
    // Point the live volume past the image: stored blocks stay readable,
    // live gaps are zero-filled with warnings.
    let mut shifted = vss.shadow_copies()[0].clone();
    shifted.original_offset = IMAGE_SIZE as u64 + 0x4000;

    let (data, warnings) = vss
        .materialize_with_warnings(&image, &shifted, 0)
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

    // Overlapping ranges: what the parser rejects as cyclic. The chunk
    // table is cleared so the legacy mapping validation is exercised.
    let mut overlapping = copy.clone();
    overlapping.blocks.clear();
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
    overflowing.blocks.clear();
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
    empty.blocks.clear();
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
    far.blocks.clear();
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
    image[..16].copy_from_slice(&VSS_SIG);
    assert!(scan(&image).stores().is_empty());

    // A nil store identifier in both catalog entries.
    let mut image = build_image();
    for entry in [CATALOG_OFFSET + 128, CATALOG_OFFSET + 256] {
        image[entry + 16..entry + 32].fill(0);
    }
    assert!(scan(&image).stores().is_empty());

    // An unknown store header version.
    let mut image = build_image();
    put_u32(&mut image, STORE_OFFSET + 16, 0xFF);
    assert!(scan(&image).stores().is_empty());
}

#[test]
fn truncated_catalog_stops_with_a_warning() {
    let mut image = build_image();
    // The catalog chain's next pointer leaves the image: the entries of
    // the first block are kept and the walk stops with a warning.
    put_u64(&mut image, CATALOG_OFFSET + 40, 0x7f_0000);
    let vss = scan(&image);
    let store = &vss.stores()[0];
    assert_eq!(store.catalog_entries.len(), 2);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("catalog offset")),
        "{:?}",
        vss.warnings()
    );
}

#[test]
fn absurd_catalog_offsets_do_not_panic() {
    // A catalog offset far past the image: no stores, one warning.
    let mut image = build_image();
    put_u64(&mut image, VOLUME_OFFSET + 48, u64::MAX);
    let vss = scan(&image);
    assert!(vss.stores().is_empty());
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("catalog offset")),
        "{:?}",
        vss.warnings()
    );

    // A store location whose block list is outside the image: the store
    // is kept, its block list warning is recorded, and no chunks resolve.
    let mut image = build_image();
    put_u64(&mut image, CATALOG_OFFSET + 256 + 8, 0x7f_0000);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    let store = &vss.stores()[0];
    assert!(store.shadow_copies()[0].blocks.is_empty());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("block list")),
        "{:?}",
        store.warnings
    );
}

#[test]
fn duplicate_block_descriptor_replaces() {
    // Two whole-block descriptors for the same original block: the later
    // one replaces the earlier, as in libvshadow's insert.
    let later = vec![0xEEu8; BLOCK_SIZE];
    let mut descs = vec![
        desc_full(1, DATA_OFFSET as u64, STORE_OFFSET as u64),
        desc_full(2, (DATA_OFFSET + BLOCK_SIZE) as u64, STORE_OFFSET as u64),
    ];
    descs.push(desc_full(
        1,
        (DATA_OFFSET + 2 * BLOCK_SIZE) as u64,
        STORE_OFFSET as u64,
    ));
    let data0 = vec![0xAAu8; BLOCK_SIZE];
    let data1 = vec![0xBBu8; BLOCK_SIZE];
    let image = build_single(
        &pattern(ORIGINAL_LENGTH as usize),
        &descs,
        &[
            (DATA_OFFSET, &data0),
            (DATA_OFFSET + BLOCK_SIZE, &data1),
            (DATA_OFFSET + 2 * BLOCK_SIZE, &later),
        ],
        &[],
    );
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let mut buffer = [0u8; 16];
    assert_eq!(
        vss.read_shadow(&image, copy, BLOCK_SIZE as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(buffer, [0xEE; 16]);
    let diff = vss.stores()[0].diff_area.as_ref().expect("diff area");
    assert_eq!(
        diff.mappings
            .iter()
            .filter(|mapping| mapping.original_block == 1)
            .count(),
        1
    );
}

#[test]
fn duplicate_store_guids_are_reported_once() {
    let mut image = build_image();
    // Duplicate the catalog pair verbatim into the next two slots.
    let first = image[CATALOG_OFFSET + 128..CATALOG_OFFSET + 384].to_vec();
    image[CATALOG_OFFSET + 384..CATALOG_OFFSET + 640].copy_from_slice(&first);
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

    // Real discovery is anchored on the volume header and catalog, so a
    // 4 KiB scan sector still finds the store and its volume record.
    let vss = Vss::scan(&image, 4096);
    assert_eq!(vss.sector_size(), 4096);
    assert_eq!(vss.stores().len(), 1);
    assert!(vss.stores()[0].volume.is_some());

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
    assert!(text.contains("catalog store entry"), "{text}");
}

// --- Typed record parsing and block-level reading ---

#[test]
fn parses_block_bitmap() {
    let image = build_image();
    let bitmap = BlockBitmap::parse(&image, (BITMAP_OFFSET + 128) as u64, 1).expect("bitmap");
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
        BlockBitmap::parse(&image, (BITMAP_OFFSET + 128) as u64, u64::MAX),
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
    assert_eq!(volume.name, volume_name());
    assert_eq!(volume.version, 1);
    assert_eq!(volume.attributes, 0);
    assert_eq!(volume.sector_size, 0);
    assert_eq!(volume.creation_time, 0);
    assert_eq!(volume.shadow_copy_id, Guid::NIL);
    assert_eq!(volume.offset, VOLUME_OFFSET as u64);

    // Truncated record.
    assert!(matches!(
        VolumeInfo::parse(&image[..VOLUME_OFFSET + 0x100], VOLUME_OFFSET),
        Err(VssParseError::Truncated {
            offset: VOLUME_OFFSET,
            length: 512,
            available: 0x100,
        })
    ));
    // Wrong signature.
    let mut bad = image.clone();
    bad[VOLUME_OFFSET] = b'x';
    assert!(matches!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::BadMagic {
            offset: VOLUME_OFFSET
        })
    ));
    // Wrong record type.
    let mut bad = image.clone();
    put_u32(&mut bad, VOLUME_OFFSET + 20, 2);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_VOLUME,
            found: 2,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    put_u32(&mut bad, VOLUME_OFFSET + 16, 3);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 2,
        })
    );
    // Nil volume GUID.
    let mut bad = image.clone();
    bad[VOLUME_OFFSET + 64..VOLUME_OFFSET + 80].fill(0);
    assert_eq!(
        VolumeInfo::parse(&bad, VOLUME_OFFSET),
        Err(VssParseError::NilGuid)
    );
}

#[test]
fn parses_diff_area_header_strictly() {
    let image = build_image();
    // At a store header the diff area resolves through the catalog.
    let diff = DiffArea::parse(&image, STORE_OFFSET).expect("diff area");
    assert_eq!(diff.offset, STORE_OFFSET as u64);
    assert_eq!(diff.version, 1);
    assert_eq!(diff.block_size, BLOCK_SIZE as u64);
    assert_eq!(diff.bitmap_offset, BITMAP_OFFSET as u64);
    assert_eq!(diff.mapping_offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(diff.data_offset, 0);
    assert_eq!(diff.mappings.len(), 3);
    assert_eq!(diff.bitmap_bit(1), Some(true));
    assert_eq!(diff.bitmap_bit(0), Some(false));
    assert_eq!(diff.bitmap_bit(200_000), None);
    assert_eq!(diff.stored_block_count(), 3);
    assert!(diff.warnings.is_empty(), "{:?}", diff.warnings);

    // At a block list header it resolves that list alone.
    let list = DiffArea::parse(&image, BLOCKLIST_OFFSET).expect("block list");
    assert_eq!(list.offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(list.mapping_offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(list.mappings.len(), 3);
    // Blocks 1 and 2 are contiguous in both volume and store, so their
    // chunks coalesce into one run; block 5 is the other.
    assert_eq!(list.blocks.len(), 2);

    // Truncated record.
    assert!(matches!(
        DiffArea::parse(&image[..STORE_OFFSET + 0x100], STORE_OFFSET),
        Err(VssParseError::Truncated { .. })
    ));
    // Wrong signature.
    let mut bad = image.clone();
    bad[STORE_OFFSET] = b'x';
    assert_eq!(
        DiffArea::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadMagic {
            offset: STORE_OFFSET
        })
    );
    // Wrong record type.
    let mut bad = image.clone();
    put_u32(&mut bad, STORE_OFFSET + 20, 1);
    assert_eq!(
        DiffArea::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_STORE,
            found: 1,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    put_u32(&mut bad, STORE_OFFSET + 16, 3);
    assert_eq!(
        DiffArea::parse(&bad, STORE_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 1,
        })
    );
}

#[test]
fn parses_catalog_entries_strictly() {
    let image = build_image();
    // The type-2 entry at the first catalog slot.
    let raw = &image[CATALOG_OFFSET + 128..CATALOG_OFFSET + 256];
    let entry = CatalogEntry::parse(raw).expect("entry");
    assert_eq!(entry.entry_type, ENTRY_STORE);
    assert_eq!(entry.length, 128);
    assert_eq!(entry.id, Guid::from_bytes(STORE_GUID));
    assert_eq!(entry.name, Guid::NIL);
    assert_eq!(entry.volume_offset, 0);
    assert_eq!(entry.volume_length, ORIGINAL_LENGTH);
    assert_eq!(entry.creation_time, COPY_CREATION);
    assert_eq!(entry.file_reference, 0);
    assert_eq!(entry.device_name, "");

    // The type-3 entry at the second slot.
    let raw = &image[CATALOG_OFFSET + 256..CATALOG_OFFSET + 384];
    let entry = CatalogEntry::parse(raw).expect("entry");
    assert_eq!(entry.entry_type, ENTRY_DIFF_AREA);
    assert_eq!(entry.diff_area_offset, BLOCKLIST_OFFSET as u64);
    assert_eq!(entry.store_offset, STORE_OFFSET as u64);
    assert_eq!(entry.file_reference, FILE_REFERENCE);

    // A real entry needs its full 128 bytes.
    assert!(matches!(
        CatalogEntry::parse(&raw[..64]),
        Err(VssParseError::Truncated { .. })
    ));
    assert!(matches!(
        CatalogEntry::parse(&raw[..4]),
        Err(VssParseError::Truncated { .. })
    ));
    assert!(matches!(
        CatalogEntry::parse(&[]),
        Err(VssParseError::Truncated { .. })
    ));
    // An unknown entry type is rejected (it parses as neither layout).
    let mut bogus = raw.to_vec();
    put_u64(&mut bogus, 0, 0x99);
    assert!(CatalogEntry::parse(&bogus).is_err());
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
    assert_eq!(store.catalog_entries.len(), 2);
    assert_eq!(
        store.volume.as_ref().map(|volume| volume.id),
        Some(Guid::from_bytes(VOLUME_GUID))
    );
    assert_eq!(
        store.diff_area.as_ref().map(|diff| diff.offset),
        Some(STORE_OFFSET as u64)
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
    put_u32(&mut bad, STORE_OFFSET + 20, 2);
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::BadRecordType {
            expected: RECORD_STORE,
            found: 2,
        })
    );
    // Unsupported version.
    let mut bad = image.clone();
    put_u32(&mut bad, STORE_OFFSET + 16, 3);
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::UnsupportedVersion {
            version: 3,
            maximum: 1,
        })
    );
    // Nil store identifier in the catalog entries.
    let mut bad = image.clone();
    for entry in [CATALOG_OFFSET + 128, CATALOG_OFFSET + 256] {
        bad[entry + 16..entry + 32].fill(0);
    }
    assert_eq!(
        VssStore::parse(&bad, STORE_OFFSET),
        Err(VssParseError::NilGuid)
    );
}

#[test]
fn store_parse_keeps_going_past_catalog_problems() {
    // A catalog offset outside the image: the header is fine, nothing else
    // can be resolved.
    let mut image = build_image();
    put_u64(&mut image, VOLUME_OFFSET + 48, u64::MAX);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("the header is fine");
    assert!(store.catalog_entries.is_empty());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("catalog")),
        "{:?}",
        store.warnings
    );
    assert!(store.shadow_copies.is_empty());

    // The catalog names a block list that is not there.
    let mut image = build_image();
    put_u64(&mut image, CATALOG_OFFSET + 256 + 8, 0x7f_0000);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    let diff = store.diff_area.as_ref().expect("diff area");
    assert!(diff.blocks.is_empty());
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("block list")),
        "{:?}",
        store.warnings
    );

    // A catalog chain leaving the image keeps the complete entries.
    let mut image = build_image();
    put_u64(&mut image, CATALOG_OFFSET + 40, 0x7f_0000);
    let store = VssStore::parse(&image, STORE_OFFSET).expect("store");
    assert_eq!(store.catalog_entries.len(), 2);
}

#[test]
fn catalog_chain_loop_terminates() {
    // The catalog's next pointer names itself.
    let mut image = build_image();
    put_u64(&mut image, CATALOG_OFFSET + 40, CATALOG_OFFSET as u64);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("catalog block chain loops")),
        "{:?}",
        vss.warnings()
    );

    // A block list chain naming itself likewise terminates.
    let mut image = build_image();
    put_u64(&mut image, BLOCKLIST_OFFSET + 40, BLOCKLIST_OFFSET as u64);
    let vss = scan(&image);
    let store = &vss.stores()[0];
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("block list chain loops")),
        "{:?}",
        store.warnings
    );
    // Blocks 1+2 coalesce into one run, block 5 is the other.
    assert_eq!(store.shadow_copies()[0].blocks.len(), 2);

    // A block range list chain naming itself likewise terminates.
    let mut image = build_image();
    put_u64(&mut image, RANGELIST_OFFSET + 40, RANGELIST_OFFSET as u64);
    let vss = scan(&image);
    let store = &vss.stores()[0];
    assert!(
        store
            .warnings
            .iter()
            .any(|warning| warning.contains("range list chain loops")),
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
    let expected = expected_volume(&image, &stored_refs);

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
    // Block 0 of the live volume carries the volume header splice at 0x1e00.
    assert_eq!(&buffer[..], &image[..BLOCK_SIZE]);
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
    // The live volume is past the image; stored blocks are still readable.
    let mut shifted = vss.shadow_copies()[0].clone();
    shifted.original_offset = IMAGE_SIZE as u64 + 0x4000;
    let copy = &shifted;
    let mut reader = ShadowReader::new(&image, copy);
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
    assert_eq!(data, image[..ORIGINAL_LENGTH as usize]);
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
    let truncated = &[][..];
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
        BLOCKLIST_OFFSET,
        CATALOG_OFFSET,
        BITMAP_OFFSET,
    ] {
        for byte in [0usize, 3, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64, 72] {
            let mut corrupt = image.clone();
            corrupt[base + byte] ^= 0xFF;
            let _ = VssStore::parse(&corrupt, STORE_OFFSET);
            let _ = VolumeInfo::parse(&corrupt, VOLUME_OFFSET);
            let _ = DiffArea::parse(&corrupt, STORE_OFFSET);
            let _ = DiffArea::parse(&corrupt, BLOCKLIST_OFFSET);
            let _ = BlockBitmap::parse(&corrupt, (BITMAP_OFFSET + 128) as u64, 1);
            let _ = Vss::scan(&corrupt, SECTOR);
        }
    }
    // Every prefix of the records is rejected or salvaged without a panic.
    for length in 0..=STORE_OFFSET + 0x300 {
        let prefix = &image[..length];
        let _ = VssStore::parse(prefix, STORE_OFFSET.min(length));
        let _ = VolumeInfo::parse(prefix, VOLUME_OFFSET.min(length));
        let _ = DiffArea::parse(prefix, STORE_OFFSET.min(length));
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
    // The snapshot bytes match outside the volume-header splice at 0x1e00.
    assert_eq!(&shadow.data()[..VOLUME_OFFSET], &snapshot[..VOLUME_OFFSET]);
    assert_eq!(
        &shadow.data()[VOLUME_OFFSET + 512..snapshot.len()],
        &snapshot[VOLUME_OFFSET + 512..]
    );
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
    assert!(matches!(
        ShadowFilesystem::open(&[][..], copy, 0),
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
    copy.blocks.clear();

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

    // Block 1, stored as diff block 0, overlays the original. Sector 32 is
    // its first 512-byte sector (blocks are 16 KiB).
    let mut sector = vec![0u8; SECTOR];
    assert_eq!(source.read_sector(32, &mut sector).expect("sector"), SECTOR);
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
    assert_eq!(copy.stored_for(1), Some((DATA_OFFSET / BLOCK_SIZE) as u64));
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
    let expected = expected_volume(&image, &[(1, &unchanged)]);
    assert_eq!(
        vss.materialize(&image, copy, 0).expect("materialize"),
        expected
    );

    // A stored block that differs from the backing is kept.
    let changed = vec![0xEEu8; BLOCK_SIZE];
    let image = build_image_from_original(&original, &[(1, &changed)]);
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert_eq!(copy.stored_for(1), Some((DATA_OFFSET / BLOCK_SIZE) as u64));
    assert_eq!(
        copy.distinct_stored_for(&image, 1),
        Some((DATA_OFFSET / BLOCK_SIZE) as u64)
    );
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
    for base in [
        STORE_OFFSET,
        BLOCKLIST_OFFSET,
        BITMAP_OFFSET + 128,
        DATA_OFFSET,
    ] {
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
    for length in (0..=ORIGINAL_LENGTH as usize).step_by(4096) {
        let prefix = &image[..length];
        let vss = scan(prefix);
        for copy in vss.shadow_copies() {
            probe_sector_source(copy, prefix);
        }
    }
}

// --- Multi-store images, diff chains, deleted recovery and snapshot diffs ---
//
// One live volume at offset 0, one catalog at MULTI_CATALOG, and one store
// window per spec (header, block list, range list, bitmaps, stored blocks).
// `misalign` shifts one store's window off every alignment; only the
// catalog offsets can find it. Chain order is creation-time order.

const MULTI_CATALOG: usize = 0x20000;
const MULTI_STORE_BASE: usize = 0x30000;
const MULTI_STRIDE: usize = 0x20000;

const SNAPSHOT_STORE: usize = 0;
const SNAPSHOT_COPY: usize = 2;
const SNAPSHOT_SET: usize = 6;
const SNAPSHOT_KINDS: usize = 9;

/// A distinct GUID for each store and role.
fn snapshot_guid(index: usize, kind: usize) -> [u8; 16] {
    guid(0x10u8.wrapping_add((index * SNAPSHOT_KINDS + kind) as u8))
}

/// Absolute image offset of store `index`'s `slot`-th stored data block
/// (for hand-written descriptors; misalign must be 0).
fn multi_data_abs(index: usize, slot: usize) -> u64 {
    (MULTI_STORE_BASE + index * MULTI_STRIDE + 0x14000 + slot * BLOCK_SIZE) as u64
}

fn multi_store_abs(index: usize) -> u64 {
    (MULTI_STORE_BASE + index * MULTI_STRIDE) as u64
}

/// One store of a multi-store image.
#[derive(Clone)]
struct SnapshotSpec {
    machine: &'static str,
    creation: u64,
    /// Stored data blocks placed in order: original block, block bytes.
    /// With `raw_descriptors` the block numbers are ignored (placement
    /// only) and the descriptors are taken verbatim.
    stored: Vec<(u64, Vec<u8>)>,
    raw_descriptors: Option<Vec<DescSpec>>,
    /// Blocks marked free in the current store bitmap.
    bitmap_free: Vec<u64>,
    /// Blocks marked free in the previous bitmap; `None` writes no previous
    /// bitmap offset into the catalog.
    prev_bitmap_free: Option<Vec<u64>>,
    /// Shifts the store window off every alignment.
    misalign: usize,
}

fn snapshot_spec() -> SnapshotSpec {
    SnapshotSpec {
        machine: "TEST-MACHINE",
        creation: COPY_CREATION,
        stored: Vec::new(),
        raw_descriptors: None,
        bitmap_free: Vec::new(),
        prev_bitmap_free: Some(Vec::new()),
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

/// Build an image with `live` as the shared volume and one VSS store per
/// spec behind a single catalog (chained over as many 16 KiB blocks as the
/// entry pairs need).
fn build_snapshots(specs: &[SnapshotSpec], live: &[u8]) -> (Vec<u8>, Vec<SnapshotRef>) {
    assert!(!specs.is_empty());
    let mut image = vec![0u8; MULTI_STORE_BASE + specs.len() * MULTI_STRIDE + 0x10000];
    let length = live.len().min(ORIGINAL_LENGTH as usize);
    image[..length].copy_from_slice(&live[..length]);
    build_volume_header(&mut image, MULTI_CATALOG as u64);

    let mut refs = Vec::new();
    let mut entry_index = 0usize;
    let catalog_blocks = (2 * specs.len()).div_ceil(127).max(1);
    for block in 0..catalog_blocks {
        let at = MULTI_CATALOG + block * BLOCK_SIZE;
        let next = if block + 1 < catalog_blocks {
            (MULTI_CATALOG + (block + 1) * BLOCK_SIZE) as u64
        } else {
            0
        };
        put_block_header(
            &mut image,
            at,
            2,
            (block * BLOCK_SIZE) as u64,
            at as u64,
            next,
            0,
        );
    }
    let mut catalog_at = || {
        let at = MULTI_CATALOG + (entry_index / 127) * BLOCK_SIZE + 128 + (entry_index % 127) * 128;
        entry_index += 1;
        at
    };

    for (index, spec) in specs.iter().enumerate() {
        assert!(
            spec.stored.len() <= 3,
            "multi-store builder places at most three stored blocks per store"
        );
        let base = MULTI_STORE_BASE + index * MULTI_STRIDE + spec.misalign;
        let header = base;
        let blocklist = base + 0x4000;
        let rangelist = base + 0x8000;
        let bitmap = base + 0xc000;
        let prev_bitmap = base + 0x10000;
        let identifier = snapshot_guid(index, SNAPSHOT_STORE);
        let copy_id = snapshot_guid(index, SNAPSHOT_COPY);
        let set_id = snapshot_guid(index, SNAPSHOT_SET);

        let at = catalog_at();
        put_catalog_copy_entry(&mut image, at, identifier, ORIGINAL_LENGTH, spec.creation);
        let at = catalog_at();
        put_catalog_store_entry(
            &mut image,
            at,
            identifier,
            blocklist as u64,
            header as u64,
            rangelist as u64,
            bitmap as u64,
            FILE_REFERENCE,
            if spec.prev_bitmap_free.is_some() {
                prev_bitmap as u64
            } else {
                0
            },
        );

        build_store_header(
            &mut image,
            header,
            copy_id,
            set_id,
            3,
            1,
            spec.machine,
            spec.machine,
        );
        put_block_header(
            &mut image,
            blocklist,
            RECORD_DIFF_AREA,
            0x4000,
            blocklist as u64,
            0,
            0,
        );
        let descs: Vec<DescSpec> = match &spec.raw_descriptors {
            Some(raw) => raw.clone(),
            None => spec
                .stored
                .iter()
                .enumerate()
                .map(|(slot, (block, _))| {
                    desc_full(
                        *block,
                        multi_data_abs(index, slot) + spec.misalign as u64,
                        header as u64,
                    )
                })
                .collect(),
        };
        put_descriptors(&mut image, blocklist, &descs);
        build_range_block(
            &mut image,
            rangelist,
            0x8000,
            (
                multi_data_abs(index, 0) + spec.misalign as u64,
                0x14000,
                BLOCK_SIZE as u64,
            ),
        );
        build_bitmap_block(&mut image, bitmap, 0xc000, 0, &spec.bitmap_free);
        if let Some(free) = &spec.prev_bitmap_free {
            build_bitmap_block(&mut image, prev_bitmap, 0x10000, 0, free);
        }
        for (slot, (_, data)) in spec.stored.iter().enumerate() {
            let at = base + 0x14000 + slot * BLOCK_SIZE;
            assert_eq!(data.len(), BLOCK_SIZE);
            image[at..at + data.len()].copy_from_slice(data);
        }

        refs.push(SnapshotRef {
            store_offset: header,
            store_id: Guid::from_bytes(identifier),
            copy_id: Guid::from_bytes(copy_id),
            volume_id: Guid::from_bytes(VOLUME_GUID),
        });
    }
    (image, refs)
}

fn copy_refs(copies: &[ShadowCopy]) -> Vec<&ShadowCopy> {
    copies.iter().collect()
}

#[test]
fn scans_multiple_stores() {
    let mut first = snapshot_spec();
    first.machine = "ALPHA";
    first.creation = 133_485_000_000_000_000;
    let mut second = snapshot_spec();
    second.machine = "BETA";
    second.creation = 133_485_222_000_000_000;
    let (image, refs) = build_snapshots(&[first, second], &[]);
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
    let front = snapshot_spec();
    let mut hidden = snapshot_spec();
    hidden.machine = "HIDDEN";
    hidden.misalign = 0x10;
    let hidden_offset = MULTI_STORE_BASE + MULTI_STRIDE + hidden.misalign;
    let (image, refs) = build_snapshots(&[front, hidden], &[]);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 2);
    assert_eq!(vss.stores()[1].offset, hidden_offset as u64);
    assert_eq!(vss.stores()[1].machine, "HIDDEN");
    assert_eq!(vss.stores()[1].shadow_copies.len(), 1);
    assert_eq!(vss.stores()[1].shadow_copies[0].id, refs[1].copy_id);

    // Without its catalog pair the misaligned store is invisible: zero the
    // type-2 entry type of the second store (catalog slot 2).
    let copy_entry = MULTI_CATALOG + 128 + 2 * 128;
    let mut unreferenced = image.clone();
    put_u64(&mut unreferenced, copy_entry, 0);
    assert_eq!(scan(&unreferenced).stores().len(), 1);

    // A block list offset pointing at nothing is a warning on the store,
    // which is otherwise kept.
    let list_entry = MULTI_CATALOG + 128 + 3 * 128;
    let mut broken = image.clone();
    put_u64(&mut broken, list_entry + 8, 0x7f_0000);
    let vss = scan(&broken);
    assert_eq!(vss.stores().len(), 2);
    assert!(
        vss.stores()[1]
            .warnings
            .iter()
            .any(|warning| warning.contains("block list")),
        "{:?}",
        vss.stores()[1].warnings
    );
}

#[test]
fn caps_the_store_count() {
    let specs: Vec<SnapshotSpec> = (0..65).map(|_| snapshot_spec()).collect();
    let (image, _) = build_snapshots(&specs, &[]);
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

#[test]
fn shared_block_lists_are_parsed_once_and_capped() {
    // Seventy stores whose catalog entries all point at store 0's block
    // list, bitmap and header: the scan must not re-parse the shared list
    // per store, and must stop at MAX_STORES kept stores.
    let mut first = snapshot_spec();
    first.stored = vec![(1, vec![0xABu8; BLOCK_SIZE])];
    let specs: Vec<SnapshotSpec> = std::iter::once(first)
        .chain((0..69).map(|_| snapshot_spec()))
        .collect();
    let (mut image, _) = build_snapshots(&specs, &pattern(ORIGINAL_LENGTH as usize));
    let shared_block_list = (multi_store_abs(0) + 0x4000) as u64;
    let shared_bitmap = multi_store_abs(0) + 0xc000;
    let shared_header = multi_store_abs(0);
    for index in 1..70usize {
        let slot = index * 2 + 1;
        let at = MULTI_CATALOG + (slot / 127) * BLOCK_SIZE + 128 + (slot % 127) * 128;
        put_u64(&mut image, at + 8, shared_block_list);
        put_u64(&mut image, at + 32, shared_header);
        put_u64(&mut image, at + 48, shared_bitmap);
    }

    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 64);
    assert!(
        vss.warnings()
            .iter()
            .any(|warning| warning.contains("store limit")),
        "{:?}",
        vss.warnings()
    );
    // The shared list's descriptor resolves in every kept copy.
    let copies = vss.shadow_copies();
    assert_eq!(copies.len(), 64);
    assert_eq!(copies[0].blocks, copies[1].blocks);
    assert!(!copies[1].blocks.is_empty());
    let mut buffer = [0u8; 16];
    assert_eq!(
        vss.read_shadow(&image, copies[1], BLOCK_SIZE as u64, &mut buffer),
        Some(16)
    );
    assert_eq!(buffer, [0xABu8; 16]);
}

#[test]
fn store_info_size_is_ignored() {
    // libvshadow ignores the header information-size field: zero and small
    // values still yield the store.
    for info_size in [0u64, 1, 42] {
        let mut image = build_image();
        put_u64(&mut image, STORE_OFFSET + 48, info_size);
        let vss = scan(&image);
        assert_eq!(vss.stores().len(), 1, "info_size {info_size}");
        assert_eq!(vss.shadow_copies().len(), 1);
    }

    // An out-of-range operating machine size parses as an empty machine,
    // not a dropped store.
    let mut image = build_image();
    put_u16(&mut image, STORE_OFFSET + 128 + 64, 0xFFFF);
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    assert_eq!(vss.stores()[0].machine, "");
}

#[test]
fn looks_like_store_probe() {
    assert!(hexcraft::vss::looks_like_store(&build_image()));
    assert!(!hexcraft::vss::looks_like_store(&[]));
    assert!(!hexcraft::vss::looks_like_store(&vec![0u8; 0x4000]));
    assert!(!hexcraft::vss::looks_like_store(b"vss\x01\x02\x00\x00\x00"));
}

fn chain_specs() -> (Vec<SnapshotSpec>, [Guid; 3], Vec<u8>) {
    let live = pattern(ORIGINAL_LENGTH as usize);
    let base_creation = 133_485_000_000_000_000u64;
    let mut first = snapshot_spec();
    first.creation = base_creation;
    first.stored = vec![(2, vec![0x11; BLOCK_SIZE])];
    let mut second = snapshot_spec();
    second.creation = base_creation + 10_000_000;
    second.stored = vec![(2, vec![0x22; BLOCK_SIZE]), (3, vec![0x23; BLOCK_SIZE])];
    let mut third = snapshot_spec();
    third.creation = base_creation + 20_000_000;
    third.stored = vec![(3, vec![0x33; BLOCK_SIZE])];
    let ids = [
        Guid::from_bytes(snapshot_guid(0, SNAPSHOT_COPY)),
        Guid::from_bytes(snapshot_guid(1, SNAPSHOT_COPY)),
        Guid::from_bytes(snapshot_guid(2, SNAPSHOT_COPY)),
    ];
    (vec![first, second, third], ids, live)
}

#[test]
fn resolves_and_layers_a_diff_chain() {
    let (specs, ids, live) = chain_specs();
    let (image, _) = build_snapshots(&specs, &live);
    let vss = scan(&image);
    let head = vss.shadow_copy_by_id(ids[2]).expect("head");

    let chain = vss.shadow_chain(head).expect("chain");
    assert_eq!(chain.len(), 3);
    assert!(!chain.is_empty());
    let chain_ids: Vec<Guid> = chain.copies().iter().map(|copy| copy.id).collect();
    assert_eq!(chain_ids, ids.to_vec());
    assert_eq!(chain.base().map(|copy| copy.id), Some(ids[0]));
    assert_eq!(chain.head().map(|copy| copy.id), Some(ids[2]));
    // The links come from creation order: each copy's previous is the next
    // older copy.
    assert_eq!(
        vss.shadow_copy_by_id(ids[1]).expect("middle").previous,
        ids[0]
    );
    assert_eq!(
        vss.shadow_copy_by_id(ids[0]).expect("old").previous,
        Guid::NIL
    );

    // The head is the newest snapshot: only its own store applies over the
    // live volume (block 3 = 0x33; block 2 is live again, the older stores'
    // versions belong to older snapshots).
    let mut expected = image[..ORIGINAL_LENGTH as usize].to_vec();
    expected[3 * BLOCK_SIZE..4 * BLOCK_SIZE].fill(0x33);
    assert_eq!(chain.materialize(&image, 0).expect("materialize"), expected);
    assert_eq!(
        vss.materialize_chain(&image, head, 0).expect("chain"),
        expected
    );

    // The oldest snapshot resolves through every newer store: its own
    // block 2 (0x11) wins there, and block 3 comes from the middle store
    // (0x23), the first newer store that describes it.
    let oldest = vss.shadow_copy_by_id(ids[0]).expect("old");
    let single = vss.shadow_chain(oldest).expect("single");
    assert_eq!(single.len(), 1);
    let mut alone = image[..ORIGINAL_LENGTH as usize].to_vec();
    alone[2 * BLOCK_SIZE..3 * BLOCK_SIZE].fill(0x11);
    alone[3 * BLOCK_SIZE..4 * BLOCK_SIZE].fill(0x23);
    assert_eq!(single.materialize(&image, 0).expect("materialize"), alone);
}

#[test]
fn chain_errors_are_typed() {
    let (specs, _, live) = chain_specs();
    let (image, _) = build_snapshots(&specs, &live);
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
    let (specs, ids, live) = chain_specs();
    let (image, _) = build_snapshots(&specs, &live);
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
    // One live volume (the newer image, as the volume stands now); the
    // older store holds the base image's single NTFS block as its copy-on
    // -write backup, so the older snapshot reads base and the newer
    // snapshot reads live.
    let mut older_spec = snapshot_spec();
    older_spec.creation = COPY_CREATION;
    older_spec.stored = vec![(0, base.clone())];
    let mut newer_spec = snapshot_spec();
    newer_spec.creation = COPY_CREATION + 10_000_000;
    let (image, refs) = build_snapshots(&[older_spec, newer_spec], &newer);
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
    let (image, refs) = build_snapshots(&[snapshot_spec(), snapshot_spec()], &[]);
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
    let (specs, _, live) = chain_specs();
    let (image, _) = build_snapshots(&specs, &live);
    // Corrupt a store-location offset and a creation time in the catalog.
    let block_list = MULTI_CATALOG + 128 + 128 + 8;
    let creation = MULTI_CATALOG + 128 + 48;
    for field in [block_list, creation] {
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

// --- Real-layout reading rules: overlays, forwarders, zero-fill ---

fn read_copy_block(image: &[u8], copy: &ShadowCopy, block: u64) -> Vec<u8> {
    let mut buffer = vec![0u8; BLOCK_SIZE];
    let reader = ShadowReader::new(image, copy);
    reader
        .read_at(block * BLOCK_SIZE as u64, &mut buffer)
        .expect("read block");
    buffer
}

#[test]
fn overlay_forwarder_and_zero_fill_rules() {
    let blk = |tag: u8| vec![tag; BLOCK_SIZE];
    let live = pattern(ORIGINAL_LENGTH as usize);

    // Older store: block 2 saved; block 5 forwards to block 6 of the
    // next store.
    let mut older = snapshot_spec();
    older.creation = COPY_CREATION;
    older.stored = vec![(2, blk(0xB1))];
    older.raw_descriptors = Some(vec![
        desc_full(2, multi_data_abs(0, 0), multi_store_abs(0)),
        DescSpec {
            orig: 5 * BLOCK_SIZE as u64,
            rel: 6 * BLOCK_SIZE as u64,
            store: 0,
            flags: 0x01,
            alloc: 0,
        },
    ]);

    // Newer store: block 1 saved; block 4 saved with an overlay of its
    // first 512 bytes; block 3 free in its bitmap with no previous bitmap.
    let mut newer = snapshot_spec();
    newer.creation = COPY_CREATION + 10_000_000;
    newer.stored = vec![(1, blk(0xA2)), (4, blk(0xC2)), (4, blk(0xD2))];
    newer.raw_descriptors = Some(vec![
        desc_full(1, multi_data_abs(1, 0), multi_store_abs(1)),
        desc_full(4, multi_data_abs(1, 1), multi_store_abs(1)),
        DescSpec {
            orig: 4 * BLOCK_SIZE as u64,
            rel: 1,
            store: multi_data_abs(1, 2),
            flags: 0x02,
            alloc: 0x1,
        },
    ]);
    newer.bitmap_free = vec![3];
    newer.prev_bitmap_free = None;

    let (image, _) = build_snapshots(&[older, newer], &live);
    let vss = scan(&image);
    assert!(vss.warnings().is_empty(), "{:?}", vss.warnings());
    let copies = vss.shadow_copies();
    let (old_copy, new_copy) = (copies[0], copies[1]);
    let live_block = |block: usize| image[block * BLOCK_SIZE..(block + 1) * BLOCK_SIZE].to_vec();

    // A block only the newer store describes falls through from the older.
    assert_eq!(read_copy_block(&image, new_copy, 1), blk(0xA2));
    assert_eq!(read_copy_block(&image, old_copy, 1), blk(0xA2));
    // A block only the older store describes is live in the newer snapshot.
    assert_eq!(read_copy_block(&image, old_copy, 2), blk(0xB1));
    assert_eq!(read_copy_block(&image, new_copy, 2), live_block(2));
    // Zero-fill applies only when the newest store is the snapshot.
    assert_eq!(read_copy_block(&image, new_copy, 3), vec![0u8; BLOCK_SIZE]);
    assert_eq!(read_copy_block(&image, old_copy, 3), live_block(3));
    // The overlay applies only in its own store.
    let mut overlaid = blk(0xC2);
    overlaid[..512].fill(0xD2);
    assert_eq!(read_copy_block(&image, new_copy, 4), overlaid);
    assert_eq!(read_copy_block(&image, old_copy, 4), blk(0xC2));
    // The forwarder re-reads block 6 of the next store, which is live.
    assert_eq!(read_copy_block(&image, old_copy, 5), live_block(6));
    assert_eq!(read_copy_block(&image, new_copy, 5), live_block(5));
}

#[test]
fn successive_overlay_descriptors_extend() {
    // Two overlay descriptors for one block, pointing at the same stored
    // block, OR their allocation bitmaps together.
    let base_block = vec![0xC2u8; BLOCK_SIZE];
    let overlay_block = vec![0xD2u8; BLOCK_SIZE];
    let descs = vec![
        desc_full(2, DATA_OFFSET as u64, STORE_OFFSET as u64),
        DescSpec {
            orig: 2 * BLOCK_SIZE as u64,
            rel: 1,
            store: (DATA_OFFSET + BLOCK_SIZE) as u64,
            flags: 0x02,
            alloc: 0b01,
        },
        DescSpec {
            orig: 2 * BLOCK_SIZE as u64,
            rel: 1,
            store: (DATA_OFFSET + BLOCK_SIZE) as u64,
            flags: 0x02,
            alloc: 0b10,
        },
    ];
    let image = build_single(
        &pattern(ORIGINAL_LENGTH as usize),
        &descs,
        &[
            (DATA_OFFSET, &base_block),
            (DATA_OFFSET + BLOCK_SIZE, &overlay_block),
        ],
        &[],
    );
    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    let block = read_copy_block(&image, copy, 2);
    assert_eq!(&block[..1024], &[0xD2u8; 1024][..]);
    assert_eq!(&block[1024..], &[0xC2u8; BLOCK_SIZE - 1024][..]);
}

#[test]
fn block_list_and_bitmap_chains_are_followed() {
    let mut image = build_image();
    // A second block-list block describing block 3, chained from the first.
    let second_list = 0x44000usize;
    put_block_header(
        &mut image,
        second_list,
        RECORD_DIFF_AREA,
        0x8000,
        second_list as u64,
        0,
        0,
    );
    put_u64(&mut image, BLOCKLIST_OFFSET + 40, second_list as u64);
    let stored_at = 0x48000usize;
    put_descriptors(
        &mut image,
        second_list,
        &[desc_full(3, stored_at as u64, STORE_OFFSET as u64)],
    );
    image[stored_at..stored_at + BLOCK_SIZE].fill(0xEE);

    // A second bitmap block chained from the first (its bits continue past
    // the first block's 16256 bytes); block 7's free bit is in the first
    // block, and with no previous bitmap the snapshot zero-fills it.
    let second_bitmap = 0x4c000usize;
    put_u64(&mut image, BITMAP_OFFSET + 40, second_bitmap as u64);
    build_bitmap_block(&mut image, second_bitmap, 0x10000, 0, &[7]);
    image[BITMAP_OFFSET + 128] |= 0x80;
    put_u64(&mut image, CATALOG_OFFSET + 256 + 72, 0);

    let vss = scan(&image);
    let copy = vss.shadow_copies()[0];
    assert_eq!(read_copy_block(&image, copy, 3), vec![0xEEu8; BLOCK_SIZE]);
    assert_eq!(read_copy_block(&image, copy, 7), vec![0u8; BLOCK_SIZE]);
    // Block 6's descriptor is not used and its bit is clear: live data.
    assert_eq!(
        read_copy_block(&image, copy, 6),
        image[6 * BLOCK_SIZE..7 * BLOCK_SIZE].to_vec()
    );
}

#[test]
fn legacy_compact_layout_still_scans() {
    // The pre-real-layout compact model, kept as a scanner fallback for
    // synthetic fixtures (see the module docs in src/vss.rs).
    let mut image = vec![0u8; 0x20000];
    let store_guid = guid(0x10);
    let set_guid = guid(0x30);
    let copy_guid = guid(0x40);
    let volume_guid = guid(0x60);

    let store = 0x1000usize;
    image[store..store + 3].copy_from_slice(b"vss");
    image[store + 3] = 1;
    put_u32(&mut image, store + 4, 1);
    put_u32(&mut image, store + 8, 0x200);
    put_u32(&mut image, store + 12, 1);
    put_guid(&mut image, store + 16, store_guid);
    put_u64(&mut image, store + 32, COPY_CREATION);
    put_guid(&mut image, store + 40, set_guid);
    put_u32(&mut image, store + 56, 3);
    put_u64(&mut image, store + 64, 0x400);
    put_u64(&mut image, store + 72, 0x300);
    put_guid(&mut image, store + 80, guid(0x20));

    let volume = 0x1200usize;
    image[volume..volume + 4].copy_from_slice(b"SIVI");
    put_u32(&mut image, volume + 4, 2);
    put_u32(&mut image, volume + 8, 1);
    put_u32(&mut image, volume + 12, 1);
    put_u32(&mut image, volume + 16, SECTOR as u32);
    put_u64(&mut image, volume + 24, COPY_CREATION);
    put_guid(&mut image, volume + 32, copy_guid);
    put_guid(&mut image, volume + 48, volume_guid);
    put_utf16z(&mut image, volume + 64, r"\\?\Volume{legacy}\");

    let catalog = 0x1400usize;
    let entry = |image: &mut [u8], at: usize, entry_type: u32, id: [u8; 16], name: [u8; 16]| {
        put_u32(image, at, entry_type);
        put_u32(image, at + 4, 0x100);
        put_guid(image, at + 8, id);
        put_guid(image, at + 24, name);
    };
    entry(&mut image, catalog, ENTRY_VOLUME, volume_guid, guid(0x70));
    put_u64(&mut image, catalog + 40, 0x10000);
    put_u64(&mut image, catalog + 48, 0x8000);
    put_u64(&mut image, catalog + 56, FILE_REFERENCE);
    entry(
        &mut image,
        catalog + 0x100,
        ENTRY_STORE,
        copy_guid,
        guid(0x50),
    );
    put_u64(&mut image, catalog + 0x100 + 80, COPY_CREATION);
    entry(
        &mut image,
        catalog + 0x200,
        ENTRY_DIFF_AREA,
        guid(0x80),
        guid(0x90),
    );
    put_u64(&mut image, catalog + 0x200 + 64, 0x8000);
    put_u64(&mut image, catalog + 0x200 + 72, 0x4000);

    let diff = 0x8000usize;
    image[diff..diff + 3].copy_from_slice(b"vss");
    image[diff + 3] = 1;
    put_u32(&mut image, diff + 4, 3);
    put_u64(&mut image, diff + 8, 0x1000);
    put_u64(&mut image, diff + 16, 0x200);
    put_u64(&mut image, diff + 24, 1);
    put_u64(&mut image, diff + 32, 0x300);
    put_u64(&mut image, diff + 40, 24);
    put_u64(&mut image, diff + 48, 0x1000);
    image[diff + 0x200] = 0b10;
    put_u64(&mut image, diff + 0x300, 1);
    put_u64(&mut image, diff + 0x300 + 8, 0);
    put_u64(&mut image, diff + 0x300 + 16, 1);
    image[diff + 0x1000..diff + 0x1000 + 0x1000].fill(0xAB);
    for index in 0..0x8000 {
        image[0x10000 + index] = (index % 251) as u8;
    }

    assert!(hexcraft::vss::looks_like_store(&image));
    let vss = scan(&image);
    assert_eq!(vss.stores().len(), 1);
    let copy = vss.shadow_copies()[0];
    assert_eq!(copy.id, Guid::from_bytes(copy_guid));
    assert_eq!(copy.stored_for(1), Some(0));
    // Legacy layout: the bitmap's set bit (block 1) is the stored count.
    assert!(!copy.real_layout);
    assert_eq!(copy.stored_block_count(), 1);
    assert_eq!(
        vss.stores()[0]
            .diff_area
            .as_ref()
            .expect("diff area")
            .stored_block_count(),
        1
    );
    let mut buffer = [0u8; 16];
    assert_eq!(vss.read_shadow(&image, copy, 0x1000, &mut buffer), Some(16));
    assert_eq!(buffer, [0xAB; 16]);
}
