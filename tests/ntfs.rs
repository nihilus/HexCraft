//! A small synthetic NTFS image built by hand, so the reader is exercised
//! against known bytes without shipping a binary fixture.

use hexcraft::filevault::TripleDes;
use hexcraft::luks::Aes;
use hexcraft::ntfs::{
    ATTR_ATTRIBUTE_LIST, ATTR_BITMAP, ATTR_DATA, ATTR_EA, ATTR_EA_INFORMATION, ATTR_FILE_NAME,
    ATTR_INDEX_ALLOCATION, ATTR_INDEX_ROOT, ATTR_LOGGED_UTILITY_STREAM, ATTR_OBJECT_ID,
    ATTR_REPARSE_POINT, ATTR_SECURITY_DESCRIPTOR, ATTR_STANDARD_INFORMATION, ATTR_VOLUME_NAME,
    EfsFieldKind, EfsKey, Entry, Ntfs, NtfsError, REPARSE_TAG_MOUNT_POINT, REPARSE_TAG_SYMLINK,
    RecordMetadata, Timestamps,
};

fn test_fixture_path(relative: &str) -> std::path::PathBuf {
    let base = std::env::var_os("HEXCRAFT_TEST_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hexcraft-test-fixtures"));
    base.join(relative)
}

const SECTOR: usize = 512;
const CLUSTER: usize = 512;
const RECORD: usize = 512;
const TOTAL_SECTORS: u64 = 64;
const MFT_LCN: u64 = 2;
const MFT_MIRROR_LCN: u64 = 63;
const MFT_RECORDS: usize = 24;
const DATA_LCN: u64 = 32;
/// First cluster of the compressed file's first compression unit.
const PACKED_LCN: u64 = 33;
/// The compressed file's second unit.
const PACKED2_LCN: u64 = 42;
/// The EFS file's data.
const SECRET_LCN: u64 = 43;
/// A deleted file's own cluster, holding the same pattern as the live
/// file at [`DATA_LCN`] but not claimed by any live record.
const GONE_DATA_LCN: u64 = 46;
const MFT_OFFSET: usize = MFT_LCN as usize * CLUSTER;
const SERIAL: u64 = 0x1234_5678_9ABC_DEF0;
const SEQ: u16 = 1;

const ROOT: u64 = 5;
const HELLO: u64 = 6;
const BIG: u64 = 7;
const SUB: u64 = 8;
const INNER: u64 = 9;
const PACKED: u64 = 12;
const SECRET: u64 = 13;
/// Base record whose attributes live in extension records, followed through
/// its $ATTRIBUTE_LIST.
const EXTENDED: u64 = 14;
/// Extension record holding $STANDARD_INFORMATION and $SECURITY_DESCRIPTOR.
const EXT_SECURITY: u64 = 15;
/// Extension record holding $OBJECT_ID, $REPARSE_POINT, $EA and a stream.
const EXT_DATA: u64 = 16;
/// Deleted record that kept metadata attributes.
const GONE_ATTRS: u64 = 17;

// Deleted records: their MFT in-use flag is clear.
const GONE: u64 = 1;
const LOST: u64 = 2;
const BIG_GONE: u64 = 4;
const REALLOCATED: u64 = 10;
const BROKEN: u64 = 11;

const ZONE_ID: &[u8] = b"[ZoneTransfer]\r\nZoneId=3";
const J_SIZE: u64 = 100;
const REALLOCATED_LCN: u64 = 1000;

/// One compression unit is 16 clusters, the field value real NTFS uses.
const COMPRESSION_UNIT_FIELD: u16 = 4;
const FLAG_COMPRESSED: u16 = 0x0001;
const FLAG_ENCRYPTED: u16 = 0x4000;
const PACKED_SIZE: usize = 8192 + 500 + 200;
const SECRET_SIZE: u64 = 11;
const SECRET_TEXT: &[u8] = b"top secret";

const CREATED: u64 = 133_000_000_000_000_000;
const MODIFIED: u64 = 133_000_000_100_000_000;
const MFT_MODIFIED: u64 = 133_000_000_200_000_000;
const ACCESSED: u64 = 133_000_000_300_000_000;

/// $FILE_NAME timestamps for records whose two timestamp sources must differ:
/// created, modified, MFT modified, accessed.
const FN_TIMES: [u64; 4] = [
    132_100_000_000_000_000,
    132_100_000_100_000_000,
    132_100_000_200_000_000,
    132_100_000_300_000_000,
];

const OBJECT_ID: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

const EXT_OBJECT_ID: [u8; 16] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
];
const BIRTH_VOLUME_ID: [u8; 16] = [0xA0; 16];
const BIRTH_OBJECT_ID: [u8; 16] = [0xB0; 16];
const DOMAIN_ID: [u8; 16] = [0xC0; 16];
const DELETED_OBJECT_ID: [u8; 16] = [
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
];

const SYMLINK_SUBSTITUTE: &str = r"\??\C:\Windows";
const SYMLINK_PRINT: &str = r"C:\Windows";
const MOUNT_SUBSTITUTE: &str = r"\??\C:\mnt";
const MOUNT_PRINT: &str = r"C:\mnt";

fn build_image() -> Vec<u8> {
    build_image_with_compression_unit(COMPRESSION_UNIT_FIELD)
}

fn build_image_with_compression_unit(compression_unit: u16) -> Vec<u8> {
    let mut image = vec![0u8; TOTAL_SECTORS as usize * SECTOR];
    write_boot(&mut image);

    let owner = sid(5, &[21, 1000, 2000, 3000, 500]);
    let group = sid(5, &[32, 544]);
    let everyone = sid(1, &[0]);
    let system = sid(5, &[18]);
    let dacl = acl(&[
        ace(0x00, 0x001F_01FF, &owner),
        ace(0x01, 0x0000_0002, &everyone),
    ]);
    let sacl = acl(&[ace(0x02, 0x0000_0040, &owner)]);
    let descriptor = security_descriptor(Some(&owner), Some(&group), Some(&dacl), Some(&sacl));
    let deleted_dacl = acl(&[ace(0x00, 0x001F_01FF, &system)]);
    let deleted_descriptor = security_descriptor(Some(&system), None, Some(&deleted_dacl), None);
    let ext_eas: [(&str, &[u8]); 2] = [("foo", &b"bar"[..]), ("user.test", &b"v"[..])];
    let ext_ea_value = ea_value(&ext_eas);
    let ext_ea_unpacked = ext_eas
        .iter()
        .map(|(name, value)| name.len() + value.len())
        .sum::<usize>() as u32;
    let gone_eas: [(&str, &[u8]); 1] = [("user.test", &b"v"[..])];
    let gone_ea_value = ea_value(&gone_eas);

    let mut root_entries = Vec::new();
    root_entries.extend(index_entry(
        child_ref(HELLO),
        &file_name_value_at(ROOT, "hello.txt", 1, 5, FN_TIMES),
    ));
    root_entries.extend(index_entry(
        child_ref(BIG),
        &file_name_value(ROOT, "big.bin", 1, 600),
    ));
    root_entries.extend(index_entry(
        child_ref(SUB),
        &file_name_value(ROOT, "sub", 1, 0),
    ));
    root_entries.extend(index_entry(
        child_ref(EXTENDED),
        &file_name_value(ROOT, "ext", 1, 0),
    ));
    root_entries.extend(index_end());

    let mut sub_entries = Vec::new();
    sub_entries.extend(index_entry(
        child_ref(INNER),
        &file_name_value(SUB, "inner.txt", 1, 6),
    ));
    sub_entries.extend(index_entry(
        child_ref(PACKED),
        &file_name_value(SUB, "packed.bin", 1, PACKED_SIZE as u64),
    ));
    sub_entries.extend(index_entry(
        child_ref(SECRET),
        &file_name_value(SUB, "secret.txt", 1, SECRET_SIZE),
    ));
    sub_entries.extend(index_end());

    let records: Vec<(usize, Vec<u8>)> = vec![
        (
            0,
            build_record(
                1,
                SEQ,
                &[nonresident_attr(
                    ATTR_DATA,
                    &[(MFT_RECORDS as u64, Some(MFT_LCN))],
                    MFT_RECORDS as u64 * RECORD as u64,
                )],
                0x0001,
            ),
        ),
        (
            3,
            build_record(
                1,
                SEQ,
                &[resident_attr(ATTR_VOLUME_NAME, &utf16("TESTVOL"))],
                0x0002,
            ),
        ),
        (
            ROOT as usize,
            build_record(3, SEQ, &[index_root_attr(&root_entries)], 0x0003),
        ),
        (
            HELLO as usize,
            build_record(
                1,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value_at(ROOT, "hello.txt", 1, 5, FN_TIMES),
                    ),
                    resident_attr(ATTR_DATA, b"Hello"),
                    resident_attr_named(ATTR_DATA, "Zone.Identifier", ZONE_ID),
                    resident_attr(ATTR_OBJECT_ID, &OBJECT_ID),
                ],
                0x0004,
            ),
        ),
        (
            BIG as usize,
            build_record(
                1,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "big.bin", 1, 600)),
                    nonresident_attr(ATTR_DATA, &[(1, Some(DATA_LCN)), (1, None)], 600),
                    nonresident_attr_named(ATTR_DATA, "$J", &[(1, Some(DATA_LCN))], J_SIZE),
                    // The second extent of "$J": one stream, listed once.
                    nonresident_attr_extent(ATTR_DATA, "$J", 1, &[(1, Some(DATA_LCN))], 0, 0, 0),
                ],
                0x0005,
            ),
        ),
        (
            SUB as usize,
            build_record(3, SEQ, &[index_root_attr(&sub_entries)], 0x0006),
        ),
        (
            INNER as usize,
            build_record(
                1,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(ATTR_FILE_NAME, &file_name_value(SUB, "inner.txt", 1, 6)),
                    resident_attr(ATTR_DATA, b"inside"),
                ],
                0x0007,
            ),
        ),
        (
            GONE as usize,
            build_record(
                0x0002,
                SEQ,
                &[resident_attr(
                    ATTR_FILE_NAME,
                    &file_name_value(ROOT, "gone", 1, 0),
                )],
                0x0008,
            ),
        ),
        (
            LOST as usize,
            build_record(
                0,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value_at(GONE, "lost.txt", 1, 9, FN_TIMES),
                    ),
                    resident_attr(ATTR_DATA, b"lost data"),
                    resident_attr_named(ATTR_DATA, "Zone.Identifier", ZONE_ID),
                    nonresident_attr_full(
                        ATTR_DATA,
                        "$EFS",
                        &[(1, Some(DATA_LCN))],
                        10,
                        FLAG_ENCRYPTED,
                        0,
                    ),
                ],
                0x0009,
            ),
        ),
        (
            BIG_GONE as usize,
            build_record(
                0,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value(ROOT, "big-gone.bin", 1, 600),
                    ),
                    nonresident_attr(ATTR_DATA, &[(1, Some(GONE_DATA_LCN)), (1, None)], 600),
                ],
                0x000A,
            ),
        ),
        (
            REALLOCATED as usize,
            build_record(
                0,
                SEQ,
                &[
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value(ROOT, "reallocated.bin", 1, 512),
                    ),
                    nonresident_attr_full(
                        ATTR_DATA,
                        "",
                        &[(1, Some(REALLOCATED_LCN))],
                        512,
                        FLAG_COMPRESSED,
                        0,
                    ),
                ],
                0x000B,
            ),
        ),
        (
            BROKEN as usize,
            build_record(
                0,
                SEQ,
                &[
                    resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "broken.txt", 1, 4)),
                    resident_attr_flags(ATTR_DATA, "", b"oops", FLAG_ENCRYPTED),
                ],
                0x000C,
            ),
        ),
        (
            PACKED as usize,
            build_record(
                1,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value(ROOT, "packed.bin", 1, PACKED_SIZE as u64),
                    ),
                    nonresident_attr_full(
                        ATTR_DATA,
                        "",
                        &[
                            (9, Some(PACKED_LCN)),
                            (7, None),
                            (1, Some(PACKED2_LCN)),
                            (15, None),
                            (16, None),
                        ],
                        PACKED_SIZE as u64,
                        FLAG_COMPRESSED,
                        compression_unit,
                    ),
                ],
                0x000D,
            ),
        ),
        (
            SECRET as usize,
            build_record(
                1,
                SEQ,
                &[
                    standard_info_attr(),
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value(ROOT, "secret.txt", 1, SECRET_SIZE),
                    ),
                    nonresident_attr_full(
                        ATTR_DATA,
                        "",
                        &[(1, Some(SECRET_LCN))],
                        SECRET_SIZE,
                        FLAG_ENCRYPTED,
                        0,
                    ),
                ],
                0x000E,
            ),
        ),
        (
            EXTENDED as usize,
            build_record(
                1,
                SEQ,
                &[
                    resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "ext", 1, 0)),
                    attribute_list_attr(&[
                        (ATTR_STANDARD_INFORMATION, "", 0, EXT_SECURITY, 0x0101),
                        (ATTR_SECURITY_DESCRIPTOR, "", 0, EXT_SECURITY, 0x0102),
                        (ATTR_OBJECT_ID, "", 0, EXT_DATA, 0x0201),
                        (ATTR_REPARSE_POINT, "", 0, EXT_DATA, 0x0202),
                        (ATTR_EA_INFORMATION, "", 0, EXT_DATA, 0x0203),
                        (ATTR_EA, "", 0, EXT_DATA, 0x0204),
                        (ATTR_DATA, "$ALT", 0, EXT_DATA, 0x0205),
                    ]),
                ],
                0x0010,
            ),
        ),
        (
            EXT_SECURITY as usize,
            build_record(
                1,
                SEQ,
                &[
                    with_attribute_id(
                        standard_info_attr_with_security(&owner, &group, &dacl, &sacl),
                        0x0101,
                    ),
                    with_attribute_id(resident_attr(ATTR_SECURITY_DESCRIPTOR, &descriptor), 0x0102),
                ],
                0x0011,
            ),
        ),
        (
            EXT_DATA as usize,
            build_record(
                1,
                SEQ,
                &[
                    with_attribute_id(
                        resident_attr(
                            ATTR_OBJECT_ID,
                            &object_id_value(
                                &EXT_OBJECT_ID,
                                Some(&BIRTH_VOLUME_ID),
                                Some(&BIRTH_OBJECT_ID),
                                Some(&DOMAIN_ID),
                            ),
                        ),
                        0x0201,
                    ),
                    with_attribute_id(
                        reparse_attr(
                            REPARSE_TAG_SYMLINK,
                            SYMLINK_SUBSTITUTE,
                            SYMLINK_PRINT,
                            Some(0),
                        ),
                        0x0202,
                    ),
                    with_attribute_id(
                        ea_information_attr(ext_ea_value.len() as u16, 0, ext_ea_unpacked),
                        0x0203,
                    ),
                    with_attribute_id(resident_attr(ATTR_EA, &ext_ea_value), 0x0204),
                    with_attribute_id(
                        resident_attr_named(ATTR_DATA, "$ALT", b"extension data"),
                        0x0205,
                    ),
                ],
                0x0012,
            ),
        ),
        (
            GONE_ATTRS as usize,
            build_record(
                0,
                SEQ,
                &[
                    resident_attr(
                        ATTR_FILE_NAME,
                        &file_name_value(ROOT, "gone-attrs.txt", 1, 0),
                    ),
                    resident_attr(
                        ATTR_EA_INFORMATION,
                        &ea_information_value(gone_ea_value.len() as u16, 0, 10),
                    ),
                    resident_attr(ATTR_EA, &gone_ea_value),
                    resident_attr(ATTR_OBJECT_ID, &DELETED_OBJECT_ID),
                    reparse_attr(REPARSE_TAG_MOUNT_POINT, MOUNT_SUBSTITUTE, MOUNT_PRINT, None),
                    resident_attr(ATTR_SECURITY_DESCRIPTOR, &deleted_descriptor),
                ],
                0x0013,
            ),
        ),
    ];
    for (index, record) in records {
        let offset = MFT_OFFSET + index * RECORD;
        image[offset..offset + RECORD].copy_from_slice(&record);
    }

    let data_offset = DATA_LCN as usize * CLUSTER;
    image[data_offset..data_offset + CLUSTER].copy_from_slice(&data_pattern());
    let gone_offset = GONE_DATA_LCN as usize * CLUSTER;
    image[gone_offset..gone_offset + CLUSTER].copy_from_slice(&data_pattern());

    // Unit 0: a full raw chunk followed by a compressed one; the rest of the
    // 16 clusters is a sparse tail.
    let mut unit = lznt1_raw_chunk(&head());
    unit.extend_from_slice(&lznt1_pattern_chunk(b"ABCD", 4096));
    let packed_offset = PACKED_LCN as usize * CLUSTER;
    image[packed_offset..packed_offset + unit.len()].copy_from_slice(&unit);

    // Unit 1: one compressed chunk in one cluster, then 15 sparse clusters.
    let second = lznt1_pattern_chunk(b"XY", 500);
    let second_offset = PACKED2_LCN as usize * CLUSTER;
    image[second_offset..second_offset + second.len()].copy_from_slice(&second);

    // Unit 2 is entirely sparse, so the file's tail reads as zeros.

    let secret_offset = SECRET_LCN as usize * CLUSTER;
    image[secret_offset..secret_offset + SECRET_TEXT.len()].copy_from_slice(SECRET_TEXT);
    image
}

fn write_boot(image: &mut [u8]) {
    image[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
    image[3..11].copy_from_slice(b"NTFS    ");
    put_u16(image, 11, SECTOR as u16);
    image[13] = 1;
    image[21] = 0xF8;
    put_u16(image, 24, 63);
    put_u16(image, 26, 255);
    put_u64(image, 40, TOTAL_SECTORS);
    put_u64(image, 48, MFT_LCN);
    put_u64(image, 56, MFT_MIRROR_LCN);
    image[64] = 1;
    image[68] = 1;
    put_u64(image, 72, SERIAL);
    image[510] = 0x55;
    image[511] = 0xAA;
}

fn build_record(flags: u16, sequence: u16, attributes: &[Vec<u8>], usn: u16) -> Vec<u8> {
    let mut record = record_header(flags, sequence);
    for attribute in attributes {
        record.extend_from_slice(attribute);
    }
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let used = record.len();
    assert!(
        used <= RECORD,
        "MFT record overflows {RECORD} bytes: {used}"
    );
    put_u32(&mut record, 24, used as u32);
    put_u32(&mut record, 28, RECORD as u32);
    record.resize(RECORD, 0);

    let saved = [record[RECORD - 2], record[RECORD - 1]];
    put_u16(&mut record, 48, usn);
    put_u16(&mut record, 50, u16::from_le_bytes(saved));
    put_u16(&mut record, RECORD - 2, usn);
    record
}

fn record_header(flags: u16, sequence: u16) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(b"FILE");
    header.extend_from_slice(&48u16.to_le_bytes());
    header.extend_from_slice(&2u16.to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes());
    header.extend_from_slice(&sequence.to_le_bytes());
    header.extend_from_slice(&1u16.to_le_bytes());
    header.extend_from_slice(&56u16.to_le_bytes());
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes());
    header.extend_from_slice(&(RECORD as u32).to_le_bytes());
    header.extend_from_slice(&0u64.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    // USA (4 bytes for two entries) and padding up to the first attribute.
    header.resize(56, 0);
    header
}

fn resident_attr(type_code: u32, value: &[u8]) -> Vec<u8> {
    resident_attr_named(type_code, "", value)
}

fn resident_attr_named(type_code: u32, name: &str, value: &[u8]) -> Vec<u8> {
    resident_attr_flags(type_code, name, value, 0)
}

fn resident_attr_flags(type_code: u32, name: &str, value: &[u8], flags: u16) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 24usize;
    let value_offset = align8(name_offset + name.len() * 2);
    let total = align8(value_offset + value.len());
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(0);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&flags.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&(value.len() as u32).to_le_bytes());
    attribute.extend_from_slice(&(value_offset as u16).to_le_bytes());
    attribute.push(0);
    attribute.push(0);
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(value_offset, 0);
    attribute.extend_from_slice(value);
    attribute.resize(total, 0);
    attribute
}

fn nonresident_attr(type_code: u32, runs: &[(u64, Option<u64>)], real_size: u64) -> Vec<u8> {
    nonresident_attr_full(type_code, "", runs, real_size, 0, 0)
}

fn nonresident_attr_named(
    type_code: u32,
    name: &str,
    runs: &[(u64, Option<u64>)],
    real_size: u64,
) -> Vec<u8> {
    nonresident_attr_full(type_code, name, runs, real_size, 0, 0)
}

fn nonresident_attr_full(
    type_code: u32,
    name: &str,
    runs: &[(u64, Option<u64>)],
    real_size: u64,
    flags: u16,
    compression_unit: u16,
) -> Vec<u8> {
    nonresident_attr_extent(type_code, name, 0, runs, real_size, flags, compression_unit)
}

fn nonresident_attr_extent(
    type_code: u32,
    name: &str,
    lowest_vcn: u64,
    runs: &[(u64, Option<u64>)],
    real_size: u64,
    flags: u16,
    compression_unit: u16,
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let mapping = mapping_pairs(runs);
    let name_offset = 64usize;
    let mapping_offset = align8(name_offset + name.len() * 2);
    let total = align8(mapping_offset + mapping.len());
    let clusters: u64 = runs.iter().map(|(length, _)| length).sum();
    let mut attribute = Vec::new();
    attribute.extend_from_slice(&type_code.to_le_bytes());
    attribute.extend_from_slice(&(total as u32).to_le_bytes());
    attribute.push(1);
    attribute.push(name.len() as u8);
    attribute.extend_from_slice(&(name_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&flags.to_le_bytes());
    attribute.extend_from_slice(&0u16.to_le_bytes());
    attribute.extend_from_slice(&lowest_vcn.to_le_bytes());
    attribute.extend_from_slice(
        &lowest_vcn
            .saturating_add(clusters.saturating_sub(1))
            .to_le_bytes(),
    );
    attribute.extend_from_slice(&(mapping_offset as u16).to_le_bytes());
    attribute.extend_from_slice(&compression_unit.to_le_bytes());
    attribute.extend_from_slice(&0u32.to_le_bytes());
    attribute.extend_from_slice(&(clusters * CLUSTER as u64).to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.extend_from_slice(&real_size.to_le_bytes());
    attribute.resize(name_offset, 0);
    for unit in &name {
        attribute.extend_from_slice(&unit.to_le_bytes());
    }
    attribute.resize(mapping_offset, 0);
    attribute.extend_from_slice(&mapping);
    attribute.resize(total, 0);
    attribute
}

fn mapping_pairs(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut mapping = Vec::new();
    let mut previous: i64 = 0;
    for &(length, lcn) in runs {
        let length_bytes = minimal_unsigned(length);
        match lcn {
            Some(lcn) => {
                let delta = lcn as i64 - previous;
                previous = lcn as i64;
                let offset_bytes = minimal_signed(delta);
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

fn minimal_unsigned(value: u64) -> Vec<u8> {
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

fn minimal_signed(value: i64) -> Vec<u8> {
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

fn file_name_value(parent: u64, name: &str, namespace: u8, real_size: u64) -> Vec<u8> {
    file_name_value_at(
        parent,
        name,
        namespace,
        real_size,
        [CREATED, MODIFIED, MFT_MODIFIED, ACCESSED],
    )
}

fn file_name_value_at(
    parent: u64,
    name: &str,
    namespace: u8,
    real_size: u64,
    times: [u64; 4],
) -> Vec<u8> {
    let mut value = vec![0u8; 66];
    put_u64(&mut value, 0, (u64::from(SEQ) << 48) | parent);
    put_u64(&mut value, 8, times[0]);
    put_u64(&mut value, 16, times[1]);
    put_u64(&mut value, 24, times[2]);
    put_u64(&mut value, 32, times[3]);
    put_u64(&mut value, 40, real_size);
    put_u64(&mut value, 48, real_size);
    value[64] = name.encode_utf16().count() as u8;
    value[65] = namespace;
    for unit in name.encode_utf16() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    value
}

fn standard_info_value() -> Vec<u8> {
    let mut value = vec![0u8; 72];
    put_u64(&mut value, 0, CREATED);
    put_u64(&mut value, 8, MODIFIED);
    put_u64(&mut value, 16, MFT_MODIFIED);
    put_u64(&mut value, 24, ACCESSED);
    put_u32(&mut value, 32, 0x20);
    value
}

fn standard_info_attr() -> Vec<u8> {
    resident_attr(ATTR_STANDARD_INFORMATION, &standard_info_value())
}

/// $STANDARD_INFORMATION with the Windows 8+ security fields appended:
/// owner SID, group SID, DACL and SACL.
fn standard_info_attr_with_security(
    owner: &[u8],
    group: &[u8],
    dacl: &[u8],
    sacl: &[u8],
) -> Vec<u8> {
    let mut value = standard_info_value();
    value.extend_from_slice(owner);
    value.extend_from_slice(group);
    value.extend_from_slice(dacl);
    value.extend_from_slice(sacl);
    resident_attr(ATTR_STANDARD_INFORMATION, &value)
}

fn with_attribute_id(mut attribute: Vec<u8>, id: u16) -> Vec<u8> {
    put_u16(&mut attribute, 14, id);
    attribute
}

fn attribute_list_attr(entries: &[(u32, &str, u64, u64, u16)]) -> Vec<u8> {
    let mut value = Vec::new();
    for &(type_code, name, lowest_vcn, record, id) in entries {
        let name: Vec<u16> = name.encode_utf16().collect();
        let length = align8(26 + name.len() * 2);
        let start = value.len();
        value.resize(start + length, 0);
        put_u32(&mut value, start, type_code);
        put_u16(&mut value, start + 4, length as u16);
        value[start + 6] = name.len() as u8;
        value[start + 7] = 26;
        put_u64(&mut value, start + 8, lowest_vcn);
        put_u64(&mut value, start + 16, child_ref(record));
        put_u16(&mut value, start + 24, id);
        for (index, unit) in name.iter().enumerate() {
            put_u16(&mut value, start + 26 + index * 2, *unit);
        }
    }
    resident_attr(ATTR_ATTRIBUTE_LIST, &value)
}

fn sid(authority: u64, sub_authorities: &[u32]) -> Vec<u8> {
    let mut bytes = vec![1, sub_authorities.len() as u8];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..8]);
    for sub_authority in sub_authorities {
        bytes.extend_from_slice(&sub_authority.to_le_bytes());
    }
    bytes
}

fn ace(ace_type: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.push(ace_type);
    bytes.push(0);
    bytes.extend_from_slice(&((8 + sid.len()) as u16).to_le_bytes());
    bytes.extend_from_slice(&mask.to_le_bytes());
    bytes.extend_from_slice(sid);
    bytes
}

fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
    let size = 8 + aces.iter().map(Vec::len).sum::<usize>();
    let mut bytes = vec![2u8, 0];
    bytes.extend_from_slice(&(size as u16).to_le_bytes());
    bytes.extend_from_slice(&(aces.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&[0, 0]);
    for ace in aces {
        bytes.extend_from_slice(ace);
    }
    bytes
}

/// A self-relative security descriptor; the fields are laid out in the same
/// order as their header offsets (owner, group, SACL, DACL).
fn security_descriptor(
    owner: Option<&[u8]>,
    group: Option<&[u8]>,
    dacl: Option<&[u8]>,
    sacl: Option<&[u8]>,
) -> Vec<u8> {
    let parts = [owner, group, sacl, dacl];
    let mut value = vec![0u8; 20];
    value[0] = 1;
    let mut offset = 20usize;
    for (index, part) in parts.iter().enumerate() {
        if let Some(bytes) = part {
            put_u32(&mut value, 4 + index * 4, offset as u32);
            offset += bytes.len();
        }
    }
    let mut control = 0x8000u16; // self-relative
    if dacl.is_some() {
        control |= 0x0004;
    }
    if sacl.is_some() {
        control |= 0x0010;
    }
    put_u16(&mut value, 2, control);
    for bytes in parts.into_iter().flatten() {
        value.extend_from_slice(bytes);
    }
    value
}

fn ea_value(eas: &[(&str, &[u8])]) -> Vec<u8> {
    let mut value = Vec::new();
    for (index, (name, data)) in eas.iter().enumerate() {
        let start = value.len();
        let raw = 8 + name.len() + data.len();
        let length = if index + 1 < eas.len() {
            align4(raw)
        } else {
            raw
        };
        value.resize(start + length, 0);
        if index + 1 < eas.len() {
            put_u32(&mut value, start, length as u32);
        }
        value[start + 4] = 0;
        value[start + 5] = name.len() as u8;
        put_u16(&mut value, start + 6, data.len() as u16);
        value[start + 8..start + 8 + name.len()].copy_from_slice(name.as_bytes());
        value[start + 8 + name.len()..start + 8 + name.len() + data.len()].copy_from_slice(data);
    }
    value
}

fn ea_information_value(packed_size: u16, need_ea_count: u16, unpacked_size: u32) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&packed_size.to_le_bytes());
    value.extend_from_slice(&need_ea_count.to_le_bytes());
    value.extend_from_slice(&unpacked_size.to_le_bytes());
    value
}

fn ea_information_attr(packed_size: u16, need_ea_count: u16, unpacked_size: u32) -> Vec<u8> {
    resident_attr(
        ATTR_EA_INFORMATION,
        &ea_information_value(packed_size, need_ea_count, unpacked_size),
    )
}

fn object_id_value(
    object_id: &[u8; 16],
    birth_volume_id: Option<&[u8; 16]>,
    birth_object_id: Option<&[u8; 16]>,
    domain_id: Option<&[u8; 16]>,
) -> Vec<u8> {
    let mut value = object_id.to_vec();
    if let Some(id) = birth_volume_id {
        value.extend_from_slice(id);
    }
    if let Some(id) = birth_object_id {
        value.extend_from_slice(id);
    }
    if let Some(id) = domain_id {
        value.extend_from_slice(id);
    }
    value
}

/// A mount point or symlink $REPARSE_POINT; the two names are stored in the
/// path buffer the header offsets point into.
fn reparse_attr(tag: u32, substitute: &str, print: &str, flags: Option<u32>) -> Vec<u8> {
    let substitute: Vec<u16> = substitute.encode_utf16().collect();
    let print: Vec<u16> = print.encode_utf16().collect();
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&((substitute.len() * 2) as u16).to_le_bytes());
    data.extend_from_slice(&((substitute.len() * 2) as u16).to_le_bytes());
    data.extend_from_slice(&((print.len() * 2) as u16).to_le_bytes());
    if let Some(flags) = flags {
        data.extend_from_slice(&flags.to_le_bytes());
    }
    for unit in substitute {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    for unit in print {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    let mut value = Vec::new();
    value.extend_from_slice(&tag.to_le_bytes());
    value.extend_from_slice(&(data.len() as u16).to_le_bytes());
    value.extend_from_slice(&0u16.to_le_bytes());
    value.extend_from_slice(&data);
    resident_attr(ATTR_REPARSE_POINT, &value)
}

fn index_entry(file_reference: u64, key: &[u8]) -> Vec<u8> {
    let length = align8(16 + key.len());
    let mut entry = vec![0u8; length];
    put_u64(&mut entry, 0, file_reference);
    put_u16(&mut entry, 8, length as u16);
    put_u16(&mut entry, 10, key.len() as u16);
    entry[16..16 + key.len()].copy_from_slice(key);
    entry
}

fn index_end() -> Vec<u8> {
    let mut entry = vec![0u8; 16];
    put_u16(&mut entry, 8, 16);
    put_u16(&mut entry, 12, 2);
    entry
}

fn index_root_attr(entries: &[u8]) -> Vec<u8> {
    resident_attr(
        ATTR_INDEX_ROOT,
        &index_root_value(entries, entries.len(), entries.len(), 0),
    )
}

/// The $INDEX_ROOT value: the index header (file-name type, collation, block
/// size) followed by an INDEX_HEADER whose used and allocated sizes can differ,
/// leaving slack. `entries` holds both the used entries and the slack bytes.
fn index_root_value(entries: &[u8], used: usize, allocated: usize, flags: u32) -> Vec<u8> {
    let mut value = Vec::new();
    value.extend_from_slice(&ATTR_FILE_NAME.to_le_bytes());
    value.extend_from_slice(&1u32.to_le_bytes());
    value.extend_from_slice(&(RECORD as u32).to_le_bytes());
    value.push(1);
    value.extend_from_slice(&[0, 0, 0]);
    value.extend_from_slice(&16u32.to_le_bytes());
    value.extend_from_slice(&(used as u32).to_le_bytes());
    value.extend_from_slice(&(allocated as u32).to_le_bytes());
    value.extend_from_slice(&flags.to_le_bytes());
    value.extend_from_slice(entries);
    value
}

fn child_ref(index: u64) -> u64 {
    (u64::from(SEQ) << 48) | index
}

fn data_pattern() -> Vec<u8> {
    (0..CLUSTER).map(|i| (i % 251) as u8).collect()
}

/// 4 KiB stored in an uncompressed LZNT1 chunk.
fn head() -> Vec<u8> {
    (0..4096).map(|i| (i * 7 % 251) as u8).collect()
}

/// The original bytes of the compressed file: the raw chunk, a 4 KiB
/// repeated pattern, a 500-byte one, and a sparse unit's zeros.
fn packed_content() -> Vec<u8> {
    let mut content = head();
    for _ in 0..1024 {
        content.extend_from_slice(b"ABCD");
    }
    for _ in 0..250 {
        content.extend_from_slice(b"XY");
    }
    content.extend_from_slice(&[0u8; 200]);
    content
}

/// One LZNT1 chunk: a 2-byte header (size in the low 12 bits, compressed flag
/// in bit 15) and its payload.
fn lznt1_chunk(compressed: bool, payload: &[u8]) -> Vec<u8> {
    let size = payload.len() + 2 - 3;
    let flag = if compressed { 0xB000 } else { 0x3000 };
    let mut chunk = (flag | size as u16).to_le_bytes().to_vec();
    chunk.extend_from_slice(payload);
    chunk
}

fn lznt1_raw_chunk(data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len(), 4096);
    lznt1_chunk(false, data)
}

/// `pattern` repeated to `length` bytes: the first copy as literals, the rest
/// as one back-reference. The position stays below 16, so the token keeps 12
/// length bits.
fn lznt1_pattern_chunk(pattern: &[u8], length: usize) -> Vec<u8> {
    assert!(!pattern.is_empty() && pattern.len() < 8);
    assert!(length >= pattern.len());
    let back_reference = length - pattern.len();
    assert!((3..=0xFFF + 3).contains(&back_reference));
    let mut payload = vec![1u8 << pattern.len()];
    payload.extend_from_slice(pattern);
    let token = ((pattern.len() as u16 - 1) << 12) | (back_reference as u16 - 3);
    payload.extend_from_slice(&token.to_le_bytes());
    lznt1_chunk(true, &payload)
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn boot_sector_fields_and_volume_name() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let info = ntfs.volume_info();
    assert_eq!(info.serial_number, SERIAL);
    assert_eq!(info.bytes_per_sector, SECTOR as u16);
    assert_eq!(info.sectors_per_cluster, 1);
    assert_eq!(info.cluster_size, CLUSTER as u64);
    assert_eq!(info.total_sectors, TOTAL_SECTORS);
    assert_eq!(info.mft_lcn, MFT_LCN);
    assert_eq!(info.mft_mirror_lcn, MFT_MIRROR_LCN);
    assert_eq!(info.mft_record_size, RECORD as u64);
    assert_eq!(info.index_record_size, RECORD as u64);
    assert_eq!(info.volume_name.as_deref(), Some("TESTVOL"));
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());
}

#[test]
fn directory_tree_paths_and_metadata() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let entries = ntfs.entries();
    let paths: Vec<&str> = entries.iter().map(|entry| entry.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/",
            "/hello.txt",
            "/big.bin",
            "/sub",
            "/sub/inner.txt",
            "/sub/packed.bin",
            "/sub/secret.txt",
            "/ext"
        ]
    );

    let root = &entries[0];
    assert_eq!(root.mft_index, ROOT);
    assert!(root.is_dir);
    assert_eq!(root.name, "");

    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(hello.mft_index, HELLO);
    assert!(!hello.is_dir);
    assert_eq!(hello.size, 5);
    assert_eq!(hello.namespace, 1);
    assert_eq!(hello.created, Some(CREATED));
    assert_eq!(hello.modified, Some(MODIFIED));
    assert_eq!(hello.mft_modified, Some(MFT_MODIFIED));
    assert_eq!(hello.accessed, Some(ACCESSED));
    assert_eq!(hello.object_id, Some(OBJECT_ID));

    let sub = ntfs.by_path("/sub").expect("sub");
    assert!(sub.is_dir);
    assert_eq!(sub.size, 0);

    let inner = ntfs.by_path("/sub/inner.txt").expect("inner.txt");
    assert_eq!(inner.mft_index, INNER);
    assert_eq!(inner.size, 6);
    assert_eq!(inner.path, "/sub/inner.txt");

    assert_eq!(
        ntfs.by_path("\\HELLO.TXT").map(|e| e.mft_index),
        Some(HELLO)
    );
    assert_eq!(
        ntfs.by_path("sub/inner.txt").map(|e| e.mft_index),
        Some(INNER)
    );
    assert_eq!(ntfs.by_path("").map(|e| e.mft_index), Some(ROOT));
    assert!(ntfs.by_path("/missing").is_none());
}

#[test]
fn read_file_resident_nonresident_and_sparse() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");

    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(ntfs.read_file(hello), Ok(b"Hello".to_vec()));

    let big = ntfs.by_path("/big.bin").expect("big.bin");
    let contents = ntfs.read_file(big).expect("non-resident data");
    assert_eq!(contents.len(), 600);
    assert_eq!(&contents[..CLUSTER], &data_pattern()[..]);
    assert!(contents[CLUSTER..].iter().all(|&byte| byte == 0));

    let inner = ntfs.by_path("/sub/inner.txt").expect("inner.txt");
    assert_eq!(ntfs.read_file(inner), Ok(b"inside".to_vec()));

    assert!(ntfs.read_file(ntfs.by_path("/").expect("root")).is_err());
    assert!(ntfs.read_file(ntfs.by_path("/sub").expect("sub")).is_err());
}

#[test]
fn truncated_images_are_errors() {
    let image = build_image();
    assert!(matches!(
        Ntfs::parse(&image[..100]),
        Err(NtfsError::Truncated { .. })
    ));

    let cut = MFT_OFFSET + ROOT as usize * RECORD + 100;
    assert!(matches!(
        Ntfs::parse(&image[..cut]),
        Err(NtfsError::Truncated { .. })
    ));
}

#[test]
fn bad_fixup_is_an_error() {
    let mut image = build_image();
    let root_offset = MFT_OFFSET + ROOT as usize * RECORD;
    image[root_offset + RECORD - 2] ^= 0xFF;
    assert!(matches!(
        Ntfs::parse(&image),
        Err(NtfsError::BadFixup {
            mft_index: ROOT,
            ..
        })
    ));
}

#[test]
fn bad_oem_name_is_an_error() {
    let mut image = build_image();
    image[3] = b'X';
    assert!(matches!(
        Ntfs::parse(&image),
        Err(NtfsError::BadBootSector(_))
    ));
}

#[test]
fn unreadable_child_record_is_skipped_with_a_warning() {
    let mut image = build_image();
    image[MFT_OFFSET + HELLO as usize * RECORD] = b'X';
    let ntfs = Ntfs::parse(&image).expect("parse around the bad record");
    assert!(ntfs.by_path("/hello.txt").is_none());
    assert!(ntfs.by_path("/big.bin").is_some());
    assert_eq!(ntfs.warnings().len(), 1, "{:?}", ntfs.warnings());
}

#[test]
fn alternate_data_streams_are_listed_and_read() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");

    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    let streams = ntfs.streams(hello);
    assert_eq!(streams.len(), 2, "{streams:?}");
    assert_eq!(streams[0].name, "");
    assert_eq!(streams[0].size, 5);
    assert!(streams[0].resident);
    assert!(!streams[0].allocated);
    assert_eq!(streams[1].name, "Zone.Identifier");
    assert_eq!(streams[1].size, ZONE_ID.len() as u64);
    assert!(streams[1].resident);
    assert!(!streams[1].allocated);

    assert_eq!(ntfs.read_stream(hello, ""), Ok(b"Hello".to_vec()));
    assert_eq!(
        ntfs.read_stream(hello, "Zone.Identifier"),
        Ok(ZONE_ID.to_vec())
    );
    assert!(ntfs.read_stream(hello, "missing").is_err());

    let big = ntfs.by_path("/big.bin").expect("big.bin");
    let streams = ntfs.streams(big);
    assert_eq!(streams.len(), 2, "{streams:?}");
    assert_eq!(streams[0].name, "");
    assert_eq!(streams[0].size, 600);
    assert!(!streams[0].resident);
    assert!(streams[0].allocated);
    assert!(!streams[0].compressed);
    assert!(!streams[0].encrypted);
    assert_eq!(streams[1].name, "$J");
    assert_eq!(streams[1].size, J_SIZE);
    assert!(!streams[1].resident);
    assert!(streams[1].allocated);
    assert_eq!(
        ntfs.read_stream(big, "$J"),
        Ok(data_pattern()[..J_SIZE as usize].to_vec())
    );

    let root = ntfs.by_path("/").expect("root");
    assert!(ntfs.streams(root).is_empty());
    assert!(ntfs.read_stream(root, "").is_err());
    let sub = ntfs.by_path("/sub").expect("sub");
    assert!(ntfs.streams(sub).is_empty());
}

#[test]
fn deleted_records_are_listed_and_recovered() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());

    let deleted = ntfs.deleted_entries();
    let names: Vec<&str> = deleted.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "gone",
            "lost.txt",
            "big-gone.bin",
            "reallocated.bin",
            "broken.txt",
            "gone-attrs.txt"
        ]
    );

    let gone = &deleted[0];
    assert_eq!(gone.mft_index, GONE);
    assert_eq!(gone.parent, child_ref(ROOT));
    assert_eq!(gone.path_guess, "/gone");
    assert_eq!(gone.namespace, 1);

    let lost = &deleted[1];
    assert_eq!(lost.mft_index, LOST);
    assert_eq!(lost.parent, child_ref(GONE));
    assert_eq!(lost.path_guess, "/gone/lost.txt");
    assert_eq!(lost.size, 9);
    assert_eq!(lost.namespace, 1);
    assert_eq!(lost.timestamps.created, Some(CREATED));
    assert_eq!(lost.timestamps.modified, Some(MODIFIED));
    assert_eq!(lost.timestamps.mft_modified, Some(MFT_MODIFIED));
    assert_eq!(lost.timestamps.accessed, Some(ACCESSED));
    assert_eq!(
        lost.timestamp_sources.standard_information.created,
        Some(CREATED)
    );
    assert_eq!(lost.timestamp_sources.file_name.created, Some(FN_TIMES[0]));
    assert_eq!(ntfs.recover_data(lost), Some(b"lost data".to_vec()));

    // Named streams survive in a deleted record, with their flags.
    let streams = ntfs.deleted_streams(lost);
    let stream_names: Vec<&str> = streams.iter().map(|stream| stream.name.as_str()).collect();
    assert_eq!(stream_names, ["", "Zone.Identifier", "$EFS"]);
    assert!(!streams[0].compressed);
    assert!(!streams[0].encrypted);
    assert_eq!(streams[1].size, ZONE_ID.len() as u64);
    assert!(streams[1].resident);
    assert!(streams[2].encrypted);
    assert!(!streams[2].compressed);
    assert_eq!(
        ntfs.recover_stream(lost, "Zone.Identifier"),
        Some(ZONE_ID.to_vec())
    );
    assert_eq!(ntfs.recover_stream(lost, "$EFS"), None);
    assert_eq!(ntfs.recover_stream(lost, "missing"), None);

    let big = &deleted[2];
    assert_eq!(big.mft_index, BIG_GONE);
    assert_eq!(big.path_guess, "/big-gone.bin");
    assert_eq!(big.size, 600);
    let recovered = ntfs.recover_data(big).expect("recover non-resident data");
    assert_eq!(recovered.len(), 600);
    assert_eq!(&recovered[..CLUSTER], &data_pattern()[..]);
    assert!(recovered[CLUSTER..].iter().all(|&byte| byte == 0));

    let reallocated = &deleted[3];
    assert_eq!(reallocated.mft_index, REALLOCATED);
    assert_eq!(reallocated.path_guess, "/reallocated.bin");
    assert_eq!(reallocated.size, 512);
    assert!(reallocated.compressed);
    assert!(!reallocated.encrypted);
    assert_eq!(ntfs.recover_data(reallocated), None);

    let broken = &deleted[4];
    assert_eq!(broken.mft_index, BROKEN);
    assert!(broken.encrypted);
    assert!(!broken.compressed);
    assert_eq!(ntfs.recover_data(broken), None);
}

#[test]
fn deleted_record_with_torn_fixup_is_recovered_with_a_warning() {
    // A flipped sector trailer is a torn write: the rest of the record still
    // parses, so the deleted entry is recovered and the tear is warned about
    // rather than discarding the record outright.
    let mut image = build_image();
    let offset = MFT_OFFSET + BROKEN as usize * RECORD;
    image[offset + RECORD - 2] ^= 0xFF;
    let ntfs = Ntfs::parse(&image).expect("parse around the torn deleted record");
    assert_eq!(ntfs.deleted_entries().len(), 6);
    let broken = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == BROKEN)
        .expect("torn record recovered");
    assert_eq!(broken.name, "broken.txt");
    assert!(!broken.is_dir);
    // Recovery of its bytes still refuses the encrypted stream.
    assert_eq!(ntfs.recover_data(broken), None);
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("11") && warning.contains("update sequence")),
        "{:?}",
        ntfs.warnings()
    );
}

#[test]
fn deleted_file_with_attribute_list_recovers_extension_streams() {
    // Base record deleted, its $ATTRIBUTE_LIST extensions deleted too: the
    // unnamed stream is fragmented over the two extensions (a mapped cluster
    // then a sparse one), $ALT and $STANDARD_INFORMATION live there as well.
    let mut image = build_image();
    const BASE: u64 = 18;
    const EXT0: u64 = 21;
    const EXT1: u64 = 22;
    let base = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value_at(ROOT, "gone-ext.txt", 1, 4, FN_TIMES),
            ),
            attribute_list_attr(&[
                (ATTR_STANDARD_INFORMATION, "", 0, EXT0, 0x0301),
                (ATTR_DATA, "", 0, EXT0, 0x0302),
                (ATTR_DATA, "$ALT", 0, EXT0, 0x0303),
                (ATTR_DATA, "", 1, EXT1, 0x0304),
            ]),
        ],
        0x0014,
    );
    write_record(&mut image, BASE as usize, &base);
    let ext0 = build_record(
        0,
        SEQ,
        &[
            with_attribute_id(standard_info_attr(), 0x0301),
            with_attribute_id(
                nonresident_attr_extent(ATTR_DATA, "", 0, &[(1, Some(GONE_DATA_LCN))], 600, 0, 0),
                0x0302,
            ),
            with_attribute_id(resident_attr_named(ATTR_DATA, "$ALT", b"alt data"), 0x0303),
        ],
        0x0015,
    );
    write_record(&mut image, EXT0 as usize, &ext0);
    let ext1 = build_record(
        0,
        SEQ,
        &[with_attribute_id(
            nonresident_attr_extent(ATTR_DATA, "", 1, &[(1, None)], 600, 0, 0),
            0x0304,
        )],
        0x0016,
    );
    write_record(&mut image, EXT1 as usize, &ext1);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());
    let entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == BASE)
        .expect("deleted base record");
    assert_eq!(entry.name, "gone-ext.txt");
    assert!(!entry.is_dir);
    assert_eq!(entry.path_guess, "/gone-ext.txt");
    // The size comes from the extension extents, not the stale $FILE_NAME one.
    assert_eq!(entry.size, 600);
    // $STANDARD_INFORMATION in the extension wins over $FILE_NAME, as usual.
    assert_eq!(
        entry.timestamp_sources.standard_information.created,
        Some(CREATED)
    );
    assert_eq!(entry.timestamps.created, Some(CREATED));

    let streams = ntfs.deleted_streams(entry);
    let names: Vec<&str> = streams.iter().map(|stream| stream.name.as_str()).collect();
    assert_eq!(names, ["", "$ALT"]);
    assert_eq!(streams[0].size, 600);
    assert!(streams[0].allocated);

    let recovered = ntfs.recover_data(entry).expect("stitched extents");
    assert_eq!(recovered.len(), 600);
    assert_eq!(&recovered[..CLUSTER], &data_pattern()[..]);
    assert!(recovered[CLUSTER..].iter().all(|&byte| byte == 0));
    assert_eq!(
        ntfs.recover_stream(entry, "$ALT"),
        Some(b"alt data".to_vec())
    );

    // The extension records are not deleted entries of their own.
    assert!(
        ntfs.deleted_entries()
            .iter()
            .all(|entry| entry.mft_index != EXT0 && entry.mft_index != EXT1)
    );
}

#[test]
fn deleted_resident_data_with_overstated_lengths_is_clamped() {
    // A resident $DATA whose stated value length runs past its attribute,
    // and a second whose attribute length runs past the record's used size:
    // both are clamped to the bytes present instead of losing the record.
    let mut image = build_image();
    const STALE_VALUE: u64 = 18;
    const STALE_ATTR: u64 = 21;
    let mut data_attr = resident_attr(ATTR_DATA, b"lostdata");
    put_u32(&mut data_attr, 16, 100);
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "stale-len.txt", 1, 8),
            ),
            data_attr,
        ],
        0x0017,
    );
    write_record(&mut image, STALE_VALUE as usize, &record);

    let mut data_attr = resident_attr(ATTR_DATA, b"lostdata");
    put_u32(&mut data_attr, 4, 1000);
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "stale-attr.txt", 1, 8),
            ),
            data_attr,
        ],
        0x0018,
    );
    write_record(&mut image, STALE_ATTR as usize, &record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    for index in [STALE_VALUE, STALE_ATTR] {
        let entry = ntfs
            .deleted_entries()
            .iter()
            .find(|entry| entry.mft_index == index)
            .expect("deleted entry recovered");
        assert_eq!(entry.size, 8);
        assert_eq!(ntfs.recover_data(entry), Some(b"lostdata".to_vec()));
    }
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("18") && warning.contains("torn"))
            && ntfs
                .warnings()
                .iter()
                .any(|warning| warning.contains("21") && warning.contains("torn")),
        "{:?}",
        ntfs.warnings()
    );
}

#[test]
fn deleted_compressed_and_sparse_streams_are_recovered() {
    let mut image = build_image();
    const PACKED_GONE: u64 = 18;
    const SPARSE_GONE: u64 = 21;
    const PACKED_SPARSE_GONE: u64 = 22;
    // The deleted copy's units live in clusters no live record claims:
    // copies of the live packed file's stored units.
    const GONE_PACKED_LCN: u64 = 47;
    const GONE_PACKED2_LCN: u64 = 56;
    let unit_len = lznt1_raw_chunk(&head()).len() + lznt1_pattern_chunk(b"ABCD", 4096).len();
    image.copy_within(
        PACKED_LCN as usize * CLUSTER..PACKED_LCN as usize * CLUSTER + unit_len,
        GONE_PACKED_LCN as usize * CLUSTER,
    );
    let second_len = lznt1_pattern_chunk(b"XY", 500).len();
    image.copy_within(
        PACKED2_LCN as usize * CLUSTER..PACKED2_LCN as usize * CLUSTER + second_len,
        GONE_PACKED2_LCN as usize * CLUSTER,
    );
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "gone-packed.bin", 1, PACKED_SIZE as u64),
            ),
            nonresident_attr_full(
                ATTR_DATA,
                "",
                &[
                    (9, Some(GONE_PACKED_LCN)),
                    (7, None),
                    (1, Some(GONE_PACKED2_LCN)),
                    (15, None),
                    (16, None),
                ],
                PACKED_SIZE as u64,
                FLAG_COMPRESSED,
                COMPRESSION_UNIT_FIELD,
            ),
        ],
        0x0019,
    );
    write_record(&mut image, PACKED_GONE as usize, &record);

    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "gone-sparse.bin", 1, 700),
            ),
            nonresident_attr(ATTR_DATA, &[(2, None)], 700),
        ],
        0x001A,
    );
    write_record(&mut image, SPARSE_GONE as usize, &record);

    // A compressed stream whose units are entirely sparse holes.
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "gone-packed-sparse.bin", 1, 8192),
            ),
            nonresident_attr_full(
                ATTR_DATA,
                "",
                &[(16, None)],
                8192,
                FLAG_COMPRESSED,
                COMPRESSION_UNIT_FIELD,
            ),
        ],
        0x001B,
    );
    write_record(&mut image, PACKED_SPARSE_GONE as usize, &record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());

    let packed = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == PACKED_GONE)
        .expect("deleted compressed file");
    assert!(packed.compressed);
    assert_eq!(packed.size, PACKED_SIZE as u64);
    assert_eq!(ntfs.recover_data(packed), Some(packed_content()));

    let sparse = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == SPARSE_GONE)
        .expect("deleted sparse file");
    assert_eq!(ntfs.recover_data(sparse), Some(vec![0u8; 700]));

    let packed_sparse = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == PACKED_SPARSE_GONE)
        .expect("deleted compressed sparse file");
    assert_eq!(ntfs.recover_data(packed_sparse), Some(vec![0u8; 8192]));
}

#[test]
fn deleted_run_reallocated_to_a_live_file_is_not_recovered() {
    // The deleted record's only run points at the live big.bin's cluster:
    // those bytes are big.bin's now, so recovery must refuse them instead
    // of handing back the live file's contents as the deleted file's.
    let mut image = build_image();
    const REUSED: u64 = 18;
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "reused.bin", 1, CLUSTER as u64),
            ),
            nonresident_attr(ATTR_DATA, &[(1, Some(DATA_LCN))], CLUSTER as u64),
        ],
        0x0020,
    );
    write_record(&mut image, REUSED as usize, &record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let big = ntfs.by_path("/big.bin").expect("live big.bin");
    assert_eq!(
        &ntfs.read_file(big).expect("live data")[..CLUSTER],
        &data_pattern()[..]
    );
    let reused = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == REUSED)
        .expect("deleted reused.bin");
    assert_eq!(reused.size, CLUSTER as u64);
    assert_eq!(ntfs.recover_data(reused), None);
}

#[test]
fn deleted_recovery_keeps_only_the_prefix_before_a_live_run() {
    // Runs [own, live-owned, own]: only the first cluster is still the
    // deleted file's, so only it is recovered. A single run that straddles
    // a live cluster is likewise cut at that cluster.
    let mut image = build_image();
    const PARTIAL: u64 = 18;
    const STRADDLE: u64 = 21;
    const OWN_LCN: u64 = 57;
    const OWN2_LCN: u64 = 58;
    const STRADDLE_LCN: u64 = 31;
    image[OWN_LCN as usize * CLUSTER..(OWN_LCN as usize + 1) * CLUSTER].fill(0xAA);
    image[OWN2_LCN as usize * CLUSTER..(OWN2_LCN as usize + 1) * CLUSTER].fill(0xBB);
    image[STRADDLE_LCN as usize * CLUSTER..(STRADDLE_LCN as usize + 1) * CLUSTER].fill(0xCC);

    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "partial.bin", 1, 3 * CLUSTER as u64),
            ),
            nonresident_attr(
                ATTR_DATA,
                &[(1, Some(OWN_LCN)), (1, Some(DATA_LCN)), (1, Some(OWN2_LCN))],
                3 * CLUSTER as u64,
            ),
        ],
        0x0021,
    );
    write_record(&mut image, PARTIAL as usize, &record);

    // One run of three clusters starting just before the live cluster at
    // DATA_LCN (and running into the live packed clusters after it).
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "straddle.bin", 1, 3 * CLUSTER as u64),
            ),
            nonresident_attr(ATTR_DATA, &[(3, Some(STRADDLE_LCN))], 3 * CLUSTER as u64),
        ],
        0x0022,
    );
    write_record(&mut image, STRADDLE as usize, &record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let partial = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == PARTIAL)
        .expect("deleted partial.bin");
    assert_eq!(partial.size, 3 * CLUSTER as u64);
    assert_eq!(ntfs.recover_data(partial), Some(vec![0xAAu8; CLUSTER]));

    let straddle = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == STRADDLE)
        .expect("deleted straddle.bin");
    assert_eq!(ntfs.recover_data(straddle), Some(vec![0xCCu8; CLUSTER]));
}

#[test]
fn deleted_path_guess_chains_through_unwalked_and_deleted_parents() {
    // The live orphan directory is not in any index the walk reads, and the
    // directory between it and the deleted file is deleted: the chain is
    // still followed record to record. A stale sequence number in a parent
    // reference stops the chain instead of adopting a reallocated parent.
    let mut image = build_image();
    const ORPHAN_DIR: u64 = 18;
    const STALE_CHILD: u64 = 21;
    const CHILD: u64 = 22;
    const GONE_DIR: u64 = 23;
    let orphan = build_record(
        0x0003,
        SEQ,
        &[resident_attr(
            ATTR_FILE_NAME,
            &file_name_value(ROOT, "orphan-dir", 1, 0),
        )],
        0x001C,
    );
    write_record(&mut image, ORPHAN_DIR as usize, &orphan);

    let gone_dir = build_record(
        0x0002,
        SEQ,
        &[resident_attr(
            ATTR_FILE_NAME,
            &file_name_value(ORPHAN_DIR, "gone-dir", 1, 0),
        )],
        0x001D,
    );
    write_record(&mut image, GONE_DIR as usize, &gone_dir);

    let child = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(GONE_DIR, "child.txt", 1, 9),
            ),
            resident_attr(ATTR_DATA, b"childdata"),
        ],
        0x001E,
    );
    write_record(&mut image, CHILD as usize, &child);

    let mut stale_name = file_name_value(ORPHAN_DIR, "stale.txt", 1, 9);
    put_u64(&mut stale_name, 0, (2u64 << 48) | ORPHAN_DIR);
    let stale = build_record(
        0,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &stale_name),
            resident_attr(ATTR_DATA, b"childdata"),
        ],
        0x001F,
    );
    write_record(&mut image, STALE_CHILD as usize, &stale);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.by_path("/orphan-dir").is_none());

    let gone_dir_entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == GONE_DIR)
        .expect("deleted directory");
    assert!(gone_dir_entry.is_dir);
    assert_eq!(gone_dir_entry.path_guess, "/orphan-dir/gone-dir");

    let child_entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == CHILD)
        .expect("deleted child");
    assert!(!child_entry.is_dir);
    assert_eq!(child_entry.path_guess, "/orphan-dir/gone-dir/child.txt");
    assert_eq!(ntfs.recover_data(child_entry), Some(b"childdata".to_vec()));

    let stale_entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == STALE_CHILD)
        .expect("deleted stale child");
    assert_eq!(stale_entry.path_guess, "/<unknown>/stale.txt");
}

#[test]
fn live_records_under_a_deleted_directory_appear_in_entries() {
    // GONE (record 1) is a deleted directory. A still-live file directly
    // under it, and a still-live directory and file nested under that,
    // are unreachable by the directory walk (which skips the deleted
    // directory without recursing) but must still appear in entries() at
    // their real paths, while the deleted directory itself stays a
    // deleted entry only.
    let mut image = build_image();
    const KEPT: u64 = 18;
    const KEPT_DIR: u64 = 21;
    const NESTED: u64 = 22;
    let kept = build_record(
        0x0001,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(GONE, "kept.txt", 1, 9)),
            resident_attr(ATTR_DATA, b"kept data"),
        ],
        0x0023,
    );
    write_record(&mut image, KEPT as usize, &kept);

    let kept_dir = build_record(
        0x0003,
        SEQ,
        &[resident_attr(
            ATTR_FILE_NAME,
            &file_name_value(GONE, "kept-dir", 1, 0),
        )],
        0x0024,
    );
    write_record(&mut image, KEPT_DIR as usize, &kept_dir);

    let nested = build_record(
        0x0001,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(KEPT_DIR, "nested.txt", 1, 6),
            ),
            resident_attr(ATTR_DATA, b"nested"),
        ],
        0x0025,
    );
    write_record(&mut image, NESTED as usize, &nested);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());

    let kept_entry = ntfs.by_path("/gone/kept.txt").expect("live kept.txt");
    assert_eq!(kept_entry.mft_index, KEPT);
    assert!(!kept_entry.is_dir);
    assert_eq!(kept_entry.size, 9);
    assert_eq!(ntfs.read_file(kept_entry), Ok(b"kept data".to_vec()));

    let kept_dir_entry = ntfs.by_path("/gone/kept-dir").expect("live kept-dir");
    assert_eq!(kept_dir_entry.mft_index, KEPT_DIR);
    assert!(kept_dir_entry.is_dir);

    let nested_entry = ntfs
        .by_path("/gone/kept-dir/nested.txt")
        .expect("live nested.txt");
    assert_eq!(nested_entry.mft_index, NESTED);
    assert_eq!(ntfs.read_file(nested_entry), Ok(b"nested".to_vec()));

    // The deleted directory itself is not a live entry, and neither are
    // the live records listed among the deleted ones.
    assert!(ntfs.by_path("/gone").is_none());
    let gone = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == GONE)
        .expect("deleted GONE directory");
    assert!(gone.is_dir);
    assert_eq!(gone.path_guess, "/gone");
    assert!(
        ntfs.deleted_entries()
            .iter()
            .all(|entry| ![KEPT, KEPT_DIR, NESTED].contains(&entry.mft_index))
    );

    // Through Volume the deleted directory keeps its directory flag and
    // the live file under it is a live (not deleted) item at its path.
    let volume =
        hexcraft::volume::Volume::open(&image, SECTOR).expect("open synthetic NTFS volume");
    let gone_item = volume
        .items()
        .iter()
        .find(|item| item.path == "/gone" && item.deleted)
        .expect("deleted /gone volume item");
    assert!(gone_item.is_dir);
    let kept_item = volume
        .items()
        .iter()
        .find(|item| item.path == "/gone/kept.txt")
        .expect("live /gone/kept.txt volume item");
    assert!(!kept_item.deleted);
    assert!(!kept_item.is_dir);
}

#[test]
fn deleted_scan_falls_back_to_the_mft_runs_when_record_zero_data_is_unreadable() {
    // Record 0's $DATA has no runs at all (a corrupted run list), so the
    // count it declares is unavailable. The scan must still cover what
    // the fallback MFT runs address and find the known deleted records.
    let mut image = build_image();
    let record_zero = build_record(
        0x0001,
        SEQ,
        &[nonresident_attr(
            ATTR_DATA,
            &[],
            MFT_RECORDS as u64 * RECORD as u64,
        )],
        0x0026,
    );
    write_record(&mut image, 0, &record_zero);

    let ntfs = Ntfs::parse(&image).expect("parse around the unreadable record 0");
    assert!(ntfs.by_path("/hello.txt").is_some());
    let lost = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == LOST)
        .expect("deleted lost.txt found through the runs fallback");
    assert_eq!(lost.path_guess, "/gone/lost.txt");
    assert_eq!(ntfs.recover_data(lost), Some(b"lost data".to_vec()));
}

#[test]
fn deleted_scan_warns_when_the_record_cap_truncates_it() {
    // Record 0 declares one record more than the deleted-scan cap, while
    // its runs still cover the builder's MFT: the scan stops at the cap
    // and says so in warnings() instead of silently truncating.
    let mut image = build_image();
    let record_zero = build_record(
        0x0001,
        SEQ,
        &[nonresident_attr(
            ATTR_DATA,
            &[(MFT_RECORDS as u64, Some(MFT_LCN))],
            65_537u64 * RECORD as u64,
        )],
        0x0027,
    );
    write_record(&mut image, 0, &record_zero);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("65536")),
        "{:?}",
        ntfs.warnings()
    );
    // The records inside the cap are still found.
    assert!(
        ntfs.deleted_entries()
            .iter()
            .any(|entry| entry.mft_index == LOST)
    );
}

#[test]
fn compressed_streams_are_decompressed() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
    assert!(ntfs.is_compressed(packed));
    assert!(!ntfs.is_encrypted(packed));
    assert_eq!(ntfs.compression_unit(packed), Some(16 * CLUSTER as u64));

    let streams = ntfs.streams(packed);
    assert_eq!(streams.len(), 1, "{streams:?}");
    assert!(streams[0].compressed);
    assert!(!streams[0].encrypted);
    assert!(streams[0].allocated);

    let contents = ntfs.read_file(packed).expect("compressed data");
    assert_eq!(contents.len(), PACKED_SIZE);
    assert_eq!(contents, packed_content());

    // A header field of 0 means the default 16-cluster compression unit.
    let image = build_image_with_compression_unit(0);
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
    assert_eq!(ntfs.compression_unit(packed), Some(16 * CLUSTER as u64));
    assert_eq!(
        ntfs.read_file(packed).expect("default unit"),
        packed_content()
    );
}

#[test]
fn efs_streams_report_unsupported() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let secret = ntfs.by_path("/sub/secret.txt").expect("secret.txt");
    assert!(ntfs.is_encrypted(secret));
    assert!(!ntfs.is_compressed(secret));
    assert_eq!(ntfs.compression_unit(secret), None);
    assert!(matches!(
        ntfs.read_file(secret),
        Err(NtfsError::Unsupported(_))
    ));
    assert!(matches!(
        ntfs.read_stream(secret, ""),
        Err(NtfsError::Unsupported(_))
    ));

    let streams = ntfs.streams(secret);
    assert_eq!(streams.len(), 1, "{streams:?}");
    assert!(streams[0].encrypted);
    assert!(!streams[0].compressed);

    // The encrypted bytes are never handed back as if they were plaintext.
    assert!(!matches!(ntfs.read_file(secret), Ok(data) if data == SECRET_TEXT));
}

#[test]
fn hostile_chunk_headers_do_not_panic() {
    // A chunk header claiming more bytes than its compression unit holds.
    let mut image = build_image();
    let offset = PACKED2_LCN as usize * CLUSTER;
    image[offset] = 0xFF;
    image[offset + 1] = 0xBF;
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
    assert!(matches!(
        ntfs.read_file(packed),
        Err(NtfsError::BadCompression)
    ));

    // A back-reference before the start of its chunk.
    let mut image = build_image();
    let offset = PACKED_LCN as usize * CLUSTER;
    image[offset] = 0xFF;
    image[offset + 1] = 0xBF;
    image[offset + 2] = 0x01;
    image[offset + 3] = 0xFF;
    image[offset + 4] = 0xFF;
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
    assert!(matches!(
        ntfs.read_file(packed),
        Err(NtfsError::BadCompression)
    ));

    // Arbitrary bytes in the compressed clusters never panic, and a result is
    // never longer than the file.
    let mut state = 0x1234_5678u32;
    for _ in 0..8 {
        let mut image = build_image();
        let offset = PACKED_LCN as usize * CLUSTER;
        for byte in &mut image[offset..offset + 9 * CLUSTER] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *byte = state as u8;
        }
        let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
        let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
        if let Ok(data) = ntfs.read_file(packed) {
            assert_eq!(data.len(), PACKED_SIZE);
        }
    }

    // An implausible compression unit is refused, not shifted blindly.
    let image = build_image_with_compression_unit(0xFFFF);
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let packed = ntfs.by_path("/sub/packed.bin").expect("packed.bin");
    assert_eq!(ntfs.compression_unit(packed), None);
    assert!(matches!(
        ntfs.read_file(packed),
        Err(NtfsError::Unsupported(_))
    ));
}

#[test]
fn timestamp_sources_are_kept_separately() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(
        hello.timestamp_sources.standard_information,
        Timestamps {
            created: Some(CREATED),
            modified: Some(MODIFIED),
            mft_modified: Some(MFT_MODIFIED),
            accessed: Some(ACCESSED),
        }
    );
    assert_eq!(
        hello.timestamp_sources.file_name,
        Timestamps {
            created: Some(FN_TIMES[0]),
            modified: Some(FN_TIMES[1]),
            mft_modified: Some(FN_TIMES[2]),
            accessed: Some(FN_TIMES[3]),
        }
    );
    // The flat fields stay the merged view: $STANDARD_INFORMATION wins.
    assert_eq!(
        hello.timestamp_sources.merged(),
        Timestamps {
            created: Some(CREATED),
            modified: Some(MODIFIED),
            mft_modified: Some(MFT_MODIFIED),
            accessed: Some(ACCESSED),
        }
    );
    assert_eq!(hello.created, Some(CREATED));
    assert_eq!(hello.modified, Some(MODIFIED));
    assert_eq!(hello.mft_modified, Some(MFT_MODIFIED));
    assert_eq!(hello.accessed, Some(ACCESSED));

    // Without $STANDARD_INFORMATION the merged view is $FILE_NAME's.
    let reallocated = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == REALLOCATED)
        .expect("reallocated.bin");
    assert_eq!(
        reallocated.timestamp_sources.standard_information,
        Timestamps::default()
    );
    assert_eq!(
        reallocated.timestamp_sources.file_name.created,
        Some(CREATED)
    );
    assert_eq!(reallocated.timestamps.created, Some(CREATED));
}

#[test]
fn attribute_list_follows_extension_records() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(ntfs.warnings().is_empty(), "{:?}", ntfs.warnings());
    let entry = ntfs.by_path("/ext").expect("ext");

    // "$ALT" lives in an extension record, so it is only reachable when the
    // $ATTRIBUTE_LIST is followed.
    let streams = ntfs.streams(entry);
    assert_eq!(streams.len(), 1, "{streams:?}");
    assert_eq!(streams[0].name, "$ALT");
    assert_eq!(
        ntfs.read_stream(entry, "$ALT"),
        Ok(b"extension data".to_vec())
    );

    let metadata = ntfs.metadata(entry);

    let owner = metadata.standard_information.owner.as_ref().expect("owner");
    assert_eq!(owner.to_string(), "S-1-5-21-1000-2000-3000-500");
    assert_eq!(owner.authority_value(), 5);
    assert_eq!(owner.sub_authorities, [21, 1000, 2000, 3000, 500]);
    let group = metadata.standard_information.group.as_ref().expect("group");
    assert_eq!(group.to_string(), "S-1-5-32-544");

    let dacl = metadata.standard_information.dacl.as_ref().expect("DACL");
    assert_eq!(dacl.revision, 2);
    assert_eq!(dacl.aces.len(), 2);
    assert!(dacl.aces[0].is_allowed());
    assert!(!dacl.aces[0].is_denied());
    assert_eq!(dacl.aces[0].mask, 0x001F_01FF);
    assert_eq!(dacl.aces[0].permissions(), "full control");
    assert_eq!(
        dacl.aces[0].sid.as_ref().expect("trustee").to_string(),
        "S-1-5-21-1000-2000-3000-500"
    );
    assert!(dacl.aces[1].is_denied());
    assert_eq!(dacl.aces[1].permissions(), "write data");
    let dacl_summary = dacl.summary();
    assert!(
        dacl_summary.contains("allow S-1-5-21-1000-2000-3000-500: full control"),
        "{dacl_summary}"
    );
    assert!(
        dacl_summary.contains("deny S-1-1-0: write data"),
        "{dacl_summary}"
    );

    let sacl = metadata.standard_information.sacl.as_ref().expect("SACL");
    assert_eq!(sacl.aces.len(), 1);
    assert!(sacl.aces[0].is_audit());
    let permissions = metadata.standard_information.permissions_summary();
    assert!(
        permissions.contains("owner S-1-5-21-1000-2000-3000-500"),
        "{permissions}"
    );
    assert!(permissions.contains("DACL ["), "{permissions}");
    assert!(permissions.contains("SACL ["), "{permissions}");

    let descriptor = metadata.security_descriptor.as_ref().expect("descriptor");
    assert_eq!(descriptor.revision, 1);
    assert_eq!(descriptor.control & 0x8000, 0x8000);
    assert!(descriptor.dacl_present());
    assert!(descriptor.sacl_present());
    assert_eq!(
        descriptor
            .owner
            .as_ref()
            .expect("descriptor owner")
            .to_string(),
        "S-1-5-21-1000-2000-3000-500"
    );
    assert_eq!(
        descriptor
            .dacl
            .as_ref()
            .expect("descriptor DACL")
            .aces
            .len(),
        2
    );
    assert!(descriptor.permissions_summary().contains("SACL ["));

    let object = metadata.object_identifier.as_ref().expect("object id");
    assert_eq!(object.object_id, EXT_OBJECT_ID);
    assert_eq!(object.birth_volume_id, Some(BIRTH_VOLUME_ID));
    assert_eq!(object.birth_object_id, Some(BIRTH_OBJECT_ID));
    assert_eq!(object.domain_id, Some(DOMAIN_ID));
    assert_eq!(
        object.object_id_guid(),
        "04030201-0605-0807-090a-0b0c0d0e0f10"
    );
    assert_eq!(metadata.object_id(), Some(EXT_OBJECT_ID));

    let reparse = metadata.reparse_point.as_ref().expect("reparse point");
    assert!(reparse.is_symlink());
    assert!(!reparse.is_mount_point());
    assert_eq!(reparse.tag, REPARSE_TAG_SYMLINK);
    assert_eq!(reparse.tag_name(), "symlink");
    assert_eq!(reparse.substitute_name.as_deref(), Some(SYMLINK_SUBSTITUTE));
    assert_eq!(reparse.print_name.as_deref(), Some(SYMLINK_PRINT));
    assert_eq!(reparse.target(), Some(SYMLINK_PRINT));
    assert_eq!(reparse.flags, Some(0));
    assert!(!reparse.is_relative());
    assert_eq!(metadata.reparse_target(), Some(SYMLINK_PRINT));

    let ea_information = metadata.ea_information.expect("EA information");
    assert_eq!(ea_information.packed_size as usize, 34);
    assert_eq!(ea_information.need_ea_count, 0);
    assert_eq!(ea_information.unpacked_size, 16);
    assert_eq!(metadata.extended_attributes.len(), 2);
    assert_eq!(metadata.extended_attributes[0].name, "foo");
    assert_eq!(metadata.extended_attributes[0].value, b"bar");
    assert_eq!(metadata.extended_attributes[1].name, "user.test");
    assert_eq!(metadata.extended_attributes[1].value, b"v");

    // The typed accessors return the same values as the bundle.
    assert_eq!(
        ntfs.standard_information(entry)
            .owner
            .expect("accessor owner")
            .to_string(),
        "S-1-5-21-1000-2000-3000-500"
    );
    assert!(ntfs.security_descriptor(entry).is_some());
    assert_eq!(
        ntfs.object_identifier(entry)
            .expect("accessor object")
            .object_id,
        EXT_OBJECT_ID
    );
    assert_eq!(
        ntfs.reparse_point(entry)
            .and_then(|point| point.target().map(str::to_string)),
        Some(SYMLINK_PRINT.to_string())
    );
    assert_eq!(ntfs.extended_attributes(entry).len(), 2);
    assert_eq!(
        ntfs.ea_information(entry)
            .expect("accessor EA")
            .unpacked_size,
        16
    );
}

#[test]
fn metadata_accessors_default_without_the_attributes() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let inner = ntfs.by_path("/sub/inner.txt").expect("inner.txt");
    assert_eq!(ntfs.metadata(inner), RecordMetadata::default());
    assert_eq!(ntfs.standard_information(inner).permissions_summary(), "");
    assert!(ntfs.security_descriptor(inner).is_none());
    assert!(ntfs.ea_information(inner).is_none());
    assert!(ntfs.extended_attributes(inner).is_empty());
    assert!(ntfs.reparse_point(inner).is_none());

    // A 16-byte $OBJECT_ID has no birth identifiers.
    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    let object = ntfs.object_identifier(hello).expect("object id");
    assert_eq!(object.object_id, OBJECT_ID);
    assert!(object.birth_volume_id.is_none());
    assert!(object.birth_object_id.is_none());
    assert!(object.domain_id.is_none());
    assert_eq!(ntfs.metadata(hello).object_id(), Some(OBJECT_ID));
}

#[test]
fn deleted_entries_keep_metadata() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let gone = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == GONE_ATTRS)
        .expect("gone-attrs.txt");
    assert_eq!(gone.name, "gone-attrs.txt");
    assert_eq!(gone.metadata.extended_attributes.len(), 1);
    assert_eq!(gone.metadata.extended_attributes[0].name, "user.test");
    assert_eq!(gone.metadata.extended_attributes[0].value, b"v");
    let ea_information = gone.metadata.ea_information.expect("EA information");
    assert_eq!(ea_information.packed_size, 18);
    assert_eq!(ea_information.unpacked_size, 10);
    assert_eq!(gone.metadata.object_id(), Some(DELETED_OBJECT_ID));
    let reparse = gone.metadata.reparse_point.as_ref().expect("mount point");
    assert!(reparse.is_mount_point());
    assert!(!reparse.is_symlink());
    assert_eq!(reparse.tag_name(), "mount point");
    assert_eq!(reparse.target(), Some(MOUNT_PRINT));
    assert_eq!(gone.metadata.reparse_target(), Some(MOUNT_PRINT));
    let descriptor = gone
        .metadata
        .security_descriptor
        .as_ref()
        .expect("descriptor");
    assert_eq!(
        descriptor.owner.as_ref().expect("SYSTEM").to_string(),
        "S-1-5-18"
    );
    assert!(descriptor.dacl_present());
    assert!(!descriptor.sacl_present());
    assert_eq!(descriptor.dacl.as_ref().expect("DACL").aces.len(), 1);
    assert!(gone.metadata.permissions_summary().contains("S-1-5-18"));
}

#[test]
fn malformed_attribute_list_is_ignored() {
    let mut image = build_image();
    let record = MFT_OFFSET + EXTENDED as usize * RECORD;
    let list = attribute_offsets(&image[record..record + RECORD])
        .into_iter()
        .find(|&offset| {
            u32::from_le_bytes(
                image[record + offset..record + offset + 4]
                    .try_into()
                    .expect("4 bytes"),
            ) == ATTR_ATTRIBUTE_LIST
        })
        .expect("$ATTRIBUTE_LIST");
    let value_offset =
        u16::from_le_bytes([image[record + list + 20], image[record + list + 21]]) as usize;
    // The first entry claims to run past the end of the list.
    put_u16(&mut image, record + list + value_offset + 4, 0xFFFF);
    let ntfs = Ntfs::parse(&image).expect("parse around the bad list");
    let entry = ntfs.by_path("/ext").expect("ext");
    assert_eq!(ntfs.metadata(entry), RecordMetadata::default());
    assert!(ntfs.streams(entry).is_empty());
}

#[test]
fn hostile_metadata_attributes_do_not_panic() {
    let mut state = 0x9E37_79B9u32;
    for record_index in [EXT_SECURITY, EXT_DATA, GONE_ATTRS] {
        for _ in 0..8 {
            let mut image = build_image();
            let record = MFT_OFFSET + record_index as usize * RECORD;
            for byte in &mut image[record + 56..record + RECORD - 8] {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                if state & 0x3 == 0 {
                    *byte = state as u8;
                }
            }
            exercise_image(&image);
        }
    }
}

/// The attribute offsets of an MFT record, from its first attribute to the
/// end marker.
fn attribute_offsets(record: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut offset = 56usize;
    while offset + 8 <= record.len() {
        let type_code = u32::from_le_bytes(record[offset..offset + 4].try_into().expect("4 bytes"));
        if type_code == 0xFFFF_FFFF {
            break;
        }
        let length = u32::from_le_bytes(record[offset + 4..offset + 8].try_into().expect("4 bytes"))
            as usize;
        if length < 8 {
            break;
        }
        offsets.push(offset);
        offset += length;
    }
    offsets
}

/// Parse and read everything the reader offers, to prove that hostile input
/// never panics: every error or skipped record is allowed, a panic is not.
fn exercise_image(image: &[u8]) {
    let Ok(ntfs) = Ntfs::parse(image) else {
        return;
    };
    for entry in ntfs.entries() {
        let _ = ntfs.read_file(&entry);
        let _ = ntfs.is_compressed(&entry);
        let _ = ntfs.is_encrypted(&entry);
        let _ = ntfs.compression_unit(&entry);
        let _ = ntfs.metadata(&entry);
        let _ = ntfs.standard_information(&entry);
        let _ = ntfs.security_descriptor(&entry);
        let _ = ntfs.ea_information(&entry);
        let _ = ntfs.extended_attributes(&entry);
        let _ = ntfs.object_identifier(&entry);
        let _ = ntfs.reparse_point(&entry);
        for stream in ntfs.streams(&entry) {
            let _ = ntfs.read_stream(&entry, &stream.name);
        }
    }
    for entry in ntfs.deleted_entries() {
        let _ = entry.metadata.permissions_summary();
        let _ = entry.metadata.reparse_target();
        let _ = ntfs.recover_data(entry);
        for stream in ntfs.deleted_streams(entry) {
            let _ = ntfs.recover_stream(entry, &stream.name);
        }
    }
}

#[test]
fn every_truncation_is_handled() {
    let image = build_image();
    let mut lengths: Vec<usize> = (0..=image.len()).step_by(53).collect();
    lengths.extend([
        0,
        1,
        2,
        4,
        8,
        16,
        64,
        100,
        510,
        511,
        512,
        513,
        1024,
        MFT_OFFSET,
        MFT_OFFSET + ROOT as usize * RECORD,
        MFT_OFFSET + (ROOT as usize + 1) * RECORD - 1,
        image.len() - 1,
        image.len(),
    ]);
    for length in lengths {
        exercise_image(&image[..length.min(image.len())]);
    }
}

#[test]
fn corrupt_attribute_length_is_skipped_with_a_warning() {
    let mut image = build_image();
    let record = MFT_OFFSET + HELLO as usize * RECORD;
    put_u32(&mut image, record + 56 + 4, 0xFFFF_FFFF);
    let ntfs = Ntfs::parse(&image).expect("parse around the corrupt record");
    assert!(ntfs.by_path("/hello.txt").is_none());
    assert!(ntfs.by_path("/big.bin").is_some());
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("MFT record 6")),
        "{:?}",
        ntfs.warnings()
    );
}

#[test]
fn named_attribute_name_past_its_header_is_skipped() {
    let mut image = build_image();
    let record = MFT_OFFSET + HELLO as usize * RECORD;
    let named = attribute_offsets(&image[record..record + RECORD])
        .into_iter()
        .find(|&offset| {
            let at = record + offset;
            u32::from_le_bytes(image[at..at + 4].try_into().expect("4 bytes")) == ATTR_DATA
                && image[at + 9] != 0
        })
        .expect("named $DATA attribute");
    image[record + named + 9] = 0xFF;
    let ntfs = Ntfs::parse(&image).expect("parse around the corrupt record");
    assert!(ntfs.by_path("/hello.txt").is_none());
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("MFT record 6")),
        "{:?}",
        ntfs.warnings()
    );
}

#[test]
fn corrupt_data_runs_are_skipped_with_a_warning() {
    let mut image = build_image();
    let record = MFT_OFFSET + BIG as usize * RECORD;
    let data = attribute_offsets(&image[record..record + RECORD])
        .into_iter()
        .find(|&offset| {
            let at = record + offset;
            u32::from_le_bytes(image[at..at + 4].try_into().expect("4 bytes")) == ATTR_DATA
                && image[at + 8] != 0
        })
        .expect("non-resident $DATA attribute");
    let mapping =
        u16::from_le_bytes([image[record + data + 32], image[record + data + 33]]) as usize;
    image[record + data + mapping] = 0xFF;
    let ntfs = Ntfs::parse(&image).expect("parse around the corrupt record");
    assert!(ntfs.by_path("/big.bin").is_none());
    assert!(
        ntfs.warnings()
            .iter()
            .any(|warning| warning.contains("MFT record 7")),
        "{:?}",
        ntfs.warnings()
    );
}

/// MFT record of the standalone directory whose $I30 index is parsed. It is
/// not linked into the tree, so the walk assertions of the other tests stand.
const INDEX_DIR: u64 = 19;
/// $Secure's MFT record, replaced in the metadata image.
const SECURE_RECORD: usize = 9;
/// A free MFT record named only by stale index entries.
const STALE: u64 = 20;
/// Clusters holding the $I30 test directory's INDX block and $SDS stream.
const INDEX_LCN: u64 = 44;
const SDS_LCN: u64 = 45;
const SDS_BLOCK: usize = 0x40000;

/// An image with $Secure:$SDS and a directory whose $I30 index spans
/// $INDEX_ROOT and one INDX block with slack entries.
fn build_metadata_image() -> Vec<u8> {
    let mut image = build_image();

    let owner = sid(5, &[21, 1000, 2000, 3000, 500]);
    let group = sid(5, &[32, 544]);
    let dacl = acl(&[ace(0x00, 0x001F_01FF, &owner)]);
    let first = security_descriptor(Some(&owner), Some(&group), Some(&dacl), None);
    let system = sid(5, &[18]);
    let sacl = acl(&[ace(0x02, 0x0000_0040, &system)]);
    let second = security_descriptor(Some(&system), None, None, Some(&sacl));
    let sds = sds_block(&[(0x100, first), (0x101, second)]);
    let sds_offset = SDS_LCN as usize * CLUSTER;
    image[sds_offset..sds_offset + CLUSTER].copy_from_slice(&sds[..CLUSTER]);

    // One block of 256 KiB whose first cluster is mapped and the rest sparse.
    let secure = build_record(
        1,
        SEQ,
        &[nonresident_attr_named(
            ATTR_DATA,
            "$SDS",
            &[(1, Some(SDS_LCN)), (511, None)],
            SDS_BLOCK as u64,
        )],
        0x0100,
    );
    write_record(&mut image, SECURE_RECORD, &secure);

    let root_live = index_end();
    let root_slack = index_entry(
        child_ref(STALE),
        &file_name_value(ROOT, "root-slack.txt", 1, 7),
    );
    let root_all = [root_live.clone(), root_slack].concat();
    let index_root = index_root_value(&root_all, root_live.len(), root_all.len(), 1);

    let block_live = [
        index_entry(child_ref(INNER), &file_name_value(ROOT, "inner.txt", 1, 6)),
        index_entry(
            child_ref(PACKED),
            &file_name_value(ROOT, "packed.bin", 1, PACKED_SIZE as u64),
        ),
        index_end(),
    ]
    .concat();
    let block_slack = index_entry(
        child_ref(STALE),
        &file_name_value(ROOT, "deleted-in-slack.txt", 1, 42),
    );
    let block = indx_block(&block_live, &block_slack, 0);
    let block_offset = INDEX_LCN as usize * CLUSTER;
    image[block_offset..block_offset + RECORD].copy_from_slice(&block);

    let index_record = build_record(
        0x0003,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "idx", 1, 0)),
            resident_attr_named(ATTR_INDEX_ROOT, "$I30", &index_root),
            nonresident_attr_named(
                ATTR_INDEX_ALLOCATION,
                "$I30",
                &[(1, Some(INDEX_LCN))],
                RECORD as u64,
            ),
            resident_attr_named(ATTR_BITMAP, "$I30", &[0x01]),
        ],
        0x0101,
    );
    write_record(&mut image, INDEX_DIR as usize, &index_record);

    image
}

fn write_record(image: &mut [u8], index: usize, record: &[u8]) {
    let offset = MFT_OFFSET + index * RECORD;
    image[offset..offset + RECORD].copy_from_slice(record);
}

/// An `Entry` for a directory record, for APIs that take a tree entry.
fn directory_entry(mft_index: u64, name: &str) -> Entry {
    Entry {
        mft_index,
        path: format!("/{name}"),
        name: name.to_string(),
        is_dir: true,
        links: 1,
        size: 0,
        namespace: 1,
        created: None,
        modified: None,
        mft_modified: None,
        accessed: None,
        timestamp_sources: Default::default(),
        object_id: None,
    }
}

/// An INDX record: header, INDEX_HEADER, used entries, then slack entries in
/// the still-allocated space, with a valid update sequence array.
fn indx_block(entries: &[u8], slack: &[u8], vcn: u64) -> Vec<u8> {
    let mut block = vec![0u8; RECORD];
    block[0..4].copy_from_slice(b"INDX");
    put_u16(&mut block, 4, 0x28);
    put_u16(&mut block, 6, 2);
    put_u64(&mut block, 16, vcn);
    let entries_offset = 0x28usize;
    let start = 24 + entries_offset;
    put_u32(&mut block, 24, entries_offset as u32);
    put_u32(&mut block, 28, entries.len() as u32);
    put_u32(&mut block, 32, (RECORD - start) as u32);
    put_u32(&mut block, 36, 1);
    block[start..start + entries.len()].copy_from_slice(entries);
    block[start + entries.len()..start + entries.len() + slack.len()].copy_from_slice(slack);

    let usn = 0x1234u16;
    let saved = [block[RECORD - 2], block[RECORD - 1]];
    put_u16(&mut block, 0x28, usn);
    put_u16(&mut block, 0x2A, u16::from_le_bytes(saved));
    put_u16(&mut block, RECORD - 2, usn);
    block
}

/// A $SDS block: a 0x20-byte block header, then 16-byte-aligned entries of a
/// 0x14-byte descriptor header and the descriptor itself.
fn sds_block(entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; SDS_BLOCK];
    let mut position = 0x20usize;
    for (id, descriptor) in entries {
        let length = 0x14 + descriptor.len();
        put_u32(&mut block, position, id.wrapping_mul(2_654_435_761));
        put_u32(&mut block, position + 4, *id);
        put_u64(&mut block, position + 8, position as u64);
        put_u32(&mut block, position + 16, length as u32);
        block[position + 0x14..position + length].copy_from_slice(descriptor);
        position = align16(position + length);
    }
    if let Some((id, _)) = entries.first() {
        put_u32(&mut block, 0, id.wrapping_mul(2_654_435_761));
        put_u32(&mut block, 4, *id);
        put_u64(&mut block, 8, 0x20);
        put_u32(&mut block, 16, position as u32);
    }
    block
}

fn align16(value: usize) -> usize {
    (value + 15) & !15
}

/// FNV-1a 64 bit, the boot code hash the reader reports.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xCBF2_9CE4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash
}

#[test]
fn boot_info_reports_bpb_hash_and_backup() {
    let image = build_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let boot = ntfs.boot_info().expect("boot info");
    assert_eq!(boot.oem_name, "NTFS");
    assert_eq!(boot.bytes_per_sector, SECTOR as u16);
    assert_eq!(boot.sectors_per_cluster, 1);
    assert_eq!(boot.cluster_size, CLUSTER as u64);
    assert_eq!(boot.media_descriptor, 0xF8);
    assert_eq!(boot.sectors_per_track, 63);
    assert_eq!(boot.heads, 255);
    assert_eq!(boot.total_sectors, TOTAL_SECTORS);
    assert_eq!(boot.mft_lcn, MFT_LCN);
    assert_eq!(boot.mft_mirror_lcn, MFT_MIRROR_LCN);
    assert_eq!(boot.serial_number, SERIAL);
    assert_eq!(boot.signature, 0xAA55);
    assert!(boot.signature_valid());
    assert_eq!(boot.boot_code_hash, fnv1a_64(&image[0x54..0x1FE]));
    assert!(boot.backup.is_none());
    assert!(!boot.backup_valid());

    // A copy of the primary sector in the volume's last sector validates.
    let last = (TOTAL_SECTORS as usize - 1) * SECTOR;
    let primary = image[..SECTOR].to_vec();
    let mut backed_up = image.clone();
    backed_up[last..last + SECTOR].copy_from_slice(&primary);
    let ntfs = Ntfs::parse(&backed_up).expect("parse with the backup");
    let boot = ntfs.boot_info().expect("boot info");
    let backup = boot.backup.as_ref().expect("backup sector");
    assert_eq!(backup.offset, last as u64);
    assert_eq!(backup.signature, 0xAA55);
    assert!(backup.signature_valid);
    assert!(backup.matches_primary);
    assert_eq!(backup.serial_number, SERIAL);
    assert_eq!(backup.boot_code_hash, boot.boot_code_hash);
    assert!(boot.backup_valid());

    // A damaged backup is reported, never silently accepted.
    let mut damaged = backed_up.clone();
    damaged[last + 510] ^= 0xFF;
    let ntfs = Ntfs::parse(&damaged).expect("parse with the damaged backup");
    let boot = ntfs.boot_info().expect("boot info");
    let backup = boot.backup.as_ref().expect("backup sector");
    assert!(!backup.signature_valid);
    assert!(!backup.matches_primary);
    assert!(!boot.backup_valid());

    // Boot code changes move the hash even though the BPB stays the same.
    let mut changed = image.clone();
    changed[0x100] ^= 0xFF;
    let ntfs = Ntfs::parse(&changed).expect("parse");
    let changed_boot = ntfs.boot_info().expect("boot info");
    assert_ne!(changed_boot.boot_code_hash, boot.boot_code_hash);
    assert_eq!(changed_boot.serial_number, boot.serial_number);
}

#[test]
fn i30_index_entries_include_root_allocation_and_slack() {
    let image = build_metadata_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let dir = directory_entry(INDEX_DIR, "idx");

    let entries = ntfs.index_entries(&dir).expect("index entries");
    let names: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "root-slack.txt",
            "inner.txt",
            "packed.bin",
            "deleted-in-slack.txt"
        ]
    );

    let root_slack = &entries[0];
    assert!(root_slack.slack);
    assert_eq!(root_slack.mft_index, STALE);
    assert_eq!(root_slack.sequence, SEQ);
    assert_eq!(root_slack.parent, child_ref(ROOT));
    assert_eq!(root_slack.size, 7);
    assert_eq!(root_slack.timestamps.created, Some(CREATED));
    assert_eq!(root_slack.index_block, None);

    let inner = &entries[1];
    assert!(!inner.slack);
    assert_eq!(inner.mft_index, INNER);
    assert_eq!(inner.size, 6);
    assert_eq!(inner.namespace, 1);
    assert_eq!(inner.index_block, Some(0));
    assert_eq!(inner.file_reference, child_ref(INNER));
    assert!(!inner.has_subnode());
    assert!(!inner.is_last());

    let packed = &entries[2];
    assert_eq!(packed.name, "packed.bin");
    assert_eq!(packed.size, PACKED_SIZE as u64);
    assert_eq!(packed.allocated_size, PACKED_SIZE as u64);

    let deleted = &entries[3];
    assert!(deleted.slack);
    assert_eq!(deleted.name, "deleted-in-slack.txt");
    assert_eq!(deleted.mft_index, STALE);
    assert_eq!(deleted.size, 42);
    assert_eq!(deleted.index_block, Some(0));

    // Only the stale entries are slack, and they are the recoverable names.
    let slack = ntfs.index_slack_entries(&dir).expect("slack entries");
    let slack_names: Vec<&str> = slack.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(slack_names, ["root-slack.txt", "deleted-in-slack.txt"]);
    assert!(slack.iter().all(|entry| entry.slack));

    // A file has no $I30 index: a typed error, not an empty list.
    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    assert!(matches!(
        ntfs.index_entries(hello),
        Err(NtfsError::NotDirectory { mft_index: HELLO })
    ));
    assert!(matches!(
        ntfs.index_slack_entries(hello),
        Err(NtfsError::NotDirectory { mft_index: HELLO })
    ));
}

#[test]
fn i30_slack_entries_are_merged_into_deleted_entries() {
    // STALE's MFT slot is wiped (no record at all), so the MFT scan finds
    // nothing for it; the names survive only in the slack of INDEX_DIR's
    // $I30 index. Both slack entries are listed as deleted entries of the
    // containing directory, with the slack key's size and timestamps and
    // no streams.
    let image = build_metadata_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");

    let merged: Vec<_> = ntfs
        .deleted_entries()
        .iter()
        .filter(|entry| entry.mft_index == STALE)
        .collect();
    assert_eq!(merged.len(), 2, "{merged:?}");

    let root_slack = merged
        .iter()
        .find(|entry| entry.name == "root-slack.txt")
        .expect("root slack entry listed");
    assert_eq!(root_slack.parent, child_ref(ROOT));
    assert_eq!(root_slack.path_guess, "/idx/root-slack.txt");
    assert_eq!(root_slack.size, 7);
    assert_eq!(root_slack.namespace, 1);
    assert!(!root_slack.is_dir);
    assert_eq!(root_slack.timestamps.created, Some(CREATED));
    assert_eq!(root_slack.timestamps.modified, Some(MODIFIED));
    assert_eq!(
        root_slack.timestamp_sources.file_name.created,
        Some(CREATED)
    );
    assert_eq!(
        root_slack.timestamp_sources.standard_information,
        Timestamps::default()
    );
    assert!(ntfs.deleted_streams(root_slack).is_empty());
    assert_eq!(ntfs.recover_data(root_slack), None);

    let block_slack = merged
        .iter()
        .find(|entry| entry.name == "deleted-in-slack.txt")
        .expect("index-block slack entry listed");
    assert_eq!(block_slack.path_guess, "/idx/deleted-in-slack.txt");
    assert_eq!(block_slack.size, 42);
    assert_eq!(ntfs.recover_data(block_slack), None);

    // The slack merge touches deleted_entries only: the live tree is the
    // walk's, unchanged.
    assert!(ntfs.by_path("/idx/root-slack.txt").is_none());
    assert_eq!(
        ntfs.entries()
            .iter()
            .filter(|entry| entry.mft_index == STALE)
            .count(),
        0
    );
    assert!(ntfs.by_path("/hello.txt").is_some());
}

#[test]
fn i30_slack_names_a_deleted_record_whose_file_name_did_not_survive() {
    // Slot STALE holds a deleted record whose $FILE_NAME name is empty, so
    // the MFT scan lists no entry for it. The slack entries naming that
    // slot and sequence are therefore not duplicates of any entry found,
    // and still list both names.
    let mut image = build_metadata_image();
    let record = build_record(
        0,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "", 1, 0)),
            resident_attr(ATTR_DATA, b"x"),
        ],
        0x0025,
    );
    write_record(&mut image, STALE as usize, &record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let merged: Vec<_> = ntfs
        .deleted_entries()
        .iter()
        .filter(|entry| entry.mft_index == STALE)
        .collect();
    assert_eq!(merged.len(), 2, "{merged:?}");
    assert!(merged.iter().all(|entry| !entry.name.is_empty()));
    assert!(
        merged
            .iter()
            .all(|entry| ntfs.recover_data(entry).is_none())
    );
}

#[test]
fn i30_slack_matching_a_live_record_is_not_duplicated_but_a_reused_slot_is() {
    // INDEX_DIR's index root is replaced with one holding only slack: a
    // stale entry for the live hello.txt (same index and sequence, so it
    // adds nothing) and one for slot STALE, which a new live record now
    // occupies under sequence 2 while the slack key still carries
    // sequence 1. The first is skipped; the second is listed with the
    // slack key's name and size and no streams, never the occupant's data.
    let mut image = build_metadata_image();
    let occupant = build_record(
        0x0001,
        2,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "new.txt", 1, 4)),
            resident_attr(ATTR_DATA, b"new!"),
        ],
        0x0023,
    );
    write_record(&mut image, STALE as usize, &occupant);

    let live_slack = index_entry(child_ref(HELLO), &file_name_value(ROOT, "hello.txt", 1, 5));
    let reused_slack = index_entry(
        child_ref(STALE),
        &file_name_value(ROOT, "old-slack.txt", 1, 42),
    );
    let end = index_end();
    let all = [end.clone(), live_slack, reused_slack].concat();
    let index_root = index_root_value(&all, end.len(), all.len(), 1);
    let index_record = build_record(
        0x0003,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "idx", 1, 0)),
            resident_attr_named(ATTR_INDEX_ROOT, "$I30", &index_root),
        ],
        0x0024,
    );
    write_record(&mut image, INDEX_DIR as usize, &index_record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert_eq!(
        ntfs.deleted_entries()
            .iter()
            .filter(|entry| entry.name == "hello.txt")
            .count(),
        0,
        "slack entry for a live record must not duplicate it"
    );
    assert!(ntfs.by_path("/hello.txt").is_some());

    let merged: Vec<_> = ntfs
        .deleted_entries()
        .iter()
        .filter(|entry| entry.mft_index == STALE)
        .collect();
    assert_eq!(merged.len(), 1, "{merged:?}");
    let reused = merged[0];
    assert_eq!(reused.name, "old-slack.txt");
    assert_eq!(reused.path_guess, "/idx/old-slack.txt");
    assert_eq!(reused.size, 42);
    assert_eq!(reused.timestamps.created, Some(CREATED));
    assert!(ntfs.deleted_streams(reused).is_empty());
    assert_eq!(ntfs.recover_data(reused), None);
}

#[test]
fn i30_slack_with_sequence_zero_does_not_shadow_a_reused_slot() {
    // The occupant of STALE is live under sequence 2. A slack entry for
    // the same slot carrying sequence 0 (unknown incarnation) must not
    // be suppressed as that occupant's duplicate: the old name merges as
    // a deleted name-only entry. A slack entry whose sequence positively
    // matches the live hello.txt occupant is still suppressed.
    let mut image = build_metadata_image();
    let occupant = build_record(
        0x0001,
        2,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "new.txt", 1, 4)),
            resident_attr(ATTR_DATA, b"new!"),
        ],
        0x0033,
    );
    write_record(&mut image, STALE as usize, &occupant);

    let live_slack = index_entry(child_ref(HELLO), &file_name_value(ROOT, "hello.txt", 1, 5));
    // Plain STALE as the file reference: sequence 0 in the high bits.
    let reused_slack = index_entry(STALE, &file_name_value(ROOT, "old-slack.txt", 1, 42));
    let end = index_end();
    let all = [end.clone(), live_slack, reused_slack].concat();
    let index_root = index_root_value(&all, end.len(), all.len(), 1);
    let index_record = build_record(
        0x0003,
        SEQ,
        &[
            resident_attr(ATTR_FILE_NAME, &file_name_value(ROOT, "idx", 1, 0)),
            resident_attr_named(ATTR_INDEX_ROOT, "$I30", &index_root),
        ],
        0x0034,
    );
    write_record(&mut image, INDEX_DIR as usize, &index_record);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert_eq!(
        ntfs.deleted_entries()
            .iter()
            .filter(|entry| entry.name == "hello.txt")
            .count(),
        0,
        "sequence-matching slack entry for a live record stays suppressed"
    );
    assert!(ntfs.by_path("/hello.txt").is_some());

    let merged: Vec<_> = ntfs
        .deleted_entries()
        .iter()
        .filter(|entry| entry.mft_index == STALE)
        .collect();
    assert_eq!(merged.len(), 1, "{merged:?}");
    let reused = merged[0];
    assert_eq!(reused.name, "old-slack.txt");
    assert_eq!(reused.path_guess, "/idx/old-slack.txt");
    assert_eq!(reused.size, 42);
    assert!(ntfs.deleted_streams(reused).is_empty());
    assert_eq!(ntfs.recover_data(reused), None);
}

#[test]
fn deleted_recovery_is_cut_by_an_unwalked_live_directory_index() {
    // INDEX_DIR (19) is live but unlinked: the walk never reaches it, yet
    // its $INDEX_ALLOCATION owns cluster INDEX_LCN (44), which holds an
    // INDX block. A deleted record pointing there recovers nothing, and
    // one straddling it only the prefix before it — never the INDX bytes
    // of the unwalked directory.
    let mut image = build_metadata_image();
    const CLAIMED: u64 = 21;
    const STRADDLE: u64 = 22;
    const OWN_LCN: u64 = 31;
    image[OWN_LCN as usize * CLUSTER..(OWN_LCN as usize + 1) * CLUSTER].fill(0xAA);

    let claimed = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "idx-claimed.bin", 1, CLUSTER as u64),
            ),
            nonresident_attr(ATTR_DATA, &[(1, Some(INDEX_LCN))], CLUSTER as u64),
        ],
        0x0035,
    );
    write_record(&mut image, CLAIMED as usize, &claimed);

    let straddle = build_record(
        0,
        SEQ,
        &[
            resident_attr(
                ATTR_FILE_NAME,
                &file_name_value(ROOT, "idx-straddle.bin", 1, 2 * CLUSTER as u64),
            ),
            nonresident_attr(
                ATTR_DATA,
                &[(1, Some(OWN_LCN)), (1, Some(INDEX_LCN))],
                2 * CLUSTER as u64,
            ),
        ],
        0x0036,
    );
    write_record(&mut image, STRADDLE as usize, &straddle);

    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(
        ntfs.by_path("/idx").is_none(),
        "INDEX_DIR is the unwalked live directory of the metadata image"
    );

    let claimed_entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == CLAIMED)
        .expect("deleted idx-claimed.bin");
    assert_eq!(ntfs.recover_data(claimed_entry), None);

    let straddle_entry = ntfs
        .deleted_entries()
        .iter()
        .find(|entry| entry.mft_index == STRADDLE)
        .expect("deleted idx-straddle.bin");
    assert_eq!(
        ntfs.recover_data(straddle_entry),
        Some(vec![0xAAu8; CLUSTER]),
        "only the prefix before the unwalked directory's cluster survives"
    );
}

#[test]
fn bitmap_marked_cluster_blocks_deleted_recovery() {
    // Record 6 becomes an in-use $Bitmap (its $FILE_NAME is the gate)
    // marking cluster 50 allocated, although no live entry claims that
    // cluster through a run. A deleted record pointing there recovers
    // nothing; with the bit clear the same bytes recover in full.
    const BITMAP_LCN: u64 = 50;
    const BITMAP_GONE: u64 = 21;
    for (bitmap_byte, expected) in [(0x04u8, None), (0x00u8, Some(vec![0xDDu8; CLUSTER]))] {
        let mut image = build_image();
        let mut bitmap = vec![0u8; 8];
        bitmap[(BITMAP_LCN / 8) as usize] = bitmap_byte;
        let record = build_record(
            0x0001,
            SEQ,
            &[
                resident_attr(
                    ATTR_FILE_NAME,
                    &file_name_value(ROOT, "$Bitmap", 1, bitmap.len() as u64),
                ),
                resident_attr(ATTR_DATA, &bitmap),
            ],
            0x0037,
        );
        // Record 6 is HELLO in the builder: the $Bitmap slot.
        write_record(&mut image, HELLO as usize, &record);

        image[(BITMAP_LCN as usize) * CLUSTER..(BITMAP_LCN as usize + 1) * CLUSTER].fill(0xDD);
        let gone = build_record(
            0,
            SEQ,
            &[
                resident_attr(
                    ATTR_FILE_NAME,
                    &file_name_value(ROOT, "bitmap-gone.bin", 1, CLUSTER as u64),
                ),
                nonresident_attr(ATTR_DATA, &[(1, Some(BITMAP_LCN))], CLUSTER as u64),
            ],
            0x0038,
        );
        write_record(&mut image, BITMAP_GONE as usize, &gone);

        let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
        let entry = ntfs
            .deleted_entries()
            .iter()
            .find(|entry| entry.mft_index == BITMAP_GONE)
            .expect("deleted bitmap-gone.bin");
        assert_eq!(
            ntfs.recover_data(entry),
            expected,
            "bitmap byte {} for cluster {BITMAP_LCN}",
            bitmap[(BITMAP_LCN / 8) as usize]
        );
    }
}

#[test]
fn malformed_index_records_are_typed_errors() {
    // A corrupt INDX magic.
    let mut image = build_metadata_image();
    image[INDEX_LCN as usize * CLUSTER] = b'X';
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let dir = directory_entry(INDEX_DIR, "idx");
    assert!(matches!(
        ntfs.index_entries(&dir),
        Err(NtfsError::BadIndex {
            mft_index: INDEX_DIR
        })
    ));

    // A corrupt length in the first used entry.
    let mut image = build_metadata_image();
    let block = INDEX_LCN as usize * CLUSTER;
    put_u16(&mut image, block + 64 + 8, 0xFFFF);
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    assert!(matches!(
        ntfs.index_entries(&dir),
        Err(NtfsError::BadIndex {
            mft_index: INDEX_DIR
        })
    ));

    // A corrupt slack entry only ends the slack scan: the live entries stay.
    let mut image = build_metadata_image();
    let block = INDEX_LCN as usize * CLUSTER;
    let live_length =
        u32::from_le_bytes(image[block + 28..block + 32].try_into().expect("4 bytes")) as usize;
    let slack_at = block + 64 + live_length;
    put_u16(&mut image, slack_at + 8, 0xFFFF);
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let entries = ntfs.index_entries(&dir).expect("live entries survive");
    assert!(entries.iter().any(|entry| entry.name == "inner.txt"));
    assert!(entries.iter().any(|entry| entry.name == "packed.bin"));
    assert!(
        !entries
            .iter()
            .any(|entry| entry.name == "deleted-in-slack.txt")
    );
    assert!(
        ntfs.index_slack_entries(&dir)
            .expect("root slack")
            .iter()
            .any(|entry| entry.name == "root-slack.txt")
    );
}

#[test]
fn hostile_index_blocks_do_not_panic() {
    let mut state = 0x5EED_1234u32;
    for _ in 0..16 {
        let mut image = build_metadata_image();
        let offset = INDEX_LCN as usize * CLUSTER;
        for byte in &mut image[offset..offset + RECORD] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if state & 0x7 == 0 {
                *byte = state as u8;
            }
        }
        let Ok(ntfs) = Ntfs::parse(&image) else {
            continue;
        };
        let dir = directory_entry(INDEX_DIR, "idx");
        let _ = ntfs.index_entries(&dir);
        let _ = ntfs.index_slack_entries(&dir);
    }
}

#[test]
fn secure_sds_descriptors_are_listed_by_id() {
    let image = build_metadata_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");
    let descriptors = ntfs.security_descriptors().expect("$SDS descriptors");
    assert_eq!(descriptors.len(), 2, "{descriptors:?}");

    let first = &descriptors[0];
    assert_eq!(first.id, 0x100);
    assert_eq!(first.offset, 0x20);
    assert!(first.length as usize >= 0x14);
    let descriptor = first.descriptor.as_ref().expect("first descriptor");
    assert_eq!(
        descriptor.owner.as_ref().expect("owner").to_string(),
        "S-1-5-21-1000-2000-3000-500"
    );
    assert_eq!(
        descriptor.group.as_ref().expect("group").to_string(),
        "S-1-5-32-544"
    );
    assert!(descriptor.dacl_present());
    assert!(!descriptor.sacl_present());
    assert!(
        first
            .summary()
            .contains("owner S-1-5-21-1000-2000-3000-500")
    );
    assert!(first.summary().contains("DACL ["));

    let second = &descriptors[1];
    assert_eq!(second.id, 0x101);
    assert_eq!(second.offset, 0xA0);
    let descriptor = second.descriptor.as_ref().expect("second descriptor");
    assert_eq!(
        descriptor.owner.as_ref().expect("owner").to_string(),
        "S-1-5-18"
    );
    assert!(!descriptor.dacl_present());
    assert!(descriptor.sacl_present());

    let found = ntfs
        .security_descriptor_by_id(0x101)
        .expect("lookup")
        .expect("descriptor 0x101");
    assert_eq!(found.id, 0x101);
    assert_eq!(found.summary(), second.summary());
    assert!(
        ntfs.security_descriptor_by_id(0x999)
            .expect("lookup")
            .is_none()
    );

    // $Secure without a $SDS stream is a typed error, not an empty list.
    let plain = build_image();
    let ntfs = Ntfs::parse(&plain).expect("parse synthetic image");
    assert!(matches!(
        ntfs.security_descriptors(),
        Err(NtfsError::NoData { mft_index: 9 })
    ));
}

#[test]
fn malformed_sds_entries_stop_cleanly() {
    let image = build_metadata_image();
    let ntfs = Ntfs::parse(&image).expect("parse synthetic image");

    // The second entry claims to run past the block.
    let mut damaged = image.clone();
    let sds_offset = SDS_LCN as usize * CLUSTER;
    let first_length = u32::from_le_bytes(
        damaged[sds_offset + 0x20 + 16..sds_offset + 0x20 + 20]
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let second = align16(0x20 + first_length);
    put_u32(&mut damaged, sds_offset + second + 16, 0xFFFF_FFFF);
    let ntfs_damaged = Ntfs::parse(&damaged).expect("parse synthetic image");
    let descriptors = ntfs_damaged.security_descriptors().expect("first entry");
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].id, 0x100);

    // A descriptor whose internal offsets point outside itself still lists,
    // with whatever fields could be parsed.
    let mut damaged = image.clone();
    let base = SDS_LCN as usize * CLUSTER + 0x20 + 0x14;
    put_u32(&mut damaged, base + 4, 0xFFFF);
    put_u32(&mut damaged, base + 16, 0xFFFF);
    let ntfs_damaged = Ntfs::parse(&damaged).expect("parse synthetic image");
    let descriptors = ntfs_damaged.security_descriptors().expect("entries");
    assert_eq!(descriptors.len(), 2);
    assert!(descriptors[0].descriptor.is_some());

    // Random bytes over the mapped cluster never panic.
    let mut state = 0xDEAD_BEEFu32;
    for _ in 0..16 {
        let mut image = build_metadata_image();
        let offset = SDS_LCN as usize * CLUSTER;
        for byte in &mut image[offset..offset + CLUSTER] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if state & 0x7 == 0 {
                *byte = state as u8;
            }
        }
        let Ok(ntfs) = Ntfs::parse(&image) else {
            continue;
        };
        let _ = ntfs.security_descriptors();
        let _ = ntfs.security_descriptor_by_id(0x100);
    }
    let _ = ntfs.security_descriptors();
}

// ---------------------------------------------------------------------------
// EFS: $EFS metadata parsing, RSA FEK unwrapping, DES/3DES/AES data units.
// ---------------------------------------------------------------------------

/// A 512-bit RSA key generated once for these tests, so they stay fast and
/// deterministic; `EFS_RSA_DER` is its PKCS#1 RSAPrivateKey encoding.
const EFS_RSA_N: &str = "e4d2378a6a1820e45da37d8788b5d645081d5cbf06d9c3c21d587458aaacfab2bcc604efec522ac7cb294a492e0b1ae110c89dba38e4c7f68b524d65f243f275";
const EFS_RSA_E: &str = "010001";
const EFS_RSA_D: &str = "74316730ab252b76ab31fce958fb751dc2bc1e3f867c0812c71206aa8ba8a0f83263d73bf90595f75668e20cf154e7edfa9d321dc6938aad5a71ab97a3f60341";
const EFS_RSA_DER: &str = concat!(
    "3082013c020100024100e4d2378a6a1820e45da37d8788b5d645081d5cbf06d9c3c21d587458",
    "aaacfab2bcc604efec522ac7cb294a492e0b1ae110c89dba38e4c7f68b524d65f243f2750203",
    "010001024074316730ab252b76ab31fce958fb751dc2bc1e3f867c0812c71206aa8ba8a0f832",
    "63d73bf90595f75668e20cf154e7edfa9d321dc6938aad5a71ab97a3f60341022100f249a29e",
    "f5774a13cc3f02b9c81ad69f8164b01021fdd141858539ca923b8c85022100f1c57947a97a",
    "a8d921e8252913a90a1604237f6c4062b824fe8bfd5f83e5e931022100a37bb624262338b3",
    "c5245b357a65499e5513d88cfa32a6c8dc4c39e38aea6d7502210093f724637c50ca77a0ed",
    "bf986524e63c552a1878faeab0024c1b06e56706d571022100cb941c0aa977e0a14df39966",
    "f4b56c5102b2e2ead4b7ed6f18f1252526a2288f",
);
/// A different 512-bit key, for the wrong-key case.
const EFS_WRONG_N: &str = "d9413e51776438889dc65407a024623ca95c8ee6014febf1555103a19f065b79a339e6b94749d7b598481292b5220bfb899a5e80a671ba7393012018f2cbe1ad";
const EFS_WRONG_E: &str = "010001";
const EFS_WRONG_D: &str = "584b7ed3472d91185cdefcc9b898f0dfec88f47e9febe65d47aa4c4a8441e62cb2804de2933b1afdb9c1fee06d6ce4fc8f49a5cbbc94ab413d7e7898f7219721";

const EFS_CALG_DES: u32 = 0x6601;
const EFS_CALG_AES_256: u32 = 0x6610;
const EFS_CALG_AES_128: u32 = 0x660E;
const EFS_CALG_AES_192: u32 = 0x660F;
const EFS_CALG_3DES: u32 = 0x6603;
const EFS_FILE_INDEX: u64 = 6;
const EFS_ROOT_INDEX: u64 = 5;
const EFS_MFT_RECORDS: usize = 8;
const EFS_DATA_LCN: u64 = 32;
const EFS_THUMBPRINT: [u8; 20] = [0xAB; 20];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd hex length");
    digits
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex digits");
            u8::from_str_radix(pair, 16).expect("hex digit")
        })
        .collect()
}

// A tiny independent big-integer implementation, only for the test's RSA
// encryption; it is deliberately simpler than the reader's Montgomery code.

fn limbs_from_be(bytes: &[u8]) -> Vec<u64> {
    let mut limbs = Vec::new();
    for chunk in bytes.rchunks(8) {
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | u64::from(*byte);
        }
        limbs.push(value);
    }
    while limbs.last() == Some(&0) {
        limbs.pop();
    }
    limbs
}

fn limbs_to_be(limbs: &[u64], length: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    for limb in limbs.iter().rev() {
        bytes.extend_from_slice(&limb.to_be_bytes());
    }
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    bytes.drain(..first);
    assert!(bytes.len() <= length, "value wider than the modulus");
    let mut out = vec![0u8; length];
    out[length - bytes.len()..].copy_from_slice(&bytes);
    out
}

fn limbs_cmp(left: &[u64], right: &[u64]) -> std::cmp::Ordering {
    let left_length = left
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |i| i + 1);
    let right_length = right
        .iter()
        .rposition(|limb| *limb != 0)
        .map_or(0, |i| i + 1);
    match left_length.cmp(&right_length) {
        std::cmp::Ordering::Equal => left[..left_length]
            .iter()
            .rev()
            .cmp(right[..right_length].iter().rev()),
        other => other,
    }
}

fn limbs_sub(left: &mut Vec<u64>, right: &[u64]) {
    let mut borrow = 0u64;
    for (index, limb) in left.iter_mut().enumerate() {
        let rhs = right.get(index).copied().unwrap_or(0);
        let (difference, first) = limb.overflowing_sub(rhs);
        let (difference, second) = difference.overflowing_sub(borrow);
        *limb = difference;
        borrow = u64::from(first) + u64::from(second);
    }
    assert_eq!(borrow, 0, "subtraction underflow");
    while left.last() == Some(&0) {
        left.pop();
    }
}

fn limbs_mul(left: &[u64], right: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; left.len() + right.len() + 1];
    for (i, x) in left.iter().enumerate() {
        let mut carry = 0u128;
        for (j, y) in right.iter().enumerate() {
            let sum = out[i + j] as u128 + u128::from(*x) * u128::from(*y) + carry;
            out[i + j] = sum as u64;
            carry = sum >> 64;
        }
        let mut at = i + right.len();
        while carry != 0 {
            let sum = out[at] as u128 + carry;
            out[at] = sum as u64;
            carry = sum >> 64;
            at += 1;
        }
    }
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn limbs_bits(limbs: &[u64]) -> usize {
    match limbs.last() {
        Some(last) => (limbs.len() - 1) * 64 + (64 - last.leading_zeros() as usize),
        None => 0,
    }
}

fn limbs_rem(value: &[u64], modulus: &[u64]) -> Vec<u64> {
    let mut remainder: Vec<u64> = Vec::new();
    for bit in (0..limbs_bits(value)).rev() {
        let mut doubled = remainder.clone();
        let mut carry = 0u64;
        let length = doubled.len().max(remainder.len());
        doubled.resize(length, 0);
        for (index, limb) in doubled.iter_mut().enumerate() {
            let rhs = remainder.get(index).copied().unwrap_or(0);
            let (sum, first) = limb.overflowing_add(rhs);
            let (sum, second) = sum.overflowing_add(carry);
            *limb = sum;
            carry = u64::from(first) + u64::from(second);
        }
        if carry != 0 {
            doubled.push(carry);
        }
        if (value[bit / 64] >> (bit % 64)) & 1 != 0 {
            if doubled.is_empty() {
                doubled.push(1);
            } else {
                doubled[0] |= 1;
            }
        }
        if limbs_cmp(&doubled, modulus) != std::cmp::Ordering::Less {
            limbs_sub(&mut doubled, modulus);
        }
        remainder = doubled;
    }
    remainder
}

fn limbs_modpow(base: &[u64], exponent: &[u64], modulus: &[u64]) -> Vec<u64> {
    let mut accumulator = vec![1u64];
    let base = limbs_rem(base, modulus);
    for bit in (0..limbs_bits(exponent)).rev() {
        accumulator = limbs_rem(&limbs_mul(&accumulator, &accumulator), modulus);
        if (exponent[bit / 64] >> (bit % 64)) & 1 != 0 {
            accumulator = limbs_rem(&limbs_mul(&accumulator, &base), modulus);
        }
    }
    accumulator
}

/// PKCS#1 v1.5 RSA encryption of a message, returned as $EFS stores it:
/// least significant byte first.
fn rsa_encrypt(message: &[u8], modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    assert!(modulus.len() >= message.len() + 11);
    let mut encoded = vec![0u8, 2];
    encoded.resize(modulus.len() - message.len() - 1, 0xAA);
    encoded.push(0);
    encoded.extend_from_slice(message);
    let encrypted = limbs_to_be(
        &limbs_modpow(
            &limbs_from_be(&encoded),
            &limbs_from_be(exponent),
            &limbs_from_be(modulus),
        ),
        modulus.len(),
    );
    let mut stored = encrypted;
    stored.reverse();
    stored
}

/// The decrypted FEK payload: a 16-byte header and the symmetric key.
fn fek_message(algorithm: u32, key: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&(key.len() as u32).to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&algorithm.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(key);
    message
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut out = utf16(text);
    out.extend_from_slice(&[0, 0]);
    out
}

/// A DDF/DRF entry: header, credential and encrypted FEK.
fn efs_field(credential: &[u8], fek: &[u8]) -> Vec<u8> {
    let credential_offset = 20usize;
    let fek_offset = credential_offset + credential.len();
    let length = fek_offset + fek.len();
    let mut field = Vec::new();
    field.extend_from_slice(&(length as u32).to_le_bytes());
    field.extend_from_slice(&(credential_offset as u32).to_le_bytes());
    field.extend_from_slice(&(fek.len() as u32).to_le_bytes());
    field.extend_from_slice(&(fek_offset as u32).to_le_bytes());
    field.extend_from_slice(&0u32.to_le_bytes());
    field.extend_from_slice(credential);
    field.extend_from_slice(fek);
    field
}

/// A certificate-thumbprint credential for the user SID, with the container,
/// provider and user name the $EFS parser reports.
fn efs_cert_credential(thumbprint: &[u8]) -> Vec<u8> {
    let sid = sid(5, &[21, 100, 200, 300, 1001]);
    let container = utf16z("user-container");
    let provider = utf16z("provider");
    let user = utf16z(r"EXAMPLE\alice");
    let thumbprint_offset = 20usize;
    let container_offset = thumbprint_offset + thumbprint.len();
    let provider_offset = container_offset + container.len();
    let user_offset = provider_offset + provider.len();
    let mut thumb = Vec::new();
    thumb.extend_from_slice(&(thumbprint_offset as u32).to_le_bytes());
    thumb.extend_from_slice(&(thumbprint.len() as u32).to_le_bytes());
    thumb.extend_from_slice(&(container_offset as u32).to_le_bytes());
    thumb.extend_from_slice(&(provider_offset as u32).to_le_bytes());
    thumb.extend_from_slice(&(user_offset as u32).to_le_bytes());
    thumb.extend_from_slice(thumbprint);
    thumb.extend_from_slice(&container);
    thumb.extend_from_slice(&provider);
    thumb.extend_from_slice(&user);

    let sid_offset = 28usize;
    let thumb_header_offset = sid_offset + sid.len();
    let length = thumb_header_offset + thumb.len();
    let mut credential = Vec::new();
    credential.extend_from_slice(&(length as u32).to_le_bytes());
    credential.extend_from_slice(&(sid_offset as u32).to_le_bytes());
    credential.extend_from_slice(&3u32.to_le_bytes());
    credential.extend_from_slice(&20u32.to_le_bytes());
    credential.extend_from_slice(&(thumb_header_offset as u32).to_le_bytes());
    credential.extend_from_slice(&0u32.to_le_bytes());
    credential.extend_from_slice(&0u32.to_le_bytes());
    credential.extend_from_slice(&sid);
    credential.extend_from_slice(&thumb);
    credential
}

/// The $EFS attribute value: a 76-byte header followed by the DDF and DRF
/// arrays.
fn efs_file(ddf: &[Vec<u8>], drf: &[Vec<u8>]) -> Vec<u8> {
    let mut ddf_array = Vec::new();
    ddf_array.extend_from_slice(&(ddf.len() as u32).to_le_bytes());
    for entry in ddf {
        ddf_array.extend_from_slice(entry);
    }
    let mut drf_array = Vec::new();
    drf_array.extend_from_slice(&(drf.len() as u32).to_le_bytes());
    for entry in drf {
        drf_array.extend_from_slice(entry);
    }
    let ddf_offset = if ddf.is_empty() { 0 } else { 76 };
    let drf_offset = if drf.is_empty() {
        0
    } else {
        76 + if ddf.is_empty() { 0 } else { ddf_array.len() }
    };
    let total = 76
        + if ddf.is_empty() { 0 } else { ddf_array.len() }
        + if drf.is_empty() { 0 } else { drf_array.len() };
    let mut out = vec![0u8; 76];
    put_u32(&mut out, 0, total as u32);
    put_u32(&mut out, 8, 2);
    out[16..32].copy_from_slice(&[0x11; 16]);
    out[32..48].copy_from_slice(&[0x22; 16]);
    out[48..64].copy_from_slice(&[0x33; 16]);
    put_u32(&mut out, 64, ddf_offset as u32);
    put_u32(&mut out, 68, drf_offset as u32);
    if !ddf.is_empty() {
        out.extend_from_slice(&ddf_array);
    }
    if !drf.is_empty() {
        out.extend_from_slice(&drf_array);
    }
    out
}

/// An image with one encrypted file, `/secret.txt`, whose $EFS stream is
/// resident and whose ciphertext is stored at [`EFS_DATA_LCN`].
fn build_efs_image(efs_value: &[u8], ciphertext: &[u8], plain_size: u64) -> Vec<u8> {
    let mut image = vec![0u8; TOTAL_SECTORS as usize * SECTOR];
    write_boot(&mut image);
    let root_entries = [
        index_entry(
            child_ref(EFS_FILE_INDEX),
            &file_name_value(EFS_ROOT_INDEX, "secret.txt", 1, plain_size),
        ),
        index_end(),
    ]
    .concat();
    let clusters = (ciphertext.len() as u64).div_ceil(CLUSTER as u64).max(1);
    let records = [
        (
            0usize,
            build_record(
                1,
                SEQ,
                &[nonresident_attr(
                    ATTR_DATA,
                    &[(EFS_MFT_RECORDS as u64, Some(MFT_LCN))],
                    EFS_MFT_RECORDS as u64 * RECORD as u64,
                )],
                0x0001,
            ),
        ),
        (
            EFS_ROOT_INDEX as usize,
            build_record(3, SEQ, &[index_root_attr(&root_entries)], 0x0002),
        ),
        (
            EFS_FILE_INDEX as usize,
            build_record(
                1,
                SEQ,
                &[
                    // The directory index carries the name, so the record
                    // leaves $FILE_NAME out and keeps the $EFS value realistic.
                    resident_attr_named(ATTR_LOGGED_UTILITY_STREAM, "$EFS", efs_value),
                    nonresident_attr_full(
                        ATTR_DATA,
                        "",
                        &[(clusters, Some(EFS_DATA_LCN))],
                        plain_size,
                        FLAG_ENCRYPTED,
                        0,
                    ),
                ],
                0x0003,
            ),
        ),
    ];
    for (index, record) in records {
        write_record(&mut image, index, &record);
    }
    let data_offset = EFS_DATA_LCN as usize * CLUSTER;
    image[data_offset..data_offset + ciphertext.len()].copy_from_slice(ciphertext);
    image
}

/// EFS data-unit encryption with AES-128/192/256: XOR the offset tweak in,
/// then CBC encrypt with a zero IV. The last unit is zero-padded to 512 bytes.
fn efs_encrypt_aes(plain: &[u8], key: &[u8]) -> Vec<u8> {
    let aes = Aes::new(key).expect("AES key");
    let mut ciphertext = Vec::new();
    for (unit, chunk) in plain.chunks(512).enumerate() {
        let offset = (unit * 512) as u64;
        let mut block = chunk.to_vec();
        block.resize(512, 0);
        let first = 0x5816_657b_e916_1312u64.wrapping_add(offset).to_le_bytes();
        let second = 0x1989_adbe_4491_8961u64.wrapping_add(offset).to_le_bytes();
        for (byte, tweak) in block.iter_mut().take(8).zip(first) {
            *byte ^= tweak;
        }
        for (byte, tweak) in block.iter_mut().skip(8).take(8).zip(second) {
            *byte ^= tweak;
        }
        aes.encrypt_cbc(&[0u8; 16], &mut block)
            .expect("AES-CBC of one data unit");
        ciphertext.extend_from_slice(&block);
    }
    ciphertext
}

/// A valid AES-EFS image: the FEK is RSA-encrypted for the fixed test key.
/// Returns the image, the plaintext and the stored FEK blob.
fn aes_efs_fixture(plain: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let fek = [0x11u8; 32];
    let message = fek_message(EFS_CALG_AES_256, &fek);
    let encrypted_fek = rsa_encrypt(&message, &hex(EFS_RSA_N), &hex(EFS_RSA_E));
    let ddf = efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &encrypted_fek);
    let efs = efs_file(&[ddf], &[]);
    let ciphertext = efs_encrypt_aes(plain, &fek);
    let image = build_efs_image(&efs, &ciphertext, plain.len() as u64);
    (image, plain.to_vec(), encrypted_fek)
}

/// EFS data-unit encryption with single DES: XOR the offset tweak into the
/// first 8 bytes, then CBC encrypt with a zero IV. Single DES is built from
/// the filevault triple-DES primitive with the 8-byte key repeated three
/// times (EDE with K1=K2=K3), independent of the NTFS dispatch under test.
fn efs_encrypt_des(plain: &[u8], key: &[u8]) -> Vec<u8> {
    assert_eq!(key.len(), 8);
    let mut triple_key = [0u8; 24];
    triple_key[0..8].copy_from_slice(key);
    triple_key[8..16].copy_from_slice(key);
    triple_key[16..24].copy_from_slice(key);
    let cipher = TripleDes::new(&triple_key).expect("DES key");
    let mut ciphertext = Vec::new();
    for (unit, chunk) in plain.chunks(512).enumerate() {
        let offset = (unit * 512) as u64;
        let mut block = chunk.to_vec();
        block.resize(512, 0);
        let tweak = 0x1691_1962_9891_ad13u64.wrapping_add(offset).to_le_bytes();
        for (byte, tweak) in block.iter_mut().take(8).zip(tweak) {
            *byte ^= tweak;
        }
        cipher
            .encrypt_cbc(&[0u8; 8], &mut block)
            .expect("DES-CBC of one data unit");
        ciphertext.extend_from_slice(&block);
    }
    ciphertext
}

/// An EFS image for an arbitrary cipher: the FEK is RSA-encrypted for the
/// fixed test key under the given CryptoAPI algorithm id.
fn cipher_efs_image(algorithm: u32, fek: &[u8], ciphertext: &[u8], plain_size: u64) -> Vec<u8> {
    let message = fek_message(algorithm, fek);
    let encrypted_fek = rsa_encrypt(&message, &hex(EFS_RSA_N), &hex(EFS_RSA_E));
    let ddf = efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &encrypted_fek);
    let efs = efs_file(&[ddf], &[]);
    build_efs_image(&efs, ciphertext, plain_size)
}

#[test]
fn efs_metadata_parses_fek_and_certificate_thumbprint() {
    let fek = [0x42u8; 64];
    let ddf = efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &fek);
    let efs = efs_file(&[ddf], &[]);
    let image = build_efs_image(&efs, &[], 0);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");

    let metadata = ntfs.efs_metadata(entry).expect("$EFS metadata");
    assert_eq!(metadata.length, efs.len() as u32);
    assert_eq!(metadata.version, 2);
    assert_eq!(metadata.fields.len(), 1);
    let field = &metadata.fields[0];
    assert_eq!(field.kind, EfsFieldKind::Decryption);
    assert_eq!(field.sid.as_deref(), Some("S-1-5-21-100-200-300-1001"));
    assert_eq!(
        field.certificate_hash.as_deref(),
        Some("ABABABABABABABABABABABABABABABABABABABAB")
    );
    assert_eq!(field.container_name, "user-container");
    let range = field.fek_range().expect("FEK range");
    assert_eq!(&efs[range], &fek[..]);

    // A file without an $EFS stream is a typed error.
    let plain = build_image();
    let ntfs = Ntfs::parse(&plain).expect("parse plain image");
    let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
    assert_eq!(ntfs.efs_metadata(hello), Err(NtfsError::EfsNoMetadata));
}

#[test]
fn efs_decrypts_aes_file_with_raw_key_parts() {
    let plain: Vec<u8> = (0..700).map(|index| (index * 7 % 251) as u8).collect();
    let (image, plain, _) = aes_efs_fixture(&plain);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_parts(&hex(EFS_RSA_N), &hex(EFS_RSA_E), &hex(EFS_RSA_D), &[])
        .expect("RSA key");
    assert_eq!(key.modulus_bits(), 512);
    assert_eq!(key.public_exponent(), vec![1, 0, 1]);
    assert_eq!(key.file_key_encrypted(), None);
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));
}

#[test]
fn efs_decrypts_aes_file_with_pkcs1_der_key() {
    let plain: Vec<u8> = (0..1024).map(|index| (index % 256) as u8).collect();
    let (image, plain, _) = aes_efs_fixture(&plain);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    assert_eq!(key.modulus_bits(), 512);
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));
}

#[test]
fn efs_decrypts_with_a_supplied_fek_blob() {
    let plain = b"supplied FEK".to_vec();
    let (image, plain, encrypted_fek) = aes_efs_fixture(&plain);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_parts(
        &hex(EFS_RSA_N),
        &hex(EFS_RSA_E),
        &hex(EFS_RSA_D),
        &encrypted_fek,
    )
    .expect("RSA key");
    assert_eq!(key.file_key_encrypted(), Some(&encrypted_fek[..]));
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));

    // The blob is used as given: a wrong one fails even though $EFS has a
    // good FEK.
    let wrong = EfsKey::from_parts(
        &hex(EFS_RSA_N),
        &hex(EFS_RSA_E),
        &hex(EFS_RSA_D),
        &[0x5A; 64],
    )
    .expect("RSA key");
    assert_eq!(ntfs.decrypt_efs(entry, &wrong), Err(NtfsError::EfsWrongKey));
}

#[test]
fn efs_wrong_key_is_a_typed_error() {
    let plain: Vec<u8> = (0..512).map(|index| index as u8).collect();
    let (image, _, _) = aes_efs_fixture(&plain);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_parts(&hex(EFS_WRONG_N), &hex(EFS_WRONG_E), &hex(EFS_WRONG_D), &[])
        .expect("wrong RSA key");
    assert_eq!(ntfs.decrypt_efs(entry, &key), Err(NtfsError::EfsWrongKey));
}

#[test]
fn efs_decrypts_3des_file() {
    // The ciphertext was produced once with
    // `openssl enc -des-ede3-cbc -K <key> -iv 0 -nopad` over the plaintext
    // after XORing the offset tweak into its first 8 bytes, exactly what EFS
    // does in reverse.
    let key_material = hex("0123456789abcdeffedcba98765432101122334455667788");
    let ciphertext = hex(concat!(
        "1840446062ccea7299cefb64ecbd96fbd0401325d5e75da94425477723746ed2dd622bda6d0041",
        "88de6823ab26a6bc843596b0ed004850f470270c859ff230f43cbf9a4dbc18c5729bfa10cb584e",
        "c28ea15f125b42d59e8de3dc4ab332f1a7a6a9de3c40c319a3bf6598327f76900dce0507b74d",
        "e8b8064865e59fa85d4a91d4c7d00d27f4d70fd71b3598cb988de99f02144a5042c1ac04abeff7",
        "42b186475a59b38027da2bfc8c9d2628c4f7c51dca461156f553787e146f32b8c62504f2dbdf",
        "ff40a3c47100b9e6c32e0b466ef2862b92403c55eba93092ada31dabc33691b2e04620ed4f49",
        "ce4e3f0ca36601412d038a35801ec9602be72ac3bff8d2a2f781c9456048db6ef634cb799d3e72",
        "9d706a0461036f56489793682148afaaab01677e1709fb8af902888c928a34349c5b9ff2fce9",
        "b1a4835d89ad16d240248bbf73ad8083b5fbe4a58e7d1c7b2dabbfd2bfa9f9fcf30fe02d6ed1",
        "726211d147496665b430391cf5fdb6a2982af137769018eaba6d3729b7b71fd2a1dc4f39f6",
        "4d0c3643823f30e036fc0ace086491f48acc2cdbcb25d173af96466c97b7dcae0a9bd3e69f",
        "6c0178d8361be7db29c8b19a0c557b28dd907b7dc99ba8a104821083bd94c2fa0f498212c3",
        "237e3950c4ce8d0806e58aef0dbf67c32a214ee21a7fa3a2f19ce214d222ca7140e24d0751",
        "9bb893917c12e246ff0aeea6de822adc99f5",
    ));
    let fek = fek_message(EFS_CALG_3DES, &key_material);
    let encrypted_fek = rsa_encrypt(&fek, &hex(EFS_RSA_N), &hex(EFS_RSA_E));
    let ddf = efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &encrypted_fek);
    let efs = efs_file(&[ddf], &[]);
    let image = build_efs_image(&efs, &ciphertext, 512);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    let expected: Vec<u8> = (0..512)
        .map(|index| ((index * 7 + 3) & 0xFF) as u8)
        .collect();
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(expected));
}

#[test]
fn efs_decrypts_des_file() {
    let fek = hex("0123456789abcdef");
    // The repeated-key triple-DES used to build this fixture is single DES:
    // the classic known-answer vector for this key and block.
    let mut triple_key = [0u8; 24];
    triple_key[0..8].copy_from_slice(&fek);
    triple_key[8..16].copy_from_slice(&fek);
    triple_key[16..24].copy_from_slice(&fek);
    let cipher = TripleDes::new(&triple_key).expect("DES key");
    let mut block = *b"Now is t";
    cipher.encrypt_block(&mut block);
    assert_eq!(block, hex("3fa40e8a984d4815")[..]);

    // 700 bytes spans two data units, so the second unit's offset tweak at
    // offset 512 is exercised as well as the first unit's.
    let plain: Vec<u8> = (0..700)
        .map(|index| ((index * 5 + 1) & 0xFF) as u8)
        .collect();
    let ciphertext = efs_encrypt_des(&plain, &fek);
    let image = cipher_efs_image(EFS_CALG_DES, &fek, &ciphertext, plain.len() as u64);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));
}

#[test]
fn efs_decrypts_aes128_file() {
    let fek = [0x22u8; 16];
    let plain: Vec<u8> = (0..700).map(|index| (index * 7 % 251) as u8).collect();
    let ciphertext = efs_encrypt_aes(&plain, &fek);
    let image = cipher_efs_image(EFS_CALG_AES_128, &fek, &ciphertext, plain.len() as u64);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));
}

#[test]
fn efs_decrypts_aes192_file() {
    let fek = [0x33u8; 24];
    let plain: Vec<u8> = (0..1024).map(|index| (index % 256) as u8).collect();
    let ciphertext = efs_encrypt_aes(&plain, &fek);
    let image = cipher_efs_image(EFS_CALG_AES_192, &fek, &ciphertext, plain.len() as u64);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    assert_eq!(ntfs.decrypt_efs(entry, &key), Ok(plain));
}

#[test]
fn efs_des_and_aes128_192_bad_fek_and_wrong_key_are_typed_errors() {
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    let ciphertext = vec![0u8; 512];

    // A FEK whose declared key size does not match its algorithm is corrupt,
    // for every new cipher.
    let bad_lengths: Vec<(u32, Vec<u8>)> = vec![
        (EFS_CALG_DES, vec![0x11u8; 7]),
        (EFS_CALG_DES, vec![0x11u8; 16]),
        (EFS_CALG_DES, vec![0x11u8; 24]),
        (EFS_CALG_AES_128, vec![0x22u8; 24]),
        (EFS_CALG_AES_128, vec![0x22u8; 32]),
        (EFS_CALG_AES_192, vec![0x33u8; 16]),
        (EFS_CALG_AES_192, vec![0x33u8; 32]),
    ];
    for (algorithm, fek) in bad_lengths {
        let image = cipher_efs_image(algorithm, &fek, &ciphertext, 512);
        let ntfs = Ntfs::parse(&image).expect("parse EFS image");
        let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
        assert_eq!(
            ntfs.decrypt_efs(entry, &key),
            Err(NtfsError::EfsCorrupt),
            "algorithm {algorithm:#x} with {}-byte FEK",
            fek.len()
        );
    }

    // An algorithm with no dispatch stays a typed unsupported error.
    let image = cipher_efs_image(0x9999, &[0x44u8; 16], &ciphertext, 512);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    assert!(matches!(
        ntfs.decrypt_efs(entry, &key),
        Err(NtfsError::Unsupported(_))
    ));

    // The wrong RSA key unwraps no FEK, for any of the new ciphers.
    let wrong = EfsKey::from_parts(&hex(EFS_WRONG_N), &hex(EFS_WRONG_E), &hex(EFS_WRONG_D), &[])
        .expect("wrong RSA key");
    let plain = vec![0x5Au8; 512];
    let des_fek = hex("0123456789abcdef");
    let des_ciphertext = efs_encrypt_des(&plain, &des_fek);
    let aes128_fek = [0x22u8; 16];
    let aes128_ciphertext = efs_encrypt_aes(&plain, &aes128_fek);
    let aes192_fek = [0x33u8; 24];
    let aes192_ciphertext = efs_encrypt_aes(&plain, &aes192_fek);
    let fixtures: Vec<Vec<u8>> = vec![
        cipher_efs_image(EFS_CALG_DES, &des_fek, &des_ciphertext, plain.len() as u64),
        cipher_efs_image(
            EFS_CALG_AES_128,
            &aes128_fek,
            &aes128_ciphertext,
            plain.len() as u64,
        ),
        cipher_efs_image(
            EFS_CALG_AES_192,
            &aes192_fek,
            &aes192_ciphertext,
            plain.len() as u64,
        ),
    ];
    for image in &fixtures {
        let ntfs = Ntfs::parse(image).expect("parse EFS image");
        let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
        assert_eq!(ntfs.decrypt_efs(entry, &wrong), Err(NtfsError::EfsWrongKey));
    }
}

#[test]
fn efs_key_parsing_rejects_hostile_input() {
    assert!(matches!(
        EfsKey::from_pkcs1_der(&[]),
        Err(NtfsError::BadKey(_))
    ));
    // Indefinite length is not DER.
    assert!(matches!(
        EfsKey::from_pkcs1_der(&[0x30, 0x80, 0x02, 0x01, 0x00, 0x00, 0x00]),
        Err(NtfsError::BadKey(_))
    ));
    // A declared length past the input.
    assert!(matches!(
        EfsKey::from_pkcs1_der(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]),
        Err(NtfsError::BadKey(_))
    ));
    let der = hex(EFS_RSA_DER);
    for cut in [1, 2, 4, 16, der.len() / 2, der.len() - 1] {
        assert!(
            EfsKey::from_pkcs1_der(&der[..cut]).is_err(),
            "truncated at {cut}"
        );
    }
    // A wrong tag where the sequence is expected.
    let mut wrong_tag = der.clone();
    wrong_tag[0] = 0x31;
    assert!(matches!(
        EfsKey::from_pkcs1_der(&wrong_tag),
        Err(NtfsError::BadKey(_))
    ));

    // Empty, even, one, and oversized moduli; empty exponents.
    assert!(matches!(
        EfsKey::from_parts(&[], &[1, 0, 1], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    assert!(matches!(
        EfsKey::from_parts(&[2], &[1, 0, 1], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    assert!(matches!(
        EfsKey::from_parts(&[1], &[1, 0, 1], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    assert!(matches!(
        EfsKey::from_parts(&vec![0xFF; 513], &[1, 0, 1], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    assert!(matches!(
        EfsKey::from_parts(&[0xFD], &[], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    assert!(matches!(
        EfsKey::from_parts(&[0xFD], &[1, 0, 1], &[], &[]),
        Err(NtfsError::BadKey(_))
    ));
    // An exponent not below the modulus.
    assert!(matches!(
        EfsKey::from_parts(&[0xFD], &[0xFF], &[1], &[]),
        Err(NtfsError::BadKey(_))
    ));
    // An oversized supplied FEK blob.
    assert!(matches!(
        EfsKey::from_parts(&[0xFD], &[3], &[1], &vec![0; 513]),
        Err(NtfsError::TooLarge { .. })
    ));
}

#[test]
fn efs_bad_fek_and_cipher_are_typed_errors() {
    let plain = vec![0u8; 512];
    let fek = [0x11u8; 32];

    // AES-256 with a 16-byte key: the FEK header is inconsistent.
    let message = fek_message(EFS_CALG_AES_256, &fek[..16]);
    let encrypted = rsa_encrypt(&message, &hex(EFS_RSA_N), &hex(EFS_RSA_E));
    let efs = efs_file(
        &[efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &encrypted)],
        &[],
    );
    let ciphertext = efs_encrypt_aes(&plain, &fek);
    let image = build_efs_image(&efs, &ciphertext, plain.len() as u64);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");
    assert_eq!(ntfs.decrypt_efs(entry, &key), Err(NtfsError::EfsCorrupt));

    // DESX is recognised but not supported.
    let message = fek_message(0x6604, &[0x11u8; 16]);
    let encrypted = rsa_encrypt(&message, &hex(EFS_RSA_N), &hex(EFS_RSA_E));
    let efs = efs_file(
        &[efs_field(&efs_cert_credential(&EFS_THUMBPRINT), &encrypted)],
        &[],
    );
    let image = build_efs_image(&efs, &ciphertext, plain.len() as u64);
    let ntfs = Ntfs::parse(&image).expect("parse EFS image");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    assert!(matches!(
        ntfs.decrypt_efs(entry, &key),
        Err(NtfsError::Unsupported(_))
    ));
}

#[test]
fn hostile_efs_metadata_does_not_panic() {
    let plain: Vec<u8> = (0..512).map(|index| index as u8).collect();
    let (image, _, _) = aes_efs_fixture(&plain);
    let key = EfsKey::from_pkcs1_der(&hex(EFS_RSA_DER)).expect("PKCS#1 key");

    // Locate the resident $EFS value in the file record.
    let record = MFT_OFFSET + EFS_FILE_INDEX as usize * RECORD;
    let efs_attr = attribute_offsets(&image[record..record + RECORD])
        .into_iter()
        .find(|&offset| {
            u32::from_le_bytes(
                image[record + offset..record + offset + 4]
                    .try_into()
                    .expect("4 bytes"),
            ) == ATTR_LOGGED_UTILITY_STREAM
        })
        .expect("$EFS attribute");
    let value_offset =
        u16::from_le_bytes([image[record + efs_attr + 20], image[record + efs_attr + 21]]) as usize;
    let value_length = u32::from_le_bytes(
        image[record + efs_attr + 16..record + efs_attr + 20]
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let value_at = record + efs_attr + value_offset;

    let mut state = 0x9E37_79B9u32;
    for _ in 0..32 {
        let mut mutated = image.clone();
        for byte in &mut mutated[value_at..value_at + value_length] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            if state & 0x3 == 0 {
                *byte = state as u8;
            }
        }
        let Ok(ntfs) = Ntfs::parse(&mutated) else {
            continue;
        };
        let Some(entry) = ntfs.by_path("/secret.txt") else {
            continue;
        };
        let _ = ntfs.efs_metadata(entry);
        let _ = ntfs.decrypt_efs(entry, &key);
    }

    // Structural hostile values: a key-ring count and a field length of
    // 2^32 - 1, and a truncated attribute.
    for patch in [76usize, 80] {
        let mut mutated = image.clone();
        mutated[value_at + patch..value_at + patch + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let Ok(ntfs) = Ntfs::parse(&mutated) else {
            continue;
        };
        if let Some(entry) = ntfs.by_path("/secret.txt") {
            let _ = ntfs.efs_metadata(entry);
            let _ = ntfs.decrypt_efs(entry, &key);
        }
    }
    let mut short = image.clone();
    put_u32(&mut short, value_at, 40);
    let ntfs = Ntfs::parse(&short).expect("parse short $EFS");
    let entry = ntfs.by_path("/secret.txt").expect("secret.txt");
    assert!(matches!(
        ntfs.efs_metadata(entry),
        Err(NtfsError::BadEfs(_))
    ));
}

#[test]
fn a_directory_index_named_i30_is_listed() {
    // Real volumes name the index. One entry leaves the record room for it.
    let mut entries = index_entry(child_ref(HELLO), &file_name_value(ROOT, "hello.txt", 1, 5));
    entries.extend(index_end());
    let index = index_root_value(&entries, entries.len(), entries.len(), 0);
    let root = build_record(
        3,
        SEQ,
        &[resident_attr_named(ATTR_INDEX_ROOT, "$I30", &index)],
        0x0003,
    );
    let mut image = build_image();
    let at = MFT_OFFSET + ROOT as usize * RECORD;
    image[at..at + RECORD].copy_from_slice(&root);
    let ntfs = Ntfs::parse(&image).unwrap();
    assert!(ntfs.by_path("/hello.txt").is_some());
}

#[test]
fn real_ntfs_image_semantics() {
    let path = test_fixture_path("bugfs/ntfs.img");
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("skipping {path:?}: missing");
        return;
    };
    let fs = Ntfs::parse(&bytes).expect("real ntfs parses");
    let vol = fs.volume_info();
    assert_eq!(vol.bytes_per_sector, 512);
    assert_eq!(vol.sectors_per_cluster, 8);
    assert_eq!(vol.cluster_size, 4096);
    assert_eq!(vol.mft_record_size, 1024);
    assert_eq!(vol.index_record_size, 4096);
    assert_eq!(vol.mft_lcn, 4);
    assert_eq!(vol.mft_mirror_lcn, 1023);
    assert_eq!(vol.total_sectors, 16383);
    // A fresh mkfs.ntfs image has system metadata; root directory should be present.
    let entries = fs.entries();
    assert!(
        !entries.is_empty(),
        "fresh ntfs image should expose entries"
    );
}

#[test]
fn parse_falls_back_to_the_backup_boot_sector_when_the_primary_is_destroyed() {
    let image = build_image();
    let last = (TOTAL_SECTORS as usize - 1) * SECTOR;
    let mut backed_up = image.clone();
    backed_up[last..last + SECTOR].copy_from_slice(&image[..SECTOR]);
    let expected = Ntfs::parse(&backed_up).expect("parse intact image");
    let expected_paths: Vec<String> = expected.entries().iter().map(|e| e.path.clone()).collect();

    // (damage, whether the backup still matches the surviving primary BPB:
    // destroying only the end marker leaves the compared fields intact)
    for (damage, matches_primary) in [
        (Some(0u8), false),  // zeroed primary sector
        (Some(0xFF), false), // primary sector overwritten
        (None, true),        // only the end marker destroyed
    ] {
        let mut damaged = backed_up.clone();
        match damage {
            Some(byte) => damaged[..SECTOR].fill(byte),
            None => damaged[511] ^= 0xFF,
        }
        let ntfs = Ntfs::parse(&damaged).expect("parse from the backup boot sector");
        let volume = ntfs.volume_info();
        assert_eq!(volume.serial_number, SERIAL);
        assert_eq!(volume.bytes_per_sector, SECTOR as u16);
        assert_eq!(volume.total_sectors, TOTAL_SECTORS);
        assert_eq!(volume.mft_lcn, MFT_LCN);
        assert_eq!(volume.mft_mirror_lcn, MFT_MIRROR_LCN);
        let paths: Vec<String> = ntfs.entries().iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, expected_paths);
        let hello = ntfs.by_path("/hello.txt").expect("hello.txt");
        assert_eq!(ntfs.read_file(hello), Ok(b"Hello".to_vec()));
        assert_eq!(
            ntfs.deleted_entries().len(),
            expected.deleted_entries().len()
        );
        assert!(!ntfs.deleted_entries().is_empty());
        // The image itself is never modified to make room for the fallback.
        assert_eq!(&damaged[last..], &backed_up[last..]);

        let boot = ntfs.boot_info().expect("boot info from the backup");
        assert_eq!(boot.serial_number, SERIAL);
        assert_eq!(boot.mft_lcn, MFT_LCN);
        assert_eq!(boot.total_sectors, TOTAL_SECTORS);
        let backup = boot.backup.as_ref().expect("backup sector");
        assert_eq!(backup.offset, last as u64);
        assert_eq!(backup.signature, 0xAA55);
        assert!(backup.signature_valid);
        assert_eq!(backup.matches_primary, matches_primary);
        assert_eq!(boot.backup_valid(), matches_primary);
    }

    // With the backup gone too, the primary sector's error surfaces.
    let mut both_gone = backed_up;
    both_gone[..SECTOR].fill(0);
    both_gone[last..].fill(0);
    assert!(matches!(
        Ntfs::parse(&both_gone),
        Err(NtfsError::BadBootSector(_))
    ));
}
