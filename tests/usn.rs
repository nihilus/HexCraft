//! A synthetic $UsnJrnl:$J built by hand: sparse holes, every common kind of
//! change, a corrupt length, a zero-length block and a truncated tail, plus
//! version 3 and version 4 records.

use hexcraft::filesystem::{
    ActivityOffset, ActivitySource, JournalVolumeKind, MftViewEntry, VolumeJournals,
};
use hexcraft::usn::{
    FileId, MAX_EXTENTS, REASON_CLOSE, REASON_DATA_EXTEND, REASON_DATA_OVERWRITE,
    REASON_DESIRED_STORAGE_CLASS_CHANGE, REASON_FILE_CREATE, REASON_FILE_DELETE,
    REASON_RENAME_NEW_NAME, REASON_RENAME_OLD_NAME, SOURCE_DATA_MANAGEMENT, UsnError, UsnExtent,
    UsnJournal,
};

const HOLE: usize = 64;
const MIB: usize = 1024 * 1024;

const CREATE_TIME: i64 = 1_700_000_000;
const WRITE_TIME: i64 = 1_700_000_100;
const RENAME_TIME: i64 = 1_700_000_200;
const DELETE_TIME: i64 = 1_700_000_300;
const RESYNC_TIME: i64 = 1_700_001_000;
const AFTER_HOLE_TIME: i64 = 1_700_002_000;

const MFT_ENTRY: u64 = 42;
const SEQUENCE: u16 = 3;
const PARENT_ENTRY: u64 = 5;
const PARENT_SEQUENCE: u16 = 1;

fn file_reference(entry: u64, sequence: u16) -> u64 {
    (u64::from(sequence) << 48) | (entry & 0x0000_FFFF_FFFF_FFFF)
}

fn filetime(unix: i64) -> i64 {
    (unix + 11_644_473_600) * 10_000_000
}

#[allow(clippy::too_many_arguments)]
fn record(
    name: &str,
    reason: u32,
    source: u32,
    file: u64,
    parent: u64,
    usn: i64,
    timestamp: i64,
    attributes: u32,
    security_id: u32,
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 60;
    let name_length = name.len() * 2;
    let length = (name_offset + name_length + 7) & !7;
    let mut raw = vec![0u8; length];
    put_u32(&mut raw, 0, length as u32);
    put_u16(&mut raw, 4, 2);
    put_u16(&mut raw, 6, 0);
    put_u64(&mut raw, 8, file);
    put_u64(&mut raw, 16, parent);
    put_u64(&mut raw, 24, usn as u64);
    put_u64(&mut raw, 32, filetime(timestamp) as u64);
    put_u32(&mut raw, 40, reason);
    put_u32(&mut raw, 44, source);
    put_u32(&mut raw, 48, security_id);
    put_u32(&mut raw, 52, attributes);
    put_u16(&mut raw, 56, name_length as u16);
    put_u16(&mut raw, 58, name_offset as u16);
    for (index, unit) in name.iter().enumerate() {
        put_u16(&mut raw, name_offset + index * 2, *unit);
    }
    raw
}

#[allow(clippy::too_many_arguments)]
fn record_v3(
    name: &str,
    reason: u32,
    source: u32,
    file: (u64, u64),
    parent: (u64, u64),
    usn: i64,
    timestamp: i64,
    attributes: u32,
    security_id: u32,
) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let name_offset = 76;
    let name_length = name.len() * 2;
    let length = (name_offset + name_length + 7) & !7;
    let mut raw = vec![0u8; length];
    put_u32(&mut raw, 0, length as u32);
    put_u16(&mut raw, 4, 3);
    put_u16(&mut raw, 6, 0);
    put_u64(&mut raw, 8, file.0);
    put_u64(&mut raw, 16, file.1);
    put_u64(&mut raw, 24, parent.0);
    put_u64(&mut raw, 32, parent.1);
    put_u64(&mut raw, 40, usn as u64);
    put_u64(&mut raw, 48, filetime(timestamp) as u64);
    put_u32(&mut raw, 56, reason);
    put_u32(&mut raw, 60, source);
    put_u32(&mut raw, 64, security_id);
    put_u32(&mut raw, 68, attributes);
    put_u16(&mut raw, 72, name_length as u16);
    put_u16(&mut raw, 74, name_offset as u16);
    for (index, unit) in name.iter().enumerate() {
        put_u16(&mut raw, name_offset + index * 2, *unit);
    }
    raw
}

#[allow(clippy::too_many_arguments)]
fn record_v4(
    file: (u64, u64),
    parent: (u64, u64),
    usn: i64,
    reason: u32,
    source: u32,
    remaining: u32,
    extents: &[(i64, i64)],
    extent_size: u16,
) -> Vec<u8> {
    let header = 64;
    let stride = usize::from(extent_size.max(16));
    let length = (header + extents.len() * stride + 7) & !7;
    let mut raw = vec![0u8; length];
    put_u32(&mut raw, 0, length as u32);
    put_u16(&mut raw, 4, 4);
    put_u16(&mut raw, 6, 0);
    put_u64(&mut raw, 8, file.0);
    put_u64(&mut raw, 16, file.1);
    put_u64(&mut raw, 24, parent.0);
    put_u64(&mut raw, 32, parent.1);
    put_u64(&mut raw, 40, usn as u64);
    put_u32(&mut raw, 48, reason);
    put_u32(&mut raw, 52, source);
    put_u32(&mut raw, 56, remaining);
    put_u16(&mut raw, 60, extents.len() as u16);
    put_u16(&mut raw, 62, extent_size);
    for (index, (offset, length)) in extents.iter().enumerate() {
        let start = header + index * stride;
        put_u64(&mut raw, start, *offset as u64);
        put_u64(&mut raw, start + 8, *length as u64);
    }
    raw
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

struct Layout {
    data: Vec<u8>,
    resync_offset: usize,
    after_hole_offset: usize,
}

fn build_journal() -> Layout {
    let file = file_reference(MFT_ENTRY, SEQUENCE);
    let parent = file_reference(PARENT_ENTRY, PARENT_SEQUENCE);
    let mut data = vec![0u8; HOLE];

    data.extend(record(
        "report.txt",
        REASON_FILE_CREATE | REASON_CLOSE,
        0,
        file,
        parent,
        100,
        CREATE_TIME,
        0x20,
        256,
    ));
    data.extend(record(
        "report.txt",
        REASON_DATA_OVERWRITE | REASON_DATA_EXTEND | REASON_CLOSE,
        SOURCE_DATA_MANAGEMENT,
        file,
        parent,
        200,
        WRITE_TIME,
        0x20,
        256,
    ));
    data.extend(record(
        "report.txt",
        REASON_RENAME_OLD_NAME,
        0,
        file,
        parent,
        300,
        RENAME_TIME,
        0x20,
        257,
    ));
    data.extend(record(
        "final.txt",
        REASON_RENAME_NEW_NAME,
        0,
        file,
        parent,
        400,
        RENAME_TIME,
        0x20,
        257,
    ));
    data.extend(record(
        "final.txt",
        REASON_FILE_DELETE | REASON_CLOSE,
        0,
        file,
        parent,
        500,
        DELETE_TIME,
        0x20,
        257,
    ));

    // A length too small for the header, then zero padding, then a valid
    // record: the parser must resynchronize on the next record.
    data.extend(4u32.to_le_bytes());
    data.extend([0u8; 4]);
    data.extend([0u8; 16]);
    let resync_offset = data.len();
    data.extend(record(
        "resync.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(7, 1),
        parent,
        600,
        RESYNC_TIME,
        0x20,
        1,
    ));

    // A one mebibyte sparse hole in the middle of the stream.
    data.extend(vec![0u8; MIB]);
    let after_hole_offset = data.len();
    data.extend(record(
        "after_hole.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(8, 1),
        parent,
        700,
        AFTER_HOLE_TIME,
        0x20,
        1,
    ));

    // A record whose declared length runs past the end of the buffer.
    let mut truncated = record(
        "cut.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(9, 1),
        parent,
        800,
        AFTER_HOLE_TIME,
        0x20,
        1,
    );
    truncated.truncate(64);
    data.extend(truncated);

    Layout {
        data,
        resync_offset,
        after_hole_offset,
    }
}

#[test]
fn parses_fields_and_skips_holes() {
    let layout = build_journal();
    let journal = UsnJournal::parse(&layout.data);
    let records = journal.records();

    assert_eq!(records.len(), 7);
    assert_eq!(records[0].offset, HOLE as u64);
    assert_eq!(records[5].offset, layout.resync_offset as u64);
    assert_eq!(records[5].name, "resync.txt");
    assert_eq!(records[6].offset, layout.after_hole_offset as u64);
    assert_eq!(records[6].name, "after_hole.txt");

    let create = &records[0];
    assert_eq!(create.major, 2);
    assert_eq!(create.minor, 0);
    assert_eq!(create.file_reference, file_reference(MFT_ENTRY, SEQUENCE));
    assert_eq!(
        create.parent_reference,
        file_reference(PARENT_ENTRY, PARENT_SEQUENCE)
    );
    assert_eq!(
        create.file_id,
        FileId {
            low: file_reference(MFT_ENTRY, SEQUENCE),
            high: 0,
        }
    );
    assert_eq!(create.mft_entry, MFT_ENTRY);
    assert_eq!(create.sequence, SEQUENCE);
    assert_eq!(create.usn, 100);
    assert_eq!(create.timestamp, CREATE_TIME);
    assert_eq!(create.reason_bits, REASON_FILE_CREATE | REASON_CLOSE);
    assert_eq!(create.source_bits, 0);
    assert_eq!(create.security_id, 256);
    assert_eq!(create.attributes, 0x20);
    assert_eq!(create.name, "report.txt");
    assert!(create.extents.is_empty());
    assert!(!create.has_128_bit_id());
    assert!(create.is_created());
    assert!(create.is_closed());
    assert!(!create.is_deleted());
}

#[test]
fn names_reasons_and_sources() {
    let journal = UsnJournal::parse(&build_journal().data);
    let records = journal.records();

    assert_eq!(records[0].reason_names(), vec!["FILE_CREATE", "CLOSE"]);
    assert!(records[0].source_names().is_empty());

    assert_eq!(
        records[1].reason_names(),
        vec!["DATA_OVERWRITE", "DATA_EXTEND", "CLOSE"]
    );
    assert_eq!(records[1].source_names(), vec!["DATA_MANAGEMENT"]);

    assert_eq!(records[2].reason_names(), vec!["RENAME_OLD_NAME"]);
    assert_eq!(records[3].reason_names(), vec!["RENAME_NEW_NAME"]);
    assert!(records[3].is_renamed());
    assert_eq!(records[4].reason_names(), vec!["FILE_DELETE", "CLOSE"]);
}

#[test]
fn unknown_bits_are_named_unknown() {
    // 0x8 is an unassigned reason bit, 0x10 an unassigned source bit.
    let raw = record(
        "x",
        0x0000_0008,
        0x0000_0010,
        file_reference(1, 1),
        0,
        1,
        CREATE_TIME,
        0,
        0,
    );
    let journal = UsnJournal::parse(&raw);
    let parsed = &journal.records()[0];
    assert_eq!(parsed.reason_names(), vec!["UNKNOWN"]);
    assert_eq!(parsed.source_names(), vec!["UNKNOWN"]);
}

#[test]
fn newer_reason_bit_is_named() {
    let raw = record(
        "x",
        REASON_DESIRED_STORAGE_CLASS_CHANGE,
        0,
        file_reference(1, 1),
        0,
        1,
        CREATE_TIME,
        0,
        0,
    );
    let journal = UsnJournal::parse(&raw);
    assert_eq!(
        journal.records()[0].reason_names(),
        vec!["DESIRED_STORAGE_CLASS_CHANGE"]
    );
}

#[test]
fn filters_select_the_right_records() {
    let journal = UsnJournal::parse(&build_journal().data);

    assert_eq!(journal.by_reason(REASON_FILE_CREATE).len(), 3);
    assert_eq!(journal.by_reason(REASON_FILE_DELETE).len(), 1);
    assert_eq!(
        journal
            .by_reason(REASON_RENAME_OLD_NAME | REASON_RENAME_NEW_NAME)
            .len(),
        2
    );

    assert_eq!(journal.by_name("report").len(), 3);
    assert_eq!(journal.by_name("REPORT.TXT").len(), 3);
    assert_eq!(journal.by_name("final").len(), 2);
    assert!(journal.by_name("missing").is_empty());

    assert_eq!(journal.between(CREATE_TIME, CREATE_TIME).len(), 1);
    assert_eq!(journal.between(CREATE_TIME, WRITE_TIME).len(), 2);
    assert_eq!(journal.between(RENAME_TIME, DELETE_TIME).len(), 3);
    assert_eq!(journal.between(0, i64::MAX).len(), 7);
    assert!(journal.between(DELETE_TIME, CREATE_TIME).is_empty());

    let deleted = journal.deleted_files();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0].name, "final.txt");
    assert!(deleted[0].is_deleted());

    assert_eq!(journal.by_mft(MFT_ENTRY).len(), 5);
    assert_eq!(journal.by_mft(7).len(), 1);
    assert_eq!(journal.by_source(SOURCE_DATA_MANAGEMENT).len(), 1);
}

#[test]
fn corrupt_regions_are_reported() {
    let journal = UsnJournal::parse(&build_journal().data);
    let warnings = journal.warnings();
    assert!(
        warnings.iter().any(|warning| warning.contains("too small")),
        "{warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("runs past the end")),
        "{warnings:?}"
    );

    let issues = journal.issues();
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue.error, UsnError::RecordTooSmall { .. })),
        "{issues:?}"
    );
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue.error, UsnError::RecordPastEnd { .. })),
        "{issues:?}"
    );
}

#[test]
fn unsupported_version_is_skipped() {
    let mut raw = record(
        "v5.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(1, 1),
        0,
        1,
        CREATE_TIME,
        0,
        0,
    );
    put_u16(&mut raw, 4, 5);
    let journal = UsnJournal::parse(&raw);
    assert!(journal.records().is_empty());
    assert_eq!(journal.warnings().len(), 1);
    assert!(journal.warnings()[0].contains("unsupported USN record version 5.0"));
    assert_eq!(
        journal.issues()[0].error,
        UsnError::UnsupportedVersion { major: 5, minor: 0 }
    );
}

#[test]
fn v3_records_carry_128_bit_ids() {
    let file = (file_reference(0x1234, 5), 0xABCD_EF01_2345_6789);
    let parent = (file_reference(0x42, 1), 0x1111_2222_3333_4444);
    let raw = record_v3(
        "dir/file.txt",
        REASON_FILE_CREATE | REASON_CLOSE,
        0,
        file,
        parent,
        99,
        CREATE_TIME,
        0x20,
        7,
    );
    let journal = UsnJournal::parse(&raw);
    assert!(journal.warnings().is_empty(), "{:?}", journal.warnings());
    let record = &journal.records()[0];

    assert_eq!(record.major, 3);
    assert_eq!(
        record.file_id,
        FileId {
            low: file.0,
            high: file.1
        }
    );
    assert_eq!(
        record.parent_file_id,
        FileId {
            low: parent.0,
            high: parent.1
        }
    );
    assert_eq!(record.file_reference, file.0);
    assert_eq!(record.mft_entry, 0x1234);
    assert_eq!(record.sequence, 5);
    assert_eq!(record.name, "dir/file.txt");
    assert_eq!(record.timestamp, CREATE_TIME);
    assert_eq!(record.security_id, 7);
    assert_eq!(record.attributes, 0x20);
    assert!(record.has_128_bit_id());
    assert!(record.extents.is_empty());
}

#[test]
fn v4_records_list_extents() {
    let raw = record_v4(
        (file_reference(0x1234, 5), 0x99),
        (file_reference(0x42, 1), 0),
        500,
        REASON_DATA_OVERWRITE,
        SOURCE_DATA_MANAGEMENT,
        3,
        &[(0, 4096), (8192, 512)],
        16,
    );
    let journal = UsnJournal::parse(&raw);
    assert!(journal.warnings().is_empty(), "{:?}", journal.warnings());
    let record = &journal.records()[0];

    assert_eq!(record.major, 4);
    assert_eq!(record.usn, 500);
    assert_eq!(record.mft_entry, 0x1234);
    assert_eq!(record.sequence, 5);
    assert!(record.name.is_empty());
    assert_eq!(record.timestamp, 0);
    assert_eq!(record.security_id, 0);
    assert_eq!(record.attributes, 0);
    assert_eq!(record.remaining_extents, 3);
    assert_eq!(
        record.extents,
        vec![
            UsnExtent {
                offset: 0,
                length: 4096
            },
            UsnExtent {
                offset: 8192,
                length: 512
            },
        ]
    );
    assert_eq!(record.reason_names(), vec!["DATA_OVERWRITE"]);
    assert_eq!(record.source_names(), vec!["DATA_MANAGEMENT"]);
}

#[test]
fn v4_extent_stride_is_honoured_and_capped() {
    // A stride larger than USN_RECORD_EXTENT must still step by ExtentSize.
    let raw = record_v4(
        (1, 0),
        (2, 0),
        1,
        REASON_DATA_EXTEND,
        0,
        0,
        &[(10, 20), (30, 40)],
        24,
    );
    let journal = UsnJournal::parse(&raw);
    assert!(journal.warnings().is_empty(), "{:?}", journal.warnings());
    assert_eq!(
        journal.records()[0].extents,
        vec![
            UsnExtent {
                offset: 10,
                length: 20
            },
            UsnExtent {
                offset: 30,
                length: 40
            },
        ]
    );

    // A misaligned stride is a typed error, not a record.
    let mut bad = record_v4((1, 0), (2, 0), 1, REASON_DATA_EXTEND, 0, 0, &[(10, 20)], 16);
    put_u16(&mut bad, 62, 17);
    let journal = UsnJournal::parse(&bad);
    assert!(journal.records().is_empty());
    assert_eq!(
        journal.issues()[0].error,
        UsnError::BadExtentSize { size: 17 }
    );

    // The declared number of extents is capped.
    let extents: Vec<(i64, i64)> = (0..MAX_EXTENTS as i64 + 8).map(|i| (i, 1)).collect();
    let raw = record_v4((1, 0), (2, 0), 1, REASON_DATA_EXTEND, 0, 0, &extents, 16);
    let journal = UsnJournal::parse(&raw);
    assert_eq!(journal.records()[0].extents.len(), MAX_EXTENTS);
}

#[test]
fn v4_extent_past_the_record_is_typed() {
    let mut raw = record_v4((1, 0), (2, 0), 1, REASON_DATA_EXTEND, 0, 0, &[(10, 20)], 16);
    put_u16(&mut raw, 60, 2);
    let journal = UsnJournal::parse(&raw);
    assert!(journal.records().is_empty());
    assert_eq!(
        journal.issues()[0].error,
        UsnError::ExtentOutsideRecord { index: 1 }
    );
}

#[test]
fn out_of_bounds_name_is_skipped() {
    let mut raw = record(
        "bad.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(1, 1),
        0,
        1,
        CREATE_TIME,
        0,
        0,
    );
    put_u16(&mut raw, 58, 0xFFFF);
    let journal = UsnJournal::parse(&raw);
    assert!(journal.records().is_empty());
    assert_eq!(journal.warnings().len(), 1);
    assert!(journal.warnings()[0].contains("file name outside the record"));
    assert!(matches!(
        journal.issues()[0].error,
        UsnError::NameOutsideRecord { .. }
    ));
}

#[test]
fn absurd_length_resynchronizes() {
    let mut data = u32::MAX.to_le_bytes().to_vec();
    data.extend([0u8; 4]);
    data.extend(record(
        "survivor.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(1, 1),
        0,
        1,
        CREATE_TIME,
        0,
        0,
    ));
    let journal = UsnJournal::parse(&data);
    assert_eq!(journal.records().len(), 1);
    assert_eq!(journal.records()[0].name, "survivor.txt");
    assert!(!journal.warnings().is_empty());
}

#[test]
fn bad_length_resynchronizes_across_a_hole() {
    let mut data = 0xFFFF_FFF0u32.to_le_bytes().to_vec();
    data.extend([0u8; 4]);
    data.extend(vec![0u8; 4096]);
    data.extend(record(
        "after.txt",
        REASON_FILE_CREATE,
        0,
        file_reference(3, 1),
        0,
        2,
        CREATE_TIME,
        0,
        0,
    ));
    let journal = UsnJournal::parse(&data);
    assert_eq!(journal.records().len(), 1);
    assert_eq!(journal.records()[0].name, "after.txt");
}

#[test]
fn hostile_input_never_panics() {
    let mut state = 0x0BAD_F00D_DEAD_BEEFu64;
    for _ in 0..64 {
        let mut buffer = vec![0u8; 4096];
        for byte in &mut buffer {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *byte = (state >> 33) as u8;
        }
        let journal = UsnJournal::parse(&buffer);
        assert!(journal.records().len() <= buffer.len());
    }
}

#[test]
fn usn_records_correlate_with_mft_entries() {
    let file = file_reference(MFT_ENTRY, SEQUENCE);
    let mut data = Vec::new();
    data.extend(record(
        "report.txt",
        REASON_FILE_CREATE,
        0,
        file,
        0,
        100,
        CREATE_TIME,
        0,
        0,
    ));
    data.extend(record(
        "missing.txt",
        REASON_FILE_DELETE,
        0,
        file_reference(99, 2),
        0,
        200,
        DELETE_TIME,
        0,
        0,
    ));

    let mft = vec![MftViewEntry {
        mft_index: MFT_ENTRY,
        path: "/report.txt".to_string(),
        name: "report.txt".to_string(),
        is_dir: false,
        deleted: false,
        size: 5,
        created: Some(CREATE_TIME),
        modified: Some(CREATE_TIME),
        accessed: None,
        offset: Some(0x1000),
    }];
    let journals = VolumeJournals::from_parts(JournalVolumeKind::Ntfs, mft, None, Some(&data));

    assert!(journals.usn.is_some());
    let activity = journals.activity_by_source(ActivitySource::Usn);
    assert_eq!(activity.len(), 2);
    assert_eq!(activity[0].name, "report.txt");
    assert!(activity[0].present_in_mft);
    assert_eq!(activity[0].timestamp, Some(CREATE_TIME));
    assert_eq!(activity[0].offset, ActivityOffset::UsnStream(0));
    assert_eq!(activity[1].mft, Some(99));
    assert!(!activity[1].present_in_mft);
    assert_eq!(activity[1].name, "missing.txt");

    let timestamps: Vec<Option<i64>> = journals
        .activity
        .iter()
        .map(|record| record.timestamp)
        .collect();
    assert!(timestamps.windows(2).all(|pair| pair[0] <= pair[1]));
}
