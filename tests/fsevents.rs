//! Tests for the macOS FSEvents log parser.
//!
//! `VERSION_1` and `VERSION_2` are `test_data/fsevents/` of Plaso
//! (Apache-2.0), files written by macOS and as they lie in `/.fseventsd`. The
//! version 3 pages are hand-built after G-C Partners' FSEventsParser.

use hexcraft::fsevents::{
    EventFlags, FsEvent, FsEventsError, FsEventsLog, flag_names, is_fsevents,
};
use hexcraft::report;

/// `fsevents-0000000002d89b58`
#[rustfmt::skip]
const VERSION_1: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x32, 0x0C,
    0xF6, 0x71, 0xB9, 0x94, 0x17, 0x28, 0xF6, 0x9F, 0x91, 0x81, 0x81, 0x81,
    0x73, 0xC2, 0x0D, 0x26, 0x06, 0x08, 0x60, 0xD2, 0x73, 0x09, 0x8E, 0x0F,
    0x2E, 0xC9, 0x2F, 0x4A, 0x65, 0x88, 0x99, 0x0E, 0x11, 0x0D, 0x65, 0x68,
    0x60, 0xD0, 0x0B, 0x2E, 0xC8, 0x2F, 0xC9, 0xC9, 0x4C, 0xCF, 0x28, 0xD1,
    0x0D, 0x33, 0x34, 0x30, 0x60, 0x78, 0xDF, 0x0F, 0x91, 0x6B, 0x60, 0x60,
    0x60, 0x44, 0x93, 0xD3, 0x07, 0xEB, 0x06, 0x32, 0x19, 0xBE, 0x12, 0xA1,
    0x48, 0x3F, 0x2C, 0x3F, 0xA7, 0x34, 0x37, 0xD5, 0x39, 0x3F, 0x2F, 0x2D,
    0x33, 0x5D, 0xAF, 0x20, 0x27, 0xB3, 0xB8, 0x84, 0xE1, 0x37, 0x54, 0x9F,
    0x20, 0xA6, 0xC5, 0x30, 0x7D, 0x46, 0x0C, 0x9F, 0x08, 0x1B, 0x6E, 0xA4,
    0x6F, 0x68, 0xE9, 0x66, 0x6A, 0x69, 0xE6, 0x62, 0xAC, 0xEB, 0x66, 0x62,
    0x61, 0xA9, 0x6B, 0xE2, 0xE4, 0x66, 0xA9, 0x6B, 0x61, 0xEE, 0x6C, 0x08,
    0x24, 0x2C, 0x0D, 0x8C, 0x0D, 0x4D, 0x5C, 0xCC, 0x4D, 0x8D, 0xCD, 0x19,
    0x58, 0x26, 0x50, 0xC9, 0x24, 0xFD, 0xAC, 0xFC, 0xD2, 0xA2, 0xBC, 0xC4,
    0x9C, 0x62, 0xBD, 0xA2, 0xD4, 0x82, 0xC4, 0xCC, 0x22, 0x06, 0x76, 0x3C,
    0x26, 0x23, 0xFB, 0xBB, 0xB4, 0x28, 0xB1, 0x24, 0x33, 0x3F, 0x0F, 0xEA,
    0x7D, 0xC6, 0x09, 0x08, 0xEF, 0x87, 0xA4, 0x16, 0x97, 0x28, 0xA4, 0xE5,
    0xE7, 0xA4, 0xA4, 0x16, 0x31, 0xF8, 0x42, 0xE3, 0x83, 0x03, 0x68, 0x5A,
    0x49, 0x46, 0x66, 0x71, 0x3C, 0x10, 0x25, 0xC6, 0x97, 0xA4, 0x16, 0x2B,
    0x95, 0xA4, 0x65, 0xE6, 0xA4, 0xEA, 0x95, 0x54, 0x94, 0x30, 0x84, 0xCF,
    0x86, 0xA8, 0x09, 0x64, 0x6A, 0x60, 0x28, 0xCD, 0x2B, 0xC9, 0x2C, 0xC9,
    0x49, 0x4D, 0x81, 0xE9, 0xF7, 0x81, 0xEA, 0xEF, 0x00, 0xEA, 0x07, 0x00,
    0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0xB2, 0x07, 0x0B, 0x0B, 0xFF, 0x01,
    0x00, 0x00,
];

/// `fsevents-00000000001a0b79`
#[rustfmt::skip]
const VERSION_2: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x13, 0x32, 0x0A,
    0xF6, 0x71, 0x99, 0x78, 0x6B, 0xF6, 0xFE, 0x27, 0x0C, 0x40, 0xF0, 0x82,
    0x41, 0x8A, 0x01, 0x0A, 0x98, 0x60, 0x0C, 0x3D, 0x97, 0xE0, 0xF8, 0xE0,
    0x92, 0xFC, 0xA2, 0x54, 0x86, 0x0A, 0x6E, 0x88, 0xAC, 0x08, 0x43, 0x03,
    0x43, 0x32, 0x54, 0xD6, 0x23, 0x53, 0x47, 0x21, 0x38, 0x33, 0xB5, 0xA8,
    0x28, 0x91, 0x21, 0x0C, 0x2A, 0xCD, 0xC1, 0xC0, 0xC0, 0x58, 0x02, 0x95,
    0x2E, 0xC9, 0xC8, 0x2C, 0x8E, 0x07, 0xA2, 0xC4, 0xF8, 0x92, 0xD4, 0x62,
    0xA5, 0x92, 0xB4, 0xCC, 0x9C, 0x54, 0x05, 0xA3, 0x92, 0x8A, 0x12, 0x3D,
    0x20, 0x66, 0xE8, 0x66, 0x85, 0x68, 0xF0, 0x00, 0x9A, 0x57, 0x8C, 0x47,
    0x43, 0x72, 0x7E, 0x41, 0x25, 0x58, 0x43, 0x3B, 0x54, 0x43, 0x2C, 0x3B,
    0x42, 0x43, 0x69, 0x5E, 0x49, 0x66, 0x49, 0x4E, 0x6A, 0x8A, 0x42, 0x5A,
    0x7E, 0x4E, 0x4A, 0x6A, 0x11, 0x43, 0x28, 0xD4, 0x15, 0x1D, 0x48, 0xAE,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x03, 0x00, 0x63, 0x66, 0x26, 0xAA,
    0xE4, 0x00, 0x00, 0x00,
];

fn event(path: &str, event_id: u64, flags: u32, node_id: Option<u64>, version: u8) -> FsEvent {
    FsEvent {
        path: path.to_string(),
        event_id,
        flags,
        node_id,
        version,
    }
}

/// A page of the given signature around `records`, declaring `size` bytes
/// in its header whether or not that is what follows.
fn page_with_size(signature: &[u8; 4], size: u32, records: &[u8]) -> Vec<u8> {
    let mut page = signature.to_vec();
    page.extend_from_slice(&[0; 4]);
    page.extend_from_slice(&size.to_le_bytes());
    page.extend_from_slice(records);
    page
}

/// A page of the given signature around `records`.
fn page(signature: &[u8; 4], records: &[u8]) -> Vec<u8> {
    page_with_size(signature, 12 + records.len() as u32, records)
}

/// One uncompressed DEFLATE block (BTYPE 00), after the gzip helper pattern
/// in `tests/forensics.rs`: a gzip member built without a compressor.
fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01];
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03];
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn record(path: &str, event_id: u64, flags: u32, rest: &[u8]) -> Vec<u8> {
    let mut record = path.as_bytes().to_vec();
    record.push(0);
    record.extend_from_slice(&event_id.to_le_bytes());
    record.extend_from_slice(&flags.to_le_bytes());
    record.extend_from_slice(rest);
    record
}

#[test]
fn reads_a_version_1_log() {
    let log = FsEventsLog::parse(VERSION_1).unwrap();
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert_eq!(log.records.len(), 12);
    assert_eq!(
        log.records[0],
        event("", 0x02D8_9009, 0x0200_0000, None, 1),
        "the volume mount has no path"
    );
    assert_eq!(
        log.records[1],
        event(".DS_Store", 0x02D8_975C, 0x0080_0055, None, 1)
    );
    assert_eq!(
        log.records[11],
        event("untitled folder", 0x02D8_974C, 0x0100_0088, None, 1)
    );
}

#[test]
fn reads_a_version_2_log() {
    let log = FsEventsLog::parse(VERSION_2).unwrap();
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert_eq!(log.records.len(), 6);
    assert_eq!(
        log.records[1],
        event(".DS_Store", 0x001A_0B78, 0x0080_0014, Some(0x63), 2)
    );
    assert_eq!(
        log.records[3],
        event(
            "this_is_a_tes\"tfile 2txt.txt",
            0x001A_058B,
            0x0080_0048,
            Some(0x73),
            2
        )
    );
}

#[test]
fn reads_version_3_pages_and_several_pages_in_a_row() {
    let mut extra = 7u64.to_le_bytes().to_vec();
    extra.extend_from_slice(&[9, 0, 0, 0]);
    let mut stream = page(b"3SLD", &record("a/b", 1, 1, &extra));
    stream.extend(page(b"1SLD", &record("c", 2, 2, &[])));
    let log = FsEventsLog::parse(&stream).unwrap();
    assert_eq!(
        log.records,
        [event("a/b", 1, 1, Some(7), 3), event("c", 2, 2, None, 1)]
    );
}

#[test]
fn names_the_flags() {
    assert_eq!(flag_names(0x0080_0014), "StatChanged|Modified|IsFile");
    assert_eq!(
        flag_names(0x0100_0088),
        "Renamed|DirectoryCreated|IsDirectory"
    );
    assert_eq!(flag_names(0x0000_8000), "0x00008000");
    assert_eq!(flag_names(0), "");
}

#[test]
fn describes_a_log() {
    assert!(is_fsevents(VERSION_1) && is_fsevents(VERSION_2));
    assert!(is_fsevents(&page(b"3SLD", &[])));
    assert!(!is_fsevents(b"\x1F\x8B\x08\x00rest") && !is_fsevents(b"1SL"));
    let description = report::describe(VERSION_2).unwrap().unwrap();
    assert_eq!(description.kind, "FSEvents log");
    assert!(
        description
            .text
            .contains("1706872  StatChanged|Modified|IsFile  node 99  .DS_Store"),
        "{}",
        description.text
    );
}

#[test]
fn damage_is_reported_and_keeps_what_was_read() {
    let mut stream = page(b"1SLD", &record("good", 1, 1, &[]));
    let mut cut = record("cut off", 2, 1, &[]);
    cut.truncate(cut.len() - 2);
    stream.extend(page(b"1SLD", &cut));
    stream.extend(page(b"1SLD", &record("after", 3, 1, &[])));
    let log = FsEventsLog::parse(&stream).unwrap();
    let paths: Vec<&str> = log.records.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(paths, ["good", "after"]);
    assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);

    stream.extend_from_slice(b"junk after the pages");
    assert_eq!(FsEventsLog::parse(&stream).unwrap().warnings.len(), 2);

    assert_eq!(
        FsEventsLog::parse(b"nothing"),
        Err(FsEventsError::NotFsEvents)
    );
    for length in 0..VERSION_2.len() {
        let _ = FsEventsLog::parse(&VERSION_2[..length]);
    }
    let raw = hexcraft::inflate::gzip_decompress(VERSION_2).unwrap();
    for length in 0..raw.len() {
        let _ = FsEventsLog::parse(&raw[..length]);
    }
}

#[test]
fn typed_flags_decode_every_named_bit() {
    let named = [
        (EventFlags::CREATED, "Created"),
        (EventFlags::REMOVED, "Removed"),
        (EventFlags::STAT_CHANGED, "StatChanged"),
        (EventFlags::RENAMED, "Renamed"),
        (EventFlags::MODIFIED, "Modified"),
        (EventFlags::EXCHANGE, "Exchange"),
        (EventFlags::FINDER_INFO_CHANGED, "FinderInfoChanged"),
        (EventFlags::DIRECTORY_CREATED, "DirectoryCreated"),
        (EventFlags::OWNER_CHANGED, "OwnerChanged"),
        (EventFlags::XATTR_MODIFIED, "XattrModified"),
        (EventFlags::XATTR_REMOVED, "XattrRemoved"),
        (EventFlags::DOC_ID_CREATED, "DocIdCreated"),
        (EventFlags::DOC_ID_CHANGED, "DocIdChanged"),
        (EventFlags::UNMOUNT_PENDING, "UnmountPending"),
        (EventFlags::CLONED, "Cloned"),
        (EventFlags::CLONE_NOTIFICATION, "CloneNotification"),
        (EventFlags::PATH_TRUNCATED, "PathTruncated"),
        (EventFlags::REMOTE_DIRECTORY_EVENT, "RemoteDirectoryEvent"),
        (EventFlags::LAST_HARD_LINK_REMOVED, "LastHardLinkRemoved"),
        (EventFlags::IS_HARD_LINK, "IsHardLink"),
        (EventFlags::IS_SYMLINK, "IsSymlink"),
        (EventFlags::IS_FILE, "IsFile"),
        (EventFlags::IS_DIRECTORY, "IsDirectory"),
        (EventFlags::MOUNT, "Mount"),
        (EventFlags::UNMOUNT, "Unmount"),
        (EventFlags::END_OF_TRANSACTION, "EndOfTransaction"),
    ];
    for (flag, name) in named {
        assert_eq!(EventFlags::from_bits(flag.bits()), flag);
        assert!(flag.contains(flag));
        assert_eq!(flag_names(flag.bits()), name);
    }
    let combined = EventFlags::CREATED | EventFlags::MODIFIED | EventFlags::IS_FILE;
    assert_eq!(combined.bits(), 0x0080_0011);
    assert_eq!(flag_names(combined.bits()), "Created|Modified|IsFile");
    let mut flags = EventFlags::RENAMED;
    flags |= EventFlags::IS_SYMLINK;
    assert!(flags.contains(EventFlags::RENAMED) && flags.contains(EventFlags::IS_SYMLINK));
    // Bits with no documented on-disk meaning stay visible as hex.
    assert_eq!(EventFlags::from_bits(0x0000_8000).bits(), 0x0000_8000);
    assert_eq!(flag_names(0x0000_8000), "0x00008000");
    assert_eq!(EventFlags::default(), EventFlags::from_bits(0));
}

#[test]
fn disk_flags_are_not_the_live_api_flags() {
    // The low API bits (MustScanSubDirs 0x01, UserDropped 0x02,
    // KernelDropped 0x04, EventIdsWrapped 0x08, HistoryDone 0x10,
    // RootChanged 0x20) name different disk events; the stored word must
    // never be read with the API table.
    assert_eq!(flag_names(0x0000_0001), "Created");
    assert_eq!(flag_names(0x0000_0002), "Removed");
    assert_eq!(flag_names(0x0000_0004), "StatChanged");
    assert_eq!(flag_names(0x0000_0008), "Renamed");
    assert_eq!(flag_names(0x0000_0010), "Modified");
    assert_eq!(flag_names(0x0000_0020), "Exchange");
    let log = FsEventsLog::parse(&page(b"1SLD", &record("x", 9, 0x0000_0008, &[]))).unwrap();
    assert!(log.records[0].event_flags().contains(EventFlags::RENAMED));
    assert_eq!(log.records[0].version, 1);
}

#[test]
fn reports_truncated_paths_and_remote_directory_events() {
    let truncated = EventFlags::PATH_TRUNCATED | EventFlags::CREATED | EventFlags::IS_FILE;
    let remote = EventFlags::REMOTE_DIRECTORY_EVENT | EventFlags::IS_DIRECTORY;
    let mut stream = page(
        b"1SLD",
        &record("very/long/truncated/pa", 1, truncated.bits(), &[]),
    );
    let mut second = record("dir", 2, remote.bits(), &[]);
    second.extend(record("plain", 3, EventFlags::MODIFIED.bits(), &[]));
    stream.extend(page(b"1SLD", &second));
    stream.extend(page(b"1SLD", &record("also/cu", 4, truncated.bits(), &[])));
    let log = FsEventsLog::parse(&stream).unwrap();
    assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    assert_eq!(log.truncated_paths, 2);
    assert_eq!(log.remote_directory_events, 1);
    // The stored path is kept as it stands: a prefix, with no continuation.
    assert_eq!(log.records[0].path, "very/long/truncated/pa");
    assert!(log.records[0].event_flags().path_truncated());
    assert!(!log.records[0].event_flags().remote_directory_event());
    assert!(log.records[1].event_flags().remote_directory_event());
    assert!(!log.records[2].event_flags().path_truncated());
    assert!(log.records[3].event_flags().path_truncated());
}

#[test]
fn reads_gzip_wrapped_and_multi_member_streams() {
    let mut raw = page(b"1SLD", &record("one", 1, 1, &[]));
    raw.extend(page(b"2SLD", &record("two", 2, 2, &7u64.to_le_bytes())));
    let wrapped = gzip_bytes(&raw);
    assert!(is_fsevents(&wrapped) && is_fsevents(&raw));
    assert_eq!(
        FsEventsLog::parse(&wrapped).unwrap(),
        FsEventsLog::parse(&raw).unwrap()
    );
    // Concatenated members, one per flush, parse as one stream.
    let mut joined = gzip_bytes(&page(b"1SLD", &record("one", 1, 1, &[])));
    joined.extend(gzip_bytes(&page(
        b"2SLD",
        &record("two", 2, 2, &7u64.to_le_bytes()),
    )));
    let log = FsEventsLog::parse(&joined).unwrap();
    let paths: Vec<&str> = log
        .records
        .iter()
        .map(|record| record.path.as_str())
        .collect();
    assert_eq!(paths, ["one", "two"]);
    assert_eq!(log.records[1].version, 2);
    assert_eq!(log.records[1].node_id, Some(7));
}

#[test]
fn hostile_pages_warn_resync_and_never_panic() {
    fn paths(log: &FsEventsLog) -> Vec<&str> {
        log.records
            .iter()
            .map(|record| record.path.as_str())
            .collect()
    }

    // Garbage between pages: resynchronise on the next page.
    let mut stream = page(b"1SLD", &record("good", 1, 1, &[]));
    stream.extend_from_slice(b"garbage!");
    stream.extend(page(b"1SLD", &record("after", 2, 1, &[])));
    let log = FsEventsLog::parse(&stream).unwrap();
    assert_eq!(paths(&log), ["good", "after"]);
    assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);
    assert!(log.warnings[0].contains("skipped"), "{:?}", log.warnings);

    // Zero padding after the last page is slack, at any length.
    for pad in [64usize, 5] {
        let mut padded = page(b"1SLD", &record("good", 1, 1, &[]));
        padded.extend(vec![0; pad]);
        let log = FsEventsLog::parse(&padded).unwrap();
        assert_eq!(paths(&log), ["good"]);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    }

    // Impossible page sizes stop the stream but keep what came before.
    for size in [0u32, 8, 11] {
        let mut bad = page(b"1SLD", &record("good", 1, 1, &[]));
        bad.extend(page_with_size(b"1SLD", size, &record("lost", 2, 1, &[])));
        let log = FsEventsLog::parse(&bad).unwrap();
        assert_eq!(paths(&log), ["good"], "size {size}");
        assert_eq!(log.warnings.len(), 1, "size {size}: {:?}", log.warnings);
    }

    // A declared size past the end keeps the records that fit.
    let cut = page_with_size(b"1SLD", u32::MAX, &record("kept", 1, 1, &[]));
    let log = FsEventsLog::parse(&cut).unwrap();
    assert_eq!(paths(&log), ["kept"]);
    assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);
    assert!(log.warnings[0].contains("cut off"), "{:?}", log.warnings);

    // A trailing partial page header warns once.
    let mut partial = page(b"1SLD", &record("good", 1, 1, &[]));
    partial.extend_from_slice(b"1SLD\x01\x02");
    let log = FsEventsLog::parse(&partial).unwrap();
    assert_eq!(paths(&log), ["good"]);
    assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);

    // A record with no terminator loses only its own page.
    let mut stream = page(b"1SLD", b"no-terminator");
    stream.extend(page(b"1SLD", &record("after", 3, 1, &[])));
    let log = FsEventsLog::parse(&stream).unwrap();
    assert_eq!(paths(&log), ["after"]);
    assert_eq!(log.warnings.len(), 1, "{:?}", log.warnings);
}
