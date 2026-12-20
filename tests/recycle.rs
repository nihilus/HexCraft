//! Tests for Windows Recycle Bin parsing.

use hexcraft::recycle::{
    MAX_PATH_UNITS, RecycleError, RecycleItem, delete_by_original_path, deleted_items,
    find_by_original_path, list_by_original_path, original_path_matches, paired_r_name,
    recover_by_original_path,
};
use std::io::ErrorKind;
use std::path::PathBuf;

const DELETED: i64 = 1_700_000_000; // 2023-11-14 22:13:20 UTC

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

fn filetime(unix: i64) -> u64 {
    ((unix as i128 + 11_644_473_600) * 10_000_000) as u64
}

/// Version 1 `$I`: header, then the path to the end. `fixed` pads the path
/// field to the 520 bytes some versions use.
fn version_1(path: &str, size: u64, fixed: bool) -> Vec<u8> {
    let mut out = Vec::new();
    push_u64(&mut out, 1);
    push_u64(&mut out, size);
    push_u64(&mut out, filetime(DELETED));
    out.extend_from_slice(&utf16le(path));
    if fixed {
        out.resize(24 + 520, 0);
    }
    out
}

/// Version 2 `$I`: header, path length in characters, then the path.
fn version_2(path: &str, size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    push_u64(&mut out, 2);
    push_u64(&mut out, size);
    push_u64(&mut out, filetime(DELETED));
    push_u32(&mut out, path.encode_utf16().count() as u32);
    out.extend_from_slice(&utf16le(path));
    out
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-recycle-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn parses_version_1_metadata() {
    let path = "C:\\Users\\analyst\\Desktop\\report.docx";
    let item = RecycleItem::parse(&version_1(path, 4096, false), Some(b"report")).unwrap();
    assert_eq!(item.version, 1);
    assert_eq!(item.original_path, path);
    assert_eq!(item.size, 4096);
    assert_eq!(item.deleted, DELETED);
    assert!(!item.is_directory);
    assert_eq!(item.content.as_deref(), Some(b"report".as_slice()));
    assert_eq!(item.original_name(), "report.docx");
    assert_eq!(item.r_name, "");
}

#[test]
fn version_1_fixed_path_field_is_trimmed() {
    let path = "C:\\Temp\\fixed.txt";
    let blob = version_1(path, 10, true);
    assert_eq!(blob.len(), 24 + 520);
    let item = RecycleItem::parse(&blob, None).unwrap();
    assert_eq!(item.original_path, path);
    assert_eq!(item.content, None);
}

#[test]
fn version_1_directory_path() {
    let path = "C:\\Users\\analyst\\Pictures\\";
    let item = RecycleItem::parse(&version_1(path, 0, false), None).unwrap();
    assert!(item.is_directory);
    assert_eq!(item.original_name(), "Pictures");
}

#[test]
fn parses_version_2_metadata() {
    let path = "C:\\ProgramData\\data.bin";
    let item = RecycleItem::parse(&version_2(path, 123), Some(&[0xDE, 0xAD])).unwrap();
    assert_eq!(item.version, 2);
    assert_eq!(item.original_path, path);
    assert_eq!(item.size, 123);
    assert_eq!(item.deleted, DELETED);
    assert!(!item.is_directory);
    assert_eq!(item.content.as_deref(), Some(&[0xDE, 0xAD][..]));
    assert_eq!(item.original_name(), "data.bin");
}

#[test]
fn version_2_directory_path() {
    let path = "C:\\Users\\analyst\\Desktop\\folder\\";
    let item = RecycleItem::parse(&version_2(path, 0), None).unwrap();
    assert!(item.is_directory);
    assert_eq!(item.original_name(), "folder");
}

#[test]
fn forward_slashes_count_as_separators() {
    let file = RecycleItem::parse(&version_2("C:/Users/analyst/file.txt", 1), None).unwrap();
    assert_eq!(file.original_name(), "file.txt");
    assert!(!file.is_directory);
    let dir = RecycleItem::parse(&version_2("C:/Users/analyst/folder/", 1), None).unwrap();
    assert!(dir.is_directory);
    assert_eq!(dir.original_name(), "folder");
}

#[test]
fn zero_and_absurd_sizes_are_reported_verbatim() {
    for size in [0u64, u64::MAX] {
        let item = RecycleItem::parse(&version_2("C:\\Temp\\x.bin", size), Some(b"small")).unwrap();
        assert_eq!(item.size, size);
        assert_eq!(item.content.as_deref(), Some(b"small".as_slice()));
    }
}

#[test]
fn bad_version_is_an_error() {
    let mut blob = version_2("C:\\Temp\\x", 1);
    blob[0..8].copy_from_slice(&3u64.to_le_bytes());
    assert_eq!(
        RecycleItem::parse(&blob, None).unwrap_err(),
        RecycleError::BadVersion(3)
    );
}

#[test]
fn truncated_metadata_is_an_error() {
    assert!(matches!(
        RecycleItem::parse(&[], None),
        Err(RecycleError::Truncated {
            field: "version",
            ..
        })
    ));
    let blob = version_1("C:\\Temp\\x", 1, false);
    assert!(matches!(
        RecycleItem::parse(&blob[..16], None),
        Err(RecycleError::Truncated {
            field: "deletion time",
            ..
        })
    ));
    let blob = version_2("C:\\Temp\\x", 1);
    assert!(matches!(
        RecycleItem::parse(&blob[..26], None),
        Err(RecycleError::Truncated {
            field: "path length",
            ..
        })
    ));
}

#[test]
fn absurd_path_length_is_an_error() {
    let mut blob = version_2("C:\\Temp\\x", 1);
    blob[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
    match RecycleItem::parse(&blob, None) {
        Err(RecycleError::PathLengthExceedsData {
            declared,
            needed,
            available,
        }) => {
            assert_eq!(declared, u32::MAX as usize);
            assert!(needed > available);
        }
        other => panic!("expected PathLengthExceedsData, got {other:?}"),
    }

    // A length that fits in a usize but not in the remaining bytes.
    let mut blob = version_2("C:\\Temp\\x", 1);
    blob[24..28].copy_from_slice(&100u32.to_le_bytes());
    assert!(matches!(
        RecycleItem::parse(&blob, None),
        Err(RecycleError::PathLengthExceedsData { declared: 100, .. })
    ));
}

#[test]
fn random_bytes_never_panic() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for len in 0..300 {
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            bytes.push((state >> 33) as u8);
        }
        let _ = RecycleItem::parse(&bytes, Some(&bytes));
    }
}

#[test]
fn every_prefix_and_corruption_is_handled() {
    for blob in [
        version_1("C:\\Temp\\x.txt", 5, false),
        version_2("C:\\Temp\\y", 5),
    ] {
        for len in 0..blob.len() {
            let _ = RecycleItem::parse(&blob[..len], None);
        }
        for index in 0..blob.len() {
            let mut corrupted = blob.clone();
            corrupted[index] ^= 0xFF;
            let _ = RecycleItem::parse(&corrupted, Some(&corrupted));
        }
    }
}

#[test]
fn deleted_items_pairs_i_and_r_files_case_insensitively() {
    let dir = TempDir::new("pair");
    std::fs::write(dir.path("$IABCDEF.txt"), version_2("C:\\Temp\\kept.txt", 4)).unwrap();
    std::fs::write(dir.path("$rABCDEF.TXT"), b"kept").unwrap();
    std::fs::write(dir.path("$RORPHAN.bin"), b"orphan").unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.original_path, "C:\\Temp\\kept.txt");
    assert_eq!(item.size, 4);
    assert_eq!(item.content.as_deref(), Some(b"kept".as_slice()));
    assert_eq!(item.r_name, "$rABCDEF.TXT");
    assert!(!item.is_directory);
}

#[test]
fn deleted_items_reports_metadata_without_r() {
    let dir = TempDir::new("missing-r");
    std::fs::write(
        dir.path("$IONE.txt"),
        version_1("C:\\Temp\\gone.txt", 7, false),
    )
    .unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].original_path, "C:\\Temp\\gone.txt");
    assert_eq!(items[0].content, None);
    assert_eq!(items[0].r_name, "");
}

#[test]
fn deleted_items_marks_a_directory_r_file() {
    let dir = TempDir::new("dir-r");
    std::fs::write(dir.path("$IDIR001"), version_2("C:\\Temp\\mydir", 0)).unwrap();
    std::fs::create_dir_all(dir.path("$RDIR001")).unwrap();
    std::fs::write(dir.path("$RDIR001").join("inner.txt"), b"x").unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].is_directory);
    assert_eq!(items[0].content, None);
    assert_eq!(items[0].r_name, "$RDIR001");
}

#[test]
fn deleted_items_rejects_bad_metadata() {
    let dir = TempDir::new("bad-i");
    std::fs::write(dir.path("$IBAD"), b"not metadata").unwrap();
    let error = deleted_items(&dir.0).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn deleted_items_on_a_missing_directory_is_an_io_error() {
    let dir = TempDir::new("missing-dir");
    assert!(deleted_items(&dir.path("nope")).is_err());
}

/// One INFO2 record: ANSI path, index, drive, deletion time, size and, in
/// records larger than 280 bytes, the UTF-16 path.
fn info2_record(path: &str, index: u32, drive: u32, size: u32, record_size: usize) -> Vec<u8> {
    let mut out = vec![0u8; record_size];
    let ansi = path.as_bytes();
    let ansi_len = ansi.len().min(259);
    out[..ansi_len].copy_from_slice(&ansi[..ansi_len]);
    out[260..264].copy_from_slice(&index.to_le_bytes());
    out[264..268].copy_from_slice(&drive.to_le_bytes());
    out[268..276].copy_from_slice(&filetime(DELETED).to_le_bytes());
    out[276..280].copy_from_slice(&size.to_le_bytes());
    if record_size > 280 {
        let unicode = utf16le(path);
        let len = unicode.len().min(520);
        out[280..280 + len].copy_from_slice(&unicode[..len]);
    }
    out
}

/// A complete INFO2 file: header and one record per entry.
fn info2(entries: &[(&str, u32, u32, u32)], record_size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, 5);
    push_u32(&mut out, entries.len() as u32);
    push_u32(&mut out, 0);
    push_u32(&mut out, record_size as u32);
    push_u32(&mut out, 0);
    for (path, index, drive, size) in entries {
        out.extend_from_slice(&info2_record(path, *index, *drive, *size, record_size));
    }
    out
}

#[test]
fn parses_info2_into_items() {
    let blob = info2(
        &[
            ("C:\\Temp\\one.txt", 1, 2, 11),
            ("C:\\Temp\\two.bin", 2, 2, 22),
        ],
        800,
    );
    let items = RecycleItem::parse_info2(&blob).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].version, 0);
    assert!(items[0].is_info2());
    assert_eq!(items[0].original_path, "C:\\Temp\\one.txt");
    assert_eq!(items[0].original_name(), "one.txt");
    assert_eq!(items[0].size, 11);
    assert_eq!(items[0].deleted, DELETED);
    assert_eq!(items[1].size, 22);
}

#[test]
fn parses_info2_ansi_only_records() {
    let blob = info2(&[("C:\\Windows\\old.dll", 7, 2, 99)], 280);
    let items = RecycleItem::parse_info2(&blob).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].original_path, "C:\\Windows\\old.dll");
    assert_eq!(items[0].size, 99);
}

#[test]
fn deleted_items_reads_info2_and_pairs_legacy_content() {
    let dir = TempDir::new("info2");
    std::fs::write(
        dir.path("INFO2"),
        info2(
            &[
                ("C:\\Temp\\first.txt", 1, 2, 5),
                ("C:\\Temp\\second.bin", 2, 2, 6),
            ],
            800,
        ),
    )
    .unwrap();
    std::fs::write(dir.path("DC1.txt"), b"hello").unwrap();
    // Drive D content does not pair with a drive C record.
    std::fs::write(dir.path("DD2.bin"), b"other").unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].original_path, "C:\\Temp\\first.txt");
    assert_eq!(items[0].content.as_deref(), Some(b"hello".as_slice()));
    assert_eq!(items[0].r_name, "DC1.txt");
    assert_eq!(items[1].content, None);
}

#[test]
fn deleted_items_marks_a_legacy_content_directory() {
    let dir = TempDir::new("info2-dir");
    std::fs::write(
        dir.path("INFO2"),
        info2(&[("C:\\Temp\\folder", 1, 2, 0)], 800),
    )
    .unwrap();
    std::fs::create_dir_all(dir.path("DC1")).unwrap();
    std::fs::write(dir.path("DC1").join("inner.txt"), b"x").unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].is_directory);
    assert_eq!(items[0].content, None);
    assert_eq!(items[0].r_name, "DC1");
}

#[test]
fn deleted_items_lists_info2_and_i_pairs_together() {
    let dir = TempDir::new("mixed");
    std::fs::write(
        dir.path("INFO2"),
        info2(&[("C:\\Temp\\legacy.txt", 1, 2, 2)], 800),
    )
    .unwrap();
    std::fs::write(dir.path("$IMODERN"), version_2("C:\\Temp\\modern.txt", 3)).unwrap();
    std::fs::write(dir.path("$RMODERN"), b"new").unwrap();

    let items = deleted_items(&dir.0).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].original_path, "C:\\Temp\\legacy.txt");
    assert_eq!(items[1].original_path, "C:\\Temp\\modern.txt");
    assert_eq!(items[1].content.as_deref(), Some(b"new".as_slice()));
}

#[test]
fn bad_info2_is_an_error() {
    let dir = TempDir::new("bad-info2");
    std::fs::write(dir.path("INFO2"), b"too short").unwrap();
    let error = deleted_items(&dir.0).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn deleted_utc_formats_the_timestamp() {
    let item = RecycleItem::parse(&version_2("C:\\Temp\\x", 1), None).unwrap();
    assert_eq!(item.deleted_utc(), "2023-11-14 22:13:20 UTC");
    let mut before_epoch = item.clone();
    before_epoch.deleted = -1;
    assert_eq!(before_epoch.deleted_utc(), "1969-12-31 23:59:59 UTC");
}

#[test]
fn original_path_matching_ignores_case_and_separators() {
    let stored = "C:\\Users\\Analyst\\Desktop\\Report.docx";
    assert!(original_path_matches(
        stored,
        "c:/users/analyst/desktop/report.docx"
    ));
    assert!(original_path_matches(
        stored,
        "C:\\Users\\Analyst\\Desktop\\Report.docx\\"
    ));
    assert!(original_path_matches(stored, "report.docx"));
    assert!(original_path_matches(stored, "Desktop\\Report.docx"));
    assert!(!original_path_matches(stored, "other.docx"));
    assert!(!original_path_matches(stored, ""));
    // A prefix that is not a whole component does not match.
    assert!(!original_path_matches(stored, "port.docx"));
}

#[test]
fn find_and_list_by_original_path() {
    let items = vec![
        RecycleItem::parse(&version_2("C:\\Temp\\a.txt", 1), None).unwrap(),
        RecycleItem::parse(&version_2("C:\\Temp\\b.txt", 2), None).unwrap(),
    ];
    let found = find_by_original_path(&items, "A.TXT");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].original_name(), "a.txt");

    let dir = TempDir::new("list");
    std::fs::write(dir.path("$IA"), version_2("C:\\Temp\\a.txt", 1)).unwrap();
    std::fs::write(dir.path("$IB"), version_2("C:\\Temp\\b.txt", 2)).unwrap();
    let listed = list_by_original_path(&dir.0, "C:\\Temp\\b.txt").unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].original_path, "C:\\Temp\\b.txt");
}

#[test]
fn recover_by_original_path_writes_content() {
    let dir = TempDir::new("recover");
    std::fs::write(dir.path("$IONE"), version_2("C:\\Temp\\report.txt", 4)).unwrap();
    std::fs::write(dir.path("$RONE"), b"data").unwrap();
    std::fs::write(dir.path("$ITWO"), version_2("C:\\Temp\\other.txt", 3)).unwrap();
    std::fs::write(dir.path("$RTWO"), b"skip").unwrap();
    let target = dir.path("out");

    let written = recover_by_original_path(&dir.0, "report.txt", &target).unwrap();
    assert_eq!(written.len(), 1);
    assert_eq!(written[0].file_name().unwrap(), "report.txt");
    assert_eq!(std::fs::read(&written[0]).unwrap(), b"data");
    assert!(!target.join("other.txt").exists());

    // A second recovery of the same item gets a numbered name.
    let again = recover_by_original_path(&dir.0, "report.txt", &target).unwrap();
    assert_eq!(again[0].file_name().unwrap(), "report-1.txt");
}

#[test]
fn delete_by_original_path_removes_pairs() {
    let dir = TempDir::new("delete");
    std::fs::write(dir.path("$IONE"), version_2("C:\\Temp\\keep.txt", 1)).unwrap();
    std::fs::write(dir.path("$RONE"), b"keep").unwrap();
    std::fs::write(dir.path("$ITWO"), version_2("C:\\Temp\\drop.txt", 1)).unwrap();
    std::fs::write(dir.path("$RTWO"), b"drop").unwrap();

    assert_eq!(delete_by_original_path(&dir.0, "drop.txt").unwrap(), 1);
    assert!(!dir.path("$ITWO").exists());
    assert!(!dir.path("$RTWO").exists());
    assert!(dir.path("$IONE").exists());
    assert!(dir.path("$RONE").exists());
}

#[test]
fn delete_by_original_path_keeps_info2() {
    let dir = TempDir::new("delete-info2");
    let blob = info2(&[("C:\\Temp\\gone.txt", 1, 2, 3)], 800);
    std::fs::write(dir.path("INFO2"), &blob).unwrap();
    std::fs::write(dir.path("DC1.txt"), b"gone").unwrap();

    assert_eq!(delete_by_original_path(&dir.0, "gone.txt").unwrap(), 1);
    assert!(!dir.path("DC1.txt").exists());
    assert_eq!(std::fs::read(dir.path("INFO2")).unwrap(), blob);
}

// ---------------------------------------------------------------------------
// Standalone $I files, content helpers and caps
// ---------------------------------------------------------------------------

#[test]
fn standalone_i_file_parses_without_r() {
    let dir = TempDir::new("standalone");
    std::fs::write(dir.path("$IABCD"), version_2("C:\\Temp\\only.txt", 9)).unwrap();
    let item = RecycleItem::parse_file(&dir.path("$IABCD")).unwrap();
    assert_eq!(item.version, 2);
    assert_eq!(item.original_path, "C:\\Temp\\only.txt");
    assert_eq!(item.size, 9);
    assert_eq!(item.deleted, DELETED);
    assert_eq!(item.content, None);
    assert!(!item.has_content());
    assert_eq!(item.content_len(), 0);

    let v1 = version_1("C:\\Temp\\vista.txt", 4, true);
    std::fs::write(dir.path("$IVISTA"), v1).unwrap();
    let item = RecycleItem::parse_file(&dir.path("$IVISTA")).unwrap();
    assert_eq!(item.version, 1);
    assert_eq!(item.original_path, "C:\\Temp\\vista.txt");

    std::fs::write(dir.path("$IBAD"), b"not metadata").unwrap();
    assert_eq!(
        RecycleItem::parse_file(&dir.path("$IBAD"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
    assert_eq!(
        RecycleItem::parse_file(&dir.path("missing"))
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
}

#[test]
fn metadata_parses_from_bytes_alone() {
    let item = RecycleItem::parse_metadata(&version_1("C:\\Temp\\x.bin", 1, false)).unwrap();
    assert_eq!(item.original_path, "C:\\Temp\\x.bin");
    assert_eq!(item.content, None);
    assert_eq!(
        RecycleItem::parse_metadata(&[]).unwrap_err(),
        RecycleError::Truncated {
            field: "version",
            needed: 8,
            available: 0
        }
    );
}

#[test]
fn content_helpers_and_single_item_recovery() {
    let item = RecycleItem::parse(&version_2("C:\\Temp\\photo.jpg", 3), Some(b"jpeg-ish")).unwrap();
    assert!(item.has_content());
    assert_eq!(item.content_len(), 8);

    let dir = TempDir::new("recover-item");
    let written = item.recover(&dir.path("out")).unwrap().expect("content");
    assert_eq!(written.file_name().unwrap(), "photo.jpg");
    assert_eq!(std::fs::read(&written).unwrap(), b"jpeg-ish");
    // A second recovery is numbered instead of overwriting.
    let again = item.recover(&dir.path("out")).unwrap().unwrap();
    assert_eq!(again.file_name().unwrap(), "photo-1.jpg");

    let no_content = RecycleItem::parse_metadata(&version_2("C:\\Temp\\x", 1)).unwrap();
    assert!(!no_content.has_content());
    assert_eq!(no_content.recover(&dir.path("out")).unwrap(), None);
}

#[test]
fn paired_r_name_follows_the_i_name() {
    assert_eq!(paired_r_name("$IABCD.txt").as_deref(), Some("$RABCD.txt"));
    assert_eq!(paired_r_name("$i123").as_deref(), Some("$R123"));
    assert_eq!(paired_r_name("$R123"), None);
    assert_eq!(paired_r_name("INFO2"), None);
    assert_eq!(paired_r_name("$"), None);
}

#[test]
fn info2_file_parses_standalone() {
    let dir = TempDir::new("info2-file");
    std::fs::write(
        dir.path("INFO2"),
        info2(&[("C:\\Temp\\old.txt", 1, 2, 4)], 800),
    )
    .unwrap();
    let items = RecycleItem::parse_info2_file(&dir.path("INFO2")).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].original_path, "C:\\Temp\\old.txt");
    assert_eq!(items[0].size, 4);
    assert!(items[0].is_info2());

    std::fs::write(dir.path("BADINFO2"), b"short").unwrap();
    assert_eq!(
        RecycleItem::parse_info2_file(&dir.path("BADINFO2"))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn too_long_paths_are_an_error() {
    // Version 1: a path field over the Windows limit.
    let mut blob = version_1("", 1, false);
    blob.extend(std::iter::repeat_n(0x41u8, (MAX_PATH_UNITS + 1) * 2));
    assert!(matches!(
        RecycleItem::parse(&blob, None),
        Err(RecycleError::PathTooLong {
            declared,
            limit: MAX_PATH_UNITS
        }) if declared == MAX_PATH_UNITS + 1
    ));

    // Version 2: a declared length over the limit, with the bytes present.
    let mut blob = version_2("", 1);
    blob[24..28].copy_from_slice(&((MAX_PATH_UNITS + 1) as u32).to_le_bytes());
    blob.extend(std::iter::repeat_n(0x42u8, (MAX_PATH_UNITS + 1) * 2));
    assert!(matches!(
        RecycleItem::parse(&blob, None),
        Err(RecycleError::PathTooLong { .. })
    ));

    // Without the bytes, the length error comes first, as before.
    let mut blob = version_2("C:\\Temp\\x", 1);
    blob[24..28].copy_from_slice(&((MAX_PATH_UNITS + 1) as u32).to_le_bytes());
    assert!(matches!(
        RecycleItem::parse(&blob, None),
        Err(RecycleError::PathLengthExceedsData { .. })
    ));

    // Exactly the limit is still accepted.
    let path = "A".repeat(MAX_PATH_UNITS);
    let blob = version_2(&path, 1);
    assert_eq!(
        RecycleItem::parse(&blob, None).unwrap().original_path.len(),
        MAX_PATH_UNITS
    );
}
