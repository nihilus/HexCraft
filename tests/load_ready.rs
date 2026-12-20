//! Tests for e-discovery productions ([`hexcraft::print::load_ready`]).

use hexcraft::print::{
    LOADFILE_HEADER, LoadReadyEntry, LoadReadyError, LoadReadyOptions, load_ready,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A directory in its own temporary directory, removed on drop.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-load-ready-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path.join(name);
        std::fs::write(&path, bytes).expect("write source file");
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn entry(source: &Path, identifier: &str) -> LoadReadyEntry {
    LoadReadyEntry {
        source: source.to_path_buf(),
        identifier: identifier.to_string(),
    }
}

fn options() -> LoadReadyOptions {
    LoadReadyOptions {
        prefix: "CASE-".to_string(),
        start: 41,
        width: 4,
    }
}

#[test]
fn production_layout_bates_and_loadfile() {
    let dir = TempDir::new();
    let notes = dir.file("notes.txt", b"first");
    let scan = dir.file("scan", b"second");
    let out = dir.path("production");

    let summary = load_ready(
        &[
            entry(&notes, "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"),
            entry(&scan, "scan-identifier"),
        ],
        &options(),
        &out,
    )
    .expect("production succeeds");

    assert_eq!(summary.files_dir, out.join("Files"));
    assert_eq!(summary.loadfile, out.join("loadfile.dat"));
    assert_eq!(summary.records.len(), 2);
    assert_eq!(summary.records[0].bates, "CASE-0041");
    assert_eq!(summary.records[0].file_name, "CASE-0041.txt");
    assert_eq!(summary.records[0].file_path, "Files/CASE-0041.txt");
    assert_eq!(summary.records[1].bates, "CASE-0042");
    assert_eq!(summary.records[1].file_name, "CASE-0042");

    assert_eq!(
        std::fs::read(out.join("Files/CASE-0041.txt")).unwrap(),
        b"first"
    );
    assert_eq!(
        std::fs::read(out.join("Files/CASE-0042")).unwrap(),
        b"second"
    );
    // Sources are copied, not moved.
    assert_eq!(std::fs::read(&notes).unwrap(), b"first");

    let loadfile = String::from_utf8(std::fs::read(&summary.loadfile).unwrap()).unwrap();
    let mut lines = loadfile.lines();
    let header = LOADFILE_HEADER.join("\t");
    assert_eq!(lines.next(), Some(header.as_str()));
    assert_eq!(
        lines.next(),
        Some(
            "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}\tCASE-0041\tFiles/CASE-0041.txt\tCASE-0041.txt"
        )
    );
    assert_eq!(
        lines.next(),
        Some("scan-identifier\tCASE-0042\tFiles/CASE-0042\tCASE-0042")
    );
    assert_eq!(lines.next(), None);
}

#[test]
fn missing_source_is_typed_and_writes_nothing() {
    let dir = TempDir::new();
    let present = dir.file("present.txt", b"first");
    let missing = dir.path("missing.txt");
    let out = dir.path("production");

    let error = load_ready(
        &[entry(&present, "one"), entry(&missing, "two")],
        &options(),
        &out,
    )
    .unwrap_err();
    assert_eq!(error, LoadReadyError::MissingSource(missing));
    assert!(!out.exists(), "no partial production may appear");
}

#[test]
fn invalid_prefix_duplicate_and_tabbed_identifiers_are_typed() {
    let dir = TempDir::new();
    let source = dir.file("a.txt", b"first");
    let out = dir.path("production");

    let bad_prefix = LoadReadyOptions {
        prefix: "BAD/P".to_string(),
        ..options()
    };
    assert_eq!(
        load_ready(&[entry(&source, "one")], &bad_prefix, &out).unwrap_err(),
        LoadReadyError::InvalidPrefix("BAD/P".to_string())
    );
    assert_eq!(
        load_ready(
            &[entry(&source, "same"), entry(&source, "same")],
            &options(),
            &out
        )
        .unwrap_err(),
        LoadReadyError::DuplicateIdentifier("same".to_string())
    );
    assert_eq!(
        load_ready(&[entry(&source, "has\ttab")], &options(), &out).unwrap_err(),
        LoadReadyError::InvalidIdentifier("has\ttab".to_string())
    );
    assert!(!out.exists());
}

#[test]
fn an_existing_production_is_refused_not_overwritten() {
    let dir = TempDir::new();
    let source = dir.file("a.txt", b"first");
    let out = dir.path("production");
    load_ready(&[entry(&source, "one")], &options(), &out).expect("first production");

    std::fs::write(source.clone(), b"changed").unwrap();
    let error = load_ready(&[entry(&source, "one")], &options(), &out).unwrap_err();
    assert!(
        matches!(error, LoadReadyError::OutputExists(_)),
        "{error:?}"
    );
    assert_eq!(
        std::fs::read(out.join("Files/CASE-0041.txt")).unwrap(),
        b"first"
    );
}

#[test]
fn case_guid_validation_normalises_and_rejects_malformed() {
    use hexcraft::print::validate_case_guid;

    assert_eq!(
        validate_case_guid("3f2504e0-4f89-41d3-9a0c-0305e82c3301").unwrap(),
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"
    );
    assert_eq!(
        validate_case_guid("{3F2504E0-4F89-41D3-9A0C-0305E82C3301}").unwrap(),
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"
    );
    for malformed in [
        "",
        "not-a-guid",
        "3F2504E-4F89-41D3-9A0C-0305E82C3301",
        "3F2504E0-4F89-41D3-9A0C-0305E82C330",
        "3F2504E0-4F89-41D3-9A0C-0305E82C330Z",
        "3F2504E04F8941D39A0C0305E82C3301",
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301",
        "3F2504E0-4F89-41D3-9A0C-0305E82C3301}",
    ] {
        assert_eq!(
            validate_case_guid(malformed).unwrap_err(),
            LoadReadyError::InvalidGuid(malformed.to_string()),
            "{malformed:?}"
        );
    }
}

#[test]
fn identifier_resolution_prefers_explicit_then_guid_then_filename() {
    use hexcraft::print::resolve_load_ready_identifier;

    let source = Path::new("evidence/notes.txt");
    // Explicit wins verbatim, and the GUID is not consulted.
    assert_eq!(
        resolve_load_ready_identifier(source, Some("ID-1"), Some("not-a-guid")).unwrap(),
        "ID-1"
    );
    // No explicit identifier: the validated, normalised GUID.
    assert_eq!(
        resolve_load_ready_identifier(source, None, Some("3f2504e0-4f89-41d3-9a0c-0305e82c3301"),)
            .unwrap(),
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"
    );
    assert_eq!(
        resolve_load_ready_identifier(source, None, Some("bogus")).unwrap_err(),
        LoadReadyError::InvalidGuid("bogus".to_string())
    );
    // Neither: the file name, as before.
    assert_eq!(
        resolve_load_ready_identifier(source, None, None).unwrap(),
        "notes.txt"
    );
}

#[test]
fn a_case_guid_identifier_feeds_the_loadfile() {
    let dir = TempDir::new();
    let source = dir.file("notes.txt", b"first");
    let out = dir.path("production");
    let identifier = hexcraft::print::resolve_load_ready_identifier(
        &source,
        None,
        Some("3f2504e0-4f89-41d3-9a0c-0305e82c3301"),
    )
    .unwrap();

    let summary =
        load_ready(&[entry(&source, &identifier)], &options(), &out).expect("production succeeds");
    assert_eq!(
        summary.records[0].identifier,
        "{3F2504E0-4F89-41D3-9A0C-0305E82C3301}"
    );
    let loadfile = String::from_utf8(std::fs::read(&summary.loadfile).unwrap()).unwrap();
    assert!(
        loadfile.contains("{3F2504E0-4F89-41D3-9A0C-0305E82C3301}\tCASE-0041\t"),
        "{loadfile}"
    );
}
