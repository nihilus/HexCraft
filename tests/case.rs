//! Tests for case and evidence management.

use hexcraft::case::{
    Annotation, AnnotationTarget, Case, EventKind, Evidence, EvidenceKind,
    MAX_ANNOTATION_TEXT_CHARS, MAX_ANNOTATIONS, MAX_PORTABLE_ANNOTATIONS, MAX_PORTABLE_EVENTS,
    PortableCase, TimelineEvent,
};
use hexcraft::checksums::{Algorithm, checksums};
use hexcraft::inspector::format_unix_time;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-case-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, data).expect("write temp file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 37 + 11) as u8).collect()
}

fn evidence(dir: &TempDir, id: &str, name: &str, data: &[u8]) -> Evidence {
    let path = dir.write(name, data);
    Evidence::from_file(id, &path, EvidenceKind::File, 1_700_000_000).unwrap()
}

#[test]
fn evidence_from_file_hashes_the_content() {
    let dir = TempDir::new("from-file");
    let data = sample(10_000);
    let path = dir.write("sample.bin", &data);

    let evidence = Evidence::from_file("E-1", &path, EvidenceKind::Image, 1_700_000_000).unwrap();
    assert_eq!(evidence.id, "E-1");
    assert_eq!(evidence.name, "sample.bin");
    assert_eq!(evidence.source, path);
    assert_eq!(evidence.size, data.len() as u64);
    assert_eq!(evidence.acquired, 1_700_000_000);
    assert_eq!(evidence.hashes, checksums(&data));
    assert_eq!(evidence.kind, EvidenceKind::Image);
    assert!(evidence.read_only);
    assert!(evidence.tags.is_empty());

    let summary = evidence.summary();
    assert!(summary.contains("E-1"));
    assert!(summary.contains("sample.bin"));
    assert!(summary.contains("Image"));
    assert!(summary.contains("SHA-256"));

    assert!(Evidence::from_file("E-9", dir.path("missing"), EvidenceKind::File, 0).is_err());
}

#[test]
fn evidence_verifies_against_known_digests() {
    let dir = TempDir::new("verify");
    let evidence = evidence(&dir, "E-1", "verify.bin", &sample(512));
    let sha256 = evidence.digest(Algorithm::Sha256).unwrap().to_string();

    assert!(evidence.verify(Algorithm::Sha256, &sha256));
    assert!(evidence.verify(Algorithm::Sha256, &sha256.to_lowercase()));
    assert!(evidence.verify(Algorithm::Sha256, &format!("  {sha256} ")));
    assert!(!evidence.verify(Algorithm::Sha256, "00"));
    assert!(!evidence.verify(Algorithm::Sha512, &sha256));
    assert_eq!(evidence.digest(Algorithm::Md5).unwrap().len(), 32);
}

#[test]
fn case_manages_evidence_and_tags() {
    let dir = TempDir::new("manage");
    let mut case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    case.add_evidence(evidence(&dir, "E-2", "b.bin", b"second"));
    case.add_evidence(evidence(&dir, "E-1", "a.bin", b"first"));

    assert_eq!(case.evidence.len(), 2);
    assert_eq!(case.find_evidence("E-1").unwrap().name, "a.bin");
    assert!(case.find_evidence("E-9").is_none());

    assert!(case.tag_evidence("E-1", "priority"));
    assert!(case.tag_evidence("E-1", "malware"));
    assert!(!case.tag_evidence("E-9", "priority"));
    let tags: Vec<&str> = case
        .find_evidence("E-1")
        .unwrap()
        .tags
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(tags, vec!["malware", "priority"]);

    let removed = case.remove_evidence("E-1").unwrap();
    assert_eq!(removed.id, "E-1");
    assert!(case.remove_evidence("E-1").is_none());
    assert!(case.find_evidence("E-1").is_none());
    assert_eq!(case.evidence.len(), 1);
}

#[test]
fn verify_all_rehashes_the_sources_in_id_order() {
    let dir = TempDir::new("verify-all");
    let path_a = dir.write("a.bin", b"alpha");
    let path_b = dir.write("b.bin", b"beta");
    let mut case = Case::new("t", "e", 0);
    case.add_evidence(Evidence::from_file("E-2", &path_b, EvidenceKind::File, 0).unwrap());
    case.add_evidence(Evidence::from_file("E-1", &path_a, EvidenceKind::File, 0).unwrap());

    assert_eq!(
        case.verify_all(),
        vec![("E-1".to_string(), true), ("E-2".to_string(), true)]
    );

    std::fs::write(&path_a, b"tampered").unwrap();
    assert_eq!(
        case.verify_all(),
        vec![("E-1".to_string(), false), ("E-2".to_string(), true)]
    );

    std::fs::remove_file(&path_b).unwrap();
    assert_eq!(
        case.verify_all(),
        vec![("E-1".to_string(), false), ("E-2".to_string(), false)]
    );
}

#[test]
fn timeline_sorts_and_filters() {
    let mut case = Case::new("t", "e", 0);
    case.add_event(TimelineEvent::new(
        300,
        "registry",
        EventKind::Modified,
        "HKLM\\Run",
        "value changed",
    ));
    case.add_event(TimelineEvent::new(
        100,
        "filesystem",
        EventKind::Created,
        "/etc/passwd",
        "created",
    ));
    case.add_event(TimelineEvent::new(
        200,
        "carved",
        EventKind::Other,
        "carved-1",
        "from slack",
    ));
    case.add_event(TimelineEvent::new(
        100,
        "registry",
        EventKind::Accessed,
        "HKLM\\Run",
        "read",
    ));

    let times: Vec<i64> = case
        .timeline_sorted()
        .iter()
        .map(|event| event.timestamp)
        .collect();
    assert_eq!(times, vec![100, 100, 200, 300]);
    // The tie at 100 is broken by source: filesystem before registry.
    assert_eq!(case.timeline_sorted()[0].source, "filesystem");

    let between: Vec<i64> = case
        .timeline_between(100, 200)
        .iter()
        .map(|event| event.timestamp)
        .collect();
    assert_eq!(between, vec![100, 100, 200]);
    assert!(case.timeline_between(250, 100).is_empty());

    let sources: Vec<&str> = case
        .timeline_by_source("filesystem")
        .iter()
        .map(|event| event.subject.as_str())
        .collect();
    assert_eq!(sources, vec!["/etc/passwd"]);

    let modified: Vec<&str> = case
        .timeline_by_kind(EventKind::Modified)
        .iter()
        .map(|event| event.subject.as_str())
        .collect();
    assert_eq!(modified, vec!["HKLM\\Run"]);
}

#[test]
fn text_report_is_sorted_and_complete() {
    let dir = TempDir::new("text-report");
    let mut case = Case::new("Disk <1>", "Examiner & Co", 1_700_000_000);
    case.notes = "chain of custody".into();
    case.add_evidence(evidence(&dir, "E-2", "b.bin", b"second"));
    case.add_evidence(evidence(&dir, "E-1", "a.bin", b"first"));
    case.tag_evidence("E-1", "priority");
    case.add_event(TimelineEvent::new(
        200,
        "filesystem",
        EventKind::Modified,
        "b",
        "later",
    ));
    case.add_event(TimelineEvent::new(
        100,
        "filesystem",
        EventKind::Created,
        "a",
        "earlier",
    ));

    let text = case.to_text();
    assert!(text.contains("Case: Disk <1>"));
    assert!(text.contains("Examiner: Examiner & Co"));
    assert!(text.contains(&format_unix_time(1_700_000_000)));
    assert!(text.contains("chain of custody"));
    assert!(text.contains("[priority]"));
    assert!(text.contains("SHA-256"));
    assert!(text.contains("Timeline (2):"));

    let first = text.find("E-1").unwrap();
    let second = text.find("E-2").unwrap();
    assert!(first < second, "evidence is sorted by id");
    let earlier = text.find("earlier").unwrap();
    let later = text.find("later").unwrap();
    assert!(earlier < later, "timeline is sorted by time");
}

#[test]
fn html_report_escapes_user_data() {
    let dir = TempDir::new("html-report");
    let path = dir.write("evil<&>.bin", b"payload");
    let mut case = Case::new("Case <script>alert(1)</script>", "Examiner \"X\" & Y", 0);
    case.notes = "<b>notes</b>".into();
    let mut item = Evidence::from_file("E-1", &path, EvidenceKind::File, 0).unwrap();
    item.notes = "<img src=x onerror=alert(1)>".into();
    item.tags.insert("tag<1>".into());
    case.add_evidence(item);
    case.add_event(TimelineEvent::new(
        0,
        "source<&>",
        EventKind::Other,
        "subject'quote'",
        "detail\"<script>",
    ));

    let html = case.to_html();
    assert!(html.contains("Case &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("Examiner &quot;X&quot; &amp; Y"));
    assert!(html.contains("&lt;b&gt;notes&lt;/b&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("evil&lt;&amp;&gt;.bin"));
    assert!(html.contains("tag&lt;1&gt;"));
    assert!(html.contains("source&lt;&amp;&gt;"));
    assert!(html.contains("subject&#39;quote&#39;"));
    assert!(html.contains("detail&quot;&lt;script&gt;"));
    assert!(html.contains("Timeline (1)"));
}

#[test]
fn empty_case_report_has_the_sections() {
    let case = Case::default();
    let text = case.to_text();
    assert!(text.contains("Evidence (0):"));
    assert!(text.contains("Timeline (0):"));

    let html = case.to_html();
    assert!(html.contains("Evidence (0)"));
    assert!(html.contains("Timeline (0)"));
    assert!(html.contains("<table>"));
    assert!(html.contains("</html>"));
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn populated_case(dir: &TempDir) -> Case {
    let mut case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    case.notes = "chain of custody".into();
    let mut first = evidence(dir, "E-1", "a.bin", b"first");
    first.tags.insert("priority".into());
    first.tags.insert("malware".into());
    first.notes = "acquired from a laptop".into();
    case.add_evidence(first);
    case.add_evidence(evidence(dir, "E-2", "b.bin", b"second"));
    case.tag_evidence("E-2", "review");
    case.add_event(TimelineEvent::new(
        200,
        "filesystem",
        EventKind::Modified,
        "b",
        "later",
    ));
    case.add_event(TimelineEvent::new(
        100,
        "registry",
        EventKind::Created,
        "a",
        "earlier",
    ));
    case.audit("manual", "examiner note");
    case
}

#[test]
fn populated_case_round_trips_through_a_file() {
    let dir = TempDir::new("round-trip");
    let case = populated_case(&dir);
    let path = dir.path("case.hxc");

    case.save(&path).unwrap();
    let (mut loaded, warnings) = Case::load_reporting(&path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");

    let recorded = case.audit_log().len();
    assert_eq!(loaded.audit_log().len(), recorded + 2);
    assert_eq!(&loaded.audit_log()[..recorded], case.audit_log());
    assert_eq!(loaded.audit_log()[recorded].action, "save");
    assert_eq!(loaded.audit_log()[recorded + 1].action, "load");
    assert!(loaded.audit_log()[recorded].timestamp >= case.modified);
    loaded.audit.truncate(recorded);

    assert_eq!(loaded, case);
    let sha256 = case
        .find_evidence("E-1")
        .unwrap()
        .digest(Algorithm::Sha256)
        .unwrap();
    assert_eq!(
        loaded
            .find_evidence("E-1")
            .unwrap()
            .digest(Algorithm::Sha256),
        Some(sha256)
    );
    assert_eq!(
        loaded.find_evidence("E-2").unwrap().tags,
        case.find_evidence("E-2").unwrap().tags
    );
}

#[test]
fn empty_case_round_trips() {
    let dir = TempDir::new("empty-round-trip");
    let case = Case::default();
    let path = dir.path("empty.hxc");

    case.save(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("hexcraft-case 1\n"));
    assert!(text.ends_with("end\n"));

    let (mut loaded, warnings) = Case::load_reporting(&path).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(loaded.audit_log().len(), 2);
    assert_eq!(loaded.audit_log()[0].action, "save");
    assert_eq!(loaded.audit_log()[1].action, "load");
    loaded.audit.clear();
    assert_eq!(loaded, case);
}

#[test]
fn audit_log_records_operations_in_order() {
    let dir = TempDir::new("audit");
    let before = now_secs();
    let mut case = Case::new("t", "e", 0);
    case.add_evidence(evidence(&dir, "E-1", "a.bin", b"a"));
    case.tag_evidence("E-1", "priority");
    case.add_event(TimelineEvent::new(
        5,
        "filesystem",
        EventKind::Other,
        "subject",
        "detail",
    ));
    case.remove_evidence("E-1");
    let after = now_secs();

    let actions: Vec<&str> = case
        .audit_log()
        .iter()
        .map(|entry| entry.action.as_str())
        .collect();
    assert_eq!(
        actions,
        vec![
            "add-evidence",
            "tag-evidence",
            "add-event",
            "remove-evidence"
        ]
    );
    let timestamps: Vec<i64> = case
        .audit_log()
        .iter()
        .map(|entry| entry.timestamp)
        .collect();
    assert!(timestamps.windows(2).all(|pair| pair[0] <= pair[1]));
    assert!(
        timestamps
            .iter()
            .all(|&stamp| before <= stamp && stamp <= after)
    );
    assert!(
        case.audit_log()
            .iter()
            .all(|entry| !entry.detail.is_empty())
    );
    assert!(case.modified >= before && case.modified <= after);

    // A failed operation changes nothing and is not recorded.
    let recorded = case.audit_log().len();
    assert!(!case.tag_evidence("E-9", "priority"));
    assert!(case.remove_evidence("E-9").is_none());
    assert_eq!(case.audit_log().len(), recorded);
}

#[test]
fn unknown_records_warn_but_still_load() {
    let dir = TempDir::new("unknown-records");
    let path = dir.write(
        "case.hxc",
        b"hexcraft-case 1\ncase name \"kept\"\ncase future \"ignored\"\nfuture-record \"x y\" 42\nend\n",
    );

    let (case, warnings) = Case::load_reporting(&path).unwrap();
    assert_eq!(case.name, "kept");
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("line 3"), "{warnings:?}");
    assert!(warnings[0].contains("future"), "{warnings:?}");
    assert!(warnings[1].contains("line 4"), "{warnings:?}");
    assert!(warnings[1].contains("future-record"), "{warnings:?}");
    assert_eq!(case.audit_log().last().unwrap().action, "load");
}

#[test]
fn corrupt_case_files_error_with_a_line_number() {
    let dir = TempDir::new("corrupt");
    let cases = [
        ("no-header.hxc", "not a case file\nend\n", "line 1"),
        ("bad-version.hxc", "hexcraft-case zero\nend\n", "line 1"),
        (
            "bad-number.hxc",
            "hexcraft-case 1\ncase created soon\nend\n",
            "line 2",
        ),
        (
            "unterminated.hxc",
            "hexcraft-case 1\ncase name \"open\nend\n",
            "line 2",
        ),
        (
            "truncated.hxc",
            "hexcraft-case 1\ncase name \"x\"\n",
            "line 3",
        ),
        (
            "short-evidence.hxc",
            "hexcraft-case 1\nevidence \"E-1\"\nend\n",
            "line 2",
        ),
        (
            "orphan-tag.hxc",
            "hexcraft-case 1\nevidence-tag \"E-1\" \"tag\"\nend\n",
            "line 2",
        ),
        ("after-end.hxc", "hexcraft-case 1\nend\nextra\n", "line 3"),
    ];
    for (name, text, line) in cases {
        let path = dir.write(name, text.as_bytes());
        let error = Case::load(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
        let message = error.to_string();
        assert!(message.contains(line), "{name}: {message}");
    }

    let old = dir.write("old.hxc", b"hexcraft-case 0\nend\n");
    let message = Case::load(&old).unwrap_err().to_string();
    assert!(
        message.contains("line 1") && message.contains("older"),
        "{message}"
    );

    let newer = dir.write("newer.hxc", b"hexcraft-case 2\nend\n");
    let message = Case::load(&newer).unwrap_err().to_string();
    assert!(
        message.contains("line 1") && message.contains("newer"),
        "{message}"
    );

    let bad_utf8 = dir.write(
        "bad-utf8.hxc",
        b"hexcraft-case 1\ncase name \"\xff\"\nend\n",
    );
    let error = Case::load(&bad_utf8).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("line 2"), "{error}");

    assert!(Case::load(&dir.path("missing.hxc")).is_err());
}

#[test]
fn escaped_strings_survive_round_trip() {
    let dir = TempDir::new("escapes");
    let weird = "quote \" backslash \\ newline \n tab \t carriage \r unicode 世界 🦀";
    let mut case = Case::new(weird, "examiner \"x\"", 42);
    case.notes = "notes\nwith\ttabs and \\slashes\\".into();
    let mut item = evidence(&dir, "E-1 \"quoted\"", "name with spaces.bin", b"data");
    item.notes = weird.into();
    item.tags.insert("tag \"one\"".into());
    item.tags.insert("tag\ntwo".into());
    case.add_evidence(item);
    case.add_event(TimelineEvent::new(
        7,
        "src \"quoted\"",
        EventKind::Other,
        "sub\nject",
        "detail \\ with\ttab",
    ));
    case.audit("manual \"action\"", "detail\nline");

    let path = dir.path("escape case.hxc");
    case.save(&path).unwrap();
    let (mut loaded, warnings) = Case::load_reporting(&path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let recorded = case.audit_log().len();
    loaded.audit.truncate(recorded);

    assert_eq!(loaded, case);
    assert_eq!(loaded.name, weird);
    assert_eq!(loaded.find_evidence("E-1 \"quoted\"").unwrap().notes, weird);
}

// ---------------------------------------------------------------------------
// Examiners, password store, audit verification
// ---------------------------------------------------------------------------

#[test]
fn examiner_management_and_roles() {
    use hexcraft::case::{Examiner, ExaminerRole};
    let mut case = Case::new("c", "owner", 1);
    let lead = Examiner::new("X-1", "Lead Person", ExaminerRole::Lead);
    assert!(case.add_examiner(lead));
    assert!(!case.add_examiner(Examiner::new("X-1", "Dup", ExaminerRole::Viewer)));
    assert_eq!(case.active_examiner().unwrap().id, "X-1");

    let viewer = Examiner::new("X-2", "Viewer", ExaminerRole::Viewer);
    assert!(case.add_examiner(viewer));
    assert!(case.set_active_examiner(Some("X-2")));
    assert!(!case.set_active_examiner(Some("X-9")));
    assert_eq!(case.active_examiner().unwrap().name, "Viewer");

    assert!(case.remove_examiner("X-2").is_some());
    assert!(case.active_examiner().is_none());
}

#[test]
fn password_store_role_checks() {
    use hexcraft::case::{Examiner, ExaminerRole, PasswordEntry, SecretProtection};
    let mut case = Case::new("c", "owner", 1);
    case.add_examiner(Examiner::new("X-1", "Lead", ExaminerRole::Lead));

    let entry = PasswordEntry::new("P-1", "laptop", "alice", "hunter2", "browser");
    assert!(case.add_password(entry));
    assert!(!case.add_password(PasswordEntry::new("P-1", "dup", "x", "y", "z")));
    assert_eq!(case.passwords().len(), 1);
    assert_eq!(case.reveal_password("P-1"), Some("hunter2"));
    assert_eq!(case.reveal_password("P-9"), None);

    // A viewer cannot read secrets or modify the store.
    case.add_examiner(Examiner::new("X-2", "Viewer", ExaminerRole::Viewer));
    case.set_active_examiner(Some("X-2"));
    assert_eq!(case.reveal_password("P-1"), None);
    assert!(!case.add_password(PasswordEntry::new("P-2", "s", "u", "p", "src")));
    assert!(case.remove_password("P-1").is_none());
    assert!(!case.set_password_protection(SecretProtection::Encrypted));

    // Back to the lead.
    case.set_active_examiner(Some("X-1"));
    assert!(case.set_password_protection(SecretProtection::Encrypted));
    assert_eq!(case.password_protection(), SecretProtection::Encrypted);
    assert!(case.remove_password("P-1").is_some());
}

#[test]
fn save_refuses_encrypted_store_with_secrets() {
    use hexcraft::case::{PasswordEntry, SecretProtection};
    let dir = TempDir::new("encrypted-save");
    let mut case = Case::new("c", "e", 1);
    case.add_password(PasswordEntry::new("P-1", "s", "u", "secret", "src"));
    assert!(case.set_password_protection(SecretProtection::Encrypted));
    let error = case.save(&dir.path("case.hxc")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

    // A plain store saves and round-trips the password.
    assert!(case.set_password_protection(SecretProtection::Plain));
    case.save(&dir.path("case.hxc")).unwrap();
    let loaded = Case::load(&dir.path("case.hxc")).unwrap();
    assert_eq!(loaded.passwords().len(), 1);
    assert_eq!(loaded.passwords()[0].id, "P-1");
}

#[test]
fn case_text_round_trips_examiners_and_passwords() {
    use hexcraft::case::{Examiner, ExaminerRole, PasswordEntry};
    let dir = TempDir::new("roundtrip");
    let mut case = Case::new("c", "e", 1);
    case.add_examiner(Examiner::new("X-1", "A", ExaminerRole::Analyst));
    case.add_password(PasswordEntry::new("P-1", "s", "u", "p", "src"));
    case.save(&dir.path("case.hxc")).unwrap();
    let loaded = Case::load(&dir.path("case.hxc")).unwrap();
    assert_eq!(loaded.examiners.len(), 1);
    assert_eq!(loaded.examiners[0].role, ExaminerRole::Analyst);
    assert_eq!(loaded.active_examiner.as_deref(), Some("X-1"));
    assert_eq!(loaded.passwords().len(), 1);
    assert_eq!(loaded.passwords()[0].subject, "s");
}

#[test]
fn audit_verification_detects_tampering() {
    let mut case = Case::new("c", "e", 1);
    case.audit("one", "detail");
    case.audit("two", "detail");
    assert!(case.verify_audit());
    assert_eq!(case.audit_chain_break(), None);

    let jsonl = case.audit_jsonl();
    assert_eq!(jsonl.lines().count(), 2);
    assert!(jsonl.contains("\"action\":\"one\""));

    case.audit[0].detail.push_str(" (edited)");
    assert!(!case.verify_audit());
    assert_eq!(case.audit_chain_break(), Some(0));
}

#[test]
fn append_audit_log_continues_in_sync_files() {
    let dir = TempDir::new("audit-append");
    let log = dir.path("audit.jsonl");
    let mut case = Case::new("c", "e", 1);
    case.audit("one", "d");
    assert!(case.append_audit_log(&log).unwrap());
    case.audit("two", "d");
    assert!(case.append_audit_log(&log).unwrap());
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 2);

    // A log whose chain was edited elsewhere is not continued.
    let last_hash = case.audit_log().last().unwrap().hash.clone();
    let edited = text.replace(
        &last_hash,
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    std::fs::write(&log, edited).unwrap();
    case.audit("three", "d");
    assert!(!case.append_audit_log(&log).unwrap());
}

// ---------------------------------------------------------------------------
// Archive (JSONL)
// ---------------------------------------------------------------------------

#[test]
fn archive_round_trips() {
    use hexcraft::case::{Examiner, ExaminerRole, PasswordEntry};
    let dir = TempDir::new("archive");
    let mut case = Case::new("Investigation", "A", 1);
    case.add_examiner(Examiner::new("X-1", "A", ExaminerRole::Lead));
    case.add_password(PasswordEntry::new(
        "P-1", "laptop", "alice", "hunter2", "browser",
    ));
    case.add_event(TimelineEvent::new(
        5,
        "filesystem",
        EventKind::Modified,
        "/x",
        "d",
    ));
    case.audit("check", "x");

    let path = dir.path("case.jsonl");
    case.save_archive(&path, None).unwrap();
    let loaded = Case::load_archive(&path, None).unwrap();
    assert_eq!(loaded.name, "Investigation");
    assert_eq!(loaded.examiners.len(), 1);
    assert_eq!(loaded.passwords().len(), 1);
    assert_eq!(loaded.events.len(), 1);
    assert!(loaded.verify_audit());
}

#[test]
fn archive_encrypts_the_password_store() {
    use hexcraft::case::PasswordEntry;
    let dir = TempDir::new("archive-enc");
    let mut case = Case::new("c", "e", 1);
    case.add_password(PasswordEntry::new(
        "P-1", "laptop", "alice", "hunter2", "browser",
    ));
    let path = dir.path("case.jsonl");
    case.save_archive(&path, Some("pass")).unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"ciphertext\""));
    assert!(!text.contains("hunter2"));

    assert!(Case::load_archive(&path, None).is_err());
    assert!(Case::load_archive(&path, Some("wrong")).is_err());
    let mut loaded = Case::load_archive(&path, Some("pass")).unwrap();
    assert_eq!(loaded.reveal_password("P-1"), Some("hunter2"));
}

#[test]
fn archive_rejects_truncated_and_bad_records() {
    let dir = TempDir::new("archive-bad");
    let case = Case::new("c", "e", 1);
    let path = dir.path("case.jsonl");
    case.save_archive(&path, None).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();

    // Missing end record.
    let truncated: Vec<&str> = text
        .lines()
        .filter(|line| !line.contains("\"end\""))
        .collect();
    std::fs::write(&path, truncated.join("\n")).unwrap();
    let error = Case::load_archive(&path, None).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    // A broken audit chain.
    let mut case = Case::new("c", "e", 1);
    case.audit("one", "d");
    case.save_archive(&path, None).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let tampered = text.replace("\"detail\":\"d\"", "\"detail\":\"edited\"");
    std::fs::write(&path, tampered).unwrap();
    assert!(Case::load_archive(&path, None).is_err());
}

#[test]
fn csv_exports_quote_and_order() {
    let mut case = Case::new("c", "e", 1);
    case.add_event(TimelineEvent::new(
        2,
        "src",
        EventKind::Modified,
        "subj, with comma",
        "detail \"quoted\"",
    ));
    let csv = case.timeline_csv();
    assert_eq!(csv.lines().count(), 2);
    assert!(csv.contains("\"subj, with comma\""));
    assert!(csv.contains("\"detail \"\"quoted\"\"\""));

    assert!(case.evidence_csv().starts_with("id,name,source,size"));
    assert!(case.audit_csv().starts_with("seq,timestamp,actor"));
    assert_eq!(case.audit_csv().lines().count(), 2);
}

// ---------------------------------------------------------------------------
// Annotations and saved searches
// ---------------------------------------------------------------------------

/// A case with one annotation of every target kind, a starred annotation and
/// a saved search.
fn annotated_case() -> Case {
    let mut case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    case.add_event(TimelineEvent::new(
        10,
        "filesystem",
        EventKind::Other,
        "s",
        "d",
    ));
    let mut note = Annotation::new(
        "AN-1",
        AnnotationTarget::Event(0),
        "quote \" newline \n tab \t unicode 世界 🦀",
    );
    note.tags.insert("tag one".into());
    note.tags.insert("tag\ntwo".into());
    note.color = "amber".into();
    note.author = "A. Examiner".into();
    note.created = 1_700_000_000;
    assert!(case.annotate(note));
    assert!(case.annotate(Annotation::new(
        "AN-2",
        AnnotationTarget::Evidence("E-9".into()),
        "",
    )));
    assert!(case.annotate(Annotation::new(
        "AN-3",
        AnnotationTarget::Offset { start: 4, end: 8 },
        "range",
    )));
    assert!(case.annotate(Annotation::new(
        "AN-4",
        AnnotationTarget::Password("P-9".into()),
        "secret note",
    )));
    assert!(case.set_starred("AN-1", true));
    assert!(case.save_search("registry changes", "source:registry AND kind:modified"));
    case
}

#[test]
fn annotations_target_evidence_events_offsets_and_passwords() {
    let mut case = Case::new("c", "e", 1);
    case.add_event(TimelineEvent::new(
        10,
        "filesystem",
        EventKind::Modified,
        "/x",
        "d",
    ));

    let targets = [
        AnnotationTarget::Evidence("E-1".into()),
        AnnotationTarget::Event(0),
        AnnotationTarget::Offset {
            start: 100,
            end: 512,
        },
        AnnotationTarget::Password("P-1".into()),
    ];
    for (index, target) in targets.iter().enumerate() {
        let mut note = Annotation::new(
            format!("AN-{index}"),
            target.clone(),
            format!("note {index}"),
        );
        note.tags.insert("reviewed".into());
        assert!(case.annotate(note));
    }
    assert_eq!(case.annotations().len(), 4);
    for target in &targets {
        assert_eq!(case.annotations_for(target).len(), 1);
    }
    assert_eq!(
        case.annotations_for(&AnnotationTarget::Event(0))[0].id,
        "AN-1"
    );
    assert!(case.annotations_for(&AnnotationTarget::Event(1)).is_empty());

    // A duplicate or empty id, a dangling event, an inverted range and an
    // over-long text are all refused.
    assert!(!case.annotate(Annotation::new("AN-0", AnnotationTarget::Event(0), "dup")));
    assert!(!case.annotate(Annotation::new("", AnnotationTarget::Event(0), "empty")));
    assert!(!case.annotate(Annotation::new(
        "AN-9",
        AnnotationTarget::Event(7),
        "dangling"
    )));
    assert!(!case.annotate(Annotation::new(
        "AN-9",
        AnnotationTarget::Offset { start: 5, end: 4 },
        "inverted",
    )));
    let long = "x".repeat(MAX_ANNOTATION_TEXT_CHARS + 1);
    assert!(!case.annotate(Annotation::new("AN-9", AnnotationTarget::Event(0), long)));
    assert_eq!(case.annotations().len(), 4);

    // The annotation count is capped.
    let mut capped = Case::new("c", "e", 1);
    for index in 0..MAX_ANNOTATIONS {
        assert!(capped.annotate(Annotation::new(
            format!("A-{index}"),
            AnnotationTarget::Offset { start: 0, end: 1 },
            "t",
        )));
    }
    assert!(!capped.annotate(Annotation::new(
        "one-more",
        AnnotationTarget::Offset { start: 0, end: 1 },
        "t",
    )));
}

#[test]
fn annotation_roles_follow_the_password_store() {
    use hexcraft::case::{Examiner, ExaminerRole};
    let mut case = Case::new("c", "e", 1);
    case.add_examiner(Examiner::new("X-1", "Lead", ExaminerRole::Lead));
    case.add_examiner(Examiner::new("X-2", "Analyst", ExaminerRole::Analyst));
    case.add_examiner(Examiner::new("X-3", "Reviewer", ExaminerRole::Reviewer));
    case.add_examiner(Examiner::new("X-4", "Viewer", ExaminerRole::Viewer));

    assert!(case.annotate(Annotation::new(
        "AN-1",
        AnnotationTarget::Offset { start: 0, end: 1 },
        "lead note",
    )));
    case.set_active_examiner(Some("X-2"));
    assert!(case.annotate(Annotation::new(
        "AN-2",
        AnnotationTarget::Offset { start: 0, end: 1 },
        "analyst note",
    )));
    assert!(case.save_search("q", "kind:modified"));

    let recorded = case.audit_log().len();
    for denied in ["X-3", "X-4"] {
        case.set_active_examiner(Some(denied));
        assert!(!case.annotate(Annotation::new(
            format!("AN-{denied}"),
            AnnotationTarget::Offset { start: 0, end: 1 },
            "denied",
        )));
        assert!(!case.set_starred("AN-1", true));
        assert!(case.remove_annotation("AN-1").is_none());
        assert!(!case.save_search("q2", "x"));
        assert!(case.remove_search("q").is_none());
        // Every role may still read.
        assert_eq!(case.annotations().len(), 2);
        assert_eq!(case.saved_searches().len(), 1);
    }
    assert_eq!(
        case.audit_log().len(),
        recorded,
        "denied actions are not audited"
    );

    case.set_active_examiner(Some("X-1"));
    assert!(case.remove_annotation("AN-1").is_some());
    assert!(case.remove_search("q").is_some());
}

#[test]
fn starred_annotations_and_tagged_events() {
    let mut case = Case::new("c", "e", 1);
    case.add_event(TimelineEvent::new(
        200,
        "registry",
        EventKind::Modified,
        "b",
        "later",
    ));
    case.add_event(TimelineEvent::new(
        100,
        "filesystem",
        EventKind::Created,
        "a",
        "earlier",
    ));

    let mut first = Annotation::new("AN-1", AnnotationTarget::Event(1), "earlier is odd");
    first.tags.insert("suspicious".into());
    assert!(case.annotate(first));
    let mut second = Annotation::new("AN-2", AnnotationTarget::Event(0), "registry write");
    second.tags.insert("suspicious".into());
    assert!(case.annotate(second));
    assert!(case.annotate(Annotation::new(
        "AN-3",
        AnnotationTarget::Event(0),
        "context"
    )));

    assert!(case.starred().is_empty());
    assert!(case.set_starred("AN-2", true));
    assert!(case.set_starred("AN-1", true));
    assert!(!case.set_starred("AN-9", true));
    let starred: Vec<&str> = case.starred().iter().map(|a| a.id.as_str()).collect();
    assert_eq!(starred, vec!["AN-1", "AN-2"]);
    assert!(case.set_starred("AN-2", false));
    assert_eq!(case.starred().len(), 1);

    // Both tagged events, in time order, whatever the annotation order.
    let tagged: Vec<i64> = case
        .filter_events_by_tag("suspicious")
        .iter()
        .map(|event| event.timestamp)
        .collect();
    assert_eq!(tagged, vec![100, 200]);
    assert!(case.filter_events_by_tag("unused").is_empty());
}

#[test]
fn saved_searches_update_and_remove() {
    let mut case = Case::new("c", "e", 1);
    assert!(case.save_search("recent", "timestamp > 100"));
    assert!(case.save_search("recent", "timestamp > 200"));
    assert_eq!(case.saved_searches().len(), 1);
    assert_eq!(case.saved_searches()[0].query, "timestamp > 200");
    assert!(!case.save_search("", "x"));
    assert!(case.remove_search("recent").is_some());
    assert!(case.saved_searches().is_empty());
    assert!(case.remove_search("recent").is_none());
}

#[test]
fn annotations_and_searches_round_trip_text() {
    let dir = TempDir::new("annotation-round-trip");
    let case = annotated_case();
    let path = dir.path("case.hxc");

    case.save(&path).unwrap();
    let (mut loaded, warnings) = Case::load_reporting(&path).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    let recorded = case.audit_log().len();
    loaded.audit.truncate(recorded);

    assert_eq!(loaded, case);
    assert_eq!(
        loaded.annotations()[0].text,
        "quote \" newline \n tab \t unicode 世界 🦀"
    );
    assert_eq!(loaded.annotations()[0].target, AnnotationTarget::Event(0));
    assert_eq!(loaded.saved_searches()[0].name, "registry changes");
    assert!(loaded.starred()[0].starred);
    assert_eq!(loaded.starred()[0].id, "AN-1");
}

#[test]
fn annotations_and_searches_round_trip_archive() {
    let dir = TempDir::new("annotation-archive");
    let case = annotated_case();
    let path = dir.path("case.jsonl");

    case.save_archive(&path, None).unwrap();
    let loaded = Case::load_archive(&path, None).unwrap();
    assert_eq!(loaded, case);
    assert_eq!(loaded.annotations(), case.annotations());
    assert_eq!(loaded.saved_searches(), case.saved_searches());
}

#[test]
fn reports_include_annotations_and_searches() {
    let mut case = Case::new("c", "e", 1);
    let mut note = Annotation::new(
        "AN-1",
        AnnotationTarget::Evidence("E-1".into()),
        "text <script>alert(1)</script>",
    );
    note.author = "A & B".into();
    note.tags.insert("tag<1>".into());
    note.color = "amber".into();
    assert!(case.annotate(note));
    assert!(case.set_starred("AN-1", true));
    assert!(case.save_search("search <&>", "query \"quoted\""));

    let text = case.to_text();
    assert!(text.contains("Annotations (1):"));
    assert!(text.contains("AN-1"));
    assert!(text.contains("[starred]"));
    assert!(text.contains("text <script>alert(1)</script>"));
    assert!(text.contains("Saved searches (1):"));
    assert!(text.contains("search <&>: query \"quoted\""));

    let html = case.to_html();
    assert!(html.contains("Annotations (1)"));
    assert!(html.contains("Saved searches (1)"));
    assert!(html.contains("text &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("A &amp; B"));
    assert!(html.contains("tag&lt;1&gt;"));
    assert!(html.contains("search &lt;&amp;&gt;"));
    assert!(html.contains("query &quot;quoted&quot;"));
}

#[test]
fn annotation_actions_enter_the_audit_chain() {
    let mut case = Case::new("c", "e", 1);
    assert!(case.annotate(Annotation::new(
        "AN-1",
        AnnotationTarget::Offset { start: 0, end: 4 },
        "note",
    )));
    assert!(case.set_starred("AN-1", true));
    assert!(case.set_starred("AN-1", false));
    assert!(case.save_search("q", "source:fs"));
    assert!(case.remove_search("q").is_some());
    assert!(case.remove_annotation("AN-1").is_some());

    let actions: Vec<&str> = case
        .audit_log()
        .iter()
        .map(|entry| entry.action.as_str())
        .collect();
    assert_eq!(
        actions,
        vec![
            "annotate",
            "star-annotation",
            "unstar-annotation",
            "save-search",
            "remove-search",
            "remove-annotation",
        ]
    );
    assert!(case.audit_log()[0].detail.contains("AN-1"));
    assert!(case.audit_log()[0].detail.contains("offset 0..4"));
    assert!(case.verify_audit());

    case.audit[0].detail.push_str(" (edited)");
    assert!(!case.verify_audit());
}

#[test]
fn annotation_records_are_bounds_checked() {
    let dir = TempDir::new("annotation-bad");
    let cases = [
        (
            "short.hxc",
            "hexcraft-case 1\nannotation \"AN-1\"\nend\n",
            "line 2",
        ),
        (
            "unknown-target.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" bogus 0 0 \"\" \"\" false \"t\"\nend\n",
            "line 2",
        ),
        (
            "event-range.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" event 0 0 \"\" \"\" false \"t\"\nend\n",
            "line 2",
        ),
        (
            "negative-event.hxc",
            "hexcraft-case 1\nevent 1 \"s\" \"other\" \"x\" \"d\"\nannotation \"AN-1\" event -1 0 \"\" \"\" false \"t\"\nend\n",
            "line 3",
        ),
        (
            "bad-offset.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" offset 9 4 0 \"\" \"\" false \"t\"\nend\n",
            "line 2",
        ),
        (
            "non-numeric-offset.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" offset x 4 0 \"\" \"\" false \"t\"\nend\n",
            "line 2",
        ),
        (
            "extra-fields.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" event 0 0 \"\" \"\" false \"t\" extra\nend\n",
            "line 2",
        ),
        (
            "bad-starred.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" event 0 0 \"\" \"\" maybe \"t\"\nend\n",
            "line 2",
        ),
        (
            "bad-created.hxc",
            "hexcraft-case 1\nannotation \"AN-1\" event 0 soon \"\" \"\" false \"t\"\nend\n",
            "line 2",
        ),
        (
            "duplicate.hxc",
            "hexcraft-case 1\nevent 1 \"s\" \"other\" \"x\" \"d\"\nannotation \"AN-1\" event 0 0 \"\" \"\" false \"a\"\nannotation \"AN-1\" event 0 0 \"\" \"\" false \"b\"\nend\n",
            "line 4",
        ),
        (
            "orphan-tag.hxc",
            "hexcraft-case 1\nannotation-tag \"AN-1\" \"t\"\nend\n",
            "line 2",
        ),
        (
            "duplicate-search.hxc",
            "hexcraft-case 1\nsaved-search \"q\" \"a\"\nsaved-search \"q\" \"b\"\nend\n",
            "line 3",
        ),
    ];
    for (name, text, line) in cases {
        let path = dir.write(name, text.as_bytes());
        let error = Case::load(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
        assert!(error.to_string().contains(line), "{name}: {error}");
    }

    // Over-long text is rejected, not truncated.
    let long = "x".repeat(MAX_ANNOTATION_TEXT_CHARS + 1);
    let text = format!(
        "hexcraft-case 1\nevent 1 \"s\" \"other\" \"x\" \"d\"\nannotation \"AN-1\" event 0 0 \"\" \"\" false \"{long}\"\nend\n"
    );
    let path = dir.write("long.hxc", text.as_bytes());
    let error = Case::load(&path).unwrap_err();
    assert!(error.to_string().contains("line 3"), "{error}");
}

#[test]
fn archive_annotation_records_are_bounds_checked() {
    let dir = TempDir::new("annotation-archive-bad");
    let header = "{\"record\":\"header\",\"format\":\"hexcraft-case-archive\",\"version\":1}\n";
    let end = "{\"record\":\"end\"}\n";
    let cases = [
        (
            "bad-target.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":\"evidence\",\"text\":\"t\",\"created\":0}\n",
            "line 2",
        ),
        (
            "unknown-kind.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"bogus\"},\"text\":\"t\",\"created\":0}\n",
            "line 2",
        ),
        (
            "event-range.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"event\",\"index\":0},\"text\":\"t\",\"created\":0}\n",
            "line 2",
        ),
        (
            "huge-index.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"event\",\"index\":18446744073709551615},\"text\":\"t\",\"created\":0}\n",
            "line 2",
        ),
        (
            "bad-offset.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"offset\",\"start\":9,\"end\":4},\"text\":\"t\",\"created\":0}\n",
            "line 2",
        ),
        (
            "missing-text.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"evidence\",\"id\":\"E-1\"},\"created\":0}\n",
            "line 2",
        ),
        (
            "missing-created.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"evidence\",\"id\":\"E-1\"},\"text\":\"t\"}\n",
            "line 2",
        ),
        (
            "duplicate.jsonl",
            "{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"evidence\",\"id\":\"E-1\"},\"text\":\"a\",\"created\":0}\n{\"record\":\"annotation\",\"id\":\"AN-1\",\"target\":{\"kind\":\"evidence\",\"id\":\"E-1\"},\"text\":\"b\",\"created\":0}\n",
            "line 3",
        ),
        (
            "duplicate-search.jsonl",
            "{\"record\":\"saved-search\",\"name\":\"q\",\"query\":\"a\"}\n{\"record\":\"saved-search\",\"name\":\"q\",\"query\":\"b\"}\n",
            "line 3",
        ),
    ];
    for (name, records, line) in cases {
        let path = dir.write(name, format!("{header}{records}{end}").as_bytes());
        let error = Case::load_archive(&path, None).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{name}");
        assert!(error.to_string().contains(line), "{name}: {error}");
    }
}

// ---------------------------------------------------------------------------
// Portable export
// ---------------------------------------------------------------------------

fn package_file(package: &PortableCase, name: &str) -> String {
    std::fs::read_to_string(package.directory.join(name)).unwrap()
}

#[test]
fn portable_export_writes_a_manifested_package() {
    use hexcraft::case::{Examiner, ExaminerRole, PasswordEntry};
    let dir = TempDir::new("portable-package");
    let mut case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    case.notes = "chain of custody".into();
    case.add_evidence(evidence(&dir, "E-1", "a.bin", b"first"));
    case.tag_evidence("E-1", "priority");
    case.add_event(TimelineEvent::new(
        10,
        "filesystem",
        EventKind::Modified,
        "/x",
        "changed",
    ));
    case.add_examiner(Examiner::new("X-1", "A. Examiner", ExaminerRole::Lead));
    case.add_password(PasswordEntry::new(
        "P-1", "laptop", "alice", "hunter2", "browser",
    ));
    assert!(case.annotate(Annotation::new("AN-1", AnnotationTarget::Event(0), "note")));
    assert!(case.save_search("recent", "timestamp > 0"));

    let package = case.export_portable(&dir.path("package")).unwrap();
    assert_eq!(package.directory, dir.path("package"));
    let names: Vec<&str> = package
        .files
        .iter()
        .map(|file| file.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "annotations.jsonl",
            "audit.jsonl",
            "events.csv",
            "evidence.csv",
            "index.html",
            "manifest.json",
        ]
    );
    assert_eq!(
        package.total_bytes,
        package.files.iter().map(|file| file.size).sum::<u64>()
    );

    let manifest = package_file(&package, "manifest.json");
    assert!(
        !manifest.contains("manifest.json"),
        "the manifest cannot list itself"
    );
    assert!(manifest.contains("\"format\":\"hexcraft-portable-case\""));
    assert!(manifest.contains("\"version\":1"));
    for file in &package.files {
        let contents = std::fs::read(package.directory.join(&file.name)).unwrap();
        assert_eq!(file.size, contents.len() as u64, "{}", file.name);
        let digest = checksums(&contents)
            .into_iter()
            .find(|(algorithm, _)| *algorithm == Algorithm::Sha256)
            .unwrap()
            .1;
        assert_eq!(file.sha256, digest.to_lowercase(), "{}", file.name);
        if file.name != "manifest.json" {
            let entry = format!(
                "{{\"name\":\"{}\",\"size\":{},\"sha256\":\"{}\"}}",
                file.name, file.size, file.sha256
            );
            assert!(manifest.contains(&entry), "{}", file.name);
        }
    }

    let html = package_file(&package, "index.html");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Investigation"));
    assert!(html.contains("chain of custody"));
    assert!(html.contains("Timeline (1 of 1)"));
    assert!(html.contains("<table class=\"sortable\">"));
    assert!(html.contains("Audit chain"));
    assert!(html.contains("chain intact"));
    assert!(html.contains("<style>"));
}

#[test]
fn portable_export_escapes_hostile_strings() {
    let dir = TempDir::new("portable-escape");
    let path = dir.write("evil<&>.bin", b"payload");
    let mut case = Case::new("Case <script>alert(1)</script>", "Examiner \"X\" & Y", 0);
    case.notes = "<b>notes</b>".into();
    let mut item = Evidence::from_file("E-1", &path, EvidenceKind::File, 0).unwrap();
    item.notes = "<img src=x onerror=alert(1)>".into();
    item.tags.insert("tag<1>".into());
    case.add_evidence(item);
    case.add_event(TimelineEvent::new(
        0,
        "source<&>",
        EventKind::Other,
        "subject'quote'",
        "detail\"<script>",
    ));
    let mut note = Annotation::new(
        "AN-1",
        AnnotationTarget::Event(0),
        "<script>alert(2)</script>",
    );
    note.author = "A & B".into();
    assert!(case.annotate(note));

    let package = case.export_portable(&dir.path("package")).unwrap();
    let html = package_file(&package, "index.html");
    assert!(html.contains("Case &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("Examiner &quot;X&quot; &amp; Y"));
    assert!(html.contains("&lt;b&gt;notes&lt;/b&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("evil&lt;&amp;&gt;.bin"));
    assert!(html.contains("tag&lt;1&gt;"));
    assert!(html.contains("source&lt;&amp;&gt;"));
    assert!(html.contains("subject&#39;quote&#39;"));
    assert!(html.contains("detail&quot;&lt;script&gt;"));
    assert!(html.contains("&lt;script&gt;alert(2)&lt;/script&gt;"));
    assert!(html.contains("A &amp; B"));
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img"));
    // The only script is the fixed inline sorter.
    assert_eq!(html.matches("<script>").count(), 1);
}

#[test]
fn portable_export_redacts_password_secrets() {
    use hexcraft::case::PasswordEntry;
    let dir = TempDir::new("portable-redact");
    let mut case = Case::new("c", "e", 1);
    case.add_password(PasswordEntry::new(
        "P-1", "laptop", "alice", "hunter2", "browser",
    ));
    let package = case.export_portable(&dir.path("package")).unwrap();
    for file in &package.files {
        let contents = std::fs::read_to_string(package.directory.join(&file.name)).unwrap();
        assert!(
            !contents.contains("hunter2"),
            "{} leaks the secret",
            file.name
        );
    }
    let html = package_file(&package, "index.html");
    assert!(html.contains("redacted"));
    assert!(html.contains("P-1"));
    assert!(html.contains("laptop"));
    assert!(html.contains("alice"));
}

#[test]
fn portable_export_caps_events_and_annotations() {
    let dir = TempDir::new("portable-caps");
    let mut case = Case::new("c", "e", 1);
    for index in 0..MAX_PORTABLE_EVENTS + 5 {
        case.events.push(TimelineEvent::new(
            index as i64,
            "fs",
            EventKind::Other,
            format!("s{index}"),
            "d",
        ));
    }
    for index in 0..MAX_PORTABLE_ANNOTATIONS + 5 {
        assert!(case.annotate(Annotation::new(
            format!("AN-{index}"),
            AnnotationTarget::Offset { start: 0, end: 1 },
            "t",
        )));
    }

    let package = case.export_portable(&dir.path("package")).unwrap();
    assert_eq!(
        package_file(&package, "events.csv").lines().count(),
        MAX_PORTABLE_EVENTS + 1
    );
    assert_eq!(
        package_file(&package, "annotations.jsonl").lines().count(),
        MAX_PORTABLE_ANNOTATIONS
    );
    let html = package_file(&package, "index.html");
    assert!(html.contains(&format!(
        "Timeline ({MAX_PORTABLE_EVENTS} of {})",
        MAX_PORTABLE_EVENTS + 5
    )));
    assert!(html.contains(&format!(
        "Annotations ({MAX_PORTABLE_ANNOTATIONS} of {})",
        MAX_PORTABLE_ANNOTATIONS + 5
    )));
}

#[test]
fn portable_export_is_deterministic() {
    let dir = TempDir::new("portable-deterministic");
    let case = annotated_case();
    let first = case.export_portable(&dir.path("one")).unwrap();
    let second = case.export_portable(&dir.path("two")).unwrap();
    assert_eq!(first.files, second.files);
    assert_eq!(first.total_bytes, second.total_bytes);
    for file in &first.files {
        assert_eq!(
            std::fs::read(first.directory.join(&file.name)).unwrap(),
            std::fs::read(second.directory.join(&file.name)).unwrap(),
            "{}",
            file.name
        );
    }

    // An empty case exports too.
    let empty = Case::default().export_portable(&dir.path("empty")).unwrap();
    assert_eq!(empty.files.len(), 6);
    let html = package_file(&empty, "index.html");
    assert!(html.contains("Evidence (0)"));
    assert!(html.contains("Timeline (0 of 0)"));
}

#[test]
fn portable_csv_and_jsonl_round_trip_through_existing_parsers() {
    let dir = TempDir::new("portable-round-trip");
    let mut case = Case::new("c", "e", 1);
    case.add_event(TimelineEvent::new(10, "fs", EventKind::Other, "s", "d"));
    let mut note = Annotation::new(
        "AN-1",
        AnnotationTarget::Event(0),
        "text with \"quotes\" and \n newline",
    );
    note.tags.insert("tag".into());
    note.author = "A".into();
    assert!(case.annotate(note));

    let package = case.export_portable(&dir.path("package")).unwrap();

    // The CSV files are exactly the existing exports.
    assert_eq!(package_file(&package, "events.csv"), case.timeline_csv());
    assert_eq!(package_file(&package, "evidence.csv"), case.evidence_csv());
    assert_eq!(package_file(&package, "audit.jsonl"), case.audit_jsonl());

    // annotations.jsonl holds archive annotation records: wrap them in a
    // minimal archive and read it with the existing parser.
    let mut archive = String::from(
        "{\"record\":\"header\",\"format\":\"hexcraft-case-archive\",\"version\":1}\n\
         {\"record\":\"case\",\"name\":\"c\",\"examiner\":\"e\",\"notes\":\"\",\"created\":1,\"modified\":1}\n\
         {\"record\":\"event\",\"timestamp\":10,\"source\":\"fs\",\"kind\":\"other\",\"subject\":\"s\",\"detail\":\"d\"}\n",
    );
    archive.push_str(&package_file(&package, "annotations.jsonl"));
    archive.push_str("{\"record\":\"end\"}\n");
    let path = dir.write("archive.jsonl", archive.as_bytes());
    let loaded = Case::load_archive(&path, None).unwrap();
    assert_eq!(loaded.annotations(), case.annotations());

    // audit.jsonl is readable by the existing appender.
    let mut extended = case.clone();
    extended.audit("after-export", "d");
    assert!(
        extended
            .append_audit_log(&package.directory.join("audit.jsonl"))
            .unwrap()
    );
}
