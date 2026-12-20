//! Tests for the ingest pipeline.
//!
//! Job mechanics are driven through small [`Module`] implementations, the
//! built-in modules through real inputs of the parsers they wrap, and the
//! registry modules through a synthetic hive laid out by [`HiveBuilder`]
//! (the same approach as `tests/artifacts.rs`).

use hexcraft::artifacts::ArtifactKind;
use hexcraft::checksums::Algorithm;
use hexcraft::events::{Event, EventKind, EventSource};
use hexcraft::filetype::Category;
use hexcraft::hashset::{HashCategory, KnownFiles};
use hexcraft::ingest::{
    ArtifactModule, CancelToken, FileTypeModule, HashModule, IngestError, IngestItem, IngestJob,
    IngestLimits, IngestReport, IngestSink, KnownFileModule, Module, RecordKind, SigmaModule,
    TimelineModule, YaraModule,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn item(path: &str, bytes: &[u8]) -> IngestItem {
    IngestItem::new(path, bytes.to_vec(), "source-1")
}

fn run_one(module: impl Module + 'static, item: IngestItem) -> IngestReport {
    let mut job = IngestJob::new();
    job.add_module(module);
    job.add_item(item);
    job.run()
}

/// A configurable module: pushes records, fails, stops the job, or cancels it.
struct TestModule {
    name: &'static str,
    pushes: usize,
    fail: bool,
    stop: bool,
    cancel: Option<CancelToken>,
}

impl TestModule {
    fn new(name: &'static str, pushes: usize) -> TestModule {
        TestModule {
            name,
            pushes,
            fail: false,
            stop: false,
            cancel: None,
        }
    }

    fn failing(name: &'static str) -> TestModule {
        TestModule {
            fail: true,
            ..TestModule::new(name, 0)
        }
    }

    fn stopping(name: &'static str) -> TestModule {
        TestModule {
            stop: true,
            ..TestModule::new(name, 0)
        }
    }

    fn cancelling(name: &'static str, token: CancelToken) -> TestModule {
        TestModule {
            cancel: Some(token),
            ..TestModule::new(name, 0)
        }
    }
}

impl Module for TestModule {
    fn name(&self) -> &str {
        self.name
    }

    fn description(&self) -> &str {
        "A test module."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        if let Some(token) = &self.cancel {
            token.cancel();
        }
        if self.stop {
            return Err(IngestError::Cancelled);
        }
        if self.fail {
            return Err(IngestError::parse(
                "test",
                format!("cannot read {}", item.path),
            ));
        }
        for index in 0..self.pushes {
            if !sink.push(RecordKind::Hash {
                algorithm: "TEST".to_string(),
                digest: format!("{}-{index}", item.path),
            }) {
                break;
            }
        }
        Ok(())
    }
}

/// A 4 KiB EVTX file header with no chunks, which parses to an empty log.
fn empty_evtx() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x1000];
    bytes[..8].copy_from_slice(b"ElfFile\0");
    bytes[0x24..0x26].copy_from_slice(&1u16.to_le_bytes()); // minor version
    bytes[0x26..0x28].copy_from_slice(&3u16.to_le_bytes()); // major version
    bytes[0x28..0x2A].copy_from_slice(&0x1000u16.to_le_bytes()); // header block size
    bytes
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

#[test]
fn items_derive_size_and_sha256_from_their_bytes() {
    let item = IngestItem::new("notes.txt", b"abc".to_vec(), "disk-1");
    assert_eq!(item.path, "notes.txt");
    assert_eq!(item.source_id, "disk-1");
    assert_eq!(item.size, 3);
    assert_eq!(item.len(), 3);
    assert!(!item.is_empty());
    assert_eq!(
        item.sha256,
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );

    let empty = IngestItem::new("empty.bin", Vec::new(), "disk-1");
    assert_eq!(empty.size, 0);
    assert!(empty.is_empty());
    assert_eq!(
        empty.sha256,
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
}

// ---------------------------------------------------------------------------
// Built-in modules
// ---------------------------------------------------------------------------

#[test]
fn file_type_module_identifies_items() {
    let report = run_one(FileTypeModule::new(), item("notes.txt", b"hello world\n"));
    assert!(report.failures().is_empty());
    assert_eq!(report.records.len(), 1);
    let record = &report.records[0];
    assert_eq!(record.item, 0);
    assert_eq!(record.module, "filetype");
    assert_eq!(record.sequence, 0);
    match &record.kind {
        RecordKind::FileType {
            description,
            mime,
            category,
            ..
        } => {
            assert_eq!(description, "ASCII text");
            assert_eq!(mime, "text/plain");
            assert_eq!(*category, Category::Text);
        }
        other => panic!("expected a file type record, got {other:?}"),
    }
    assert!(record.describe().contains("file-type ASCII text"));
}

#[test]
fn hash_module_computes_standard_digests() {
    let report = run_one(HashModule::new(), item("empty", b""));
    assert!(report.failures().is_empty());
    let digests: Vec<(&str, &str)> = report
        .records
        .iter()
        .map(|record| match &record.kind {
            RecordKind::Hash { algorithm, digest } => (algorithm.as_str(), digest.as_str()),
            other => panic!("expected a hash record, got {other:?}"),
        })
        .collect();
    assert_eq!(
        digests,
        vec![
            ("MD5", "D41D8CD98F00B204E9800998ECF8427E"),
            ("SHA-1", "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
            (
                "SHA-256",
                "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
            ),
        ]
    );
}

#[test]
fn hash_module_honours_its_algorithm_list() {
    let mut job = IngestJob::new();
    job.add_module(HashModule::with_algorithms([Algorithm::Crc32]));
    job.add_item(item("digits", b"123456789"));
    let report = job.run();
    assert_eq!(report.records.len(), 1);
    match &report.records[0].kind {
        RecordKind::Hash { algorithm, digest } => {
            assert_eq!(algorithm, "CRC-32 (IEEE)");
            assert_eq!(digest, "CBF43926");
        }
        other => panic!("expected a hash record, got {other:?}"),
    }
}

#[test]
fn known_file_module_classifies_items() {
    let mut set = KnownFiles::new();
    // Classic NSRL layout: SHA-1, MD5, CRC32, name, size, product, OS.
    let csv = "\"A9993E364706816ABA3E25717850C26C9CD0D89D\",\"900150983CD24FB0D6963F7D28E17F72\",\"352441C2\",\"abc.dll\",\"3\",\"PROD-A\",\"Windows\",\"\"\n";
    set.import_nsrl_csv(csv, usize::MAX)
        .expect("hash set imports");

    let mut job = IngestJob::new();
    job.add_module(KnownFileModule::new(set));
    job.add_item(item("known", b"abc"));
    job.add_item(item("unknown", b"xyz"));
    let report = job.run();
    assert!(report.failures().is_empty());
    assert_eq!(report.records.len(), 2);

    match &report.records[0].kind {
        RecordKind::KnownFile { category, matches } => {
            assert_eq!(*category, HashCategory::Known);
            assert_eq!(matches.len(), 2); // MD5 and SHA-1 are both in the set
            assert_eq!(matches[0].algorithm, "MD5");
            assert_eq!(matches[0].name, "abc.dll");
            assert_eq!(matches[0].size, 3);
            assert_eq!(matches[0].source, "PROD-A");
        }
        other => panic!("expected a known-file record, got {other:?}"),
    }
    match &report.records[1].kind {
        RecordKind::KnownFile { category, matches } => {
            assert_eq!(*category, HashCategory::NotKnown);
            assert!(matches.is_empty());
        }
        other => panic!("expected a known-file record, got {other:?}"),
    }
}

#[test]
fn yara_module_scans_items() {
    let text = b"this holds malware inside";
    let mut module = YaraModule::default();
    module
        .add_rule(r#"rule finds_marker : test { strings: $a = "malware" condition: $a }"#)
        .expect("rule parses");

    let mut job = IngestJob::new();
    job.add_module(module);
    job.add_item(item("hit", text));
    job.add_item(item("miss", b"nothing to see"));
    let report = job.run();
    assert!(report.failures().is_empty());
    assert_eq!(report.records.len(), 1);

    let start = text
        .windows(7)
        .position(|window| window == b"malware")
        .expect("marker is in the text");
    match &report.records[0].kind {
        RecordKind::Yara {
            rule,
            tags,
            strings,
        } => {
            assert_eq!(rule, "finds_marker");
            assert_eq!(tags.len(), 1);
            assert_eq!(tags[0], "test");
            assert_eq!(strings.len(), 1);
            assert_eq!(strings[0].0, "$a");
            assert_eq!(strings[0].1, start..start + 7);
        }
        other => panic!("expected a YARA record, got {other:?}"),
    }
}

#[test]
fn sigma_module_skips_items_that_are_not_event_logs() {
    let report = run_one(SigmaModule::default(), item("notes.txt", b"hello\n"));
    assert!(report.records.is_empty());
    assert!(report.failures().is_empty());
}

#[test]
fn sigma_module_reports_a_damaged_event_log() {
    let mut bytes = b"ElfFile\0".to_vec();
    bytes.extend_from_slice(&[0u8; 32]);
    let report = run_one(SigmaModule::default(), item("broken.evtx", &bytes));
    assert!(report.records.is_empty());
    assert_eq!(report.failures().len(), 1);
    assert_eq!(report.failures()[0].module, "sigma");
    assert_eq!(report.failures()[0].path, "broken.evtx");
    assert!(matches!(
        &report.failures()[0].error,
        IngestError::Parse { format, .. } if format == "EVTX"
    ));
}

#[test]
fn sigma_and_timeline_accept_an_empty_event_log() {
    let mut job = IngestJob::new();
    job.add_module(SigmaModule::default());
    job.add_module(TimelineModule::new());
    job.add_item(item("empty.evtx", &empty_evtx()));
    let report = job.run();
    assert!(report.failures().is_empty());
    assert!(report.records.is_empty());
    assert!(report.timeline().is_empty());
}

#[test]
fn artifact_module_skips_items_that_are_not_hives() {
    let report = run_one(ArtifactModule::new(), item("notes.txt", b"hello\n"));
    assert!(report.records.is_empty());
    assert!(report.failures().is_empty());
}

#[test]
fn artifact_module_reports_a_damaged_hive() {
    let mut bytes = b"regf".to_vec();
    bytes.extend_from_slice(&[0u8; 64]);
    let report = run_one(ArtifactModule::new(), item("broken.dat", &bytes));
    assert!(report.records.is_empty());
    assert_eq!(report.failures().len(), 1);
    assert_eq!(report.failures()[0].module, "artifacts");
    assert!(matches!(
        &report.failures()[0].error,
        IngestError::Parse { format, .. } if format == "registry hive"
    ));
}

#[test]
fn artifact_and_timeline_modules_read_a_user_assist_hive() {
    let last_run = 1_700_000_000;
    let hive = user_assist_hive(last_run);

    let mut job = IngestJob::new();
    job.add_module(ArtifactModule::new());
    job.add_module(TimelineModule::new());
    job.add_item(IngestItem::new("NTUSER.DAT", hive, "vol-1"));
    let report = job.run();
    assert!(report.failures().is_empty());

    let artifacts: Vec<(ArtifactKind, Option<i64>)> = report
        .records
        .iter()
        .filter_map(|record| match &record.kind {
            RecordKind::Artifact {
                kind, timestamp, ..
            } => Some((*kind, *timestamp)),
            _ => None,
        })
        .collect();
    assert_eq!(artifacts, vec![(ArtifactKind::UserAssist, Some(last_run))]);

    let events: Vec<Event> = report
        .records
        .iter()
        .filter_map(|record| match &record.kind {
            RecordKind::Event { event } => Some(event.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].timestamp, last_run);
    assert_eq!(events[0].source, EventSource::Registry);
    assert_eq!(events[0].kind, EventKind::Executed);

    let timeline = report.timeline();
    assert_eq!(timeline.len(), 1);
    let summary = report.summary();
    assert!(summary.contains("artifact: 1"), "{summary}");
    assert!(summary.contains("event: 1"), "{summary}");
    assert!(
        summary.contains("timeline: 1 event(s) (Registry 1)"),
        "{summary}"
    );
}

// ---------------------------------------------------------------------------
// Job mechanics
// ---------------------------------------------------------------------------

#[test]
fn job_runs_modules_in_order_over_every_item() {
    let mut job = IngestJob::new();
    job.add_module(TestModule::new("alpha", 2));
    job.add_module(TestModule::new("beta", 1));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    let report = job.run();

    assert_eq!(report.items_processed, 2);
    assert_eq!(report.items_skipped, 0);
    assert_eq!(report.bytes_processed, 2);
    assert!(!report.cancelled);
    assert!(!report.is_truncated());
    let keys: Vec<(usize, &str, usize)> = report
        .records
        .iter()
        .map(|record| (record.item, record.module.as_str(), record.sequence))
        .collect();
    assert_eq!(
        keys,
        vec![
            (0, "alpha", 0),
            (0, "alpha", 1),
            (0, "beta", 0),
            (1, "alpha", 0),
            (1, "alpha", 1),
            (1, "beta", 0),
        ]
    );
}

#[test]
fn job_reports_progress() {
    let mut job = IngestJob::new();
    job.add_module(TestModule::new("alpha", 0));
    job.add_module(TestModule::new("beta", 0));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    let mut snapshots = Vec::new();
    let report = job.run_with_progress(|progress| {
        snapshots.push((
            progress.processed,
            progress.total,
            progress.current_module.clone(),
        ));
    });

    assert_eq!(snapshots.first(), Some(&(0, 2, "alpha".to_string())));
    assert!(snapshots.contains(&(0, 2, "beta".to_string())));
    assert!(snapshots.contains(&(1, 2, String::new())));
    assert!(snapshots.contains(&(1, 2, "alpha".to_string())));
    assert_eq!(snapshots.last(), Some(&(2, 2, String::new())));
    assert_eq!(report.progress.processed, 2);
    assert_eq!(report.progress.fraction(), 1.0);
}

#[test]
fn cancel_token_is_shared_between_clones() {
    let token = CancelToken::new();
    let other = token.clone();
    assert!(!token.is_cancelled());
    other.cancel();
    assert!(token.is_cancelled());
}

#[test]
fn cancellation_before_the_run_skips_everything() {
    let mut job = IngestJob::new();
    job.add_module(TestModule::new("alpha", 1));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    job.cancel();
    let report = job.run();

    assert!(report.cancelled);
    assert_eq!(report.items_processed, 0);
    assert_eq!(report.items_skipped, 2);
    assert!(report.records.is_empty());
}

#[test]
fn cancellation_stops_the_job_between_modules() {
    let mut job = IngestJob::new();
    let token = job.cancel_token();
    job.add_module(TestModule::cancelling("alpha", token));
    job.add_module(TestModule::new("beta", 1));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    let report = job.run();

    assert!(report.cancelled);
    assert_eq!(report.items_processed, 1);
    assert_eq!(report.items_skipped, 1);
    // Alpha ran on the first item, beta never did.
    assert!(report.records.iter().all(|record| record.module == "alpha"));
}

#[test]
fn a_module_that_returns_cancelled_stops_the_job() {
    let mut job = IngestJob::new();
    job.add_module(TestModule::stopping("alpha"));
    job.add_module(TestModule::new("beta", 1));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    let report = job.run();

    assert!(report.cancelled);
    assert_eq!(report.items_processed, 1);
    assert_eq!(report.items_skipped, 1);
    assert!(report.records.is_empty());
    // Cancellation is not a module failure.
    assert!(report.failures.is_empty());
}

#[test]
fn module_failures_are_collected_and_the_job_continues() {
    let mut job = IngestJob::new();
    job.add_module(TestModule::failing("bad"));
    job.add_module(TestModule::new("good", 1));
    job.add_item(item("first", b"x"));
    job.add_item(item("second", b"y"));
    let report = job.run();

    assert_eq!(report.failures.len(), 2);
    assert_eq!(report.failures[0].item, 0);
    assert_eq!(report.failures[0].module, "bad");
    assert_eq!(report.failures[0].path, "first");
    assert!(matches!(
        &report.failures[0].error,
        IngestError::Parse { .. }
    ));
    assert_eq!(report.failures[1].item, 1);
    assert_eq!(report.items_processed, 2);
    assert!(!report.cancelled);
    assert_eq!(report.records.len(), 2);
    assert!(report.records.iter().all(|record| record.module == "good"));
}

#[test]
fn item_limit_caps_the_queue() {
    let limits = IngestLimits {
        max_items: 2,
        ..IngestLimits::default()
    };
    let mut job = IngestJob::with_limits(limits);
    assert_eq!(job.limits(), limits);
    assert!(job.add_item(item("a", b"1")));
    assert!(job.add_item(item("b", b"2")));
    assert!(!job.add_item(item("c", b"3")));
    assert_eq!(job.len(), 2);
    assert_eq!(job.add_items([item("d", b"4")]), 0);

    job.add_module(TestModule::new("alpha", 1));
    let report = job.run();
    assert_eq!(report.items_processed, 2);
    assert_eq!(report.records.len(), 2);
}

#[test]
fn byte_limit_stops_at_the_first_item_that_does_not_fit() {
    let limits = IngestLimits {
        max_bytes: 4,
        ..IngestLimits::default()
    };
    let mut job = IngestJob::with_limits(limits);
    job.add_module(TestModule::new("alpha", 1));
    job.add_item(item("fits", b"123"));
    job.add_item(item("does-not-fit", b"456"));
    let report = job.run();

    assert!(report.bytes_truncated);
    assert!(report.is_truncated());
    assert_eq!(report.items_processed, 1);
    assert_eq!(report.items_skipped, 1);
    assert_eq!(report.bytes_processed, 3);
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].item, 0);
}

#[test]
fn record_limit_truncates_output() {
    let limits = IngestLimits {
        max_records: 3,
        ..IngestLimits::default()
    };
    let mut job = IngestJob::with_limits(limits);
    job.add_module(TestModule::new("alpha", 10));
    job.add_item(item("first", b"x"));
    let report = job.run();

    assert!(report.records_truncated);
    assert!(report.is_truncated());
    assert_eq!(report.records.len(), 3);
    let sequences: Vec<usize> = report
        .records
        .iter()
        .map(|record| record.sequence)
        .collect();
    assert_eq!(sequences, vec![0, 1, 2]);
}

#[test]
fn summary_is_deterministic_and_counts_records() {
    let build = || {
        let mut job = IngestJob::new();
        job.add_module(TestModule::new("alpha", 2));
        job.add_module(TestModule::failing("bad"));
        job.add_item(item("first", b"x"));
        job.run()
    };
    let first = build();
    let second = build();
    assert_eq!(first.summary(), second.summary());

    let summary = first.summary();
    assert!(summary.starts_with("ingest summary\n"));
    assert!(
        summary.contains("items: 1 processed, 0 skipped"),
        "{summary}"
    );
    assert!(summary.contains("bytes: 1\n"), "{summary}");
    assert!(summary.contains("records: 2\n"), "{summary}");
    assert!(summary.contains("failures: 1"), "{summary}");
    assert!(summary.contains("modules:\n    alpha: 2\n"), "{summary}");
    assert!(
        summary.contains("record kinds:\n    hash: 2\n"),
        "{summary}"
    );
    assert!(summary.contains("timeline: 0 event(s)\n"), "{summary}");
    assert!(
        summary.contains("failure: item 0 [bad] first: cannot parse test: cannot read first"),
        "{summary}"
    );
}

#[test]
fn report_gathers_event_records_into_a_timeline() {
    struct EventModule;

    impl Module for EventModule {
        fn name(&self) -> &str {
            "events"
        }

        fn description(&self) -> &str {
            "Pushes two events out of order."
        }

        fn process(
            &mut self,
            _item: &IngestItem,
            sink: &mut IngestSink,
        ) -> Result<(), IngestError> {
            sink.push(RecordKind::Event {
                event: Event::new(
                    200,
                    EventSource::Registry,
                    EventKind::Modified,
                    "later",
                    "second",
                ),
            });
            sink.push(RecordKind::Event {
                event: Event::new(
                    100,
                    EventSource::Filesystem,
                    EventKind::Created,
                    "earlier",
                    "first",
                ),
            });
            Ok(())
        }
    }

    let report = run_one(EventModule, item("timeline", b"x"));
    let timeline = report.timeline();
    assert_eq!(timeline.len(), 2);
    let subjects: Vec<&str> = timeline
        .sorted()
        .iter()
        .map(|event| event.subject.as_str())
        .collect();
    assert_eq!(subjects, vec!["earlier", "later"]);

    let summary = report.summary();
    assert!(summary.contains("timeline: 2 event(s)"), "{summary}");
    assert!(summary.contains("Filesystem 1, Registry 1"), "{summary}");
    let text = report.timeline_text();
    assert!(text.contains("earlier"), "{text}");
    assert!(text.contains("later"), "{text}");
}

// ---------------------------------------------------------------------------
// Registry hive fixture, following tests/artifacts.rs
// ---------------------------------------------------------------------------

const BASE_BLOCK: usize = 0x1000;
const HBIN_HEADER: usize = 0x20;
const FILETIME: u64 = 133_485_000_000_000_000;
const REG_BINARY: u32 = 3;

fn base_block_checksum(base_block: &[u8]) -> u32 {
    base_block[..508]
        .chunks_exact(4)
        .fold(0u32, |checksum, word| {
            checksum ^ u32::from_le_bytes(word.try_into().unwrap())
        })
}

/// Builds hive cells in one hbin. Cell offsets are relative to the hbin start,
/// as in a real hive.
#[derive(Default)]
struct HiveBuilder {
    cells: Vec<u8>,
}

impl HiveBuilder {
    fn new() -> Self {
        Self::default()
    }

    fn data_start(&self, cell: u32) -> usize {
        cell as usize - HBIN_HEADER + 4
    }

    fn alloc(&mut self, data: &[u8]) -> u32 {
        let size = (4 + data.len()).div_ceil(8) * 8;
        let offset = (HBIN_HEADER + self.cells.len()) as u32;
        self.cells
            .extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.cells.extend_from_slice(data);
        self.cells
            .resize(self.cells.len() + size - 4 - data.len(), 0);
        offset
    }

    fn patch_u32(&mut self, cell: u32, field: usize, value: u32) {
        let start = self.data_start(cell) + field;
        self.cells[start..start + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn nk(&mut self, name: &str) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x4C + name.len()];
        data[..2].copy_from_slice(b"nk");
        data[2..4].copy_from_slice(&0x20u16.to_le_bytes());
        data[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[0x4C..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn set_nk_subkeys(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x14, count);
        self.patch_u32(nk, 0x1C, list);
    }

    fn set_nk_values(&mut self, nk: u32, count: u32, list: u32) {
        self.patch_u32(nk, 0x24, count);
        self.patch_u32(nk, 0x28, list);
    }

    fn vk_raw(&mut self, name: &str, value_type: u32, data_size: u32, data_offset: u32) -> u32 {
        let name = name.as_bytes();
        let mut data = vec![0u8; 0x14 + name.len()];
        data[..2].copy_from_slice(b"vk");
        data[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
        data[4..8].copy_from_slice(&data_size.to_le_bytes());
        data[8..12].copy_from_slice(&data_offset.to_le_bytes());
        data[12..16].copy_from_slice(&value_type.to_le_bytes());
        data[0x10..0x12].copy_from_slice(&1u16.to_le_bytes());
        data[0x14..].copy_from_slice(name);
        self.alloc(&data)
    }

    fn vk_indirect(&mut self, name: &str, value_type: u32, data: &[u8]) -> u32 {
        let offset = self.alloc(data);
        self.vk_raw(name, value_type, data.len() as u32, offset)
    }

    fn u32_list(&mut self, values: &[u32]) -> u32 {
        let data: Vec<u8> = values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        self.alloc(&data)
    }

    fn lf(&mut self, entries: &[u32]) -> u32 {
        let mut data = Vec::with_capacity(4 + entries.len() * 8);
        data.extend_from_slice(b"lf");
        data.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        for &entry in entries {
            data.extend_from_slice(&entry.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        self.alloc(&data)
    }

    fn build(&self, root: u32) -> Vec<u8> {
        let mut cells = self.cells.clone();
        let hbin_size = (HBIN_HEADER + cells.len()).div_ceil(BASE_BLOCK) * BASE_BLOCK;
        let remaining = hbin_size - HBIN_HEADER - cells.len();
        if remaining > 0 {
            assert!(
                remaining >= 8,
                "hbin leftover {remaining} cannot hold a free cell"
            );
            cells.extend_from_slice(&(remaining as i32).to_le_bytes());
            cells.resize(hbin_size - HBIN_HEADER, 0);
        }

        let mut hive = vec![0u8; BASE_BLOCK];
        hive[..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&7u32.to_le_bytes());
        hive[8..12].copy_from_slice(&7u32.to_le_bytes());
        hive[0x0C..0x14].copy_from_slice(&FILETIME.to_le_bytes());
        hive[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        hive[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        hive[0x20..0x24].copy_from_slice(&1u32.to_le_bytes());
        hive[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        hive[0x28..0x2C].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        hive[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
        for (index, unit) in "TESTHIVE".encode_utf16().enumerate() {
            hive[0x30 + index * 2..0x32 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        let checksum = base_block_checksum(&hive);
        hive[0x1FC..0x200].copy_from_slice(&checksum.to_le_bytes());

        let mut bins = vec![0u8; hbin_size];
        bins[..4].copy_from_slice(b"hbin");
        bins[8..12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        bins[HBIN_HEADER..HBIN_HEADER + cells.len()].copy_from_slice(&cells);
        hive.extend_from_slice(&bins);
        hive
    }
}

/// A key node with a value list and subkey list, both optional.
fn key(hb: &mut HiveBuilder, name: &str, values: &[u32], children: &[u32]) -> u32 {
    let value_list = if values.is_empty() {
        0
    } else {
        hb.u32_list(values)
    };
    let subkey_list = if children.is_empty() {
        0
    } else {
        hb.lf(children)
    };
    let nk = hb.nk(name);
    hb.set_nk_subkeys(nk, children.len() as u32, subkey_list);
    hb.set_nk_values(nk, values.len() as u32, value_list);
    nk
}

/// Builds `path` below a ROOT key; the deepest key gets the values/children.
fn hive_with_path(
    hb: &mut HiveBuilder,
    path: &[&str],
    values: &[u32],
    children: &[u32],
) -> Vec<u8> {
    let (leaf, parents) = path.split_last().expect("a path has at least one part");
    let mut node = key(hb, leaf, values, children);
    for name in parents.iter().rev() {
        node = key(hb, name, &[], &[node]);
    }
    let root = key(hb, "ROOT", &[], &[node]);
    hb.build(root)
}

fn filetime(unix: i64) -> u64 {
    ((unix as u64) + 11_644_473_600) * 10_000_000
}

/// A hive with one UserAssist value whose last-run time is `last_run`.
fn user_assist_hive(last_run: i64) -> Vec<u8> {
    let mut hb = HiveBuilder::new();
    let mut data = vec![0u8; 72];
    data[4..8].copy_from_slice(&3u32.to_le_bytes()); // run count
    data[60..68].copy_from_slice(&filetime(last_run).to_le_bytes());
    let value = hb.vk_indirect("synt", REG_BINARY, &data);
    let count = key(&mut hb, "Count", &[value], &[]);
    let guid = key(&mut hb, "{GUID}", &[], &[count]);
    hive_with_path(
        &mut hb,
        &[
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
            "Explorer",
            "UserAssist",
        ],
        &[],
        &[guid],
    )
}
