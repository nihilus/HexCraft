//! Headless tests for the window's Intel HEX, S-record and IPS commands.

use hexcraft::app::HexCraftApp;
use hexcraft::document::Document;
use hexcraft::hexfile::RecordFormat;
use hexcraft::ingest::{IngestItem, IngestJob, TimelineModule};

/// A temporary directory, removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-research-app-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn imported_records_export_at_the_same_addresses() {
    let dir = TempDir::new("records");
    let source = dir.path("fw.hex");
    let records = ":020000040800F2\n:0400000001020304F2\n:00000001FF\n";
    std::fs::write(&source, records).unwrap();

    let mut app = HexCraftApp::default();
    app.import_records(&source);
    let tab = app.active_tab().unwrap();
    assert_eq!(tab.doc.read_range(0..tab.doc.len()).unwrap(), [1, 2, 3, 4]);
    assert_eq!(tab.record_base, 0x0800_0000);
    assert!(app.status.contains("0x08000000"), "{}", app.status);

    let copy = dir.path("copy.hex");
    app.export_records(&copy, RecordFormat::IntelHex);
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), records);
    let srec = dir.path("copy.srec");
    app.export_records(&srec, RecordFormat::SRecord);
    assert!(
        std::fs::read_to_string(&srec)
            .unwrap()
            .contains("S3090800000001020304E4")
    );
}

#[test]
fn a_damaged_record_file_opens_nothing() {
    let dir = TempDir::new("damaged");
    let source = dir.path("bad.hex");
    std::fs::write(&source, ":0100000000FE\n").unwrap();
    let mut app = HexCraftApp::default();
    let tabs = app.tabs.len();
    app.import_records(&source);
    assert_eq!(app.tabs.len(), tabs);
    assert!(app.status.contains("line 1"), "{}", app.status);
}

#[test]
fn a_patch_is_written_in_either_direction() {
    let dir = TempDir::new("patch");
    let other = dir.path("other.bin");
    std::fs::write(&other, b"AABAAAAA").unwrap();
    let mut app = HexCraftApp::default();
    app.tabs[0] = hexcraft::app::Tab::new(Document::from_bytes(b"AAAAAAAA".to_vec()));

    let forward = dir.path("forward.ips");
    app.export_patch(&forward, &other, false);
    assert_eq!(
        std::fs::read(&forward).unwrap(),
        b"PATCH\x00\x00\x02\x00\x01BEOF",
        "{}",
        app.status
    );
    let back = dir.path("back.ips32");
    app.export_patch(&back, &other, true);
    assert_eq!(
        std::fs::read(&back).unwrap(),
        b"IPS32\x00\x00\x00\x02\x00\x01AEEOF"
    );
    // The patch never replaces the file it was made from.
    app.export_patch(&other, &other, false);
    assert_eq!(std::fs::read(&other).unwrap(), b"AABAAAAA");
}

/// A log of one chunk whose records have a number, a time and no content.
fn log_with_records(records: &[(u64, u64)]) -> Vec<u8> {
    let mut log = vec![0u8; 0x1000 + 0x1_0000];
    let mut put = |at: usize, bytes: &[u8]| log[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, b"ElfFile\0");
    put(0x26, &3u16.to_le_bytes());
    put(0x28, &0x1000u16.to_le_bytes());
    put(0x2A, &1u16.to_le_bytes());
    put(0x1000, b"ElfChnk\0");
    let mut at = 0x200;
    for &(number, unix) in records {
        let record = 0x1000 + at;
        put(record, &0x2A2Au32.to_le_bytes());
        put(record + 4, &32u32.to_le_bytes());
        put(record + 8, &number.to_le_bytes());
        put(
            record + 16,
            &((unix + 11_644_473_600) * 10_000_000).to_le_bytes(),
        );
        put(record + 28, &32u32.to_le_bytes());
        at += 32;
    }
    put(0x1000 + 0x30, &(at as u32).to_le_bytes());
    log
}

#[test]
fn missing_record_numbers_reach_the_timeline() {
    let log = log_with_records(&[(10, 1_000), (11, 2_000), (15, 90_000)]);
    let events = hexcraft::app::collect_document_events(&log);
    let gaps: Vec<_> = events
        .events()
        .iter()
        .filter(|event| event.subject.contains("gap"))
        .collect();
    let [gap] = gaps.as_slice() else {
        panic!("{gaps:?}");
    };
    // Placed at the last record before the hole; quiet hours are not listed.
    assert_eq!(gap.timestamp, 2_000);
    assert!(gap.detail.contains("3 record(s) missing"), "{}", gap.detail);
}

#[test]
fn the_checksum_window_also_gives_tlsh() {
    let text =
        "The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs. ";
    let mut app = HexCraftApp::default();
    app.tabs[0] = hexcraft::app::Tab::new(Document::from_bytes(text.repeat(40).into_bytes()));
    app.compute_checksums();
    app.finish_task();
    assert_eq!(
        app.tlsh_result.as_deref(),
        Some("T1516112CEA52803A555DE1848038E9871E3C8D5185322A6211074904328593B58CE41C0")
    );
    app.tabs[0] = hexcraft::app::Tab::new(Document::from_bytes(b"too short".to_vec()));
    app.compute_checksums();
    app.finish_task();
    assert_eq!(app.tlsh_result, None);
}

/// The events the ingest timeline module makes of one file.
fn ingested(path: &str, bytes: Vec<u8>) -> Vec<hexcraft::events::Event> {
    let mut job = IngestJob::new();
    job.add_module(TimelineModule::new());
    job.add_item(IngestItem::new(path, bytes, "vol-1"));
    let report = job.run();
    assert!(report.failures().is_empty());
    report.timeline().events().to_vec()
}

#[test]
fn ingest_puts_tasks_and_missing_records_on_the_timeline() {
    let task = b"<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
        <RegistrationInfo><Date>2024-01-02T03:04:05</Date></RegistrationInfo>\
        <Actions><Exec><Command>calc.exe</Command></Exec></Actions></Task>";
    let events = ingested("Windows/System32/Tasks/Updater", task.to_vec());
    let [event] = events.as_slice() else {
        panic!("{events:?}");
    };
    assert!(event.detail.contains("calc.exe"), "{}", event.detail);

    let log = log_with_records(&[(10, 1_000), (15, 1_100)]);
    let events = ingested("Security.evtx", log);
    assert!(
        events
            .iter()
            .any(|event| event.detail.contains("4 record(s) missing")),
        "{events:?}"
    );
}
