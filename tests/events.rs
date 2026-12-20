//! Tests for event extraction and the timeline.
//!
//! Every collector that can be fed from a constructible value is exercised.
//! `from_evtx` and `from_browser` are not: `evtx::EventRecord` has a private
//! `document` field and no public constructor, and `browser::BrowserDb` has
//! private fields and needs a real browser SQLite database, so neither can be
//! built in an integration test. `from_evtx` is tested with an empty record
//! list; `from_browser` is left to the browser database tests.

use hexcraft::artifacts::{ArtifactEntry, ArtifactKind, Entity, EntityKind};
use hexcraft::events::{
    AnomalyKind, CorrelationOptions, CorrelationReport, DEFAULT_WINDOW_SECONDS, Event, EventKind,
    EventSource, LinuxCollector, MAX_LINUX_LINE_BYTES, MAX_TIMELINE_LINE, MAX_WINDOW_SECONDS,
    SourceOverlay, SuperTimeline, Timeline, TimelineEvent, correlate, correlate_with,
    detect_anomalies, detect_deleted_then_recreated, detect_source_disagreements, entities_of,
    from_evtx, from_fs_entries, from_lnk, from_prefetch, from_recycle, from_registry_artifacts,
    from_usn, linux_artifact_report, linux_collector_for_path, mft_timestamp_anomalies,
    parse_bodyfile, parse_plaso_json,
};
use hexcraft::filesystem::Filesystem;
use hexcraft::lnk::{FileTime, LinkStrings, ShellLink, ShellLinkHeader};
use hexcraft::ntfs::{TimestampSources, Timestamps};
use hexcraft::prefetch::Prefetch;
use hexcraft::recycle::RecycleItem;
use hexcraft::usn::{
    FileId, REASON_CLOSE, REASON_DATA_OVERWRITE, REASON_FILE_CREATE, REASON_FILE_DELETE, UsnRecord,
};

const SECTOR: usize = 512;

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// A FAT date and time word pair.
fn fat_datetime(
    year: u16,
    month: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
) -> (u16, u16) {
    let date = ((year - 1980) << 9) | (month << 5) | day;
    let time = (hour << 11) | (minute << 5) | (second / 2);
    (date, time)
}

/// A 1.44 MB floppy-style FAT12 image with one file, A.TXT, whose creation,
/// write and access times are all set.
fn fat12_image() -> Vec<u8> {
    let total_sectors = 2880usize;
    let fat_sectors = 9u16;
    let root_entries = 224u16;
    let root_dir_sectors = usize::from(root_entries) * 32 / SECTOR;
    let mut image = vec![0u8; total_sectors * SECTOR];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    put_u16(&mut image, 11, SECTOR as u16);
    image[13] = 1;
    put_u16(&mut image, 14, 1);
    image[16] = 2;
    put_u16(&mut image, 17, root_entries);
    put_u16(&mut image, 19, total_sectors as u16);
    image[21] = 0xF0;
    put_u16(&mut image, 22, fat_sectors);
    put_u16(&mut image, 24, 18);
    put_u16(&mut image, 26, 2);
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x0BAD_F00D);
    image[43..54].copy_from_slice(b"FLOPPY     ");
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    // FAT12 packs two 12-bit entries in three bytes: 0/1 then 2/3.
    for copy in 0..2 {
        let base = (1 + copy * usize::from(fat_sectors)) * SECTOR;
        image[base..base + 3].copy_from_slice(&[0xF0, 0xFF, 0xFF]);
        image[base + 3..base + 5].copy_from_slice(&[0xFF, 0xFF]);
    }

    let root = (1 + 2 * usize::from(fat_sectors)) * SECTOR;
    image[root..root + 11].copy_from_slice(b"A       TXT");
    image[root + 11] = 0x20;
    let (created_date, created_time) = fat_datetime(2024, 1, 2, 3, 4, 6);
    let (written_date, written_time) = fat_datetime(2024, 2, 3, 4, 5, 8);
    let (accessed_date, _) = fat_datetime(2024, 3, 4, 0, 0, 0);
    put_u16(&mut image, root + 14, created_time);
    put_u16(&mut image, root + 16, created_date);
    put_u16(&mut image, root + 18, accessed_date);
    put_u16(&mut image, root + 22, written_time);
    put_u16(&mut image, root + 24, written_date);
    put_u16(&mut image, root + 26, 2);
    put_u32(&mut image, root + 28, 5);

    let data = root + root_dir_sectors * SECTOR;
    image[data..data + 5].copy_from_slice(b"fat12");
    image
}

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
const FILETIME_UNIX_EPOCH_SECONDS: u64 = 11_644_473_600;

fn filetime(unix: u64) -> u64 {
    (unix + FILETIME_UNIX_EPOCH_SECONDS) * FILETIME_TICKS_PER_SECOND
}

/// A minimal uncompressed version 26 Prefetch file for TEST.EXE, with two of
/// its eight last-run slots set and a run count of 7.
fn prefetch_file() -> Vec<u8> {
    let mut data = vec![0u8; 0x140];
    data[0..4].copy_from_slice(&26u32.to_le_bytes());
    data[4..8].copy_from_slice(b"SCCA");
    data[12..16].copy_from_slice(&(0x140u32).to_le_bytes());
    for (index, unit) in "TEST.EXE"
        .encode_utf16()
        .chain(std::iter::once(0))
        .enumerate()
    {
        let start = 0x10 + index * 2;
        data[start..start + 2].copy_from_slice(&unit.to_le_bytes());
    }
    data[0x4C..0x50].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    data[0x80..0x88].copy_from_slice(&filetime(1_700_000_000).to_le_bytes());
    data[0x88..0x90].copy_from_slice(&filetime(1_690_000_000).to_le_bytes());
    data[0xD0..0xD4].copy_from_slice(&7u32.to_le_bytes());
    data
}

fn usn_record(timestamp: i64, reason_bits: u32, name: &str) -> UsnRecord {
    UsnRecord {
        offset: 0,
        major: 2,
        minor: 0,
        file_reference: 0x0001_0000_0000_002A,
        parent_reference: 0,
        file_id: FileId {
            low: 0x0001_0000_0000_002A,
            high: 0,
        },
        parent_file_id: FileId { low: 0, high: 0 },
        mft_entry: 42,
        sequence: 1,
        usn: 0,
        timestamp,
        reason_bits,
        source_bits: 0,
        security_id: 0,
        attributes: 0,
        name: name.to_string(),
        extents: Vec::new(),
        remaining_extents: 0,
    }
}

fn event(
    timestamp: i64,
    source: EventSource,
    kind: EventKind,
    subject: &str,
    detail: &str,
) -> Event {
    Event::new(timestamp, source, kind, subject, detail)
}

// ---------------------------------------------------------------------------
// Collectors
// ---------------------------------------------------------------------------

#[test]
fn filesystem_entries_become_dated_events() {
    let image = fat12_image();
    let filesystem = Filesystem::open(&image, SECTOR).unwrap();
    let entries = filesystem.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "A.TXT");

    let mut events = from_fs_entries(&entries);
    events.sort();
    let dated: Vec<(EventKind, i64)> = events
        .iter()
        .map(|event| (event.kind, event.timestamp))
        .collect();
    assert_eq!(
        dated,
        vec![
            // 2024-01-02 03:04:06 UTC
            (EventKind::Created, 1_704_164_646),
            // 2024-02-03 04:05:08 UTC
            (EventKind::Modified, 1_706_933_108),
            // 2024-03-04 00:00:00 UTC
            (EventKind::Accessed, 1_709_510_400),
        ]
    );
    assert!(
        events
            .iter()
            .all(|event| event.source == EventSource::Filesystem
                && event.subject == "A.TXT"
                && event.detail.contains("file 5 bytes"))
    );
}

#[test]
fn registry_artifacts_become_events() {
    let entries = vec![
        ArtifactEntry {
            kind: ArtifactKind::UserAssist,
            key:
                "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{GUID}\\Count"
                    .to_string(),
            name: "cmd.exe".to_string(),
            value: "C:\\Windows\\System32\\cmd.exe".to_string(),
            timestamp: Some(1_700_000_000),
        },
        // Most MRU values carry no time, so they make no event.
        ArtifactEntry {
            kind: ArtifactKind::RunMru,
            key: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU".to_string(),
            name: "a".to_string(),
            value: "notepad.exe".to_string(),
            timestamp: None,
        },
        ArtifactEntry {
            kind: ArtifactKind::Usb,
            key: "Enum\\USBSTOR\\Disk&Ven_Test".to_string(),
            name: "Disk&Ven_Test".to_string(),
            value: "device=Disk&Ven_Test; first=1600000000".to_string(),
            timestamp: Some(1_690_000_000),
        },
    ];
    let events = from_registry_artifacts(&entries);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].source, EventSource::Registry);
    assert_eq!(events[0].kind, EventKind::Executed);
    assert_eq!(events[0].subject, "C:\\Windows\\System32\\cmd.exe");
    assert_eq!(events[0].timestamp, 1_700_000_000);
    assert_eq!(events[1].kind, EventKind::Connected);
    assert_eq!(events[1].timestamp, 1_690_000_000);
}

#[test]
fn evtx_collector_accepts_an_empty_record_list() {
    // EventRecord has a private document field and no public constructor, so
    // a record cannot be built outside the evtx module.
    let events = from_evtx(&[]);
    assert!(events.is_empty());
}

#[test]
fn prefetch_runs_become_execution_events() {
    let prefetch = Prefetch::parse(&prefetch_file()).unwrap();
    assert_eq!(prefetch.executable(), "TEST.EXE");
    let events = from_prefetch(&prefetch);
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.source, EventSource::Prefetch);
        assert_eq!(event.kind, EventKind::Executed);
        assert_eq!(event.subject, "TEST.EXE");
        assert!(event.detail.contains("run count 7"));
    }
    let mut times: Vec<i64> = events.iter().map(|event| event.timestamp).collect();
    times.sort_unstable();
    assert_eq!(times, vec![1_690_000_000, 1_700_000_000]);
}

#[test]
fn shell_link_times_become_events() {
    let link = ShellLink {
        header: ShellLinkHeader {
            creation_time: FileTime::from_raw(filetime(1_600_000_000)),
            access_time: FileTime::from_raw(filetime(1_600_000_100)),
            write_time: FileTime::from_raw(filetime(1_600_000_200)),
            ..ShellLinkHeader::default()
        },
        id_list: None,
        link_info: None,
        strings: LinkStrings {
            name: Some("report.docx".to_string()),
            ..LinkStrings::default()
        },
        extra_data: Vec::new(),
    };
    let events = from_lnk(&link);
    assert_eq!(events.len(), 3);
    assert!(
        events
            .iter()
            .all(|event| event.source == EventSource::Lnk && event.subject == "report.docx")
    );
    let mut dated: Vec<(EventKind, i64)> = events
        .iter()
        .map(|event| (event.kind, event.timestamp))
        .collect();
    dated.sort();
    assert_eq!(
        dated,
        vec![
            (EventKind::Created, 1_600_000_000),
            (EventKind::Modified, 1_600_000_200),
            (EventKind::Accessed, 1_600_000_100),
        ]
    );

    // A header whose times are all zero holds no events.
    let empty = ShellLink {
        header: ShellLinkHeader::default(),
        id_list: None,
        link_info: None,
        strings: LinkStrings::default(),
        extra_data: Vec::new(),
    };
    assert!(from_lnk(&empty).is_empty());
}

#[test]
fn usn_reasons_choose_the_event_kind() {
    let records = vec![
        usn_record(100, REASON_FILE_CREATE | REASON_CLOSE, "new.txt"),
        usn_record(200, REASON_DATA_OVERWRITE | REASON_CLOSE, "edit.txt"),
        usn_record(300, REASON_FILE_DELETE | REASON_CLOSE, "gone.txt"),
        usn_record(400, REASON_CLOSE, "touched.txt"),
    ];
    let events = from_usn(&records);
    let kinds: Vec<EventKind> = events.iter().map(|event| event.kind).collect();
    assert_eq!(
        kinds,
        vec![
            EventKind::Created,
            EventKind::Modified,
            EventKind::Deleted,
            EventKind::Other,
        ]
    );
    assert!(events.iter().all(|event| event.source == EventSource::Usn));
    assert!(events[0].detail.contains("FILE_CREATE"));
    assert_eq!(events[0].subject, "new.txt");
}

#[test]
fn recycle_items_become_deletion_events() {
    let item = RecycleItem {
        version: 2,
        original_path: "C:\\Users\\alice\\secret.txt".to_string(),
        size: 42,
        deleted: 1_700_000_000,
        is_directory: false,
        content: None,
        r_name: String::new(),
    };
    let events = from_recycle(&[item]);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].source, EventSource::Recycle);
    assert_eq!(events[0].kind, EventKind::Deleted);
    assert_eq!(events[0].timestamp, 1_700_000_000);
    assert_eq!(events[0].subject, "C:\\Users\\alice\\secret.txt");
    assert!(events[0].detail.contains("file 42 bytes"));
}

// ---------------------------------------------------------------------------
// Timeline
// ---------------------------------------------------------------------------

#[test]
fn timeline_sorts_by_time_then_source_kind_subject() {
    let mut timeline = Timeline::new();
    assert!(timeline.add(event(20, EventSource::Usn, EventKind::Modified, "b", "")));
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "z",
        "",
    ));
    timeline.add(event(
        10,
        EventSource::Registry,
        EventKind::Created,
        "a",
        "",
    ));
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Accessed,
        "a",
        "",
    ));
    let order: Vec<(i64, EventSource, EventKind, &str)> = timeline
        .sorted()
        .iter()
        .map(|event| {
            (
                event.timestamp,
                event.source,
                event.kind,
                event.subject.as_str(),
            )
        })
        .collect();
    assert_eq!(
        order,
        vec![
            (10, EventSource::Filesystem, EventKind::Created, "z"),
            (10, EventSource::Filesystem, EventKind::Accessed, "a"),
            (10, EventSource::Registry, EventKind::Created, "a"),
            (20, EventSource::Usn, EventKind::Modified, "b"),
        ]
    );
}

#[test]
fn timeline_filters_by_range_source_and_kind() {
    let mut timeline = Timeline::new();
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "a",
        "",
    ));
    timeline.add(event(
        15,
        EventSource::Filesystem,
        EventKind::Modified,
        "b",
        "",
    ));
    timeline.add(event(
        20,
        EventSource::Registry,
        EventKind::Created,
        "c",
        "",
    ));

    assert_eq!(timeline.between(10, 20).len(), 3);
    assert_eq!(timeline.between(11, 19).len(), 1);
    assert_eq!(timeline.between(10, 10).len(), 1);
    assert_eq!(timeline.between(21, 30).len(), 0);
    assert_eq!(timeline.by_source(EventSource::Filesystem).len(), 2);
    assert_eq!(timeline.by_source(EventSource::Browser).len(), 0);
    assert_eq!(timeline.by_kind(EventKind::Created).len(), 2);
    assert_eq!(timeline.by_kind(EventKind::Deleted).len(), 0);
}

#[test]
fn deduplication_uses_time_source_subject_and_kind() {
    let mut timeline = Timeline::new();
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "a.txt",
        "first",
    ));
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "a.txt",
        "second",
    ));
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Modified,
        "a.txt",
        "",
    ));
    timeline.add(event(10, EventSource::Usn, EventKind::Created, "a.txt", ""));
    let deduplicated = timeline.deduplicated();
    assert_eq!(deduplicated.len(), 3);
    // The first in sorted order wins, and detail sorts last.
    assert_eq!(deduplicated.sorted()[0].detail, "first");
}

#[test]
fn counts_and_merge_combine_timelines() {
    let mut first = Timeline::new();
    first.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "a",
        "",
    ));
    let mut second = Timeline::new();
    second.add(event(
        20,
        EventSource::Filesystem,
        EventKind::Created,
        "b",
        "",
    ));
    second.add(event(30, EventSource::Browser, EventKind::Visited, "c", ""));

    assert_eq!(first.merge(&second), 2);
    assert_eq!(first.len(), 3);
    assert_eq!(
        first.counts(),
        vec![(EventSource::Filesystem, 2), (EventSource::Browser, 1),]
    );
}

#[test]
fn timeline_accepts_events_from_an_iterator() {
    let timeline: Timeline = [event(10, EventSource::Other, EventKind::Other, "a", "")]
        .into_iter()
        .collect();
    assert_eq!(timeline.len(), 1);
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

#[test]
fn csv_export_quotes_and_escapes_fields() {
    let mut timeline = Timeline::new();
    timeline.add(event(
        10,
        EventSource::Filesystem,
        EventKind::Created,
        "C:\\a,b.txt",
        "say \"hi\"",
    ));
    let csv = timeline.to_csv();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines[0], "timestamp,source,kind,subject,detail");
    assert_eq!(
        lines[1],
        "10,Filesystem,Created,\"C:\\a,b.txt\",\"say \"\"hi\"\"\""
    );
}

#[test]
fn text_export_lists_sources_days_and_events() {
    let mut timeline = Timeline::new();
    timeline.add(event(
        1_704_164_646,
        EventSource::Registry,
        EventKind::Executed,
        "cmd.exe",
        "UserAssist",
    ));
    let text = timeline.to_text();
    assert!(text.contains("Event timeline: 1 events"));
    assert!(text.contains("Registry"));
    assert!(text.contains("Activity by day:"));
    assert!(text.contains("2024-01-02"));
    assert!(text.contains("2024-01-02 03:04:06 UTC"));
    assert!(text.contains("cmd.exe"));
}

#[test]
fn html_export_escapes_and_histograms_activity() {
    let mut timeline = Timeline::new();
    // Both in 2024-01-02, at 03:04:06 and 03:05:06, so hour 03 has two.
    timeline.add(event(
        1_704_164_646,
        EventSource::Browser,
        EventKind::Visited,
        "<script>alert(1)</script>",
        "title & more",
    ));
    timeline.add(event(
        1_704_164_646 + 60,
        EventSource::Browser,
        EventKind::Visited,
        "https://example.com/",
        "",
    ));
    // 2024-01-02 04:04:06, so hour 04 has one.
    timeline.add(event(
        1_704_164_646 + 3_600,
        EventSource::Browser,
        EventKind::Visited,
        "https://example.org/",
        "",
    ));

    assert_eq!(timeline.daily_counts(), vec![("2024-01-02".to_string(), 3)]);
    let hourly = timeline.hourly_counts();
    assert_eq!(hourly.len(), 24);
    assert_eq!(hourly[3], (3, 2));
    assert_eq!(hourly[4], (4, 1));
    assert_eq!(hourly.iter().map(|(_, count)| count).sum::<usize>(), 3);

    let html = timeline.to_html();
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("title &amp; more"));
    assert!(html.contains("Activity by day"));
    assert!(html.contains("Activity by hour"));
    assert!(html.contains(">2024-01-02<"));
    assert!(html.contains(">03:00<"));
    assert!(html.contains(">04:00<"));
    // Hour 03 has the maximum of 2, hour 04 half of it.
    assert!(html.contains("width:100%"));
    assert!(html.contains("width:50%"));
}

#[test]
fn empty_input_yields_empty_results() {
    assert!(from_fs_entries(&[]).is_empty());
    assert!(from_registry_artifacts(&[]).is_empty());
    assert!(from_evtx(&[]).is_empty());
    assert!(from_usn(&[]).is_empty());
    assert!(from_recycle(&[]).is_empty());

    let timeline = Timeline::new();
    assert!(timeline.is_empty());
    assert!(timeline.sorted().is_empty());
    assert!(timeline.between(0, 100).is_empty());
    assert!(timeline.by_source(EventSource::Other).is_empty());
    assert!(timeline.by_kind(EventKind::Other).is_empty());
    assert!(timeline.counts().is_empty());
    assert!(timeline.deduplicated().is_empty());
    assert_eq!(timeline.to_csv(), "timestamp,source,kind,subject,detail\n");
    assert!(timeline.to_text().contains("0 events"));
    let html = timeline.to_html();
    assert!(html.contains("No activity."));
    assert!(!html.contains("<tbody><tr>"));

    assert!(correlate(&[]).is_empty());
    assert!(detect_anomalies(&[]).is_empty());
    let report = CorrelationReport::new();
    assert!(report.is_empty());
    assert!(report.to_jsonl().is_empty());
    assert!(report.to_text().contains("0 groups, 0 anomalies"));
}

// ---------------------------------------------------------------------------
// Correlation
// ---------------------------------------------------------------------------

#[test]
fn correlation_links_events_across_sources_in_a_window() {
    let events = [
        event(
            1_000,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\Windows\TEST.EXE",
            "file 100 bytes",
        ),
        event(
            1_010,
            EventSource::Prefetch,
            EventKind::Executed,
            "TEST.EXE",
            "run count 2",
        ),
        event(
            1_020,
            EventSource::Registry,
            EventKind::Executed,
            r"C:\Windows\TEST.EXE",
            "UserAssist: Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
        ),
    ];
    let groups = correlate(&events);
    assert_eq!(groups.len(), 1);
    let group = &groups[0];
    assert_eq!(group.len(), 3);
    assert_eq!(group.span(), 20);
    assert_eq!(group.start, 1_000);
    assert_eq!(group.end, 1_020);
    assert_eq!(
        group.sources(),
        vec![
            EventSource::Filesystem,
            EventSource::Registry,
            EventSource::Prefetch
        ]
    );
    assert!(
        group
            .entities
            .contains(&Entity::new(EntityKind::FileName, "test.exe"))
    );
    assert!(
        group
            .entities
            .contains(&Entity::new(EntityKind::FilePath, "c:/windows/test.exe"))
    );
    // 30 base + 30 for two extra sources + 10 for a shared file path
    // + 9 for the unused part of the 300 s window.
    assert_eq!(group.confidence, 79);
    assert!(group.to_jsonl().starts_with("{\"record\":\"group\""));
}

#[test]
fn correlation_splits_events_outside_the_window() {
    let events = [
        event(
            0,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\a\same.exe",
            "",
        ),
        event(
            60,
            EventSource::Prefetch,
            EventKind::Executed,
            "same.exe",
            "",
        ),
        event(
            10_000,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\a\same.exe",
            "",
        ),
        event(
            10_060,
            EventSource::Prefetch,
            EventKind::Executed,
            "same.exe",
            "",
        ),
    ];
    let groups = correlate(&events);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].start, 0);
    assert_eq!(groups[0].end, 60);
    assert_eq!(groups[1].start, 10_000);
    assert_eq!(groups[1].end, 10_060);
}

#[test]
fn correlation_keeps_unrelated_entities_apart() {
    let events = [
        event(
            100,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\a\one.txt",
            "",
        ),
        event(
            110,
            EventSource::Prefetch,
            EventKind::Executed,
            "one.exe",
            "",
        ),
        event(
            120,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\b\two.exe",
            "",
        ),
        event(
            130,
            EventSource::Prefetch,
            EventKind::Executed,
            "TWO.EXE",
            "",
        ),
    ];
    let groups = correlate(&events);
    assert_eq!(groups.len(), 1);
    assert!(
        groups[0]
            .events
            .iter()
            .all(|event| event.subject.to_ascii_lowercase().contains("two"))
    );
}

#[test]
fn correlation_options_bound_window_and_groups() {
    // Events sharing an entity but far apart never share a window, even when
    // the requested window is larger than the maximum.
    let events = [
        event(
            0,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\x\same.exe",
            "",
        ),
        event(
            100_000,
            EventSource::Prefetch,
            EventKind::Executed,
            "same.exe",
            "",
        ),
    ];
    let wide = CorrelationOptions {
        window_seconds: i64::MAX,
        ..CorrelationOptions::default()
    };
    assert!(correlate_with(&events, &wide).is_empty());
    assert_eq!(MAX_WINDOW_SECONDS, 86_400);
    let narrow = CorrelationOptions {
        window_seconds: -5,
        ..CorrelationOptions::default()
    };
    assert!(correlate_with(&events, &narrow).is_empty());
    let none = CorrelationOptions {
        max_events: 0,
        ..CorrelationOptions::default()
    };
    assert!(correlate_with(&events, &none).is_empty());

    let mut many = Vec::new();
    for index in 0..4 {
        let base = index * 1_000;
        many.push(event(
            base,
            EventSource::Filesystem,
            EventKind::Created,
            &format!(r"C:\d{index}\f{index}.exe"),
            "",
        ));
        many.push(event(
            base + 5,
            EventSource::Prefetch,
            EventKind::Executed,
            &format!("F{index}.EXE"),
            "",
        ));
    }
    assert_eq!(correlate(&many).len(), 4);
    let capped = CorrelationOptions {
        max_groups: 1,
        ..CorrelationOptions::default()
    };
    assert_eq!(correlate_with(&many, &capped).len(), 1);
    let strict = CorrelationOptions {
        min_events: 5,
        ..CorrelationOptions::default()
    };
    assert!(correlate_with(&many, &strict).is_empty());
}

#[test]
fn correlation_is_deterministic_across_input_order() {
    let mut events = Vec::new();
    for index in 0..20 {
        events.push(event(
            index * 100,
            EventSource::Filesystem,
            EventKind::Modified,
            r"C:\a\shared.exe",
            "",
        ));
        events.push(event(
            index * 100 + 10,
            EventSource::Prefetch,
            EventKind::Executed,
            "shared.exe",
            "",
        ));
    }
    let mut reversed = events.clone();
    reversed.reverse();
    let first = correlate(&events);
    let second = correlate(&reversed);
    assert_eq!(first, second);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].to_jsonl(), second[0].to_jsonl());
}

#[test]
fn entities_of_events_come_from_subject_and_detail() {
    let filesystem = event(
        1,
        EventSource::Filesystem,
        EventKind::Modified,
        r"C:\Users\bob\notes.txt",
        "file 10 bytes",
    );
    let entities = entities_of(&filesystem);
    assert!(entities.contains(&Entity::new(EntityKind::FilePath, "c:/users/bob/notes.txt")));
    assert!(entities.contains(&Entity::new(EntityKind::User, "bob")));
    assert!(entities.contains(&Entity::new(EntityKind::FileName, "notes.txt")));

    let usb = event(
        2,
        EventSource::Registry,
        EventKind::Connected,
        "Disk&Ven_Test",
        "USBSTOR: device=Disk&Ven_Test&Prod_Stick; first=1600000000",
    );
    assert!(entities_of(&usb).iter().any(
        |entity| entity.kind == EntityKind::Device && entity.value.starts_with("disk&ven_test")
    ));
}

// ---------------------------------------------------------------------------
// Anti-forensics
// ---------------------------------------------------------------------------

#[test]
fn mft_anomalies_flag_backdated_standard_information() {
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(filetime(1_600_000_000)),
            modified: Some(filetime(1_600_000_100)),
            mft_modified: Some(filetime(1_600_000_200)),
            accessed: Some(filetime(1_600_000_300)),
        },
        file_name: Timestamps {
            created: Some(filetime(1_700_000_000)),
            modified: Some(filetime(1_700_000_100)),
            mft_modified: Some(filetime(1_700_000_200)),
            accessed: Some(filetime(1_700_000_300)),
        },
    };
    let record_offset = 42 * 1024;
    let anomalies = mft_timestamp_anomalies(r"C:\Windows\TEST.EXE", &timestamps, record_offset);
    let hints: Vec<_> = anomalies
        .iter()
        .filter(|anomaly| anomaly.kind == AnomalyKind::StandardInfoBeforeFileName)
        .collect();
    assert_eq!(hints.len(), 4);
    assert!(
        hints
            .iter()
            .all(|anomaly| anomaly.offset == Some(record_offset))
    );
    // More than a day earlier is reported with high confidence.
    assert!(hints.iter().all(|anomaly| anomaly.confidence == 80));
    // All four $SI times are whole seconds as well, reported once.
    assert_eq!(
        anomalies
            .iter()
            .filter(|anomaly| anomaly.kind == AnomalyKind::ZeroSubsecond)
            .count(),
        1
    );
    assert_eq!(anomalies.len(), 5);
    assert!(anomalies[1].to_jsonl().contains("\"offset\":43008"));
}

#[test]
fn mft_anomalies_flag_whole_seconds_and_inconsistent_times() {
    // Created after modified: one of the two was rewritten.
    let modified = filetime(1_600_000_000);
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(filetime(1_700_000_000)),
            modified: Some(modified),
            mft_modified: Some(modified + 1),
            accessed: Some(modified + 2),
        },
        file_name: Timestamps::default(),
    };
    let anomalies = mft_timestamp_anomalies("entry", &timestamps, 0);
    assert!(
        anomalies
            .iter()
            .any(|anomaly| anomaly.kind == AnomalyKind::BackdatedMftEntry
                && anomaly.detail.contains("later than modified"))
    );

    // One value for all four fields: the fingerprint of one SetFileTime call.
    let uniform = filetime(1_650_000_000) + 7;
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(uniform),
            modified: Some(uniform),
            mft_modified: Some(uniform),
            accessed: Some(uniform),
        },
        file_name: Timestamps::default(),
    };
    let anomalies = mft_timestamp_anomalies("entry", &timestamps, 0);
    assert!(
        anomalies
            .iter()
            .any(|anomaly| anomaly.kind == AnomalyKind::BackdatedMftEntry
                && anomaly.detail.contains("one time for all four"))
    );
    assert!(
        !anomalies
            .iter()
            .any(|anomaly| anomaly.kind == AnomalyKind::ZeroSubsecond)
    );

    // A consistent record with sub-second times yields nothing.
    let base = filetime(1_600_000_000) + 123;
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(base),
            modified: Some(base + 10_000_000),
            mft_modified: Some(base + 20_000_000),
            accessed: Some(base + 30_000_000),
        },
        file_name: Timestamps {
            created: Some(base),
            modified: Some(base),
            mft_modified: Some(base),
            accessed: Some(base),
        },
    };
    assert!(mft_timestamp_anomalies("entry", &timestamps, 0).is_empty());

    // An unset (zero) FILETIME is not a hint.
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(0),
            modified: Some(0),
            ..Timestamps::default()
        },
        file_name: Timestamps {
            created: Some(filetime(1_700_000_000)),
            ..Timestamps::default()
        },
    };
    assert!(mft_timestamp_anomalies("entry", &timestamps, 0).is_empty());
}

#[test]
fn deleted_then_recreated_paths_are_flagged() {
    let events = [
        event(
            1_000,
            EventSource::Usn,
            EventKind::Deleted,
            r"C:\temp\tool.exe",
            "MFT 42: FILE_DELETE",
        ),
        event(
            1_100,
            EventSource::Filesystem,
            EventKind::Created,
            r"c:\TEMP\tool.exe",
            "file 10 bytes",
        ),
        // The reverse order is not a delete-then-recreate.
        event(
            1_500,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\temp\other.exe",
            "",
        ),
        event(
            2_000,
            EventSource::Filesystem,
            EventKind::Deleted,
            r"C:\temp\other.exe",
            "",
        ),
    ];
    let anomalies = detect_deleted_then_recreated(&events);
    assert_eq!(anomalies.len(), 1);
    assert_eq!(anomalies[0].kind, AnomalyKind::DeletedThenRecreated);
    assert_eq!(anomalies[0].subject, "c:/temp/tool.exe");
    assert_eq!(anomalies[0].offset, None);
    assert!(
        anomalies[0].detail.contains("100 s apart"),
        "{}",
        anomalies[0].detail
    );
    // Within the hour but past the one-minute slack, from different sources:
    // 40 + 15 + 10.
    assert_eq!(anomalies[0].confidence, 65);
}

#[test]
fn prefetch_and_lnk_disagreements_with_filesystem_are_flagged() {
    let events = [
        // Executed long before the filesystem says the file existed.
        event(
            500,
            EventSource::Prefetch,
            EventKind::Executed,
            "TOOL.EXE",
            "",
        ),
        event(
            2_000,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\bin\tool.exe",
            "",
        ),
        // A shell link's target write time is far from the filesystem's.
        event(
            3_000,
            EventSource::Lnk,
            EventKind::Modified,
            "doc.lnk",
            r"C:\docs\report.docx",
        ),
        event(
            9_000,
            EventSource::Filesystem,
            EventKind::Modified,
            r"C:\docs\report.docx",
            "",
        ),
    ];
    let anomalies = detect_source_disagreements(&events, 600);
    assert_eq!(anomalies.len(), 2);
    assert!(
        anomalies
            .iter()
            .any(|anomaly| anomaly.kind == AnomalyKind::PrefetchFilesystem
                && anomaly.confidence == 85)
    );
    assert!(
        anomalies
            .iter()
            .any(|anomaly| anomaly.kind == AnomalyKind::LnkFilesystem
                && anomaly.subject == r"C:\docs\report.docx")
    );

    // Within tolerance nothing is reported.
    assert!(detect_source_disagreements(&events, 10_000).is_empty());

    // Executed after creation, but far from the filesystem's last access.
    let events = [
        event(
            1_000,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\bin\app.exe",
            "",
        ),
        event(
            1_000,
            EventSource::Filesystem,
            EventKind::Accessed,
            r"C:\bin\app.exe",
            "",
        ),
        event(
            5_000,
            EventSource::Prefetch,
            EventKind::Executed,
            "app.exe",
            "",
        ),
    ];
    let anomalies = detect_source_disagreements(&events, 60);
    assert_eq!(anomalies.len(), 1);
    assert!(anomalies[0].detail.contains("last accessed"));
}

// ---------------------------------------------------------------------------
// Correlation report
// ---------------------------------------------------------------------------

#[test]
fn correlation_report_is_a_deterministic_text_and_jsonl() {
    let events = [
        event(
            1_000,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\Windows\TEST.EXE",
            "file 100 bytes",
        ),
        event(
            1_010,
            EventSource::Prefetch,
            EventKind::Executed,
            "TEST.EXE",
            "run count 2",
        ),
        event(
            1_020,
            EventSource::Registry,
            EventKind::Executed,
            r"C:\Windows\TEST.EXE",
            "UserAssist",
        ),
        event(
            1_030,
            EventSource::Usn,
            EventKind::Deleted,
            r"C:\Windows\TEST.EXE",
            "MFT 42: FILE_DELETE",
        ),
        event(
            1_040,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\Windows\TEST.EXE",
            "file 200 bytes",
        ),
    ];
    let report = CorrelationReport::from_events(&events);
    assert_eq!(report, CorrelationReport::from_events(&events));
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.anomalies.len(), 1);
    assert_eq!(report.anomalies[0].kind, AnomalyKind::DeletedThenRecreated);

    let text = report.to_text();
    assert!(text.contains("Correlation report: 1 groups, 1 anomalies"));
    assert!(text.contains("confidence"));
    assert!(text.contains("Anomalies:"));
    assert!(text.contains("deleted then recreated"));

    let jsonl = report.to_jsonl();
    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), report.groups.len() + report.anomalies.len());
    for line in &lines {
        assert!(line.starts_with("{\"record\":\""));
        assert!(line.ends_with('}'));
        assert!(line.contains("\"confidence\":"));
    }
    assert!(lines[0].starts_with("{\"record\":\"group\""));
    assert!(lines[1].starts_with("{\"record\":\"anomaly\""));
    assert!(lines[1].contains("\"offset\":null"));

    // The same report is reachable from a timeline.
    let mut timeline = Timeline::new();
    for event in &events {
        timeline.add(event.clone());
    }
    assert_eq!(timeline.correlation_report(), report);

    // An MFT anomaly can be added from the case workflow.
    let mut report = report;
    let timestamps = TimestampSources {
        standard_information: Timestamps {
            created: Some(filetime(1_600_000_000) + 5),
            ..Timestamps::default()
        },
        file_name: Timestamps {
            created: Some(filetime(1_700_000_000)),
            ..Timestamps::default()
        },
    };
    report.add_anomalies(mft_timestamp_anomalies("entry", &timestamps, 4096));
    assert_eq!(report.anomalies.len(), 2);
    assert!(report.to_jsonl().contains("\"offset\":4096"));
}

#[test]
fn hostile_event_input_never_panics() {
    let long_subject = format!(r"C:\{}", "a".repeat(100_000));
    let events = [
        event(i64::MIN, EventSource::Other, EventKind::Other, "", ""),
        event(
            i64::MAX,
            EventSource::Filesystem,
            EventKind::Created,
            &long_subject,
            "\u{0}\u{FFFF}",
        ),
        event(0, EventSource::Prefetch, EventKind::Executed, "A.EXE", ""),
        event(
            i64::MAX,
            EventSource::Prefetch,
            EventKind::Executed,
            "A.EXE",
            "",
        ),
        event(
            i64::MIN,
            EventSource::Filesystem,
            EventKind::Deleted,
            &long_subject,
            "",
        ),
    ];
    for window in [i64::MIN, -1, 0, 1, DEFAULT_WINDOW_SECONDS, i64::MAX] {
        let options = CorrelationOptions {
            window_seconds: window,
            max_events: 3,
            max_groups: 2,
            min_events: 0,
        };
        let groups = correlate_with(&events, &options);
        assert!(groups.len() <= 2);
        for group in groups {
            assert!(group.confidence <= 100);
            assert!(!group.to_jsonl().is_empty());
        }
    }
    let report = CorrelationReport::from_events(&events);
    assert!(!report.to_text().is_empty());
    assert!(report.to_jsonl().contains("\"record\":"));
    let anomalies = detect_anomalies(&events);
    assert!(anomalies.len() <= 1);
    assert!(anomalies.iter().all(|anomaly| anomaly.confidence <= 100));
}

// ---------------------------------------------------------------------------
// Super-timeline
// ---------------------------------------------------------------------------

#[test]
fn super_timeline_normalizes_every_source() {
    let events = vec![
        event(
            100,
            EventSource::Prefetch,
            EventKind::Executed,
            "CMD.EXE",
            "run count 3",
        ),
        event(
            50,
            EventSource::Filesystem,
            EventKind::Created,
            r"C:\Temp\a.txt",
            "file 10 bytes",
        ),
        event(
            75,
            EventSource::Browser,
            EventKind::Visited,
            "https://example.com",
            "Chrome: Home",
        ),
    ];
    let timeline = SuperTimeline::from_events(&events);
    assert_eq!(timeline.len(), 3);

    let sorted: Vec<&TimelineEvent> = timeline.sorted();
    let stamps: Vec<i64> = sorted.iter().map(|event| event.timestamp).collect();
    assert_eq!(stamps, vec![50, 75, 100]);

    let prefetch = sorted[2];
    assert_eq!(prefetch.source, EventSource::Prefetch);
    assert_eq!(prefetch.parser, "prefetch");
    assert_eq!(prefetch.artifact, "execution");
    assert_eq!(prefetch.subject, "CMD.EXE");
    assert_eq!(prefetch.action, EventKind::Executed);
    assert_eq!(
        prefetch.data.get("detail").map(String::as_str),
        Some("run count 3")
    );
}

#[test]
fn super_timeline_sorting_is_deterministic() {
    let forward = [
        event(10, EventSource::Lnk, EventKind::Accessed, "b.lnk", ""),
        event(10, EventSource::Lnk, EventKind::Accessed, "a.lnk", ""),
        event(5, EventSource::Usn, EventKind::Modified, "x", ""),
    ];
    let mut reversed = forward.to_vec();
    reversed.reverse();
    assert_eq!(
        SuperTimeline::from_events(&forward).to_jsonl(),
        SuperTimeline::from_events(&reversed).to_jsonl()
    );
    assert_eq!(
        SuperTimeline::from_events(&forward).to_text(),
        SuperTimeline::from_events(&reversed).to_text()
    );
}

#[test]
fn source_overlay_enables_and_disables_timelines() {
    let events = [
        event(
            1,
            EventSource::Evtx,
            EventKind::Other,
            "Security.evtx",
            "id 4624",
        ),
        event(2, EventSource::Prefetch, EventKind::Executed, "A.EXE", ""),
        event(
            3,
            EventSource::Evtx,
            EventKind::Connected,
            "Security.evtx",
            "id 4624",
        ),
    ];
    let timeline = SuperTimeline::from_events(&events);
    let mut overlay = SourceOverlay::default();
    assert!(overlay.is_enabled(EventSource::Evtx));

    overlay.disable(EventSource::Evtx);
    assert!(!overlay.is_enabled(EventSource::Evtx));
    let filtered = timeline.filtered(&overlay);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].source, EventSource::Prefetch);
    let counts = timeline.counts(&overlay);
    assert!(counts.contains(&(EventSource::Evtx, 2, false)));
    assert!(counts.contains(&(EventSource::Prefetch, 1, true)));
    let text = timeline.to_text_with(&overlay);
    assert!(text.contains("[off] Event log"));
    assert!(text.contains("[on] Prefetch"));

    overlay.toggle(EventSource::Evtx);
    assert!(overlay.is_enabled(EventSource::Evtx));
    overlay.toggle(EventSource::Evtx);
    assert!(!overlay.is_enabled(EventSource::Evtx));
    overlay.enable(EventSource::Evtx);
    assert!(overlay.is_enabled(EventSource::Evtx));

    let none = SourceOverlay::none();
    assert_eq!(none.disabled().len(), EventSource::ALL.len());
    assert!(timeline.to_jsonl_with(&none).is_empty());
    assert!(timeline.filtered(&none).is_empty());
}

#[test]
fn super_timeline_text_and_jsonl_escape_fields() {
    let source = Event::new(
        0,
        EventSource::Filesystem,
        EventKind::Created,
        "C:\\a \"b\".txt",
        "line\nbreak",
    );
    let timeline = SuperTimeline::from_events(&[source]);
    assert_eq!(
        timeline.to_jsonl(),
        "{\"timestamp\":0,\"source\":\"filesystem\",\"parser\":\"filesystem\",\
         \"artifact\":\"file\",\"subject\":\"C:\\\\a \\\"b\\\".txt\",\"action\":\"created\",\
         \"data\":{\"detail\":\"line\\nbreak\"}}\n"
    );
    let text = timeline.to_text();
    assert!(text.contains("1970-01-01 00:00:00 UTC"));
    assert!(text.contains("detail=line\nbreak"));
}

#[test]
fn super_timeline_normalizes_registry_artifacts() {
    let entries = vec![
        ArtifactEntry {
            kind: ArtifactKind::UserAssist,
            key: "k".to_string(),
            name: "n".to_string(),
            value: "v".to_string(),
            timestamp: Some(42),
        },
        ArtifactEntry {
            kind: ArtifactKind::RunMru,
            key: "k".to_string(),
            name: "n2".to_string(),
            value: String::new(),
            timestamp: None,
        },
    ];
    let timeline = SuperTimeline::from_artifacts(&entries);
    assert_eq!(timeline.len(), 1);
    let event = &timeline.events()[0];
    assert_eq!(event.timestamp, 42);
    assert_eq!(event.source, EventSource::Registry);
    assert_eq!(event.parser, "registry");
    assert_eq!(event.artifact, "UserAssist");
    assert_eq!(event.action, EventKind::Executed);
    assert_eq!(event.subject, "v");
    assert_eq!(event.data.get("key").map(String::as_str), Some("k"));
    assert_eq!(event.data.get("name").map(String::as_str), Some("n"));
}

#[test]
fn timeline_event_builders_and_tokens() {
    let event = TimelineEvent::new(7, EventSource::Carved, EventKind::Downloaded, "x")
        .with_data("b", "2")
        .with_data("a", "1")
        .with_data("b", "3");
    assert_eq!(event.artifact, "carved");
    let keys: Vec<&str> = event.data.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["a", "b"]);
    assert_eq!(event.data["b"], "3");
    assert!(
        event
            .to_jsonl()
            .contains("\"data\":{\"a\":\"1\",\"b\":\"3\"}")
    );

    assert_eq!(EventSource::Other.token(), "other");
    assert_eq!(EventKind::Connected.token(), "connected");
    assert_eq!(EventSource::ALL.len(), 12);
}

#[test]
fn hostile_super_timeline_input_never_panics() {
    let events = [
        event(i64::MIN, EventSource::Other, EventKind::Other, "", ""),
        event(
            i64::MAX,
            EventSource::Evtx,
            EventKind::Executed,
            &"x".repeat(10_000),
            "y",
        ),
    ];
    let timeline = SuperTimeline::from_events(&events);
    assert!(timeline.to_text().lines().count() >= 4);
    assert_eq!(timeline.to_jsonl().lines().count(), 2);

    let empty = SuperTimeline::new();
    assert_eq!(
        empty.to_text(),
        "Super-timeline: 0 events (0 shown)\nSources:\n"
    );
    assert!(empty.to_jsonl().is_empty());
    assert!(empty.sorted().is_empty());
    assert!(empty.filtered(&SourceOverlay::default()).is_empty());
}

// ---------------------------------------------------------------------------
// Timeline interoperability
// ---------------------------------------------------------------------------

#[test]
fn bodyfile_export_and_import_round_trip() {
    let events = [
        event(
            300,
            EventSource::Filesystem,
            EventKind::Accessed,
            "C:/a/three.txt",
            "",
        ),
        event(
            100,
            EventSource::Filesystem,
            EventKind::Modified,
            "C:/a/one.txt",
            "",
        ),
        event(
            200,
            EventSource::Filesystem,
            EventKind::Created,
            "C:/a/two.txt",
            "",
        ),
    ];
    let timeline = SuperTimeline::from_events(&events);
    let bodyfile = timeline.to_bodyfile();
    assert_eq!(bodyfile.lines().count(), 3);
    // One line per event, ordered by time whatever the input order was.
    assert!(bodyfile.lines().next().unwrap().contains("C:/a/one.txt"));

    let imported = SuperTimeline::from_bodyfile(&bodyfile).unwrap();
    assert_eq!(imported.len(), 3);
    for (original, back) in timeline.sorted().iter().zip(imported.sorted()) {
        assert_eq!(original.timestamp, back.timestamp);
        assert_eq!(original.subject, back.subject);
        assert_eq!(back.source, EventSource::Filesystem);
        assert_eq!(back.parser, "bodyfile");
    }
    assert!(timeline.to_bodyfile_with(&SourceOverlay::none()).is_empty());
}

#[test]
fn timesketch_jsonl_export_and_import_round_trip() {
    let events = [
        event(
            100,
            EventSource::Evtx,
            EventKind::Connected,
            "Security.evtx",
            "id 4624",
        ),
        event(
            50,
            EventSource::Prefetch,
            EventKind::Executed,
            "CMD.EXE",
            "run count 3",
        ),
    ];
    let timeline = SuperTimeline::from_events(&events);
    let jsonl = timeline.to_timesketch_jsonl();
    assert_eq!(jsonl.lines().count(), 2);
    assert!(jsonl.contains("\"datetime\":\"1970-01-01T00:00:50Z\""));
    assert!(jsonl.contains("\"timestamp\":100"));
    assert!(jsonl.contains("\"data_type\":\"hexcraft:evtx\""));

    let imported = SuperTimeline::from_plaso_json(&jsonl).unwrap();
    assert_eq!(imported.len(), 2);
    let originals: Vec<(i64, &str, EventSource)> = timeline
        .sorted()
        .iter()
        .map(|event| (event.timestamp, event.subject.as_str(), event.source))
        .collect();
    let backs: Vec<(i64, String, EventSource)> = imported
        .sorted()
        .iter()
        .map(|event| (event.timestamp, event.subject.clone(), event.source))
        .collect();
    assert_eq!(backs.len(), originals.len());
    for (back, original) in backs.iter().zip(&originals) {
        assert_eq!(back.0, original.0);
        assert_eq!(back.1, original.1);
        assert_eq!(back.2, original.2);
    }
    assert!(
        timeline
            .to_timesketch_jsonl_with(&SourceOverlay::none())
            .is_empty()
    );
}

#[test]
fn plaso_json_import_maps_fields_and_microseconds() {
    let json = r#"[
      {"datetime":"2012-02-16T16:30:13.000000+00:00","timestamp":1329409813000000,"timestamp_desc":"Last Access Time","message":"C:\\Windows\\a.txt","data_type":"fs:ntfs:file"},
      {"timestamp": 60, "message": "second", "data_type": "windows:evtx", "data": {"subject": "Security.evtx", "source": "evtx"}}
    ]"#;
    let events = parse_plaso_json(json).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].timestamp, 1_329_409_813);
    assert_eq!(events[0].source, EventSource::Filesystem);
    assert_eq!(events[0].subject, r"C:\Windows\a.txt");
    assert_eq!(events[0].action, EventKind::Accessed);
    assert_eq!(events[1].timestamp, 60);
    assert_eq!(events[1].source, EventSource::Evtx);
    assert_eq!(events[1].subject, "Security.evtx");
}

#[test]
fn timeline_import_reports_line_numbers_and_caps() {
    let parsed = parse_bodyfile("# comment\n\n0|a.txt|0|0|0|0|0|0|5|0|0\n").unwrap();
    assert_eq!(parsed.len(), 1);

    let error = parse_bodyfile("0|ok.txt|0|0|0|0|0|0|10|0|0\nnot a bodyfile\n").unwrap_err();
    assert_eq!(error.line, 2);
    assert!(error.to_string().starts_with("line 2:"));

    let error = parse_plaso_json("{\"timestamp\":1}\n{oops}\n").unwrap_err();
    assert_eq!(error.line, 2);

    let error = parse_plaso_json("{\"message\":\"no time\"}\n").unwrap_err();
    assert_eq!(error.line, 1);
    assert!(error.message.contains("timestamp"));

    let long = format!("0|{}|0|0|0|0|0|0|10|0|0", "x".repeat(MAX_TIMELINE_LINE));
    let error = parse_bodyfile(&long).unwrap_err();
    assert_eq!(error.line, 1);

    assert!(parse_bodyfile("").unwrap().is_empty());
    assert!(parse_plaso_json("").unwrap().is_empty());
    assert!(parse_plaso_json("[]").unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Linux artifacts
// ---------------------------------------------------------------------------

fn linux_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcraft-linux-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(dir: &std::path::Path, relative: &str, data: &[u8]) -> std::path::PathBuf {
    let path = dir.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, data).unwrap();
    path
}

#[test]
fn linux_collectors_extract_every_artifact_family() {
    let dir = linux_dir("collectors");
    let auth = write_file(
        &dir,
        "var/log/auth.log",
        concat!(
            "Dec 22 10:00:00 host sshd[1]: Accepted password for alice from 10.0.0.5 port 54321 ssh2\n",
            "Dec 22 10:01:00 host sshd[2]: Failed password for invalid user bob from 10.0.0.6 port 1234 ssh2\n",
            "Dec 22 10:02:00 host sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id\n",
            "garbage without a time\n",
        )
        .as_bytes(),
    );
    let audit = write_file(
        &dir,
        "var/log/audit/audit.log",
        concat!(
            "type=EXECVE msg=audit(1700000000.123:456): argc=2 a0=\"cat\" a1=\"/etc/passwd\"\n",
            "type=USER_AUTH msg=audit(1700000010.123:457): pid=1 uid=0 msg='op=PAM:authentication acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=10.0.0.5 addr=10.0.0.5 res=success'\n",
        )
        .as_bytes(),
    );
    let bash = write_file(
        &dir,
        "home/alice/.bash_history",
        b"#1700000100\nls -la\n#1700000200\ncat /etc/shadow\n",
    );
    let zsh = write_file(&dir, "home/alice/.zsh_history", b": 1700000300:0;echo hi\n");
    let cron = write_file(
        &dir,
        "etc/cron.d/backup",
        b"*/5 * * * * root /usr/bin/backup\n",
    );
    let unit = write_file(
        &dir,
        "etc/systemd/system/ssh.service",
        b"[Unit]\nDescription=OpenSSH\n[Service]\nExecStart=/usr/sbin/sshd -D\n",
    );
    let enabled = write_file(
        &dir,
        "etc/systemd/system/multi-user.target.wants/ssh.service",
        b"",
    );
    let layer = write_file(
        &dir,
        "var/lib/docker/overlay2/abc123/upper/etc/passwd",
        b"root:x:0:0\n",
    );

    let report = linux_artifact_report(&[auth, audit, bash, zsh, cron, unit, enabled, layer]);

    assert_eq!(report.files, 8);
    assert!(
        report.warnings.is_empty(),
        "warnings: {:?}",
        report.warnings
    );
    assert_eq!(report.count(LinuxCollector::AuthLog), 3);
    assert_eq!(report.count(LinuxCollector::Auditd), 2);
    assert_eq!(report.count(LinuxCollector::ShellHistory), 3);
    assert_eq!(report.count(LinuxCollector::Cron), 1);
    assert_eq!(report.count(LinuxCollector::Systemd), 2);
    assert_eq!(report.count(LinuxCollector::Container), 1);
    assert_eq!(report.events.len(), 12);
    assert!(
        report
            .events
            .iter()
            .all(|event| event.source == EventSource::Linux)
    );

    let accepted = report
        .events
        .iter()
        .find(|event| {
            event.parser == "auth-log"
                && event.subject == "alice"
                && event.action == EventKind::Connected
        })
        .unwrap();
    assert_eq!(
        accepted.data.get("address").map(String::as_str),
        Some("10.0.0.5")
    );
    let shown = hexcraft::inspector::format_unix_time(accepted.timestamp);
    assert!(shown.contains("-12-22 10:00:00"), "shown: {shown}");

    let executed = report
        .events
        .iter()
        .find(|event| event.parser == "auditd" && event.action == EventKind::Executed)
        .unwrap();
    assert_eq!(executed.timestamp, 1_700_000_000);
    assert_eq!(executed.subject, "cat /etc/passwd");
    assert_eq!(executed.data.get("argc").map(String::as_str), Some("2"));

    let auth_event = report
        .events
        .iter()
        .find(|event| event.parser == "auditd" && event.artifact == "user-auth")
        .unwrap();
    assert_eq!(auth_event.action, EventKind::Connected);
    assert_eq!(
        auth_event.data.get("user").map(String::as_str),
        Some("alice")
    );

    let history: Vec<&str> = report
        .events
        .iter()
        .filter(|event| event.parser == "shell-history")
        .map(|event| event.subject.as_str())
        .collect();
    assert!(history.contains(&"ls -la"));
    assert!(history.contains(&"cat /etc/shadow"));
    assert!(history.contains(&"echo hi"));

    let cron_event = report
        .events
        .iter()
        .find(|event| event.parser == "cron")
        .unwrap();
    assert_eq!(
        cron_event.data.get("schedule").map(String::as_str),
        Some("*/5 * * * *")
    );
    assert_eq!(
        cron_event.data.get("user").map(String::as_str),
        Some("root")
    );
    assert_eq!(
        cron_event.data.get("command").map(String::as_str),
        Some("/usr/bin/backup")
    );

    let unit_event = report
        .events
        .iter()
        .find(|event| event.artifact == "systemd-unit")
        .unwrap();
    assert_eq!(unit_event.action, EventKind::Executed);
    assert_eq!(unit_event.subject, "/usr/sbin/sshd -D");
    assert_eq!(
        unit_event.data.get("unit").map(String::as_str),
        Some("ssh.service")
    );
    assert_eq!(
        unit_event.data.get("description").map(String::as_str),
        Some("OpenSSH")
    );
    let enabled_event = report
        .events
        .iter()
        .find(|event| event.artifact == "systemd-enabled")
        .unwrap();
    assert_eq!(enabled_event.subject, "ssh.service");
    assert_eq!(
        enabled_event.data.get("enabled_by").map(String::as_str),
        Some("multi-user.target.wants")
    );

    let container = report
        .events
        .iter()
        .find(|event| event.parser == "container")
        .unwrap();
    assert_eq!(container.artifact, "container-layer-file");
    assert_eq!(container.subject, "etc/passwd");
    assert_eq!(
        container.data.get("layer").map(String::as_str),
        Some("abc123")
    );
    assert_eq!(
        container.data.get("runtime").map(String::as_str),
        Some("docker")
    );

    let text = report.to_text();
    assert!(text.contains("Linux artifact report: 8 files, 12 events"));
    assert!(text.contains("auth log"));
    assert!(text.contains("Events:"));
    let jsonl = report.to_jsonl();
    assert!(
        jsonl
            .lines()
            .next()
            .unwrap()
            .contains("\"record\":\"summary\"")
    );
    assert!(jsonl.contains("\"auth-log\":3"));
    assert_eq!(
        jsonl
            .lines()
            .filter(|line| line.starts_with("{\"timestamp\""))
            .count(),
        12
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn linux_report_warns_and_survives_hostile_input() {
    let dir = linux_dir("hostile");
    let missing = dir.join("missing/auth.log");
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(b"\xff\xfe not a log\nDec 99 99:99:99 broken\n");
    auth_data.extend_from_slice(
        b"Dec 22 10:00:00 host sshd: Accepted password for alice from 1.2.3.4\n",
    );
    auth_data.extend_from_slice(&vec![b'x'; MAX_LINUX_LINE_BYTES + 1]);
    auth_data.push(b'\n');
    let auth = write_file(&dir, "var/log/auth.log", &auth_data);
    let audit = write_file(
        &dir,
        "var/log/audit/audit.log",
        b"type=EXECVE msg=audit(not-a-time): a0=\"\xff\xfe\"\ntype=EXECVE msg=audit(1.2:3): a99999999999999999999=\"x\"\n",
    );
    let history = write_file(
        &dir,
        "home/u/.bash_history",
        b"#not-a-number\nplain command\n#-5\nnegative\n",
    );

    let report = linux_artifact_report(&[missing, auth, audit, history]);
    assert_eq!(report.warnings.len(), 1);
    assert!(report.warnings[0].contains("missing"));
    assert_eq!(report.files, 3);
    assert_eq!(report.events.len(), 2);
    assert_eq!(report.count(LinuxCollector::AuthLog), 1);
    assert_eq!(report.count(LinuxCollector::ShellHistory), 1);
    let negative = report
        .events
        .iter()
        .find(|event| event.parser == "shell-history")
        .unwrap();
    assert_eq!(negative.timestamp, -5);
    let _ = report.to_text();
    let _ = report.to_jsonl();

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn linux_paths_classify_by_artifact_family() {
    use std::path::Path;
    assert_eq!(
        linux_collector_for_path(Path::new("/var/log/auth.log")),
        Some(LinuxCollector::AuthLog)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/var/log/secure.1")),
        Some(LinuxCollector::AuthLog)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/var/log/audit/audit.log")),
        Some(LinuxCollector::Auditd)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/home/a/.bash_history")),
        Some(LinuxCollector::ShellHistory)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/var/spool/cron/crontabs/root")),
        Some(LinuxCollector::Cron)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/etc/systemd/system/a.service")),
        Some(LinuxCollector::Systemd)
    );
    assert_eq!(
        linux_collector_for_path(Path::new("/var/lib/docker/overlay2/x/upper/a")),
        Some(LinuxCollector::Container)
    );
    assert_eq!(linux_collector_for_path(Path::new("/tmp/random.txt")), None);

    assert_eq!(LinuxCollector::ALL.len(), 6);
    for collector in LinuxCollector::ALL {
        assert!(!collector.label().is_empty());
        assert!(!collector.token().is_empty());
        assert!(!collector.artifact().is_empty());
    }
}
