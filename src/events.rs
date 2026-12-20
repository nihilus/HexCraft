//! Event extraction: one timeline from the forensic parsers.
//!
//! Each collector takes the output of an existing parser and normalizes it
//! into [`Event`]s: a timestamp in Unix seconds, the [`EventSource`] it came
//! from, an [`EventKind`], a subject and a detail line. A [`Timeline`] gathers
//! events from several collectors, caps their number, orders them
//! deterministically and exports CSV, text or HTML with an activity
//! histogram.
//!
//! On top of the timeline, [`correlate`] links events that share an entity
//! (a file path, a device or a user) within a bounded time window into
//! [`CorrelatedGroup`]s with a confidence score, [`detect_anomalies`] reports
//! anti-forensics hints as typed [`Anomaly`] findings, and
//! [`CorrelationReport`] renders both as deterministic text or JSONL.
//!
//! All times are Unix seconds in UTC. [`FsEntry`] carries calendar fields
//! rather than a Unix time, so they are converted here with the same
//! proleptic Gregorian arithmetic the filesystem module uses internally.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::artifacts::{
    ArtifactEntry, ArtifactKind, Entity, EntityKind, entities_in_texts, normalize_path,
};
use crate::browser::BrowserDb;
use crate::evtx::{EventGap, EventRecord};
use crate::filesystem::{FsEntry, Timestamp};
use crate::forensics::escape_html;
use crate::inspector::format_unix_time;
use crate::lnk::ShellLink;
use crate::ntfs::{Ntfs, TimestampSources, Timestamps};
use crate::prefetch::Prefetch;
use crate::recycle::RecycleItem;
use crate::schtask::ScheduledTask;
use crate::usn::{
    REASON_BASIC_INFO_CHANGE, REASON_DATA_EXTEND, REASON_DATA_OVERWRITE, REASON_DATA_TRUNCATION,
    REASON_FILE_CREATE, REASON_FILE_DELETE, REASON_RENAME_NEW_NAME, REASON_RENAME_OLD_NAME,
    UsnRecord,
};

/// Upper bound on the events one timeline keeps; further events are dropped.
pub const MAX_EVENTS: usize = 1_000_000;

const SECONDS_PER_DAY: i64 = 86_400;
const SECONDS_PER_HOUR: i64 = 3_600;

// ---------------------------------------------------------------------------
// Event model
// ---------------------------------------------------------------------------

/// The parser family an event came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventSource {
    Filesystem,
    Registry,
    Evtx,
    Prefetch,
    Lnk,
    Usn,
    Recycle,
    Browser,
    Thumbcache,
    Carved,
    Linux,
    Other,
}

impl EventSource {
    /// Every source, in declaration order.
    pub const ALL: [EventSource; 12] = [
        EventSource::Filesystem,
        EventSource::Registry,
        EventSource::Evtx,
        EventSource::Prefetch,
        EventSource::Lnk,
        EventSource::Usn,
        EventSource::Recycle,
        EventSource::Browser,
        EventSource::Thumbcache,
        EventSource::Carved,
        EventSource::Linux,
        EventSource::Other,
    ];

    /// The name shown in reports.
    pub fn label(self) -> &'static str {
        match self {
            EventSource::Filesystem => "Filesystem",
            EventSource::Registry => "Registry",
            EventSource::Evtx => "Event log",
            EventSource::Prefetch => "Prefetch",
            EventSource::Lnk => "Shell link",
            EventSource::Usn => "USN journal",
            EventSource::Recycle => "Recycle bin",
            EventSource::Browser => "Browser",
            EventSource::Thumbcache => "Thumbcache",
            EventSource::Carved => "Carved",
            EventSource::Linux => "Linux",
            EventSource::Other => "Other",
        }
    }

    /// The lowercase token used in JSON output.
    pub fn token(self) -> &'static str {
        match self {
            EventSource::Filesystem => "filesystem",
            EventSource::Registry => "registry",
            EventSource::Evtx => "evtx",
            EventSource::Prefetch => "prefetch",
            EventSource::Lnk => "lnk",
            EventSource::Usn => "usn",
            EventSource::Recycle => "recycle",
            EventSource::Browser => "browser",
            EventSource::Thumbcache => "thumbcache",
            EventSource::Carved => "carved",
            EventSource::Linux => "linux",
            EventSource::Other => "other",
        }
    }
}

/// What happened to the subject of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventKind {
    Created,
    Modified,
    Accessed,
    Deleted,
    Executed,
    Visited,
    Downloaded,
    Connected,
    Other,
}

impl EventKind {
    /// The name shown in reports.
    pub fn label(self) -> &'static str {
        match self {
            EventKind::Created => "Created",
            EventKind::Modified => "Modified",
            EventKind::Accessed => "Accessed",
            EventKind::Deleted => "Deleted",
            EventKind::Executed => "Executed",
            EventKind::Visited => "Visited",
            EventKind::Downloaded => "Downloaded",
            EventKind::Connected => "Connected",
            EventKind::Other => "Other",
        }
    }

    /// The lowercase token used in JSON output.
    pub fn token(self) -> &'static str {
        match self {
            EventKind::Created => "created",
            EventKind::Modified => "modified",
            EventKind::Accessed => "accessed",
            EventKind::Deleted => "deleted",
            EventKind::Executed => "executed",
            EventKind::Visited => "visited",
            EventKind::Downloaded => "downloaded",
            EventKind::Connected => "connected",
            EventKind::Other => "other",
        }
    }
}

/// One dated event from any source.
///
/// The field order is also the sort order: time, then source, kind, subject
/// and detail as tie-breakers, so equal input gives equal output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Event {
    /// Unix seconds.
    pub timestamp: i64,
    pub source: EventSource,
    pub kind: EventKind,
    pub subject: String,
    pub detail: String,
}

impl Event {
    pub fn new(
        timestamp: i64,
        source: EventSource,
        kind: EventKind,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp,
            source,
            kind,
            subject: subject.into(),
            detail: detail.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Collectors
// ---------------------------------------------------------------------------

/// Created, modified and accessed events from filesystem entries.
///
/// Entries without a timestamp for an action yield no event for it, and an
/// impossible calendar value is skipped rather than guessed at.
pub fn from_fs_entries(entries: &[FsEntry]) -> Vec<Event> {
    let mut events = Vec::new();
    for entry in entries {
        if events.len() >= MAX_EVENTS {
            break;
        }
        let actions = [
            (EventKind::Created, entry.created),
            (EventKind::Modified, entry.modified),
            (EventKind::Accessed, entry.accessed),
        ];
        for (kind, stamp) in actions {
            let Some(stamp) = stamp else {
                continue;
            };
            let Some(timestamp) = timestamp_to_unix(stamp) else {
                continue;
            };
            if events.len() >= MAX_EVENTS {
                break;
            }
            events.push(Event::new(
                timestamp,
                EventSource::Filesystem,
                kind,
                entry.path.clone(),
                format!(
                    "{} {} bytes{}",
                    if entry.is_dir { "directory" } else { "file" },
                    entry.size,
                    if entry.deleted { " (deleted)" } else { "" }
                ),
            ));
        }
    }
    events
}

/// Events from extracted registry artifacts.
///
/// Artifacts without a timestamp (most MRU lists) are left out: an event
/// needs a time. The artifact kind decides the event kind: execution lists
/// are executions, device and network lists are connections, document lists
/// are accesses.
pub fn from_registry_artifacts(entries: &[ArtifactEntry]) -> Vec<Event> {
    entries
        .iter()
        .filter_map(|entry| {
            let timestamp = entry.timestamp?;
            let kind = artifact_event_kind(entry.kind);
            let subject = if entry.value.is_empty() {
                entry.name.clone()
            } else {
                entry.value.clone()
            };
            Some(Event::new(
                timestamp,
                EventSource::Registry,
                kind,
                subject,
                format!("{}: {}", entry.kind.label(), entry.key),
            ))
        })
        .take(MAX_EVENTS)
        .collect()
}

/// The event kind one registry artifact family implies.
fn artifact_event_kind(kind: ArtifactKind) -> EventKind {
    match kind {
        ArtifactKind::RunMru | ArtifactKind::UserAssist | ArtifactKind::Amcache => {
            EventKind::Executed
        }
        ArtifactKind::Usb | ArtifactKind::MountedDevices | ArtifactKind::NetworkProfiles => {
            EventKind::Connected
        }
        ArtifactKind::RecentDocs | ArtifactKind::OpenSave | ArtifactKind::TypedPaths => {
            EventKind::Accessed
        }
        ArtifactKind::WordWheel => EventKind::Other,
    }
}

/// Events from Windows Event Log records.
///
/// A record without a header timestamp is skipped. Well-known security and
/// system event IDs are given a kind; anything else is [`EventKind::Other`].
pub fn from_evtx(records: &[EventRecord]) -> Vec<Event> {
    records
        .iter()
        .filter_map(|record| {
            let timestamp = i64::try_from(record.timestamp?).ok()?;
            let subject = record
                .provider
                .clone()
                .or_else(|| record.channel.clone())
                .unwrap_or_else(|| "Event".to_string());
            let mut detail = String::new();
            if let Some(id) = record.event_id {
                let _ = write!(detail, "id {id}");
            }
            for text in [record.channel.as_deref(), record.computer.as_deref()]
                .into_iter()
                .flatten()
            {
                if !detail.is_empty() {
                    detail.push_str(", ");
                }
                detail.push_str(text);
            }
            Some(Event::new(
                timestamp,
                EventSource::Evtx,
                evtx_kind(record.event_id),
                subject,
                detail,
            ))
        })
        .take(MAX_EVENTS)
        .collect()
}

fn evtx_kind(event_id: Option<u32>) -> EventKind {
    match event_id {
        // Process creation.
        Some(4688) | Some(592) => EventKind::Executed,
        // Logon, credential use and network sessions.
        Some(4624) | Some(4625) | Some(4648) | Some(4768) | Some(4769) | Some(4776)
        | Some(5140) | Some(5145) | Some(5156) => EventKind::Connected,
        // Object access.
        Some(4656) | Some(4663) => EventKind::Accessed,
        // Object or log deletion.
        Some(4658) | Some(4659) | Some(4660) | Some(1102) => EventKind::Deleted,
        // A service was installed.
        Some(7045) => EventKind::Created,
        _ => EventKind::Other,
    }
}

/// Holes in an event log, each at the time of the last record before it.
pub fn from_evtx_gaps(gaps: &[EventGap]) -> Vec<Event> {
    gaps.iter()
        .filter_map(|gap| {
            Some(Event::new(
                i64::try_from(gap.after_time?).ok()?,
                EventSource::Evtx,
                EventKind::Other,
                "event log gap",
                gap.to_string(),
            ))
        })
        .take(MAX_EVENTS)
        .collect()
}

/// The registration of a scheduled task, at the time its definition gives.
pub fn from_scheduled_task(task: &ScheduledTask) -> Vec<Event> {
    let subject = task.uri.as_deref().unwrap_or("scheduled task");
    let detail = format!("scheduled task, runs {}", task.commands().join("; "));
    task.registered_unix()
        .map(|timestamp| {
            Event::new(
                timestamp,
                EventSource::Other,
                EventKind::Created,
                subject,
                detail,
            )
        })
        .into_iter()
        .collect()
}

/// Execution events from a Prefetch file: one per recorded last run time.
pub fn from_prefetch(prefetch: &Prefetch) -> Vec<Event> {
    let subject = prefetch.executable().to_string();
    let detail = format!(
        "run count {}, version {}, hash 0x{:08x}",
        prefetch.run_count(),
        prefetch.version(),
        prefetch.prefetch_hash()
    );
    prefetch
        .last_run_times()
        .into_iter()
        .filter_map(|seconds| {
            let timestamp = i64::try_from(seconds).ok()?;
            Some(Event::new(
                timestamp,
                EventSource::Prefetch,
                EventKind::Executed,
                subject.clone(),
                detail.clone(),
            ))
        })
        .take(MAX_EVENTS)
        .collect()
}

/// Events from a shell link: the target's creation, write and access times
/// recorded in the header, with the link name as subject and the target path
/// as detail.
pub fn from_lnk(link: &ShellLink) -> Vec<Event> {
    let target = link
        .link_info
        .as_ref()
        .and_then(|info| {
            info.local_base_path_unicode
                .as_deref()
                .or(info.local_base_path.as_deref())
        })
        .or_else(|| link.relative_path())
        .unwrap_or_default();
    let detail = if target.is_empty() {
        "Shell link".to_string()
    } else {
        target.to_string()
    };
    let subject = link
        .name()
        .or_else(|| link.working_dir())
        .or_else(|| link.relative_path())
        .unwrap_or("Shell link")
        .to_string();
    let header = &link.header;
    [
        (EventKind::Created, header.creation_time),
        (EventKind::Modified, header.write_time),
        (EventKind::Accessed, header.access_time),
    ]
    .into_iter()
    .filter_map(|(kind, time)| {
        let timestamp = time.unix?;
        Some(Event::new(
            timestamp,
            EventSource::Lnk,
            kind,
            subject.clone(),
            detail.clone(),
        ))
    })
    .collect()
}

/// Events from USN journal records. A record's reason bits decide the kind;
/// deletion wins over creation, which wins over modification.
pub fn from_usn(records: &[UsnRecord]) -> Vec<Event> {
    records
        .iter()
        .map(|record| {
            let subject = if record.name.is_empty() {
                format!("MFT {}", record.mft_entry)
            } else {
                record.name.clone()
            };
            let reasons = record.reason_names();
            let detail = if reasons.is_empty() {
                format!("MFT {}", record.mft_entry)
            } else {
                format!("MFT {}: {}", record.mft_entry, reasons.join("|"))
            };
            Event::new(
                record.timestamp,
                EventSource::Usn,
                usn_kind(record.reason_bits),
                subject,
                detail,
            )
        })
        .take(MAX_EVENTS)
        .collect()
}

fn usn_kind(reason_bits: u32) -> EventKind {
    if reason_bits & REASON_FILE_DELETE != 0 {
        EventKind::Deleted
    } else if reason_bits & REASON_FILE_CREATE != 0 {
        EventKind::Created
    } else if reason_bits
        & (REASON_RENAME_OLD_NAME
            | REASON_RENAME_NEW_NAME
            | REASON_DATA_OVERWRITE
            | REASON_DATA_EXTEND
            | REASON_DATA_TRUNCATION
            | REASON_BASIC_INFO_CHANGE)
        != 0
    {
        EventKind::Modified
    } else {
        EventKind::Other
    }
}

/// Deletion events from Recycle Bin items, one per item.
pub fn from_recycle(items: &[RecycleItem]) -> Vec<Event> {
    items
        .iter()
        .map(|item| {
            let subject = if item.original_path.is_empty() {
                item.original_name().to_string()
            } else {
                item.original_path.clone()
            };
            Event::new(
                item.deleted,
                EventSource::Recycle,
                EventKind::Deleted,
                subject,
                format!(
                    "{} {} bytes, $I version {}",
                    if item.is_directory {
                        "directory"
                    } else {
                        "file"
                    },
                    item.size,
                    item.version
                ),
            )
        })
        .take(MAX_EVENTS)
        .collect()
}

/// Events from a browser profile database: history visits, downloads and
/// autofill use. Search terms carry no time and cookies only an expiry, so
/// neither makes an event.
pub fn from_browser(browser: &BrowserDb) -> Vec<Event> {
    let browser_name = browser.kind().label();
    let mut events = Vec::new();
    for entry in browser.history() {
        let Some(timestamp) = entry.last_visit else {
            continue;
        };
        events.push(Event::new(
            timestamp,
            EventSource::Browser,
            EventKind::Visited,
            entry.url,
            format!("{browser_name}: {} ({} visits)", entry.title, entry.visits),
        ));
    }
    for entry in browser.downloads() {
        let Some(timestamp) = entry.start.or(entry.end) else {
            continue;
        };
        events.push(Event::new(
            timestamp,
            EventSource::Browser,
            EventKind::Downloaded,
            if entry.target.is_empty() {
                entry.url.clone()
            } else {
                entry.target
            },
            format!("{browser_name}: from {}", entry.url),
        ));
    }
    for entry in browser.autofill() {
        let Some(timestamp) = entry.last_used else {
            continue;
        };
        events.push(Event::new(
            timestamp,
            EventSource::Browser,
            EventKind::Accessed,
            entry.name,
            format!("{browser_name}: autofill used {} times", entry.count),
        ));
    }
    events.truncate(MAX_EVENTS);
    events
}

// ---------------------------------------------------------------------------
// Calendar conversion
// ---------------------------------------------------------------------------

/// Calendar fields to Unix seconds, or `None` for an impossible date.
fn timestamp_to_unix(stamp: Timestamp) -> Option<i64> {
    if !(1..=12).contains(&stamp.month)
        || !(1..=31).contains(&stamp.day)
        || stamp.hour > 23
        || stamp.minute > 59
        || stamp.second > 60
    {
        return None;
    }
    let days = days_from_civil(
        i64::from(stamp.year),
        u32::from(stamp.month),
        u32::from(stamp.day),
    );
    let seconds_of_day = i64::from(stamp.hour) * SECONDS_PER_HOUR
        + i64::from(stamp.minute) * 60
        + i64::from(stamp.second);
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(seconds_of_day)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_prime = (i64::from(month) + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Proleptic Gregorian date from days since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

// ---------------------------------------------------------------------------
// Timeline
// ---------------------------------------------------------------------------

/// A capped, deterministically ordered collection of events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timeline {
    events: Vec<Event>,
}

impl Timeline {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one event. Returns false when the timeline is full.
    pub fn add(&mut self, event: Event) -> bool {
        if self.events.len() >= MAX_EVENTS {
            return false;
        }
        self.events.push(event);
        true
    }

    /// Add every event that fits and return how many were added.
    pub fn extend(&mut self, events: impl IntoIterator<Item = Event>) -> usize {
        let mut added = 0;
        for event in events {
            if !self.add(event) {
                break;
            }
            added += 1;
        }
        added
    }

    /// Add another timeline's events and return how many were added.
    pub fn merge(&mut self, other: &Timeline) -> usize {
        self.extend(other.events.iter().cloned())
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The events in insertion order.
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Events ordered by time, with source, kind, subject and detail as
    /// tie-breakers.
    pub fn sorted(&self) -> Vec<&Event> {
        let mut events: Vec<&Event> = self.events.iter().collect();
        events.sort_by(|a, b| compare_events(a, b));
        events
    }

    /// Events with `from <= timestamp <= to`, sorted.
    pub fn between(&self, from: i64, to: i64) -> Vec<&Event> {
        self.sorted()
            .into_iter()
            .filter(|event| from <= event.timestamp && event.timestamp <= to)
            .collect()
    }

    /// Events from one source, sorted.
    pub fn by_source(&self, source: EventSource) -> Vec<&Event> {
        self.sorted()
            .into_iter()
            .filter(|event| event.source == source)
            .collect()
    }

    /// Events of one kind, sorted.
    pub fn by_kind(&self, kind: EventKind) -> Vec<&Event> {
        self.sorted()
            .into_iter()
            .filter(|event| event.kind == kind)
            .collect()
    }

    /// A copy with one event per timestamp, source, subject and kind (the
    /// first in sorted order).
    pub fn deduplicated(&self) -> Timeline {
        let mut timeline = Timeline::new();
        let mut previous: Option<(i64, EventSource, &str, EventKind)> = None;
        for event in self.sorted() {
            let key = (
                event.timestamp,
                event.source,
                event.subject.as_str(),
                event.kind,
            );
            if previous != Some(key) {
                if !timeline.add(event.clone()) {
                    break;
                }
                previous = Some(key);
            }
        }
        timeline
    }

    /// Event counts per source, in source order.
    pub fn counts(&self) -> Vec<(EventSource, usize)> {
        let mut counts: BTreeMap<EventSource, usize> = BTreeMap::new();
        for event in &self.events {
            *counts.entry(event.source).or_insert(0) += 1;
        }
        counts.into_iter().collect()
    }

    /// Events per hour of day in UTC: 24 entries, hour 0 to 23.
    pub fn hourly_counts(&self) -> Vec<(u8, usize)> {
        let mut counts = [0usize; 24];
        for event in &self.events {
            let hour = event.timestamp.rem_euclid(SECONDS_PER_DAY) / SECONDS_PER_HOUR;
            counts[hour as usize] += 1;
        }
        counts
            .into_iter()
            .enumerate()
            .map(|(hour, count)| (hour as u8, count))
            .collect()
    }

    /// Events per calendar day in UTC, ordered by date.
    pub fn daily_counts(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<i64, usize> = BTreeMap::new();
        for event in &self.events {
            *counts
                .entry(event.timestamp.div_euclid(SECONDS_PER_DAY))
                .or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(days, count)| {
                let (year, month, day) = civil_from_days(days);
                (format!("{year:04}-{month:02}-{day:02}"), count)
            })
            .collect()
    }

    /// The sorted events as CSV with a header row. Fields containing a
    /// comma, quote or line break are quoted, quotes doubled.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("timestamp,source,kind,subject,detail\n");
        for event in self.sorted() {
            out.push_str(&event.timestamp.to_string());
            out.push(',');
            out.push_str(event.source.label());
            out.push(',');
            out.push_str(event.kind.label());
            out.push(',');
            out.push_str(&csv_field(&event.subject));
            out.push(',');
            out.push_str(&csv_field(&event.detail));
            out.push('\n');
        }
        out
    }

    /// The sorted events as plain text, preceded by source and daily counts.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Event timeline: {} events", self.len());
        let _ = writeln!(out, "Sources:");
        for (source, count) in self.counts() {
            let _ = writeln!(out, "  {:<11} {count}", source.label());
        }
        let daily = self.daily_counts();
        if !daily.is_empty() {
            let _ = writeln!(out, "Activity by day:");
            for (day, count) in daily {
                let _ = writeln!(out, "  {day}  {count}");
            }
        }
        for event in self.sorted() {
            let _ = writeln!(
                out,
                "{}  {:<11} {:<10} {}  {}",
                format_unix_time(event.timestamp),
                event.source.label(),
                event.kind.label(),
                event.subject,
                event.detail
            );
        }
        out
    }

    /// The sorted events as an HTML page with source counts and activity
    /// histograms per day and per hour. Every field is escaped.
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html>");
        let _ = writeln!(out, "<html><head><meta charset=\"utf-8\">");
        let _ = writeln!(out, "<title>Event timeline</title>");
        out.push_str(
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#222}\
             h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}\
             table{border-collapse:collapse;margin:1rem 0}\
             th,td{border:1px solid #bbb;padding:.3rem .6rem;text-align:left;vertical-align:top}\
             .histogram td{border:none;padding:.1rem .4rem}\
             .histogram .label{white-space:nowrap;font-family:ui-monospace,monospace}\
             .histogram .bar-cell{width:24rem}\
             .histogram .bar{background:#4a7;height:.9rem}\
             .histogram .count{text-align:right;font-variant-numeric:tabular-nums}\
             code{font-family:ui-monospace,monospace}thead{background:#eee}</style>\n",
        );
        let _ = writeln!(out, "</head><body>");
        let _ = writeln!(out, "<h1>Event timeline</h1>");
        let _ = writeln!(out, "<p>{} events</p>", self.len());

        let _ = writeln!(out, "<h2>Sources</h2>");
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Source</th><th>Events</th></tr></thead><tbody>"
        );
        for (source, count) in self.counts() {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{count}</td></tr>",
                escape_html(source.label())
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let daily: Vec<(String, usize)> = self.daily_counts();
        write_histogram(&mut out, "Activity by day", &daily);
        let hourly: Vec<(String, usize)> = self
            .hourly_counts()
            .into_iter()
            .map(|(hour, count)| (format!("{hour:02}:00"), count))
            .collect();
        write_histogram(&mut out, "Activity by hour", &hourly);

        let _ = writeln!(out, "<h2>Events</h2>");
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Time</th><th>Source</th><th>Kind</th>\
             <th>Subject</th><th>Detail</th></tr></thead><tbody>"
        );
        for event in self.sorted() {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                format_unix_time(event.timestamp),
                escape_html(event.source.label()),
                escape_html(event.kind.label()),
                escape_html(&event.subject),
                escape_html(&event.detail)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        let _ = writeln!(out, "</body></html>");
        out
    }
}

impl std::iter::FromIterator<Event> for Timeline {
    fn from_iter<I: IntoIterator<Item = Event>>(iter: I) -> Self {
        let mut timeline = Timeline::new();
        timeline.extend(iter);
        timeline
    }
}

fn compare_events(a: &Event, b: &Event) -> Ordering {
    a.timestamp
        .cmp(&b.timestamp)
        .then_with(|| a.source.cmp(&b.source))
        .then_with(|| a.kind.cmp(&b.kind))
        .then_with(|| a.subject.cmp(&b.subject))
        .then_with(|| a.detail.cmp(&b.detail))
}

fn csv_field(text: &str) -> String {
    if text
        .chars()
        .any(|character| matches!(character, ',' | '"' | '\n' | '\r'))
    {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

fn write_histogram(out: &mut String, title: &str, rows: &[(String, usize)]) {
    let max = rows.iter().map(|(_, count)| *count).max().unwrap_or(0);
    let _ = writeln!(out, "<h2>{}</h2>", escape_html(title));
    if max == 0 {
        let _ = writeln!(out, "<p>No activity.</p>");
        return;
    }
    let _ = writeln!(out, "<table class=\"histogram\"><tbody>");
    for (label, count) in rows {
        let width = count * 100 / max;
        let _ = writeln!(
            out,
            "<tr><td class=\"label\">{}</td>\
             <td class=\"bar-cell\"><div class=\"bar\" style=\"width:{width}%\"></div></td>\
             <td class=\"count\">{count}</td></tr>",
            escape_html(label)
        );
    }
    let _ = writeln!(out, "</tbody></table>");
}

// ---------------------------------------------------------------------------
// Correlation
// ---------------------------------------------------------------------------

/// Default seconds within which events sharing an entity are linked.
pub const DEFAULT_WINDOW_SECONDS: i64 = 300;

/// Longest accepted correlation window, in seconds.
pub const MAX_WINDOW_SECONDS: i64 = 86_400;

/// Upper bound on the events one correlation reads.
pub const MAX_CORRELATED_EVENTS: usize = 100_000;

/// Upper bound on the groups one correlation keeps.
pub const MAX_CORRELATED_GROUPS: usize = 4_096;

/// Upper bound on the anomalies one report keeps.
pub const MAX_ANOMALIES: usize = 4_096;

/// How [`correlate_with`] bounds and shapes its groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorrelationOptions {
    /// Seconds within which events sharing an entity are linked.
    pub window_seconds: i64,
    /// Events read; the rest are dropped after sorting.
    pub max_events: usize,
    /// Groups kept after ranking.
    pub max_groups: usize,
    /// Smallest group kept; values below two are raised to two.
    pub min_events: usize,
}

impl Default for CorrelationOptions {
    fn default() -> Self {
        Self {
            window_seconds: DEFAULT_WINDOW_SECONDS,
            max_events: MAX_CORRELATED_EVENTS,
            max_groups: MAX_CORRELATED_GROUPS,
            min_events: 2,
        }
    }
}

impl CorrelationOptions {
    /// The window clamped into `0..=MAX_WINDOW_SECONDS`.
    fn window(&self) -> i64 {
        self.window_seconds.clamp(0, MAX_WINDOW_SECONDS)
    }
}

/// A set of events linked by shared entities within a bounded time window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrelatedGroup {
    /// Earliest event time, Unix seconds.
    pub start: i64,
    /// Latest event time, Unix seconds.
    pub end: i64,
    /// 0-100: how much the evidence supports one activity.
    pub confidence: u16,
    /// Entities shared by at least two of the events, sorted.
    pub entities: Vec<Entity>,
    /// The contributing events, sorted.
    pub events: Vec<Event>,
}

impl CorrelatedGroup {
    /// Length of the group's time span in seconds.
    pub fn span(&self) -> i64 {
        self.end.saturating_sub(self.start)
    }

    /// Number of contributing events.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The distinct sources of the group's events, sorted.
    pub fn sources(&self) -> Vec<EventSource> {
        let mut sources: Vec<EventSource> = self.events.iter().map(|event| event.source).collect();
        sources.sort();
        sources.dedup();
        sources
    }

    /// The group as one JSON object, without a trailing newline.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::from("{\"record\":\"group\"");
        let _ = write!(
            out,
            ",\"start\":{},\"end\":{},\"confidence\":{}",
            self.start, self.end, self.confidence
        );
        out.push_str(",\"sources\":[");
        for (index, source) in self.sources().into_iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&json_string(source.label()));
        }
        out.push_str("],\"entities\":[");
        for (index, entity) in self.entities.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"kind\":{},\"value\":{}}}",
                json_string(entity.kind.token()),
                json_string(&entity.value)
            );
        }
        out.push_str("],\"events\":[");
        for (index, event) in self.events.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"timestamp\":{},\"source\":{},\"kind\":{},\"subject\":{},\"detail\":{}}}",
                event.timestamp,
                json_string(event.source.label()),
                json_string(event.kind.label()),
                json_string(&event.subject),
                json_string(&event.detail)
            );
        }
        out.push_str("]}");
        out
    }
}

/// The entities one event names, from its subject and detail.
pub fn entities_of(event: &Event) -> Vec<Entity> {
    entities_in_texts([event.subject.as_str(), event.detail.as_str()])
}

/// Correlate events with the default [`CorrelationOptions`].
pub fn correlate(events: &[Event]) -> Vec<CorrelatedGroup> {
    correlate_with(events, &CorrelationOptions::default())
}

/// Group events that share an entity and fall within the window.
///
/// Events are sorted first and then truncated to `max_events`. For every
/// entity, consecutive events no more than `window_seconds` apart are
/// linked, and the connected components with at least `min_events` events
/// become groups. Groups are ranked by start time, end time, confidence
/// (highest first), entities and events, and the first `max_groups` are
/// kept, so equal input gives equal output.
pub fn correlate_with(events: &[Event], options: &CorrelationOptions) -> Vec<CorrelatedGroup> {
    let window = options.window();
    let max_events = options.max_events.min(MAX_CORRELATED_EVENTS);
    let max_groups = options.max_groups.min(MAX_CORRELATED_GROUPS);
    let min_events = options.min_events.max(2);
    if max_events < min_events || max_groups == 0 {
        return Vec::new();
    }

    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by(|a, b| compare_events(a, b));
    sorted.truncate(max_events);

    let mut by_entity: BTreeMap<Entity, Vec<usize>> = BTreeMap::new();
    for (index, event) in sorted.iter().enumerate() {
        for entity in entities_of(event) {
            by_entity.entry(entity).or_default().push(index);
        }
    }

    let mut links = UnionFind::new(sorted.len());
    for indexes in by_entity.values() {
        let Some((&first, rest)) = indexes.split_first() else {
            continue;
        };
        let mut previous = first;
        for &index in rest {
            let elapsed = sorted[index]
                .timestamp
                .saturating_sub(sorted[previous].timestamp);
            if elapsed <= window {
                links.union(previous, index);
            }
            previous = index;
        }
    }

    let roots: Vec<usize> = (0..sorted.len()).map(|index| links.find(index)).collect();
    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (index, &root) in roots.iter().enumerate() {
        components.entry(root).or_default().push(index);
    }

    let mut shared: BTreeMap<usize, Vec<Entity>> = BTreeMap::new();
    for (entity, indexes) in &by_entity {
        let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
        for &index in indexes {
            *counts.entry(roots[index]).or_insert(0) += 1;
        }
        for (root, count) in counts {
            if count >= 2 {
                shared.entry(root).or_default().push(entity.clone());
            }
        }
    }

    let mut groups = Vec::new();
    for (root, members) in &components {
        if members.len() < min_events {
            continue;
        }
        let mut group_events: Vec<Event> =
            members.iter().map(|&index| sorted[index].clone()).collect();
        group_events.sort();
        let (Some(first), Some(last)) = (group_events.first(), group_events.last()) else {
            continue;
        };
        let entities = shared.remove(root).unwrap_or_default();
        let confidence = group_confidence(&group_events, &entities, window);
        groups.push(CorrelatedGroup {
            start: first.timestamp,
            end: last.timestamp,
            confidence,
            entities,
            events: group_events,
        });
    }
    groups.sort_by(compare_groups);
    groups.truncate(max_groups);
    groups
}

fn compare_groups(a: &CorrelatedGroup, b: &CorrelatedGroup) -> Ordering {
    a.start
        .cmp(&b.start)
        .then_with(|| a.end.cmp(&b.end))
        .then_with(|| b.confidence.cmp(&a.confidence))
        .then_with(|| a.entities.cmp(&b.entities))
        .then_with(|| a.events.cmp(&b.events))
}

/// A 0-100 confidence for one group.
///
/// Independent sources weigh most, strong shared entities next, and a tight
/// time span last:
/// - 30 for a group at all,
/// - 15 per extra source, at most 45,
/// - 10 per shared file path or device entity, at most 20,
/// - 5 for a shared user,
/// - up to 10 for the part of the window the group leaves unused.
fn group_confidence(events: &[Event], entities: &[Entity], window: i64) -> u16 {
    let mut sources: Vec<EventSource> = events.iter().map(|event| event.source).collect();
    sources.sort();
    sources.dedup();
    let mut score: u32 = 30;
    score += 15 * (sources.len().saturating_sub(1) as u32).min(3);
    let strong = entities
        .iter()
        .filter(|entity| matches!(entity.kind, EntityKind::FilePath | EntityKind::Device))
        .count()
        .min(2);
    score += 10 * strong as u32;
    if entities
        .iter()
        .any(|entity| entity.kind == EntityKind::User)
    {
        score += 5;
    }
    let span = match (events.first(), events.last()) {
        (Some(first), Some(last)) => last.timestamp.saturating_sub(first.timestamp),
        _ => 0,
    };
    if window > 0 {
        let span = span.clamp(0, window);
        score += ((window - span) as u32) * 10 / (window as u32);
    } else {
        score += 10;
    }
    score.min(100) as u16
}

/// Disjoint-set forest over event indexes, for grouping events into
/// connected components.
struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    fn find(&mut self, index: usize) -> usize {
        let mut root = index;
        while self.parent[root] != root {
            root = self.parent[root];
        }
        let mut current = index;
        while self.parent[current] != current {
            let next = self.parent[current];
            self.parent[current] = root;
            current = next;
        }
        root
    }

    fn union(&mut self, a: usize, b: usize) {
        let root_a = self.find(a);
        let root_b = self.find(b);
        if root_a == root_b {
            return;
        }
        match self.rank[root_a].cmp(&self.rank[root_b]) {
            Ordering::Less => self.parent[root_a] = root_b,
            Ordering::Greater => self.parent[root_b] = root_a,
            Ordering::Equal => {
                self.parent[root_b] = root_a;
                self.rank[root_a] = self.rank[root_a].saturating_add(1);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Anti-forensics
// ---------------------------------------------------------------------------

/// FILETIME ticks per second.
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

/// Differences of two seconds or less between $STANDARD_INFORMATION and
/// $FILE_NAME are normal write ordering, not a hint.
const TIMESTAMP_SLACK_TICKS: u64 = 2 * FILETIME_TICKS_PER_SECOND;

/// Seconds of clock skew accepted before an ordering is called impossible.
const CLOCK_SLACK_SECONDS: i64 = 60;

/// Default seconds between two sources' times before they disagree.
pub const DEFAULT_TOLERANCE_SECONDS: i64 = 3_600;

/// Anomalies kept per MFT record.
const MAX_ANOMALIES_PER_RECORD: usize = 16;

/// Times kept per file name and timestamp kind.
const MAX_TIMES_PER_NAME: usize = 16;

/// The four timestamp fields of an MFT record, in on-disk order.
const MFT_TIME_FIELDS: [(&str, usize); 4] = [
    ("created", 0),
    ("modified", 1),
    ("MFT modified", 2),
    ("accessed", 3),
];

/// The anti-forensics checks this module reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnomalyKind {
    /// A $STANDARD_INFORMATION time is earlier than the matching $FILE_NAME
    /// time: the user-writable timestamps were backdated.
    StandardInfoBeforeFileName,
    /// A timestamp has a zero sub-second part; timestomping tools often set
    /// whole seconds.
    ZeroSubsecond,
    /// $STANDARD_INFORMATION is internally inconsistent (created after
    /// modified) or uniform across all four fields.
    BackdatedMftEntry,
    /// A path was deleted and later created again.
    DeletedThenRecreated,
    /// Prefetch execution times disagree with filesystem times.
    PrefetchFilesystem,
    /// Shell link target times disagree with filesystem times.
    LnkFilesystem,
}

impl AnomalyKind {
    /// The name shown in reports.
    pub fn label(self) -> &'static str {
        match self {
            AnomalyKind::StandardInfoBeforeFileName => "$SI before $FN",
            AnomalyKind::ZeroSubsecond => "whole-second timestamp",
            AnomalyKind::BackdatedMftEntry => "backdated MFT entry",
            AnomalyKind::DeletedThenRecreated => "deleted then recreated",
            AnomalyKind::PrefetchFilesystem => "prefetch/filesystem disagreement",
            AnomalyKind::LnkFilesystem => "shell link/filesystem disagreement",
        }
    }

    /// The lowercase token used in JSON reports.
    pub fn token(self) -> &'static str {
        match self {
            AnomalyKind::StandardInfoBeforeFileName => "standard-info-before-file-name",
            AnomalyKind::ZeroSubsecond => "zero-subsecond",
            AnomalyKind::BackdatedMftEntry => "backdated-mft-entry",
            AnomalyKind::DeletedThenRecreated => "deleted-then-recreated",
            AnomalyKind::PrefetchFilesystem => "prefetch-filesystem",
            AnomalyKind::LnkFilesystem => "lnk-filesystem",
        }
    }
}

/// One anti-forensics finding.
///
/// Field order is the sort order, so equal input gives equal output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    /// The path, MFT entry or file the finding belongs to.
    pub subject: String,
    /// Byte offset of the evidence: for NTFS findings the MFT record's
    /// offset in the $MFT stream. `None` when the finding comes from
    /// correlating parsed events rather than a byte range.
    pub offset: Option<u64>,
    /// 0-100: how strongly the evidence suggests deliberate alteration.
    pub confidence: u8,
    /// What was compared and what disagreed.
    pub detail: String,
}

impl Anomaly {
    pub fn new(
        kind: AnomalyKind,
        offset: Option<u64>,
        subject: impl Into<String>,
        detail: impl Into<String>,
        confidence: u8,
    ) -> Self {
        Self {
            kind,
            subject: subject.into(),
            offset,
            confidence: confidence.min(100),
            detail: detail.into(),
        }
    }

    /// The finding as one JSON object, without a trailing newline.
    pub fn to_jsonl(&self) -> String {
        let offset = match self.offset {
            Some(offset) => offset.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"record\":\"anomaly\",\"kind\":{},\"subject\":{},\"offset\":{offset},\
             \"confidence\":{},\"detail\":{}}}",
            json_string(self.kind.token()),
            json_string(&self.subject),
            self.confidence,
            json_string(&self.detail)
        )
    }
}

/// Timestomping and backdating hints in one MFT record's timestamp sources.
///
/// `record_offset` is the record's byte offset in the $MFT stream and is
/// carried on every finding. The checks are:
/// - a $STANDARD_INFORMATION time more than two seconds earlier than the
///   matching $FILE_NAME time,
/// - whole-second $STANDARD_INFORMATION times, one finding when all of them
///   are, otherwise one per field,
/// - a creation time later than the modification time, or all four
///   $STANDARD_INFORMATION times equal, both of which one `SetFileTime` call
///   leaves behind.
pub fn mft_timestamp_anomalies(
    subject: &str,
    timestamps: &TimestampSources,
    record_offset: u64,
) -> Vec<Anomaly> {
    let mut anomalies = Vec::new();
    let standard = timestamps.standard_information;
    let name = timestamps.file_name;

    for (label, field) in MFT_TIME_FIELDS {
        let (Some(standard_time), Some(name_time)) =
            (mft_field(standard, field), mft_field(name, field))
        else {
            continue;
        };
        if standard_time.saturating_add(TIMESTAMP_SLACK_TICKS) >= name_time {
            continue;
        }
        let seconds = (name_time - standard_time) / FILETIME_TICKS_PER_SECOND;
        let confidence = if seconds >= SECONDS_PER_DAY as u64 {
            80
        } else {
            45
        };
        anomalies.push(Anomaly::new(
            AnomalyKind::StandardInfoBeforeFileName,
            Some(record_offset),
            subject,
            format!("$STANDARD_INFORMATION {label} is {seconds} s earlier than $FILE_NAME"),
            confidence,
        ));
    }

    let set_times: Vec<(&str, u64)> = MFT_TIME_FIELDS
        .iter()
        .filter_map(|(label, field)| mft_field(standard, *field).map(|ticks| (*label, ticks)))
        .collect();
    let whole_seconds: Vec<(&str, u64)> = set_times
        .iter()
        .copied()
        .filter(|(_, ticks)| ticks % FILETIME_TICKS_PER_SECOND == 0)
        .collect();
    if set_times.len() >= 2 && whole_seconds.len() == set_times.len() {
        anomalies.push(Anomaly::new(
            AnomalyKind::ZeroSubsecond,
            Some(record_offset),
            subject,
            format!(
                "all {} $STANDARD_INFORMATION times are whole seconds",
                set_times.len()
            ),
            40,
        ));
    } else {
        for (label, _) in &whole_seconds {
            anomalies.push(Anomaly::new(
                AnomalyKind::ZeroSubsecond,
                Some(record_offset),
                subject,
                format!("$STANDARD_INFORMATION {label} has a zero sub-second part"),
                10,
            ));
        }
    }

    if let (Some(created), Some(modified)) = (standard.created, standard.modified)
        && created > modified.saturating_add(TIMESTAMP_SLACK_TICKS)
    {
        let seconds = (created - modified) / FILETIME_TICKS_PER_SECOND;
        anomalies.push(Anomaly::new(
            AnomalyKind::BackdatedMftEntry,
            Some(record_offset),
            subject,
            format!("$STANDARD_INFORMATION created is {seconds} s later than modified"),
            70,
        ));
    }

    let distinct: BTreeSet<u64> = set_times.iter().map(|(_, ticks)| *ticks).collect();
    if set_times.len() == 4 && distinct.len() == 1 {
        anomalies.push(Anomaly::new(
            AnomalyKind::BackdatedMftEntry,
            Some(record_offset),
            subject,
            "$STANDARD_INFORMATION has one time for all four fields",
            50,
        ));
    }

    anomalies.truncate(MAX_ANOMALIES_PER_RECORD);
    anomalies
}

fn mft_field(times: Timestamps, field: usize) -> Option<u64> {
    let ticks = match field {
        0 => times.created,
        1 => times.modified,
        2 => times.mft_modified,
        3 => times.accessed,
        _ => None,
    }?;
    // A zero FILETIME means the field was never set.
    (ticks != 0).then_some(ticks)
}

/// Anti-forensics hints across an NTFS volume's live and deleted records.
///
/// Each finding's offset is the record's byte offset in the $MFT stream,
/// `mft_index * mft_record_size`.
pub fn detect_mft_anomalies(ntfs: &Ntfs) -> Vec<Anomaly> {
    let record_size = ntfs.volume_info().mft_record_size;
    let mut anomalies = Vec::new();
    for entry in ntfs.entries() {
        let offset = entry.mft_index.saturating_mul(record_size);
        anomalies.extend(mft_timestamp_anomalies(
            &entry.path,
            &entry.timestamp_sources,
            offset,
        ));
        if anomalies.len() >= MAX_ANOMALIES {
            break;
        }
    }
    for entry in ntfs.deleted_entries() {
        if anomalies.len() >= MAX_ANOMALIES {
            break;
        }
        let offset = entry.mft_index.saturating_mul(record_size);
        anomalies.extend(mft_timestamp_anomalies(
            &entry.path_guess,
            &entry.timestamp_sources,
            offset,
        ));
    }
    anomalies.sort();
    anomalies.dedup();
    anomalies.truncate(MAX_ANOMALIES);
    anomalies
}

/// Paths deleted and later created again, per path, from the event stream.
///
/// A path that is deleted and then created again is how an artifact is
/// replaced while keeping its name; it is also routine application behavior,
/// so the confidence only rises when the two events are close in time or come
/// from different sources.
pub fn detect_deleted_then_recreated(events: &[Event]) -> Vec<Anomaly> {
    let mut by_subject: BTreeMap<String, Vec<&Event>> = BTreeMap::new();
    for event in events {
        if !matches!(event.kind, EventKind::Deleted | EventKind::Created) {
            continue;
        }
        let subject = normalize_path(&event.subject);
        if subject.is_empty() {
            continue;
        }
        by_subject.entry(subject).or_default().push(event);
    }
    let mut anomalies = Vec::new();
    for (subject, mut list) in by_subject {
        list.sort_by(|a, b| compare_events(a, b));
        for (position, event) in list.iter().enumerate() {
            if event.kind != EventKind::Deleted {
                continue;
            }
            let Some(recreated) = list[position + 1..].iter().find(|later| {
                later.kind == EventKind::Created && later.timestamp >= event.timestamp
            }) else {
                continue;
            };
            let gap = recreated.timestamp.saturating_sub(event.timestamp);
            let mut confidence = 40;
            if gap <= CLOCK_SLACK_SECONDS {
                confidence += 25;
            } else if gap <= DEFAULT_TOLERANCE_SECONDS {
                confidence += 15;
            }
            if recreated.source != event.source {
                confidence += 10;
            }
            anomalies.push(Anomaly::new(
                AnomalyKind::DeletedThenRecreated,
                None,
                subject.clone(),
                format!(
                    "deleted ({}) at {} and created again ({}) at {} ({gap} s apart)",
                    event.source.label(),
                    format_unix_time(event.timestamp),
                    recreated.source.label(),
                    format_unix_time(recreated.timestamp)
                ),
                confidence,
            ));
            break;
        }
    }
    anomalies.truncate(MAX_ANOMALIES);
    anomalies
}

/// Prefetch execution and shell link target times that disagree with the
/// filesystem's times for the same file name.
///
/// Times within `tolerance_seconds` of each other count as agreeing. An
/// execution earlier than the file's creation is reported at high
/// confidence; other disagreements at lower confidence, since a stale shell
/// link or a copied file can explain them.
pub fn detect_source_disagreements(events: &[Event], tolerance_seconds: i64) -> Vec<Anomaly> {
    let tolerance = tolerance_seconds.max(0);
    let mut filesystem: BTreeMap<String, FsTimes> = BTreeMap::new();
    for event in events {
        if event.source != EventSource::Filesystem {
            continue;
        }
        let name = subject_name(&event.subject);
        if name.is_empty() {
            continue;
        }
        let times = filesystem.entry(name).or_default();
        match event.kind {
            EventKind::Created => push_time(&mut times.created, event.timestamp),
            EventKind::Modified => push_time(&mut times.modified, event.timestamp),
            EventKind::Accessed => push_time(&mut times.accessed, event.timestamp),
            _ => {}
        }
    }
    for times in filesystem.values_mut() {
        times.created.sort_unstable();
        times.modified.sort_unstable();
        times.accessed.sort_unstable();
    }

    let mut anomalies = Vec::new();
    for event in events {
        match event.source {
            EventSource::Prefetch if event.kind == EventKind::Executed => {
                let Some(times) = filesystem.get(&subject_name(&event.subject)) else {
                    continue;
                };
                if let Some(&created) = times.created.iter().min()
                    && event.timestamp.saturating_add(tolerance) < created
                {
                    anomalies.push(Anomaly::new(
                            AnomalyKind::PrefetchFilesystem,
                            None,
                            &event.subject,
                            format!(
                                "prefetch executed at {}, {} s before the filesystem created the file at {}",
                                format_unix_time(event.timestamp),
                                created.saturating_sub(event.timestamp),
                                format_unix_time(created)
                            ),
                            85,
                        ));
                    continue;
                }
                if !times.accessed.is_empty()
                    && !times
                        .accessed
                        .iter()
                        .any(|accessed| accessed.abs_diff(event.timestamp) <= tolerance as u64)
                {
                    let nearest = nearest_time(&times.accessed, event.timestamp);
                    anomalies.push(Anomaly::new(
                        AnomalyKind::PrefetchFilesystem,
                        None,
                        &event.subject,
                        format!(
                            "prefetch executed at {}, but the filesystem last accessed the file at {} ({} s apart)",
                            format_unix_time(event.timestamp),
                            format_unix_time(nearest),
                            nearest.abs_diff(event.timestamp)
                        ),
                        55,
                    ));
                }
            }
            EventSource::Lnk if event.kind == EventKind::Modified => {
                let Some(times) = filesystem.get(&subject_name(&event.detail)) else {
                    continue;
                };
                if times.modified.is_empty()
                    || times
                        .modified
                        .iter()
                        .any(|modified| modified.abs_diff(event.timestamp) <= tolerance as u64)
                {
                    continue;
                }
                let nearest = nearest_time(&times.modified, event.timestamp);
                anomalies.push(Anomaly::new(
                    AnomalyKind::LnkFilesystem,
                    None,
                    &event.detail,
                    format!(
                        "shell link records a write time of {}, but the filesystem has {} ({} s apart)",
                        format_unix_time(event.timestamp),
                        format_unix_time(nearest),
                        nearest.abs_diff(event.timestamp)
                    ),
                    45,
                ));
            }
            _ => {}
        }
    }
    anomalies.truncate(MAX_ANOMALIES);
    anomalies
}

/// Every anti-forensics check over an event list, sorted and capped.
pub fn detect_anomalies(events: &[Event]) -> Vec<Anomaly> {
    let mut anomalies = detect_deleted_then_recreated(events);
    anomalies.extend(detect_source_disagreements(
        events,
        DEFAULT_TOLERANCE_SECONDS,
    ));
    anomalies.sort();
    anomalies.dedup();
    anomalies.truncate(MAX_ANOMALIES);
    anomalies
}

/// Filesystem times per file name, for cross-source comparison.
#[derive(Default)]
struct FsTimes {
    created: Vec<i64>,
    modified: Vec<i64>,
    accessed: Vec<i64>,
}

fn push_time(times: &mut Vec<i64>, timestamp: i64) {
    if times.len() >= MAX_TIMES_PER_NAME || times.contains(&timestamp) {
        return;
    }
    times.push(timestamp);
}

fn nearest_time(times: &[i64], timestamp: i64) -> i64 {
    times
        .iter()
        .min_by_key(|candidate| candidate.abs_diff(timestamp))
        .copied()
        .unwrap_or(timestamp)
}

/// The last component of a normalized subject, for matching a path against a
/// bare executable name.
fn subject_name(subject: &str) -> String {
    normalize_path(subject)
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

// ---------------------------------------------------------------------------
// Correlation report
// ---------------------------------------------------------------------------

/// A deterministic correlation report: groups plus anti-forensics findings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CorrelationReport {
    pub groups: Vec<CorrelatedGroup>,
    pub anomalies: Vec<Anomaly>,
}

impl CorrelationReport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Correlate `events` and detect anomalies with the default options.
    ///
    /// Only event-derived findings are included; MFT findings from
    /// [`detect_mft_anomalies`] are added with [`Self::add_anomalies`].
    pub fn from_events(events: &[Event]) -> Self {
        Self::from_events_with(events, &CorrelationOptions::default())
    }

    /// Correlate `events` with `options` and detect anomalies.
    pub fn from_events_with(events: &[Event], options: &CorrelationOptions) -> Self {
        let mut report = Self {
            groups: correlate_with(events, options),
            anomalies: Vec::new(),
        };
        report.add_anomalies(detect_anomalies(events));
        report
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.anomalies.is_empty()
    }

    /// Add anomalies, keeping the report sorted, deduplicated and capped.
    pub fn add_anomalies(&mut self, anomalies: impl IntoIterator<Item = Anomaly>) {
        self.anomalies.extend(anomalies);
        self.anomalies.sort();
        self.anomalies.dedup();
        self.anomalies.truncate(MAX_ANOMALIES);
    }

    /// The report as plain text: groups with their events, then anomalies.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Correlation report: {} groups, {} anomalies",
            self.groups.len(),
            self.anomalies.len()
        );
        for (index, group) in self.groups.iter().enumerate() {
            let _ = writeln!(
                out,
                "Group {}: {} to {} ({} s), confidence {}, {} events",
                index + 1,
                format_unix_time(group.start),
                format_unix_time(group.end),
                group.span(),
                group.confidence,
                group.len()
            );
            let sources: Vec<&str> = group
                .sources()
                .into_iter()
                .map(|source| source.label())
                .collect();
            let _ = writeln!(out, "  Sources: {}", sources.join(", "));
            if !group.entities.is_empty() {
                let entities: Vec<String> = group.entities.iter().map(Entity::display).collect();
                let _ = writeln!(out, "  Entities: {}", entities.join("; "));
            }
            for event in &group.events {
                let _ = writeln!(
                    out,
                    "  {}  {:<11} {:<9} {}  {}",
                    format_unix_time(event.timestamp),
                    event.source.label(),
                    event.kind.label(),
                    event.subject,
                    event.detail
                );
            }
        }
        if !self.anomalies.is_empty() {
            let _ = writeln!(out, "Anomalies:");
            for anomaly in &self.anomalies {
                let offset = match anomaly.offset {
                    Some(offset) => format!(", offset {offset}"),
                    None => String::new(),
                };
                let _ = writeln!(
                    out,
                    "  [{}] {} (confidence {}{offset})",
                    anomaly.kind.label(),
                    anomaly.subject,
                    anomaly.confidence
                );
                let _ = writeln!(out, "    {}", anomaly.detail);
            }
        }
        out
    }

    /// The report as JSONL: one group or anomaly object per line.
    pub fn to_jsonl(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        for group in &self.groups {
            lines.push(group.to_jsonl());
        }
        for anomaly in &self.anomalies {
            lines.push(anomaly.to_jsonl());
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

impl Timeline {
    /// Correlate the timeline's events and detect anti-forensics hints with
    /// the default options.
    pub fn correlation_report(&self) -> CorrelationReport {
        CorrelationReport::from_events(&self.events)
    }
}

/// A JSON string literal with quotes, backslashes and control characters
/// escaped.
fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", character as u32);
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Super-timeline
// ---------------------------------------------------------------------------

/// One event of the super-timeline: the common normalized schema every source
/// is mapped into.
///
/// The field order is also the sort order - time, source, parser, artifact,
/// subject, action and finally the data map - so equal input gives equal
/// output whatever order it arrived in.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimelineEvent {
    /// Unix seconds, UTC.
    pub timestamp: i64,
    /// The parser family the event came from.
    pub source: EventSource,
    /// The parser that produced the event, such as `evtx` or `registry`.
    pub parser: String,
    /// The artifact type, such as `event-log`, `registry` or `file`.
    pub artifact: String,
    /// The object the event is about: a path, URL, user or device.
    pub subject: String,
    /// What happened.
    pub action: EventKind,
    /// Extra fields, ordered by key.
    pub data: BTreeMap<String, String>,
}

impl TimelineEvent {
    /// A bare event with the source's default parser and artifact names and
    /// an empty data map.
    pub fn new(
        timestamp: i64,
        source: EventSource,
        action: EventKind,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            timestamp,
            source,
            parser: source.token().to_string(),
            artifact: default_artifact(source).to_string(),
            subject: subject.into(),
            action,
            data: BTreeMap::new(),
        }
    }

    /// Normalize one collector [`Event`], carrying its detail line as the
    /// `detail` data field.
    pub fn from_event(event: &Event) -> Self {
        let mut normalized = Self::new(
            event.timestamp,
            event.source,
            event.kind,
            event.subject.clone(),
        );
        normalized
            .data
            .insert("detail".to_string(), event.detail.clone());
        normalized
    }

    /// Normalize one registry artifact. `None` when it carries no time, since
    /// a timeline event needs one.
    pub fn from_artifact(entry: &ArtifactEntry) -> Option<Self> {
        let timestamp = entry.timestamp?;
        let subject = if entry.value.is_empty() {
            entry.name.clone()
        } else {
            entry.value.clone()
        };
        let mut normalized = Self::new(
            timestamp,
            EventSource::Registry,
            artifact_event_kind(entry.kind),
            subject,
        );
        normalized.parser = "registry".to_string();
        normalized.artifact = entry.kind.label().to_string();
        normalized.data.insert("key".to_string(), entry.key.clone());
        normalized
            .data
            .insert("name".to_string(), entry.name.clone());
        Some(normalized)
    }

    /// Add one data field, replacing an existing one with the same key.
    pub fn with_data(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.data.insert(key.into(), value.into());
        self
    }

    /// One text line: UTC time, source, parser, artifact, action, subject and
    /// the data fields.
    pub fn to_text(&self) -> String {
        let data: Vec<String> = self
            .data
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        format!(
            "{}  {:<11} {:<16} {:<12} {:<10} {}  {}",
            format_unix_time(self.timestamp),
            self.source.label(),
            self.parser,
            self.artifact,
            self.action.label(),
            self.subject,
            data.join("; ")
        )
    }

    /// One JSON object, without a trailing newline. Data keys follow their
    /// sorted order, so the line is deterministic.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::from("{\"timestamp\":");
        let _ = write!(
            out,
            "{},\"source\":{},\"parser\":{},\"artifact\":{},\"subject\":{},\"action\":{},\"data\":{{",
            self.timestamp,
            json_string(self.source.token()),
            json_string(&self.parser),
            json_string(&self.artifact),
            json_string(&self.subject),
            json_string(self.action.token())
        );
        for (index, (key, value)) in self.data.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:{}", json_string(key), json_string(value));
        }
        out.push_str("}}");
        out
    }
}

/// The default artifact type of one source.
fn default_artifact(source: EventSource) -> &'static str {
    match source {
        EventSource::Filesystem | EventSource::Recycle => "file",
        EventSource::Registry => "registry",
        EventSource::Evtx => "event-log",
        EventSource::Prefetch => "execution",
        EventSource::Lnk => "shell-link",
        EventSource::Usn => "file-system-journal",
        EventSource::Browser => "web",
        EventSource::Thumbcache => "image",
        EventSource::Carved => "carved",
        EventSource::Linux => "linux",
        EventSource::Other => "other",
    }
}

/// Which sources a super-timeline shows, like the per-timeline toggles of an
/// analyst notebook: every source starts enabled and each can be turned off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceOverlay {
    disabled: BTreeSet<EventSource>,
}

impl SourceOverlay {
    /// Every source enabled.
    pub fn all() -> Self {
        Self {
            disabled: BTreeSet::new(),
        }
    }

    /// Every source disabled.
    pub fn none() -> Self {
        Self {
            disabled: EventSource::ALL.into_iter().collect(),
        }
    }

    /// Whether `source` is shown.
    pub fn is_enabled(&self, source: EventSource) -> bool {
        !self.disabled.contains(&source)
    }

    /// Show `source`.
    pub fn enable(&mut self, source: EventSource) {
        self.disabled.remove(&source);
    }

    /// Hide `source`.
    pub fn disable(&mut self, source: EventSource) {
        self.disabled.insert(source);
    }

    /// Flip `source`.
    pub fn toggle(&mut self, source: EventSource) {
        if !self.disabled.remove(&source) {
            self.disabled.insert(source);
        }
    }

    /// The sources currently hidden.
    pub fn disabled(&self) -> &BTreeSet<EventSource> {
        &self.disabled
    }
}

impl Default for SourceOverlay {
    fn default() -> Self {
        Self::all()
    }
}

/// A capped, normalized, deterministically ordered timeline gathered from
/// several sources.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SuperTimeline {
    events: Vec<TimelineEvent>,
}

impl SuperTimeline {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one event. Returns false when the timeline is full.
    pub fn add(&mut self, event: TimelineEvent) -> bool {
        if self.events.len() >= MAX_EVENTS {
            return false;
        }
        self.events.push(event);
        true
    }

    /// Add every event that fits and return how many were added.
    pub fn extend(&mut self, events: impl IntoIterator<Item = TimelineEvent>) -> usize {
        let mut added = 0;
        for event in events {
            if !self.add(event) {
                break;
            }
            added += 1;
        }
        added
    }

    /// Normalize every collector event.
    pub fn from_events(events: &[Event]) -> Self {
        let mut timeline = Self::new();
        timeline.extend(events.iter().map(TimelineEvent::from_event));
        timeline
    }

    /// Normalize a collector [`Timeline`].
    pub fn from_timeline(timeline: &Timeline) -> Self {
        Self::from_events(timeline.events())
    }

    /// Normalize the dated registry artifacts; entries without a time are
    /// skipped.
    pub fn from_artifacts(entries: &[ArtifactEntry]) -> Self {
        let mut timeline = Self::new();
        timeline.extend(entries.iter().filter_map(TimelineEvent::from_artifact));
        timeline
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The events in insertion order.
    pub fn events(&self) -> &[TimelineEvent] {
        &self.events
    }

    /// Every event, deterministically ordered.
    pub fn sorted(&self) -> Vec<&TimelineEvent> {
        let mut events: Vec<&TimelineEvent> = self.events.iter().collect();
        events.sort();
        events
    }

    /// The sorted events whose source `overlay` shows.
    pub fn filtered(&self, overlay: &SourceOverlay) -> Vec<&TimelineEvent> {
        self.sorted()
            .into_iter()
            .filter(|event| overlay.is_enabled(event.source))
            .collect()
    }

    /// Event counts per source over every event, in source order, whether or
    /// not `overlay` shows the source.
    pub fn counts(&self, overlay: &SourceOverlay) -> Vec<(EventSource, usize, bool)> {
        let mut counts: BTreeMap<EventSource, usize> = BTreeMap::new();
        for event in &self.events {
            *counts.entry(event.source).or_insert(0) += 1;
        }
        counts
            .into_iter()
            .map(|(source, count)| (source, count, overlay.is_enabled(source)))
            .collect()
    }

    /// The overlay-filtered timeline as plain text, preceded by per-source
    /// counts with their on/off state.
    pub fn to_text_with(&self, overlay: &SourceOverlay) -> String {
        let mut out = String::new();
        let shown = self.filtered(overlay);
        let _ = writeln!(
            out,
            "Super-timeline: {} events ({} shown)",
            self.len(),
            shown.len()
        );
        let _ = writeln!(out, "Sources:");
        for (source, count, enabled) in self.counts(overlay) {
            let _ = writeln!(
                out,
                "  [{}] {:<11} {count}",
                if enabled { "on" } else { "off" },
                source.label()
            );
        }
        for event in shown {
            let _ = writeln!(out, "{}", event.to_text());
        }
        out
    }

    /// [`Self::to_text_with`] with every source shown.
    pub fn to_text(&self) -> String {
        self.to_text_with(&SourceOverlay::default())
    }

    /// The overlay-filtered timeline as JSONL, one object per line.
    pub fn to_jsonl_with(&self, overlay: &SourceOverlay) -> String {
        let mut out = String::new();
        for event in self.filtered(overlay) {
            out.push_str(&event.to_jsonl());
            out.push('\n');
        }
        out
    }

    /// [`Self::to_jsonl_with`] with every source shown.
    pub fn to_jsonl(&self) -> String {
        self.to_jsonl_with(&SourceOverlay::default())
    }
}

// ---------------------------------------------------------------------------
// Timeline interoperability
// ---------------------------------------------------------------------------

/// Longest line an import reads, in bytes.
pub const MAX_TIMELINE_LINE: usize = 1 << 20;

/// Events one import keeps; further rows are dropped.
pub const MAX_IMPORTED_EVENTS: usize = MAX_EVENTS;

/// Why a timeline import failed, with the 1-based input line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineParseError {
    /// 1-based line of the input that failed.
    pub line: usize,
    /// What was wrong with it.
    pub message: String,
}

impl TimelineParseError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for TimelineParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TimelineParseError {}

impl TimelineEvent {
    /// The event as one Sleuth Kit bodyfile line, without a trailing newline:
    /// `MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`.
    ///
    /// A bodyfile has no source or action field, so the subject is the name,
    /// the timestamp goes into the field of its action (created: `crtime`,
    /// modified: `mtime`, accessed: `atime`, anything else: `ctime`) and the
    /// hash, inode, mode, owner and size fields are zero. A `|`, CR or LF in
    /// the subject is written as `_`, since the format cannot escape them.
    pub fn to_bodyfile(&self) -> String {
        let (atime, mtime, ctime, crtime) = match self.action {
            EventKind::Accessed => (self.timestamp, 0, 0, 0),
            EventKind::Modified => (0, self.timestamp, 0, 0),
            EventKind::Created => (0, 0, 0, self.timestamp),
            _ => (0, 0, self.timestamp, 0),
        };
        format!(
            "0|{}|0|0|0|0|0|{atime}|{mtime}|{ctime}|{crtime}",
            bodyfile_name(&self.subject)
        )
    }

    /// The event as one Timesketch-style JSON object, without a trailing
    /// newline.
    ///
    /// `datetime` is the UTC ISO 8601 time, `timestamp` the same time in Unix
    /// seconds, `timestamp_desc` names the action, `message` is the subject,
    /// `data_type` is `hexcraft:<source>` and `data` holds the event's data
    /// fields plus its source, parser, artifact, subject and action, so an
    /// import can rebuild it.
    pub fn to_timesketch_jsonl(&self) -> String {
        let mut data = self.data.clone();
        data.insert("source".to_string(), self.source.token().to_string());
        data.insert("parser".to_string(), self.parser.clone());
        data.insert("artifact".to_string(), self.artifact.clone());
        data.insert("subject".to_string(), self.subject.clone());
        data.insert("action".to_string(), self.action.token().to_string());

        let mut out = String::from("{\"datetime\":");
        let _ = write!(
            out,
            "{},\"timestamp\":{},\"timestamp_desc\":{},\"message\":{},\"data_type\":{},\"data\":{{",
            json_string(&iso8601_utc(self.timestamp)),
            self.timestamp,
            json_string(&format!("{} time", self.action.label())),
            json_string(&self.subject),
            json_string(&format!("hexcraft:{}", self.source.token()))
        );
        for (index, (key, value)) in data.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:{}", json_string(key), json_string(value));
        }
        out.push_str("}}");
        out
    }
}

impl SuperTimeline {
    /// The overlay-filtered events as Sleuth Kit bodyfile lines.
    pub fn to_bodyfile_with(&self, overlay: &SourceOverlay) -> String {
        let mut out = String::new();
        for event in self.filtered(overlay) {
            out.push_str(&event.to_bodyfile());
            out.push('\n');
        }
        out
    }

    /// [`Self::to_bodyfile_with`] with every source shown.
    pub fn to_bodyfile(&self) -> String {
        self.to_bodyfile_with(&SourceOverlay::default())
    }

    /// The overlay-filtered events as Timesketch-style JSONL.
    pub fn to_timesketch_jsonl_with(&self, overlay: &SourceOverlay) -> String {
        let mut out = String::new();
        for event in self.filtered(overlay) {
            out.push_str(&event.to_timesketch_jsonl());
            out.push('\n');
        }
        out
    }

    /// [`Self::to_timesketch_jsonl_with`] with every source shown.
    pub fn to_timesketch_jsonl(&self) -> String {
        self.to_timesketch_jsonl_with(&SourceOverlay::default())
    }

    /// Import a Sleuth Kit bodyfile, one event per non-zero time field.
    pub fn from_bodyfile(text: &str) -> Result<Self, TimelineParseError> {
        Ok(parse_bodyfile(text)?.into_iter().collect())
    }

    /// Import a Plaso or Timesketch JSON/JSONL export.
    pub fn from_plaso_json(text: &str) -> Result<Self, TimelineParseError> {
        Ok(parse_plaso_json(text)?.into_iter().collect())
    }
}

impl std::iter::FromIterator<TimelineEvent> for SuperTimeline {
    fn from_iter<I: IntoIterator<Item = TimelineEvent>>(iter: I) -> Self {
        let mut timeline = SuperTimeline::new();
        timeline.extend(iter);
        timeline
    }
}

/// Parse a Sleuth Kit bodyfile into timeline events.
///
/// Each line is `MD5|name|inode|mode|uid|gid|size|atime|mtime|ctime|crtime`;
/// one event is produced per non-zero time field, with the name as subject and
/// [`EventSource::Filesystem`] as source, since a bodyfile is a filesystem
/// timeline. An empty time field is unknown. Blank lines and `#` comments are
/// skipped, and the result stops at [`MAX_IMPORTED_EVENTS`].
///
/// A line longer than [`MAX_TIMELINE_LINE`], with fewer than 11 fields, an
/// empty name or a non-numeric time is an error naming the line.
pub fn parse_bodyfile(text: &str) -> Result<Vec<TimelineEvent>, TimelineParseError> {
    let mut events = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.len() > MAX_TIMELINE_LINE {
            return Err(TimelineParseError::new(
                number,
                format!(
                    "line is {} bytes, more than {MAX_TIMELINE_LINE}",
                    line.len()
                ),
            ));
        }
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        if fields.len() < 11 {
            return Err(TimelineParseError::new(
                number,
                format!(
                    "expected 11 pipe-separated bodyfile fields, found {}",
                    fields.len()
                ),
            ));
        }
        let name = fields[1];
        if name.is_empty() {
            return Err(TimelineParseError::new(number, "the name field is empty"));
        }
        let hash = fields[0];
        // The times are the last four fields, so a name containing a pipe
        // still leaves them in place.
        let times_start = fields.len() - 4;
        let times = [
            ("atime", fields[times_start], EventKind::Accessed),
            ("mtime", fields[times_start + 1], EventKind::Modified),
            ("ctime", fields[times_start + 2], EventKind::Other),
            ("crtime", fields[times_start + 3], EventKind::Created),
        ];
        for (label, value, action) in times {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            let timestamp: i64 = value.parse().map_err(|_| {
                TimelineParseError::new(number, format!("{label} is not a Unix time: {value:?}"))
            })?;
            if timestamp == 0 {
                continue;
            }
            if events.len() >= MAX_IMPORTED_EVENTS {
                return Ok(events);
            }
            let mut event = TimelineEvent::new(timestamp, EventSource::Filesystem, action, name);
            event.parser = "bodyfile".to_string();
            event.artifact = "file".to_string();
            event.data.insert("bodyfile".to_string(), label.to_string());
            if !hash.is_empty() && hash != "0" {
                event.data.insert("md5".to_string(), hash.to_string());
            }
            events.push(event);
        }
    }
    Ok(events)
}

/// A bodyfile name field: `|`, CR and LF become `_`.
fn bodyfile_name(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '|' | '\n' | '\r' => '_',
            character => character,
        })
        .collect()
}

/// Parse a Plaso or Timesketch JSON/JSONL export into timeline events.
///
/// The input is one JSON array document or one JSON object per line. Each row
/// maps best effort: the time is `datetime` when it parses, else `timestamp`
/// (Unix seconds, or microseconds when its magnitude is too large for
/// seconds, as Plaso writes them); the subject is `data.subject`, else
/// `message`, else `display_name`; the source is `data.source`, else derived
/// from `data_type`; the action is `data.action`, else `timestamp_desc`; and
/// `data_type` becomes the artifact type when `data.artifact` is absent.
/// Scalar `data` fields are kept in the event's data map.
///
/// Rows are capped at [`MAX_IMPORTED_EVENTS`] and lines at
/// [`MAX_TIMELINE_LINE`]; a malformed row is an error naming its line.
pub fn parse_plaso_json(text: &str) -> Result<Vec<TimelineEvent>, TimelineParseError> {
    let rows = json_rows(text)?;
    let mut events = Vec::new();
    for (value, line) in rows {
        events.push(event_from_json(&value, line)?);
        if events.len() >= MAX_IMPORTED_EVENTS {
            break;
        }
    }
    Ok(events)
}

/// One Plaso or Timesketch row as a normalized event.
fn event_from_json(value: &Json, line: usize) -> Result<TimelineEvent, TimelineParseError> {
    if !matches!(value, Json::Object(_)) {
        return Err(TimelineParseError::new(
            line,
            "a timeline row must be a JSON object",
        ));
    }
    let timestamp = json_timestamp(value).ok_or_else(|| {
        TimelineParseError::new(line, "no usable `datetime` or `timestamp` field")
    })?;

    let mut data: BTreeMap<String, String> = BTreeMap::new();
    if let Some(fields) = value.get("data").and_then(Json::as_object) {
        for (key, field) in fields {
            if let Some(text) = json_scalar(field) {
                data.insert(key.clone(), text);
            }
        }
    }

    let source = data
        .remove("source")
        .and_then(|token| source_from_token(&token))
        .or_else(|| {
            value
                .get("data_type")
                .and_then(Json::as_str)
                .and_then(source_from_data_type)
        })
        .unwrap_or(EventSource::Other);
    let subject = data
        .remove("subject")
        .or_else(|| {
            value
                .get("message")
                .and_then(Json::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            value
                .get("display_name")
                .and_then(Json::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let action = data
        .remove("action")
        .and_then(|token| action_from_token(&token))
        .or_else(|| {
            value
                .get("timestamp_desc")
                .and_then(Json::as_str)
                .and_then(action_from_desc)
        })
        .unwrap_or(EventKind::Other);

    let mut event = TimelineEvent::new(timestamp, source, action, subject);
    if let Some(parser) = data.remove("parser").or_else(|| {
        value
            .get("parser")
            .and_then(Json::as_str)
            .map(str::to_string)
    }) {
        event.parser = parser;
    }
    if let Some(artifact) = data.remove("artifact").or_else(|| {
        value
            .get("data_type")
            .and_then(Json::as_str)
            .map(str::to_string)
    }) {
        event.artifact = artifact;
    }
    event.data = data;
    Ok(event)
}

/// The time of a row: `datetime` when it parses, else `timestamp`.
fn json_timestamp(value: &Json) -> Option<i64> {
    if let Some(text) = value.get("datetime").and_then(Json::as_str)
        && let Some(seconds) = parse_iso8601(text)
    {
        return Some(seconds);
    }
    let raw = value.get("timestamp").and_then(Json::as_i64)?;
    Some(epoch_seconds(raw))
}

/// A timestamp field in Unix seconds, or microseconds when its magnitude is
/// too large to be seconds (Plaso writes microseconds).
fn epoch_seconds(value: i64) -> i64 {
    if value.unsigned_abs() >= 100_000_000_000 {
        value.div_euclid(1_000_000)
    } else {
        value
    }
}

/// Unix seconds from an ISO 8601 date-time, read as UTC unless it carries a
/// numeric offset. Fractional seconds are dropped.
pub(crate) fn parse_iso8601(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, rest) = text.split_once(['T', ' '])?;
    let mut date_fields = date.split('-');
    let year: i64 = date_fields.next()?.parse().ok()?;
    let month: u32 = date_fields.next()?.parse().ok()?;
    let day: u32 = date_fields.next()?.parse().ok()?;
    if date_fields.next().is_some() {
        return None;
    }

    let (time, zone) = split_zone(rest);
    let mut time_fields = time.split(':');
    let hour: i64 = time_fields.next()?.parse().ok()?;
    let minute: i64 = time_fields.next()?.parse().ok()?;
    let second: i64 = time_fields.next()?.split('.').next()?.parse().ok()?;
    if time_fields.next().is_some() {
        return None;
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let offset = zone_offset(zone)?;
    let days = days_from_civil(year, month, day);
    days.checked_mul(SECONDS_PER_DAY)?
        .checked_add(hour * SECONDS_PER_HOUR + minute * 60 + second)?
        .checked_sub(offset)
}

/// Split a time string into its clock part and its zone suffix.
fn split_zone(text: &str) -> (&str, &str) {
    if let Some(index) = text.find(['Z', 'z']) {
        return (&text[..index], &text[index..]);
    }
    if let Some(index) = text.find(['+', '-']) {
        return (&text[..index], &text[index..]);
    }
    (text, "")
}

/// Seconds east of UTC of a zone suffix: empty or `Z` is UTC, `+HH:MM`,
/// `-HH:MM`, `+HHMM` and `-HHMM` are numeric offsets.
fn zone_offset(zone: &str) -> Option<i64> {
    if zone.is_empty() || zone.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = &zone[1..];
    let (hours, minutes) = match rest.split_once(':') {
        Some((hours, minutes)) => (hours, minutes),
        None if rest.len() == 4 => match (rest.get(..2), rest.get(2..)) {
            (Some(hours), Some(minutes)) => (hours, minutes),
            _ => return None,
        },
        None => (rest, "0"),
    };
    let hours: i64 = hours.parse().ok()?;
    let minutes: i64 = minutes.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * SECONDS_PER_HOUR + minutes * 60))
}

/// An ISO 8601 UTC timestamp, `YYYY-MM-DDTHH:MM:SSZ`, or an empty string for
/// a year outside 0..=9999.
fn iso8601_utc(seconds: i64) -> String {
    let (year, month, day) = civil_from_days(seconds.div_euclid(SECONDS_PER_DAY));
    if !(0..=9999).contains(&year) {
        return String::new();
    }
    let rem = seconds.rem_euclid(SECONDS_PER_DAY);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / SECONDS_PER_HOUR,
        rem % SECONDS_PER_HOUR / 60,
        rem % 60
    )
}

/// The [`EventSource`] of a token, as written by [`EventSource::token`].
fn source_from_token(token: &str) -> Option<EventSource> {
    EventSource::ALL
        .into_iter()
        .find(|source| source.token() == token.trim().to_ascii_lowercase().as_str())
}

/// The [`EventKind`] of a token, as written by [`EventKind::token`].
fn action_from_token(token: &str) -> Option<EventKind> {
    [
        EventKind::Created,
        EventKind::Modified,
        EventKind::Accessed,
        EventKind::Deleted,
        EventKind::Executed,
        EventKind::Visited,
        EventKind::Downloaded,
        EventKind::Connected,
        EventKind::Other,
    ]
    .into_iter()
    .find(|action| action.token() == token.trim().to_ascii_lowercase().as_str())
}

/// A best-effort source from a Plaso or Timesketch `data_type`.
fn source_from_data_type(data_type: &str) -> Option<EventSource> {
    let lower = data_type.to_ascii_lowercase();
    if let Some(source) = lower.strip_prefix("hexcraft:").and_then(source_from_token) {
        return Some(source);
    }
    let source = if lower.starts_with("fs:")
        || lower.contains("filesystem")
        || lower.starts_with("file:")
    {
        EventSource::Filesystem
    } else if lower.contains("evtx") || lower.contains("eventlog") || lower.contains("event_log") {
        EventSource::Evtx
    } else if lower.contains("registry") || lower.contains("winreg") {
        EventSource::Registry
    } else if lower.contains("prefetch") {
        EventSource::Prefetch
    } else if lower.contains("lnk") || lower.contains("shellitem") {
        EventSource::Lnk
    } else if lower.contains("usn") {
        EventSource::Usn
    } else if lower.contains("recycle") {
        EventSource::Recycle
    } else if lower.contains("chrome")
        || lower.contains("firefox")
        || lower.contains("browser")
        || lower.contains("sqlite")
    {
        EventSource::Browser
    } else if lower.contains("thumbcache") {
        EventSource::Thumbcache
    } else {
        return None;
    };
    Some(source)
}

/// A best-effort action from a `timestamp_desc`.
fn action_from_desc(desc: &str) -> Option<EventKind> {
    let lower = desc.to_ascii_lowercase();
    let action = if lower.contains("creation") || lower.contains("created") {
        EventKind::Created
    } else if lower.contains("modification") || lower.contains("modified") {
        EventKind::Modified
    } else if lower.contains("access") {
        EventKind::Accessed
    } else if lower.contains("deletion") || lower.contains("deleted") {
        EventKind::Deleted
    } else if lower.contains("execution") || lower.contains("executed") {
        EventKind::Executed
    } else if lower.contains("visit") {
        EventKind::Visited
    } else if lower.contains("download") {
        EventKind::Downloaded
    } else if lower.contains("connection") || lower.contains("connected") {
        EventKind::Connected
    } else {
        return None;
    };
    Some(action)
}

/// A JSON string or number as text.
fn json_scalar(value: &Json) -> Option<String> {
    match value {
        Json::String(text) => Some(text.clone()),
        Json::Number(text) => Some(text.clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// A small JSON reader for timeline imports
// ---------------------------------------------------------------------------

/// One JSON value of a timeline export. Scalars the mapping does not read
/// (null, booleans) carry no payload.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Json {
    Other,
    Number(String),
    String(String),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(fields) => Some(fields),
            _ => None,
        }
    }
}

/// Deepest JSON nesting accepted, so a hostile export cannot exhaust the
/// stack.
const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            line: 1,
            depth: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(&byte) = self.bytes.get(self.pos) {
            match byte {
                b'\n' => self.line += 1,
                b' ' | b'\t' | b'\r' => {}
                _ => break,
            }
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".to_string());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b't') => self.literal("true"),
            Some(b'f') => self.literal("false"),
            Some(b'n') => self.literal("null"),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!(
                "unexpected byte {:?} at byte {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, word: &str) -> Result<Json, String> {
        if self
            .bytes
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(word.as_bytes()))
        {
            self.pos += word.len();
            Ok(Json::Other)
        } else {
            Err(format!("expected {word:?} at byte {}", self.pos))
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        self.depth += 1;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    /// Consume an array; its elements are validated but not kept, since no
    /// timeline field the mapping reads is an array.
    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        self.depth += 1;
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Other);
        }
        loop {
            self.value()?;
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Other);
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    self.expect(b'u')?;
                                    let second = self.hex4()?;
                                    0x10000
                                        + (((first as u32) - 0xD800) << 10)
                                        + ((second as u32).saturating_sub(0xDC00))
                                } else {
                                    0xFFFD
                                }
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        other => return Err(format!("bad escape {:?}", other as char)),
                    }
                }
                other if other < 0x80 => out.push(other as char),
                _ => {
                    // Re-decode the multi-byte sequence from its first byte.
                    self.pos -= 1;
                    let rest = std::str::from_utf8(self.bytes.get(self.pos..).unwrap_or_default())
                        .map_err(|_| "invalid UTF-8 in string")?;
                    let character = rest.chars().next().ok_or("unterminated string")?;
                    out.push(character);
                    self.pos += character.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.checked_add(4).ok_or("truncated \\u escape")?;
        let digits = self
            .bytes
            .get(self.pos..end)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\u escape")?;
        let value = u16::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos = end;
        Ok(value)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        let text = self.bytes.get(start..self.pos).ok_or("bad number")?;
        let text = std::str::from_utf8(text).map_err(|_| "bad number")?;
        if text.is_empty() || text == "-" {
            return Err("empty number".to_string());
        }
        Ok(Json::Number(text.to_string()))
    }
}

/// Every JSON row of `text` with its 1-based line, from one array document or
/// one object per line, capped at [`MAX_IMPORTED_EVENTS`].
fn json_rows(text: &str) -> Result<Vec<(Json, usize)>, TimelineParseError> {
    for (index, line) in text.lines().enumerate() {
        if line.len() > MAX_TIMELINE_LINE {
            return Err(TimelineParseError::new(
                index + 1,
                format!(
                    "line is {} bytes, more than {MAX_TIMELINE_LINE}",
                    line.len()
                ),
            ));
        }
    }
    let mut rows = Vec::new();
    if text.trim_start().starts_with('[') {
        let mut parser = JsonParser::new(text);
        parser.skip_whitespace();
        let line = parser.line;
        parser
            .expect(b'[')
            .map_err(|message| TimelineParseError::new(line, message))?;
        loop {
            parser.skip_whitespace();
            match parser.peek() {
                Some(b']') => {
                    parser.pos += 1;
                    break;
                }
                Some(_) => {}
                None => {
                    return Err(TimelineParseError::new(
                        parser.line,
                        "unterminated JSON array",
                    ));
                }
            }
            let line = parser.line;
            let value = parser
                .value()
                .map_err(|message| TimelineParseError::new(line, message))?;
            rows.push((value, line));
            if rows.len() >= MAX_IMPORTED_EVENTS {
                return Ok(rows);
            }
            parser.skip_whitespace();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b']') => {
                    parser.pos += 1;
                    break;
                }
                _ => {
                    return Err(TimelineParseError::new(parser.line, "expected ',' or ']'"));
                }
            }
        }
        parser.skip_whitespace();
        if parser.pos != parser.bytes.len() {
            return Err(TimelineParseError::new(
                parser.line,
                "trailing data after the JSON array",
            ));
        }
    } else {
        for (index, line) in text.lines().enumerate() {
            let number = index + 1;
            if line.trim().is_empty() {
                continue;
            }
            let mut parser = JsonParser::new(line);
            let value = parser
                .value()
                .map_err(|message| TimelineParseError::new(number, message))?;
            parser.skip_whitespace();
            if parser.pos != parser.bytes.len() {
                return Err(TimelineParseError::new(number, "trailing data"));
            }
            rows.push((value, number));
            if rows.len() >= MAX_IMPORTED_EVENTS {
                break;
            }
        }
    }
    Ok(rows)
}

// ---------------------------------------------------------------------------
// Linux artifacts
// ---------------------------------------------------------------------------

/// Largest Linux artifact file read, in bytes.
pub const MAX_LINUX_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Longest Linux artifact line parsed; longer lines are skipped.
pub const MAX_LINUX_LINE_BYTES: usize = 64 * 1024;
/// Lines parsed from one Linux artifact file.
pub const MAX_LINUX_LINES: usize = 100_000;
/// Events one Linux report keeps.
pub const MAX_LINUX_EVENTS: usize = 100_000;
/// Warnings one Linux report keeps.
pub const MAX_LINUX_WARNINGS: usize = 1024;
/// Arguments read from one auditd EXECVE record.
const MAX_AUDIT_ARGS: usize = 256;

/// The Linux artifact families the collectors read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinuxCollector {
    /// `/var/log/auth.log` or `/var/log/secure`: ssh, sudo and su activity.
    AuthLog,
    /// auditd logs: EXECVE and authentication records.
    Auditd,
    /// bash and zsh history files.
    ShellHistory,
    /// crontabs, `/etc/cron.d` and `/var/spool/cron/crontabs`.
    Cron,
    /// systemd units and their enablement links.
    Systemd,
    /// Docker overlay2 layers and containers storage metadata.
    Container,
}

impl LinuxCollector {
    /// Every collector, in report order.
    pub const ALL: [LinuxCollector; 6] = [
        LinuxCollector::AuthLog,
        LinuxCollector::Auditd,
        LinuxCollector::ShellHistory,
        LinuxCollector::Cron,
        LinuxCollector::Systemd,
        LinuxCollector::Container,
    ];

    /// The name shown in reports.
    pub fn label(self) -> &'static str {
        match self {
            LinuxCollector::AuthLog => "auth log",
            LinuxCollector::Auditd => "auditd",
            LinuxCollector::ShellHistory => "shell history",
            LinuxCollector::Cron => "cron",
            LinuxCollector::Systemd => "systemd",
            LinuxCollector::Container => "container",
        }
    }

    /// The parser name written on this collector's events, and its token in
    /// JSON.
    pub fn token(self) -> &'static str {
        match self {
            LinuxCollector::AuthLog => "auth-log",
            LinuxCollector::Auditd => "auditd",
            LinuxCollector::ShellHistory => "shell-history",
            LinuxCollector::Cron => "cron",
            LinuxCollector::Systemd => "systemd",
            LinuxCollector::Container => "container",
        }
    }

    /// The artifact type written on this collector's events.
    pub fn artifact(self) -> &'static str {
        match self {
            LinuxCollector::AuthLog => "log",
            LinuxCollector::Auditd => "audit",
            LinuxCollector::ShellHistory => "shell-history",
            LinuxCollector::Cron => "cron",
            LinuxCollector::Systemd => "systemd",
            LinuxCollector::Container => "container",
        }
    }
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// The collector that reads `path`, from its file name and components.
pub fn linux_collector_for_path(path: &Path) -> Option<LinuxCollector> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let lower = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    if name == "auth.log"
        || name.starts_with("auth.log.")
        || name == "secure"
        || name.starts_with("secure.")
    {
        return Some(LinuxCollector::AuthLog);
    }
    if name.starts_with("audit.log") || name == "auditd.log" || lower.contains("/audit/") {
        return Some(LinuxCollector::Auditd);
    }
    if name.ends_with("bash_history") || name.ends_with("zsh_history") {
        return Some(LinuxCollector::ShellHistory);
    }
    if name == "crontab"
        || name == "anacrontab"
        || lower.contains("/cron.d/")
        || lower.contains("/crontabs/")
    {
        return Some(LinuxCollector::Cron);
    }
    if name.ends_with(".service")
        || name.ends_with(".timer")
        || name.ends_with(".socket")
        || lower.contains(".wants/")
        || lower.contains(".requires/")
        || lower.contains("/systemd/")
    {
        return Some(LinuxCollector::Systemd);
    }
    if lower.contains("/overlay2/")
        || lower.contains("/var/lib/docker/")
        || lower.contains("/var/lib/containers/")
    {
        return Some(LinuxCollector::Container);
    }
    None
}

/// What a Linux artifact collection found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinuxReport {
    /// Readable input files.
    pub files: usize,
    /// Events, deterministically ordered.
    pub events: Vec<TimelineEvent>,
    /// Warnings for unreadable inputs and skipped files, in input order.
    pub warnings: Vec<String>,
}

impl LinuxReport {
    /// Events per collector, in [`LinuxCollector::ALL`] order.
    pub fn counts(&self) -> Vec<(LinuxCollector, usize)> {
        LinuxCollector::ALL
            .into_iter()
            .map(|collector| (collector, self.count(collector)))
            .collect()
    }

    /// Events of one collector.
    pub fn count(&self, collector: LinuxCollector) -> usize {
        self.events
            .iter()
            .filter(|event| event.parser == collector.token())
            .count()
    }

    /// A text summary: file and event counts, per-collector counts, warnings
    /// and the events.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Linux artifact report: {} files, {} events",
            self.files,
            self.events.len()
        );
        for (collector, count) in self.counts() {
            let _ = writeln!(out, "  {:<14} {count}", collector.label());
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "Warnings ({}):", self.warnings.len());
            for warning in &self.warnings {
                let _ = writeln!(out, "  {warning}");
            }
        }
        if !self.events.is_empty() {
            let _ = writeln!(out, "Events:");
            for event in &self.events {
                let _ = writeln!(out, "{}", event.to_text());
            }
        }
        out
    }

    /// A JSONL summary: one summary object, then the warnings and the events.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::from("{\"record\":\"summary\"");
        let _ = write!(
            out,
            ",\"files\":{},\"events\":{}",
            self.files,
            self.events.len()
        );
        out.push_str(",\"counts\":{");
        for (index, (collector, count)) in self.counts().into_iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:{count}", json_string(collector.token()));
        }
        out.push_str("}}\n");
        for warning in &self.warnings {
            let _ = writeln!(
                out,
                "{{\"record\":\"warning\",\"message\":{}}}",
                json_string(warning)
            );
        }
        for event in &self.events {
            out.push_str(&event.to_jsonl());
            out.push('\n');
        }
        out
    }

    fn warn(&mut self, message: String) {
        if self.warnings.len() < MAX_LINUX_WARNINGS {
            self.warnings.push(message);
        }
    }

    fn push(&mut self, event: TimelineEvent) {
        if self.events.len() < MAX_LINUX_EVENTS {
            self.events.push(event);
        }
    }

    fn full(&self) -> bool {
        self.events.len() >= MAX_LINUX_EVENTS
    }
}

/// Read every recognized Linux artifact in `paths` into one report.
///
/// A path is classified by [`linux_collector_for_path`]; unknown paths are
/// ignored. Files are read up to [`MAX_LINUX_FILE_BYTES`], lines up to
/// [`MAX_LINUX_LINES`] and [`MAX_LINUX_LINE_BYTES`], and events up to
/// [`MAX_LINUX_EVENTS`]. An unreadable path becomes a warning, never an error.
pub fn linux_artifact_report(paths: &[PathBuf]) -> LinuxReport {
    let mut report = LinuxReport::default();
    for path in paths {
        if report.full() {
            break;
        }
        let Some(collector) = linux_collector_for_path(path) else {
            continue;
        };
        if collector == LinuxCollector::Systemd && is_unit_enablement(path) {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    report.files += 1;
                    collect_systemd_link(&mut report, path, &metadata);
                }
                Err(error) => report.warn(format!("{}: {error}", path.display())),
            }
            continue;
        }
        if collector == LinuxCollector::Container {
            match std::fs::metadata(path) {
                Ok(metadata) => {
                    report.files += 1;
                    collect_container(&mut report, path, metadata_modified(&metadata));
                }
                Err(error) => report.warn(format!("{}: {error}", path.display())),
            }
            continue;
        }
        match read_linux_file(path) {
            Ok((bytes, modified)) => {
                report.files += 1;
                let text = String::from_utf8_lossy(&bytes);
                collect_linux_text(&mut report, collector, path, &text, modified);
            }
            Err(error) => report.warn(format!("{}: {error}", path.display())),
        }
    }
    report.events.sort();
    report.events.dedup();
    report
}

/// Read at most [`MAX_LINUX_FILE_BYTES`] of one file and its modification
/// time in Unix seconds.
fn read_linux_file(path: &Path) -> std::io::Result<(Vec<u8>, Option<i64>)> {
    let file = std::fs::File::open(path)?;
    let modified = metadata_modified(&file.metadata()?);
    let mut bytes = Vec::new();
    file.take(MAX_LINUX_FILE_BYTES as u64)
        .read_to_end(&mut bytes)?;
    Ok((bytes, modified))
}

/// A file's modification time in Unix seconds.
fn metadata_modified(metadata: &std::fs::Metadata) -> Option<i64> {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
}

fn collect_linux_text(
    report: &mut LinuxReport,
    collector: LinuxCollector,
    path: &Path,
    text: &str,
    modified: Option<i64>,
) {
    match collector {
        LinuxCollector::AuthLog => collect_auth_log(report, path, text, modified),
        LinuxCollector::Auditd => collect_auditd(report, path, text),
        LinuxCollector::ShellHistory => collect_history(report, path, text),
        LinuxCollector::Cron => collect_cron(report, path, text, modified),
        LinuxCollector::Systemd => collect_systemd_unit(report, path, text, modified),
        LinuxCollector::Container => collect_container(report, path, modified),
    }
}

/// Lines of an artifact, capped by count and by length.
fn linux_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .take(MAX_LINUX_LINES)
        .filter(|line| line.len() <= MAX_LINUX_LINE_BYTES)
}

fn linux_event(
    collector: LinuxCollector,
    timestamp: i64,
    action: EventKind,
    subject: impl Into<String>,
    path: &Path,
) -> TimelineEvent {
    let mut event = TimelineEvent::new(timestamp, EventSource::Linux, action, subject);
    event.parser = collector.token().to_string();
    event.artifact = collector.artifact().to_string();
    event
        .data
        .insert("file".to_string(), path.to_string_lossy().to_string());
    event
}

/// The UTC year of a Unix time, for log lines that carry no year.
fn utc_year(seconds: i64) -> Option<i64> {
    let (year, _, _) = civil_from_days(seconds.div_euclid(SECONDS_PER_DAY));
    (0..=9999).contains(&year).then_some(year)
}

// ---------------------------------------------------------------------------
// auth.log / secure
// ---------------------------------------------------------------------------

fn collect_auth_log(report: &mut LinuxReport, path: &Path, text: &str, modified: Option<i64>) {
    let year = modified.and_then(utc_year);
    for line in linux_lines(text) {
        let Some((timestamp, rest)) = auth_timestamp(line, year, modified) else {
            continue;
        };
        if let Some(event) = auth_event(timestamp, rest, path) {
            report.push(event);
        }
    }
}

/// The time and the rest of a syslog line: either an ISO 8601 prefix or the
/// classic `Mmm dd HH:MM:SS`, whose year comes from `year` or the file time.
fn auth_timestamp(line: &str, year: Option<i64>, modified: Option<i64>) -> Option<(i64, &str)> {
    if let Some((token, rest)) = line.split_once(' ') {
        if let Some(seconds) = parse_iso8601(token) {
            return Some((seconds, rest));
        }
    }
    let month_text = line.get(..3)?;
    let month = MONTHS
        .iter()
        .position(|month| month.eq_ignore_ascii_case(month_text))? as u32
        + 1;
    let day: u32 = line.get(4..6)?.trim().parse().ok()?;
    let hour: i64 = line.get(7..9)?.parse().ok()?;
    let minute: i64 = line.get(10..12)?.parse().ok()?;
    let second: i64 = line.get(13..15)?.parse().ok()?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut year = year.or_else(|| modified.and_then(utc_year))?;
    let seconds_of_day = hour * SECONDS_PER_HOUR + minute * 60 + second;
    let mut timestamp = days_from_civil(year, month, day)
        .checked_mul(SECONDS_PER_DAY)?
        .checked_add(seconds_of_day)?;
    if let Some(modified) = modified {
        // A December line in a January file belongs to the year before.
        if timestamp > modified.saturating_add(SECONDS_PER_DAY) {
            year -= 1;
            timestamp = days_from_civil(year, month, day)
                .checked_mul(SECONDS_PER_DAY)?
                .checked_add(seconds_of_day)?;
        }
    }
    Some((timestamp, line.get(16..).unwrap_or("").trim_start()))
}

fn auth_event(timestamp: i64, rest: &str, path: &Path) -> Option<TimelineEvent> {
    let lower = rest.to_ascii_lowercase();
    let service = rest.split(['[', ':', ' ']).next().unwrap_or("").to_string();
    let mut event = linux_event(
        LinuxCollector::AuthLog,
        timestamp,
        EventKind::Other,
        "",
        path,
    );
    if !service.is_empty() {
        event.data.insert("service".to_string(), service);
    }

    if lower.contains("accepted ") {
        let user = token_after(rest, "for ").unwrap_or_default();
        event.action = EventKind::Connected;
        event.subject = user.clone();
        event.data.insert("user".to_string(), user);
        if let Some(address) = token_after(rest, "from ") {
            event.data.insert("address".to_string(), address);
        }
        if let Some(port) = token_after(rest, "port ") {
            event.data.insert("port".to_string(), port);
        }
        event
            .data
            .insert("result".to_string(), "success".to_string());
    } else if lower.contains("failed ")
        || lower.contains("failure")
        || lower.contains("invalid user")
    {
        let user = token_after(rest, "for invalid user ")
            .or_else(|| token_after(rest, "for "))
            .or_else(|| token_after(rest, "user="))
            .unwrap_or_default();
        event.artifact = "login-failure".to_string();
        event.subject = if user.is_empty() {
            "authentication failure".to_string()
        } else {
            user.clone()
        };
        event.data.insert("user".to_string(), user);
        if let Some(address) = token_after(rest, "from ").or_else(|| token_after(rest, "rhost=")) {
            event.data.insert("address".to_string(), address);
        }
        event
            .data
            .insert("result".to_string(), "failure".to_string());
    } else if lower.contains("sudo:") && lower.contains("command=") {
        let command = rest_after(rest, "command=").unwrap_or_default();
        let user = token_after(rest, "user=").unwrap_or_default();
        event.action = EventKind::Executed;
        event.subject = command.clone();
        event.data.insert("command".to_string(), command);
        event.data.insert("user".to_string(), user);
        if let Some(tty) = token_after(rest, "tty=") {
            event.data.insert("tty".to_string(), tty);
        }
    } else if lower.contains("session opened") {
        let user = token_after(rest, "for user ").unwrap_or_default();
        event.action = EventKind::Connected;
        event.subject = user.clone();
        event.data.insert("user".to_string(), user);
    } else {
        return None;
    }
    if event.subject.is_empty() {
        event.subject = "auth".to_string();
    }
    Some(event)
}

/// The first whitespace-delimited token after `marker`, matched
/// case-insensitively.
fn token_after(text: &str, marker: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower
        .find(&marker.to_ascii_lowercase())?
        .checked_add(marker.len())?;
    let token = text.get(start..)?.split_whitespace().next()?;
    Some(token.trim_end_matches([',', ';', '\'', '"']).to_string())
}

/// Everything after `marker`, trimmed, matched case-insensitively.
fn rest_after(text: &str, marker: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower
        .find(&marker.to_ascii_lowercase())?
        .checked_add(marker.len())?;
    let rest = text.get(start..)?.trim();
    (!rest.is_empty()).then(|| rest.to_string())
}

// ---------------------------------------------------------------------------
// auditd
// ---------------------------------------------------------------------------

fn collect_auditd(report: &mut LinuxReport, path: &Path, text: &str) {
    for line in linux_lines(text) {
        let Some(timestamp) = audit_timestamp(line) else {
            continue;
        };
        if line.contains("type=EXECVE") {
            if let Some(event) = audit_execve(timestamp, line, path) {
                report.push(event);
            }
        } else if line.contains("type=USER_AUTH") || line.contains("type=USER_LOGIN") {
            if let Some(event) = audit_user_auth(timestamp, line, path) {
                report.push(event);
            }
        }
    }
}

/// The seconds of `msg=audit(<seconds>.<millis>:<serial>)`.
fn audit_timestamp(line: &str) -> Option<i64> {
    let start = line.find("audit(")?.checked_add("audit(".len())?;
    let rest = line.get(start..)?;
    rest.split(['.', ':']).next()?.parse().ok()
}

/// The serial number of `audit(<seconds>.<millis>:<serial>)`.
fn audit_serial(line: &str) -> Option<String> {
    let start = line.find("audit(")?.checked_add("audit(".len())?;
    let after = line.get(start..)?.split_once(':')?.1;
    let serial: String = after.chars().take_while(char::is_ascii_digit).collect();
    (!serial.is_empty()).then_some(serial)
}

fn audit_execve(timestamp: i64, line: &str, path: &Path) -> Option<TimelineEvent> {
    let argv = audit_args(line);
    if argv.is_empty() {
        return None;
    }
    let command = argv.join(" ");
    let mut event = linux_event(
        LinuxCollector::Auditd,
        timestamp,
        EventKind::Executed,
        command.clone(),
        path,
    );
    event.artifact = "execve".to_string();
    event.data.insert("command".to_string(), command);
    if let Some(argc) = token_after(line, "argc=") {
        event.data.insert("argc".to_string(), argc);
    }
    if let Some(serial) = audit_serial(line) {
        event.data.insert("serial".to_string(), serial);
    }
    Some(event)
}

fn audit_user_auth(timestamp: i64, line: &str, path: &Path) -> Option<TimelineEvent> {
    let account = audit_named(line, "acct").or_else(|| audit_named(line, "user"));
    let exe = audit_named(line, "exe");
    let result = token_after(line, "res=").unwrap_or_default();
    let success = result == "success";
    let subject = account
        .clone()
        .or_else(|| exe.clone())
        .unwrap_or_else(|| "audit".to_string());
    let mut event = linux_event(
        LinuxCollector::Auditd,
        timestamp,
        if success {
            EventKind::Connected
        } else {
            EventKind::Other
        },
        subject,
        path,
    );
    event.artifact = "user-auth".to_string();
    if let Some(account) = account {
        event.data.insert("user".to_string(), account);
    }
    if let Some(exe) = exe {
        event.data.insert("exe".to_string(), exe);
    }
    if let Some(address) = token_after(line, "addr=").or_else(|| token_after(line, "hostname=")) {
        event.data.insert("address".to_string(), address);
    }
    if !result.is_empty() {
        event.data.insert("result".to_string(), result);
    }
    if let Some(serial) = audit_serial(line) {
        event.data.insert("serial".to_string(), serial);
    }
    Some(event)
}

/// A named audit field, quoted or bare.
fn audit_named(line: &str, name: &str) -> Option<String> {
    let marker = format!("{name}=");
    let lower = line.to_ascii_lowercase();
    let start = lower.find(&marker)?.checked_add(marker.len())?;
    audit_field(line, start).map(|(value, _)| value)
}

/// The `aN="..."` arguments of an EXECVE record in index order.
fn audit_args(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut args: BTreeMap<u32, String> = BTreeMap::new();
    let mut index = 0;
    while index < bytes.len() && args.len() < MAX_AUDIT_ARGS {
        if bytes[index] == b'a' {
            let mut end = index + 1;
            while bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            if end > index + 1 && bytes.get(end) == Some(&b'=') {
                let number = line
                    .get(index + 1..end)
                    .and_then(|digits| digits.parse::<u32>().ok());
                if let Some(number) = number
                    && let Some((value, next)) = audit_field(line, end + 1)
                {
                    args.insert(number, value);
                    index = next;
                    continue;
                }
            }
        }
        index += 1;
    }
    args.into_values().collect()
}

/// One audit value at `start`: a quoted string with `\` escapes, or a bare
/// token. Returns the value and the position after it.
fn audit_field(line: &str, start: usize) -> Option<(String, usize)> {
    let bytes = line.as_bytes();
    match bytes.get(start) {
        Some(b'"') => {
            let mut value = String::new();
            let mut index = start + 1;
            while let Some(&byte) = bytes.get(index) {
                match byte {
                    b'"' => return Some((value, index + 1)),
                    b'\\' => {
                        let escaped = *bytes.get(index + 1)?;
                        value.push(escaped as char);
                        index += 2;
                    }
                    _ => {
                        let rest = line.get(index..)?;
                        let character = rest.chars().next()?;
                        value.push(character);
                        index += character.len_utf8();
                    }
                }
            }
            None
        }
        Some(_) => {
            let token = line.get(start..)?.split_whitespace().next()?;
            Some((token.to_string(), start + token.len()))
        }
        None => None,
    }
}

// ---------------------------------------------------------------------------
// Shell history
// ---------------------------------------------------------------------------

/// bash `#<epoch>` stamps and zsh `: <epoch>:<duration>;<command>` lines.
/// Commands without a timestamp produce no event.
fn collect_history(report: &mut LinuxReport, path: &Path, text: &str) {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let zsh = name.contains("zsh");
    let mut stamp: Option<i64> = None;
    for line in linux_lines(text) {
        if zsh {
            let Some(rest) = line.strip_prefix(": ") else {
                continue;
            };
            let Some((header, command)) = rest.split_once(';') else {
                continue;
            };
            let mut fields = header.split(':');
            let Some(seconds) = fields.next().and_then(|field| field.trim().parse().ok()) else {
                continue;
            };
            if command.trim().is_empty() {
                continue;
            }
            let mut event = linux_event(
                LinuxCollector::ShellHistory,
                seconds,
                EventKind::Executed,
                command.trim(),
                path,
            );
            event.data.insert("shell".to_string(), "zsh".to_string());
            if let Some(duration) = fields
                .next()
                .and_then(|field| field.trim().parse::<i64>().ok())
            {
                event
                    .data
                    .insert("duration".to_string(), duration.to_string());
            }
            report.push(event);
            continue;
        }
        if let Some(digits) = line.strip_prefix('#') {
            if let Ok(seconds) = digits.trim().parse::<i64>() {
                stamp = Some(seconds);
            }
            continue;
        }
        let command = line.trim();
        if command.is_empty() {
            continue;
        }
        let Some(seconds) = stamp else {
            continue;
        };
        let mut event = linux_event(
            LinuxCollector::ShellHistory,
            seconds,
            EventKind::Executed,
            command,
            path,
        );
        event.data.insert("shell".to_string(), "bash".to_string());
        report.push(event);
    }
}

// ---------------------------------------------------------------------------
// cron
// ---------------------------------------------------------------------------

/// Crontab lines. A crontab line carries no time of its own, so the file's
/// modification time is the event time and the action is [`EventKind::Other`];
/// the schedule, command and user go into the data map.
fn collect_cron(report: &mut LinuxReport, path: &Path, text: &str, modified: Option<i64>) {
    let Some(timestamp) = modified else {
        return;
    };
    let lower = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    let user_crontab = lower.contains("/crontabs/");
    let file_user = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string());
    for line in linux_lines(text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or("");
        if first.contains('=') {
            continue;
        }
        let (schedule, command) = if let Some(rest) = line.strip_prefix('@') {
            let mut fields = rest.split_whitespace();
            let macro_name = fields.next().unwrap_or("");
            if macro_name.is_empty() {
                continue;
            }
            (
                format!("@{macro_name}"),
                fields.collect::<Vec<_>>().join(" "),
            )
        } else {
            let mut fields = line.split_whitespace();
            let schedule: Vec<&str> = fields.by_ref().take(5).collect();
            if schedule.len() < 5 {
                continue;
            }
            (schedule.join(" "), fields.collect::<Vec<_>>().join(" "))
        };
        if command.is_empty() {
            continue;
        }
        let (user, command) = if user_crontab {
            (file_user.clone(), command)
        } else {
            let mut fields = command.splitn(2, char::is_whitespace);
            let user = fields.next().unwrap_or("").to_string();
            let command = fields.next().unwrap_or("").trim().to_string();
            if command.is_empty() {
                (None, user)
            } else {
                (Some(user), command)
            }
        };
        let mut event = linux_event(
            LinuxCollector::Cron,
            timestamp,
            EventKind::Other,
            command.clone(),
            path,
        );
        event.data.insert("schedule".to_string(), schedule);
        event.data.insert("command".to_string(), command);
        if let Some(user) = user {
            event.data.insert("user".to_string(), user);
        }
        report.push(event);
    }
}

// ---------------------------------------------------------------------------
// systemd
// ---------------------------------------------------------------------------

/// Whether a path is a `.wants` or `.requires` enablement entry rather than a
/// unit file.
fn is_unit_enablement(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains(".wants/") || lower.contains(".requires/")
}

/// One enablement entry: a unit linked into a target's `.wants` or
/// `.requires`, whose own time is the event time.
fn collect_systemd_link(report: &mut LinuxReport, path: &Path, metadata: &std::fs::Metadata) {
    let Some(timestamp) = metadata_modified(metadata) else {
        return;
    };
    let unit = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    if unit.is_empty() {
        return;
    }
    let enabled_by = path
        .parent()
        .and_then(|parent| parent.file_name())
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut event = linux_event(
        LinuxCollector::Systemd,
        timestamp,
        EventKind::Other,
        unit,
        path,
    );
    event.artifact = "systemd-enabled".to_string();
    event.data.insert("enabled_by".to_string(), enabled_by);
    report.push(event);
}

/// One unit file: `ExecStart=` lines become execution events at the file's
/// modification time, tagged with the unit name and its description.
fn collect_systemd_unit(report: &mut LinuxReport, path: &Path, text: &str, modified: Option<i64>) {
    let Some(timestamp) = modified else {
        return;
    };
    let unit = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let description = text
        .lines()
        .take(MAX_LINUX_LINES)
        .find_map(|line| line.trim().strip_prefix("Description="))
        .map(str::trim)
        .filter(|description| !description.is_empty())
        .map(str::to_string);
    let mut section = String::new();
    for line in linux_lines(text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            section = name.to_ascii_lowercase();
            continue;
        }
        if section != "service" {
            continue;
        }
        let Some(value) = line.strip_prefix("ExecStart=") else {
            continue;
        };
        let command = value.trim().trim_start_matches(['-', '@', '+', '!', ':']);
        if command.is_empty() {
            continue;
        }
        let mut event = linux_event(
            LinuxCollector::Systemd,
            timestamp,
            EventKind::Executed,
            command,
            path,
        );
        event.artifact = "systemd-unit".to_string();
        event.data.insert("unit".to_string(), unit.clone());
        if let Some(description) = &description {
            event
                .data
                .insert("description".to_string(), description.clone());
        }
        report.push(event);
    }
}

// ---------------------------------------------------------------------------
// Containers
// ---------------------------------------------------------------------------

/// One container layer or metadata file, dated by its modification time.
fn collect_container(report: &mut LinuxReport, path: &Path, modified: Option<i64>) {
    let Some(timestamp) = modified else {
        return;
    };
    let text = path.to_string_lossy().replace('\\', "/");
    let lower = text.to_ascii_lowercase();
    if let Some(start) = lower.find("/overlay2/") {
        let after = text.get(start + "/overlay2/".len()..).unwrap_or("");
        let layer = after.split('/').next().unwrap_or("").to_string();
        let after_lower = after.to_ascii_lowercase();
        let (artifact, subject) = match after_lower.find("/upper/") {
            Some(index) => (
                "container-layer-file",
                after.get(index + "/upper/".len()..).unwrap_or(after),
            ),
            None => ("container-layer", after),
        };
        let mut event = linux_event(
            LinuxCollector::Container,
            timestamp,
            EventKind::Modified,
            subject,
            path,
        );
        event.artifact = artifact.to_string();
        event.data.insert("layer".to_string(), layer);
        event
            .data
            .insert("runtime".to_string(), "docker".to_string());
        report.push(event);
    } else if let Some(start) = lower.find("/var/lib/containers/") {
        let after = text
            .get(start + "/var/lib/containers/".len()..)
            .unwrap_or("");
        let mut event = linux_event(
            LinuxCollector::Container,
            timestamp,
            EventKind::Modified,
            after,
            path,
        );
        event.artifact = "container-metadata".to_string();
        event
            .data
            .insert("runtime".to_string(), "containers".to_string());
        report.push(event);
    }
}
