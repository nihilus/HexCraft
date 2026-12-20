//! Registry reports on top of [`RegistryHive`].
//!
//! [`RegistryReport`] is the flat report: a hive parses into a tree, and the
//! report walks it into one row per value (and, with
//! [`ReportOptions::include_keys`], one row per key). Rows carry the key
//! path, value name, type, a decoded value, the data size and the key's
//! last-written FILETIME, and can be filtered and rendered as text, CSV or
//! HTML.
//!
//! [`ArtifactReport`] is the automated report: it searches one or more hives
//! for the well-known forensic keys (computer name, OS version and install
//! time, time zone, last shutdown, network interfaces, USB storage, mounted
//! devices, user accounts, run keys, services and recently used files) and
//! keeps one [`ArtifactItem`] per finding, each with its source hive, key and
//! value. It renders as text or JSONL.
//!
//! # Slack
//!
//! A registry cell's size field describes the space allocated to it, which can
//! be larger than the value stored in it. The public registry model
//! ([`crate::registry::Value`]) exposes only the decoded data, not the cell
//! header or its allocation size, so [`Row::slack_bytes`] is always `None` and
//! [`Suspicion::Slack`] is never produced. Reporting slack needs the parser to
//! carry the allocated size of the `vk` and data cells.
//!
//! # Bounds
//!
//! The hive is untrusted input. Rows are capped at [`MAX_ROWS`] (or fewer via
//! [`ReportOptions::max_rows`]), every stored string is capped at
//! [`MAX_STRING_LEN`] characters and binary values are previewed as hex, so a
//! hostile hive cannot make a report grow without bound. Nothing here indexes
//! without a bounds check, so it does not panic on malformed data.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::forensics::escape_html;
use crate::registry::{Key, RegistryHive, RegistryType, Value};

/// Rows a report keeps unless [`ReportOptions::max_rows`] asks for fewer.
pub const MAX_ROWS: usize = 100_000;
/// Longest text kept in a row field; longer text ends in `…`.
pub const MAX_STRING_LEN: usize = 512;
/// Binary values of at least this many bytes are flagged as large.
pub const LARGE_BINARY_BYTES: usize = 4096;
/// Bytes of a binary value shown as hex before the preview is cut short.
pub const MAX_HEX_BYTES: usize = 64;

const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX_EPOCH_SECONDS: i64 = 11_644_473_600;
const SECONDS_PER_DAY: i64 = 86_400;

/// An inclusive FILETIME range (100 ns ticks since 1601-01-01 UTC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeRange {
    pub start: u64,
    pub end: u64,
}

impl TimeRange {
    /// A range over `start..=end`; reversed bounds are swapped.
    pub fn new(start: u64, end: u64) -> Self {
        if start <= end {
            Self { start, end }
        } else {
            Self {
                start: end,
                end: start,
            }
        }
    }

    /// Whether `filetime` lies in the range (both bounds inclusive).
    pub fn contains(&self, filetime: u64) -> bool {
        self.start <= filetime && filetime <= self.end
    }
}

/// What to keep in a report. The default keeps every value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportOptions {
    /// Keep rows whose key path contains this text (ASCII case-insensitive).
    pub path_filter: Option<String>,
    /// Keep rows whose value name (or key name, for key rows) contains this
    /// text (ASCII case-insensitive).
    pub name_filter: Option<String>,
    /// Keep only these value types; empty keeps every type.
    pub types: Vec<RegistryType>,
    /// Keep values of at least this many data bytes.
    pub min_size: Option<usize>,
    /// Keep rows whose key was last written inside this range.
    pub time_range: Option<TimeRange>,
    /// Also emit one row per key. Key rows have no type or data, so a type
    /// filter or a non-zero minimum size excludes them.
    pub include_keys: bool,
    /// Maximum rows to keep; capped by [`MAX_ROWS`]. `None` keeps [`MAX_ROWS`].
    pub max_rows: Option<usize>,
}

/// Why a value looks interesting to a forensic examiner. These are
/// indicators, not proof of anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suspicion {
    /// The data starts with `MZ`, the DOS/PE header magic.
    EmbeddedPe,
    /// A string or binary value holds a URL or a file path.
    UrlOrPath,
    /// A large binary payload, at least [`LARGE_BINARY_BYTES`].
    LargeBinary,
    /// The value's cell allocates more space than the value uses. Currently
    /// never produced: see the module docs.
    Slack,
    /// The value name or text ends in an executable extension (`.exe`,
    /// `.dll`, `.ps1`, …).
    ExecutableExtension,
}

impl Suspicion {
    /// A short name for tables and CSV.
    pub fn label(self) -> &'static str {
        match self {
            Self::EmbeddedPe => "embedded PE",
            Self::UrlOrPath => "URL or path",
            Self::LargeBinary => "large binary",
            Self::Slack => "slack",
            Self::ExecutableExtension => "executable extension",
        }
    }
}

/// One flat line of a report: a value, or a key when key rows are included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Full key path, e.g. `ROOT\SubKey`.
    pub key_path: String,
    /// Value name; empty is the key's default value.
    pub value_name: String,
    /// Value type, or `None` for a key row.
    pub value_type: Option<RegistryType>,
    /// Decoded value: text, a joined multi-string, a decimal integer, hex for
    /// binary data, or `(empty)`.
    pub decoded: String,
    /// Raw data length in bytes (zero for a key row).
    pub data_size: usize,
    /// FILETIME of the key that holds the value.
    pub last_written: u64,
    /// Allocated bytes the cells waste beyond the value, when the parser
    /// exposes them. Always `None` today; see the module docs.
    pub slack_bytes: Option<u64>,
    /// True for a row that describes a key rather than one of its values.
    pub is_key: bool,
    /// Suspicion checks the row matched.
    pub suspicious: Vec<Suspicion>,
}

impl Row {
    /// The `REG_*` type name, `KEY` for a key row.
    pub fn type_name(&self) -> String {
        match self.value_type {
            Some(value_type) => registry_type_name(value_type),
            None => "KEY".to_string(),
        }
    }

    /// The value name as shown: `(default)` for the unnamed default value,
    /// `(key)` for a key row.
    pub fn display_name(&self) -> &str {
        match (self.is_key, self.value_name.is_empty()) {
            (true, _) => "(key)",
            (false, true) => "(default)",
            (false, false) => &self.value_name,
        }
    }

    /// The key's last-written time as an ISO 8601 UTC timestamp.
    pub fn timestamp(&self) -> String {
        format_filetime(self.last_written)
    }

    /// Whether any suspicion check matched.
    pub fn is_suspicious(&self) -> bool {
        !self.suspicious.is_empty()
    }

    /// The matched checks, `; `-separated.
    pub fn suspicion_labels(&self) -> String {
        self.suspicious
            .iter()
            .map(|suspicion| suspicion.label())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// The hive-wide header of a report. Counts, the time range and the type
/// counts describe the whole hive, not just the rows the filters kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportSummary {
    /// The hive's file name from its base block, or the root key name.
    pub hive_name: String,
    pub key_count: usize,
    pub value_count: usize,
    /// Rows the report kept (after filtering and the row cap).
    pub row_count: usize,
    /// Whether matching rows were dropped by the row cap.
    pub truncated: bool,
    /// Earliest and latest key timestamp, ignoring unset (zero) times.
    pub time_range: Option<TimeRange>,
    /// Values per type, ordered by type code.
    pub type_counts: Vec<(RegistryType, usize)>,
}

impl ReportSummary {
    /// How many values of `value_type` the hive holds.
    pub fn type_count(&self, value_type: RegistryType) -> usize {
        self.type_counts
            .iter()
            .find(|(kind, _)| *kind == value_type)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    }
}

/// A filtered, rendered-ready registry report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryReport {
    rows: Vec<Row>,
    summary: ReportSummary,
}

impl RegistryReport {
    /// Walk a parsed hive into rows, applying `options`.
    pub fn from_hive(hive: &RegistryHive, options: ReportOptions) -> Self {
        let limit = options.max_rows.unwrap_or(MAX_ROWS).min(MAX_ROWS);
        let mut stats = SummaryStats::default();
        let mut rows = Vec::new();
        let mut truncated = false;
        collect_rows(
            &hive.root,
            &options,
            limit,
            &mut rows,
            &mut truncated,
            &mut stats,
        );
        let summary = stats.finish(hive, rows.len(), truncated);
        Self { rows, summary }
    }

    /// The kept rows, in hive order (a key row before its values).
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The hive-wide summary.
    pub fn summary(&self) -> &ReportSummary {
        &self.summary
    }

    /// A plain text table with the summary above it.
    pub fn to_text(&self) -> String {
        let mut out = self.summary_text();
        out.push('\n');
        let headers = [
            "Key",
            "Value",
            "Type",
            "Data",
            "Size",
            "Slack",
            "Last written",
            "Flags",
        ];
        let rows: Vec<[String; 8]> = self.rows.iter().map(row_columns).collect();
        let mut widths = headers.map(str::len);
        for row in &rows {
            for (width, column) in widths.iter_mut().zip(row) {
                *width = (*width).max(column.chars().count());
            }
        }
        push_table_line(&mut out, &headers.map(str::to_string), &widths);
        for row in &rows {
            push_table_line(&mut out, row, &widths);
        }
        out
    }

    /// One CSV line per row, with RFC 4180 quoting.
    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "key_path,value_name,type,value,data_size,slack_bytes,last_written,last_written_iso,suspicious\n",
        );
        for row in &self.rows {
            push_csv_field(&mut out, &row.key_path);
            out.push(',');
            push_csv_field(&mut out, row.display_name());
            out.push(',');
            push_csv_field(&mut out, &row.type_name());
            out.push(',');
            push_csv_field(&mut out, &row.decoded);
            out.push(',');
            let _ = write!(out, "{}", row.data_size);
            out.push(',');
            if let Some(slack) = row.slack_bytes {
                let _ = write!(out, "{slack}");
            }
            out.push(',');
            let _ = write!(out, "{}", row.last_written);
            out.push(',');
            push_csv_field(&mut out, &row.timestamp());
            out.push(',');
            push_csv_field(&mut out, &row.suspicion_labels());
            out.push('\n');
        }
        out
    }

    /// A standalone HTML page: an escaped summary header and the rows table.
    pub fn to_html(&self) -> String {
        let mut out = String::new();
        out.push_str("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\n");
        let _ = writeln!(
            out,
            "<title>Registry report: {}</title>",
            escape_html(&self.summary.hive_name)
        );
        out.push_str(
            "<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#222}\
             h1{font-size:1.4rem}h2{font-size:1.1rem}\
             table{border-collapse:collapse;margin:1rem 0}\
             th,td{border:1px solid #bbb;padding:.3rem .6rem;text-align:left;vertical-align:top}\
             code{font-family:ui-monospace,monospace}thead{background:#eee}.num{text-align:right}\
             </style>\n",
        );
        out.push_str("</head><body>\n<header>\n");
        let _ = writeln!(
            out,
            "<h1>Registry report: {}</h1>",
            escape_html(&self.summary.hive_name)
        );
        let truncated = if self.summary.truncated {
            " (truncated)"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "<p><b>Keys:</b> {} &middot; <b>Values:</b> {} &middot; <b>Rows:</b> {}{truncated}</p>",
            self.summary.key_count, self.summary.value_count, self.summary.row_count
        );
        match &self.summary.time_range {
            Some(range) => {
                let _ = writeln!(
                    out,
                    "<p><b>Time range:</b> <code>{}</code> &ndash; <code>{}</code></p>",
                    escape_html(&format_filetime(range.start)),
                    escape_html(&format_filetime(range.end))
                );
            }
            None => out.push_str("<p><b>Time range:</b> &ndash;</p>\n"),
        }
        out.push_str(
            "<h2>Types</h2>\n<table class=\"summary\"><thead><tr><th>Type</th><th>Count</th></tr></thead><tbody>\n",
        );
        for (value_type, count) in &self.summary.type_counts {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td class=\"num\">{count}</td></tr>",
                escape_html(&registry_type_name(*value_type))
            );
        }
        out.push_str("</tbody></table>\n</header>\n<h2>Rows</h2>\n");
        out.push_str(
            "<table><thead><tr><th>Key</th><th>Value</th><th>Type</th><th>Data</th>\
             <th>Size</th><th>Slack</th><th>Last written</th><th>Flags</th></tr></thead><tbody>\n",
        );
        for row in &self.rows {
            let slack = row
                .slack_bytes
                .map_or_else(|| "-".to_string(), |bytes| bytes.to_string());
            let flags = if row.suspicious.is_empty() {
                "-".to_string()
            } else {
                row.suspicion_labels()
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td>\
                 <td class=\"num\">{}</td><td class=\"num\">{}</td><td><code>{}</code></td><td>{}</td></tr>",
                escape_html(&row.key_path),
                escape_html(row.display_name()),
                escape_html(&row.type_name()),
                escape_html(&row.decoded),
                row.data_size,
                escape_html(&slack),
                escape_html(&row.timestamp()),
                escape_html(&flags)
            );
        }
        out.push_str("</tbody></table>\n</body></html>\n");
        out
    }

    fn summary_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Registry report: {}", self.summary.hive_name);
        let _ = write!(
            out,
            "Keys: {}  Values: {}  Rows: {}",
            self.summary.key_count, self.summary.value_count, self.summary.row_count
        );
        if self.summary.truncated {
            out.push_str("  (truncated)");
        }
        out.push('\n');
        match &self.summary.time_range {
            Some(range) => {
                let _ = writeln!(
                    out,
                    "Time range: {} .. {}",
                    format_filetime(range.start),
                    format_filetime(range.end)
                );
            }
            None => out.push_str("Time range: -\n"),
        }
        if self.summary.type_counts.is_empty() {
            out.push_str("Types: -\n");
        } else {
            out.push_str("Types:");
            for (value_type, count) in &self.summary.type_counts {
                let _ = write!(out, " {}={}", registry_type_name(*value_type), count);
            }
            out.push('\n');
        }
        out
    }
}

/// Rows whose values tripped at least one suspicion check, in hive order.
///
/// This obeys the same hard row cap as a report, so a hive with more matching
/// values than [`MAX_ROWS`] is only examined up to that many rows.
pub fn suspicious(hive: &RegistryHive) -> Vec<Row> {
    let options = ReportOptions::default();
    let mut rows = Vec::new();
    for_each_value(&hive.root, &mut |key, value| {
        if rows.len() >= MAX_ROWS || !value_matches(&options, key, value) {
            return;
        }
        let row = make_value_row(key, value);
        if row.is_suspicious() {
            rows.push(row);
        }
    });
    rows
}

fn for_each_value<'a>(key: &'a Key, visit: &mut impl FnMut(&'a Key, &'a Value)) {
    for value in &key.values {
        visit(key, value);
    }
    for subkey in &key.subkeys {
        for_each_value(subkey, visit);
    }
}

#[derive(Default)]
struct SummaryStats {
    keys: usize,
    values: usize,
    types: BTreeMap<u32, usize>,
    earliest: Option<u64>,
    latest: Option<u64>,
}

impl SummaryStats {
    fn add_key(&mut self, key: &Key) {
        self.keys = self.keys.saturating_add(1);
        if key.last_written != 0 {
            self.earliest = Some(
                self.earliest
                    .map_or(key.last_written, |time| time.min(key.last_written)),
            );
            self.latest = Some(
                self.latest
                    .map_or(key.last_written, |time| time.max(key.last_written)),
            );
        }
    }

    fn add_value(&mut self, value: &Value) {
        self.values = self.values.saturating_add(1);
        let count = self.types.entry(value.value_type.raw()).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn finish(self, hive: &RegistryHive, row_count: usize, truncated: bool) -> ReportSummary {
        let hive_name = if hive.header.file_name.is_empty() {
            hive.root.name.clone()
        } else {
            hive.header.file_name.clone()
        };
        let type_counts = self
            .types
            .into_iter()
            .map(|(raw, count)| (RegistryType::from_raw(raw), count))
            .collect();
        ReportSummary {
            hive_name,
            key_count: self.keys,
            value_count: self.values,
            row_count,
            truncated,
            time_range: match (self.earliest, self.latest) {
                (Some(start), Some(end)) => Some(TimeRange { start, end }),
                _ => None,
            },
            type_counts,
        }
    }
}

fn collect_rows(
    key: &Key,
    options: &ReportOptions,
    limit: usize,
    rows: &mut Vec<Row>,
    truncated: &mut bool,
    stats: &mut SummaryStats,
) {
    stats.add_key(key);
    if options.include_keys && key_matches(options, key) {
        push_row(rows, make_key_row(key), limit, truncated);
    }
    for value in &key.values {
        stats.add_value(value);
        if value_matches(options, key, value) {
            push_row(rows, make_value_row(key, value), limit, truncated);
        }
    }
    for subkey in &key.subkeys {
        collect_rows(subkey, options, limit, rows, truncated, stats);
    }
}

fn push_row(rows: &mut Vec<Row>, row: Row, limit: usize, truncated: &mut bool) {
    if rows.len() < limit {
        rows.push(row);
    } else {
        *truncated = true;
    }
}

fn key_matches(options: &ReportOptions, key: &Key) -> bool {
    if let Some(filter) = &options.path_filter
        && !contains_ci(&key.path, filter)
    {
        return false;
    }
    if let Some(filter) = &options.name_filter
        && !contains_ci(&key.name, filter)
    {
        return false;
    }
    if !options.types.is_empty() {
        return false;
    }
    if options.min_size.is_some_and(|min_size| min_size > 0) {
        return false;
    }
    if let Some(range) = &options.time_range
        && !range.contains(key.last_written)
    {
        return false;
    }
    true
}

fn value_matches(options: &ReportOptions, key: &Key, value: &Value) -> bool {
    if let Some(filter) = &options.path_filter
        && !contains_ci(&key.path, filter)
    {
        return false;
    }
    if let Some(filter) = &options.name_filter
        && !contains_ci(&value.name, filter)
    {
        return false;
    }
    if !options.types.is_empty() && !options.types.contains(&value.value_type) {
        return false;
    }
    if let Some(min_size) = options.min_size
        && value.data.len() < min_size
    {
        return false;
    }
    if let Some(range) = &options.time_range
        && !range.contains(key.last_written)
    {
        return false;
    }
    true
}

fn make_key_row(key: &Key) -> Row {
    Row {
        key_path: truncate(&key.path, MAX_STRING_LEN),
        value_name: String::new(),
        value_type: None,
        decoded: String::new(),
        data_size: 0,
        last_written: key.last_written,
        slack_bytes: None,
        is_key: true,
        suspicious: Vec::new(),
    }
}

fn make_value_row(key: &Key, value: &Value) -> Row {
    let decoded = decode_value(value);
    let suspicious = suspicions(&value.name, value, &decoded);
    Row {
        key_path: truncate(&key.path, MAX_STRING_LEN),
        value_name: truncate(&value.name, MAX_STRING_LEN),
        value_type: Some(value.value_type),
        decoded: truncate(&decoded, MAX_STRING_LEN),
        data_size: value.data.len(),
        last_written: key.last_written,
        slack_bytes: None,
        is_key: false,
        suspicious,
    }
}

fn decode_value(value: &Value) -> String {
    match value.value_type {
        RegistryType::Sz | RegistryType::ExpandSz => {
            text_or_empty(value.as_string().unwrap_or_default())
        }
        RegistryType::MultiSz => {
            let strings = value.as_multi_string().unwrap_or_default();
            text_or_empty(strings.join("; "))
        }
        RegistryType::Dword | RegistryType::DwordBigEndian => match value.as_u32() {
            Some(number) => number.to_string(),
            None => hex_or_empty(value.data()),
        },
        RegistryType::Qword => match value.as_u64() {
            Some(number) => number.to_string(),
            None => hex_or_empty(value.data()),
        },
        RegistryType::Link => text_or_empty(decode_utf16z(value.data())),
        _ => hex_or_empty(value.data()),
    }
}

fn text_or_empty(text: String) -> String {
    let text = sanitize(&text);
    if text.is_empty() {
        "(empty)".to_string()
    } else {
        text
    }
}

fn hex_or_empty(data: &[u8]) -> String {
    if data.is_empty() {
        "(empty)".to_string()
    } else {
        hex_preview(data)
    }
}

/// Keep one display line: control characters become visible escapes.
fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_control() => out.push('?'),
            printable => out.push(printable),
        }
    }
    out
}

fn decode_utf16z(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn hex_preview(data: &[u8]) -> String {
    let shown = data.len().min(MAX_HEX_BYTES);
    let mut out = String::with_capacity(shown * 2 + 24);
    for byte in &data[..shown] {
        let _ = write!(out, "{byte:02X}");
    }
    if data.len() > shown {
        let _ = write!(out, "… ({} bytes)", data.len());
    }
    out
}

/// Shorten `text` to at most `max_chars` characters, marking a cut with `…`.
fn truncate(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((index, _)) => {
            let mut out = String::with_capacity(index + 3);
            out.push_str(&text[..index]);
            out.push('…');
            out
        }
        None => text.to_string(),
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi",
    ".cpl", ".hta", ".pif", ".drv", ".ocx",
];

fn has_executable_extension(text: &str) -> bool {
    text.split([';', '\n']).any(|part| {
        let part = part.trim().trim_matches('"').trim_end_matches('\0').trim();
        let lower = part.to_ascii_lowercase();
        EXECUTABLE_EXTENSIONS
            .iter()
            .any(|extension| lower.ends_with(extension))
    })
}

fn has_url_or_path(text: &str) -> bool {
    const MARKERS: &[&str] = &["http://", "https://", "ftp://", "file://", "\\\\"];
    MARKERS.iter().any(|marker| contains_ci(text, marker))
        || looks_like_drive_path(text)
        || (text.starts_with('/') && text.len() > 1)
}

fn looks_like_drive_path(text: &str) -> bool {
    text.as_bytes().windows(3).any(|window| {
        window[0].is_ascii_alphabetic()
            && window[1] == b':'
            && (window[2] == b'\\' || window[2] == b'/')
    })
}

fn binary_has_url(data: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[b"http://", b"https://", b"ftp://"];
    MARKERS.iter().any(|marker| {
        data.windows(marker.len())
            .any(|window| window.eq_ignore_ascii_case(marker))
    })
}

fn is_binary_like(value_type: RegistryType) -> bool {
    matches!(
        value_type,
        RegistryType::None
            | RegistryType::Binary
            | RegistryType::ResourceList
            | RegistryType::FullResourceDescriptor
            | RegistryType::ResourceRequirementsList
            | RegistryType::Other(_)
    )
}

fn suspicions(name: &str, value: &Value, decoded: &str) -> Vec<Suspicion> {
    let mut found = Vec::new();
    let data = value.data();
    if data.starts_with(b"MZ") {
        found.push(Suspicion::EmbeddedPe);
    }
    if has_url_or_path(decoded) || binary_has_url(data) {
        found.push(Suspicion::UrlOrPath);
    }
    if is_binary_like(value.value_type) && data.len() >= LARGE_BINARY_BYTES {
        found.push(Suspicion::LargeBinary);
    }
    if has_executable_extension(name) || has_executable_extension(decoded) {
        found.push(Suspicion::ExecutableExtension);
    }
    found
}

fn registry_type_name(value_type: RegistryType) -> String {
    match value_type {
        RegistryType::Other(raw) => format!("{} (0x{raw:X})", value_type.label()),
        _ => value_type.label().to_string(),
    }
}

fn row_columns(row: &Row) -> [String; 8] {
    [
        row.key_path.clone(),
        row.display_name().to_string(),
        row.type_name(),
        row.decoded.clone(),
        row.data_size.to_string(),
        row.slack_bytes
            .map_or_else(|| "-".to_string(), |bytes| bytes.to_string()),
        row.timestamp(),
        if row.suspicious.is_empty() {
            "-".to_string()
        } else {
            row.suspicion_labels()
        },
    ]
}

fn push_table_line(out: &mut String, fields: &[String], widths: &[usize]) {
    for (index, (field, width)) in fields.iter().zip(widths).enumerate() {
        if index > 0 {
            out.push_str(" | ");
        }
        if index + 1 == fields.len() {
            out.push_str(field);
        } else {
            let _ = write!(out, "{field:<width$}", width = *width);
        }
    }
    out.push('\n');
}

fn push_csv_field(out: &mut String, field: &str) {
    let quote =
        field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r');
    if !quote {
        out.push_str(field);
        return;
    }
    out.push('"');
    for character in field.chars() {
        if character == '"' {
            out.push('"');
        }
        out.push(character);
    }
    out.push('"');
}

/// A FILETIME as an ISO 8601 UTC timestamp, e.g. `2024-01-01T00:00:00Z`.
fn format_filetime(filetime: u64) -> String {
    let seconds = (filetime / FILETIME_TICKS_PER_SECOND) as i64 - FILETIME_UNIX_EPOCH_SECONDS;
    let days = seconds.div_euclid(SECONDS_PER_DAY);
    let day_seconds = seconds.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `civil_from_days`), so no calendar dependency is needed.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

/// Artifact items a report keeps unless [`ArtifactReportOptions::max_items`]
/// asks for fewer.
pub const MAX_ARTIFACT_ITEMS: usize = 10_000;
/// Items one artifact family may contribute, so one crowded family cannot
/// push out the rest.
pub const MAX_ARTIFACT_ITEMS_PER_KIND: usize = 4_096;

const MAX_HIVE_WARNINGS: usize = 16;

/// The forensic artifact families [`ArtifactReport`] extracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ForensicArtifact {
    ComputerName,
    OsVersion,
    TimeZone,
    LastShutdown,
    NetworkInterface,
    UsbStorage,
    MountedDevice,
    UserAccount,
    RunKey,
    Service,
    RecentFile,
}

impl ForensicArtifact {
    /// Every family, in the order a report lists them.
    pub const ALL: [ForensicArtifact; 11] = [
        Self::ComputerName,
        Self::OsVersion,
        Self::TimeZone,
        Self::LastShutdown,
        Self::NetworkInterface,
        Self::UsbStorage,
        Self::MountedDevice,
        Self::UserAccount,
        Self::RunKey,
        Self::Service,
        Self::RecentFile,
    ];

    /// The stable identifier used in JSONL.
    pub fn id(self) -> &'static str {
        match self {
            Self::ComputerName => "computer_name",
            Self::OsVersion => "os_version",
            Self::TimeZone => "time_zone",
            Self::LastShutdown => "last_shutdown",
            Self::NetworkInterface => "network_interface",
            Self::UsbStorage => "usb_storage",
            Self::MountedDevice => "mounted_device",
            Self::UserAccount => "user_account",
            Self::RunKey => "run_key",
            Self::Service => "service",
            Self::RecentFile => "recent_file",
        }
    }

    /// The name shown in text output.
    pub fn label(self) -> &'static str {
        match self {
            Self::ComputerName => "Computer name",
            Self::OsVersion => "OS version",
            Self::TimeZone => "Time zone",
            Self::LastShutdown => "Last shutdown",
            Self::NetworkInterface => "Network interfaces",
            Self::UsbStorage => "USB storage",
            Self::MountedDevice => "Mounted devices",
            Self::UserAccount => "User accounts",
            Self::RunKey => "Run keys",
            Self::Service => "Services",
            Self::RecentFile => "Recently used files",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::ComputerName => 0,
            Self::OsVersion => 1,
            Self::TimeZone => 2,
            Self::LastShutdown => 3,
            Self::NetworkInterface => 4,
            Self::UsbStorage => 5,
            Self::MountedDevice => 6,
            Self::UserAccount => 7,
            Self::RunKey => 8,
            Self::Service => 9,
            Self::RecentFile => 10,
        }
    }
}

/// One forensic finding: what was found, where, and its decoded value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactItem {
    pub artifact: ForensicArtifact,
    /// Hive the finding came from, as named by its base block or root key.
    pub source_hive: String,
    /// Full key path inside that hive.
    pub key_path: String,
    /// Value name; empty for a key-derived finding and for the default value.
    pub value_name: String,
    /// Decoded value: text, a summary, or the key name for key-derived items.
    pub value: String,
    /// Value type, or `None` for a key-derived finding.
    pub value_type: Option<RegistryType>,
    /// FILETIME the finding describes, when it carries a time.
    pub timestamp: Option<u64>,
}

impl ArtifactItem {
    /// The value name as shown: `(default)` for the unnamed default value,
    /// `(key)` for a key-derived finding.
    pub fn display_name(&self) -> &str {
        match (self.value_type.is_some(), self.value_name.is_empty()) {
            (false, _) => "(key)",
            (true, true) => "(default)",
            (true, false) => &self.value_name,
        }
    }

    /// The timestamp as an ISO 8601 UTC string, when there is one.
    pub fn timestamp_iso(&self) -> Option<String> {
        self.timestamp.map(format_filetime)
    }

    fn push_jsonl(&self, out: &mut String) {
        out.push_str("{\"record\":\"artifact\",\"artifact\":");
        push_json_string(out, self.artifact.id());
        out.push_str(",\"hive\":");
        push_json_string(out, &self.source_hive);
        out.push_str(",\"key\":");
        push_json_string(out, &self.key_path);
        out.push_str(",\"name\":");
        if self.value_type.is_some() {
            push_json_string(out, &self.value_name);
        } else {
            out.push_str("null");
        }
        out.push_str(",\"data\":");
        push_json_string(out, &self.value);
        out.push_str(",\"type\":");
        match self.value_type {
            Some(value_type) => push_json_string(out, &registry_type_name(value_type)),
            None => out.push_str("null"),
        }
        out.push_str(",\"time\":");
        match self.timestamp {
            Some(filetime) => push_json_string(out, &format_filetime(filetime)),
            None => out.push_str("null"),
        }
        out.push('}');
    }
}

/// Caps for an [`ArtifactReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactReportOptions {
    /// Maximum items kept; capped by [`MAX_ARTIFACT_ITEMS`]. `None` keeps it.
    pub max_items: Option<usize>,
    /// Maximum items per artifact family; capped by
    /// [`MAX_ARTIFACT_ITEMS_PER_KIND`]. `None` keeps it.
    pub max_items_per_kind: Option<usize>,
}

impl ArtifactReportOptions {
    fn item_limit(&self) -> usize {
        self.max_items
            .unwrap_or(MAX_ARTIFACT_ITEMS)
            .min(MAX_ARTIFACT_ITEMS)
    }

    fn kind_limit(&self) -> usize {
        self.max_items_per_kind
            .unwrap_or(MAX_ARTIFACT_ITEMS_PER_KIND)
            .min(MAX_ARTIFACT_ITEMS_PER_KIND)
    }
}

/// One hive added to a report: its name, size and non-fatal parse warnings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactHive {
    pub name: String,
    pub key_count: usize,
    pub value_count: usize,
    pub warnings: Vec<String>,
}

/// The automated registry artifact report.
///
/// Items keep the order they were extracted in: hives are added in the order
/// given, and each hive is searched family by family in
/// [`ForensicArtifact::ALL`] order. Caps apply to the kept items; when a cap
/// drops a candidate, [`ArtifactReport::truncated`] becomes true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactReport {
    items: Vec<ArtifactItem>,
    kind_counts: [usize; ForensicArtifact::ALL.len()],
    hives: Vec<ArtifactHive>,
    errors: Vec<String>,
    truncated: bool,
    item_limit: usize,
    kind_limit: usize,
}

impl ArtifactReport {
    /// An empty report with these caps.
    pub fn new(options: ArtifactReportOptions) -> Self {
        Self {
            items: Vec::new(),
            kind_counts: [0; ForensicArtifact::ALL.len()],
            hives: Vec::new(),
            errors: Vec::new(),
            truncated: false,
            item_limit: options.item_limit(),
            kind_limit: options.kind_limit(),
        }
    }

    /// A report over one parsed hive.
    pub fn from_hive(hive: &RegistryHive, options: ArtifactReportOptions) -> Self {
        let mut report = Self::new(options);
        report.add_hive(hive);
        report
    }

    /// A report over raw hive images.
    ///
    /// Each image is parsed with [`RegistryHive::parse`]. An image that does
    /// not parse is recorded in [`ArtifactReport::errors`] and skipped; the
    /// remaining images are still searched.
    pub fn from_images<I>(images: &[I], options: ArtifactReportOptions) -> Self
    where
        I: AsRef<[u8]>,
    {
        let mut report = Self::new(options);
        for (index, image) in images.iter().enumerate() {
            match RegistryHive::parse(image.as_ref()) {
                Ok(hive) => report.add_hive(&hive),
                Err(error) => report
                    .errors
                    .push(clean(&format!("hive {}: {error}", index + 1))),
            }
        }
        report
    }

    /// Search one more hive. Its findings come after those of earlier hives.
    pub fn add_hive(&mut self, hive: &RegistryHive) {
        let (key_count, value_count) = tree_counts(&hive.root);
        let mut warnings: Vec<String> = hive
            .warnings
            .iter()
            .take(MAX_HIVE_WARNINGS)
            .map(|warning| clean(warning))
            .collect();
        if hive.warnings.len() > MAX_HIVE_WARNINGS {
            warnings.push(format!(
                "{} more warnings omitted",
                hive.warnings.len() - MAX_HIVE_WARNINGS
            ));
        }
        let name = hive_label(hive);
        self.hives.push(ArtifactHive {
            name: name.clone(),
            key_count,
            value_count,
            warnings,
        });
        self.extract_computer_name(hive, &name);
        self.extract_os_version(hive, &name);
        self.extract_time_zone(hive, &name);
        self.extract_last_shutdown(hive, &name);
        self.extract_network_interfaces(hive, &name);
        self.extract_usb_storage(hive, &name);
        self.extract_mounted_devices(hive, &name);
        self.extract_user_accounts(hive, &name);
        self.extract_run_keys(hive, &name);
        self.extract_services(hive, &name);
        self.extract_recent_files(hive, &name);
    }

    /// The kept findings, in extraction order.
    pub fn items(&self) -> &[ArtifactItem] {
        &self.items
    }

    /// The hives searched, in the order they were added.
    pub fn hives(&self) -> &[ArtifactHive] {
        &self.hives
    }

    /// Images that could not be parsed, as messages.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// Whether a cap dropped at least one finding.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// How many items of one family the report kept.
    pub fn count(&self, artifact: ForensicArtifact) -> usize {
        self.kind_counts[artifact.index()]
    }

    /// A plain text report: the hive summary, then each family's findings.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("Registry artifact report\n");
        let _ = writeln!(out, "Hives: {}", self.hives.len());
        for hive in &self.hives {
            let _ = writeln!(
                out,
                "  {}  keys: {}  values: {}",
                hive.name, hive.key_count, hive.value_count
            );
            for warning in &hive.warnings {
                let _ = writeln!(out, "  warning: {warning}");
            }
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "Errors: {}", self.errors.len());
            for error in &self.errors {
                let _ = writeln!(out, "  {error}");
            }
        }
        if self.truncated {
            let _ = writeln!(out, "Items: {}  (truncated)", self.items.len());
        } else {
            let _ = writeln!(out, "Items: {}", self.items.len());
        }
        for artifact in ForensicArtifact::ALL {
            let items: Vec<&ArtifactItem> = self
                .items
                .iter()
                .filter(|item| item.artifact == artifact)
                .collect();
            if items.is_empty() {
                continue;
            }
            let _ = writeln!(out, "\n{} ({}):", artifact.label(), items.len());
            for item in items {
                let _ = write!(out, "  {}  {}", item.source_hive, item.key_path);
                if item.value_type.is_some() {
                    if item.value_name.is_empty() {
                        out.push_str(" (default)");
                    } else {
                        let _ = write!(out, "\\{}", item.value_name);
                    }
                }
                let _ = write!(out, " = {}", item.value);
                if let Some(iso) = item.timestamp_iso()
                    && item.value != iso
                {
                    let _ = write!(out, "  [{iso}]");
                }
                out.push('\n');
            }
        }
        out
    }

    /// One JSON object per finding, then a summary object.
    ///
    /// Each artifact line has `record`, `artifact`, `hive`, `key`, `name`,
    /// `data`, `type` and `time`; `name` and `type` are `null` for a
    /// key-derived finding, and `time` is `null` when there is no timestamp.
    /// The last line has `record: "summary"` with the item count, whether the
    /// report is truncated, the hives and the parse errors.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for item in &self.items {
            item.push_jsonl(&mut out);
            out.push('\n');
        }
        out.push_str("{\"record\":\"summary\",\"items\":");
        let _ = write!(out, "{}", self.items.len());
        out.push_str(",\"truncated\":");
        out.push_str(if self.truncated { "true" } else { "false" });
        out.push_str(",\"hives\":[");
        for (index, hive) in self.hives.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_string(&mut out, &hive.name);
            let _ = write!(
                out,
                ",\"keys\":{},\"values\":{},\"warnings\":[",
                hive.key_count, hive.value_count
            );
            for (warning_index, warning) in hive.warnings.iter().enumerate() {
                if warning_index > 0 {
                    out.push(',');
                }
                push_json_string(&mut out, warning);
            }
            out.push_str("]}");
        }
        out.push_str("],\"errors\":[");
        for (index, error) in self.errors.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            push_json_string(&mut out, error);
        }
        out.push_str("]}\n");
        out
    }

    fn push(&mut self, item: ArtifactItem) {
        let index = item.artifact.index();
        if self.items.len() >= self.item_limit || self.kind_counts[index] >= self.kind_limit {
            self.truncated = true;
            return;
        }
        self.kind_counts[index] = self.kind_counts[index].saturating_add(1);
        self.items.push(item);
    }

    fn push_value(
        &mut self,
        artifact: ForensicArtifact,
        hive_name: &str,
        key: &Key,
        value: &Value,
        timestamp: Option<u64>,
    ) {
        let text = sanitize(&artifact_value_text(value));
        self.push(ArtifactItem {
            artifact,
            source_hive: clean(hive_name),
            key_path: clean(&key.path),
            value_name: clean(&value.name),
            value: truncate(&text, MAX_STRING_LEN),
            value_type: Some(value.value_type),
            timestamp,
        });
    }

    fn push_time_value(
        &mut self,
        artifact: ForensicArtifact,
        hive_name: &str,
        key: &Key,
        value: &Value,
        filetime: u64,
    ) {
        self.push(ArtifactItem {
            artifact,
            source_hive: clean(hive_name),
            key_path: clean(&key.path),
            value_name: clean(&value.name),
            value: format_filetime(filetime),
            value_type: Some(value.value_type),
            timestamp: Some(filetime),
        });
    }

    fn push_key(
        &mut self,
        artifact: ForensicArtifact,
        hive_name: &str,
        key: &Key,
        value_name: &str,
        text: &str,
        timestamp: Option<u64>,
    ) {
        self.push(ArtifactItem {
            artifact,
            source_hive: clean(hive_name),
            key_path: clean(&key.path),
            value_name: clean(value_name),
            value: truncate(&sanitize(text), MAX_STRING_LEN),
            value_type: None,
            timestamp,
        });
    }

    fn extract_computer_name(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            for relative in [
                "Control\\ComputerName\\ComputerName",
                "Control\\ComputerName\\ActiveComputerName",
            ] {
                let Some(key) = hive.find_key(&join_key_path(&prefix, relative)) else {
                    continue;
                };
                if let Some(value) = key.value("ComputerName") {
                    self.push_value(ForensicArtifact::ComputerName, hive_name, key, value, None);
                }
            }
            let Some(key) = hive.find_key(&join_key_path(&prefix, "Services\\Tcpip\\Parameters"))
            else {
                continue;
            };
            for name in ["Hostname", "NV Hostname"] {
                if let Some(value) = key.value(name) {
                    self.push_value(ForensicArtifact::ComputerName, hive_name, key, value, None);
                }
            }
        }
    }

    fn extract_os_version(&mut self, hive: &RegistryHive, hive_name: &str) {
        let Some(key) = hive.find_key("Software\\Microsoft\\Windows NT\\CurrentVersion") else {
            return;
        };
        for name in [
            "ProductName",
            "EditionID",
            "DisplayVersion",
            "ReleaseId",
            "CurrentVersion",
            "CurrentBuild",
            "CurrentBuildNumber",
            "UBR",
        ] {
            if let Some(value) = key.value(name) {
                self.push_value(ForensicArtifact::OsVersion, hive_name, key, value, None);
            }
        }
        if let Some(value) = key.value("InstallDate") {
            match value.as_u32() {
                Some(seconds) => self.push_time_value(
                    ForensicArtifact::OsVersion,
                    hive_name,
                    key,
                    value,
                    unix_seconds_to_filetime(seconds),
                ),
                None => self.push_value(ForensicArtifact::OsVersion, hive_name, key, value, None),
            }
        }
        if let Some(value) = key.value("InstallTime") {
            match value.as_u64().or_else(|| filetime_from_bytes(value.data())) {
                Some(filetime) => self.push_time_value(
                    ForensicArtifact::OsVersion,
                    hive_name,
                    key,
                    value,
                    filetime,
                ),
                None => self.push_value(ForensicArtifact::OsVersion, hive_name, key, value, None),
            }
        }
    }

    fn extract_time_zone(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(key) = hive.find_key(&join_key_path(&prefix, "Control\\TimeZoneInformation"))
            else {
                continue;
            };
            for name in [
                "TimeZoneKeyName",
                "StandardName",
                "DaylightName",
                "Bias",
                "ActiveTimeBias",
            ] {
                if let Some(value) = key.value(name) {
                    self.push_value(ForensicArtifact::TimeZone, hive_name, key, value, None);
                }
            }
        }
    }

    fn extract_last_shutdown(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(key) = hive.find_key(&join_key_path(&prefix, "Control\\Windows")) else {
                continue;
            };
            let Some(value) = key.value("ShutdownTime") else {
                continue;
            };
            match filetime_from_bytes(value.data()) {
                Some(filetime) => self.push_time_value(
                    ForensicArtifact::LastShutdown,
                    hive_name,
                    key,
                    value,
                    filetime,
                ),
                None => {
                    self.push_value(ForensicArtifact::LastShutdown, hive_name, key, value, None)
                }
            }
        }
    }

    fn extract_network_interfaces(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(interfaces) = hive.find_key(&join_key_path(
                &prefix,
                "Services\\Tcpip\\Parameters\\Interfaces",
            )) else {
                continue;
            };
            for interface in &interfaces.subkeys {
                for name in [
                    "DhcpIPAddress",
                    "IPAddress",
                    "DhcpServer",
                    "DefaultGateway",
                    "NameServer",
                    "DhcpNameServer",
                    "Domain",
                ] {
                    if let Some(value) = interface.value(name) {
                        self.push_value(
                            ForensicArtifact::NetworkInterface,
                            hive_name,
                            interface,
                            value,
                            None,
                        );
                    }
                }
            }
        }
    }

    fn extract_usb_storage(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(usb) = hive.find_key(&join_key_path(&prefix, "Enum\\USBSTOR")) else {
                continue;
            };
            for device in &usb.subkeys {
                let described = ["FriendlyName", "DeviceDesc", "Mfg"]
                    .iter()
                    .find_map(|name| device.value(name));
                match described {
                    Some(value) => self.push_value(
                        ForensicArtifact::UsbStorage,
                        hive_name,
                        device,
                        value,
                        nonzero_time(device.last_written),
                    ),
                    None => self.push_key(
                        ForensicArtifact::UsbStorage,
                        hive_name,
                        device,
                        "",
                        &device.name,
                        nonzero_time(device.last_written),
                    ),
                }
                for instance in &device.subkeys {
                    if let Some(value) = instance.value("ParentIdPrefix") {
                        self.push_value(
                            ForensicArtifact::UsbStorage,
                            hive_name,
                            instance,
                            value,
                            nonzero_time(instance.last_written),
                        );
                    }
                }
            }
        }
    }

    fn extract_mounted_devices(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(key) = hive.find_key(&join_key_path(&prefix, "MountedDevices")) else {
                continue;
            };
            for value in &key.values {
                self.push_value(ForensicArtifact::MountedDevice, hive_name, key, value, None);
            }
        }
    }

    fn extract_user_accounts(&mut self, hive: &RegistryHive, hive_name: &str) {
        for path in [
            "SAM\\Domains\\Account\\Users\\Names",
            "Domains\\Account\\Users\\Names",
        ] {
            let Some(names) = hive.find_key(path) else {
                continue;
            };
            for account in &names.subkeys {
                self.push_key(
                    ForensicArtifact::UserAccount,
                    hive_name,
                    account,
                    "",
                    &account.name,
                    nonzero_time(account.last_written),
                );
            }
            break;
        }
        let Some(profiles) =
            hive.find_key("Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList")
        else {
            return;
        };
        for profile in &profiles.subkeys {
            if let Some(value) = profile.value("ProfileImagePath") {
                self.push_value(
                    ForensicArtifact::UserAccount,
                    hive_name,
                    profile,
                    value,
                    nonzero_time(profile.last_written),
                );
            }
        }
    }

    fn extract_run_keys(&mut self, hive: &RegistryHive, hive_name: &str) {
        const RUN_PATHS: [&str; 7] = [
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        ];
        for path in RUN_PATHS {
            let Some(key) = hive.find_key(path) else {
                continue;
            };
            for value in &key.values {
                self.push_value(ForensicArtifact::RunKey, hive_name, key, value, None);
            }
        }
    }

    fn extract_services(&mut self, hive: &RegistryHive, hive_name: &str) {
        for prefix in control_set_paths(hive) {
            let Some(services) = hive.find_key(&join_key_path(&prefix, "Services")) else {
                continue;
            };
            for service in &services.subkeys {
                let mut pushed = false;
                if let Some(value) = service.value("ImagePath") {
                    self.push_value(ForensicArtifact::Service, hive_name, service, value, None);
                    pushed = true;
                }
                if let Some(parameters) = service
                    .subkeys
                    .iter()
                    .find(|key| key.name.eq_ignore_ascii_case("Parameters"))
                    && let Some(value) = parameters.value("ServiceDll")
                {
                    self.push_value(
                        ForensicArtifact::Service,
                        hive_name,
                        parameters,
                        value,
                        None,
                    );
                    pushed = true;
                }
                if pushed {
                    continue;
                }
                match service.value("DisplayName") {
                    Some(value) => {
                        self.push_value(ForensicArtifact::Service, hive_name, service, value, None)
                    }
                    None => self.push_key(
                        ForensicArtifact::Service,
                        hive_name,
                        service,
                        "",
                        &service.name,
                        nonzero_time(service.last_written),
                    ),
                }
            }
        }
    }

    fn extract_recent_files(&mut self, hive: &RegistryHive, hive_name: &str) {
        let Some(key) =
            hive.find_key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")
        else {
            return;
        };
        self.collect_recent_docs(key, hive_name);
    }

    fn collect_recent_docs(&mut self, key: &Key, hive_name: &str) {
        for value in &key.values {
            if value.name.eq_ignore_ascii_case("MRUListEx") {
                continue;
            }
            self.push_value(
                ForensicArtifact::RecentFile,
                hive_name,
                key,
                value,
                nonzero_time(key.last_written),
            );
        }
        for subkey in &key.subkeys {
            self.collect_recent_docs(subkey, hive_name);
        }
    }
}

fn hive_label(hive: &RegistryHive) -> String {
    let name = if hive.header.file_name.is_empty() {
        hive.root.name.as_str()
    } else {
        hive.header.file_name.as_str()
    };
    clean(name)
}

fn tree_counts(key: &Key) -> (usize, usize) {
    fn walk(key: &Key, keys: &mut usize, values: &mut usize) {
        *keys = keys.saturating_add(1);
        *values = values.saturating_add(key.values.len());
        for subkey in &key.subkeys {
            walk(subkey, keys, values);
        }
    }
    let mut keys = 0;
    let mut values = 0;
    walk(key, &mut keys, &mut values);
    (keys, values)
}

fn is_control_set_name(name: &str) -> bool {
    match (name.get(..10), name.get(10..)) {
        (Some(prefix), Some(rest)) => {
            prefix.eq_ignore_ascii_case("ControlSet")
                && !rest.is_empty()
                && rest.bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

/// The current control set first (from `Select\Current`), then the others.
fn ordered_control_sets(hive: &RegistryHive) -> Vec<&Key> {
    let current = hive
        .find_key("Select")
        .and_then(|select| select.value("Current"))
        .and_then(Value::as_u32);
    let mut sets: Vec<&Key> = hive
        .root
        .subkeys
        .iter()
        .filter(|key| is_control_set_name(&key.name))
        .collect();
    sets.sort_by_key(|key| {
        let number = key
            .name
            .get(10..)
            .and_then(|digits| digits.parse::<u32>().ok())
            .unwrap_or(u32::MAX);
        (current != Some(number), number)
    });
    sets
}

/// Control set paths, or the root path when a hive has none.
fn control_set_paths(hive: &RegistryHive) -> Vec<String> {
    let sets = ordered_control_sets(hive);
    if sets.is_empty() {
        return vec![hive.root.path.clone()];
    }
    sets.into_iter().map(|key| key.path.clone()).collect()
}

fn join_key_path(parent: &str, child: &str) -> String {
    match (parent.is_empty(), child.is_empty()) {
        (true, _) => child.to_string(),
        (false, true) => parent.to_string(),
        (false, false) => format!("{parent}\\{child}"),
    }
}

/// Keep one display line and cap it: control characters become escapes.
fn clean(text: &str) -> String {
    truncate(&sanitize(text), MAX_STRING_LEN)
}

fn nonzero_time(filetime: u64) -> Option<u64> {
    (filetime != 0).then_some(filetime)
}

fn filetime_from_bytes(data: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = data.get(..8)?.try_into().ok()?;
    nonzero_time(u64::from_le_bytes(bytes))
}

fn unix_seconds_to_filetime(seconds: u32) -> u64 {
    (u64::from(seconds) + FILETIME_UNIX_EPOCH_SECONDS as u64)
        .saturating_mul(FILETIME_TICKS_PER_SECOND)
}

/// A value decoded for an artifact item.
fn artifact_value_text(value: &Value) -> String {
    match value.value_type {
        RegistryType::Sz | RegistryType::ExpandSz => value.as_string().unwrap_or_default(),
        RegistryType::MultiSz => value.as_multi_string().unwrap_or_default().join("; "),
        RegistryType::Dword | RegistryType::DwordBigEndian => value
            .as_u32()
            .map_or_else(|| hex_or_empty(value.data()), |number| number.to_string()),
        RegistryType::Qword => value
            .as_u64()
            .map_or_else(|| hex_or_empty(value.data()), |number| number.to_string()),
        RegistryType::Link => decode_utf16z(value.data()),
        RegistryType::Binary | RegistryType::None => {
            binary_text(value.data()).unwrap_or_else(|| hex_or_empty(value.data()))
        }
        _ => hex_or_empty(value.data()),
    }
}

/// UTF-16LE text when the bytes plausibly hold some, e.g. a volume path or a
/// file name; binary data such as a disk signature stays hex.
fn binary_text(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let text = decode_utf16z(data);
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let printable = text.chars().all(|character| !character.is_control());
    let textual = text.contains(['\\', '/', '{', '.'])
        || text
            .chars()
            .all(|character| character.is_ascii_graphic() || character == ' ');
    (printable && textual).then(|| text.to_string())
}

/// Escape a string as a JSON string literal.
fn push_json_string(out: &mut String, text: &str) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", control as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}
