//! Ingest pipeline: forensic modules run over a queue of evidence items.
//!
//! The model follows Autopsy's ingest framework. A [`Module`] reads one
//! [`IngestItem`] and writes typed [`IngestRecord`]s into an [`IngestSink`];
//! an [`IngestJob`] runs a list of modules over a queue of items, reports
//! [`IngestProgress`], honours cancellation through a [`CancelToken`], and
//! collects a module's failures per item instead of aborting the run.
//!
//! Everything is bounded: a queue holds at most [`MAX_ITEMS`] items, one run
//! reads at most [`MAX_TOTAL_BYTES`] item bytes and keeps at most
//! [`MAX_RECORDS`] records, and the parsers behind the built-in modules have
//! their own caps. Every record carries the queue index of its item, the
//! module name and a per-module sequence number, and a report sorts by that
//! key, so equal input gives equal output whatever order the modules ran in.
//!
//! The built-in modules wrap the crate's parsers through their public APIs:
//! [`FileTypeModule`] (`filetype`), [`HashModule`] (`checksums`),
//! [`KnownFileModule`] (`hashset`), [`YaraModule`] (`signatures`),
//! [`SigmaModule`] (`sigma` over `evtx`), [`ArtifactModule`] (`artifacts`) and
//! [`TimelineModule`] (`events`).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::artifacts::{self, ArtifactKind};
use crate::checksums::Algorithm;
use crate::events::{self, Event, Timeline};
use crate::evtx::{Evtx, find_gaps};
use crate::filetype::{self, Category, Confidence};
use crate::hashset::{HashCategory, KnownFiles};
use crate::registry::RegistryHive;
use crate::schtask::{ScheduledTask, is_task_xml};
use crate::sigma::{SigmaError, SigmaLevel, SigmaRuleSet};
use crate::signatures::{YaraError, YaraRuleSet};

/// The most items one job queue holds.
pub const MAX_ITEMS: usize = 100_000;

/// The most item bytes one run reads.
pub const MAX_TOTAL_BYTES: u64 = 1 << 30;

/// The most records one run keeps.
pub const MAX_RECORDS: usize = 1_000_000;

/// The on-disk signature of a Windows Event Log file, repeated here because
/// `evtx` keeps its own constant private.
const EVTX_MAGIC: &[u8] = b"ElfFile\0";

/// The on-disk signature of a registry hive, repeated here because
/// `registry` keeps its own constant private.
const HIVE_MAGIC: &[u8] = b"regf";

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

/// One piece of evidence handed to the pipeline.
///
/// `size` and `sha256` are derived by [`IngestItem::new`], so they always
/// describe `bytes`; the fields are public so a caller that already has the
/// digest (from an acquisition manifest, say) can fill it in without
/// rehashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestItem {
    /// Where the bytes came from, as shown in reports.
    pub path: String,
    /// The item's content.
    pub bytes: Vec<u8>,
    /// Length of `bytes` in bytes.
    pub size: u64,
    /// SHA-256 of `bytes` as uppercase hex.
    pub sha256: String,
    /// Identifier of the source the item was collected from.
    pub source_id: String,
}

impl IngestItem {
    /// A new item, hashing `bytes` once for `sha256`.
    pub fn new(
        path: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
        source_id: impl Into<String>,
    ) -> IngestItem {
        let bytes = bytes.into();
        IngestItem {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: Algorithm::Sha256.compute(&bytes),
            bytes,
            source_id: source_id.into(),
        }
    }

    /// Length of the content.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the item holds no bytes.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a module did not finish an item.
///
/// A module error never aborts the job: [`IngestJob::run`] records it as a
/// [`ModuleFailure`] and moves on to the next module or item, except for
/// [`IngestError::Cancelled`], which stops the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestError {
    /// The item is not a format this module reads.
    Unsupported { format: String },
    /// A parser rejected the item.
    Parse { format: String, message: String },
    /// The module or job limit stopped the work.
    Limit { what: String, limit: usize },
    /// The job was cancelled while the module ran.
    Cancelled,
}

impl IngestError {
    /// An unsupported-format error.
    pub fn unsupported(format: impl Into<String>) -> IngestError {
        IngestError::Unsupported {
            format: format.into(),
        }
    }

    /// A parse error that keeps the parser's own message.
    pub fn parse(format: impl Into<String>, error: impl fmt::Display) -> IngestError {
        IngestError::Parse {
            format: format.into(),
            message: error.to_string(),
        }
    }

    /// A limit error naming what was capped.
    pub fn limit(what: impl Into<String>, limit: usize) -> IngestError {
        IngestError::Limit {
            what: what.into(),
            limit,
        }
    }

    /// Whether this error means the item's format did not apply.
    pub fn is_unsupported(&self) -> bool {
        matches!(self, IngestError::Unsupported { .. })
    }
}

impl fmt::Display for IngestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IngestError::Unsupported { format } => {
                write!(formatter, "{format} is not supported")
            }
            IngestError::Parse { format, message } => {
                write!(formatter, "cannot parse {format}: {message}")
            }
            IngestError::Limit { what, limit } => {
                write!(formatter, "{what} limit of {limit} reached")
            }
            IngestError::Cancelled => write!(formatter, "the job was cancelled"),
        }
    }
}

impl std::error::Error for IngestError {}

// ---------------------------------------------------------------------------
// Modules
// ---------------------------------------------------------------------------

/// One ingest step: reads an item and writes what it finds into the sink.
///
/// Modules are stateful (a YARA rule set, a known-file set, even just a
/// counter) and run one item at a time in the order they were added to the
/// job. Returning an error records it against the item and module; the job
/// carries on unless the error is [`IngestError::Cancelled`].
pub trait Module {
    /// Short lower-case name, used in records, failures and the summary.
    fn name(&self) -> &str;

    /// One line describing what the module does.
    fn description(&self) -> &str;

    /// Process one item.
    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError>;
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// One entry of a known-file set that a digest matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownMatch {
    /// The digest algorithm that matched.
    pub algorithm: String,
    /// The matching digest as hex.
    pub digest: String,
    /// The file name recorded by the source set.
    pub name: String,
    /// The file size recorded by the source set, 0 when it has none.
    pub size: u64,
    /// The product or source label.
    pub source: String,
}

/// What one module found in one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// A file type identification.
    FileType {
        description: String,
        mime: String,
        extension: Option<String>,
        category: Category,
        confidence: Confidence,
    },
    /// One digest of the item.
    Hash { algorithm: String, digest: String },
    /// The item against a known-file set.
    KnownFile {
        category: HashCategory,
        matches: Vec<KnownMatch>,
    },
    /// One YARA rule match.
    Yara {
        rule: String,
        tags: Vec<String>,
        /// Matched strings as `(identifier, range)`.
        strings: Vec<(String, std::ops::Range<usize>)>,
    },
    /// One Sigma rule match on an event log record.
    Sigma {
        title: String,
        id: String,
        level: SigmaLevel,
        /// Index of the record in the parsed log.
        record_offset: usize,
        event_id: Option<u32>,
    },
    /// One registry artifact.
    Artifact {
        kind: ArtifactKind,
        key: String,
        name: String,
        value: String,
        timestamp: Option<i64>,
    },
    /// One timeline event.
    Event { event: Event },
}

impl RecordKind {
    /// Short lower-case name for summaries.
    pub fn label(&self) -> &'static str {
        match self {
            RecordKind::FileType { .. } => "file-type",
            RecordKind::Hash { .. } => "hash",
            RecordKind::KnownFile { .. } => "known-file",
            RecordKind::Yara { .. } => "yara",
            RecordKind::Sigma { .. } => "sigma",
            RecordKind::Artifact { .. } => "artifact",
            RecordKind::Event { .. } => "event",
        }
    }
}

/// One record with its place in the run: item, module and sequence.
///
/// The tuple `(item, module, sequence)` is the record's deterministic sort
/// key; the job sorts its output by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestRecord {
    /// Index of the item in the job queue.
    pub item: usize,
    /// Name of the module that produced the record.
    pub module: String,
    /// Position within that module's output for the item.
    pub sequence: usize,
    /// What was found.
    pub kind: RecordKind,
}

impl IngestRecord {
    /// One line for a list or report.
    pub fn describe(&self) -> String {
        let detail = match &self.kind {
            RecordKind::FileType {
                description,
                mime,
                category,
                confidence,
                ..
            } => format!(
                "file-type {description} ({mime}), {} / {confidence:?} confidence",
                category.label()
            ),
            RecordKind::Hash { algorithm, digest } => {
                format!("hash {algorithm} = {digest}")
            }
            RecordKind::KnownFile { category, matches } => format!(
                "known-file {} ({} match{})",
                category.label(),
                matches.len(),
                if matches.len() == 1 { "" } else { "es" }
            ),
            RecordKind::Yara {
                rule,
                tags,
                strings,
            } => format!(
                "yara {rule} tags [{}] ({} string match{})",
                tags.join(", "),
                strings.len(),
                if strings.len() == 1 { "" } else { "es" }
            ),
            RecordKind::Sigma {
                title,
                level,
                record_offset,
                event_id,
                ..
            } => format!(
                "sigma {title} [{}] record {record_offset} event {}",
                level.label(),
                event_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "none".to_string())
            ),
            RecordKind::Artifact {
                kind,
                key,
                name,
                value,
                timestamp,
            } => {
                let mut text = format!("artifact {} {key}\\{name} = {value}", kind.label());
                if let Some(timestamp) = timestamp {
                    let _ = write!(text, " (timestamp {timestamp})");
                }
                text
            }
            RecordKind::Event { event } => format!(
                "event {} {} {}: {}",
                event.timestamp,
                event.source.label(),
                event.subject,
                event.detail
            ),
        };
        format!("item {} [{}]: {detail}", self.item, self.module)
    }
}

// ---------------------------------------------------------------------------
// Sink
// ---------------------------------------------------------------------------

/// Where modules write their records, bounded by a record limit.
///
/// The job owns one sink for the whole run and stamps every record with the
/// current item index, module name and a per-module sequence number.
#[derive(Clone, Debug)]
pub struct IngestSink {
    records: Vec<IngestRecord>,
    item: usize,
    module: String,
    sequence: usize,
    limit: usize,
    truncated: bool,
}

impl IngestSink {
    /// A sink with the default limit.
    pub fn new() -> IngestSink {
        IngestSink::with_limit(MAX_RECORDS)
    }

    /// A sink that keeps at most `limit` records.
    pub fn with_limit(limit: usize) -> IngestSink {
        IngestSink {
            records: Vec::new(),
            item: 0,
            module: String::new(),
            sequence: 0,
            limit,
            truncated: false,
        }
    }

    /// The records kept so far, in emission order.
    pub fn records(&self) -> &[IngestRecord] {
        &self.records
    }

    /// How many records were kept.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no record was kept.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether the limit refused a record.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The record limit.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Add a record. Returns false when the sink is full, and keeps
    /// [`IngestSink::truncated`] set from then on.
    pub fn push(&mut self, kind: RecordKind) -> bool {
        if self.records.len() >= self.limit {
            self.truncated = true;
            return false;
        }
        self.records.push(IngestRecord {
            item: self.item,
            module: self.module.clone(),
            sequence: self.sequence,
            kind,
        });
        self.sequence += 1;
        true
    }

    /// Start a module's output for one item.
    fn begin(&mut self, item: usize, module: &str) {
        self.item = item;
        self.module.clear();
        self.module.push_str(module);
        self.sequence = 0;
    }
}

impl Default for IngestSink {
    fn default() -> IngestSink {
        IngestSink::new()
    }
}

// ---------------------------------------------------------------------------
// Progress and cancellation
// ---------------------------------------------------------------------------

/// A snapshot of a running job.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestProgress {
    /// Items fully attempted so far.
    pub processed: usize,
    /// Items in the queue.
    pub total: usize,
    /// Module currently running, empty between items.
    pub current_module: String,
}

impl IngestProgress {
    /// Completion between 0 and 1; a job with no items is complete.
    pub fn fraction(&self) -> f64 {
        if self.total == 0 {
            1.0
        } else {
            self.processed.min(self.total) as f64 / self.total as f64
        }
    }
}

/// A shared cancellation flag.
///
/// Clone the job's token with [`IngestJob::cancel_token`] and set it from
/// another thread or from inside a module; the job checks it between items
/// and between modules.
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    /// A fresh, uncancelled token.
    pub fn new() -> CancelToken {
        CancelToken::default()
    }

    /// Ask the job to stop.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// Limits and failures
// ---------------------------------------------------------------------------

/// Bounds one job enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngestLimits {
    /// Most items the queue accepts.
    pub max_items: usize,
    /// Most item bytes one run reads.
    pub max_bytes: u64,
    /// Most records one run keeps.
    pub max_records: usize,
}

impl Default for IngestLimits {
    fn default() -> IngestLimits {
        IngestLimits {
            max_items: MAX_ITEMS,
            max_bytes: MAX_TOTAL_BYTES,
            max_records: MAX_RECORDS,
        }
    }
}

/// One module error, tied to the item it happened on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleFailure {
    /// Index of the item in the job queue.
    pub item: usize,
    /// Path of the item.
    pub path: String,
    /// Name of the failing module.
    pub module: String,
    /// What went wrong.
    pub error: IngestError,
}

impl ModuleFailure {
    /// One line for a list or report.
    pub fn describe(&self) -> String {
        format!(
            "item {} [{}] {}: {}",
            self.item, self.module, self.path, self.error
        )
    }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

/// What one run produced.
#[derive(Clone, Debug, Default)]
pub struct IngestReport {
    /// Records in deterministic `(item, module, sequence)` order.
    pub records: Vec<IngestRecord>,
    /// Module errors, in the order they happened.
    pub failures: Vec<ModuleFailure>,
    /// Items fully attempted.
    pub items_processed: usize,
    /// Items never started because of cancellation or the byte limit.
    pub items_skipped: usize,
    /// Item bytes read.
    pub bytes_processed: u64,
    /// Whether cancellation stopped the run.
    pub cancelled: bool,
    /// Whether the record limit refused output.
    pub records_truncated: bool,
    /// Whether the byte limit stopped the run.
    pub bytes_truncated: bool,
    /// Final progress state.
    pub progress: IngestProgress,
}

impl IngestReport {
    /// The records, in deterministic order.
    pub fn records(&self) -> &[IngestRecord] {
        &self.records
    }

    /// The module failures.
    pub fn failures(&self) -> &[ModuleFailure] {
        &self.failures
    }

    /// Whether either limit truncated the run.
    pub fn is_truncated(&self) -> bool {
        self.records_truncated || self.bytes_truncated
    }

    /// Records per module, ordered by module name.
    pub fn module_counts(&self) -> BTreeMap<&str, usize> {
        let mut counts = BTreeMap::new();
        for record in &self.records {
            *counts.entry(record.module.as_str()).or_insert(0) += 1;
        }
        counts
    }

    /// Records per kind, ordered by label.
    pub fn kind_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for record in &self.records {
            *counts.entry(record.kind.label()).or_insert(0) += 1;
        }
        counts
    }

    /// The event records gathered into a timeline.
    pub fn timeline(&self) -> Timeline {
        let mut timeline = Timeline::new();
        for record in &self.records {
            if let RecordKind::Event { event } = &record.kind
                && !timeline.add(event.clone())
            {
                break;
            }
        }
        timeline
    }

    /// The timeline as text, sorted by time.
    pub fn timeline_text(&self) -> String {
        self.timeline().to_text()
    }

    /// A deterministic text summary: counters, per-module and per-kind
    /// record counts, the timeline size and every failure.
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "ingest summary");
        let _ = writeln!(
            out,
            "  items: {} processed, {} skipped",
            self.items_processed, self.items_skipped
        );
        let _ = writeln!(
            out,
            "  bytes: {}{}",
            self.bytes_processed,
            if self.bytes_truncated {
                " (byte limit reached)"
            } else {
                ""
            }
        );
        let _ = writeln!(
            out,
            "  records: {}{}",
            self.records.len(),
            if self.records_truncated {
                " (record limit reached)"
            } else {
                ""
            }
        );
        let _ = writeln!(out, "  failures: {}", self.failures.len());
        let _ = writeln!(
            out,
            "  cancelled: {}",
            if self.cancelled { "yes" } else { "no" }
        );
        if !self.records.is_empty() {
            let _ = writeln!(out, "  modules:");
            for (module, count) in self.module_counts() {
                let _ = writeln!(out, "    {module}: {count}");
            }
            let _ = writeln!(out, "  record kinds:");
            for (kind, count) in self.kind_counts() {
                let _ = writeln!(out, "    {kind}: {count}");
            }
        }
        let timeline = self.timeline();
        let _ = write!(out, "  timeline: {} event(s)", timeline.len());
        if !timeline.is_empty() {
            let counts: Vec<String> = timeline
                .counts()
                .into_iter()
                .map(|(source, count)| format!("{} {count}", source.label()))
                .collect();
            let _ = write!(out, " ({})", counts.join(", "));
        }
        let _ = writeln!(out);
        for failure in &self.failures {
            let _ = writeln!(out, "  failure: {}", failure.describe());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Job
// ---------------------------------------------------------------------------

/// Runs a list of modules over a queue of items.
///
/// ```no_run
/// # use hexcraft::ingest::{IngestItem, IngestJob, FileTypeModule};
/// let mut job = IngestJob::new();
/// job.add_module(FileTypeModule::new());
/// job.add_item(IngestItem::new("evidence.bin", vec![0u8; 16], "disk-1"));
/// let report = job.run();
/// println!("{}", report.summary());
/// ```
#[derive(Default)]
pub struct IngestJob {
    modules: Vec<Box<dyn Module>>,
    queue: Vec<IngestItem>,
    limits: IngestLimits,
    cancel: CancelToken,
    progress: IngestProgress,
}

impl IngestJob {
    /// An empty job with the default limits.
    pub fn new() -> IngestJob {
        IngestJob::default()
    }

    /// An empty job with explicit limits.
    pub fn with_limits(limits: IngestLimits) -> IngestJob {
        IngestJob {
            limits,
            ..IngestJob::default()
        }
    }

    /// The job's limits.
    pub fn limits(&self) -> IngestLimits {
        self.limits
    }

    /// Replace the limits. Items already queued stay; new items are checked
    /// against the new item limit when they are added.
    pub fn set_limits(&mut self, limits: IngestLimits) {
        self.limits = limits;
    }

    /// Add one module, run in the order added.
    pub fn add_module<M: Module + 'static>(&mut self, module: M) -> &mut IngestJob {
        self.modules.push(Box::new(module));
        self
    }

    /// The names of the modules, in run order.
    pub fn module_names(&self) -> Vec<&str> {
        self.modules.iter().map(|module| module.name()).collect()
    }

    /// Queue one item. Returns false when the item limit is reached.
    pub fn add_item(&mut self, item: IngestItem) -> bool {
        if self.queue.len() >= self.limits.max_items {
            return false;
        }
        self.queue.push(item);
        self.progress.total = self.queue.len();
        true
    }

    /// Queue items until the item limit is reached, returning how many were
    /// added.
    pub fn add_items(&mut self, items: impl IntoIterator<Item = IngestItem>) -> usize {
        let mut added = 0;
        for item in items {
            if !self.add_item(item) {
                break;
            }
            added += 1;
        }
        added
    }

    /// The queued items.
    pub fn items(&self) -> &[IngestItem] {
        &self.queue
    }

    /// How many items are queued.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether no item is queued.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// The current progress snapshot.
    pub fn progress(&self) -> &IngestProgress {
        &self.progress
    }

    /// A handle that can cancel this job, from another thread or a module.
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }

    /// Cancels the job through its own token.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Run every module over every queued item and report what happened.
    pub fn run(self) -> IngestReport {
        self.run_with_progress(|_| {})
    }

    /// Like [`IngestJob::run`], calling `observer` with a progress snapshot
    /// before each module and after each item.
    pub fn run_with_progress(self, mut observer: impl FnMut(&IngestProgress)) -> IngestReport {
        let IngestJob {
            mut modules,
            queue,
            limits,
            cancel,
            mut progress,
        } = self;
        progress.processed = 0;
        progress.total = queue.len();
        progress.current_module.clear();

        let mut sink = IngestSink::with_limit(limits.max_records);
        let mut failures = Vec::new();
        let mut bytes_processed = 0u64;
        let mut items_processed = 0usize;
        let mut items_skipped = 0usize;
        let mut cancelled = false;
        let mut bytes_truncated = false;

        for (item_index, item) in queue.iter().enumerate() {
            if cancel.is_cancelled() {
                cancelled = true;
                items_skipped += queue.len() - item_index;
                break;
            }
            if bytes_processed.saturating_add(item.size) > limits.max_bytes {
                bytes_truncated = true;
                items_skipped += queue.len() - item_index;
                break;
            }
            bytes_processed += item.size;

            let mut stopped = false;
            for module in &mut modules {
                if cancel.is_cancelled() {
                    cancelled = true;
                    stopped = true;
                    break;
                }
                progress.current_module.clear();
                progress.current_module.push_str(module.name());
                observer(&progress);
                sink.begin(item_index, module.name());
                match module.process(item, &mut sink) {
                    Ok(()) => {}
                    Err(IngestError::Cancelled) => {
                        cancelled = true;
                        stopped = true;
                        break;
                    }
                    Err(error) => failures.push(ModuleFailure {
                        item: item_index,
                        path: item.path.clone(),
                        module: module.name().to_string(),
                        error,
                    }),
                }
            }

            items_processed += 1;
            progress.processed = items_processed;
            progress.current_module.clear();
            observer(&progress);
            if stopped {
                items_skipped += queue.len() - item_index - 1;
                break;
            }
        }
        progress.current_module.clear();

        let IngestSink {
            mut records,
            truncated,
            ..
        } = sink;
        records.sort_by(|left, right| {
            left.item
                .cmp(&right.item)
                .then_with(|| left.module.cmp(&right.module))
                .then_with(|| left.sequence.cmp(&right.sequence))
        });
        IngestReport {
            records,
            failures,
            items_processed,
            items_skipped,
            bytes_processed,
            cancelled,
            records_truncated: truncated,
            bytes_truncated,
            progress,
        }
    }
}

// ---------------------------------------------------------------------------
// Built-in modules
// ---------------------------------------------------------------------------

/// Identifies each item's type with [`filetype::identify`].
#[derive(Clone, Copy, Debug, Default)]
pub struct FileTypeModule;

impl FileTypeModule {
    pub fn new() -> FileTypeModule {
        FileTypeModule
    }
}

impl Module for FileTypeModule {
    fn name(&self) -> &str {
        "filetype"
    }

    fn description(&self) -> &str {
        "Identifies an item's type from its content."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        let file_type = filetype::identify(&item.bytes);
        sink.push(RecordKind::FileType {
            description: file_type.description,
            mime: file_type.mime,
            extension: file_type.extension,
            category: file_type.category,
            confidence: file_type.confidence,
        });
        Ok(())
    }
}

/// Computes digests of each item with [`checksums::Algorithm`](Algorithm).
///
/// The default algorithms are MD5, SHA-1 and SHA-256, the set known-file
/// lists and reputation services use.
#[derive(Clone, Debug)]
pub struct HashModule {
    algorithms: Vec<Algorithm>,
}

impl HashModule {
    /// A module computing MD5, SHA-1 and SHA-256.
    pub fn new() -> HashModule {
        HashModule::with_algorithms([Algorithm::Md5, Algorithm::Sha1, Algorithm::Sha256])
    }

    /// A module computing exactly `algorithms`, in the given order.
    pub fn with_algorithms(algorithms: impl IntoIterator<Item = Algorithm>) -> HashModule {
        HashModule {
            algorithms: algorithms.into_iter().collect(),
        }
    }

    /// The algorithms this module computes.
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }
}

impl Default for HashModule {
    fn default() -> HashModule {
        HashModule::new()
    }
}

impl Module for HashModule {
    fn name(&self) -> &str {
        "hashes"
    }

    fn description(&self) -> &str {
        "Computes cryptographic digests of each item."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        for algorithm in &self.algorithms {
            if !sink.push(RecordKind::Hash {
                algorithm: algorithm.label().to_string(),
                digest: algorithm.compute(&item.bytes),
            }) {
                break;
            }
        }
        Ok(())
    }
}

/// Classifies each item against a [`KnownFiles`] hash set.
///
/// The set is consulted through [`KnownFiles::classify`] for the verdict and
/// [`KnownFiles::find`] for the metadata of each matching digest.
#[derive(Clone, Debug)]
pub struct KnownFileModule {
    set: KnownFiles,
    algorithms: Vec<Algorithm>,
}

impl KnownFileModule {
    /// A module looking up MD5, SHA-1 and SHA-256 in `set`.
    pub fn new(set: KnownFiles) -> KnownFileModule {
        KnownFileModule {
            set,
            algorithms: vec![Algorithm::Md5, Algorithm::Sha1, Algorithm::Sha256],
        }
    }

    /// Look up exactly `algorithms` instead.
    pub fn with_algorithms(mut self, algorithms: impl IntoIterator<Item = Algorithm>) -> Self {
        self.algorithms = algorithms.into_iter().collect();
        self
    }

    /// The known-file set.
    pub fn set(&self) -> &KnownFiles {
        &self.set
    }

    /// The algorithms this module looks up.
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }
}

impl Module for KnownFileModule {
    fn name(&self) -> &str {
        "known-files"
    }

    fn description(&self) -> &str {
        "Classifies items against a known-file hash set."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        let digests: Vec<(Algorithm, String)> = self
            .algorithms
            .iter()
            .map(|algorithm| (*algorithm, algorithm.compute(&item.bytes)))
            .collect();
        let category = self.set.classify(&digests);
        let matches = digests
            .iter()
            .filter_map(|(algorithm, digest)| {
                let entry = self.set.find(*algorithm, digest)?;
                Some(KnownMatch {
                    algorithm: entry.algorithm.label().to_string(),
                    digest: digest.clone(),
                    name: entry.name.clone(),
                    size: entry.size,
                    source: entry.source.clone(),
                })
            })
            .collect();
        sink.push(RecordKind::KnownFile { category, matches });
        Ok(())
    }
}

/// Scans each item with a [`YaraRuleSet`].
#[derive(Clone, Debug, Default)]
pub struct YaraModule {
    rules: YaraRuleSet,
}

impl YaraModule {
    /// A module scanning with `rules`.
    pub fn new(rules: YaraRuleSet) -> YaraModule {
        YaraModule { rules }
    }

    /// Parse one rule and add it to the set.
    pub fn add_rule(&mut self, source: &str) -> Result<(), YaraError> {
        self.rules.add_rule(source)
    }

    /// The rule set.
    pub fn rules(&self) -> &YaraRuleSet {
        &self.rules
    }
}

impl Module for YaraModule {
    fn name(&self) -> &str {
        "yara"
    }

    fn description(&self) -> &str {
        "Scans items with YARA rules."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        for found in self.rules.scan(&item.bytes) {
            if !sink.push(RecordKind::Yara {
                rule: found.rule,
                tags: found.tags,
                strings: found.strings,
            }) {
                break;
            }
        }
        Ok(())
    }
}

/// Matches a [`SigmaRuleSet`] against the records of EVTX items.
///
/// Items that do not start with the event log signature are skipped; an item
/// that has the signature but does not parse is an error.
#[derive(Clone, Debug, Default)]
pub struct SigmaModule {
    rules: SigmaRuleSet,
}

impl SigmaModule {
    /// A module matching `rules`.
    pub fn new(rules: SigmaRuleSet) -> SigmaModule {
        SigmaModule { rules }
    }

    /// Load rules from YAML.
    pub fn from_yaml(yaml: &str) -> Result<SigmaModule, SigmaError> {
        Ok(SigmaModule {
            rules: SigmaRuleSet::from_yaml(yaml)?,
        })
    }

    /// Add every rule document in `yaml`, returning how many were added.
    pub fn add_yaml(&mut self, yaml: &str) -> Result<usize, SigmaError> {
        self.rules.add_yaml(yaml)
    }

    /// The rule set.
    pub fn rules(&self) -> &SigmaRuleSet {
        &self.rules
    }
}

impl Module for SigmaModule {
    fn name(&self) -> &str {
        "sigma"
    }

    fn description(&self) -> &str {
        "Matches Sigma rules against Windows Event Log records."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        let Some(log) = parse_evtx(item)? else {
            return Ok(());
        };
        let records = log.records();
        for found in self.rules.match_events(&records) {
            if !sink.push(RecordKind::Sigma {
                title: found.rule_title,
                id: found.rule_id,
                level: found.level,
                record_offset: found.record_offset,
                event_id: found.event_id,
            }) {
                break;
            }
        }
        Ok(())
    }
}

/// Extracts registry forensic artifacts from hive items.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArtifactModule;

impl ArtifactModule {
    pub fn new() -> ArtifactModule {
        ArtifactModule
    }
}

impl Module for ArtifactModule {
    fn name(&self) -> &str {
        "artifacts"
    }

    fn description(&self) -> &str {
        "Extracts registry forensic artifacts from hive items."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        let Some(hive) = parse_hive(item)? else {
            return Ok(());
        };
        for entry in artifacts::extract_all(&hive) {
            if !sink.push(RecordKind::Artifact {
                kind: entry.kind,
                key: entry.key,
                name: entry.name,
                value: entry.value,
                timestamp: entry.timestamp,
            }) {
                break;
            }
        }
        Ok(())
    }
}

/// Emits timeline events from event logs, registry hives and scheduled tasks.
///
/// Event log records go through [`events::from_evtx`]; registry artifacts go
/// through [`events::from_registry_artifacts`], which keeps only artifacts
/// that carry a timestamp. The [`IngestReport`] gathers the emitted events
/// into a [`Timeline`] again.
#[derive(Clone, Copy, Debug, Default)]
pub struct TimelineModule;

impl TimelineModule {
    pub fn new() -> TimelineModule {
        TimelineModule
    }
}

impl Module for TimelineModule {
    fn name(&self) -> &str {
        "timeline"
    }

    fn description(&self) -> &str {
        "Emits timeline events from event logs, registry hives and scheduled tasks."
    }

    fn process(&mut self, item: &IngestItem, sink: &mut IngestSink) -> Result<(), IngestError> {
        let events = if let Some(log) = parse_evtx(item)? {
            let records = log.records();
            let mut events = events::from_evtx(&records);
            events.extend(events::from_evtx_gaps(&find_gaps(&records, 0)));
            events
        } else if let Some(hive) = parse_hive(item)? {
            events::from_registry_artifacts(&artifacts::extract_all(&hive))
        } else if let Some(task) = parse_task(item)? {
            events::from_scheduled_task(&task)
        } else {
            Vec::new()
        };
        for event in events {
            if !sink.push(RecordKind::Event { event }) {
                break;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse an item as EVTX when it has the signature; `None` otherwise.
fn parse_evtx(item: &IngestItem) -> Result<Option<Evtx>, IngestError> {
    if !item.bytes.starts_with(EVTX_MAGIC) {
        return Ok(None);
    }
    Evtx::parse(&item.bytes)
        .map(Some)
        .map_err(|error| IngestError::parse("EVTX", error))
}

/// Parse an item as a scheduled task when it looks like one; `None` otherwise.
fn parse_task(item: &IngestItem) -> Result<Option<ScheduledTask>, IngestError> {
    if !is_task_xml(&item.bytes) {
        return Ok(None);
    }
    ScheduledTask::parse(&item.bytes)
        .map(Some)
        .map_err(|error| IngestError::parse("scheduled task", error))
}

/// Parse an item as a registry hive when it has the signature; `None`
/// otherwise.
fn parse_hive(item: &IngestItem) -> Result<Option<RegistryHive>, IngestError> {
    if !item.bytes.starts_with(HIVE_MAGIC) {
        return Ok(None);
    }
    RegistryHive::parse(&item.bytes)
        .map(Some)
        .map_err(|error| IngestError::parse("registry hive", error))
}
