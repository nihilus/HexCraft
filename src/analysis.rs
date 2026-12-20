//! One-shot analysis of a disk image: partitions, encryption, carving and
//! hashes, collected into a report.
//!
//! [`analyze`] combines the partition table parser, the encryption detector,
//! the forensics carver and the checksum table into one [`ImageAnalysis`],
//! which can render itself as text or HTML. The other public pieces are the
//! building blocks: entropy profiling ([`entropy_profile`],
//! [`entropy_regions`]) for spotting compressed or encrypted areas, content
//! findings ([`Finding`]) for the case timeline, and
//! [`find_lost_partitions`] for filesystems the partition table does not
//! mention.

use crate::checksums::{self, Algorithm};
use crate::encryption::{self, EncryptionInfo};
use crate::forensics::{self, CarvedFile};
use crate::partition::{self, PartitionTable, Scheme};
use std::collections::BTreeMap;
use std::ops::Range;

/// What was found inside one partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionAnalysis {
    /// 1-based slot from the partition table.
    pub index: usize,
    /// Absolute byte offset of the partition in the image.
    pub start: usize,
    /// Length of the part of the partition that lies inside the image.
    pub len: usize,
    /// Partition scheme the entry came from.
    pub scheme: Scheme,
    /// Type name of the entry, as the scheme names it.
    pub type_name: String,
    /// Volume or entry name; empty when the table carries none.
    pub name: String,
    /// Encryption headers found inside the partition.
    pub encryption: Vec<EncryptionInfo>,
    /// Files carved out of the partition, offsets absolute in the image.
    pub carved: Vec<CarvedFile>,
}

/// How sure a signature scan is about a filesystem start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// The signature matched but the structure was not checked.
    Low,
    /// The signature matched, structure unchecked or partly checked.
    Medium,
    /// The signature matched and the boot sector or metadata is consistent.
    High,
}

impl Confidence {
    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// A filesystem found by scanning, outside any known partition: a lost or
/// deleted partition, or a whole-disk filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LostPartition {
    /// Absolute byte offset in the image.
    pub offset: usize,
    /// Filesystem name, such as `NTFS` or `ext2/3/4`.
    pub kind: &'static str,
    /// Size the on-disk metadata declares, in bytes.
    pub size_hint: Option<usize>,
    /// How sure the signature scan is.
    pub confidence: Confidence,
}

/// Shannon entropy (bits per byte) per block, for spotting compressed,
/// encrypted or otherwise high-entropy regions - the binwalk-style view.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntropyProfile {
    /// Bytes per block the profile was computed over.
    pub block_size: usize,
    /// Shannon entropy per block, in bits per byte (0.0 to 8.0).
    pub blocks: Vec<f64>,
}

/// A one-line bar chart of entropy `values` in bits per byte, downsampled to
/// `width` characters.
///
/// Each column takes the highest value it covers, so spikes survive the
/// downsample. Values are read on a 0 to 8 bits-per-byte scale; anything
/// outside it is clamped. Empty values or a zero width give an empty string.
pub fn sparkline(values: &[f64], width: usize) -> String {
    const LEVELS: &[u8] = b" .:-=+*#%@";
    if values.is_empty() || width == 0 {
        return String::new();
    }
    (0..width)
        .map(|column| {
            let start = column * values.len() / width;
            let end = ((column + 1) * values.len() / width).max(start + 1);
            let value = values[start..end.min(values.len())]
                .iter()
                .copied()
                .fold(0.0, f64::max);
            let level = ((value / 8.0) * (LEVELS.len() - 1) as f64).round() as usize;
            LEVELS[level.min(LEVELS.len() - 1)] as char
        })
        .collect()
}

impl EntropyProfile {
    /// Mean block entropy, 0.0 for an empty profile.
    pub fn mean(&self) -> f64 {
        if self.blocks.is_empty() {
            return 0.0;
        }
        self.blocks.iter().sum::<f64>() / self.blocks.len() as f64
    }

    /// Highest block entropy, 0.0 for an empty profile.
    pub fn max(&self) -> f64 {
        self.blocks.iter().copied().fold(0.0, f64::max)
    }

    /// A one-line bar chart, downsampled to `width` characters.
    pub fn sparkline(&self, width: usize) -> String {
        sparkline(&self.blocks, width)
    }

    /// Byte ranges whose entropy is at or above `threshold`.
    pub fn high_entropy_ranges(&self, threshold: f64) -> Vec<Range<usize>> {
        let mut ranges = Vec::new();
        let mut start: Option<usize> = None;
        for (index, &value) in self.blocks.iter().enumerate() {
            match (value >= threshold, start) {
                (true, None) => start = Some(index),
                (false, Some(first)) => {
                    ranges.push(first * self.block_size..index * self.block_size);
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(first) = start {
            ranges.push(first * self.block_size..self.blocks.len() * self.block_size);
        }
        ranges
    }
}

/// Entropy of each block, with the block size raised so that at most
/// `max_blocks` are computed for very large images.
///
/// Starts at 4096-byte blocks and doubles the size until the block count fits,
/// so `block_size` in the result can be larger than 4096. An empty input or
/// `max_blocks == 0` gives an empty profile.
///
/// # Example
///
/// ```
/// use hexcraft::analysis::entropy_profile;
///
/// // A page of zero bytes has no entropy at all.
/// let profile = entropy_profile(&[0u8; 8192], 512);
/// assert_eq!(profile.block_size, 4096);
/// assert_eq!(profile.mean(), 0.0);
/// ```
pub fn entropy_profile(bytes: &[u8], max_blocks: usize) -> EntropyProfile {
    if bytes.is_empty() || max_blocks == 0 {
        return EntropyProfile::default();
    }
    let mut block_size = 4096usize;
    while bytes.len().div_ceil(block_size) > max_blocks {
        block_size *= 2;
    }
    let blocks = bytes
        .chunks(block_size)
        .map(|chunk| {
            let mut counts = [0usize; 256];
            for &byte in chunk {
                counts[byte as usize] += 1;
            }
            entropy_of_counts(&counts, chunk.len())
        })
        .collect();
    EntropyProfile { block_size, blocks }
}

/// Shannon entropy in bits per byte of the `window` bytes starting at
/// `offset`, clamped to the input.
///
/// Returns 0.0 when the range holds no bytes, so an offset past the end or a
/// zero window is safe.
pub fn entropy_at(bytes: &[u8], offset: usize, window: usize) -> f64 {
    let start = offset.min(bytes.len());
    let end = start.saturating_add(window).min(bytes.len());
    let slice = &bytes[start..end];
    let mut counts = [0u64; 256];
    for &byte in slice {
        counts[byte as usize] += 1;
    }
    entropy_from(counts, slice.len() as u64)
}

/// Shannon entropy in bits per byte from a byte histogram of `total` bytes.
fn entropy_of_counts(counts: &[usize; 256], total: usize) -> f64 {
    entropy_from(counts.iter().map(|&count| count as u64), total as u64)
}

/// Shannon entropy in bits per symbol from symbol `counts` summing to
/// `total`; 0.0 when `total` is zero.
fn entropy_from(counts: impl IntoIterator<Item = u64>, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    counts
        .into_iter()
        .filter(|&count| count > 0)
        .map(|count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

/// Smallest window [`entropy_regions`] uses, in bytes.
pub const MIN_ENTROPY_WINDOW: usize = 64;
/// Largest window [`entropy_regions`] uses, in bytes.
pub const MAX_ENTROPY_WINDOW: usize = 1024 * 1024;
/// Window [`entropy_summary`] uses, in bytes.
pub const DEFAULT_ENTROPY_WINDOW: usize = 4096;
/// Most bytes one entropy-region scan examines.
pub const MAX_ENTROPY_BYTES: usize = 64 * 1024 * 1024;
/// Most regions one entropy-region scan returns.
pub const MAX_ENTROPY_REGIONS: usize = 1024;
/// At or above this entropy (bits per byte) a region counts as structured.
pub const ENTROPY_STRUCTURED_MIN: f64 = 6.0;
/// At or above this entropy (bits per byte) a region is near-random:
/// compressed, encrypted or packed.
pub const ENTROPY_RANDOM_MIN: f64 = 7.5;

/// How an entropy region reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyClass {
    /// Low entropy: text, padding or other repetitive data.
    Text,
    /// Medium entropy: structured binary data.
    Structured,
    /// Near-random: compressed, encrypted or packed data.
    Random,
}

impl EntropyClass {
    /// Every class, in increasing entropy order.
    pub const ALL: [EntropyClass; 3] = [
        EntropyClass::Text,
        EntropyClass::Structured,
        EntropyClass::Random,
    ];

    /// The class of `entropy` bits per byte.
    pub fn from_entropy(entropy: f64) -> Self {
        if entropy >= ENTROPY_RANDOM_MIN {
            EntropyClass::Random
        } else if entropy >= ENTROPY_STRUCTURED_MIN {
            EntropyClass::Structured
        } else {
            EntropyClass::Text
        }
    }

    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            EntropyClass::Text => "text",
            EntropyClass::Structured => "structured",
            EntropyClass::Random => "random",
        }
    }
}

/// One run of adjacent windows with the same [`EntropyClass`].
#[derive(Clone, Debug, PartialEq)]
pub struct EntropyRegion {
    /// Byte range in the analysed input.
    pub range: Range<usize>,
    /// Mean window entropy over the run, in bits per byte.
    pub entropy: f64,
    /// The class every window of the run shares.
    pub class: EntropyClass,
}

impl EntropyRegion {
    /// Length of the region in bytes.
    pub fn len(&self) -> usize {
        self.range.end - self.range.start
    }

    /// Whether the region covers no bytes, which a scan does not produce.
    pub fn is_empty(&self) -> bool {
        self.range.is_empty()
    }
}

/// Limits for [`entropy_regions_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyConfig {
    /// Bytes per window; clamped to [`MIN_ENTROPY_WINDOW`]..=[`MAX_ENTROPY_WINDOW`].
    pub window: usize,
    /// Bytes the window advances each step; clamped to `1..=window`.
    pub step: usize,
    /// Most regions returned; clamped to `1..=`[`MAX_ENTROPY_REGIONS`].
    pub max_regions: usize,
    /// Most input bytes examined; clamped to `1..=`[`MAX_ENTROPY_BYTES`].
    pub max_bytes: usize,
}

impl Default for EntropyConfig {
    fn default() -> Self {
        Self {
            window: DEFAULT_ENTROPY_WINDOW,
            step: DEFAULT_ENTROPY_WINDOW / 2,
            max_regions: MAX_ENTROPY_REGIONS,
            max_bytes: MAX_ENTROPY_BYTES,
        }
    }
}

impl EntropyConfig {
    /// A configuration with `window` bytes per window, half a window per
    /// step and the default caps.
    pub fn new(window: usize) -> Self {
        let window = window.clamp(MIN_ENTROPY_WINDOW, MAX_ENTROPY_WINDOW);
        Self {
            window,
            step: (window / 2).max(1),
            ..Self::default()
        }
    }

    /// The configuration with every field inside its documented bounds.
    pub fn clamped(self) -> Self {
        let window = self.window.clamp(MIN_ENTROPY_WINDOW, MAX_ENTROPY_WINDOW);
        Self {
            window,
            step: self.step.clamp(1, window),
            max_regions: self.max_regions.clamp(1, MAX_ENTROPY_REGIONS),
            max_bytes: self.max_bytes.clamp(1, MAX_ENTROPY_BYTES),
        }
    }
}

/// One run of windows, accumulated before the mean entropy is taken.
struct EntropyRun {
    range: Range<usize>,
    sum: f64,
    windows: usize,
    class: EntropyClass,
}

/// Add one window to the last run when it has the same class and touches it,
/// otherwise start a new run. Returns false when the region cap is reached.
fn push_entropy_run(
    runs: &mut Vec<EntropyRun>,
    range: Range<usize>,
    entropy: f64,
    class: EntropyClass,
    max_regions: usize,
) -> bool {
    if let Some(last) = runs.last_mut()
        && last.class == class
        && range.start <= last.range.end
    {
        last.range.end = last.range.end.max(range.end);
        last.sum += entropy;
        last.windows += 1;
        return true;
    }
    if runs.len() >= max_regions {
        return false;
    }
    runs.push(EntropyRun {
        range,
        sum: entropy,
        windows: 1,
        class,
    });
    true
}

/// Sliding-window entropy regions of `bytes` with `window` bytes per window.
pub fn entropy_regions(bytes: &[u8], window: usize) -> Vec<EntropyRegion> {
    entropy_regions_with(bytes, EntropyConfig::new(window))
}

/// Sliding-window entropy regions of `bytes`, merged into runs of one class.
///
/// The window slides by `config.step` bytes, so its histogram is updated
/// incrementally rather than recounted. Adjacent windows of the same class
/// are merged, and a region's entropy is the mean of its window entropies.
/// Only the first `config.max_bytes` bytes are examined and at most
/// `config.max_regions` regions are returned; scanning stops when a new run
/// would exceed the cap.
pub fn entropy_regions_with(bytes: &[u8], config: EntropyConfig) -> Vec<EntropyRegion> {
    let config = config.clamped();
    let data = &bytes[..bytes.len().min(config.max_bytes)];
    if data.is_empty() {
        return Vec::new();
    }
    let window = config.window.min(data.len());
    let step = config.step.min(window).max(1);
    let mut counts = [0usize; 256];
    for &byte in &data[..window] {
        counts[byte as usize] += 1;
    }
    let mut runs: Vec<EntropyRun> = Vec::new();
    let mut start = 0usize;
    loop {
        let end = start + window;
        let entropy = entropy_of_counts(&counts, window);
        let class = EntropyClass::from_entropy(entropy);
        if !push_entropy_run(&mut runs, start..end, entropy, class, config.max_regions) {
            break;
        }
        if end == data.len() {
            break;
        }
        // A short final slide keeps the last window inside the input, so
        // every byte is covered.
        let advance = step.min(data.len() - end);
        for index in 0..advance {
            counts[data[start + index] as usize] -= 1;
            counts[data[end + index] as usize] += 1;
        }
        start += advance;
    }
    runs.into_iter()
        .map(|run| EntropyRegion {
            range: run.range,
            entropy: run.sum / run.windows as f64,
            class: run.class,
        })
        .collect()
}

/// What a content finding describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// A region whose entropy is typical of structured binary data.
    StructuredRegion,
    /// A near-random region: compressed, encrypted or packed data.
    HighEntropyRegion,
    /// The content's type disagrees with the file name extension.
    ExtensionMismatch,
    /// More than one file format is valid at different offsets.
    Polyglot,
    /// Near-random data where a plain-text extension promises text.
    EntropyContradiction,
}

impl FindingKind {
    /// Every kind, in enum order.
    pub const ALL: [FindingKind; 5] = [
        FindingKind::StructuredRegion,
        FindingKind::HighEntropyRegion,
        FindingKind::ExtensionMismatch,
        FindingKind::Polyglot,
        FindingKind::EntropyContradiction,
    ];

    /// Short lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::StructuredRegion => "structured region",
            FindingKind::HighEntropyRegion => "high-entropy region",
            FindingKind::ExtensionMismatch => "extension mismatch",
            FindingKind::Polyglot => "polyglot",
            FindingKind::EntropyContradiction => "entropy contradiction",
        }
    }
}

/// One content finding: where it was seen, what it is and a one-line detail,
/// in the shape the case timeline consumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Offset from the start of the analysed input.
    pub offset: usize,
    /// What the finding describes.
    pub kind: FindingKind,
    /// One-line human-readable detail.
    pub detail: String,
}

impl Finding {
    /// A finding of `kind` at `offset` with a one-line detail.
    pub fn new(offset: usize, kind: FindingKind, detail: impl Into<String>) -> Self {
        Self {
            offset,
            kind,
            detail: detail.into(),
        }
    }

    /// This finding as a generic timeline event at `timestamp`, with
    /// `subject` (usually the evidence path) as the event's subject.
    ///
    /// The case workflow turns [`crate::events::Event`]s into its own
    /// timeline events, so content findings without a time of their own
    /// travel the same path as parsed events.
    pub fn to_event(&self, timestamp: i64, subject: &str) -> crate::events::Event {
        crate::events::Event::new(
            timestamp,
            crate::events::EventSource::Other,
            crate::events::EventKind::Other,
            subject,
            format!(
                "{} at 0x{:X}: {}",
                self.kind.label(),
                self.offset,
                self.detail
            ),
        )
    }
}

/// The merged entropy regions of an input and the findings among them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EntropySummary {
    /// Every merged region, at most [`MAX_ENTROPY_REGIONS`].
    pub regions: Vec<EntropyRegion>,
    /// The structured and near-random regions as findings.
    pub findings: Vec<Finding>,
}

/// Profile `bytes` with `window` bytes per window and turn every structured
/// or near-random region into a finding.
pub fn entropy_summary(bytes: &[u8], window: usize) -> EntropySummary {
    let regions = entropy_regions(bytes, window);
    let findings = regions
        .iter()
        .filter_map(|region| {
            let kind = match region.class {
                EntropyClass::Text => return None,
                EntropyClass::Structured => FindingKind::StructuredRegion,
                EntropyClass::Random => FindingKind::HighEntropyRegion,
            };
            Some(Finding::new(
                region.range.start,
                kind,
                format!(
                    "{} region of {} bytes (entropy {:.2} bits/byte)",
                    region.class.label(),
                    region.len(),
                    region.entropy
                ),
            ))
        })
        .collect();
    EntropySummary { regions, findings }
}

/// Most bytes the histogram, digram and byte-class helpers examine at once.
pub const MAX_ANALYSIS_BYTES: usize = 64 * 1024 * 1024;
/// Most columns [`ByteHistogram::bars`] draws.
pub const MAX_BARS_WIDTH: usize = 256;
/// Most rows [`ByteHistogram::bars`] draws.
pub const MAX_BARS_HEIGHT: usize = 64;
/// Most pairs [`DigramTable::to_text`] lists.
pub const MAX_DIGRAM_ROWS: usize = 64;

/// How much of a large input the histogram and digram helpers process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleOptions {
    /// Most input bytes examined, from the start of the input; 0 examines
    /// nothing. Values above [`MAX_ANALYSIS_BYTES`] are clamped.
    pub max_bytes: usize,
}

impl Default for SampleOptions {
    fn default() -> Self {
        Self {
            max_bytes: MAX_ANALYSIS_BYTES,
        }
    }
}

impl SampleOptions {
    /// Options that examine at most `max_bytes` bytes.
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes }
    }

    /// The options with `max_bytes` inside `0..=MAX_ANALYSIS_BYTES`.
    pub fn clamped(self) -> Self {
        Self {
            max_bytes: self.max_bytes.min(MAX_ANALYSIS_BYTES),
        }
    }
}

/// The prefix of `bytes` that `options` select.
fn sampled(bytes: &[u8], options: SampleOptions) -> &[u8] {
    &bytes[..bytes.len().min(options.clamped().max_bytes)]
}

/// How often each byte value occurs in an input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteHistogram {
    /// Occurrences of each value, indexed by value.
    pub counts: [u64; 256],
    /// Bytes counted: the sum of `counts`.
    pub total: u64,
}

impl Default for ByteHistogram {
    fn default() -> Self {
        Self {
            counts: [0; 256],
            total: 0,
        }
    }
}

impl ByteHistogram {
    /// Count the byte values of `bytes`, examining at most
    /// [`MAX_ANALYSIS_BYTES`] bytes.
    pub fn of(bytes: &[u8]) -> Self {
        Self::of_sampled(bytes, SampleOptions::default())
    }

    /// Count the byte values of the prefix `options` select.
    pub fn of_sampled(bytes: &[u8], options: SampleOptions) -> Self {
        let mut histogram = Self::default();
        for &byte in sampled(bytes, options) {
            histogram.counts[byte as usize] += 1;
            histogram.total += 1;
        }
        histogram
    }

    /// Highest count of any byte value, 0 for an empty histogram.
    pub fn max(&self) -> u64 {
        self.counts.iter().copied().max().unwrap_or(0)
    }

    /// Lowest count of a byte value that occurs, 0 for an empty histogram.
    pub fn min(&self) -> u64 {
        self.counts
            .iter()
            .copied()
            .filter(|&count| count > 0)
            .min()
            .unwrap_or(0)
    }

    /// Shannon entropy in bits per byte (0.0 to 8.0).
    pub fn entropy(&self) -> f64 {
        entropy_from(self.counts.iter().copied(), self.total)
    }

    /// The `n` most frequent byte values, by descending count and then
    /// ascending value. Values that do not occur are left out, so there are
    /// at most 256 entries.
    pub fn most_common(&self, n: usize) -> Vec<(u8, u64)> {
        let mut entries: Vec<(u8, u64)> = self
            .counts
            .iter()
            .enumerate()
            .filter(|&(_, &count)| count > 0)
            .map(|(value, &count)| (value as u8, count))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        entries.truncate(n);
        entries
    }

    /// A vertical ASCII bar chart, `height` rows of `width` characters.
    ///
    /// Byte values are folded into `width` columns, each drawn at the highest
    /// count it covers, and columns are scaled to the busiest one. Dimensions
    /// are capped at [`MAX_BARS_WIDTH`] and [`MAX_BARS_HEIGHT`]; a zero
    /// dimension or an empty histogram gives no rows.
    pub fn bars(&self, width: usize, height: usize) -> Vec<String> {
        if width == 0 || height == 0 || self.total == 0 {
            return Vec::new();
        }
        let width = width.min(MAX_BARS_WIDTH);
        let height = height.min(MAX_BARS_HEIGHT);
        let columns: Vec<u64> = (0..width)
            .map(|column| {
                let start = column * 256 / width;
                let end = ((column + 1) * 256 / width).max(start + 1).min(256);
                self.counts[start..end].iter().copied().max().unwrap_or(0)
            })
            .collect();
        let peak = columns.iter().copied().max().unwrap_or(0);
        if peak == 0 {
            return Vec::new();
        }
        let filled: Vec<usize> = columns
            .iter()
            .map(|&count| (u128::from(count) * height as u128).div_ceil(u128::from(peak)) as usize)
            .collect();
        (0..height)
            .rev()
            .map(|row| {
                filled
                    .iter()
                    .map(|&column| if column > row { '#' } else { ' ' })
                    .collect()
            })
            .collect()
    }

    /// Count of NUL bytes.
    pub fn zero_bytes(&self) -> u64 {
        self.counts[0]
    }

    /// Fraction (0.0 to 1.0) of counted bytes that are printable ASCII
    /// (`0x20..=0x7E`); 0.0 for an empty histogram.
    pub fn printable_ratio(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let printable: u64 = self.counts[0x20..=0x7E].iter().sum();
        printable as f64 / self.total as f64
    }
}

/// How often each adjacent byte pair occurs in an input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DigramTable {
    /// Occurrences of each pair, keyed by `(first << 8) | second`.
    pub counts: BTreeMap<u16, u64>,
}

impl DigramTable {
    /// Count the adjacent byte pairs of `bytes`, examining at most
    /// [`MAX_ANALYSIS_BYTES`] bytes.
    pub fn of(bytes: &[u8]) -> Self {
        Self::of_sampled(bytes, SampleOptions::default())
    }

    /// Count the adjacent byte pairs of the prefix `options` select.
    pub fn of_sampled(bytes: &[u8], options: SampleOptions) -> Self {
        let mut counts = BTreeMap::new();
        for pair in sampled(bytes, options).windows(2) {
            let key = (u16::from(pair[0]) << 8) | u16::from(pair[1]);
            *counts.entry(key).or_insert(0) += 1;
        }
        Self { counts }
    }

    /// Total pairs counted.
    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }

    /// The `n` most frequent pairs, by descending count and then ascending
    /// key.
    pub fn top(&self, n: usize) -> Vec<(u16, u64)> {
        let mut entries: Vec<(u16, u64)> = self
            .counts
            .iter()
            .map(|(&key, &count)| (key, count))
            .collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        entries.truncate(n);
        entries
    }

    /// Counts of `byte` followed by each possible second byte, indexed by
    /// that second byte.
    pub fn row(&self, byte: u8) -> [u64; 256] {
        let mut row = [0u64; 256];
        let prefix = u16::from(byte) << 8;
        for (&key, &count) in self.counts.range(prefix..=(prefix | 0xFF)) {
            row[(key & 0xFF) as usize] = count;
        }
        row
    }

    /// Shannon entropy of the pair distribution, in bits per pair (0 to 16).
    pub fn entropy(&self) -> f64 {
        entropy_from(self.counts.values().copied(), self.total())
    }

    /// A compact text rendering: a summary line and the `rows` most frequent
    /// pairs as hex, count and a bar. `rows` is capped at
    /// [`MAX_DIGRAM_ROWS`].
    pub fn to_text(&self, rows: usize) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Digrams: {} distinct, {} total, entropy {:.2} bits",
            self.counts.len(),
            self.total(),
            self.entropy()
        );
        let top = self.top(rows.min(MAX_DIGRAM_ROWS));
        let peak = top.first().map(|&(_, count)| count).unwrap_or(0);
        for (key, count) in top {
            let bar = if peak == 0 {
                0
            } else {
                (u128::from(count) * 16 / u128::from(peak)) as usize
            };
            let _ = writeln!(
                out,
                "  {:02X}{:02X} {:>10} {}",
                key >> 8,
                key & 0xFF,
                count,
                "#".repeat(bar)
            );
        }
        out
    }
}

/// Byte composition of an input, as percentages.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ByteClasses {
    /// Printable ASCII and the whitespace TAB, LF and CR, as a percentage.
    pub text: f64,
    /// Other ASCII control bytes, NUL excluded, as a percentage.
    pub control: f64,
    /// Bytes at or above 0x80, as a percentage.
    pub high: f64,
    /// NUL bytes, as a percentage.
    pub zero: f64,
    /// Every byte below 0x80, as a percentage: the sum of `text`, `control`
    /// and `zero`.
    pub ascii: f64,
}

/// Classify the bytes of `bytes` into text, control, high and NUL, examining
/// at most [`MAX_ANALYSIS_BYTES`] bytes.
///
/// Each field is a percentage of the examined bytes, all 0.0 for empty input.
pub fn classify_bytes(bytes: &[u8]) -> ByteClasses {
    let data = sampled(bytes, SampleOptions::default());
    if data.is_empty() {
        return ByteClasses::default();
    }
    let mut zero = 0u64;
    let mut control = 0u64;
    let mut text = 0u64;
    let mut high = 0u64;
    for &byte in data {
        match byte {
            0x00 => zero += 1,
            b'\t' | b'\n' | b'\r' | 0x20..=0x7E => text += 1,
            0x80..=0xFF => high += 1,
            _ => control += 1,
        }
    }
    let total = data.len() as f64;
    let percent = |count: u64| count as f64 * 100.0 / total;
    ByteClasses {
        text: percent(text),
        control: percent(control),
        high: percent(high),
        zero: percent(zero),
        ascii: percent(text + control + zero),
    }
}

/// The whole analysis of one image. `PartialEq` only: the entropy profile
/// holds floating-point values.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImageAnalysis {
    /// Image size in bytes.
    pub size: usize,
    /// Sector size the partition table was parsed with.
    pub sector_size: usize,
    /// Every checksum of the whole image, in [`Algorithm::ALL`] order.
    pub hashes: Vec<(Algorithm, String)>,
    /// Encryption found at the start of the image itself.
    pub encryption: Vec<EncryptionInfo>,
    /// The parsed partition table, even when it has errors.
    pub partition_table: Option<PartitionTable>,
    /// One entry per non-extended partition that lies inside the image.
    pub partitions: Vec<PartitionAnalysis>,
    /// Filesystems found outside the partition table.
    pub lost: Vec<LostPartition>,
    /// Entropy per block, for spotting compressed or encrypted regions.
    pub entropy: EntropyProfile,
}

/// Analyse `bytes` as a disk image. `carve_partitions` also scans every
/// partition for embedded files (skip it for very large images).
///
/// The partition table is parsed with `sector_size`; partitions extending past
/// the end of the image are clamped to it and ones entirely outside are
/// dropped. The entropy profile is computed over at most 512 blocks, and
/// carving is bounded by the carver's own limits.
pub fn analyze(bytes: &[u8], sector_size: usize, carve_partitions: bool) -> ImageAnalysis {
    let mut analysis = ImageAnalysis {
        size: bytes.len(),
        sector_size,
        hashes: checksums::checksums(bytes),
        encryption: encryption::detect(bytes),
        partition_table: None,
        partitions: Vec::new(),
        lost: Vec::new(),
        entropy: entropy_profile(bytes, 512),
    };

    let table = partition::parse(bytes, sector_size);
    let mut known = Vec::new();
    for entry in &table.partitions {
        if partition::is_extended(entry.type_id) {
            continue;
        }
        let range = entry.byte_range(sector_size);
        let start = range.start.min(bytes.len() as u64) as usize;
        let end = range.end.min(bytes.len() as u64) as usize;
        if start >= end {
            continue;
        }
        known.push(start..end);
        let slice = &bytes[start..end];
        let carved = if carve_partitions {
            forensics::carve(slice)
                .into_iter()
                .map(|mut file| {
                    file.offset += start;
                    file
                })
                .collect()
        } else {
            Vec::new()
        };
        analysis.partitions.push(PartitionAnalysis {
            index: entry.index,
            start,
            len: end - start,
            scheme: entry.scheme,
            type_name: entry.type_name().to_string(),
            name: entry.name.clone(),
            encryption: encryption::detect(slice),
            carved,
        });
    }
    analysis.lost = find_lost_partitions(bytes, sector_size, &known);
    analysis.partition_table = Some(table);
    analysis
}

/// Scan every sector boundary for known filesystem signatures outside the
/// `skip` ranges (the partitions the table already accounts for).
///
/// This is the "lost/deleted partitions" view: a damaged partition table no
/// longer hides the filesystems that are still there.
pub fn find_lost_partitions(
    bytes: &[u8],
    sector_size: usize,
    skip: &[Range<usize>],
) -> Vec<LostPartition> {
    let sector = sector_size.max(1);
    let mut found = Vec::new();
    let mut offset = 0usize;
    while offset.saturating_add(512) <= bytes.len() {
        if skip.iter().any(|range| range.contains(&offset)) {
            offset += sector;
            continue;
        }
        if let Some((kind, size_hint, confidence)) = probe_filesystem(bytes, offset) {
            // Skip a declared filesystem only when the image really contains
            // it; a damaged size field must not hide later candidates.
            let advance = match size_hint {
                Some(size) if size <= bytes.len() - offset => size.max(sector),
                _ => sector,
            };
            found.push(LostPartition {
                offset,
                kind,
                // Keep the declared size: it is what the filesystem claims,
                // even when the image is truncated.
                size_hint,
                confidence,
            });
            offset += advance.max(sector);
        } else {
            offset += sector;
        }
    }
    found
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn usize_hint(value: u64) -> Option<usize> {
    (value > 0 && value <= usize::MAX as u64).then_some(value as usize)
}

/// Identify a filesystem starting at `offset`, with a structural sanity check
/// raising the confidence.
fn probe_filesystem(
    bytes: &[u8],
    offset: usize,
) -> Option<(&'static str, Option<usize>, Confidence)> {
    let slice = bytes.get(offset..)?;
    let boot_signature = slice.get(510..512) == Some(&[0x55, 0xAA]);

    if slice.get(3..11) == Some(&b"NTFS    "[..]) {
        let sector = le16(slice, 11).filter(|bps| (512..=4096).contains(bps));
        let per_cluster = *slice.get(13).unwrap_or(&0);
        let total = le64(slice, 40).unwrap_or(0);
        let size = sector
            .zip(usize_hint(total))
            .and_then(|(bps, total)| usize_hint(total as u64 * u64::from(bps)));
        let confidence = if boot_signature && sector.is_some() && per_cluster.is_power_of_two() {
            Confidence::High
        } else {
            Confidence::Medium
        };
        return Some(("NTFS", size, confidence));
    }
    if slice.get(3..11) == Some(&b"EXFAT   "[..]) {
        let shift = *slice.get(108).unwrap_or(&9);
        let volume = le64(slice, 72).unwrap_or(0);
        let size = (shift < 32)
            .then(|| volume.checked_shl(u32::from(shift)))
            .flatten()
            .and_then(usize_hint);
        let confidence = if boot_signature {
            Confidence::High
        } else {
            Confidence::Medium
        };
        return Some(("exFAT", size, confidence));
    }
    if boot_signature
        && (slice.get(54..57) == Some(&b"FAT"[..]) || slice.get(82..85) == Some(&b"FAT"[..]))
    {
        let bps = le16(slice, 11).unwrap_or(512);
        let total16 = u32::from(le16(slice, 19).unwrap_or(0));
        let total32 = le32(slice, 32).unwrap_or(0);
        let total = if total32 != 0 { total32 } else { total16 };
        let size = (bps >= 512)
            .then(|| u64::from(total) * u64::from(bps))
            .and_then(usize_hint);
        return Some(("FAT", size, Confidence::High));
    }
    if le16(slice, 1024 + 56) == Some(0xEF53) {
        let blocks = le32(slice, 1024 + 4).unwrap_or(0);
        let log = le32(slice, 1024 + 24).unwrap_or(0);
        let block_size = if log <= 6 { 1024u64 << log } else { 0 };
        let size = (block_size > 0)
            .then(|| u64::from(blocks) * block_size)
            .and_then(usize_hint);
        return Some(("ext2/3/4", size, Confidence::High));
    }
    if slice.get(1024..1026) == Some(&b"H+"[..]) || slice.get(1024..1026) == Some(&b"HX"[..]) {
        let block_size = le32(slice, 1024 + 40).unwrap_or(0);
        let blocks = le32(slice, 1024 + 44).unwrap_or(0);
        let size = (block_size > 0)
            .then(|| u64::from(blocks) * u64::from(block_size))
            .and_then(usize_hint);
        return Some(("HFS+", size, Confidence::High));
    }
    if slice.get(32..36) == Some(&b"NXSB"[..]) {
        let block_size = le32(slice, 36).unwrap_or(0);
        let blocks = le64(slice, 40).unwrap_or(0);
        let size = (block_size > 0)
            .then(|| blocks * u64::from(block_size))
            .and_then(usize_hint);
        return Some(("APFS", size, Confidence::High));
    }
    if slice.get(0x10040..0x10048) == Some(&b"_BHRfS_M"[..]) {
        let total = le64(slice, 0x10070).unwrap_or(0);
        return Some(("btrfs", usize_hint(total), Confidence::High));
    }
    if slice.get(0..4) == Some(&b"XFSB"[..]) {
        let block_size = be32(slice, 4).unwrap_or(0);
        let blocks = be64(slice, 8).unwrap_or(0);
        let size = (block_size > 0)
            .then(|| blocks.saturating_mul(u64::from(block_size)))
            .and_then(usize_hint);
        return Some(("XFS", size, Confidence::High));
    }
    if slice.get(0x8001..0x8006) == Some(&b"CD001"[..]) {
        let blocks = le32(slice, 0x8000 + 80).unwrap_or(0);
        let block_size = u32::from(le16(slice, 0x8000 + 128).unwrap_or(2048));
        let size = (block_size > 0)
            .then(|| u64::from(blocks) * u64::from(block_size))
            .and_then(usize_hint);
        return Some(("ISO 9660", size, Confidence::High));
    }
    if slice.get(0..2) == Some(&b"hs"[..])
        && (slice.get(2..4) == Some(&b"qs"[..]) || slice.get(2..4) == Some(&b"sh"[..]))
    {
        let used = le64(slice, 40).unwrap_or(0);
        return Some(("SquashFS", usize_hint(used), Confidence::High));
    }
    if slice.get(0..4) == Some(&[b'Q', b'F', b'I', 0xFB][..]) {
        let virtual_size = be64(slice, 24).unwrap_or(0);
        return Some(("QCOW2", usize_hint(virtual_size), Confidence::High));
    }
    if slice.get(0..6) == Some(&[b'L', b'U', b'K', b'S', 0xBA, 0xBE][..]) {
        return Some(("LUKS", None, Confidence::High));
    }
    if slice.get(3..11) == Some(&b"-FVE-FS-"[..]) {
        return Some(("BitLocker", None, Confidence::High));
    }
    if slice.get(512..520) == Some(&b"LABELONE"[..]) {
        return Some(("LVM2 PV", None, Confidence::Medium));
    }
    if slice.get(4096..4100) == Some(&[0xFC, 0x4E, 0x2B, 0xA9][..]) {
        return Some(("Linux md RAID", None, Confidence::Medium));
    }
    if slice.get(0..4) == Some(&b"KDMV"[..]) {
        return Some(("VMDK", None, Confidence::Medium));
    }
    if slice.get(0..8) == Some(&[0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00][..]) {
        return Some(("EWF/E01", None, Confidence::Medium));
    }
    None
}

impl ImageAnalysis {
    /// One line per partition, encryption header and carved file.
    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Image analysis ({} bytes, {}-byte sectors)",
            self.size, self.sector_size
        );
        for (algorithm, digest) in &self.hashes {
            let _ = writeln!(out, "  {}: {digest}", algorithm.label());
        }
        for info in &self.encryption {
            let _ = writeln!(out, "  image: {}", info.describe());
        }
        if !self.entropy.blocks.is_empty() {
            let _ = writeln!(
                out,
                "Entropy ({} KiB blocks, mean {:.2}, max {:.2} bits/byte):",
                self.entropy.block_size / 1024,
                self.entropy.mean(),
                self.entropy.max()
            );
            let _ = writeln!(out, "  {}", self.entropy.sparkline(72));
            for range in self.entropy.high_entropy_ranges(7.5).iter().take(16) {
                let _ = writeln!(
                    out,
                    "  high entropy: 0x{:X}..0x{:X} ({} bytes)",
                    range.start,
                    range.end,
                    range.end - range.start
                );
            }
        }
        match &self.partition_table {
            Some(table) if !table.partitions.is_empty() => {
                let _ = writeln!(out, "Partition table: {}", table.scheme.label());
                for error in &table.errors {
                    let _ = writeln!(out, "  error: {error}");
                }
                for warning in &table.warnings {
                    let _ = writeln!(out, "  warning: {warning}");
                }
            }
            Some(_) => {
                let _ = writeln!(out, "No partition table found");
            }
            None => {}
        }
        for lost in &self.lost {
            let _ = writeln!(
                out,
                "Lost filesystem: {} at 0x{:X} ({} confidence){}",
                lost.kind,
                lost.offset,
                lost.confidence.label(),
                lost.size_hint
                    .map(|size| format!(", {size} bytes declared"))
                    .unwrap_or_default()
            );
        }
        for part in &self.partitions {
            let _ = writeln!(
                out,
                "Partition {} ({}): 0x{:X}..0x{:X} ({} bytes){}",
                part.index,
                part.type_name,
                part.start,
                part.start + part.len,
                part.len,
                if part.name.is_empty() {
                    String::new()
                } else {
                    format!(" name {:?}", part.name)
                }
            );
            for info in &part.encryption {
                let _ = writeln!(out, "    encryption: {}", info.describe());
            }
            for file in &part.carved {
                let _ = writeln!(
                    out,
                    "    carved: 0x{:08X} {} bytes {} (.{})",
                    file.offset, file.len, file.signature, file.extension
                );
            }
        }
        out
    }

    /// The report as a standalone HTML page, with every text field escaped.
    pub fn to_html(&self) -> String {
        use std::fmt::Write as _;
        let escape = forensics::escape_html;
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html><html><head><meta charset=\"utf-8\">");
        let _ = writeln!(out, "<title>HexCraft image analysis</title></head><body>");
        let _ = writeln!(out, "<h1>Image analysis</h1>");
        let _ = writeln!(
            out,
            "<p>{} bytes, {}-byte sectors</p>",
            self.size, self.sector_size
        );
        let _ = writeln!(out, "<h2>Hashes</h2><table><tbody>");
        for (algorithm, digest) in &self.hashes {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td></tr>",
                escape(algorithm.label()),
                escape(digest)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        if !self.entropy.blocks.is_empty() {
            let _ = writeln!(
                out,
                "<h2>Entropy</h2><p>{} KiB blocks, mean {:.2}, max {:.2} bits/byte</p>",
                self.entropy.block_size / 1024,
                self.entropy.mean(),
                self.entropy.max()
            );
            let _ = writeln!(out, "<pre>{}</pre>", escape(&self.entropy.sparkline(72)));
            let ranges = self.entropy.high_entropy_ranges(7.5);
            if !ranges.is_empty() {
                let _ = writeln!(out, "<ul>");
                for range in ranges.iter().take(16) {
                    let _ = writeln!(
                        out,
                        "<li>high entropy: <code>0x{:X}..0x{:X}</code> ({} bytes)</li>",
                        range.start,
                        range.end,
                        range.end - range.start
                    );
                }
                let _ = writeln!(out, "</ul>");
            }
        }
        if !self.encryption.is_empty() {
            let _ = writeln!(out, "<h2>Image encryption</h2><ul>");
            for info in &self.encryption {
                let _ = writeln!(out, "<li>{}</li>", escape(&info.describe()));
            }
            let _ = writeln!(out, "</ul>");
        }
        let _ = writeln!(
            out,
            "<h2>Partitions ({})</h2><table><thead><tr><th>#</th><th>Type</th><th>Start</th><th>Length</th><th>Encryption</th><th>Carved</th></tr></thead><tbody>",
            self.partitions.len()
        );
        for part in &self.partitions {
            let encryption: Vec<String> =
                part.encryption.iter().map(|info| info.describe()).collect();
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td><code>0x{:X}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                part.index,
                escape(&part.type_name),
                part.start,
                part.len,
                escape(&encryption.join("; ")),
                part.carved.len()
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        if !self.lost.is_empty() {
            let _ = writeln!(out, "<h2>Lost filesystems ({})</h2><ul>", self.lost.len());
            for lost in &self.lost {
                let _ = writeln!(
                    out,
                    "<li>{} at <code>0x{:X}</code> ({}){}</li>",
                    escape(lost.kind),
                    lost.offset,
                    lost.confidence.label(),
                    lost.size_hint
                        .map(|size| format!(", {size} bytes declared"))
                        .unwrap_or_default()
                );
            }
            let _ = writeln!(out, "</ul>");
        }
        let _ = writeln!(out, "</body></html>");
        out
    }
}
