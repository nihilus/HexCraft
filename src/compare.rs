//! Byte-wise comparison of two buffers, for the file-compare window, and
//! near-duplicate detection over content fingerprints.
//!
//! [`compare`] aligns the two inputs by offset and reports runs of differing
//! bytes as [`DiffBlock`]s with bounded previews, so a huge comparison cannot
//! exhaust memory; [`compare_readers`] does the same for streams.
//! [`compare_aligned`] resynchronizes after insertions and deletions, within a
//! bounded lookahead, and keeps identical runs as well.
//!
//! [`similarity`] and [`cluster`] fingerprint content instead: a bottom-k
//! MinHash [`Sketch`] over byte shingles estimates the Jaccard index, and
//! [`cluster_with`] groups items above a threshold with caps on the number of
//! items and pairwise comparisons.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::io::{self, Read};

/// How many diff blocks are kept; a comparison with more sets `truncated`.
pub const MAX_BLOCKS: usize = 100_000;
/// How many bytes of each side are kept per block for previews.
pub const PREVIEW_BYTES: usize = 32;

/// What one [`DiffBlock`] run represents.
///
/// [`compare`] and [`compare_readers`] report only [`Modified`](Self::Modified)
/// runs; [`compare_aligned`] reports all four kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiffKind {
    /// The bytes at the run are identical on both sides.
    Same,
    /// Both sides have bytes at the run and they differ.
    Modified,
    /// The run exists only on the right side.
    Inserted,
    /// The run exists only on the left side.
    Deleted,
}

impl DiffKind {
    /// Whether the run is identical on both sides.
    pub fn is_same(self) -> bool {
        matches!(self, Self::Same)
    }

    /// Whether the run reports a difference.
    pub fn is_difference(self) -> bool {
        !self.is_same()
    }
}

/// A run of consecutive offsets where the two buffers differ. `left` and
/// `right` hold a bounded preview; `len` is the full run length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffBlock {
    /// First offset of the run, in left-buffer coordinates: the position where
    /// an inserted run goes.
    pub offset: usize,
    /// Full length of the run, which can pass the end of the shorter buffer.
    pub len: usize,
    /// Up to [`PREVIEW_BYTES`] bytes from the left buffer: the differing bytes
    /// of a modified run, the removed bytes of a deletion, the matching bytes
    /// of an identical run, and nothing for an insertion.
    pub left: Vec<u8>,
    /// Up to [`PREVIEW_BYTES`] bytes from the right buffer, the mirror of
    /// `left`: nothing for a deletion.
    pub right: Vec<u8>,
    /// What the run represents; always [`DiffKind::Modified`] for
    /// offset-aligned comparison.
    pub kind: DiffKind,
}

/// Result of comparing two buffers by offset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    /// Length of the left buffer, in bytes.
    pub left_len: usize,
    /// Length of the right buffer, in bytes.
    pub right_len: usize,
    /// The runs, in offset order, at most [`MAX_BLOCKS`] of them: only
    /// differing runs for [`compare`], and also identical runs after
    /// [`compare_aligned`].
    pub blocks: Vec<DiffBlock>,
    /// Number of offsets whose bytes differ, counted exactly even when the
    /// block list is truncated.
    pub differing: usize,
    /// Whether more blocks existed than [`MAX_BLOCKS`].
    pub truncated: bool,
}

impl Comparison {
    /// Whether no byte differs, even when an aligned comparison keeps
    /// [`DiffKind::Same`] blocks.
    pub fn identical(&self) -> bool {
        self.differing == 0
    }

    /// Number of bytes in runs that are not identical, counting both sides of
    /// a replacement; for an offset-aligned comparison this is the number of
    /// offsets whose bytes differ, missing tails included.
    pub fn differing_bytes(&self) -> usize {
        self.differing
    }

    /// The differing blocks, skipping identical runs.
    fn differences(&self) -> impl DoubleEndedIterator<Item = &DiffBlock> {
        self.blocks
            .iter()
            .filter(|block| block.kind.is_difference())
    }

    /// First differing offset among the kept blocks, for "first difference".
    pub fn first_diff(&self) -> Option<usize> {
        self.differences().next().map(|block| block.offset)
    }

    /// The differing block containing `offset`, if any.
    pub fn block_at(&self, offset: usize) -> Option<&DiffBlock> {
        self.differences()
            .find(|block| offset >= block.offset && offset < block.offset + block.offset_len())
    }

    /// Differing block after `offset`, for "next difference".
    pub fn next_block(&self, offset: usize) -> Option<&DiffBlock> {
        self.differences().find(|block| block.offset > offset)
    }

    /// Differing block before `offset`, for "previous difference".
    pub fn prev_block(&self, offset: usize) -> Option<&DiffBlock> {
        self.differences().rev().find(|block| block.offset < offset)
    }
}

impl Comparison {
    fn add(&mut self, block: DiffBlock) {
        if self.blocks.len() < MAX_BLOCKS {
            self.blocks.push(block);
        } else {
            self.truncated = true;
        }
    }
}

impl DiffBlock {
    /// Length of the compared span, including a missing tail on either side.
    pub fn offset_len(&self) -> usize {
        self.len
    }
}

/// Compare two buffers byte by byte. A shorter buffer compares as missing
/// bytes, so trailing insertions are reported as one block.
///
/// # Example
///
/// ```
/// use hexcraft::compare::compare;
///
/// let comparison = compare(b"abcdef", b"abXdeY");
/// assert_eq!(comparison.first_diff(), Some(2));
/// assert_eq!(comparison.differing_bytes(), 2);
/// assert_eq!(comparison.blocks.len(), 2);
/// assert!(!comparison.identical());
/// ```
pub fn compare(left: &[u8], right: &[u8]) -> Comparison {
    let mut comparison = Comparison {
        left_len: left.len(),
        right_len: right.len(),
        ..Comparison::default()
    };
    let max = left.len().max(right.len());
    let mut i = 0;
    while i < max {
        if left.get(i) == right.get(i) {
            i += 1;
            continue;
        }
        let start = i;
        while i < max && left.get(i) != right.get(i) {
            i += 1;
        }
        let len = i - start;
        comparison.differing += len;
        if comparison.blocks.len() < MAX_BLOCKS {
            let left_end = (start + len).min(left.len());
            let right_end = (start + len).min(right.len());
            comparison.blocks.push(DiffBlock {
                offset: start,
                len,
                left: left.get(start..left_end).unwrap_or(&[]).to_vec(),
                right: right.get(start..right_end).unwrap_or(&[]).to_vec(),
                kind: DiffKind::Modified,
            });
        } else {
            comparison.truncated = true;
        }
    }
    comparison
}

/// Most bytes of one side [`compare_readers`] keeps over all blocks, so that
/// two entirely different disks do not have to fit in memory.
pub const MAX_PREVIEW_TOTAL_BYTES: usize = 16 * 1024 * 1024;

const STREAM_CHUNK_BYTES: usize = 1024 * 1024;

/// Fill `buffer` as far as the reader has data.
fn read_chunk(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// [`compare`] for sources too large to hold: reads both a chunk at a time and
/// keeps at most [`MAX_PREVIEW_TOTAL_BYTES`] of each side's differing bytes.
pub fn compare_readers(left: &mut impl Read, right: &mut impl Read) -> io::Result<Comparison> {
    let mut comparison = Comparison::default();
    let mut left_chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut right_chunk = vec![0u8; STREAM_CHUNK_BYTES];
    let mut open: Option<DiffBlock> = None;
    let mut kept = (0, 0);
    let mut base = 0;
    loop {
        let left_len = read_chunk(left, &mut left_chunk)?;
        let right_len = read_chunk(right, &mut right_chunk)?;
        let max = left_len.max(right_len);
        if max == 0 {
            break;
        }
        let (a, b) = (&left_chunk[..left_len], &right_chunk[..right_len]);
        for index in 0..max {
            let (left_byte, right_byte) = (a.get(index), b.get(index));
            if left_byte == right_byte {
                if let Some(block) = open.take() {
                    comparison.add(block);
                }
                continue;
            }
            let block = open.get_or_insert_with(|| DiffBlock {
                offset: base + index,
                len: 0,
                left: Vec::new(),
                right: Vec::new(),
                kind: DiffKind::Modified,
            });
            block.len += 1;
            comparison.differing += 1;
            if let Some(&byte) = left_byte
                && kept.0 < MAX_PREVIEW_TOTAL_BYTES
            {
                block.left.push(byte);
                kept.0 += 1;
            }
            if let Some(&byte) = right_byte
                && kept.1 < MAX_PREVIEW_TOTAL_BYTES
            {
                block.right.push(byte);
                kept.1 += 1;
            }
        }
        comparison.left_len += left_len;
        comparison.right_len += right_len;
        base += max;
    }
    if let Some(block) = open {
        comparison.add(block);
    }
    Ok(comparison)
}

// ---------------------------------------------------------------------------
// Alignment-aware comparison
// ---------------------------------------------------------------------------

/// Default lookahead window of [`compare_aligned`], in bytes.
pub const DEFAULT_ALIGN_WINDOW: usize = 4 * 1024;
/// Default shortest identical run that resynchronizes [`compare_aligned`].
pub const DEFAULT_ALIGN_MIN_RUN: usize = 8;
/// The largest accepted lookahead window, in bytes; larger values are clamped.
pub const MAX_ALIGN_WINDOW: usize = 1024 * 1024;

/// Most resync candidates verified per lookahead, so repetitive input cannot
/// make one search quadratic.
const MAX_RESYNC_CANDIDATES: usize = 256;
/// Longest run extended to score a resync candidate; longer matches gain
/// nothing and are skipped by the main loop anyway.
const MAX_SCORED_RUN: usize = 64 * 1024;
/// Base of the rolling hash that indexes resync runs.
const RUN_HASH_BASE: u64 = 0x0000_0100_0000_01B3;

/// Settings for one alignment-aware comparison; see [`compare_aligned`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlignOptions {
    /// How many bytes a resync may skip on either side, clamped to
    /// [`MAX_ALIGN_WINDOW`].
    pub window: usize,
    /// Shortest identical run that counts as a resync, at least 1; a larger
    /// value rejects more coincidental matches.
    pub min_run: usize,
    /// Most blocks kept in the result, clamped to [`MAX_BLOCKS`].
    pub max_blocks: usize,
}

impl Default for AlignOptions {
    fn default() -> Self {
        Self {
            window: DEFAULT_ALIGN_WINDOW,
            min_run: DEFAULT_ALIGN_MIN_RUN,
            max_blocks: MAX_BLOCKS,
        }
    }
}

impl AlignOptions {
    /// Options with `window` and `min_run`, the default block cap, and every
    /// field clamped as [`normalized`](Self::normalized) does.
    pub fn new(window: usize, min_run: usize) -> Self {
        Self {
            window,
            min_run,
            ..Self::default()
        }
        .normalized()
    }

    /// The options with every field clamped to its supported bounds.
    pub fn normalized(self) -> Self {
        Self {
            window: self.window.min(MAX_ALIGN_WINDOW),
            min_run: self.min_run.max(1),
            max_blocks: self.max_blocks.min(MAX_BLOCKS),
        }
    }
}

/// Compare two buffers with resynchronization: after a mismatch, a bounded
/// lookahead finds the next run of at least [`AlignOptions::min_run`]
/// identical bytes and reports the skipped bytes as [`DiffKind::Inserted`] or
/// [`DiffKind::Deleted`] instead of letting an insertion shift every later
/// difference.
///
/// Identical runs are kept as [`DiffKind::Same`] blocks, so the blocks tile
/// both inputs: `Same` and `Modified` advance both sides, `Deleted` only the
/// left and `Inserted` only the right. When no resync is found the comparison
/// falls back to the offset-aligned result for that region, so unrelated
/// inputs report the same `Modified` runs as [`compare`].
///
/// The lookahead is bounded by [`AlignOptions::window`] on each side and runs
/// are indexed by hash, so memory stays linear in the input and each search is
/// bounded by the window; at most [`AlignOptions::max_blocks`] blocks are kept.
///
/// # Example
///
/// ```
/// use hexcraft::compare::{AlignOptions, DiffKind, compare_aligned};
///
/// let left = b"the quick brown fox";
/// let right = b"the quick red brown fox";
/// let comparison = compare_aligned(left, right, &AlignOptions::default());
/// let inserted = comparison
///     .blocks
///     .iter()
///     .find(|block| block.kind == DiffKind::Inserted)
///     .unwrap();
/// assert_eq!(inserted.right, b"red ");
/// ```
pub fn compare_aligned(left: &[u8], right: &[u8], options: &AlignOptions) -> Comparison {
    let options = options.normalized();
    let mut builder = AlignedBuilder {
        left,
        right,
        comparison: Comparison {
            left_len: left.len(),
            right_len: right.len(),
            ..Comparison::default()
        },
        max_blocks: options.max_blocks,
        last: None,
    };
    let mut index: Option<RunIndex> = None;
    // A resync is worth looking for at the first mismatch and after a run long
    // enough to be a real anchor; short coincidental matches would otherwise
    // make every other byte start a window-sized search.
    let mut search_pending = true;
    let mut i = 0;
    let mut j = 0;
    loop {
        let (match_left, match_right) = (i, j);
        while i < left.len() && j < right.len() && left.get(i) == right.get(j) {
            i += 1;
            j += 1;
        }
        let matched = i - match_left;
        if matched > 0 {
            builder.push(DiffKind::Same, match_left, match_right, matched);
            if matched >= options.min_run {
                search_pending = true;
            }
        }
        if i >= left.len() || j >= right.len() {
            break;
        }
        let mut resync = None;
        if search_pending {
            search_pending = false;
            if left.len() - i >= options.min_run && right.len() - j >= options.min_run {
                let index = index.get_or_insert_with(|| RunIndex::build(right, options.min_run));
                resync = find_resync(left, right, i, j, &options, index);
            }
        }
        match resync {
            Some((skip_left, skip_right)) => {
                if skip_left > 0 {
                    builder.push(DiffKind::Deleted, i, j, skip_left);
                }
                if skip_right > 0 {
                    builder.push(DiffKind::Inserted, i + skip_left, j, skip_right);
                }
                i += skip_left;
                j += skip_right;
            }
            None => {
                let (start_left, start_right) = (i, j);
                while i < left.len() && j < right.len() && left.get(i) != right.get(j) {
                    i += 1;
                    j += 1;
                }
                builder.push(DiffKind::Modified, start_left, start_right, i - start_left);
            }
        }
    }
    if i < left.len() {
        builder.push(DiffKind::Deleted, i, j, left.len() - i);
    } else if j < right.len() {
        builder.push(DiffKind::Inserted, i, j, right.len() - j);
    }
    builder.comparison
}

/// The last block kept, so a run that continues extends it in place.
struct LastBlock {
    index: usize,
    kind: DiffKind,
    left: usize,
    right: usize,
    len: usize,
}

/// Collects aligned blocks into a [`Comparison`], extending a continuing run
/// and honoring the block cap.
struct AlignedBuilder<'a> {
    left: &'a [u8],
    right: &'a [u8],
    comparison: Comparison,
    max_blocks: usize,
    last: Option<LastBlock>,
}

impl AlignedBuilder<'_> {
    /// Keep one run of `len` bytes starting at the two cursors.
    fn push(&mut self, kind: DiffKind, left_start: usize, right_start: usize, len: usize) {
        if len == 0 {
            return;
        }
        if kind.is_difference() {
            self.comparison.differing = self.comparison.differing.saturating_add(len);
        }
        if let Some(last) = &mut self.last
            && last.kind == kind
            && last.index + 1 == self.comparison.blocks.len()
            && match kind {
                DiffKind::Same | DiffKind::Modified => {
                    last.left + last.len == left_start && last.right + last.len == right_start
                }
                DiffKind::Inserted => {
                    last.left == left_start && last.right + last.len == right_start
                }
                DiffKind::Deleted => {
                    last.left + last.len == left_start && last.right == right_start
                }
            }
            && let Some(block) = self.comparison.blocks.get_mut(last.index)
        {
            block.len += len;
            extend_block(
                block,
                kind,
                self.left,
                self.right,
                left_start,
                right_start,
                len,
            );
            last.len += len;
            return;
        }
        let mut block = DiffBlock {
            offset: left_start,
            len,
            left: Vec::new(),
            right: Vec::new(),
            kind,
        };
        extend_block(
            &mut block,
            kind,
            self.left,
            self.right,
            left_start,
            right_start,
            len,
        );
        let index = self.comparison.blocks.len();
        if index < self.max_blocks {
            self.comparison.blocks.push(block);
            self.last = Some(LastBlock {
                index,
                kind,
                left: left_start,
                right: right_start,
                len,
            });
        } else {
            self.comparison.truncated = true;
            self.last = None;
        }
    }
}

/// Append the preview bytes of a block: both sides for a match or a
/// modification, only the present side for an insertion or deletion.
fn extend_block(
    block: &mut DiffBlock,
    kind: DiffKind,
    left: &[u8],
    right: &[u8],
    left_start: usize,
    right_start: usize,
    len: usize,
) {
    match kind {
        DiffKind::Same | DiffKind::Modified => {
            extend_preview(&mut block.left, left, left_start, len);
            extend_preview(&mut block.right, right, right_start, len);
        }
        DiffKind::Deleted => extend_preview(&mut block.left, left, left_start, len),
        DiffKind::Inserted => extend_preview(&mut block.right, right, right_start, len),
    }
}

/// Append `data[start..start + len]` to `preview` while it is under
/// [`PREVIEW_BYTES`].
fn extend_preview(preview: &mut Vec<u8>, data: &[u8], start: usize, len: usize) {
    let room = PREVIEW_BYTES.saturating_sub(preview.len());
    let take = room.min(len);
    if take > 0
        && let Some(bytes) = data.get(start..start + take)
    {
        preview.extend_from_slice(bytes);
    }
}

/// Hashes of every `min_run`-byte window of one side, sorted for lookup.
struct RunIndex {
    entries: Vec<(u64, usize)>,
    power: u64,
}

impl RunIndex {
    fn build(data: &[u8], run: usize) -> Self {
        let mut entries = Vec::new();
        if run == 0 || data.len() < run {
            return Self { entries, power: 1 };
        }
        let power = run_power(run);
        entries.reserve(data.len() - run + 1);
        let mut hash = 0u64;
        for &byte in data.get(..run).unwrap_or(&[]) {
            hash = hash
                .wrapping_mul(RUN_HASH_BASE)
                .wrapping_add(u64::from(byte) + 1);
        }
        entries.push((hash, 0));
        for start in 1..=data.len() - run {
            let outgoing = data.get(start - 1).copied().unwrap_or(0);
            let incoming = data.get(start + run - 1).copied().unwrap_or(0);
            hash = hash
                .wrapping_mul(RUN_HASH_BASE)
                .wrapping_sub((u64::from(outgoing) + 1).wrapping_mul(power))
                .wrapping_add(u64::from(incoming) + 1);
            entries.push((hash, start));
        }
        entries.sort_unstable();
        Self { entries, power }
    }

    /// The positions whose window hashes to `hash`, in ascending order.
    fn positions(&self, hash: u64) -> &[(u64, usize)] {
        let start = self.entries.partition_point(|&(entry, _)| entry < hash);
        let end = self.entries.partition_point(|&(entry, _)| entry <= hash);
        self.entries.get(start..end).unwrap_or(&[])
    }
}

/// [`RUN_HASH_BASE`] raised to `exponent`, wrapping.
fn run_power(exponent: usize) -> u64 {
    let mut power = 1u64;
    for _ in 0..exponent {
        power = power.wrapping_mul(RUN_HASH_BASE);
    }
    power
}

/// The nearest run of at least `min_run` identical bytes after a mismatch,
/// as skips on the left and right side, or `None` within the window.
fn find_resync(
    left: &[u8],
    right: &[u8],
    left_start: usize,
    right_start: usize,
    options: &AlignOptions,
    index: &RunIndex,
) -> Option<(usize, usize)> {
    let run = options.min_run;
    let max_left = options
        .window
        .min(left.len().saturating_sub(left_start).saturating_sub(run));
    let max_right = options
        .window
        .min(right.len().saturating_sub(right_start).saturating_sub(run));
    let mut hash = 0u64;
    for &byte in left.get(left_start..left_start + run).unwrap_or(&[]) {
        hash = hash
            .wrapping_mul(RUN_HASH_BASE)
            .wrapping_add(u64::from(byte) + 1);
    }
    let mut best: Option<(usize, usize, usize)> = None;
    let mut verified = 0;
    for skip_left in 0..=max_left {
        let positions = index.positions(hash);
        let first = positions.partition_point(|&(_, position)| position < right_start);
        for &(_, position) in positions.get(first..).unwrap_or(&[]) {
            let skip_right = position - right_start;
            if skip_right > max_right {
                break;
            }
            let left_at = left_start + skip_left;
            if left.get(left_at..left_at + run) != right.get(position..position + run) {
                continue;
            }
            verified += 1;
            if verified > MAX_RESYNC_CANDIDATES {
                return best.map(|(left, right, _)| (left, right));
            }
            let length = common_run(
                left,
                left_at,
                right,
                position,
                options.window.max(run).min(MAX_SCORED_RUN),
            );
            let better = match best {
                None => true,
                Some((best_left, best_right, best_len)) => {
                    (skip_left + skip_right, Reverse(length))
                        < (best_left + best_right, Reverse(best_len))
                }
            };
            if better {
                best = Some((skip_left, skip_right, length));
            }
        }
        if skip_left < max_left {
            let outgoing = left.get(left_start + skip_left).copied().unwrap_or(0);
            let incoming = left.get(left_start + skip_left + run).copied().unwrap_or(0);
            hash = hash
                .wrapping_mul(RUN_HASH_BASE)
                .wrapping_sub((u64::from(outgoing) + 1).wrapping_mul(index.power))
                .wrapping_add(u64::from(incoming) + 1);
        }
    }
    best.map(|(left, right, _)| (left, right))
}

/// How many bytes match at the two positions, at most `limit`.
fn common_run(
    left: &[u8],
    left_start: usize,
    right: &[u8],
    right_start: usize,
    limit: usize,
) -> usize {
    let max = limit
        .min(left.len().saturating_sub(left_start))
        .min(right.len().saturating_sub(right_start));
    let mut length = 0;
    while length < max && left.get(left_start + length) == right.get(right_start + length) {
        length += 1;
    }
    length
}

// ---------------------------------------------------------------------------
// Near-duplicate detection
// ---------------------------------------------------------------------------

/// Default bytes per shingle (k-gram).
pub const DEFAULT_SHINGLE_SIZE: usize = 8;
/// Default number of hash values kept per sketch.
pub const DEFAULT_SKETCH_WIDTH: usize = 128;
/// The largest accepted shingle size, in bytes; larger values are clamped.
pub const MAX_SHINGLE_SIZE: usize = 64;
/// The largest accepted sketch width; larger values are clamped.
pub const MAX_SKETCH_WIDTH: usize = 4096;
/// Inputs shorter than this, in bytes, have too few shingles for a stable
/// sketch and are compared by byte frequencies instead.
pub const SHORT_INPUT: usize = 32;
/// The most items one clustering run fingerprints.
pub const MAX_ITEMS: usize = 1024;
/// The most pairwise comparisons one clustering run makes.
pub const MAX_COMPARISONS: usize = 1_000_000;
/// The most characters kept from an item label in a report.
pub const MAX_LABEL_LENGTH: usize = 256;

/// The base of the polynomial shingle hash.
const SHINGLE_BASE: u64 = 0x0000_0100_0000_01B3;

/// Settings for one content fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SketchConfig {
    /// Bytes per shingle (k-gram), clamped to 1..=MAX_SHINGLE_SIZE.
    pub shingle_size: usize,
    /// Hash values kept per sketch, clamped to 1..=MAX_SKETCH_WIDTH.
    pub width: usize,
}

impl Default for SketchConfig {
    fn default() -> Self {
        Self {
            shingle_size: DEFAULT_SHINGLE_SIZE,
            width: DEFAULT_SKETCH_WIDTH,
        }
    }
}

impl SketchConfig {
    /// Settings with the values clamped to the supported bounds.
    pub fn new(shingle_size: usize, width: usize) -> Self {
        Self {
            shingle_size: shingle_size.clamp(1, MAX_SHINGLE_SIZE),
            width: width.clamp(1, MAX_SKETCH_WIDTH),
        }
    }
}

/// A bottom-k MinHash sketch of a buffer's shingles.
///
/// Every k-gram of the input hashes to one 64-bit value and the sketch keeps
/// the `width` smallest distinct values. Two sketches estimate the Jaccard
/// index of their shingle sets from the values they share among the smallest
/// of their union: the classic MinHash estimate, computed with one hash per
/// shingle instead of one hash per permutation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sketch {
    shingle_size: usize,
    width: usize,
    values: Vec<u64>,
}

impl Sketch {
    /// The sketch of `data`, with the settings clamped as
    /// [`SketchConfig::new`] does.
    pub fn of(data: &[u8], shingle_size: usize, width: usize) -> Self {
        Self::from_config(data, SketchConfig::new(shingle_size, width))
    }

    /// The sketch of `data` under `config`.
    pub fn from_config(data: &[u8], config: SketchConfig) -> Self {
        let config = SketchConfig::new(config.shingle_size, config.width);
        let mut sketch = Self {
            shingle_size: config.shingle_size,
            width: config.width,
            values: Vec::with_capacity(config.width),
        };
        for_each_shingle_hash(data, config.shingle_size, |hash| sketch.insert(hash));
        sketch
    }

    /// Bytes per shingle these values were built with.
    pub fn shingle_size(&self) -> usize {
        self.shingle_size
    }

    /// Maximum number of hash values kept.
    pub fn width(&self) -> usize {
        self.width
    }

    /// How many hash values the sketch holds, at most [`width`](Self::width).
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Whether the input had no shingle at all, as for input shorter than the
    /// shingle size.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The kept hash values, ascending and distinct.
    pub fn values(&self) -> &[u64] {
        &self.values
    }

    /// Estimated Jaccard index of the two shingle sets, 0.0 to 1.0.
    ///
    /// Sketches made with different shingle sizes are not comparable and give
    /// 0.0. With `k` the smaller width, the estimate is the fraction of the
    /// `k` smallest values of the union that appear in both sketches; when
    /// both sketches hold all their shingles this is the exact Jaccard index.
    pub fn jaccard(&self, other: &Self) -> f64 {
        if self.shingle_size != other.shingle_size {
            return 0.0;
        }
        let both_exact = self.values.len() < self.width && other.values.len() < other.width;
        let k = if both_exact {
            usize::MAX
        } else {
            self.width.min(other.width)
        };
        if k == 0 {
            return 0.0;
        }
        let mut left = 0;
        let mut right = 0;
        let mut considered = 0;
        let mut shared = 0;
        while considered < k {
            let left_value = self.values.get(left).copied();
            let right_value = other.values.get(right).copied();
            let (value, from_left) = match (left_value, right_value) {
                (Some(a), Some(b)) if a <= b => (a, true),
                (Some(_), Some(b)) => (b, false),
                (Some(a), None) => (a, true),
                (None, Some(b)) => (b, false),
                (None, None) => break,
            };
            if from_left {
                left += 1;
                if right_value == Some(value) {
                    shared += 1;
                    right += 1;
                }
            } else {
                right += 1;
            }
            considered += 1;
        }
        if considered == 0 {
            0.0
        } else {
            shared as f64 / considered as f64
        }
    }

    /// Keep `value` among the `width` smallest distinct values.
    fn insert(&mut self, value: u64) {
        if self.values.len() >= self.width && self.values.last().is_some_and(|&last| value >= last)
        {
            return;
        }
        let position = match self.values.binary_search(&value) {
            Ok(_) => return,
            Err(position) => position,
        };
        self.values.insert(position, value);
        if self.values.len() > self.width {
            self.values.pop();
        }
    }
}

/// The MinHash sketch of `data`, with the settings clamped as
/// [`SketchConfig::new`] does.
pub fn minhash(data: &[u8], shingle_size: usize, width: usize) -> Sketch {
    Sketch::of(data, shingle_size, width)
}

/// The estimated Jaccard index of two sketches; see [`Sketch::jaccard`].
pub fn jaccard(a: &Sketch, b: &Sketch) -> f64 {
    a.jaccard(b)
}

/// Byte-frequency cosine similarity of two buffers, 0.0 to 1.0.
///
/// Each buffer is a 256-dimensional vector of its byte counts. Two empty
/// buffers are identical and score 1.0; one empty buffer scores 0.0.
pub fn cosine(a: &[u8], b: &[u8]) -> f64 {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return 1.0,
        (true, false) | (false, true) => return 0.0,
        (false, false) => {}
    }
    let mut counts_a = [0u64; 256];
    let mut counts_b = [0u64; 256];
    for &byte in a {
        counts_a[byte as usize] += 1;
    }
    for &byte in b {
        counts_b[byte as usize] += 1;
    }
    let mut dot = 0.0;
    let mut norm_a = 0.0;
    let mut norm_b = 0.0;
    for (count_a, count_b) in counts_a.iter().zip(counts_b) {
        let a = *count_a as f64;
        let b = count_b as f64;
        dot += a * b;
        norm_a += a * a;
        norm_b += b * b;
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        return 0.0;
    }
    (dot / (norm_a.sqrt() * norm_b.sqrt())).clamp(0.0, 1.0)
}

/// Similarity of two buffers, 0.0 to 1.0.
///
/// When either buffer is shorter than [`SHORT_INPUT`] the byte-frequency
/// cosine is used, since there are too few shingles for a stable sketch;
/// otherwise the MinHash Jaccard estimate is. Identical buffers score 1.0.
///
/// # Example
///
/// ```
/// use hexcraft::compare::similarity;
///
/// assert_eq!(similarity(b"identical bytes", b"identical bytes"), 1.0);
/// assert_eq!(similarity(b"", b"non-empty"), 0.0);
/// ```
pub fn similarity(a: &[u8], b: &[u8]) -> f64 {
    similarity_with(a, b, SketchConfig::default())
}

/// [`similarity`] with explicit sketch settings.
pub fn similarity_with(a: &[u8], b: &[u8], config: SketchConfig) -> f64 {
    let config = SketchConfig::new(config.shingle_size, config.width);
    if a == b {
        return 1.0;
    }
    if a.len() < SHORT_INPUT || b.len() < SHORT_INPUT {
        return cosine(a, b);
    }
    let sketch_a = Sketch::from_config(a, config);
    let sketch_b = Sketch::from_config(b, config);
    similarity_of(a, b, &sketch_a, &sketch_b)
}

/// The similarity behind [`similarity_with`], from already-built sketches.
fn similarity_of(a: &[u8], b: &[u8], sketch_a: &Sketch, sketch_b: &Sketch) -> f64 {
    if a == b {
        return 1.0;
    }
    if a.len() < SHORT_INPUT || b.len() < SHORT_INPUT || sketch_a.is_empty() || sketch_b.is_empty()
    {
        return cosine(a, b);
    }
    sketch_a.jaccard(sketch_b)
}

/// One item offered for near-duplicate clustering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterItem<'a> {
    /// The label shown in the report.
    pub label: &'a str,
    /// The content that is fingerprinted.
    pub data: &'a [u8],
}

impl<'a> ClusterItem<'a> {
    /// An item pairing a display label with the content to fingerprint.
    pub fn new(label: &'a str, data: &'a [u8]) -> Self {
        Self { label, data }
    }
}

/// Settings for one clustering run.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClusterConfig {
    /// Fingerprint settings.
    pub sketch: SketchConfig,
    /// Items whose similarity reaches this value are grouped, 0.0 to 1.0;
    /// out-of-range values are clamped and NaN reads as 1.0.
    pub threshold: f64,
    /// The most items fingerprinted, clamped to [`MAX_ITEMS`].
    pub max_items: usize,
    /// The most pairwise comparisons made, clamped to [`MAX_COMPARISONS`].
    pub max_comparisons: usize,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            sketch: SketchConfig::default(),
            threshold: 0.8,
            max_items: MAX_ITEMS,
            max_comparisons: MAX_COMPARISONS,
        }
    }
}

impl ClusterConfig {
    /// A run at `threshold` with the default sketch and caps.
    pub fn new(threshold: f64) -> Self {
        Self {
            threshold: normalize_threshold(threshold),
            ..Self::default()
        }
    }

    /// The settings with every field clamped to its supported bounds.
    pub fn normalized(self) -> Self {
        Self {
            sketch: SketchConfig::new(self.sketch.shingle_size, self.sketch.width),
            threshold: normalize_threshold(self.threshold),
            max_items: self.max_items.min(MAX_ITEMS),
            max_comparisons: self.max_comparisons.min(MAX_COMPARISONS),
        }
    }
}

fn normalize_threshold(threshold: f64) -> f64 {
    if threshold.is_nan() {
        1.0
    } else {
        threshold.clamp(0.0, 1.0)
    }
}

/// One member of a cluster, with its similarity to the representative.
#[derive(Clone, Debug, PartialEq)]
pub struct ClusterMember {
    /// Index into the input item list.
    pub index: usize,
    /// The item's label, clipped to [`MAX_LABEL_LENGTH`] characters.
    pub label: String,
    /// Similarity to the representative, 0.0 to 1.0; 1.0 for the
    /// representative itself.
    pub similarity: f64,
}

/// One near-duplicate cluster.
#[derive(Clone, Debug, PartialEq)]
pub struct Cluster {
    /// Index of the representative, the cluster's lowest member index.
    pub representative: usize,
    /// Members in input order, starting with the representative.
    pub members: Vec<ClusterMember>,
}

impl Cluster {
    /// Number of members, at least one for a cluster from a run.
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the cluster has no members, which a run never produces.
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

/// The result of one clustering run.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SimilarityReport {
    /// The threshold used, after clamping.
    pub threshold: f64,
    /// Clusters ordered by their first member; every fingerprinted item is in
    /// exactly one cluster, singletons included.
    pub clusters: Vec<Cluster>,
    /// Pairwise comparisons made.
    pub comparisons: usize,
    /// Whether an item or comparison cap stopped the run early.
    pub truncated: bool,
}

impl SimilarityReport {
    /// Number of clusters.
    pub fn len(&self) -> usize {
        self.clusters.len()
    }

    /// Whether no cluster was produced, as for an empty item list.
    pub fn is_empty(&self) -> bool {
        self.clusters.is_empty()
    }

    /// Number of items in the report.
    pub fn items(&self) -> usize {
        self.clusters.iter().map(Cluster::len).sum()
    }

    /// The cluster holding `index`, as a position in [`clusters`](Self::clusters).
    pub fn cluster_of(&self, index: usize) -> Option<usize> {
        self.clusters
            .iter()
            .position(|cluster| cluster.members.iter().any(|member| member.index == index))
    }

    /// The representative of the cluster holding `index`.
    pub fn representative(&self, index: usize) -> Option<usize> {
        self.cluster_of(index)
            .and_then(|position| self.clusters.get(position))
            .map(|cluster| cluster.representative)
    }

    /// The member entry for `index`.
    pub fn member(&self, index: usize) -> Option<&ClusterMember> {
        self.clusters
            .iter()
            .flat_map(|cluster| &cluster.members)
            .find(|member| member.index == index)
    }

    /// Text summary: a header line, then one block per cluster with each
    /// member's similarity to the representative.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let mut header = format!(
            "Similarity report: threshold {:.2}, {} cluster(s), {} item(s), {} comparison(s)",
            self.threshold,
            self.clusters.len(),
            self.items(),
            self.comparisons
        );
        if self.truncated {
            header.push_str(" (truncated)");
        }
        let _ = writeln!(out, "{header}");
        for (position, cluster) in self.clusters.iter().enumerate() {
            let representative = cluster.members.first();
            let label = representative
                .map(|member| one_line(&member.label))
                .unwrap_or_default();
            let _ = writeln!(
                out,
                "cluster {position}: representative item {} \"{label}\"",
                cluster.representative
            );
            for member in &cluster.members {
                let _ = writeln!(
                    out,
                    "  item {} \"{}\" {:.2}",
                    member.index,
                    one_line(&member.label),
                    member.similarity
                );
            }
        }
        out
    }
}

impl fmt::Display for SimilarityReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_text())
    }
}

/// Group `items` into near-duplicate clusters at `threshold`.
///
/// Items whose similarity reaches the threshold are merged, transitively:
/// a chain of links puts every item on it into one cluster. The report keeps
/// input order, and each cluster's representative is its first item.
///
/// # Example
///
/// ```
/// use hexcraft::compare::{cluster, ClusterItem};
///
/// let items = [
///     ClusterItem::new("a", b"the quick brown fox jumps over the lazy dog"),
///     ClusterItem::new("b", b"the quick brown fox jumps over the lazy dog!"),
///     ClusterItem::new("c", b"a completely unrelated piece of content"),
/// ];
/// let report = cluster(&items, 0.8);
/// assert_eq!(report.cluster_of(0), report.cluster_of(1));
/// assert_ne!(report.cluster_of(0), report.cluster_of(2));
/// ```
pub fn cluster(items: &[ClusterItem<'_>], threshold: f64) -> SimilarityReport {
    cluster_with(items, ClusterConfig::new(threshold))
}

/// [`cluster`] with explicit settings.
///
/// At most [`ClusterConfig::max_items`] items are fingerprinted and at most
/// [`ClusterConfig::max_comparisons`] pairs are compared, in index order; a
/// cap that cuts the run short sets [`SimilarityReport::truncated`]. Pairs
/// that were not compared never merge.
pub fn cluster_with(items: &[ClusterItem<'_>], config: ClusterConfig) -> SimilarityReport {
    let config = config.normalized();
    let mut report = SimilarityReport {
        threshold: config.threshold,
        ..SimilarityReport::default()
    };
    let count = items.len().min(config.max_items);
    report.truncated = items.len() > count;
    let Some(items) = items.get(..count) else {
        return report;
    };
    if items.is_empty() {
        return report;
    }

    let sketches: Vec<Sketch> = items
        .iter()
        .map(|item| Sketch::from_config(item.data, config.sketch))
        .collect();
    let mut groups = UnionFind::new(items.len());
    'pairs: for (left, item_left) in items.iter().enumerate() {
        let Some(sketch_left) = sketches.get(left) else {
            continue;
        };
        for (right, item_right) in items.iter().enumerate().skip(left.saturating_add(1)) {
            if report.comparisons >= config.max_comparisons {
                report.truncated = true;
                break 'pairs;
            }
            report.comparisons += 1;
            let Some(sketch_right) = sketches.get(right) else {
                continue;
            };
            if similarity_of(item_left.data, item_right.data, sketch_left, sketch_right)
                >= config.threshold
            {
                groups.union(left, right);
            }
        }
    }

    let mut positions: HashMap<usize, usize> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        let root = groups.find(index);
        let position = match positions.get(&root) {
            Some(&position) => position,
            None => {
                let position = report.clusters.len();
                report.clusters.push(Cluster {
                    representative: index,
                    members: Vec::new(),
                });
                positions.insert(root, position);
                position
            }
        };
        let representative = report
            .clusters
            .get(position)
            .map(|cluster| cluster.representative)
            .unwrap_or(index);
        let similarity = if index == representative {
            1.0
        } else {
            let representative_data = items
                .get(representative)
                .map(|item| item.data)
                .unwrap_or(&[]);
            match (sketches.get(index), sketches.get(representative)) {
                (Some(member), Some(representative_sketch)) => similarity_of(
                    item.data,
                    representative_data,
                    member,
                    representative_sketch,
                ),
                _ => cosine(item.data, representative_data),
            }
        };
        if let Some(cluster) = report.clusters.get_mut(position) {
            cluster.members.push(ClusterMember {
                index,
                label: clip(item.label, MAX_LABEL_LENGTH).to_string(),
                similarity,
            });
        }
    }
    report
}

/// Disjoint sets over item indices, for merging near-duplicate clusters.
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
        while let Some(&parent) = self.parent.get(root) {
            if parent == root {
                break;
            }
            root = parent;
        }
        // Path compression: point every node on the way at the root.
        let mut current = index;
        while let Some(&parent) = self.parent.get(current) {
            if parent == root {
                break;
            }
            if let Some(slot) = self.parent.get_mut(current) {
                *slot = root;
            }
            current = parent;
        }
        root
    }

    /// Merge the sets of `a` and `b`; returns whether they were separate.
    fn union(&mut self, a: usize, b: usize) -> bool {
        let root_a = self.find(a);
        let root_b = self.find(b);
        if root_a == root_b {
            return false;
        }
        let rank_a = self.rank.get(root_a).copied().unwrap_or(0);
        let rank_b = self.rank.get(root_b).copied().unwrap_or(0);
        let (keep, merge) = if rank_a >= rank_b {
            (root_a, root_b)
        } else {
            (root_b, root_a)
        };
        if let Some(slot) = self.parent.get_mut(merge) {
            *slot = keep;
        }
        if rank_a == rank_b
            && let Some(slot) = self.rank.get_mut(keep)
        {
            *slot = slot.saturating_add(1);
        }
        true
    }
}

/// Feed the hash of every k-gram of `data` to `keep`, in order.
fn for_each_shingle_hash(data: &[u8], shingle_size: usize, mut keep: impl FnMut(u64)) {
    if shingle_size == 0 || data.len() < shingle_size {
        return;
    }
    let mut power = 1u64;
    for _ in 0..shingle_size {
        power = power.wrapping_mul(SHINGLE_BASE);
    }
    let mut hash = 0u64;
    for &byte in data.get(..shingle_size).unwrap_or(&[]) {
        hash = hash
            .wrapping_mul(SHINGLE_BASE)
            .wrapping_add(u64::from(byte) + 1);
    }
    keep(mix64(hash));
    for (index, &byte) in data.iter().enumerate().skip(shingle_size) {
        let outgoing = data.get(index - shingle_size).copied().unwrap_or(0);
        hash = hash
            .wrapping_mul(SHINGLE_BASE)
            .wrapping_sub((u64::from(outgoing) + 1).wrapping_mul(power))
            .wrapping_add(u64::from(byte) + 1);
        keep(mix64(hash));
    }
}

/// The SplitMix64 finalizer, spreading the rolling hash over all bits.
fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^= value >> 31;
    value
}

/// The first `max` characters of `text`, cut at a character boundary.
fn clip(text: &str, max: usize) -> &str {
    match text.char_indices().nth(max) {
        Some((index, _)) => &text[..index],
        None => text,
    }
}

/// `label` on one line, without quotes or control characters, for the report.
fn one_line(label: &str) -> String {
    label
        .chars()
        .map(|character| {
            if character == '"' || character.is_control() {
                '\''
            } else {
                character
            }
        })
        .collect()
}
