//! Block hashing for fragment matching.
//!
//! Data is split into fixed-size blocks and every block gets two hashes: a
//! strong SHA-256 digest for identity and a weak CRC-32 for quick lookup. A
//! database of block hashes can then find fragments of known files inside an
//! image even when the file no longer sits at its original offset.
//!
//! All-zero blocks are skipped everywhere. Sparse images would otherwise fill
//! the database with one identical entry per hole, and every hole would match
//! every other hole. Offsets stay absolute, so a skipped block leaves a gap
//! between the entries around it.
//!
//! Block boundaries are aligned to the start of the slice passed in: the same
//! bytes only match when their first byte is at the same offset modulo the
//! block size. Match offsets are block-aligned; the weak hash in each
//! [`BlockHash`] is there for byte-level refinement by the caller.

use crate::checksums::Algorithm;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

/// The block size of [`BlockHasher::default`] and [`BlockHashDb::new`].
pub const DEFAULT_BLOCK_SIZE: usize = 4096;

/// The most blocks one call hashes. Input beyond it is ignored, which keeps
/// time and memory bounded on hostile input.
pub const MAX_BLOCKS: usize = 1 << 18;

/// The run of consecutive needle blocks [`fragment_matches`] requires.
pub const MIN_FRAGMENT_BLOCKS: usize = 3;

/// One hashed block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockHash {
    /// Byte offset of the block in the input.
    pub offset: usize,
    /// Byte length, less than the block size only for a short last block.
    pub length: usize,
    /// SHA-256 of the block's bytes.
    pub strong: [u8; 32],
    /// CRC-32 (IEEE) of the block's bytes, for quick lookup.
    pub weak: u32,
}

impl BlockHash {
    /// The block's byte range in the input.
    pub fn range(&self) -> Range<usize> {
        self.offset..self.offset.saturating_add(self.length)
    }
}

/// Splits data into aligned blocks and hashes each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHasher {
    block_size: usize,
}

impl Default for BlockHasher {
    fn default() -> Self {
        Self::new(DEFAULT_BLOCK_SIZE)
    }
}

impl BlockHasher {
    /// A hasher over blocks of `block_size` bytes. A zero size is treated as
    /// one byte per block.
    pub fn new(block_size: usize) -> Self {
        Self {
            block_size: block_size.max(1),
        }
    }

    /// The block size in bytes; at least one.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Hash every non-zero block of `data`.
    ///
    /// Blocks are aligned windows of [`block_size`](Self::block_size) bytes.
    /// The last block may be shorter and is hashed as it is, never zero-padded,
    /// so its length is recorded and a short tail cannot collide with a full
    /// block. All-zero blocks are skipped. At most [`MAX_BLOCKS`] blocks are
    /// returned.
    pub fn blocks(&self, data: &[u8]) -> Vec<BlockHash> {
        let mut blocks = Vec::with_capacity(data.len().div_ceil(self.block_size).min(MAX_BLOCKS));
        let mut offset = 0;
        for chunk in data.chunks(self.block_size).take(MAX_BLOCKS) {
            if chunk.iter().any(|&byte| byte != 0) {
                blocks.push(BlockHash {
                    offset,
                    length: chunk.len(),
                    strong: strong_hash(chunk),
                    weak: crc32fast::hash(chunk),
                });
            }
            offset += chunk.len();
        }
        blocks
    }
}

/// SHA-256 through the checksum table, so the digest here is the one the
/// checksum dialog shows for the same bytes.
fn strong_hash(data: &[u8]) -> [u8; 32] {
    let digest = Algorithm::Sha256.raw(data);
    let mut strong = [0u8; 32];
    if let Ok(bytes) = <[u8; 32]>::try_from(digest) {
        strong = bytes;
    }
    strong
}

/// What a known block means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashCategory {
    /// A block of a trusted file.
    KnownGood,
    /// A block worth looking at.
    Notable,
    /// A block of a file that is not interesting.
    Irrelevant,
}

/// What [`BlockHashDb::match_data`] found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatchReport {
    /// Blocks of the data that were in the database.
    pub matched_blocks: usize,
    /// Non-zero blocks examined.
    pub total_blocks: usize,
    /// Bytes covered by matched blocks.
    pub matched_bytes: usize,
    /// `matched_blocks / total_blocks` on a 0 to 100 scale, 0 when the data
    /// has no blocks.
    pub percentage: f64,
    /// Merged byte ranges of consecutive matched blocks.
    pub ranges: Vec<Range<usize>>,
}

fn percentage(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 * 100.0 / total as f64
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DbEntry {
    weak: u32,
    category: HashCategory,
}

/// A block hash database, indexed by strong hash and by weak hash.
#[derive(Clone, Debug)]
pub struct BlockHashDb {
    block_size: usize,
    entries: HashMap<[u8; 32], DbEntry>,
    by_weak: HashMap<u32, Vec<[u8; 32]>>,
}

impl Default for BlockHashDb {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockHashDb {
    /// An empty database over [`DEFAULT_BLOCK_SIZE`] blocks.
    pub fn new() -> Self {
        Self::with_block_size(DEFAULT_BLOCK_SIZE)
    }

    /// An empty database over `block_size` blocks; a zero size is treated as
    /// one byte per block. The size is used when hashing data later.
    pub fn with_block_size(block_size: usize) -> Self {
        Self {
            block_size: block_size.max(1),
            entries: HashMap::new(),
            by_weak: HashMap::new(),
        }
    }

    /// The block size in bytes used when this database hashes data.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Number of distinct strong hashes in the database.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the database holds no hashes.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert one block hash under `category`, returning whether it was new.
    /// A hash that is already known moves to the new category.
    pub fn insert(&mut self, block: &BlockHash, category: HashCategory) -> bool {
        let existing = self
            .entries
            .get(&block.strong)
            .map(|entry| (entry.weak, entry.category));
        match existing {
            Some((old_weak, _)) => {
                if old_weak != block.weak {
                    self.remove_weak(old_weak, &block.strong);
                    self.by_weak
                        .entry(block.weak)
                        .or_default()
                        .push(block.strong);
                }
                if let Some(entry) = self.entries.get_mut(&block.strong) {
                    entry.weak = block.weak;
                    entry.category = category;
                }
                false
            }
            None => {
                self.entries.insert(
                    block.strong,
                    DbEntry {
                        weak: block.weak,
                        category,
                    },
                );
                self.by_weak
                    .entry(block.weak)
                    .or_default()
                    .push(block.strong);
                true
            }
        }
    }

    /// Hash and insert every non-zero block of `data` under `category`.
    /// Returns the number of new entries.
    pub fn insert_data(&mut self, data: &[u8], category: HashCategory) -> usize {
        let hasher = BlockHasher::new(self.block_size);
        let mut inserted = 0;
        for block in hasher.blocks(data) {
            if self.insert(&block, category) {
                inserted += 1;
            }
        }
        inserted
    }

    /// Whether the strong hash is known.
    pub fn contains(&self, strong: &[u8; 32]) -> bool {
        self.entries.contains_key(strong)
    }

    /// The category of a block, only when both hashes agree: the weak hash
    /// narrows the candidates, the strong hash decides.
    pub fn find(&self, weak: u32, strong: &[u8; 32]) -> Option<HashCategory> {
        let candidates = self.by_weak.get(&weak)?;
        if !candidates.iter().any(|candidate| candidate == strong) {
            return None;
        }
        self.entries.get(strong).map(|entry| entry.category)
    }

    /// The category of a hashed block, if it is known.
    pub fn classify(&self, block: &BlockHash) -> Option<HashCategory> {
        self.find(block.weak, &block.strong)
    }

    /// Match every non-zero block of `data` against the database.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::blockhash::{BlockHashDb, HashCategory};
    ///
    /// let mut db = BlockHashDb::with_block_size(4);
    /// assert_eq!(db.insert_data(b"AAAABBBB", HashCategory::KnownGood), 2);
    /// let report = db.match_data(b"xxxxAAAABBBB");
    /// assert_eq!(report.matched_blocks, 2);
    /// assert_eq!(report.ranges, vec![4..12]);
    /// ```
    pub fn match_data(&self, data: &[u8]) -> MatchReport {
        let blocks = BlockHasher::new(self.block_size).blocks(data);
        let total_blocks = blocks.len();
        let mut matched_blocks = 0;
        let mut matched_bytes = 0;
        let mut ranges: Vec<Range<usize>> = Vec::new();
        for block in &blocks {
            if self.find(block.weak, &block.strong).is_none() {
                continue;
            }
            matched_blocks += 1;
            matched_bytes += block.length;
            let range = block.range();
            match ranges.last_mut() {
                Some(last) if last.end == range.start => last.end = range.end,
                _ => ranges.push(range),
            }
        }
        MatchReport {
            matched_blocks,
            total_blocks,
            matched_bytes,
            percentage: percentage(matched_blocks, total_blocks),
            ranges,
        }
    }

    /// Strong hashes present in both databases, sorted.
    pub fn intersect(&self, other: &BlockHashDb) -> Vec<[u8; 32]> {
        let mut common: Vec<[u8; 32]> = self
            .entries
            .keys()
            .filter(|strong| other.entries.contains_key(*strong))
            .copied()
            .collect();
        common.sort_unstable();
        common
    }

    fn remove_weak(&mut self, weak: u32, strong: &[u8; 32]) {
        let empty = match self.by_weak.get_mut(&weak) {
            Some(candidates) => {
                candidates.retain(|candidate| candidate != strong);
                candidates.is_empty()
            }
            None => false,
        };
        if empty {
            self.by_weak.remove(&weak);
        }
    }
}

/// Jaccard similarity of the two block hash sets, 0.0 to 1.0.
///
/// Blocks are compared by strong hash and a block repeated in one input counts
/// once. Two inputs with no non-zero blocks (both empty or all zero) are 1.0;
/// when only one of them has blocks the score is 0.0.
///
/// # Example
///
/// ```
/// use hexcraft::blockhash::similarity;
///
/// assert_eq!(similarity(b"same bytes", b"same bytes", 4096), 1.0);
/// assert_eq!(similarity(b"abc", b"xyz", 4096), 0.0);
/// assert_eq!(similarity(b"", b"", 4096), 1.0);
/// ```
pub fn similarity(a: &[u8], b: &[u8], block_size: usize) -> f64 {
    let hasher = BlockHasher::new(block_size);
    let set_a: HashSet<[u8; 32]> = hasher
        .blocks(a)
        .into_iter()
        .map(|block| block.strong)
        .collect();
    let set_b: HashSet<[u8; 32]> = hasher
        .blocks(b)
        .into_iter()
        .map(|block| block.strong)
        .collect();
    if set_a.is_empty() && set_b.is_empty() {
        return 1.0;
    }
    let intersection = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    intersection as f64 / union as f64
}

/// Byte offsets in `haystack` where runs of at least [`MIN_FRAGMENT_BLOCKS`]
/// consecutive needle blocks appear.
///
/// The needle's blocks are matched as a sequence, so a run may start at any
/// needle block, not only the first, and the blocks must be consecutive in
/// both inputs. Overlapping runs are merged and reported once, at the offset
/// of the first block of the merged run. Zero blocks are skipped, so a zero
/// gap inside the needle does not break a run. Offsets are block-aligned, a
/// multiple of the effective block size.
///
/// # Example
///
/// ```
/// use hexcraft::blockhash::fragment_matches;
///
/// // Two zero blocks, then three non-zero 4-byte blocks at offset 8.
/// let mut haystack = vec![0u8; 8];
/// haystack.extend_from_slice(b"AAAABBBBCCCC");
/// assert_eq!(fragment_matches(&haystack, b"AAAABBBBCCCC", 4), vec![8]);
/// ```
pub fn fragment_matches(haystack: &[u8], needle: &[u8], block_size: usize) -> Vec<usize> {
    let hasher = BlockHasher::new(block_size);
    let hay = hasher.blocks(haystack);
    let needle = hasher.blocks(needle);
    if needle.len() < MIN_FRAGMENT_BLOCKS || hay.len() < MIN_FRAGMENT_BLOCKS {
        return Vec::new();
    }
    let automaton = BlockAutomaton::build(&needle);
    let lengths = automaton.match_lengths(&hay);

    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (end, &length) in lengths.iter().enumerate() {
        if length < MIN_FRAGMENT_BLOCKS {
            continue;
        }
        let start = end + 1 - length;
        match runs.last_mut() {
            Some((_, last_end)) if start <= *last_end + 1 => *last_end = end,
            _ => runs.push((start, end)),
        }
    }
    runs.into_iter()
        .map(|(start, _)| hay[start].offset)
        .collect()
}

/// Suffix automaton over the needle's block hashes, so the haystack is scanned
/// once for every needle substring instead of once per needle block.
struct BlockAutomaton {
    length: Vec<usize>,
    link: Vec<usize>,
    next: Vec<HashMap<[u8; 32], usize>>,
}

impl BlockAutomaton {
    fn build(needle: &[BlockHash]) -> Self {
        let mut automaton = Self {
            length: vec![0],
            link: vec![0],
            next: vec![HashMap::new()],
        };
        let mut last = 0;
        for block in needle {
            let current = automaton.length.len();
            automaton.length.push(automaton.length[last] + 1);
            automaton.link.push(0);
            automaton.next.push(HashMap::new());

            let mut position = Some(last);
            while let Some(state) = position {
                if automaton.next[state].contains_key(&block.strong) {
                    break;
                }
                automaton.next[state].insert(block.strong, current);
                position = (state != 0).then(|| automaton.link[state]);
            }

            match position {
                None => automaton.link[current] = 0,
                Some(state) => {
                    let next = automaton.next[state][&block.strong];
                    if automaton.length[state] + 1 == automaton.length[next] {
                        automaton.link[current] = next;
                    } else {
                        let clone = automaton.length.len();
                        automaton.length.push(automaton.length[state] + 1);
                        automaton.link.push(automaton.link[next]);
                        automaton.next.push(automaton.next[next].clone());
                        let mut position = Some(state);
                        while let Some(state) = position {
                            if automaton.next[state].get(&block.strong) != Some(&next) {
                                break;
                            }
                            automaton.next[state].insert(block.strong, clone);
                            position = (state != 0).then(|| automaton.link[state]);
                        }
                        automaton.link[next] = clone;
                        automaton.link[current] = clone;
                    }
                }
            }
            last = current;
        }
        automaton
    }

    /// For every haystack block, the length in blocks of the longest needle
    /// substring ending there.
    fn match_lengths(&self, haystack: &[BlockHash]) -> Vec<usize> {
        let mut lengths = Vec::with_capacity(haystack.len());
        let mut state = 0;
        let mut length = 0;
        for block in haystack {
            loop {
                if let Some(&next) = self.next[state].get(&block.strong) {
                    state = next;
                    length += 1;
                    break;
                }
                if state == 0 {
                    length = 0;
                    break;
                }
                state = self.link[state];
                length = length.min(self.length[state]);
            }
            lengths.push(length);
        }
        lengths
    }
}
