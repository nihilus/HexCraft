//! Context-triggered piecewise hashing (ssdeep/CTPH).
//!
//! The output is compatible with ssdeep 2.14: `blocksize:hash:hash`, with
//! sequences of more than three identical characters reduced to three.

use std::fmt;

use crate::email::{MailFormat, Mailbox};
use crate::filetype;
use crate::plist::Plist;
use crate::zip::ZipArchive;

/// The number of block hashes tracked at once: block sizes 3 to 3 * 2^30.
const NUM_BLOCKHASHES: usize = 31;
const MIN_BLOCKSIZE: u32 = 3;
/// The longest digest part, in characters.
const SPAMSUM_LENGTH: usize = 64;
const ROLLING_WINDOW: usize = 7;
const HASH_PRIME: u32 = 0x0100_0193;
const HASH_INIT: u32 = 0x27;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The largest input ssdeep can represent: the largest block size times the
/// longest digest part. Inputs beyond it have no representable signature.
pub const MAX_INPUT_LENGTH: u64 =
    ((MIN_BLOCKSIZE as u64) << (NUM_BLOCKHASHES - 1)) * SPAMSUM_LENGTH as u64;

/// A parsed ssdeep signature: the block size and the two digest parts.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FuzzyHash {
    pub block_size: u32,
    pub hash1: String,
    pub hash2: String,
}

impl FuzzyHash {
    /// Parse a signature such as `3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C`.
    ///
    /// The block size must be one ssdeep produces (3 * 2^n) and each digest
    /// part must be at most 64 characters of the ssdeep base64 alphabet;
    /// either part may be empty, as for the hash of empty input.
    pub fn parse(hash: &str) -> Option<Self> {
        let mut parts = hash.split(':');
        let block = parts.next()?;
        let hash1 = parts.next()?;
        let hash2 = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if block.is_empty() || !block.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let block_size: u32 = block.parse().ok()?;
        if !is_block_size(block_size) {
            return None;
        }
        for part in [hash1, hash2] {
            if part.len() > SPAMSUM_LENGTH || !part.bytes().all(|b| B64.contains(&b)) {
                return None;
            }
        }
        Some(Self {
            block_size,
            hash1: hash1.to_string(),
            hash2: hash2.to_string(),
        })
    }

    /// The ssdeep similarity score, 0 to 100.
    pub fn compare(&self, other: &Self) -> i32 {
        compare_parts(
            self.block_size,
            self.hash1.as_bytes(),
            self.hash2.as_bytes(),
            other.block_size,
            other.hash1.as_bytes(),
            other.hash2.as_bytes(),
        )
    }

    /// [`compare`](Self::compare) as an unsigned score in 0 to 100.
    pub fn similarity(&self, other: &Self) -> u32 {
        self.compare(other).clamp(0, 100) as u32
    }
}

impl fmt::Display for FuzzyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.block_size, self.hash1, self.hash2)
    }
}

fn is_block_size(block_size: u32) -> bool {
    block_size >= MIN_BLOCKSIZE
        && block_size.is_multiple_of(MIN_BLOCKSIZE)
        && (block_size / MIN_BLOCKSIZE).is_power_of_two()
}

/// Whether `hash` is a well-formed ssdeep signature.
pub fn is_valid(hash: &str) -> bool {
    FuzzyHash::parse(hash).is_some()
}

/// The ssdeep similarity of two signatures, 0 to 100, or -1 when either is
/// malformed.
pub fn compare(a: &str, b: &str) -> i32 {
    match (FuzzyHash::parse(a), FuzzyHash::parse(b)) {
        (Some(a), Some(b)) => a.compare(&b),
        _ => -1,
    }
}

/// The ssdeep similarity of two signatures as 0 to 100, or `None` when
/// either is malformed.
pub fn similarity(a: &str, b: &str) -> Option<u32> {
    match (FuzzyHash::parse(a), FuzzyHash::parse(b)) {
        (Some(a), Some(b)) => Some(a.similarity(&b)),
        _ => None,
    }
}

/// The candidate most similar to `hash`, with its score, when one reaches
/// `minimum`. Malformed candidates are skipped and ties keep the first.
pub fn best_match<'a>(
    hash: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    minimum: u32,
) -> Option<(&'a str, u32)> {
    let target = FuzzyHash::parse(hash)?;
    let mut best: Option<(&'a str, u32)> = None;
    for candidate in candidates {
        let Some(parsed) = FuzzyHash::parse(candidate) else {
            continue;
        };
        let score = target.similarity(&parsed);
        if score >= minimum && best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((candidate, score));
        }
    }
    best
}

/// The spamsum block hash of `data`, which is what [`ssdeep`] emits:
/// `blocksize:hash:hash`, with long character runs reduced to three.
pub fn spamsum(data: &[u8]) -> String {
    ssdeep(data)
}

/// The ssdeep fuzzy hash of `data`.
///
/// Inputs beyond [`MAX_INPUT_LENGTH`] have no representable hash and give
/// an empty string.
pub fn ssdeep(data: &[u8]) -> String {
    let mut state = SpamSum::new();
    if !state.set_total_input_length(data.len() as u64) {
        return String::new();
    }
    state.update(data);
    state.digest().unwrap_or_default()
}

/// Incremental spamsum hasher, for inputs read in pieces.
///
/// ```
/// use hexcraft::fuzzyhash::SpamSum;
/// let mut hasher = SpamSum::new();
/// hasher.update(b"Hello ");
/// hasher.update(b"World!");
/// assert_eq!(hasher.digest().unwrap(), "3:aBn:aB");
/// ```
#[derive(Clone)]
pub struct SpamSum {
    state: State,
}

impl Default for SpamSum {
    fn default() -> Self {
        Self::new()
    }
}

impl SpamSum {
    pub fn new() -> Self {
        Self {
            state: State::new(),
        }
    }

    /// Declare the total input length up front, as ssdeep does for files.
    /// Returns false beyond [`MAX_INPUT_LENGTH`]; [`digest`](Self::digest)
    /// then checks the real length.
    pub fn set_total_input_length(&mut self, total: u64) -> bool {
        self.state.set_total_input_length(total)
    }

    /// Add the next piece of the input.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    /// The signature, or `None` when the input exceeded
    /// [`MAX_INPUT_LENGTH`] or did not match a declared length.
    pub fn digest(&self) -> Option<String> {
        self.state.digest()
    }
}

#[derive(Clone)]
struct Rolling {
    window: [u8; ROLLING_WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    n: usize,
}

impl Rolling {
    fn new() -> Self {
        Self {
            window: [0; ROLLING_WINDOW],
            h1: 0,
            h2: 0,
            h3: 0,
            n: 0,
        }
    }

    fn update(&mut self, c: u8) {
        let c = u32::from(c);
        self.h2 = self.h2.wrapping_sub(self.h1);
        self.h2 = self.h2.wrapping_add(ROLLING_WINDOW as u32 * c);
        self.h1 = self.h1.wrapping_add(c);
        self.h1 = self.h1.wrapping_sub(u32::from(self.window[self.n]));
        self.window[self.n] = c as u8;
        self.n = (self.n + 1) % ROLLING_WINDOW;
        self.h3 = (self.h3 << 5) ^ c;
    }

    fn sum(&self) -> u32 {
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

#[derive(Clone)]
struct BlockHash {
    /// Length of the emitted digest, and the index of the pending character.
    dindex: usize,
    digest: [u8; SPAMSUM_LENGTH],
    halfdigest: u8,
    h: u32,
    halfh: u32,
}

impl BlockHash {
    fn new() -> Self {
        Self {
            dindex: 0,
            digest: [0; SPAMSUM_LENGTH],
            halfdigest: 0,
            h: HASH_INIT,
            halfh: HASH_INIT,
        }
    }
}

fn sum_hash(h: u32, c: u8) -> u32 {
    h.wrapping_mul(HASH_PRIME) ^ u32::from(c)
}

#[derive(Clone)]
struct State {
    total_size: u64,
    fixed_size: u64,
    size_fixed: bool,
    reduce_border: u64,
    bhstart: usize,
    bhend: usize,
    bhendlimit: usize,
    need_lasthash: bool,
    lasth: u32,
    rollmask: u32,
    bh: [BlockHash; NUM_BLOCKHASHES],
    roll: Rolling,
}

impl State {
    fn new() -> Self {
        Self {
            total_size: 0,
            fixed_size: 0,
            size_fixed: false,
            reduce_border: u64::from(MIN_BLOCKSIZE) * SPAMSUM_LENGTH as u64,
            bhstart: 0,
            bhend: 1,
            bhendlimit: NUM_BLOCKHASHES - 1,
            need_lasthash: false,
            lasth: 0,
            rollmask: 0,
            bh: std::array::from_fn(|_| BlockHash::new()),
            roll: Rolling::new(),
        }
    }

    /// Tell the state the input length up front, as ssdeep does for files.
    /// Returns false for inputs beyond ssdeep's limit.
    fn set_total_input_length(&mut self, total: u64) -> bool {
        if total > MAX_INPUT_LENGTH {
            return false;
        }
        self.size_fixed = true;
        self.fixed_size = total;
        let mut bi = 0;
        while ((MIN_BLOCKSIZE as u64) << bi) * (SPAMSUM_LENGTH as u64) < total {
            bi += 1;
            if bi == NUM_BLOCKHASHES - 2 {
                break;
            }
        }
        bi += 1;
        self.bhendlimit = bi;
        true
    }

    fn update(&mut self, data: &[u8]) {
        self.total_size = self
            .total_size
            .saturating_add(data.len() as u64)
            .min(MAX_INPUT_LENGTH + 1);
        for &byte in data {
            self.step(byte);
        }
    }

    fn step(&mut self, c: u8) {
        self.roll.update(c);
        let horg = self.roll.sum().wrapping_add(1);
        let mut h = horg / MIN_BLOCKSIZE;

        for i in self.bhstart..self.bhend {
            self.bh[i].h = sum_hash(self.bh[i].h, c);
            self.bh[i].halfh = sum_hash(self.bh[i].halfh, c);
        }
        if self.need_lasthash {
            self.lasth = sum_hash(self.lasth, c);
        }

        // roll_sum() == 0xffffffff is not -1 modulo 3.
        if horg == 0 {
            return;
        }
        // With a growing block size almost no runs fail this test.
        if h & self.rollmask != 0 {
            return;
        }
        if !horg.is_multiple_of(MIN_BLOCKSIZE) {
            return;
        }
        h >>= self.bhstart;

        let mut i = self.bhstart;
        loop {
            if self.bh[i].dindex == 0 {
                self.fork_blockhash();
            }
            self.bh[i].digest[self.bh[i].dindex] = B64[(self.bh[i].h % 64) as usize];
            self.bh[i].halfdigest = B64[(self.bh[i].halfh % 64) as usize];
            if self.bh[i].dindex < SPAMSUM_LENGTH - 1 {
                // Only reset the normal hash while the signature has room:
                // the tail then folds into the last piece.
                self.bh[i].dindex += 1;
                self.bh[i].digest[self.bh[i].dindex] = 0;
                self.bh[i].h = HASH_INIT;
                if self.bh[i].dindex < SPAMSUM_LENGTH / 2 {
                    self.bh[i].halfh = HASH_INIT;
                    self.bh[i].halfdigest = 0;
                }
            } else {
                self.reduce_blockhash();
            }
            if h & 1 != 0 {
                break;
            }
            h >>= 1;
            i += 1;
            if i >= self.bhend {
                break;
            }
        }
    }

    fn fork_blockhash(&mut self) {
        let last = self.bhend - 1;
        if self.bhend <= self.bhendlimit {
            let (h, halfh) = (self.bh[last].h, self.bh[last].halfh);
            let next = &mut self.bh[self.bhend];
            next.h = h;
            next.halfh = halfh;
            next.digest[0] = 0;
            next.halfdigest = 0;
            next.dindex = 0;
            self.bhend += 1;
        } else if self.bhend == NUM_BLOCKHASHES && !self.need_lasthash {
            self.need_lasthash = true;
            self.lasth = self.bh[last].h;
        }
    }

    fn reduce_blockhash(&mut self) {
        if self.bhend - self.bhstart < 2 {
            return;
        }
        let size = if self.size_fixed {
            self.fixed_size
        } else {
            self.total_size
        };
        if self.reduce_border >= size {
            return;
        }
        if self.bh[self.bhstart + 1].dindex < SPAMSUM_LENGTH / 2 {
            return;
        }
        self.bhstart += 1;
        self.reduce_border *= 2;
        self.rollmask = self.rollmask * 2 + 1;
    }

    /// The signature, with long character runs eliminated. None when the
    /// input overflowed ssdeep's size limit.
    fn digest(&self) -> Option<String> {
        if self.total_size > MAX_INPUT_LENGTH {
            return None;
        }
        if self.size_fixed && self.fixed_size != self.total_size {
            return None;
        }
        let h = self.roll.sum();

        // Initial block size guess, adapted to the digest actually built.
        let mut bi = self.bhstart;
        while ((MIN_BLOCKSIZE as u64) << bi) * (SPAMSUM_LENGTH as u64) < self.total_size {
            bi += 1;
        }
        if bi >= self.bhend {
            bi = self.bhend - 1;
        }
        while bi > self.bhstart && self.bh[bi].dindex < SPAMSUM_LENGTH / 2 {
            bi -= 1;
        }

        let block = &self.bh[bi];
        let mut out = format!("{}:", (MIN_BLOCKSIZE as u64) << bi);
        for &c in &block.digest[..block.dindex] {
            push_eliminated(&mut out, c);
        }
        if h != 0 {
            push_eliminated(&mut out, B64[(block.h % 64) as usize]);
        } else {
            push_eliminated(&mut out, block.digest[block.dindex]);
        }
        out.push(':');

        if bi < self.bhend - 1 {
            let next = &self.bh[bi + 1];
            let len = next.dindex.min(SPAMSUM_LENGTH / 2 - 1);
            for &c in &next.digest[..len] {
                push_eliminated(&mut out, c);
            }
            if h != 0 {
                push_eliminated(&mut out, B64[(next.halfh % 64) as usize]);
            } else {
                push_eliminated(&mut out, next.halfdigest);
            }
        } else if h != 0 {
            let last = if bi == 0 {
                B64[(self.bh[bi].h % 64) as usize]
            } else {
                B64[(self.lasth % 64) as usize]
            };
            out.push(last as char);
        }
        Some(out)
    }
}

/// Eliminate runs of more than three identical characters.
fn eliminate_sequences(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &c in input {
        let n = out.len();
        if n >= 3 && out[n - 1] == c && out[n - 2] == c && out[n - 3] == c {
            continue;
        }
        out.push(c);
    }
    out
}

/// Append `c` unless it would make a fourth identical character in a row.
fn push_eliminated(out: &mut String, c: u8) {
    if c == 0 {
        return;
    }
    let bytes = out.as_bytes();
    let n = bytes.len();
    if n >= 3 && bytes[n - 1] == c && bytes[n - 2] == c && bytes[n - 3] == c {
        return;
    }
    out.push(c as char);
}

fn compare_parts(
    block_size1: u32,
    str1_1: &[u8],
    str1_2: &[u8],
    block_size2: u32,
    str2_1: &[u8],
    str2_2: &[u8],
) -> i32 {
    let s1b1 = eliminate_sequences(str1_1);
    let s1b2 = eliminate_sequences(str1_2);
    let s2b1 = eliminate_sequences(str2_1);
    let s2b2 = eliminate_sequences(str2_2);

    let b1 = u64::from(block_size1);
    let b2 = u64::from(block_size2);
    // Different block sizes are only comparable when one is twice the other.
    if b1 != b2 && b1.checked_mul(2) != Some(b2) && (b1 % 2 == 1 || b1 / 2 != b2) {
        return 0;
    }

    if b1 == b2 && s1b1 == s2b1 && s1b2 == s2b2 {
        return 100;
    }

    let score = if b1 == b2 {
        let score1 = score_strings(&s1b1, &s2b1, b1);
        let score2 = score_strings(&s1b2, &s2b2, b1 * 2);
        score1.max(score2)
    } else if b1 * 2 == b2 {
        score_strings(&s2b1, &s1b2, b2)
    } else {
        score_strings(&s1b1, &s2b2, b1)
    };
    score as i32
}

fn score_strings(s1: &[u8], s2: &[u8], block_size: u64) -> u32 {
    if s1.len() < ROLLING_WINDOW || s2.len() < ROLLING_WINDOW {
        return 0;
    }
    if !has_common_substring(s1, s2) {
        return 0;
    }
    let mut score = edit_distance(s1, s2) as u64;
    score = score * SPAMSUM_LENGTH as u64 / (s1.len() + s2.len()) as u64;
    score = 100 * score / SPAMSUM_LENGTH as u64;
    score = 100 - score;
    // Small block sizes must not exaggerate the match.
    if block_size >= ((99 + ROLLING_WINDOW) / ROLLING_WINDOW) as u64 * u64::from(MIN_BLOCKSIZE) {
        return score as u32;
    }
    let cap = block_size / u64::from(MIN_BLOCKSIZE) * s1.len().min(s2.len()) as u64;
    score.min(cap) as u32
}

fn has_common_substring(s1: &[u8], s2: &[u8]) -> bool {
    if s1.len() < ROLLING_WINDOW || s2.len() < ROLLING_WINDOW {
        return false;
    }
    s1.windows(ROLLING_WINDOW)
        .any(|window| s2.windows(ROLLING_WINDOW).any(|other| other == window))
}

/// ssdeep's modified Levenshtein distance: insert and remove cost 1, replace
/// cost 2.
fn edit_distance(a: &[u8], b: &[u8]) -> usize {
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let insert = previous[j + 1] + 1;
            let remove = current[j] + 1;
            let replace = previous[j] + if ca == cb { 0 } else { 2 };
            current[j + 1] = insert.min(remove).min(replace);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

// ---------------------------------------------------------------------------
// FuzZyDoc-style document fuzzy hash
// ---------------------------------------------------------------------------

/// Slots in a document sketch; each holds one 16-bit minimum.
pub const DOCUMENT_SKETCH_SLOTS: usize = 256;

/// The largest document read, in bytes. Longer input is cut to this prefix.
pub const MAX_DOCUMENT_LENGTH: usize = 16 * 1024 * 1024;

/// Bytes of normalized text in one feature.
const DOCUMENT_NGRAM: usize = 5;
/// Multiplier of the rolling n-gram hash.
const DOCUMENT_ROLL_BASE: u64 = 0x1_0000_01B3;
/// Largest single part read out of a container.
const MAX_DOCUMENT_PART: usize = 8 * 1024 * 1024;
/// Most parts read out of one container.
const MAX_DOCUMENT_PARTS: usize = 64;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A FuzZyDoc-style fuzzy hash of a document: a 256-slot sketch of its text.
///
/// The text is normalized first (markup removed, letters lower-cased, every
/// run of punctuation or whitespace folded to one space), then every 5-byte
/// n-gram of the normalized text is hashed into one of 256 slots. A slot keeps
/// the smallest 16-bit value it has seen, so the sketch is a min-hash estimate
/// of the document's n-gram set: [`similarity`](Self::similarity) is the share
/// of occupied slots holding the same value, 0 to 100.
///
/// Formatting, case and word order changes that leave the same n-grams score
/// 100; a small edit lowers the score only a little. `DocumentHash` is the
/// document counterpart of [`FuzzyHash`], the ssdeep/CTPH signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DocumentHash {
    slots: [u16; DOCUMENT_SKETCH_SLOTS],
}

impl Default for DocumentHash {
    fn default() -> Self {
        Self {
            slots: [0; DOCUMENT_SKETCH_SLOTS],
        }
    }
}

impl DocumentHash {
    /// The hash of already-decoded document text.
    ///
    /// Only the first [`MAX_DOCUMENT_LENGTH`] bytes are read.
    pub fn from_text(text: &str) -> Self {
        let text = text_prefix(text, MAX_DOCUMENT_LENGTH);
        sketch_ngrams(&normalize_document_text(text))
    }

    /// The sketch as lowercase hex: four digits per slot.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(DOCUMENT_SKETCH_SLOTS * 4);
        for &slot in &self.slots {
            for shift in [12, 8, 4, 0] {
                out.push(HEX_DIGITS[usize::from(slot >> shift & 0x0F)] as char);
            }
        }
        out
    }

    /// Parse a sketch from hex, as produced by [`to_hex`](Self::to_hex).
    ///
    /// Exactly four hex digits per slot are required; upper- and lowercase
    /// digits are accepted.
    pub fn parse(hex: &str) -> Option<Self> {
        let digits = hex.as_bytes();
        if digits.len() != DOCUMENT_SKETCH_SLOTS * 4 {
            return None;
        }
        let mut slots = [0u16; DOCUMENT_SKETCH_SLOTS];
        for (slot, quad) in slots.iter_mut().zip(digits.chunks_exact(4)) {
            *slot = u16::from(hex_value(quad[0])?) << 12
                | u16::from(hex_value(quad[1])?) << 8
                | u16::from(hex_value(quad[2])?) << 4
                | u16::from(hex_value(quad[3])?);
        }
        Some(Self { slots })
    }

    /// The similarity score, 0 to 100.
    ///
    /// Two empty sketches score 100, as two identical ssdeep hashes do; an
    /// empty sketch against a nonempty one scores 0.
    pub fn similarity(&self, other: &Self) -> u32 {
        let mut shared = 0u32;
        let mut occupied = 0u32;
        for (a, b) in self.slots.iter().zip(other.slots.iter()) {
            if *a == 0 && *b == 0 {
                continue;
            }
            occupied += 1;
            if a == b {
                shared += 1;
            }
        }
        (shared * 100).checked_div(occupied).unwrap_or(100)
    }

    /// The candidate most similar to this hash, with its score, when one
    /// reaches `minimum`. Ties keep the first.
    pub fn best_match<'a>(
        &self,
        candidates: impl IntoIterator<Item = &'a DocumentHash>,
        minimum: u32,
    ) -> Option<(&'a DocumentHash, u32)> {
        let mut best: Option<(&'a DocumentHash, u32)> = None;
        for candidate in candidates {
            let score = self.similarity(candidate);
            if score >= minimum && best.is_none_or(|(_, best_score)| score > best_score) {
                best = Some((candidate, score));
            }
        }
        best
    }

    /// Fold one feature hash into its slot, keeping the smallest value.
    fn add(&mut self, hash: u64) {
        let slot = (hash % DOCUMENT_SKETCH_SLOTS as u64) as usize;
        let mut value = (hash >> 32) as u16;
        // 0 marks an empty slot, so a real value never uses it.
        if value == 0 {
            value = 1;
        }
        let current = self.slots[slot];
        if current == 0 || value < current {
            self.slots[slot] = value;
        }
    }
}

impl fmt::Display for DocumentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// The fuzzy document hash of `data`, read as text.
///
/// Invalid UTF-8 becomes U+FFFD and only the first
/// [`MAX_DOCUMENT_LENGTH`] bytes are read. Containers are not unpacked here;
/// [`document_text`] extracts their text first.
pub fn fuzzy_document(data: &[u8]) -> DocumentHash {
    DocumentHash::from_text(&String::from_utf8_lossy(data_prefix(data)))
}

/// The similarity of two document sketches in hex form, 0 to 100, or `None`
/// when either is malformed. The document counterpart of [`similarity`].
pub fn document_similarity(a: &str, b: &str) -> Option<u32> {
    Some(DocumentHash::parse(a)?.similarity(&DocumentHash::parse(b)?))
}

/// The candidate most similar to `hash`, with its score, when one reaches
/// `minimum`. Malformed candidates are skipped and ties keep the first. The
/// document counterpart of [`best_match`].
pub fn best_document_match<'a>(
    hash: &str,
    candidates: impl IntoIterator<Item = &'a str>,
    minimum: u32,
) -> Option<(&'a str, u32)> {
    let target = DocumentHash::parse(hash)?;
    let mut best: Option<(&'a str, u32)> = None;
    for candidate in candidates {
        let Some(parsed) = DocumentHash::parse(candidate) else {
            continue;
        };
        let score = target.similarity(&parsed);
        if score >= minimum && best.is_none_or(|(_, best_score)| score > best_score) {
            best = Some((candidate, score));
        }
    }
    best
}

/// The text of a document, extracted from a known container when possible.
///
/// Plain text, including HTML and XML, is decoded as UTF-8 lossily. ZIP-based
/// office documents contribute their text parts (`word/document.xml`,
/// `content.xml`, slides, shared strings, EPUB pages), mailboxes their
/// headers and bodies, and binary property lists their XML form. Any other
/// binary input returns `None`.
///
/// At most [`MAX_DOCUMENT_LENGTH`] bytes are read and returned.
pub fn document_text(data: &[u8]) -> Option<String> {
    let data = data_prefix(data);
    if data.is_empty() {
        return Some(String::new());
    }
    if let Some(text) = zip_document_text(data) {
        return Some(text);
    }
    if let Some(text) = mailbox_text(data) {
        return Some(text);
    }
    if let Some(text) = plist_text(data) {
        return Some(text);
    }
    if filetype::is_text(data) {
        Some(String::from_utf8_lossy(data).into_owned())
    } else {
        None
    }
}

/// At most the first [`MAX_DOCUMENT_LENGTH`] bytes.
fn data_prefix(data: &[u8]) -> &[u8] {
    &data[..data.len().min(MAX_DOCUMENT_LENGTH)]
}

/// At most `limit` bytes of `text`, ending on a character boundary.
fn text_prefix(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Append `text` to `out`, stopping at [`MAX_DOCUMENT_LENGTH`].
fn append_capped(out: &mut String, text: &str) {
    let room = MAX_DOCUMENT_LENGTH.saturating_sub(out.len());
    if room == 0 {
        return;
    }
    let piece = text_prefix(text, room);
    if piece.is_empty() {
        return;
    }
    out.push_str(piece);
    if out.len() < MAX_DOCUMENT_LENGTH {
        out.push('\n');
    }
}

/// The text parts of a ZIP-based office document or EPUB.
fn zip_document_text(data: &[u8]) -> Option<String> {
    if !data.starts_with(b"PK\x03\x04") && !data.starts_with(b"PK\x05\x06") {
        return None;
    }
    let archive = ZipArchive::parse(data).ok()?;
    let mut text = String::new();
    let mut parts = 0;
    for entry in archive.entries() {
        if parts >= MAX_DOCUMENT_PARTS || text.len() >= MAX_DOCUMENT_LENGTH {
            break;
        }
        if !is_document_part(&entry.name) || entry.is_encrypted() {
            continue;
        }
        if entry.uncompressed_size > MAX_DOCUMENT_PART as u64 {
            continue;
        }
        let Ok(part) = archive.read_recovered(entry) else {
            continue;
        };
        if part.len() > MAX_DOCUMENT_PART {
            continue;
        }
        parts += 1;
        append_capped(&mut text, &String::from_utf8_lossy(&part));
    }
    if text.is_empty() { None } else { Some(text) }
}

/// Whether an archive entry holds document text.
fn is_document_part(name: &str) -> bool {
    if matches!(
        name,
        "word/document.xml" | "content.xml" | "xl/sharedStrings.xml"
    ) {
        return true;
    }
    if name.starts_with("ppt/slides/slide") && name.ends_with(".xml") {
        return true;
    }
    name.ends_with(".xhtml") || name.ends_with(".html") || name.ends_with(".htm")
}

/// The headers and bodies of a mailbox.
fn mailbox_text(data: &[u8]) -> Option<String> {
    let mailbox = Mailbox::parse(data).ok()?;
    // Arbitrary bytes parse as one EML message; only treat text as mail when
    // it actually looks like a message.
    if mailbox.format == MailFormat::Eml && !looks_like_email(data) {
        return None;
    }
    let mut text = String::new();
    for message in &mailbox.messages {
        for part in [
            &message.subject,
            &message.from,
            &message.to,
            &message.cc,
            &message.bcc,
            &message.body,
            &message.html_body,
        ] {
            append_capped(&mut text, part);
        }
        for attachment in &message.attachments {
            if attachment.mime_type.starts_with("text/") {
                append_capped(&mut text, &String::from_utf8_lossy(&attachment.data));
            }
        }
        if text.len() >= MAX_DOCUMENT_LENGTH {
            break;
        }
    }
    if text.is_empty() { None } else { Some(text) }
}

/// Whether the head of `data` holds RFC 822 header lines.
fn looks_like_email(data: &[u8]) -> bool {
    let head = &data[..data.len().min(4096)];
    let text = String::from_utf8_lossy(head);
    [
        "From:",
        "Subject:",
        "Return-Path:",
        "Received:",
        "MIME-Version:",
    ]
    .iter()
    .any(|field| text.lines().any(|line| line.starts_with(field)))
}

/// The XML form of a binary property list.
fn plist_text(data: &[u8]) -> Option<String> {
    if !data.starts_with(b"bplist") {
        return None;
    }
    Some(Plist::parse(data).ok()?.to_xml())
}

/// Normalize document text for n-gram extraction.
///
/// HTML/XML comments and tags are removed, letters are lower-cased, and
/// everything that is not alphanumeric becomes a single separating space.
fn normalize_document_text(text: &str) -> String {
    let stripped = strip_markup(text);
    let mut out = String::with_capacity(stripped.len().min(MAX_DOCUMENT_LENGTH));
    let mut needs_space = false;
    for character in stripped.chars() {
        for lower in character.to_lowercase() {
            if lower.is_alphanumeric() {
                if needs_space && !out.is_empty() {
                    out.push(' ');
                }
                needs_space = false;
                out.push(lower);
            } else {
                needs_space = true;
            }
        }
    }
    out
}

/// Remove HTML/XML comments and tags, keeping their text content.
fn strip_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        let after = &rest[open..];
        if let Some(comment) = after.strip_prefix("<!--")
            && let Some(end) = comment.find("-->")
        {
            out.push_str(&rest[..open]);
            rest = &comment[end + 3..];
            continue;
        }
        if let Some(end) = after.find('>') {
            out.push_str(&rest[..open]);
            rest = &after[end + 1..];
        } else {
            // An unterminated tag is text.
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Hash every 5-byte n-gram of the normalized text into the sketch.
fn sketch_ngrams(text: &str) -> DocumentHash {
    let mut sketch = DocumentHash::default();
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return sketch;
    }
    if bytes.len() < DOCUMENT_NGRAM {
        sketch.add(mix64(bytes.iter().fold(0u64, |hash, &byte| {
            hash.wrapping_mul(DOCUMENT_ROLL_BASE)
                .wrapping_add(u64::from(byte) + 1)
        })));
        return sketch;
    }
    let high = (1..DOCUMENT_NGRAM).fold(1u64, |power, _| power.wrapping_mul(DOCUMENT_ROLL_BASE));
    let mut rolling = 0u64;
    for &byte in &bytes[..DOCUMENT_NGRAM] {
        rolling = rolling
            .wrapping_mul(DOCUMENT_ROLL_BASE)
            .wrapping_add(u64::from(byte) + 1);
    }
    sketch.add(mix64(rolling));
    for window in bytes.windows(DOCUMENT_NGRAM + 1) {
        rolling = rolling
            .wrapping_sub((u64::from(window[0]) + 1).wrapping_mul(high))
            .wrapping_mul(DOCUMENT_ROLL_BASE)
            .wrapping_add(u64::from(window[DOCUMENT_NGRAM]) + 1);
        sketch.add(mix64(rolling));
    }
    sketch
}

/// The SplitMix64 finalizer, to spread the rolling hash over all bits.
fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94D0_49BB_1331_11EB);
    value ^= value >> 31;
    value
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// TLSH
// ---------------------------------------------------------------------------
//
// Trend Micro's locality sensitive hash (Apache-2.0 or BSD reference): 128
// buckets and a 1 byte checksum, written as `T1` and 70 hex digits.

/// The fewest bytes TLSH hashes.
pub const TLSH_MIN_LENGTH: u64 = 50;
const TLSH_WINDOW: usize = 5;
const TLSH_BUCKETS: usize = 128;
const TLSH_CODE_BYTES: usize = TLSH_BUCKETS / 4;
/// Checksum, length code, quartile ratios and the bucket codes.
const TLSH_DIGEST_BYTES: usize = 3 + TLSH_CODE_BYTES;
/// Weight of a step in the length code or a quartile ratio.
const TLSH_STEP_WEIGHT: u32 = 12;

/// Pearson's permutation.
#[rustfmt::skip]
const PEARSON: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163,
    14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222,
    25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248,
    174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219,
    119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152,
    170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123,
    118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203,
    233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120,
    51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
];

/// The longest input of each length code.
#[rustfmt::skip]
const LENGTH_CODE_LIMITS: [u64; 170] = [
    1, 2, 3, 5, 7, 11, 17, 25,
    38, 57, 86, 129, 194, 291, 437, 656,
    854, 1110, 1443, 1876, 2439, 3171, 3475, 3823,
    4205, 4626, 5088, 5597, 6157, 6772, 7450, 8195,
    9014, 9916, 10907, 11998, 13198, 14518, 15970, 17567,
    19323, 21256, 23382, 25720, 28292, 31121, 34233, 37656,
    41422, 45564, 50121, 55133, 60646, 66711, 73382, 80721,
    88793, 97672, 107439, 118183, 130002, 143002, 157302, 173032,
    190335, 209369, 230306, 253337, 278670, 306538, 337191, 370911,
    408002, 448802, 493682, 543050, 597356, 657091, 722800, 795081,
    874589, 962048, 1058252, 1164078, 1280486, 1408534, 1549388, 1704327,
    1874759, 2062236, 2268459, 2495305, 2744836, 3019320, 3321252, 3653374,
    4018711, 4420582, 4862641, 5348905, 5883796, 6472176, 7119394, 7831333,
    8614467, 9475909, 10423501, 11465851, 12612437, 13873681, 15261050, 16787154,
    18465870, 20312458, 22343706, 24578077, 27035886, 29739474, 32713425, 35984770,
    39583245, 43541573, 47895730, 52685306, 57953837, 63749221, 70124148, 77136564,
    84850228, 93335252, 102668779, 112935659, 124229227, 136652151, 150317384, 165349128,
    181884040, 200072456, 220079703, 242087671, 266296456, 292926096, 322218735, 354440623,
    389884688, 428873168, 471760495, 518936559, 570830240, 627913311, 690704607, 759775136,
    835752671, 919327967, 1011260767, 1112386880, 1223623232, 1345985727, 1480584256, 1628642751,
    1791507135, 1970657856, 2167723648, 2384496256, 2622945920, 2885240448, 3173764736, 3491141248,
    3840255616, 4224281216,
];

/// A bucket index from a salt and three window bytes.
fn pearson(salt: u8, a: u8, b: u8, c: u8) -> u8 {
    [a, b, c]
        .iter()
        .fold(PEARSON[usize::from(salt)], |hash, &byte| {
            PEARSON[usize::from(hash ^ byte)]
        })
}

/// TLSH of data that arrives in pieces.
#[derive(Clone, Debug)]
pub struct TlshHasher {
    buckets: [u32; 256],
    /// The last bytes seen, newest first.
    window: [u8; TLSH_WINDOW],
    checksum: u8,
    length: u64,
}

impl Default for TlshHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl TlshHasher {
    pub fn new() -> Self {
        Self {
            buckets: [0; 256],
            window: [0; TLSH_WINDOW],
            checksum: 0,
            length: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            self.window.rotate_right(1);
            self.window[0] = byte;
            self.length = self.length.saturating_add(1);
            if self.length < TLSH_WINDOW as u64 {
                continue;
            }
            let [a, b, c, d, e] = self.window;
            // The salts are the Pearson images of 0, 2, 3, 5, 7, 11 and 13.
            self.checksum = pearson(0, a, b, self.checksum);
            for bucket in [
                pearson(2, a, b, c),
                pearson(3, a, b, d),
                pearson(5, a, c, d),
                pearson(7, a, c, e),
                pearson(11, a, b, e),
                pearson(13, a, d, e),
            ] {
                let count = &mut self.buckets[usize::from(bucket)];
                *count = count.saturating_add(1);
            }
        }
    }

    /// The digest, or `None` for input that is too short, too long or too
    /// uniform to have one.
    pub fn digest(&self) -> Option<Tlsh> {
        if self.length < TLSH_MIN_LENGTH {
            return None;
        }
        let length_code = LENGTH_CODE_LIMITS.partition_point(|&limit| limit < self.length);
        if length_code == LENGTH_CODE_LIMITS.len() {
            return None;
        }
        let buckets = &self.buckets[..TLSH_BUCKETS];
        let used = buckets.iter().filter(|&&count| count > 0).count();
        if used <= TLSH_BUCKETS / 2 {
            return None;
        }
        let mut sorted = [0u32; TLSH_BUCKETS];
        sorted.copy_from_slice(buckets);
        sorted.sort_unstable();
        let [q1, q2, q3] = [1, 2, 3].map(|quarter| sorted[quarter * TLSH_BUCKETS / 4 - 1]);
        let ratio = |q: u32| (u64::from(q) * 100 / u64::from(q3) % 16) as u8;
        let mut codes = [0u8; TLSH_CODE_BYTES];
        for (code, group) in codes.iter_mut().zip(buckets.chunks_exact(4)) {
            for (place, &count) in group.iter().enumerate() {
                let quartile = u8::from(count > q1) + u8::from(count > q2) + u8::from(count > q3);
                *code |= quartile << (2 * place);
            }
        }
        Some(Tlsh {
            checksum: self.checksum,
            length_code: length_code as u8,
            q1_ratio: ratio(q1),
            q2_ratio: ratio(q2),
            codes,
        })
    }
}

/// A TLSH digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tlsh {
    checksum: u8,
    length_code: u8,
    q1_ratio: u8,
    q2_ratio: u8,
    codes: [u8; TLSH_CODE_BYTES],
}

/// Steps between two values on a circle of `range`.
fn circular_distance(a: u8, b: u8, range: u32) -> u32 {
    let direct = u32::from(a.abs_diff(b));
    direct.min(range - direct)
}

impl Tlsh {
    pub fn of(data: &[u8]) -> Option<Self> {
        let mut hasher = TlshHasher::new();
        hasher.update(data);
        hasher.digest()
    }

    /// The digest written with or without its `T1`.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix("T1").unwrap_or(text).as_bytes();
        if digits.len() != 2 * TLSH_DIGEST_BYTES {
            return None;
        }
        let mut bytes = [0u8; TLSH_DIGEST_BYTES];
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
            let nibble = |digit: u8| (digit as char).to_digit(16);
            *byte = (nibble(pair[0])? << 4 | nibble(pair[1])?) as u8;
        }
        let mut codes = [0u8; TLSH_CODE_BYTES];
        for (code, &byte) in codes.iter_mut().rev().zip(&bytes[3..]) {
            *code = byte;
        }
        let ratios = bytes[2].rotate_left(4);
        Some(Self {
            checksum: bytes[0].rotate_left(4),
            length_code: bytes[1].rotate_left(4),
            q1_ratio: ratios & 0x0F,
            q2_ratio: ratios >> 4,
            codes,
        })
    }

    /// The reference distance, length difference included: 0 for equal
    /// digests, larger for less similar input.
    pub fn distance(&self, other: &Self) -> u32 {
        let length = circular_distance(self.length_code, other.length_code, 256);
        let mut distance = if length <= 1 {
            length
        } else {
            length * TLSH_STEP_WEIGHT
        };
        for (a, b) in [
            (self.q1_ratio, other.q1_ratio),
            (self.q2_ratio, other.q2_ratio),
        ] {
            let steps = circular_distance(a, b, 16);
            distance += if steps <= 1 {
                steps
            } else {
                (steps - 1) * TLSH_STEP_WEIGHT
            };
        }
        distance += u32::from(self.checksum != other.checksum);
        for (&a, &b) in self.codes.iter().zip(&other.codes) {
            for shift in [0, 2, 4, 6] {
                let steps = u32::from((a >> shift & 3).abs_diff(b >> shift & 3));
                // Opposite quartiles count double.
                distance += if steps == 3 { 6 } else { steps };
            }
        }
        distance
    }
}

impl fmt::Display for Tlsh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Header bytes are written with their nibbles swapped, the codes last
        // bucket first.
        let ratios = self.q2_ratio << 4 | self.q1_ratio;
        f.write_str("T1")?;
        for byte in [self.checksum, self.length_code, ratios] {
            write!(f, "{:02X}", byte.rotate_left(4))?;
        }
        for code in self.codes.iter().rev() {
            write!(f, "{code:02X}")?;
        }
        Ok(())
    }
}
