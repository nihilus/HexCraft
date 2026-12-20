//! Searching and replacing byte patterns.
//!
//! Patterns are hex bytes with nibble wildcards, encoded text or a GREP-style
//! regular expression from [`crate::regex`]. Fixed-length patterns scan for
//! every possible start; a regular expression reports variable-length matches
//! instead, and is bounded by [`MAX_REGEX_HITS`].
//!
//! [`logical_search`] extends the same patterns to decoded content: it detects
//! a ZIP, TAR, OLE, PDF, EML or gzip/zlib container by its magic, decodes each
//! member through the owning module's public API and searches there, following
//! nested containers up to [`LogicalOptions::max_depth`] and under byte,
//! member and hit caps.

use crate::compress::{self, Compression};
use crate::email::Mailbox;
use crate::encoding::{BytePattern, ParseError, TextEncoding, case_fold, parse_hex_pattern};
use crate::ole::CompoundFile;
use crate::pdf::{Pdf, PdfValue};
use crate::regex::{Regex, RegexError, RegexOptions};
use crate::tar::Archive;
use crate::zip::ZipArchive;
use std::io;
use std::ops::Range;

/// Most matches one regular-expression scan returns.
pub const MAX_REGEX_HITS: usize = 1_000_000;

/// What to look for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pattern {
    /// Hex bytes with optional nibble wildcards.
    Hex(Vec<BytePattern>),
    /// Text in a chosen encoding, optionally ignoring the case of letters.
    /// Case is ignored by Unicode full case folding, so `strasse` matches
    /// `Straße` and `ﬁ` matches `fi`. Text the encoding cannot hold matches
    /// nothing.
    Text {
        text: String,
        encoding: TextEncoding,
        case_insensitive: bool,
    },
    /// A GREP-style regular expression matched against the raw bytes.
    Regex {
        pattern: String,
        options: RegexOptions,
    },
}

impl Pattern {
    pub fn from_hex(input: &str) -> Result<Self, ParseError> {
        Ok(Pattern::Hex(parse_hex_pattern(input)?))
    }

    pub fn from_text(
        text: impl Into<String>,
        encoding: TextEncoding,
        case_insensitive: bool,
    ) -> Self {
        Pattern::Text {
            text: text.into(),
            encoding,
            case_insensitive,
        }
    }

    /// A regular-expression pattern, rejected here (with the position of the
    /// error) when it does not compile.
    ///
    /// The variant's fields are public, so a caller can build an invalid one
    /// directly; such a pattern simply never matches.
    pub fn from_regex(
        pattern: impl Into<String>,
        options: RegexOptions,
    ) -> Result<Self, RegexError> {
        let pattern = pattern.into();
        Regex::with_options(&pattern, options)?;
        Ok(Pattern::Regex { pattern, options })
    }

    /// Number of bytes a match occupies, if the pattern is not empty and every
    /// match has the same length. A regular expression reports `None` because
    /// its matches vary in length, and so does case-insensitive text, whose
    /// foldings can expand one character to several; use [`Self::is_empty`] to
    /// test for an empty pattern.
    pub fn len(&self) -> Option<usize> {
        match self {
            Pattern::Hex(bytes) => (!bytes.is_empty()).then_some(bytes.len()),
            Pattern::Text {
                text,
                encoding,
                case_insensitive,
            } => {
                let len = encoding
                    .try_encode(text)
                    .ok()
                    .map(|bytes| bytes.len())
                    .filter(|&len| len > 0)?;
                (!case_insensitive).then_some(len)
            }
            Pattern::Regex { .. } => None,
        }
    }

    /// Whether the pattern can match nothing at all.
    pub fn is_empty(&self) -> bool {
        match self {
            Pattern::Hex(bytes) => bytes.is_empty(),
            Pattern::Text { text, encoding, .. } => encoding
                .try_encode(text)
                .map_or(true, |bytes| bytes.is_empty()),
            Pattern::Regex { pattern, .. } => pattern.is_empty(),
        }
    }

    fn compile(&self) -> Matcher {
        match self {
            Pattern::Hex(bytes) => Matcher::Mask(bytes.clone()),
            Pattern::Text {
                text,
                encoding,
                case_insensitive,
            } => {
                if *case_insensitive {
                    let mut needle = Vec::new();
                    for c in text.chars() {
                        needle.extend(case_fold(c));
                    }
                    Matcher::Folded(Folded {
                        encoding: *encoding,
                        needle,
                    })
                } else {
                    // Unencodable text is empty here and never searched.
                    Matcher::Bytes(encoding.try_encode(text).unwrap_or_default())
                }
            }
            Pattern::Regex { pattern, options } => {
                Matcher::Regex(Regex::with_options(pattern, *options).ok())
            }
        }
    }
}

/// Case-insensitive text matching: the pattern is fully case folded, and the
/// haystack is folded one character at a time while matching, so a match is
/// reported in the original bytes.
struct Folded {
    encoding: TextEncoding,
    /// Canonical fold of the pattern text.
    needle: Vec<char>,
}

impl Folded {
    /// The longest possible match: every folded character comes from at most
    /// one haystack character, and a character is at most four bytes.
    fn max_len(&self) -> usize {
        let char_bytes = if self.encoding.is_single_byte() { 1 } else { 4 };
        self.needle.len().saturating_mul(char_bytes).max(1)
    }

    /// Length in bytes of the match starting at `pos`: fold the haystack from
    /// there and compare with the folded pattern. A match must end where a
    /// character's fold ends, never inside one.
    fn match_len_at(&self, haystack: &[u8], mut pos: usize) -> Option<usize> {
        if self.needle.is_empty() {
            return None;
        }
        let start = pos;
        let mut matched = 0;
        while matched < self.needle.len() {
            let (c, size) = self.encoding.char_at(haystack, pos)?;
            for folded in case_fold(c) {
                if self.needle.get(matched) != Some(&folded) {
                    return None;
                }
                matched += 1;
            }
            pos += size;
        }
        Some(pos - start)
    }
}

enum Matcher {
    Mask(Vec<BytePattern>),
    Bytes(Vec<u8>),
    Folded(Folded),
    /// `None` when the pattern does not compile, which never matches.
    Regex(Option<Regex>),
}

impl Matcher {
    fn is_regex(&self) -> bool {
        matches!(self, Matcher::Regex(_))
    }

    /// Shortest and longest match in bytes. The regular-expression matcher
    /// does not use them and reports zero.
    fn bounds(&self) -> (usize, usize) {
        match self {
            Matcher::Mask(bytes) => (bytes.len(), bytes.len()),
            Matcher::Bytes(needle) => (needle.len(), needle.len()),
            Matcher::Folded(folded) => (1, folded.max_len()),
            Matcher::Regex(_) => (0, 0),
        }
    }

    /// The match starting at `pos`, if there is one.
    fn match_at(&self, haystack: &[u8], pos: usize) -> Option<Range<usize>> {
        let len = match self {
            Matcher::Mask(bytes) => {
                let end = pos.checked_add(bytes.len())?;
                let window = haystack.get(pos..end)?;
                bytes
                    .iter()
                    .zip(window)
                    .all(|(pattern, &byte)| pattern.matches(byte))
                    .then_some(bytes.len())
            }
            Matcher::Bytes(needle) => haystack
                .get(pos..pos.checked_add(needle.len())?)
                .filter(|window| *window == needle.as_slice())
                .map(|_| needle.len()),
            Matcher::Folded(folded) => folded.match_len_at(haystack, pos),
            Matcher::Regex(_) => None,
        }?;
        Some(pos..pos + len)
    }

    /// The leftmost regular-expression match starting at or after `from`.
    fn regex_find(&self, haystack: &[u8], from: usize) -> Option<Range<usize>> {
        match self {
            Matcher::Regex(Some(regex)) => regex.find_from(haystack, from),
            _ => None,
        }
    }

    /// Every non-overlapping regular-expression match, bounded.
    fn regex_find_all(&self, haystack: &[u8]) -> Vec<Range<usize>> {
        match self {
            Matcher::Regex(Some(regex)) => regex.find_all_bounded(haystack, MAX_REGEX_HITS),
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub backward: bool,
    pub wrap: bool,
}

/// Find the next match. Forward searches from `from` upwards, backward from
/// `from` downwards. With `wrap`, the search continues at the other end.
pub fn find(
    haystack: &[u8],
    pattern: &Pattern,
    from: usize,
    options: SearchOptions,
) -> Option<Range<usize>> {
    if pattern.is_empty() || haystack.is_empty() {
        return None;
    }
    let matcher = pattern.compile();
    let from = from.min(haystack.len());

    if matcher.is_regex() {
        if options.backward {
            let mut best = None;
            let mut pos = 0;
            while pos <= from {
                let Some(hit) = matcher.regex_find(haystack, pos) else {
                    break;
                };
                if hit.start > from {
                    break;
                }
                pos = advance(&hit);
                best = Some(hit);
            }
            if best.is_some() {
                return best;
            }
            if options.wrap {
                let mut last = None;
                let mut pos = 0;
                while let Some(hit) = matcher.regex_find(haystack, pos) {
                    pos = advance(&hit);
                    last = Some(hit);
                }
                return last;
            }
            return None;
        }
        if let Some(hit) = matcher.regex_find(haystack, from) {
            return Some(hit);
        }
        return options
            .wrap
            .then(|| matcher.regex_find(haystack, 0))
            .flatten();
    }

    let (min_len, _) = matcher.bounds();
    if min_len == 0 || min_len > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - min_len;

    if options.backward {
        let start = from.min(last_start);
        if let Some(hit) = (0..=start)
            .rev()
            .find_map(|p| matcher.match_at(haystack, p))
        {
            return Some(hit);
        }
        if options.wrap {
            return (start + 1..=last_start)
                .rev()
                .find_map(|p| matcher.match_at(haystack, p));
        }
    } else {
        if let Some(hit) = (from..=last_start).find_map(|p| matcher.match_at(haystack, p)) {
            return Some(hit);
        }
        if options.wrap {
            return (0..from.min(last_start + 1)).find_map(|p| matcher.match_at(haystack, p));
        }
    }
    None
}

/// The number formats a value can be searched for in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NumberType {
    Int8,
    Int16,
    #[default]
    Int32,
    Int64,
    Float32,
    Float64,
}

impl NumberType {
    pub const ALL: [NumberType; 6] = [
        NumberType::Int8,
        NumberType::Int16,
        NumberType::Int32,
        NumberType::Int64,
        NumberType::Float32,
        NumberType::Float64,
    ];

    pub fn label(self) -> &'static str {
        match self {
            NumberType::Int8 => "int8",
            NumberType::Int16 => "int16",
            NumberType::Int32 => "int32",
            NumberType::Int64 => "int64",
            NumberType::Float32 => "float32",
            NumberType::Float64 => "float64",
        }
    }

    /// The type named by [`label`](Self::label).
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.label() == name)
    }

    /// The bytes that stand for the number written in `text`. An integer type
    /// takes any value its signed or unsigned form holds, decimal or `0x`.
    pub fn encode(self, text: &str, big_endian: bool) -> Result<Vec<u8>, String> {
        let text = text.trim();
        let not_one = || format!("{text:?} is not an {} value", self.label());
        let mut bytes = match self {
            NumberType::Float32 => {
                let value: f32 = text.parse().map_err(|_| not_one())?;
                value.to_le_bytes().to_vec()
            }
            NumberType::Float64 => {
                let value: f64 = text.parse().map_err(|_| not_one())?;
                value.to_le_bytes().to_vec()
            }
            NumberType::Int8 | NumberType::Int16 | NumberType::Int32 | NumberType::Int64 => {
                let width = match self {
                    NumberType::Int8 => 1,
                    NumberType::Int16 => 2,
                    NumberType::Int32 => 4,
                    _ => 8,
                };
                let (negative, digits) = match text.strip_prefix('-') {
                    Some(rest) => (true, rest),
                    None => (false, text),
                };
                let magnitude = match digits
                    .strip_prefix("0x")
                    .or_else(|| digits.strip_prefix("0X"))
                {
                    Some(hex) => i128::from_str_radix(hex, 16),
                    None => digits.parse::<i128>(),
                }
                .map_err(|_| not_one())?;
                let value = if negative { -magnitude } else { magnitude };
                let bits = 8 * width as u32;
                if value < -(1i128 << (bits - 1)) || value >= 1i128 << bits {
                    return Err(not_one());
                }
                value.to_le_bytes()[..width].to_vec()
            }
        };
        if big_endian {
            bytes.reverse();
        }
        Ok(bytes)
    }
}

impl Pattern {
    /// Exactly these bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        Pattern::from_hex(&crate::encoding::format_hex(bytes, true, " "))
    }
}

/// Bytes [`find_windowed`] and [`find_all_windowed`] hold at a time.
pub const SEARCH_WINDOW_BYTES: usize = 4 * 1024 * 1024;

/// [`find`] over `len` bytes read a window at a time through `read`, for a
/// pattern whose matches are bounded (hex, text and case-folded text). A
/// regular expression matches nothing here.
pub fn find_windowed(
    len: usize,
    window: usize,
    mut read: impl FnMut(Range<usize>) -> io::Result<Vec<u8>>,
    pattern: &Pattern,
    from: usize,
    options: SearchOptions,
) -> io::Result<Option<Range<usize>>> {
    if pattern.is_empty() {
        return Ok(None);
    }
    let matcher = pattern.compile();
    if matcher.is_regex() {
        return Ok(None);
    }
    let (min_len, max_len) = matcher.bounds();
    if min_len == 0 || min_len > len {
        return Ok(None);
    }
    let window = window.max(1);
    // Match starts run from 0 up to `starts`.
    let starts = len - min_len + 1;
    let from = from.min(len);
    let order = if options.backward {
        let split = from.min(starts - 1) + 1;
        [0..split, split..if options.wrap { starts } else { split }]
    } else {
        let split = from.min(starts);
        [split..starts, 0..if options.wrap { split } else { 0 }]
    };
    for mut left in order {
        while !left.is_empty() {
            let block = if options.backward {
                left.end.saturating_sub(window).max(left.start)..left.end
            } else {
                left.start..left.start.saturating_add(window).min(left.end)
            };
            let data = read(block.start..block.end.saturating_add(max_len - 1).min(len))?;
            let matches = |start: usize| {
                matcher
                    .match_at(&data, start - block.start)
                    .map(|hit| start..start + hit.len())
            };
            let hit = if options.backward {
                block.clone().rev().find_map(matches)
            } else {
                block.clone().find_map(matches)
            };
            if let Some(hit) = hit {
                return Ok(Some(hit));
            }
            if options.backward {
                left.end = block.start;
            } else {
                left.start = block.end;
            }
        }
    }
    Ok(None)
}

/// The first `max_hits` of [`find_all`] over content read a window at a time,
/// for a pattern whose matches are bounded.
pub fn find_all_windowed(
    len: usize,
    window: usize,
    mut read: impl FnMut(Range<usize>) -> io::Result<Vec<u8>>,
    pattern: &Pattern,
    max_hits: usize,
) -> io::Result<Vec<Range<usize>>> {
    let mut hits = Vec::new();
    if pattern.is_empty() {
        return Ok(hits);
    }
    let matcher = pattern.compile();
    if matcher.is_regex() {
        return Ok(hits);
    }
    let (min_len, max_len) = matcher.bounds();
    if min_len == 0 || min_len > len {
        return Ok(hits);
    }
    let starts = len - min_len + 1;
    let mut position = 0;
    while position < starts && hits.len() < max_hits {
        let base = position;
        let end = base.saturating_add(window.max(1)).min(starts);
        let data = read(base..end.saturating_add(max_len - 1).min(len))?;
        while position < end && hits.len() < max_hits {
            match matcher.match_at(&data, position - base) {
                Some(hit) => {
                    let hit = position..position + hit.len();
                    position = hit.end;
                    hits.push(hit);
                }
                None => position += 1,
            }
        }
    }
    Ok(hits)
}

/// Where a scan continues after `hit`: its end, or one byte on for an empty
/// match so iteration always makes progress.
fn advance(hit: &Range<usize>) -> usize {
    if hit.end > hit.start {
        hit.end
    } else {
        hit.end + 1
    }
}

/// Every non-overlapping match, left to right.
pub fn find_all(haystack: &[u8], pattern: &Pattern) -> Vec<Range<usize>> {
    if pattern.is_empty() {
        return Vec::new();
    }
    let matcher = pattern.compile();
    if matcher.is_regex() {
        return matcher.regex_find_all(haystack);
    }
    let mut hits = Vec::new();
    let mut pos = 0;
    while pos < haystack.len() {
        match matcher.match_at(haystack, pos) {
            Some(hit) => {
                pos = hit.end;
                hits.push(hit);
            }
            None => pos += 1,
        }
    }
    hits
}

/// Replace every non-overlapping match and return the new buffer together
/// with the matches from the original buffer (back to front, so they can be
/// replayed as document edits).
pub fn replace_all(
    haystack: &[u8],
    pattern: &Pattern,
    replacement: &[u8],
) -> (Vec<u8>, Vec<Range<usize>>) {
    let hits = find_all(haystack, pattern);
    if hits.is_empty() {
        return (haystack.to_vec(), hits);
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut last = 0;
    for hit in &hits {
        out.extend_from_slice(&haystack[last..hit.start]);
        out.extend_from_slice(replacement);
        last = hit.end;
    }
    out.extend_from_slice(&haystack[last..]);
    (out, hits)
}

// ---------------------------------------------------------------------------
// Logical search
// ---------------------------------------------------------------------------

/// Default number of container levels [`logical_search`] opens, counting the
/// outermost container.
pub const LOGICAL_MAX_DEPTH: usize = 4;
/// Default total decoded bytes [`logical_search`] may scan.
pub const LOGICAL_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Default size of the largest decoded member [`logical_search`] may scan.
pub const LOGICAL_MAX_MEMBER_BYTES: usize = 16 * 1024 * 1024;
/// Default number of members [`logical_search`] may examine.
pub const LOGICAL_MAX_MEMBERS: usize = 4096;
/// Default number of hits [`logical_search`] returns.
pub const LOGICAL_MAX_HITS: usize = 10_000;

/// A container kind whose decoded members a logical search can inspect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogicalTarget {
    /// ZIP archives, searched entry by entry.
    Zip,
    /// TAR archives, searched member by member.
    Tar,
    /// OLE compound files, searched stream by stream.
    Ole,
    /// PDF documents, searched stream object by stream object.
    Pdf,
    /// EML messages and mbox mailboxes, searched part by part.
    Email,
    /// gzip and zlib streams, searched after decompression.
    Compress,
}

impl LogicalTarget {
    /// Every target, in the order the detector tests them.
    pub const ALL: [LogicalTarget; 6] = [
        LogicalTarget::Zip,
        LogicalTarget::Ole,
        LogicalTarget::Pdf,
        LogicalTarget::Tar,
        LogicalTarget::Compress,
        LogicalTarget::Email,
    ];

    /// A human-readable name for the container kind.
    pub fn label(self) -> &'static str {
        match self {
            LogicalTarget::Zip => "ZIP",
            LogicalTarget::Tar => "TAR",
            LogicalTarget::Ole => "OLE",
            LogicalTarget::Pdf => "PDF",
            LogicalTarget::Email => "email",
            LogicalTarget::Compress => "compressed",
        }
    }

    /// This target's bit in a [`SearchIn`] set.
    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of [`LogicalTarget`]s: the container kinds a logical search descends
/// into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SearchIn(u8);

impl SearchIn {
    /// No container is descended into.
    pub const NONE: Self = Self(0);
    /// Every supported container.
    pub const ALL: Self = Self((1u8 << LogicalTarget::ALL.len()) - 1);

    /// The set holding exactly `targets`.
    pub const fn from_targets(targets: &[LogicalTarget]) -> Self {
        let mut bits = 0;
        let mut index = 0;
        while index < targets.len() {
            bits |= targets[index].bit();
            index += 1;
        }
        Self(bits)
    }

    /// Whether `target` is in the set.
    pub const fn contains(self, target: LogicalTarget) -> bool {
        self.0 & target.bit() != 0
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn insert(&mut self, target: LogicalTarget) {
        self.0 |= target.bit();
    }

    pub fn remove(&mut self, target: LogicalTarget) {
        self.0 &= !target.bit();
    }
}

/// Limits and container choices for [`logical_search`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalOptions {
    /// Container kinds to descend into.
    pub search_in: SearchIn,
    /// Container levels to open, the outermost included. Zero opens none, so
    /// nothing is searched.
    pub max_depth: usize,
    /// Total decoded bytes that may be scanned.
    pub max_bytes: usize,
    /// Largest decoded member that may be scanned.
    pub max_member_bytes: usize,
    /// Most members examined across all containers.
    pub max_members: usize,
    /// Most hits returned.
    pub max_hits: usize,
    /// First path component, such as `archive.zip`; empty for none.
    pub root_name: String,
}

impl Default for LogicalOptions {
    fn default() -> Self {
        Self {
            search_in: SearchIn::ALL,
            max_depth: LOGICAL_MAX_DEPTH,
            max_bytes: LOGICAL_MAX_BYTES,
            max_member_bytes: LOGICAL_MAX_MEMBER_BYTES,
            max_members: LOGICAL_MAX_MEMBERS,
            max_hits: LOGICAL_MAX_HITS,
            root_name: String::new(),
        }
    }
}

/// One match inside the decoded content of a container member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalHit {
    /// Slash-separated path from the outermost container to the matching
    /// member, such as `archive.zip/inner.txt`.
    pub path: String,
    /// The offset the container records for the member: a ZIP local header
    /// offset or a PDF stream data offset; 0 when it records none.
    pub member_offset: usize,
    /// The match range inside the decoded member.
    pub range: Range<usize>,
    /// The matched bytes, equal to the member bytes at `range`.
    pub bytes: Vec<u8>,
}

/// Search the decoded content of every container member in `data`.
///
/// The container is detected from its magic and its members are decoded with
/// the owning module's public API, then searched with `pattern`. A member that
/// is itself a container is opened recursively, up to
/// [`LogicalOptions::max_depth`]. Total decoded bytes, the largest member, the
/// member count and the hit count are capped by `options`; corrupt members and
/// containers are skipped rather than reported as errors.
pub fn logical_search(data: &[u8], pattern: &Pattern, options: LogicalOptions) -> Vec<LogicalHit> {
    if data.is_empty() || pattern.is_empty() {
        return Vec::new();
    }
    let root = options.root_name.clone();
    let bytes_left = options.max_bytes;
    let members_left = options.max_members;
    let mut walk = Walk {
        pattern,
        options,
        hits: Vec::new(),
        bytes_left,
        members_left,
    };
    walk.open_container(data, &root, 0, 0);
    walk.hits
}

/// One logical-search walk: the remaining caps, the hits so far and the
/// per-container decoding.
struct Walk<'a> {
    pattern: &'a Pattern,
    options: LogicalOptions,
    hits: Vec<LogicalHit>,
    bytes_left: usize,
    members_left: usize,
}

impl Walk<'_> {
    fn hits_full(&self) -> bool {
        self.hits.len() >= self.options.max_hits
    }

    fn members_full(&self) -> bool {
        self.members_left == 0
    }

    /// The output cap for the next decoded member, `None` when no byte may be
    /// scanned any more.
    fn member_limit(&self) -> Option<usize> {
        let limit = self.bytes_left.min(self.options.max_member_bytes);
        (limit > 0).then_some(limit)
    }

    /// Account for `len` decoded bytes, refusing the member when it does not
    /// fit in the remaining budget.
    fn charge(&mut self, len: usize) -> bool {
        if len > self.bytes_left {
            return false;
        }
        self.bytes_left -= len;
        true
    }

    /// Search one decoded member, descending into it when it is a container
    /// the depth cap and [`SearchIn`] allow.
    fn visit(&mut self, data: &[u8], path: &str, depth: usize, member_offset: usize) {
        if self.hits_full() || self.members_full() || self.bytes_left == 0 {
            return;
        }
        if self.open_container(data, path, depth, member_offset) {
            return;
        }
        self.scan(data, path, member_offset);
    }

    /// Open `data` as an enabled container when its magic matches, searching
    /// every member. Returns whether one of the parsers accepted it.
    fn open_container(
        &mut self,
        data: &[u8],
        prefix: &str,
        depth: usize,
        member_offset: usize,
    ) -> bool {
        if depth >= self.options.max_depth || self.hits_full() || self.members_full() {
            return false;
        }
        let search_in = self.options.search_in;
        if search_in.contains(LogicalTarget::Zip)
            && is_zip(data)
            && self.open_zip(data, prefix, depth)
        {
            return true;
        }
        if search_in.contains(LogicalTarget::Ole)
            && data.starts_with(&crate::ole::SIGNATURE)
            && self.open_ole(data, prefix, depth)
        {
            return true;
        }
        if search_in.contains(LogicalTarget::Pdf)
            && is_pdf(data)
            && self.open_pdf(data, prefix, depth)
        {
            return true;
        }
        if search_in.contains(LogicalTarget::Tar)
            && is_tar(data)
            && self.open_tar(data, prefix, depth)
        {
            return true;
        }
        if search_in.contains(LogicalTarget::Compress)
            && is_gzip_or_zlib(data)
            && self.open_compress(data, prefix, depth, member_offset)
        {
            return true;
        }
        if search_in.contains(LogicalTarget::Email)
            && looks_like_email(data)
            && self.open_email(data, prefix, depth)
        {
            return true;
        }
        false
    }

    /// Apply the pattern to one decoded member and record every match.
    fn scan(&mut self, data: &[u8], path: &str, member_offset: usize) {
        if path.is_empty() || data.is_empty() || self.hits_full() {
            return;
        }
        let mut from = 0;
        while !self.hits_full() {
            let Some(range) = find(data, self.pattern, from, SearchOptions::default()) else {
                break;
            };
            let bytes = data.get(range.clone()).unwrap_or_default().to_vec();
            self.hits.push(LogicalHit {
                path: path.to_string(),
                member_offset,
                range: range.clone(),
                bytes,
            });
            from = advance(&range);
            if from > data.len() {
                break;
            }
        }
    }

    fn open_zip(&mut self, data: &[u8], prefix: &str, depth: usize) -> bool {
        let Ok(archive) = ZipArchive::parse(data) else {
            return false;
        };
        for entry in archive.entries() {
            if self.hits_full() || self.members_full() {
                break;
            }
            if entry.is_directory() {
                continue;
            }
            self.members_left -= 1;
            let Some(limit) = self.member_limit() else {
                break;
            };
            let Ok(member) = archive.read_with_limit(entry, limit) else {
                continue;
            };
            if !self.charge(member.len()) {
                continue;
            }
            let path = join_path(prefix, entry.name.trim_start_matches('/'));
            let offset = usize::try_from(entry.local_header_offset).unwrap_or(usize::MAX);
            self.visit(&member, &path, depth + 1, offset);
        }
        true
    }

    fn open_tar(&mut self, data: &[u8], prefix: &str, depth: usize) -> bool {
        let Ok(archive) = Archive::parse(data) else {
            return false;
        };
        for entry in archive.entries() {
            if self.hits_full() || self.members_full() {
                break;
            }
            if !entry.is_file() {
                continue;
            }
            self.members_left -= 1;
            let Some(limit) = self.member_limit() else {
                break;
            };
            if entry.size > limit as u64 {
                continue;
            }
            let Some(member) = archive.read_all(entry) else {
                continue;
            };
            if !self.charge(member.len()) {
                continue;
            }
            let path = join_path(prefix, &entry.path);
            self.visit(&member, &path, depth + 1, 0);
        }
        true
    }

    fn open_ole(&mut self, data: &[u8], prefix: &str, depth: usize) -> bool {
        let Ok(file) = CompoundFile::parse(data) else {
            return false;
        };
        for entry in file.entries() {
            if self.hits_full() || self.members_full() {
                break;
            }
            if !entry.is_stream() || entry.data().is_empty() {
                continue;
            }
            self.members_left -= 1;
            let member = entry.data();
            if member.len() > self.options.max_member_bytes || !self.charge(member.len()) {
                continue;
            }
            let name = entry
                .path()
                .map(ole_member_name)
                .filter(|name| !name.is_empty())
                .unwrap_or(&entry.name);
            let path = join_path(prefix, name);
            self.visit(member, &path, depth + 1, 0);
        }
        true
    }

    fn open_pdf(&mut self, data: &[u8], prefix: &str, depth: usize) -> bool {
        let Ok(pdf) = Pdf::parse(data) else {
            return false;
        };
        // A `%PDF-` string in the first KiB of ordinary text must not hide the
        // text: without the header at the start, insist on a real object.
        if !data.starts_with(b"%PDF-")
            && pdf.objects().is_empty()
            && pdf.compressed_objects().is_empty()
        {
            return false;
        }
        for object in pdf.objects().iter().chain(pdf.compressed_objects()) {
            if self.hits_full() || self.members_full() {
                break;
            }
            let PdfValue::Stream(stream) = &object.value else {
                continue;
            };
            self.members_left -= 1;
            if self.bytes_left == 0 {
                break;
            }
            let Ok(member) = pdf.decode_stream(stream) else {
                continue;
            };
            if member.len() > self.options.max_member_bytes || !self.charge(member.len()) {
                continue;
            }
            let path = join_path(prefix, &format!("object {}", object.number));
            self.visit(&member, &path, depth + 1, stream.data_offset);
        }
        true
    }

    fn open_email(&mut self, data: &[u8], prefix: &str, depth: usize) -> bool {
        let Ok(mailbox) = Mailbox::parse(data) else {
            return false;
        };
        let several = mailbox.messages.len() > 1;
        for (index, message) in mailbox.messages.iter().enumerate() {
            let base = if several {
                format!("message {index}")
            } else {
                String::new()
            };
            let mut parts: Vec<(String, &[u8])> = Vec::new();
            if !message.body.is_empty() {
                parts.push(("body".to_string(), message.body.as_bytes()));
            }
            if !message.html_body.is_empty() {
                parts.push(("html".to_string(), message.html_body.as_bytes()));
            }
            for (number, attachment) in message.attachments.iter().enumerate() {
                if attachment.data.is_empty() {
                    continue;
                }
                let name = if attachment.name.is_empty() {
                    format!("attachment {number}")
                } else {
                    format!("attachment {}", attachment.name)
                };
                parts.push((name, &attachment.data));
            }
            for (label, member) in parts {
                if self.hits_full() || self.members_full() {
                    return true;
                }
                self.members_left -= 1;
                if member.len() > self.options.max_member_bytes || !self.charge(member.len()) {
                    continue;
                }
                let path = join_path(prefix, &join_path(&base, &label));
                self.visit(member, &path, depth + 1, 0);
            }
        }
        true
    }

    fn open_compress(
        &mut self,
        data: &[u8],
        prefix: &str,
        depth: usize,
        member_offset: usize,
    ) -> bool {
        let Some(compression) = compress::detect(data) else {
            return false;
        };
        if !matches!(compression, Compression::Gzip | Compression::Zlib) {
            return false;
        }
        let Some(limit) = self.member_limit() else {
            return false;
        };
        let Ok(member) = compress::decompress_as(compression, data, limit) else {
            return false;
        };
        if !self.charge(member.len()) {
            return false;
        }
        let path = join_path(prefix, compression.label());
        self.visit(&member, &path, depth + 1, member_offset);
        true
    }
}

/// Join a path prefix and a member name with `/`, skipping empty parts.
fn join_path(prefix: &str, name: &str) -> String {
    let name = name.trim_matches('/');
    if prefix.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}/{name}")
    }
}

/// An OLE stream path without its leading slash and root storage name.
fn ole_member_name(path: &str) -> &str {
    let path = path.trim_start_matches('/');
    path.strip_prefix("Root Entry/").unwrap_or(path)
}

/// ZIP local header or empty-archive magic.
fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
}

/// The ustar magic every detected TAR carries at offset 257.
fn is_tar(data: &[u8]) -> bool {
    data.len() >= 262 && &data[257..262] == b"ustar"
}

/// A `%PDF-` header within the first KiB, which is where the PDF parser looks
/// for it past leading junk.
fn is_pdf(data: &[u8]) -> bool {
    data.windows(5).take(1024).any(|window| window == b"%PDF-")
}

/// A gzip or zlib stream, the two compressed forms a logical search opens.
fn is_gzip_or_zlib(data: &[u8]) -> bool {
    matches!(
        compress::detect(data),
        Some(Compression::Gzip | Compression::Zlib)
    )
}

/// Header names a mail message may start with, for the magic-less detection.
const EMAIL_HEADERS: [&[u8]; 12] = [
    b"From ",
    b"From:",
    b"To:",
    b"Subject:",
    b"Date:",
    b"Received:",
    b"Return-Path:",
    b"Message-ID:",
    b"MIME-Version:",
    b"Content-Type:",
    b"Content-Transfer-Encoding:",
    b"Delivered-To:",
];

/// Whether `data` starts like an RFC 822 message: a known header line and a
/// blank line separating headers from body.
fn looks_like_email(data: &[u8]) -> bool {
    let Some(newline) = data.iter().position(|&byte| byte == b'\n') else {
        return false;
    };
    let first = &data[..newline];
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    if !EMAIL_HEADERS.iter().any(|prefix| first.starts_with(prefix)) {
        return false;
    }
    data.windows(2).any(|window| window == b"\n\n")
        || data.windows(4).any(|window| window == b"\r\n\r\n")
}
