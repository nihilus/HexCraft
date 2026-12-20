//! Named positions inside a document, like WinHex's position manager.
//!
//! [`Bookmarks`] holds offset bookmarks, each with a name, a note and a color,
//! plus labelled offset ranges. [`BookmarkSets`] groups such sets under names
//! and saves and loads them in a small line-based text format.
//!
//! A single set also exchanges with other tools as JSON Lines, as CSV, and as
//! a WinHex-style position list. [`BookmarkDiff`] compares two sets,
//! [`Bookmarks`] navigates between marks, and [`BookmarkSets::merge_all`]
//! combines named sets under a conflict policy.
//!
//! Every import bounds its input: lines up to [`MAX_LINE_BYTES`], text fields
//! up to [`MAX_FIELD_BYTES`], entries up to [`MAX_ENTRIES`] and named sets up
//! to [`MAX_SETS`]. Larger input is rejected with a
//! [`BookmarkFormatError`], never truncated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::{Bound, RangeBounds};
use std::str::FromStr;

/// Largest line accepted by a text import, in bytes.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Largest name, note, label or set name accepted by an import, in bytes.
pub const MAX_FIELD_BYTES: usize = 64 * 1024;

/// Largest number of marks and ranges one import may produce.
pub const MAX_ENTRIES: usize = 100_000;

/// Largest number of named sets one import may produce.
pub const MAX_SETS: usize = 10_000;

/// Color tag of a bookmark or range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BookmarkColor {
    /// No color; the list's default appearance.
    #[default]
    Default,
    Red,
    Orange,
    Yellow,
    Green,
    Blue,
    Purple,
    Gray,
}

impl BookmarkColor {
    /// Every color, in menu order.
    pub const ALL: [BookmarkColor; 8] = [
        BookmarkColor::Default,
        BookmarkColor::Red,
        BookmarkColor::Orange,
        BookmarkColor::Yellow,
        BookmarkColor::Green,
        BookmarkColor::Blue,
        BookmarkColor::Purple,
        BookmarkColor::Gray,
    ];

    /// Name shown in menus and the bookmark list.
    pub fn label(self) -> &'static str {
        match self {
            BookmarkColor::Default => "Default",
            BookmarkColor::Red => "Red",
            BookmarkColor::Orange => "Orange",
            BookmarkColor::Yellow => "Yellow",
            BookmarkColor::Green => "Green",
            BookmarkColor::Blue => "Blue",
            BookmarkColor::Purple => "Purple",
            BookmarkColor::Gray => "Gray",
        }
    }

    /// Name used by the saved text format.
    pub fn code(self) -> &'static str {
        match self {
            BookmarkColor::Default => "default",
            BookmarkColor::Red => "red",
            BookmarkColor::Orange => "orange",
            BookmarkColor::Yellow => "yellow",
            BookmarkColor::Green => "green",
            BookmarkColor::Blue => "blue",
            BookmarkColor::Purple => "purple",
            BookmarkColor::Gray => "gray",
        }
    }

    /// Parse a color name from the text format, case-insensitively.
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|color| color.code().eq_ignore_ascii_case(text))
    }
}

impl fmt::Display for BookmarkColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// One bookmark: a named offset with an optional note and color.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bookmark {
    /// Byte offset the bookmark points at.
    pub offset: usize,
    /// Short name shown in the list.
    pub name: String,
    /// Free-form longer description; empty when there is none.
    pub note: String,
    /// Color tag for the list and the hex view.
    pub color: BookmarkColor,
}

impl Bookmark {
    /// A bookmark at `offset` with an empty note and the default color.
    pub fn new(offset: usize, name: impl Into<String>) -> Self {
        Self {
            offset,
            name: name.into(),
            note: String::new(),
            color: BookmarkColor::Default,
        }
    }

    /// Attach a note, builder-style.
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = note.into();
        self
    }

    /// Attach a color, builder-style.
    pub fn with_color(mut self, color: BookmarkColor) -> Self {
        self.color = color;
        self
    }
}

/// A labelled half-open range of offsets, `start..end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkRange {
    /// First offset of the range.
    pub start: usize,
    /// One past the last offset; always greater than `start` for a
    /// constructed range.
    pub end: usize,
    /// Short name shown in the list.
    pub label: String,
    /// Color tag for the list and the hex view.
    pub color: BookmarkColor,
}

impl BookmarkRange {
    /// A range, or `None` when it is empty or inverted.
    pub fn new(start: usize, end: usize, label: impl Into<String>) -> Option<Self> {
        if start >= end {
            return None;
        }
        Some(Self {
            start,
            end,
            label: label.into(),
            color: BookmarkColor::Default,
        })
    }

    /// Attach a color, builder-style.
    pub fn with_color(mut self, color: BookmarkColor) -> Self {
        self.color = color;
        self
    }

    /// Number of offsets covered, `end - start` (saturating).
    pub fn len(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Whether the range covers no offsets, possible after
    /// [`Bookmarks::retain_within`] clamps it.
    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    /// Whether `offset` lies in `start..end`.
    pub fn contains(&self, offset: usize) -> bool {
        self.start <= offset && offset < self.end
    }

    /// Whether the two ranges share at least one offset.
    pub fn overlaps(&self, other: &BookmarkRange) -> bool {
        self.start < other.end && other.start < self.end
    }
}

impl RangeBounds<usize> for BookmarkRange {
    fn start_bound(&self) -> Bound<&usize> {
        Bound::Included(&self.start)
    }

    fn end_bound(&self) -> Bound<&usize> {
        Bound::Excluded(&self.end)
    }
}

/// Bookmarks and ranges sorted by offset.
///
/// Marks are keyed by offset, so there is at most one per offset and
/// iteration is always in offset order. Ranges are keyed by their bounds and
/// iterate in `(start, end)` order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bookmarks {
    marks: BTreeMap<usize, Bookmark>,
    ranges: BTreeMap<(usize, usize), BookmarkRange>,
}

impl Bookmarks {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a bookmark, or rename an existing one at that offset. A rename
    /// keeps the note and the color.
    pub fn set(&mut self, offset: usize, name: impl Into<String>) {
        match self.marks.get_mut(&offset) {
            Some(bookmark) => bookmark.name = name.into(),
            None => {
                self.marks.insert(offset, Bookmark::new(offset, name));
            }
        }
    }

    /// Add or replace a whole bookmark, returning the one it replaced.
    pub fn insert(&mut self, bookmark: Bookmark) -> Option<Bookmark> {
        self.marks.insert(bookmark.offset, bookmark)
    }

    /// Remove the bookmark at `offset`, returning whether there was one.
    pub fn remove(&mut self, offset: usize) -> bool {
        self.marks.remove(&offset).is_some()
    }

    /// The name of the bookmark at `offset`.
    pub fn get(&self, offset: usize) -> Option<&str> {
        self.marks.get(&offset).map(|mark| mark.name.as_str())
    }

    /// The whole bookmark at `offset`.
    pub fn bookmark(&self, offset: usize) -> Option<&Bookmark> {
        self.marks.get(&offset)
    }

    /// Set the note of an existing bookmark, returning whether it existed.
    pub fn set_note(&mut self, offset: usize, note: impl Into<String>) -> bool {
        match self.marks.get_mut(&offset) {
            Some(bookmark) => {
                bookmark.note = note.into();
                true
            }
            None => false,
        }
    }

    /// The note of the bookmark at `offset`, or `None` when there is none.
    pub fn note(&self, offset: usize) -> Option<&str> {
        self.marks.get(&offset).map(|mark| mark.note.as_str())
    }

    /// Set the color of an existing bookmark, returning whether it existed.
    pub fn set_color(&mut self, offset: usize, color: BookmarkColor) -> bool {
        match self.marks.get_mut(&offset) {
            Some(bookmark) => {
                bookmark.color = color;
                true
            }
            None => false,
        }
    }

    /// The color of the bookmark at `offset`, or `None` when there is none.
    pub fn color(&self, offset: usize) -> Option<BookmarkColor> {
        self.marks.get(&offset).map(|mark| mark.color)
    }

    /// Number of offset bookmarks; ranges are counted by [`Self::range_count`].
    pub fn len(&self) -> usize {
        self.marks.len()
    }

    /// Whether there are neither bookmarks nor ranges.
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty() && self.ranges.is_empty()
    }

    /// `(offset, name)` pairs in offset order, double-ended.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (usize, &str)> {
        self.marks
            .iter()
            .map(|(offset, mark)| (*offset, mark.name.as_str()))
    }

    /// The bookmarks themselves, in offset order.
    pub fn bookmarks(&self) -> impl DoubleEndedIterator<Item = &Bookmark> {
        self.marks.values()
    }

    /// First bookmark at or after `offset`.
    pub fn next_at_or_after(&self, offset: usize) -> Option<usize> {
        self.marks.range(offset..).next().map(|(offset, _)| *offset)
    }

    /// Last bookmark before `offset`.
    pub fn prev_before(&self, offset: usize) -> Option<usize> {
        self.marks
            .range(..offset)
            .next_back()
            .map(|(offset, _)| *offset)
    }

    /// First bookmark strictly after `offset`.
    pub fn next(&self, offset: usize) -> Option<usize> {
        self.marks
            .range((Bound::Excluded(offset), Bound::Unbounded))
            .next()
            .map(|(offset, _)| *offset)
    }

    /// Last bookmark strictly before `offset`.
    pub fn prev(&self, offset: usize) -> Option<usize> {
        self.marks
            .range((Bound::Unbounded, Bound::Excluded(offset)))
            .next_back()
            .map(|(offset, _)| *offset)
    }

    /// The bookmark closest to `offset`. A tie goes to the one at or after
    /// `offset`, so an exact hit always wins.
    pub fn nearest(&self, offset: usize) -> Option<usize> {
        let after = self.next_at_or_after(offset);
        let before = self.prev_before(offset);
        match (before, after) {
            (None, after) => after,
            (before, None) => before,
            (Some(before), Some(after)) => {
                if after - offset <= offset - before {
                    Some(after)
                } else {
                    Some(before)
                }
            }
        }
    }

    /// The bookmarks inside `range`, in offset order.
    ///
    /// Any [`RangeBounds`] works, including [`BookmarkRange`] itself:
    ///
    /// ```
    /// use hexcraft::bookmarks::{BookmarkRange, Bookmarks};
    ///
    /// let mut marks = Bookmarks::new();
    /// marks.set(10, "a");
    /// marks.set(20, "b");
    /// marks.set(30, "c");
    /// let range = BookmarkRange::new(15, 30, "window").unwrap();
    /// let inside: Vec<usize> = marks.in_range(range).map(|mark| mark.offset).collect();
    /// assert_eq!(inside, vec![20]);
    /// ```
    pub fn in_range(
        &self,
        range: impl RangeBounds<usize>,
    ) -> impl DoubleEndedIterator<Item = &Bookmark> {
        self.marks.range(range).map(|(_, bookmark)| bookmark)
    }

    /// Drop bookmarks past the end of a shrunk document and clamp ranges to
    /// it, dropping the ones that start past the end.
    pub fn retain_within(&mut self, len: usize) {
        self.marks.retain(|offset, _| *offset < len);
        let ranges = std::mem::take(&mut self.ranges);
        self.ranges = ranges
            .into_iter()
            .filter(|((start, _), _)| *start < len)
            .map(|((start, end), mut range)| {
                range.end = end.min(len);
                ((start, range.end), range)
            })
            .collect();
    }

    /// Add a range, returning false when `start >= end`.
    pub fn add_range(&mut self, start: usize, end: usize, label: impl Into<String>) -> bool {
        match BookmarkRange::new(start, end, label) {
            Some(range) => {
                self.ranges.insert((start, end), range);
                true
            }
            None => false,
        }
    }

    /// Add or replace a whole range, returning the one it replaced. An empty
    /// or inverted range is ignored.
    pub fn insert_range(&mut self, range: BookmarkRange) -> Option<BookmarkRange> {
        if range.is_empty() {
            return None;
        }
        self.ranges.insert((range.start, range.end), range)
    }

    /// Remove the range with exactly these bounds, returning whether there
    /// was one.
    pub fn remove_range(&mut self, start: usize, end: usize) -> bool {
        self.ranges.remove(&(start, end)).is_some()
    }

    /// Ranges in `(start, end)` order.
    pub fn ranges(&self) -> impl DoubleEndedIterator<Item = &BookmarkRange> {
        self.ranges.values()
    }

    /// Number of ranges.
    pub fn range_count(&self) -> usize {
        self.ranges.len()
    }

    /// First range containing `offset`, in `(start, end)` order.
    pub fn range_containing(&self, offset: usize) -> Option<&BookmarkRange> {
        self.ranges.values().find(|range| range.contains(offset))
    }

    /// Every range containing `offset`, in `(start, end)` order.
    pub fn ranges_containing(&self, offset: usize) -> impl Iterator<Item = &BookmarkRange> {
        self.ranges
            .values()
            .filter(move |range| range.contains(offset))
    }

    /// The marks and ranges whose name, note or label contains `needle`,
    /// case-insensitively, keeping their order.
    pub fn filter(&self, needle: &str) -> Bookmarks {
        let needle = needle.to_lowercase();
        let matches = |text: &str| text.to_lowercase().contains(&needle);
        Bookmarks {
            marks: self
                .marks
                .iter()
                .filter(|(_, mark)| matches(&mark.name) || matches(&mark.note))
                .map(|(offset, mark)| (*offset, mark.clone()))
                .collect(),
            ranges: self
                .ranges
                .iter()
                .filter(|(_, range)| matches(&range.label))
                .map(|(bounds, range)| (*bounds, range.clone()))
                .collect(),
        }
    }

    /// The marks and ranges with exactly this color.
    pub fn filter_color(&self, color: BookmarkColor) -> Bookmarks {
        Bookmarks {
            marks: self
                .marks
                .iter()
                .filter(|(_, mark)| mark.color == color)
                .map(|(offset, mark)| (*offset, mark.clone()))
                .collect(),
            ranges: self
                .ranges
                .iter()
                .filter(|(_, range)| range.color == color)
                .map(|(bounds, range)| (*bounds, range.clone()))
                .collect(),
        }
    }

    /// Add every mark and range of `other` that is not here yet.
    ///
    /// A mark at an offset that both sets have keeps its name and note and
    /// takes the incoming color when it had none; a missing name or note is
    /// filled in. A range with the same bounds keeps the label already here.
    pub fn merge(&mut self, other: &Bookmarks) {
        for (offset, incoming) in &other.marks {
            match self.marks.get_mut(offset) {
                Some(existing) => {
                    if existing.name.is_empty() {
                        existing.name.clone_from(&incoming.name);
                    }
                    if existing.note.is_empty() {
                        existing.note.clone_from(&incoming.note);
                    }
                    if existing.color == BookmarkColor::Default {
                        existing.color = incoming.color;
                    }
                }
                None => {
                    self.marks.insert(*offset, incoming.clone());
                }
            }
        }
        for (bounds, range) in &other.ranges {
            self.ranges.entry(*bounds).or_insert_with(|| range.clone());
        }
    }

    /// A merged copy of this set and `other`, see [`Self::merge`].
    pub fn merged(&self, other: &Bookmarks) -> Bookmarks {
        let mut merged = self.clone();
        merged.merge(other);
        merged
    }

    /// Render the marks and ranges as JSON Lines, one object per entry.
    ///
    /// A mark has `offset`, `name`, `note` and `color`; a range has `range`
    /// as `[start, end]`, `name` (its label) and `color`. An empty note and a
    /// default color are left out.
    pub fn to_jsonl(&self) -> String {
        let mut out = String::new();
        for mark in self.marks.values() {
            out.push_str("{\"offset\":");
            out.push_str(&mark.offset.to_string());
            out.push_str(",\"name\":");
            out.push_str(&json_quote(&mark.name));
            if !mark.note.is_empty() {
                out.push_str(",\"note\":");
                out.push_str(&json_quote(&mark.note));
            }
            if mark.color != BookmarkColor::Default {
                out.push_str(",\"color\":");
                out.push_str(&json_quote(mark.color.code()));
            }
            out.push_str("}\n");
        }
        for range in self.ranges.values() {
            out.push_str("{\"range\":[");
            out.push_str(&range.start.to_string());
            out.push(',');
            out.push_str(&range.end.to_string());
            out.push_str("],\"name\":");
            out.push_str(&json_quote(&range.label));
            if range.color != BookmarkColor::Default {
                out.push_str(",\"color\":");
                out.push_str(&json_quote(range.color.code()));
            }
            out.push_str("}\n");
        }
        out
    }

    /// Parse JSON Lines written by [`Self::to_jsonl`].
    ///
    /// Each line is one object with exactly one of `offset` (a mark) or
    /// `range` (a two-number array for a range). `name`, `note` and `color`
    /// are optional; unknown fields are ignored. A later line for the same
    /// offset or range bounds replaces the earlier entry.
    pub fn from_jsonl(text: &str) -> Result<Self, BookmarkFormatError> {
        let mut set = Bookmarks::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            if raw.len() > MAX_LINE_BYTES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("line is longer than {MAX_LINE_BYTES} bytes"),
                });
            }
            if raw.trim().is_empty() {
                continue;
            }
            let fields = parse_json_line(raw, line)?;
            let offset = json_offset(&fields, "offset", line)?;
            let range = match fields.get("range") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::Array(items)) => {
                    if items.len() != 2 {
                        return Err(BookmarkFormatError {
                            line,
                            message: "range needs exactly [start, end]".into(),
                        });
                    }
                    let start = items[0]
                        .as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or_else(|| BookmarkFormatError {
                            line,
                            message: "range start must be a non-negative integer".into(),
                        })?;
                    let end = items[1]
                        .as_u64()
                        .and_then(|value| usize::try_from(value).ok())
                        .ok_or_else(|| BookmarkFormatError {
                            line,
                            message: "range end must be a non-negative integer".into(),
                        })?;
                    Some((start, end))
                }
                Some(_) => {
                    return Err(BookmarkFormatError {
                        line,
                        message: "range must be an array of two offsets".into(),
                    });
                }
            };
            match (offset, range) {
                (Some(_), Some(_)) => {
                    return Err(BookmarkFormatError {
                        line,
                        message: "line has both offset and range".into(),
                    });
                }
                (None, None) => {
                    return Err(BookmarkFormatError {
                        line,
                        message: "line needs offset or range".into(),
                    });
                }
                (Some(offset), None) => {
                    let name = json_string(&fields, "name", line)?.unwrap_or_default();
                    let note = json_string(&fields, "note", line)?.unwrap_or_default();
                    let color = json_color(&fields, line)?;
                    set.insert(Bookmark {
                        offset,
                        name,
                        note,
                        color,
                    });
                }
                (None, Some((start, end))) => {
                    let label = json_string(&fields, "name", line)?.unwrap_or_default();
                    let color = json_color(&fields, line)?;
                    let range = BookmarkRange::new(start, end, label)
                        .ok_or_else(|| BookmarkFormatError {
                            line,
                            message: "range needs start < end".into(),
                        })?
                        .with_color(color);
                    set.insert_range(range);
                }
            }
            if set.len() + set.range_count() > MAX_ENTRIES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("more than {MAX_ENTRIES} entries"),
                });
            }
        }
        Ok(set)
    }

    /// Render the marks and ranges as CSV with a header row.
    ///
    /// The columns are `kind,offset,end,name,note,color`. `kind` is `mark`
    /// or `range`; for a mark `end` is empty, for a range `offset` is its
    /// start and the name column its label.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("kind,offset,end,name,note,color\n");
        for mark in self.marks.values() {
            out.push_str("mark,");
            out.push_str(&mark.offset.to_string());
            out.push_str(",,");
            out.push_str(&csv_field(&mark.name));
            out.push(',');
            out.push_str(&csv_field(&mark.note));
            out.push(',');
            out.push_str(mark.color.code());
            out.push('\n');
        }
        for range in self.ranges.values() {
            out.push_str("range,");
            out.push_str(&range.start.to_string());
            out.push(',');
            out.push_str(&range.end.to_string());
            out.push(',');
            out.push_str(&csv_field(&range.label));
            out.push_str(",,");
            out.push_str(range.color.code());
            out.push('\n');
        }
        out
    }

    /// Parse CSV written by [`Self::to_csv`].
    ///
    /// The header row is optional and its columns may come in any order;
    /// without one the order above is assumed. `kind` may be omitted, then a
    /// row with an `end` value is a range and one without is a mark. Quoted
    /// fields may contain commas, doubled quotes and line breaks.
    pub fn from_csv(text: &str) -> Result<Self, BookmarkFormatError> {
        let mut set = Bookmarks::new();
        let mut header: Option<BTreeMap<String, usize>> = None;
        for record in parse_csv_records(text)? {
            let line = record.line;
            if record.fields.iter().all(|field| field.trim().is_empty()) {
                continue;
            }
            if header.is_none() && looks_like_csv_header(&record.fields) {
                let mut columns = BTreeMap::new();
                for (index, name) in record.fields.iter().enumerate() {
                    let name = name.trim().to_ascii_lowercase();
                    if name.is_empty() {
                        continue;
                    }
                    if columns.insert(name.clone(), index).is_some() {
                        return Err(BookmarkFormatError {
                            line,
                            message: format!("duplicate column {name:?}"),
                        });
                    }
                }
                header = Some(columns);
                continue;
            }
            let fields = &record.fields;
            let columns = header.as_ref();
            let column = |name: &str, fallback: usize| -> &str {
                let index = match columns {
                    Some(columns) => columns.get(name).copied(),
                    None => Some(fallback),
                };
                index
                    .and_then(|index| fields.get(index))
                    .map(String::as_str)
                    .unwrap_or("")
            };
            let offset_text = {
                let offset = column("offset", 1).trim();
                if offset.is_empty() {
                    column("start", 1).trim()
                } else {
                    offset
                }
            };
            if offset_text.is_empty() {
                return Err(BookmarkFormatError {
                    line,
                    message: "row has no offset".into(),
                });
            }
            let offset = parse_offset(offset_text).ok_or_else(|| BookmarkFormatError {
                line,
                message: format!("invalid offset {offset_text:?}"),
            })?;
            let end_text = {
                let end = column("end", 2).trim();
                if end.is_empty() {
                    column("stop", 2).trim()
                } else {
                    end
                }
            };
            let kind = {
                let kind = column("kind", 0).trim();
                if kind.is_empty() {
                    column("type", 0).trim().to_ascii_lowercase()
                } else {
                    kind.to_ascii_lowercase()
                }
            };
            let is_range = match kind.as_str() {
                "" => !end_text.is_empty(),
                "range" | "ranges" | "block" => true,
                "mark" | "marks" | "bookmark" | "position" | "pos" => false,
                other => {
                    return Err(BookmarkFormatError {
                        line,
                        message: format!("unknown kind {other:?}"),
                    });
                }
            };
            let name = {
                let name = column("name", 3);
                if name.is_empty() {
                    column("label", 3)
                } else {
                    name
                }
            };
            let note = {
                let note = column("note", 4);
                if note.is_empty() {
                    column("comment", 4)
                } else {
                    note
                }
            };
            let color_text = column("color", 5).trim();
            let color = if color_text.is_empty() {
                BookmarkColor::Default
            } else {
                BookmarkColor::parse(color_text).ok_or_else(|| BookmarkFormatError {
                    line,
                    message: format!("unknown color {color_text:?}"),
                })?
            };
            if is_range {
                if end_text.is_empty() {
                    return Err(BookmarkFormatError {
                        line,
                        message: "range row has no end".into(),
                    });
                }
                let end = parse_offset(end_text).ok_or_else(|| BookmarkFormatError {
                    line,
                    message: format!("invalid end {end_text:?}"),
                })?;
                let range = BookmarkRange::new(offset, end, name)
                    .ok_or_else(|| BookmarkFormatError {
                        line,
                        message: "range needs start < end".into(),
                    })?
                    .with_color(color);
                set.insert_range(range);
            } else {
                if !end_text.is_empty() {
                    return Err(BookmarkFormatError {
                        line,
                        message: "mark row has an end".into(),
                    });
                }
                set.insert(Bookmark {
                    offset,
                    name: name.to_string(),
                    note: note.to_string(),
                    color,
                });
            }
            if set.len() + set.range_count() > MAX_ENTRIES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("more than {MAX_ENTRIES} entries"),
                });
            }
        }
        Ok(set)
    }

    /// Render the marks and ranges as WinHex-style position lines.
    ///
    /// One position per line, tab-separated: the offset (or `START..END` for
    /// a range), the quoted name, then the quoted note and the color when
    /// present. WinHex's own `.pos` file is binary; this is the text form of
    /// a position list, as copied from the Position Manager.
    pub fn to_winhex_positions(&self) -> String {
        let mut out = String::new();
        for mark in self.marks.values() {
            out.push_str(&format!("0x{:X}\t{}", mark.offset, quoted(&mark.name)));
            if !mark.note.is_empty() || mark.color != BookmarkColor::Default {
                out.push('\t');
                out.push_str(&quoted(&mark.note));
            }
            if mark.color != BookmarkColor::Default {
                out.push('\t');
                out.push_str(mark.color.code());
            }
            out.push('\n');
        }
        for range in self.ranges.values() {
            out.push_str(&format!(
                "0x{:X}..0x{:X}\t{}",
                range.start,
                range.end,
                quoted(&range.label)
            ));
            if range.color != BookmarkColor::Default {
                out.push('\t');
                out.push_str(range.color.code());
            }
            out.push('\n');
        }
        out
    }

    /// Parse position lines written by [`Self::to_winhex_positions`].
    ///
    /// Blank lines and lines starting with `#` or `;` are skipped, as is a
    /// header line whose first word is `offset` or `position`. Fields are
    /// tab-separated and the name, note and color fields may be quoted. Without
    /// a tab, everything after the first word is the name. Offsets accept a
    /// `0x` or `$` hex prefix, an `h` suffix, bare hex digits containing a
    /// letter, or decimal.
    pub fn from_winhex_positions(text: &str) -> Result<Self, BookmarkFormatError> {
        let mut set = Bookmarks::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            if raw.len() > MAX_LINE_BYTES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("line is longer than {MAX_LINE_BYTES} bytes"),
                });
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let first_word = trimmed.split_whitespace().next().unwrap_or("");
            if first_word.eq_ignore_ascii_case("offset")
                || first_word.eq_ignore_ascii_case("position")
                || first_word.eq_ignore_ascii_case("pos")
            {
                continue;
            }

            let mut parts = trimmed.split('\t');
            let position = parts.next().unwrap_or("").trim();
            let rest: Vec<&str> = parts.map(str::trim).collect();
            let (start, end) = parse_position(position).ok_or_else(|| BookmarkFormatError {
                line,
                message: format!("invalid position {position:?}"),
            })?;

            let name;
            let mut note = String::new();
            let mut color = BookmarkColor::Default;
            if rest.is_empty() {
                name = trimmed[position.len()..].trim().to_string();
            } else if rest[0].starts_with('"') {
                name = parse_quoted_field(rest[0], line)?;
                let mut field = 1;
                if field < rest.len() && rest[field].starts_with('"') {
                    note = parse_quoted_field(rest[field], line)?;
                    field += 1;
                }
                if field < rest.len() {
                    color =
                        BookmarkColor::parse(rest[field]).ok_or_else(|| BookmarkFormatError {
                            line,
                            message: format!("unknown color {:?}", rest[field]),
                        })?;
                    field += 1;
                }
                if field < rest.len() {
                    return Err(BookmarkFormatError {
                        line,
                        message: "too many fields".into(),
                    });
                }
            } else {
                name = rest[0].to_string();
                if rest.len() > 1 {
                    color = BookmarkColor::parse(rest[1]).ok_or_else(|| BookmarkFormatError {
                        line,
                        message: format!("unknown color {:?}", rest[1]),
                    })?;
                }
                if rest.len() > 2 {
                    return Err(BookmarkFormatError {
                        line,
                        message: "too many fields".into(),
                    });
                }
            }
            if name.len() > MAX_FIELD_BYTES || note.len() > MAX_FIELD_BYTES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("field is longer than {MAX_FIELD_BYTES} bytes"),
                });
            }

            match end {
                Some(end) => {
                    if !note.is_empty() {
                        return Err(BookmarkFormatError {
                            line,
                            message: "ranges have no note".into(),
                        });
                    }
                    let range = BookmarkRange::new(start, end, name)
                        .ok_or_else(|| BookmarkFormatError {
                            line,
                            message: "range needs start < end".into(),
                        })?
                        .with_color(color);
                    set.insert_range(range);
                }
                None => {
                    set.insert(Bookmark {
                        offset: start,
                        name,
                        note,
                        color,
                    });
                }
            }
            if set.len() + set.range_count() > MAX_ENTRIES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("more than {MAX_ENTRIES} entries"),
                });
            }
        }
        Ok(set)
    }

    pub fn clear(&mut self) {
        self.marks.clear();
        self.ranges.clear();
    }
}

/// A mark that kept its name but changed offset between two sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedBookmark {
    /// The mark in the earlier set.
    pub from: Bookmark,
    /// The mark with the same name in the later set.
    pub to: Bookmark,
}

/// A range that kept its label but changed bounds between two sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedRange {
    /// The range in the earlier set.
    pub from: BookmarkRange,
    /// The range with the same label in the later set.
    pub to: BookmarkRange,
}

/// The difference between two bookmark sets.
///
/// A mark is unchanged when offset and name match. One that kept its name at
/// another offset is moved; anything else is removed from the earlier set and
/// added to the later one, so a rename shows up as one removal and one
/// addition. Ranges are compared by bounds and label the same way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkDiff {
    /// Marks only in the later set.
    pub added_marks: Vec<Bookmark>,
    /// Marks only in the earlier set.
    pub removed_marks: Vec<Bookmark>,
    /// Marks with the same name at different offsets.
    pub moved_marks: Vec<MovedBookmark>,
    /// Ranges only in the later set.
    pub added_ranges: Vec<BookmarkRange>,
    /// Ranges only in the earlier set.
    pub removed_ranges: Vec<BookmarkRange>,
    /// Ranges with the same label at different bounds.
    pub moved_ranges: Vec<MovedRange>,
}

impl BookmarkDiff {
    /// Compare `before` with `after`.
    pub fn new(before: &Bookmarks, after: &Bookmarks) -> Self {
        let before_marks: Vec<Bookmark> = before.marks.values().cloned().collect();
        let after_marks: Vec<Bookmark> = after.marks.values().cloned().collect();
        let (added_marks, removed_marks, moved_marks) = diff_entries(
            before_marks,
            after_marks,
            |mark| mark.name.as_str(),
            |left, right| left.offset == right.offset,
        );
        let before_ranges: Vec<BookmarkRange> = before.ranges.values().cloned().collect();
        let after_ranges: Vec<BookmarkRange> = after.ranges.values().cloned().collect();
        let (added_ranges, removed_ranges, moved_ranges) = diff_entries(
            before_ranges,
            after_ranges,
            |range| range.label.as_str(),
            |left, right| left.start == right.start && left.end == right.end,
        );
        Self {
            added_marks,
            removed_marks,
            moved_marks: moved_marks
                .into_iter()
                .map(|(from, to)| MovedBookmark { from, to })
                .collect(),
            added_ranges,
            removed_ranges,
            moved_ranges: moved_ranges
                .into_iter()
                .map(|(from, to)| MovedRange { from, to })
                .collect(),
        }
    }

    /// Whether the two sets are equal.
    pub fn is_empty(&self) -> bool {
        self.added_marks.is_empty()
            && self.removed_marks.is_empty()
            && self.moved_marks.is_empty()
            && self.added_ranges.is_empty()
            && self.removed_ranges.is_empty()
            && self.moved_ranges.is_empty()
    }

    /// Number of added, removed and moved marks and ranges together.
    pub fn len(&self) -> usize {
        self.added_marks.len()
            + self.removed_marks.len()
            + self.moved_marks.len()
            + self.added_ranges.len()
            + self.removed_ranges.len()
            + self.moved_ranges.len()
    }
}

/// Match identical entries first, then entries with the same name at another
/// position, and return `(added, removed, moved)` in the order of `after` and
/// `before`.
fn diff_entries<T: Clone + PartialEq>(
    before: Vec<T>,
    after: Vec<T>,
    name: impl Fn(&T) -> &str,
    same_position: impl Fn(&T, &T) -> bool,
) -> (Vec<T>, Vec<T>, Vec<(T, T)>) {
    let mut used = vec![false; after.len()];
    let mut removed = Vec::new();
    let mut moved = Vec::new();
    for old in before {
        if let Some(index) = after
            .iter()
            .enumerate()
            .position(|(index, new)| !used[index] && old == *new)
        {
            used[index] = true;
            continue;
        }
        if let Some(index) = after.iter().enumerate().position(|(index, new)| {
            !used[index] && !same_position(&old, new) && name(&old) == name(new)
        }) {
            used[index] = true;
            moved.push((old, after[index].clone()));
            continue;
        }
        removed.push(old);
    }
    let added = after
        .into_iter()
        .enumerate()
        .filter(|(index, _)| !used[*index])
        .map(|(_, item)| item)
        .collect();
    (added, removed, moved)
}

/// How [`BookmarkSets::merge_all`] resolves a set name that already exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MergePolicy {
    /// Give the incoming set a free name and keep it separate.
    #[default]
    Rename,
    /// Merge the incoming set into the existing one of the same name.
    KeepBoth,
}

/// Named bookmark sets, as saved in one file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookmarkSets {
    sets: BTreeMap<String, Bookmarks>,
}

impl BookmarkSets {
    /// An empty collection.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of named sets.
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    /// Whether there are no named sets.
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }

    /// Set names, in sorted order.
    pub fn names(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.sets.keys().map(String::as_str)
    }

    /// The set called `name`.
    pub fn get(&self, name: &str) -> Option<&Bookmarks> {
        self.sets.get(name)
    }

    /// The set called `name`, for in-place changes.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut Bookmarks> {
        self.sets.get_mut(name)
    }

    /// Add a named set, returning the one it replaced.
    pub fn insert(&mut self, name: impl Into<String>, bookmarks: Bookmarks) -> Option<Bookmarks> {
        self.sets.insert(name.into(), bookmarks)
    }

    /// Remove the set called `name`, returning whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.sets.remove(name).is_some()
    }

    /// Named sets in name order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&str, &Bookmarks)> {
        self.sets.iter().map(|(name, set)| (name.as_str(), set))
    }

    /// Merge `other` into this collection, set by set.
    pub fn merge(&mut self, other: &BookmarkSets) {
        for (name, bookmarks) in &other.sets {
            self.sets.entry(name.clone()).or_default().merge(bookmarks);
        }
    }

    /// Merge every set of `other` into this collection, resolving set names
    /// that already exist according to `policy`.
    ///
    /// With [`MergePolicy::Rename`] the incoming set gets a free name,
    /// `"name (2)"`, `"name (3)"` and so on, and stays a separate set. With
    /// [`MergePolicy::KeepBoth`] it is merged into the existing set of the
    /// same name, keeping both sets' marks and ranges.
    pub fn merge_all(&mut self, other: &BookmarkSets, policy: MergePolicy) {
        match policy {
            MergePolicy::KeepBoth => self.merge(other),
            MergePolicy::Rename => {
                let mut reserved: BTreeSet<String> = other.sets.keys().cloned().collect();
                for (name, bookmarks) in &other.sets {
                    reserved.remove(name);
                    let target = if self.sets.contains_key(name) {
                        self.free_set_name(name, &reserved)
                    } else {
                        name.clone()
                    };
                    self.sets.insert(target, bookmarks.clone());
                }
            }
        }
    }

    /// A merged copy, see [`Self::merge_all`].
    pub fn merged_all(&self, other: &BookmarkSets, policy: MergePolicy) -> BookmarkSets {
        let mut merged = self.clone();
        merged.merge_all(other, policy);
        merged
    }

    /// `base`, or the first `"base (n)"` not used here or reserved.
    fn free_set_name(&self, base: &str, reserved: &BTreeSet<String>) -> String {
        let mut suffix: u64 = 2;
        loop {
            let candidate = format!("{base} ({suffix})");
            if !self.sets.contains_key(&candidate) && !reserved.contains(&candidate) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }

    /// Render every set in the text format read by [`Self::from_text`].
    ///
    /// ```text
    /// # hexcraft bookmarks v1
    /// set "default"
    /// mark 0x10 "header" color red note "MZ signature"
    /// range 0x20..0x30 "code" color blue
    /// ```
    pub fn to_text(&self) -> String {
        let mut out = String::from("# hexcraft bookmarks v1\n");
        for (name, bookmarks) in &self.sets {
            out.push_str("set ");
            out.push_str(&quoted(name));
            out.push('\n');
            for mark in bookmarks.marks.values() {
                out.push_str(&format!("mark 0x{:X} {}", mark.offset, quoted(&mark.name)));
                if mark.color != BookmarkColor::Default {
                    out.push_str(" color ");
                    out.push_str(mark.color.code());
                }
                if !mark.note.is_empty() {
                    out.push_str(" note ");
                    out.push_str(&quoted(&mark.note));
                }
                out.push('\n');
            }
            for range in bookmarks.ranges.values() {
                out.push_str(&format!(
                    "range 0x{:X}..0x{:X} {}",
                    range.start,
                    range.end,
                    quoted(&range.label)
                ));
                if range.color != BookmarkColor::Default {
                    out.push_str(" color ");
                    out.push_str(range.color.code());
                }
                out.push('\n');
            }
        }
        out
    }

    /// Parse sets written by [`Self::to_text`], or by hand.
    ///
    /// Offsets are hexadecimal with `0x`, or decimal. The `color` and `note`
    /// fields are optional and may come in either order. Quoted strings
    /// support the escapes `\\`, `\"`, `\n`, `\r`, `\t`, `\0` and `\u{HEX}`.
    /// A repeated set name continues that set, and a repeated offset replaces
    /// its earlier mark.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::bookmarks::{BookmarkColor, BookmarkSets};
    ///
    /// let sets = BookmarkSets::from_text(
    ///     "set \"default\"\nmark 0x10 \"header\" color red note \"MZ\"\n",
    /// )
    /// .unwrap();
    /// let set = sets.get("default").unwrap();
    /// assert_eq!(set.get(0x10), Some("header"));
    /// assert_eq!(set.color(0x10), Some(BookmarkColor::Red));
    /// assert_eq!(set.note(0x10), Some("MZ"));
    /// ```
    pub fn from_text(text: &str) -> Result<Self, BookmarkFormatError> {
        let mut sets = BookmarkSets::new();
        let mut current: Option<String> = None;
        let mut entries = 0usize;

        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            if raw.len() > MAX_LINE_BYTES {
                return Err(BookmarkFormatError {
                    line,
                    message: format!("line is longer than {MAX_LINE_BYTES} bytes"),
                });
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut cursor = Cursor::new(trimmed, line);
            let keyword = cursor.word()?;
            match keyword {
                "set" => {
                    let name = cursor.quoted()?;
                    cursor.expect_end()?;
                    if !sets.sets.contains_key(&name) && sets.sets.len() >= MAX_SETS {
                        return Err(cursor.error(format!("more than {MAX_SETS} sets")));
                    }
                    sets.sets.entry(name.clone()).or_default();
                    current = Some(name);
                }
                "mark" => {
                    let Some(set) = current.as_ref().and_then(|name| sets.sets.get_mut(name))
                    else {
                        return Err(cursor.error("mark outside a set"));
                    };
                    let offset = cursor.offset()?;
                    let name = cursor.quoted()?;
                    let mut mark = Bookmark::new(offset, name);
                    while !cursor.done() {
                        let field = cursor.word()?;
                        match field {
                            "color" => {
                                let value = cursor.word()?;
                                mark.color = BookmarkColor::parse(value).ok_or_else(|| {
                                    cursor.error(format!("unknown color {value:?}"))
                                })?;
                            }
                            "note" => mark.note = cursor.quoted()?,
                            other => {
                                return Err(cursor.error(format!("unknown field {other:?}")));
                            }
                        }
                    }
                    if set.insert(mark).is_none() {
                        entries += 1;
                    }
                    if entries > MAX_ENTRIES {
                        return Err(cursor.error(format!("more than {MAX_ENTRIES} entries")));
                    }
                }
                "range" => {
                    let Some(set) = current.as_ref().and_then(|name| sets.sets.get_mut(name))
                    else {
                        return Err(cursor.error("range outside a set"));
                    };
                    let bounds = cursor.word()?;
                    let Some((start, end)) = bounds.split_once("..") else {
                        return Err(cursor.error(format!("expected START..END, got {bounds:?}")));
                    };
                    let start = parse_offset(start)
                        .ok_or_else(|| cursor.error(format!("invalid offset {start:?}")))?;
                    let end = parse_offset(end)
                        .ok_or_else(|| cursor.error(format!("invalid offset {end:?}")))?;
                    let label = cursor.quoted()?;
                    let mut range = BookmarkRange::new(start, end, label)
                        .ok_or_else(|| cursor.error("range needs start < end"))?;
                    while !cursor.done() {
                        let field = cursor.word()?;
                        match field {
                            "color" => {
                                let value = cursor.word()?;
                                range.color = BookmarkColor::parse(value).ok_or_else(|| {
                                    cursor.error(format!("unknown color {value:?}"))
                                })?;
                            }
                            other => {
                                return Err(cursor.error(format!("unknown field {other:?}")));
                            }
                        }
                    }
                    if set.insert_range(range).is_none() {
                        entries += 1;
                    }
                    if entries > MAX_ENTRIES {
                        return Err(cursor.error(format!("more than {MAX_ENTRIES} entries")));
                    }
                }
                other => {
                    return Err(cursor.error(format!("unknown directive {other:?}")));
                }
            }
        }
        Ok(sets)
    }
}

impl fmt::Display for BookmarkSets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl FromStr for BookmarkSets {
    type Err = BookmarkFormatError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_text(text)
    }
}

/// A malformed bookmark text, with the line it was found on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkFormatError {
    /// 1-based line number in the parsed text.
    pub line: usize,
    /// What was wrong, without the line prefix.
    pub message: String,
}

impl fmt::Display for BookmarkFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for BookmarkFormatError {}

fn parse_offset(text: &str) -> Option<usize> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return usize::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = text.strip_prefix('$') {
        return usize::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = text.strip_suffix('h').or_else(|| text.strip_suffix('H')) {
        return usize::from_str_radix(hex, 16).ok();
    }
    // A bare token with hex letters is hex, as WinHex displays offsets.
    if text.chars().all(|c| c.is_ascii_hexdigit()) && text.chars().any(|c| c.is_ascii_alphabetic())
    {
        return usize::from_str_radix(text, 16).ok();
    }
    text.parse().ok()
}

/// Quote a string for the text format, escaping what would not survive a
/// line-based round trip.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:X}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A position in one line of the text format.
struct Cursor<'a> {
    text: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn new(text: &'a str, line: usize) -> Self {
        Self { text, pos: 0, line }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn error(&self, message: impl Into<String>) -> BookmarkFormatError {
        BookmarkFormatError {
            line: self.line,
            message: message.into(),
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if !c.is_whitespace() {
                break;
            }
            self.pos += c.len_utf8();
        }
    }

    fn done(&mut self) -> bool {
        self.skip_whitespace();
        self.rest().is_empty()
    }

    fn expect_end(&mut self) -> Result<(), BookmarkFormatError> {
        if self.done() {
            Ok(())
        } else {
            Err(self.error(format!("unexpected {:?}", self.rest())))
        }
    }

    fn word(&mut self) -> Result<&'a str, BookmarkFormatError> {
        self.skip_whitespace();
        let rest = self.rest();
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            return Err(self.error("expected a word"));
        }
        self.pos += end;
        Ok(&rest[..end])
    }

    fn offset(&mut self) -> Result<usize, BookmarkFormatError> {
        let word = self.word()?;
        parse_offset(word).ok_or_else(|| self.error(format!("invalid offset {word:?}")))
    }

    fn quoted(&mut self) -> Result<String, BookmarkFormatError> {
        self.skip_whitespace();
        let rest = self.rest();
        if !rest.starts_with('"') {
            return Err(self.error("expected a quoted string"));
        }
        let mut out = String::new();
        let mut i = 1;
        while i < rest.len() {
            match rest.as_bytes()[i] {
                b'"' => {
                    self.pos += i + 1;
                    return Ok(out);
                }
                b'\\' => unescape(rest, &mut i, &mut out).map_err(|message| self.error(message))?,
                _ => {
                    let Some(c) = rest[i..].chars().next() else {
                        return Err(self.error("unterminated quoted string"));
                    };
                    out.push(c);
                    i += c.len_utf8();
                }
            }
            if out.len() > MAX_FIELD_BYTES {
                return Err(self.error(format!("field is longer than {MAX_FIELD_BYTES} bytes")));
            }
        }
        Err(self.error("unterminated quoted string"))
    }
}

/// Decode one escape starting at `rest[*i] == '\\'`, advancing `i`.
fn unescape(rest: &str, i: &mut usize, out: &mut String) -> Result<(), String> {
    let escape = rest[*i + 1..]
        .chars()
        .next()
        .ok_or("dangling escape at end of line")?;
    match escape {
        '"' => out.push('"'),
        '\\' => out.push('\\'),
        'n' => out.push('\n'),
        'r' => out.push('\r'),
        't' => out.push('\t'),
        '0' => out.push('\0'),
        'u' => {
            let inner = rest[*i + 2..]
                .strip_prefix('{')
                .ok_or("malformed \\u escape")?;
            let close = inner.find('}').ok_or("unterminated \\u escape")?;
            let code =
                u32::from_str_radix(&inner[..close], 16).map_err(|_| "invalid \\u escape")?;
            let c = char::from_u32(code).ok_or("invalid \\u escape")?;
            out.push(c);
            *i += close + 4;
            return Ok(());
        }
        other => return Err(format!("unknown escape \\{other}")),
    }
    *i += 2;
    Ok(())
}

/// One JSON string literal, with quotes, backslashes and control characters
/// escaped.
fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One JSON value, only as detailed as the bookmark formats need.
#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(value) => Some(*value),
            _ => None,
        }
    }
}

/// A bounded parser for one line of JSON.
struct JsonParser<'a> {
    text: &'a str,
    pos: usize,
    line: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str, line: usize) -> Self {
        Self {
            text,
            pos: 0,
            line,
            depth: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn error(&self, message: impl Into<String>) -> BookmarkFormatError {
        BookmarkFormatError {
            line: self.line,
            message: format!("column {}: {}", self.pos + 1, message.into()),
        }
    }

    fn skip_whitespace(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if !c.is_ascii_whitespace() {
                break;
            }
            self.pos += 1;
        }
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.rest().chars().next()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn expect(&mut self, expected: char) -> Result<(), BookmarkFormatError> {
        self.skip_whitespace();
        match self.bump() {
            Some(c) if c == expected => Ok(()),
            Some(c) => Err(self.error(format!("expected {expected:?}, got {c:?}"))),
            None => Err(self.error(format!("expected {expected:?}, got end of line"))),
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), BookmarkFormatError> {
        if self.rest().starts_with(word) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(self.error(format!("expected {word}")))
        }
    }

    fn value(&mut self) -> Result<JsonValue, BookmarkFormatError> {
        self.skip_whitespace();
        if self.depth >= 8 {
            return Err(self.error("nested too deeply"));
        }
        self.depth += 1;
        let value = match self.rest().chars().next() {
            Some('{') => self.object(),
            Some('[') => self.array(),
            Some('"') => self.string().map(JsonValue::String),
            Some('t') => self.literal("true").map(|()| JsonValue::Bool(true)),
            Some('f') => self.literal("false").map(|()| JsonValue::Bool(false)),
            Some('n') => self.literal("null").map(|()| JsonValue::Null),
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            Some(c) => Err(self.error(format!("unexpected {c:?}"))),
            None => Err(self.error("expected a value")),
        };
        self.depth -= 1;
        value
    }

    fn number(&mut self) -> Result<JsonValue, BookmarkFormatError> {
        let start = self.pos;
        while let Some(c) = self.rest().chars().next() {
            if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = &self.text[start..self.pos];
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(self.error(format!("expected a non-negative integer, got {token:?}")));
        }
        let value = token
            .parse::<u64>()
            .map_err(|_| self.error(format!("number {token:?} is out of range")))?;
        Ok(JsonValue::Number(value))
    }

    fn object(&mut self) -> Result<JsonValue, BookmarkFormatError> {
        self.expect('{')?;
        let mut fields = BTreeMap::new();
        self.skip_whitespace();
        if self.rest().starts_with('}') {
            self.bump();
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.expect(':')?;
            let value = self.value()?;
            if fields.insert(key.clone(), value).is_some() {
                return Err(self.error(format!("duplicate field {key:?}")));
            }
            if fields.len() > 32 {
                return Err(self.error("too many fields"));
            }
            self.skip_whitespace();
            match self.bump() {
                Some(',') => continue,
                Some('}') => return Ok(JsonValue::Object(fields)),
                Some(c) => return Err(self.error(format!("expected ',' or '}}', got {c:?}"))),
                None => return Err(self.error("unterminated object")),
            }
        }
    }

    fn array(&mut self) -> Result<JsonValue, BookmarkFormatError> {
        self.expect('[')?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.rest().starts_with(']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.value()?);
            if items.len() > 16 {
                return Err(self.error("array is too long"));
            }
            self.skip_whitespace();
            match self.bump() {
                Some(',') => continue,
                Some(']') => return Ok(JsonValue::Array(items)),
                Some(c) => return Err(self.error(format!("expected ',' or ']', got {c:?}"))),
                None => return Err(self.error("unterminated array")),
            }
        }
    }

    fn string(&mut self) -> Result<String, BookmarkFormatError> {
        self.skip_whitespace();
        if self.bump() != Some('"') {
            return Err(self.error("expected a string"));
        }
        let mut out = String::new();
        loop {
            let c = self
                .bump()
                .ok_or_else(|| self.error("unterminated string"))?;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let escape = self.bump().ok_or_else(|| self.error("dangling escape"))?;
                    match escape {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bump() != Some('\\') || self.bump() != Some('u') {
                                    return Err(
                                        self.error("high surrogate without a low surrogate")
                                    );
                                }
                                let second = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(self.error("invalid low surrogate"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(self.error("low surrogate without a high surrogate"));
                            } else {
                                first
                            };
                            let c = char::from_u32(code)
                                .ok_or_else(|| self.error("invalid unicode escape"))?;
                            out.push(c);
                        }
                        other => return Err(self.error(format!("unknown escape \\{other}"))),
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(self.error("control character in string"));
                }
                c => out.push(c),
            }
            if out.len() > MAX_FIELD_BYTES {
                return Err(self.error(format!("field is longer than {MAX_FIELD_BYTES} bytes")));
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, BookmarkFormatError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let c = self
                .bump()
                .ok_or_else(|| self.error("short unicode escape"))?;
            let digit = c
                .to_digit(16)
                .ok_or_else(|| self.error("invalid unicode escape"))?;
            value = (value << 4) | digit;
        }
        Ok(value)
    }
}

/// Parse one JSON object line into its fields.
fn parse_json_line(
    text: &str,
    line: usize,
) -> Result<BTreeMap<String, JsonValue>, BookmarkFormatError> {
    let mut parser = JsonParser::new(text, line);
    let value = parser.value()?;
    parser.skip_whitespace();
    if !parser.rest().is_empty() {
        return Err(parser.error("trailing data after the object"));
    }
    match value {
        JsonValue::Object(fields) => Ok(fields),
        _ => Err(BookmarkFormatError {
            line,
            message: "expected a JSON object".into(),
        }),
    }
}

fn json_string(
    fields: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<String>, BookmarkFormatError> {
    match fields.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(BookmarkFormatError {
            line,
            message: format!("field {key:?} must be a string"),
        }),
    }
}

fn json_offset(
    fields: &BTreeMap<String, JsonValue>,
    key: &str,
    line: usize,
) -> Result<Option<usize>, BookmarkFormatError> {
    match fields.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(value)) => {
            usize::try_from(*value)
                .map(Some)
                .map_err(|_| BookmarkFormatError {
                    line,
                    message: format!("field {key:?} is out of range"),
                })
        }
        Some(_) => Err(BookmarkFormatError {
            line,
            message: format!("field {key:?} must be a non-negative integer"),
        }),
    }
}

fn json_color(
    fields: &BTreeMap<String, JsonValue>,
    line: usize,
) -> Result<BookmarkColor, BookmarkFormatError> {
    match json_string(fields, "color", line)? {
        Some(text) => BookmarkColor::parse(&text).ok_or_else(|| BookmarkFormatError {
            line,
            message: format!("unknown color {text:?}"),
        }),
        None => Ok(BookmarkColor::Default),
    }
}

/// One CSV record and the line it started on.
struct CsvRecord {
    line: usize,
    fields: Vec<String>,
}

/// Split CSV text into records, honouring quotes, doubled quotes and line
/// breaks inside quoted fields.
fn parse_csv_records(text: &str) -> Result<Vec<CsvRecord>, BookmarkFormatError> {
    let mut records = Vec::new();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut field_started = false;
    let mut line = 1usize;
    let mut line_len = 0usize;
    let mut record_line = 1usize;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        line_len += c.len_utf8();
        if line_len > MAX_LINE_BYTES {
            return Err(BookmarkFormatError {
                line,
                message: format!("line is longer than {MAX_LINE_BYTES} bytes"),
            });
        }
        match c {
            '\n' => {
                if quoted {
                    field.push('\n');
                } else {
                    fields.push(std::mem::take(&mut field));
                    if !fields.iter().all(|field| field.trim().is_empty()) {
                        records.push(CsvRecord {
                            line: record_line,
                            fields: std::mem::take(&mut fields),
                        });
                    } else {
                        fields.clear();
                    }
                    field_started = false;
                }
                line += 1;
                line_len = 0;
                if !quoted {
                    record_line = line;
                }
            }
            '\r' if !quoted => {}
            '"' if quoted => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    line_len += 1;
                    field.push('"');
                } else {
                    quoted = false;
                }
            }
            '"' if field.is_empty() && !field_started => {
                quoted = true;
                field_started = true;
            }
            ',' if !quoted => {
                fields.push(std::mem::take(&mut field));
                field_started = false;
            }
            c => {
                field.push(c);
                field_started = true;
            }
        }
        if field.len() > MAX_FIELD_BYTES {
            return Err(BookmarkFormatError {
                line,
                message: format!("field is longer than {MAX_FIELD_BYTES} bytes"),
            });
        }
        if fields.len() > 32 {
            return Err(BookmarkFormatError {
                line,
                message: "too many fields".into(),
            });
        }
        if records.len() >= MAX_ENTRIES {
            return Err(BookmarkFormatError {
                line,
                message: format!("more than {MAX_ENTRIES} records"),
            });
        }
    }
    if quoted {
        return Err(BookmarkFormatError {
            line,
            message: "unterminated quoted field".into(),
        });
    }
    if !field.is_empty() || !fields.is_empty() || field_started {
        fields.push(field);
        if !fields.iter().all(|field| field.trim().is_empty()) {
            records.push(CsvRecord {
                line: record_line,
                fields,
            });
        }
    }
    Ok(records)
}

/// Whether a CSV record is a header row with known column names.
fn looks_like_csv_header(fields: &[String]) -> bool {
    let names: Vec<String> = fields
        .iter()
        .map(|field| field.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return false;
    }
    if matches!(names[0].as_str(), "kind" | "type" | "offset" | "start") {
        return true;
    }
    names.iter().any(|name| name == "offset" || name == "start")
        && names.iter().all(|name| {
            matches!(
                name.as_str(),
                "kind"
                    | "type"
                    | "offset"
                    | "start"
                    | "end"
                    | "stop"
                    | "name"
                    | "label"
                    | "note"
                    | "comment"
                    | "color"
            )
        })
}

/// Quote one CSV field when it contains a comma, quote or line break.
fn csv_field(text: &str) -> String {
    if !text.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r')) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// Parse `OFFSET` or `START..END`, as a position line carries it.
fn parse_position(text: &str) -> Option<(usize, Option<usize>)> {
    match text.split_once("..") {
        Some((start, end)) => Some((parse_offset(start)?, Some(parse_offset(end)?))),
        None => Some((parse_offset(text)?, None)),
    }
}

/// Parse one quoted field of a position line.
fn parse_quoted_field(text: &str, line: usize) -> Result<String, BookmarkFormatError> {
    let mut cursor = Cursor::new(text, line);
    let value = cursor.quoted()?;
    cursor.expect_end()?;
    Ok(value)
}
