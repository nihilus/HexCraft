//! Slack space, free space and unallocated space collection.
//!
//! The caller supplies what is allocated as byte ranges; this module derives
//! what is left over:
//!
//! * [`SlackKind::FileSlack`]: the tail of a file's last allocated cluster,
//!   from its logical end to the end of the allocation.
//! * [`SlackKind::FreeSpace`]: the gaps between allocated ranges inside a
//!   volume, after overlapping and adjacent ranges are merged.
//! * [`SlackKind::Unallocated`]: the gaps between known partitions on a disk.
//! * [`SlackKind::DeletedEntry`]: the clusters a deleted directory entry still
//!   points at.
//! * [`SlackKind::TextCapture`]: printable text runs found in a byte range,
//!   decoded with the encoding detected for the range.
//!
//! Every range is clamped to the image, every sum is checked and the number of
//! returned items is capped, so a hostile extent list yields a short result,
//! never a panic.

use crate::encoding::TextEncoding;
use crate::filesystem::FsEntry;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};

/// Upper bound on the items one collection returns.
pub const MAX_ITEMS: usize = 100_000;

/// Shortest printable run [`text_runs`] reports, in characters.
pub const MIN_TEXT_RUN: usize = 4;

/// What a collected slack region holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlackKind {
    /// Tail of a file's last cluster, after its logical end.
    FileSlack,
    /// Gap between allocated ranges inside a volume.
    FreeSpace,
    /// Gap between known partitions on a disk.
    Unallocated,
    /// Clusters still pointed at by a deleted directory entry.
    DeletedEntry,
    /// Printable text run found in slack space.
    TextCapture,
}

impl SlackKind {
    /// Every kind, in report order.
    pub const ALL: [SlackKind; 5] = [
        SlackKind::FileSlack,
        SlackKind::FreeSpace,
        SlackKind::Unallocated,
        SlackKind::DeletedEntry,
        SlackKind::TextCapture,
    ];

    /// Short label used in file names and the manifest.
    pub fn label(self) -> &'static str {
        match self {
            SlackKind::FileSlack => "file_slack",
            SlackKind::FreeSpace => "free_space",
            SlackKind::Unallocated => "unallocated",
            SlackKind::DeletedEntry => "deleted_entry",
            SlackKind::TextCapture => "text_capture",
        }
    }
}

/// One collected region: a kind, an image range and who it belonged to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackItem {
    pub kind: SlackKind,
    /// Byte offset in the image.
    pub offset: usize,
    pub length: usize,
    /// File path, partition name or other range the region belongs to.
    pub owner: Option<String>,
}

impl SlackItem {
    /// End offset, saturating at [`usize::MAX`].
    pub fn end(&self) -> usize {
        self.offset.saturating_add(self.length)
    }
}

/// A printable text run captured from slack space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextRun {
    /// The run as a [`SlackKind::TextCapture`] item.
    pub item: SlackItem,
    /// The run decoded with `encoding`.
    pub text: String,
    /// Encoding detected for the run.
    pub encoding: TextEncoding,
}

/// An allocated byte range, optionally the clusters of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocatedRange {
    /// Allocated bytes in the image.
    pub range: Range<usize>,
    /// Logical size of the file the range belongs to, if any.
    pub file_size: Option<usize>,
    /// File path, partition name or other owner.
    pub owner: Option<String>,
}

impl AllocatedRange {
    /// An allocated range with no file identity: metadata, boot area, ...
    pub fn new(range: Range<usize>) -> Self {
        Self {
            range,
            file_size: None,
            owner: None,
        }
    }

    /// An allocated range that belongs to a file of `file_size` bytes.
    pub fn file(range: Range<usize>, file_size: usize, owner: impl Into<String>) -> Self {
        Self {
            range,
            file_size: Some(file_size),
            owner: Some(owner.into()),
        }
    }
}

/// Intersect `range` with the image, or `None` when nothing is left.
fn clamp_to_image(range: &Range<usize>, image_len: usize) -> Option<Range<usize>> {
    let start = range.start.min(image_len);
    let end = range.end.min(image_len);
    (start < end).then_some(start..end)
}

/// Intersect `range` with a volume, or `None` when nothing is left.
fn clamp_range(range: &Range<usize>, volume: &Range<usize>) -> Option<Range<usize>> {
    let start = range.start.max(volume.start);
    let end = range.end.min(volume.end);
    (start < end).then_some(start..end)
}

/// Sort and merge overlapping or adjacent ranges. Empty ranges are dropped.
fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_unstable_by_key(|range| (range.start, range.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.start >= range.end {
            continue;
        }
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

/// Append the gaps left by `allocated` inside `volume`.
fn push_gaps(
    volume: &Range<usize>,
    allocated: &[Range<usize>],
    kind: SlackKind,
    items: &mut Vec<SlackItem>,
) {
    let merged = merge_ranges(allocated.to_vec());
    let mut cursor = volume.start;
    for range in merged {
        if range.start > cursor {
            push_item(items, kind, cursor, range.start - cursor, None);
        }
        cursor = cursor.max(range.end);
    }
    if cursor < volume.end {
        push_item(items, kind, cursor, volume.end - cursor, None);
    }
}

/// Append one item unless the cap is reached or the range is empty.
fn push_item(
    items: &mut Vec<SlackItem>,
    kind: SlackKind,
    offset: usize,
    length: usize,
    owner: Option<String>,
) {
    if length == 0 || items.len() >= MAX_ITEMS {
        return;
    }
    items.push(SlackItem {
        kind,
        offset,
        length,
        owner,
    });
}

/// Append the slack of one file: the bytes after its logical end, walking
/// its merged allocation from the end.
fn push_file_slack(
    ranges: &[Range<usize>],
    file_size: usize,
    owner: Option<String>,
    items: &mut Vec<SlackItem>,
) {
    let merged = merge_ranges(ranges.to_vec());
    let Some(allocated) = merged
        .iter()
        .try_fold(0usize, |total, range| total.checked_add(range.len()))
    else {
        return;
    };
    let Some(mut remaining) = allocated.checked_sub(file_size) else {
        return;
    };
    for range in merged.iter().rev() {
        let length = remaining.min(range.len());
        if length == 0 {
            continue;
        }
        if items.len() >= MAX_ITEMS {
            return;
        }
        items.push(SlackItem {
            kind: SlackKind::FileSlack,
            offset: range.end - length,
            length,
            owner: owner.clone(),
        });
        remaining -= length;
        if remaining == 0 {
            return;
        }
    }
}

/// Group file slack by owner, then append it.
fn push_all_file_slack(allocations: &[AllocatedRange], items: &mut Vec<SlackItem>) {
    let mut named: BTreeMap<&str, (Vec<Range<usize>>, Option<usize>)> = BTreeMap::new();
    for allocation in allocations {
        match allocation.owner.as_deref() {
            Some(owner) => {
                let group = named.entry(owner).or_default();
                group.0.push(allocation.range.clone());
                if let Some(size) = allocation.file_size {
                    group.1 = Some(group.1.map_or(size, |old| old.max(size)));
                }
            }
            None => {
                if let Some(file_size) = allocation.file_size {
                    push_file_slack(
                        std::slice::from_ref(&allocation.range),
                        file_size,
                        None,
                        items,
                    );
                }
            }
        }
    }
    for (owner, (ranges, file_size)) in named {
        if let Some(file_size) = file_size {
            push_file_slack(&ranges, file_size, Some(owner.to_string()), items);
        }
    }
}

/// Collect file slack and free space in `volume`.
///
/// `volume` is the filesystem volume; it and every allocated range are
/// clamped to `image`. Ranges are merged before the free-space complement is
/// taken, so overlaps and adjacency do not produce phantom gaps. Boot and
/// reserved areas count as allocated when the caller passes them in
/// `allocated`.
///
/// File slack needs the allocation to carry a `file_size`; extents of one
/// file should share an `owner` so they are treated as one file. Items are
/// sorted by offset and capped at [`MAX_ITEMS`].
pub fn collect(image: &[u8], volume: Range<usize>, allocated: &[AllocatedRange]) -> Vec<SlackItem> {
    let Some(volume) = clamp_to_image(&volume, image.len()) else {
        return Vec::new();
    };
    let allocations: Vec<AllocatedRange> = allocated
        .iter()
        .filter_map(|allocation| {
            let range = clamp_range(&allocation.range, &volume)?;
            Some(AllocatedRange {
                range,
                file_size: allocation.file_size,
                owner: allocation.owner.clone(),
            })
        })
        .collect();

    let mut items = Vec::new();
    push_all_file_slack(&allocations, &mut items);
    let ranges: Vec<Range<usize>> = allocations.iter().map(|a| a.range.clone()).collect();
    push_gaps(&volume, &ranges, SlackKind::FreeSpace, &mut items);
    items.sort_by_key(|item| (item.offset, item.kind, item.length));
    items
}

/// Report the space of `volume` that no known partition covers.
///
/// Partitions are clamped to the volume, merged like allocated ranges, and
/// every gap between them is returned as [`SlackKind::Unallocated`].
pub fn unallocated(volume: Range<usize>, partitions: &[Range<usize>]) -> Vec<SlackItem> {
    if volume.start >= volume.end {
        return Vec::new();
    }
    let partitions: Vec<Range<usize>> = partitions
        .iter()
        .filter_map(|partition| clamp_range(partition, &volume))
        .collect();
    let mut items = Vec::new();
    push_gaps(&volume, &partitions, SlackKind::Unallocated, &mut items);
    items
}

/// The cluster span one entry covers, from its first cluster/block and size.
fn entry_span(entry: &FsEntry, cluster_size: usize) -> Option<(Range<usize>, usize)> {
    let file_size = usize::try_from(entry.size).ok()?;
    if file_size == 0 {
        return None;
    }
    let first = usize::try_from(entry.first_block).ok()?;
    let start = first.checked_mul(cluster_size)?;
    let clusters = file_size.checked_add(cluster_size - 1)? / cluster_size;
    let length = clusters.checked_mul(cluster_size)?;
    let end = start.checked_add(length)?;
    Some((start..end, file_size))
}

/// Build allocation ranges from parsed directory entries.
///
/// Every live entry with a size becomes one [`AllocatedRange`] per resolved
/// extent (holes skipped), with the logical size on the final extent so
/// [`collect`] can report the file slack. Deleted entries are left out;
/// [`deleted_entries`] reports those. Offsets are image-relative, as resolved
/// by the filesystem reader.
pub fn allocated_from_entries(entries: &[FsEntry], _cluster_size: usize) -> Vec<AllocatedRange> {
    let mut ranges = Vec::new();
    for entry in entries {
        if entry.deleted {
            continue;
        }
        if ranges.len() >= MAX_ITEMS {
            break;
        }
        let file_size = usize::try_from(entry.size).unwrap_or(usize::MAX);
        let extents = entry.data_ranges();
        for (index, extent) in extents.iter().enumerate() {
            if ranges.len() >= MAX_ITEMS {
                break;
            }
            let start = usize::try_from(extent.start).unwrap_or(usize::MAX);
            let end = usize::try_from(extent.end).unwrap_or(usize::MAX);
            if start >= end {
                continue;
            }
            let last = index + 1 == extents.len();
            ranges.push(AllocatedRange {
                range: start..end,
                file_size: last.then_some(file_size),
                owner: Some(entry.path.clone()),
            });
        }
    }
    ranges
}

/// Report the clusters that deleted entries still point at.
///
/// These are forensic hints, not allocation: the clusters may since have been
/// reused, which is why they are kept out of [`allocated_from_entries`].
pub fn deleted_entries(entries: &[FsEntry], cluster_size: usize) -> Vec<SlackItem> {
    if cluster_size == 0 {
        return Vec::new();
    }
    let mut items = Vec::new();
    for entry in entries {
        if !entry.deleted {
            continue;
        }
        if items.len() >= MAX_ITEMS {
            break;
        }
        let Some((range, _)) = entry_span(entry, cluster_size) else {
            continue;
        };
        items.push(SlackItem {
            kind: SlackKind::DeletedEntry,
            offset: range.start,
            length: range.len(),
            owner: Some(entry.path.clone()),
        });
    }
    items
}

/// Gather printable text runs in `range` as [`SlackKind::TextCapture`] items.
///
/// The encoding of the range is detected from its content: a byte-order mark
/// wins, otherwise UTF-16/32 and UTF-8 are scored by how much printable text
/// they yield, with Latin-1 as the fallback that accepts anything. Each run of
/// at least [`MIN_TEXT_RUN`] printable characters is decoded through
/// [`TextEncoding`] and returned with its image range. `range` is clamped to
/// `image` and the result is capped at [`MAX_ITEMS`].
pub fn text_runs(image: &[u8], range: Range<usize>) -> Vec<TextRun> {
    let Some(range) = clamp_to_image(&range, image.len()) else {
        return Vec::new();
    };
    let bytes = &image[range.clone()];
    let encoding = detect_text_encoding(bytes);
    gather_text_runs(bytes, encoding)
        .into_iter()
        .take(MAX_ITEMS)
        .map(|(start, end, text)| TextRun {
            item: SlackItem {
                kind: SlackKind::TextCapture,
                offset: range.start.saturating_add(start),
                length: end.saturating_sub(start),
                owner: None,
            },
            text,
            encoding,
        })
        .collect()
}

/// Whether a decoded character belongs to a captured text run.
fn is_text_char(c: char) -> bool {
    c != char::REPLACEMENT_CHARACTER && !c.is_control()
}

/// Guess how a byte region reads as text.
fn detect_text_encoding(bytes: &[u8]) -> TextEncoding {
    // Four-byte marks first: the UTF-32 LE mark starts with the UTF-16 one.
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return TextEncoding::Utf32Le;
    }
    if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return TextEncoding::Utf32Be;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return TextEncoding::Utf16Le;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return TextEncoding::Utf16Be;
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return TextEncoding::Utf8;
    }
    let wide = [
        (
            TextEncoding::Utf16Le,
            bytes.len().is_multiple_of(2) && mostly_zero(bytes, 1, 2),
        ),
        (
            TextEncoding::Utf16Be,
            bytes.len().is_multiple_of(2) && mostly_zero(bytes, 0, 2),
        ),
        (
            TextEncoding::Utf32Le,
            bytes.len().is_multiple_of(4)
                && mostly_zero(bytes, 1, 4)
                && mostly_zero(bytes, 2, 4)
                && mostly_zero(bytes, 3, 4),
        ),
        (
            TextEncoding::Utf32Be,
            bytes.len().is_multiple_of(4)
                && mostly_zero(bytes, 0, 4)
                && mostly_zero(bytes, 1, 4)
                && mostly_zero(bytes, 2, 4),
        ),
    ];
    // Wide candidates must match their zero-byte layout; the one that decodes
    // to the most printable text wins over UTF-8, so ASCII in zero padding is
    // not mistaken for UTF-16.
    let mut best = TextEncoding::Latin1;
    let mut best_score = 0usize;
    for (encoding, plausible) in wide {
        if !plausible {
            continue;
        }
        let score = text_score(bytes, encoding);
        if score > best_score {
            best = encoding;
            best_score = score;
        }
    }
    if text_score(bytes, TextEncoding::Utf8) > best_score {
        TextEncoding::Utf8
    } else {
        best
    }
}

/// Whether three quarters of the bytes at `offset`, `offset + stride`, ...
/// are zero, the layout UTF-16/32 text leaves in its high bytes.
fn mostly_zero(bytes: &[u8], offset: usize, stride: usize) -> bool {
    let mut total = 0usize;
    let mut zero = 0usize;
    for &byte in bytes.iter().skip(offset).step_by(stride) {
        total += 1;
        if byte == 0 {
            zero += 1;
        }
    }
    total > 0 && zero * 4 >= total * 3
}

/// Characters of printable runs at least [`MIN_TEXT_RUN`] long.
fn text_score(bytes: &[u8], encoding: TextEncoding) -> usize {
    let mut score = 0usize;
    let mut run = 0usize;
    visit_chars(bytes, encoding, &mut |_, c, _| {
        if is_text_char(c) {
            run += 1;
        } else {
            if run >= MIN_TEXT_RUN {
                score += run;
            }
            run = 0;
        }
    });
    if run >= MIN_TEXT_RUN {
        score += run;
    }
    score
}

/// Printable runs as (start byte, end byte, text), capped at [`MAX_ITEMS`].
fn gather_text_runs(bytes: &[u8], encoding: TextEncoding) -> Vec<(usize, usize, String)> {
    let mut runs = Vec::new();
    let mut current: Option<(usize, usize, String)> = None;
    visit_chars(bytes, encoding, &mut |offset, c, length| {
        if is_text_char(c) {
            match current.as_mut() {
                Some((_, end, text)) => {
                    *end = offset.saturating_add(length);
                    text.push(c);
                }
                None => current = Some((offset, offset.saturating_add(length), c.to_string())),
            }
        } else if let Some(run) = current.take()
            && run.2.chars().count() >= MIN_TEXT_RUN
            && runs.len() < MAX_ITEMS
        {
            runs.push(run);
        }
    });
    if let Some(run) = current.take()
        && run.2.chars().count() >= MIN_TEXT_RUN
        && runs.len() < MAX_ITEMS
    {
        runs.push(run);
    }
    runs
}

/// Visit each character `bytes` decodes to under `encoding`, with its byte
/// offset and length.
fn visit_chars(bytes: &[u8], encoding: TextEncoding, visit: &mut impl FnMut(usize, char, usize)) {
    match encoding {
        TextEncoding::Utf8 => visit_utf8(bytes, visit),
        TextEncoding::Utf16Le => visit_utf16(bytes, true, visit),
        TextEncoding::Utf16Be => visit_utf16(bytes, false, visit),
        TextEncoding::Utf32Le => visit_utf32(bytes, true, visit),
        TextEncoding::Utf32Be => visit_utf32(bytes, false, visit),
        // Every single-byte code page maps one byte to one character.
        _ => {
            for (offset, c) in encoding.decode(bytes).chars().enumerate() {
                visit(offset, c, 1);
            }
        }
    }
}

fn visit_utf8(bytes: &[u8], visit: &mut impl FnMut(usize, char, usize)) {
    let mut offset = 0usize;
    while offset < bytes.len() {
        match std::str::from_utf8(&bytes[offset..]) {
            Ok(rest) => {
                for (index, c) in rest.char_indices() {
                    visit(offset + index, c, c.len_utf8());
                }
                return;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if valid > 0 {
                    if let Ok(rest) = std::str::from_utf8(&bytes[offset..offset + valid]) {
                        for (index, c) in rest.char_indices() {
                            visit(offset + index, c, c.len_utf8());
                        }
                    }
                    offset += valid;
                }
                let skip = error.error_len().unwrap_or(bytes.len() - offset).max(1);
                visit(offset, char::REPLACEMENT_CHARACTER, skip);
                offset += skip;
            }
        }
    }
}

fn visit_utf16(bytes: &[u8], little_endian: bool, visit: &mut impl FnMut(usize, char, usize)) {
    let unit_at = |offset: usize| -> u16 {
        let pair = [bytes[offset], bytes[offset + 1]];
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    };
    let mut offset = 0usize;
    while offset + 1 < bytes.len() {
        let unit = unit_at(offset);
        if (0xD800..=0xDBFF).contains(&unit) && offset + 3 < bytes.len() {
            let low = unit_at(offset + 2);
            if (0xDC00..=0xDFFF).contains(&low) {
                let value =
                    0x1_0000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                visit(
                    offset,
                    char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER),
                    4,
                );
                offset += 4;
                continue;
            }
        }
        let c = std::char::decode_utf16([unit])
            .next()
            .and_then(Result::ok)
            .unwrap_or(char::REPLACEMENT_CHARACTER);
        visit(offset, c, 2);
        offset += 2;
    }
    if offset < bytes.len() {
        visit(offset, char::REPLACEMENT_CHARACTER, 1);
    }
}

fn visit_utf32(bytes: &[u8], little_endian: bool, visit: &mut impl FnMut(usize, char, usize)) {
    let mut offset = 0usize;
    while offset + 3 < bytes.len() {
        let chunk = [
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ];
        let value = if little_endian {
            u32::from_le_bytes(chunk)
        } else {
            u32::from_be_bytes(chunk)
        };
        visit(
            offset,
            char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER),
            4,
        );
        offset += 4;
    }
    while offset < bytes.len() {
        visit(offset, char::REPLACEMENT_CHARACTER, 1);
        offset += 1;
    }
}

/// Write every item into `directory` as `kind_offset_length.bin`.
///
/// Items are clamped to the image, so an out-of-range item yields a short or
/// empty file rather than an error. A `manifest.txt` next to the files lists
/// kind, offset, length and owner (a `-` when there is none) per item. The
/// written data files are returned in item order.
pub fn extract(image: &[u8], items: &[SlackItem], directory: &Path) -> io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(directory)?;
    let mut manifest = String::from("kind\toffset\tlength\towner\n");
    let mut written = Vec::with_capacity(items.len());
    for item in items {
        let start = item.offset.min(image.len());
        let end = start.saturating_add(item.length).min(image.len());
        let name = format!(
            "{}_{:08x}_{:08x}.bin",
            item.kind.label(),
            item.offset,
            item.length
        );
        let path = directory.join(name);
        std::fs::write(&path, &image[start..end])?;
        let owner = item
            .owner
            .as_deref()
            .map(manifest_field)
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            manifest,
            "{}\t{}\t{}\t{}",
            item.kind.label(),
            item.offset,
            item.length,
            owner
        );
        written.push(path);
    }
    std::fs::write(directory.join("manifest.txt"), manifest)?;
    Ok(written)
}

/// A manifest field with control characters (tabs, newlines) made printable.
fn manifest_field(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Counts and total bytes per kind, then a total line.
pub fn summary(items: &[SlackItem]) -> String {
    let mut counts: BTreeMap<SlackKind, (usize, usize)> = BTreeMap::new();
    for item in items {
        let entry = counts.entry(item.kind).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(item.length);
    }
    let mut out = String::new();
    let (mut total_count, mut total_bytes) = (0usize, 0usize);
    for kind in SlackKind::ALL {
        let (count, bytes) = counts.get(&kind).copied().unwrap_or((0, 0));
        let _ = writeln!(out, "{}: {} item(s), {} bytes", kind.label(), count, bytes);
        total_count = total_count.saturating_add(count);
        total_bytes = total_bytes.saturating_add(bytes);
    }
    let _ = writeln!(out, "total: {total_count} item(s), {total_bytes} bytes");
    out
}
