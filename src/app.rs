//! Application state and the WinHex-style editing model.
//!
//! The UI modules ([`crate::hex_view`], [`crate::dialogs`]) are thin: all
//! editing decisions (cursor, selection, insert mode, undo, clipboard, file
//! lifecycle) live here so they can be tested without a window.

use crate::bookmarks::{BookmarkSets, Bookmarks};
use crate::case::EventKind as CaseEventKind;
use crate::case::{Case, Evidence, EvidenceKind, TimelineEvent};
use crate::checksums;
use crate::compare::Comparison;
use crate::document::{Document, Selection};
use crate::encoding::{self, ParseError, TextEncoding};
use crate::events::{self, Event, EventKind, EventSource, Timeline, civil_from_days};
use crate::fuzzyhash::TlshHasher;
use crate::gallery::{Gallery, GalleryItem};
use crate::hexfile::{HexImage, RecordFormat};
use crate::ips::{self, PatchFormat};
use crate::preferences::{
    Preferences, SESSION_FORMAT_VERSION, Session, SessionFile, SessionSettings,
};
use crate::print::{PrintBackend, PrintJob, SystemPrintBackend, ViewBackend};
use crate::search::{self, Pattern, SearchOptions};
use crate::template::Evaluation;
use crate::transform::{self, Modification};
use eframe::egui;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

/// Bytes per row offered in the View menu.
pub const BYTES_PER_ROW_CHOICES: [usize; 8] = [8, 16, 24, 32, 48, 64, 128, 256];
/// Group sizes offered in the View menu.
pub const GROUP_CHOICES: [usize; 4] = [1, 2, 4, 8];
/// Fallback read size for raw sources whose size is unknown (character
/// devices, `/proc` and `/sys` files, serial ports), which may never end. The
/// device read limit defaults to the whole device (zero) for block devices.
pub const MAX_DEVICE_BYTES: u64 = 64 * 1024 * 1024;
/// Raw-device read limits offered in the File menu, in bytes. Zero means the
/// whole device.
pub const DEVICE_LIMIT_CHOICES: [u64; 5] = [
    64 * 1024 * 1024,
    256 * 1024 * 1024,
    1024 * 1024 * 1024,
    4 * 1024 * 1024 * 1024,
    0,
];
/// Search highlighting stores at most this many matches.
pub const MAX_SEARCH_HITS: usize = 1_000_000;
/// Files above this are opened through a page cache instead of read whole.
pub const PAGED_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// How much of a file is read to tell what kind of evidence it is.
const IDENTIFY_BYTES: usize = 1024 * 1024;
/// The set name under which a file's own bookmarks are stored.
const BOOKMARK_SET: &str = "file";
/// Page cache of such a file.
const PAGE_CACHE_BYTES: usize = 64 * 1024 * 1024;
/// Most a tool that needs its input in one piece loads from a paged document.
pub const WHOLE_FILE_MAX_BYTES: usize = 2 * 1024 * 1024 * 1024;
/// Whole-file read limits offered as settings, in bytes; zero is unlimited.
pub const WHOLE_FILE_LIMIT_CHOICES: [u64; 6] = [
    512 * 1024 * 1024,
    1024 * 1024 * 1024,
    2 * 1024 * 1024 * 1024,
    4 * 1024 * 1024 * 1024,
    16 * 1024 * 1024 * 1024,
    0,
];
/// Most bytes the byte analysis samples from a document.
pub const INDEX_MAX_TEXT_BYTES: usize = 32 * 1024 * 1024;
/// The indexed search indexes a document as chunks of at most this size.
pub const INDEX_CHUNK_BYTES: usize = 64 * 1024;
/// Default byte budget of one indexed search: 512 MiB. A budget of zero
/// indexes the whole document.
pub const INDEX_DEFAULT_BUDGET_BYTES: usize = 512 * 1024 * 1024;
/// Tokens of context on each side of an indexed search snippet.
pub const INDEX_SNIPPET_RADIUS: usize = 12;
/// Maximum directory depth of a parser tree, so a hostile path cannot
/// exhaust the stack while the tree is built or drawn.
pub const MAX_TREE_DEPTH: usize = 64;
/// Maximum number of rows one parser contributes to a parser tree.
pub const MAX_TREE_ROWS: usize = 100_000;
/// The most gallery items the thumbnail grid draws.
pub const MAX_GALLERY_THUMBS: usize = 128;
/// The most thumbnail columns that fit side by side.
pub const MAX_GALLERY_COLUMNS: usize = 8;
/// The most days the calendar heat map keeps; older days are dropped.
pub const MAX_CALENDAR_DAYS: usize = 366;
/// The most bytes a preview pane inspects.
pub const MAX_PREVIEW_BYTES: usize = 4096;
/// Modules the ingest runner offers, in checkbox order.
pub const INGEST_MODULES: [&str; 4] = ["File type", "Hashes", "Artifacts", "Timeline"];
/// Most items the ingest runner queues in one run.
pub const MAX_INGEST_ITEMS: usize = 500;
/// Acquisition modes offered in the forensics dialog.
pub const ACQUIRE_MODES: [&str; 5] = ["Raw image", "Snippet", "Skeleton", "Cleansed", "Logical"];
/// Legacy manual scheme names from the unlock dialog; the dialog now asks the
/// unified dispatcher in [`crate::encryption::unlock`] to detect the kind.
pub const UNLOCK_SCHEMES: [&str; 5] = ["VeraCrypt", "Office", "PDF", "ZIP", "RAR"];
/// Hashes the unlock dialog offers, after the "all supported" entry.
pub const UNLOCK_HASHES: [crate::veracrypt::VeraCryptHash; 7] = [
    crate::veracrypt::VeraCryptHash::Sha512,
    crate::veracrypt::VeraCryptHash::Sha256,
    crate::veracrypt::VeraCryptHash::Ripemd160,
    crate::veracrypt::VeraCryptHash::Whirlpool,
    crate::veracrypt::VeraCryptHash::Blake2s,
    crate::veracrypt::VeraCryptHash::Streebog256,
    crate::veracrypt::VeraCryptHash::Streebog512,
];
/// Most passwords one unlock run tries.
pub const MAX_UNLOCK_PASSWORDS: usize = 64;
/// Most nodes one processor chain holds.
pub const MAX_PROCESSOR_NODES: usize = 32;
/// Operations offered by the processor dialog, by name.
pub const PROCESSOR_PRESETS: [&str; 16] = [
    "Base64 decode",
    "Base64 encode",
    "Hex decode",
    "Hex encode",
    "URL decode",
    "XOR",
    "Rotate left",
    "Add",
    "Reverse",
    "Inflate",
    "Gunzip",
    "Zlib",
    "ROT13",
    "Upper case",
    "Lower case",
    "Entropy",
];
/// Most digram rows the histogram dialog shows.
pub const MAX_DIGRAM_ROWS: usize = 32;
/// Entropy blocks the histogram dialog profiles.
pub const MAX_ENTROPY_BLOCKS: usize = 256;
/// Width of the entropy sparkline in characters.
pub const SPARKLINE_WIDTH: usize = 64;

/// Which column of the hex grid receives typed input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EditColumn {
    #[default]
    Hex,
    Ascii,
}

/// Display options shared by all tabs.
#[derive(Clone, Debug)]
pub struct ViewSettings {
    pub bytes_per_row: usize,
    pub group_size: usize,
    /// Encoding of the ASCII column and of text copied from it.
    pub charset: TextEncoding,
    pub uppercase: bool,
    pub show_ascii: bool,
    /// Show each group of bytes in reverse order (little-endian reading).
    pub reverse_groups: bool,
}

impl Default for ViewSettings {
    fn default() -> Self {
        Self {
            bytes_per_row: 16,
            group_size: 1,
            charset: TextEncoding::Utf8,
            uppercase: true,
            show_ascii: true,
            reverse_groups: false,
        }
    }
}

/// One open document with its cursor, selection and view state.
pub struct Tab {
    pub doc: Document,
    pub cursor: usize,
    /// Start of the selection; `None` when only the cursor is active.
    pub anchor: Option<usize>,
    pub bookmarks: Bookmarks,
    pub scroll_to_cursor: bool,
    /// The source cannot be written, so read-only mode cannot be lifted.
    pub write_locked: bool,
    /// The bookmarks as last written to or read from disk.
    stored_bookmarks: Bookmarks,
    /// First row shown of a document too large for the scroll area.
    pub top_row: usize,
    /// Mouse wheel movement not yet amounting to a row.
    pub wheel_rows: f32,
    pub column: EditColumn,
    pub insert_mode: bool,
    /// High nibble typed but not yet completed, for nibble editing.
    pub pending_nibble: Option<u8>,
    pub dragging: bool,
    /// Matches of the last search, for highlighting.
    pub search_hits: Vec<Range<usize>>,
    /// Positions visited by explicit jumps, and the current entry.
    pub jump_history: Vec<usize>,
    pub jump_index: usize,
    /// Load address of the first byte, from an imported record file.
    pub record_base: u32,
    /// Logical and physical sector size, when the tab was opened from a
    /// block device.
    pub sector_sizes: Option<(u32, u32)>,
    /// Length of a fully read regular disk-image file opened as a device;
    /// `Some` only for that case. Such a tab can be marked writable
    /// explicitly and then saves only sector-aligned, length-preserving
    /// edits.
    pub disk_image_len: Option<usize>,
}

impl Tab {
    pub fn new(doc: Document) -> Self {
        Self {
            doc,
            cursor: 0,
            anchor: None,
            bookmarks: Bookmarks::new(),
            scroll_to_cursor: true,
            write_locked: false,
            stored_bookmarks: Bookmarks::new(),
            top_row: 0,
            wheel_rows: 0.0,
            column: EditColumn::Hex,
            insert_mode: false,
            pending_nibble: None,
            dragging: false,
            search_hits: Vec::new(),
            jump_history: Vec::new(),
            jump_index: 0,
            record_base: 0,
            sector_sizes: None,
            disk_image_len: None,
        }
    }

    /// Whether saving this tab to its own path may proceed: for a
    /// disk-image file, only when every edit since the last save starts
    /// and ends on a sector boundary and the length is unchanged.
    pub fn disk_image_edits_allowed(&self) -> bool {
        let Some(original_len) = self.disk_image_len else {
            return true;
        };
        if self.doc.len() != original_len {
            return false;
        }
        let sector = self
            .sector_sizes
            .map(|(logical, _)| logical as usize)
            .filter(|&size| size > 0)
            .unwrap_or(crate::disk::DEFAULT_SECTOR_SIZE as usize);
        self.doc.modified_ranges().iter().all(|range| {
            range.start % sector == 0 && range.end.saturating_sub(range.start) % sector == 0
        })
    }

    pub fn title(&self) -> String {
        let name = self.doc.file_name();
        if self.doc.is_dirty() {
            format!("● {name}")
        } else {
            name
        }
    }

    pub fn selection(&self) -> Selection {
        Selection {
            anchor: self.anchor.unwrap_or(self.cursor),
            cursor: self.cursor,
        }
    }

    pub fn has_selection(&self) -> bool {
        // A find hit can be a single byte (anchor == cursor), so presence of
        // an anchor is what matters, not whether it differs from the cursor.
        self.anchor.is_some()
    }

    /// Whether `index` is inside one of the stored search hits. Hits are
    /// sorted and non-overlapping, so this is a binary search.
    pub fn is_search_hit(&self, index: usize) -> bool {
        let pos = self.search_hits.partition_point(|hit| hit.end <= index);
        self.search_hits
            .get(pos)
            .is_some_and(|hit| hit.contains(&index))
    }

    /// Store matches for highlighting, bounded so a pathological pattern
    /// cannot exhaust memory. Matches of different terms that overlap become
    /// one highlighted range.
    pub fn set_search_hits(&mut self, mut hits: Vec<Range<usize>>) {
        hits.truncate(MAX_SEARCH_HITS);
        hits.sort_by_key(|hit| hit.start);
        hits.dedup_by(|next, kept| {
            let overlaps = next.start < kept.end;
            if overlaps {
                kept.end = kept.end.max(next.end);
            }
            overlaps
        });
        self.search_hits = hits;
    }

    /// The selected bytes, or the byte under the cursor.
    pub fn selection_span(&self) -> Range<usize> {
        if self.doc.is_empty() {
            return 0..0;
        }
        self.selection().span()
    }

    /// The selected bytes. A paged document is materialised for this; use
    /// [`selection_content`](Self::selection_content) where it may be large.
    pub fn selection_bytes(&self) -> &[u8] {
        let span = self.selection_span();
        &self.doc.bytes()[span]
    }

    /// The selected bytes, read from the file when the document is paged.
    pub fn selection_content(&self, max: usize) -> Result<Cow<'_, [u8]>, String> {
        content(&self.doc, self.selection_span(), max)
    }

    pub fn clamp_cursor(&mut self) {
        let max = self.doc.len().saturating_sub(1);
        self.cursor = self.cursor.min(max);
        if let Some(anchor) = &mut self.anchor {
            *anchor = (*anchor).min(max);
        }
        self.bookmarks.retain_within(self.doc.len());
    }

    pub fn set_cursor(&mut self, pos: usize, extend: bool) {
        if extend {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = pos;
        self.clamp_cursor();
        self.pending_nibble = None;
        self.scroll_to_cursor = true;
    }

    /// Move by bytes and rows, keeping the cursor inside the document.
    pub fn move_cursor(&mut self, dx: isize, dy: isize, bytes_per_row: usize, extend: bool) {
        let max = self.doc.len().saturating_sub(1) as isize;
        let target = self.cursor as isize + dx + dy * bytes_per_row as isize;
        self.set_cursor(target.clamp(0, max) as usize, extend);
    }

    pub fn set_cursor_absolute(&mut self, pos: usize, extend: bool) {
        let max = self.doc.len().saturating_sub(1);
        self.set_cursor(pos.min(max), extend);
    }

    /// Add `destination` to the jump history, after making sure the current
    /// position is the current entry.
    pub fn record_jump(&mut self, destination: usize) {
        if self.jump_history.is_empty() {
            self.jump_history.push(self.cursor);
            self.jump_index = 0;
        } else if self.jump_history[self.jump_index] != self.cursor {
            self.jump_history.truncate(self.jump_index + 1);
            self.jump_history.push(self.cursor);
            self.jump_index = self.jump_history.len() - 1;
        }
        self.jump_history.truncate(self.jump_index + 1);
        self.jump_history.push(destination);
        if self.jump_history.len() > 64 {
            self.jump_history.remove(0);
        }
        self.jump_index = self.jump_history.len() - 1;
    }

    pub fn jump_back(&mut self) -> Option<usize> {
        if self.jump_index == 0 {
            return None;
        }
        self.jump_index -= 1;
        Some(self.jump_history[self.jump_index])
    }

    pub fn jump_forward(&mut self) -> Option<usize> {
        if self.jump_index + 1 >= self.jump_history.len() {
            return None;
        }
        self.jump_index += 1;
        Some(self.jump_history[self.jump_index])
    }

    pub fn select_all(&mut self) {
        if self.doc.is_empty() {
            return;
        }
        self.anchor = Some(0);
        self.cursor = self.doc.len() - 1;
        self.pending_nibble = None;
        self.scroll_to_cursor = true;
    }

    pub fn clear_selection(&mut self) {
        self.anchor = None;
        self.pending_nibble = None;
    }

    /// Replace the selection (or the byte at the cursor) with `bytes`,
    /// honouring insert mode.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.doc.is_read_only() {
            return;
        }
        if self.doc.is_empty() {
            self.doc.insert(0, bytes);
            self.cursor = 0;
            self.anchor = None;
            self.pending_nibble = None;
            self.scroll_to_cursor = true;
            return;
        }
        if self.has_selection() {
            let span = self.selection_span();
            self.doc.replace(span.clone(), bytes);
            self.cursor = span.start;
            self.anchor = None;
        } else if self.insert_mode {
            self.doc.insert(self.cursor, bytes);
            self.cursor += bytes.len();
        } else {
            self.doc.overwrite(self.cursor, bytes);
            self.cursor += bytes.len();
        }
        self.pending_nibble = None;
        self.search_hits.clear();
        self.clamp_cursor();
    }

    /// WinHex-style nibble editing: the first hex digit changes the high
    /// nibble, the second the low nibble and advances.
    pub fn type_hex_digit(&mut self, digit: u8) {
        if self.doc.is_read_only() {
            return;
        }
        if self.has_selection() {
            let span = self.selection_span();
            self.doc.delete(span.clone());
            self.cursor = span.start;
            self.anchor = None;
            self.pending_nibble = None;
            self.search_hits.clear();
            self.clamp_cursor();
            self.scroll_to_cursor = true;
        }
        let current = self.doc.get(self.cursor).unwrap_or(0);
        let value = match self.pending_nibble {
            Some(high) => (high << 4) | digit,
            None => (digit << 4) | (current & 0x0F),
        };
        if self.insert_mode && self.pending_nibble.is_none() {
            self.doc.insert(self.cursor, &[value]);
        } else {
            self.doc.overwrite(self.cursor, &[value]);
        }
        if self.pending_nibble.is_some() {
            self.pending_nibble = None;
            if self.cursor + 1 < self.doc.len() {
                self.cursor += 1;
            }
            self.scroll_to_cursor = true;
        } else {
            self.pending_nibble = Some(digit);
        }
        self.search_hits.clear();
    }

    /// Write `text` in `charset`. Nothing is written when the character set
    /// lacks one of its characters.
    pub fn type_text(&mut self, text: &str, charset: TextEncoding) -> Result<(), ParseError> {
        let bytes = charset.try_encode(text)?;
        self.write_bytes(&bytes);
        Ok(())
    }

    pub fn delete_selection(&mut self) {
        if self.doc.is_empty() || self.doc.is_read_only() {
            self.anchor = None;
            self.pending_nibble = None;
            return;
        }
        let span = self.selection_span();
        self.doc.delete(span.clone());
        self.anchor = None;
        self.cursor = span.start;
        self.pending_nibble = None;
        self.search_hits.clear();
        self.clamp_cursor();
        self.scroll_to_cursor = true;
    }

    /// Delete the byte before the cursor (Backspace when there is no
    /// selection).
    pub fn backspace(&mut self) {
        if self.has_selection() {
            self.delete_selection();
            return;
        }
        if self.cursor == 0 || self.doc.is_empty() || self.doc.is_read_only() {
            self.pending_nibble = None;
            return;
        }
        if self.doc.delete(self.cursor - 1..self.cursor) {
            self.cursor -= 1;
        }
        self.pending_nibble = None;
        self.search_hits.clear();
        self.clamp_cursor();
    }

    pub fn undo(&mut self) {
        if let Some(range) = self.doc.undo() {
            self.cursor = range.start;
            self.anchor = None;
            self.pending_nibble = None;
            self.search_hits.clear();
            self.clamp_cursor();
            self.scroll_to_cursor = true;
        }
    }

    pub fn redo(&mut self) {
        if let Some(range) = self.doc.redo() {
            self.cursor = range.start;
            self.anchor = None;
            self.pending_nibble = None;
            self.search_hits.clear();
            self.clamp_cursor();
            self.scroll_to_cursor = true;
        }
    }

    /// Copy the selection to the clipboard as spaced hex.
    pub fn copy_hex(&mut self) -> Result<(), String> {
        let data = self.selection_content(WHOLE_FILE_MAX_BYTES)?;
        let text = encoding::format_hex(&data, true, " ");
        set_clipboard(&text)
    }

    pub fn copy_text(&mut self, charset: TextEncoding) -> Result<(), String> {
        let text = charset.decode(&self.selection_content(WHOLE_FILE_MAX_BYTES)?);
        set_clipboard(&text)
    }

    /// Cut the selection after copying it as hex.
    pub fn cut(&mut self) -> Result<(), String> {
        self.copy_hex()?;
        self.delete_selection();
        Ok(())
    }
}

pub fn set_clipboard(text: &str) -> Result<(), String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| format!("clipboard: {e}"))?;
    clipboard
        .set_text(text)
        .map_err(|e| format!("clipboard: {e}"))
}

fn paste_text() -> Result<String, String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| format!("clipboard: {e}"))?;
    clipboard.get_text().map_err(|e| format!("clipboard: {e}"))
}

/// Search mode in the find dialog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FindMode {
    #[default]
    Hex,
    Text,
    /// Full regular-expression search (see [`crate::regex`]).
    Regex,
    /// An integer or floating-point value as it is stored.
    Number,
}

#[derive(Clone, Debug)]
pub struct FindState {
    pub input: String,
    pub replacement: String,
    pub mode: FindMode,
    pub encoding: TextEncoding,
    pub case_insensitive: bool,
    pub number_type: search::NumberType,
    pub big_endian: bool,
    /// Each line of the input is a term of its own, all searched at once.
    pub multi_term: bool,
    /// Also search inside the decoded members of containers.
    pub logical: bool,
    pub backward: bool,
    pub wrap: bool,
    pub message: String,
}

impl Default for FindState {
    fn default() -> Self {
        Self {
            input: String::new(),
            replacement: String::new(),
            mode: FindMode::Hex,
            encoding: TextEncoding::Utf8,
            case_insensitive: false,
            number_type: search::NumberType::default(),
            big_endian: false,
            multi_term: false,
            logical: false,
            backward: false,
            wrap: true,
            message: String::new(),
        }
    }
}

impl FindState {
    pub fn pattern(&self) -> Result<Pattern, String> {
        if self.multi_term {
            return Err("this works with one term; untick \"one term per line\"".into());
        }
        match self.mode {
            FindMode::Hex => Pattern::from_hex(&self.input).map_err(|e| e.to_string()),
            FindMode::Text => {
                if self.input.is_empty() {
                    return Err("the pattern is empty".into());
                }
                self.encoding
                    .try_encode(&self.input)
                    .map_err(|error| error.to_string())?;
                Ok(Pattern::from_text(
                    self.input.clone(),
                    self.encoding,
                    self.case_insensitive,
                ))
            }
            FindMode::Regex => Err("regex searches use the regex path".into()),
            FindMode::Number => {
                let bytes = self.number_type.encode(&self.input, self.big_endian)?;
                Pattern::from_bytes(&bytes).map_err(|error| error.to_string())
            }
        }
    }

    /// The patterns searched for: one, or one per non-blank line.
    pub fn patterns(&self) -> Result<Vec<Pattern>, String> {
        if !self.multi_term {
            return Ok(vec![self.pattern()?]);
        }
        let patterns = self
            .input
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                Self {
                    input: line.to_string(),
                    multi_term: false,
                    ..self.clone()
                }
                .pattern()
                .map_err(|error| format!("{line}: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if patterns.is_empty() {
            return Err("the pattern is empty".into());
        }
        Ok(patterns)
    }

    pub fn replacement_bytes(&self) -> Result<Vec<u8>, String> {
        if self.replacement.is_empty() {
            return Ok(Vec::new());
        }
        match self.mode {
            FindMode::Hex => encoding::parse_hex(&self.replacement).map_err(|e| e.to_string()),
            FindMode::Text => self
                .encoding
                .try_encode(&self.replacement)
                .map_err(|error| error.to_string()),
            FindMode::Regex => Ok(self.replacement.as_bytes().to_vec()),
            FindMode::Number => self.number_type.encode(&self.replacement, self.big_endian),
        }
    }
}

/// Dialog visibility flags.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dialogs {
    pub find: bool,
    pub goto: bool,
    pub fill: bool,
    pub new_file: bool,
    pub checksums: bool,
    pub template: bool,
    pub winhex_script: bool,
    pub compare: bool,
    pub print: bool,
    pub conversions: bool,
    pub bookmarks: bool,
    pub inspector: bool,
    pub about: bool,
    pub shortcuts: bool,
    pub getting_started: bool,
    pub manual: bool,
    pub forensics: bool,
    pub analyze: bool,
    pub filesystem: bool,
    pub parser_tree: bool,
    pub indexed_search: bool,
    pub file_analysis: bool,
    pub case: bool,
    pub case_tree: bool,
    pub gallery: bool,
    pub case_report: bool,
    pub modify: bool,
    pub select_block: bool,
    pub description: bool,
    pub disassembly: bool,
    pub convert_image: bool,
    pub portable: bool,
    pub ocr: bool,
    pub video_frames: bool,
    pub remote: bool,
    pub memory: bool,
    pub log_viewer: bool,
    pub volume_journals: bool,
    pub unlock: bool,
    pub block: bool,
    pub histogram: bool,
    pub processor: bool,
    pub recovery: bool,
    pub sqlite_explorer: bool,
    pub workflow: bool,
    pub ingest: bool,
}

/// What a checksum is computed over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    WholeFile,
    Selection,
}

/// `range` of `doc`, clamped: borrowed from a document in memory, read from
/// the file of a paged one, which refuses more than `max` bytes. A `max` of
/// zero means no limit.
pub fn content(doc: &Document, range: Range<usize>, max: usize) -> Result<Cow<'_, [u8]>, String> {
    let start = range.start.min(doc.len());
    let end = range.end.min(doc.len()).max(start);
    if !doc.is_paged() {
        return Ok(Cow::Borrowed(&doc.bytes()[start..end]));
    }
    if max > 0 && end - start > max {
        return Err(format!(
            "{} bytes is more than the whole-file limit of {max} bytes \
             (`whole_file_limit` in the preferences)",
            end - start
        ));
    }
    doc.read_range(start..end)
        .map(Cow::Owned)
        .map_err(|error| format!("Cannot read the file: {error}"))
}

/// The operations of the "Modify data" window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ModifyKind {
    #[default]
    Add,
    Invert,
    Xor,
    Or,
    And,
    Rotate,
    ShiftBits,
    ReverseOrder,
}

impl ModifyKind {
    pub const ALL: [ModifyKind; 8] = [
        ModifyKind::Add,
        ModifyKind::Invert,
        ModifyKind::Xor,
        ModifyKind::Or,
        ModifyKind::And,
        ModifyKind::Rotate,
        ModifyKind::ShiftBits,
        ModifyKind::ReverseOrder,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ModifyKind::Add => "Add",
            ModifyKind::Invert => "Invert bits",
            ModifyKind::Xor => "XOR",
            ModifyKind::Or => "OR",
            ModifyKind::And => "AND",
            ModifyKind::Rotate => "Rotate left (1st byte by 1 bit, 2nd by 2, …)",
            ModifyKind::ShiftBits => "Shift bits",
            ModifyKind::ReverseOrder => "Reverse byte order",
        }
    }

    /// What the input field holds, `None` when the operation takes nothing.
    pub fn input_hint(self) -> Option<&'static str> {
        match self {
            ModifyKind::Add => Some("number, e.g. 1, -1 or 0x10"),
            ModifyKind::Xor | ModifyKind::Or | ModifyKind::And => Some("hex bytes, e.g. FF"),
            ModifyKind::ShiftBits => Some("bits: positive left, negative right"),
            ModifyKind::ReverseOrder => Some("group size: 2, 4 or 8"),
            ModifyKind::Invert | ModifyKind::Rotate => None,
        }
    }
}

/// Text forms a block can be copied in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyFormat {
    Grep,
    CSource,
    EditorDisplay,
}

/// A decimal or `0x` number with an optional sign.
fn parse_signed(text: &str) -> Option<i64> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let value = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => i64::from_str_radix(hex, 16).ok()?,
        None => digits.parse().ok()?,
    };
    Some(if negative { -value } else { value })
}

/// Every match of a pattern of fixed length, as far as the hit list goes.
fn all_hits(doc: &Document, patterns: &[Pattern]) -> std::io::Result<Vec<Range<usize>>> {
    let mut hits = Vec::new();
    for pattern in patterns {
        hits.extend(search::find_all_windowed(
            doc.len(),
            search::SEARCH_WINDOW_BYTES,
            |range| doc.read_range(range),
            pattern,
            MAX_SEARCH_HITS,
        )?);
    }
    hits.sort_by_key(|hit| hit.start);
    Ok(hits)
}

/// The match of any pattern that comes first from `from` in the direction of
/// the search, wrapped matches last.
fn nearest_hit(
    doc: &Document,
    patterns: &[Pattern],
    from: usize,
    options: SearchOptions,
) -> std::io::Result<Option<Range<usize>>> {
    let mut nearest: Option<Range<usize>> = None;
    for pattern in patterns {
        let Some(hit) = search::find_windowed(
            doc.len(),
            search::SEARCH_WINDOW_BYTES,
            |range| doc.read_range(range),
            pattern,
            from,
            options,
        )?
        else {
            continue;
        };
        let rank = |hit: &Range<usize>| {
            if options.backward {
                (hit.start > from, usize::MAX - hit.start)
            } else {
                (hit.start < from, hit.start)
            }
        };
        if nearest.as_ref().is_none_or(|best| rank(&hit) < rank(best)) {
            nearest = Some(hit);
        }
    }
    Ok(nearest)
}

/// Where a conversion tool reads its input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConversionMode {
    #[default]
    Encode,
    Decode,
}

/// Theme-aware colours for status labels and messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiColors {
    pub warning: egui::Color32,
    pub error: egui::Color32,
    pub success: egui::Color32,
}

/// egui's light visuals with darker warning, error and link colours: the
/// stock orange, red and blue are below 4.5:1 on the light background.
pub fn light_visuals() -> egui::Visuals {
    egui::Visuals {
        warn_fg_color: egui::Color32::from_rgb(150, 80, 0),
        error_fg_color: egui::Color32::from_rgb(190, 0, 0),
        hyperlink_color: egui::Color32::from_rgb(0, 95, 180),
        ..egui::Visuals::light()
    }
}

/// Colours that stay readable on both the light and the dark background.
///
/// Warning and error come from the active visuals; egui has no semantic
/// success colour, so the green is picked for the theme's background.
pub fn ui_colors(visuals: &egui::Visuals) -> UiColors {
    UiColors {
        warning: visuals.warn_fg_color,
        error: visuals.error_fg_color,
        success: if visuals.dark_mode {
            egui::Color32::from_rgb(120, 210, 130)
        } else {
            egui::Color32::from_rgb(20, 115, 45)
        },
    }
}

/// Live progress of a background task, shared between its worker and the UI.
#[derive(Clone, Debug, Default)]
pub struct TaskProgress {
    fraction: std::sync::Arc<std::sync::Mutex<Option<f32>>>,
}

impl TaskProgress {
    /// Fresh progress with no measurable fraction yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a completion fraction in `[0, 1]`. Non-finite values become 0.
    pub fn set_fraction(&self, fraction: f32) {
        let fraction = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if let Ok(mut value) = self.fraction.lock() {
            *value = Some(fraction);
        }
    }

    /// Last recorded fraction, or `None` while the task reports no measure.
    pub fn fraction(&self) -> Option<f32> {
        self.fraction.lock().ok().and_then(|value| *value)
    }
}

/// What a cancellable background task reports progress through and watches
/// for cancellation.
#[derive(Clone, Debug)]
pub struct TaskControl {
    progress: TaskProgress,
    cancel: crate::forensics::CancelToken,
}

impl TaskControl {
    /// Record a completion fraction in `[0, 1]`.
    pub fn set_fraction(&self, fraction: f32) {
        self.progress.set_fraction(fraction);
    }

    /// Last recorded fraction, if the work reported one.
    pub fn fraction(&self) -> Option<f32> {
        self.progress.fraction()
    }

    /// The cancellation token to hand to the work.
    pub fn cancel_token(&self) -> &crate::forensics::CancelToken {
        &self.cancel
    }

    /// Whether the user asked to stop.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

/// A long-running operation the UI polls once per frame.
struct BackgroundJob<T> {
    receiver: std::sync::mpsc::Receiver<Result<T, String>>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Cancellation token of a cancellable task; `None` for the indexed search,
    /// which uses its own flag.
    token: Option<crate::forensics::CancelToken>,
    /// Live progress of a task started through the background task runner.
    progress: Option<TaskProgress>,
    label: String,
}

/// How a finished background task puts its result into the application.
type Completion = Box<dyn FnOnce(&mut HexCraftApp) + Send>;

/// One volume's parsed journals and where it sits in the image, for the
/// volume journal viewer.
#[derive(Clone, Debug)]
pub struct LoadedVolumeJournals {
    /// Partition slot when the volume was found in a partition table.
    pub partition: Option<usize>,
    /// Byte offset of the volume in the image.
    pub offset: usize,
    /// Length of the volume in bytes.
    pub length: usize,
    /// The parsed journals of the volume.
    pub journals: crate::filesystem::VolumeJournals,
    /// The volume bytes, retained only when a $LogFile was parsed so redo
    /// or undo can be applied to a file read from this volume; empty
    /// otherwise.
    pub bytes: Vec<u8>,
}

/// A $LogFile activity row's file, for applying redo to it: the volume
/// index in [`HexCraftApp::journal_volumes`], its MFT record, and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalRedoTarget {
    pub volume: usize,
    pub mft: u64,
    pub name: String,
}

/// A finished indexed search: its rows and how much of the document was read.
struct IndexedSearchOutcome {
    hits: Vec<IndexedHit>,
    used: usize,
    total: usize,
}

/// The editor application.
pub struct HexCraftApp {
    pub tabs: Vec<Tab>,
    pub active: usize,
    pub settings: ViewSettings,
    pub dialogs: Dialogs,
    pub find: FindState,
    pub goto_input: String,
    /// The long operation running off the UI thread.
    task: Option<BackgroundJob<Completion>>,
    /// The content [`Self::forensics_carved`] was found in.
    carved_from: Option<Document>,
    /// What "Describe file" found in the active document.
    pub description: Option<crate::report::Description>,
    /// Where each file's bookmarks are kept; `None` keeps them in memory only.
    pub bookmarks_dir: Option<PathBuf>,
    /// Files above this size are opened paged.
    pub paged_file_bytes: u64,
    /// Most a tool loads from a paged document.
    pub whole_file_max: usize,
    /// Byte budget and caps of the indexed search.
    pub index_budget: IndexBudget,
    pub fill_input: String,
    pub modify_kind: ModifyKind,
    pub modify_input: String,
    /// Element size of an addition, in bytes.
    pub modify_width: usize,
    pub modify_signed: bool,
    /// Keep the range limit on overflow instead of dropping the carry.
    pub modify_saturate: bool,
    pub select_start: String,
    pub select_end: String,
    pub new_size: String,
    pub new_fill: String,
    pub checksum_scope: Scope,
    pub checksum_results: Vec<(checksums::Algorithm, String)>,
    /// TLSH of the last hashed content, when it has one.
    pub tlsh_result: Option<String>,
    pub template_source: String,
    pub template_builtin: usize,
    pub template_result: Option<Evaluation>,
    pub template_error: Option<String>,
    pub compare_path: String,
    pub comparison: Option<Comparison>,
    pub compare_name: String,
    pub conversion_input: String,
    pub conversion_mode: ConversionMode,
    pub bookmark_name: String,
    pub recent: Vec<PathBuf>,
    pub status: String,
    pub pending_close: Option<usize>,
    pub pending_quit: bool,
    pub allowed_close: bool,
    /// Dark, light, or follow the operating system.
    pub theme: egui::ThemePreference,
    /// The desktop's setting where winit reports none, for "follow the system".
    pub system_theme: Option<egui::Theme>,
    /// Preferences were written for this run already.
    preferences_saved: bool,
    // Forensics dialog state.
    pub forensics_source: String,
    pub forensics_image: String,
    pub forensics_max: String,
    pub forensics_report: Option<crate::forensics::AcquisitionReport>,
    pub forensics_carved: Vec<crate::forensics::CarvedFile>,
    pub forensics_notes: String,
    /// Index into [`ACQUIRE_MODES`].
    pub acquire_mode: usize,
    /// Index into [`CONVERTIBLE_IMAGE_FORMATS`] for the raw output.
    pub acquire_format: usize,
    pub acquire_offset: String,
    pub acquire_length: String,
    // Analyze-image dialog state.
    pub analysis_path: String,
    pub analysis_sector: String,
    pub analysis_carve: bool,
    pub analysis_result: Option<crate::analysis::ImageAnalysis>,
    /// File type and steganography findings for the active document.
    pub file_analysis_result: Option<(crate::filetype::FileType, Vec<crate::stegano::Finding>)>,
    // WinHex .tpl template dialog.
    pub template_winhex: bool,
    pub template_winhex_source: String,
    pub template_winhex_result: Option<crate::winhex_template::Evaluation>,
    pub template_winhex_error: Option<String>,
    // WinHex script runner dialog.
    pub winhex_script_path: String,
    pub winhex_script_source: String,
    pub winhex_script_result: Option<crate::winhex_template::ScriptRun>,
    pub winhex_script_error: Option<String>,
    // Filesystem browser dialog.
    pub fs_path: String,
    pub fs_start: String,
    pub fs_length: String,
    pub fs_sector: String,
    pub fs_volume: Option<crate::filesystem::VolumeInfo>,
    /// The filesystems found, for the header line.
    pub fs_kinds: String,
    pub fs_entries: Vec<crate::volume::Item>,
    /// Where each of `fs_entries` lives: its volume and its index there.
    pub(crate) fs_sources: Vec<(crate::volume::VolumeRange, usize)>,
    /// Family and entries when ZFS, F2FS or Minix read the image instead of
    /// the unified volume reader.
    pub fs_other_family: Option<String>,
    pub fs_other_entries: Vec<VolumeRow>,
    pub fs_error: Option<String>,
    pub fs_selected: Option<usize>,
    pub fs_preview: Option<Vec<u8>>,
    /// Shadow-copy choices found in the loaded image (0 = live volume).
    pub fs_shadow_labels: Vec<String>,
    /// Selected shadow copy: 0 = live volume, otherwise copy index + 1.
    pub fs_shadow_index: usize,
    /// Open the selected copy's diff chain instead of the single copy.
    pub fs_shadow_chain: bool,
    pub(crate) fs_cache: Option<std::sync::Arc<Vec<u8>>>,
    // Parser tree dialog state.
    pub parser_tree_nodes: Vec<ParserTreeNode>,
    pub parser_tree_error: Option<String>,
    // Indexed search dialog state.
    pub indexed_query: String,
    pub indexed_hits: Vec<IndexedHit>,
    pub indexed_message: String,
    /// Filters applied to the hit list.
    pub hit_filter: HitFilter,
    /// Query typed into the user manual's search box.
    pub manual_query: String,
    indexed_job: Option<BackgroundJob<IndexedSearchOutcome>>,
    /// Live progress of the running indexed search, shared with its worker.
    indexed_progress: Option<std::sync::Arc<IndexProgress>>,
    /// How many bytes of a raw device or pseudo file are read when opening.
    pub device_limit: u64,
    // Case & timeline dialog state.
    pub case_path: String,
    pub case: Option<Case>,
    /// Selected evidence id, for tagging and noting.
    pub case_selected: Option<String>,
    /// Selected row of the case tree panel.
    pub case_tree_selected: Option<String>,
    pub case_tag: String,
    pub case_note: String,
    pub event_time: String,
    pub event_source: String,
    pub event_kind: CaseEventKind,
    pub event_subject: String,
    pub event_detail: String,
    pub timeline_source_filter: String,
    pub timeline_kind_filter: String,
    pub timeline_from: String,
    pub timeline_to: String,
    // Gallery dialog state.
    pub gallery_items: Vec<GalleryItem>,
    /// Index into `gallery_items` of the selected thumbnail.
    pub gallery_selected: Option<usize>,
    /// Offset typed into the gallery's jump field.
    pub gallery_jump: String,
    // Disassembly panel.
    pub disasm_arch: usize,
    pub disasm_count: usize,
    // Image conversion dialog.
    pub convert_source: String,
    pub convert_target: String,
    pub convert_format: usize,
    pub convert_message: String,
    // Portable case export dialog.
    pub portable_directory: String,
    pub portable_message: String,
    // C-like template mode.
    pub template_c_mode: bool,
    pub template_c_result: Option<crate::template::CTemplateResult>,
    pub template_c_error: Option<String>,
    // OCR dialog.
    pub ocr_language: String,
    pub ocr_psm: usize,
    pub ocr_format: usize,
    pub ocr_result: Option<crate::ocr::OcrResult>,
    pub ocr_message: String,
    // Video frame dialog.
    pub video_path: String,
    pub video_time: String,
    pub video_count: u32,
    pub video_directory: String,
    pub video_frames: Vec<VideoFrameRow>,
    pub video_faces: Vec<(usize, Vec<crate::media::FaceBox>)>,
    pub video_message: String,
    // Logical search hit list.
    pub logical_hits: Vec<LogicalRow>,
    pub logical_message: String,
    pub logical_depth: String,
    // Remote (NBD) device dialog.
    pub remote_host: String,
    pub remote_port: String,
    pub remote_export: String,
    pub remote_exports: Vec<String>,
    pub remote_message: String,
    // Memory panel.
    pub memory_path: String,
    pub memory_message: String,
    pub memory_processes: Vec<MemoryRow>,
    pub memory_modules: Vec<MemoryRow>,
    // Log viewer.
    pub log_kind: usize,
    pub log_path: String,
    pub log_message: String,
    pub log_rows: Vec<LogRow>,
    // Volume journal viewer (NTFS $LogFile/$UsnJrnl and ext jbd2).
    pub journal_path: String,
    pub journal_start: String,
    pub journal_length: String,
    pub journal_sector: String,
    pub journal_source: usize,
    pub journal_volume_message: String,
    pub journal_volume_rows: Vec<LogRow>,
    /// Redo target per `journal_volume_rows` row, `None` for rows that do
    /// not name a $LogFile file.
    pub journal_volume_redo: Vec<Option<JournalRedoTarget>>,
    /// Loaded volumes kept so the source filter can be changed without
    /// reading the image again.
    pub journal_volumes: Vec<LoadedVolumeJournals>,
    // Unlock dialog.
    pub unlock_scheme: usize,
    pub unlock_password: String,
    pub unlock_password_list: String,
    pub unlock_pim: String,
    pub unlock_hash: usize,
    pub unlock_cascade: usize,
    pub unlock_message: String,
    // Block panel.
    pub block_mode: bool,
    pub block_start: String,
    pub block_end: String,
    pub block_columns: String,
    pub block_pattern: String,
    pub block_message: String,
    // Byte histogram dialog.
    pub histogram_selection: bool,
    pub histogram: Option<crate::analysis::ByteHistogram>,
    pub histogram_digrams: Vec<(String, u64)>,
    pub histogram_entropy: String,
    pub histogram_classes: Option<crate::analysis::ByteClasses>,
    pub histogram_message: String,
    // Data processor dialog.
    pub processor_chain: Vec<crate::transform::Operation>,
    pub processor_preset: usize,
    pub processor_parameter: u8,
    pub processor_graph_text: String,
    pub processor_preview: Option<Vec<u8>>,
    pub processor_message: String,
    // Print dialog.
    pub print_job_name: String,
    pub print_pdf: Option<Vec<u8>>,
    pub print_printers: Vec<String>,
    pub print_default: Option<String>,
    pub print_selected: Option<String>,
    pub print_message: String,
    pub print_error: Option<String>,
    // Deleted-file recovery dialog.
    pub recover_path: String,
    pub recover_sector: String,
    pub recover_name: String,
    pub recover_extension: String,
    pub recover_min_size: String,
    pub recover_max_size: String,
    pub recover_deleted_only: bool,
    /// Show the deleted entries as a directory tree instead of the flat grid.
    pub recover_tree_view: bool,
    pub recover_entries: Vec<RecoveryRow>,
    /// Volume items parallel to `recover_entries`, built when the image was
    /// loaded so the tree keeps each entry's directory flag.
    pub recover_items: Vec<crate::volume::Item>,
    pub recover_fs: Vec<crate::filesystem::FsEntry>,
    pub recover_ntfs: Vec<crate::ntfs::DeletedEntry>,
    pub recover_selected: Option<usize>,
    pub recover_preview: Option<Vec<u8>>,
    pub recover_directory: String,
    pub recover_message: String,
    pub(crate) recover_cache: Option<Vec<u8>>,
    pub(crate) recover_volumes: Vec<crate::volume::VolumeRange>,
    // SQLite Explorer dialog (read-only).
    pub sqlite_path: String,
    pub sqlite_message: String,
    pub sqlite_tables: Vec<crate::sqlite::Table>,
    pub sqlite_selected: Option<String>,
    pub sqlite_rows: Vec<Vec<crate::sqlite::Value>>,
    pub sqlite_page_count: u32,
    pub sqlite_properties: Option<crate::sqlite::DatabaseProperties>,
    pub(crate) sqlite_cache: Option<Vec<u8>>,
    /// Forensics tab: the last b-tree map built for the opened database.
    pub sqlite_forensics_map: Option<crate::sqlite::BtreeMap>,
    /// Forensics tab: page whose cells are shown, when one is selected.
    pub sqlite_forensics_selected_page: Option<u32>,
    /// Forensics tab status line (map counts, or why none was built).
    pub sqlite_forensics_message: String,
    /// Visual query builder (Designer tab) model and its generated SQL.
    pub sqlite_designer: crate::sqlite::DesignerQuery,
    pub sqlite_designer_sql: String,
    /// LIMIT text field of the Designer panel; empty means no limit.
    pub sqlite_designer_limit: String,
    /// Bounded preview of the last executed Designer query: result column
    /// names, rows and whether the executor truncated them.
    pub sqlite_designer_result_columns: Vec<String>,
    pub sqlite_designer_result_rows: Vec<Vec<crate::sqlite::Value>>,
    pub sqlite_designer_truncated: bool,
    /// Outcome line of the last Designer execution (error or truncation).
    pub sqlite_designer_status: String,
    /// Custom SQL query tab: SQL text, LIMIT field and bounded result.
    pub sqlite_query_sql: String,
    pub sqlite_query_limit: String,
    /// Zero-based first row of the current result page and the page size
    /// last executed.
    pub sqlite_query_offset: usize,
    pub sqlite_query_page_size: usize,
    pub sqlite_query_columns: Vec<String>,
    pub sqlite_query_rows: Vec<Vec<crate::sqlite::Value>>,
    pub sqlite_query_truncated: bool,
    pub sqlite_query_status: String,
    /// Copy-based SQLite edits (the opened database is never modified):
    /// table list for export, table/column/type for a rebuild, timestamp
    /// column settings and the last outcome line.
    pub sqlite_edit_tables: String,
    pub sqlite_edit_table: String,
    pub sqlite_edit_column: String,
    pub sqlite_edit_types: usize,
    pub sqlite_edit_new_column: String,
    pub sqlite_edit_kinds: usize,
    pub sqlite_edit_message: String,
    // Case workflow dialog.
    pub workflow_hashset_path: String,
    /// Persistent hash set loaded from a bucket database, when one was
    /// loaded; workflow runs classify against it instead of the text file.
    pub workflow_known_files: Option<crate::hashset::KnownFiles>,
    /// Bucket directory last saved to or loaded from; category assignments
    /// are persisted there straight away.
    pub workflow_hash_db_dir: String,
    /// Hash DB entries ticked in the workflow window, as (algorithm,
    /// digest) pairs from `KnownFiles::digests`.
    pub workflow_selected_hashes: Vec<(checksums::Algorithm, String)>,
    pub workflow_sigma_path: String,
    pub workflow_yara_path: String,
    pub workflow_message: String,
    pub workflow_hash_results: Vec<String>,
    pub workflow_sigma_results: Vec<String>,
    pub workflow_yara_results: Vec<String>,
    /// Events a Sigma hunt matched, ready to add to the case.
    pub workflow_events: Vec<TimelineEvent>,
    /// Minimum Sigma severity chosen (0 = any).
    pub workflow_sigma_level: usize,
    pub workflow_sigma_status: String,
    pub workflow_sigma_tags: String,
    /// Offsets of the Sigma match rows, aligned with `workflow_sigma_results`.
    pub workflow_sigma_offsets: Vec<Option<usize>>,
    // Ingest runner.
    pub ingest_path: String,
    /// Which [`INGEST_MODULES`] checkboxes are on.
    pub ingest_modules: [bool; 4],
    pub ingest_message: String,
    pub ingest_running: bool,
    pub ingest_progress: std::sync::Arc<std::sync::Mutex<f32>>,
    pub ingest_records: Vec<String>,
    ingest_cancel: Option<std::sync::Arc<std::sync::Mutex<Option<crate::ingest::CancelToken>>>>,
}

impl Default for HexCraftApp {
    fn default() -> Self {
        Self {
            tabs: vec![Tab::new(Document::new())],
            active: 0,
            settings: ViewSettings::default(),
            dialogs: Dialogs::default(),
            find: FindState::default(),
            goto_input: String::new(),
            description: None,
            task: None,
            carved_from: None,
            bookmarks_dir: None,
            paged_file_bytes: PAGED_FILE_BYTES,
            whole_file_max: WHOLE_FILE_MAX_BYTES,
            index_budget: IndexBudget::default(),
            fill_input: "00".into(),
            modify_kind: ModifyKind::default(),
            modify_input: "1".into(),
            modify_width: 1,
            modify_signed: false,
            modify_saturate: false,
            select_start: String::new(),
            select_end: String::new(),
            new_size: "256".into(),
            new_fill: "00".into(),
            checksum_scope: Scope::WholeFile,
            checksum_results: Vec::new(),
            tlsh_result: None,
            template_source: crate::template::BUILTINS[0].1.to_string(),
            template_builtin: 0,
            template_result: None,
            template_error: None,
            compare_path: String::new(),
            comparison: None,
            compare_name: String::new(),
            conversion_input: String::new(),
            conversion_mode: ConversionMode::Encode,
            bookmark_name: String::new(),
            recent: Vec::new(),
            status: "Ready".into(),
            pending_close: None,
            pending_quit: false,
            allowed_close: false,
            theme: egui::ThemePreference::System,
            system_theme: None,
            preferences_saved: false,
            forensics_source: String::new(),
            forensics_image: String::new(),
            forensics_max: String::new(),
            forensics_report: None,
            forensics_carved: Vec::new(),
            forensics_notes: String::new(),
            acquire_mode: 0,
            acquire_format: 0,
            acquire_offset: String::new(),
            acquire_length: String::new(),
            analysis_path: String::new(),
            analysis_sector: "512".into(),
            analysis_carve: false,
            analysis_result: None,
            file_analysis_result: None,
            template_winhex: false,
            template_winhex_source: "template \"Example\"\nbegin\n    char[4] \"Signature\"\n    uint32 \"Length\"\nend\n".into(),
            template_winhex_result: None,
            template_winhex_error: None,
            winhex_script_path: String::new(),
            winhex_script_source: "template \"Example script\"\nbegin\n    message \"Hello from the WinHex script\"\nend\n".into(),
            winhex_script_result: None,
            winhex_script_error: None,
            fs_path: String::new(),
            fs_start: "0".into(),
            fs_length: String::new(),
            fs_sector: "512".into(),
            fs_volume: None,
            fs_kinds: String::new(),
            fs_entries: Vec::new(),
            fs_sources: Vec::new(),
            fs_other_family: None,
            fs_other_entries: Vec::new(),
            fs_error: None,
            fs_selected: None,
            fs_preview: None,
            fs_shadow_labels: Vec::new(),
            fs_shadow_index: 0,
            fs_shadow_chain: false,
            fs_cache: None,
            parser_tree_nodes: Vec::new(),
            parser_tree_error: None,
            indexed_query: String::new(),
            indexed_hits: Vec::new(),
            indexed_message: String::new(),
            hit_filter: HitFilter::default(),
            manual_query: String::new(),
            indexed_job: None,
            indexed_progress: None,
            device_limit: 0,
            case_path: String::new(),
            case: None,
            case_selected: None,
            case_tree_selected: None,
            case_tag: String::new(),
            case_note: String::new(),
            event_time: String::new(),
            event_source: "manual".into(),
            event_kind: CaseEventKind::Other,
            event_subject: String::new(),
            event_detail: String::new(),
            timeline_source_filter: String::new(),
            timeline_kind_filter: String::new(),
            timeline_from: String::new(),
            timeline_to: String::new(),
            gallery_items: Vec::new(),
            gallery_selected: None,
            gallery_jump: String::new(),
            disasm_arch: 0,
            disasm_count: 32,
            convert_source: String::new(),
            convert_target: String::new(),
            convert_format: 0,
            convert_message: String::new(),
            portable_directory: String::new(),
            portable_message: String::new(),
            template_c_mode: false,
            template_c_result: None,
            template_c_error: None,
            ocr_language: "eng".to_string(),
            ocr_psm: 3,
            ocr_format: 0,
            ocr_result: None,
            ocr_message: String::new(),
            video_path: String::new(),
            video_time: "0".to_string(),
            video_count: 10,
            video_directory: String::new(),
            video_frames: Vec::new(),
            video_faces: Vec::new(),
            video_message: String::new(),
            logical_hits: Vec::new(),
            logical_message: String::new(),
            logical_depth: "2".to_string(),
            remote_host: String::new(),
            remote_port: "10809".to_string(),
            remote_export: String::new(),
            remote_exports: Vec::new(),
            remote_message: String::new(),
            memory_path: String::new(),
            memory_message: String::new(),
            memory_processes: Vec::new(),
            memory_modules: Vec::new(),
            log_kind: 0,
            log_path: String::new(),
            log_message: String::new(),
            log_rows: Vec::new(),
            journal_path: String::new(),
            journal_start: String::new(),
            journal_length: String::new(),
            journal_sector: "512".to_string(),
            journal_source: 0,
            journal_volume_message: String::new(),
            journal_volume_rows: Vec::new(),
            journal_volume_redo: Vec::new(),
            journal_volumes: Vec::new(),
            unlock_scheme: 0,
            unlock_password: String::new(),
            unlock_password_list: String::new(),
            unlock_pim: String::new(),
            unlock_hash: 0,
            unlock_cascade: 0,
            unlock_message: String::new(),
            block_mode: false,
            block_start: String::new(),
            block_end: String::new(),
            block_columns: String::new(),
            block_pattern: "00".to_string(),
            block_message: String::new(),
            histogram_selection: false,
            histogram: None,
            histogram_digrams: Vec::new(),
            histogram_entropy: String::new(),
            histogram_classes: None,
            histogram_message: String::new(),
            processor_chain: Vec::new(),
            processor_preset: 0,
            processor_parameter: 0,
            processor_graph_text: String::new(),
            processor_preview: None,
            processor_message: String::new(),
            print_job_name: String::new(),
            print_pdf: None,
            print_printers: Vec::new(),
            print_default: None,
            print_selected: None,
            print_message: String::new(),
            print_error: None,
            recover_path: String::new(),
            recover_sector: "512".to_string(),
            recover_name: String::new(),
            recover_extension: String::new(),
            recover_min_size: String::new(),
            recover_max_size: String::new(),
            recover_deleted_only: true,
            recover_tree_view: false,
            recover_entries: Vec::new(),
            recover_items: Vec::new(),
            recover_fs: Vec::new(),
            recover_ntfs: Vec::new(),
            recover_selected: None,
            recover_preview: None,
            recover_directory: String::new(),
            recover_message: String::new(),
            recover_cache: None,
            recover_volumes: Vec::new(),
            sqlite_path: String::new(),
            sqlite_message: String::new(),
            sqlite_tables: Vec::new(),
            sqlite_selected: None,
            sqlite_rows: Vec::new(),
            sqlite_page_count: 0,
            sqlite_properties: None,
            sqlite_cache: None,
            sqlite_forensics_map: None,
            sqlite_forensics_selected_page: None,
            sqlite_forensics_message: String::new(),
            sqlite_designer: crate::sqlite::DesignerQuery::default(),
            sqlite_designer_sql: String::new(),
            sqlite_designer_limit: "100".to_string(),
            sqlite_designer_result_columns: Vec::new(),
            sqlite_designer_result_rows: Vec::new(),
            sqlite_designer_truncated: false,
            sqlite_designer_status: String::new(),
            sqlite_query_sql: String::new(),
            sqlite_query_limit: "100".to_string(),
            sqlite_query_offset: 0,
            sqlite_query_page_size: MAX_SQLITE_EXPLORER_ROWS,
            sqlite_query_columns: Vec::new(),
            sqlite_query_rows: Vec::new(),
            sqlite_query_truncated: false,
            sqlite_query_status: String::new(),
            sqlite_edit_tables: String::new(),
            sqlite_edit_table: String::new(),
            sqlite_edit_column: String::new(),
            sqlite_edit_types: 0,
            sqlite_edit_new_column: String::new(),
            sqlite_edit_kinds: 0,
            sqlite_edit_message: String::new(),
            workflow_hashset_path: String::new(),
            workflow_known_files: None,
            workflow_hash_db_dir: String::new(),
            workflow_selected_hashes: Vec::new(),
            workflow_sigma_path: String::new(),
            workflow_yara_path: String::new(),
            workflow_message: String::new(),
            workflow_hash_results: Vec::new(),
            workflow_sigma_results: Vec::new(),
            workflow_yara_results: Vec::new(),
            workflow_events: Vec::new(),
            workflow_sigma_level: 0,
            workflow_sigma_status: String::new(),
            workflow_sigma_tags: String::new(),
            workflow_sigma_offsets: Vec::new(),
            ingest_path: String::new(),
            ingest_modules: [true, true, true, true],
            ingest_message: String::new(),
            ingest_running: false,
            ingest_progress: std::sync::Arc::new(std::sync::Mutex::new(0.0)),
            ingest_records: Vec::new(),
            ingest_cancel: None,
        }
    }
}

impl HexCraftApp {
    pub fn active_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.active)
    }

    pub fn set_status(&mut self, message: impl Into<String>) {
        self.status = message.into();
    }

    // ----- preferences ---------------------------------------------------

    /// Where the GUI keeps its preferences. Tests never touch this.
    pub fn config_path() -> Option<std::path::PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("APPDATA").map(|base| {
                std::path::PathBuf::from(base)
                    .join("HexCraft")
                    .join("preferences.conf")
            })
        }
        #[cfg(not(windows))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(std::path::PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME")
                        .map(|home| std::path::PathBuf::from(home).join(".config"))
                })?;
            Some(base.join("hexcraft").join("preferences.conf"))
        }
    }

    /// The session file next to [`Self::config_path`]: the tabs and view
    /// settings of the last run. Tests never touch this.
    pub fn session_path() -> Option<std::path::PathBuf> {
        Self::config_path().map(|path| path.with_file_name("session.conf"))
    }

    /// The current UI state as persistable preferences.
    pub fn preferences(&self) -> Preferences {
        Preferences {
            recent_files: self.recent.clone(),
            theme: match self.theme {
                egui::ThemePreference::Dark => "dark",
                egui::ThemePreference::Light => "light",
                egui::ThemePreference::System => "system",
            }
            .to_string(),
            bytes_per_row: self.settings.bytes_per_row,
            group_size: self.settings.group_size,
            charset: self.settings.charset.label().to_string(),
            show_ascii: self.settings.show_ascii,
            reverse_groups: self.settings.reverse_groups,
            inspector: self.dialogs.inspector,
            whole_file_limit: self.whole_file_max as u64,
            last_directory: None,
        }
    }

    /// Apply persisted preferences, ignoring values this build no longer supports.
    pub fn apply_preferences(&mut self, preferences: &Preferences) {
        self.recent = preferences.recent_files.clone();
        self.recent.truncate(10);
        self.theme = match preferences.theme.as_str() {
            "dark" => egui::ThemePreference::Dark,
            "light" => egui::ThemePreference::Light,
            _ => egui::ThemePreference::System,
        };
        self.apply_view_settings(
            preferences.bytes_per_row,
            preferences.group_size,
            &preferences.charset,
            preferences.show_ascii,
            preferences.reverse_groups,
            preferences.inspector,
        );
        self.apply_whole_file_limit(preferences.whole_file_limit);
    }

    /// Apply one of [`WHOLE_FILE_LIMIT_CHOICES`] to the whole-file read limit,
    /// saturating to the address space on 32-bit builds. Zero is unlimited.
    pub fn apply_whole_file_limit(&mut self, choice: u64) {
        self.whole_file_max = if choice == 0 {
            0
        } else {
            usize::try_from(choice).unwrap_or(usize::MAX)
        };
    }

    /// Apply the view settings saved with a session.
    pub fn apply_session_settings(&mut self, settings: &SessionSettings) {
        self.apply_view_settings(
            settings.bytes_per_row,
            settings.group_size,
            &settings.charset,
            settings.show_ascii,
            settings.reverse_groups,
            settings.inspector,
        );
    }

    /// Set the view options both preferences and a session carry, keeping the
    /// current value for a choice this build no longer offers.
    fn apply_view_settings(
        &mut self,
        bytes_per_row: usize,
        group_size: usize,
        charset: &str,
        show_ascii: bool,
        reverse_groups: bool,
        inspector: bool,
    ) {
        if BYTES_PER_ROW_CHOICES.contains(&bytes_per_row) {
            self.settings.bytes_per_row = bytes_per_row;
        }
        if GROUP_CHOICES.contains(&group_size) {
            self.settings.group_size = group_size;
        }
        if let Some(encoding) = TextEncoding::ALL
            .iter()
            .find(|encoding| encoding.label() == charset)
        {
            self.settings.charset = *encoding;
        }
        self.settings.show_ascii = show_ascii;
        self.settings.reverse_groups = reverse_groups;
        self.dialogs.inspector = inspector;
    }

    pub fn load_preferences(&mut self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        self.bookmarks_dir = path.parent().map(|parent| parent.join("bookmarks"));
        if let Ok(preferences) = Preferences::load(&path) {
            self.apply_preferences(&preferences);
        }
        // A file named on the command line opens instead of the last session.
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if restores_session(&args) {
            self.restore_session();
        }
    }

    /// The file holding the bookmarks of the document at `path`.
    fn bookmarks_file(&self, path: &std::path::Path) -> Option<PathBuf> {
        let path = std::path::absolute(path).ok()?;
        let name = checksums::Algorithm::Sha256.compute(path.as_os_str().as_encoded_bytes());
        Some(self.bookmarks_dir.as_ref()?.join(format!("{name}.txt")))
    }

    fn load_bookmarks(&mut self) {
        let Some(path) = self.active_tab().and_then(|tab| tab.doc.path()) else {
            return;
        };
        let Some(text) = self
            .bookmarks_file(path)
            .and_then(|file| std::fs::read_to_string(file).ok())
        else {
            return;
        };
        let sets = BookmarkSets::from_text(&text);
        let Some(stored) = sets.as_ref().ok().and_then(|sets| sets.get(BOOKMARK_SET)) else {
            self.set_status("The stored bookmarks of this file are damaged");
            return;
        };
        if let Some(tab) = self.active_tab_mut() {
            tab.bookmarks = stored.clone();
            tab.bookmarks.retain_within(tab.doc.len());
            tab.stored_bookmarks = tab.bookmarks.clone();
        }
    }

    /// Write the active document's bookmarks when they changed.
    pub fn store_bookmarks(&mut self) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        if tab.bookmarks == tab.stored_bookmarks {
            return;
        }
        let Some((path, file)) = tab
            .doc
            .path()
            .and_then(|path| Some((path, self.bookmarks_file(path)?)))
        else {
            return;
        };
        let result = if tab.bookmarks.is_empty() {
            std::fs::remove_file(&file).or_else(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(error),
            })
        } else {
            let mut sets = BookmarkSets::new();
            sets.insert(BOOKMARK_SET, tab.bookmarks.clone());
            // A comment to say whose bookmarks these are.
            let text = format!("{}# {}\n", sets.to_text(), path.display());
            std::fs::create_dir_all(file.parent().unwrap_or(&file))
                .and_then(|()| crate::fileio::write_file(&file, text))
        };
        if let Err(error) = result {
            self.set_status(format!("Bookmarks not saved: {error}"));
        }
        // Not retried every frame: the next change writes again.
        if let Some(tab) = self.active_tab_mut() {
            tab.stored_bookmarks = tab.bookmarks.clone();
        }
    }

    pub fn save_preferences(&self) {
        if let Some(path) = Self::config_path() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = self.preferences().save(&path);
        }
    }

    /// Write preferences and the session once, before the window closes.
    fn save_exit_state_once(&mut self) {
        if !self.preferences_saved {
            self.save_preferences();
            self.save_session();
            self.preferences_saved = true;
        }
    }

    /// The current tabs and view settings as persistable session state. Only
    /// regular files are kept: a device or pseudo file is never reopened
    /// automatically.
    pub fn collect_session(&self) -> Session {
        let mut open_files = Vec::new();
        let mut active_tab = None;
        for (index, tab) in self.tabs.iter().enumerate() {
            let Some(path) = tab.doc.path() else {
                continue;
            };
            if !restorable_path(path) {
                continue;
            }
            if index == self.active {
                active_tab = Some(open_files.len());
            }
            open_files.push(SessionFile {
                path: path.to_path_buf(),
                cursor: tab.cursor,
                anchor: tab.anchor,
            });
        }
        let mut session = Session {
            version: SESSION_FORMAT_VERSION,
            active_tab: active_tab.unwrap_or_else(|| open_files.len().saturating_sub(1)),
            open_files,
            settings: SessionSettings {
                bytes_per_row: self.settings.bytes_per_row,
                group_size: self.settings.group_size,
                charset: self.settings.charset.label().to_string(),
                show_ascii: self.settings.show_ascii,
                reverse_groups: self.settings.reverse_groups,
                inspector: self.dialogs.inspector,
            },
        };
        let _ = session.validate();
        session
    }

    /// Reopen the files of the last session and apply its settings. Startup
    /// calls this only when the command line named no file. Files that are
    /// gone, are not regular files, or fail to open are skipped with a
    /// warning; when nothing was restored the current tab stays.
    pub fn restore_session(&mut self) {
        let Some(path) = Self::session_path() else {
            return;
        };
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.set_status(format!("Session not restored: {error}"));
                return;
            }
        };
        let (session, mut warnings) = Session::parse(&text);
        let restored = restorable_files(&session, restorable_path);
        let wanted = session
            .open_files
            .get(session.active_tab)
            .and_then(|active| restored.iter().position(|file| file.path == active.path))
            .unwrap_or_else(|| session.active_tab.min(restored.len().saturating_sub(1)));

        // The empty tab a new window starts with gives way to the session.
        let placeholder = (self.tabs.len() == 1
            && self.tabs[0].doc.path().is_none()
            && self.tabs[0].doc.is_empty()
            && !self.tabs[0].doc.is_dirty())
        .then_some(0);

        let mut opened: Vec<(usize, Tab)> = Vec::new();
        for (index, file) in restored.iter().enumerate() {
            match self.open_session_file(file) {
                Ok(tab) => opened.push((index, tab)),
                Err(error) => warnings.push(format!("{}: {error}", file.path.display())),
            }
        }

        if !opened.is_empty() {
            if placeholder.is_some() {
                self.tabs.clear();
            }
            let base = self.tabs.len();
            let position = opened
                .iter()
                .position(|(index, _)| *index == wanted)
                .unwrap_or_else(|| wanted.min(opened.len() - 1));
            for (_, tab) in opened {
                self.tabs.push(tab);
            }
            self.active = base + position;
        }
        self.apply_session_settings(&session.settings);
        self.report_session_warnings(&warnings);
    }

    /// Save the session of the current tabs. Failures are ignored like
    /// preferences: closing must not be blocked by them.
    pub fn save_session(&self) {
        let Some(path) = Self::session_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = self.collect_session().save(&path);
    }

    /// Open one session file into a fresh tab. Only a regular file is read,
    /// so a session can never reopen a device.
    fn open_session_file(&self, file: &SessionFile) -> Result<Tab, String> {
        let metadata = std::fs::metadata(&file.path).map_err(|error| error.to_string())?;
        if !metadata.is_file() || is_pseudo_path(&file.path) {
            return Err("not a regular file".to_string());
        }
        let opened = if metadata.len() > self.paged_file_bytes {
            Document::open_paged(&file.path, PAGE_CACHE_BYTES)
        } else {
            Document::open(&file.path)
        };
        let doc = opened.map_err(|error| error.to_string())?;
        let mut tab = Tab::new(doc);
        tab.cursor = file.cursor;
        tab.anchor = file.anchor;
        tab.clamp_cursor();
        Ok(tab)
    }

    /// Show restore warnings in the status bar, shortened when there are many.
    fn report_session_warnings(&mut self, warnings: &[String]) {
        if warnings.is_empty() {
            return;
        }
        let shown = warnings
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        let rest = warnings.len().saturating_sub(3);
        let more = if rest > 0 {
            format!("; and {rest} more")
        } else {
            String::new()
        };
        self.set_status(format!("Session: {shown}{more}"));
    }

    // ----- files ---------------------------------------------------------

    pub fn new_document(&mut self, bytes: Vec<u8>) {
        let mut doc = Document::from_bytes(bytes);
        // A new file with content is unsaved; an empty one has nothing to lose.
        if !doc.is_empty() {
            doc.set_dirty(true);
        }
        self.tabs.push(Tab::new(doc));
        self.active = self.tabs.len() - 1;
    }

    pub fn open_file_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            self.open_path(path);
        }
    }

    pub fn open_path(&mut self, path: PathBuf) {
        if let Some(index) = self
            .tabs
            .iter()
            .position(|tab| tab.doc.path() == Some(path.as_path()))
        {
            self.active = index;
            return;
        }
        let metadata = std::fs::metadata(&path);
        match metadata {
            Ok(meta) if meta.is_file() && !is_pseudo_path(&path) => {
                let opened = if meta.len() > self.paged_file_bytes {
                    Document::open_paged(&path, PAGE_CACHE_BYTES)
                } else {
                    Document::open(&path)
                };
                match opened {
                    Ok(doc) => {
                        self.tabs.push(Tab::new(doc));
                        self.active = self.tabs.len() - 1;
                        self.load_bookmarks();
                        self.recent_add(path);
                    }
                    Err(error) => self.set_status(format!("Open failed: {error}")),
                }
            }
            Ok(meta) if meta.is_dir() => {
                self.set_status(format!("{} is a directory", path.display()));
            }
            Ok(meta) if meta.is_file() || is_device(&meta) => self.open_device(path),
            Ok(_) => {
                self.set_status(format!(
                    "{} is not a regular file or device",
                    path.display()
                ));
            }
            Err(error) => self.set_status(format!("Open failed: {error}")),
        }
    }

    /// Raw devices and pseudo files are read up to [`Self::device_limit`]
    /// (zero reads the whole device) and stay read-only, so a mistaken open
    /// cannot destroy a disk. Block devices are paged when the whole device is
    /// requested; sources of unknown size still get the [`MAX_DEVICE_BYTES`]
    /// fallback.
    pub fn open_device(&mut self, path: PathBuf) {
        use std::io::Read;
        let limit_setting = self.device_limit;
        // A whole disk does not fit in memory: page it read-only instead.
        if limit_setting == 0 && std::fs::metadata(&path).is_ok_and(|meta| is_block_device(&meta)) {
            match Document::open_paged(&path, PAGE_CACHE_BYTES) {
                Ok(mut doc) => {
                    doc.set_path(Some(path.clone()));
                    doc.set_read_only(true);
                    let size = doc.len();
                    let sector_sizes = device_sector_sizes(&path);
                    let mut tab = Tab::new(doc);
                    // A raw device can never be made writable.
                    tab.write_locked = true;
                    tab.sector_sizes = sector_sizes;
                    self.tabs.push(tab);
                    self.active = self.tabs.len() - 1;
                    self.recent_add(path);
                    self.set_status(format!(
                        "Opened raw device read-only (whole device, {})",
                        format_bytes(size as u64)
                    ));
                }
                Err(error) => self.set_status(format!("Open failed: {error}")),
            }
            return;
        }
        let result = std::fs::File::open(&path).and_then(|mut file| {
            let size = file_size(&mut file);
            let limit = effective_device_limit(limit_setting, size);
            let mut buf = Vec::new();
            file.take(limit).read_to_end(&mut buf)?;
            Ok((buf, size))
        });
        match result {
            Ok((bytes, size)) => {
                let read = bytes.len() as u64;
                let sector_sizes = device_sector_sizes(&path);
                let regular_file = std::fs::metadata(&path)
                    .is_ok_and(|meta| meta.is_file() && !is_pseudo_path(&path));
                let disk_image_len = match size {
                    Some(total) if regular_file && read == total => usize::try_from(total).ok(),
                    _ => None,
                };
                let mut doc = Document::from_bytes(bytes);
                doc.set_path(Some(path.clone()));
                doc.set_read_only(true);
                let mut tab = Tab::new(doc);
                // A raw device can never be made writable; a fully read
                // regular disk-image file may be marked writable explicitly.
                tab.write_locked = true;
                tab.disk_image_len = disk_image_len;
                tab.sector_sizes = sector_sizes.or_else(|| {
                    disk_image_len.map(|_| {
                        (
                            crate::disk::DEFAULT_SECTOR_SIZE,
                            crate::disk::DEFAULT_SECTOR_SIZE,
                        )
                    })
                });
                self.tabs.push(tab);
                self.active = self.tabs.len() - 1;
                self.recent_add(path);
                let message = match size {
                    Some(size) if read < size => format!(
                        "Opened raw device read-only (first {} of {})",
                        format_bytes(read),
                        format_bytes(size)
                    ),
                    Some(size) => format!(
                        "Opened raw device read-only ({} of {})",
                        format_bytes(read),
                        format_bytes(size)
                    ),
                    None if limit_setting == 0 => format!(
                        "Opened raw device read-only (first {} of an unbounded source)",
                        format_bytes(read)
                    ),
                    None => format!("Opened raw device read-only (first {})", format_bytes(read)),
                };
                if disk_image_len.is_some() {
                    self.set_status(format!(
                        "{message} (regular disk-image file; mark it writable to edit)"
                    ));
                } else {
                    self.set_status(message);
                }
            }
            Err(error) => self.set_status(format!("Open failed: {error}")),
        }
    }

    pub fn recent_add(&mut self, path: PathBuf) {
        self.recent.retain(|p| p != &path);
        self.recent.insert(0, path);
        self.recent.truncate(10);
    }

    /// Reject write targets that are not ordinary files: block devices,
    /// FIFOs and procfs/sysfs entries with side effects.
    fn write_target_ok(&mut self, path: &std::path::Path) -> bool {
        if let Ok(meta) = std::fs::metadata(path)
            && (!meta.is_file() || is_pseudo_path(path))
        {
            self.set_status(format!("Refusing to write to {}", path.display()));
            return false;
        }
        true
    }

    /// Open the data of an Intel HEX or S-record file as a new document, from
    /// its lowest address on. The record text is read under the whole-file
    /// limit.
    pub fn import_records(&mut self, path: &std::path::Path) {
        let limit = self.whole_file_max as u64;
        let imported = read_small_file(path, limit).and_then(|text| {
            let format = RecordFormat::detect(&text)
                .ok_or_else(|| "not an Intel HEX or S-record file".to_string())?;
            HexImage::parse(format, &text)
                .and_then(|image| image.flatten(0xFF))
                .map_err(|error| error.to_string())
        });
        match imported {
            Ok((base, data)) => {
                let length = data.len();
                self.new_document(data);
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.record_base = base;
                }
                self.set_status(format!(
                    "Imported {length} byte(s) at base address 0x{base:08X}, gaps set to FF"
                ));
            }
            Err(error) => self.set_status(format!("Import failed: {error}")),
        }
    }

    /// Write the active document as records that start at its load address.
    pub fn export_records(&mut self, path: &std::path::Path, format: RecordFormat) {
        let Some(base) = self.active_tab().map(|tab| tab.record_base) else {
            return;
        };
        if !self.write_target_ok(path) {
            return;
        }
        let written = self.whole_content().and_then(|data| {
            let records = HexImage::from_bytes(base, data.into_owned())
                .write(format)
                .map_err(|error| error.to_string())?;
            crate::fileio::write_file(path, records).map_err(|error| error.to_string())
        });
        match written {
            Ok(()) => self.set_status(format!(
                "Exported to {} at base address 0x{base:08X}",
                path.display()
            )),
            Err(error) => self.set_status(format!("Export failed: {error}")),
        }
    }

    /// Write the patch from the active document to the file `other`, or with
    /// `reverse` from that file to the document. A name ending in `.ips32`
    /// selects IPS32.
    pub fn export_patch(&mut self, path: &std::path::Path, other: &std::path::Path, reverse: bool) {
        if crate::fileio::same_file(path, other)
            || self
                .active_tab()
                .and_then(|tab| tab.doc.path())
                .is_some_and(|open| crate::fileio::same_file(path, open))
        {
            self.set_status("The patch cannot replace a file it is made from");
            return;
        }
        if !self.write_target_ok(path) {
            return;
        }
        let format = match path.extension() {
            Some(extension) if extension.eq_ignore_ascii_case("ips32") => PatchFormat::Ips32,
            _ => PatchFormat::Ips,
        };
        let written = read_small_file(other, self.whole_file_max as u64).and_then(|other| {
            let document = self.whole_content()?;
            let (original, modified) = if reverse {
                (&other[..], &document[..])
            } else {
                (&document[..], &other[..])
            };
            let patch =
                ips::create_patch(original, modified, format).map_err(|error| error.to_string())?;
            crate::fileio::write_file(path, &patch).map_err(|error| error.to_string())?;
            Ok(patch.len())
        });
        match written {
            Ok(length) => {
                self.set_status(format!("Wrote a {length} byte patch to {}", path.display()))
            }
            Err(error) => self.set_status(format!("Patch export failed: {error}")),
        }
    }

    /// Save a tab, asking for a path when it has none. Returns success.
    pub fn save_tab(&mut self, index: usize) -> bool {
        let Some(tab) = self.tabs.get(index) else {
            return false;
        };
        if tab.doc.is_read_only() {
            self.set_status("This document is read-only");
            return false;
        }
        let chosen = if tab.doc.path().is_none() {
            match rfd::FileDialog::new().save_file() {
                Some(path) => Some(path),
                None => return false,
            }
        } else {
            let existing = tab.doc.path().map(std::path::Path::to_path_buf);
            if let Some(path) = existing
                && !self.write_target_ok(&path)
            {
                return false;
            }
            None
        };
        if let Some(path) = &chosen
            && !self.write_target_ok(path)
        {
            return false;
        }
        let disk_image_blocked = chosen.is_none()
            && self
                .tabs
                .get(index)
                .is_some_and(|tab| tab.disk_image_len.is_some() && !tab.disk_image_edits_allowed());
        if disk_image_blocked {
            let sector = self
                .tabs
                .get(index)
                .and_then(|tab| tab.sector_sizes.map(|(logical, _)| logical))
                .unwrap_or(crate::disk::DEFAULT_SECTOR_SIZE);
            self.set_status(format!(
                "Refusing to save disk image: edits must be sector-aligned \
                 ({sector} bytes) and keep its length"
            ));
            return false;
        }
        let tab = &mut self.tabs[index];
        let result = match chosen {
            Some(path) => tab.doc.save_as(&path),
            None => tab.doc.save(),
        };
        match result {
            Ok(()) => {
                let path = tab.doc.path().map(PathBuf::from);
                let disk_image_saved = tab.disk_image_len.is_some();
                if let Some(path) = path {
                    self.recent_add(path);
                }
                if disk_image_saved {
                    self.set_status("Saved disk image (sector-aligned edits)");
                }
                true
            }
            Err(error) => {
                self.set_status(format!("Save failed: {error}"));
                false
            }
        }
    }

    pub fn save_as_tab(&mut self, index: usize) -> bool {
        let Some(tab) = self.tabs.get(index) else {
            return false;
        };
        if tab.doc.is_read_only() {
            self.set_status("This document is read-only");
            return false;
        }
        let Some(path) = rfd::FileDialog::new().save_file() else {
            return false;
        };
        if !self.write_target_ok(&path) {
            return false;
        }
        let Some(tab) = self.tabs.get_mut(index) else {
            return false;
        };
        match tab.doc.save_as(&path) {
            Ok(()) => {
                self.recent_add(path);
                true
            }
            Err(error) => {
                self.set_status(format!("Save failed: {error}"));
                false
            }
        }
    }

    pub fn request_close_tab(&mut self, index: usize) {
        match self.tabs.get(index) {
            Some(tab) if tab.doc.is_dirty() => self.pending_close = Some(index),
            Some(_) => self.close_tab(index),
            None => {}
        }
    }

    pub fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.tabs.remove(index);
        if self.tabs.is_empty() {
            self.tabs.push(Tab::new(Document::new()));
        }
        if index < self.active {
            self.active -= 1;
        } else if index == self.active {
            self.active = self.active.min(self.tabs.len() - 1);
        }
        self.pending_close = None;
    }

    pub fn request_quit(&mut self) {
        if self.tabs.iter().any(|tab| tab.doc.is_dirty()) {
            self.pending_quit = true;
        } else {
            self.allowed_close = true;
        }
    }

    // ----- editing -------------------------------------------------------

    pub fn undo(&mut self) {
        if let Some(tab) = self.active_tab_mut() {
            tab.undo();
        }
    }

    pub fn redo(&mut self) {
        if let Some(tab) = self.active_tab_mut() {
            tab.redo();
        }
    }

    pub fn copy_hex(&mut self) {
        let result = self.active_tab_mut().map(|tab| tab.copy_hex());
        self.report(result);
    }

    pub fn copy_text(&mut self) {
        let charset = self.settings.charset;
        let result = self.active_tab_mut().map(|tab| tab.copy_text(charset));
        self.report(result);
    }

    pub fn cut(&mut self) {
        let result = self.active_tab_mut().map(|tab| tab.cut());
        self.report(result);
    }

    pub fn paste(&mut self, as_hex: Option<bool>) {
        let text = match paste_text() {
            Ok(text) => text,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        let hex = as_hex.unwrap_or_else(|| looks_like_hex(&text));
        let charset = self.settings.charset;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        if hex {
            match encoding::parse_hex(&text) {
                Ok(bytes) => tab.write_bytes(&bytes),
                Err(error) => self.set_status(format!("Clipboard is not hex: {error}")),
            }
        } else if let Err(error) = tab.type_text(&text, charset) {
            self.set_status(format!("Not pasted: {error}"));
        }
    }

    pub fn delete(&mut self) {
        if let Some(tab) = self.active_tab_mut() {
            tab.delete_selection();
        }
    }

    pub fn fill_selection_or_file(&mut self) {
        let pattern = match encoding::parse_hex(&self.fill_input) {
            Ok(pattern) if !pattern.is_empty() => pattern,
            Ok(_) => {
                self.set_status("Fill pattern is empty");
                return;
            }
            Err(error) => {
                self.set_status(format!("Fill pattern: {error}"));
                return;
            }
        };
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let range = if tab.has_selection() {
            tab.selection_span()
        } else {
            0..tab.doc.len()
        };
        if tab.doc.fill(range, &pattern) {
            tab.search_hits.clear();
            self.set_status("Filled");
        }
    }

    /// Run one action chosen from the hex view's context menu.
    pub fn run_context_action(&mut self, action: crate::hex_view::ContextAction) {
        use crate::hex_view::ContextAction as Action;
        match action {
            Action::Cut => self.cut(),
            Action::CopyHex => self.copy_hex(),
            Action::CopyText => self.copy_text(),
            Action::Paste => self.paste(None),
            Action::Fill => self.dialogs.fill = true,
            Action::Modify => self.dialogs.modify = true,
            Action::SelectAll => {
                if let Some(tab) = self.active_tab_mut() {
                    tab.select_all();
                }
            }
            Action::SelectBlock => self.dialogs.select_block = true,
            Action::ClearBlock => {
                self.block_mode = false;
                self.block_message.clear();
            }
            Action::Bookmark => {
                if let Some(tab) = self.active_tab_mut() {
                    let cursor = tab.cursor;
                    tab.bookmarks.set(cursor, format!("mark 0x{cursor:X}"));
                }
            }
            Action::JumpTo => {
                let target = self
                    .active_tab()
                    .map(|tab| tab.selection_span().start)
                    .unwrap_or(0);
                self.jump_to(target);
            }
            Action::GoToOffset => self.dialogs.goto = true,
            Action::AddToCase => self.add_active_document_as_evidence(),
            Action::InspectSelection => {
                if let Some(tab) = self.active_tab() {
                    let start = tab.selection_span().start;
                    self.jump_to(start);
                }
                self.dialogs.inspector = true;
            }
            Action::Disassemble => self.dialogs.disassembly = true,
        }
    }

    // ----- block operations ------------------------------------------------

    /// The active selection, see [`Tab::selection_content`].
    fn selected(&self) -> Result<Cow<'_, [u8]>, String> {
        match self.active_tab() {
            Some(tab) => tab.selection_content(self.whole_file_max),
            None => Err("No document open".into()),
        }
    }

    /// The whole active document, for the tools that need it in one piece.
    pub fn whole_content(&self) -> Result<Cow<'_, [u8]>, String> {
        match self.active_tab() {
            Some(tab) => content(&tab.doc, 0..tab.doc.len(), self.whole_file_max),
            None => Err("No document open".into()),
        }
    }

    /// The operation chosen in the "Modify data" window.
    pub fn modification(&self) -> Result<Modification, String> {
        let input = self.modify_input.trim();
        let key = || encoding::parse_hex(input).map_err(|error| error.to_string());
        let number = || parse_signed(input).ok_or_else(|| format!("Not a number: {input:?}"));
        Ok(match self.modify_kind {
            ModifyKind::Add => Modification::Add {
                value: number()?,
                width: self.modify_width,
                signed: self.modify_signed,
                saturate: self.modify_saturate,
            },
            ModifyKind::Invert => Modification::Invert,
            ModifyKind::Xor => Modification::Xor(key()?),
            ModifyKind::Or => Modification::Or(key()?),
            ModifyKind::And => Modification::And(key()?),
            ModifyKind::Rotate => Modification::RotateProgressive,
            ModifyKind::ShiftBits => Modification::ShiftBits(
                i32::try_from(number()?).map_err(|_| "Too many bits".to_string())?,
            ),
            ModifyKind::ReverseOrder => Modification::ReverseOrder(
                usize::try_from(number()?)
                    .ok()
                    .filter(|&group| group >= 2)
                    .ok_or_else(|| "The group size must be at least 2".to_string())?,
            ),
        })
    }

    /// Apply the chosen modification to the selection, or to the whole file
    /// without one, as a single undo step. `false` leaves the reason in the
    /// status line.
    pub fn modify_selection_or_file(&mut self) -> bool {
        let modification = match self.modification() {
            Ok(modification) => modification,
            Err(error) => {
                self.set_status(error);
                return false;
            }
        };
        let max = self.whole_file_max;
        let Some(tab) = self.active_tab_mut() else {
            return false;
        };
        if tab.doc.is_read_only() {
            self.set_status("This document is read-only");
            return false;
        }
        let range = if tab.has_selection() {
            tab.selection_span()
        } else {
            0..tab.doc.len()
        };
        let modified = content(&tab.doc, range.clone(), max)
            .map(|data| transform::modify(&data, &modification));
        let modified = match modified {
            Ok(modified) => modified,
            Err(error) => {
                self.set_status(error);
                return false;
            }
        };
        let changed = tab.doc.replace(range, &modified.data);
        tab.search_hits.clear();
        let clipped = modified.clipped;
        self.set_status(match (changed, clipped) {
            (false, _) => "Nothing changed".to_string(),
            (true, 0) => "Modified".to_string(),
            (true, count) => format!("Modified; {count} value(s) hit the range limit"),
        });
        true
    }

    /// Select from `select_start` to `select_end`, both included. Offsets are
    /// written as in "Go to offset".
    pub fn select_block(&mut self) -> bool {
        let Some(tab) = self.active_tab() else {
            return false;
        };
        let start = parse_offset(&self.select_start, tab.cursor);
        let end = start.and_then(|start| parse_offset(&self.select_end, start));
        let (Some(start), Some(end)) = (start, end) else {
            self.set_status("Block: enter a start and an end offset");
            return false;
        };
        if start > end || end >= tab.doc.len() {
            self.set_status("Block: the offsets are not inside the file in order");
            return false;
        }
        if let Some(tab) = self.active_tab_mut() {
            tab.record_jump(start);
            tab.anchor = Some(start);
            tab.cursor = end;
            tab.pending_nibble = None;
            tab.scroll_to_cursor = true;
        }
        true
    }

    /// The selection (or the byte at the cursor) in `format`.
    pub fn block_text(&self, format: CopyFormat) -> Result<String, String> {
        let data = self.selected()?;
        let offset = self
            .active_tab()
            .map_or(0, |tab| tab.selection_span().start);
        Ok(match format {
            CopyFormat::Grep => transform::grep_hex(&data),
            CopyFormat::CSource => transform::c_source(&data),
            CopyFormat::EditorDisplay => {
                transform::editor_display(&data, offset, self.settings.bytes_per_row)
            }
        })
    }

    pub fn copy_block_as(&mut self, format: CopyFormat) {
        let result = self
            .block_text(format)
            .and_then(|text| set_clipboard(&text));
        self.report(Some(result));
    }

    /// Open the selection as a new, unsaved file.
    pub fn block_to_new_tab(&mut self) {
        match self.selected().map(Cow::into_owned) {
            Ok(data) => self.new_document(data),
            Err(error) => self.set_status(error),
        }
    }

    /// Mark the active disk-image file writable: only a fully read
    /// regular file opened as a device qualifies, raw devices and
    /// truncated reads never do. Saves then require sector-aligned,
    /// length-preserving edits (see [`Tab::disk_image_edits_allowed`]).
    pub fn confirm_writable_disk_image(&mut self) {
        let outcome = {
            let Some(tab) = self.tabs.get_mut(self.active) else {
                return;
            };
            match tab.disk_image_len {
                Some(original_len) if tab.doc.len() == original_len => {
                    tab.write_locked = false;
                    tab.doc.set_read_only(false);
                    Ok(tab.doc.path().map(|path| path.display().to_string()))
                }
                Some(_) => Err("The disk image length changed; refusing to mark it writable"),
                None => Err("Only a fully read regular disk-image file can be made writable"),
            }
        };
        match outcome {
            Ok(Some(path)) => self.set_status(format!(
                "Disk image {path} marked writable; saving requires \
                 sector-aligned edits that keep its length"
            )),
            Ok(None) => self.set_status(
                "Disk image marked writable; saving requires sector-aligned edits \
                 that keep its length",
            ),
            Err(message) => self.set_status(message),
        }
    }

    /// Protect the active document from changes, or lift that protection.
    /// Devices and other sources opened read-only stay so; a disk-image
    /// file is unlocked only through [`Self::confirm_writable_disk_image`].
    pub fn set_read_only_mode(&mut self, read_only: bool) {
        if let Some(tab) = self.active_tab_mut()
            && !tab.write_locked
        {
            tab.doc.set_read_only(read_only);
        }
    }

    // ----- navigation ----------------------------------------------------

    pub fn goto(&mut self) {
        let cursor = self.active_tab().map(|tab| tab.cursor).unwrap_or(0);
        let input = self.goto_input.trim().to_string();
        match parse_offset(&input, cursor) {
            Some(offset) => {
                if let Some(tab) = self.active_tab_mut() {
                    tab.record_jump(offset);
                    tab.set_cursor_absolute(offset, false);
                }
                self.goto_input.clear();
                self.dialogs.goto = false;
            }
            None => self.set_status(format!("Not an offset: {input:?}")),
        }
    }

    /// Re-identify the active document and look for steganography.
    pub fn refresh_file_analysis(&mut self) {
        let summary = self.whole_content().map(|bytes| {
            (
                crate::filetype::identify(&bytes),
                crate::stegano::analyze(&bytes),
            )
        });
        self.file_analysis_result = summary.ok();
    }

    pub fn jump_to(&mut self, offset: usize) {
        if let Some(tab) = self.active_tab_mut() {
            tab.record_jump(offset);
            tab.set_cursor_absolute(offset, false);
        }
    }

    /// Walk the jump history back or forward.
    pub fn jump_history_move(&mut self, forward: bool) {
        if let Some(tab) = self.active_tab_mut() {
            let target = if forward {
                tab.jump_forward()
            } else {
                tab.jump_back()
            };
            if let Some(target) = target {
                tab.set_cursor_absolute(target, false);
            }
        }
    }

    // ----- case, timeline and gallery ------------------------------------

    /// The case name offered when creating one: the case path's file stem.
    fn case_name_hint(&self) -> String {
        let path = self.case_path.trim();
        if path.is_empty() {
            return "Untitled case".to_string();
        }
        std::path::Path::new(path)
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .filter(|stem| !stem.is_empty())
            .unwrap_or_else(|| path.to_string())
    }

    /// Create the case if none is loaded, so evidence and events have a home.
    fn ensure_case(&mut self) {
        if self.case.is_none() {
            let name = self.case_name_hint();
            self.case = Some(Case::new(name, "", unix_now()));
        }
    }

    pub fn create_case(&mut self) {
        let name = self.case_name_hint();
        self.case = Some(Case::new(name.clone(), "", unix_now()));
        self.case_selected = None;
        self.set_status(format!("Created case {name}"));
    }

    pub fn open_case(&mut self) {
        let path = self.case_path.trim().to_string();
        if path.is_empty() {
            self.set_status("Enter a case file path first");
            return;
        }
        match std::fs::read_to_string(&path) {
            Ok(text) => match case_from_text(&text) {
                Ok(case) => {
                    let (evidence, events) = (case.evidence.len(), case.events.len());
                    self.case_selected = case.evidence.keys().next().cloned();
                    self.case = Some(case);
                    self.set_status(format!(
                        "Opened case: {evidence} evidence item(s), {events} event(s)"
                    ));
                }
                Err(error) => self.set_status(format!("Open case failed: {error}")),
            },
            Err(error) => self.set_status(format!("Open case failed: {error}")),
        }
    }

    pub fn save_case(&mut self) {
        let Some(case) = &self.case else {
            self.set_status("No case to save");
            return;
        };
        let path = self.case_path.trim().to_string();
        if path.is_empty() {
            self.set_status("Enter a case file path first");
            return;
        }
        match crate::fileio::write_file(&path, case_to_text(case)) {
            Ok(()) => self.set_status(format!("Case saved to {path}")),
            Err(error) => self.set_status(format!("Save case failed: {error}")),
        }
    }

    /// Record the active document as evidence, hashing its current bytes.
    pub fn add_active_document_as_evidence(&mut self) {
        let Some(tab) = self.active_tab() else {
            self.set_status("No document open");
            return;
        };
        let name = tab.doc.file_name();
        let source = tab
            .doc
            .path()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&name));
        let size = tab.doc.len() as u64;
        let hashes = match checksums::hash_reader(&mut tab.doc.reader(0..tab.doc.len())) {
            Ok(hashes) => hashes,
            Err(error) => {
                self.set_status(format!("Cannot read the file: {error}"));
                return;
            }
        };
        // The signature of a filesystem or disk image is near its start.
        let head = content(&tab.doc, 0..IDENTIFY_BYTES, IDENTIFY_BYTES).unwrap_or_default();
        let kind = match crate::filetype::identify(&head).category {
            crate::filetype::Category::Filesystem | crate::filetype::Category::DiskImage => {
                EvidenceKind::Image
            }
            _ => EvidenceKind::File,
        };
        self.ensure_case();
        let tag = self.case_tag.trim().to_string();
        let Some(case) = &mut self.case else {
            return;
        };
        let id = next_evidence_id(case);
        let mut evidence = Evidence {
            id: id.clone(),
            name,
            source,
            size,
            acquired: unix_now(),
            hashes,
            kind,
            read_only: true,
            tags: BTreeSet::new(),
            notes: String::new(),
        };
        if !tag.is_empty() {
            evidence.tags.insert(tag);
        }
        case.add_evidence(evidence);
        self.case_selected = Some(id.clone());
        self.set_status(format!("Added evidence {id}"));
    }

    /// Tag the selected evidence item with the tag field.
    pub fn tag_selected_evidence(&mut self) {
        let Some(id) = self.case_selected.clone() else {
            self.set_status("Select an evidence item first");
            return;
        };
        let tag = self.case_tag.trim().to_string();
        if tag.is_empty() {
            self.set_status("Enter a tag first");
            return;
        }
        let tagged = self
            .case
            .as_mut()
            .is_some_and(|case| case.tag_evidence(&id, &tag));
        if tagged {
            self.case_tag.clear();
            self.set_status(format!("Tagged {id} with {tag}"));
        } else {
            self.set_status(format!("No evidence with id {id}"));
        }
    }

    /// Replace the selected evidence item's note with the note field.
    pub fn set_selected_evidence_note(&mut self) {
        let Some(id) = self.case_selected.clone() else {
            self.set_status("Select an evidence item first");
            return;
        };
        let note = self.case_note.trim().to_string();
        let updated = match self
            .case
            .as_mut()
            .and_then(|case| case.evidence.get_mut(&id))
        {
            Some(evidence) => {
                evidence.notes = note;
                true
            }
            None => false,
        };
        if updated {
            self.case_note.clear();
            self.set_status(format!("Note set on {id}"));
        } else {
            self.set_status(format!("No evidence with id {id}"));
        }
    }

    /// Add a manual event to the case timeline.
    pub fn add_manual_event(&mut self) {
        let Some(timestamp) = parse_timestamp_input(&self.event_time, false) else {
            self.set_status("Time must be 'now', unix seconds or YYYY-MM-DD HH:MM[:SS]");
            return;
        };
        let source = match self.event_source.trim() {
            "" => "manual".to_string(),
            source => source.to_string(),
        };
        let subject = self.event_subject.trim().to_string();
        let detail = self.event_detail.trim().to_string();
        self.ensure_case();
        if let Some(case) = &mut self.case {
            case.add_event(TimelineEvent::new(
                timestamp,
                source,
                self.event_kind,
                subject,
                detail,
            ));
        }
        self.event_subject.clear();
        self.event_detail.clear();
        self.set_status("Event added");
    }

    /// Merge the events of the case file at the case path into the loaded
    /// case, skipping events it already holds.
    pub fn import_case_events(&mut self) {
        let path = self.case_path.trim().to_string();
        if path.is_empty() {
            self.set_status("Enter a case file path first");
            return;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                self.set_status(format!("Import failed: {error}"));
                return;
            }
        };
        let imported = match case_from_text(&text) {
            Ok(case) => case,
            Err(error) => {
                self.set_status(format!("Import failed: {error}"));
                return;
            }
        };
        self.ensure_case();
        let mut added = 0;
        if let Some(case) = &mut self.case {
            for event in imported.events {
                if !case.events.contains(&event) {
                    case.add_event(event);
                    added += 1;
                }
            }
        }
        self.set_status(format!("Imported {added} event(s)"));
    }

    /// Run the event collectors that apply to the active document's raw file
    /// type and append the events to the case timeline.
    pub fn extract_events_from_document(&mut self) {
        let name = self.active_tab().map(|tab| tab.doc.file_name());
        let (timeline, name) = match name {
            Some(name) => {
                let events = self
                    .whole_content()
                    .map(|bytes| collect_document_events(&bytes));
                match events {
                    Ok(events) => (events, name),
                    Err(error) => {
                        self.set_status(error);
                        return;
                    }
                }
            }
            None => {
                self.set_status("No document open");
                return;
            }
        };
        let count = timeline.len();
        self.add_timeline_to_case(&timeline);
        self.set_status(format!("Extracted {count} event(s) from {name}"));
    }

    /// Run the event collectors over every evidence source in the case.
    pub fn extract_events_from_evidence(&mut self) {
        let sources: Vec<(String, PathBuf)> = self
            .case
            .as_ref()
            .map(|case| {
                case.evidence
                    .values()
                    .map(|evidence| (evidence.id.clone(), evidence.source.clone()))
                    .collect()
            })
            .unwrap_or_default();
        if sources.is_empty() {
            self.set_status("The case has no evidence");
            return;
        }
        let mut timeline = Timeline::new();
        let mut unreadable = 0;
        for (id, path) in sources {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    for mut event in collect_document_events(&bytes).events().to_vec() {
                        event.detail = format!("[{id}] {}", event.detail);
                        timeline.add(event);
                    }
                }
                Err(_) => unreadable += 1,
            }
        }
        let count = timeline.len();
        self.add_timeline_to_case(&timeline);
        let mut status = format!("Extracted {count} event(s) from evidence");
        if unreadable > 0 {
            status.push_str(&format!(" ({unreadable} unreadable)"));
        }
        self.set_status(status);
    }

    fn add_timeline_to_case(&mut self, timeline: &Timeline) {
        self.ensure_case();
        let Some(case) = &mut self.case else {
            return;
        };
        for event in timeline_to_case_events(timeline) {
            case.add_event(event);
        }
    }

    /// The case timeline after the source, kind and date filters.
    pub fn filtered_case_events(&self) -> Vec<TimelineEvent> {
        let Some(case) = &self.case else {
            return Vec::new();
        };
        let from = match self.timeline_from.trim() {
            "" => i64::MIN,
            text => parse_timestamp_input(text, false).unwrap_or(i64::MIN),
        };
        let to = match self.timeline_to.trim() {
            "" => i64::MAX,
            text => parse_timestamp_input(text, true).unwrap_or(i64::MAX),
        };
        let source = self.timeline_source_filter.trim().to_ascii_lowercase();
        let kind = self.timeline_kind_filter.trim().to_ascii_lowercase();
        case.timeline_sorted()
            .into_iter()
            .filter(|event| {
                from <= event.timestamp
                    && event.timestamp <= to
                    && (source.is_empty() || event.source.to_ascii_lowercase().contains(&source))
                    && (kind.is_empty() || event.kind.label().to_ascii_lowercase().contains(&kind))
            })
            .cloned()
            .collect()
    }

    /// The filtered case timeline as an events timeline, for HTML and CSV
    /// export.
    pub fn filtered_timeline(&self) -> Timeline {
        self.filtered_case_events()
            .iter()
            .map(|event| {
                Event::new(
                    event.timestamp,
                    event_source_from_label(&event.source),
                    event_kind_to_timeline(event.kind),
                    event.subject.clone(),
                    event.detail.clone(),
                )
            })
            .collect()
    }

    /// Collect the embedded images of the active document into the gallery.
    pub fn collect_gallery(&mut self) {
        let found = self
            .whole_content()
            .map(|bytes| Gallery::collect(&bytes).items().to_vec());
        let items = match found {
            Ok(items) => items,
            Err(error) => {
                self.set_status(error);
                Vec::new()
            }
        };
        self.gallery_items = items;
        if self
            .gallery_selected
            .is_some_and(|index| index >= self.gallery_items.len())
        {
            self.gallery_selected = None;
        }
    }

    /// Preview a gallery item's bytes, or the active document from the cursor
    /// when no item is selected or its range no longer exists.
    pub fn gallery_preview(&self, selected: Option<usize>) -> Option<Preview> {
        let tab = self.active_tab()?;
        if let Some(item) = selected
            .and_then(|index| self.gallery_items.get(index))
            .filter(|item| item.end() <= tab.doc.len())
            && let Ok(bytes) = content(&tab.doc, item.offset..item.end(), self.whole_file_max)
        {
            return Some(preview_bytes(&bytes));
        }
        let start = tab.cursor.min(tab.doc.len());
        let end = start.saturating_add(MAX_PREVIEW_BYTES);
        let bytes = content(&tab.doc, start..end, MAX_PREVIEW_BYTES).unwrap_or_default();
        Some(preview_bytes(&bytes))
    }

    /// Rebuild the parser tree from the active document. Every parser is
    /// guarded by its own signature, so this is safe on any file type.
    pub fn refresh_parser_tree(&mut self) {
        match self.active_tab() {
            Some(tab) => {
                let parsed = content(&tab.doc, 0..tab.doc.len(), self.whole_file_max)
                    .map(|bytes| parser_tree(&bytes));
                let nodes = match parsed {
                    Ok(nodes) => nodes,
                    Err(error) => {
                        self.parser_tree_nodes.clear();
                        self.parser_tree_error = Some(error);
                        return;
                    }
                };
                if nodes.is_empty() {
                    self.parser_tree_error = Some("No supported structure found".into());
                } else {
                    self.parser_tree_error = None;
                }
                self.parser_tree_nodes = nodes;
            }
            None => {
                self.parser_tree_nodes.clear();
                self.parser_tree_error = Some("No document open".into());
            }
        }
    }

    // ----- search --------------------------------------------------------

    /// Find the next match and select it. `None` reports not found.
    pub fn find_next(&mut self, backward: Option<bool>) -> Option<Range<usize>> {
        let backward = backward.unwrap_or(self.find.backward);
        if self.find.mode == FindMode::Regex {
            return self.find_next_regex(backward);
        }
        let patterns = match self.find.patterns() {
            Ok(patterns) => patterns,
            Err(error) => {
                self.set_status(error);
                return None;
            }
        };
        let wrap = self.find.wrap;
        let tab = self.active_tab_mut()?;
        let from = if tab.has_selection() {
            let (start, end) = tab.selection().range();
            if backward {
                if start == 0 {
                    if !wrap {
                        self.set_status("Pattern not found");
                        return None;
                    }
                    tab.doc.len()
                } else {
                    start - 1
                }
            } else {
                end + 1
            }
        } else if backward {
            if tab.cursor == 0 {
                if !wrap {
                    self.set_status("Pattern not found");
                    return None;
                }
                tab.doc.len()
            } else {
                tab.cursor - 1
            }
        } else {
            tab.cursor
        };
        let options = SearchOptions { backward, wrap };
        let found = nearest_hit(&tab.doc, &patterns, from, options).and_then(|hit| match hit {
            Some(hit) => Ok(Some((hit, all_hits(&tab.doc, &patterns)?))),
            None => Ok(None),
        });
        match found {
            Ok(Some((hit, hits))) => {
                tab.record_jump(hit.start);
                tab.anchor = Some(hit.end - 1);
                tab.cursor = hit.start;
                tab.pending_nibble = None;
                tab.scroll_to_cursor = true;
                tab.set_search_hits(hits);
                Some(hit)
            }
            Ok(None) => {
                self.set_status("Pattern not found");
                None
            }
            Err(error) => {
                self.set_status(format!("Cannot read the file: {error}"));
                None
            }
        }
    }

    pub fn find_all(&mut self) {
        if self.find.mode == FindMode::Regex {
            self.find_all_regex();
            return;
        }
        let patterns = match self.find.patterns() {
            Ok(patterns) => patterns,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        if let Some(tab) = self.active_tab_mut() {
            match all_hits(&tab.doc, &patterns) {
                Ok(hits) => {
                    let count = hits.len().min(MAX_SEARCH_HITS);
                    tab.set_search_hits(hits);
                    self.set_status(format!("{count} match(es)"));
                }
                Err(error) => self.set_status(format!("Cannot read the file: {error}")),
            }
        }
    }

    /// Start the indexed search over the active document in the background.
    /// The document is streamed in chunks, so its size is bounded by
    /// [`IndexBudget`], not by memory. The dialog polls it with
    /// [`Self::poll_indexed_search`]; tests can wait for it with
    /// [`Self::finish_indexed_search`].
    pub fn start_indexed_search(&mut self) {
        if self.indexed_job.is_some() {
            return;
        }
        let query = self.indexed_query.trim().to_string();
        if query.is_empty() {
            self.indexed_hits.clear();
            self.indexed_message = "Enter a query".into();
            return;
        }
        let Some(tab) = self.active_tab() else {
            self.indexed_hits.clear();
            self.indexed_message = "No document open".into();
            return;
        };
        let document = tab.doc.clone();
        let total = document.len();
        let budget = self.index_budget;
        let used = if budget.max_bytes == 0 {
            total
        } else {
            budget.max_bytes.min(total)
        };
        let charset = self.settings.charset;
        let (sender, receiver) = std::sync::mpsc::channel();
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let progress = std::sync::Arc::new(IndexProgress::new(used));
        let worker_progress = progress.clone();
        let label = format!("Searching for {query}…");
        std::thread::spawn(move || {
            let result = indexed_search_document(
                &document,
                charset,
                &query,
                INDEX_SNIPPET_RADIUS,
                budget,
                &worker_cancel,
                |done| {
                    worker_progress.record(done);
                },
            )
            .map(|hits| IndexedSearchOutcome { hits, used, total });
            let _ = sender.send(result);
        });
        self.indexed_job = Some(BackgroundJob {
            receiver,
            cancel,
            token: None,
            progress: None,
            label,
        });
        self.indexed_progress = Some(progress);
        self.indexed_message = if used < total {
            format!("Searching the first {used} of {total} bytes…")
        } else {
            format!("Searching {total} bytes…")
        };
    }

    /// Run the indexed search and wait for it.
    pub fn run_indexed_search(&mut self) {
        self.start_indexed_search();
        self.finish_indexed_search();
    }

    /// Poll the running search and apply a finished result. Returns whether
    /// it is still running.
    pub fn poll_indexed_search(&mut self) -> bool {
        if let (Some(job), Some(progress)) = (&mut self.indexed_job, &self.indexed_progress) {
            job.label = progress.label();
        }
        let Some(job) = &self.indexed_job else {
            return false;
        };
        let received = job.receiver.try_recv();
        match received {
            Ok(Ok(outcome)) => {
                self.indexed_message =
                    indexed_hit_summary(outcome.hits.len(), outcome.used, outcome.total);
                self.indexed_hits = outcome.hits;
                self.indexed_job = None;
                self.indexed_progress = None;
                false
            }
            Ok(Err(error)) => {
                self.indexed_hits.clear();
                self.indexed_message = if error == SEARCH_CANCELLED {
                    "Search cancelled".into()
                } else {
                    format!("Query error: {error}")
                };
                self.indexed_job = None;
                self.indexed_progress = None;
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.indexed_message = "The search stopped unexpectedly".into();
                self.indexed_job = None;
                self.indexed_progress = None;
                false
            }
        }
    }

    /// Wait for the running search and apply its result.
    pub fn finish_indexed_search(&mut self) {
        let Some(job) = self.indexed_job.take() else {
            return;
        };
        match job.receiver.recv() {
            Ok(Ok(outcome)) => {
                self.indexed_message =
                    indexed_hit_summary(outcome.hits.len(), outcome.used, outcome.total);
                self.indexed_hits = outcome.hits;
            }
            Ok(Err(error)) => {
                self.indexed_hits.clear();
                self.indexed_message = if error == SEARCH_CANCELLED {
                    "Search cancelled".into()
                } else {
                    format!("Query error: {error}")
                };
            }
            Err(_) => self.indexed_message = "The search stopped unexpectedly".into(),
        }
        self.indexed_progress = None;
    }

    /// Ask the running search to stop; the worker checks between chunks.
    pub fn cancel_indexed_search(&mut self) {
        if let Some(job) = &self.indexed_job {
            job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            self.indexed_message = "Cancelling…".into();
        }
    }

    /// Label of the running background operation, for the status spinner.
    pub fn busy_label(&self) -> Option<&str> {
        self.task
            .as_ref()
            .map(|job| job.label.as_str())
            .or_else(|| self.indexed_job.as_ref().map(|job| job.label.as_str()))
    }

    /// Parse the active document by its signature and show the result.
    pub fn describe_document(&mut self) {
        let found = self
            .whole_content()
            .map(|bytes| crate::report::describe(&bytes));
        match found {
            Ok(Some(Ok(description))) => {
                self.description = Some(description);
                self.dialogs.description = true;
            }
            Ok(Some(Err(error))) => self.set_status(format!("Cannot parse: {error}")),
            Ok(None) => self.set_status("No parser knows this kind of file"),
            Err(error) => self.set_status(error),
        }
    }

    // ----- background tasks ------------------------------------------------

    /// Run `work` off the UI thread; [`Self::poll_task`] applies what it
    /// returns. One task runs at a time.
    fn start_task(&mut self, label: &str, work: impl FnOnce() -> Completion + Send + 'static) {
        if self.task.is_some() {
            self.set_status("Another operation is still running");
            return;
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        self.task = Some(BackgroundJob {
            receiver,
            cancel: std::sync::Arc::default(),
            token: None,
            progress: Some(TaskProgress::new()),
            label: label.to_string(),
        });
        std::thread::spawn(move || {
            // The receiver is gone only when the application is closing.
            let _ = sender.send(Ok(work()));
        });
    }

    /// Run `work` off the UI thread with a [`CancelToken`](crate::forensics::CancelToken)
    /// and live progress; [`Self::poll_task`] applies what it returns. One task
    /// runs at a time.
    pub(crate) fn start_cancellable_task(
        &mut self,
        label: &str,
        work: impl FnOnce(TaskControl) -> Completion + Send + 'static,
    ) {
        if self.task.is_some() {
            self.set_status("Another operation is still running");
            return;
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let token = crate::forensics::CancelToken::new();
        let progress = TaskProgress::new();
        let control = TaskControl {
            progress: progress.clone(),
            cancel: token.clone(),
        };
        self.task = Some(BackgroundJob {
            receiver,
            cancel: std::sync::Arc::default(),
            token: Some(token),
            progress: Some(progress),
            label: label.to_string(),
        });
        std::thread::spawn(move || {
            // The receiver is gone only when the application is closing.
            let _ = sender.send(Ok(work(control)));
        });
    }

    /// Whether a background task is running.
    pub fn task_running(&self) -> bool {
        self.task.is_some()
    }

    /// Fraction of the running background task, when it reports one.
    pub fn task_progress_fraction(&self) -> Option<f32> {
        self.task
            .as_ref()
            .and_then(|job| job.progress.as_ref())
            .and_then(TaskProgress::fraction)
    }

    /// Whether the running background task accepts cancellation.
    pub fn task_cancellable(&self) -> bool {
        self.task.as_ref().is_some_and(|job| job.token.is_some())
    }

    /// Whether cancellation of the running task was requested.
    pub fn task_cancel_requested(&self) -> bool {
        self.task
            .as_ref()
            .and_then(|job| job.token.as_ref())
            .is_some_and(crate::forensics::CancelToken::is_cancelled)
    }

    /// Ask the running cancellable task to stop; what it wrote so far is kept
    /// by the operation. Returns whether a cancellation token was signalled.
    pub fn cancel_task(&mut self) -> bool {
        let Some(token) = self.task.as_ref().and_then(|job| job.token.as_ref()) else {
            return false;
        };
        token.cancel();
        true
    }

    /// Apply the task's result once it is there; true while it runs.
    pub fn poll_task(&mut self) -> bool {
        let Some(job) = &self.task else {
            return false;
        };
        let received = job.receiver.try_recv();
        if matches!(received, Err(std::sync::mpsc::TryRecvError::Empty)) {
            return true;
        }
        self.task = None;
        match received {
            Ok(Ok(apply)) => apply(self),
            _ => self.set_status("The operation stopped unexpectedly"),
        }
        false
    }

    /// Wait for the running task and apply its result.
    pub fn finish_task(&mut self) {
        let Some(job) = self.task.take() else {
            return;
        };
        match job.receiver.recv() {
            Ok(Ok(apply)) => apply(self),
            _ => self.set_status("The operation stopped unexpectedly"),
        }
    }

    /// Hash the active document, or its selection, off the UI thread.
    pub fn compute_checksums(&mut self) {
        let Some(tab) = self.active_tab() else {
            self.checksum_results = checksums::checksums(&[]);
            self.tlsh_result = None;
            return;
        };
        let range = match self.checksum_scope {
            Scope::WholeFile => 0..tab.doc.len(),
            Scope::Selection => tab.selection_span(),
        };
        // The clone is a snapshot: later edits do not change what is hashed.
        let document = tab.doc.clone();
        let total = range.end.saturating_sub(range.start);
        self.start_cancellable_task("Computing checksums…", move |control| {
            let mut reader = TlshReader {
                inner: TaskReader {
                    inner: document.reader(range),
                    read: 0,
                    total,
                    progress: control.progress.clone(),
                    cancel: control.cancel_token().clone(),
                },
                hasher: TlshHasher::new(),
            };
            let results = checksums::hash_reader(&mut reader);
            let tlsh = reader.hasher.digest().map(|digest| digest.to_string());
            let cancel = control.cancel_token().clone();
            Box::new(move |app: &mut HexCraftApp| {
                let cancelled = cancel.is_cancelled();
                match results {
                    Ok(results) if !cancelled => {
                        app.checksum_results = results;
                        app.tlsh_result = tlsh;
                    }
                    Ok(_) => {
                        app.checksum_results.clear();
                        app.tlsh_result = None;
                        app.set_status("Computing checksums cancelled");
                    }
                    Err(error) => {
                        app.checksum_results.clear();
                        app.tlsh_result = None;
                        if cancelled {
                            app.set_status("Computing checksums cancelled");
                        } else {
                            app.set_status(format!("Cannot read the file: {error}"));
                        }
                    }
                }
            })
        });
    }

    /// Carve the active document off the UI thread, honouring the task's
    /// cancellation token.
    pub fn scan_for_files(&mut self) {
        let Some(tab) = self.active_tab() else {
            return;
        };
        let document = tab.doc.clone();
        let max = self.whole_file_max;
        self.start_cancellable_task("Scanning for files…", move |control| {
            let cancel = control.cancel_token().clone();
            let carved = content(&document, 0..document.len(), max)
                .map(|data| crate::forensics::carve_with(&data, Some(&cancel)));
            Box::new(move |app: &mut HexCraftApp| match carved {
                Ok(carved) => {
                    let count = carved.len();
                    let cancelled = cancel.is_cancelled();
                    app.forensics_carved = carved;
                    app.carved_from = Some(document);
                    if cancelled {
                        app.set_status(format!("Scanning cancelled: {count} file(s) carved"));
                    } else {
                        app.set_status(format!("{count} file(s) carved"));
                    }
                }
                Err(error) => app.set_status(error),
            })
        });
    }

    /// Write the carved files below `directory`, from the content they were
    /// found in.
    pub fn extract_carved(&mut self, directory: &std::path::Path) {
        let Some(document) = &self.carved_from else {
            self.set_status("Scan for files first");
            return;
        };
        let result = content(document, 0..document.len(), self.whole_file_max)
            .map_err(std::io::Error::other)
            .and_then(|data| extract_carved_files(&data, &self.forensics_carved, directory, None));
        match result {
            Ok(files) => self.set_status(format!("Extracted {} file(s)", files.len())),
            Err(error) => self.set_status(format!("Extraction failed: {error}")),
        }
    }

    /// Extract the carved files off the UI thread with progress and
    /// cancellation. Files written before a cancel are kept.
    pub fn start_extract_carved(&mut self, directory: &std::path::Path) {
        let Some(document) = self.carved_from.clone() else {
            self.set_status("Scan for files first");
            return;
        };
        let carved = self.forensics_carved.clone();
        let directory = directory.to_path_buf();
        let max = self.whole_file_max;
        self.start_cancellable_task("Extracting carved files…", move |control| {
            let result = content(&document, 0..document.len(), max)
                .map_err(std::io::Error::other)
                .and_then(|data| extract_carved_files(&data, &carved, &directory, Some(&control)));
            let cancel = control.cancel_token().clone();
            Box::new(move |app: &mut HexCraftApp| {
                let cancelled = cancel.is_cancelled();
                match result {
                    Ok(files) if cancelled => app.set_status(format!(
                        "Extraction cancelled: {} file(s) extracted",
                        files.len()
                    )),
                    Ok(files) => app.set_status(format!("Extracted {} file(s)", files.len())),
                    Err(error) => app.set_status(format!("Extraction failed: {error}")),
                }
            })
        });
    }

    /// Image the forensics source into the forensics image off the UI thread.
    /// Devices that may never end are capped at the device limit.
    pub fn acquire_image(&mut self) {
        let source = PathBuf::from(self.forensics_source.trim());
        let image = PathBuf::from(self.forensics_image.trim());
        if source.as_os_str().is_empty() || image.as_os_str().is_empty() {
            self.set_status("Choose a source and an image path");
            return;
        }
        let max = match self.forensics_max.trim() {
            "" => None,
            text => match text.parse::<u64>() {
                Ok(value) => Some(value),
                Err(_) => {
                    self.set_status("Max bytes must be a number");
                    return;
                }
            },
        };
        let mode = self.acquire_mode.min(ACQUIRE_MODES.len() - 1);
        let format = CONVERTIBLE_IMAGE_FORMATS
            .get(self.acquire_format)
            .copied()
            .unwrap_or(crate::image::ImageFormat::Raw);
        let offset = match self.acquire_offset.trim() {
            "" => 0u64,
            text => match parse_offset(text, 0) {
                Some(value) => value as u64,
                None => {
                    self.set_status("Offset must be a number");
                    return;
                }
            },
        };
        let length = match self.acquire_length.trim() {
            "" => None,
            text => match parse_offset(text, 0) {
                Some(value) => Some(value as u64),
                None => {
                    self.set_status("Length must be a number");
                    return;
                }
            },
        };
        if mode == 1 && length.is_none() {
            self.set_status("A snippet needs an offset and a length");
            return;
        }
        let fallback = if self.device_limit == 0 {
            MAX_DEVICE_BYTES
        } else {
            self.device_limit
        };
        let limit = max.or_else(|| crate::forensics::default_acquire_limit(&source, fallback));
        let label = format!("Acquiring {}…", ACQUIRE_MODES[mode]);
        self.start_cancellable_task(&label, move |control| {
            let cancel = control.cancel_token().clone();
            let result: Result<(Option<crate::forensics::AcquisitionReport>, bool), String> =
                match mode {
                    1 => {
                        let options = crate::forensics::CloneOptions {
                            max_bytes: max,
                            cancel: Some(cancel.clone()),
                            progress: Some(clone_progress_callback(control.progress.clone())),
                            ..Default::default()
                        };
                        let end = offset.saturating_add(length.unwrap_or(0));
                        crate::forensics::acquire_snippet(&source, &image, offset..end, &options)
                            .map(|report| {
                                let cancelled = report.cancelled;
                                (Some(report), cancelled)
                            })
                            .map_err(|error| error.to_string())
                    }
                    2 => {
                        let options = crate::forensics::CloneOptions {
                            cancel: Some(cancel.clone()),
                            progress: Some(clone_progress_callback(control.progress.clone())),
                            ..Default::default()
                        };
                        crate::forensics::acquire_skeleton(&source, &image, &options)
                            .map(|report| (None, report.cancelled))
                            .map_err(|error| error.to_string())
                    }
                    3 => {
                        let options = crate::forensics::CloneOptions {
                            cancel: Some(cancel.clone()),
                            progress: Some(clone_progress_callback(control.progress.clone())),
                            ..Default::default()
                        };
                        crate::forensics::acquire_cleansed(&source, &image, &options)
                            .map(|report| (None, report.cancelled))
                            .map_err(|error| error.to_string())
                    }
                    4 => {
                        let options = crate::forensics::LogicalOptions {
                            cancel: Some(cancel.clone()),
                            ..Default::default()
                        };
                        crate::forensics::acquire_logical(&source, &image, &options)
                            .map(|report| (None, report.cancelled))
                            .map_err(|error| error.to_string())
                    }
                    _ if format == crate::image::ImageFormat::Raw => {
                        crate::forensics::acquire_as_named_with(
                            &source,
                            &image,
                            limit,
                            Some(&cancel),
                        )
                        .map(|report| {
                            let cancelled = report.cancelled;
                            (Some(report), cancelled)
                        })
                        .map_err(|error| error.to_string())
                    }
                    _ => {
                        // Acquire raw next to the target, then convert through
                        // the image writer.
                        let temporary =
                            image.with_extension(format!("hexcraft-{}.raw", std::process::id()));
                        let acquired = crate::forensics::acquire_with(
                            &source,
                            &temporary,
                            limit,
                            Some(&cancel),
                        );
                        match acquired {
                            Ok(report) if report.cancelled => {
                                let _ = std::fs::remove_file(&temporary);
                                Ok((Some(report), true))
                            }
                            Ok(mut report) => {
                                let converted = crate::image::convert_with_options(
                                    &temporary,
                                    &image,
                                    format,
                                    crate::image::WriteOptions::default(),
                                );
                                let _ = std::fs::remove_file(&temporary);
                                match converted {
                                    Ok(_) => {
                                        report.image = image.clone();
                                        Ok((Some(report), false))
                                    }
                                    Err(error) => Err(error.to_string()),
                                }
                            }
                            Err(error) => {
                                let _ = std::fs::remove_file(&temporary);
                                Err(error.to_string())
                            }
                        }
                    }
                };
            Box::new(move |app: &mut HexCraftApp| {
                let cancelled_now = cancel.is_cancelled();
                match result {
                    Ok((report, cancelled)) => {
                        if cancelled || cancelled_now {
                            match report {
                                Some(report) => app.set_status(format!(
                                    "Image acquisition cancelled: {} bytes written",
                                    report.bytes
                                )),
                                None => app.set_status("Image acquisition cancelled"),
                            }
                        } else if let Some(report) = report {
                            app.set_status(if report.verified {
                                "Image acquired and verified"
                            } else {
                                "Image acquired, but verification FAILED"
                            });
                            app.forensics_report = Some(report);
                        } else {
                            app.set_status("Acquisition finished");
                        }
                    }
                    Err(error) => app.set_status(format!("Acquisition failed: {error}")),
                }
            })
        });
    }

    /// Clone the forensics source onto the forensics image off the UI thread,
    /// with progress and cancellation.
    pub fn clone_image(&mut self) {
        let source = PathBuf::from(self.forensics_source.trim());
        let image = PathBuf::from(self.forensics_image.trim());
        if source.as_os_str().is_empty() || image.as_os_str().is_empty() {
            self.set_status("Choose a source and an image path");
            return;
        }
        let max = match self.forensics_max.trim() {
            "" => None,
            text => match text.parse::<u64>() {
                Ok(value) => Some(value),
                Err(_) => {
                    self.set_status("Max bytes must be a number");
                    return;
                }
            },
        };
        let total = max.or_else(|| {
            std::fs::metadata(&source)
                .ok()
                .filter(|metadata| metadata.is_file())
                .map(|metadata| metadata.len())
        });
        self.start_cancellable_task("Cloning image…", move |control| {
            let cancel = control.cancel_token().clone();
            let options = crate::forensics::CloneOptions {
                max_bytes: total,
                progress: Some(clone_progress_callback(control.progress.clone())),
                cancel: Some(cancel.clone()),
                verify: true,
                ..Default::default()
            };
            let result = crate::forensics::clone_disk(&source, &image, &options)
                .map_err(|error| error.to_string());
            Box::new(move |app: &mut HexCraftApp| match result {
                Ok(report) if report.cancelled || cancel.is_cancelled() => app.set_status(format!(
                    "Clone cancelled: {} bytes written",
                    report.bytes_copied
                )),
                Ok(report) => {
                    app.set_status(if report.verified {
                        format!("Cloned {} bytes and verified", report.bytes_copied)
                    } else {
                        format!("Cloned {} bytes; verification FAILED", report.bytes_copied)
                    });
                }
                Err(error) => app.set_status(format!("Clone failed: {error}")),
            })
        });
    }

    /// Rescue-copy the forensics source into the forensics image off the UI
    /// thread, retrying bad sectors, with progress and cancellation.
    pub fn rescue_image(&mut self) {
        let source = PathBuf::from(self.forensics_source.trim());
        let image = PathBuf::from(self.forensics_image.trim());
        if source.as_os_str().is_empty() || image.as_os_str().is_empty() {
            self.set_status("Choose a source and an image path");
            return;
        }
        let max = match self.forensics_max.trim() {
            "" => None,
            text => match text.parse::<u64>() {
                Ok(value) => Some(value),
                Err(_) => {
                    self.set_status("Max bytes must be a number");
                    return;
                }
            },
        };
        self.start_cancellable_task("Rescuing image…", move |control| {
            let cancel = control.cancel_token().clone();
            let result = crate::forensics::rescue_with(&source, &image, max, None, Some(&cancel))
                .map_err(|error| error.to_string());
            Box::new(move |app: &mut HexCraftApp| match result {
                Ok(report) if report.cancelled || cancel.is_cancelled() => {
                    app.set_status(format!("Rescue cancelled: {} bytes written", report.bytes))
                }
                Ok(report) => app.set_status(format!(
                    "Rescued {} bytes, {} unreadable range(s){}",
                    report.bytes,
                    report.bad.len(),
                    if report.verified { ", verified" } else { "" }
                )),
                Err(error) => app.set_status(format!("Rescue failed: {error}")),
            })
        });
    }

    pub fn replace(&mut self) {
        if self.find.mode == FindMode::Regex {
            self.replace_regex();
            return;
        }
        let replacement = match self.find.replacement_bytes() {
            Ok(bytes) => bytes,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        if self.find_next(None).is_none() {
            return;
        }
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let span = tab.selection_span();
        tab.doc.replace(span.clone(), &replacement);
        tab.cursor = span.start.saturating_add(replacement.len());
        tab.anchor = None;
        tab.clamp_cursor();
        self.find_next(None);
    }

    pub fn replace_all(&mut self) {
        if self.find.mode == FindMode::Regex {
            self.replace_all_regex();
            return;
        }
        let pattern = match self.find.pattern() {
            Ok(pattern) => pattern,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        let replacement = match self.find.replacement_bytes() {
            Ok(bytes) => bytes,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let hits = if tab.doc.is_paged() {
            match search::find_all_windowed(
                tab.doc.len(),
                search::SEARCH_WINDOW_BYTES,
                |range| tab.doc.read_range(range),
                &pattern,
                MAX_SEARCH_HITS + 1,
            ) {
                Ok(hits) if hits.len() > MAX_SEARCH_HITS => {
                    self.set_status("Too many matches to replace at once");
                    return;
                }
                Ok(hits) => hits,
                Err(error) => {
                    self.set_status(format!("Cannot read the file: {error}"));
                    return;
                }
            }
        } else {
            search::replace_all(tab.doc.bytes(), &pattern, &replacement).1
        };
        if hits.is_empty() {
            self.set_status("Pattern not found");
            return;
        }
        let edits: Vec<(Range<usize>, Vec<u8>)> = hits
            .iter()
            .map(|hit| (hit.clone(), replacement.clone()))
            .collect();
        let changed = tab.doc.replace_many(&edits);
        tab.search_hits.clear();
        tab.anchor = None;
        tab.clamp_cursor();
        let count = hits.len();
        let status = if changed {
            format!("Replaced {count} match(es), {} bytes", tab.doc.len())
        } else {
            "Nothing replaced".to_string()
        };
        self.set_status(status);
    }

    // ----- regex search ---------------------------------------------------

    fn compile_find_regex(&mut self) -> Option<crate::regex::Regex> {
        match crate::regex::Regex::new(&self.find.input) {
            Ok(regex) => Some(regex),
            Err(error) => {
                self.set_status(format!("Regex: {error}"));
                None
            }
        }
    }

    fn find_next_regex(&mut self, backward: bool) -> Option<Range<usize>> {
        let regex = self.compile_find_regex()?;
        let wrap = self.find.wrap;
        let tab = self.active_tab_mut()?;
        let from = if tab.has_selection() {
            let (start, end) = tab.selection().range();
            if backward { start } else { end + 1 }
        } else {
            tab.cursor
        };
        let matches = match regex_matches_in_document(&tab.doc, &regex, MAX_SEARCH_HITS) {
            Ok(matches) => matches,
            Err(error) => {
                self.set_status(error);
                return None;
            }
        };
        let hit = if backward {
            matches
                .iter()
                .rev()
                .find(|range| range.end <= from)
                .cloned()
                .or_else(|| if wrap { matches.last().cloned() } else { None })
        } else {
            matches
                .iter()
                .find(|range| range.start >= from)
                .cloned()
                .or_else(|| {
                    if wrap && from > 0 {
                        matches.first().cloned()
                    } else {
                        None
                    }
                })
        };
        match hit {
            Some(hit) => {
                tab.record_jump(hit.start);
                // An empty match still gets an anchor so the next search
                // advances instead of finding the same position forever.
                tab.anchor = Some(hit.end.saturating_sub(1).max(hit.start));
                tab.cursor = hit.start;
                tab.pending_nibble = None;
                tab.scroll_to_cursor = true;
                tab.set_search_hits(matches);
                Some(hit)
            }
            None => {
                self.set_status("Pattern not found");
                None
            }
        }
    }

    fn find_all_regex(&mut self) {
        let Some(regex) = self.compile_find_regex() else {
            return;
        };
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let hits = match regex_matches_in_document(&tab.doc, &regex, MAX_SEARCH_HITS) {
            Ok(hits) => hits,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        tab.set_search_hits(hits);
        let count = tab.search_hits.len();
        self.set_status(format!("{count} match(es)"));
    }

    fn replace_regex(&mut self) {
        let Some(regex) = self.compile_find_regex() else {
            return;
        };
        let replacement = self.find.replacement.as_bytes().to_vec();
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let matches = match regex_matches_in_document(&tab.doc, &regex, MAX_SEARCH_HITS) {
            Ok(matches) => matches,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        let Some(hit) = matches.into_iter().find(|hit| hit.start >= tab.cursor) else {
            self.set_status("Pattern not found");
            return;
        };
        if hit.start == hit.end {
            tab.doc.insert(hit.start, &replacement);
        } else {
            tab.doc.replace(hit.clone(), &replacement);
        }
        tab.cursor = hit.start.saturating_add(replacement.len());
        tab.anchor = None;
        tab.search_hits.clear();
        tab.clamp_cursor();
    }

    fn replace_all_regex(&mut self) {
        let Some(regex) = self.compile_find_regex() else {
            return;
        };
        let replacement = self.find.replacement.as_bytes().to_vec();
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let hits = match regex_matches_in_document(&tab.doc, &regex, MAX_SEARCH_HITS) {
            Ok(hits) => hits,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        if hits.is_empty() {
            self.set_status("Pattern not found");
            return;
        }
        let edits: Vec<(Range<usize>, Vec<u8>)> = hits
            .iter()
            .map(|hit| (hit.clone(), replacement.clone()))
            .collect();
        let changed = tab.doc.replace_many(&edits);
        tab.search_hits.clear();
        tab.anchor = None;
        tab.clamp_cursor();
        let count = hits.len();
        self.set_status(if changed {
            format!("Replaced {count} match(es)")
        } else {
            "Nothing replaced".to_string()
        });
    }

    // ----- keyboard ------------------------------------------------------

    fn handle_input(&mut self, ui: &mut egui::Ui) {
        let focused = ui.ctx().memory(|memory| memory.focused().is_some());
        let (command, shift, alt) =
            ui.input(|i| (i.modifiers.command, i.modifiers.shift, i.modifiers.alt));
        let pressed = |key| ui.input(|i| i.key_pressed(key));

        if command {
            if pressed(egui::Key::O) {
                self.open_file_dialog();
                return;
            }
            if pressed(egui::Key::S) {
                let index = self.active;
                if shift {
                    self.save_as_tab(index);
                } else {
                    self.save_tab(index);
                }
                return;
            }
            if pressed(egui::Key::N) {
                self.dialogs.new_file = true;
                return;
            }
            if pressed(egui::Key::W) {
                let index = self.active;
                self.request_close_tab(index);
                return;
            }
            if pressed(egui::Key::Q) {
                self.request_quit();
                return;
            }
            if pressed(egui::Key::P) {
                self.open_print_dialog();
                return;
            }
            if pressed(egui::Key::F) {
                self.dialogs.find = true;
                return;
            }
            if pressed(egui::Key::H) {
                self.dialogs.find = true;
                return;
            }
            if pressed(egui::Key::G) {
                self.dialogs.goto = true;
                return;
            }
            if pressed(egui::Key::A) && !focused {
                if let Some(tab) = self.active_tab_mut() {
                    tab.select_all();
                }
                return;
            }
            if pressed(egui::Key::Z) && !focused {
                if shift {
                    self.redo();
                } else {
                    self.undo();
                }
                return;
            }
            if pressed(egui::Key::Y) && !focused {
                self.redo();
                return;
            }
            if self.block_mode && pressed(egui::Key::C) && !focused {
                self.run_block_action(BlockAction::Copy);
                return;
            }
            if self.block_mode && pressed(egui::Key::V) && !focused {
                self.run_block_action(BlockAction::Replace);
                return;
            }
            if pressed(egui::Key::C) && !focused {
                if shift {
                    self.copy_text();
                } else {
                    self.copy_hex();
                }
                return;
            }
            if pressed(egui::Key::X) && !focused {
                self.cut();
                return;
            }
            if pressed(egui::Key::V) && !focused {
                self.paste(if shift { Some(true) } else { None });
                return;
            }
            if (pressed(egui::Key::Tab)
                || pressed(egui::Key::PageDown)
                || pressed(egui::Key::PageUp))
                && !self.tabs.is_empty()
            {
                let forward = !shift && !pressed(egui::Key::PageUp);
                self.active = if forward {
                    (self.active + 1) % self.tabs.len()
                } else {
                    (self.active + self.tabs.len() - 1) % self.tabs.len()
                };
                return;
            }
        }

        if alt && pressed(egui::Key::ArrowLeft) {
            self.jump_history_move(false);
            return;
        }
        if alt && pressed(egui::Key::ArrowRight) {
            self.jump_history_move(true);
            return;
        }

        if pressed(egui::Key::F3) {
            self.find_next(Some(shift));
            return;
        }
        if pressed(egui::Key::F4) {
            self.find_next(Some(true));
            return;
        }

        // Escape backs out one step: a prompt, then open dialogs, then the
        // selection.
        if pressed(egui::Key::Escape) {
            if self.pending_close.is_some() {
                self.pending_close = None;
                return;
            }
            if self.pending_quit {
                self.pending_quit = false;
                return;
            }
            if self.close_dialogs() {
                return;
            }
        }

        if focused {
            return;
        }

        let bytes_per_row = self.settings.bytes_per_row;
        let charset = self.settings.charset;
        let Some(tab) = self.active_tab_mut() else {
            return;
        };

        if pressed(egui::Key::ArrowLeft) {
            tab.move_cursor(-1, 0, bytes_per_row, shift);
        }
        if pressed(egui::Key::ArrowRight) {
            tab.move_cursor(1, 0, bytes_per_row, shift);
        }
        if pressed(egui::Key::ArrowUp) {
            tab.move_cursor(0, -1, bytes_per_row, shift);
        }
        if pressed(egui::Key::ArrowDown) {
            tab.move_cursor(0, 1, bytes_per_row, shift);
        }
        if pressed(egui::Key::PageUp) {
            tab.move_cursor(0, -16, bytes_per_row, shift);
        }
        if pressed(egui::Key::PageDown) {
            tab.move_cursor(0, 16, bytes_per_row, shift);
        }
        if pressed(egui::Key::Home) {
            if command {
                tab.set_cursor_absolute(0, shift);
            } else {
                let row_start = tab.cursor / bytes_per_row * bytes_per_row;
                tab.set_cursor(row_start, shift);
            }
        }
        if pressed(egui::Key::End) {
            let target = if command {
                tab.doc.len().saturating_sub(1)
            } else {
                (tab.cursor / bytes_per_row * bytes_per_row + bytes_per_row - 1)
                    .min(tab.doc.len().saturating_sub(1))
            };
            tab.set_cursor_absolute(target, shift);
        }
        if pressed(egui::Key::Escape) {
            tab.clear_selection();
        }
        // Tab switches between the hex and ASCII columns, as in WinHex. It is
        // consumed so egui's focus navigation does not take it.
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab))
            || ui.input_mut(|i| i.consume_key(egui::Modifiers::SHIFT, egui::Key::Tab))
        {
            tab.column = match tab.column {
                EditColumn::Hex => EditColumn::Ascii,
                EditColumn::Ascii => EditColumn::Hex,
            };
            tab.pending_nibble = None;
        }
        if pressed(egui::Key::Insert) {
            tab.insert_mode = !tab.insert_mode;
        }
        if pressed(egui::Key::Delete) {
            tab.delete_selection();
        }
        if pressed(egui::Key::Backspace) {
            tab.backspace();
        }

        // Text entry: hex nibbles in the hex column, characters in ASCII.
        let events = ui.input(|i| i.events.clone());
        let mut refused = None;
        for event in events {
            match event {
                egui::Event::Text(text) if !command && !alt => {
                    for c in text.chars() {
                        if tab.column == EditColumn::Hex && c.is_ascii_hexdigit() {
                            tab.type_hex_digit(c.to_digit(16).unwrap() as u8);
                        } else if tab.column == EditColumn::Ascii && !c.is_control() {
                            refused = tab.type_text(&c.to_string(), charset).err().or(refused);
                        }
                    }
                }
                egui::Event::Paste(text) => {
                    let hex = looks_like_hex(&text);
                    if hex {
                        if let Ok(bytes) = encoding::parse_hex(&text) {
                            tab.write_bytes(&bytes);
                        }
                    } else {
                        refused = tab.type_text(&text, charset).err().or(refused);
                    }
                }
                _ => {}
            }
        }
        if let Some(error) = refused {
            self.set_status(format!("Not written: {error}"));
        }
    }

    fn report(&mut self, result: Option<Result<(), String>>) {
        match result {
            Some(Err(error)) => self.set_status(error),
            Some(Ok(())) => {}
            None => {}
        }
    }

    /// Close every open dialog window, keeping the docked panels (inspector
    /// and case tree). Returns whether any dialog was open.
    pub fn close_dialogs(&mut self) -> bool {
        let before = self.dialogs.clone();
        self.dialogs = Dialogs {
            inspector: before.inspector,
            case_tree: before.case_tree,
            ..Dialogs::default()
        };
        before != self.dialogs
    }

    /// Print the active document as a hex dump through the system queue.
    /// Open the print dialog for the active document, rendering its PDF and
    /// listing the printers.
    pub fn open_print_dialog(&mut self) {
        let Some(name) = self.active_tab().map(|tab| tab.doc.file_name()) else {
            self.set_status("No document open");
            return;
        };
        let bytes_per_row = self.settings.bytes_per_row;
        let job = match self
            .whole_content()
            .map(|bytes| PrintJob::hex_dump_job(&name, &bytes, bytes_per_row, 64 * 1024))
        {
            Ok(job) => job,
            Err(error) => {
                self.set_status(error);
                return;
            }
        };
        self.print_pdf = Some(crate::print::render_pdf(&job));
        self.print_job_name = name;
        self.print_printers = match SystemPrintBackend::printers() {
            Ok(printers) => printers,
            Err(error) => {
                self.print_message = format!("Cannot list printers: {error}");
                Vec::new()
            }
        };
        self.print_default = SystemPrintBackend::default_printer().ok().flatten();
        let (targets, selected) =
            print_targets(&self.print_printers, self.print_default.as_deref());
        self.print_printers = targets;
        self.print_selected = selected.and_then(|index| self.print_printers.get(index).cloned());
        self.print_error = None;
        self.dialogs.print = true;
    }

    /// Print the rendered job to the selected printer.
    pub fn print_job(&mut self) {
        let Some(pdf) = self.print_pdf.clone() else {
            self.print_error = Some(print_failure_message("there is nothing to print"));
            return;
        };
        let Some(printer) = self
            .print_selected
            .clone()
            .or_else(|| self.print_default.clone())
        else {
            self.print_error = Some(print_failure_message("no printer is configured"));
            return;
        };
        match SystemPrintBackend.submit_to(&printer, &self.print_job_name, &pdf) {
            Ok(()) => {
                self.print_message = format!("Sent {} to {printer}", self.print_job_name);
                self.print_error = None;
            }
            Err(error) => self.print_error = Some(print_failure_message(&error.to_string())),
        }
    }

    /// Save the rendered PDF through the file dialog.
    pub fn save_print_pdf(&mut self) {
        let Some(pdf) = self.print_pdf.clone() else {
            return;
        };
        let Some(path) = rfd::FileDialog::new()
            .add_filter("PDF", &["pdf"])
            .set_file_name(format!("{}.pdf", self.print_job_name))
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, &pdf) {
            Ok(()) => {
                self.print_message = format!("Saved PDF to {}", path.display());
                self.print_error = None;
            }
            Err(error) => {
                self.print_error = Some(format!("Cannot write {}: {error}", path.display()))
            }
        }
    }

    /// Open the rendered PDF in the system viewer.
    pub fn view_print_pdf(&mut self) {
        let Some(pdf) = self.print_pdf.clone() else {
            return;
        };
        match ViewBackend.submit(&self.print_job_name, &pdf) {
            Ok(()) => self.print_message = "Opened the PDF in the system viewer".to_string(),
            Err(error) => self.print_error = Some(format!("Cannot open the PDF: {error}")),
        }
    }

    // ----- auxiliary tools -----------------------------------------------

    /// Convert the chosen image into the chosen writable format.
    pub fn convert_image(&mut self) {
        let source = std::path::PathBuf::from(self.convert_source.trim());
        let target = std::path::PathBuf::from(self.convert_target.trim());
        if source.as_os_str().is_empty() || target.as_os_str().is_empty() {
            self.convert_message = "Choose a source and a target first".to_string();
            return;
        }
        let Some(format) = CONVERTIBLE_IMAGE_FORMATS.get(self.convert_format).copied() else {
            self.convert_message = "Choose an output format".to_string();
            return;
        };
        match crate::image::convert_with_options(
            &source,
            &target,
            format,
            crate::image::WriteOptions::default(),
        ) {
            Ok(bytes) => {
                self.convert_message = format!(
                    "Wrote {} as {} to {}",
                    format_bytes(bytes),
                    format.label(),
                    target.display()
                );
            }
            Err(error) => self.convert_message = format!("Conversion failed: {error}"),
        }
    }

    /// Write the loaded case as a portable package.
    pub fn export_portable_case(&mut self) {
        let Some(case) = &self.case else {
            self.portable_message = "No case loaded".to_string();
            return;
        };
        let directory = self.portable_directory.trim();
        if directory.is_empty() {
            self.portable_message = "Choose an output directory first".to_string();
            return;
        }
        match case.export_portable(std::path::Path::new(directory)) {
            Ok(package) => {
                self.portable_message = format!(
                    "Exported {} file(s), {} to {}",
                    package.files.len(),
                    format_bytes(package.total_bytes),
                    package.directory.display()
                );
            }
            Err(error) => self.portable_message = format!("Export failed: {error}"),
        }
    }

    /// Evaluate the template source as a C-like template over the active
    /// document.
    pub fn apply_c_template(&mut self) {
        let source = self.template_source.clone();
        let data = self
            .active_tab()
            .map(|tab| tab.doc.bytes().to_vec())
            .unwrap_or_default();
        match crate::template::CTemplate::parse_and_evaluate(&source, &data) {
            Ok(result) => {
                self.template_c_result = Some(result);
                self.template_c_error = None;
            }
            Err(error) => {
                self.template_c_result = None;
                self.template_c_error = Some(error.to_string());
            }
        }
    }

    /// Load a WinHex script (.tpl / .hh) from `path` into the script dialog.
    pub fn load_winhex_script_file(&mut self, path: &std::path::Path) {
        match std::fs::read_to_string(path) {
            Ok(source) => {
                self.winhex_script_path = path.display().to_string();
                self.winhex_script_source = source;
                self.winhex_script_result = None;
                self.winhex_script_error = None;
                self.set_status(format!("WinHex script loaded from {}", path.display()));
            }
            Err(error) => {
                let message = format!("Cannot read script {}: {error}", path.display());
                self.winhex_script_error = Some(message.clone());
                self.set_status(message);
            }
        }
    }

    /// Run the WinHex script in the script dialog against the active
    /// document, applying its edits in memory only through the document's
    /// own edit path. Nothing is written to disk; the usual Save flow
    /// persists the result. A read-only document, a script that fails to
    /// parse, and a script that errors while running are all left
    /// unchanged, with the reason in the dialog and the status line.
    pub fn run_winhex_script(&mut self) {
        let template =
            match crate::winhex_template::WinHexTemplate::parse(&self.winhex_script_source) {
                Ok(template) => template,
                Err(error) => {
                    self.winhex_script_result = None;
                    self.winhex_script_error = Some(format!("Script: {error}"));
                    self.set_status(format!("WinHex script: {error}"));
                    return;
                }
            };
        match self.active_tab() {
            None => {
                self.winhex_script_result = None;
                self.winhex_script_error = Some("No document open".into());
                self.set_status("WinHex script: no document open");
                return;
            }
            Some(tab) if tab.doc.is_read_only() => {
                self.winhex_script_result = None;
                self.winhex_script_error = Some("the document is read-only".into());
                self.set_status("WinHex script: the document is read-only");
                return;
            }
            Some(_) => {}
        }
        let data = match self.whole_content() {
            Ok(data) => data.into_owned(),
            Err(error) => {
                self.winhex_script_result = None;
                self.winhex_script_error = Some(error.clone());
                self.set_status(format!("WinHex script: {error}"));
                return;
            }
        };
        let run = template.evaluate_script(&data);
        if !run.evaluation.errors.is_empty() {
            let count = run.evaluation.errors.len();
            self.winhex_script_error = None;
            self.winhex_script_result = Some(run);
            self.set_status(format!(
                "WinHex script stopped with {count} error(s); the document was not changed"
            ));
            return;
        }
        let mut applied = 0usize;
        let mut apply_error: Option<String> = None;
        if let Some(tab) = self.active_tab_mut() {
            match run.outcome.apply(&mut tab.doc) {
                Ok(count) => {
                    applied = count;
                    tab.search_hits.clear();
                    tab.clamp_cursor();
                }
                Err(error) => apply_error = Some(error.to_string()),
            }
        }
        let exit_code = run.outcome.exit_code;
        match apply_error {
            Some(error) => {
                self.winhex_script_result = Some(run);
                self.winhex_script_error = Some(error.clone());
                self.set_status(format!("WinHex script: {error}"));
            }
            None => {
                self.winhex_script_result = Some(run);
                self.winhex_script_error = None;
                self.set_status(format!(
                    "WinHex script: {applied} edit(s) applied, exit {exit_code}"
                ));
            }
        }
    }

    /// Run Tesseract over the active document with the chosen language,
    /// page segmentation mode and output format.
    pub fn run_ocr(&mut self) {
        let bytes = match self.active_tab() {
            Some(tab) => tab.doc.bytes().to_vec(),
            None => {
                self.ocr_message = "No document open".to_string();
                self.ocr_result = None;
                return;
            }
        };
        if !crate::ocr::is_image(&bytes) {
            self.ocr_message =
                "The active document is not an image Tesseract understands".to_string();
            self.ocr_result = None;
            return;
        }
        let Some(engine) = crate::ocr::OcrEngine::detect() else {
            self.ocr_message = "Tesseract was not found; install it or set TESSERACT".to_string();
            self.ocr_result = None;
            return;
        };
        let psm = OCR_PAGE_SEG_MODES
            .get(self.ocr_psm)
            .copied()
            .unwrap_or(crate::ocr::PageSegMode::Auto);
        let format = OCR_FORMATS
            .get(self.ocr_format)
            .copied()
            .unwrap_or(crate::ocr::OcrFormat::Tsv);
        let language = self.ocr_language.trim().to_string();
        let engine = engine.with_languages(language).with_page_segmentation(psm);
        match engine.recognize_bytes_as(&bytes, format) {
            Ok(result) => {
                self.ocr_message = match result.mean_confidence {
                    Some(confidence) => format!(
                        "{} line(s), {} word(s), confidence {:.1}%",
                        result.lines.len(),
                        result.words.len(),
                        confidence
                    ),
                    None => format!(
                        "{} line(s), {} word(s)",
                        result.lines.len(),
                        result.words.len()
                    ),
                };
                self.ocr_result = Some(result);
            }
            Err(error) => {
                self.ocr_result = None;
                self.ocr_message = format!("OCR failed: {error}");
            }
        }
    }

    /// Insert the recognised text as a new document.
    pub fn ocr_text_to_document(&mut self) {
        let text = self
            .ocr_result
            .as_ref()
            .map(|result| result.text.clone())
            .unwrap_or_default();
        if text.is_empty() {
            self.ocr_message = "There is no recognised text to insert".to_string();
            return;
        }
        self.new_document(text.into_bytes());
    }

    /// Extract frames around the chosen time from the video path.
    pub fn extract_video_frames(&mut self) {
        let path = PathBuf::from(self.video_path.trim());
        if path.as_os_str().is_empty() {
            self.video_message = "Choose a video first".to_string();
            return;
        }
        let directory = self.video_directory.trim().to_string();
        if directory.is_empty() {
            self.video_message = "Choose an output directory first".to_string();
            return;
        }
        let at = match self.video_time.trim().parse::<f64>() {
            Ok(at) if at >= 0.0 => at,
            _ => {
                self.video_message = "Time must be a number of seconds".to_string();
                return;
            }
        };
        let tools = match crate::video::VideoTools::detect_or_error() {
            Ok(tools) => tools,
            Err(error) => {
                self.video_message = format!("ffmpeg is not available: {error}");
                return;
            }
        };
        let fps = tools
            .probe(&path)
            .ok()
            .and_then(|info| {
                info.video_streams
                    .first()
                    .and_then(|stream| stream.frame_rate)
            })
            .unwrap_or(25.0);
        let pattern = std::path::Path::new(&directory).join("frame-%04d.png");
        match tools.extract_frames_around(&path, at, self.video_count, &pattern) {
            Ok(()) => {
                self.video_frames = video_frame_rows(&directory, at, fps, self.video_count);
                self.video_message = format!("Extracted {} frame(s)", self.video_frames.len());
            }
            Err(error) => self.video_message = format!("Frame extraction failed: {error}"),
        }
    }

    pub fn scan_video_faces(&mut self) {
        let path = PathBuf::from(self.video_path.trim());
        if path.as_os_str().is_empty() {
            self.video_message = "Choose a video first".to_string();
            return;
        }
        let tools = match crate::video::VideoTools::detect_or_error() {
            Ok(tools) => tools,
            Err(error) => {
                self.video_message = format!("ffmpeg is not available: {error}");
                return;
            }
        };
        self.video_faces = tools
            .scan_faces_in_keyframes(&path, self.video_count)
            .map(|frames| {
                frames
                    .into_iter()
                    .filter(|frame| !frame.boxes.is_empty())
                    .map(|frame| (frame.index, frame.boxes))
                    .collect()
            })
            .unwrap_or_default();
        let total: usize = self.video_faces.iter().map(|(_, boxes)| boxes.len()).sum();
        self.video_message = format!("Detected {total} face(s) in keyframes");
    }

    /// Search the decoded members of the active document's containers.
    pub fn run_logical_search(&mut self) {
        let Some(tab) = self.active_tab() else {
            self.logical_message = "No document open".to_string();
            return;
        };
        let bytes = tab.doc.bytes().to_vec();
        let root_name = tab.doc.file_name();
        let pattern = match self.find.mode {
            FindMode::Regex => Pattern::Regex {
                pattern: self.find.input.clone(),
                options: crate::regex::RegexOptions::default(),
            },
            _ => match self.find.pattern() {
                Ok(pattern) => pattern,
                Err(error) => {
                    self.logical_message = error;
                    return;
                }
            },
        };
        let depth = self
            .logical_depth
            .trim()
            .parse::<usize>()
            .unwrap_or(crate::search::LOGICAL_MAX_DEPTH)
            .min(crate::search::LOGICAL_MAX_DEPTH);
        let options = crate::search::LogicalOptions {
            max_depth: depth,
            root_name,
            ..Default::default()
        };
        let hits = crate::search::logical_search(&bytes, &pattern, options);
        self.logical_hits = logical_rows(&hits);
        self.logical_message = format!("{} container hit(s)", self.logical_hits.len());
    }

    /// List the exports of the NBD server in the remote dialog.
    pub fn list_remote_exports(&mut self) {
        let address = match remote_address(&self.remote_host, &self.remote_port) {
            Ok(address) => address,
            Err(error) => {
                self.remote_message = error;
                return;
            }
        };
        let mut stream = match std::net::TcpStream::connect(&address) {
            Ok(stream) => stream,
            Err(error) => {
                self.remote_message = format!("Connect failed: {error}");
                return;
            }
        };
        match crate::remote::list_exports(&mut stream) {
            Ok(exports) => {
                self.remote_exports = exports
                    .iter()
                    .take(MAX_TREE_ROWS)
                    .map(|export| export.name.clone())
                    .collect();
                self.remote_message = format!("{} export(s)", exports.len());
            }
            Err(error) => self.remote_message = format!("List exports failed: {error}"),
        }
    }

    /// Connect to the NBD server and open the export read-only, like a device.
    pub fn open_remote_device(&mut self) {
        let address = match remote_address(&self.remote_host, &self.remote_port) {
            Ok(address) => address,
            Err(error) => {
                self.remote_message = error;
                return;
            }
        };
        let export = self.remote_export.trim().to_string();
        if export.is_empty() {
            self.remote_message = "Enter an export name, or list the server's exports".into();
            return;
        }
        let stream = match std::net::TcpStream::connect(&address) {
            Ok(stream) => stream,
            Err(error) => {
                self.remote_message = format!("Connect failed: {error}");
                return;
            }
        };
        let mut client = match crate::remote::NbdClient::connect(stream, &export) {
            Ok(client) => client,
            Err(error) => {
                self.remote_message = format!("NBD handshake failed: {error}");
                return;
            }
        };
        let size = client.size();
        let limit = effective_device_limit(self.device_limit, Some(size));
        let Ok(length) = usize::try_from(limit) else {
            self.remote_message = "The export is too large for this platform".to_string();
            return;
        };
        let mut bytes: Vec<u8> = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            self.remote_message = format!("Not enough memory for {}", format_bytes(limit));
            return;
        }
        bytes.resize(length, 0);
        let mut done = 0usize;
        while done < length {
            match client.read_at(done as u64, &mut bytes[done..]) {
                Ok(0) => break,
                Ok(read) => done += read,
                Err(error) => {
                    self.remote_message =
                        format!("Read failed after {}: {error}", format_bytes(done as u64));
                    return;
                }
            }
        }
        let _ = client.disconnect();
        bytes.truncate(done);
        let mut doc = Document::from_bytes(bytes);
        doc.set_read_only(true);
        let mut tab = Tab::new(doc);
        tab.write_locked = true;
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.remote_message = format!(
            "Opened export {export} read-only ({})",
            format_bytes(done as u64)
        );
    }

    /// Analyze the memory dump path and fill the memory panel.
    pub fn analyze_memory(&mut self) {
        let path = PathBuf::from(self.memory_path.trim());
        if path.as_os_str().is_empty() {
            self.memory_message = "Choose a memory dump first".to_string();
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.memory_message = format!("Cannot read {}: {error}", path.display());
                return;
            }
        };
        let image = match crate::memory::MemoryImage::parse(&bytes) {
            Ok(image) => image,
            Err(error) => {
                self.memory_message = format!("Not a memory image: {error}");
                return;
            }
        };
        let analysis = crate::memory::MemoryAnalysis::new(image);
        let processes = analysis.processes();
        let modules = analysis.modules();
        let hidden = processes
            .iter()
            .filter(|process| !process.on_active_list)
            .count();
        let (process_rows, module_rows) = memory_rows(&processes, &modules);
        self.memory_processes = process_rows;
        self.memory_modules = module_rows;
        self.memory_message = format!(
            "{} process(es), {hidden} hidden, {} module(s)",
            processes.len(),
            modules.len()
        );
    }

    /// Read the log at the viewer's path with the selected parser.
    pub fn load_log(&mut self) {
        let path = self.log_path.trim().to_string();
        if path.is_empty() {
            self.log_message = "Choose a log file first".to_string();
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.log_message = format!("Cannot read {path}: {error}");
                return;
            }
        };
        let (rows, message): (Vec<LogRow>, String) = match self.log_kind {
            0 => match crate::journald::JournalFile::parse(&bytes) {
                Ok(journal) => {
                    let report = journal.verify();
                    let detail = if report.is_valid() {
                        format!(
                            "verification valid ({} objects checked)",
                            report.objects_checked
                        )
                    } else {
                        format!(
                            "verification INVALID ({} hash mismatch(es), {} broken link(s), \
                             {} bad object(s))",
                            report.hash_mismatches.len(),
                            report.broken_links.len(),
                            report.bad_objects.len()
                        )
                    };
                    (journal_rows(&journal), format!("journald, {detail}"))
                }
                Err(error) => {
                    self.log_message = format!("Not a journal file: {error}");
                    return;
                }
            },
            1 => match crate::macos_log::UnifiedLog::parse(&bytes) {
                Ok(log) => (unified_log_rows(&log), "macOS unified log".to_string()),
                Err(error) => {
                    self.log_message = format!("Not a unified log: {error}");
                    return;
                }
            },
            _ => match crate::pcap::Capture::parse(&bytes) {
                Ok(capture) => (pcap_rows(&capture), "PCAP".to_string()),
                Err(error) => {
                    self.log_message = format!("Not a capture: {error}");
                    return;
                }
            },
        };
        self.log_rows = rows;
        self.log_message = format!("{message}: {} row(s)", self.log_rows.len());
    }

    /// Activity source selected by the volume journal viewer's source filter.
    pub fn journal_activity_filter(&self) -> Option<crate::filesystem::ActivitySource> {
        journal_activity_source(self.journal_source)
    }

    /// Open the volume journal viewer, prefilling the image path from the
    /// active document and loading it when it looks like an NTFS or ext image.
    pub fn open_volume_journals(&mut self) {
        self.dialogs.volume_journals = true;
        let Some(tab) = self.active_tab() else {
            return;
        };
        let path = tab.doc.path().map(|path| path.display().to_string());
        let head = tab
            .doc
            .read_range(0..tab.doc.len().min(2048))
            .unwrap_or_default();
        let looks_like_journals = looks_like_journal_image(&head);
        if self.journal_path.trim().is_empty()
            && let Some(path) = path
        {
            self.journal_path = path;
        }
        if looks_like_journals {
            self.load_volume_journals_from_document();
        }
    }

    /// Open the volume journal viewer for the image cached by the filesystem
    /// browser.
    pub fn open_volume_journals_from_cache(&mut self) {
        self.dialogs.volume_journals = true;
        let Some(cache) = self.fs_cache.clone() else {
            self.journal_volume_message = "Load a filesystem first".to_string();
            return;
        };
        let sector_text = if self.fs_sector.trim().is_empty() {
            self.journal_sector.clone()
        } else {
            self.fs_sector.clone()
        };
        let sector = sector_text
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|&sector| sector >= 512 && sector.is_power_of_two())
            .unwrap_or(512);
        self.journal_sector = sector.to_string();
        self.load_volume_journals_from_bytes(cache.as_slice(), sector);
    }

    /// Read the volume journals from `journal_path`, or from the active
    /// document when no image path is set.
    pub fn load_volume_journals(&mut self) {
        let path = self.journal_path.trim().to_string();
        if path.is_empty() {
            self.load_volume_journals_from_document();
            return;
        }
        let sector = match self.journal_sector.trim().parse::<usize>() {
            Ok(sector) if sector >= 512 && sector.is_power_of_two() => sector,
            _ => {
                self.journal_volume_message =
                    "Sector size must be a power of two >= 512".to_string();
                return;
            }
        };
        let start = parse_offset(&self.journal_start, 0).unwrap_or(0);
        let length = if self.journal_length.trim().is_empty() {
            None
        } else {
            match parse_offset(&self.journal_length, 0) {
                Some(length) => Some(length),
                None => {
                    self.journal_volume_message = "Length must be a number".to_string();
                    return;
                }
            }
        };
        let bytes = match crate::dialogs::read_image(&path, self.device_limit) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.journal_volume_message = format!("Cannot read {path}: {error}");
                return;
            }
        };
        let end = length
            .map(|length| start.saturating_add(length))
            .unwrap_or(bytes.len())
            .min(bytes.len());
        if start >= end {
            self.journal_volume_message = "The range is outside the image".to_string();
            return;
        }
        self.load_volume_journals_from_bytes_at(&bytes[start..end], sector, start);
    }

    /// Read the volume journals from the active document.
    pub fn load_volume_journals_from_document(&mut self) {
        let Some(document) = self.active_tab().map(|tab| tab.doc.clone()) else {
            self.journal_volumes.clear();
            self.journal_volume_rows.clear();
            self.journal_volume_redo.clear();
            self.journal_volume_message = "No document open".to_string();
            return;
        };
        let sector = self
            .journal_sector
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|&sector| sector >= 512 && sector.is_power_of_two())
            .unwrap_or(512);
        let start = parse_offset(&self.journal_start, 0).unwrap_or(0);
        let end = if self.journal_length.trim().is_empty() {
            document.len()
        } else {
            match parse_offset(&self.journal_length, 0) {
                Some(length) => start.saturating_add(length).min(document.len()),
                None => {
                    self.journal_volume_message = "Length must be a number".to_string();
                    return;
                }
            }
        };
        if start >= end {
            self.journal_volumes.clear();
            self.journal_volume_rows.clear();
            self.journal_volume_redo.clear();
            self.journal_volume_message = if document.is_empty() {
                "No document open".to_string()
            } else {
                "The range is outside the document".to_string()
            };
            return;
        }
        let bytes = match content(&document, start..end, self.whole_file_max) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.journal_volume_message = error;
                return;
            }
        };
        self.load_volume_journals_from_bytes_at(&bytes, sector, start);
    }

    /// Read the journals of every NTFS or ext volume in `bytes`.
    pub fn load_volume_journals_from_bytes(&mut self, bytes: &[u8], sector_size: usize) {
        self.load_volume_journals_from_bytes_at(bytes, sector_size, 0);
    }

    /// Read the journals of every NTFS or ext volume in `bytes`, whose first
    /// byte sits at `base_offset` in the image.
    pub fn load_volume_journals_from_bytes_at(
        &mut self,
        bytes: &[u8],
        sector_size: usize,
        base_offset: usize,
    ) {
        use crate::filesystem::{JournalError, VolumeJournals};
        let mut ranges = crate::volume::volume_ranges(bytes, sector_size);
        if ranges.is_empty() && !bytes.is_empty() {
            ranges.push(crate::volume::VolumeRange {
                start: 0,
                length: bytes.len(),
                partition: None,
            });
        }
        let mut loaded = Vec::new();
        let mut errors = Vec::new();
        for part in ranges {
            let Some(slice) = bytes.get(part.start..part.start + part.length) else {
                continue;
            };
            match VolumeJournals::parse(slice, sector_size) {
                Ok(journals) => {
                    let retained = if journals.logfile.is_some() {
                        slice.to_vec()
                    } else {
                        Vec::new()
                    };
                    loaded.push(LoadedVolumeJournals {
                        partition: part.partition,
                        offset: base_offset.saturating_add(part.start),
                        length: part.length,
                        journals,
                        bytes: retained,
                    })
                }
                Err(JournalError::UnsupportedFilesystem | JournalError::TooShort) => {}
                Err(error) => errors.push(format!(
                    "cannot parse journals at offset 0x{:X}: {error}",
                    base_offset.saturating_add(part.start)
                )),
            }
        }
        self.journal_volumes = loaded;
        self.refresh_volume_journal_rows();
        if self.journal_volumes.is_empty() {
            self.journal_volume_rows.clear();
            self.journal_volume_redo.clear();
            self.journal_volume_message = if errors.is_empty() {
                "No NTFS or ext volume with journals found".to_string()
            } else {
                errors.join("\n")
            };
        } else if !errors.is_empty() {
            self.journal_volume_message.push('\n');
            self.journal_volume_message.push_str(&errors.join("\n"));
        }
    }

    /// Recompute the summary and activity rows from the loaded volumes and the
    /// selected activity source.
    pub fn refresh_volume_journal_rows(&mut self) {
        if self.journal_volumes.is_empty() {
            self.journal_volume_rows.clear();
            self.journal_volume_redo.clear();
            return;
        }
        let source = self.journal_activity_filter();
        let mut summaries = Vec::new();
        let mut rows = Vec::new();
        let mut redo = Vec::new();
        for (volume_index, volume) in self.journal_volumes.iter().enumerate() {
            summaries.extend(volume_journal_summary_lines(
                volume.partition,
                volume.offset,
                volume.length,
                &volume.journals,
                source,
            ));
            let (volume_rows, volume_redo) =
                volume_activity_rows_with_redo(&volume.journals, source, volume_index);
            for (mut row, target) in volume_rows.into_iter().zip(volume_redo) {
                if rows.len() >= MAX_TREE_ROWS {
                    break;
                }
                if let Some(slot) = volume.partition {
                    row.text = format!("[partition {slot}] {}", row.text);
                }
                rows.push(row);
                redo.push(target);
            }
        }
        self.journal_volume_rows = rows;
        self.journal_volume_redo = redo;
        self.journal_volume_message = summaries.join("\n");
    }

    /// Apply the $LogFile redo operations naming `target`'s MFT record to
    /// that file's current bytes on its volume, in memory only, and append
    /// the outcome — operation count, result size and SHA-256, plus any
    /// unattributed-nonresident warning, or the library's typed error — to
    /// the viewer message. Nothing is written anywhere; use
    /// [`Self::apply_volume_journal_with_output`] to also save the result.
    pub fn apply_volume_journal_redo(&mut self, target: &JournalRedoTarget) {
        self.apply_volume_journal(target, JournalApplyMode::Redo);
    }

    /// Apply `target`'s $LogFile undo operations the same way
    /// [`Self::apply_volume_journal_redo`] applies its redo operations.
    pub fn apply_volume_journal_undo(&mut self, target: &JournalRedoTarget) {
        self.apply_volume_journal(target, JournalApplyMode::Undo);
    }

    fn apply_volume_journal(&mut self, target: &JournalRedoTarget, mode: JournalApplyMode) {
        match self.journal_apply_outcome(target, mode) {
            Ok((name, outcome)) => {
                for line in journal_apply_outcome_lines(&name, &outcome, None, None) {
                    self.append_journal_volume_message(&line);
                }
            }
            Err(message) => self.append_journal_volume_message(&message),
        }
    }

    /// Apply `target`'s $LogFile `mode` operations to its current bytes
    /// and, only after a successful apply, offer the result through
    /// `choose_output` (the save dialog in the GUI): the name it returns
    /// is written and reported as the written path, `None` (the user
    /// cancelled) reports the result as not written. The operation count,
    /// size change, SHA-256 and any unattributed-nonresident warning are
    /// appended to the viewer message either way.
    pub fn apply_volume_journal_with_output(
        &mut self,
        target: &JournalRedoTarget,
        mode: JournalApplyMode,
        choose_output: impl FnOnce(&str, &JournalApplyOutcome) -> Option<PathBuf>,
    ) {
        let (name, outcome) = match self.journal_apply_outcome(target, mode) {
            Ok(outcome) => outcome,
            Err(message) => {
                self.append_journal_volume_message(&message);
                return;
            }
        };
        let (output, note) = match choose_output(&name, &outcome) {
            Some(path) => match write_journal_apply_output(&path, &outcome.bytes) {
                Ok(()) => (Some(path), None),
                Err(error) => (
                    None,
                    Some(format!("cannot write {}: {error}", path.display())),
                ),
            },
            None => (
                None,
                Some("not written (no output file chosen)".to_string()),
            ),
        };
        for line in journal_apply_outcome_lines(&name, &outcome, output.as_deref(), note.as_deref())
        {
            self.append_journal_volume_message(&line);
        }
    }

    fn append_journal_volume_message(&mut self, line: &str) {
        if self.journal_volume_message.is_empty() {
            self.journal_volume_message = line.to_string();
        } else {
            self.journal_volume_message.push('\n');
            self.journal_volume_message.push_str(line);
        }
    }

    fn journal_apply_outcome(
        &self,
        target: &JournalRedoTarget,
        mode: JournalApplyMode,
    ) -> Result<(String, JournalApplyOutcome), String> {
        let label = mode.label();
        let name = target.name.as_str();
        let Some(volume) = self.journal_volumes.get(target.volume) else {
            return Err(format!(
                "Apply {label}: volume {} is no longer loaded",
                target.volume
            ));
        };
        let Some(logfile) = &volume.journals.logfile else {
            return Err(format!(
                "Apply {label} to {name}: no parsed $LogFile on this volume"
            ));
        };
        if volume.bytes.is_empty() {
            return Err(format!(
                "Apply {label} to {name}: no volume bytes retained for this volume"
            ));
        }
        let Some(mft_entry) = volume
            .journals
            .mft
            .iter()
            .find(|entry| entry.mft_index == target.mft)
        else {
            return Err(format!(
                "Apply {label} to {name}: mft {} is not in the MFT view",
                target.mft
            ));
        };
        let name = if name.is_empty() {
            mft_entry.name.as_str()
        } else {
            name
        };
        if mft_entry.is_dir {
            return Err(format!(
                "Apply {label} to {name}: mft {} is a directory",
                target.mft
            ));
        }
        if mft_entry.size > crate::logfile::MAX_APPLIED_FILE_SIZE as u64 {
            return Err(format!(
                "Apply {label} to {name}: {} bytes is over the {}-byte apply limit",
                mft_entry.size,
                crate::logfile::MAX_APPLIED_FILE_SIZE
            ));
        }
        let Ok(ntfs) = crate::ntfs::Ntfs::parse(&volume.bytes) else {
            return Err(format!(
                "Apply {label} to {name}: cannot parse the NTFS volume"
            ));
        };
        // By MFT record first, path only as a last resort: a deleted
        // file's path may since have been reused by a new live file, whose
        // bytes must not become this file's base, and a renamed live file
        // is still found by its record number. Deleted-by-record comes
        // before the path fallback for the same reuse reason.
        let base = ntfs
            .entries()
            .iter()
            .find(|entry| entry.mft_index == target.mft)
            .and_then(|entry| ntfs.read_file(entry).ok())
            .or_else(|| {
                ntfs.deleted_entries()
                    .iter()
                    .find(|entry| entry.mft_index == target.mft)
                    .and_then(|entry| ntfs.recover_data(entry))
            })
            .or_else(|| {
                ntfs.by_path(&mft_entry.path)
                    .and_then(|entry| ntfs.read_file(entry).ok())
            });
        let Some(base) = base else {
            return Err(format!(
                "Apply {label} to {name}: the file's current data cannot be read"
            ));
        };
        if base.len() > crate::logfile::MAX_APPLIED_FILE_SIZE {
            return Err(format!(
                "Apply {label} to {name}: {} bytes is over the {}-byte apply limit",
                base.len(),
                crate::logfile::MAX_APPLIED_FILE_SIZE
            ));
        }
        // The parsed log's repaired image, not the raw $LogFile stream:
        // operation payload offsets slice `LogFile::bytes()` (fixup
        // restored, multi-page records compacted), so raw bytes would
        // silently corrupt payloads that cross a sector trailer or a
        // multi-page fragment.
        apply_journal_file_data(
            &base,
            logfile_repaired_bytes(logfile),
            logfile.operations(),
            logfile.cluster_size().unwrap_or(0),
            target.mft,
            mode,
        )
        .map(|outcome| (name.to_string(), outcome))
        .map_err(|error| format!("Apply {label} to {name} (mft {}): {error}", target.mft))
    }

    /// Build the library unlock request from the password, password list and
    /// VeraCrypt options in the dialog. `None` when no password was entered.
    pub fn unlock_request(&self) -> Option<crate::encryption::UnlockRequest> {
        let mut candidates = password_candidates(
            &self.unlock_password,
            &self.unlock_password_list,
            MAX_UNLOCK_PASSWORDS,
        );
        if candidates.is_empty() {
            return None;
        }
        Some(crate::encryption::UnlockRequest {
            password: candidates.remove(0).into_bytes(),
            passwords: candidates,
            pim: self.unlock_pim.trim().parse::<u32>().unwrap_or(0),
            options: crate::encryption::UnlockOptions {
                veracrypt_hashes: self
                    .unlock_hash
                    .checked_sub(1)
                    .and_then(|index| UNLOCK_HASHES.get(index))
                    .map(|hash| vec![*hash])
                    .unwrap_or_default(),
                veracrypt_cascades: self
                    .unlock_cascade
                    .checked_sub(1)
                    .and_then(|index| crate::veracrypt::Cascade::ALL.get(index))
                    .map(|cascade| vec![*cascade])
                    .unwrap_or_default(),
                ..Default::default()
            },
        })
    }

    /// Try the password (and then the password list) on the active document
    /// off the UI thread through the library's unified unlock dispatcher,
    /// opening the decrypted content on success. The progress bar and Cancel
    /// in the status bar control the task; [`Self::poll_task`] applies the
    /// result. The container kind is detected from its signature: LUKS,
    /// BitLocker, FileVault/APFS, VeraCrypt/TrueCrypt, Office, PDF, ZIP, RAR
    /// and EWF are supported.
    pub fn unlock_document(&mut self) {
        let Some(tab) = self.active_tab() else {
            self.unlock_message = "No document open".to_string();
            return;
        };
        if tab.doc.len() > crate::encryption::MAX_UNLOCK_INPUT_BYTES {
            self.unlock_message = format!(
                "Cannot unlock: the input is {} bytes, above the {}-byte limit",
                tab.doc.len(),
                crate::encryption::MAX_UNLOCK_INPUT_BYTES
            );
            return;
        }
        if self.task.is_some() {
            self.set_status("Another operation is still running");
            return;
        }
        let bytes = tab.doc.bytes().to_vec();
        let request = self.unlock_request();
        let has_request = request.is_some();
        let request = request.unwrap_or_default();
        self.unlock_message = "Unlocking…".to_string();
        self.start_cancellable_task("Unlocking encrypted file…", move |control| {
            let cancel = control.cancel_token().clone();
            control.set_fraction(0.0);
            let outcome = if cancel.is_cancelled() {
                None
            } else {
                // The dispatcher has no progress callback, so the bar stays
                // animated until it returns. With no password it still opens
                // passwordless containers (a BitLocker volume with a clear
                // key) and reports the rest as typed errors.
                let result = crate::encryption::unlock(&bytes, &request);
                control.set_fraction(1.0);
                Some(result)
            };
            Box::new(move |app: &mut HexCraftApp| {
                if cancel.is_cancelled() {
                    app.unlock_message = "Unlock cancelled".to_string();
                    return;
                }
                let Some(outcome) = outcome else {
                    app.unlock_message = "Unlock cancelled".to_string();
                    return;
                };
                match outcome {
                    Ok(unlocked) => {
                        let kind = unlocked.kind.label();
                        let len = unlocked.data.len();
                        let detail = unlocked.detail;
                        app.new_document(unlocked.data);
                        app.unlock_message = format!("Unlocked ({kind}, {len} bytes): {detail}");
                        app.dialogs.unlock = false;
                    }
                    Err(_) if !has_request => {
                        app.unlock_message = "Enter a password or a password list".to_string();
                    }
                    Err(error) => {
                        app.unlock_message = match error {
                            crate::encryption::UnlockError::NoMatch { .. } => {
                                format!("No password worked: {error}")
                            }
                            other => format!("Cannot unlock: {other}"),
                        };
                    }
                }
            })
        });
    }

    // ----- block panel, histogram and processor --------------------------

    /// The block selected in the Block panel, clamped by the document.
    pub fn block_selection(&self) -> Result<crate::document::BlockSelection, String> {
        let Some(tab) = self.active_tab() else {
            return Err("No document open".to_string());
        };
        parse_block(
            &self.block_start,
            &self.block_end,
            &self.block_columns,
            tab.cursor,
            self.settings.bytes_per_row,
            tab.doc.len(),
        )
    }

    /// Run one action of the Block panel on the block.
    pub fn run_block_action(&mut self, action: BlockAction) {
        let block = match self.block_selection() {
            Ok(block) => block,
            Err(error) => {
                self.block_message = error;
                return;
            }
        };
        if action == BlockAction::Copy {
            let result = match self.active_tab() {
                Some(tab) => set_clipboard(&block_rows_text(&tab.doc.block_copy(block))),
                None => Err("No document open".to_string()),
            };
            self.block_message = match result {
                Ok(()) => "Block copied".to_string(),
                Err(error) => error,
            };
            return;
        }
        if self.active_tab().is_some_and(|tab| tab.doc.is_read_only()) {
            self.block_message = "This document is read-only".to_string();
            return;
        }
        let pattern = if action == BlockAction::Fill {
            match encoding::parse_hex(&self.block_pattern) {
                Ok(pattern) if !pattern.is_empty() => pattern,
                Ok(_) => {
                    self.block_message = "The fill pattern is empty".to_string();
                    return;
                }
                Err(error) => {
                    self.block_message = error.to_string();
                    return;
                }
            }
        } else {
            Vec::new()
        };
        let rows = if action == BlockAction::Replace {
            match paste_text().map(|text| parse_block_rows(&text)) {
                Ok(rows) if !rows.is_empty() => rows,
                Ok(_) => {
                    self.block_message = "The clipboard holds no hex rows".to_string();
                    return;
                }
                Err(error) => {
                    self.block_message = error;
                    return;
                }
            }
        } else {
            Vec::new()
        };
        let inserted = if action == BlockAction::Insert {
            match paste_text()
                .and_then(|text| encoding::parse_hex(&text).map_err(|error| error.to_string()))
            {
                Ok(bytes) if !bytes.is_empty() => bytes,
                Ok(_) => {
                    self.block_message = "The clipboard holds no hex bytes".to_string();
                    return;
                }
                Err(error) => {
                    self.block_message = error;
                    return;
                }
            }
        } else {
            Vec::new()
        };
        let Some(tab) = self.active_tab_mut() else {
            return;
        };
        let changed = match action {
            BlockAction::Fill => tab.doc.block_fill(block, &pattern),
            BlockAction::Replace => tab.doc.block_replace(block, &rows),
            BlockAction::Insert => tab.doc.block_insert(block, &inserted),
            BlockAction::Delete => tab.doc.block_delete(block),
            BlockAction::Copy => false,
        };
        self.block_message = if changed {
            format!("Block: {} done", action.label())
        } else {
            format!("Block: {} changed nothing", action.label())
        };
    }

    /// Recompute the byte histogram, digrams, entropy sparkline and byte
    /// classes for the document or selection, sampling at most
    /// [`INDEX_MAX_TEXT_BYTES`] through the document's backing so a huge paged
    /// document is never loaded whole.
    pub fn refresh_histogram(&mut self) {
        let sample_limit = INDEX_MAX_TEXT_BYTES;
        let bytes = match self.active_tab() {
            Some(tab) if self.histogram_selection && tab.has_selection() => {
                let span = tab.selection_span();
                let start = span.start.min(tab.doc.len());
                let end = span
                    .end
                    .min(tab.doc.len())
                    .min(start.saturating_add(sample_limit));
                tab.doc.read_range(start..end).unwrap_or_default()
            }
            Some(tab) => {
                let end = tab.doc.len().min(sample_limit);
                tab.doc.read_range(0..end).unwrap_or_default()
            }
            None => {
                self.histogram_message = "No document open".to_string();
                return;
            }
        };
        if bytes.is_empty() {
            self.histogram = None;
            self.histogram_digrams.clear();
            self.histogram_entropy.clear();
            self.histogram_classes = None;
            self.histogram_message = "Nothing to analyze".to_string();
            return;
        }
        self.histogram = Some(crate::analysis::ByteHistogram::of(&bytes));
        self.histogram_digrams =
            top_digrams(&crate::analysis::DigramTable::of(&bytes), MAX_DIGRAM_ROWS);
        self.histogram_entropy = entropy_sparkline(&bytes);
        self.histogram_classes = Some(crate::analysis::classify_bytes(&bytes));
        self.histogram_message = format!("{} byte(s) analyzed", bytes.len());
    }

    /// Run the processor chain over the selection (or the document) and keep
    /// a preview, or apply the result as a new document.
    pub fn run_processor(&mut self, apply: bool) {
        let Some(tab) = self.active_tab() else {
            self.processor_message = "No document open".to_string();
            return;
        };
        let range = if tab.has_selection() && !tab.doc.is_empty() {
            tab.selection_span()
        } else {
            0..tab.doc.len()
        };
        let input = match content(&tab.doc, range, self.whole_file_max) {
            Ok(input) => input.into_owned(),
            Err(error) => {
                self.processor_message = error;
                return;
            }
        };
        let graph = processor_graph(&self.processor_chain);
        if let Err(error) = graph.validate() {
            self.processor_message = format!("Invalid chain: {error}");
            return;
        }
        match graph.run(&input) {
            Ok(output) => {
                self.processor_message = format!("{} → {} byte(s)", input.len(), output.len());
                if apply {
                    self.new_document(output);
                } else {
                    self.processor_preview = Some(output);
                }
            }
            Err(error) => self.processor_message = format!("Processing failed: {error}"),
        }
    }

    /// Load the chain from the graph text field.
    pub fn load_processor_graph(&mut self) {
        match crate::transform::ProcessorGraph::from_text(&self.processor_graph_text) {
            Ok(graph) => {
                self.processor_chain = graph
                    .nodes
                    .iter()
                    .map(|node| node.operation.clone())
                    .collect();
                self.processor_message = format!("Loaded {} node(s)", self.processor_chain.len());
            }
            Err(error) => self.processor_message = format!("Cannot load the graph: {error}"),
        }
    }

    /// Put the current chain into the graph text field.
    pub fn save_processor_graph(&mut self) {
        self.processor_graph_text = processor_graph(&self.processor_chain).to_text();
        self.processor_message = "Graph written to the text field".to_string();
    }

    /// Load a database into the read-only SQLite Explorer.
    pub fn load_sqlite_explorer(&mut self) {
        let path = self.sqlite_path.trim().to_string();
        if path.is_empty() {
            self.sqlite_message = "Choose a database first".to_string();
            return;
        }
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => {
                self.sqlite_message = format!("{path} is not a regular file");
                return;
            }
            Err(error) => {
                self.sqlite_message = format!("Cannot read {path}: {error}");
                return;
            }
        };
        if metadata.len() > MAX_SQLITE_EXPLORER_BYTES as u64 {
            self.sqlite_message = format!(
                "{path} is {} bytes, over the {MAX_SQLITE_EXPLORER_BYTES} byte limit",
                metadata.len()
            );
            return;
        }
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.sqlite_message = format!("Cannot read {path}: {error}");
                return;
            }
        };
        let db = match crate::sqlite::Sqlite::parse(&bytes) {
            Ok(db) => db,
            Err(error) => {
                self.sqlite_message = format!("Cannot parse {path}: {error}");
                return;
            }
        };
        self.sqlite_page_count = db.page_count();
        self.sqlite_properties = Some(db.properties());
        self.sqlite_tables = db.tables();
        self.sqlite_cache = Some(bytes);
        self.sqlite_selected = self.sqlite_tables.first().map(|table| table.name.clone());
        self.sqlite_designer_result_columns.clear();
        self.sqlite_designer_result_rows.clear();
        self.sqlite_designer_truncated = false;
        self.sqlite_designer_status.clear();
        self.sqlite_rows = Vec::new();
        self.refresh_sqlite_explorer_rows();
        self.refresh_sqlite_forensics();
        self.sqlite_message = format!(
            "{} page(s), {} schema object(s)",
            self.sqlite_page_count,
            self.sqlite_tables.len()
        );
    }

    /// Select one table in the SQLite Explorer and sample its rows.
    pub fn select_sqlite_table(&mut self, name: &str) {
        self.sqlite_selected = Some(name.to_string());
        self.refresh_sqlite_explorer_rows();
    }

    fn refresh_sqlite_explorer_rows(&mut self) {
        let mut loaded: Vec<Vec<crate::sqlite::Value>> = Vec::new();
        if let Some(selected) = self.sqlite_selected.clone()
            && let Some(bytes) = &self.sqlite_cache
            && let Ok(db) = crate::sqlite::Sqlite::parse(bytes)
            && let Some(table) = db
                .tables()
                .iter()
                .find(|table| table.name == selected)
                .cloned()
        {
            loaded = db
                .rows(&table, MAX_SQLITE_EXPLORER_ROWS)
                .unwrap_or_default();
        }
        self.sqlite_rows = loaded;
    }

    /// (Re)build the Forensics-tab b-tree map of the opened database under
    /// the Explorer caps. A database that no longer parses, or a map that
    /// fails to build, leaves the panel empty with the reason in
    /// `sqlite_forensics_message` instead of failing the load.
    pub fn refresh_sqlite_forensics(&mut self) {
        self.sqlite_forensics_map = None;
        self.sqlite_forensics_selected_page = None;
        let Some(bytes) = &self.sqlite_cache else {
            self.sqlite_forensics_message = "No database opened".to_string();
            return;
        };
        let db = match crate::sqlite::Sqlite::parse(bytes) {
            Ok(db) => db,
            Err(error) => {
                self.sqlite_forensics_message = format!("Cannot build B-tree map: {error}");
                return;
            }
        };
        match db.btree_map_with_limits(
            MAX_SQLITE_FORENSICS_PAGES,
            MAX_SQLITE_FORENSICS_CELLS,
            MAX_SQLITE_FORENSICS_DELETED,
        ) {
            Ok(map) => {
                self.sqlite_forensics_selected_page = map.pages.first().map(|page| page.page);
                self.sqlite_forensics_message = format!(
                    "{} page(s) mapped, {} deleted record(s) recovered{}",
                    map.pages.len(),
                    map.deleted.len(),
                    if map.truncated {
                        " (truncated at the Explorer caps)"
                    } else {
                        ""
                    }
                );
                self.sqlite_forensics_map = Some(map);
            }
            Err(error) => {
                self.sqlite_forensics_message = format!("Cannot build B-tree map: {error}");
            }
        }
    }

    /// Select one page of the Forensics map and show its cells.
    pub fn select_sqlite_forensics_page(&mut self, page: u32) {
        self.sqlite_forensics_selected_page = Some(page);
    }

    /// Forensics tab of the SQLite Explorer: the reachable b-tree page
    /// tree, the live cells of the selected page, and the deleted records
    /// recovered from free space with their raw hex at the cell offset.
    pub(crate) fn sqlite_forensics_panel(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        ui.strong("Forensics — B-tree map");
        if ui.button("Rebuild map").clicked() {
            self.refresh_sqlite_forensics();
        }
        if !self.sqlite_forensics_message.is_empty() {
            ui.label(&self.sqlite_forensics_message);
        }
        // Snapshot the display lines first so rendering never borrows the
        // map while a click updates the selection.
        let (page_numbers, page_lines, selected_page, cell_lines, deleted_lines, truncated) = {
            let Some(map) = &self.sqlite_forensics_map else {
                ui.label("Open a database to build the map.");
                return;
            };
            let selected = self
                .sqlite_forensics_selected_page
                .unwrap_or_else(|| map.pages.first().map_or(0, |page| page.page));
            let entry = map.pages.iter().find(|page| page.page == selected);
            (
                map.pages.iter().map(|page| page.page).collect::<Vec<u32>>(),
                sqlite_btree_page_lines(map),
                selected,
                entry.map(sqlite_btree_cell_lines).unwrap_or_default(),
                sqlite_btree_deleted_lines(map),
                map.truncated,
            )
        };
        let mut clicked: Option<u32> = None;
        egui::ScrollArea::vertical()
            .id_salt("sqlite_forensics_pages")
            .max_height(160.0)
            .show(ui, |ui| {
                for (index, line) in page_lines.iter().enumerate() {
                    let page = page_numbers[index];
                    if ui
                        .selectable_label(self.sqlite_forensics_selected_page == Some(page), line)
                        .clicked()
                    {
                        clicked = Some(page);
                    }
                }
            });
        if let Some(page) = clicked {
            self.select_sqlite_forensics_page(page);
        }
        ui.strong(format!("Cells on page {selected_page}"));
        if cell_lines.is_empty() {
            ui.label("No live cells on this page (overflow, freelist or empty page).");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("sqlite_forensics_cells")
                .max_height(160.0)
                .show(ui, |ui| {
                    for line in &cell_lines {
                        ui.monospace(line);
                    }
                });
        }
        ui.strong(format!(
            "Deleted / recovered records ({} shown)",
            deleted_lines.len()
        ));
        if deleted_lines.is_empty() {
            ui.label("No deleted records recovered from free space.");
        } else {
            egui::ScrollArea::vertical()
                .id_salt("sqlite_forensics_deleted")
                .max_height(160.0)
                .show(ui, |ui| {
                    for line in &deleted_lines {
                        ui.monospace(line);
                    }
                });
        }
        if truncated {
            ui.label("Map truncated at the Explorer caps; rebuild with a smaller database for a complete inventory.");
        }
    }

    /// Designer tab of the SQLite Explorer: pick a base table, joins,
    /// columns, filters and an ordering from the opened schema, generate
    /// the SELECT they describe and run it read-only through
    /// [`crate::sqlite::Sqlite::query_with_limit`], bounded to a preview.
    pub(crate) fn sqlite_designer_panel(&mut self, ui: &mut egui::Ui) {
        use crate::sqlite::{DesignerColumn, DesignerFilter, DesignerJoin, DesignerOrder};
        ui.separator();
        ui.strong("Designer — visual query builder");
        let table_names = sqlite_designer_table_names(&self.sqlite_tables);
        if table_names.is_empty() {
            ui.label("Open a database with tables to design a query.");
            return;
        }
        // Owned schema snapshot so the pickers below never borrow the
        // table list while mutating the designer model.
        let schema: Vec<(String, Vec<String>)> = table_names
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    sqlite_designer_table_columns(&self.sqlite_tables, name),
                )
            })
            .collect();
        let columns_for = |table: &str| -> Vec<String> {
            schema
                .iter()
                .find(|(name, _)| name == table)
                .map(|(_, columns)| columns.clone())
                .unwrap_or_default()
        };
        if self.sqlite_designer.base_table.is_empty() {
            self.sqlite_designer.base_table = table_names[0].clone();
        }
        ui.horizontal(|ui| {
            ui.label("Base table");
            egui::ComboBox::from_id_salt("sqlite_designer_base")
                .selected_text(self.sqlite_designer.base_table.clone())
                .show_ui(ui, |ui| {
                    for name in &table_names {
                        ui.selectable_value(
                            &mut self.sqlite_designer.base_table,
                            name.clone(),
                            name.as_str(),
                        );
                    }
                });
        });
        // Tables a column, filter or ordering may belong to: the base
        // table plus every joined table, in order, without repeats.
        let mut present: Vec<String> = vec![self.sqlite_designer.base_table.clone()];
        for join in &self.sqlite_designer.joins {
            if !join.table.is_empty() && !present.contains(&join.table) {
                present.push(join.table.clone());
            }
        }
        ui.label("Columns (none ticked selects base.*)");
        for table in &present {
            for column in columns_for(table) {
                let qualified = DesignerColumn {
                    table: table.clone(),
                    column: column.clone(),
                };
                let mut checked = self.sqlite_designer.columns.contains(&qualified);
                if ui
                    .checkbox(&mut checked, format!("{table}.{column}"))
                    .changed()
                {
                    if checked {
                        if !self.sqlite_designer.columns.contains(&qualified) {
                            self.sqlite_designer.columns.push(qualified);
                        }
                    } else {
                        self.sqlite_designer.columns.retain(|c| c != &qualified);
                    }
                }
            }
        }
        ui.label("Joins");
        let mut remove_join: Option<usize> = None;
        for index in 0..self.sqlite_designer.joins.len() {
            let join_table = self.sqlite_designer.joins[index].table.clone();
            let left_table = self.sqlite_designer.joins[index].left_table.clone();
            // The left side of this ON may use the base table and the
            // tables joined in before it.
            let mut left_tables: Vec<String> = vec![self.sqlite_designer.base_table.clone()];
            for earlier in self.sqlite_designer.joins[..index].iter() {
                if !earlier.table.is_empty() && !left_tables.contains(&earlier.table) {
                    left_tables.push(earlier.table.clone());
                }
            }
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt(format!("sqlite_designer_join_{index}_kind"))
                    .selected_text(self.sqlite_designer.joins[index].kind.label())
                    .show_ui(ui, |ui| {
                        for kind in crate::sqlite::DesignerJoinKind::ALL {
                            ui.selectable_value(
                                &mut self.sqlite_designer.joins[index].kind,
                                kind,
                                kind.label(),
                            );
                        }
                    });
                egui::ComboBox::from_id_salt(format!("sqlite_designer_join_{index}_table"))
                    .selected_text(self.sqlite_designer.joins[index].table.clone())
                    .show_ui(ui, |ui| {
                        for name in &table_names {
                            ui.selectable_value(
                                &mut self.sqlite_designer.joins[index].table,
                                name.clone(),
                                name.as_str(),
                            );
                        }
                    });
                ui.label("ON");
                egui::ComboBox::from_id_salt(format!("sqlite_designer_join_{index}_left"))
                    .selected_text(self.sqlite_designer.joins[index].left_table.clone())
                    .show_ui(ui, |ui| {
                        for name in &left_tables {
                            ui.selectable_value(
                                &mut self.sqlite_designer.joins[index].left_table,
                                name.clone(),
                                name.as_str(),
                            );
                        }
                    });
                egui::ComboBox::from_id_salt(format!("sqlite_designer_join_{index}_lcol"))
                    .selected_text(self.sqlite_designer.joins[index].left_column.clone())
                    .show_ui(ui, |ui| {
                        for column in columns_for(&left_table) {
                            ui.selectable_value(
                                &mut self.sqlite_designer.joins[index].left_column,
                                column.clone(),
                                column.as_str(),
                            );
                        }
                    });
                ui.label("=");
                egui::ComboBox::from_id_salt(format!("sqlite_designer_join_{index}_rcol"))
                    .selected_text(self.sqlite_designer.joins[index].right_column.clone())
                    .show_ui(ui, |ui| {
                        for column in columns_for(&join_table) {
                            ui.selectable_value(
                                &mut self.sqlite_designer.joins[index].right_column,
                                column.clone(),
                                column.as_str(),
                            );
                        }
                    });
                if ui.button("Remove").clicked() {
                    remove_join = Some(index);
                }
            });
        }
        if let Some(index) = remove_join {
            self.sqlite_designer.joins.remove(index);
        }
        if ui.button("Add join").clicked() {
            let base = self.sqlite_designer.base_table.clone();
            let joined = table_names
                .iter()
                .find(|name| **name != base)
                .cloned()
                .unwrap_or_else(|| base.clone());
            self.sqlite_designer.joins.push(DesignerJoin {
                kind: crate::sqlite::DesignerJoinKind::Inner,
                left_column: columns_for(&base).first().cloned().unwrap_or_default(),
                right_column: columns_for(&joined).first().cloned().unwrap_or_default(),
                table: joined,
                left_table: base,
            });
        }
        ui.label("Filters");
        let mut remove_filter: Option<usize> = None;
        for index in 0..self.sqlite_designer.filters.len() {
            let filter_table = self.sqlite_designer.filters[index].table.clone();
            ui.horizontal(|ui| {
                egui::ComboBox::from_id_salt(format!("sqlite_designer_filter_{index}_table"))
                    .selected_text(self.sqlite_designer.filters[index].table.clone())
                    .show_ui(ui, |ui| {
                        for name in &present {
                            ui.selectable_value(
                                &mut self.sqlite_designer.filters[index].table,
                                name.clone(),
                                name.as_str(),
                            );
                        }
                    });
                egui::ComboBox::from_id_salt(format!("sqlite_designer_filter_{index}_column"))
                    .selected_text(self.sqlite_designer.filters[index].column.clone())
                    .show_ui(ui, |ui| {
                        for column in columns_for(&filter_table) {
                            ui.selectable_value(
                                &mut self.sqlite_designer.filters[index].column,
                                column.clone(),
                                column.as_str(),
                            );
                        }
                    });
                egui::ComboBox::from_id_salt(format!("sqlite_designer_filter_{index}_op"))
                    .selected_text(self.sqlite_designer.filters[index].op.label())
                    .show_ui(ui, |ui| {
                        for op in crate::sqlite::DesignerFilterOp::ALL {
                            ui.selectable_value(
                                &mut self.sqlite_designer.filters[index].op,
                                op,
                                op.label(),
                            );
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut self.sqlite_designer.filters[index].value)
                        .desired_width(160.0)
                        .hint_text("value / LIKE pattern"),
                );
                if ui.button("Remove").clicked() {
                    remove_filter = Some(index);
                }
            });
        }
        if let Some(index) = remove_filter {
            self.sqlite_designer.filters.remove(index);
        }
        if ui.button("Add filter").clicked() {
            let base = self.sqlite_designer.base_table.clone();
            self.sqlite_designer.filters.push(DesignerFilter {
                table: base.clone(),
                column: columns_for(&base).first().cloned().unwrap_or_default(),
                op: crate::sqlite::DesignerFilterOp::Eq,
                value: String::new(),
            });
        }
        let mut ordered = self.sqlite_designer.order_by.is_some();
        ui.horizontal(|ui| {
            if ui.checkbox(&mut ordered, "Order by").changed() {
                self.sqlite_designer.order_by = if ordered {
                    let base = self.sqlite_designer.base_table.clone();
                    Some(DesignerOrder {
                        column: columns_for(&base).first().cloned().unwrap_or_default(),
                        table: base,
                        order: crate::sqlite::DesignerSortOrder::Asc,
                    })
                } else {
                    None
                };
            }
            if ordered {
                let order_table = self
                    .sqlite_designer
                    .order_by
                    .as_ref()
                    .map(|order| order.table.clone())
                    .unwrap_or_default();
                egui::ComboBox::from_id_salt("sqlite_designer_order_table")
                    .selected_text(order_table.clone())
                    .show_ui(ui, |ui| {
                        if let Some(order) = &mut self.sqlite_designer.order_by {
                            for name in &present {
                                ui.selectable_value(&mut order.table, name.clone(), name.as_str());
                            }
                        }
                    });
                egui::ComboBox::from_id_salt("sqlite_designer_order_column")
                    .selected_text(
                        self.sqlite_designer
                            .order_by
                            .as_ref()
                            .map(|order| order.column.clone())
                            .unwrap_or_default(),
                    )
                    .show_ui(ui, |ui| {
                        if let Some(order) = &mut self.sqlite_designer.order_by {
                            for column in columns_for(&order_table) {
                                ui.selectable_value(
                                    &mut order.column,
                                    column.clone(),
                                    column.as_str(),
                                );
                            }
                        }
                    });
                egui::ComboBox::from_id_salt("sqlite_designer_order_dir")
                    .selected_text(
                        self.sqlite_designer
                            .order_by
                            .as_ref()
                            .map(|order| order.order.label())
                            .unwrap_or_default(),
                    )
                    .show_ui(ui, |ui| {
                        if let Some(order) = &mut self.sqlite_designer.order_by {
                            for direction in crate::sqlite::DesignerSortOrder::ALL {
                                ui.selectable_value(&mut order.order, direction, direction.label());
                            }
                        }
                    });
            }
        });
        let mut generate = false;
        ui.horizontal(|ui| {
            ui.label("LIMIT (blank = none)");
            ui.add(
                egui::TextEdit::singleline(&mut self.sqlite_designer_limit)
                    .desired_width(70.0)
                    .hint_text("100"),
            );
            if ui.button("Generate and run").clicked() {
                generate = true;
            }
        });
        if generate {
            let limit_text = self.sqlite_designer_limit.trim();
            let limit: Result<Option<usize>, String> = if limit_text.is_empty() {
                Ok(None)
            } else {
                limit_text
                    .parse::<usize>()
                    .map(Some)
                    .map_err(|_| format!("LIMIT needs a whole number, got {limit_text:?}"))
            };
            match limit {
                Ok(limit) => {
                    self.sqlite_designer.limit = limit;
                    self.sqlite_designer_result_columns.clear();
                    self.sqlite_designer_result_rows.clear();
                    self.sqlite_designer_truncated = false;
                    self.sqlite_designer_status.clear();
                    match self.sqlite_designer.to_sql() {
                        Ok(sql) => {
                            let exec_limit = limit.unwrap_or(MAX_SQLITE_EXPLORER_ROWS).min(1000);
                            let executed = match &self.sqlite_cache {
                                Some(bytes) => crate::sqlite::Sqlite::parse(bytes)
                                    .map_err(|error| {
                                        format!("Cannot parse opened database: {error}")
                                    })
                                    .and_then(|db| {
                                        db.query_with_limit(&sql, exec_limit)
                                            .map_err(|error| error.to_string())
                                    }),
                                None => Err("No database opened".to_string()),
                            };
                            self.sqlite_designer_sql = sql;
                            match executed {
                                Ok(result) => {
                                    self.sqlite_designer_truncated = result.truncated;
                                    self.sqlite_designer_result_columns = result.columns;
                                    self.sqlite_designer_result_rows = result.rows;
                                    if result.truncated {
                                        self.sqlite_designer_status =
                                            format!("Result truncated at {exec_limit} rows");
                                    }
                                }
                                Err(error) => {
                                    self.sqlite_designer_status = format!("Query failed: {error}");
                                }
                            }
                        }
                        Err(error) => {
                            self.sqlite_designer_sql = format!("Error: {error}");
                        }
                    }
                }
                Err(error) => {
                    self.sqlite_designer_sql = format!("Error: {error}");
                }
            }
        }
        if !self.sqlite_designer_sql.is_empty() {
            ui.monospace(&self.sqlite_designer_sql);
        }
        if !self.sqlite_designer_status.is_empty() {
            ui.label(&self.sqlite_designer_status);
        }
        if !self.sqlite_designer_result_columns.is_empty() {
            ui.label(format!(
                "Result ({} row(s) shown{})",
                self.sqlite_designer_result_rows.len(),
                if self.sqlite_designer_truncated {
                    ", more exist"
                } else {
                    ""
                }
            ));
            let columns = self
                .sqlite_designer_result_columns
                .iter()
                .take(MAX_SQLITE_EXPLORER_COLUMNS)
                .cloned()
                .collect::<Vec<_>>();
            let sample = sqlite_sample_rows(&self.sqlite_designer_result_rows);
            egui::ScrollArea::vertical()
                .id_salt("sqlite_designer_result")
                .max_height(160.0)
                .show(ui, |ui| {
                    egui::Grid::new("sqlite_designer_result_grid")
                        .num_columns(columns.len() + 1)
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("#");
                            for column in &columns {
                                ui.strong(column);
                            }
                            ui.end_row();
                            for (row_index, row) in sample.iter().enumerate() {
                                ui.monospace((row_index + 1).to_string());
                                for cell in row.iter().take(columns.len()) {
                                    ui.monospace(cell);
                                }
                                ui.end_row();
                            }
                        });
                });
        }
    }

    /// Run the custom SQL text read-only against the opened database.
    pub fn run_sqlite_query(&mut self) {
        self.sqlite_query_offset = 0;
        self.sqlite_query_columns.clear();
        self.sqlite_query_rows.clear();
        self.sqlite_query_truncated = false;
        self.sqlite_query_status.clear();
        let limit_text = self.sqlite_query_limit.trim();
        let page_size = if limit_text.is_empty() {
            MAX_SQLITE_EXPLORER_ROWS
        } else {
            match limit_text.parse::<usize>() {
                Ok(value) if value > 0 => value.min(MAX_SQLITE_EXPLORER_ROWS),
                _ => {
                    self.sqlite_query_status =
                        format!("LIMIT needs a positive whole number, got {limit_text:?}");
                    return;
                }
            }
        };
        self.sqlite_query_page_size = page_size;
        self.refresh_sqlite_query_page();
    }

    fn sqlite_query_can_page_next(&self) -> bool {
        if !self.sqlite_query_truncated {
            return false;
        }
        let page_size = self.sqlite_query_page_size.max(1);
        self.sqlite_query_offset
            .checked_add(page_size)
            .is_some_and(|next| next <= MAX_SQLITE_QUERY_OFFSET)
    }

    /// Fetch the current page (offset and page size) and record whether a
    /// row exists beyond it.
    fn refresh_sqlite_query_page(&mut self) {
        self.sqlite_query_columns.clear();
        self.sqlite_query_rows.clear();
        self.sqlite_query_truncated = false;
        self.sqlite_query_status.clear();
        let page_size = self.sqlite_query_page_size.max(1);
        let offset = self.sqlite_query_offset.min(MAX_SQLITE_QUERY_OFFSET);
        self.sqlite_query_offset = offset;
        let fetch_limit = offset.saturating_add(page_size).saturating_add(1);
        let executed = match &self.sqlite_cache {
            Some(bytes) => crate::sqlite::Sqlite::parse(bytes)
                .map_err(|error| format!("Cannot parse opened database: {error}"))
                .and_then(|db| {
                    db.query_with_limit(self.sqlite_query_sql.trim(), fetch_limit)
                        .map_err(|error| error.to_string())
                }),
            None => Err("No database opened".to_string()),
        };
        match executed {
            Ok(result) => {
                let has_more = result.rows.len() > offset.saturating_add(page_size);
                let rows = result
                    .rows
                    .into_iter()
                    .skip(offset)
                    .take(page_size)
                    .collect::<Vec<_>>();
                let shown = rows.len();
                self.sqlite_query_truncated = has_more;
                self.sqlite_query_columns = result.columns;
                self.sqlite_query_rows = rows;
                if offset > 0 {
                    if shown > 0 {
                        let last = offset + shown;
                        let suffix = if has_more { ", more exist" } else { "" };
                        self.sqlite_query_status = format!("Rows {}-{last}{suffix}", offset + 1);
                    } else {
                        self.sqlite_query_status = format!("No rows at offset {offset}");
                    }
                } else if has_more {
                    self.sqlite_query_status = format!(
                        "Rows 1-{shown} (result truncated at {page_size} rows, more exist)"
                    );
                }
            }
            Err(error) => self.sqlite_query_status = format!("Query failed: {error}"),
        }
    }

    pub fn sqlite_query_next_page(&mut self) {
        if !self.sqlite_query_can_page_next() {
            return;
        }
        let page_size = self.sqlite_query_page_size.max(1);
        self.sqlite_query_offset += page_size;
        self.refresh_sqlite_query_page();
    }

    pub fn sqlite_query_previous_page(&mut self) {
        if self.sqlite_query_offset == 0 {
            return;
        }
        let page_size = self.sqlite_query_page_size.max(1);
        self.sqlite_query_offset = self.sqlite_query_offset.saturating_sub(page_size);
        self.refresh_sqlite_query_page();
    }

    pub(crate) fn sqlite_query_panel(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        ui.strong("Custom SQL (read-only)");
        let sql_changed = ui
            .add(
                egui::TextEdit::multiline(&mut self.sqlite_query_sql)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("SELECT name, type FROM sqlite_master"),
            )
            .changed();
        ui.horizontal(|ui| {
            ui.label("LIMIT");
            let limit_changed = ui
                .add(egui::TextEdit::singleline(&mut self.sqlite_query_limit).desired_width(60.0))
                .changed();
            if sql_changed || limit_changed {
                self.sqlite_query_offset = 0;
            }
            if ui.button("Run SQL").clicked() {
                self.run_sqlite_query();
            }
            if ui
                .add_enabled(
                    self.sqlite_query_offset > 0,
                    egui::Button::new("Previous page"),
                )
                .clicked()
            {
                self.sqlite_query_previous_page();
            }
            if ui
                .add_enabled(
                    self.sqlite_query_can_page_next(),
                    egui::Button::new("Next page"),
                )
                .clicked()
            {
                self.sqlite_query_next_page();
            }
            if !self.sqlite_query_rows.is_empty()
                && ui.button("Export CSV…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("query.csv")
                    .save_file()
            {
                match std::fs::write(&path, sqlite_rows_csv(&self.sqlite_query_rows)) {
                    Ok(()) => self.sqlite_query_status = format!("Wrote {}", path.display()),
                    Err(error) => self.sqlite_query_status = format!("CSV write failed: {error}"),
                }
            }
        });
        if !self.sqlite_query_status.is_empty() {
            ui.label(&self.sqlite_query_status);
        }
        if !self.sqlite_query_columns.is_empty() {
            let range = if self.sqlite_query_rows.is_empty() {
                "no rows".to_string()
            } else {
                let first = self.sqlite_query_offset + 1;
                let last = self.sqlite_query_offset + self.sqlite_query_rows.len();
                format!("rows {first}-{last}")
            };
            ui.label(format!(
                "Result ({range}, {} row(s) shown{})",
                self.sqlite_query_rows.len(),
                if self.sqlite_query_truncated {
                    ", more exist"
                } else {
                    ""
                }
            ));
            let columns = self
                .sqlite_query_columns
                .iter()
                .take(MAX_SQLITE_EXPLORER_COLUMNS)
                .cloned()
                .collect::<Vec<_>>();
            let sample = sqlite_sample_rows(&self.sqlite_query_rows);
            egui::ScrollArea::vertical()
                .id_salt("sqlite_query_result")
                .max_height(160.0)
                .show(ui, |ui| {
                    egui::Grid::new("sqlite_query_result_grid")
                        .num_columns(columns.len() + 1)
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("#");
                            for column in &columns {
                                ui.strong(column);
                            }
                            ui.end_row();
                            for (row_index, row) in sample.iter().enumerate() {
                                ui.monospace(
                                    (self.sqlite_query_offset + row_index + 1).to_string(),
                                );
                                for cell in row.iter().take(columns.len()) {
                                    ui.monospace(cell);
                                }
                                ui.end_row();
                            }
                        });
                });
        }
    }

    /// Write a copy holding the comma-separated tables in
    /// `sqlite_edit_tables` (every table when empty). The opened database is
    /// never modified.
    pub fn sqlite_export_tables_copy(&mut self, target: &Path) {
        let Some(bytes) = self.sqlite_cache.clone() else {
            self.sqlite_edit_message = "No database opened".to_string();
            return;
        };
        let requested: Vec<String> = if self.sqlite_edit_tables.trim().is_empty() {
            self.sqlite_tables
                .iter()
                .map(|table| table.name.clone())
                .collect()
        } else {
            self.sqlite_edit_tables
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let names: Vec<&str> = requested.iter().map(String::as_str).collect();
        let result = crate::sqlite::export_tables_database(&bytes, &names);
        self.write_sqlite_copy(target, result);
    }

    /// Write a copy with one column's declared type changed to the type
    /// selected by `sqlite_edit_types`.
    pub fn sqlite_change_column_type_copy(&mut self, target: &Path) {
        let Some(bytes) = self.sqlite_cache.clone() else {
            self.sqlite_edit_message = "No database opened".to_string();
            return;
        };
        let column_type =
            SQLITE_COLUMN_TYPES[self.sqlite_edit_types.min(SQLITE_COLUMN_TYPES.len() - 1)];
        let result = crate::sqlite::change_column_type_database(
            &bytes,
            self.sqlite_edit_table.trim(),
            self.sqlite_edit_column.trim(),
            column_type,
        );
        self.write_sqlite_copy(target, result);
    }

    /// Write a copy with a converted-timestamp TEXT column added, from
    /// `sqlite_edit_column` to `sqlite_edit_new_column` with the kind
    /// selected by `sqlite_edit_kinds`.
    pub fn sqlite_add_timestamp_column_copy(&mut self, target: &Path) {
        let Some(bytes) = self.sqlite_cache.clone() else {
            self.sqlite_edit_message = "No database opened".to_string();
            return;
        };
        let kind =
            SQLITE_TIMESTAMP_KINDS[self.sqlite_edit_kinds.min(SQLITE_TIMESTAMP_KINDS.len() - 1)];
        let result = crate::sqlite::add_timestamp_column_database(
            &bytes,
            self.sqlite_edit_table.trim(),
            self.sqlite_edit_column.trim(),
            self.sqlite_edit_new_column.trim(),
            kind,
        );
        self.write_sqlite_copy(target, result);
    }

    fn write_sqlite_copy(
        &mut self,
        target: &Path,
        result: Result<Vec<u8>, crate::sqlite::SqliteWriteError>,
    ) {
        match result {
            Ok(bytes) => match crate::fileio::write_file(target, &bytes) {
                Ok(()) => {
                    self.sqlite_edit_message =
                        format!("Wrote {} ({} bytes)", target.display(), bytes.len());
                }
                Err(error) => {
                    self.sqlite_edit_message =
                        format!("Cannot write {}: {error}", target.display());
                }
            },
            Err(error) => self.sqlite_edit_message = format!("Edit failed: {error}"),
        }
    }

    pub(crate) fn sqlite_edit_panel(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        ui.strong("Copy-based edits (the opened database is never modified)");
        ui.horizontal(|ui| {
            ui.label("Tables (comma-separated, blank = all)");
            ui.add(egui::TextEdit::singleline(&mut self.sqlite_edit_tables).desired_width(220.0));
            if ui.button("Export copy…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("export.sqlite")
                    .save_file()
            {
                self.sqlite_export_tables_copy(&path);
            }
        });
        ui.horizontal(|ui| {
            ui.label("Table");
            ui.add(egui::TextEdit::singleline(&mut self.sqlite_edit_table).desired_width(120.0));
            ui.label("Column");
            ui.add(egui::TextEdit::singleline(&mut self.sqlite_edit_column).desired_width(120.0));
            egui::ComboBox::from_id_salt("sqlite_edit_column_type")
                .selected_text(
                    SQLITE_COLUMN_TYPES[self.sqlite_edit_types.min(SQLITE_COLUMN_TYPES.len() - 1)]
                        .label(),
                )
                .show_ui(ui, |ui| {
                    for (index, column_type) in SQLITE_COLUMN_TYPES.iter().enumerate() {
                        ui.selectable_value(
                            &mut self.sqlite_edit_types,
                            index,
                            column_type.label(),
                        );
                    }
                });
            if ui.button("Change type copy…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("retyped.sqlite")
                    .save_file()
            {
                self.sqlite_change_column_type_copy(&path);
            }
        });
        ui.horizontal(|ui| {
            ui.label("New column");
            ui.add(
                egui::TextEdit::singleline(&mut self.sqlite_edit_new_column).desired_width(120.0),
            );
            egui::ComboBox::from_id_salt("sqlite_edit_timestamp_kind")
                .selected_text(
                    SQLITE_TIMESTAMP_KINDS
                        [self.sqlite_edit_kinds.min(SQLITE_TIMESTAMP_KINDS.len() - 1)]
                    .label(),
                )
                .show_ui(ui, |ui| {
                    for (index, kind) in SQLITE_TIMESTAMP_KINDS.iter().enumerate() {
                        ui.selectable_value(&mut self.sqlite_edit_kinds, index, kind.label());
                    }
                });
            if ui.button("Add timestamp copy…").clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_file_name("timestamped.sqlite")
                    .save_file()
            {
                self.sqlite_add_timestamp_column_copy(&path);
            }
        });
        if !self.sqlite_edit_message.is_empty() {
            ui.label(&self.sqlite_edit_message);
        }
    }

    /// Load deleted and recovered entries from the recovery image path.
    pub fn load_recovery_entries(&mut self) {
        let path = self.recover_path.trim().to_string();
        if path.is_empty() {
            self.recover_message = "Choose an image first".to_string();
            return;
        }
        let sector = match self.recover_sector.trim().parse::<usize>() {
            Ok(sector) if sector >= 512 && sector.is_power_of_two() => sector,
            _ => {
                self.recover_message = "Sector size must be a power of two >= 512".to_string();
                return;
            }
        };
        // Read bounded: regular files via read_disk (container-aware), devices capped.
        let bytes = match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() && !is_pseudo_path(std::path::Path::new(&path)) => {
                let limit = self.whole_file_max as u64;
                match crate::image::read_disk(std::path::Path::new(&path), limit) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.recover_message = format!("Cannot read {path}: {error}");
                        return;
                    }
                }
            }
            Ok(_) => {
                // Device/pseudo: read up to device limit.
                match std::fs::File::open(&path) {
                    Ok(mut file) => {
                        let size = file_size(&mut file);
                        let limit = effective_device_limit(self.device_limit, size);
                        let mut out = Vec::new();
                        use std::io::Read;
                        if file.take(limit).read_to_end(&mut out).is_err() {
                            self.recover_message = format!("Cannot read {path}");
                            return;
                        }
                        out
                    }
                    Err(error) => {
                        self.recover_message = format!("Cannot read {path}: {error}");
                        return;
                    }
                }
            }
            Err(error) => {
                self.recover_message = format!("Cannot read {path}: {error}");
                return;
            }
        };
        let mut rows = Vec::new();
        let mut items = Vec::new();
        let mut fs_entries_all: Vec<crate::filesystem::FsEntry> = Vec::new();
        let mut ntfs_entries_all: Vec<crate::ntfs::DeletedEntry> = Vec::new();
        let mut volumes: Vec<crate::volume::VolumeRange> = Vec::new();
        let ranges = crate::volume::volume_ranges(&bytes, sector);
        for (vol_idx, range) in ranges.iter().enumerate() {
            let slice = &bytes[range.start..range.start + range.length];
            volumes.push(range.clone());
            // Filesystem recovery
            let fs_entries = match crate::filesystem::Filesystem::recover(slice, sector) {
                Ok(filesystem) => filesystem.entries(),
                Err(_) => Vec::new(),
            };
            let _fs_base = fs_entries_all.len();
            for (index, entry) in fs_entries.iter().enumerate() {
                rows.push(RecoveryRow {
                    path: entry.path.clone(),
                    size: entry.size,
                    offset: entry
                        .data_ranges()
                        .first()
                        .and_then(|r| usize::try_from(r.start).ok().map(|o| o + range.start)),
                    deleted: entry.deleted,
                    recovered: entry.is_recovered(),
                    source: "filesystem",
                    index, // index within this volume's entries
                    row: rows.len(),
                    volume_index: vol_idx,
                });
                items.push(crate::volume::Item {
                    path: entry.path.clone(),
                    size: entry.size,
                    is_dir: entry.is_dir,
                    modified: entry
                        .modified
                        .and_then(crate::filesystem::Timestamp::to_unix),
                    deleted: entry.is_recovered(),
                });
            }
            fs_entries_all.extend(fs_entries);
            // NTFS deleted entries. The OEM check is the fast path; without
            // it the primary boot sector may be destroyed while the backup
            // in the last sector still parses, so attempt the parse and
            // take it only on success.
            let ntfs_entries = if slice.get(3..11) == Some(b"NTFS    ".as_slice()) {
                match crate::ntfs::Ntfs::parse(slice) {
                    Ok(ntfs) => ntfs.deleted_entries().to_vec(),
                    Err(_) => Vec::new(),
                }
            } else {
                crate::ntfs::Ntfs::parse(slice)
                    .map(|ntfs| ntfs.deleted_entries().to_vec())
                    .unwrap_or_default()
            };
            let _ntfs_base = ntfs_entries_all.len();
            for (index, entry) in ntfs_entries.iter().enumerate() {
                rows.push(RecoveryRow {
                    path: entry.path_guess.clone(),
                    size: entry.size,
                    offset: None,
                    deleted: true,
                    recovered: true,
                    source: "NTFS",
                    index, // index within this volume's deleted entries
                    row: rows.len(),
                    volume_index: vol_idx,
                });
                items.push(crate::volume::Item {
                    path: entry.path_guess.clone(),
                    size: entry.size,
                    is_dir: entry.is_dir,
                    modified: None,
                    deleted: true,
                });
            }
            ntfs_entries_all.extend(ntfs_entries);
        }
        rows.truncate(MAX_TREE_ROWS);
        items.truncate(rows.len());
        self.recover_items = items;
        self.recover_fs = fs_entries_all;
        self.recover_ntfs = ntfs_entries_all;
        self.recover_entries = rows;
        self.recover_cache = Some(bytes);
        self.recover_volumes = volumes;
        self.recover_selected = None;
        self.recover_preview = None;
        self.recover_message = format!("{} entr(ies) loaded", self.recover_entries.len());
    }

    /// Read the selected recovery entry into the preview, capped.
    pub fn preview_recovery(&mut self) {
        let (Some(index), Some(cache)) = (self.recover_selected, self.recover_cache.as_deref())
        else {
            return;
        };
        let Some(row) = self.recover_entries.get(index).cloned() else {
            return;
        };
        let sector = self.recover_sector.trim().parse().unwrap_or(512);
        let slice = if let Some(range) = self.recover_volumes.get(row.volume_index) {
            &cache[range.start..range.start + range.length]
        } else {
            cache
        };
        let data = match row.source {
            "NTFS" => crate::ntfs::Ntfs::parse(slice).ok().and_then(|ntfs| {
                ntfs.deleted_entries()
                    .get(row.index)
                    .and_then(|entry| ntfs.recover_data(entry))
            }),
            _ => crate::filesystem::Filesystem::recover(slice, sector)
                .ok()
                .and_then(|filesystem| {
                    let entries = filesystem.entries();
                    entries
                        .get(row.index)
                        .and_then(|entry| filesystem.read_file(entry))
                }),
        };
        match data {
            Some(mut bytes) => {
                bytes.truncate(MAX_PREVIEW_BYTES);
                self.recover_preview = Some(bytes);
            }
            None => {
                self.recover_preview = None;
                self.recover_message = "The entry's data cannot be read".to_string();
            }
        }
    }

    /// Write the filtered recovery entries into the chosen directory. Files
    /// are named from the entry and never overwrite the source image.
    pub fn recover_to_directory(&mut self) {
        let directory = self.recover_directory.trim().to_string();
        if directory.is_empty() {
            self.recover_message = "Choose an output directory first".to_string();
            return;
        }
        let Some(cache) = self.recover_cache.clone() else {
            self.recover_message = "Load an image first".to_string();
            return;
        };
        let filter = self.recovery_filter();
        let rows = filter_recovery(&self.recover_entries, &filter);
        let directory_path = std::path::Path::new(&directory);
        if let Err(error) = std::fs::create_dir_all(directory_path) {
            self.recover_message = format!("Cannot create {directory}: {error}");
            return;
        }
        let source = std::fs::canonicalize(self.recover_path.trim()).ok();
        let sector = self.recover_sector.trim().parse().unwrap_or(512);
        let (written, failed) = recover_rows_to_directory(
            &cache,
            &self.recover_volumes,
            &rows,
            directory_path,
            sector,
            source.as_deref(),
            None,
        );
        self.recover_message =
            format!("Recovered {written} file(s), {failed} failed, into {directory}");
    }

    /// Write the filtered recovery entries in the background with progress
    /// and cancellation. Files written before a cancel are kept.
    pub fn start_recover_to_directory(&mut self) {
        let directory = self.recover_directory.trim().to_string();
        if directory.is_empty() {
            self.recover_message = "Choose an output directory first".to_string();
            return;
        }
        let Some(cache) = self.recover_cache.clone() else {
            self.recover_message = "Load an image first".to_string();
            return;
        };
        let filter = self.recovery_filter();
        let rows = filter_recovery(&self.recover_entries, &filter);
        let directory_path = std::path::Path::new(&directory).to_path_buf();
        if let Err(error) = std::fs::create_dir_all(&directory_path) {
            self.recover_message = format!("Cannot create {directory}: {error}");
            return;
        }
        let source = std::fs::canonicalize(self.recover_path.trim()).ok();
        let sector = self.recover_sector.trim().parse().unwrap_or(512);
        let volumes = self.recover_volumes.clone();
        self.start_cancellable_task("Recovering deleted files…", move |control| {
            let (written, failed) = recover_rows_to_directory(
                &cache,
                &volumes,
                &rows,
                &directory_path,
                sector,
                source.as_deref(),
                Some(&control),
            );
            let cancel = control.cancel_token().clone();
            Box::new(move |app: &mut HexCraftApp| {
                app.recover_message = if cancel.is_cancelled() {
                    format!(
                        "Recovery cancelled: recovered {written} file(s), {failed} failed, into {directory}"
                    )
                } else {
                    format!("Recovered {written} file(s), {failed} failed, into {directory}")
                };
            })
        });
    }

    /// Recover the listed filesystem entries in the background with progress
    /// and cancellation. Files written before a cancel are kept.
    pub fn start_extract_fs_entries(&mut self, indexes: &[usize], directory: &std::path::Path) {
        let Some(cache) = self.fs_cache.clone() else {
            return;
        };
        let sources = self.fs_sources.clone();
        let sector = self.fs_sector.trim().parse::<usize>().unwrap_or(512);
        let indexes = indexes.to_vec();
        let directory = directory.to_path_buf();
        self.start_cancellable_task("Recovering files…", move |control| {
            let (written, failed) = extract_fs_entry_files(
                cache.as_slice(),
                &sources,
                &indexes,
                &directory,
                sector,
                Some(&control),
            );
            let cancel = control.cancel_token().clone();
            Box::new(move |app: &mut HexCraftApp| {
                let failures = if failed > 0 {
                    format!(", {failed} could not be recovered")
                } else {
                    String::new()
                };
                let verb = if cancel.is_cancelled() {
                    "Recovery cancelled: recovered"
                } else {
                    "Recovered"
                };
                app.set_status(format!(
                    "{verb} {written} file(s) into {}{failures}",
                    directory.display()
                ));
            })
        });
    }

    /// The filter currently set in the recovery dialog.
    pub fn recovery_filter(&self) -> RecoveryFilter {
        RecoveryFilter {
            name: self.recover_name.clone(),
            extension: self.recover_extension.clone(),
            min_size: self.recover_min_size.clone(),
            max_size: self.recover_max_size.clone(),
            deleted_only: self.recover_deleted_only,
        }
    }

    /// The deleted entries of `rows` grouped into a directory tree.
    ///
    /// Items are built in `rows` order, so a node's index is its position in
    /// `rows`; [`recovery_tree_rows`] translates that back to
    /// [`RecoveryRow::row`] for selection. When the items stored at load
    /// still line up with `rows` they supply the directory flag the rows
    /// themselves do not carry.
    pub fn recovery_tree(&self, rows: &[RecoveryRow]) -> crate::volume::RecoveredTree {
        let stored = (self.recover_items.len() == self.recover_entries.len())
            .then_some(self.recover_items.as_slice());
        let items: Vec<crate::volume::Item> = rows
            .iter()
            .map(|row| {
                let stored_item = stored
                    .and_then(|items| items.get(row.row))
                    .filter(|item| item.path == row.path && item.size == row.size);
                match stored_item {
                    Some(item) => item.clone(),
                    None => recovery_item_from_row(row),
                }
            })
            .collect();
        crate::volume::RecoveredTree::from_items(&items)
    }

    /// The hash set named by `workflow_hashset_path`, read as plain text.
    fn workflow_hash_set_from_path(&self) -> Result<crate::hashset::KnownFiles, String> {
        Self::read_workflow_hash_set(self.workflow_hashset_path.trim())
    }

    /// Read a plain-text hash set from `path`.
    fn read_workflow_hash_set(path: &str) -> Result<crate::hashset::KnownFiles, String> {
        let text =
            std::fs::read_to_string(path).map_err(|error| format!("cannot read: {error}"))?;
        let mut known = crate::hashset::KnownFiles::new();
        known
            .import_plain_text(&text, checksums::Algorithm::Sha256)
            .map_err(|error| error.to_string())?;
        Ok(known)
    }

    /// Save the held hash set, or the one named by `workflow_hashset_path`,
    /// as a bucket database in `dir`.
    pub fn save_workflow_hash_db(&mut self, dir: &std::path::Path) {
        let save = |set: &crate::hashset::KnownFiles| match set.save_to_dir(dir) {
            Ok(()) => format!(
                "hash DB saved: {} entr(ies) to {}",
                set.len(),
                dir.display()
            ),
            Err(error) => format!("hash DB: cannot save to {}: {error}", dir.display()),
        };
        let outcome = if let Some(set) = &self.workflow_known_files {
            save(set)
        } else if self.workflow_hashset_path.trim().is_empty() {
            "hash DB: no hash set loaded (choose a hash set file or load a hash DB first)"
                .to_string()
        } else {
            match self.workflow_hash_set_from_path() {
                Ok(set) => save(&set),
                Err(error) => format!("hash DB: {error}"),
            }
        };
        if outcome.starts_with("hash DB saved") {
            self.workflow_hash_db_dir = dir.display().to_string();
        }
        self.workflow_message = outcome;
    }

    /// Load a bucket database from `dir` and hold it for workflow runs.
    pub fn load_workflow_hash_db(&mut self, dir: &std::path::Path) {
        match crate::hashset::KnownFiles::load_from_dir(dir) {
            Ok(set) => {
                self.workflow_message = format!(
                    "hash DB loaded: {} entr(ies) from {}",
                    set.len(),
                    dir.display()
                );
                self.workflow_known_files = Some(set);
                self.workflow_hash_db_dir = dir.display().to_string();
                self.workflow_selected_hashes.clear();
            }
            Err(error) => {
                self.workflow_message =
                    format!("hash DB: cannot load from {}: {error}", dir.display());
            }
        }
    }

    /// Assign `category` to the hash DB entries selected in the workflow
    /// window, persisting to the last saved or loaded bucket directory
    /// when one is known.
    pub fn assign_workflow_hash_category(&mut self, category: crate::hashset::HashSetCategory) {
        if self.workflow_known_files.is_none() {
            self.workflow_message =
                "hash DB: no hash set loaded (load a hash DB first)".to_string();
            return;
        }
        if self.workflow_selected_hashes.is_empty() {
            self.workflow_message =
                "hash DB: select at least one entry to assign a category".to_string();
            return;
        }
        let selected = self.workflow_selected_hashes.clone();
        let dir = self.workflow_hash_db_dir.clone();
        let set = self.workflow_known_files.as_mut().expect("checked above");
        let assigned = assign_hash_category(set, &selected, category);
        let mut message = format!(
            "hash DB: assigned {assigned} entr(ies) category {}",
            category.label()
        );
        if dir.trim().is_empty() {
            message.push_str(" (not saved: use Save hash DB… to persist)");
        } else {
            match set.save_to_dir(std::path::Path::new(&dir)) {
                Ok(()) => message.push_str(&format!("; saved to {dir}")),
                Err(error) => message.push_str(&format!("; cannot save to {dir}: {error}")),
            }
        }
        self.workflow_message = message;
    }

    /// Run the case workflow in the background: classify evidence hashes,
    /// hunt the timeline with Sigma rules and scan evidence with YARA
    /// rules. Cancellation between phases (and between YARA evidence
    /// files) discards the run and keeps the previous results.
    pub fn run_case_workflow(&mut self) {
        let Some(case) = self.case.clone() else {
            self.workflow_message = "No case loaded".to_string();
            return;
        };
        let held = self.workflow_known_files.clone();
        let hashset_path = self.workflow_hashset_path.trim().to_string();
        let sigma_path = self.workflow_sigma_path.trim().to_string();
        let sigma_level = self.workflow_sigma_level;
        let sigma_status = self.workflow_sigma_status.clone();
        let sigma_tags = self.workflow_sigma_tags.clone();
        let yara_path = self.workflow_yara_path.trim().to_string();
        self.start_cancellable_task("Running case workflow…", move |control| {
            let evidence: Vec<(String, Vec<(checksums::Algorithm, String)>)> = case
                .evidence
                .values()
                .map(|item| (item.id.clone(), item.hashes.clone()))
                .collect();
            let mut messages = Vec::new();
            let mut hash_results: Option<Vec<String>> = None;
            let mut sigma_results: Option<Vec<String>> = None;
            let mut sigma_offsets: Option<Vec<Option<usize>>> = None;
            let mut workflow_events: Option<Vec<TimelineEvent>> = None;
            let mut yara_results: Option<Vec<String>> = None;

            if !control.is_cancelled() {
                let held_rows = held
                    .as_ref()
                    .map(|known| (hash_classification_rows(known, &evidence), known.len()));
                if let Some((rows, count)) = held_rows {
                    hash_results = Some(rows);
                    messages.push(format!("hash set: {count} entr(ies) (loaded hash DB)"));
                } else if !hashset_path.is_empty() {
                    match Self::read_workflow_hash_set(&hashset_path) {
                        Ok(known) => {
                            hash_results = Some(hash_classification_rows(&known, &evidence));
                            messages.push(format!("hash set: {} entr(ies)", known.len()));
                        }
                        Err(error) => messages.push(format!("hash set: {error}")),
                    }
                }
                control.set_fraction(1.0 / 3.0);
            }

            if !sigma_path.is_empty() && !control.is_cancelled() {
                match std::fs::read_to_string(&sigma_path) {
                    Ok(yaml) => match crate::sigma::SigmaRuleSet::from_yaml(&yaml) {
                        Ok(rules) => {
                            let events = case_hunt_events(&case);
                            let filter = sigma_filter_for(sigma_level, &sigma_status, &sigma_tags);
                            let matches = crate::sigma::hunt(&events, &rules, &filter);
                            sigma_results = Some(sigma_match_rows(&matches, &events));
                            sigma_offsets = Some(sigma_match_offsets(&matches, &events));
                            let sorted = case.timeline_sorted();
                            let mut matched = Vec::new();
                            for found in &matches {
                                if let Some(event) = sorted.get(found.record_offset) {
                                    let mut event = (*event).clone();
                                    event.detail =
                                        format!("[sigma {}] {}", found.rule_title, event.detail);
                                    matched.push(event);
                                }
                            }
                            workflow_events = Some(matched);
                            messages.push(format!("sigma: {} match(es)", matches.len()));
                        }
                        Err(error) => messages.push(format!("sigma: {error}")),
                    },
                    Err(error) => messages.push(format!("sigma: cannot read: {error}")),
                }
                control.set_fraction(2.0 / 3.0);
            }

            if !yara_path.is_empty() && !control.is_cancelled() {
                match std::fs::read_to_string(&yara_path) {
                    Ok(source) => {
                        let mut rules = crate::signatures::YaraRuleSet::new();
                        match rules.add_rule(&source) {
                            Ok(()) => {
                                let mut rows = Vec::new();
                                let total = case.evidence.len().max(1);
                                for (step, item) in case.evidence.values().enumerate() {
                                    if control.is_cancelled() {
                                        break;
                                    }
                                    if let Ok(bytes) = std::fs::read(&item.source) {
                                        for found in rules.scan(&bytes) {
                                            let offset = found
                                                .strings
                                                .first()
                                                .map(|(_, range)| range.start)
                                                .unwrap_or(0);
                                            rows.push(format!(
                                                "{}: {} at 0x{offset:X}",
                                                item.id, found.rule
                                            ));
                                            if rows.len() >= MAX_TREE_ROWS {
                                                break;
                                            }
                                        }
                                    }
                                    control.set_fraction(
                                        2.0 / 3.0 + (step + 1) as f32 / (3.0 * total as f32),
                                    );
                                    if rows.len() >= MAX_TREE_ROWS {
                                        break;
                                    }
                                }
                                messages.push(format!("yara: {} match(es)", rows.len()));
                                yara_results = Some(rows);
                            }
                            Err(error) => messages.push(format!("yara: {error}")),
                        }
                    }
                    Err(error) => messages.push(format!("yara: cannot read: {error}")),
                }
                control.set_fraction(1.0);
            }

            let message = if messages.is_empty() {
                "Choose a hash set, Sigma or YARA rule file".to_string()
            } else {
                messages.join(" · ")
            };
            let cancel = control.cancel_token().clone();
            Box::new(move |app: &mut HexCraftApp| {
                if cancel.is_cancelled() {
                    app.workflow_message = "Case workflow cancelled".to_string();
                    return;
                }
                if let Some(rows) = hash_results {
                    app.workflow_hash_results = rows;
                }
                if let Some(rows) = sigma_results {
                    app.workflow_sigma_results = rows;
                }
                if let Some(offsets) = sigma_offsets {
                    app.workflow_sigma_offsets = offsets;
                }
                if let Some(events) = workflow_events {
                    app.workflow_events = events;
                }
                if let Some(rows) = yara_results {
                    app.workflow_yara_results = rows;
                }
                app.workflow_message = message;
            })
        });
    }

    /// Add the workflow's hash, Sigma and YARA results to the case as events.
    pub fn add_workflow_results_to_case(&mut self) {
        self.ensure_case();
        let now = unix_now();
        let hash_results = std::mem::take(&mut self.workflow_hash_results);
        let sigma_results = std::mem::take(&mut self.workflow_sigma_results);
        let yara_results = std::mem::take(&mut self.workflow_yara_results);
        let matched = std::mem::take(&mut self.workflow_events);
        let mut added = 0usize;
        if let Some(case) = &mut self.case {
            for line in hash_results {
                case.add_event(TimelineEvent::new(
                    now,
                    "hash set",
                    CaseEventKind::Other,
                    "classification",
                    line,
                ));
                added += 1;
            }
            for line in &sigma_results {
                case.add_event(TimelineEvent::new(
                    now,
                    "sigma",
                    CaseEventKind::Other,
                    "rule match",
                    line.clone(),
                ));
                added += 1;
            }
            for line in &yara_results {
                case.add_event(TimelineEvent::new(
                    now,
                    "yara",
                    CaseEventKind::Other,
                    "rule match",
                    line.clone(),
                ));
                added += 1;
            }
            for event in matched {
                case.add_event(event);
                added += 1;
            }
        }
        self.workflow_message = format!("Added {added} event(s) to the case");
    }

    /// Run the ingest modules over a file or directory off the UI thread.
    pub fn run_ingest(&mut self) {
        if self.ingest_running {
            return;
        }
        let path = PathBuf::from(self.ingest_path.trim());
        if path.as_os_str().is_empty() {
            self.ingest_message = "Choose a file or directory first".to_string();
            return;
        }
        let mut items = Vec::new();
        if path.is_dir() {
            for file in collect_files(&path, MAX_INGEST_ITEMS) {
                if let Ok(bytes) = std::fs::read(&file) {
                    items.push(crate::ingest::IngestItem::new(
                        file.display().to_string(),
                        bytes,
                        "directory",
                    ));
                }
            }
        } else {
            match std::fs::read(&path) {
                Ok(bytes) => items.push(crate::ingest::IngestItem::new(
                    path.display().to_string(),
                    bytes,
                    "file",
                )),
                Err(error) => {
                    self.ingest_message = format!("Cannot read {}: {error}", path.display());
                    return;
                }
            }
        }
        if items.is_empty() {
            self.ingest_message = "Nothing to ingest".to_string();
            return;
        }
        let modules = self.ingest_modules;
        let progress = self.ingest_progress.clone();
        if let Ok(mut value) = progress.lock() {
            *value = 0.0;
        }
        let cancel_slot: std::sync::Arc<std::sync::Mutex<Option<crate::ingest::CancelToken>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        self.ingest_cancel = Some(cancel_slot.clone());
        self.ingest_running = true;
        self.ingest_records.clear();
        self.ingest_message = format!("Ingesting {} item(s)…", items.len());
        self.start_task("Ingesting…", move || {
            let mut job = crate::ingest::IngestJob::new();
            if modules[0] {
                job.add_module(crate::ingest::FileTypeModule::new());
            }
            if modules[1] {
                job.add_module(crate::ingest::HashModule::new());
            }
            if modules[2] {
                job.add_module(crate::ingest::ArtifactModule::new());
            }
            if modules[3] {
                job.add_module(crate::ingest::TimelineModule::new());
            }
            for item in items {
                job.add_item(item);
            }
            if let Ok(mut slot) = cancel_slot.lock() {
                *slot = Some(job.cancel_token());
            }
            let report = job.run_with_progress(|state| {
                if let Ok(mut value) = progress.lock() {
                    *value = state.fraction() as f32;
                }
            });
            Box::new(move |app: &mut HexCraftApp| {
                app.ingest_running = false;
                app.ingest_cancel = None;
                app.ingest_records = report
                    .records
                    .iter()
                    .take(MAX_TREE_ROWS)
                    .map(|record| record.describe())
                    .collect();
                app.ingest_message = format!(
                    "{} · {} record(s), {} failure(s){}",
                    report.summary(),
                    report.records.len(),
                    report.failures.len(),
                    if report.cancelled {
                        " · cancelled"
                    } else {
                        ""
                    }
                );
                if let Ok(mut value) = progress.lock() {
                    *value = 1.0;
                }
            })
        });
    }

    /// Ask the running ingest to stop.
    pub fn cancel_ingest(&mut self) {
        let slot = self.ingest_cancel.clone();
        let cancelled = slot.as_ref().is_some_and(|slot| match slot.lock() {
            Ok(token) => match token.as_ref() {
                Some(token) => {
                    token.cancel();
                    true
                }
                None => false,
            },
            Err(_) => false,
        });
        if cancelled {
            self.ingest_message = "Cancelling…".to_string();
        }
    }

    // ----- drawing -------------------------------------------------------

    fn menu_bar(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("File", |ui| {
                if ui.button("New…  (Ctrl+N)").clicked() {
                    self.dialogs.new_file = true;
                    ui.close();
                }
                if ui.button("Open…  (Ctrl+O)").clicked() {
                    self.open_file_dialog();
                    ui.close();
                }
                ui.menu_button("Recent files", |ui| {
                    if self.recent.is_empty() {
                        ui.label("No recent files");
                    } else {
                        let recent = self.recent.clone();
                        for path in recent {
                            if ui.button(path.display().to_string()).clicked() {
                                self.open_path(path);
                                ui.close();
                            }
                        }
                    }
                });
                ui.separator();
                if ui.button("Save  (Ctrl+S)").clicked() {
                    let index = self.active;
                    self.save_tab(index);
                    ui.close();
                }
                if ui.button("Save as…  (Ctrl+Shift+S)").clicked() {
                    let index = self.active;
                    self.save_as_tab(index);
                    ui.close();
                }
                if menu_item(ui, "Import Intel HEX / S-record…") {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.import_records(&path);
                    }
                    ui.close();
                }
                for (label, format) in [
                    ("Export as Intel HEX…", RecordFormat::IntelHex),
                    ("Export as S-record…", RecordFormat::SRecord),
                ] {
                    if ui.button(label).clicked() {
                        if let Some(path) = rfd::FileDialog::new().save_file() {
                            self.export_records(&path, format);
                        }
                        ui.close();
                    }
                }
                if menu_item(ui, "Revert") {
                    if let Some(tab) = self.active_tab_mut()
                        && tab.doc.is_read_only()
                    {
                        self.set_status("Cannot revert a read-only document");
                    } else if let Some(tab) = self.active_tab_mut() {
                        match tab.doc.revert() {
                            Ok(()) => {
                                tab.clamp_cursor();
                                self.set_status("Reverted to the file on disk");
                            }
                            Err(error) => self.set_status(format!("Revert failed: {error}")),
                        }
                    }
                    ui.close();
                }
                if ui.button("Print…  (Ctrl+P)").clicked() {
                    self.open_print_dialog();
                    ui.close();
                }
                ui.menu_button("Device read limit", |ui| {
                    for choice in DEVICE_LIMIT_CHOICES {
                        if ui
                            .radio(self.device_limit == choice, device_limit_label(choice))
                            .on_hover_text(if choice == 0 {
                                "Read the whole device, clamped to its size; unbounded \
                                 sources stay at the default cap"
                            } else {
                                "Bytes read from a raw device or pseudo file when opening it"
                            })
                            .clicked()
                        {
                            self.device_limit = choice;
                            ui.close();
                        }
                    }
                    ui.separator();
                    ui.label("Large limits are read into memory.");
                });
                if menu_item(ui, "Open remote device…") {
                    self.dialogs.remote = true;
                    ui.close();
                }
                if menu_item(ui, "Unlock encrypted file…") {
                    self.dialogs.unlock = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Close tab  (Ctrl+W)").clicked() {
                    let index = self.active;
                    self.request_close_tab(index);
                    ui.close();
                }
                if ui.button("Quit  (Ctrl+Q)").clicked() {
                    self.request_quit();
                    ui.close();
                }
            });

            ui.menu_button("Edit", |ui| {
                let can_undo = self.active_tab().is_some_and(|tab| tab.doc.can_undo());
                let can_redo = self.active_tab().is_some_and(|tab| tab.doc.can_redo());
                if ui
                    .add_enabled(can_undo, egui::Button::new("Undo  (Ctrl+Z)"))
                    .on_disabled_hover_text("Nothing to undo")
                    .clicked()
                {
                    self.undo();
                    ui.close();
                }
                if ui
                    .add_enabled(can_redo, egui::Button::new("Redo  (Ctrl+Y)"))
                    .on_disabled_hover_text("Nothing to redo")
                    .clicked()
                {
                    self.redo();
                    ui.close();
                }
                ui.separator();
                if ui.button("Cut  (Ctrl+X)").clicked() {
                    self.cut();
                    ui.close();
                }
                if ui.button("Copy as hex  (Ctrl+C)").clicked() {
                    self.copy_hex();
                    ui.close();
                }
                if ui.button("Copy as text  (Ctrl+Shift+C)").clicked() {
                    self.copy_text();
                    ui.close();
                }
                if ui.button("Paste  (Ctrl+V)").clicked() {
                    self.paste(None);
                    ui.close();
                }
                if ui.button("Paste as hex  (Ctrl+Shift+V)").clicked() {
                    self.paste(Some(true));
                    ui.close();
                }
                if menu_item(ui, "Paste as text") {
                    self.paste(Some(false));
                    ui.close();
                }
                ui.separator();
                if ui.button("Delete selection  (Del)").clicked() {
                    self.delete();
                    ui.close();
                }
                if menu_item(ui, "Fill…") {
                    self.dialogs.fill = true;
                    ui.close();
                }
                if menu_item(ui, "Modify data…") {
                    self.dialogs.modify = true;
                    ui.close();
                }
                if menu_item(ui, "Select block…") {
                    self.dialogs.select_block = true;
                    ui.close();
                }
                if menu_item(ui, "Block panel…") {
                    self.dialogs.block = true;
                    ui.close();
                }
                ui.checkbox(&mut self.block_mode, "Block mode")
                    .on_hover_text("Ctrl+C copies the block, Ctrl+V replaces it");
                ui.menu_button("Copy block as", |ui| {
                    for (format, label) in [
                        (CopyFormat::Grep, "GREP hex"),
                        (CopyFormat::CSource, "C source"),
                        (CopyFormat::EditorDisplay, "Editor display"),
                    ] {
                        if ui.button(label).clicked() {
                            self.copy_block_as(format);
                            ui.close();
                        }
                    }
                });
                if menu_item(ui, "Copy block into new file") {
                    self.block_to_new_tab();
                    ui.close();
                }
                if ui.button("Select all  (Ctrl+A)").clicked() {
                    if let Some(tab) = self.active_tab_mut() {
                        tab.select_all();
                    }
                    ui.close();
                }
                if ui.button("Deselect  (Esc)").clicked() {
                    if let Some(tab) = self.active_tab_mut() {
                        tab.clear_selection();
                    }
                    ui.close();
                }
                ui.separator();
                let locked = self.active_tab().is_some_and(|tab| tab.write_locked);
                let disk_image = self
                    .active_tab()
                    .is_some_and(|tab| tab.disk_image_len.is_some());
                let mut read_only = self.active_tab().is_some_and(|tab| tab.doc.is_read_only());
                if ui
                    .add_enabled(
                        !locked,
                        egui::Checkbox::new(&mut read_only, "Read-only mode"),
                    )
                    .on_disabled_hover_text(if disk_image {
                        "Use Make disk image writable below"
                    } else {
                        "A raw device cannot be made writable"
                    })
                    .on_hover_text("Block writes; blocked attempts are recorded")
                    .changed()
                {
                    self.set_read_only_mode(read_only);
                    ui.close();
                }
                if disk_image
                    && locked
                    && ui
                        .button("Make disk image writable…")
                        .on_hover_text(
                            "Allow editing this regular disk-image file; saves require \
                             sector-aligned edits that keep its length",
                        )
                        .clicked()
                {
                    self.confirm_writable_disk_image();
                    ui.close();
                }
                let insert = self.active_tab().is_some_and(|tab| tab.insert_mode);
                let label = if insert {
                    "Leave insert mode  (Insert)"
                } else {
                    "Enter insert mode  (Insert)"
                };
                if ui.button(label).clicked() {
                    if let Some(tab) = self.active_tab_mut() {
                        tab.insert_mode = !tab.insert_mode;
                    }
                    ui.close();
                }
            });

            ui.menu_button("Search", |ui| {
                if ui.button("Find…  (Ctrl+F)").clicked() {
                    self.dialogs.find = true;
                    ui.close();
                }
                if ui.button("Find next  (F3)").clicked() {
                    self.find_next(Some(false));
                    ui.close();
                }
                if ui.button("Find previous  (F4)").clicked() {
                    self.find_next(Some(true));
                    ui.close();
                }
                if menu_item(ui, "Find all") {
                    self.find_all();
                    ui.close();
                }
                if menu_item(ui, "Search indexed…") {
                    self.dialogs.indexed_search = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Go to offset…  (Ctrl+G)").clicked() {
                    self.dialogs.goto = true;
                    ui.close();
                }
                if menu_item(ui, "Next bookmark") {
                    self.goto_bookmark(true);
                    ui.close();
                }
                if menu_item(ui, "Previous bookmark") {
                    self.goto_bookmark(false);
                    ui.close();
                }
                ui.separator();
                if ui.button("Jump back  (Alt+Left)").clicked() {
                    self.jump_history_move(false);
                    ui.close();
                }
                if ui.button("Jump forward  (Alt+Right)").clicked() {
                    self.jump_history_move(true);
                    ui.close();
                }
            });

            ui.menu_button("View", |ui| {
                ui.checkbox(&mut self.dialogs.inspector, "Data inspector")
                    .on_hover_text(shortcut_hint("Data inspector"));
                ui.checkbox(&mut self.dialogs.disassembly, "Disassembly panel")
                    .on_hover_text(shortcut_hint("Disassembly panel"));
                ui.checkbox(&mut self.settings.show_ascii, "ASCII column")
                    .on_hover_text(shortcut_hint("ASCII column"));
                ui.checkbox(&mut self.settings.uppercase, "Uppercase hex")
                    .on_hover_text(shortcut_hint("Uppercase hex"));
                ui.checkbox(
                    &mut self.settings.reverse_groups,
                    "Reverse byte groups (little-endian reading)",
                )
                .on_hover_text(shortcut_hint("Reverse byte groups (little-endian reading)"));
                ui.menu_button("Bytes per row", |ui| {
                    for choice in BYTES_PER_ROW_CHOICES {
                        if ui
                            .radio(self.settings.bytes_per_row == choice, choice.to_string())
                            .clicked()
                        {
                            self.settings.bytes_per_row = choice;
                            ui.close();
                        }
                    }
                });
                ui.menu_button("Byte grouping", |ui| {
                    for choice in GROUP_CHOICES {
                        if ui
                            .radio(self.settings.group_size == choice, choice.to_string())
                            .clicked()
                        {
                            self.settings.group_size = choice;
                            ui.close();
                        }
                    }
                });
                ui.menu_button("Theme", |ui| {
                    ui.radio_value(
                        &mut self.theme,
                        egui::ThemePreference::System,
                        "Follow operating system",
                    );
                    ui.radio_value(&mut self.theme, egui::ThemePreference::Dark, "Dark");
                    ui.radio_value(&mut self.theme, egui::ThemePreference::Light, "Light");
                });
                ui.menu_button("Character set", |ui| {
                    for choice in TextEncoding::ALL {
                        if ui
                            .radio(self.settings.charset == choice, choice.label())
                            .clicked()
                        {
                            self.settings.charset = choice;
                            ui.close();
                        }
                    }
                });
            });

            ui.menu_button("Tools", |ui| {
                if menu_item(ui, "Compute checksums…") {
                    self.dialogs.checksums = true;
                    self.checksum_results.clear();
                    self.tlsh_result = None;
                    ui.close();
                }
                if menu_item(ui, "Apply structure template…") {
                    self.dialogs.template = true;
                    ui.close();
                }
                if menu_item(ui, "Run WinHex script…") {
                    self.dialogs.winhex_script = true;
                    ui.close();
                }
                if menu_item(ui, "Compare files…") {
                    self.dialogs.compare = true;
                    ui.close();
                }
                if menu_item(ui, "Convert data…") {
                    self.dialogs.conversions = true;
                    ui.close();
                }
                if menu_item(ui, "Manage bookmarks…") {
                    self.dialogs.bookmarks = true;
                    ui.close();
                }
                if menu_item(ui, "Describe file") {
                    self.describe_document();
                    ui.close();
                }
                if menu_item(ui, "Analyze file…") {
                    self.dialogs.file_analysis = true;
                    self.refresh_file_analysis();
                    ui.close();
                }
                if menu_item(ui, "Run OCR…") {
                    self.dialogs.ocr = true;
                    ui.close();
                }
                if menu_item(ui, "Extract video frames…") {
                    self.dialogs.video_frames = true;
                    ui.close();
                }
                if menu_item(ui, "Open image…") {
                    self.dialogs.filesystem = true;
                    if self.fs_path.is_empty()
                        && let Some(path) = self.active_tab().and_then(|tab| tab.doc.path())
                    {
                        self.fs_path = path.display().to_string();
                    }
                    ui.close();
                }
                if menu_item(ui, "Show parser tree…") {
                    self.dialogs.parser_tree = true;
                    self.refresh_parser_tree();
                    ui.close();
                }
                if menu_item(ui, "Analyze image…") {
                    self.dialogs.analyze = true;
                    if self.analysis_path.is_empty()
                        && let Some(path) = self.active_tab().and_then(|tab| tab.doc.path())
                    {
                        self.analysis_path = path.display().to_string();
                    }
                    ui.close();
                }
                if menu_item(ui, "Convert image format…") {
                    self.dialogs.convert_image = true;
                    ui.close();
                }
                if menu_item(ui, "Open forensics…") {
                    self.dialogs.forensics = true;
                    if self.forensics_source.is_empty()
                        && let Some(path) = self.active_tab().and_then(|tab| tab.doc.path())
                    {
                        self.forensics_source = path.display().to_string();
                    }
                    ui.close();
                }
                if menu_item(ui, "Recover deleted files…") {
                    self.dialogs.recovery = true;
                    ui.close();
                }
                if menu_item(ui, "Analyze memory dump…") {
                    self.dialogs.memory = true;
                    ui.close();
                }
                if menu_item(ui, "Run ingest…") {
                    self.dialogs.ingest = true;
                    ui.close();
                }
                if menu_item(ui, "Open log file…") {
                    self.dialogs.log_viewer = true;
                    ui.close();
                }
                if menu_item(ui, "Volume journals…") {
                    self.open_volume_journals();
                    ui.close();
                }
                if menu_item(ui, "Byte histogram…") {
                    self.dialogs.histogram = true;
                    self.refresh_histogram();
                    ui.close();
                }
                if menu_item(ui, "Data processor…") {
                    self.dialogs.processor = true;
                    ui.close();
                }
                if menu_item(ui, "SQLite Explorer (read-only)…") {
                    self.dialogs.sqlite_explorer = true;
                    if self.sqlite_path.is_empty()
                        && let Some(path) = self.active_tab().and_then(|tab| tab.doc.path())
                    {
                        self.sqlite_path = path.display().to_string();
                    }
                    ui.close();
                }
            });

            ui.menu_button("Case", |ui| {
                if menu_item(ui, "Open case & timeline…") {
                    self.dialogs.case = true;
                    ui.close();
                }
                if menu_item(ui, "Run case workflow…") {
                    self.dialogs.workflow = true;
                    ui.close();
                }
                if menu_item(ui, "Export case report…") {
                    self.dialogs.case_report = true;
                    ui.close();
                }
                if menu_item(ui, "Browse gallery…") {
                    self.dialogs.gallery = true;
                    self.collect_gallery();
                    ui.close();
                }
                if menu_item(ui, "Export portable case…") {
                    self.dialogs.portable = true;
                    ui.close();
                }
                ui.separator();
                ui.checkbox(&mut self.dialogs.case_tree, "Case tree panel")
                    .on_hover_text(shortcut_hint("Case tree panel"));
            });

            ui.menu_button("Help", |ui| {
                if menu_item(ui, "Getting started") {
                    self.dialogs.getting_started = true;
                    ui.close();
                }
                if menu_item(ui, "User manual") {
                    self.dialogs.manual = true;
                    ui.close();
                }
                if menu_item(ui, "Keyboard shortcuts") {
                    self.dialogs.shortcuts = true;
                    ui.close();
                }
                if menu_item(ui, "About HexCraft") {
                    self.dialogs.about = true;
                    ui.close();
                }
            });
        });
    }

    fn goto_bookmark(&mut self, forward: bool) {
        let target = self.active_tab().and_then(|tab| {
            if forward {
                tab.bookmarks
                    .next_at_or_after(tab.cursor + 1)
                    .or_else(|| tab.bookmarks.iter().next().map(|(offset, _)| offset))
            } else {
                tab.bookmarks
                    .prev_before(tab.cursor)
                    .or_else(|| tab.bookmarks.iter().next_back().map(|(offset, _)| offset))
            }
        });
        match target {
            Some(offset) => self.jump_to(offset),
            None => self.set_status("No bookmarks"),
        }
    }

    fn toolbar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            toolbar_group(ui, |ui| {
                if ui
                    .button("Open")
                    .on_hover_text(shortcut_hint("Open"))
                    .clicked()
                {
                    self.open_file_dialog();
                }
                if ui
                    .button("Save")
                    .on_hover_text(shortcut_hint("Save"))
                    .clicked()
                {
                    let index = self.active;
                    self.save_tab(index);
                }
            });
            toolbar_group(ui, |ui| {
                let can_undo = self.active_tab().is_some_and(|tab| tab.doc.can_undo());
                let can_redo = self.active_tab().is_some_and(|tab| tab.doc.can_redo());
                if ui
                    .add_enabled(can_undo, egui::Button::new("Undo"))
                    .on_hover_text(shortcut_hint("Undo"))
                    .on_disabled_hover_text("Nothing to undo")
                    .clicked()
                {
                    self.undo();
                }
                if ui
                    .add_enabled(can_redo, egui::Button::new("Redo"))
                    .on_hover_text(shortcut_hint("Redo"))
                    .on_disabled_hover_text("Nothing to redo")
                    .clicked()
                {
                    self.redo();
                }
            });
            toolbar_group(ui, |ui| {
                if ui
                    .button("Cut")
                    .on_hover_text(shortcut_hint("Cut"))
                    .clicked()
                {
                    self.cut();
                }
                if ui
                    .button("Copy")
                    .on_hover_text(shortcut_hint("Copy"))
                    .clicked()
                {
                    self.copy_hex();
                }
                if ui
                    .button("Paste")
                    .on_hover_text(shortcut_hint("Paste"))
                    .clicked()
                {
                    self.paste(None);
                }
            });
            toolbar_group(ui, |ui| {
                if ui
                    .button("Find")
                    .on_hover_text(shortcut_hint("Find"))
                    .clicked()
                {
                    self.dialogs.find = true;
                }
                if ui
                    .button("Go to")
                    .on_hover_text(shortcut_hint("Go to"))
                    .clicked()
                {
                    self.dialogs.goto = true;
                }
            });
            toolbar_group(ui, |ui| {
                let insert = self.active_tab().is_some_and(|tab| tab.insert_mode);
                if ui
                    .selectable_label(insert, "INS")
                    .on_hover_text(shortcut_hint("INS"))
                    .clicked()
                    && let Some(tab) = self.active_tab_mut()
                {
                    tab.insert_mode = !tab.insert_mode;
                }
                if ui
                    .selectable_label(self.dialogs.inspector, "Inspector")
                    .on_hover_text(shortcut_hint("Inspector"))
                    .clicked()
                {
                    self.dialogs.inspector = !self.dialogs.inspector;
                }
                if ui
                    .selectable_label(self.dialogs.case_tree, "Case tree")
                    .on_hover_text(shortcut_hint("Case tree"))
                    .clicked()
                {
                    self.dialogs.case_tree = !self.dialogs.case_tree;
                }
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(path) = self.active_tab().and_then(|tab| tab.doc.path()) {
                    ui.label(path.display().to_string());
                }
            });
        });
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let strip = egui::Frame::new()
            .fill(ui.visuals().widgets.inactive.weak_bg_fill)
            .inner_margin(egui::Margin {
                left: 4,
                right: 4,
                top: 3,
                bottom: 0,
            });
        strip.show(ui, |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("tab_bar")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        let mut close = None;
                        for (index, tab) in self.tabs.iter().enumerate() {
                            let active = index == self.active;
                            let (shown, closed) = document_tab(ui, index, &tab.title(), active);
                            if shown {
                                self.active = index;
                            }
                            if closed {
                                close = Some(index);
                            }
                        }
                        if let Some(index) = close {
                            self.request_close_tab(index);
                        }
                        let new = egui::Button::new("+").frame_when_inactive(false);
                        if ui.add(new).on_hover_text("New file").clicked() {
                            self.dialogs.new_file = true;
                        }
                    });
                });
        });
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(tab) = self.active_tab() {
                ui.label(tab.doc.file_name());
                let head = content(&tab.doc, 0..4096, 4096).unwrap_or_default();
                if let Some(signature) = signature_db().identify(&head) {
                    ui.separator();
                    ui.label(signature.name.as_str());
                }
                ui.separator();
                ui.label(format!("{} bytes", tab.doc.len()))
                    .on_hover_text(format_bytes(tab.doc.len() as u64));
                ui.separator();
                ui.monospace(format!("Offset {}", hex_offset(tab.cursor)));
                if tab.has_selection() && !tab.doc.is_empty() {
                    let (start, end) = tab.selection().range();
                    ui.separator();
                    ui.monospace(format!(
                        "Sel {}..{} ({} bytes)",
                        hex_offset(start),
                        hex_offset(end),
                        end - start + 1
                    ));
                }
                if let Some((logical, physical)) = tab.sector_sizes {
                    ui.separator();
                    ui.monospace(sector_label(logical, physical))
                        .on_hover_text("Logical / physical sector size of the device");
                }
                if let Some(byte) = tab.doc.get(tab.cursor) {
                    ui.separator();
                    ui.monospace(format!(
                        "0x{byte:02X} {} {:?}",
                        byte,
                        self.settings.charset.display_byte(byte)
                    ));
                }
                ui.separator();
                ui.monospace(self.settings.charset.label())
                    .on_hover_text("Text encoding of the ASCII column");
                ui.separator();
                ui.monospace(if tab.insert_mode { "INS" } else { "OVR" });
                let colors = ui_colors(ui.visuals());
                if tab.doc.is_read_only() {
                    ui.separator();
                    let attempts = tab.doc.write_attempts().len();
                    ui.colored_label(colors.warning, "read-only")
                        .on_hover_text(if attempts > 0 {
                            format!(
                                "The source cannot be written; {attempts} blocked write \
                                 attempt(s) recorded"
                            )
                        } else {
                            "The source cannot be written".to_string()
                        });
                }
                if tab.doc.is_dirty() {
                    ui.separator();
                    ui.colored_label(colors.warning, "modified");
                }
            } else {
                ui.label("No document open");
                ui.separator();
                ui.label("File → New… (Ctrl+N) or Open… (Ctrl+O)");
            }
            if let Some(label) = self.busy_label() {
                ui.separator();
                ui.spinner();
                ui.label(label);
            }
            if self.task_running() {
                ui.separator();
                let fraction = self.task_progress_fraction();
                ui.add(
                    egui::ProgressBar::new(fraction.unwrap_or(0.0))
                        .desired_width(120.0)
                        .animate(fraction.is_none() || fraction.is_some_and(|value| value < 1.0))
                        .show_percentage(),
                );
                if self.task_cancellable() {
                    let cancel = ui
                        .button("Cancel")
                        .on_hover_text("Stop the running operation; what it wrote so far is kept");
                    if cancel.clicked() {
                        self.cancel_task();
                    }
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(&self.status);
            });
        });
    }

    fn inspector_panel(&mut self, ui: &mut egui::Ui) {
        ui.heading("Data Inspector");
        ui.separator();
        let Some(tab) = self.active_tab() else {
            return;
        };
        let start = tab.cursor.min(tab.doc.len());
        let end = (start + 16).min(tab.doc.len());
        let bytes = content(&tab.doc, start..end, 16).unwrap_or_default();
        ui.label(format!("At 0x{start:X} ({} bytes)", bytes.len()));
        egui::ScrollArea::vertical()
            .id_salt("inspector_scroll")
            .show(ui, |ui| {
                for row in crate::inspector::inspect(&bytes) {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(row.label);
                        ui.monospace(row.value);
                    });
                }
            });
        let attempts = tab.doc.write_attempts();
        if !attempts.is_empty() {
            ui.separator();
            ui.strong(format!("Blocked writes ({})", attempts.len()));
            egui::ScrollArea::vertical()
                .id_salt("write_attempts")
                .max_height(120.0)
                .show(ui, |ui| {
                    for attempt in attempts.iter().rev().take(50) {
                        ui.monospace(write_attempt_line(attempt));
                    }
                });
        }
    }
}

impl HexCraftApp {
    /// Draw the whole application into `ui`. Kept separate from the
    /// [`eframe::App`] impl so tests can drive it headlessly.
    pub fn draw(&mut self, ui: &mut egui::Ui) {
        self.store_bookmarks();
        if self.poll_task() {
            // Nothing else may wake the window before the task is done.
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        if let Some(error) = self.active_tab_mut().and_then(|tab| tab.doc.take_error()) {
            self.set_status(error.to_string());
        }
        let ctx = ui.ctx().clone();
        let light = light_visuals();
        if ctx.style_of(egui::Theme::Light).visuals != light {
            ctx.set_visuals_of(egui::Theme::Light, light);
        }
        ctx.set_theme(match (self.theme, self.system_theme) {
            (egui::ThemePreference::System, Some(desktop)) => desktop.into(),
            (chosen, _) => chosen,
        });
        // `ui` took its style before the two calls above.
        ui.set_style(ctx.global_style());

        // Ask before the window closes with unsaved documents.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allowed_close {
            self.save_exit_state_once();
            if self.tabs.iter().any(|tab| tab.doc.is_dirty()) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.pending_quit = true;
            }
        }
        if self.allowed_close {
            self.save_exit_state_once();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Files dropped on the window open in new tabs.
        let dropped: Vec<std::path::PathBuf> = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .map(|file| file.path().to_path_buf())
                .collect()
        });
        for path in dropped {
            self.open_path(path);
        }

        self.handle_input(ui);
        self.menu_bar(ui);
        self.toolbar(ui);
        self.tab_bar(ui);

        egui::Panel::bottom("status_bar").show(ui, |ui| self.status_bar(ui));

        if self.dialogs.disassembly {
            egui::Panel::bottom("disassembly_panel")
                .resizable(true)
                .default_size(180.0)
                .show(ui, |ui| self.disassembly_panel(ui));
        }

        if self.dialogs.inspector {
            egui::Panel::right("inspector_panel")
                .resizable(true)
                .default_size(280.0)
                .show(ui, |ui| self.inspector_panel(ui));
        }

        if self.dialogs.case_tree {
            egui::Panel::left("case_tree_panel")
                .resizable(true)
                .default_size(300.0)
                .show(ui, |ui| self.case_tree_panel(ui));
        }

        if self.tabs.is_empty() {
            ui.centered_and_justified(|ui| ui.label("No document open"));
        } else {
            let response = ui
                .scope(|ui| {
                    crate::hex_view::draw(ui, &mut self.tabs[self.active], &self.settings);
                })
                .response;
            let state = crate::hex_view::ContextState {
                has_selection: self.tabs[self.active].has_selection(),
                block: self.block_mode && self.block_selection().is_ok(),
                read_only: self.tabs[self.active].doc.is_read_only(),
            };
            let mut chosen = None;
            response.context_menu(|ui| {
                chosen = crate::hex_view::context_menu(ui, state);
            });
            if let Some(action) = chosen {
                self.run_context_action(action);
            }
        }

        self.dialogs(&ctx);
    }
}

impl HexCraftApp {
    /// One frame of the real window: [`Self::draw`], reading the desktop's theme
    /// again when the window regains focus or "follow the system" is chosen.
    /// The reader is a parameter so that tests start no process.
    pub fn draw_window(
        &mut self,
        ui: &mut egui::Ui,
        mut read_system_theme: impl FnMut() -> Option<egui::Theme>,
    ) {
        let followed = self.theme == egui::ThemePreference::System;
        if followed && ui.input(|i| i.events.contains(&egui::Event::WindowFocused(true))) {
            self.system_theme = read_system_theme();
        }
        self.draw(ui);
        if !followed && self.theme == egui::ThemePreference::System {
            self.system_theme = read_system_theme();
            ui.ctx().request_repaint();
        }
    }
}

impl eframe::App for HexCraftApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw_window(ui, crate::desktop::system_theme);
    }

    /// The menu bar, toolbar, tabs and hex view have no panel behind them, so
    /// this is their background. eframe's default is near-black in every theme.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }
}

/// Parse an offset: `0x` hex, plain decimal, other hex, or `+N`/`-N` relative
/// to `base`.
pub fn parse_offset(input: &str, base: usize) -> Option<usize> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    if let Some(rest) = input.strip_prefix('+') {
        return parse_number(rest).map(|n| base.saturating_add(n));
    }
    if let Some(rest) = input.strip_prefix('-') {
        return parse_number(rest).map(|n| base.saturating_sub(n));
    }
    parse_number(input)
}

fn parse_number(input: &str) -> Option<usize> {
    let input = input.trim();
    if let Some(hex) = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        usize::from_str_radix(hex, 16).ok()
    } else if !input.is_empty() && input.chars().all(|c| c.is_ascii_digit()) {
        input.parse().ok()
    } else {
        usize::from_str_radix(input, 16).ok()
    }
}

/// Whether clipboard text should be pasted as hex bytes: only hex digits and
/// separators, and an even number of digits.
pub fn looks_like_hex(text: &str) -> bool {
    let mut digits = 0;
    for c in text.chars() {
        if c.is_ascii_hexdigit() {
            digits += 1;
        } else if !matches!(
            c,
            ' ' | '\t' | '\r' | '\n' | ',' | ';' | '-' | ':' | '_' | 'x' | 'X'
        ) {
            return false;
        }
    }
    digits > 0 && digits % 2 == 0
}

/// Reports how much of a document a background reader consumed and stops it
/// when the task is canceled.
struct TaskReader<R> {
    inner: R,
    read: usize,
    total: usize,
    progress: TaskProgress,
    cancel: crate::forensics::CancelToken,
}

impl<R: std::io::Read> std::io::Read for TaskReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "the operation was cancelled",
            ));
        }
        let count = self.inner.read(buffer)?;
        self.read = self.read.saturating_add(count);
        if self.total > 0 {
            self.progress
                .set_fraction(self.read as f32 / self.total as f32);
        }
        Ok(count)
    }
}

/// A clone progress callback that records the copied fraction in `progress`.
fn clone_progress_callback(progress: TaskProgress) -> crate::forensics::CloneProgressFn {
    crate::forensics::CloneProgressFn::new(move |update: &crate::forensics::CloneProgress| {
        if let Some(total) = update.total.filter(|&total| total > 0) {
            progress.set_fraction(update.copied as f32 / total as f32);
        }
        true
    })
}

/// Write the carved files below `directory`, checking `control` between files
/// and reporting progress after each one.
fn extract_carved_files(
    data: &[u8],
    carved: &[crate::forensics::CarvedFile],
    directory: &std::path::Path,
    control: Option<&TaskControl>,
) -> std::io::Result<Vec<PathBuf>> {
    std::fs::create_dir_all(directory)?;
    let total = carved.len().max(1);
    let mut written = Vec::with_capacity(carved.len());
    for (index, file) in carved.iter().enumerate() {
        if control.is_some_and(TaskControl::is_cancelled) {
            break;
        }
        written.extend(crate::forensics::extract_to_dir(
            data,
            std::slice::from_ref(file),
            directory,
        )?);
        if let Some(control) = control {
            control.set_fraction((index + 1) as f32 / total as f32);
        }
    }
    Ok(written)
}

/// Write the listed recovery rows into `directory`, checking `control` between
/// files and reporting progress after each one.
fn recover_rows_to_directory(
    cache: &[u8],
    volumes: &[crate::volume::VolumeRange],
    rows: &[RecoveryRow],
    directory: &std::path::Path,
    sector: usize,
    source: Option<&std::path::Path>,
    control: Option<&TaskControl>,
) -> (usize, usize) {
    let total = rows.len().clamp(1, MAX_RECOVERY_WRITES);
    let mut written = 0usize;
    let mut failed = 0usize;
    for (step, row) in rows.iter().take(MAX_RECOVERY_WRITES).enumerate() {
        if control.is_some_and(TaskControl::is_cancelled) {
            break;
        }
        let slice = if let Some(range) = volumes.get(row.volume_index) {
            &cache[range.start..range.start + range.length]
        } else {
            cache
        };
        let data = match row.source {
            "NTFS" => crate::ntfs::Ntfs::parse(slice).ok().and_then(|ntfs| {
                ntfs.deleted_entries()
                    .get(row.index)
                    .and_then(|entry| ntfs.recover_data(entry))
            }),
            _ => crate::filesystem::Filesystem::recover(slice, sector)
                .ok()
                .and_then(|filesystem| {
                    let entries = filesystem.entries();
                    entries
                        .get(row.index)
                        .and_then(|entry| filesystem.read_file(entry))
                }),
        };
        let Some(data) = data else {
            failed += 1;
            continue;
        };
        let target = unique_path(directory, &safe_file_name(&row.path));
        if let Some(source) = source
            && crate::fileio::same_file(source, &target)
        {
            failed += 1;
            continue;
        }
        match std::fs::write(&target, &data) {
            Ok(()) => written += 1,
            Err(_) => failed += 1,
        }
        if let Some(control) = control {
            control.set_fraction((step + 1) as f32 / total as f32);
        }
    }
    (written, failed)
}

/// Recover the listed filesystem entries below `directory`, checking
/// `control` between files and reporting progress after each one.
pub(crate) fn extract_fs_entry_files(
    disk: &[u8],
    sources: &[(crate::volume::VolumeRange, usize)],
    indexes: &[usize],
    directory: &std::path::Path,
    sector: usize,
    control: Option<&TaskControl>,
) -> (usize, usize) {
    use crate::volume::Extracted;
    let total = indexes.len().max(1);
    let mut written = 0usize;
    let mut failed = 0usize;
    // Entries of one volume are listed together: open each volume once.
    let mut open: Option<(crate::volume::VolumeRange, crate::volume::Volume)> = None;
    for (step, &index) in indexes.iter().enumerate() {
        if control.is_some_and(TaskControl::is_cancelled) {
            break;
        }
        let Some((part, item)) = sources.get(index) else {
            continue;
        };
        if open.as_ref().is_none_or(|(range, _)| range != part) {
            open = disk
                .get(part.start..part.start + part.length)
                .and_then(|bytes| crate::volume::Volume::open(bytes, sector))
                .map(|volume| (part.clone(), volume));
        }
        let Some((_, volume)) = &open else {
            failed += 1;
            continue;
        };
        let target = match part.partition {
            Some(slot) => directory.join(format!("partition{slot}")),
            None => directory.to_path_buf(),
        };
        match volume.extract(*item, &target) {
            Ok(Extracted::File(_)) => written += 1,
            Ok(Extracted::Directory | Extracted::Skipped) => {}
            Ok(Extracted::Unreadable) | Err(_) => failed += 1,
        }
        if let Some(control) = control {
            control.set_fraction((step + 1) as f32 / total as f32);
        }
    }
    (written, failed)
}

/// Feeds what is read through it to a TLSH hasher.
struct TlshReader<R> {
    inner: R,
    hasher: TlshHasher,
}

impl<R: std::io::Read> std::io::Read for TlshReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.hasher.update(&buffer[..read]);
        Ok(read)
    }
}

/// The content of an ordinary file of at most `limit` bytes.
fn read_small_file(path: &std::path::Path, limit: u64) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_file() || is_pseudo_path(path) {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if limit > 0 && metadata.len() > limit {
        return Err(format!(
            "{} is larger than the whole-file limit of {limit} bytes \
             (`whole_file_limit` in the preferences)",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|error| error.to_string())
}

/// Paths whose files can have side effects or endless content: treat them as
/// read-only and read them with a size limit.
pub fn is_pseudo_path(path: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::path::Component;
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return false;
        }
        matches!(
            components.next().and_then(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            }),
            Some("proc" | "sys" | "dev")
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn is_device(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_block_device() || metadata.file_type().is_char_device()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

fn is_block_device(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_block_device()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

/// Whether a session path may be reopened: it must still exist as a regular
/// file. Devices and `/proc` or `/sys` files are never reopened automatically.
pub fn restorable_path(path: &std::path::Path) -> bool {
    !is_pseudo_path(path) && std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// The files of `session` that `exists` accepts, in tab order. Restoring
/// drops a path that is gone instead of reopening it; [`restorable_path`]
/// also refuses devices and pseudo files.
pub fn restorable_files(
    session: &Session,
    mut exists: impl FnMut(&std::path::Path) -> bool,
) -> Vec<SessionFile> {
    session
        .open_files
        .iter()
        .filter(|file| exists(&file.path))
        .cloned()
        .collect()
}

/// Whether startup restores the last session: only when the command line
/// named no file, which opens instead.
pub fn restores_session(args: &[std::ffi::OsString]) -> bool {
    args.is_empty()
}

/// The size of an open file or device: its metadata length, or the end offset
/// for block devices, which report zero in metadata. Seeks back to the start
/// when it has to probe; `None` for an unbounded or empty source.
pub fn file_size(file: &mut std::fs::File) -> Option<u64> {
    use std::io::{Seek, SeekFrom};
    if let Ok(metadata) = file.metadata()
        && metadata.len() > 0
    {
        return Some(metadata.len());
    }
    let size = file.seek(SeekFrom::End(0)).ok()?;
    file.seek(SeekFrom::Start(0)).ok()?;
    (size > 0).then_some(size)
}

/// The logical and physical sector sizes of a block device, read from sysfs.
/// Partitions report their disk's queue settings; `None` when the path is not
/// a block device or sysfs does not describe it.
pub fn device_sector_sizes(path: &std::path::Path) -> Option<(u32, u32)> {
    let name = path.file_name()?.to_str()?;
    let class = std::path::Path::new("/sys/class/block");
    let mut queue = class.join(name).join("queue");
    if !queue.is_dir() {
        // A partition has no queue of its own: its disk is the parent of the
        // resolved sysfs path.
        let resolved = std::fs::canonicalize(class.join(name)).ok()?;
        let disk = resolved.parent()?.file_name()?.to_str()?;
        queue = class.join(disk).join("queue");
    }
    let logical = read_u32(&queue.join("logical_block_size"))?;
    let physical = read_u32(&queue.join("physical_block_size")).unwrap_or(logical);
    Some((logical, physical))
}

fn read_u32(path: &std::path::Path) -> Option<u32> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Indices within one display group, in the order they are shown. Reversing
/// makes a little-endian code unit (e.g. UTF-16 LE) read in logical order.
pub fn group_indices(group_len: usize, reversed: bool) -> Vec<usize> {
    if reversed {
        (0..group_len).rev().collect()
    } else {
        (0..group_len).collect()
    }
}

/// A byte count as a short human-readable size: `512 B`, `64 MiB`, `1.5 GiB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value.fract() == 0.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// The label of a device read limit; zero is the whole device.
pub fn device_limit_label(limit: u64) -> String {
    if limit == 0 {
        "Unlimited (whole device)".to_string()
    } else {
        format_bytes(limit)
    }
}

/// The label of a whole-file read limit; zero is unlimited.
pub fn whole_file_limit_label(limit: usize) -> String {
    if limit == 0 {
        "Unlimited".to_string()
    } else {
        format_bytes(limit as u64)
    }
}

/// Bytes to read from a source of `size` bytes under the user's `limit`.
///
/// Zero means the whole device, clamped to its size. A source whose size is
/// unknown cannot be read to the end safely (it may be endless), so the
/// unlimited setting falls back to [`MAX_DEVICE_BYTES`] there.
pub fn effective_device_limit(limit: u64, size: Option<u64>) -> u64 {
    match (limit, size) {
        (0, Some(size)) => size,
        (0, None) => MAX_DEVICE_BYTES,
        (limit, Some(size)) => limit.min(size),
        (limit, None) => limit,
    }
}

/// A hex offset label: no fixed width, so every 64-bit offset prints in full.
pub fn hex_offset(offset: usize) -> String {
    format!("0x{offset:X}")
}

/// The status-bar label for a device's sector sizes, e.g. `sector 512 B` or
/// `sector 512 B / 4 KiB physical`.
pub fn sector_label(logical: u32, physical: u32) -> String {
    if logical == physical {
        format!("sector {}", format_bytes(u64::from(logical)))
    } else {
        format!(
            "sector {} / {} physical",
            format_bytes(u64::from(logical)),
            format_bytes(u64::from(physical))
        )
    }
}

/// The built-in file-signature database, parsed once.
fn signature_db() -> &'static crate::signatures::SignatureDb {
    static DB: std::sync::OnceLock<crate::signatures::SignatureDb> = std::sync::OnceLock::new();
    DB.get_or_init(crate::signatures::SignatureDb::builtin)
}

// ---------------------------------------------------------------------------
// Case files, event extraction and timestamps
// ---------------------------------------------------------------------------

/// Header of the line-based case file written by [`case_to_text`].
pub const CASE_FILE_HEADER: &str = "hexcraft-case 1";

/// Evidence kinds in the order the case file numbers them.
const EVIDENCE_KINDS: [EvidenceKind; 3] = [
    EvidenceKind::File,
    EvidenceKind::Image,
    EvidenceKind::Device,
];

/// Event kinds offered for a manual event and numbered in the case file.
pub const CASE_EVENT_KINDS: [CaseEventKind; 5] = [
    CaseEventKind::Created,
    CaseEventKind::Modified,
    CaseEventKind::Accessed,
    CaseEventKind::Changed,
    CaseEventKind::Other,
];

/// Seconds since the Unix epoch, or 0 if the clock is set before it.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse a timeline time: empty or `now` is the current time, digits are Unix
/// seconds, and `YYYY-MM-DD[ HH:MM[:SS]]` (or a `T` separator) is a UTC date.
/// With `end_of_day`, a bare date covers the whole day.
pub fn parse_timestamp_input(text: &str, end_of_day: bool) -> Option<i64> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("now") {
        return Some(unix_now());
    }
    if let Ok(seconds) = text.parse::<i64>() {
        return Some(seconds);
    }
    let (date, time) = match text.split_once([' ', 'T']) {
        Some((date, time)) => (date, time.trim()),
        None => (text, ""),
    };
    let mut date_parts = date.split('-');
    let year = date_parts.next()?.parse::<i64>().ok()?;
    let month = date_parts.next()?.parse::<u32>().ok()?;
    let day = date_parts.next()?.parse::<u32>().ok()?;
    if date_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let mut seconds_of_day = if end_of_day { 86_399 } else { 0 };
    if !time.is_empty() {
        let mut time_parts = time.split(':');
        let hour = time_parts.next()?.parse::<i64>().ok()?;
        let minute = time_parts.next().unwrap_or("0").parse::<i64>().ok()?;
        let second = time_parts.next().unwrap_or("0").parse::<i64>().ok()?;
        if hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        seconds_of_day = hour * 3600 + minute * 60 + second;
    }
    days_from_civil(year, month, day)
        .checked_mul(86_400)?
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

/// Escape one field of the tab-separated case file.
fn case_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn case_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            // Unknown escapes keep both characters, so nothing is lost.
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn case_field(fields: &[&str], at: usize, number: usize, what: &str) -> Result<String, String> {
    fields
        .get(at)
        .map(|value| case_unescape(value))
        .ok_or_else(|| format!("line {number}: {what}: missing field {}", at + 1))
}

fn case_number<T: std::str::FromStr>(
    fields: &[&str],
    at: usize,
    number: usize,
    what: &str,
) -> Result<T, String> {
    let text = fields
        .get(at)
        .ok_or_else(|| format!("line {number}: {what}: missing field {}", at + 1))?;
    text.parse::<T>()
        .map_err(|_| format!("line {number}: {what}: not a number: {text:?}"))
}

/// The case as a tab-separated text file: metadata lines, then one line per
/// evidence item, tag, hash and event.
pub fn case_to_text(case: &Case) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "{CASE_FILE_HEADER}");
    let _ = writeln!(out, "name\t{}", case_escape(&case.name));
    let _ = writeln!(out, "examiner\t{}", case_escape(&case.examiner));
    let _ = writeln!(out, "notes\t{}", case_escape(&case.notes));
    let _ = writeln!(out, "created\t{}", case.created);
    for evidence in case.evidence.values() {
        let kind = EVIDENCE_KINDS
            .iter()
            .position(|kind| *kind == evidence.kind)
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "evidence\t{}\t{}\t{}\t{}\t{}\t{kind}\t{}\t{}",
            case_escape(&evidence.id),
            case_escape(&evidence.name),
            case_escape(&evidence.source.to_string_lossy()),
            evidence.size,
            evidence.acquired,
            if evidence.read_only { 1 } else { 0 },
            case_escape(&evidence.notes)
        );
        for tag in &evidence.tags {
            let _ = writeln!(
                out,
                "tag\t{}\t{}",
                case_escape(&evidence.id),
                case_escape(tag)
            );
        }
        for (algorithm, digest) in &evidence.hashes {
            let index = checksums::Algorithm::ALL
                .iter()
                .position(|candidate| candidate == algorithm)
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "hash\t{}\t{index}\t{}",
                case_escape(&evidence.id),
                case_escape(digest)
            );
        }
    }
    for event in &case.events {
        let kind = CASE_EVENT_KINDS
            .iter()
            .position(|kind| *kind == event.kind)
            .unwrap_or(4);
        let _ = writeln!(
            out,
            "event\t{}\t{}\t{kind}\t{}\t{}",
            event.timestamp,
            case_escape(&event.source),
            case_escape(&event.subject),
            case_escape(&event.detail)
        );
    }
    out
}

/// Read a case file written by [`case_to_text`]. Unknown records are skipped;
/// a malformed record is an error naming its line.
pub fn case_from_text(text: &str) -> Result<Case, String> {
    let mut lines = text.lines().enumerate();
    let (_, first) = lines.next().ok_or("empty case file")?;
    if first.trim() != CASE_FILE_HEADER {
        return Err(format!("not a HexCraft case file (header {first:?})"));
    }
    let mut case = Case::default();
    for (index, line) in lines {
        let number = index + 1;
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "name" => case.name = case_field(&fields, 1, number, "name")?,
            "examiner" => case.examiner = case_field(&fields, 1, number, "examiner")?,
            "notes" => case.notes = case_field(&fields, 1, number, "notes")?,
            "created" => case.created = case_number(&fields, 1, number, "created")?,
            "evidence" => {
                let id = case_field(&fields, 1, number, "evidence id")?;
                let name = case_field(&fields, 2, number, "evidence name")?;
                let source = case_field(&fields, 3, number, "evidence source")?;
                let size: u64 = case_number(&fields, 4, number, "evidence size")?;
                let acquired: i64 = case_number(&fields, 5, number, "evidence acquired")?;
                let kind: usize = case_number(&fields, 6, number, "evidence kind")?;
                let read_only: u8 = case_number(&fields, 7, number, "evidence read-only")?;
                let notes = case_field(&fields, 8, number, "evidence notes")?;
                case.add_evidence(Evidence {
                    id,
                    name,
                    source: PathBuf::from(source),
                    size,
                    acquired,
                    hashes: Vec::new(),
                    kind: EVIDENCE_KINDS
                        .get(kind)
                        .copied()
                        .unwrap_or(EvidenceKind::File),
                    read_only: read_only != 0,
                    tags: BTreeSet::new(),
                    notes,
                });
            }
            "tag" => {
                let id = case_field(&fields, 1, number, "tag evidence id")?;
                let tag = case_field(&fields, 2, number, "tag")?;
                if let Some(evidence) = case.evidence.get_mut(&id) {
                    evidence.tags.insert(tag);
                }
            }
            "hash" => {
                let id = case_field(&fields, 1, number, "hash evidence id")?;
                let algorithm: usize = case_number(&fields, 2, number, "hash algorithm")?;
                let digest = case_field(&fields, 3, number, "hash digest")?;
                if let Some(algorithm) = checksums::Algorithm::ALL.get(algorithm)
                    && let Some(evidence) = case.evidence.get_mut(&id)
                {
                    evidence.hashes.push((*algorithm, digest));
                }
            }
            "event" => {
                let timestamp: i64 = case_number(&fields, 1, number, "event timestamp")?;
                let source = case_field(&fields, 2, number, "event source")?;
                let kind: usize = case_number(&fields, 3, number, "event kind")?;
                let subject = case_field(&fields, 4, number, "event subject")?;
                let detail = case_field(&fields, 5, number, "event detail")?;
                case.add_event(TimelineEvent::new(
                    timestamp,
                    source,
                    CASE_EVENT_KINDS
                        .get(kind)
                        .copied()
                        .unwrap_or(CaseEventKind::Other),
                    subject,
                    detail,
                ));
            }
            _ => {}
        }
    }
    Ok(case)
}

fn next_evidence_id(case: &Case) -> String {
    let mut number = 1;
    loop {
        let id = format!("E-{number}");
        if !case.evidence.contains_key(&id) {
            return id;
        }
        number += 1;
    }
}

fn case_kind(kind: EventKind) -> CaseEventKind {
    match kind {
        EventKind::Created => CaseEventKind::Created,
        EventKind::Modified => CaseEventKind::Modified,
        EventKind::Accessed => CaseEventKind::Accessed,
        _ => CaseEventKind::Other,
    }
}

fn event_kind_to_timeline(kind: CaseEventKind) -> EventKind {
    match kind {
        CaseEventKind::Created => EventKind::Created,
        CaseEventKind::Modified => EventKind::Modified,
        CaseEventKind::Accessed => EventKind::Accessed,
        CaseEventKind::Changed | CaseEventKind::Other => EventKind::Other,
    }
}

/// Map a case event's free-text source to the timeline source enum for export.
fn event_source_from_label(label: &str) -> EventSource {
    let lower = label.to_ascii_lowercase();
    let known: [(EventSource, &[&str]); 10] = [
        (EventSource::Filesystem, &["filesystem"]),
        (EventSource::Registry, &["registry"]),
        (EventSource::Evtx, &["event log", "evtx"]),
        (EventSource::Prefetch, &["prefetch"]),
        (EventSource::Lnk, &["shell link", "lnk"]),
        (EventSource::Usn, &["usn"]),
        (EventSource::Recycle, &["recycle"]),
        (EventSource::Browser, &["browser"]),
        (EventSource::Thumbcache, &["thumbcache"]),
        (EventSource::Carved, &["carved"]),
    ];
    for (source, names) in known {
        if names.iter().any(|name| lower.contains(name)) {
            return source;
        }
    }
    EventSource::Other
}

/// Convert an extracted events timeline into case timeline events with the
/// same source labels and kind mapping the case dialog uses.
pub fn timeline_to_case_events(timeline: &Timeline) -> Vec<TimelineEvent> {
    timeline
        .events()
        .iter()
        .map(|event| {
            TimelineEvent::new(
                event.timestamp,
                event.source.label(),
                case_kind(event.kind),
                event.subject.clone(),
                event.detail.clone(),
            )
        })
        .collect()
}

/// Collect timeline events from a document by its raw file type. Each parser
/// is only tried when the bytes carry its signature, and a parser that does
/// not apply yields nothing.
pub fn collect_document_events(bytes: &[u8]) -> Timeline {
    let mut timeline = Timeline::new();
    if bytes.starts_with(&[0x4C, 0x00, 0x00, 0x00])
        && let Ok(link) = crate::lnk::ShellLink::parse(bytes)
    {
        timeline.extend(events::from_lnk(&link));
    }
    if bytes.get(4..8) == Some(&b"SCCA"[..])
        && let Ok(prefetch) = crate::prefetch::Prefetch::parse(bytes)
    {
        timeline.extend(events::from_prefetch(&prefetch));
    }
    if bytes.starts_with(b"ElfFile\0")
        && let Ok(evtx) = crate::evtx::Evtx::parse(bytes)
    {
        let records = evtx.records();
        timeline.extend(events::from_evtx(&records));
        // Only missing records: quiet hours are no finding by themselves.
        timeline.extend(events::from_evtx_gaps(&crate::evtx::find_gaps(&records, 0)));
    }
    if bytes.starts_with(b"regf")
        && let Ok(hive) = crate::registry::RegistryHive::parse(bytes)
    {
        timeline.extend(events::from_registry_artifacts(
            &crate::artifacts::extract_all(&hive),
        ));
    }
    if bytes.starts_with(b"SQLite format 3\0")
        && let Ok(browser) = crate::browser::BrowserDb::parse(bytes)
    {
        timeline.extend(events::from_browser(&browser));
    }
    if crate::schtask::is_task_xml(bytes)
        && let Ok(task) = crate::schtask::ScheduledTask::parse(bytes)
    {
        timeline.extend(events::from_scheduled_task(&task));
    }
    if looks_like_usn(bytes) {
        let journal = crate::usn::UsnJournal::parse(bytes);
        timeline.extend(events::from_usn(journal.records()));
    }
    for sector in [512usize, 2048, 4096] {
        if let Ok(filesystem) = crate::filesystem::Filesystem::open(bytes, sector) {
            timeline.extend(events::from_fs_entries(&filesystem.entries()));
            break;
        }
    }
    timeline
}

/// A $J stream has no magic; the first record's declared length and version
/// identify it well enough to try the parser.
fn looks_like_usn(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..8) else {
        return false;
    };
    let length = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let major = u16::from_le_bytes([header[4], header[5]]);
    (60..=65_536).contains(&length) && major == 2 && length <= bytes.len()
}

// ---------------------------------------------------------------------------
// Parser tree
// ---------------------------------------------------------------------------

/// One node of the parser tree: a parser, a volume, a directory or a file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParserTreeNode {
    pub label: String,
    pub detail: String,
    /// Byte offset the Jump button moves the cursor to.
    pub offset: Option<usize>,
    pub children: Vec<ParserTreeNode>,
}

impl ParserTreeNode {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            ..Self::default()
        }
    }
}

/// One path-addressed row fed into [`path_tree`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParserTreeRow {
    pub path: String,
    pub detail: String,
    pub offset: Option<usize>,
}

/// Build a directory tree from `/`-separated paths. Rows sharing a
/// component share its node; the last row for a path wins its detail.
/// Depth and row count are bounded by [`MAX_TREE_DEPTH`] and
/// [`MAX_TREE_ROWS`].
pub fn path_tree(rows: &[ParserTreeRow]) -> Vec<ParserTreeNode> {
    let mut roots = Vec::new();
    for row in rows.iter().take(MAX_TREE_ROWS) {
        let components: Vec<&str> = row
            .path
            .split('/')
            .filter(|component| !component.is_empty())
            .take(MAX_TREE_DEPTH)
            .collect();
        insert_tree_path(&mut roots, &components, row);
    }
    roots
}

fn insert_tree_path(nodes: &mut Vec<ParserTreeNode>, components: &[&str], row: &ParserTreeRow) {
    let Some((first, rest)) = components.split_first() else {
        return;
    };
    let position = match nodes.iter().position(|node| node.label == *first) {
        Some(position) => position,
        None => {
            nodes.push(ParserTreeNode::new(*first));
            nodes.len() - 1
        }
    };
    let node = &mut nodes[position];
    if rest.is_empty() {
        node.detail = row.detail.clone();
        node.offset = row.offset;
    } else {
        insert_tree_path(&mut node.children, rest, row);
    }
}

/// Rows of a filesystem's entries for [`path_tree`], with data offsets
/// shifted by `base`, where the filesystem starts in the document.
pub fn filesystem_rows(entries: &[crate::filesystem::FsEntry], base: usize) -> Vec<ParserTreeRow> {
    entries
        .iter()
        .map(|entry| {
            let mut detail = if entry.is_dir {
                "dir".to_string()
            } else {
                format!("{} bytes", entry.size)
            };
            if let Some(modified) = entry.modified {
                detail.push_str(&format!("  {modified}"));
            }
            if entry.deleted {
                detail.push_str("  deleted");
            }
            if let Some(link) = &entry.symlink {
                detail.push_str(&format!("  -> {link}"));
            }
            let offset = entry
                .data_ranges()
                .first()
                .and_then(|range| usize::try_from(range.start).ok())
                .map(|offset| base.saturating_add(offset));
            ParserTreeRow {
                path: entry.path.clone(),
                detail,
                offset,
            }
        })
        .collect()
}

/// A filesystem parser node: the volume header and its entry tree.
pub fn filesystem_tree(
    volume: &crate::filesystem::VolumeInfo,
    entries: &[crate::filesystem::FsEntry],
    base: usize,
) -> ParserTreeNode {
    let mut node = ParserTreeNode::new(format!("Filesystem: {}", volume.fs_type));
    let mut detail = Vec::new();
    if !volume.label.is_empty() {
        detail.push(format!("label {:?}", volume.label));
    }
    if let Some(serial) = volume.serial {
        detail.push(format!("serial {serial:08X}"));
    }
    if let Some(sector) = volume.bytes_per_sector {
        detail.push(format!("{sector}-byte sectors"));
    }
    if let Some(cluster) = volume.cluster_size {
        detail.push(format!("{cluster}-byte clusters"));
    }
    node.detail = detail.join(", ");
    node.children = path_tree(&filesystem_rows(entries, base));
    node
}

/// An NTFS parser node: the volume header and the directory tree.
pub fn ntfs_tree(
    volume: &crate::ntfs::VolumeInfo,
    entries: &[crate::ntfs::Entry],
) -> ParserTreeNode {
    let name = volume.volume_name.as_deref().unwrap_or("NTFS");
    let mut node = ParserTreeNode::new(format!("NTFS: {name}"));
    node.detail = format!(
        "serial {:016X}, {}-byte sectors, {}-byte clusters, {} bytes",
        volume.serial_number,
        volume.bytes_per_sector,
        volume.cluster_size,
        volume.total_bytes()
    );
    let rows: Vec<ParserTreeRow> = entries
        .iter()
        .map(|entry| ParserTreeRow {
            path: entry.path.clone(),
            detail: format!("{} bytes  MFT {}", entry.size, entry.mft_index),
            offset: None,
        })
        .collect();
    node.children = path_tree(&rows);
    node
}

/// Volume snapshot parser nodes: one node per VSS store with its original
/// volume, diff area and shadow copies.
pub fn vss_tree(stores: &[crate::vss::VssStore]) -> Vec<ParserTreeNode> {
    stores
        .iter()
        .map(|store| {
            let mut node = ParserTreeNode::new(format!("Volume snapshot store {{{}}}", store.guid));
            node.detail = format!(
                "at 0x{:X}, created {}",
                store.offset,
                crate::inspector::format_unix_time(store.creation_time_unix())
            );
            node.offset = usize::try_from(store.offset).ok();
            if let Some(volume) = &store.volume {
                node.children.push(ParserTreeNode {
                    label: format!("Original volume {}", volume.name),
                    detail: format!(
                        "created {}",
                        crate::inspector::format_unix_time(volume.creation_time_unix())
                    ),
                    offset: usize::try_from(volume.offset).ok(),
                    children: Vec::new(),
                });
            }
            if let Some(diff) = &store.diff_area {
                node.children.push(ParserTreeNode {
                    label: "Diff area".to_string(),
                    detail: format!(
                        "{} mapping(s), {}-byte blocks",
                        diff.mappings.len(),
                        diff.block_size
                    ),
                    offset: usize::try_from(diff.offset).ok(),
                    children: Vec::new(),
                });
            }
            for copy in &store.shadow_copies {
                let (offset, length) = copy.volume_range();
                node.children.push(ParserTreeNode {
                    label: copy.label(),
                    detail: format!(
                        "created {}  volume 0x{:X} ({} bytes)  {} block(s)",
                        crate::inspector::format_unix_time(copy.creation_time_unix()),
                        offset,
                        length,
                        copy.block_count()
                    ),
                    offset: usize::try_from(offset).ok(),
                    children: Vec::new(),
                });
            }
            node
        })
        .collect()
}

/// A partition-table node with one child per partition, or `None` when the
/// table has no partitions.
pub fn partition_tree(table: &crate::partition::PartitionTable) -> Option<ParserTreeNode> {
    if table.partitions.is_empty() {
        return None;
    }
    let mut node = ParserTreeNode::new(format!("Partitions ({})", table.scheme.label()));
    for partition in &table.partitions {
        let range = partition.byte_range(table.sector_size);
        let name = if partition.name.is_empty() {
            String::new()
        } else {
            format!(" {:?}", partition.name)
        };
        node.children.push(ParserTreeNode {
            label: format!("{}: {}{name}", partition.index, partition.type_name()),
            detail: format!(
                "0x{:X}..0x{:X} ({} bytes)",
                range.start,
                range.end,
                partition.size_bytes(table.sector_size)
            ),
            offset: usize::try_from(range.start).ok(),
            children: Vec::new(),
        });
    }
    Some(node)
}

/// Build the parser tree of a document: volume snapshots, NTFS or another
/// filesystem, and the partition table with the filesystems inside it.
/// Every parser is guarded by its own signature and bounded like the parser
/// itself, so this is safe on any file type.
pub fn parser_tree(bytes: &[u8]) -> Vec<ParserTreeNode> {
    let mut roots = Vec::new();
    roots.extend(object_node(bytes, 0, MAX_CONTAINER_DEPTH));
    // The VSS scan is linear in the image, so only run it when a store header
    // could be present at all.
    if contains_bytes(bytes, crate::vss::STORE_MAGIC) {
        let vss = crate::vss::Vss::scan(bytes, 512);
        roots.extend(vss_tree(vss.stores()));
    }
    let mut found_volume = false;
    if bytes.get(3..11) == Some(b"NTFS    ".as_slice())
        && let Ok(ntfs) = crate::ntfs::Ntfs::parse(bytes)
    {
        roots.push(ntfs_tree(ntfs.volume_info(), &ntfs.entries()));
        found_volume = true;
    }
    if !found_volume {
        for sector in [512usize, 2048, 4096] {
            if let Ok(filesystem) = crate::filesystem::Filesystem::open(bytes, sector) {
                roots.push(filesystem_tree(
                    filesystem.volume_info(),
                    &filesystem.entries(),
                    0,
                ));
                found_volume = true;
                break;
            }
        }
    }
    if !found_volume {
        let table = crate::partition::parse(bytes, 512);
        if table.is_valid()
            && let Some(mut node) = partition_tree(&table)
        {
            for (index, partition) in table.partitions.iter().enumerate() {
                let range = partition.byte_range(table.sector_size);
                let (Ok(start), Ok(end)) =
                    (usize::try_from(range.start), usize::try_from(range.end))
                else {
                    continue;
                };
                let end = end.min(bytes.len());
                if start >= end {
                    continue;
                }
                if let Some(child) = node.children.get_mut(index) {
                    attach_volume_parsers(child, &bytes[start..end], start);
                }
            }
            roots.push(node);
        }
    }
    roots
}

/// Entries listed under one table of an object file.
const MAX_TREE_SYMBOLS: usize = 1000;
/// A universal file holds libraries, which hold objects.
const MAX_CONTAINER_DEPTH: usize = 2;

/// The tree of an object file, library or universal file that starts at
/// `base` in the document. `depth` bounds containers inside containers.
fn object_node(bytes: &[u8], base: usize, depth: usize) -> Option<ParserTreeNode> {
    if bytes.starts_with(crate::ar::MAGIC) {
        let archive = crate::ar::Archive::parse(bytes).ok()?;
        let mut root = ParserTreeNode::new(format!(
            "Static library ({} members)",
            archive.members.len()
        ));
        root.offset = Some(base);
        for member in archive.members.iter().take(MAX_TREE_SYMBOLS) {
            let start = base + member.data.start;
            let mut node = ParserTreeNode::new(member.name.clone());
            node.detail = format!("{} bytes", member.data.len());
            node.offset = Some(start);
            if depth > 0 {
                let data = &bytes[member.data.clone()];
                node.children.extend(object_node(data, start, depth - 1));
            }
            root.children.push(node);
        }
        return Some(root);
    }
    if let Ok(Some(slices)) = crate::macho::MachO::fat_table(bytes) {
        let mut root = ParserTreeNode::new(format!("Universal file ({} slices)", slices.len()));
        root.offset = Some(base);
        for (index, slice) in slices.into_iter().enumerate() {
            let start = base + slice.range.start;
            let mut node = ParserTreeNode::new(format!("Slice {index}"));
            node.detail = format!("{} bytes", slice.range.len());
            node.offset = Some(start);
            if depth > 0 {
                let data = &bytes[slice.range];
                node.children.extend(object_node(data, start, depth - 1));
            }
            root.children.push(node);
        }
        return Some(root);
    }
    if let Ok(file) = crate::macho::MachO::parse(bytes) {
        return file.thin(0).map(|image| macho_tree(image, base));
    }
    if let Ok(cache) = crate::dyld_cache::DyldCache::parse(bytes) {
        return Some(cache_tree(&cache, base));
    }
    if let Some(image) = crate::img4::parse(bytes) {
        return Some(img4_tree(&image, bytes, base, depth));
    }
    let object = crate::coff::Coff::parse(bytes).ok()?;
    let mut root = object_tree(&object, base);
    if let Ok(pe) = crate::pe::Pe::parse(bytes) {
        root.children.push(leaf(
            "Authenticode",
            pe.verify_authenticode().outcome.name().to_string(),
            None,
        ));
    }
    Some(root)
}

/// A node listing the first [`MAX_TREE_SYMBOLS`] rows of a table.
fn table_node<T>(title: &str, rows: &[T], row: impl Fn(&T) -> ParserTreeNode) -> ParserTreeNode {
    let mut node = ParserTreeNode::new(format!("{title} ({})", rows.len()));
    node.children = rows.iter().take(MAX_TREE_SYMBOLS).map(row).collect();
    node
}

fn leaf(label: &str, detail: String, offset: Option<usize>) -> ParserTreeNode {
    let mut node = ParserTreeNode::new(label);
    node.detail = detail;
    node.offset = offset;
    node
}

/// The file offset in the document of a position inside an image at `base`,
/// where zero stands for "not in the file".
fn image_offset(base: usize, offset: u64) -> Option<usize> {
    let offset = usize::try_from(offset).ok().filter(|&offset| offset != 0)?;
    base.checked_add(offset)
}

fn object_tree(object: &crate::coff::Coff, base: usize) -> ParserTreeNode {
    let sections = table_node("Sections", &object.sections, |section| {
        leaf(
            &section.name,
            format!("address {:#x}, {} bytes", section.address, section.size),
            image_offset(base, section.file_offset),
        )
    });
    let symbols = table_node("Symbols", &object.symbols, |symbol| {
        leaf(
            &symbol.name,
            format!("{:#x} {}", symbol.value, symbol.section),
            None,
        )
    });
    let mut root = ParserTreeNode::new(object.description());
    root.offset = Some(base);
    root.children = vec![sections, symbols];
    root
}

fn cache_tree(cache: &crate::dyld_cache::DyldCache, base: usize) -> ParserTreeNode {
    let mut root = ParserTreeNode::new(format!("dyld shared cache {}", cache.architecture));
    root.offset = Some(base);
    root.children
        .push(table_node("Mappings", &cache.mappings, |mapping| {
            leaf(
                &format!("{:#x}", mapping.address),
                format!("{} bytes", mapping.size),
                image_offset(base, mapping.file_offset),
            )
        }));
    root.children
        .push(table_node("Images", &cache.images, |image| {
            leaf(
                &image.path,
                format!("{:#x}", image.address),
                image.offset.and_then(|offset| image_offset(base, offset)),
            )
        }));
    root
}

fn img4_tree(
    image: &crate::img4::Image<'_>,
    bytes: &[u8],
    base: usize,
    depth: usize,
) -> ParserTreeNode {
    let mut root = ParserTreeNode::new(format!(
        "{} {}",
        image.container.unwrap_or("Compressed image"),
        image.kind
    ));
    root.detail = image.description.clone();
    root.offset = Some(base);
    // The payload is a slice of `bytes`.
    let start = image.payload.as_ptr() as usize - bytes.as_ptr() as usize;
    let state = if image.encrypted {
        "encrypted"
    } else {
        image.compression.name()
    };
    let mut payload = leaf(
        "Payload",
        format!("{} bytes, {state}", image.payload.len()),
        base.checked_add(start),
    );
    // Only a payload stored as it is has offsets in the document.
    let stored = !image.encrypted && image.compression == crate::img4::Compression::None;
    if stored && depth > 0 {
        payload
            .children
            .extend(object_node(image.payload, base + start, depth - 1));
    }
    root.children.push(payload);
    root
}

fn macho_tree(image: &crate::macho::ThinMachO<'_>, base: usize) -> ParserTreeNode {
    use crate::macho_linking;

    let at = |address: u64| {
        image
            .file_offset(address)
            .and_then(|offset| image_offset(base, offset))
    };
    let mut root = ParserTreeNode::new(format!(
        "Mach-O {} {}",
        image.cpu_name(),
        image.file_type_name()
    ));
    root.offset = Some(base);
    root.children
        .push(table_node("Sections", image.sections(), |section| {
            leaf(
                &format!("{},{}", section.segname, section.sectname),
                format!("address {:#x}, {} bytes", section.addr, section.size),
                image_offset(base, u64::from(section.offset)),
            )
        }));
    root.children
        .push(table_node("Libraries", image.dylibs(), |dylib| {
            leaf(&dylib.name, String::new(), None)
        }));
    root.children
        .push(table_node("Symbols", image.symbols(), |symbol| {
            leaf(
                &symbol.name,
                format!("{:#x}", symbol.n_value),
                at(symbol.n_value),
            )
        }));
    let verification = image.verify_code_signature();
    root.children.push(leaf(
        "Code signature",
        match verification.outcome {
            crate::macho::CodeSignatureOutcome::Valid => format!(
                "valid ({} code pages, {} special slots, {} signers checked)",
                verification.code_pages_checked,
                verification.special_slots_checked,
                verification.signers_checked
            ),
            crate::macho::CodeSignatureOutcome::Unsigned => "unsigned".to_string(),
            crate::macho::CodeSignatureOutcome::HashMismatchPage { page } => {
                format!("hash mismatch on code page {page}")
            }
            crate::macho::CodeSignatureOutcome::HashMismatchSpecialSlot { slot } => {
                format!("hash mismatch on special slot {slot}")
            }
            crate::macho::CodeSignatureOutcome::SignatureInvalid { reason } => {
                format!("invalid signature ({reason})")
            }
            crate::macho::CodeSignatureOutcome::Unsupported { reason } => {
                format!("unsupported ({reason})")
            }
        },
        None,
    ));
    root.children.push(match macho_linking::exports(image) {
        Ok(exports) => table_node("Exports", &exports, |export| {
            leaf(
                &export.name,
                format!("{:#x}", export.address),
                at(export.address),
            )
        }),
        Err(error) => leaf("Exports", error.to_string(), None),
    });
    root.children.push(match macho_linking::bindings(image) {
        Ok(bindings) => table_node("Bindings", &bindings, |binding| {
            leaf(
                &binding.symbol,
                format!("{:#x} from {}", binding.address, binding.library),
                at(binding.address),
            )
        }),
        Err(error) => leaf("Bindings", error.to_string(), None),
    });
    if let Ok(entries) = macho_linking::fileset_entries(image)
        && !entries.is_empty()
    {
        root.children.push(table_node("Images", &entries, |entry| {
            leaf(
                &entry.name,
                format!("{:#x}", entry.address),
                image_offset(base, entry.offset),
            )
        }));
    }
    root
}

/// Try the NTFS and filesystem parsers on a volume slice and attach what
/// matches as children, shifting file offsets by `base`.
fn attach_volume_parsers(node: &mut ParserTreeNode, bytes: &[u8], base: usize) {
    if bytes.get(3..11) == Some(b"NTFS    ".as_slice())
        && let Ok(ntfs) = crate::ntfs::Ntfs::parse(bytes)
    {
        node.children
            .push(ntfs_tree(ntfs.volume_info(), &ntfs.entries()));
        return;
    }
    for sector in [512usize, 2048, 4096] {
        if let Ok(filesystem) = crate::filesystem::Filesystem::open(bytes, sector) {
            node.children.push(filesystem_tree(
                filesystem.volume_info(),
                &filesystem.entries(),
                base,
            ));
            return;
        }
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// Indexed search
// ---------------------------------------------------------------------------

/// Limits for one indexed search over a document.
///
/// The document is streamed in [`INDEX_CHUNK_BYTES`] chunks, so `max_bytes`
/// bounds how much text is indexed, not how much memory the search takes.
/// `max_bytes` of zero indexes the whole document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexBudget {
    /// Most bytes of the document to index; 0 = the whole document.
    pub max_bytes: usize,
    /// Most documents the index keeps.
    pub max_documents: usize,
    /// Most distinct terms the index keeps; later terms are not indexed.
    pub max_terms: usize,
}

impl Default for IndexBudget {
    fn default() -> Self {
        Self {
            max_bytes: INDEX_DEFAULT_BUDGET_BYTES,
            max_documents: 1_000,
            max_terms: 1_000_000,
        }
    }
}

/// Live progress of a running indexed search, shared between its worker and
/// the UI thread.
#[derive(Debug)]
pub struct IndexProgress {
    done: std::sync::atomic::AtomicUsize,
    total: usize,
}

impl IndexProgress {
    pub fn new(total: usize) -> Self {
        Self {
            done: std::sync::atomic::AtomicUsize::new(0),
            total,
        }
    }

    /// Bytes indexed so far.
    pub fn done(&self) -> usize {
        self.done.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record how many bytes have been indexed.
    pub fn record(&self, done: usize) {
        self.done.store(done, std::sync::atomic::Ordering::Relaxed);
    }

    /// Bytes the search will index in total.
    pub fn total(&self) -> usize {
        self.total
    }

    /// Fraction indexed so far, 0.0 to 1.0.
    pub fn fraction(&self) -> f32 {
        if self.total == 0 {
            1.0
        } else {
            (self.done() as f32 / self.total as f32).min(1.0)
        }
    }

    /// Status-bar text: indexed bytes of the total, then the query phase.
    pub fn label(&self) -> String {
        let done = self.done();
        if done >= self.total {
            "Searching…".to_string()
        } else {
            format!("Indexing {done} of {} bytes…", self.total)
        }
    }
}

/// One row of the indexed search hit list.
#[derive(Clone, Debug, PartialEq)]
pub struct IndexedHit {
    /// Internal document number of the chunk the hit is in.
    pub document: usize,
    /// Name of the document or container the hit was found in.
    pub name: String,
    /// Byte offset of the first matched term in the source text.
    pub offset: usize,
    /// Length in bytes of that term.
    pub length: usize,
    /// One-line context excerpt from [`crate::index::snippet`].
    pub snippet: String,
    pub score: f64,
    /// The folded terms that matched.
    pub terms: Vec<String>,
}

/// Text fields of the hit-list filter bar.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HitFilter {
    /// Matched term to look for, case-insensitively.
    pub term: String,
    pub min_score: String,
    pub max_score: String,
    pub from_offset: String,
    pub to_offset: String,
    /// Document or container name, case-insensitively.
    pub name: String,
}

/// A numeric hit-list filter field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HitFilterField {
    MinScore,
    MaxScore,
    FromOffset,
    ToOffset,
}

impl HitFilterField {
    /// Every numeric field, in display order.
    pub const ALL: [Self; 4] = [
        Self::MinScore,
        Self::MaxScore,
        Self::FromOffset,
        Self::ToOffset,
    ];

    /// Short name shown in the filter bar.
    pub fn label(self) -> &'static str {
        match self {
            Self::MinScore => "Min score",
            Self::MaxScore => "Max score",
            Self::FromOffset => "From offset",
            Self::ToOffset => "To offset",
        }
    }
}

impl HitFilter {
    /// The text of one numeric field.
    pub fn field(&self, field: HitFilterField) -> &str {
        match field {
            HitFilterField::MinScore => &self.min_score,
            HitFilterField::MaxScore => &self.max_score,
            HitFilterField::FromOffset => &self.from_offset,
            HitFilterField::ToOffset => &self.to_offset,
        }
    }

    /// The text of one numeric field, for editing.
    pub fn field_mut(&mut self, field: HitFilterField) -> &mut String {
        match field {
            HitFilterField::MinScore => &mut self.min_score,
            HitFilterField::MaxScore => &mut self.max_score,
            HitFilterField::FromOffset => &mut self.from_offset,
            HitFilterField::ToOffset => &mut self.to_offset,
        }
    }

    /// Why a numeric field cannot be applied, or `None` when it is empty or
    /// parses. Scores are plain numbers; offsets accept the same forms as the
    /// rest of the UI (`0x10`, `16`, `+5`).
    pub fn error(&self, field: HitFilterField) -> Option<&'static str> {
        let value = self.field(field).trim();
        if value.is_empty() {
            return None;
        }
        match field {
            HitFilterField::MinScore | HitFilterField::MaxScore => {
                value.parse::<f64>().is_err().then_some("not a number")
            }
            HitFilterField::FromOffset | HitFilterField::ToOffset => {
                parse_offset(value, 0).is_none().then_some("not an offset")
            }
        }
    }

    /// Whether every field is empty.
    pub fn is_empty(&self) -> bool {
        self.term.trim().is_empty()
            && self.min_score.trim().is_empty()
            && self.max_score.trim().is_empty()
            && self.from_offset.trim().is_empty()
            && self.to_offset.trim().is_empty()
            && self.name.trim().is_empty()
    }
}

/// Keep the hits that match every set filter field.
///
/// Text fields match case-insensitively: `term` against any matched term and
/// `name` against the document or container name. Numeric fields that do not
/// parse are ignored here; [`HitFilter::error`] reports them to the dialog.
pub fn filter_hits(hits: &[IndexedHit], filter: &HitFilter) -> Vec<IndexedHit> {
    let term = filter.term.trim().to_ascii_lowercase();
    let name = filter.name.trim().to_ascii_lowercase();
    let min_score = filter.min_score.trim().parse::<f64>().ok();
    let max_score = filter.max_score.trim().parse::<f64>().ok();
    let from_offset = parse_offset(&filter.from_offset, 0);
    let to_offset = parse_offset(&filter.to_offset, 0);
    hits.iter()
        .filter(|hit| {
            (term.is_empty()
                || hit
                    .terms
                    .iter()
                    .any(|hit_term| hit_term.to_ascii_lowercase().contains(&term)))
                && (name.is_empty() || hit.name.to_ascii_lowercase().contains(&name))
                && min_score.is_none_or(|min| hit.score >= min)
                && max_score.is_none_or(|max| hit.score <= max)
                && from_offset.is_none_or(|from| hit.offset >= from)
                && to_offset.is_none_or(|to| hit.offset <= to)
        })
        .cloned()
        .collect()
}

/// The message shown after an indexed search: the hit count, and the byte
/// range when only part of the document was read.
pub fn indexed_hit_summary(count: usize, used: usize, total: usize) -> String {
    if total > used {
        format!("{count} hit(s) in the first {used} of {total} bytes")
    } else {
        format!("{count} hit(s)")
    }
}

/// Split `text` into `(offset, chunk)` documents of at most `max_bytes`,
/// preferring line breaks and never splitting a UTF-8 character.
pub fn text_chunks(text: &str, max_bytes: usize) -> Vec<(usize, &str)> {
    let max_bytes = max_bytes.max(1);
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = start.saturating_add(max_bytes).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        if end == start {
            break;
        }
        if end < text.len()
            && let Some(newline) = text[start..end].rfind('\n')
        {
            let cut = start + newline + 1;
            if cut > start {
                end = cut;
            }
        }
        chunks.push((start, &text[start..end]));
        start = end;
    }
    chunks
}

/// Error text returned when an indexed search is cancelled.
pub const SEARCH_CANCELLED: &str = "search cancelled";

/// Run an indexed multi-term query over `text` and return one row per
/// matching chunk, sorted by offset. The text is indexed in
/// [`INDEX_CHUNK_BYTES`] chunks, so a large document stays bounded.
pub fn indexed_search(text: &str, query: &str, radius: usize) -> Result<Vec<IndexedHit>, String> {
    indexed_search_cancellable(
        text,
        query,
        radius,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

/// [`indexed_search`], stopping between chunks when `cancel` is set. A
/// cancelled search returns [`SEARCH_CANCELLED`].
pub fn indexed_search_cancellable(
    text: &str,
    query: &str,
    radius: usize,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Vec<IndexedHit>, String> {
    let chunks = text_chunks(text, INDEX_CHUNK_BYTES);
    if chunks.is_empty() {
        return Ok(Vec::new());
    }
    let mut index = crate::index::Index::new();
    for (number, (_, chunk)) in chunks.iter().enumerate() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(SEARCH_CANCELLED.to_string());
        }
        index.add_document(number.to_string(), format!("chunk {number}"), chunk);
    }
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(SEARCH_CANCELLED.to_string());
    }
    let hits = index.query(query).map_err(|error| error.to_string())?;
    let mut rows = Vec::new();
    for hit in hits {
        let Some(&(base, chunk)) = chunks.get(hit.document) else {
            continue;
        };
        let snippet = crate::index::snippet_with(index.tokenizer(), chunk, &hit, radius);
        let first = hit
            .matches
            .iter()
            .flat_map(|(_, positions)| positions.iter().copied())
            .min();
        let token = first.and_then(|position| {
            index
                .tokenizer()
                .tokenize(chunk)
                .into_iter()
                .find(|token| token.position == position)
        });
        rows.push(IndexedHit {
            document: hit.document,
            name: index
                .document(hit.document)
                .map(|document| document.name.clone())
                .unwrap_or_default(),
            offset: base.saturating_add(token.as_ref().map_or(0, |token| token.start)),
            length: token
                .as_ref()
                .map_or(0, |token| token.end.saturating_sub(token.start)),
            snippet,
            score: hit.score,
            terms: hit.matches.iter().map(|(term, _)| term.clone()).collect(),
        });
    }
    rows.sort_by(|left, right| {
        left.offset.cmp(&right.offset).then_with(|| {
            right
                .score
                .partial_cmp(&left.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    Ok(rows)
}

/// Run an indexed query over a document, streaming it in
/// [`INDEX_CHUNK_BYTES`] chunks through [`Document::read_range`] instead of
/// loading it whole.
///
/// At most `budget.max_bytes` bytes are indexed (0 = the whole document), the
/// index keeps at most `budget.max_documents` documents and `budget.max_terms`
/// terms, and `progress` is called with the number of bytes indexed after
/// every chunk. The search stops between chunks when `cancel` is set,
/// returning [`SEARCH_CANCELLED`].
pub fn indexed_search_document(
    doc: &Document,
    charset: TextEncoding,
    query: &str,
    radius: usize,
    budget: IndexBudget,
    cancel: &std::sync::atomic::AtomicBool,
    progress: impl Fn(usize),
) -> Result<Vec<IndexedHit>, String> {
    use std::sync::atomic::Ordering;

    /// Where one streamed chunk sits in the document and the token stream.
    struct ChunkSpan {
        byte_start: usize,
        byte_end: usize,
        token_start: usize,
    }

    let total = doc.len();
    let limit = if budget.max_bytes == 0 {
        total
    } else {
        budget.max_bytes.min(total)
    };
    let config = crate::index::IndexConfig {
        max_documents: budget.max_documents.max(1),
        max_terms: budget.max_terms,
        max_postings_per_term: budget.max_documents.max(1),
        tokenizer: crate::index::Tokenizer {
            // The whole document can be far longer than one default document.
            max_tokens: usize::MAX,
            ..crate::index::Tokenizer::default()
        },
        ..crate::index::IndexConfig::default()
    };
    let mut index = crate::index::Index::with_config(config);
    let mut builder = index
        .begin_document(
            "document",
            doc.file_name(),
            crate::index::DocumentOptions::new(),
        )
        .ok_or_else(|| "The index is full".to_string())?;
    let mut spans: Vec<ChunkSpan> = Vec::new();
    let mut start = 0;
    progress(0);
    while start < limit {
        if cancel.load(Ordering::Relaxed) {
            return Err(SEARCH_CANCELLED.to_string());
        }
        let end = start.saturating_add(INDEX_CHUNK_BYTES).min(limit);
        let mut bytes = doc
            .read_range(start..end)
            .map_err(|error| format!("Cannot read the file: {error}"))?;
        let mut end = start + bytes.len();
        // Keep UTF-8 characters whole: an incomplete tail is read again with
        // the next chunk, so no replacement character shifts the offsets.
        if matches!(charset, TextEncoding::Utf8)
            && let Err(error) = std::str::from_utf8(&bytes)
        {
            let valid = error.valid_up_to();
            if valid > 0 {
                bytes.truncate(valid);
                end = start + valid;
            }
        }
        if end <= start {
            break;
        }
        let text = charset.decode_text(&bytes);
        spans.push(ChunkSpan {
            byte_start: start,
            byte_end: end,
            token_start: index.document_position(&builder),
        });
        index.add_document_part(&mut builder, &text);
        start = end;
        progress(start);
    }
    index.finish_document(builder);
    if cancel.load(Ordering::Relaxed) {
        return Err(SEARCH_CANCELLED.to_string());
    }
    let hits = index.query(query).map_err(|error| error.to_string())?;
    let mut rows = Vec::new();
    for hit in hits {
        let first = hit
            .matches
            .iter()
            .flat_map(|(_, positions)| positions.iter().copied())
            .min();
        let Some(position) = first else {
            continue;
        };
        let at = spans
            .partition_point(|span| span.token_start <= position)
            .saturating_sub(1);
        let Some(span) = spans.get(at) else {
            continue;
        };
        let bytes = doc
            .read_range(span.byte_start..span.byte_end)
            .unwrap_or_default();
        let text = charset.decode_text(&bytes);
        let tokens = index.tokenizer().tokenize_from(&text, span.token_start);
        let token = tokens.iter().find(|token| token.position == position);
        rows.push(IndexedHit {
            document: hit.document,
            name: index
                .document(hit.document)
                .map(|document| document.name.clone())
                .unwrap_or_default(),
            offset: span
                .byte_start
                .saturating_add(token.map_or(0, |token| token.start)),
            length: token.map_or(0, |token| token.end.saturating_sub(token.start)),
            snippet: crate::index::snippet_from_tokens(&text, &tokens, &hit, radius),
            score: hit.score,
            terms: hit.matches.iter().map(|(term, _)| term.clone()).collect(),
        });
    }
    rows.sort_by(|left, right| {
        left.offset.cmp(&right.offset).then_with(|| {
            right
                .score
                .partial_cmp(&left.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    Ok(rows)
}

/// Matches of `regex` in `doc`, in order, at most `limit`.
///
/// A paged document is streamed in windows with overlap instead of being
/// loaded whole, so a document larger than the whole-file limit is still
/// searched. A match longer than the overlap that starts before a window's
/// end can be missed; ordinary matches are found exactly.
fn regex_matches_in_document(
    doc: &Document,
    regex: &crate::regex::Regex,
    limit: usize,
) -> Result<Vec<Range<usize>>, String> {
    if !doc.is_paged() {
        return Ok(regex.find_all_bounded(doc.bytes(), limit));
    }
    /// Bytes read per window, twice the step taken between windows.
    const WINDOW_BYTES: usize = 2 * 1024 * 1024;
    /// Context kept before the scan position for boundary assertions.
    const OVERLAP_BYTES: usize = 1024 * 1024;
    let len = doc.len();
    let mut matches: Vec<Range<usize>> = Vec::new();
    let mut position = 0;
    while position < len && matches.len() < limit {
        let base = position.saturating_sub(OVERLAP_BYTES);
        let mut window = WINDOW_BYTES;
        let found = loop {
            let end = base.saturating_add(window).min(len);
            let bytes = doc
                .read_range(base..end)
                .map_err(|error| format!("Cannot read the file: {error}"))?;
            match regex.find_from(&bytes, position - base) {
                Some(range) => {
                    if base + range.end == end && end < len {
                        // The match may continue past the window: read more.
                        window = window.saturating_mul(2);
                        continue;
                    }
                    break Some(base + range.start..base + range.end);
                }
                None => break None,
            }
        };
        match found {
            Some(hit) => {
                position = hit.end.max(hit.start + 1);
                matches.push(hit);
            }
            None => {
                let end = base.saturating_add(window).min(len);
                position = if end >= len {
                    len
                } else {
                    position
                        .max(end.saturating_sub(OVERLAP_BYTES))
                        .max(position + 1)
                };
            }
        }
    }
    Ok(matches)
}

/// The indexed hit list as CSV, ready for export.
pub fn indexed_hits_csv(rows: &[IndexedHit]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("offset,length,score,snippet\n");
    for row in rows {
        let _ = writeln!(
            out,
            "{},{},{:.4},{}",
            row.offset,
            row.length,
            row.score,
            csv_field(&row.snippet)
        );
    }
    out
}

fn csv_field(value: &str) -> String {
    if value.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r')) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

// ---------------------------------------------------------------------------
// Gallery, calendar and preview helpers
// ---------------------------------------------------------------------------

/// How many thumbnail columns fit in `available_width`: at least one and at
/// most [`MAX_GALLERY_COLUMNS`], so a narrow or nonsensical width still lays
/// out.
pub fn gallery_columns(available_width: f32, cell_width: f32) -> usize {
    if cell_width.is_nan() || cell_width <= 0.0 {
        return 1;
    }
    let columns = (available_width / cell_width).floor();
    if columns.is_nan() || columns < 1.0 {
        1
    } else {
        (columns as usize).min(MAX_GALLERY_COLUMNS)
    }
}

/// The gallery offset a jump goes to: the typed offset when it parses (with
/// `base` for relative `+N`/`-N` input), otherwise the selected item's offset.
pub fn gallery_jump_target(
    input: &str,
    base: usize,
    selected: Option<usize>,
    items: &[GalleryItem],
) -> Option<usize> {
    parse_offset(input, base).or_else(|| {
        selected
            .and_then(|index| items.get(index))
            .map(|item| item.offset)
    })
}

/// One day cell of the calendar heat map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarDay {
    /// `YYYY-MM-DD`, empty for the padding cells that align weeks.
    pub date: String,
    pub count: usize,
    /// Activity level, 0 (none) to 4 (the busiest day of the range).
    pub level: u8,
    /// Day of week, 0 = Monday through 6 = Sunday.
    pub weekday: u8,
}

/// Heat levels a calendar day can have: 0 through 4.
pub const CALENDAR_LEVELS: usize = 5;

/// The heat level of a day with `count` events when `max` is the busiest day:
/// 0 for no activity, 1 to 4 otherwise.
pub fn calendar_level(count: usize, max: usize) -> u8 {
    if count == 0 || max == 0 {
        return 0;
    }
    let scaled = (count as u128)
        .saturating_mul(4)
        .div_ceil(max as u128)
        .clamp(1, 4);
    u8::try_from(scaled).unwrap_or(4)
}

/// A Monday-first heat map from `(YYYY-MM-DD, count)` rows such as
/// [`Timeline::daily_counts`] returns. Unparseable dates are skipped, repeated
/// days are summed, days without events count zero, only the last
/// [`MAX_CALENDAR_DAYS`] days are kept, and the cells are padded so every week
/// is complete.
pub fn calendar_days(daily: &[(String, usize)]) -> Vec<CalendarDay> {
    use std::collections::BTreeMap;
    let mut by_day: BTreeMap<i64, (String, usize)> = BTreeMap::new();
    for (date, count) in daily {
        let Some(days) = parse_day(date) else {
            continue;
        };
        let entry = by_day.entry(days).or_insert_with(|| (date.clone(), 0));
        entry.1 = entry.1.saturating_add(*count);
    }
    let Some(&last) = by_day.keys().next_back() else {
        return Vec::new();
    };
    let oldest = last - (MAX_CALENDAR_DAYS as i64 - 1);
    let first = by_day.range(oldest..).next().map_or(last, |(&day, _)| day);
    let rows: Vec<(i64, String, usize)> = (first..=last)
        .map(|days| {
            let (date, count) = by_day.remove(&days).unwrap_or_else(|| {
                let (year, month, day) = civil_from_days(days);
                (format!("{year:04}-{month:02}-{day:02}"), 0)
            });
            (days, date, count)
        })
        .collect();
    let max = rows.iter().map(|(_, _, count)| *count).max().unwrap_or(0);
    let mut cells = Vec::with_capacity(rows.len() + 13);
    if let Some((days, _, _)) = rows.first() {
        for weekday in 0..weekday_of(*days) {
            cells.push(CalendarDay {
                date: String::new(),
                count: 0,
                level: 0,
                weekday,
            });
        }
    }
    for (days, date, count) in rows {
        cells.push(CalendarDay {
            date,
            count,
            level: calendar_level(count, max),
            weekday: weekday_of(days),
        });
    }
    while cells.len() % 7 != 0 {
        cells.push(CalendarDay {
            date: String::new(),
            count: 0,
            level: 0,
            weekday: (cells.len() % 7) as u8,
        });
    }
    cells
}

/// The calendar heat map of a timeline's daily activity.
pub fn timeline_calendar(timeline: &Timeline) -> Vec<CalendarDay> {
    calendar_days(&timeline.daily_counts())
}

/// Parse `YYYY-MM-DD` into days since 1970-01-01.
fn parse_day(text: &str) -> Option<i64> {
    let mut parts = text.trim().split('-');
    let year = parts.next()?.parse::<i64>().ok()?;
    let month = parts.next()?.parse::<u32>().ok()?;
    let day = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// Day of week, 0 = Monday. 1970-01-01 was a Thursday.
fn weekday_of(days: i64) -> u8 {
    (days + 3).rem_euclid(7) as u8
}

/// What a preview shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreviewKind {
    Empty,
    Text,
    Image,
    Hex,
    /// A recognised structured format (e-mail, property list, SQLite
    /// database, registry hive, PDF document, JSON, CSV table, ZIP, PE,
    /// ELF, Mach-O, EVTX, TAR/CPIO, packet capture or ESE database)
    /// rendered as a bounded plain-text summary; the label names the format.
    Structured,
}

impl PreviewKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Empty => "Empty",
            Self::Text => "Text",
            Self::Image => "Image",
            Self::Hex => "Hex",
            Self::Structured => "Structured",
        }
    }
}

/// A preview of a byte run: what it is and the text to draw for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    pub kind: PreviewKind,
    /// One line naming the content type, its size or its dimensions.
    pub label: String,
    /// The text itself, an image header dump, or a hex dump.
    pub body: String,
}

/// Bytes of an image header a preview shows.
const PREVIEW_HEADER_BYTES: usize = 64;
/// Bytes per row of a hex dump.
const PREVIEW_ROW_BYTES: usize = 16;
/// Most bytes the structured preview parsers inspect. This is larger than
/// [`MAX_PREVIEW_BYTES`] because a minimal registry hive or SQLite database
/// is already bigger than that plain-text cap; it stays bounded so a large
/// file falls back to the text/hex preview instead of being parsed whole.
/// Parsers are only tried when their magic matches, so non-structured files
/// never pay for a parse attempt.
pub const MAX_STRUCTURED_PREVIEW_BYTES: usize = 1024 * 1024;
/// Most bytes a structured preview body holds. Kept at the plain preview cap
/// so the preview pane never shows more structured text than it showed text.
pub const MAX_STRUCTURED_PREVIEW_BODY_BYTES: usize = MAX_PREVIEW_BYTES;
/// Deepest nesting a structured preview walks (property lists, JSON).
const PREVIEW_STRUCTURED_DEPTH: usize = 4;
/// Most entries one property-list container shows.
const PREVIEW_PLIST_ENTRIES: usize = 20;
/// Most JSON nesting levels validated before giving up to plain text.
const PREVIEW_JSON_DEPTH: usize = 32;
/// Most SQLite tables whose rows a preview samples.
const PREVIEW_SQLITE_TABLES: usize = 4;
/// Most rows per sampled SQLite table.
const PREVIEW_SQLITE_ROWS: usize = 5;
/// Most cells per sampled SQLite row.
const PREVIEW_SQLITE_CELLS: usize = 8;
/// Most top-level registry subkeys a preview lists.
const PREVIEW_REGISTRY_SUBKEYS: usize = 16;
/// Most values sampled from one registry key.
const PREVIEW_REGISTRY_VALUES: usize = 8;
/// Most CSV rows (header included) a preview shows.
const PREVIEW_CSV_ROWS: usize = 10;
/// Most ZIP entries a preview lists.
const PREVIEW_ZIP_ENTRIES: usize = 20;
/// Most PE sections a preview lists.
const PREVIEW_PE_SECTIONS: usize = 16;
/// Most PE import DLLs a preview lists.
const PREVIEW_PE_IMPORTS: usize = 8;
/// Most ELF sections a preview lists.
const PREVIEW_ELF_SECTIONS: usize = 20;
/// Most ELF program headers a preview lists.
const PREVIEW_ELF_PROGRAMS: usize = 8;
/// Most Mach-O sections a preview lists.
const PREVIEW_MACHO_SECTIONS: usize = 16;
/// Most Mach-O libraries a preview lists.
const PREVIEW_MACHO_LIBRARIES: usize = 8;
/// Most Mach-O symbols a preview lists.
const PREVIEW_MACHO_SYMBOLS: usize = 8;
/// Most TAR/CPIO/ar/CAB entries a preview lists.
const PREVIEW_ARCHIVE_ENTRIES: usize = 20;
/// Most packet-capture flows a preview lists.
const PREVIEW_PCAP_FLOWS: usize = 5;
/// Most ESEDB tables a preview lists.
const PREVIEW_ESEDB_TABLES: usize = 16;
/// Most characters of one inline cell or value a preview shows.
const PREVIEW_INLINE_CHARS: usize = 64;

/// Preview at most [`MAX_PREVIEW_BYTES`] of `bytes`: a structured summary
/// when the bytes start with a recognised structured format, text when they
/// read as text, an image header when they start with a known image
/// signature, and a hex dump otherwise. Image detection keeps its existing
/// precedence, and a failed structured parse falls through to text/hex.
pub fn preview_bytes(bytes: &[u8]) -> Preview {
    let shown = &bytes[..bytes.len().min(MAX_PREVIEW_BYTES)];
    if shown.is_empty() {
        return Preview {
            kind: PreviewKind::Empty,
            label: "Empty".to_string(),
            body: String::new(),
        };
    }
    if let Some((format, dimensions)) = image_magic(shown) {
        let label = match dimensions {
            Some((width, height)) => format!("{format} image, {width}x{height}"),
            None => format!("{format} image"),
        };
        return Preview {
            kind: PreviewKind::Image,
            label: format!("{label}, {} bytes", bytes.len()),
            body: hex_dump(&shown[..shown.len().min(PREVIEW_HEADER_BYTES)]),
        };
    }
    // Structured formats are recognised on up to
    // [`MAX_STRUCTURED_PREVIEW_BYTES`], not just the [`MAX_PREVIEW_BYTES`]
    // plain-text window: a registry hive's base block alone fills the
    // smaller window. Callers that already cap their slice (the cursor
    // preview) simply give the parsers less to work with.
    let structured = &bytes[..bytes.len().min(MAX_STRUCTURED_PREVIEW_BYTES)];
    if let Some((format, body)) = structured_preview(structured) {
        return Preview {
            kind: PreviewKind::Structured,
            label: preview_size(format, structured.len(), bytes.len()),
            body: cap_preview_body(body),
        };
    }
    match text_body(shown) {
        Some(text) => Preview {
            kind: PreviewKind::Text,
            label: preview_size("Text", shown.len(), bytes.len()),
            body: text,
        },
        None => Preview {
            kind: PreviewKind::Hex,
            label: preview_size("Binary", shown.len(), bytes.len()),
            body: hex_dump(shown),
        },
    }
}

fn preview_size(kind: &str, shown: usize, total: usize) -> String {
    if shown < total {
        format!("{kind}, first {shown} of {total} bytes")
    } else {
        format!("{kind}, {total} bytes")
    }
}

/// Truncate a structured body to [`MAX_STRUCTURED_PREVIEW_BODY_BYTES`] on a
/// character boundary, marking the cut when one happened.
fn cap_preview_body(mut body: String) -> String {
    if body.len() <= MAX_STRUCTURED_PREVIEW_BODY_BYTES {
        return body;
    }
    let mut end = MAX_STRUCTURED_PREVIEW_BODY_BYTES.saturating_sub(4);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    body.truncate(end);
    body.push_str("\n...");
    body
}

/// One value squeezed onto one preview line: controls become spaces and the
/// text is cut to [`PREVIEW_INLINE_CHARS`] characters.
fn preview_inline(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if out.chars().count() >= PREVIEW_INLINE_CHARS {
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out.trim().to_string()
}

/// The structured summary for `data`, or `None` when no parser recognises
/// it. Cheap magic gates run first (SQLite, registry hive, PDF, property
/// list, ZIP, PE, ELF, Mach-O, EVTX, TAR/CPIO, packet capture, ESE
/// database); text formats follow in JSON, e-mail, CSV order. A failed parse
/// is `None`, never an error, so the caller falls through to text/hex.
fn structured_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if let Some(preview) = sqlite_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = registry_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = pdf_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = plist_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = zip_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = pe_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = elf_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = macho_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = evtx_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = archive_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = pcap_preview(data) {
        return Some(preview);
    }
    if let Some(preview) = esedb_preview(data) {
        return Some(preview);
    }
    let text = text_body(data)?;
    if let Some(preview) = json_preview(&text) {
        return Some(preview);
    }
    if looks_like_email(&text)
        && let Some(preview) = email_preview(data)
    {
        return Some(preview);
    }
    csv_preview(&text)
}

fn sqlite_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let db = crate::sqlite::Sqlite::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Pages: {}", db.page_count());
    let _ = writeln!(out, "Page size: {}", db.page_size());
    if let Some(encoding) = db.encoding() {
        let _ = writeln!(out, "Encoding: {}", encoding.label());
    }
    let tables = db.tables();
    let table_count = tables
        .iter()
        .filter(|table| matches!(table.kind, crate::sqlite::TableKind::Table))
        .count();
    let _ = writeln!(out, "Tables: {table_count}");
    let mut shown_tables = 0;
    for table in &tables {
        if !matches!(table.kind, crate::sqlite::TableKind::Table) {
            continue;
        }
        if shown_tables >= PREVIEW_SQLITE_TABLES {
            break;
        }
        shown_tables += 1;
        let _ = write!(out, "- {}", preview_inline(&table.name));
        if let Some(sql) = &table.sql {
            let _ = write!(out, " ({})", preview_inline(sql));
        }
        out.push('\n');
        match db.rows(table, PREVIEW_SQLITE_ROWS) {
            Ok(rows) => {
                for row in &rows {
                    let cells: Vec<String> = row
                        .iter()
                        .take(PREVIEW_SQLITE_CELLS)
                        .map(sqlite_cell_text)
                        .collect();
                    let _ = writeln!(out, "  {}", cells.join(" | "));
                }
            }
            Err(_) => out.push_str("  (rows unavailable)\n"),
        }
    }
    Some(("SQLite database", out))
}

fn sqlite_cell_text(value: &crate::sqlite::Value) -> String {
    match value {
        crate::sqlite::Value::Null => "NULL".to_string(),
        crate::sqlite::Value::Integer(number) => number.to_string(),
        crate::sqlite::Value::Real(number) => number.to_string(),
        crate::sqlite::Value::Text(text) => preview_inline(text),
        crate::sqlite::Value::Blob(bytes) => format!("<blob {} bytes>", bytes.len()),
    }
}

fn registry_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"regf") {
        return None;
    }
    let hive = crate::registry::RegistryHive::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    if !hive.header.file_name.is_empty() {
        let _ = writeln!(out, "Hive: {}", preview_inline(&hive.header.file_name));
    }
    if !hive.root.name.is_empty() {
        let _ = writeln!(out, "Root: {}", preview_inline(&hive.root.name));
    }
    let _ = writeln!(out, "Subkeys: {}", hive.root.subkeys.len());
    registry_values_preview(&hive.root, &mut out);
    for subkey in hive.root.subkeys.iter().take(PREVIEW_REGISTRY_SUBKEYS) {
        let name = if subkey.name.is_empty() {
            subkey.path.as_str()
        } else {
            subkey.name.as_str()
        };
        let _ = writeln!(out, "- {}", preview_inline(name));
        registry_values_preview(subkey, &mut out);
    }
    Some(("Registry hive", out))
}

fn registry_values_preview(key: &crate::registry::Key, out: &mut String) {
    use std::fmt::Write as _;
    for value in key.values.iter().take(PREVIEW_REGISTRY_VALUES) {
        let name = if value.name.is_empty() {
            "(Default)"
        } else {
            value.name.as_str()
        };
        let _ = writeln!(
            out,
            "  {} = {}",
            preview_inline(name),
            registry_value_text(value)
        );
    }
}

fn registry_value_text(value: &crate::registry::Value) -> String {
    use crate::registry::RegistryType;
    match value.value_type {
        RegistryType::Sz | RegistryType::ExpandSz => value
            .as_string()
            .map(|text| preview_inline(&text))
            .unwrap_or_default(),
        RegistryType::Dword | RegistryType::DwordBigEndian => value
            .as_u32()
            .map(|number| number.to_string())
            .unwrap_or_default(),
        RegistryType::Qword => value
            .as_u64()
            .map(|number| number.to_string())
            .unwrap_or_default(),
        RegistryType::MultiSz => value
            .as_multi_string()
            .map(|parts| preview_inline(&parts.join(", ")))
            .unwrap_or_default(),
        _ => {
            let data = value.data();
            let hex: Vec<String> = data[..data.len().min(16)]
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect();
            if data.len() > 16 {
                format!("{}... ({} bytes)", hex.join(" "), data.len())
            } else {
                hex.join(" ")
            }
        }
    }
}

fn pdf_preview(data: &[u8]) -> Option<(&'static str, String)> {
    // Same header search window as the PDF parser itself.
    let window = &data[..data.len().min(1024)];
    if !window.windows(5).any(|bytes| bytes == b"%PDF-") {
        return None;
    }
    let pdf = crate::pdf::Pdf::parse(data).ok()?;
    let metadata = pdf.metadata();
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Version: {}", pdf.version());
    let _ = writeln!(out, "Pages: {}", pdf.page_count());
    let _ = writeln!(out, "Objects: {}", pdf.objects().len());
    if pdf.is_encrypted() {
        out.push_str("Encrypted: yes\n");
    }
    let text = pdf.text_layer();
    let fields = [
        ("Title", metadata.title()),
        ("Author", metadata.author()),
        ("Subject", metadata.subject()),
        ("Keywords", metadata.keywords()),
        ("Creator", metadata.creator()),
        ("Producer", metadata.producer()),
        ("CreationDate", metadata.creation_date()),
        ("ModDate", metadata.modification_date()),
    ];
    for (name, value) in fields {
        if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
            let _ = writeln!(out, "{name}: {}", preview_inline(&value));
        }
    }
    let text = text.trim();
    if !text.is_empty() {
        let shown: String = text.chars().take(MAX_PREVIEW_BYTES).collect();
        let _ = writeln!(out, "Text:\n{}", preview_inline(&shown));
    }
    Some(("PDF document", out))
}

fn plist_preview(data: &[u8]) -> Option<(&'static str, String)> {
    let mut start = 0;
    while start < data.len() && matches!(data[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    let trimmed = &data[start..];
    let is_xml = trimmed.starts_with(b"<?xml") || trimmed.starts_with(b"<plist");
    if !data.starts_with(b"bplist") && !is_xml {
        return None;
    }
    let plist = crate::plist::Plist::parse(data).ok()?;
    use std::fmt::Write as _;
    let format = match plist.format() {
        crate::plist::PlistFormat::Xml => "XML",
        crate::plist::PlistFormat::Binary => "Binary",
    };
    let mut out = String::new();
    let _ = writeln!(out, "Format: {format}");
    plist_preview_value(plist.value(), None, 0, &mut out);
    Some(("Property list", out))
}

fn plist_preview_value(
    value: &crate::plist::Value,
    label: Option<&str>,
    depth: usize,
    out: &mut String,
) {
    use crate::plist::Value as PlistValue;
    use std::fmt::Write as _;
    let indent = "  ".repeat(depth);
    let prefix = label.map_or_else(String::new, |label| format!("{label}: "));
    if depth > PREVIEW_STRUCTURED_DEPTH {
        out.push_str(&format!("{indent}{prefix}...\n"));
        return;
    }
    match value {
        PlistValue::Dict(map) => {
            let _ = writeln!(out, "{indent}{prefix}dict ({} keys)", map.len());
            for (key, child) in map.iter().take(PREVIEW_PLIST_ENTRIES) {
                plist_preview_value(child, Some(key), depth + 1, out);
            }
            if map.len() > PREVIEW_PLIST_ENTRIES {
                let _ = writeln!(out, "{indent}  ...");
            }
        }
        PlistValue::Array(items) => {
            let _ = writeln!(out, "{indent}{prefix}array ({} items)", items.len());
            for (index, child) in items.iter().take(PREVIEW_PLIST_ENTRIES).enumerate() {
                let index = index.to_string();
                plist_preview_value(child, Some(&index), depth + 1, out);
            }
            if items.len() > PREVIEW_PLIST_ENTRIES {
                let _ = writeln!(out, "{indent}  ...");
            }
        }
        PlistValue::String(text) => {
            let _ = writeln!(out, "{indent}{prefix}{}", preview_inline(text));
        }
        PlistValue::Integer(number) => {
            let _ = writeln!(out, "{indent}{prefix}{number}");
        }
        PlistValue::Int128(number) => {
            let _ = writeln!(out, "{indent}{prefix}{number}");
        }
        PlistValue::Real(number) => {
            let _ = writeln!(out, "{indent}{prefix}{number}");
        }
        PlistValue::Bool(flag) => {
            let _ = writeln!(out, "{indent}{prefix}{flag}");
        }
        PlistValue::Data(bytes) => {
            let _ = writeln!(out, "{indent}{prefix}<data {} bytes>", bytes.len());
        }
        PlistValue::Date(seconds) => {
            let _ = writeln!(out, "{indent}{prefix}{seconds}");
        }
        PlistValue::Uid(uid) => {
            let _ = writeln!(out, "{indent}{prefix}uid {uid}");
        }
    }
}

fn zip_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"PK\x03\x04") && !data.starts_with(b"PK\x05\x06") {
        return None;
    }
    let archive = crate::zip::ZipArchive::parse(data).ok()?;
    let entries = archive.entries();
    let uncompressed_total: u64 = entries.iter().fold(0u64, |total, entry| {
        total.saturating_add(entry.uncompressed_size)
    });
    let compressed_total: u64 = entries.iter().fold(0u64, |total, entry| {
        total.saturating_add(entry.compressed_size)
    });
    let encrypted = entries
        .iter()
        .filter(|entry| entry.encryption().is_some())
        .count();
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Entries: {}", entries.len());
    let _ = writeln!(out, "Uncompressed total: {uncompressed_total} bytes");
    let _ = writeln!(out, "Compressed total: {compressed_total} bytes");
    if encrypted > 0 {
        let _ = writeln!(out, "Encrypted entries: {encrypted}");
    }
    if archive.is_zip64() {
        out.push_str("Zip64: yes\n");
    }
    if !archive.comment().trim().is_empty() {
        let _ = writeln!(out, "Comment: {}", preview_inline(archive.comment()));
    }
    for entry in entries.iter().take(PREVIEW_ZIP_ENTRIES) {
        let _ = write!(
            out,
            "- {} ({} bytes, {}",
            preview_inline(&entry.name),
            entry.uncompressed_size,
            entry.method
        );
        if entry.encryption().is_some() {
            out.push_str(", encrypted");
        }
        out.push_str(")\n");
    }
    if entries.len() > PREVIEW_ZIP_ENTRIES {
        out.push_str("...\n");
    }
    Some(("ZIP archive", out))
}

fn pe_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let pe_offset = le_u32(data, 0x3C)? as usize;
    if data.get(pe_offset..pe_offset.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let pe = crate::pe::Pe::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Machine: {} (0x{:04X})",
        pe.machine_name(),
        pe.machine()
    );
    let _ = writeln!(
        out,
        "Subsystem: {} ({})",
        pe.subsystem_name(),
        pe.subsystem()
    );
    let _ = writeln!(
        out,
        "Authenticode: {}",
        pe.verify_authenticode().outcome.name()
    );
    let function_count: usize = pe.imports().iter().map(|dll| dll.functions.len()).sum();
    let _ = writeln!(
        out,
        "Imports: {} DLLs, {function_count} functions",
        pe.imports().len()
    );
    let _ = writeln!(out, "Sections: {}", pe.sections().len());
    for section in pe.sections().iter().take(PREVIEW_PE_SECTIONS) {
        let name = if section.name.is_empty() {
            "(unnamed)".to_string()
        } else {
            preview_inline(&section.name)
        };
        let _ = writeln!(
            out,
            "- {name}: VA 0x{:X}, virtual {}, raw {}",
            section.virtual_address, section.virtual_size, section.size_of_raw_data
        );
    }
    if pe.sections().len() > PREVIEW_PE_SECTIONS {
        out.push_str("...\n");
    }
    for dll in pe.imports().iter().take(PREVIEW_PE_IMPORTS) {
        let _ = writeln!(
            out,
            "- {} ({} functions)",
            preview_inline(&dll.name),
            dll.functions.len()
        );
    }
    if pe.imports().len() > PREVIEW_PE_IMPORTS {
        out.push_str("...\n");
    }
    Some(("PE file", out))
}

fn elf_osabi_name(osabi: u8) -> &'static str {
    match osabi {
        crate::elf::Elf::OSABI_SYSV => "SysV",
        crate::elf::Elf::OSABI_HPUX => "HP-UX",
        crate::elf::Elf::OSABI_NETBSD => "NetBSD",
        crate::elf::Elf::OSABI_LINUX => "Linux",
        crate::elf::Elf::OSABI_SOLARIS => "Solaris",
        crate::elf::Elf::OSABI_FREEBSD => "FreeBSD",
        crate::elf::Elf::OSABI_OPENBSD => "OpenBSD",
        _ => "unknown",
    }
}

fn elf_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"\x7fELF") {
        return None;
    }
    let elf = crate::elf::Elf::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Class: {} ({})",
        elf.class_name(),
        if elf.is_little_endian() {
            "little-endian"
        } else {
            "big-endian"
        }
    );
    let _ = writeln!(out, "Machine: {} ({})", elf.machine_name(), elf.machine());
    let _ = writeln!(
        out,
        "OSABI: {} ({})",
        elf.osabi(),
        elf_osabi_name(elf.osabi())
    );
    let _ = writeln!(out, "Type: {} ({})", elf.file_type_name(), elf.file_type());
    let _ = writeln!(out, "Entry point: 0x{:X}", elf.entry());
    let _ = writeln!(out, "Program headers: {}", elf.program_header_count());
    let _ = writeln!(out, "Sections: {}", elf.section_header_count());
    for segment in elf.segments().iter().take(PREVIEW_ELF_PROGRAMS) {
        let _ = writeln!(
            out,
            "- {} (file {}, memory {})",
            segment.type_name(),
            segment.filesz,
            segment.memsz
        );
    }
    if elf.segments().len() > PREVIEW_ELF_PROGRAMS {
        out.push_str("...\n");
    }
    let mut shown_sections = 0;
    for section in elf.sections() {
        if section.sh_type == crate::elf::Section::SHT_NULL {
            continue;
        }
        if shown_sections >= PREVIEW_ELF_SECTIONS {
            break;
        }
        shown_sections += 1;
        let name = if section.name.is_empty() {
            "(unnamed)".to_string()
        } else {
            preview_inline(&section.name)
        };
        let _ = writeln!(
            out,
            "- {name} ({}, {} bytes)",
            section.type_name(),
            section.size
        );
    }
    Some(("ELF file", out))
}

fn macho_preview(data: &[u8]) -> Option<(&'static str, String)> {
    let is_thin = matches!(
        data.get(..4),
        Some([0xFE, 0xED, 0xFA, 0xCE])
            | Some([0xCE, 0xFA, 0xED, 0xFE])
            | Some([0xFE, 0xED, 0xFA, 0xCF])
            | Some([0xCF, 0xFA, 0xED, 0xFE])
    );
    if !is_thin {
        return None;
    }
    let macho = crate::macho::ThinMachO::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "CPU: {} ({})",
        macho.cpu_name(),
        macho.cpu_subtype_name()
    );
    let _ = writeln!(
        out,
        "File type: {} ({})",
        macho.file_type_name(),
        macho.file_type()
    );
    let _ = writeln!(out, "Load commands: {}", macho.commands().len());
    let _ = writeln!(out, "Sections: {}", macho.sections().len());
    let _ = writeln!(out, "Libraries: {}", macho.dylibs().len());
    let _ = writeln!(out, "Symbols: {}", macho.symbols().len());
    let report = macho.verify_code_signature();
    let outcome = match report.outcome {
        crate::macho::CodeSignatureOutcome::Valid => "valid".to_string(),
        crate::macho::CodeSignatureOutcome::Unsigned => "unsigned".to_string(),
        crate::macho::CodeSignatureOutcome::HashMismatchPage { page } => {
            format!("hash mismatch (page {page})")
        }
        crate::macho::CodeSignatureOutcome::HashMismatchSpecialSlot { slot } => {
            format!("hash mismatch (special slot {slot})")
        }
        crate::macho::CodeSignatureOutcome::SignatureInvalid { reason } => {
            format!("signature invalid ({reason})")
        }
        crate::macho::CodeSignatureOutcome::Unsupported { reason } => {
            format!("unsupported ({reason})")
        }
    };
    let _ = writeln!(out, "Code signature: {outcome}");
    if let Some(identifier) = &report.identifier
        && !identifier.trim().is_empty()
    {
        let _ = writeln!(out, "Identifier: {}", preview_inline(identifier));
    }
    for section in macho.sections().iter().take(PREVIEW_MACHO_SECTIONS) {
        let _ = writeln!(
            out,
            "- {} ({}), {} bytes",
            preview_inline(&section.sectname),
            preview_inline(&section.segname),
            section.size
        );
    }
    if macho.sections().len() > PREVIEW_MACHO_SECTIONS {
        out.push_str("...\n");
    }
    for dylib in macho.dylibs().iter().take(PREVIEW_MACHO_LIBRARIES) {
        let _ = writeln!(out, "- {}", preview_inline(&dylib.name));
    }
    if macho.dylibs().len() > PREVIEW_MACHO_LIBRARIES {
        out.push_str("...\n");
    }
    let mut shown_symbols = 0;
    for symbol in macho.symbols() {
        if shown_symbols >= PREVIEW_MACHO_SYMBOLS {
            break;
        }
        if symbol.name.trim().is_empty() {
            continue;
        }
        shown_symbols += 1;
        let _ = writeln!(out, "- {}", preview_inline(&symbol.name));
    }
    Some(("Mach-O file", out))
}

fn evtx_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if !data.starts_with(b"ElfFile\0") {
        return None;
    }
    let evtx = crate::evtx::Evtx::parse(data).ok()?;
    let records = evtx.records();
    use std::fmt::Write as _;
    let mut out = String::new();
    let header = evtx.header();
    let _ = writeln!(out, "Records: {}", records.len());
    let _ = writeln!(out, "Chunks: {}", evtx.chunks().len());
    let _ = writeln!(
        out,
        "Version: {}.{}",
        header.major_version, header.minor_version
    );
    let format_time = |seconds: u64| {
        crate::inspector::format_unix_time(i64::try_from(seconds).unwrap_or(i64::MAX))
    };
    if let Some(first) = records.first()
        && let Some(timestamp) = first.timestamp
    {
        let _ = writeln!(out, "First: {}", format_time(timestamp));
    }
    if let Some(last) = records.last()
        && let Some(timestamp) = last.timestamp
    {
        let _ = writeln!(out, "Last: {}", format_time(timestamp));
    }
    if let Some(channel) = records
        .iter()
        .find_map(|record| record.channel.as_deref())
        .filter(|channel| !channel.trim().is_empty())
    {
        let _ = writeln!(out, "Channel: {}", preview_inline(channel));
    }
    if let Some(provider) = records
        .iter()
        .find_map(|record| record.provider.as_deref())
        .filter(|provider| !provider.trim().is_empty())
    {
        let _ = writeln!(out, "Provider: {}", preview_inline(provider));
    }
    Some(("EVTX event log", out))
}

fn archive_preview(data: &[u8]) -> Option<(&'static str, String)> {
    let is_cpio = matches!(
        data.get(..6),
        Some(b"070701") | Some(b"070702") | Some(b"070707")
    );
    let is_tar = data.len() >= 512 && &data[257..262] == b"ustar";
    if !is_cpio
        && !is_tar
        && !data.starts_with(b"!<arch>\n")
        && !data.starts_with(b"!<thin>\n")
        && !data.starts_with(b"MSCF")
    {
        return None;
    }
    let archive = crate::tar::Archive::parse(data).ok()?;
    let format = match archive.kind() {
        crate::tar::ArchiveKind::Tar => "TAR archive",
        crate::tar::ArchiveKind::Cpio => "CPIO archive",
        crate::tar::ArchiveKind::Ar => "ar archive",
        crate::tar::ArchiveKind::Cab => "CAB archive",
    };
    let total_size: u64 = archive
        .entries()
        .iter()
        .fold(0u64, |total, entry| total.saturating_add(entry.size));
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Entries: {}", archive.entries().len());
    let _ = writeln!(out, "Total size: {total_size} bytes");
    for entry in archive.entries().iter().take(PREVIEW_ARCHIVE_ENTRIES) {
        let _ = write!(
            out,
            "- {} ({} bytes, {}",
            preview_inline(&entry.path),
            entry.size,
            entry.kind.label()
        );
        if let Some(target) = &entry.link_target {
            let _ = write!(out, " -> {}", preview_inline(target));
        }
        out.push_str(")\n");
    }
    if archive.entries().len() > PREVIEW_ARCHIVE_ENTRIES {
        out.push_str("...\n");
    }
    Some((format, out))
}

fn pcap_preview(data: &[u8]) -> Option<(&'static str, String)> {
    let is_pcap = matches!(
        data.get(..4),
        Some([0xD4, 0xC3, 0xB2, 0xA1])
            | Some([0xA1, 0xB2, 0xC3, 0xD4])
            | Some([0x4D, 0x3C, 0xB2, 0xA1])
            | Some([0xA1, 0xB2, 0x3C, 0x4D])
            | Some([0x0A, 0x0D, 0x0D, 0x0A])
    );
    if !is_pcap {
        return None;
    }
    let capture = crate::pcap::Capture::parse(data).ok()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Format: {}", capture.format().label());
    let _ = writeln!(out, "Interfaces: {}", capture.interfaces().len());
    if let Some(interface) = capture.interfaces().first() {
        let link_type = interface.link_type;
        let _ = writeln!(out, "Link type: {} ({})", link_type, link_type.value());
    }
    let _ = writeln!(out, "Packets: {}", capture.packets().len());
    let flows = capture.flows();
    if !flows.is_empty() {
        let _ = writeln!(out, "Flows: {}", flows.len());
        for flow in flows.iter().take(PREVIEW_PCAP_FLOWS) {
            let _ = writeln!(
                out,
                "- {} -> {} ({}, {} packets, {} bytes)",
                flow.src,
                flow.dst,
                flow.protocol_label(),
                flow.packets,
                flow.bytes
            );
        }
        if flows.len() > PREVIEW_PCAP_FLOWS {
            out.push_str("...\n");
        }
    }
    Some(("Packet capture", out))
}

fn esedb_preview(data: &[u8]) -> Option<(&'static str, String)> {
    if data.get(4..8) != Some([0xEF, 0xCD, 0xAB, 0x89].as_slice()) {
        return None;
    }
    let db = crate::esedb::EseDb::parse(data).ok()?;
    let tables = db.tables();
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Page size: {} bytes", db.page_size());
    let _ = writeln!(out, "Pages: {}", db.page_count());
    let _ = writeln!(out, "Format version: 0x{:X}", db.version());
    let _ = writeln!(out, "State: {}", db.state().label());
    let _ = writeln!(out, "Tables: {}", tables.len());
    for table in tables.iter().take(PREVIEW_ESEDB_TABLES) {
        let _ = writeln!(
            out,
            "- {} ({} columns, {} rows)",
            preview_inline(&table.name),
            table.columns.len(),
            table.row_count
        );
    }
    if tables.len() > PREVIEW_ESEDB_TABLES {
        out.push_str("...\n");
    }
    Some(("ESE database", out))
}

/// Whether the first block of `text` reads as mail headers: at least two
/// recognised headers, including a subject and a From or To. An mbox `From `
/// separator line before the headers is allowed.
fn looks_like_email(text: &str) -> bool {
    let mut recognised = 0;
    let mut has_subject = false;
    let mut has_from_or_to = false;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if recognised == 0 && line.starts_with("From ") {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            break;
        };
        let name = name.trim();
        if name.is_empty() || name.contains(' ') {
            break;
        }
        match name.to_ascii_lowercase().as_str() {
            "from"
            | "to"
            | "cc"
            | "bcc"
            | "subject"
            | "date"
            | "message-id"
            | "mime-version"
            | "content-type"
            | "content-transfer-encoding"
            | "reply-to"
            | "in-reply-to"
            | "references"
            | "x-mailer"
            | "return-path" => {
                recognised += 1;
                has_subject |= name.eq_ignore_ascii_case("subject");
                has_from_or_to |=
                    name.eq_ignore_ascii_case("from") || name.eq_ignore_ascii_case("to");
            }
            _ => {}
        }
    }
    recognised >= 2 && has_subject && has_from_or_to
}

fn email_preview(data: &[u8]) -> Option<(&'static str, String)> {
    let mailbox = crate::email::Mailbox::parse(data).ok()?;
    let message = mailbox.messages.first()?;
    use std::fmt::Write as _;
    let mut out = String::new();
    if mailbox.messages.len() > 1 {
        let _ = writeln!(out, "Messages: {}", mailbox.messages.len());
    }
    let headers = [
        ("From", &message.from),
        ("To", &message.to),
        ("Cc", &message.cc),
        ("Subject", &message.subject),
        ("Date", &message.date),
        ("Message-ID", &message.message_id),
    ];
    for (name, value) in headers {
        if !value.trim().is_empty() {
            let _ = writeln!(out, "{name}: {}", preview_inline(value));
        }
    }
    let body = if !message.body.trim().is_empty() {
        message.body.as_str()
    } else {
        message.html_body.as_str()
    };
    if !body.trim().is_empty() {
        let _ = writeln!(out, "\n{body}");
    }
    for attachment in message.attachments.iter().take(8) {
        let name = if attachment.name.is_empty() {
            "(unnamed)"
        } else {
            attachment.name.as_str()
        };
        let _ = writeln!(
            out,
            "Attachment: {} ({}, {} bytes)",
            preview_inline(name),
            preview_inline(&attachment.mime_type),
            attachment.data.len()
        );
    }
    Some(("E-mail", out))
}

enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    /// The raw token, quotes and escapes included.
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn parse(&mut self) -> Option<JsonValue> {
        self.skip_ws();
        let value = self.value(0)?;
        self.skip_ws();
        (self.pos == self.bytes.len()).then_some(value)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > PREVIEW_JSON_DEPTH {
            return None;
        }
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(JsonValue::String),
            b't' => self.literal("true").map(|()| JsonValue::Bool(true)),
            b'f' => self.literal("false").map(|()| JsonValue::Bool(false)),
            b'n' => self.literal("null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn literal(&mut self, literal: &str) -> Option<()> {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Some(())
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<String> {
        let start = self.pos;
        self.pos += 1;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    self.pos += 1;
                    return std::str::from_utf8(&self.bytes[start..self.pos])
                        .ok()
                        .map(str::to_string);
                }
                b'\\' => {
                    self.pos += 1;
                    match self.peek()? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                            self.pos += 1;
                        }
                        b'u' => {
                            let digits = self.bytes.get(self.pos + 1..self.pos + 5)?;
                            if !digits.iter().all(|byte| byte.is_ascii_hexdigit()) {
                                return None;
                            }
                            self.pos += 5;
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => self.pos += 1,
            }
        }
        None
    }

    fn number(&mut self) -> Option<String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return None;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .map(str::to_string)
    }

    fn array(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn object(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek()? != b'"' {
                return None;
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.value(depth + 1)?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonValue::Object(entries));
                }
                _ => return None,
            }
        }
    }
}

fn json_preview(text: &str) -> Option<(&'static str, String)> {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let value = parser.parse()?;
    let mut out = String::new();
    json_write(&value, 0, &mut out);
    out.push('\n');
    Some(("JSON", out))
}

fn json_write(value: &JsonValue, depth: usize, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        JsonValue::Number(number) | JsonValue::String(number) => out.push_str(number),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            let inner = "  ".repeat(depth + 1);
            out.push_str("[\n");
            for (index, item) in items.iter().enumerate() {
                out.push_str(&inner);
                json_write(item, depth + 1, out);
                if index + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            let inner = "  ".repeat(depth + 1);
            out.push_str("{\n");
            for (index, (key, item)) in entries.iter().enumerate() {
                out.push_str(&inner);
                out.push_str(key);
                out.push_str(": ");
                json_write(item, depth + 1, out);
                if index + 1 < entries.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push('}');
        }
    }
}

fn csv_preview(text: &str) -> Option<(&'static str, String)> {
    let mut rows = csv_parse_rows(text)?;
    while rows.len() > 1
        && rows
            .last()
            .is_some_and(|row| row.len() == 1 && row[0].trim().is_empty())
    {
        rows.pop();
    }
    if rows.len() < 2 {
        return None;
    }
    let width = rows[0].len();
    if width < 2 || rows.iter().any(|row| row.len() != width) {
        return None;
    }
    let header_ok = rows[0].iter().all(|cell| {
        let cell = cell.trim();
        !cell.is_empty()
            && cell.chars().count() <= 32
            && cell
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | ' '))
            && cell.chars().any(|ch| ch.is_alphabetic())
    });
    if !header_ok {
        return None;
    }
    let mut out = String::new();
    for row in &rows {
        let cells: Vec<String> = row.iter().map(|cell| preview_inline(cell)).collect();
        out.push_str(&cells.join(" | "));
        out.push('\n');
    }
    Some(("CSV table", out))
}

/// Parse at most [`PREVIEW_CSV_ROWS`] comma-separated rows, honouring quoted
/// cells. A row is only returned for a terminated line or a final line with
/// content, so a trailing newline does not invent a row.
fn csv_parse_rows(text: &str) -> Option<Vec<Vec<String>>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cell.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(ch);
            }
            continue;
        }
        match ch {
            '"' if cell.is_empty() => in_quotes = true,
            '"' => cell.push(ch),
            ',' => row.push(std::mem::take(&mut cell)),
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
                if rows.len() >= PREVIEW_CSV_ROWS {
                    return Some(rows);
                }
            }
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    row.push(std::mem::take(&mut cell));
                    rows.push(std::mem::take(&mut row));
                    if rows.len() >= PREVIEW_CSV_ROWS {
                        return Some(rows);
                    }
                }
            }
            _ => cell.push(ch),
        }
    }
    if in_quotes {
        return None;
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    Some(rows)
}

/// The image type and dimensions when `data` starts with a known image
/// signature.
fn image_magic(data: &[u8]) -> Option<(&'static str, Option<(u32, u32)>)> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        let dimensions = be_u32(data, 16).zip(be_u32(data, 20));
        return Some(("PNG", dimensions));
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("JPEG", None));
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        let dimensions = le_u16(data, 6)
            .zip(le_u16(data, 8))
            .map(|(width, height)| (u32::from(width), u32::from(height)));
        return Some(("GIF", dimensions));
    }
    if data.starts_with(b"BM")
        && matches!(le_u32(data, 14), Some(12 | 40 | 52 | 56 | 64 | 108 | 124))
    {
        let dimensions = le_i32(data, 18)
            .zip(le_i32(data, 22))
            .map(|(width, height)| (width.unsigned_abs(), height.unsigned_abs()));
        return Some(("BMP", dimensions));
    }
    if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        return Some(("TIFF", None));
    }
    if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        return Some(("WEBP", None));
    }
    if data.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Some(("ICO", None));
    }
    None
}

/// The bytes as text when they look like text: no NUL, few control bytes,
/// and either valid UTF-8 or plain 7-bit ASCII.
fn text_body(data: &[u8]) -> Option<String> {
    if data.contains(&0) {
        return None;
    }
    let control = data
        .iter()
        .filter(|byte| **byte < 0x20 && !matches!(**byte, b'\n' | b'\r' | b'\t'))
        .count();
    if control * 10 > data.len() {
        return None;
    }
    match std::str::from_utf8(data) {
        Ok(text) => Some(text.to_string()),
        // Only an incomplete character at the end, from the preview cap.
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&data[..error.valid_up_to()])
                .ok()
                .map(str::to_string)
        }
        Err(_) if data.iter().all(|byte| *byte < 0x80) => {
            Some(String::from_utf8_lossy(data).into_owned())
        }
        Err(_) => None,
    }
}

/// Offset, hex bytes and ASCII of each row of `bytes`.
fn hex_dump(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(PREVIEW_ROW_BYTES).enumerate() {
        let _ = write!(out, "{:08X}  ", row * PREVIEW_ROW_BYTES);
        for byte in chunk {
            let _ = write!(out, "{byte:02X} ");
        }
        for _ in chunk.len()..PREVIEW_ROW_BYTES {
            out.push_str("   ");
        }
        out.push_str(" |");
        for byte in chunk {
            out.push(crate::encoding::printable_ascii(*byte));
        }
        out.push_str("|\n");
    }
    out
}

fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    let raw: [u8; 2] = data.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn le_i32(data: &[u8], at: usize) -> Option<i32> {
    let raw: [u8; 4] = data.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(raw))
}

// ---------------------------------------------------------------------------
// Case tree and tag colours
// ---------------------------------------------------------------------------

/// Most events one source group shows in the case tree.
pub const CASE_TREE_MAX_EVENTS: usize = 100;
/// Most evidence items the case tree shows.
pub const CASE_TREE_MAX_EVIDENCE: usize = 500;
/// Most audit entries the case tree shows.
pub const CASE_TREE_MAX_AUDIT: usize = 200;
/// Longest text one case tree row keeps.
pub const CASE_TREE_MAX_TEXT: usize = 160;

/// One row of the case tree panel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaseTreeRow {
    /// Stable id for selection.
    pub id: String,
    pub label: String,
    pub detail: String,
    pub tags: Vec<String>,
    pub hashes: Vec<String>,
    /// Byte offset to jump to, when the row names one.
    pub offset: Option<usize>,
    /// Evidence id the row selects in the case dialog.
    pub evidence: Option<String>,
}

/// A titled group of case tree rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaseTreeSection {
    pub title: String,
    pub rows: Vec<CaseTreeRow>,
}

/// Build the case tree from the case model: metadata, evidence with tags and
/// hashes, timeline events grouped by source, passwords with hidden secrets,
/// examiners and the audit log.
///
/// Long lists are capped by [`CASE_TREE_MAX_EVENTS`] and
/// [`CASE_TREE_MAX_AUDIT`], with a row saying how much was left out.
pub fn case_tree(case: &Case) -> Vec<CaseTreeSection> {
    let mut sections = Vec::new();

    let created = crate::inspector::format_unix_time(case.created);
    let mut metadata = CaseTreeSection {
        title: "Case".to_string(),
        rows: vec![
            CaseTreeRow {
                id: "case:name".to_string(),
                label: case.name.clone(),
                detail: format!(
                    "{} evidence · {} event(s)",
                    case.evidence.len(),
                    case.events.len()
                ),
                ..CaseTreeRow::default()
            },
            CaseTreeRow {
                id: "case:examiner".to_string(),
                label: format!(
                    "Examiner: {}",
                    if case.examiner.is_empty() {
                        "-"
                    } else {
                        &case.examiner
                    }
                ),
                detail: format!("created {created}"),
                ..CaseTreeRow::default()
            },
        ],
    };
    if !case.notes.is_empty() {
        metadata.rows.push(CaseTreeRow {
            id: "case:notes".to_string(),
            label: "Notes".to_string(),
            detail: clipped_text(&case.notes, CASE_TREE_MAX_TEXT),
            ..CaseTreeRow::default()
        });
    }
    sections.push(metadata);

    let mut evidence_section = CaseTreeSection {
        title: format!("Evidence ({})", case.evidence.len()),
        rows: Vec::new(),
    };
    for evidence in case.evidence.values().take(CASE_TREE_MAX_EVIDENCE) {
        evidence_section.rows.push(CaseTreeRow {
            id: format!("evidence:{}", evidence.id),
            label: format!("{}  {}", evidence.id, evidence.name),
            detail: format!(
                "{} · {} · {}",
                format_bytes(evidence.size),
                evidence.kind.label(),
                evidence.source.display()
            ),
            tags: evidence.tags.iter().cloned().collect(),
            hashes: evidence
                .hashes
                .iter()
                .map(|(algorithm, digest)| format!("{} {digest}", algorithm.label()))
                .collect(),
            offset: None,
            evidence: Some(evidence.id.clone()),
        });
    }
    if case.evidence.len() > CASE_TREE_MAX_EVIDENCE {
        evidence_section.rows.push(CaseTreeRow {
            id: "evidence:more".to_string(),
            label: format!(
                "… {} more item(s)",
                case.evidence.len() - CASE_TREE_MAX_EVIDENCE
            ),
            ..CaseTreeRow::default()
        });
    }
    sections.push(evidence_section);

    // Timeline grouped by source.
    let mut by_source: std::collections::BTreeMap<String, Vec<&TimelineEvent>> =
        std::collections::BTreeMap::new();
    for event in case.timeline_sorted() {
        by_source
            .entry(event.source.clone())
            .or_default()
            .push(event);
    }
    for (source, events) in by_source {
        let mut rows = Vec::new();
        for (number, event) in events.iter().take(CASE_TREE_MAX_EVENTS).enumerate() {
            rows.push(CaseTreeRow {
                id: format!("event:{source}:{number}"),
                label: format!(
                    "{}  {}",
                    crate::inspector::format_unix_time(event.timestamp),
                    clipped_text(&event.subject, CASE_TREE_MAX_TEXT)
                ),
                detail: format!(
                    "{}: {}",
                    event.kind.label(),
                    clipped_text(&event.detail, CASE_TREE_MAX_TEXT)
                ),
                offset: offset_in_text(&event.detail).or_else(|| offset_in_text(&event.subject)),
                ..CaseTreeRow::default()
            });
        }
        if events.len() > CASE_TREE_MAX_EVENTS {
            rows.push(CaseTreeRow {
                id: format!("event:{source}:more"),
                label: format!("… {} more event(s)", events.len() - CASE_TREE_MAX_EVENTS),
                ..CaseTreeRow::default()
            });
        }
        sections.push(CaseTreeSection {
            title: format!("Timeline · {source} ({})", events.len()),
            rows,
        });
    }

    // Passwords: the secret is never read, let alone shown.
    let passwords = case.passwords();
    if !passwords.is_empty() {
        let mut section = CaseTreeSection {
            title: format!("Passwords ({})", passwords.len()),
            rows: Vec::new(),
        };
        for entry in passwords {
            section.rows.push(CaseTreeRow {
                id: format!("password:{}", entry.id),
                label: format!("{}  {}", entry.id, entry.subject),
                detail: format!(
                    "{} · {} · secret hidden · {}",
                    entry.username,
                    entry.source,
                    clipped_text(&entry.note, CASE_TREE_MAX_TEXT)
                ),
                ..CaseTreeRow::default()
            });
        }
        sections.push(section);
    }

    if !case.examiners.is_empty() {
        let mut section = CaseTreeSection {
            title: format!("Examiners ({})", case.examiners.len()),
            rows: Vec::new(),
        };
        for examiner in &case.examiners {
            section.rows.push(CaseTreeRow {
                id: format!("examiner:{}", examiner.id),
                label: format!("{} ({})", examiner.name, examiner.role.label()),
                detail: if case.active_examiner.as_deref() == Some(examiner.id.as_str()) {
                    "active".to_string()
                } else {
                    String::new()
                },
                ..CaseTreeRow::default()
            });
        }
        sections.push(section);
    }

    // Audit log, newest first.
    if !case.audit.is_empty() {
        let mut section = CaseTreeSection {
            title: format!("Audit log ({})", case.audit.len()),
            rows: Vec::new(),
        };
        for (number, entry) in case
            .audit
            .iter()
            .rev()
            .take(CASE_TREE_MAX_AUDIT)
            .enumerate()
        {
            section.rows.push(CaseTreeRow {
                id: format!("audit:{number}"),
                label: format!(
                    "{}  {}",
                    crate::inspector::format_unix_time(entry.timestamp),
                    entry.action
                ),
                detail: format!(
                    "{}: {}",
                    entry.actor,
                    clipped_text(&entry.detail, CASE_TREE_MAX_TEXT)
                ),
                offset: offset_in_text(&entry.detail),
                ..CaseTreeRow::default()
            });
        }
        if case.audit.len() > CASE_TREE_MAX_AUDIT {
            section.rows.push(CaseTreeRow {
                id: "audit:more".to_string(),
                label: format!(
                    "… {} more entr(ies)",
                    case.audit.len() - CASE_TREE_MAX_AUDIT
                ),
                ..CaseTreeRow::default()
            });
        }
        sections.push(section);
    }

    sections
}

/// The first `0x` hex offset named in `text`, for jumping from a case row.
pub fn offset_in_text(text: &str) -> Option<usize> {
    let start = text.find("0x").or_else(|| text.find("0X"))?;
    let digits: String = text[start + 2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    usize::from_str_radix(&digits, 16).ok()
}

/// `text` cut to at most `max_chars` characters, ending in `…` when cut.
pub fn clipped_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Colours assigned to evidence tags, picked by hashing the tag.
const TAG_COLORS: [egui::Color32; 8] = [
    egui::Color32::from_rgb(0xC0, 0x39, 0x2B),
    egui::Color32::from_rgb(0xD3, 0x54, 0x00),
    egui::Color32::from_rgb(0x9A, 0x7D, 0x00),
    egui::Color32::from_rgb(0x2E, 0x7D, 0x32),
    egui::Color32::from_rgb(0x00, 0x69, 0x91),
    egui::Color32::from_rgb(0x39, 0x49, 0xAB),
    egui::Color32::from_rgb(0x7B, 0x1F, 0xA2),
    egui::Color32::from_rgb(0xA1, 0x17, 0x49),
];

/// A stable colour for an evidence tag, the same in every run and theme.
pub fn tag_color(tag: &str) -> egui::Color32 {
    // FNV-1a keeps nearby tag names apart.
    let mut hash = 2_166_136_261u32;
    for byte in tag.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(16_777_619);
    }
    TAG_COLORS[(hash as usize) % TAG_COLORS.len()]
}

/// Readable text colour on a tag chip of `background`.
pub fn tag_text_color(background: egui::Color32) -> egui::Color32 {
    let brightness = (u32::from(background.r()) * 299
        + u32::from(background.g()) * 587
        + u32::from(background.b()) * 114)
        / 1000;
    if brightness > 140 {
        egui::Color32::BLACK
    } else {
        egui::Color32::WHITE
    }
}

// ---------------------------------------------------------------------------
// User manual
// ---------------------------------------------------------------------------

/// Longest manual search query kept, in characters.
pub const MANUAL_MAX_QUERY: usize = 128;
/// Most sections a manual search returns.
pub const MANUAL_MAX_RESULTS: usize = 64;

/// One section of the in-app user manual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualSection {
    pub title: &'static str,
    pub description: &'static str,
    pub steps: &'static [&'static str],
    pub shortcuts: &'static [&'static str],
    /// Where the feature lives in the menu bar.
    pub menu: &'static str,
}

/// The user manual, as data. Every menu action names one of these titles.
pub const MANUAL_SECTIONS: &[ManualSection] = &[
    ManualSection {
        title: "Open, save and recent files",
        description: "Open files, disk images and devices, save edits, and reopen recent files.",
        steps: &[
            "File → Open… (Ctrl+O), or drop a file on the window.",
            "Recent files lists the last ten paths.",
            "Save writes the tab back; Save as… picks a new path.",
            "Revert discards the edits and reloads from disk.",
        ],
        shortcuts: &["Ctrl+O", "Ctrl+S", "Ctrl+Shift+S"],
        menu: "File",
    },
    ManualSection {
        title: "Editing modes and nibble entry",
        description: "Overwrite or insert mode, and WinHex-style nibble editing in the hex column.",
        steps: &[
            "Click a byte or move with the arrow keys.",
            "Type two hex digits to replace a byte; the first digit sets the high nibble.",
            "Insert toggles insert mode; Tab switches between the hex and ASCII columns.",
        ],
        shortcuts: &["Insert", "Tab"],
        menu: "Edit → Insert mode",
    },
    ManualSection {
        title: "Selection, clipboard and paste",
        description: "Select byte ranges and move them through the clipboard.",
        steps: &[
            "Drag or Shift+click to select; Shift+arrows extends the selection.",
            "Ctrl+A selects all; Esc deselects.",
            "Ctrl+C copies hex, Ctrl+Shift+C copies text, Ctrl+X cuts.",
            "Ctrl+V pastes and detects hex; Ctrl+Shift+V forces hex, Paste as text forces text.",
            "Tools → Convert data… encodes or decodes text in the chosen charset.",
        ],
        shortcuts: &[
            "Ctrl+A",
            "Ctrl+C",
            "Ctrl+Shift+C",
            "Ctrl+X",
            "Ctrl+V",
            "Ctrl+Shift+V",
        ],
        menu: "Edit",
    },
    ManualSection {
        title: "Undo and redo",
        description: "Every edit is undoable, including multi-byte replacements.",
        steps: &[
            "Ctrl+Z undoes the last edit and moves the cursor to it.",
            "Ctrl+Y (or Ctrl+Shift+Z) redoes it.",
        ],
        shortcuts: &["Ctrl+Z", "Ctrl+Y"],
        menu: "Edit",
    },
    ManualSection {
        title: "Fill and modify",
        description: "Overwrite a range with a repeating pattern.",
        steps: &[
            "Select the target bytes, or nothing for the whole file.",
            "Edit → Fill… and enter a hex pattern such as 00 FF.",
            "Fill replaces the selection or the whole file.",
        ],
        shortcuts: &[],
        menu: "Edit → Fill…",
    },
    ManualSection {
        title: "Search and replace",
        description: "Find and replace hex, text or regular expressions.",
        steps: &[
            "Search → Find… (Ctrl+F).",
            "Pick Hex, Text (with an encoding) or Regex; Text can ignore case.",
            "Find next/previous or Find all; Replace and Replace all rewrite matches.",
            "F3 and F4 repeat the search forward and backward.",
            "Search → Go to offset… jumps to 0x10, 16 or +5 / -5.",
        ],
        shortcuts: &["Ctrl+F", "Ctrl+H", "F3", "F4", "Ctrl+G"],
        menu: "Search",
    },
    ManualSection {
        title: "Indexed search and hit list",
        description: "Run boolean, phrase and proximity queries and read one snippet per hit.",
        steps: &[
            "Search → Search indexed…",
            "Enter a query such as alpha AND beta, \"exact phrase\", OR, NOT or NEAR/5.",
            "Search runs off the UI thread; Cancel stops it.",
            "Filter the hit list by term, name, score or offset, then Jump to a hit or export the filtered rows as CSV.",
        ],
        shortcuts: &[],
        menu: "Search → Search indexed…",
    },
    ManualSection {
        title: "Bookmarks",
        description: "Mark offsets and return to them.",
        steps: &[
            "Tools → Manage bookmarks…",
            "Name a mark and add it at the cursor.",
            "Click an offset to jump; remove marks you no longer need.",
            "Search → Next bookmark / Previous bookmark walks them.",
        ],
        shortcuts: &[],
        menu: "Tools → Manage bookmarks…",
    },
    ManualSection {
        title: "Templates and WinHex templates",
        description: "Describe structures with the built-in template language or a WinHex .tpl.",
        steps: &[
            "Tools → Apply structure template…",
            "Pick a built-in or edit the template source, then Apply.",
            "The WinHex template tab loads a .tpl and evaluates it.",
            "Tools → Run WinHex script… runs a .tpl/.hh script against the buffer and applies its edits in memory; Save writes them.",
            "Click a field offset to jump to it.",
        ],
        shortcuts: &[],
        menu: "Tools → Apply structure template…",
    },
    ManualSection {
        title: "Data inspector",
        description: "Interpret the bytes at the cursor as numbers, dates and characters.",
        steps: &[
            "View → Data inspector, or the Inspector toolbar toggle.",
            "Move the cursor; the panel shows 16 bytes in many interpretations.",
        ],
        shortcuts: &[],
        menu: "View → Data inspector",
    },
    ManualSection {
        title: "Checksums and hashes",
        description: "Compute CRC-16, CRC-32, Adler-32, MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512 and RIPEMD-160, plus TLSH when the data yields one.",
        steps: &[
            "Tools → Compute checksums…",
            "Choose Whole file or Selection and press Compute.",
            "Copy a digest, or Copy all for every algorithm.",
        ],
        shortcuts: &[],
        menu: "Tools → Compute checksums…",
    },
    ManualSection {
        title: "Compare files",
        description: "Show the differences between the active document and another file.",
        steps: &[
            "Tools → Compare files…",
            "Browse for the other file and press Compare.",
            "Click a differing block to jump to its offset.",
        ],
        shortcuts: &[],
        menu: "Tools → Compare files…",
    },
    ManualSection {
        title: "File analysis and steganography",
        description: "Identify the file type and look for hidden data.",
        steps: &[
            "Tools → Analyze file…",
            "The dialog shows the type, MIME, details and steganography indicators.",
            "Click an indicator to jump to its offset; Copy report keeps the text.",
            "View → Disassembly panel decodes the bytes at the cursor; click a line to jump.",
            "The disassembly picker lists every target variant: AArch64, AArch32, RISC-V RV64/RV32, MIPS, PowerPC 32/64 and NDS32 in both little-endian and big-endian forms; x86-64, i386, LoongArch64/32 and nanoMIPS little-endian only; s390x big-endian only; Alpha little-endian.",
        ],
        shortcuts: &[],
        menu: "Tools → Analyze file…",
    },
    ManualSection {
        title: "Media analysis: OCR, skin tones and video frames",
        description: "Read text from images, score skin tones and pull frames out of videos.",
        steps: &[
            "Tools → Run OCR… recognises the active image with Tesseract; pick the language, page mode and output format.",
            "The OCR table lists page, block, line and confidence; Insert text as new document keeps the text.",
            "Tools → Analyze file… shows a skin-tone hint for BMP and PNG images.",
            "Tools → Extract video frames… writes PNG frames around a time with ffmpeg and opens one as a tab.",
        ],
        shortcuts: &[],
        menu: "Tools",
    },
    ManualSection {
        title: "Deleted-file recovery",
        description: "List deleted and reconstructed entries of an image, filter them, preview them and recover them to a directory.",
        steps: &[
            "Tools → Recover deleted files…, choose an image and press Load.",
            "Filter by name, extension and size; Deleted only hides live entries.",
            "Tick Tree to group the filtered entries into a directory tree; entries whose parent chain is unknown collect under an <unknown> bucket.",
            "Click an entry to preview its first 4 KiB.",
            "Choose an output directory and press Recover all: files are written there, never over the source image.",
        ],
        shortcuts: &[],
        menu: "Tools → Recover deleted files…",
    },
    ManualSection {
        title: "Log viewer",
        description: "Read journald journals, macOS unified logs and PCAP captures.",
        steps: &[
            "Tools → Open log file…",
            "Pick the log kind, choose a file and press Load.",
            "journald shows messages, the unified log shows process/subsystem/message, and PCAP shows flows, streams, HTTP, DNS and TLS.",
            "For journald the header line also reports hash-chain verification: valid (with the object count checked) or INVALID with the hash-mismatch, broken-link and bad-object counts.",
        ],
        shortcuts: &[],
        menu: "Tools → Open log file…",
    },
    ManualSection {
        title: "Volume journals",
        description: "Replay NTFS $LogFile/$UsnJrnl:$J and ext4 jbd2 journals into a merged activity view.",
        steps: &[
            "Tools → Volume journals…, or press Journals… in the Filesystem browser.",
            "Load an NTFS or ext image; the view lists merged $LogFile, $UsnJrnl, MFT and ext journal activity.",
            "Filter by source to focus on one journal; warnings report missing or damaged streams.",
            "A $LogFile row naming a file has Apply redo and Apply undo buttons in the Apply column; each applies that file's $LogFile operations to its current bytes, then offers the result to save to a file you choose, and reports the operation count, the size change, the SHA-256 and the written path. Nonresident writes that cannot be attributed to the file are reported as a warning and not applied.",
        ],
        shortcuts: &[],
        menu: "Tools → Volume journals…",
    },
    ManualSection {
        title: "Block editing",
        description: "Work on a rectangular block of rows and columns.",
        steps: &[
            "Edit → Block panel… sets the start, end, columns and fill pattern (defaults: the cursor and one row).",
            "Copy, Fill, Replace, Insert and Delete act through the block APIs; Replace and Insert read the clipboard.",
            "Block mode makes Ctrl+C copy the block and Ctrl+V replace it.",
        ],
        shortcuts: &["Ctrl+C", "Ctrl+V"],
        menu: "Edit → Block panel…",
    },
    ManualSection {
        title: "Byte histogram and entropy",
        description: "See byte frequencies, common digrams, entropy and byte classes.",
        steps: &[
            "Tools → Byte histogram…",
            "Refresh analyzes the document, or the selection with Selection only.",
            "Bars show each byte's frequency; the sparkline shows entropy per block.",
        ],
        shortcuts: &[],
        menu: "Tools → Byte histogram…",
    },
    ManualSection {
        title: "Data processor",
        description: "Chain transformations and preview them without touching the document.",
        steps: &[
            "Tools → Data processor…",
            "Pick an operation, set its parameter and press Add; the chain runs top to bottom.",
            "Preview processes the selection or document into the preview pane.",
            "Apply as new document opens the result in a new tab; Graph → text and Text → graph move the chain to and from text.",
        ],
        shortcuts: &[],
        menu: "Tools → Data processor…",
    },
    ManualSection {
        title: "Ingest runner",
        description: "Run the ingest modules over a file or directory.",
        steps: &[
            "Tools → Run ingest…",
            "Choose a file or directory and the modules: file type, hashes, artifacts and timeline.",
            "Run starts it in the background; the progress bar and Cancel control it.",
            "The records list what each module found.",
        ],
        shortcuts: &[],
        menu: "Tools → Run ingest…",
    },
    ManualSection {
        title: "Memory analysis",
        description: "List processes and modules from a memory dump, including hidden processes.",
        steps: &[
            "Tools → Analyze memory dump…",
            "Choose a dump (crash dump, minidump or raw image) and press Analyze.",
            "The panel lists processes with pid, parent, confidence and hidden markers, plus loaded modules.",
            "Jump moves to a process's EPROCESS offset; hidden processes are those missing from the active list.",
        ],
        shortcuts: &[],
        menu: "Tools → Analyze memory dump…",
    },
    ManualSection {
        title: "Disk images, devices and the read limit",
        description: "Open raw devices read-only and choose how much of them is read.",
        steps: &[
            "Open a device like any file, or drop it on the window.",
            "File → Device read limit picks 64 MiB to 4 GiB, or Unlimited (whole device).",
            "Zero means the whole device; a source of unknown size keeps the default cap.",
            "Devices stay read-only; blocked writes are recorded and shown in the status bar, and the sector size is shown when sysfs reports it.",
            "Tools → Convert image format… rewrites an image as raw, EWF, AFF4, VHD, VHDX, VDI, VMDK or QCOW2.",
            "File → Open remote device… connects to an NBD server and opens the export read-only.",
        ],
        shortcuts: &[],
        menu: "File → Device read limit",
    },
    ManualSection {
        title: "Filesystem browser and parser tree",
        description: "Walk volumes recognised by magic - FAT/exFAT, ext2/3/4, NTFS, HFS/HFS+, APFS, btrfs, XFS, ISO 9660, UDF, SquashFS, JFS, HPFS, ReiserFS, Reiser4, UFS, QNX, JFFS2, F2FS, Minix, ZFS, UBI/UBIFS, and assembled LVM/LDM/md RAID volumes - plus volume snapshots and partitions.",
        steps: &[
            "Tools → Open image… reads an image and lists its entries.",
            "Select an entry to preview its first 4 KiB.",
            "Tools → Show parser tree… shows filesystems, NTFS, VSS snapshots and partition tables as a tree; Jump goes to an offset.",
            "PE/COFF nodes carry an Authenticode outcome leaf, and Mach-O nodes a Code signature leaf: valid, unsigned/no signature, hash or digest mismatch, invalid, malformed or unsupported, as the check finds.",
        ],
        shortcuts: &[],
        menu: "Tools → Open image…",
    },
    ManualSection {
        title: "Carving and extraction",
        description: "Find embedded files by signature and extract them.",
        steps: &[
            "Open the container document.",
            "Tools → Open forensics…, then Scan for files.",
            "Click a carved file to jump to it, or Extract all… to write them to a folder.",
        ],
        shortcuts: &[],
        menu: "Tools → Open forensics…",
    },
    ManualSection {
        title: "Hash sets",
        description: "Match a document's digests against known-good or known-bad hash sets.",
        steps: &[
            "Tools → Compute checksums… gives the file's digests.",
            "A hash set is a list of known digests; a match flags the file as known-good or known-bad.",
            "In Case → Run case workflow…, Save hash DB… writes the held or named hash set as a bucket database in a folder, and Load hash DB… loads one back for classification.",
        ],
        shortcuts: &[],
        menu: "Tools → Compute checksums…",
    },
    ManualSection {
        title: "Encryption and unlocking",
        description: "Inspect encrypted volumes and containers.",
        steps: &[
            "Open an encrypted image (LUKS, BitLocker, FileVault, VeraCrypt).",
            "Analyze image… reports the encryption it finds.",
            "File → Unlock encrypted file… detects LUKS, BitLocker, FileVault/APFS, VeraCrypt/TrueCrypt, Office, PDF, ZIP, RAR, EWF, PST and SQLCipher SQLite and tries the password or the password list.",
            "VeraCrypt PIM, hash and cascade can be narrowed; the unlocked content opens in a new tab.",
            "Unlocking runs in the background with a progress bar and Cancel in the status bar.",
            "Unlocked content is handled read-only, like any device.",
        ],
        shortcuts: &[],
        menu: "Tools → Analyze image…",
    },
    ManualSection {
        title: "Case management",
        description: "Keep evidence, timeline events, passwords, annotations and the audit log in one case file.",
        steps: &[
            "Case → Open case & timeline…, then Create or Open a .hxc case.",
            "Add the active document as evidence; tag and annotate items.",
            "Extract timeline events from a document or from the evidence files.",
            "The case tree lists passwords with their secrets hidden, examiners and the audit log that records every change.",
            "Case → Export case report… writes HTML; Export portable case… writes a self-contained package.",
            "Case → Run case workflow… classifies evidence against a hash set and hunts with Sigma and YARA rules, then adds the results to the timeline.",
            "The workflow window's Save hash DB… and Load hash DB… save or load the hash set as a bucket database in a folder.",
        ],
        shortcuts: &[],
        menu: "Case",
    },
    ManualSection {
        title: "Gallery, calendar and preview",
        description: "Collect embedded images, see timeline activity per day, and preview items.",
        steps: &[
            "Case → Browse gallery… lists embedded images.",
            "Click a thumbnail to preview it; Jump goes to its offset, Extract… writes them out.",
            "The preview pane summarises recognised structured files as bounded text: ZIP, PE (with its Authenticode outcome), ELF, Mach-O (with its code-signature result), EVTX, TAR/CPIO (and ar/CAB), PCAP and ESEDB, plus SQLite, registry, PDF, plist, JSON, e-mail and CSV; anything else shows as text or hex.",
            "The calendar heat map shows timeline activity per day.",
        ],
        shortcuts: &[],
        menu: "Case → Browse gallery…",
    },
    ManualSection {
        title: "File formats and extensions",
        description: "Identify file types and import or export record and patch files.",
        steps: &[
            "Tools → Analyze file… identifies the active document against the built-in file-type signature database and shows steganography indicators.",
            "File → Import Intel HEX / S-record… loads records into a document; File → Export as Intel HEX… and File → Export as S-record… write them back out.",
            "XWF is an extension-host API, not a document container: X-Ways extensions are run with `xwf` in the CLI, not opened as files here.",
        ],
        shortcuts: &[],
        menu: "Tools → Analyze file…",
    },
    ManualSection {
        title: "Preferences, themes and printing",
        description: "Choose the theme and view defaults, and print the document.",
        steps: &[
            "View → Theme: follow the system, dark or light.",
            "View sets bytes per row, grouping, charset and columns; preferences are saved on exit.",
            "File → Print… (Ctrl+P) renders a hex dump and sends it to the system print queue.",
        ],
        shortcuts: &["Ctrl+P"],
        menu: "File → Print…",
    },
    ManualSection {
        title: "Help and documentation",
        description: "The in-app manual, the shortcut list and the getting-started panel.",
        steps: &[
            "Help → User manual opens this searchable manual.",
            "Help → Keyboard shortcuts lists every key binding.",
            "Help → Getting started walks through the first steps.",
        ],
        shortcuts: &[],
        menu: "Help",
    },
];

/// The user manual sections.
pub fn manual_sections() -> &'static [ManualSection] {
    MANUAL_SECTIONS
}

/// Search the manual for `query`, case-insensitively, over titles,
/// descriptions, steps, shortcuts and menu paths. An empty query lists every
/// section, and at most [`MANUAL_MAX_RESULTS`] are returned.
pub fn search_manual(query: &str) -> Vec<&'static ManualSection> {
    let query: String = query
        .trim()
        .chars()
        .take(MANUAL_MAX_QUERY)
        .collect::<String>()
        .to_lowercase();
    MANUAL_SECTIONS
        .iter()
        .filter(|section| query.is_empty() || manual_matches(section, &query))
        .take(MANUAL_MAX_RESULTS)
        .collect()
}

fn manual_matches(section: &ManualSection, query: &str) -> bool {
    let contains = |value: &str| value.to_lowercase().contains(query);
    contains(section.title)
        || contains(section.description)
        || contains(section.menu)
        || section.steps.iter().any(|step| contains(step))
        || section.shortcuts.iter().any(|shortcut| contains(shortcut))
}

/// One command in the menu bar or toolbar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MenuAction {
    pub label: &'static str,
    /// Where the command lives, for the tooltip.
    pub menu: &'static str,
    /// Key binding shown in the tooltip, empty when there is none.
    pub shortcut: &'static str,
    /// Title of the manual section that documents it.
    pub manual: &'static str,
}

/// Every menu and toolbar command, so tooltips can show where it lives and
/// the manual can be checked for completeness.
pub const MENU_ACTIONS: &[MenuAction] = &[
    // File
    MenuAction {
        label: "New…",
        menu: "File → New…",
        shortcut: "Ctrl+N",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Open…",
        menu: "File → Open…",
        shortcut: "Ctrl+O",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Save",
        menu: "File → Save",
        shortcut: "Ctrl+S",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Save as…",
        menu: "File → Save as…",
        shortcut: "Ctrl+Shift+S",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Revert",
        menu: "File → Revert",
        shortcut: "",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Import Intel HEX / S-record…",
        menu: "File → Import Intel HEX / S-record…",
        shortcut: "",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Export as Intel HEX…",
        menu: "File → Export as Intel HEX…",
        shortcut: "",
        manual: "File formats and extensions",
    },
    MenuAction {
        label: "Export as S-record…",
        menu: "File → Export as S-record…",
        shortcut: "",
        manual: "File formats and extensions",
    },
    MenuAction {
        label: "Open remote device…",
        menu: "File → Open remote device…",
        shortcut: "",
        manual: "Disk images, devices and the read limit",
    },
    MenuAction {
        label: "Unlock encrypted file…",
        menu: "File → Unlock encrypted file…",
        shortcut: "",
        manual: "Encryption and unlocking",
    },
    MenuAction {
        label: "Print…",
        menu: "File → Print…",
        shortcut: "Ctrl+P",
        manual: "Preferences, themes and printing",
    },
    MenuAction {
        label: "Close tab",
        menu: "File → Close tab",
        shortcut: "Ctrl+W",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Quit",
        menu: "File → Quit",
        shortcut: "Ctrl+Q",
        manual: "Open, save and recent files",
    },
    // Edit
    MenuAction {
        label: "Undo",
        menu: "Edit → Undo",
        shortcut: "Ctrl+Z",
        manual: "Undo and redo",
    },
    MenuAction {
        label: "Redo",
        menu: "Edit → Redo",
        shortcut: "Ctrl+Y",
        manual: "Undo and redo",
    },
    MenuAction {
        label: "Cut",
        menu: "Edit → Cut",
        shortcut: "Ctrl+X",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Copy as hex",
        menu: "Edit → Copy as hex",
        shortcut: "Ctrl+C",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Copy as text",
        menu: "Edit → Copy as text",
        shortcut: "Ctrl+Shift+C",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Paste",
        menu: "Edit → Paste",
        shortcut: "Ctrl+V",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Paste as hex",
        menu: "Edit → Paste as hex",
        shortcut: "Ctrl+Shift+V",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Paste as text",
        menu: "Edit → Paste as text",
        shortcut: "",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Delete selection",
        menu: "Edit → Delete selection",
        shortcut: "Delete",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Fill…",
        menu: "Edit → Fill…",
        shortcut: "",
        manual: "Fill and modify",
    },
    MenuAction {
        label: "Modify data…",
        menu: "Edit → Modify data…",
        shortcut: "",
        manual: "Fill and modify",
    },
    MenuAction {
        label: "Select block…",
        menu: "Edit → Select block…",
        shortcut: "",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Copy block into new file",
        menu: "Edit → Copy block into new file",
        shortcut: "",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Select all",
        menu: "Edit → Select all",
        shortcut: "Ctrl+A",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Deselect",
        menu: "Edit → Deselect",
        shortcut: "Esc",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Read-only mode",
        menu: "Edit → Read-only mode",
        shortcut: "",
        manual: "Disk images, devices and the read limit",
    },
    // Search
    MenuAction {
        label: "Find…",
        menu: "Search → Find…",
        shortcut: "Ctrl+F",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Find next",
        menu: "Search → Find next",
        shortcut: "F3",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Find previous",
        menu: "Search → Find previous",
        shortcut: "F4",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Find all",
        menu: "Search → Find all",
        shortcut: "",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Search indexed…",
        menu: "Search → Search indexed…",
        shortcut: "",
        manual: "Indexed search and hit list",
    },
    MenuAction {
        label: "Go to offset…",
        menu: "Search → Go to offset…",
        shortcut: "Ctrl+G",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Next bookmark",
        menu: "Search → Next bookmark",
        shortcut: "",
        manual: "Bookmarks",
    },
    MenuAction {
        label: "Previous bookmark",
        menu: "Search → Previous bookmark",
        shortcut: "",
        manual: "Bookmarks",
    },
    MenuAction {
        label: "Jump back",
        menu: "Search → Jump back",
        shortcut: "Alt+Left",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Jump forward",
        menu: "Search → Jump forward",
        shortcut: "Alt+Right",
        manual: "Search and replace",
    },
    // View
    MenuAction {
        label: "Data inspector",
        menu: "View → Data inspector",
        shortcut: "",
        manual: "Data inspector",
    },
    MenuAction {
        label: "Disassembly panel",
        menu: "View → Disassembly panel",
        shortcut: "",
        manual: "File analysis and steganography",
    },
    MenuAction {
        label: "ASCII column",
        menu: "View → ASCII column",
        shortcut: "",
        manual: "Preferences, themes and printing",
    },
    MenuAction {
        label: "Uppercase hex",
        menu: "View → Uppercase hex",
        shortcut: "",
        manual: "Preferences, themes and printing",
    },
    MenuAction {
        label: "Reverse byte groups (little-endian reading)",
        menu: "View → Reverse byte groups",
        shortcut: "",
        manual: "Preferences, themes and printing",
    },
    // Tools
    MenuAction {
        label: "Compute checksums…",
        menu: "Tools → Compute checksums…",
        shortcut: "",
        manual: "Checksums and hashes",
    },
    MenuAction {
        label: "Apply structure template…",
        menu: "Tools → Apply structure template…",
        shortcut: "",
        manual: "Templates and WinHex templates",
    },
    MenuAction {
        label: "Run WinHex script…",
        menu: "Tools → Run WinHex script…",
        shortcut: "",
        manual: "Templates and WinHex templates",
    },
    MenuAction {
        label: "Compare files…",
        menu: "Tools → Compare files…",
        shortcut: "",
        manual: "Compare files",
    },
    MenuAction {
        label: "Convert data…",
        menu: "Tools → Convert data…",
        shortcut: "",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Manage bookmarks…",
        menu: "Tools → Manage bookmarks…",
        shortcut: "",
        manual: "Bookmarks",
    },
    MenuAction {
        label: "Analyze file…",
        menu: "Tools → Analyze file…",
        shortcut: "",
        manual: "File analysis and steganography",
    },
    MenuAction {
        label: "Run OCR…",
        menu: "Tools → Run OCR…",
        shortcut: "",
        manual: "Media analysis: OCR, skin tones and video frames",
    },
    MenuAction {
        label: "Extract video frames…",
        menu: "Tools → Extract video frames…",
        shortcut: "",
        manual: "Media analysis: OCR, skin tones and video frames",
    },
    MenuAction {
        label: "Describe file",
        menu: "Tools → Describe file",
        shortcut: "",
        manual: "File analysis and steganography",
    },
    MenuAction {
        label: "Analyze memory dump…",
        menu: "Tools → Analyze memory dump…",
        shortcut: "",
        manual: "Memory analysis",
    },
    MenuAction {
        label: "Recover deleted files…",
        menu: "Tools → Recover deleted files…",
        shortcut: "",
        manual: "Deleted-file recovery",
    },
    MenuAction {
        label: "Run ingest…",
        menu: "Tools → Run ingest…",
        shortcut: "",
        manual: "Ingest runner",
    },
    MenuAction {
        label: "Block panel…",
        menu: "Edit → Block panel…",
        shortcut: "",
        manual: "Block editing",
    },
    MenuAction {
        label: "Byte histogram…",
        menu: "Tools → Byte histogram…",
        shortcut: "",
        manual: "Byte histogram and entropy",
    },
    MenuAction {
        label: "Data processor…",
        menu: "Tools → Data processor…",
        shortcut: "",
        manual: "Data processor",
    },
    MenuAction {
        label: "SQLite Explorer (read-only)…",
        menu: "Tools → SQLite Explorer (read-only)…",
        shortcut: "",
        manual: "File formats and extensions",
    },
    MenuAction {
        label: "Open log file…",
        menu: "Tools → Open log file…",
        shortcut: "",
        manual: "Log viewer",
    },
    MenuAction {
        label: "Volume journals…",
        menu: "Tools → Volume journals…",
        shortcut: "",
        manual: "Volume journals",
    },
    MenuAction {
        label: "Open image…",
        menu: "Tools → Open image…",
        shortcut: "",
        manual: "Filesystem browser and parser tree",
    },
    MenuAction {
        label: "Show parser tree…",
        menu: "Tools → Show parser tree…",
        shortcut: "",
        manual: "Filesystem browser and parser tree",
    },
    MenuAction {
        label: "Analyze image…",
        menu: "Tools → Analyze image…",
        shortcut: "",
        manual: "Disk images, devices and the read limit",
    },
    MenuAction {
        label: "Convert image format…",
        menu: "Tools → Convert image format…",
        shortcut: "",
        manual: "Disk images, devices and the read limit",
    },
    MenuAction {
        label: "Open forensics…",
        menu: "Tools → Open forensics…",
        shortcut: "",
        manual: "Carving and extraction",
    },
    // Case
    MenuAction {
        label: "Open case & timeline…",
        menu: "Case → Open case & timeline…",
        shortcut: "",
        manual: "Case management",
    },
    MenuAction {
        label: "Run case workflow…",
        menu: "Case → Run case workflow…",
        shortcut: "",
        manual: "Case management",
    },
    MenuAction {
        label: "Export case report…",
        menu: "Case → Export case report…",
        shortcut: "",
        manual: "Case management",
    },
    MenuAction {
        label: "Browse gallery…",
        menu: "Case → Browse gallery…",
        shortcut: "",
        manual: "Gallery, calendar and preview",
    },
    MenuAction {
        label: "Export portable case…",
        menu: "Case → Export portable case…",
        shortcut: "",
        manual: "Case management",
    },
    MenuAction {
        label: "Case tree panel",
        menu: "Case → Case tree panel",
        shortcut: "",
        manual: "Case management",
    },
    // Help
    MenuAction {
        label: "Getting started",
        menu: "Help → Getting started",
        shortcut: "",
        manual: "Help and documentation",
    },
    MenuAction {
        label: "User manual",
        menu: "Help → User manual",
        shortcut: "",
        manual: "Help and documentation",
    },
    MenuAction {
        label: "Keyboard shortcuts",
        menu: "Help → Keyboard shortcuts",
        shortcut: "",
        manual: "Help and documentation",
    },
    MenuAction {
        label: "About HexCraft",
        menu: "Help → About HexCraft",
        shortcut: "",
        manual: "Help and documentation",
    },
    // Toolbar
    MenuAction {
        label: "Open",
        menu: "Toolbar → Open",
        shortcut: "Ctrl+O",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Save",
        menu: "Toolbar → Save",
        shortcut: "Ctrl+S",
        manual: "Open, save and recent files",
    },
    MenuAction {
        label: "Undo",
        menu: "Toolbar → Undo",
        shortcut: "Ctrl+Z",
        manual: "Undo and redo",
    },
    MenuAction {
        label: "Redo",
        menu: "Toolbar → Redo",
        shortcut: "Ctrl+Y",
        manual: "Undo and redo",
    },
    MenuAction {
        label: "Cut",
        menu: "Toolbar → Cut",
        shortcut: "Ctrl+X",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Copy",
        menu: "Toolbar → Copy",
        shortcut: "Ctrl+C",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Paste",
        menu: "Toolbar → Paste",
        shortcut: "Ctrl+V",
        manual: "Selection, clipboard and paste",
    },
    MenuAction {
        label: "Find",
        menu: "Toolbar → Find",
        shortcut: "Ctrl+F",
        manual: "Search and replace",
    },
    MenuAction {
        label: "Go to",
        menu: "Toolbar → Go to",
        shortcut: "Ctrl+G",
        manual: "Search and replace",
    },
    MenuAction {
        label: "INS",
        menu: "Toolbar → Insert mode",
        shortcut: "Insert",
        manual: "Editing modes and nibble entry",
    },
    MenuAction {
        label: "Inspector",
        menu: "Toolbar → Inspector",
        shortcut: "",
        manual: "Data inspector",
    },
    MenuAction {
        label: "Case tree",
        menu: "Toolbar → Case tree",
        shortcut: "",
        manual: "Case management",
    },
];

/// A one-line help text for a command: where it lives, its shortcut and the
/// manual section that explains it. `action` may carry its shortcut in the
/// label (`"New…  (Ctrl+N)"`). Empty when the action is unknown.
pub fn shortcut_hint(action: &str) -> String {
    let label = action.split("  (").next().unwrap_or(action).trim();
    let Some(entry) = MENU_ACTIONS.iter().find(|entry| entry.label == label) else {
        return String::new();
    };
    let mut hint = entry.menu.to_string();
    if !entry.shortcut.is_empty() {
        hint.push_str(&format!("  ({})", entry.shortcut));
    }
    hint.push_str(&format!("\nManual: Help → User manual → {}", entry.manual));
    hint
}

/// A menu item that shows its location, shortcut and manual hint on hover.
fn menu_item(ui: &mut egui::Ui, label: &str) -> bool {
    ui.button(label)
        .on_hover_text(shortcut_hint(label))
        .clicked()
}

// ---------------------------------------------------------------------------
// Auxiliary tool helpers
// ---------------------------------------------------------------------------

/// One group of toolbar actions: flat buttons on a tinted box.
fn toolbar_group(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(ui.visuals().widgets.inactive.weak_bg_fill)
        .corner_radius(5)
        .inner_margin(2)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 1.0;
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
            // Disabled buttons would otherwise be boxed in the panel's colour.
            widgets.noninteractive.weak_bg_fill = egui::Color32::TRANSPARENT;
            widgets.noninteractive.bg_stroke = egui::Stroke::NONE;
            add_buttons(ui);
        });
}

/// The tab of one open document, its close button inside. Returns whether the
/// tab and whether the button was clicked. The shown tab has the colour of the
/// view below it.
fn document_tab(ui: &mut egui::Ui, index: usize, title: &str, active: bool) -> (bool, bool) {
    let builder = egui::UiBuilder::new()
        .id_salt(index)
        .sense(egui::Sense::click());
    let tab = ui.scope_builder(builder, |ui| {
        let hovered = ui.response().hovered();
        let visuals = ui.visuals();
        let (fill, outline, text) = if active {
            let fill = visuals.panel_fill;
            (fill, fill, visuals.strong_text_color())
        } else {
            let fill = if hovered {
                visuals.widgets.hovered.weak_bg_fill
            } else {
                egui::Color32::TRANSPARENT
            };
            let outline = visuals.widgets.noninteractive.bg_stroke.color;
            (fill, outline, visuals.text_color())
        };
        egui::Frame::new()
            .fill(fill)
            .stroke(egui::Stroke::new(1.0, outline))
            .corner_radius(egui::CornerRadius {
                nw: 6,
                ne: 6,
                sw: 0,
                se: 0,
            })
            .inner_margin(egui::Margin::symmetric(8, 2))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let title = egui::RichText::new(title).color(text);
                ui.add(egui::Label::new(title).selectable(false));
                let close = egui::Button::new("×").small().frame_when_inactive(false);
                ui.add(close).on_hover_text("Close tab").clicked()
            })
            .inner
    });
    tab.response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Tab, ui.is_enabled(), active, title)
    });
    (tab.response.clicked(), tab.inner)
}

/// Image formats the conversion dialog writes.
pub const CONVERTIBLE_IMAGE_FORMATS: [crate::image::ImageFormat; 8] = [
    crate::image::ImageFormat::Raw,
    crate::image::ImageFormat::Ewf,
    crate::image::ImageFormat::Aff4,
    crate::image::ImageFormat::Vhd,
    crate::image::ImageFormat::Vhdx,
    crate::image::ImageFormat::Vdi,
    crate::image::ImageFormat::Vmdk,
    crate::image::ImageFormat::Qcow2,
];

/// Disassemble from `cursor` to the end of `bytes`, at most `max`
/// instructions, with addresses equal to document offsets.
pub fn disassemble_at(
    bytes: &[u8],
    cursor: usize,
    arch: crate::disasm::Arch,
    max: usize,
) -> Vec<crate::disasm::Instruction> {
    let start = cursor.min(bytes.len());
    crate::disasm::disassemble(&bytes[start..], arch, start as u64, max)
}

/// One disassembly line: address, raw bytes, mnemonic and operands.
pub fn disassembly_line(instruction: &crate::disasm::Instruction) -> String {
    use std::fmt::Write as _;
    let mut bytes = String::new();
    for byte in &instruction.bytes {
        let _ = write!(bytes, "{byte:02X} ");
    }
    format!(
        "{:08X}  {:<16} {:<8} {}",
        instruction.address,
        bytes.trim_end(),
        instruction.mnemonic,
        instruction.operands
    )
}

/// One flattened node of a C-like template result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateRow {
    pub depth: usize,
    pub name: String,
    pub offset: usize,
    pub length: usize,
    pub value: String,
}

/// Flatten a C template field forest into indented rows, depth first, capped
/// at [`MAX_TREE_ROWS`] rows and [`MAX_TREE_DEPTH`] levels.
pub fn template_rows(nodes: &[crate::template::TemplateNode]) -> Vec<TemplateRow> {
    fn walk(node: &crate::template::TemplateNode, depth: usize, rows: &mut Vec<TemplateRow>) {
        if rows.len() >= MAX_TREE_ROWS || depth > MAX_TREE_DEPTH {
            return;
        }
        rows.push(TemplateRow {
            depth,
            name: node.name.clone(),
            offset: node.offset,
            length: node.length,
            value: node.value.clone(),
        });
        for child in &node.children {
            walk(child, depth + 1, rows);
        }
    }
    let mut rows = Vec::new();
    for node in nodes {
        walk(node, 0, &mut rows);
    }
    rows
}

/// Output formats the OCR dialog offers.
pub const OCR_FORMATS: [crate::ocr::OcrFormat; 4] = [
    crate::ocr::OcrFormat::Tsv,
    crate::ocr::OcrFormat::Hocr,
    crate::ocr::OcrFormat::Alto,
    crate::ocr::OcrFormat::Text,
];

/// Page segmentation modes the OCR dialog offers, in Tesseract order.
pub const OCR_PAGE_SEG_MODES: [crate::ocr::PageSegMode; 14] = [
    crate::ocr::PageSegMode::OsdOnly,
    crate::ocr::PageSegMode::AutoWithOsd,
    crate::ocr::PageSegMode::AutoOnly,
    crate::ocr::PageSegMode::Auto,
    crate::ocr::PageSegMode::SingleColumn,
    crate::ocr::PageSegMode::VerticalBlock,
    crate::ocr::PageSegMode::SingleBlock,
    crate::ocr::PageSegMode::SingleLine,
    crate::ocr::PageSegMode::SingleWord,
    crate::ocr::PageSegMode::CircleWord,
    crate::ocr::PageSegMode::SingleChar,
    crate::ocr::PageSegMode::SparseText,
    crate::ocr::PageSegMode::SparseTextWithOsd,
    crate::ocr::PageSegMode::RawLine,
];

/// Short description of a Tesseract page segmentation mode.
pub fn psm_label(mode: crate::ocr::PageSegMode) -> &'static str {
    use crate::ocr::PageSegMode as Psm;
    match mode {
        Psm::OsdOnly => "Orientation only",
        Psm::AutoWithOsd => "Auto with orientation",
        Psm::AutoOnly => "Auto, no orientation",
        Psm::Auto => "Fully automatic",
        Psm::SingleColumn => "Single column",
        Psm::VerticalBlock => "Vertical block",
        Psm::SingleBlock => "One block",
        Psm::SingleLine => "One line",
        Psm::SingleWord => "One word",
        Psm::CircleWord => "One round word",
        Psm::SingleChar => "One character",
        Psm::SparseText => "Sparse text",
        Psm::SparseTextWithOsd => "Sparse text with orientation",
        Psm::RawLine => "Raw line",
    }
}

/// One OCR line flattened for the dialog.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OcrRow {
    pub page: u32,
    pub block: u32,
    pub line: u32,
    pub text: String,
    pub confidence: f64,
    pub words: usize,
}

/// Flatten an OCR result into one row per line, capped at [`MAX_TREE_ROWS`].
pub fn ocr_rows(result: &crate::ocr::OcrResult) -> Vec<OcrRow> {
    result
        .lines
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|line| OcrRow {
            page: line.page,
            block: line.block,
            line: line.line,
            text: line.text.clone(),
            confidence: line.conf,
            words: line.words.len(),
        })
        .collect()
}

/// One extracted video frame.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VideoFrameRow {
    /// Whole seconds into the video.
    pub seconds: u64,
    /// `MM:SS.mmm` label.
    pub timestamp: String,
    pub path: String,
}

/// `H:MM:SS.mmm` for a number of seconds.
pub fn timestamp_label(seconds: f64) -> String {
    let total = if seconds.is_finite() {
        seconds.max(0.0)
    } else {
        0.0
    };
    let hours = (total / 3600.0).floor() as u64;
    let minutes = ((total % 3600.0) / 60.0).floor() as u64;
    let rest = total % 60.0;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{rest:06.3}")
    } else {
        format!("{minutes:02}:{rest:06.3}")
    }
}

/// The frame files an extraction writes: `count` frames from `start` at
/// `fps` into `directory` as `frame-0001.png`. Timestamps are approximate,
/// derived from the frame rate.
pub fn video_frame_rows(directory: &str, start: f64, fps: f64, count: u32) -> Vec<VideoFrameRow> {
    let fps = if fps.is_finite() && fps > 0.0 {
        fps
    } else {
        25.0
    };
    let directory = directory.trim_end_matches('/');
    (1..=count.min(crate::video::MAX_EXTRACT_FRAMES))
        .map(|index| {
            let seconds = (start + f64::from(index - 1) / fps).max(0.0);
            VideoFrameRow {
                seconds: seconds as u64,
                timestamp: timestamp_label(seconds),
                path: format!("{directory}/frame-{index:04}.png"),
            }
        })
        .collect()
}

/// One line of the blocked-write log.
pub fn write_attempt_line(attempt: &crate::document::WriteAttempt) -> String {
    format!(
        "{:<8} 0x{:08X}  {} byte(s)",
        attempt.action, attempt.offset, attempt.length
    )
}

/// Largest decompressed PNG the skin check accepts, in bytes.
pub const PNG_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Decode an uncompressed 24- or 32-bit BMP into tightly packed RGB(A)
/// pixels and the layout [`crate::media::skin_ratio`] takes.
pub fn bmp_pixels(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32, u8)> {
    if bytes.get(..2)? != b"BM" {
        return None;
    }
    let pixel_offset = le_u32(bytes, 10)? as usize;
    let header_size = le_u32(bytes, 14)? as usize;
    if header_size < 40 {
        return None;
    }
    let width = le_i32(bytes, 18)?;
    let height = le_i32(bytes, 22)?;
    let bits = le_u16(bytes, 28)?;
    let compression = le_u32(bytes, 30)?;
    if width <= 0 || height == 0 || compression != 0 {
        return None;
    }
    let bpp = match bits {
        24 => 3usize,
        32 => 4,
        _ => return None,
    };
    let width = width as usize;
    let rows = height.unsigned_abs() as usize;
    let stride = width.checked_mul(bpp)?.div_ceil(4).checked_mul(4)?;
    if pixel_offset.checked_add(stride.checked_mul(rows)?)? > bytes.len() {
        return None;
    }
    let mut pixels = Vec::with_capacity(width.checked_mul(rows)?.checked_mul(bpp)?);
    for row in 0..rows {
        let source_row = if height > 0 { rows - 1 - row } else { row };
        let start = pixel_offset.checked_add(source_row.checked_mul(stride)?)?;
        let line = bytes.get(start..start.checked_add(width.checked_mul(bpp)?)?)?;
        for pixel in line.chunks_exact(bpp) {
            // BMP stores BGR(A); skin_ratio reads R, G, B.
            pixels.push(pixel[2]);
            pixels.push(pixel[1]);
            pixels.push(pixel[0]);
            if bpp == 4 {
                pixels.push(pixel[3]);
            }
        }
    }
    Some((pixels, width as u32, rows as u32, bpp as u8))
}

/// Decode a non-interlaced 8-bit PNG (gray, RGB, gray+alpha or RGBA) into
/// tightly packed RGB(A) pixels and the layout
/// [`crate::media::skin_ratio`] takes.
pub fn png_pixels(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32, u8)> {
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut position = 8usize;
    let (mut width, mut height) = (0u32, 0u32);
    let (mut color_type, mut bit_depth, mut interlace) = (0u8, 0u8, 0u8);
    let mut header_seen = false;
    let mut idat = Vec::new();
    while position.checked_add(8)? <= bytes.len() {
        let length =
            u32::from_be_bytes(bytes.get(position..position + 4)?.try_into().ok()?) as usize;
        let kind = bytes.get(position + 4..position + 8)?;
        let data = bytes.get(position + 8..position.checked_add(8 + length)?)?;
        // Length, type, data and CRC.
        position = position.checked_add(12 + length)?;
        match kind {
            b"IHDR" => {
                if data.len() < 13 {
                    return None;
                }
                width = u32::from_be_bytes(data.get(0..4)?.try_into().ok()?);
                height = u32::from_be_bytes(data.get(4..8)?.try_into().ok()?);
                bit_depth = data[8];
                color_type = data[9];
                interlace = data[12];
                header_seen = true;
            }
            b"IDAT" => {
                if idat.len().saturating_add(data.len()) > PNG_MAX_BYTES {
                    return None;
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => break,
            _ => {}
        }
    }
    if !header_seen || bit_depth != 8 || interlace != 0 || width == 0 || height == 0 {
        return None;
    }
    let channels = match color_type {
        0 => 1usize,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    let stride = (width as usize).checked_mul(channels)?;
    let expected = stride.checked_add(1)?.checked_mul(height as usize)?;
    let raw = crate::inflate::zlib_decompress(&idat).ok()?;
    if raw.len() < expected {
        return None;
    }
    let mut previous = vec![0u8; stride];
    let mut current = vec![0u8; stride];
    let mut pixels = Vec::with_capacity(width as usize * height as usize * 4);
    let mut at = 0usize;
    for _ in 0..height {
        let filter = *raw.get(at)?;
        at += 1;
        current.copy_from_slice(raw.get(at..at + stride)?);
        at += stride;
        unfilter_row(filter, &mut current, &previous, channels)?;
        for pixel in current.chunks_exact(channels) {
            match channels {
                1 | 2 => {
                    pixels.push(pixel[0]);
                    pixels.push(pixel[0]);
                    pixels.push(pixel[0]);
                }
                3 | 4 => pixels.extend_from_slice(pixel),
                _ => return None,
            }
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let bpp = if channels == 4 { 4u8 } else { 3 };
    Some((pixels, width, height, bpp))
}

/// Undo one PNG scanline filter in place.
fn unfilter_row(filter: u8, row: &mut [u8], previous: &[u8], bpp: usize) -> Option<()> {
    if previous.len() != row.len() {
        return None;
    }
    match filter {
        0 => {}
        1 => {
            for i in bpp..row.len() {
                row[i] = row[i].wrapping_add(row[i - bpp]);
            }
        }
        2 => {
            for i in 0..row.len() {
                row[i] = row[i].wrapping_add(previous[i]);
            }
        }
        3 => {
            for i in 0..row.len() {
                let left = if i >= bpp { u16::from(row[i - bpp]) } else { 0 };
                let up = u16::from(previous[i]);
                row[i] = row[i].wrapping_add(((left + up) / 2) as u8);
            }
        }
        4 => {
            for i in 0..row.len() {
                let a = if i >= bpp { i16::from(row[i - bpp]) } else { 0 };
                let b = i16::from(previous[i]);
                let c = if i >= bpp {
                    i16::from(previous[i - bpp])
                } else {
                    0
                };
                row[i] = row[i].wrapping_add(paeth_predictor(a, b, c));
            }
        }
        _ => return None,
    }
    Some(())
}

/// The PNG Paeth predictor.
fn paeth_predictor(a: i16, b: i16, c: i16) -> u8 {
    let estimate = a + b - c;
    let (pa, pb, pc) = (
        (estimate - a).abs(),
        (estimate - b).abs(),
        (estimate - c).abs(),
    );
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// One container hit flattened for the hit list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogicalRow {
    /// Slash-separated path from the outer container to the member.
    pub path: String,
    /// Offset the container records for the member.
    pub member_offset: usize,
    /// Match offset inside the decoded member.
    pub match_offset: usize,
    pub length: usize,
    /// Matched bytes as spaced hex.
    pub bytes: String,
}

/// Flatten logical search hits, capped at [`MAX_TREE_ROWS`].
pub fn logical_rows(hits: &[crate::search::LogicalHit]) -> Vec<LogicalRow> {
    hits.iter()
        .take(MAX_TREE_ROWS)
        .map(|hit| LogicalRow {
            path: hit.path.clone(),
            member_offset: hit.member_offset,
            match_offset: hit.range.start,
            length: hit.range.len(),
            bytes: encoding::format_hex(&hit.bytes, true, " "),
        })
        .collect()
}

/// The logical hit list as CSV.
pub fn logical_hits_csv(rows: &[LogicalRow]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("path,member_offset,match_offset,length,bytes\n");
    for row in rows {
        let _ = writeln!(
            out,
            "{},{},{},{},{}",
            csv_field(&row.path),
            row.member_offset,
            row.match_offset,
            row.length,
            csv_field(&row.bytes)
        );
    }
    out
}

/// The `host:port` address of the remote dialog, or why it is invalid.
pub fn remote_address(host: &str, port: &str) -> Result<String, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("Enter a host name or address".to_string());
    }
    let port: u16 = port
        .trim()
        .parse()
        .map_err(|_| "Port must be a number 1-65535".to_string())?;
    if port == 0 {
        return Err("Port must be a number 1-65535".to_string());
    }
    Ok(format!("{host}:{port}"))
}

/// One row of the memory panel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryRow {
    pub name: String,
    pub detail: String,
    /// File offset in the dump, when the row has one.
    pub offset: Option<usize>,
}

/// Process and module rows for the memory panel, capped at [`MAX_TREE_ROWS`].
pub fn memory_rows(
    processes: &[crate::memory::AnalyzedProcess],
    modules: &[crate::memory::Module],
) -> (Vec<MemoryRow>, Vec<MemoryRow>) {
    let process_rows = processes
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|process| MemoryRow {
            name: format!(
                "{} (pid {}){}",
                process.name,
                process.pid,
                if process.on_active_list {
                    ""
                } else {
                    " · hidden"
                }
            ),
            detail: format!(
                "ppid {} · confidence {}%{}{}",
                process.parent_pid,
                process.confidence,
                process
                    .image_path
                    .as_deref()
                    .map(|path| format!(" · {path}"))
                    .unwrap_or_default(),
                process
                    .command_line
                    .as_deref()
                    .map(|line| format!(" · {line}"))
                    .unwrap_or_default(),
            ),
            offset: usize::try_from(process.eprocess).ok(),
        })
        .collect();
    let module_rows = modules
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|module| MemoryRow {
            name: module.name.clone(),
            detail: format!(
                "base 0x{:X} · {} bytes · {:08X}",
                module.base, module.size, module.timestamp
            ),
            offset: None,
        })
        .collect();
    (process_rows, module_rows)
}

/// Column types the SQLite Explorer's copy-based column-type edit offers.
pub const SQLITE_COLUMN_TYPES: [crate::sqlite::ColumnType; 4] = [
    crate::sqlite::ColumnType::Integer,
    crate::sqlite::ColumnType::Real,
    crate::sqlite::ColumnType::Text,
    crate::sqlite::ColumnType::Blob,
];
/// Timestamp encodings the SQLite Explorer's copy-based timestamp edit offers.
pub const SQLITE_TIMESTAMP_KINDS: [crate::sqlite::TimestampColumnKind; 4] = [
    crate::sqlite::TimestampColumnKind::ChromeMicroseconds,
    crate::sqlite::TimestampColumnKind::UnixSeconds,
    crate::sqlite::TimestampColumnKind::UnixMilliseconds,
    crate::sqlite::TimestampColumnKind::AppleSeconds,
];
/// Largest database the SQLite Explorer opens.
pub const MAX_SQLITE_EXPLORER_BYTES: usize = 64 * 1024 * 1024;
/// Rows one SQLite Explorer sample holds.
pub const MAX_SQLITE_EXPLORER_ROWS: usize = 100;
/// Largest start offset a paginated Custom SQL result page fetches from.
pub const MAX_SQLITE_QUERY_OFFSET: usize = 10_000;
/// Columns one SQLite Explorer sample shows.
pub const MAX_SQLITE_EXPLORER_COLUMNS: usize = 32;
/// Characters one SQLite Explorer cell label shows.
pub const MAX_SQLITE_VALUE_CHARS: usize = 256;
/// Pages one Forensics map build inventories.
pub const MAX_SQLITE_FORENSICS_PAGES: usize = 2_000;
/// Cells one Forensics map build describes.
pub const MAX_SQLITE_FORENSICS_CELLS: usize = 20_000;
/// Deleted records one Forensics map build lists.
pub const MAX_SQLITE_FORENSICS_DELETED: usize = 200;
/// Values one Forensics cell or deleted-record line shows.
pub const MAX_SQLITE_FORENSICS_VALUES: usize = 8;

/// One Explorer cell as display text: NULL for a null, numbers plain, text
/// as itself, and blobs as SQLite `X'…'` hex, truncated past the cap.
pub fn sqlite_value_label(value: &crate::sqlite::Value) -> String {
    let text = match value {
        crate::sqlite::Value::Null => return "NULL".to_string(),
        crate::sqlite::Value::Integer(number) => number.to_string(),
        crate::sqlite::Value::Real(number) => format!("{number}"),
        crate::sqlite::Value::Text(text) => text.clone(),
        crate::sqlite::Value::Blob(bytes) => {
            let hex: String = bytes
                .iter()
                .take(128)
                .map(|byte| format!("{byte:02x}"))
                .collect();
            if bytes.len() > 128 {
                format!("X'{hex}'...")
            } else {
                format!("X'{hex}'")
            }
        }
    };
    if text.chars().count() <= MAX_SQLITE_VALUE_CHARS {
        text
    } else {
        let mut shown: String = text.chars().take(MAX_SQLITE_VALUE_CHARS).collect();
        shown.push('…');
        shown
    }
}

/// The bounded sample the Explorer grid draws: at most
/// [`MAX_SQLITE_EXPLORER_ROWS`] rows and [`MAX_SQLITE_EXPLORER_COLUMNS`]
/// labels per row.
pub fn sqlite_sample_rows(rows: &[Vec<crate::sqlite::Value>]) -> Vec<Vec<String>> {
    rows.iter()
        .take(MAX_SQLITE_EXPLORER_ROWS)
        .map(|row| {
            row.iter()
                .take(MAX_SQLITE_EXPLORER_COLUMNS)
                .map(sqlite_value_label)
                .collect()
        })
        .collect()
}

/// One list line per schema object: name, kind and root page.
pub fn sqlite_table_lines(tables: &[crate::sqlite::Table]) -> Vec<String> {
    tables
        .iter()
        .map(|table| {
            format!(
                "{} ({}, page {})",
                table.name,
                table.kind.label(),
                table.root_page
            )
        })
        .collect()
}

/// The Explorer properties panel as `name=value` lines, in the order
/// [`crate::sqlite::DatabaseProperties::entries`] gives them.
pub fn sqlite_property_lines(properties: &crate::sqlite::DatabaseProperties) -> Vec<String> {
    properties
        .entries()
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

/// Bounded raw hex of a snippet: two lowercase hex digits per byte.
fn sqlite_btree_hex_snippet(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Decoded values of a Forensics line, capped at
/// [`MAX_SQLITE_FORENSICS_VALUES`] labels.
fn sqlite_btree_values_label(values: &[crate::sqlite::Value]) -> String {
    values
        .iter()
        .take(MAX_SQLITE_FORENSICS_VALUES)
        .map(sqlite_value_label)
        .collect::<Vec<String>>()
        .join(", ")
}

/// One indented line per mapped page: number, kind, owning object and live
/// cell count. Depth indentation follows the traversal tree.
pub fn sqlite_btree_page_lines(map: &crate::sqlite::BtreeMap) -> Vec<String> {
    map.pages
        .iter()
        .take(MAX_SQLITE_FORENSICS_PAGES)
        .map(|page| {
            let owner = page
                .owner
                .as_deref()
                .map(|owner| format!(" - {owner}"))
                .unwrap_or_default();
            format!(
                "{}page {} - {}{} ({} cells)",
                "  ".repeat(page.depth.min(8)),
                page.page,
                page.kind.label(),
                owner,
                page.cells.len()
            )
        })
        .collect()
}

/// One line per live cell of a mapped page: page and file offsets, child,
/// rowid, payload and overflow facts where derivable, decoded values, and
/// the raw hex snippet from the cell start.
pub fn sqlite_btree_cell_lines(page: &crate::sqlite::BtreeMapPage) -> Vec<String> {
    page.cells
        .iter()
        .take(MAX_SQLITE_FORENSICS_CELLS)
        .map(|cell| {
            let mut facts = String::new();
            if let Some(child) = cell.child_page {
                facts.push_str(&format!(" child={child}"));
            }
            if let Some(rowid) = cell.rowid {
                facts.push_str(&format!(" rowid={rowid}"));
            }
            if let Some(size) = cell.payload_size {
                facts.push_str(&format!(" payload={size}"));
            }
            if let Some(overflow) = cell.overflow_page {
                facts.push_str(&format!(" overflow={overflow}"));
            }
            let values = sqlite_btree_values_label(&cell.values);
            format!(
                "page {} @ {} (file {}){} | {} | hex {}",
                page.page,
                cell.offset,
                cell.file_offset,
                facts,
                values,
                sqlite_btree_hex_snippet(&cell.raw_snippet)
            )
        })
        .collect()
}

/// One line per deleted record of a map: page and file offsets, recovery
/// source, decoded values, and the raw hex snippet from the cell start.
pub fn sqlite_btree_deleted_lines(map: &crate::sqlite::BtreeMap) -> Vec<String> {
    map.deleted
        .iter()
        .take(MAX_SQLITE_FORENSICS_DELETED)
        .map(|record| {
            format!(
                "page {} @ {} (file {}) [{}] | {} | hex {}",
                record.page,
                record.offset,
                record.file_offset,
                record.source.label(),
                sqlite_btree_values_label(&record.values),
                sqlite_btree_hex_snippet(&record.raw_snippet)
            )
        })
        .collect()
}

/// Table (not index/view/trigger) names of an opened database, in schema
/// order: the Designer panel's table pickers.
pub fn sqlite_designer_table_names(tables: &[crate::sqlite::Table]) -> Vec<String> {
    tables
        .iter()
        .filter(|table| matches!(table.kind, crate::sqlite::TableKind::Table))
        .map(|table| table.name.clone())
        .collect()
}

/// Column names of `name` in an opened database, parsed from its CREATE
/// TABLE statement; empty for an unknown table or one without SQL.
pub fn sqlite_designer_table_columns(tables: &[crate::sqlite::Table], name: &str) -> Vec<String> {
    tables
        .iter()
        .find(|table| table.name == name)
        .and_then(|table| table.sql.as_deref())
        .map(crate::sqlite::table_columns)
        .unwrap_or_default()
}

fn sqlite_csv_field(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

/// The Explorer sample as CSV text (the same row and column caps as
/// [`sqlite_sample_rows`]): NULL is empty, blobs are `X'…'` hex.
pub fn sqlite_rows_csv(rows: &[Vec<crate::sqlite::Value>]) -> String {
    let mut out = String::new();
    for row in rows.iter().take(MAX_SQLITE_EXPLORER_ROWS) {
        for (index, value) in row.iter().take(MAX_SQLITE_EXPLORER_COLUMNS).enumerate() {
            if index > 0 {
                out.push(',');
            }
            let field = match value {
                crate::sqlite::Value::Null => String::new(),
                crate::sqlite::Value::Integer(number) => number.to_string(),
                crate::sqlite::Value::Real(number) => format!("{number}"),
                crate::sqlite::Value::Text(text) => {
                    // Spreadsheet formula-injection guard: a text cell
                    // starting (after blanks) with =, +, - or @ would be
                    // evaluated as a formula when the export is opened
                    // in a spreadsheet. Prefix it with an apostrophe,
                    // which spreadsheets render invisibly and treat the
                    // cell as text. Numeric cells are formatted numbers
                    // and cannot carry formula syntax.
                    let trimmed = text.trim_start_matches([' ', '\t']);
                    if trimmed.starts_with(['=', '+', '-', '@']) {
                        format!("'{text}")
                    } else {
                        text.clone()
                    }
                }
                crate::sqlite::Value::Blob(bytes) => {
                    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                    format!("X'{hex}'")
                }
            };
            out.push_str(&sqlite_csv_field(&field));
        }
        out.push('\n');
    }
    out
}

/// Seconds from the Unix epoch to the Apple epoch (2001-01-01 00:00 UTC).
const SQLITE_APPLE_EPOCH_UNIX_SECONDS: i64 = 978_307_200;
/// Seconds from the Windows FILETIME epoch (1601-01-01) to the Unix epoch.
const SQLITE_FILETIME_EPOCH_UNIX_SECONDS: i64 = 11_644_473_600;
/// Earliest Unix second a guessed SQLite timestamp may fall on (2000-01-01).
const SQLITE_TIMESTAMP_MIN_UNIX_SECONDS: i64 = 946_684_800;
/// First Unix second a guessed SQLite timestamp may not reach (2100-01-01).
const SQLITE_TIMESTAMP_MAX_UNIX_SECONDS: i64 = 4_102_444_800;
/// Smallest raw value read as Apple seconds: below this an integer is an
/// id or a count, not a date a few years after 2001.
const SQLITE_APPLE_SECONDS_MIN_RAW: i64 = 100_000_000;
/// Smallest raw value read as Apple nanoseconds, above every FILETIME in
/// the guessed range so the two 100-ns-scale readings stay apart.
const SQLITE_APPLE_NANOSECONDS_MIN_RAW: i64 = 200_000_000_000_000_000;

/// How an integer cell can be read as a timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqliteTimestampKind {
    /// Seconds since 1970-01-01.
    UnixSeconds,
    /// Milliseconds since 1970-01-01.
    UnixMilliseconds,
    /// Microseconds since 1970-01-01.
    UnixMicroseconds,
    /// Seconds since 2001-01-01.
    AppleSeconds,
    /// Nanoseconds since 2001-01-01.
    AppleNanoseconds,
    /// 100-ns intervals since 1601-01-01.
    WindowsFiletime,
}

impl SqliteTimestampKind {
    /// Every kind, in the order guesses are listed.
    pub const ALL: [SqliteTimestampKind; 6] = [
        SqliteTimestampKind::UnixSeconds,
        SqliteTimestampKind::UnixMilliseconds,
        SqliteTimestampKind::UnixMicroseconds,
        SqliteTimestampKind::AppleSeconds,
        SqliteTimestampKind::AppleNanoseconds,
        SqliteTimestampKind::WindowsFiletime,
    ];

    /// Name shown next to a guessed date.
    pub fn label(self) -> &'static str {
        match self {
            SqliteTimestampKind::UnixSeconds => "Unix seconds",
            SqliteTimestampKind::UnixMilliseconds => "Unix milliseconds",
            SqliteTimestampKind::UnixMicroseconds => "Unix microseconds",
            SqliteTimestampKind::AppleSeconds => "Apple seconds",
            SqliteTimestampKind::AppleNanoseconds => "Apple nanoseconds",
            SqliteTimestampKind::WindowsFiletime => "Windows FILETIME",
        }
    }

    /// Unix seconds and sub-second nanoseconds for `raw` under this reading,
    /// with no plausibility guard beyond overflow.
    pub fn unix_time(self, raw: i64) -> Option<(i64, u32)> {
        let (seconds, nanos): (i128, i128) = match self {
            SqliteTimestampKind::UnixSeconds => (i128::from(raw), 0),
            SqliteTimestampKind::UnixMilliseconds => (
                i128::from(raw).div_euclid(1_000),
                i128::from(raw).rem_euclid(1_000) * 1_000_000,
            ),
            SqliteTimestampKind::UnixMicroseconds => (
                i128::from(raw).div_euclid(1_000_000),
                i128::from(raw).rem_euclid(1_000_000) * 1_000,
            ),
            SqliteTimestampKind::AppleSeconds => {
                (i128::from(raw) + SQLITE_APPLE_EPOCH_UNIX_SECONDS as i128, 0)
            }
            SqliteTimestampKind::AppleNanoseconds => (
                i128::from(raw).div_euclid(1_000_000_000) + SQLITE_APPLE_EPOCH_UNIX_SECONDS as i128,
                i128::from(raw).rem_euclid(1_000_000_000),
            ),
            SqliteTimestampKind::WindowsFiletime => (
                i128::from(raw).div_euclid(10_000_000) - SQLITE_FILETIME_EPOCH_UNIX_SECONDS as i128,
                i128::from(raw).rem_euclid(10_000_000) * 100,
            ),
        };
        Some((i64::try_from(seconds).ok()?, u32::try_from(nanos).ok()?))
    }

    /// Raw magnitudes this kind may be guessed from; the date window in
    /// [`sqlite_timestamp_guesses`] does the rest.
    fn accepts_guess(self, raw: i64) -> bool {
        match self {
            SqliteTimestampKind::AppleSeconds => raw >= SQLITE_APPLE_SECONDS_MIN_RAW,
            SqliteTimestampKind::AppleNanoseconds => raw >= SQLITE_APPLE_NANOSECONDS_MIN_RAW,
            _ => true,
        }
    }
}

/// One plausible reading of an integer cell as a timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqliteTimestampGuess {
    /// The reading that produced the date.
    pub kind: SqliteTimestampKind,
    /// Whole Unix seconds of the date.
    pub unix_seconds: i64,
    /// Sub-second nanoseconds, below one second.
    pub nanos: u32,
}

impl SqliteTimestampGuess {
    /// The date as ISO 8601 UTC text, e.g. `2023-11-14T22:13:20Z`.
    pub fn iso8601_utc(&self) -> String {
        sqlite_iso8601_utc(self.unix_seconds, self.nanos)
    }
}

fn sqlite_iso8601_utc(unix_seconds: i64, nanos: u32) -> String {
    let (year, month, day) = civil_from_days(unix_seconds.div_euclid(86_400));
    let rem = unix_seconds.rem_euclid(86_400);
    let mut text = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    );
    let nanos = nanos % 1_000_000_000;
    if nanos > 0 {
        let fraction = format!("{nanos:09}");
        text.push('.');
        text.push_str(fraction.trim_end_matches('0'));
    }
    text.push('Z');
    text
}

/// `raw` as ISO 8601 UTC text under one chosen reading, with no guessing:
/// `None` only on overflow or a year outside 0..=9999.
pub fn sqlite_timestamp_iso8601(kind: SqliteTimestampKind, raw: i64) -> Option<String> {
    let (seconds, nanos) = kind.unix_time(raw)?;
    let (year, _, _) = civil_from_days(seconds.div_euclid(86_400));
    if !(0..=9999).contains(&year) {
        return None;
    }
    Some(sqlite_iso8601_utc(seconds, nanos))
}

/// Plausible timestamp readings of one integer cell, in [`SqliteTimestampKind::ALL`]
/// order. A reading is offered only when its date falls in
/// 2000-01-01..2100-01-01 UTC and the raw value clears the kind's magnitude
/// floor, so small integers and ids stay unconverted. Unix and Apple seconds
/// overlap in that window and are both offered there.
pub fn sqlite_timestamp_guesses(value: i64) -> Vec<SqliteTimestampGuess> {
    let mut guesses = Vec::new();
    for kind in SqliteTimestampKind::ALL {
        if !kind.accepts_guess(value) {
            continue;
        }
        let Some((unix_seconds, nanos)) = kind.unix_time(value) else {
            continue;
        };
        if (SQLITE_TIMESTAMP_MIN_UNIX_SECONDS..SQLITE_TIMESTAMP_MAX_UNIX_SECONDS)
            .contains(&unix_seconds)
        {
            guesses.push(SqliteTimestampGuess {
                kind,
                unix_seconds,
                nanos,
            });
        }
    }
    guesses
}

/// One integer cell as shown in the Explorer grid: the raw value, with any
/// guessed dates appended in parentheses.
pub fn sqlite_integer_label(value: i64) -> String {
    let guesses = sqlite_timestamp_guesses(value);
    if guesses.is_empty() {
        return value.to_string();
    }
    let parts: Vec<String> = guesses
        .iter()
        .map(|guess| format!("{}: {}", guess.kind.label(), guess.iso8601_utc()))
        .collect();
    format!("{value} ({})", parts.join("; "))
}

/// One Explorer cell as shown in the grid: integers carry their guessed
/// dates, every other value is its plain [`sqlite_value_label`].
pub fn sqlite_value_display_label(value: &crate::sqlite::Value) -> String {
    match value {
        crate::sqlite::Value::Integer(number) => sqlite_integer_label(*number),
        other => sqlite_value_label(other),
    }
}

/// Most files one recovery run writes.
pub const MAX_RECOVERY_WRITES: usize = 1000;
/// Most recovery rows the dialog draws.
pub const MAX_RECOVERY_SHOWN: usize = 500;

/// One entry of the recovery dialog.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryRow {
    pub path: String,
    pub size: u64,
    /// Data offset in the image, when the parser knows it.
    pub offset: Option<usize>,
    pub deleted: bool,
    /// Whether the entry is a recovery result: marked deleted, or
    /// reconstructed by recovery (found in directory slack, or reached
    /// through a deleted directory) without being marked deleted. Set
    /// from `FsEntry::is_recovered` at load, so a recovered-only child of
    /// a deleted directory is not hidden by the deleted-only filter.
    pub recovered: bool,
    /// Where the entry came from: `filesystem` or `NTFS`.
    pub source: &'static str,
    /// Index into the source's entry list.
    pub index: usize,
    /// Index in the full row list, for selection.
    pub row: usize,
    /// Which volume slice this entry belongs to (index into recover_volumes).
    pub volume_index: usize,
}

impl RecoveryRow {
    /// Whether the entry is marked deleted or was reconstructed by
    /// recovery, mirroring `FsEntry::is_recovered`.
    pub fn is_recovered(&self) -> bool {
        self.deleted || self.recovered
    }
}

/// Filters of the recovery dialog.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryFilter {
    pub name: String,
    pub extension: String,
    pub min_size: String,
    pub max_size: String,
    pub deleted_only: bool,
}

/// Keep the rows matching every set filter field.
///
/// `name` is a case-insensitive substring of the path, `extension` matches the
/// file suffix (with or without a dot), and the sizes are byte counts.
pub fn filter_recovery(rows: &[RecoveryRow], filter: &RecoveryFilter) -> Vec<RecoveryRow> {
    let name = filter.name.trim().to_ascii_lowercase();
    let extension = filter
        .extension
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    let min = filter.min_size.trim().parse::<u64>().ok();
    let max = filter.max_size.trim().parse::<u64>().ok();
    rows.iter()
        .filter(|row| {
            (!filter.deleted_only || row.is_recovered())
                && (name.is_empty() || row.path.to_ascii_lowercase().contains(&name))
                && (extension.is_empty()
                    || row
                        .path
                        .to_ascii_lowercase()
                        .ends_with(&format!(".{extension}")))
                && min.is_none_or(|min| row.size >= min)
                && max.is_none_or(|max| row.size <= max)
        })
        .cloned()
        .collect()
}

fn recovery_item_from_row(row: &RecoveryRow) -> crate::volume::Item {
    crate::volume::Item {
        path: row.path.clone(),
        size: row.size,
        is_dir: row.path.ends_with('/'),
        modified: None,
        deleted: row.is_recovered(),
    }
}

/// The volume items for `rows`, in row order: item positions are row
/// positions, which is what makes a tree node's index translatable through
/// the row at that position. A directory is recognised only by a trailing
/// slash here; [`HexCraftApp::recovery_tree`] prefers the flags recorded
/// when the image was loaded.
pub fn recovery_items_from_rows(rows: &[RecoveryRow]) -> Vec<crate::volume::Item> {
    rows.iter().map(recovery_item_from_row).collect()
}

/// One display row of the recovery tree: a node, a section header, or the
/// cap note.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryTreeRow {
    pub depth: usize,
    pub label: String,
    pub path: String,
    /// Byte size of a file node; `None` for directories and headers.
    pub size: Option<u64>,
    pub is_dir: bool,
    /// [`RecoveryRow::row`] to select on click; `None` for implicit
    /// directories and headers.
    pub recover_row: Option<usize>,
    pub unknown: bool,
    pub header: bool,
}

/// Flatten `tree`, built from `rows` by [`HexCraftApp::recovery_tree`] or
/// from [`recovery_items_from_rows`], into display rows: the root subtree,
/// then the `<unknown>` bucket under its own header, then a note for the
/// root duplicates a tree cannot place. At most `cap` node rows are
/// emitted; a `… more` row ends the list instead of the rest. Iterative,
/// so a deep path cannot overflow the stack.
pub fn recovery_tree_rows(
    tree: &crate::volume::RecoveredTree,
    rows: &[RecoveryRow],
    cap: usize,
) -> Vec<RecoveryTreeRow> {
    let make_row = |node: &crate::volume::RecoveredNode,
                    depth: usize,
                    unknown: bool,
                    label: String| RecoveryTreeRow {
        depth,
        label,
        path: node.path.clone(),
        size: node
            .item
            .as_ref()
            .filter(|_| !node.is_dir())
            .map(|item| item.size),
        is_dir: node.is_dir(),
        recover_row: node
            .index
            .and_then(|index| rows.get(index))
            .filter(|row| node.item.as_ref().is_none_or(|item| item.path == row.path))
            .map(|row| row.row),
        unknown,
        header: false,
    };
    let more_row = || RecoveryTreeRow {
        label: "… more".to_string(),
        header: true,
        ..RecoveryTreeRow::default()
    };
    let mut out = Vec::new();
    let mut node_rows = 0usize;
    if tree.root.item.is_some() {
        if cap == 0 {
            return vec![more_row()];
        }
        out.push(make_row(&tree.root, 0, false, "/".to_string()));
        node_rows += 1;
    }
    let mut pending: Vec<(&crate::volume::RecoveredNode, usize, bool)> = tree
        .root
        .children
        .iter()
        .rev()
        .map(|node| (node, 0, false))
        .collect();
    let mut unknown_open = false;
    while !pending.is_empty() || (!unknown_open && !tree.unknown.is_empty()) {
        if pending.is_empty() {
            unknown_open = true;
            let count = tree.unknown_len();
            out.push(RecoveryTreeRow {
                label: format!(
                    "<unknown> ({} entr{})",
                    count,
                    if count == 1 { "y" } else { "ies" }
                ),
                path: "/<unknown>".to_string(),
                is_dir: true,
                unknown: true,
                header: true,
                ..RecoveryTreeRow::default()
            });
            for node in tree.unknown.iter().rev() {
                pending.push((node, 1, true));
            }
            continue;
        }
        let Some((node, depth, unknown)) = pending.pop() else {
            continue;
        };
        if node_rows >= cap {
            out.push(more_row());
            return out;
        }
        out.push(make_row(node, depth, unknown, node.name.clone()));
        node_rows += 1;
        for child in node.children.iter().rev() {
            pending.push((child, depth + 1, unknown));
        }
    }
    if !tree.unplaced.is_empty() {
        let count = tree.unplaced.len();
        out.push(RecoveryTreeRow {
            label: format!(
                "{} unplaced root entr{}",
                count,
                if count == 1 { "y" } else { "ies" }
            ),
            header: true,
            ..RecoveryTreeRow::default()
        });
    }
    out
}

/// The file name a recovered entry is written as: the last path component
/// with separators and characters Windows or Unix reject replaced.
pub fn safe_file_name(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    if out.is_empty() || out == "." || out == ".." {
        out = "recovered".to_string();
    }
    out
}

/// A path in `directory` that does not exist yet: `name`, else `name-1`,
/// `name-2` … indefinitely, until we find one that does not exist (up to
/// 10_000 attempts to avoid infinite loops).
pub fn unique_path(directory: &std::path::Path, name: &str) -> std::path::PathBuf {
    let initial = directory.join(name);
    if !initial.exists() {
        return initial;
    }
    let path = std::path::Path::new(name);
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("recovered");
    let extension = path.extension().and_then(|extension| extension.to_str());
    for number in 1..=10_000 {
        let candidate = match extension {
            Some(extension) => directory.join(format!("{stem}-{number}.{extension}")),
            None => directory.join(format!("{stem}-{number}")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    // Fallback: prepend a UUID-like suffix to guarantee uniqueness.
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let suffix = COUNTER.fetch_add(1, Ordering::Relaxed);
    directory.join(format!("{stem}-{suffix}"))
}

/// Map a case event source label to a Sigma hunt source.
pub fn hunt_source_for(label: &str) -> crate::sigma::HuntSource {
    let lower = label.to_ascii_lowercase();
    if lower.contains("registry") {
        crate::sigma::HuntSource::Registry
    } else if lower.contains("evtx") || lower.contains("event log") {
        crate::sigma::HuntSource::Evtx
    } else if lower.contains("filesystem") || lower.contains("usn") || lower.contains("ntfs") {
        crate::sigma::HuntSource::Ntfs
    } else {
        crate::sigma::HuntSource::ExecutionArtifact
    }
}

/// The case timeline as Sigma hunt events, capped at [`MAX_TREE_ROWS`].
pub fn case_hunt_events(case: &Case) -> Vec<crate::sigma::HuntEvent> {
    case.timeline_sorted()
        .into_iter()
        .take(MAX_TREE_ROWS)
        .map(|event| {
            crate::sigma::HuntEvent::new(hunt_source_for(&event.source), event.subject.as_str())
                .with_field("detail", event.detail.as_str())
                .with_field("kind", event.kind.label())
                .with_field("source", event.source.as_str())
        })
        .collect()
}

/// One line per Sigma match: rule, level and the matched event's origin.
pub fn sigma_match_rows(
    matches: &[crate::sigma::SigmaMatch],
    events: &[crate::sigma::HuntEvent],
) -> Vec<String> {
    matches
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|found| {
            let origin = events
                .get(found.record_offset)
                .map(|event| event.origin.as_str())
                .unwrap_or("-");
            format!(
                "{} [{}] {} → {origin}",
                found.rule_title,
                found.level.label(),
                found.rule_id
            )
        })
        .collect()
}

/// One hash DB entry as the workflow window lists it for category
/// assignment: the digest a `KnownFiles::set_category` call needs, plus
/// the name and current category to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowHashEntry {
    pub algorithm: checksums::Algorithm,
    pub digest: String,
    pub name: String,
    pub category: crate::hashset::HashSetCategory,
}

/// How many hash DB entries the workflow window lists for assignment.
pub const WORKFLOW_HASH_ENTRY_ROWS: usize = 200;

/// The hash set's entries in `KnownFiles::digests` order, with the name
/// and category each digest carries.
pub fn workflow_hash_entries(set: &crate::hashset::KnownFiles) -> Vec<WorkflowHashEntry> {
    set.digests()
        .into_iter()
        .filter_map(|(algorithm, digest)| {
            let entry = set.find(algorithm, &digest)?;
            Some(WorkflowHashEntry {
                algorithm,
                digest,
                name: entry.name.clone(),
                category: entry.category,
            })
        })
        .collect()
}

/// Assign `category` to each selected digest in `set`, returning how many
/// selections named a digest the set knows. Unknown or invalid digests
/// are skipped.
pub fn assign_hash_category(
    set: &mut crate::hashset::KnownFiles,
    selected: &[(checksums::Algorithm, String)],
    category: crate::hashset::HashSetCategory,
) -> usize {
    selected
        .iter()
        .filter(|(algorithm, digest)| set.set_category(*algorithm, digest, category))
        .count()
}

/// Classify evidence hashes against a known-file set, one line per item.
pub fn hash_classification_rows(
    known: &crate::hashset::KnownFiles,
    evidence: &[(String, Vec<(checksums::Algorithm, String)>)],
) -> Vec<String> {
    evidence
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|(id, hashes)| {
            let category = known.classify(hashes);
            format!("{id}: {} ({} hash(es))", category.label(), hashes.len())
        })
        .collect()
}

/// Sigma severity choices for the panel's level filter, least severe first.
pub const SIGMA_LEVEL_CHOICES: [crate::sigma::SigmaLevel; 5] = [
    crate::sigma::SigmaLevel::Informational,
    crate::sigma::SigmaLevel::Low,
    crate::sigma::SigmaLevel::Medium,
    crate::sigma::SigmaLevel::High,
    crate::sigma::SigmaLevel::Critical,
];

/// Build the Sigma filter from the panel fields. `level` is an index into
/// [`SIGMA_LEVEL_CHOICES`] plus one, zero meaning any level.
pub fn sigma_filter_for(level: usize, status: &str, tags: &str) -> crate::sigma::SigmaFilter {
    let levels = level
        .checked_sub(1)
        .and_then(|index| SIGMA_LEVEL_CHOICES.get(index).copied())
        .map(|min| (min, crate::sigma::SigmaLevel::Unknown));
    let status = status.trim();
    let statuses = if status.is_empty() {
        Vec::new()
    } else {
        vec![crate::sigma::SigmaStatus::parse(status)]
    };
    crate::sigma::SigmaFilter {
        levels,
        statuses,
        tags: tags.split_whitespace().map(str::to_string).collect(),
    }
}

/// Offsets of Sigma matches into the document, aligned with the match rows.
pub fn sigma_match_offsets(
    matches: &[crate::sigma::SigmaMatch],
    events: &[crate::sigma::HuntEvent],
) -> Vec<Option<usize>> {
    matches
        .iter()
        .map(|found| {
            events.get(found.record_offset).and_then(|event| {
                offset_in_text(&event.origin)
                    .or_else(|| event.field("detail").and_then(offset_in_text))
            })
        })
        .collect()
}

/// A case-tree section for the workflow's hash-set, Sigma and YARA results,
/// or `None` when there are none. Long lines are clipped and each group is
/// capped at [`CASE_TREE_MAX_EVENTS`].
pub fn workflow_results_section(
    hash: &[String],
    sigma: &[String],
    yara: &[String],
) -> Option<CaseTreeSection> {
    let mut rows = Vec::new();
    for (source, lines) in [("hash set", hash), ("sigma", sigma), ("yara", yara)] {
        for (number, line) in lines.iter().take(CASE_TREE_MAX_EVENTS).enumerate() {
            rows.push(CaseTreeRow {
                id: format!("workflow:{source}:{number}"),
                label: format!("{source}: {}", clipped_text(line, CASE_TREE_MAX_TEXT)),
                offset: offset_in_text(line),
                ..CaseTreeRow::default()
            });
        }
    }
    (!rows.is_empty()).then(|| CaseTreeSection {
        title: format!("Workflow results ({})", rows.len()),
        rows,
    })
}

/// Files under `directory`, depth first, sorted and capped at `max`.
pub fn collect_files(directory: &std::path::Path, max: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            if files.len() >= max {
                files.sort();
                return files;
            }
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

/// The progress text of the ingest runner.
pub fn ingest_progress_label(fraction: f32, running: bool) -> String {
    let percent = (fraction.clamp(0.0, 1.0) * 100.0).round() as u32;
    if running {
        format!("{percent}%")
    } else if fraction > 0.0 {
        format!("done ({percent}%)")
    } else {
        "idle".to_string()
    }
}

/// One entry of a filesystem family the unified volume reader does not know.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VolumeRow {
    pub path: String,
    pub size: u64,
    pub is_dir: bool,
    pub detail: String,
}

/// Try F2FS, Minix and ZFS on a volume and return the first one that reads,
/// with its family name and entries capped at [`MAX_TREE_ROWS`].
pub fn alternate_volume_rows(bytes: &[u8]) -> Option<(String, Vec<VolumeRow>)> {
    if let Ok(f2fs) = crate::f2fs::F2fs::parse(bytes) {
        let rows = f2fs
            .entries()
            .iter()
            .take(MAX_TREE_ROWS)
            .map(|entry| VolumeRow {
                path: entry.path.clone(),
                size: entry.size,
                is_dir: entry.is_dir,
                detail: entry
                    .symlink_target
                    .clone()
                    .unwrap_or_else(|| "f2fs".to_string()),
            })
            .collect();
        return Some(("F2FS".to_string(), rows));
    }
    if let Ok(minix) = crate::minix::Minix::parse(bytes) {
        let rows = minix
            .entries()
            .iter()
            .take(MAX_TREE_ROWS)
            .map(|entry| VolumeRow {
                path: entry.path.clone(),
                size: u64::from(entry.size),
                is_dir: entry.is_dir,
                detail: entry
                    .symlink_target
                    .clone()
                    .unwrap_or_else(|| "minix".to_string()),
            })
            .collect();
        return Some(("Minix".to_string(), rows));
    }
    if let Ok(zfs) = crate::zfs::Zfs::parse(bytes) {
        let mut rows = Vec::new();
        for dataset in zfs.datasets().iter().filter(|dataset| dataset.readable()) {
            let Ok(entries) = zfs.entries(dataset) else {
                continue;
            };
            for entry in entries {
                if rows.len() >= MAX_TREE_ROWS {
                    break;
                }
                rows.push(VolumeRow {
                    path: format!("{}/{}", dataset.name, entry.path),
                    size: entry.size.unwrap_or(0),
                    is_dir: entry.kind.is_dir(),
                    detail: dataset.kind_name().to_string(),
                });
            }
        }
        if !rows.is_empty() {
            return Some(("ZFS".to_string(), rows));
        }
    }
    None
}

/// Kinds of log the viewer reads, in the order of the dialog's selector.
pub const LOG_KINDS: [&str; 3] = ["journald", "macOS unified log", "PCAP"];
/// Sources offered in the volume journal viewer, in selector order.
pub const JOURNAL_SOURCE_CHOICES: [&str; 5] =
    ["all sources", "$LogFile", "$UsnJrnl", "MFT", "ext journal"];

/// Whether the first bytes of an image can hold volume journals: an NTFS boot
/// sector, an ext superblock or a partition table (MBR or GPT).
fn looks_like_journal_image(head: &[u8]) -> bool {
    if head.get(3..11) == Some(b"NTFS    ".as_slice()) {
        return true;
    }
    if head.get(1024 + 56..1024 + 58) == Some(&[0x53, 0xEF][..]) {
        return true;
    }
    if head.len() >= 512
        && head.get(510..512) == Some(&[0x55, 0xAA][..])
        && (0..4).any(|slot| head.get(446 + slot * 16 + 4) != Some(&0))
    {
        return true;
    }
    head.get(512..520) == Some(b"EFI PART".as_slice())
}

/// Map one of [`JOURNAL_SOURCE_CHOICES`] to the activity source it filters on;
/// the first choice, and any out-of-range one, keeps every source.
pub fn journal_activity_source(choice: usize) -> Option<crate::filesystem::ActivitySource> {
    use crate::filesystem::ActivitySource;
    match choice {
        1 => Some(ActivitySource::LogFile),
        2 => Some(ActivitySource::Usn),
        3 => Some(ActivitySource::Mft),
        4 => Some(ActivitySource::ExtJournal),
        _ => None,
    }
}

/// Short name of what an activity record's offset points into.
pub fn activity_offset_kind(offset: crate::filesystem::ActivityOffset) -> &'static str {
    use crate::filesystem::ActivityOffset;
    match offset {
        ActivityOffset::Image(_) => "image",
        ActivityOffset::UsnStream(_) => "usn_stream",
        ActivityOffset::Mft(_) => "mft",
    }
}

/// Summary lines of one volume's journals: volume type, offset, size and the
/// count of every journal it holds, as shown in the volume journal viewer.
pub fn volume_journal_summary_lines(
    partition: Option<usize>,
    offset: usize,
    length: usize,
    journals: &crate::filesystem::VolumeJournals,
    source: Option<crate::filesystem::ActivitySource>,
) -> Vec<String> {
    let where_text = match partition {
        Some(slot) => format!("partition {slot} volume at offset 0x{offset:X}"),
        None => format!("volume at offset 0x{offset:X}"),
    };
    let mut lines = vec![format!(
        "{where_text}: {} · {} bytes ({}) · {} MFT entries",
        journals.kind.label(),
        length,
        format_bytes(length as u64),
        journals.mft.len()
    )];
    match &journals.logfile {
        Some(logfile) => lines.push(format!(
            "  $LogFile: {} record(s), {} operation(s), {} journal operation(s)",
            logfile.records().len(),
            logfile.operations().len(),
            logfile.journal_operations().len()
        )),
        None => lines.push("  $LogFile: not found or unreadable".to_string()),
    }
    match &journals.usn {
        Some(usn) => lines.push(format!("  $UsnJrnl: {} record(s)", usn.records().len())),
        None => lines.push("  $UsnJrnl: not found or unreadable".to_string()),
    }
    lines.push(format!(
        "  $ObjId: {} index entr{}",
        journals.objid_entries.len(),
        if journals.objid_entries.len() == 1 {
            "y"
        } else {
            "ies"
        }
    ));
    let missing = journals.missing_mft_records().len();
    lines.push(format!(
        "  replayed: {} $LogFile operation(s), {missing} missing from the live MFT",
        journals.replayed.len()
    ));
    if let Some(ext) = &journals.ext_journal {
        lines.push(format!(
            "  ext journal (jbd2): {} · inode {} · {} bytes ({}) · block size {} · clean {} · {} transaction(s) · {} block(s) · {} recovered entr{}",
            if ext.present { "present" } else { "absent" },
            ext.inode,
            ext.size,
            format_bytes(ext.size),
            ext.block_size,
            if ext.clean { "yes" } else { "no" },
            ext.transactions,
            ext.blocks.len(),
            ext.recovered_entries.len(),
            if ext.recovered_entries.len() == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    let activity_count = match source {
        Some(source) => journals.activity_by_source(source).len(),
        None => journals.activity.len(),
    };
    let filter_note = source
        .map(|source| format!(" from {}", source.label()))
        .unwrap_or_else(|| " from all sources".to_string());
    lines.push(format!(
        "  activity: {activity_count} record(s){filter_note}"
    ));
    for warning in &journals.warnings {
        lines.push(format!("  warning: {warning}"));
    }
    if let Some(usn) = &journals.usn {
        for warning in usn.warnings() {
            lines.push(format!("  $UsnJrnl warning: {warning}"));
        }
    }
    lines
}

/// One USN reason as shown in a journal row: the hex bits, plus the
/// decoded bit names in parentheses when the parsed $UsnJrnl record at the
/// same stream offset named any (`reason 0x80000200 (FILE_DELETE, CLOSE)`).
/// With no names it is the hex bits alone.
pub fn format_usn_reason(bits: u32, names: &[&str]) -> String {
    if names.is_empty() {
        format!("reason 0x{bits:08X}")
    } else {
        format!("reason 0x{bits:08X} ({})", names.join(", "))
    }
}

/// The USN reason names of a volume's parsed $UsnJrnl, keyed by the record's
/// offset in the $J stream: an activity record carries only the raw reason
/// bits, and the names live on the parsed USN record at the same offset.
/// Mirrors the CLI's `fs journals` lookup.
pub fn usn_reason_names_by_offset(
    journals: &crate::filesystem::VolumeJournals,
) -> BTreeMap<u64, Vec<&'static str>> {
    journals
        .usn
        .as_ref()
        .map(|usn| {
            usn.records()
                .iter()
                .map(|record| (record.offset, record.reason_names()))
                .collect()
        })
        .unwrap_or_default()
}

/// Activity rows of a parsed NTFS or ext volume's journals, capped at
/// [`MAX_TREE_ROWS`].
pub fn volume_activity_rows(
    journals: &crate::filesystem::VolumeJournals,
    source: Option<crate::filesystem::ActivitySource>,
) -> Vec<LogRow> {
    volume_activity_rows_with_redo(journals, source, 0).0
}

/// Activity rows with a redo target per row: `Some` only for $LogFile rows
/// naming an MFT record on a volume whose $LogFile was parsed, where
/// `volume` is the volume's index in [`HexCraftApp::journal_volumes`].
pub fn volume_activity_rows_with_redo(
    journals: &crate::filesystem::VolumeJournals,
    source: Option<crate::filesystem::ActivitySource>,
    volume: usize,
) -> (Vec<LogRow>, Vec<Option<JournalRedoTarget>>) {
    use crate::filesystem::ActivitySource;
    let usn_reason_names = usn_reason_names_by_offset(journals);
    let mut rows = Vec::new();
    let mut targets = Vec::new();
    for record in &journals.activity {
        if rows.len() >= MAX_TREE_ROWS {
            break;
        }
        if source.is_some_and(|wanted| wanted != record.source) {
            continue;
        }
        let detail = match record.source {
            ActivitySource::LogFile => record
                .log_kind
                .map(|kind| format!("{:?}", kind))
                .unwrap_or_else(|| "redo".to_string()),
            ActivitySource::Usn => record
                .reason_bits
                .map(|bits| {
                    format_usn_reason(
                        bits,
                        usn_reason_names
                            .get(&record.jump_offset())
                            .map(Vec::as_slice)
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or_else(|| "usn".to_string()),
            ActivitySource::Mft => "mft".to_string(),
            ActivitySource::ExtJournal => "ext".to_string(),
        };
        rows.push(LogRow {
            time: record
                .timestamp
                .map(crate::inspector::format_unix_time)
                .unwrap_or_default(),
            source: record.source.label().to_string(),
            text: format!(
                "{detail}  {}  @ 0x{:08X} ({}){}{}",
                record.name,
                record.jump_offset(),
                activity_offset_kind(record.offset),
                record
                    .mft
                    .map(|mft| format!("  mft {mft}"))
                    .unwrap_or_default(),
                if record.present_in_mft {
                    String::new()
                } else {
                    "  [missing from live MFT]".to_string()
                }
            ),
        });
        targets.push(match (record.source, record.mft) {
            (ActivitySource::LogFile, Some(mft)) if journals.logfile.is_some() => {
                Some(JournalRedoTarget {
                    volume,
                    mft,
                    name: record.name.clone(),
                })
            }
            _ => None,
        });
    }
    (rows, targets)
}

/// Whether a $LogFile apply replays the redo or the undo operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalApplyMode {
    Redo,
    Undo,
}

impl JournalApplyMode {
    /// Lower-case name used in the Apply buttons and status lines.
    pub fn label(self) -> &'static str {
        match self {
            JournalApplyMode::Redo => "redo",
            JournalApplyMode::Undo => "undo",
        }
    }
}

/// The operations naming `mft`, in log order. Operations whose target MFT
/// was not decoded are not selected, so another file's operations are
/// never applied to this file.
pub fn select_log_operations_for_mft(
    operations: &[crate::logfile::LogOperation],
    mft: u64,
) -> Vec<crate::logfile::LogOperation> {
    operations
        .iter()
        .filter(|operation| operation.target_mft == Some(mft))
        .cloned()
        .collect()
}

/// How many of `operations` are nonresident-value writes the selected
/// `mode` would apply but that cannot be attributed to `mft` (their target
/// was not decoded, or names another record): an `UpdateNonresidentValue`
/// redo in redo mode, an `UpdateNonresidentValue` undo in undo mode. Like
/// the CLI, these are reported as a warning, not applied.
pub fn unattributed_nonresident_operations(
    operations: &[crate::logfile::LogOperation],
    mft: u64,
    mode: JournalApplyMode,
) -> usize {
    operations
        .iter()
        .filter(|operation| {
            let opcode = match mode {
                JournalApplyMode::Redo => operation.opcode,
                JournalApplyMode::Undo => operation.undo_opcode,
            };
            opcode == crate::logfile::OP_UPDATE_NONRESIDENT_VALUE
                && operation.target_mft != Some(mft)
        })
        .count()
}

/// Apply the `mode` operations naming `mft` to `base`; see
/// [`crate::logfile::apply_redo`] and [`crate::logfile::apply_undo`].
pub fn apply_logfile_for_mft(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[crate::logfile::LogOperation],
    cluster_size: u64,
    mft: u64,
    mode: JournalApplyMode,
) -> Result<Vec<u8>, crate::logfile::LogFileError> {
    apply_journal_file_data(base, log_bytes, operations, cluster_size, mft, mode)
        .map(|outcome| outcome.bytes)
}

/// Apply the redo operations naming `mft` to `base`, in LSN order; see
/// [`crate::logfile::apply_redo`]. Operations whose target MFT was not
/// decoded are not selected, so another file's redo is never applied.
pub fn apply_logfile_redo_for_mft(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[crate::logfile::LogOperation],
    cluster_size: u64,
    mft: u64,
) -> Result<Vec<u8>, crate::logfile::LogFileError> {
    apply_logfile_for_mft(
        base,
        log_bytes,
        operations,
        cluster_size,
        mft,
        JournalApplyMode::Redo,
    )
}

/// Apply the undo operations naming `mft` to `base`, in reverse LSN order;
/// see [`crate::logfile::apply_undo`] (the per-MFT counterpart of
/// `LogFile::apply_undo_to_file_data`, which applies the whole log).
pub fn apply_logfile_undo_for_mft(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[crate::logfile::LogOperation],
    cluster_size: u64,
    mft: u64,
) -> Result<Vec<u8>, crate::logfile::LogFileError> {
    apply_logfile_for_mft(
        base,
        log_bytes,
        operations,
        cluster_size,
        mft,
        JournalApplyMode::Undo,
    )
}

/// The result of applying one file's $LogFile `mode` operations to its
/// current bytes: the new bytes plus everything the status line reports.
#[derive(Clone, Debug)]
pub struct JournalApplyOutcome {
    pub mode: JournalApplyMode,
    pub mft: u64,
    /// Operations naming `mft` that were applied.
    pub operations: usize,
    /// Nonresident writes in the log that could not be attributed to
    /// `mft` and were not applied; see [`JournalApplyOutcome::warnings`].
    pub unattributed_nonresident: usize,
    /// Length of the file's current bytes before applying.
    pub base_size: usize,
    /// Length of `bytes`.
    pub size: usize,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

impl JournalApplyOutcome {
    /// Warnings the apply could not silently drop, as in the CLI: any
    /// nonresident write in the log may belong to this file yet cannot be
    /// attributed to it.
    pub fn warnings(&self) -> Vec<String> {
        if self.unattributed_nonresident == 0 {
            Vec::new()
        } else {
            vec![format!(
                "{} UpdateNonresidentValue operation(s) could not be attributed to an MFT record and were not applied",
                self.unattributed_nonresident
            )]
        }
    }

    /// The status line for this apply: operation count, size change and
    /// SHA-256, with the written path when the result was saved to `output`.
    pub fn summary_line(&self, name: &str, output: Option<&std::path::Path>) -> String {
        let written = output
            .map(|path| format!(", written to {}", path.display()))
            .unwrap_or_default();
        format!(
            "Apply {} to {name} (mft {}): {} operation(s), {} -> {} bytes, sha256 {}{written}",
            self.mode.label(),
            self.mft,
            self.operations,
            self.base_size,
            self.size,
            self.sha256,
        )
    }
}

/// The log image an apply must slice for a parsed `logfile`: its repaired
/// bytes ([`crate::logfile::LogFile::bytes`]), with update sequence arrays
/// applied and each multi-page record's client data compacted contiguously
/// over its fragments. Parsed operation payload offsets index this image,
/// never the raw $LogFile stream read from the volume.
pub fn logfile_repaired_bytes(logfile: &crate::logfile::LogFile) -> &[u8] {
    logfile.bytes()
}

/// Apply `mft`'s `mode` operations to `base` and collect the outcome,
/// including the unattributed-nonresident count over all of `operations`.
pub fn apply_journal_file_data(
    base: &[u8],
    log_bytes: &[u8],
    operations: &[crate::logfile::LogOperation],
    cluster_size: u64,
    mft: u64,
    mode: JournalApplyMode,
) -> Result<JournalApplyOutcome, crate::logfile::LogFileError> {
    let selected = select_log_operations_for_mft(operations, mft);
    let applied = match mode {
        JournalApplyMode::Redo => {
            crate::logfile::apply_redo(base, log_bytes, &selected, cluster_size)
        }
        JournalApplyMode::Undo => {
            crate::logfile::apply_undo(base, log_bytes, &selected, cluster_size)
        }
    }?;
    Ok(JournalApplyOutcome {
        mode,
        mft,
        operations: selected.len(),
        unattributed_nonresident: unattributed_nonresident_operations(operations, mft, mode),
        base_size: base.len(),
        size: applied.len(),
        sha256: checksums::Algorithm::Sha256.compute(&applied),
        bytes: applied,
    })
}

/// The viewer-message lines for an apply: its summary line, an optional
/// delivery note (not written / cannot write), then each warning.
pub fn journal_apply_outcome_lines(
    name: &str,
    outcome: &JournalApplyOutcome,
    output: Option<&std::path::Path>,
    note: Option<&str>,
) -> Vec<String> {
    let mut lines = vec![outcome.summary_line(name, output)];
    if let Some(note) = note {
        lines.push(note.to_string());
    }
    lines.extend(
        outcome
            .warnings()
            .into_iter()
            .map(|warning| format!("warning: {warning}")),
    );
    lines
}

/// Write an apply's reconstructed bytes to `path`.
pub fn write_journal_apply_output(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::fileio::write_file(path, bytes)
}

/// The file name offered in the save dialog for an apply result: the
/// file's own name, sanitised, or `mft-<n>` when it has none.
pub fn journal_apply_output_name(name: &str, mft: u64) -> String {
    if name.trim().is_empty() {
        format!("mft-{mft}")
    } else {
        safe_file_name(name)
    }
}

/// One row of the log viewer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogRow {
    pub time: String,
    pub source: String,
    pub text: String,
}

/// journald entries as viewer rows, capped at [`MAX_TREE_ROWS`].
pub fn journal_rows(journal: &crate::journald::JournalFile) -> Vec<LogRow> {
    journal
        .entries()
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|entry| LogRow {
            time: crate::inspector::format_unix_time((entry.timestamp / 1_000_000) as i64),
            source: entry
                .field("_COMM")
                .or_else(|| entry.field("SYSLOG_IDENTIFIER"))
                .unwrap_or("journal")
                .to_string(),
            text: clipped_text(entry.message().unwrap_or(""), CASE_TREE_MAX_TEXT),
        })
        .collect()
}

/// macOS unified-log entries as viewer rows, capped at [`MAX_TREE_ROWS`].
pub fn unified_log_rows(log: &crate::macos_log::UnifiedLog) -> Vec<LogRow> {
    log.entries()
        .iter()
        .take(MAX_TREE_ROWS)
        .map(|entry| LogRow {
            time: crate::inspector::format_unix_time((entry.timestamp / 1_000_000_000) as i64),
            source: format!("{} [{}:{}]", entry.process, entry.subsystem, entry.category),
            text: clipped_text(&entry.message, CASE_TREE_MAX_TEXT),
        })
        .collect()
}

/// PCAP flows, streams, HTTP messages, DNS messages and TLS hellos as viewer
/// rows, capped at [`MAX_TREE_ROWS`].
pub fn pcap_rows(capture: &crate::pcap::Capture) -> Vec<LogRow> {
    let time = |stamp: Option<crate::pcap::Timestamp>| {
        stamp
            .map(|stamp| crate::inspector::format_unix_time(stamp.seconds as i64))
            .unwrap_or_default()
    };
    let mut rows = Vec::new();
    for flow in capture.flows() {
        if rows.len() >= MAX_TREE_ROWS {
            return rows;
        }
        rows.push(LogRow {
            time: time(flow.first_time),
            source: "flow".to_string(),
            text: format!(
                "{} → {} {} · {} packet(s), {} bytes",
                flow.src,
                flow.dst,
                flow.protocol_label(),
                flow.packets,
                flow.bytes
            ),
        });
    }
    for stream in capture.streams() {
        if rows.len() >= MAX_TREE_ROWS {
            return rows;
        }
        rows.push(LogRow {
            time: time(stream.first_time),
            source: format!("stream {} {}", stream.id, stream.protocol_label()),
            text: format!(
                "{} → {} · {} packet(s), {} bytes{}",
                stream.src,
                stream.dst,
                stream.packets,
                stream.bytes,
                if stream.gaps > 0 {
                    format!(" · {} gap(s)", stream.gaps)
                } else {
                    String::new()
                }
            ),
        });
    }
    for message in capture.http_messages() {
        if rows.len() >= MAX_TREE_ROWS {
            return rows;
        }
        rows.push(LogRow {
            time: String::new(),
            source: if message.is_request() {
                "http request".to_string()
            } else {
                "http response".to_string()
            },
            text: format!(
                "{}{}",
                clipped_text(&message.start_line, CASE_TREE_MAX_TEXT),
                message
                    .host()
                    .map(|host| format!(" · {host}"))
                    .unwrap_or_default()
            ),
        });
    }
    for dns in capture.dns_messages() {
        if rows.len() >= MAX_TREE_ROWS {
            return rows;
        }
        rows.push(LogRow {
            time: String::new(),
            source: if dns.response {
                "dns response".to_string()
            } else {
                "dns query".to_string()
            },
            text: format!(
                "id {} rcode {} · {} question(s), {} answer(s)",
                dns.id,
                dns.rcode,
                dns.questions.len(),
                dns.answers.len()
            ),
        });
    }
    for hello in capture.tls_client_hellos() {
        if rows.len() >= MAX_TREE_ROWS {
            return rows;
        }
        rows.push(LogRow {
            time: String::new(),
            source: "tls client hello".to_string(),
            text: format!(
                "version 0x{:04X} · {} · alpn {}",
                hello.version,
                hello.server_name.as_deref().unwrap_or("-"),
                if hello.alpn.is_empty() {
                    "-".to_string()
                } else {
                    hello.alpn.join(",")
                }
            ),
        });
    }
    rows
}

/// The passwords one unlock run tries: the single field first, then the list
/// field one per line, trimmed, without empties or duplicates, capped at
/// `max`.
pub fn password_candidates(single: &str, list: &str, max: usize) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    for candidate in std::iter::once(single).chain(list.lines()) {
        let candidate = candidate.trim();
        if candidate.is_empty() || candidates.iter().any(|seen| seen == candidate) {
            continue;
        }
        candidates.push(candidate.to_string());
        if candidates.len() >= max {
            break;
        }
    }
    candidates
}

/// Actions the Block panel can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockAction {
    Copy,
    Fill,
    Replace,
    Insert,
    Delete,
}

impl BlockAction {
    /// Every action, in display order.
    pub const ALL: [Self; 5] = [
        Self::Copy,
        Self::Fill,
        Self::Replace,
        Self::Insert,
        Self::Delete,
    ];

    /// Short name for buttons and messages.
    pub fn label(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Fill => "fill",
            Self::Replace => "replace",
            Self::Insert => "insert",
            Self::Delete => "delete",
        }
    }
}

/// Parse the Block panel fields into a selection on a document of `len`
/// bytes: `cursor` is the default start, `bytes_per_row` the default width
/// and the default end is the last byte of that row.
pub fn parse_block(
    start: &str,
    end: &str,
    columns: &str,
    cursor: usize,
    bytes_per_row: usize,
    len: usize,
) -> Result<crate::document::BlockSelection, String> {
    if len == 0 {
        return Err("The document is empty".to_string());
    }
    let start = if start.trim().is_empty() {
        cursor
    } else {
        parse_offset(start, cursor).ok_or("Block: the start is not an offset")?
    };
    let default_end = start.saturating_add(bytes_per_row.saturating_sub(1));
    let end = if end.trim().is_empty() {
        default_end
    } else {
        parse_offset(end, start).ok_or("Block: the end is not an offset")?
    };
    let columns = if columns.trim().is_empty() {
        bytes_per_row
    } else {
        parse_offset(columns, 0).ok_or("Block: the columns are not a number")?
    };
    if columns == 0 {
        return Err("Block: the columns must be at least 1".to_string());
    }
    if start >= len {
        return Err("Block: the start is past the end of the document".to_string());
    }
    if end < start {
        return Err("Block: the end is before the start".to_string());
    }
    Ok(crate::document::BlockSelection::new(start, end, columns))
}

/// Rows of a block as spaced-hex lines, for the clipboard.
pub fn block_rows_text(rows: &[Vec<u8>]) -> String {
    rows.iter()
        .map(|row| encoding::format_hex(row, true, " "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Rows of spaced hex, one per line, as the block editor pastes them.
/// Invalid lines are skipped.
pub fn parse_block_rows(text: &str) -> Vec<Vec<u8>> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() {
                return None;
            }
            encoding::parse_hex(line).ok()
        })
        .collect()
}

/// The most common digrams as `(hex label, count)`, capped at `max`.
pub fn top_digrams(table: &crate::analysis::DigramTable, max: usize) -> Vec<(String, u64)> {
    table
        .top(max)
        .into_iter()
        .map(|(pair, count)| (format!("{:02X} {:02X}", pair >> 8, pair & 0xFF), count))
        .collect()
}

/// An entropy sparkline over the document's blocks.
pub fn entropy_sparkline(bytes: &[u8]) -> String {
    let profile = crate::analysis::entropy_profile(bytes, MAX_ENTROPY_BLOCKS);
    crate::analysis::sparkline(&profile.blocks, SPARKLINE_WIDTH)
}

/// Byte-class percentages as `(label, percent)` pairs.
pub fn class_percentages(classes: &crate::analysis::ByteClasses) -> [(&'static str, f64); 5] {
    [
        ("text", classes.text),
        ("control", classes.control),
        ("high", classes.high),
        ("zero", classes.zero),
        ("ascii", classes.ascii),
    ]
}

/// The operation a preset name builds, with `parameter` for the operations
/// that take one.
pub fn processor_operation(name: &str, parameter: u8) -> Option<crate::transform::Operation> {
    use crate::transform::Operation;
    Some(match name {
        "Base64 decode" => Operation::Base64Decode,
        "Base64 encode" => Operation::Base64Encode,
        "Hex decode" => Operation::HexDecode,
        "Hex encode" => Operation::HexEncode,
        "URL decode" => Operation::UrlDecode,
        "XOR" => Operation::Xor(parameter),
        "Rotate left" => Operation::Rotate(u32::from(parameter % 8)),
        "Add" => Operation::Add(parameter),
        "Reverse" => Operation::Reverse,
        "Inflate" => Operation::Inflate,
        "Gunzip" => Operation::Gunzip,
        "Zlib" => Operation::Zlib,
        "ROT13" => Operation::Rot13,
        "Upper case" => Operation::ToUpper,
        "Lower case" => Operation::ToLower,
        "Entropy" => Operation::Entropy,
        _ => return None,
    })
}

/// The operations as one line, e.g. `base64_decode → inflate`.
pub fn processor_chain_label(operations: &[crate::transform::Operation]) -> String {
    if operations.is_empty() {
        return "(no operations)".to_string();
    }
    operations
        .iter()
        .map(crate::transform::Operation::name)
        .collect::<Vec<_>>()
        .join(" → ")
}

/// Build a linear processor graph: each node reads the previous one's
/// output, capped at [`MAX_PROCESSOR_NODES`].
pub fn processor_graph(
    operations: &[crate::transform::Operation],
) -> crate::transform::ProcessorGraph {
    use crate::transform::{NodeId, Processor, ProcessorGraph};
    let nodes: Vec<Processor> = operations
        .iter()
        .take(MAX_PROCESSOR_NODES)
        .enumerate()
        .map(|(index, operation)| {
            let id = index as NodeId;
            let node = Processor::new(id, operation.clone());
            if index == 0 {
                node
            } else {
                node.with_input(id - 1)
            }
        })
        .collect();
    ProcessorGraph::from_nodes(nodes)
}

/// Most printer destinations the print dialog lists.
pub const MAX_PRINT_TARGETS: usize = 32;

/// The printer choices and the selected index, with the default destination
/// first when the system names one that `lpstat -a` did not list.
pub fn print_targets(printers: &[String], default: Option<&str>) -> (Vec<String>, Option<usize>) {
    let mut targets = printers.to_vec();
    let selected = match default {
        Some(default) => match targets.iter().position(|target| target == default) {
            Some(index) => Some(index),
            None => {
                targets.insert(0, default.to_string());
                Some(0)
            }
        },
        None => (!targets.is_empty()).then_some(0),
    };
    targets.truncate(MAX_PRINT_TARGETS);
    (targets, selected)
}

/// The modal text shown when printing fails, with what to do instead.
pub fn print_failure_message(error: &str) -> String {
    format!(
        "Printing failed: {error}\n\nCheck that a printer is configured (lpstat -a) \
         or save the document as a PDF instead."
    )
}

/// Number of pages in a PDF written by the in-tree writer: `/Type /Page`
/// occurrences, not the `/Pages` node.
pub fn pdf_page_count(pdf: &[u8]) -> usize {
    let needle = b"/Type /Page";
    let mut count = 0;
    let mut at = 0;
    while let Some(position) = pdf[at..]
        .windows(needle.len())
        .position(|window| window == needle)
    {
        let after = at + position + needle.len();
        if pdf.get(after) != Some(&b's') {
            count += 1;
        }
        at = after;
    }
    count
}

/// The preview line of the print dialog: job name, pages and size.
pub fn print_preview_label(job_name: &str, pdf: &[u8]) -> String {
    format!(
        "{job_name}: {} page(s), {}",
        pdf_page_count(pdf),
        format_bytes(pdf.len() as u64)
    )
}
