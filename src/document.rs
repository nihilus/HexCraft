//! Byte-level document model with undo/redo.
//!
//! Everything that changes the bytes goes through an `Edit` so the undo and
//! redo stacks stay consistent. A document also remembers its path, whether it
//! has unsaved changes and whether it is read-only (for raw devices).
//!
//! Content lives in a [`DocumentBacking`]: the whole buffer in memory
//! ([`DocumentBacking::Memory`]) or, for files too large to load, a
//! [`PagedBacking`] that windows the file through a bounded page cache and
//! keeps edits in memory until they are saved.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// Maximum number of undo steps kept per document.
pub const UNDO_LIMIT: usize = 256;

/// Page size used by [`Document::open_paged`].
pub const DEFAULT_PAGE_SIZE: usize = 1024 * 1024;

/// Most bytes one internal part of a large change handles at a time. A change
/// larger than this is split into parts that undo together, so no single
/// buffer grows without bound.
const EDIT_PART_BYTES: usize = 64 * 1024 * 1024;

/// A range of a [`Document`] as a stream, for work that need not hold it all.
pub struct DocumentReader<'a> {
    document: &'a Document,
    range: Range<usize>,
}

impl io::Read for DocumentReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let end = self
            .range
            .start
            .saturating_add(buffer.len())
            .min(self.range.end);
        let data = self.document.read_range(self.range.start..end)?;
        buffer[..data.len()].copy_from_slice(&data);
        self.range.start += data.len();
        Ok(data.len())
    }
}

/// One reversible change: a byte-range replacement, or several of them that
/// undo together.
///
/// `old` is what the range held before, `new` what it holds now. Both lengths
/// may differ, so a replacement covers overwrite, insert, delete and fill.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Edit {
    Replace {
        offset: usize,
        old: Vec<u8>,
        new: Vec<u8>,
    },
    /// Parts of one large change, applied in order and undone in reverse.
    Group(Vec<Edit>),
}

impl Edit {
    fn undo(&self, backing: &mut DocumentBacking) -> Result<(), BackingError> {
        match self {
            Edit::Replace { offset, old, new } => {
                let end = offset
                    .checked_add(new.len())
                    .ok_or(BackingError::OutOfBounds {
                        offset: *offset,
                        len: backing.len(),
                    })?;
                backing.replace(*offset..end, old)
            }
            Edit::Group(parts) => {
                for part in parts.iter().rev() {
                    part.undo(backing)?;
                }
                Ok(())
            }
        }
    }

    fn redo(&self, backing: &mut DocumentBacking) -> Result<(), BackingError> {
        match self {
            Edit::Replace { offset, old, new } => {
                let end = offset
                    .checked_add(old.len())
                    .ok_or(BackingError::OutOfBounds {
                        offset: *offset,
                        len: backing.len(),
                    })?;
                backing.replace(*offset..end, new)
            }
            Edit::Group(parts) => {
                for part in parts {
                    part.redo(backing)?;
                }
                Ok(())
            }
        }
    }

    /// The span the edit can touch, for scrolling after undo/redo.
    fn affected(&self) -> Range<usize> {
        match self {
            Edit::Replace { offset, old, new } => *offset..offset + old.len().max(new.len()),
            Edit::Group(parts) => {
                let mut span = 0..0;
                for part in parts {
                    let range = part.affected();
                    if span.start == span.end {
                        span = range;
                    } else {
                        span.start = span.start.min(range.start);
                        span.end = span.end.max(range.end);
                    }
                }
                span
            }
        }
    }
}

/// An inclusive selection over byte offsets.
///
/// `anchor` is where the selection started, `cursor` where it currently ends;
/// dragging can put either one first. The selection always covers at least
/// one byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    /// Fixed end of the selection, where it started.
    pub anchor: usize,
    /// Moving end, the current cursor position.
    pub cursor: usize,
}

impl Selection {
    /// A one-byte selection at `pos`.
    pub fn at(pos: usize) -> Self {
        Self {
            anchor: pos,
            cursor: pos,
        }
    }

    /// Inclusive low and high offsets.
    pub fn range(&self) -> (usize, usize) {
        (self.anchor.min(self.cursor), self.anchor.max(self.cursor))
    }

    /// Exclusive range, convenient for slicing. Saturates at the end of the
    /// address space instead of overflowing.
    pub fn span(&self) -> Range<usize> {
        let (start, end) = self.range();
        start..end.saturating_add(1)
    }

    /// Number of offsets covered, at least one.
    #[allow(clippy::len_without_is_empty)] // a selection is never empty
    pub fn len(&self) -> usize {
        let (start, end) = self.range();
        end.saturating_sub(start).saturating_add(1)
    }

    /// Whether `offset` is inside the selection, ends included.
    pub fn contains(&self, offset: usize) -> bool {
        let (start, end) = self.range();
        offset >= start && offset <= end
    }
}

/// How a block read treats a row that ends before the block does, as the
/// ragged last row of a document can.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShortRows {
    /// Return only the bytes that exist, so the row comes back short.
    #[default]
    Skip,
    /// Extend the row to the block width with this byte.
    Pad(u8),
}

/// A rectangular (column) selection over a document read as fixed-width rows.
///
/// The buffer is treated as rows [`columns`](Self::columns) bytes wide; the
/// last row may be shorter. `start..end` is a half-open byte range whose ends
/// are opposite corners of the rectangle: the block covers every row either
/// corner touches and every column between the two corner columns. `end` is
/// exclusive, so a one-byte block has `end == start + 1`.
///
/// Any values are accepted: both offsets are clamped to the document, an end
/// at or before the start selects nothing, and a zero `columns` selects
/// nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockSelection {
    /// One corner of the block, as a byte offset.
    pub start: usize,
    /// The opposite corner, exclusive, as a byte offset.
    pub end: usize,
    /// Width of one row in bytes.
    pub columns: usize,
}

impl BlockSelection {
    /// A block between `start` and `end` on rows `columns` bytes wide.
    pub fn new(start: usize, end: usize, columns: usize) -> Self {
        Self {
            start,
            end,
            columns,
        }
    }

    /// The rectangle clamped to a document of `len` bytes, or `None` when it
    /// selects nothing.
    fn clamp(&self, len: usize) -> Option<ClampedBlock> {
        if self.columns == 0 {
            return None;
        }
        let start = self.start.min(len);
        let end = self.end.min(len);
        if end <= start {
            return None;
        }
        let last = end - 1;
        let start_row = start / self.columns;
        let start_col = start % self.columns;
        let last_row = last / self.columns;
        let last_col = last % self.columns;
        Some(ClampedBlock {
            columns: self.columns,
            first_row: start_row.min(last_row),
            last_row: start_row.max(last_row),
            col_start: start_col.min(last_col),
            col_end: start_col.max(last_col),
        })
    }
}

/// A [`BlockSelection`] with every index inside a document.
#[derive(Clone, Copy, Debug)]
struct ClampedBlock {
    columns: usize,
    first_row: usize,
    last_row: usize,
    /// First column of the block, inclusive.
    col_start: usize,
    /// Last column of the block, inclusive.
    col_end: usize,
}

impl ClampedBlock {
    /// Bytes per block row.
    fn width(&self) -> usize {
        self.col_end - self.col_start + 1
    }

    /// The bytes of `row` inside the block, clamped to a document of `len`.
    /// Rows of a clamped block always hold at least one byte.
    fn row_range(&self, row: usize, len: usize) -> Range<usize> {
        let row_start = row.saturating_mul(self.columns);
        let start = row_start.saturating_add(self.col_start).min(len);
        let end = row_start
            .saturating_add(self.col_end)
            .saturating_add(1)
            .min(len);
        start..end.max(start)
    }

    /// One byte range per block row, top to bottom.
    fn row_ranges(&self, len: usize) -> impl Iterator<Item = Range<usize>> + '_ {
        (self.first_row..=self.last_row).map(move |row| self.row_range(row, len))
    }
}

/// A blocked write attempt recorded in forensic read-only mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteAttempt {
    /// Offset the write would have started at, clamped to the document.
    pub offset: usize,
    /// Length the write would have covered.
    pub length: usize,
    /// Operation name, such as `replace` or `undo`.
    pub action: &'static str,
}

/// Why a backing operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackingError {
    /// The file behind the backing could not be read or written.
    Io {
        /// The [`io::ErrorKind`] of the original error.
        kind: io::ErrorKind,
        /// The original error message.
        message: String,
    },
    /// An offset or page index fell outside the document.
    OutOfBounds {
        /// The offset that was requested.
        offset: usize,
        /// The length of the document at the time.
        len: usize,
    },
    /// A change's data could not be held in memory.
    OutOfMemory {
        /// Bytes the change asked to hold.
        requested: usize,
    },
}

impl BackingError {
    /// The [`io::ErrorKind`] this error maps to.
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            BackingError::Io { kind, .. } => *kind,
            BackingError::OutOfBounds { .. } => io::ErrorKind::InvalidInput,
            BackingError::OutOfMemory { .. } => io::ErrorKind::OutOfMemory,
        }
    }

    /// Convert into an [`io::Error`], keeping the kind and message.
    pub fn into_io_error(self) -> io::Error {
        match self {
            BackingError::Io { kind, message } => io::Error::new(kind, message),
            BackingError::OutOfBounds { offset, len } => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("offset {offset} is outside a document of {len} bytes"),
            ),
            BackingError::OutOfMemory { requested } => io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("cannot hold {requested} bytes of change data in memory"),
            ),
        }
    }
}

impl fmt::Display for BackingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackingError::Io { kind, message } => {
                write!(formatter, "backing I/O error ({kind:?}): {message}")
            }
            BackingError::OutOfBounds { offset, len } => {
                write!(
                    formatter,
                    "offset {offset} is outside a document of {len} bytes"
                )
            }
            BackingError::OutOfMemory { requested } => {
                write!(
                    formatter,
                    "cannot hold {requested} bytes of change data in memory"
                )
            }
        }
    }
}

impl std::error::Error for BackingError {}

impl From<io::Error> for BackingError {
    fn from(error: io::Error) -> Self {
        BackingError::Io {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

/// Page cache counters of a paged document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageStats {
    /// Accesses served from the cache.
    pub hits: u64,
    /// Accesses that had to read the page from the file.
    pub misses: u64,
}

impl PageStats {
    /// Fraction of accesses served from the cache, `0.0` when there were none.
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Positional read: does not use or change the file's shared seek offset.
#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.read(buf)
}

/// Positional write: does not use or change the file's shared seek offset.
#[cfg(unix)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(file, buf, offset)
}

#[cfg(windows)]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(file, buf, offset)
}

#[cfg(not(any(unix, windows)))]
fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::io::{Seek, SeekFrom, Write};
    let mut clone = file.try_clone()?;
    clone.seek(SeekFrom::Start(offset))?;
    clone.write(buf)
}

/// Read `buf.len()` bytes at `offset`. Past the end of a (truncated) file the
/// rest is zeroed instead of failing, so short files never panic.
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = read_at(file, &mut buf[filled..], offset + filled as u64)?;
        if read == 0 {
            buf[filled..].fill(0);
            return Ok(());
        }
        filled += read;
    }
    Ok(())
}

fn write_all_at(file: &File, mut data: &[u8], mut offset: u64) -> io::Result<()> {
    while !data.is_empty() {
        let written = write_at(file, data, offset)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write page data",
            ));
        }
        data = &data[written..];
        offset += written as u64;
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct CachedPage {
    data: Vec<u8>,
    tick: u64,
}

/// Bounded LRU of file pages. `order` maps access ticks to page indexes, so
/// the least recently used page is `order.first_key_value()`. Pages only ever
/// hold what is on disk; edits live in the backing's pieces.
#[derive(Clone, Debug)]
struct PageCache {
    pages: HashMap<usize, CachedPage>,
    order: BTreeMap<u64, usize>,
    tick: u64,
    capacity: usize,
    resident: usize,
    hits: u64,
    misses: u64,
}

impl PageCache {
    fn new(capacity: usize) -> Self {
        Self {
            pages: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            capacity,
            resident: 0,
            hits: 0,
            misses: 0,
        }
    }

    fn stats(&self) -> PageStats {
        PageStats {
            hits: self.hits,
            misses: self.misses,
        }
    }

    fn clear(&mut self) {
        self.pages.clear();
        self.order.clear();
        self.resident = 0;
    }

    /// Serve page `index`, loading it with `load` on a miss.
    fn access(
        &mut self,
        index: usize,
        load: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<&[u8]> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if let Some(page) = self.pages.get_mut(&index) {
            self.hits = self.hits.saturating_add(1);
            self.order.remove(&page.tick);
            page.tick = tick;
        } else {
            self.misses = self.misses.saturating_add(1);
            let data = load()?;
            while self.resident.saturating_add(data.len()) > self.capacity {
                let Some((_, victim)) = self.order.pop_first() else {
                    break;
                };
                if let Some(page) = self.pages.remove(&victim) {
                    self.resident = self.resident.saturating_sub(page.data.len());
                }
            }
            self.resident = self.resident.saturating_add(data.len());
            self.pages.insert(index, CachedPage { data, tick });
        }
        self.order.insert(tick, index);
        Ok(&self.pages[&index].data)
    }
}

/// One run of a paged document's content.
#[derive(Clone, Debug)]
enum Piece {
    /// `len` bytes of the file, starting at `offset`.
    File { offset: usize, len: usize },
    /// Bytes that are only in memory until the next flush.
    Edited(Vec<u8>),
}

impl Piece {
    fn len(&self) -> usize {
        match self {
            Piece::File { len, .. } => *len,
            Piece::Edited(data) => data.len(),
        }
    }

    /// Cut the piece at `at`, keeping the head and returning the tail.
    fn split_off(&mut self, at: usize) -> Piece {
        match self {
            Piece::File { offset, len } => {
                let tail = Piece::File {
                    offset: *offset + at,
                    len: *len - at,
                };
                *len = at;
                tail
            }
            Piece::Edited(data) => Piece::Edited(data.split_off(at)),
        }
    }
}

fn read_page(file: &File, offset: usize, len: usize) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; len];
    read_exact_at(file, &mut data, offset as u64)?;
    Ok(data)
}

/// A windowed view over a file: the file is read through a bounded LRU cache of
/// fixed-size pages, and edits are kept in memory as a list of pieces over it.
///
/// The file is changed only by [`flush`](Self::flush) and [`sync`](Self::sync).
/// Edits that keep every unchanged byte where it was are written in place;
/// edits that move bytes rewrite the file through a temporary copy.
///
/// Clones share the underlying file handle and path, like two documents opened
/// on the same file.
#[derive(Clone, Debug)]
pub struct PagedBacking {
    file: Arc<File>,
    path: PathBuf,
    writable: bool,
    /// Length of the file as opened or last flushed.
    file_len: usize,
    len: usize,
    pieces: Vec<Piece>,
    /// Offset in the document at which each piece starts.
    starts: Vec<usize>,
    page_size: usize,
    cache: RefCell<PageCache>,
    /// Lazily materialised whole-document view for [`Document::bytes`].
    whole: OnceLock<Vec<u8>>,
}

fn open_for_editing(path: &Path) -> io::Result<(File, bool)> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => Ok((file, true)),
        Err(read_write_error) => match OpenOptions::new().read(true).open(path) {
            Ok(file) => Ok((file, false)),
            Err(_) => Err(read_write_error),
        },
    }
}

impl PagedBacking {
    /// Open `path` with the default page size.
    pub fn open(path: &Path, cache_bytes: usize) -> io::Result<Self> {
        Self::open_with_page_size(path, cache_bytes, DEFAULT_PAGE_SIZE)
    }

    /// Open `path`, keeping at most `cache_bytes` of pages resident.
    ///
    /// The file is opened read-write; when that is not permitted it is opened
    /// read-only and [`is_writable`](Self::is_writable) reports `false`. A
    /// `page_size` of zero is rejected and the cache always keeps room for at
    /// least one page.
    pub fn open_with_page_size(
        path: &Path,
        cache_bytes: usize,
        page_size: usize,
    ) -> io::Result<Self> {
        if page_size == 0 {
            return Err(invalid_input("page size must be non-zero"));
        }
        let (file, writable) = open_for_editing(path)?;
        let file_len = file.metadata()?.len();
        let len = usize::try_from(file_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file is larger than the address space",
            )
        })?;
        let mut backing = Self {
            file: Arc::new(file),
            path: path.to_path_buf(),
            writable,
            file_len: len,
            len,
            pieces: Vec::new(),
            starts: Vec::new(),
            page_size,
            cache: RefCell::new(PageCache::new(cache_bytes.max(page_size))),
            whole: OnceLock::new(),
        };
        backing.rebase();
        Ok(backing)
    }

    /// The file this backing windows.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the file was opened for writing.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Current document length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the document is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes per cached page.
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Number of pages the current length spans.
    pub fn page_count(&self) -> usize {
        self.len.div_ceil(self.page_size)
    }

    /// Byte cap of the page cache.
    pub fn cache_capacity(&self) -> usize {
        self.cache.borrow().capacity
    }

    /// Bytes of file pages currently held in memory, not counting edits.
    pub fn resident_bytes(&self) -> usize {
        self.cache.borrow().resident
    }

    /// Page cache hit/miss counters since opening or the last reset.
    pub fn page_stats(&self) -> PageStats {
        self.cache.borrow().stats()
    }

    /// Zero the page cache counters.
    pub fn reset_page_stats(&mut self) {
        let cache = self.cache.get_mut();
        cache.hits = 0;
        cache.misses = 0;
    }

    /// Make the file as it is now the whole content.
    fn rebase(&mut self) {
        self.pieces.clear();
        self.starts.clear();
        if self.len > 0 {
            self.pieces.push(Piece::File {
                offset: 0,
                len: self.len,
            });
            self.starts.push(0);
        }
        self.file_len = self.len;
        self.cache.get_mut().clear();
    }

    /// The piece holding `position`, which must be inside the document.
    fn piece_at(&self, position: usize) -> usize {
        self.starts.partition_point(|&start| start <= position) - 1
    }

    /// Copy the file bytes from `offset` into `out` through the page cache, as
    /// far as one page reaches. Returns the number of bytes copied.
    fn read_cached(&self, offset: usize, wanted: usize, out: &mut Vec<u8>) -> io::Result<usize> {
        let index = offset / self.page_size;
        let page_start = index * self.page_size;
        let within = offset - page_start;
        let page_len = (self.file_len - page_start).min(self.page_size);
        let take = wanted.min(page_len - within);
        let mut cache = self.cache.borrow_mut();
        let page = cache.access(index, || read_page(&self.file, page_start, page_len))?;
        out.extend_from_slice(&page[within..within + take]);
        Ok(take)
    }

    /// Read `range` as an owned buffer, clamped to the document.
    pub fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>, BackingError> {
        let start = range.start.min(self.len);
        let end = range.end.min(self.len).max(start);
        let mut out = Vec::with_capacity(end - start);
        let mut position = start;
        while position < end {
            let index = self.piece_at(position);
            let within = position - self.starts[index];
            let take = (end - position).min(self.pieces[index].len() - within);
            position += match &self.pieces[index] {
                Piece::Edited(data) => {
                    out.extend_from_slice(&data[within..within + take]);
                    take
                }
                Piece::File { offset, .. } => self.read_cached(offset + within, take, &mut out)?,
            };
        }
        Ok(out)
    }

    /// One byte, `None` past the end. I/O errors also read as `None`; use
    /// [`read_range`](Self::read_range) when the error matters.
    pub fn get(&self, offset: usize) -> Option<u8> {
        if offset >= self.len {
            return None;
        }
        let index = self.piece_at(offset);
        let within = offset - self.starts[index];
        match &self.pieces[index] {
            Piece::Edited(data) => data.get(within).copied(),
            Piece::File { offset, .. } => {
                let position = offset + within;
                let page_index = position / self.page_size;
                let page_start = page_index * self.page_size;
                let page_len = (self.file_len - page_start).min(self.page_size);
                let mut cache = self.cache.borrow_mut();
                cache
                    .access(page_index, || read_page(&self.file, page_start, page_len))
                    .ok()
                    .and_then(|page| page.get(position - page_start).copied())
            }
        }
    }

    /// Start a new piece at `position` and return its index.
    fn split_at(&mut self, position: usize) -> usize {
        if position >= self.len {
            return self.pieces.len();
        }
        let index = self.piece_at(position);
        let within = position - self.starts[index];
        if within == 0 {
            return index;
        }
        let tail = self.pieces[index].split_off(within);
        self.pieces.insert(index + 1, tail);
        self.starts.insert(index + 1, position);
        index + 1
    }

    /// Replace `range` with `data`, clamped to the document. The file is not
    /// touched.
    pub fn replace(&mut self, range: Range<usize>, data: &[u8]) -> Result<(), BackingError> {
        let start = range.start.min(self.len);
        let end = range.end.min(self.len).max(start);
        if start == end && data.is_empty() {
            return Ok(());
        }
        self.whole = OnceLock::new();
        let first = self.split_at(start);
        let after = self.split_at(end);
        self.pieces.drain(first..after);
        if !data.is_empty() {
            // Grow a neighbouring edit so that typing does not pile up pieces.
            match first.checked_sub(1).map(|index| &mut self.pieces[index]) {
                Some(Piece::Edited(previous)) => previous.extend_from_slice(data),
                _ => self.pieces.insert(first, Piece::Edited(data.to_vec())),
            }
        }
        self.len = self.len - (end - start) + data.len();
        let mut position = 0;
        self.starts.clear();
        for piece in &self.pieces {
            self.starts.push(position);
            position += piece.len();
        }
        Ok(())
    }

    /// Whether every byte still taken from the file is where the file has it,
    /// so that writing the edits alone brings the file up to date.
    fn edits_are_in_place(&self) -> bool {
        self.pieces
            .iter()
            .zip(&self.starts)
            .all(|(piece, &start)| match piece {
                Piece::File { offset, .. } => *offset == start,
                Piece::Edited(_) => true,
            })
    }

    fn is_unchanged(&self) -> bool {
        self.len == self.file_len
            && self.edits_are_in_place()
            && self
                .pieces
                .iter()
                .all(|piece| matches!(piece, Piece::File { .. }))
    }

    /// Write the content to the file.
    pub fn flush(&mut self) -> io::Result<()> {
        if self.is_unchanged() {
            return Ok(());
        }
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the file was opened read-only",
            ));
        }
        if self.edits_are_in_place() {
            for (piece, &start) in self.pieces.iter().zip(&self.starts) {
                if let Piece::Edited(data) = piece {
                    write_all_at(&self.file, data, start as u64)?;
                }
            }
            if self.len < self.file_len {
                self.file.set_len(self.len as u64)?;
            }
        } else {
            crate::fileio::replace_file(&self.path, |out| self.write_content(out))?;
            self.file = Arc::new(open_for_editing(&self.path)?.0);
        }
        self.rebase();
        Ok(())
    }

    /// Write the content and flush the file to the device.
    pub fn sync(&mut self) -> io::Result<()> {
        self.flush()?;
        self.file.sync_data()
    }

    /// Stream the content to `out`. A file that shrank behind our back is an
    /// error here, so that saving never writes zeros in place of its bytes.
    fn write_content(&self, out: &mut File) -> io::Result<()> {
        use std::io::Write;
        let mut out = io::BufWriter::new(out);
        let mut buffer = Vec::new();
        for piece in &self.pieces {
            match piece {
                Piece::Edited(data) => out.write_all(data)?,
                Piece::File { offset, len } => {
                    let mut done = 0;
                    while done < *len {
                        let count = (len - done).min(self.page_size);
                        buffer.resize(count, 0);
                        let mut filled = 0;
                        while filled < count {
                            let position = (offset + done + filled) as u64;
                            let read = read_at(&self.file, &mut buffer[filled..], position)?;
                            if read == 0 {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "the file shrank since it was opened",
                                ));
                            }
                            filled += read;
                        }
                        out.write_all(&buffer)?;
                        done += count;
                    }
                }
            }
        }
        out.flush()
    }

    /// Stream the content to another file, leaving the source file as it is.
    fn copy_to(&self, path: &Path) -> io::Result<()> {
        crate::fileio::replace_file(path, |out| self.write_content(out))
    }

    /// The whole content as one slice, materialised on first use and cached
    /// until the next edit. Unreadable parts appear as zeros.
    pub fn snapshot(&self) -> &[u8] {
        self.whole.get_or_init(|| {
            let mut out = Vec::with_capacity(self.len);
            for (piece, &start) in self.pieces.iter().zip(&self.starts) {
                match piece {
                    Piece::Edited(data) => out.extend_from_slice(data),
                    Piece::File { offset, len } => {
                        out.resize(start + len, 0);
                        if read_exact_at(&self.file, &mut out[start..], *offset as u64).is_err() {
                            break;
                        }
                    }
                }
            }
            out.resize(self.len, 0);
            out
        })
    }
}

/// Where a [`Document`]'s bytes live.
#[derive(Clone, Debug)]
pub enum DocumentBacking {
    /// The whole content in memory.
    Memory(Vec<u8>),
    /// A windowed page cache over a file.
    Paged(Box<PagedBacking>),
}

impl Default for DocumentBacking {
    fn default() -> Self {
        Self::Memory(Vec::new())
    }
}

impl DocumentBacking {
    /// Current length in bytes.
    pub fn len(&self) -> usize {
        match self {
            DocumentBacking::Memory(bytes) => bytes.len(),
            DocumentBacking::Paged(paged) => paged.len(),
        }
    }

    /// Whether there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the content is windowed over a file.
    pub fn is_paged(&self) -> bool {
        matches!(self, DocumentBacking::Paged(_))
    }

    /// One byte, `None` past the end (and on paged I/O errors).
    pub fn get(&self, offset: usize) -> Option<u8> {
        match self {
            DocumentBacking::Memory(bytes) => bytes.get(offset).copied(),
            DocumentBacking::Paged(paged) => paged.get(offset),
        }
    }

    /// The whole content as one slice. A paged backing materialises it.
    pub fn bytes(&self) -> &[u8] {
        match self {
            DocumentBacking::Memory(bytes) => bytes,
            DocumentBacking::Paged(paged) => paged.snapshot(),
        }
    }

    /// Read `range` as an owned buffer, clamped to the document.
    pub fn read_range(&self, range: Range<usize>) -> Result<Vec<u8>, BackingError> {
        match self {
            DocumentBacking::Memory(bytes) => {
                let start = range.start.min(bytes.len());
                let end = range.end.min(bytes.len()).max(start);
                Ok(bytes[start..end].to_vec())
            }
            DocumentBacking::Paged(paged) => paged.read_range(range),
        }
    }

    /// Replace `range` with `data`, clamped to the document.
    pub fn replace(&mut self, range: Range<usize>, data: &[u8]) -> Result<(), BackingError> {
        match self {
            DocumentBacking::Memory(bytes) => {
                let start = range.start.min(bytes.len());
                let end = range.end.min(bytes.len()).max(start);
                bytes.splice(start..end, data.iter().copied());
                Ok(())
            }
            DocumentBacking::Paged(paged) => paged.replace(range, data),
        }
    }

    /// Write cached dirty pages back; a no-op for memory backings.
    pub fn flush(&mut self) -> io::Result<()> {
        match self {
            DocumentBacking::Memory(_) => Ok(()),
            DocumentBacking::Paged(paged) => paged.flush(),
        }
    }

    /// Bytes the backing currently holds in memory.
    pub fn resident_bytes(&self) -> usize {
        match self {
            DocumentBacking::Memory(bytes) => bytes.len(),
            DocumentBacking::Paged(paged) => paged.resident_bytes(),
        }
    }

    /// Page cache counters; zero for a memory backing.
    pub fn page_stats(&self) -> PageStats {
        match self {
            DocumentBacking::Memory(_) => PageStats::default(),
            DocumentBacking::Paged(paged) => paged.page_stats(),
        }
    }
}

/// A byte buffer with an undo history.
#[derive(Clone, Debug, Default)]
pub struct Document {
    backing: DocumentBacking,
    path: Option<PathBuf>,
    dirty: bool,
    read_only: bool,
    undo: Vec<Edit>,
    redo: Vec<Edit>,
    /// Bumped when a new edit discards a redo branch, so a save point on the
    /// discarded branch can never be considered current again.
    history_id: u64,
    /// `(history_id, undo depth)` at the last save.
    saved_marker: Option<(u64, usize)>,
    /// Blocked writes attempted while read-only / write-protected.
    write_attempts: Vec<WriteAttempt>,
    /// Last failure of an operation that only returns a bool.
    last_error: Option<BackingError>,
}

impl Document {
    /// An empty in-memory document at a clean save point.
    pub fn new() -> Self {
        let mut doc = Self::default();
        doc.saved_marker = Some((doc.history_id, 0));
        doc
    }

    /// A memory document holding `bytes`, at a clean save point.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::document::Document;
    ///
    /// let mut document = Document::from_bytes(b"hello".to_vec());
    /// assert!(document.replace(0..5, b"world"));
    /// assert_eq!(document.bytes(), b"world");
    /// assert_eq!(document.undo(), Some(0..5));
    /// assert_eq!(document.bytes(), b"hello");
    /// ```
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let mut doc = Self {
            backing: DocumentBacking::Memory(bytes),
            ..Self::default()
        };
        doc.saved_marker = Some((doc.history_id, 0));
        doc
    }

    /// Read a whole file. Raw devices are opened by the application with a
    /// size limit instead.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(path)?;
        let mut doc = Self {
            backing: DocumentBacking::Memory(bytes),
            path: Some(path.to_path_buf()),
            ..Self::default()
        };
        doc.saved_marker = Some((doc.history_id, 0));
        Ok(doc)
    }

    /// Open a file through a bounded page cache instead of reading it whole.
    ///
    /// `cache_bytes` caps the page cache (at least one 1 MiB page stays
    /// resident). The file is opened read-write, or read-only with the
    /// document marked read-only when it cannot be written.
    pub fn open_paged(path: &Path, cache_bytes: usize) -> std::io::Result<Self> {
        Self::open_paged_with_page_size(path, cache_bytes, DEFAULT_PAGE_SIZE)
    }

    /// [`open_paged`](Self::open_paged) with an explicit page size, mainly for
    /// tests and small-cache setups.
    pub fn open_paged_with_page_size(
        path: &Path,
        cache_bytes: usize,
        page_size: usize,
    ) -> std::io::Result<Self> {
        let paged = PagedBacking::open_with_page_size(path, cache_bytes, page_size)?;
        let read_only = !paged.is_writable();
        let mut doc = Self {
            backing: DocumentBacking::Paged(Box::new(paged)),
            path: Some(path.to_path_buf()),
            read_only,
            ..Self::default()
        };
        doc.saved_marker = Some((doc.history_id, 0));
        Ok(doc)
    }

    /// The backing store holding the content.
    pub fn backing(&self) -> &DocumentBacking {
        &self.backing
    }

    /// Whether the content is paged over a file.
    pub fn is_paged(&self) -> bool {
        self.backing.is_paged()
    }

    /// Page size of a paged document.
    pub fn page_size(&self) -> Option<usize> {
        match &self.backing {
            DocumentBacking::Memory(_) => None,
            DocumentBacking::Paged(paged) => Some(paged.page_size()),
        }
    }

    /// The whole content as one slice.
    ///
    /// For a paged document this materialises the whole document into memory
    /// once (cached until the next edit); prefer [`read_range`](Self::read_range)
    /// for large files.
    pub fn bytes(&self) -> &[u8] {
        self.backing.bytes()
    }

    /// The content of `range`, clamped to the document, as a stream.
    ///
    /// # Example
    ///
    /// ```
    /// use hexcraft::document::Document;
    /// use std::io::Read;
    ///
    /// let document = Document::from_bytes(b"abcdef".to_vec());
    /// let mut text = String::new();
    /// document.reader(1..4).read_to_string(&mut text).unwrap();
    /// assert_eq!(text, "bcd");
    /// ```
    pub fn reader(&self, range: Range<usize>) -> DocumentReader<'_> {
        let start = range.start.min(self.len());
        let end = range.end.min(self.len()).max(start);
        DocumentReader {
            document: self,
            range: start..end,
        }
    }

    /// Read `range` as an owned buffer, clamped to the document.
    pub fn read_range(&self, range: Range<usize>) -> std::io::Result<Vec<u8>> {
        self.backing
            .read_range(range)
            .map_err(BackingError::into_io_error)
    }

    /// Current length in bytes.
    pub fn len(&self) -> usize {
        self.backing.len()
    }

    /// Whether the document is empty.
    pub fn is_empty(&self) -> bool {
        self.backing.is_empty()
    }

    /// One byte, `None` past the end.
    pub fn get(&self, offset: usize) -> Option<u8> {
        self.backing.get(offset)
    }

    /// Path the document was opened from or saved to, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Set or clear the document's path without touching the file.
    pub fn set_path(&mut self, path: Option<PathBuf>) {
        self.path = path;
    }

    /// File name of the path, or `untitled` when there is none.
    pub fn file_name(&self) -> String {
        self.path
            .as_deref()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "untitled".to_string())
    }

    /// Whether there are unsaved changes.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Force the unsaved-changes flag, e.g. after an external check.
    pub fn set_dirty(&mut self, dirty: bool) {
        self.dirty = dirty;
    }

    /// Whether writes are refused, as for a raw device or forensic mode.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Turn write protection on or off. While on, every write is refused and
    /// logged in [`write_attempts`](Self::write_attempts).
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Whether there is an edit to undo.
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    /// Whether there is an undone edit to redo.
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    /// Undo the last edit and return the range that changed.
    pub fn undo(&mut self) -> Option<Range<usize>> {
        if self.read_only {
            self.write_attempts.push(WriteAttempt {
                offset: 0,
                length: 0,
                action: "undo",
            });
            return None;
        }
        let edit = self.undo.pop()?;
        if let Err(error) = edit.undo(&mut self.backing) {
            self.last_error = Some(error);
            self.undo.push(edit);
            return None;
        }
        let range = edit.affected();
        self.redo.push(edit);
        self.refresh_dirty();
        Some(range)
    }

    /// Redo the last undone edit and return the range that changed.
    pub fn redo(&mut self) -> Option<Range<usize>> {
        if self.read_only {
            self.write_attempts.push(WriteAttempt {
                offset: 0,
                length: 0,
                action: "redo",
            });
            return None;
        }
        let edit = self.redo.pop()?;
        if let Err(error) = edit.redo(&mut self.backing) {
            self.last_error = Some(error);
            self.redo.push(edit);
            return None;
        }
        let range = edit.affected();
        self.undo.push(edit);
        self.refresh_dirty();
        Some(range)
    }

    /// Blocked write attempts recorded while write-protected.
    pub fn write_attempts(&self) -> &[WriteAttempt] {
        &self.write_attempts
    }

    /// Clear the write-attempt audit log.
    pub fn clear_write_attempts(&mut self) {
        self.write_attempts.clear();
    }

    /// The last error from an operation that only returns a bool.
    pub fn last_error(&self) -> Option<&BackingError> {
        self.last_error.as_ref()
    }

    /// Take the last error, clearing it.
    pub fn take_error(&mut self) -> Option<BackingError> {
        self.last_error.take()
    }

    /// Replace `range` with `data`. Out-of-range ends are clamped and a range
    /// past the end extends the document.
    ///
    /// Returns `false` when nothing changed or when the backing failed; a
    /// backing failure is available through [`last_error`](Self::last_error).
    pub fn replace(&mut self, range: Range<usize>, data: &[u8]) -> bool {
        if self.read_only {
            let start = range.start.min(self.len());
            let end = range.end.min(self.len()).max(start);
            self.write_attempts.push(WriteAttempt {
                offset: start,
                length: end.saturating_sub(start),
                action: "replace",
            });
            return false;
        }
        let start = range.start.min(self.len());
        let end = range.end.min(self.len()).max(start);
        if self.is_paged() && (end - start).max(data.len()) > EDIT_PART_BYTES {
            return self.replace_in_parts(start..end, data);
        }
        let old = match self.backing.read_range(start..end) {
            Ok(old) => old,
            Err(error) => {
                self.last_error = Some(error);
                return false;
            }
        };
        if old == data {
            return false;
        }
        if let Err(error) = self.backing.replace(start..end, data) {
            // Best effort: put the old bytes back so history stays truthful.
            let _ = self.backing.replace(start..end, &old);
            self.last_error = Some(error);
            return false;
        }
        self.record(
            Edit::Replace {
                offset: start,
                old,
                new: data.to_vec(),
            },
            true,
        );
        true
    }

    /// Apply a change larger than one part as several bounded parts recorded
    /// as one undo step, so a huge replacement or insertion is not refused.
    fn replace_in_parts(&mut self, range: Range<usize>, data: &[u8]) -> bool {
        let span = range.end - range.start;
        let mut parts: Vec<Edit> = Vec::new();
        let mut offset = range.start;
        let mut source = 0;
        let mut consumed = 0;
        while consumed < span || source < data.len() {
            let old_len = (span - consumed).min(EDIT_PART_BYTES);
            let new_len = (data.len() - source).min(EDIT_PART_BYTES);
            // Memory guard: this part's old and new bytes are kept for undo.
            let requested = old_len.saturating_add(new_len);
            let mut guard: Vec<u8> = Vec::new();
            if guard.try_reserve_exact(requested).is_err() {
                self.roll_back_parts(&mut parts);
                self.last_error = Some(BackingError::OutOfMemory { requested });
                return false;
            }
            drop(guard);
            let old = match self.backing.read_range(offset..offset + old_len) {
                Ok(old) => old,
                Err(error) => {
                    self.roll_back_parts(&mut parts);
                    self.last_error = Some(error);
                    return false;
                }
            };
            let new = &data[source..source + new_len];
            if old != new {
                if let Err(error) = self.backing.replace(offset..offset + old_len, new) {
                    let _ = self.backing.replace(offset..offset + old_len, &old);
                    self.roll_back_parts(&mut parts);
                    self.last_error = Some(error);
                    return false;
                }
                parts.push(Edit::Replace {
                    offset,
                    old,
                    new: new.to_vec(),
                });
            }
            offset += new_len;
            consumed += old_len;
            source += new_len;
        }
        if parts.is_empty() {
            return false;
        }
        self.record(Edit::Group(parts), false);
        true
    }

    /// Undo applied parts after a failed large change, newest first.
    fn roll_back_parts(&mut self, parts: &mut Vec<Edit>) {
        while let Some(edit) = parts.pop() {
            let _ = edit.undo(&mut self.backing);
        }
    }

    /// Overwrite bytes at `offset`, extending the document when needed.
    pub fn overwrite(&mut self, offset: usize, data: &[u8]) -> bool {
        if data.is_empty() {
            return false;
        }
        let end = offset.saturating_add(data.len()).min(self.len());
        self.replace(offset..end, data)
    }

    /// Insert `data` at `offset`, clamped to the end. Returns whether the
    /// document changed; empty `data` changes nothing.
    pub fn insert(&mut self, offset: usize, data: &[u8]) -> bool {
        let offset = offset.min(self.len());
        self.replace(offset..offset, data)
    }

    /// Remove `range`, clamped to the document. Returns whether anything was
    /// removed.
    pub fn delete(&mut self, range: Range<usize>) -> bool {
        self.replace(range, &[])
    }

    /// Fill `range` with `pattern`, repeating it as needed. The range is
    /// clamped to the document; an empty pattern changes nothing.
    pub fn fill(&mut self, range: Range<usize>, pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return false;
        }
        let start = range.start.min(self.len());
        let end = range.end.min(self.len()).max(start);
        if start == end {
            return false;
        }
        let length = end - start;
        let mut data = Vec::new();
        if data.try_reserve_exact(length).is_err() {
            self.last_error = Some(BackingError::OutOfMemory { requested: length });
            return false;
        }
        data.extend((start..end).map(|i| pattern[(i - start) % pattern.len()]));
        self.replace(start..end, &data)
    }

    /// Apply several replacements as one undo step. Ranges must be sorted and
    /// non-overlapping; the span between the first and last accepted edit is
    /// read once and rebuilt in one pass.
    pub fn replace_many(&mut self, edits: &[(Range<usize>, Vec<u8>)]) -> bool {
        self.apply_edits(edits, true, "replace_many")
    }

    /// The shared body of [`replace_many`](Self::replace_many) and the block
    /// writes. `coalesce` decides whether the result may merge into the
    /// previous undo step, `action` names a refused write in the audit log.
    fn apply_edits(
        &mut self,
        edits: &[(Range<usize>, Vec<u8>)],
        coalesce: bool,
        action: &'static str,
    ) -> bool {
        if self.read_only {
            for (range, _) in edits {
                let start = range.start.min(self.len());
                let end = range.end.min(self.len()).max(start);
                self.write_attempts.push(WriteAttempt {
                    offset: start,
                    length: end.saturating_sub(start),
                    action,
                });
            }
            return false;
        }
        if edits.is_empty() {
            return false;
        }
        let mut sorted: Vec<&(Range<usize>, Vec<u8>)> = edits.iter().collect();
        sorted.sort_by_key(|(range, _)| range.start);

        let len = self.len();
        let mut clamped: Vec<(Range<usize>, &[u8])> = Vec::with_capacity(sorted.len());
        let mut last_end = 0;
        for (range, data) in sorted {
            let start = range.start.min(len).max(last_end);
            let end = range.end.min(len).max(start);
            last_end = end;
            clamped.push((start..end, data.as_slice()));
        }
        let Some((first, _)) = clamped.first() else {
            return false;
        };
        let snapshot_start = first.start;
        let snapshot_end = clamped
            .last()
            .map(|(range, _)| range.end)
            .unwrap_or(snapshot_start);
        let requested = (snapshot_end - snapshot_start)
            .saturating_add(clamped.iter().map(|(_, data)| data.len()).sum::<usize>());
        let mut guard: Vec<u8> = Vec::new();
        if guard.try_reserve_exact(requested).is_err() {
            self.last_error = Some(BackingError::OutOfMemory { requested });
            return false;
        }
        drop(guard);
        let snapshot = match self.backing.read_range(snapshot_start..snapshot_end) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.last_error = Some(error);
                return false;
            }
        };
        let at = |range: &Range<usize>| range.start - snapshot_start..range.end - snapshot_start;

        let mut accepted: Vec<(Range<usize>, &[u8])> = Vec::new();
        for (range, data) in clamped {
            if &snapshot[at(&range)] == data {
                continue;
            }
            accepted.push((range, data));
        }
        let Some((first, _)) = accepted.first() else {
            return false;
        };
        let span_start = first.start;
        let span_end = accepted
            .last()
            .map(|(range, _)| range.end)
            .unwrap_or(span_start);
        let old = match self.backing.read_range(span_start..span_end) {
            Ok(old) => old,
            Err(error) => {
                self.last_error = Some(error);
                return false;
            }
        };
        let extra: usize = accepted
            .iter()
            .map(|(range, data)| data.len().saturating_sub(range.end - range.start))
            .sum();
        let mut new = Vec::with_capacity(old.len().saturating_add(extra));
        let mut pos = span_start;
        for (range, data) in &accepted {
            let between = match self.backing.read_range(pos..range.start) {
                Ok(between) => between,
                Err(error) => {
                    self.last_error = Some(error);
                    return false;
                }
            };
            new.extend_from_slice(&between);
            new.extend_from_slice(data);
            pos = range.end;
        }
        debug_assert_eq!(pos, span_end);

        if let Err(error) = self.backing.replace(span_start..span_end, &new) {
            let _ = self.backing.replace(span_start..span_end, &old);
            self.last_error = Some(error);
            return false;
        }
        self.record(
            Edit::Replace {
                offset: span_start,
                old,
                new,
            },
            coalesce,
        );
        true
    }

    /// Append bytes at the end of the document.
    pub fn append(&mut self, data: &[u8]) -> bool {
        self.insert(self.len(), data)
    }

    /// Copy `block` row by row; a short row is copied as far as it goes.
    pub fn block_copy(&self, block: BlockSelection) -> Vec<Vec<u8>> {
        self.block_copy_with(block, ShortRows::Skip)
    }

    /// [`block_copy`](Self::block_copy) with a choice for rows shorter than
    /// the block.
    pub fn block_copy_with(&self, block: BlockSelection, short: ShortRows) -> Vec<Vec<u8>> {
        let len = self.len();
        let Some(block) = block.clamp(len) else {
            return Vec::new();
        };
        let width = block.width();
        block
            .row_ranges(len)
            .map(|range| {
                // Like `get`, an I/O error reads as a short row; use
                // `read_range` when the error matters.
                let mut row = self.backing.read_range(range).unwrap_or_default();
                if let ShortRows::Pad(byte) = short {
                    row.resize(width, byte);
                }
                row
            })
            .collect()
    }

    /// Copy `block` as one row-major buffer.
    pub fn block_bytes(&self, block: BlockSelection) -> Vec<u8> {
        self.block_bytes_with(block, ShortRows::Skip)
    }

    /// [`block_bytes`](Self::block_bytes) with a choice for short rows.
    pub fn block_bytes_with(&self, block: BlockSelection, short: ShortRows) -> Vec<u8> {
        self.block_copy_with(block, short).concat()
    }

    /// Replace each row of `block` with the matching entry of `rows`, as one
    /// undo step.
    ///
    /// Rows past the end of the block are ignored and missing entries leave
    /// that block row unchanged. Replacement rows may differ in length from
    /// the bytes they replace, which shifts the rows below.
    pub fn block_replace(&mut self, block: BlockSelection, rows: &[Vec<u8>]) -> bool {
        let len = self.len();
        let Some(block) = block.clamp(len) else {
            return false;
        };
        let edits: Vec<(Range<usize>, Vec<u8>)> = block
            .row_ranges(len)
            .zip(rows)
            .map(|(range, row)| (range, row.clone()))
            .collect();
        self.apply_edits(&edits, false, "block_replace")
    }

    /// Insert `data` at the left edge of `block` in every row it spans, as one
    /// undo step. Each row grows by `data.len()`.
    pub fn block_insert(&mut self, block: BlockSelection, data: &[u8]) -> bool {
        let len = self.len();
        let Some(block) = block.clamp(len) else {
            return false;
        };
        let edits: Vec<(Range<usize>, Vec<u8>)> = block
            .row_ranges(len)
            .map(|range| (range.start..range.start, data.to_vec()))
            .collect();
        self.apply_edits(&edits, false, "block_insert")
    }

    /// Remove every byte of `block`, as one undo step.
    pub fn block_delete(&mut self, block: BlockSelection) -> bool {
        let len = self.len();
        let Some(block) = block.clamp(len) else {
            return false;
        };
        let edits: Vec<(Range<usize>, Vec<u8>)> = block
            .row_ranges(len)
            .map(|range| (range, Vec::new()))
            .collect();
        self.apply_edits(&edits, false, "block_delete")
    }

    /// Fill `block` with `pattern`, repeated in each row, as one undo step.
    /// An empty pattern changes nothing.
    pub fn block_fill(&mut self, block: BlockSelection, pattern: &[u8]) -> bool {
        if pattern.is_empty() {
            return false;
        }
        let len = self.len();
        let Some(block) = block.clamp(len) else {
            return false;
        };
        let edits: Vec<(Range<usize>, Vec<u8>)> = block
            .row_ranges(len)
            .map(|range| {
                let data = (0..range.len())
                    .map(|i| pattern[i % pattern.len()])
                    .collect();
                (range, data)
            })
            .collect();
        self.apply_edits(&edits, false, "block_fill")
    }

    /// Record an edit as one undo step. `coalesce` lets a run of same-length
    /// overwrites merge into the previous step; block edits pass `false` so
    /// they stay one step of their own.
    fn record(&mut self, edit: Edit, coalesce: bool) {
        let mut coalesced = false;
        if coalesce
            && let Edit::Replace { offset, old, new } = &edit
            && let Some(Edit::Replace {
                offset: last_offset,
                old: last_old,
                new: last_new,
            }) = self.undo.last_mut()
        {
            // Only merge runs of same-length overwrites: merging across an
            // insertion or a length-changing replace would lose bytes on undo.
            let overwrite_run = last_old.len() == last_new.len() && old.len() == new.len();
            let continues = overwrite_run && *offset == *last_offset + last_new.len();
            let same_byte =
                overwrite_run && *offset == *last_offset && last_new.len() == 1 && new.len() == 1;
            if continues {
                last_new.extend_from_slice(new);
                last_old.extend_from_slice(old);
                coalesced = true;
            } else if same_byte {
                *last_new = new.clone();
                coalesced = true;
            }
        }
        if !self.redo.is_empty() {
            // A new edit discards the redo branch; a save point on it is stale.
            self.history_id += 1;
            self.redo.clear();
        }
        if !coalesced {
            self.undo.push(edit);
            if self.undo.len() > UNDO_LIMIT {
                // The oldest state is no longer reachable, so any save point
                // on that history is stale.
                self.undo.remove(0);
                self.history_id += 1;
            }
        } else if self.saved_marker == Some((self.history_id, self.undo.len())) {
            // The merged edit is the save point itself: its state changed.
            self.history_id += 1;
        }
        self.dirty = true;
    }

    /// Save to the document's own path, marking it clean.
    ///
    /// Returns [`std::io::ErrorKind::InvalidInput`] when the document has no
    /// path; use [`save_as`](Self::save_as) then.
    pub fn save(&mut self) -> std::io::Result<()> {
        match self.path.clone() {
            Some(path) => self.save_as(&path),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "document has no path",
            )),
        }
    }

    /// Save to `path`. The file there is replaced only once the whole content
    /// has been written, so a failed save leaves it as it was.
    pub fn save_as(&mut self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        let reopened = match &mut self.backing {
            DocumentBacking::Memory(bytes) => {
                crate::fileio::replace_file(path, |out| out.write_all(bytes))?;
                None
            }
            DocumentBacking::Paged(paged) => {
                if paged.path() == path {
                    paged.sync()?;
                    None
                } else {
                    // Stream to the new file; the source file is left as it was.
                    paged.copy_to(path)?;
                    Some(PagedBacking::open_with_page_size(
                        path,
                        paged.cache_capacity(),
                        paged.page_size(),
                    )?)
                }
            }
        };
        if let Some(paged) = reopened {
            self.backing = DocumentBacking::Paged(Box::new(paged));
        }
        self.path = Some(path.to_path_buf());
        self.saved_marker = Some((self.history_id, self.undo.len()));
        self.dirty = false;
        Ok(())
    }

    /// Discard all changes by re-reading the file from disk.
    pub fn revert(&mut self) -> std::io::Result<()> {
        let Some(path) = self.path.clone() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "document has no path",
            ));
        };
        let reopened = match &self.backing {
            DocumentBacking::Memory(_) => None,
            DocumentBacking::Paged(paged) => Some(PagedBacking::open_with_page_size(
                &path,
                paged.cache_capacity(),
                paged.page_size(),
            )?),
        };
        self.backing = match reopened {
            Some(paged) => DocumentBacking::Paged(Box::new(paged)),
            None => DocumentBacking::Memory(std::fs::read(&path)?),
        };
        self.undo.clear();
        self.redo.clear();
        self.saved_marker = Some((self.history_id, 0));
        self.dirty = false;
        Ok(())
    }

    /// Write cached dirty pages back to the file. A no-op for memory
    /// documents.
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.backing.flush()
    }

    /// Bytes the backing currently keeps in memory.
    pub fn resident_bytes(&self) -> usize {
        self.backing.resident_bytes()
    }

    /// Page cache hit/miss counters (zero for memory documents).
    pub fn page_stats(&self) -> PageStats {
        self.backing.page_stats()
    }

    /// Clear the page cache counters.
    pub fn reset_page_stats(&mut self) {
        if let DocumentBacking::Paged(paged) = &mut self.backing {
            paged.reset_page_stats();
        }
    }

    /// Byte ranges changed since the last save, for the modified-byte
    /// display. Overlapping edits are merged and undone edits disappear.
    pub fn modified_ranges(&self) -> Vec<Range<usize>> {
        let depth = match self.saved_marker {
            Some((history, depth)) if history == self.history_id => depth.min(self.undo.len()),
            _ => 0,
        };
        let mut ranges: Vec<Range<usize>> = self.undo[depth..]
            .iter()
            .map(Edit::affected)
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_by_key(|range| range.start);
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            match merged.last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
        merged
    }

    /// Drop the history, e.g. after reloading a file.
    pub fn clear_history(&mut self) {
        self.undo.clear();
        self.redo.clear();
        self.saved_marker = Some((self.history_id, 0));
        self.dirty = false;
    }

    fn refresh_dirty(&mut self) {
        self.dirty = self.saved_marker != Some((self.history_id, self.undo.len()));
    }
}
