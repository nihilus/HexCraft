//! SQLite 3 database reader.
//!
//! [`Sqlite::parse`] validates the 100-byte database header. [`Sqlite::tables`]
//! lists the schema objects recorded in `sqlite_schema`, and [`Sqlite::rows`]
//! walks a table or index b-tree and decodes its records, following overflow
//! chains when a payload does not fit on one page.
//!
//! A database caught mid-transaction is completed from its companion files:
//! [`Sqlite::apply_wal`] merges the committed frames of a `-wal` file and
//! [`Sqlite::apply_journal`] restores the pre-images in a `-journal` rollback
//! file. [`Sqlite::recover_rows`] reads records left behind in freelist pages
//! and in the free space of allocated pages, including payloads that still
//! span overflow pages.
//!
//! A WAL2 database keeps two logs, `-wal` and `-wal2`:
//! [`Sqlite::apply_wal2`] selects the valid frames of both by their
//! checkpoint counters and salt chain, and [`wal2_selection`] exposes that
//! decision alone.
//!
//! Damaged databases are still readable page by page: [`Sqlite::repair`]
//! skips corrupt pages and keeps the rows of the rest, and
//! [`Sqlite::integrity_check`] reports typed b-tree problems (page cycles,
//! bad child pages, cell bounds, key order, orphans). FTS3/4/5 shadow tables
//! are listed by [`Sqlite::fts_tables`]; [`Sqlite::fts_documents`] rebuilds
//! documents from the segment index when `%_content` is damaged, and
//! [`Sqlite::fts_terms`] and [`Sqlite::fts_segments`] list the indexed terms
//! with their document counts.
//!
//! The reader is read-only and defensive: page numbers, offsets, varints and
//! lengths are bounds-checked, payloads, rows, frames, records and traversal
//! work are capped, and b-tree, overflow, freelist, WAL and journal chains are
//! validated and cycle-checked, so hostile or truncated input yields a
//! [`SqliteError`] or skipped pages instead of a panic.
//!
//! Chat artifacts are recognised by their table names: [`Sqlite::chat_app`]
//! names the application and [`Sqlite::extract_chat`] returns typed
//! [`ChatMessage`] records, optionally recovering deleted messages from free
//! space with [`Sqlite::extract_chat_with_recovery`].
//!
//! Windows activity history is read from `ActivitiesCache.db`:
//! [`Sqlite::activities`] returns [`ActivityRecord`]s from the `Activity`
//! table, with package names from `Activity_PackageId`, and
//! [`Sqlite::extract_activities_with_recovery`] adds `ActivityOperation`
//! entries and records recovered from free space.

use crate::encoding::TextEncoding;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Database file signature at offset 0.
const MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// The database header occupies the first 100 bytes of page 1.
const HEADER_SIZE: usize = 100;
const MIN_PAGE_SIZE: usize = 512;
const MAX_PAGE_SIZE: usize = 65536;
/// SQLite requires at least this much of a page to be usable.
const MIN_USABLE_SIZE: usize = 480;
/// Largest row payload that is decoded; bigger payloads are rejected, not
/// allocated.
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
/// Rows one [`Sqlite::rows`] call returns at most.
const MAX_ROWS: usize = 1_000_000;
/// A convenient default for callers that want every row of an ordinary table.
pub const DEFAULT_ROW_LIMIT: usize = 10_000;
/// Schema entries read from page 1 at most.
const MAX_SCHEMA_ROWS: usize = 100_000;
/// Pending work items while walking a b-tree.
const MAX_WORK_ITEMS: usize = 1_000_000;
/// Pages a WAL or rollback journal may add or replace.
const MAX_OVERLAY_PAGES: usize = 1_000_000;
/// WAL frames read from one file.
const MAX_WAL_FRAMES: usize = 1_000_000;
/// Rollback journal records applied from one file.
const MAX_JOURNAL_RECORDS: usize = 1_000_000;
/// Candidate offsets tried while scanning free space for records.
const MAX_RECOVERY_ATTEMPTS: usize = 1_000_000;
/// Payload bytes assembled while recovering records.
const MAX_RECOVERED_BYTES: usize = 64 * 1024 * 1024;
/// Pages scanned for deleted records in one call.
const MAX_RECOVERY_PAGES: u32 = 1_000_000;

/// WAL file header size.
const WAL_HEADER_SIZE: usize = 32;
/// WAL frame header size; the page data follows.
const WAL_FRAME_HEADER_SIZE: usize = 24;
/// WAL format version written since SQLite 3.7.0.
const WAL_FORMAT_VERSION: u32 = 3_007_000;
/// WAL format version of a WAL2 database.
const WAL2_FORMAT_VERSION: u32 = 3_021_000;
/// The wal2 checkpoint counter is a small cyclic value.
const WAL2_CHECKPOINT_MASK: u32 = 0x0F;
/// WAL magic with little-endian checksum words.
const WAL_MAGIC_LE: u32 = 0x377f_0682;
/// WAL magic with big-endian checksum words.
const WAL_MAGIC_BE: u32 = 0x377f_0683;
/// Rollback journal header magic.
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
/// Fields in a rollback journal header; records start after the sector-sized
/// header block.
const JOURNAL_HEADER_FIELDS: usize = 28;
/// Smallest and largest sector size a journal header may declare.
const MIN_SECTOR_SIZE: u32 = 512;
const MAX_SECTOR_SIZE: u32 = 65536;

/// A failure while reading a SQLite database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqliteError {
    /// The input ends before the header or a page is complete.
    TooShort,
    /// The file does not start with `SQLite format 3\0`.
    BadMagic,
    /// The page size field is not a power of two between 512 and 65536.
    BadPageSize(u16),
    /// The reserved-space field leaves less than 480 usable bytes per page.
    BadReserved(u8),
    /// A page number is zero or beyond the pages present in the file.
    InvalidPage(u32),
    /// A page header, cell or chain is inconsistent with the page bounds.
    MalformedPage(u32),
    /// A record header or serial type is invalid.
    MalformedRecord,
    /// A payload is larger than the reader decodes.
    PayloadTooLarge(usize),
    /// An overflow or freelist chain visits the same page twice.
    OverflowLoop(u32),
    /// The WAL file header is not a valid SQLite WAL header.
    BadWal,
    /// The rollback journal header is not a valid SQLite journal header.
    BadJournal,
    /// A defensive traversal cap was reached.
    LimitExceeded(&'static str),
}

impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SqliteError::TooShort => write!(f, "the input is too short for a SQLite database"),
            SqliteError::BadMagic => write!(f, "not a SQLite 3 database (bad magic)"),
            SqliteError::BadPageSize(size) => write!(f, "invalid page size {size}"),
            SqliteError::BadReserved(reserved) => {
                write!(f, "invalid reserved-space size {reserved}")
            }
            SqliteError::InvalidPage(page) => write!(f, "page {page} is out of range"),
            SqliteError::MalformedPage(page) => write!(f, "page {page} is malformed"),
            SqliteError::MalformedRecord => write!(f, "malformed record"),
            SqliteError::PayloadTooLarge(size) => {
                write!(f, "payload of {size} bytes is too large")
            }
            SqliteError::OverflowLoop(page) => {
                write!(f, "page chain loops back to page {page}")
            }
            SqliteError::BadWal => write!(f, "invalid WAL header"),
            SqliteError::BadJournal => write!(f, "invalid rollback journal header"),
            SqliteError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for SqliteError {}

/// One value of a record.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

/// The kind of a `sqlite_schema` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableKind {
    Table,
    Index,
    View,
    Trigger,
    /// A row whose type is none of the four known ones.
    Other,
}

impl TableKind {
    fn from_name(name: &str) -> Self {
        match name {
            "table" => TableKind::Table,
            "index" => TableKind::Index,
            "view" => TableKind::View,
            "trigger" => TableKind::Trigger,
            _ => TableKind::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TableKind::Table => "table",
            TableKind::Index => "index",
            TableKind::View => "view",
            TableKind::Trigger => "trigger",
            TableKind::Other => "other",
        }
    }
}

/// One row of `sqlite_schema`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub name: String,
    /// The name of the table or view the object belongs to.
    pub tbl_name: String,
    /// Root b-tree page, 0 for views and triggers.
    pub root_page: u32,
    pub sql: Option<String>,
    pub kind: TableKind,
}

/// What applying a WAL file contributed to a database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalSummary {
    /// Frames read with a valid salt and checksum.
    pub frames: usize,
    /// Committed transactions applied.
    pub transactions: usize,
    /// Pages in the overlay after the last commit.
    pub pages: usize,
    /// Database size after the last commit, in pages; 0 when none applied.
    pub database_size: u32,
    /// Frames skipped: uncommitted, truncated, or with a bad salt or
    /// checksum.
    pub skipped: usize,
}

/// What applying a rollback journal restored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalSummary {
    /// Records with a valid checksum applied.
    pub records: usize,
    /// Pages in the overlay after the last record.
    pub pages: usize,
    /// Database size recorded before the transaction, 0 when unknown.
    pub database_size: u32,
    /// Records skipped after the first invalid one.
    pub skipped: usize,
}

/// What one WAL file of a WAL2 pair contributes to the selection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalLogInfo {
    /// Frames read with a valid salt and checksum, committed or not.
    pub frames: usize,
    /// Committed transactions.
    pub transactions: usize,
    /// Database size after the last commit, 0 when nothing was committed.
    pub database_size: u32,
    /// The checkpoint counter of the WAL header. WAL2 alternates it between
    /// the two files, so the older file has the lower value.
    pub checkpoint: u32,
    /// Salt values of the WAL header.
    pub salt: (u32, u32),
    /// Checksum of the last committed frame, or of the header when nothing
    /// was committed. The newer WAL's salt must match it to continue the
    /// older one.
    pub checksum: (u32, u32),
    /// Frames skipped: uncommitted, truncated, or with a bad salt or
    /// checksum.
    pub skipped: usize,
}

/// Which of two WAL files are valid and in which order they apply.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wal2Selection {
    /// The WAL holding the older transactions, applied first.
    pub older: Option<WalLogInfo>,
    /// The WAL holding the newer transactions, applied second. `None` when
    /// it does not continue the older one.
    pub newer: Option<WalLogInfo>,
    /// Frames of the WAL that was not selected.
    pub discarded: usize,
}

/// What applying a WAL2 pair contributed to a database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wal2Summary {
    /// The WAL applied first.
    pub older: Option<WalSummary>,
    /// The WAL applied second, when it continued the first.
    pub newer: Option<WalSummary>,
    /// Frames of the WAL that was not selected.
    pub discarded: usize,
    /// Database size after the last applied commit.
    pub database_size: u32,
    /// Pages in the overlay after both WALs.
    pub pages: usize,
}

/// Where a recovered row was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySource {
    /// A page on the freelist.
    FreePage,
    /// A freeblock inside an allocated page.
    FreeBlock,
    /// Unallocated space inside an allocated page.
    Unallocated,
}

/// A row recovered from free space, with where it was found.
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveredRow {
    /// 1-based page the record was found on.
    pub page: u32,
    pub source: RecoverySource,
    /// Byte offset of the cell on the page.
    pub offset: usize,
    pub values: Vec<Value>,
}

/// The 100-byte database header, with every field the format defines.
#[derive(Clone, Debug)]
pub struct Header {
    /// Page size in bytes, 512 to 65536 (the on-disk 1 means 65536).
    pub page_size: u32,
    /// 1 for the rollback journal, 2 for WAL.
    pub write_version: u8,
    /// Same values as `write_version` for the read side.
    pub read_version: u8,
    /// Unused bytes at the end of every page.
    pub reserved_bytes: u8,
    /// Must be 64.
    pub max_payload_fraction: u8,
    /// Must be 32.
    pub min_payload_fraction: u8,
    /// Must be 32.
    pub leaf_payload_fraction: u8,
    pub change_counter: u32,
    /// Page count as recorded in the header; may be stale or zero. See
    /// [`Sqlite::page_count`] for the count actually read.
    pub page_count: u32,
    /// First trunk page of the freelist, 0 when it is empty.
    pub freelist_trunk: u32,
    pub freelist_count: u32,
    pub schema_cookie: u32,
    /// Schema format, 1 to 4.
    pub schema_format: u32,
    pub default_cache_size: u32,
    /// Largest root b-tree page for auto-vacuum databases.
    pub largest_root_page: u32,
    /// 1 UTF-8, 2 UTF-16le, 3 UTF-16be, 0 for an empty database.
    pub text_encoding: u32,
    pub user_version: u32,
    pub incremental_vacuum: u32,
    pub application_id: u32,
    pub version_valid_for: u32,
    pub sqlite_version: u32,
    /// Inconsistencies found while reading the header; empty for a healthy
    /// file.
    pub issues: Vec<String>,
}

impl Header {
    fn read(bytes: &[u8]) -> Result<Self, SqliteError> {
        if bytes.len() < HEADER_SIZE {
            return Err(SqliteError::TooShort);
        }
        if bytes.get(..MAGIC.len()) != Some(MAGIC.as_slice()) {
            return Err(SqliteError::BadMagic);
        }
        let raw_page_size = be16_at(bytes, 16).ok_or(SqliteError::TooShort)?;
        let page_size = if raw_page_size == 1 {
            MAX_PAGE_SIZE as u32
        } else {
            u32::from(raw_page_size)
        };
        let page_bytes = page_size as usize;
        if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_bytes) || !page_bytes.is_power_of_two() {
            return Err(SqliteError::BadPageSize(raw_page_size));
        }
        let reserved_bytes = bytes[20];
        let usable = page_bytes
            .checked_sub(usize::from(reserved_bytes))
            .ok_or(SqliteError::BadReserved(reserved_bytes))?;
        if usable < MIN_USABLE_SIZE {
            return Err(SqliteError::BadReserved(reserved_bytes));
        }

        let field32 = |offset: usize| be32_at(bytes, offset).ok_or(SqliteError::TooShort);
        let mut header = Header {
            page_size,
            write_version: bytes[18],
            read_version: bytes[19],
            reserved_bytes,
            max_payload_fraction: bytes[21],
            min_payload_fraction: bytes[22],
            leaf_payload_fraction: bytes[23],
            change_counter: field32(24)?,
            page_count: field32(28)?,
            freelist_trunk: field32(32)?,
            freelist_count: field32(36)?,
            schema_cookie: field32(40)?,
            schema_format: field32(44)?,
            default_cache_size: field32(48)?,
            largest_root_page: field32(52)?,
            text_encoding: field32(56)?,
            user_version: field32(60)?,
            incremental_vacuum: field32(64)?,
            application_id: field32(68)?,
            version_valid_for: field32(92)?,
            sqlite_version: field32(96)?,
            issues: Vec::new(),
        };

        if !matches!(header.write_version, 1 | 2) {
            header
                .issues
                .push(format!("unknown write version {}", header.write_version));
        }
        if !matches!(header.read_version, 1 | 2) {
            header
                .issues
                .push(format!("unknown read version {}", header.read_version));
        }
        if header.max_payload_fraction != 64 {
            header.issues.push(format!(
                "maximum embedded payload fraction is {}, expected 64",
                header.max_payload_fraction
            ));
        }
        if header.min_payload_fraction != 32 {
            header.issues.push(format!(
                "minimum embedded payload fraction is {}, expected 32",
                header.min_payload_fraction
            ));
        }
        if header.leaf_payload_fraction != 32 {
            header.issues.push(format!(
                "leaf payload fraction is {}, expected 32",
                header.leaf_payload_fraction
            ));
        }
        if !(1..=4).contains(&header.schema_format) {
            header.issues.push(format!(
                "unsupported schema format {}",
                header.schema_format
            ));
        }
        if header.text_encoding > 3 {
            header
                .issues
                .push(format!("unknown text encoding {}", header.text_encoding));
        }
        if header.page_count != 0 && header.version_valid_for != header.change_counter {
            header.issues.push(format!(
                "page count may be stale: change counter {}, version-valid-for {}",
                header.change_counter, header.version_valid_for
            ));
        }
        if bytes
            .get(72..92)
            .is_some_and(|reserved| reserved.iter().any(|&byte| byte != 0))
        {
            header
                .issues
                .push("reserved header bytes are not zero".to_string());
        }
        Ok(header)
    }
}

/// The type of a b-tree page, from its first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKind {
    /// 0x02: interior node of an index b-tree.
    InteriorIndex,
    /// 0x05: interior node of a table b-tree.
    InteriorTable,
    /// 0x0A: leaf of an index b-tree.
    LeafIndex,
    /// 0x0D: leaf of a table b-tree.
    LeafTable,
}

impl PageKind {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x02 => Some(PageKind::InteriorIndex),
            0x05 => Some(PageKind::InteriorTable),
            0x0A => Some(PageKind::LeafIndex),
            0x0D => Some(PageKind::LeafTable),
            _ => None,
        }
    }

    pub fn is_leaf(self) -> bool {
        matches!(self, PageKind::LeafIndex | PageKind::LeafTable)
    }

    pub fn is_table(self) -> bool {
        matches!(self, PageKind::InteriorTable | PageKind::LeafTable)
    }

    pub fn label(self) -> &'static str {
        match self {
            PageKind::InteriorIndex => "interior index",
            PageKind::InteriorTable => "interior table",
            PageKind::LeafIndex => "leaf index",
            PageKind::LeafTable => "leaf table",
        }
    }

    /// Bytes of the b-tree header: 8 on leaves, 12 on interior pages.
    fn header_size(self) -> usize {
        if self.is_leaf() { 8 } else { 12 }
    }
}

/// One free block on a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeBlock {
    /// Offset from the start of the page.
    pub offset: usize,
    /// Total block size, including the 4-byte block header.
    pub size: usize,
}

/// A parsed b-tree page header with its cell pointers and free blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtreePage {
    /// 1-based page number.
    pub page: u32,
    pub kind: PageKind,
    /// Offset of the first freeblock, 0 when the page has none.
    pub first_freeblock: usize,
    /// Start of the cell content area; free space lies between the cell
    /// pointer array and this offset.
    pub cell_content_start: usize,
    /// Bytes lost to fragmentation between cells.
    pub fragmented_free_bytes: u8,
    /// Right-most child pointer, on interior pages only.
    pub right_most: Option<u32>,
    /// Cell offsets, in key order, relative to the page start.
    pub cell_offsets: Vec<usize>,
    /// The validated freeblock chain.
    pub free_blocks: Vec<FreeBlock>,
}

/// One decoded cell: a child pointer, or a payload (possibly overflowing).
struct Cell<'a> {
    child: Option<u32>,
    payload_size: usize,
    local_payload: &'a [u8],
    /// First overflow page when the payload does not fit locally.
    overflow: Option<u32>,
}

/// A parsed SQLite database over a byte slice.
#[derive(Clone, Debug)]
pub struct Sqlite<'a> {
    bytes: &'a [u8],
    header: Header,
    page_size: usize,
    usable_size: usize,
    /// Pages that can actually be read: the header count capped by the file.
    pages: u32,
    /// Pages replaced or added by an applied WAL or rollback journal.
    overlay: BTreeMap<u32, Vec<u8>>,
}

impl<'a> Sqlite<'a> {
    /// Parse the database header of `bytes`.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SqliteError> {
        let mut header = Header::read(bytes)?;
        let page_size = header.page_size as usize;
        let usable_size = page_size - usize::from(header.reserved_bytes);
        let file_pages = (bytes.len() / page_size).min(u32::MAX as usize) as u32;
        let pages = if header.page_count == 0 {
            if file_pages > 0 {
                header.issues.push(format!(
                    "header page count is zero; using the {file_pages} pages in the file"
                ));
            }
            file_pages
        } else if header.page_count > file_pages {
            header.issues.push(format!(
                "header page count {} exceeds the {} complete pages in the file",
                header.page_count, file_pages
            ));
            file_pages
        } else {
            let end = header.page_count as usize * page_size;
            if end < bytes.len() {
                header.issues.push(format!(
                    "{} trailing bytes after the last page",
                    bytes.len() - end
                ));
            }
            header.page_count
        };
        if pages == 0 {
            return Err(SqliteError::TooShort);
        }
        if header.freelist_trunk > pages {
            header.issues.push(format!(
                "freelist trunk page {} is beyond the {pages} pages in the database",
                header.freelist_trunk
            ));
        }
        if header.freelist_count > pages {
            header.issues.push(format!(
                "freelist holds {} pages but the database only has {pages}",
                header.freelist_count
            ));
        }
        Ok(Sqlite {
            bytes,
            header,
            page_size,
            usable_size,
            pages,
            overlay: BTreeMap::new(),
        })
    }

    /// Parse a database and apply the committed frames of a WAL file.
    ///
    /// The WAL must belong to the database; a header whose page size differs
    /// is rejected.
    pub fn parse_with_wal(bytes: &'a [u8], wal: &[u8]) -> Result<Self, SqliteError> {
        let mut db = Sqlite::parse(bytes)?;
        db.apply_wal(wal)?;
        Ok(db)
    }

    /// Parse a database and restore the pre-images of a rollback journal.
    pub fn parse_with_journal(bytes: &'a [u8], journal: &[u8]) -> Result<Self, SqliteError> {
        let mut db = Sqlite::parse(bytes)?;
        db.apply_journal(journal)?;
        Ok(db)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Bytes of each page minus the reserved tail.
    pub fn usable_size(&self) -> usize {
        self.usable_size
    }

    /// Pages that can be read from the file.
    pub fn page_count(&self) -> u32 {
        self.pages
    }

    /// The text encoding recorded in the header, if it is a known one.
    pub fn encoding(&self) -> Option<TextEncoding> {
        match self.header.text_encoding {
            1 => Some(TextEncoding::Utf8),
            2 => Some(TextEncoding::Utf16Le),
            3 => Some(TextEncoding::Utf16Be),
            _ => None,
        }
    }

    fn text_encoding(&self) -> TextEncoding {
        self.encoding().unwrap_or(TextEncoding::Utf8)
    }

    /// Whether the header marks the database as running in WAL mode. The
    /// main file of a live WAL database may lack the newest transactions,
    /// which sit in the `-wal` file. Version 3 is WAL2, which uses two logs.
    pub fn wal(&self) -> bool {
        matches!(self.header.read_version, 2 | 3) || matches!(self.header.write_version, 2 | 3)
    }

    /// One raw page, 1-based: the page from the main file, or the copy an
    /// applied WAL or rollback journal put in its place.
    pub fn page(&self, page: u32) -> Result<&[u8], SqliteError> {
        if page == 0 || page > self.pages {
            return Err(SqliteError::InvalidPage(page));
        }
        if let Some(data) = self.overlay.get(&page) {
            return Ok(data.as_slice());
        }
        let offset = (page as usize - 1)
            .checked_mul(self.page_size)
            .ok_or(SqliteError::InvalidPage(page))?;
        let end = offset
            .checked_add(self.page_size)
            .ok_or(SqliteError::InvalidPage(page))?;
        let bytes: &[u8] = self.bytes;
        bytes.get(offset..end).ok_or(SqliteError::InvalidPage(page))
    }

    /// Re-read the header after pages were overlaid, since page 1 may have
    /// changed.
    fn refresh_header(&mut self) -> Result<(), SqliteError> {
        let header = Header::read(self.page(1)?)?;
        if header.page_size as usize != self.page_size {
            return Err(SqliteError::BadPageSize(
                u16::try_from(header.page_size).unwrap_or(0),
            ));
        }
        let usable = self
            .page_size
            .checked_sub(usize::from(header.reserved_bytes))
            .ok_or(SqliteError::BadReserved(header.reserved_bytes))?;
        if usable < MIN_USABLE_SIZE {
            return Err(SqliteError::BadReserved(header.reserved_bytes));
        }
        self.usable_size = usable;
        self.header = header;
        Ok(())
    }

    /// Parse the b-tree header, cell pointer array and freeblock chain of a
    /// page.
    pub fn btree_page(&self, page: u32) -> Result<BtreePage, SqliteError> {
        let data = self.page(page)?;
        let start = if page == 1 { HEADER_SIZE } else { 0 };
        let kind = data
            .get(start)
            .and_then(|&byte| PageKind::from_byte(byte))
            .ok_or(SqliteError::MalformedPage(page))?;
        let header_end = start + kind.header_size();
        if header_end > self.usable_size {
            return Err(SqliteError::MalformedPage(page));
        }
        let first_freeblock =
            usize::from(be16_at(data, start + 1).ok_or(SqliteError::MalformedPage(page))?);
        let cell_count =
            usize::from(be16_at(data, start + 3).ok_or(SqliteError::MalformedPage(page))?);
        let content_raw = be16_at(data, start + 5).ok_or(SqliteError::MalformedPage(page))?;
        let cell_content_start = if content_raw == 0 {
            MAX_PAGE_SIZE
        } else {
            usize::from(content_raw)
        };
        if cell_content_start > self.page_size {
            return Err(SqliteError::MalformedPage(page));
        }
        let fragmented_free_bytes = *data
            .get(start + 7)
            .ok_or(SqliteError::MalformedPage(page))?;
        let right_most = if kind.is_leaf() {
            None
        } else {
            Some(self.read_child(data, start + 8, page)?)
        };

        let pointer_array_end = header_end
            .checked_add(cell_count * 2)
            .ok_or(SqliteError::MalformedPage(page))?;
        if pointer_array_end > self.usable_size {
            return Err(SqliteError::MalformedPage(page));
        }
        let mut cell_offsets = Vec::with_capacity(cell_count);
        for index in 0..cell_count {
            let offset = usize::from(
                be16_at(data, header_end + index * 2).ok_or(SqliteError::MalformedPage(page))?,
            );
            if offset < pointer_array_end || offset >= self.usable_size {
                return Err(SqliteError::MalformedPage(page));
            }
            cell_offsets.push(offset);
        }
        let free_blocks = self.free_blocks(data, page, first_freeblock, pointer_array_end)?;
        Ok(BtreePage {
            page,
            kind,
            first_freeblock,
            cell_content_start,
            fragmented_free_bytes,
            right_most,
            cell_offsets,
            free_blocks,
        })
    }

    /// Follow a page's freeblock chain, checking bounds and cycles.
    fn free_blocks(
        &self,
        data: &[u8],
        page: u32,
        first: usize,
        minimum: usize,
    ) -> Result<Vec<FreeBlock>, SqliteError> {
        let mut blocks = Vec::new();
        let mut seen = BTreeSet::new();
        let mut offset = first;
        while offset != 0 {
            if offset < minimum || offset + 4 > self.usable_size {
                return Err(SqliteError::MalformedPage(page));
            }
            if !seen.insert(offset) || seen.len() > self.usable_size / 4 {
                return Err(SqliteError::MalformedPage(page));
            }
            let next = usize::from(be16_at(data, offset).ok_or(SqliteError::MalformedPage(page))?);
            let size =
                usize::from(be16_at(data, offset + 2).ok_or(SqliteError::MalformedPage(page))?);
            if size < 4 || offset + size > self.usable_size {
                return Err(SqliteError::MalformedPage(page));
            }
            blocks.push(FreeBlock { offset, size });
            offset = next;
        }
        Ok(blocks)
    }

    /// Read and validate a 4-byte child page pointer.
    fn read_child(&self, data: &[u8], offset: usize, page: u32) -> Result<u32, SqliteError> {
        let child = be32_at(data, offset).ok_or(SqliteError::MalformedPage(page))?;
        if child == 0 || child > self.pages {
            return Err(SqliteError::InvalidPage(child));
        }
        Ok(child)
    }

    /// List the schema objects in `sqlite_schema`.
    ///
    /// A malformed schema yields an empty list; [`Sqlite::try_tables`] reports
    /// the error instead.
    pub fn tables(&self) -> Vec<Table> {
        self.try_tables().unwrap_or_default()
    }

    /// List the schema objects in `sqlite_schema`, reporting errors.
    pub fn try_tables(&self) -> Result<Vec<Table>, SqliteError> {
        let mut tables = Vec::new();
        for record in self.collect_records(1, MAX_SCHEMA_ROWS)? {
            let mut fields = record.into_iter();
            let Some(Value::Text(kind)) = fields.next() else {
                continue;
            };
            let Some(Value::Text(name)) = fields.next() else {
                continue;
            };
            let Some(Value::Text(tbl_name)) = fields.next() else {
                continue;
            };
            let root_page = match fields.next() {
                Some(Value::Integer(root)) => u32::try_from(root).unwrap_or(0),
                _ => 0,
            };
            let sql = match fields.next() {
                Some(Value::Text(sql)) => Some(sql),
                _ => None,
            };
            tables.push(Table {
                name,
                tbl_name,
                root_page,
                sql,
                kind: TableKind::from_name(&kind),
            });
        }
        Ok(tables)
    }

    /// The decoded rows of a table or index, in b-tree order, at most `limit`
    /// of them (further capped at a million rows).
    ///
    /// `INTEGER PRIMARY KEY` columns are stored as NULL in the record; their
    /// value lives in the rowid key, which this method does not return.
    pub fn rows(&self, table: &Table, limit: usize) -> Result<Vec<Vec<Value>>, SqliteError> {
        if table.root_page == 0 {
            return Ok(Vec::new());
        }
        self.collect_records(table.root_page, limit.min(MAX_ROWS))
    }

    /// Walk the b-tree rooted at `root` and decode up to `limit` records.
    fn collect_records(&self, root: u32, limit: usize) -> Result<Vec<Vec<Value>>, SqliteError> {
        /// A pending step of the in-order walk. Cell steps carry the page and
        /// offset of a cell whose record still has to be decoded.
        enum Work {
            Page(u32),
            Cell {
                page: u32,
                offset: usize,
                kind: PageKind,
            },
        }

        let mut rows = Vec::new();
        let mut stack = vec![Work::Page(root)];
        let mut seen = BTreeSet::new();
        while let Some(work) = stack.pop() {
            if rows.len() >= limit {
                break;
            }
            match work {
                Work::Page(page) => {
                    if !seen.insert(page) {
                        return Err(SqliteError::MalformedPage(page));
                    }
                    let tree = self.btree_page(page)?;
                    let data = self.page(page)?;
                    match tree.kind {
                        PageKind::LeafTable | PageKind::LeafIndex => {
                            for &offset in tree.cell_offsets.iter().rev() {
                                stack.push(Work::Cell {
                                    page,
                                    offset,
                                    kind: tree.kind,
                                });
                            }
                        }
                        PageKind::InteriorTable => {
                            let mut children = Vec::with_capacity(tree.cell_offsets.len() + 1);
                            for &offset in &tree.cell_offsets {
                                children.push(self.read_child(data, offset, page)?);
                            }
                            if let Some(right) = tree.right_most {
                                children.push(right);
                            }
                            for child in children.into_iter().rev() {
                                stack.push(Work::Page(child));
                            }
                        }
                        PageKind::InteriorIndex => {
                            // In order a key sits between its two children, so
                            // the cell itself is a record to decode as well.
                            let mut items = Vec::with_capacity(tree.cell_offsets.len() * 2 + 1);
                            for &offset in &tree.cell_offsets {
                                let cell = self.read_cell(page, data, tree.kind, offset)?;
                                let child = cell.child.ok_or(SqliteError::MalformedPage(page))?;
                                items.push(Work::Page(child));
                                items.push(Work::Cell {
                                    page,
                                    offset,
                                    kind: tree.kind,
                                });
                            }
                            if let Some(right) = tree.right_most {
                                items.push(Work::Page(right));
                            }
                            for item in items.into_iter().rev() {
                                stack.push(item);
                            }
                        }
                    }
                    if stack.len() > MAX_WORK_ITEMS {
                        return Err(SqliteError::LimitExceeded("b-tree work stack"));
                    }
                }
                Work::Cell { page, offset, kind } => {
                    let data = self.page(page)?;
                    let cell = self.read_cell(page, data, kind, offset)?;
                    let payload = self.read_payload(&cell)?;
                    rows.push(self.read_record(&payload)?);
                }
            }
        }
        Ok(rows)
    }

    /// Walk the table b-tree rooted at `root` and decode up to `limit`
    /// records together with their rowid keys.
    ///
    /// An `INTEGER PRIMARY KEY` column is stored as NULL in the record; its
    /// value is the rowid returned here. Index b-trees hold no rowid and are
    /// skipped.
    fn collect_table_records(
        &self,
        root: u32,
        limit: usize,
    ) -> Result<Vec<(i64, Vec<Value>)>, SqliteError> {
        enum Work {
            Page(u32),
            Cell { page: u32, offset: usize },
        }

        let mut rows = Vec::new();
        let mut stack = vec![Work::Page(root)];
        let mut seen = BTreeSet::new();
        while let Some(work) = stack.pop() {
            if rows.len() >= limit {
                break;
            }
            match work {
                Work::Page(page) => {
                    if !seen.insert(page) {
                        return Err(SqliteError::MalformedPage(page));
                    }
                    let tree = self.btree_page(page)?;
                    let data = self.page(page)?;
                    match tree.kind {
                        PageKind::LeafTable => {
                            for &offset in tree.cell_offsets.iter().rev() {
                                stack.push(Work::Cell { page, offset });
                            }
                        }
                        PageKind::InteriorTable => {
                            let mut children = Vec::with_capacity(tree.cell_offsets.len() + 1);
                            for &offset in &tree.cell_offsets {
                                children.push(self.read_child(data, offset, page)?);
                            }
                            if let Some(right) = tree.right_most {
                                children.push(right);
                            }
                            for child in children.into_iter().rev() {
                                stack.push(Work::Page(child));
                            }
                        }
                        PageKind::LeafIndex | PageKind::InteriorIndex => {}
                    }
                    if stack.len() > MAX_WORK_ITEMS {
                        return Err(SqliteError::LimitExceeded("b-tree work stack"));
                    }
                }
                Work::Cell { page, offset } => {
                    let data = self.page(page)?;
                    let used = read_varint(data, offset)
                        .map(|(_, used)| used)
                        .ok_or(SqliteError::MalformedPage(page))?;
                    let (rowid, _) =
                        read_varint(data, offset + used).ok_or(SqliteError::MalformedPage(page))?;
                    let cell = self.read_cell(page, data, PageKind::LeafTable, offset)?;
                    let payload = self.read_payload(&cell)?;
                    rows.push((rowid as i64, self.read_record(&payload)?));
                }
            }
        }
        Ok(rows)
    }

    /// Parse one cell. Only payload-bearing kinds are accepted; interior table
    /// cells are handled by the walker, which only needs their child pointer.
    fn read_cell<'b>(
        &self,
        page: u32,
        data: &'b [u8],
        kind: PageKind,
        offset: usize,
    ) -> Result<Cell<'b>, SqliteError> {
        self.read_cell_checked(page, data, kind, offset, true)
    }

    /// Parse one cell, optionally without validating the child page number so
    /// that deleting records can still be decoded.
    fn read_cell_checked<'b>(
        &self,
        page: u32,
        data: &'b [u8],
        kind: PageKind,
        offset: usize,
        check_child: bool,
    ) -> Result<Cell<'b>, SqliteError> {
        let malformed = || SqliteError::MalformedPage(page);
        let mut pos = offset;
        let mut child = None;
        if kind == PageKind::InteriorIndex {
            child = if check_child {
                Some(self.read_child(data, pos, page)?)
            } else {
                be32_at(data, pos)
            };
            pos += 4;
        }
        let (payload, used) = read_varint(data, pos).ok_or_else(malformed)?;
        pos += used;
        if kind == PageKind::LeafTable {
            let (_, used) = read_varint(data, pos).ok_or_else(malformed)?;
            pos += used;
        }
        let payload_size =
            usize::try_from(payload).map_err(|_| SqliteError::PayloadTooLarge(usize::MAX))?;
        let database_size = (self.pages as usize).saturating_mul(self.page_size);
        if payload_size > MAX_PAYLOAD || payload_size > database_size {
            return Err(SqliteError::PayloadTooLarge(payload_size));
        }
        let local_size = self.local_payload_size(payload_size, kind);
        let local_end = pos.checked_add(local_size).ok_or_else(malformed)?;
        let local_payload = data.get(pos..local_end).ok_or_else(malformed)?;
        let overflow = if local_size < payload_size {
            let next = be32_at(data, local_end).ok_or_else(malformed)?;
            if next == 0 {
                return Err(malformed());
            }
            Some(next)
        } else {
            None
        };
        Ok(Cell {
            child,
            payload_size,
            local_payload,
            overflow,
        })
    }

    /// How many payload bytes are stored in the cell itself.
    fn local_payload_size(&self, payload_size: usize, kind: PageKind) -> usize {
        let usable = self.usable_size;
        match kind {
            PageKind::LeafTable => {
                let max_local = usable - 35;
                if payload_size <= max_local {
                    return payload_size;
                }
                let min_local = (usable - 12) * 32 / 255 - 23;
                let candidate = min_local + (payload_size - min_local) % (usable - 4);
                if candidate <= max_local {
                    candidate
                } else {
                    min_local
                }
            }
            PageKind::LeafIndex | PageKind::InteriorIndex => {
                let max_local = (usable - 12) * 64 / 255 - 23;
                if payload_size <= max_local {
                    return payload_size;
                }
                let min_local = (usable - 12) * 32 / 255 - 23;
                let candidate = min_local + (payload_size - min_local) % (usable - 4);
                if candidate <= max_local {
                    candidate
                } else {
                    min_local
                }
            }
            PageKind::InteriorTable => 0,
        }
    }

    /// Assemble a cell payload, following its overflow chain.
    fn read_payload(&self, cell: &Cell<'a>) -> Result<Vec<u8>, SqliteError> {
        self.read_payload_tracked(cell, &mut BTreeSet::new())
    }

    /// Assemble a cell payload, following its overflow chain and recording
    /// every overflow page read in `touched`.
    fn read_payload_tracked(
        &self,
        cell: &Cell<'a>,
        touched: &mut BTreeSet<u32>,
    ) -> Result<Vec<u8>, SqliteError> {
        let size = cell.payload_size;
        let mut payload = Vec::with_capacity(size);
        payload.extend_from_slice(cell.local_payload);
        if payload.len() > size {
            return Err(SqliteError::MalformedRecord);
        }
        let mut next = cell.overflow;
        let mut seen = BTreeSet::new();
        while payload.len() < size {
            let page = next.ok_or(SqliteError::MalformedRecord)?;
            if !seen.insert(page) || seen.len() > self.pages as usize {
                return Err(SqliteError::OverflowLoop(page));
            }
            let data = self.page(page)?;
            touched.insert(page);
            next = match be32_at(data, 0) {
                Some(0) => None,
                Some(following) => Some(following),
                None => return Err(SqliteError::MalformedPage(page)),
            };
            let chunk = (size - payload.len()).min(self.usable_size - 4);
            let bytes = data
                .get(4..4 + chunk)
                .ok_or(SqliteError::MalformedPage(page))?;
            payload.extend_from_slice(bytes);
        }
        Ok(payload)
    }

    /// Decode a record: a header of serial types followed by their values.
    fn read_record(&self, payload: &[u8]) -> Result<Vec<Value>, SqliteError> {
        let (header_size, used) = read_varint(payload, 0).ok_or(SqliteError::MalformedRecord)?;
        let header_size = usize::try_from(header_size).map_err(|_| SqliteError::MalformedRecord)?;
        if header_size < used || header_size > payload.len() {
            return Err(SqliteError::MalformedRecord);
        }
        let mut serial_types = Vec::new();
        let mut pos = used;
        while pos < header_size {
            let (serial, len) = read_varint(payload, pos).ok_or(SqliteError::MalformedRecord)?;
            pos += len;
            serial_types.push(serial);
        }
        if pos != header_size {
            return Err(SqliteError::MalformedRecord);
        }
        let mut body = header_size;
        let mut values = Vec::with_capacity(serial_types.len());
        for serial in serial_types {
            let (value, len) = self.read_value(payload, body, serial)?;
            body += len;
            values.push(value);
        }
        Ok(values)
    }

    /// Decode one serial type at `offset`, returning the value and its length.
    fn read_value(
        &self,
        payload: &[u8],
        offset: usize,
        serial: u64,
    ) -> Result<(Value, usize), SqliteError> {
        let take = |len: usize| -> Result<&[u8], SqliteError> {
            let end = offset
                .checked_add(len)
                .ok_or(SqliteError::MalformedRecord)?;
            payload.get(offset..end).ok_or(SqliteError::MalformedRecord)
        };
        match serial {
            0 => Ok((Value::Null, 0)),
            1..=6 => {
                let len = [1, 2, 3, 4, 6, 8][(serial - 1) as usize];
                Ok((Value::Integer(be_signed_int(take(len)?)), len))
            }
            7 => {
                let bits = take(8)?
                    .iter()
                    .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
                Ok((Value::Real(f64::from_bits(bits)), 8))
            }
            8 => Ok((Value::Integer(0), 0)),
            9 => Ok((Value::Integer(1), 0)),
            10 | 11 => Err(SqliteError::MalformedRecord),
            n if n % 2 == 0 => {
                let len =
                    usize::try_from((n - 12) / 2).map_err(|_| SqliteError::MalformedRecord)?;
                Ok((Value::Blob(take(len)?.to_vec()), len))
            }
            n => {
                let len =
                    usize::try_from((n - 13) / 2).map_err(|_| SqliteError::MalformedRecord)?;
                let text = take(len)?;
                Ok((Value::Text(self.text_encoding().decode(text)), len))
            }
        }
    }

    /// List every page on the freelist, trunk pages included.
    pub fn freelist(&self) -> Result<Vec<u32>, SqliteError> {
        let mut pages = Vec::new();
        let mut trunk = self.header.freelist_trunk;
        let mut seen = BTreeSet::new();
        while trunk != 0 {
            if trunk > self.pages {
                return Err(SqliteError::InvalidPage(trunk));
            }
            if !seen.insert(trunk) || seen.len() > self.pages as usize {
                return Err(SqliteError::OverflowLoop(trunk));
            }
            let data = self.page(trunk)?;
            let next = be32_at(data, 0).ok_or(SqliteError::MalformedPage(trunk))?;
            let leaves = be32_at(data, 4).ok_or(SqliteError::MalformedPage(trunk))?;
            let capacity = (self.usable_size - 8) / 4;
            if leaves as usize > capacity {
                return Err(SqliteError::MalformedPage(trunk));
            }
            pages.push(trunk);
            for index in 0..leaves as usize {
                let leaf = be32_at(data, 8 + index * 4).ok_or(SqliteError::MalformedPage(trunk))?;
                if leaf == 0 || leaf > self.pages {
                    return Err(SqliteError::InvalidPage(leaf));
                }
                if !seen.insert(leaf) {
                    return Err(SqliteError::OverflowLoop(leaf));
                }
                pages.push(leaf);
            }
            trunk = next;
        }
        Ok(pages)
    }

    /// Names of the tables recorded in `sqlite_schema`.
    pub fn table_names(&self) -> Vec<String> {
        self.schema_names(TableKind::Table)
    }

    /// Names of the indexes recorded in `sqlite_schema`.
    pub fn index_names(&self) -> Vec<String> {
        self.schema_names(TableKind::Index)
    }

    fn schema_names(&self, kind: TableKind) -> Vec<String> {
        self.tables()
            .into_iter()
            .filter(|table| table.kind == kind)
            .map(|table| table.name)
            .collect()
    }

    /// Decode one record payload: a varint header size, the serial types of
    /// the header, then the values.
    pub fn decode_record(&self, payload: &[u8]) -> Result<Vec<Value>, SqliteError> {
        self.read_record(payload)
    }

    /// Apply the committed frames of a WAL file on top of this database.
    ///
    /// Frames are collected transaction by transaction and applied when a
    /// commit frame (one carrying a database size) is read. Frames after the
    /// last commit, frames with a wrong salt or checksum, and a truncated tail
    /// are skipped and counted in the summary. An invalid WAL header is an
    /// error and leaves the database unchanged.
    pub fn apply_wal(&mut self, wal: &[u8]) -> Result<WalSummary, SqliteError> {
        let Some(log) = WalLog::read(wal, Some(self.page_size))? else {
            return Ok(WalSummary::default());
        };
        self.apply_wal_log(&log)
    }

    /// Apply a WAL2 pair, `<db>-wal` and `<db>-wal2`, in log order.
    ///
    /// WAL2 alternates writers between two WAL files so one can be
    /// checkpointed while the other grows. The file with the older checkpoint
    /// counter is applied first; the newer file is only applied when its salt
    /// continues the checksum of the older file's last committed frame,
    /// mirroring SQLite's recovery decision. Frames after the last commit and
    /// frames of a discarded WAL are counted, never applied.
    pub fn apply_wal2(&mut self, wal: &[u8], wal2: &[u8]) -> Result<Wal2Summary, SqliteError> {
        let (older, newer, discarded) = self.parse_wal2(wal, wal2)?;
        let mut summary = Wal2Summary {
            discarded,
            ..Wal2Summary::default()
        };
        if let Some(log) = &older {
            summary.older = Some(self.apply_wal_log(log)?);
        }
        if let Some(log) = &newer {
            summary.newer = Some(self.apply_wal_log(log)?);
        }
        summary.database_size = summary
            .newer
            .or(summary.older)
            .map_or(0, |log| log.database_size);
        summary.pages = self.overlay.len();
        Ok(summary)
    }

    /// Parse two WAL files and decide which apply, in which order.
    fn parse_wal2<'b>(
        &self,
        wal: &'b [u8],
        wal2: &'b [u8],
    ) -> Result<(Option<WalLog<'b>>, Option<WalLog<'b>>, usize), SqliteError> {
        parse_wal2_logs(wal, wal2, Some(self.page_size))
    }

    /// Apply one parsed WAL: every frame up to the last commit, keeping the
    /// newest copy of each page and the final committed database size.
    fn apply_wal_log(&mut self, log: &WalLog<'_>) -> Result<WalSummary, SqliteError> {
        let mut summary = WalSummary {
            frames: log.frames_seen,
            transactions: log.transactions,
            pages: self.overlay.len(),
            database_size: log.database_size,
            skipped: log.skipped,
        };
        if log.transactions == 0 {
            return Ok(summary);
        }
        for &(page, data) in &log.frames {
            self.overlay.insert(page, data.to_vec());
        }
        self.pages = log.database_size;
        self.overlay.retain(|&page, _| page <= self.pages);
        self.refresh_header()?;
        summary.pages = self.overlay.len();
        Ok(summary)
    }

    /// Restore the pre-images in a rollback journal over this database.
    ///
    /// The journal is read segment by segment; within a segment every record
    /// checksum is verified against the segment nonce, and the first invalid
    /// record ends the segment. Applied pages give the database the content
    /// it had before the interrupted transaction. A journal whose first header
    /// does not carry the magic is not hot and is ignored; a header with the
    /// magic but impossible fields is an error.
    pub fn apply_journal(&mut self, journal: &[u8]) -> Result<JournalSummary, SqliteError> {
        let mut summary = JournalSummary::default();
        if journal.is_empty() {
            return Ok(summary);
        }
        if journal.len() < JOURNAL_HEADER_FIELDS {
            return Err(SqliteError::TooShort);
        }
        let mut header_offset = 0usize;
        let mut seen_header = false;
        while let Some(fields) = header_offset
            .checked_add(JOURNAL_HEADER_FIELDS)
            .and_then(|end| journal.get(header_offset..end))
        {
            if fields.get(..8) != Some(JOURNAL_MAGIC.as_slice()) {
                if seen_header {
                    break;
                }
                // A zeroed header marks a journal that is not hot, which is
                // the normal state after a clean commit.
                return Ok(summary);
            }
            seen_header = true;
            let records = be32_at(fields, 8).ok_or(SqliteError::TooShort)?;
            let nonce = be32_at(fields, 12).ok_or(SqliteError::TooShort)?;
            let database_size = be32_at(fields, 16).ok_or(SqliteError::TooShort)?;
            let sector = be32_at(fields, 20).ok_or(SqliteError::TooShort)?;
            let page_size = be32_at(fields, 24).ok_or(SqliteError::TooShort)?;
            if page_size as usize != self.page_size
                || !(MIN_SECTOR_SIZE..=MAX_SECTOR_SIZE).contains(&sector)
                || !sector.is_power_of_two()
            {
                return Err(SqliteError::BadJournal);
            }
            if database_size as usize > MAX_OVERLAY_PAGES {
                return Err(SqliteError::LimitExceeded("journal database size"));
            }
            summary.database_size = database_size;
            let sector = sector as usize;
            let record_limit = if records == u32::MAX {
                MAX_JOURNAL_RECORDS
            } else {
                (records as usize).min(MAX_JOURNAL_RECORDS)
            };
            let mut offset = header_offset
                .checked_add(sector)
                .ok_or(SqliteError::BadJournal)?;
            let mut applied = 0usize;
            while applied < record_limit {
                if summary.records >= MAX_JOURNAL_RECORDS {
                    return Err(SqliteError::LimitExceeded("journal records"));
                }
                let Some(page) = be32_at(journal, offset) else {
                    break;
                };
                if page == 0 {
                    break;
                }
                let data_end = offset
                    .checked_add(4 + self.page_size)
                    .ok_or(SqliteError::BadJournal)?;
                let Some(data) = journal.get(offset + 4..data_end) else {
                    summary.skipped += 1;
                    break;
                };
                let Some(checksum) = be32_at(journal, data_end) else {
                    summary.skipped += 1;
                    break;
                };
                let page_limit = if database_size == 0 {
                    MAX_OVERLAY_PAGES as u32
                } else {
                    database_size
                };
                if page > page_limit || checksum != journal_checksum(data, nonce) {
                    summary.skipped += 1;
                    break;
                }
                self.overlay.insert(page, data.to_vec());
                summary.records += 1;
                applied += 1;
                offset = data_end.checked_add(4).ok_or(SqliteError::BadJournal)?;
            }
            // A following segment starts on the next sector boundary.
            let next = offset
                .checked_add(sector - 1)
                .map(|offset| offset / sector * sector)
                .ok_or(SqliteError::BadJournal)?;
            if next <= header_offset {
                break;
            }
            header_offset = next;
        }
        if summary.records > 0 {
            if summary.database_size > 0 {
                self.pages = summary.database_size;
                self.overlay.retain(|&page, _| page <= self.pages);
            }
            self.refresh_header()?;
            summary.pages = self.overlay.len();
        }
        Ok(summary)
    }

    /// Rows still readable on the pages of the freelist, at most `limit`.
    pub fn freelist_rows(&self, limit: usize) -> Result<Vec<RecoveredRow>, SqliteError> {
        self.recover(limit.min(MAX_ROWS), RecoveryMode::Freelist)
    }

    /// Rows still readable in the free space of allocated pages, at most
    /// `limit`.
    pub fn deleted_rows(&self, limit: usize) -> Result<Vec<RecoveredRow>, SqliteError> {
        self.recover(limit.min(MAX_ROWS), RecoveryMode::Deleted)
    }

    /// Both recovery sources, freelist pages first, at most `limit` rows.
    pub fn recover_rows(&self, limit: usize) -> Result<Vec<RecoveredRow>, SqliteError> {
        self.recover(limit.min(MAX_ROWS), RecoveryMode::Both)
    }

    /// Scan the requested free space for record-shaped cells.
    fn recover(&self, limit: usize, mode: RecoveryMode) -> Result<Vec<RecoveredRow>, SqliteError> {
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        let mut budget = RecoveryBudget::default();
        if matches!(mode, RecoveryMode::Freelist | RecoveryMode::Both) {
            for page in self.freelist()? {
                if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                    break;
                }
                self.recover_free_page(page, limit, &mut rows, &mut seen, &mut budget);
            }
        }
        if matches!(mode, RecoveryMode::Deleted | RecoveryMode::Both) {
            for page in 1..=self.pages.min(MAX_RECOVERY_PAGES) {
                if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                    break;
                }
                self.recover_page_slack(page, limit, &mut rows, &mut seen, &mut budget);
            }
        }
        Ok(rows)
    }

    /// Recover the records of one freelist page.
    ///
    /// A page freed as a leaf still has its b-tree header and is read through
    /// its cell pointers. A trunk page has its first eight bytes overwritten by
    /// the trunk fields, so every 16-bit pointer-sized value in the page is
    /// tried as a cell offset instead.
    fn recover_free_page(
        &self,
        page: u32,
        limit: usize,
        rows: &mut Vec<RecoveredRow>,
        seen: &mut BTreeSet<(u32, usize)>,
        budget: &mut RecoveryBudget,
    ) {
        let Ok(data) = self.page(page) else {
            return;
        };
        let tree = self.btree_page(page).ok();
        let mut offsets: Vec<(usize, Option<PageKind>)> = Vec::new();
        if let Some(tree) = tree.as_ref().filter(|tree| {
            matches!(
                tree.kind,
                PageKind::LeafTable | PageKind::LeafIndex | PageKind::InteriorIndex
            )
        }) {
            offsets.extend(
                tree.cell_offsets
                    .iter()
                    .map(|&offset| (offset, Some(tree.kind))),
            );
        }
        if tree.is_none() {
            let mut index = 0usize;
            while let Some(pointer) = be16_at(data, 8 + index * 2) {
                if budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                    break;
                }
                let pointer = usize::from(pointer);
                if pointer >= 8 && pointer < self.usable_size {
                    offsets.push((pointer, None));
                }
                index += 1;
            }
        }
        for (offset, kind) in offsets {
            if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                break;
            }
            if seen.contains(&(page, offset)) {
                continue;
            }
            if let Some(values) = self.recover_cell(page, offset, kind, budget) {
                seen.insert((page, offset));
                rows.push(RecoveredRow {
                    page,
                    source: RecoverySource::FreePage,
                    offset,
                    values,
                });
            }
        }
    }

    /// Recover records left in the freeblocks and unallocated space of one
    /// allocated page.
    fn recover_page_slack(
        &self,
        page: u32,
        limit: usize,
        rows: &mut Vec<RecoveredRow>,
        seen: &mut BTreeSet<(u32, usize)>,
        budget: &mut RecoveryBudget,
    ) {
        let Ok(tree) = self.btree_page(page) else {
            return;
        };
        let Ok(data) = self.page(page) else {
            return;
        };
        for block in &tree.free_blocks {
            let start = (block.offset + 4).min(self.usable_size);
            let end = block
                .offset
                .saturating_add(block.size)
                .min(self.usable_size);
            self.scan_region(
                page,
                data,
                start,
                end,
                RecoverySource::FreeBlock,
                limit,
                rows,
                seen,
                budget,
            );
        }
        let header_start = if page == 1 { HEADER_SIZE } else { 0 };
        let pointer_end = header_start
            .saturating_add(tree.kind.header_size())
            .saturating_add(tree.cell_offsets.len() * 2);
        let content_start = tree.cell_content_start.min(self.usable_size);
        if pointer_end < content_start {
            self.scan_region(
                page,
                data,
                pointer_end,
                content_start,
                RecoverySource::Unallocated,
                limit,
                rows,
                seen,
                budget,
            );
        }
    }

    /// Try every offset of a free region as the start of a cell.
    #[allow(clippy::too_many_arguments)]
    fn scan_region(
        &self,
        page: u32,
        data: &[u8],
        start: usize,
        end: usize,
        source: RecoverySource,
        limit: usize,
        rows: &mut Vec<RecoveredRow>,
        seen: &mut BTreeSet<(u32, usize)>,
        budget: &mut RecoveryBudget,
    ) {
        let end = end.min(data.len());
        for offset in start..end {
            if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                return;
            }
            if seen.contains(&(page, offset)) {
                continue;
            }
            if let Some(values) = self.recover_cell(page, offset, None, budget) {
                seen.insert((page, offset));
                rows.push(RecoveredRow {
                    page,
                    source,
                    offset,
                    values,
                });
            }
        }
    }

    /// Try to decode a cell at `offset` as one of the payload-bearing kinds.
    fn recover_cell(
        &self,
        page: u32,
        offset: usize,
        kind: Option<PageKind>,
        budget: &mut RecoveryBudget,
    ) -> Option<Vec<Value>> {
        let data = self.page(page).ok()?;
        match kind {
            Some(kind) => self.try_cell(page, data, offset, kind, budget),
            None => {
                for kind in [
                    PageKind::LeafTable,
                    PageKind::LeafIndex,
                    PageKind::InteriorIndex,
                ] {
                    if let Some(values) = self.try_cell(page, data, offset, kind, budget) {
                        return Some(values);
                    }
                }
                None
            }
        }
    }

    /// Decode one candidate cell, charging the recovery budget.
    fn try_cell(
        &self,
        page: u32,
        data: &[u8],
        offset: usize,
        kind: PageKind,
        budget: &mut RecoveryBudget,
    ) -> Option<Vec<Value>> {
        if !budget.attempt() {
            return None;
        }
        // The child pointer of a deleted interior cell may be stale; only the
        // payload is recovered.
        let cell = self
            .read_cell_checked(page, data, kind, offset, false)
            .ok()?;
        if !budget.charge(cell.payload_size) {
            return None;
        }
        let payload = self.read_payload(&cell).ok()?;
        let values = self.read_record(&payload).ok()?;
        if values.is_empty() {
            return None;
        }
        Some(values)
    }
}

// --- WAL2 ---------------------------------------------------------------

/// One WAL file parsed up to its last committed frame.
struct WalLog<'b> {
    /// Committed frames, in file order.
    frames: Vec<(u32, &'b [u8])>,
    /// Valid frames seen, committed or not.
    frames_seen: usize,
    transactions: usize,
    database_size: u32,
    /// The header checkpoint counter; WAL2 alternates it between the files.
    checkpoint: u32,
    salt: (u32, u32),
    /// Checksum after the last commit, or the header checksum when nothing
    /// was committed.
    checksum: (u32, u32),
    skipped: usize,
}

impl<'b> WalLog<'b> {
    /// Parse a WAL file. An empty file is `None`; a file with an unusable
    /// header is an error.
    fn read(wal: &'b [u8], expected_page_size: Option<usize>) -> Result<Option<Self>, SqliteError> {
        if wal.is_empty() {
            return Ok(None);
        }
        if wal.len() < WAL_HEADER_SIZE {
            return Err(SqliteError::TooShort);
        }
        let magic = be32_at(wal, 0).ok_or(SqliteError::TooShort)?;
        let big_endian = match magic {
            WAL_MAGIC_BE => true,
            WAL_MAGIC_LE => false,
            _ => return Err(SqliteError::BadWal),
        };
        if !matches!(
            be32_at(wal, 4),
            Some(WAL_FORMAT_VERSION | WAL2_FORMAT_VERSION)
        ) {
            return Err(SqliteError::BadWal);
        }
        let page_size = be32_at(wal, 8).ok_or(SqliteError::TooShort)? as usize;
        if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(SqliteError::BadWal);
        }
        if expected_page_size.is_some_and(|expected| expected != page_size) {
            return Err(SqliteError::BadWal);
        }
        let checkpoint = be32_at(wal, 12).ok_or(SqliteError::TooShort)?;
        let salt = (
            be32_at(wal, 16).ok_or(SqliteError::TooShort)?,
            be32_at(wal, 20).ok_or(SqliteError::TooShort)?,
        );
        let (mut checksum1, mut checksum2) =
            wal_checksum(big_endian, 0, 0, &wal[..24]).ok_or(SqliteError::BadWal)?;
        if (checksum1, checksum2)
            != (
                be32_at(wal, 24).ok_or(SqliteError::TooShort)?,
                be32_at(wal, 28).ok_or(SqliteError::TooShort)?,
            )
        {
            return Err(SqliteError::BadWal);
        }
        let mut log = WalLog {
            frames: Vec::new(),
            frames_seen: 0,
            transactions: 0,
            database_size: 0,
            checkpoint,
            salt,
            checksum: (checksum1, checksum2),
            skipped: 0,
        };

        let frame_size = WAL_FRAME_HEADER_SIZE + page_size;
        let mut offset = WAL_HEADER_SIZE;
        let mut pending: Vec<(u32, &'b [u8])> = Vec::new();
        while let Some(end) = offset.checked_add(frame_size) {
            if end > wal.len() {
                break;
            }
            if log.frames_seen >= MAX_WAL_FRAMES {
                return Err(SqliteError::LimitExceeded("WAL frames"));
            }
            let header = &wal[offset..offset + WAL_FRAME_HEADER_SIZE];
            let data = &wal[offset + WAL_FRAME_HEADER_SIZE..end];
            let malformed = || SqliteError::MalformedRecord;
            let page = be32_at(header, 0).ok_or_else(malformed)?;
            let database_size = be32_at(header, 4).ok_or_else(malformed)?;
            let frame_salt = (
                be32_at(header, 8).ok_or_else(malformed)?,
                be32_at(header, 12).ok_or_else(malformed)?,
            );
            let frame_checksum = (
                be32_at(header, 16).ok_or_else(malformed)?,
                be32_at(header, 20).ok_or_else(malformed)?,
            );
            if frame_salt != salt {
                log.skipped += 1;
                break;
            }
            let (next1, next2) = wal_checksum(big_endian, checksum1, checksum2, &header[..8])
                .ok_or(SqliteError::BadWal)?;
            let (next1, next2) =
                wal_checksum(big_endian, next1, next2, data).ok_or(SqliteError::BadWal)?;
            if (next1, next2) != frame_checksum {
                log.skipped += 1;
                break;
            }
            checksum1 = next1;
            checksum2 = next2;
            log.frames_seen += 1;
            pending.push((page, data));
            offset = end;

            if database_size == 0 {
                continue;
            }
            // A commit frame: keep the transaction if every page is in range
            // of the size it commits.
            let in_range = pending
                .iter()
                .all(|&(page, _)| page != 0 && page <= database_size);
            if database_size as usize > MAX_OVERLAY_PAGES || !in_range {
                log.skipped += pending.len();
                pending.clear();
                break;
            }
            log.frames.append(&mut pending);
            log.transactions += 1;
            log.database_size = database_size;
            log.checksum = (checksum1, checksum2);
        }
        // Frames after the last commit and a truncated tail are not applied.
        log.skipped += pending.len();
        let remaining = wal.len().saturating_sub(offset);
        if remaining > 0 && remaining < frame_size {
            log.skipped += 1;
        }
        Ok(Some(log))
    }

    fn info(&self) -> WalLogInfo {
        WalLogInfo {
            frames: self.frames_seen,
            transactions: self.transactions,
            database_size: self.database_size,
            checkpoint: self.checkpoint,
            salt: self.salt,
            checksum: self.checksum,
            skipped: self.skipped,
        }
    }
}

/// Order two parsed WAL files the way SQLite's WAL2 recovery does: the older
/// WAL is used, and the newer one only when it directly follows it.
fn wal2_order<'b>(
    first: Option<WalLog<'b>>,
    second: Option<WalLog<'b>>,
) -> (Option<WalLog<'b>>, Option<WalLog<'b>>, usize) {
    let (a, b) = match (first, second) {
        (Some(a), Some(b)) => (a, b),
        (only, None) => return (only, None, 0),
        (None, Some(b)) => return (Some(b), None, 0),
    };
    let n1 = a.checkpoint;
    let n2 = b.checkpoint;
    let mask = WAL2_CHECKPOINT_MASK;
    if n2 <= mask && n2 == n1.wrapping_add(1) {
        // *-wal2 follows *-wal.
        if !b.frames.is_empty() && b.salt == a.checksum {
            (Some(a), Some(b), 0)
        } else {
            (Some(a), None, b.frames_seen)
        }
    } else if (n2 == mask && n1 == 0) || (n2 < mask && n2 == n1.wrapping_sub(1)) {
        // *-wal follows *-wal2.
        if !a.frames.is_empty() && a.salt == b.checksum {
            (Some(b), Some(a), 0)
        } else {
            (Some(b), None, a.frames_seen)
        }
    } else if n1 <= n2 {
        (Some(a), None, b.frames_seen)
    } else {
        (Some(b), None, a.frames_seen)
    }
}

/// Parse two WAL files and decide which apply, in which order.
fn parse_wal2_logs<'b>(
    wal: &'b [u8],
    wal2: &'b [u8],
    expected_page_size: Option<usize>,
) -> Result<(Option<WalLog<'b>>, Option<WalLog<'b>>, usize), SqliteError> {
    let first = WalLog::read(wal, expected_page_size);
    let second = WalLog::read(wal2, expected_page_size);
    let first = match first {
        Ok(log) => log,
        Err(error) => {
            if second.as_ref().is_ok_and(|log| log.is_some()) {
                None
            } else {
                return Err(error);
            }
        }
    };
    let second = match second {
        Ok(log) => log,
        Err(error) => {
            if first.is_some() {
                None
            } else {
                return Err(error);
            }
        }
    };
    Ok(wal2_order(first, second))
}

/// Select the WAL files of a WAL2 pair that apply, and their order, without
/// a database. The newer WAL is only kept when its salt continues the
/// checksum of the older one's last committed frame.
pub fn wal2_selection(wal: &[u8], wal2: &[u8]) -> Result<Wal2Selection, SqliteError> {
    let (older, newer, discarded) = parse_wal2_logs(wal, wal2, None)?;
    Ok(Wal2Selection {
        older: older.as_ref().map(WalLog::info),
        newer: newer.as_ref().map(WalLog::info),
        discarded,
    })
}

// --- FTS shadow tables --------------------------------------------------

/// Terms one FTS parse keeps at most.
const MAX_FTS_TERMS: usize = 1_000_000;
/// Documents one FTS parse keeps at most.
const MAX_FTS_DOCUMENTS: usize = 1_000_000;
/// Rows read from one shadow table.
const MAX_FTS_ROWS: usize = 1_000_000;
/// Segment bytes parsed for one FTS table.
const MAX_FTS_SEGMENT_BYTES: usize = 64 * 1024 * 1024;
/// Documents recorded for one term.
const MAX_FTS_DOCS_PER_TERM: usize = 1_000_000;
/// Depth of an FTS3/4 segment b-tree.
const MAX_FTS_TREE_DEPTH: usize = 48;
/// Levels in an FTS5 structure record (FTS5_MAX_LEVEL).
const MAX_FTS_LEVELS: u64 = 64;
/// Segments in an FTS5 structure record (FTS5_MAX_SEGMENT).
const MAX_FTS_SEGMENTS: u64 = 2000;
/// The `%_data` rowid of the FTS5 structure record.
const FTS5_STRUCTURE_ROWID: i64 = 10;
/// The 4-byte marker that starts an FTS5 V2 structure record.
const FTS5_STRUCTURE_V2: [u8; 4] = [0xFF, 0x00, 0x00, 0x01];

/// The FTS module that owns a virtual table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FtsVersion {
    Fts3,
    Fts4,
    Fts5,
}

impl FtsVersion {
    pub fn label(self) -> &'static str {
        match self {
            FtsVersion::Fts3 => "fts3",
            FtsVersion::Fts4 => "fts4",
            FtsVersion::Fts5 => "fts5",
        }
    }

    fn from_module(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "fts3" => Some(FtsVersion::Fts3),
            "fts4" => Some(FtsVersion::Fts4),
            "fts5" => Some(FtsVersion::Fts5),
            _ => None,
        }
    }
}

/// Where recovered FTS documents came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FtsDocumentSource {
    /// The `%_content` shadow table.
    Content,
    /// Terms and docids reassembled from segment blobs.
    Segments,
    /// Ids only, from `%_docsize`.
    Docsize,
}

/// An FTS virtual table and the shadow tables present for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtsTable {
    pub name: String,
    pub version: FtsVersion,
    /// Declared columns, without module options such as `tokenize=`.
    pub columns: Vec<String>,
    pub content: Option<String>,
    /// FTS5 `%_data`.
    pub data: Option<String>,
    /// FTS5 `%_idx`.
    pub idx: Option<String>,
    pub docsize: Option<String>,
    /// FTS3/4 `%_segments`.
    pub segments: Option<String>,
    /// FTS3/4 `%_segdir`.
    pub segdir: Option<String>,
    pub config: Option<String>,
    pub stat: Option<String>,
}

impl FtsTable {
    /// The shadow tables that exist, in a fixed order.
    pub fn shadow_tables(&self) -> Vec<&str> {
        [
            self.content.as_deref(),
            self.data.as_deref(),
            self.idx.as_deref(),
            self.docsize.as_deref(),
            self.segments.as_deref(),
            self.segdir.as_deref(),
            self.config.as_deref(),
            self.stat.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// One document of an FTS table.
#[derive(Clone, Debug, PartialEq)]
pub struct FtsDocument {
    pub docid: i64,
    /// One text per declared column.
    pub columns: Vec<String>,
    pub source: FtsDocumentSource,
}

/// One term of an FTS segment with its document count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtsTerm {
    pub term: String,
    /// FTS5 index id: 0 for the main index, 1 and up for prefix indexes.
    /// Always 0 for FTS3/4.
    pub index: u8,
    /// Documents whose doclist holds the term in this segment.
    pub doc_count: u64,
    /// Term occurrences (positions) seen in those doclists.
    pub hits: u64,
}

/// One FTS segment: a `%_segdir` row for FTS3/4, a segment id for FTS5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtsSegment {
    pub level: i64,
    pub idx: i64,
    pub terms: Vec<FtsTerm>,
    /// Distinct document ids seen in the segment's doclists.
    pub documents: u64,
}

/// The parsed content of one FTS index.
#[derive(Default)]
struct FtsIndex {
    segments: Vec<FtsSegment>,
    /// docid -> column -> terms, from doclists.
    documents: BTreeMap<i64, Vec<Vec<String>>>,
}

impl FtsIndex {
    fn merge(&mut self, segment: FtsSegment, documents: BTreeMap<i64, Vec<Vec<String>>>) {
        for (docid, columns) in documents {
            if self.documents.len() >= MAX_FTS_DOCUMENTS && !self.documents.contains_key(&docid) {
                continue;
            }
            let slot = self
                .documents
                .entry(docid)
                .or_insert_with(|| vec![Vec::new(); columns.len()]);
            if slot.len() < columns.len() {
                slot.resize(columns.len(), Vec::new());
            }
            for (index, terms) in columns.into_iter().enumerate() {
                for term in terms {
                    if slot[index].last().map(String::as_str) != Some(term.as_str()) {
                        slot[index].push(term);
                    }
                }
            }
        }
        self.segments.push(segment);
    }
}

/// Terms and documents accumulated from one segment.
#[derive(Default)]
struct SegmentAccum {
    terms: BTreeMap<(u8, String), TermAccum>,
    documents: BTreeMap<i64, Vec<Vec<String>>>,
}

#[derive(Default)]
struct TermAccum {
    docids: BTreeSet<i64>,
    hits: u64,
}

impl SegmentAccum {
    /// Record `hits` occurrences of `term` in `docid`, in `column`.
    fn record(
        &mut self,
        index: u8,
        term: &str,
        docid: i64,
        column: usize,
        columns: usize,
        hits: u64,
    ) {
        if docid <= 0 {
            return;
        }
        let entry = self.terms.entry((index, term.to_string())).or_default();
        if entry.docids.len() < MAX_FTS_DOCS_PER_TERM {
            entry.docids.insert(docid);
        }
        entry.hits = entry.hits.saturating_add(hits);
        if self.documents.len() < MAX_FTS_DOCUMENTS || self.documents.contains_key(&docid) {
            let slot = self
                .documents
                .entry(docid)
                .or_insert_with(|| vec![Vec::new(); columns.max(1)]);
            let column = column.min(slot.len() - 1);
            if slot[column].last().map(String::as_str) != Some(term) {
                slot[column].push(term.to_string());
            }
        }
    }

    /// Turn the accumulated terms into a segment, returning its documents
    /// for merging into the table-wide map.
    fn into_segment(self, level: i64, idx: i64) -> (FtsSegment, BTreeMap<i64, Vec<Vec<String>>>) {
        let documents_count = self.documents.len() as u64;
        let mut terms: Vec<FtsTerm> = self
            .terms
            .into_iter()
            .map(|((index, term), accum)| FtsTerm {
                term,
                index,
                doc_count: accum.docids.len() as u64,
                hits: accum.hits,
            })
            .collect();
        terms.sort_by(|a, b| a.term.cmp(&b.term).then(a.index.cmp(&b.index)));
        (
            FtsSegment {
                level,
                idx,
                terms,
                documents: documents_count,
            },
            self.documents,
        )
    }
}

/// One FTS5 segment as recorded in the structure record.
#[derive(Clone, Copy, Debug)]
struct Fts5SegmentEntry {
    level: i64,
    segid: i64,
    first: u32,
    last: u32,
}

/// A term starting on one FTS5 leaf page.
struct Fts5TermEntry {
    page: u32,
    /// Offset of the term encoding itself.
    start: usize,
    term: Vec<u8>,
    doclist: usize,
}

impl<'a> Sqlite<'a> {
    /// FTS virtual tables declared in the schema, with their shadow tables.
    pub fn fts_tables(&self) -> Vec<FtsTable> {
        self.fts_tables_from(&self.tables())
    }

    fn fts_tables_from(&self, tables: &[Table]) -> Vec<FtsTable> {
        let mut found = Vec::new();
        for table in tables {
            if table.kind != TableKind::Table {
                continue;
            }
            let Some(sql) = table.sql.as_deref() else {
                continue;
            };
            let Some((version, columns)) = parse_fts_declaration(sql) else {
                continue;
            };
            let shadow = |suffix: &str| {
                let name = format!("{}_{}", table.name, suffix);
                tables
                    .iter()
                    .find(|other| {
                        other.kind == TableKind::Table && other.name.eq_ignore_ascii_case(&name)
                    })
                    .map(|_| name)
            };
            found.push(FtsTable {
                name: table.name.clone(),
                version,
                columns,
                content: shadow("content"),
                data: shadow("data"),
                idx: shadow("idx"),
                docsize: shadow("docsize"),
                segments: shadow("segments"),
                segdir: shadow("segdir"),
                config: shadow("config"),
                stat: shadow("stat"),
            });
        }
        found
    }

    fn schema_table(&self, tables: &[Table], name: &str) -> Option<Table> {
        tables
            .iter()
            .find(|table| table.kind == TableKind::Table && table.name.eq_ignore_ascii_case(name))
            .cloned()
    }

    /// Rows of a shadow table with their rowid keys; an unreadable table is
    /// empty.
    fn shadow_rows(&self, table: &Table, limit: usize) -> Vec<(i64, Vec<Value>)> {
        if table.root_page == 0 || table.root_page > self.pages {
            return Vec::new();
        }
        self.collect_table_records(table.root_page, limit)
            .unwrap_or_default()
    }

    /// Documents of an FTS table, at most `limit`.
    ///
    /// The `%_content` shadow table is read when it is intact. When it is
    /// missing or damaged, documents are rebuilt best-effort from the segment
    /// index (terms, docids and the columns they occur in) or, if no segment
    /// data can be read either, from the ids in `%_docsize`.
    pub fn fts_documents(
        &self,
        fts: &FtsTable,
        limit: usize,
    ) -> Result<Vec<FtsDocument>, SqliteError> {
        let limit = limit.min(MAX_FTS_DOCUMENTS);
        let tables = self.try_tables()?;
        if let Some(documents) = self.fts_content_documents(&tables, fts, limit)? {
            if !documents.is_empty() {
                return Ok(documents);
            }
        }
        let index = self.fts_index(&tables, fts, MAX_FTS_TERMS)?;
        let mut documents: Vec<FtsDocument> = index
            .documents
            .iter()
            .take(limit)
            .map(|(&docid, columns)| FtsDocument {
                docid,
                columns: columns.iter().map(|terms| terms.join(" ")).collect(),
                source: FtsDocumentSource::Segments,
            })
            .collect();
        if documents.is_empty() {
            documents = self.fts_docsize_documents(&tables, fts, limit)?;
        }
        Ok(documents)
    }

    /// Documents from `%_content`, or `None` when the table is missing or
    /// cannot be read.
    fn fts_content_documents(
        &self,
        tables: &[Table],
        fts: &FtsTable,
        limit: usize,
    ) -> Result<Option<Vec<FtsDocument>>, SqliteError> {
        let Some(table) = fts
            .content
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        else {
            return Ok(None);
        };
        if table.root_page == 0 || table.root_page > self.pages {
            return Ok(None);
        }
        let rows = self.shadow_rows(&table, limit);
        let mut documents = Vec::new();
        for (rowid, values) in rows {
            let mut fields = values.into_iter();
            let docid = match fields.next() {
                Some(Value::Integer(docid)) => docid,
                _ => rowid,
            };
            let columns = fields
                .take(fts.columns.len())
                .map(value_plain_text)
                .collect();
            documents.push(FtsDocument {
                docid,
                columns,
                source: FtsDocumentSource::Content,
            });
        }
        Ok(Some(documents))
    }

    /// Document ids and per-column token counts from `%_docsize`.
    fn fts_docsize_documents(
        &self,
        tables: &[Table],
        fts: &FtsTable,
        limit: usize,
    ) -> Result<Vec<FtsDocument>, SqliteError> {
        let Some(table) = fts
            .docsize
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        else {
            return Ok(Vec::new());
        };
        if table.root_page == 0 || table.root_page > self.pages {
            return Ok(Vec::new());
        }
        let mut documents = Vec::new();
        for (rowid, values) in self.shadow_rows(&table, limit) {
            let docid = match values.first() {
                Some(Value::Integer(docid)) => *docid,
                _ => rowid,
            };
            documents.push(FtsDocument {
                docid,
                columns: fts_docsize_columns(fts.version, values.get(1)),
                source: FtsDocumentSource::Docsize,
            });
        }
        Ok(documents)
    }

    /// Terms of an FTS table merged over its segments, at most `limit`.
    pub fn fts_terms(&self, fts: &FtsTable, limit: usize) -> Result<Vec<FtsTerm>, SqliteError> {
        let index = self.fts_index(&self.try_tables()?, fts, limit.min(MAX_FTS_TERMS))?;
        let mut merged: BTreeMap<(u8, String), (u64, u64)> = BTreeMap::new();
        for segment in &index.segments {
            for term in &segment.terms {
                let entry = merged
                    .entry((term.index, term.term.clone()))
                    .or_insert((0, 0));
                entry.0 = entry.0.saturating_add(term.doc_count);
                entry.1 = entry.1.saturating_add(term.hits);
            }
        }
        Ok(merged
            .into_iter()
            .map(|((index, term), (doc_count, hits))| FtsTerm {
                term,
                index,
                doc_count,
                hits,
            })
            .collect())
    }

    /// The individual segments of an FTS table, at most `limit` terms.
    pub fn fts_segments(
        &self,
        fts: &FtsTable,
        limit: usize,
    ) -> Result<Vec<FtsSegment>, SqliteError> {
        let index = self.fts_index(&self.try_tables()?, fts, limit.min(MAX_FTS_TERMS))?;
        Ok(index.segments)
    }

    fn fts_index(
        &self,
        tables: &[Table],
        fts: &FtsTable,
        limit: usize,
    ) -> Result<FtsIndex, SqliteError> {
        match fts.version {
            FtsVersion::Fts5 => self.fts5_index(tables, fts, limit),
            FtsVersion::Fts3 | FtsVersion::Fts4 => self.fts34_index(tables, fts, limit),
        }
    }

    // -- FTS3/4 ----------------------------------------------------------

    fn fts34_index(
        &self,
        tables: &[Table],
        fts: &FtsTable,
        limit: usize,
    ) -> Result<FtsIndex, SqliteError> {
        let mut index = FtsIndex::default();
        let Some(segdir) = fts
            .segdir
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        else {
            return Ok(index);
        };
        let blocks = match fts
            .segments
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        {
            Some(segments) => self.load_fts34_blocks(&segments)?,
            None => BTreeMap::new(),
        };
        let rows = self.shadow_rows(&segdir, MAX_FTS_ROWS);
        let mut terms = 0usize;
        for (_, values) in rows {
            if terms >= limit {
                break;
            }
            let level = value_as_i64(values.first()).unwrap_or(0);
            let idx = value_as_i64(values.get(1)).unwrap_or(0);
            let start_block = value_as_u32(values.get(2));
            let leaves_end = value_as_u32(values.get(3));
            let root = match values.get(5) {
                Some(Value::Blob(blob)) => blob.as_slice(),
                _ => &[],
            };
            let mut accum = SegmentAccum::default();
            let mut visited = BTreeSet::new();
            if start_block != 0 && leaves_end >= start_block {
                let count = u64::from(leaves_end - start_block) + 1;
                for block in start_block
                    ..=leaves_end
                        .min(start_block.saturating_add(count.min(MAX_FTS_ROWS as u64) as u32 - 1))
                {
                    if terms >= limit {
                        break;
                    }
                    if let Some(blob) = blocks.get(&i64::from(block)) {
                        self.parse_fts34_leaf(
                            blob,
                            &mut accum,
                            fts.columns.len(),
                            &mut terms,
                            limit,
                        );
                    }
                }
            } else if !root.is_empty() {
                self.parse_fts34_node(
                    root,
                    &blocks,
                    &mut accum,
                    fts.columns.len(),
                    0,
                    &mut visited,
                    &mut terms,
                    limit,
                );
            }
            let (segment, documents) = accum.into_segment(level, idx);
            index.merge(segment, documents);
        }
        Ok(index)
    }

    /// Load the `%_segments` blobs, capped by count and total bytes.
    fn load_fts34_blocks(&self, table: &Table) -> Result<BTreeMap<i64, Vec<u8>>, SqliteError> {
        let mut blocks = BTreeMap::new();
        let mut bytes = 0usize;
        for (rowid, values) in self.shadow_rows(table, MAX_FTS_ROWS) {
            let blockid = match values.first() {
                Some(Value::Integer(blockid)) => *blockid,
                _ => rowid,
            };
            let Some(Value::Blob(blob)) = values.get(1) else {
                continue;
            };
            bytes = bytes.saturating_add(blob.len());
            if bytes > MAX_FTS_SEGMENT_BYTES {
                break;
            }
            blocks.insert(blockid, blob.clone());
        }
        Ok(blocks)
    }

    /// Walk one FTS3/4 segment b-tree node, collecting leaf terms.
    #[allow(clippy::too_many_arguments)]
    fn parse_fts34_node(
        &self,
        blob: &[u8],
        blocks: &BTreeMap<i64, Vec<u8>>,
        accum: &mut SegmentAccum,
        columns: usize,
        depth: usize,
        visited: &mut BTreeSet<i64>,
        terms: &mut usize,
        limit: usize,
    ) {
        if depth > MAX_FTS_TREE_DEPTH || *terms >= limit {
            return;
        }
        let Some((height, mut pos)) = read_fts_varint(blob, 0) else {
            return;
        };
        if height == 0 {
            self.parse_fts34_leaf_from(blob, pos, accum, columns, terms, limit);
            return;
        }
        let Some((first_block, used)) = read_fts_varint(blob, pos) else {
            return;
        };
        pos += used;
        let mut children = 1usize;
        let mut term: Vec<u8> = Vec::new();
        let mut first = true;
        loop {
            if first {
                let Some((length, used)) = read_fts_varint(blob, pos) else {
                    break;
                };
                pos += used;
                let Ok(length) = usize::try_from(length) else {
                    break;
                };
                let Some(bytes) = blob.get(pos..pos.saturating_add(length)) else {
                    break;
                };
                pos += bytes.len();
                term = bytes.to_vec();
                first = false;
            } else {
                let Some((prefix, used)) = read_fts_varint(blob, pos) else {
                    break;
                };
                pos += used;
                let Some((suffix, used)) = read_fts_varint(blob, pos) else {
                    break;
                };
                pos += used;
                let Ok(suffix) = usize::try_from(suffix) else {
                    break;
                };
                let Some(bytes) = blob.get(pos..pos.saturating_add(suffix)) else {
                    break;
                };
                pos += bytes.len();
                term.truncate((usize::try_from(prefix).unwrap_or(0)).min(term.len()));
                term.extend_from_slice(bytes);
            }
            children += 1;
            if children > MAX_WORK_ITEMS {
                break;
            }
        }
        for child in 0..children {
            if *terms >= limit {
                return;
            }
            let block = first_block.saturating_add(child as u64);
            let Ok(block) = i64::try_from(block) else {
                continue;
            };
            if !visited.insert(block) {
                continue;
            }
            if let Some(child_blob) = blocks.get(&block) {
                self.parse_fts34_node(
                    child_blob,
                    blocks,
                    accum,
                    columns,
                    depth + 1,
                    visited,
                    terms,
                    limit,
                );
            }
        }
    }

    /// Parse a complete FTS3/4 leaf blob.
    fn parse_fts34_leaf(
        &self,
        blob: &[u8],
        accum: &mut SegmentAccum,
        columns: usize,
        terms: &mut usize,
        limit: usize,
    ) {
        let Some((height, pos)) = read_fts_varint(blob, 0) else {
            return;
        };
        if height != 0 {
            return;
        }
        self.parse_fts34_leaf_from(blob, pos, accum, columns, terms, limit);
    }

    /// Parse leaf entries starting at `pos`: first a full term, then
    /// prefix-compressed ones, each followed by its doclist.
    fn parse_fts34_leaf_from(
        &self,
        blob: &[u8],
        mut pos: usize,
        accum: &mut SegmentAccum,
        columns: usize,
        terms: &mut usize,
        limit: usize,
    ) {
        let Some((length, used)) = read_fts_varint(blob, pos) else {
            return;
        };
        pos += used;
        let Ok(length) = usize::try_from(length) else {
            return;
        };
        let Some(bytes) = blob.get(pos..pos.saturating_add(length)) else {
            return;
        };
        pos += bytes.len();
        let mut term = bytes.to_vec();
        loop {
            if *terms >= limit {
                return;
            }
            let Some((doclist_size, used)) = read_fts_varint(blob, pos) else {
                return;
            };
            pos += used;
            let Ok(doclist_size) = usize::try_from(doclist_size) else {
                return;
            };
            let Some(doclist) = blob.get(pos..pos.saturating_add(doclist_size)) else {
                return;
            };
            pos += doclist.len();
            let text = String::from_utf8_lossy(strip_nul(&term)).into_owned();
            if !text.is_empty() {
                *terms += 1;
                self.parse_fts34_doclist(doclist, accum, &text, columns);
            }
            if pos >= blob.len() {
                return;
            }
            let Some((prefix, used)) = read_fts_varint(blob, pos) else {
                return;
            };
            pos += used;
            let Some((suffix, used)) = read_fts_varint(blob, pos) else {
                return;
            };
            pos += used;
            let Ok(suffix) = usize::try_from(suffix) else {
                return;
            };
            let Some(bytes) = blob.get(pos..pos.saturating_add(suffix)) else {
                return;
            };
            pos += bytes.len();
            term.truncate((usize::try_from(prefix).unwrap_or(0)).min(term.len()));
            term.extend_from_slice(bytes);
        }
    }

    /// Decode one FTS3/4 doclist, recording each docid and its columns.
    fn parse_fts34_doclist(
        &self,
        doclist: &[u8],
        accum: &mut SegmentAccum,
        term: &str,
        columns: usize,
    ) {
        let mut pos = 0usize;
        let mut docid: i64 = 0;
        while pos < doclist.len() {
            let Some((delta, used)) = read_fts_varint(doclist, pos) else {
                return;
            };
            pos += used;
            let Ok(delta) = i64::try_from(delta) else {
                return;
            };
            if delta <= 0 {
                return;
            }
            let Some(next) = docid.checked_add(delta) else {
                return;
            };
            docid = next;
            let mut column = 0usize;
            loop {
                let Some((value, used)) = read_fts_varint(doclist, pos) else {
                    return;
                };
                pos += used;
                match value {
                    0 => break,
                    1 => {
                        let Some((col, used)) = read_fts_varint(doclist, pos) else {
                            return;
                        };
                        pos += used;
                        column = usize::try_from(col).unwrap_or(usize::MAX);
                    }
                    _ => accum.record(0, term, docid, column, columns, 1),
                }
            }
        }
    }

    // -- FTS5 ------------------------------------------------------------

    fn fts5_index(
        &self,
        tables: &[Table],
        fts: &FtsTable,
        limit: usize,
    ) -> Result<FtsIndex, SqliteError> {
        let mut index = FtsIndex::default();
        let Some(data_table) = fts
            .data
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        else {
            return Ok(index);
        };
        let data = self.load_fts5_data(&data_table)?;
        let from_structure = data
            .get(&FTS5_STRUCTURE_ROWID)
            .and_then(|block| parse_fts5_structure(block))
            .unwrap_or_default();
        let segments = if from_structure.is_empty() {
            self.fts5_segments_from_idx(tables, fts)?
        } else {
            from_structure
        };
        let mut terms = 0usize;
        let mut pages_loaded = 0usize;
        for entry in segments {
            if terms >= limit || pages_loaded >= MAX_FTS_ROWS {
                break;
            }
            let mut pages = BTreeMap::new();
            let count = u64::from(entry.last.saturating_sub(entry.first)) + 1;
            let mut loaded = 0usize;
            for page in entry.first..=entry.last {
                if loaded as u64 >= count.min(MAX_FTS_ROWS.saturating_sub(pages_loaded) as u64)
                    || pages_loaded >= MAX_FTS_ROWS
                {
                    break;
                }
                loaded += 1;
                pages_loaded += 1;
                let Some(rowid) = fts5_segment_rowid(entry.segid, page) else {
                    continue;
                };
                if let Some(block) = data.get(&rowid) {
                    pages.insert(page, block.clone());
                }
            }
            if pages.is_empty() {
                continue;
            }
            let mut accum = SegmentAccum::default();
            self.parse_fts5_segment(&pages, &mut accum, fts.columns.len(), &mut terms, limit);
            let (segment, documents) = accum.into_segment(entry.level, entry.segid);
            index.merge(segment, documents);
        }
        Ok(index)
    }

    /// Load the `%_data` blobs, capped by count and total bytes.
    fn load_fts5_data(&self, table: &Table) -> Result<BTreeMap<i64, Vec<u8>>, SqliteError> {
        let mut data = BTreeMap::new();
        let mut bytes = 0usize;
        for (rowid, values) in self.shadow_rows(table, MAX_FTS_ROWS) {
            let id = match values.first() {
                Some(Value::Integer(id)) => *id,
                _ => rowid,
            };
            let Some(Value::Blob(block)) = values.get(1) else {
                continue;
            };
            bytes = bytes.saturating_add(block.len());
            if bytes > MAX_FTS_SEGMENT_BYTES {
                break;
            }
            data.insert(id, block.clone());
        }
        Ok(data)
    }

    /// Segment pages from `%_idx` when the structure record is unusable:
    /// each segment id is given the range of pages its terms point at.
    fn fts5_segments_from_idx(
        &self,
        tables: &[Table],
        fts: &FtsTable,
    ) -> Result<Vec<Fts5SegmentEntry>, SqliteError> {
        let Some(table) = fts
            .idx
            .as_deref()
            .and_then(|name| self.schema_table(tables, name))
        else {
            return Ok(Vec::new());
        };
        let rows = match self.rows(&table, MAX_FTS_ROWS) {
            Ok(rows) => rows,
            Err(_) => return Ok(Vec::new()),
        };
        let mut pages: BTreeMap<i64, BTreeSet<u32>> = BTreeMap::new();
        let mut termless: BTreeMap<i64, u32> = BTreeMap::new();
        for values in rows {
            let Some(Value::Integer(segid)) = values.first() else {
                continue;
            };
            let page = value_as_u32(values.get(2));
            if page == 0 {
                continue;
            }
            // An empty term marks the page after the segment's last leaf.
            let term_empty = match values.get(1) {
                Some(Value::Text(text)) => text.is_empty(),
                Some(Value::Blob(blob)) => blob.is_empty(),
                _ => true,
            };
            if term_empty {
                termless.entry(*segid).or_insert(page);
            } else {
                pages.entry(*segid).or_default().insert(page);
            }
        }
        let mut entries: Vec<Fts5SegmentEntry> = pages
            .into_iter()
            .filter_map(|(segid, pages)| {
                let first = *pages.first()?;
                let last = *pages.last()?;
                Some(Fts5SegmentEntry {
                    level: 0,
                    segid,
                    first,
                    last,
                })
            })
            .collect();
        // A segment with only the termless marker spans pages 1 to the page
        // before the marker.
        for (segid, next) in termless {
            if entries.iter().any(|entry| entry.segid == segid) {
                continue;
            }
            let last = next.saturating_sub(1);
            if last >= 1 {
                entries.push(Fts5SegmentEntry {
                    level: 0,
                    segid,
                    first: 1,
                    last,
                });
            }
        }
        Ok(entries)
    }

    /// Parse all terms of one FTS5 segment from its leaf pages.
    fn parse_fts5_segment(
        &self,
        pages: &BTreeMap<u32, Vec<u8>>,
        accum: &mut SegmentAccum,
        columns: usize,
        terms: &mut usize,
        limit: usize,
    ) {
        let mut entries: Vec<Fts5TermEntry> = Vec::new();
        for (&page_number, page) in pages {
            let Some(sz_leaf) = fts5_sz_leaf(page) else {
                continue;
            };
            let Some(offsets) = fts5_term_offsets(page, sz_leaf) else {
                continue;
            };
            let mut term: Vec<u8> = Vec::new();
            for (index, &offset) in offsets.iter().enumerate() {
                if offset < 4 || offset >= sz_leaf {
                    continue;
                }
                let mut pos = offset;
                if index == 0 {
                    let Some((length, used)) = read_varint(page, pos) else {
                        break;
                    };
                    pos += used;
                    let Ok(length) = usize::try_from(length) else {
                        break;
                    };
                    let Some(bytes) = page.get(pos..pos.saturating_add(length)) else {
                        break;
                    };
                    pos += bytes.len();
                    term = bytes.to_vec();
                } else {
                    let Some((prefix, used)) = read_varint(page, pos) else {
                        break;
                    };
                    pos += used;
                    let Some((suffix, used)) = read_varint(page, pos) else {
                        break;
                    };
                    pos += used;
                    let Ok(suffix) = usize::try_from(suffix) else {
                        break;
                    };
                    let Some(bytes) = page.get(pos..pos.saturating_add(suffix)) else {
                        break;
                    };
                    pos += bytes.len();
                    term.truncate((usize::try_from(prefix).unwrap_or(0)).min(term.len()));
                    term.extend_from_slice(bytes);
                }
                entries.push(Fts5TermEntry {
                    page: page_number,
                    start: offset,
                    term: term.clone(),
                    doclist: pos,
                });
            }
            if entries.len() > MAX_FTS_TERMS {
                break;
            }
        }
        let last_page = pages.keys().next_back().copied().unwrap_or(0);
        for index in 0..entries.len() {
            if *terms >= limit {
                break;
            }
            let entry = &entries[index];
            let end = match entries.get(index + 1) {
                Some(next) => (next.page, next.start),
                None => (
                    last_page,
                    pages
                        .get(&last_page)
                        .and_then(|page| fts5_sz_leaf(page))
                        .unwrap_or(0),
                ),
            };
            let (index_id, term) = fts5_split_term(&entry.term);
            if term.is_empty() {
                continue;
            }
            *terms += 1;
            self.parse_fts5_doclist(
                pages,
                (entry.page, entry.doclist),
                end,
                accum,
                &term,
                index_id,
                columns,
            );
        }
    }

    /// Decode one FTS5 doclist between two positions, recording docids.
    #[allow(clippy::too_many_arguments)]
    fn parse_fts5_doclist(
        &self,
        pages: &BTreeMap<u32, Vec<u8>>,
        start: (u32, usize),
        end: (u32, usize),
        accum: &mut SegmentAccum,
        term: &str,
        index: u8,
        columns: usize,
    ) {
        let (mut page_number, mut offset) = start;
        let mut docid: i64 = 0;
        let mut first = true;
        let mut absolute = true;
        loop {
            if page_number > end.0 || (page_number == end.0 && offset >= end.1) {
                return;
            }
            let Some(page) = pages.get(&page_number) else {
                return;
            };
            let Some(sz_leaf) = fts5_sz_leaf(page) else {
                return;
            };
            if offset >= sz_leaf {
                // The doclist continues on the next page only when that page
                // starts with a first-rowid field; otherwise the next term
                // starts there.
                let next = page_number.saturating_add(1);
                let Some(next_page) = pages.get(&next) else {
                    return;
                };
                let Some(next_sz) = fts5_sz_leaf(next_page) else {
                    return;
                };
                let first_rowid = usize::from(be16_at(next_page, 0).unwrap_or(0));
                if first_rowid == 0 || first_rowid >= next_sz {
                    return;
                }
                page_number = next;
                offset = first_rowid;
                absolute = true;
                continue;
            }
            let Some((rowid, used)) = read_varint(page, offset) else {
                return;
            };
            offset += used;
            let Ok(rowid) = i64::try_from(rowid) else {
                return;
            };
            docid = if first || absolute {
                rowid
            } else {
                let Some(next) = docid.checked_add(rowid) else {
                    return;
                };
                next
            };
            first = false;
            absolute = false;
            let Some(page) = pages.get(&page_number) else {
                return;
            };
            let Some((size, used)) = read_varint(page, offset) else {
                return;
            };
            offset += used;
            let delete = size & 1 != 0;
            let Ok(size) = usize::try_from(size >> 1) else {
                return;
            };
            if offset.saturating_add(size) > sz_leaf {
                return;
            }
            let Some(poslist) = page.get(offset..offset.saturating_add(size)) else {
                return;
            };
            offset += poslist.len();
            if !delete {
                let mut column = 0usize;
                let mut pos = 0usize;
                let mut columns_hit: BTreeMap<usize, u64> = BTreeMap::new();
                while pos < poslist.len() {
                    let Some((value, used)) = read_varint(poslist, pos) else {
                        break;
                    };
                    pos += used;
                    if value == 1 {
                        let Some((col, used)) = read_varint(poslist, pos) else {
                            break;
                        };
                        pos += used;
                        column = usize::try_from(col).unwrap_or(usize::MAX);
                    } else {
                        *columns_hit.entry(column).or_insert(0) += 1;
                    }
                }
                for (column, hits) in columns_hit {
                    accum.record(index, term, docid, column, columns, hits);
                }
            }
        }
    }
}

/// FTS5 rowid of one segment leaf page.
fn fts5_segment_rowid(segid: i64, pgno: u32) -> Option<i64> {
    const PAGE_BITS: u32 = 31 + 5 + 1;
    if !(0..=0xFFFF).contains(&segid) {
        return None;
    }
    let base = segid.checked_shl(PAGE_BITS)?;
    base.checked_add(i64::from(pgno))
}

/// FTS5 leaf footer offset, from the 4-byte page header.
fn fts5_sz_leaf(page: &[u8]) -> Option<usize> {
    let size = usize::from(be16_at(page, 2)?);
    (size >= 4 && size <= page.len()).then_some(size)
}

/// Term offsets from an FTS5 leaf footer, cumulative and bounded.
fn fts5_term_offsets(page: &[u8], sz_leaf: usize) -> Option<Vec<usize>> {
    let mut offsets = Vec::new();
    let mut pos = sz_leaf;
    let mut current = 0usize;
    while pos < page.len() {
        let (delta, used) = read_varint(page, pos)?;
        pos += used;
        let delta = usize::try_from(delta).ok()?;
        current = current.checked_add(delta)?;
        offsets.push(current);
        if offsets.len() > MAX_FTS_TERMS {
            return None;
        }
    }
    Some(offsets)
}

/// Split an FTS5 term into its index id and text. Terms of the main index
/// start with `0`, prefix-index terms with `1` and up.
fn fts5_split_term(term: &[u8]) -> (u8, String) {
    match term.split_first() {
        Some((&prefix, rest)) if prefix.is_ascii_digit() => {
            (prefix - b'0', String::from_utf8_lossy(rest).into_owned())
        }
        _ => (0, String::from_utf8_lossy(term).into_owned()),
    }
}

/// Parse an FTS5 structure record into its segments.
fn parse_fts5_structure(block: &[u8]) -> Option<Vec<Fts5SegmentEntry>> {
    if block.len() < 8 {
        return None;
    }
    let mut pos = 4usize;
    let v2 = block.get(4..8) == Some(FTS5_STRUCTURE_V2.as_slice());
    if v2 {
        pos = 8;
    }
    let (levels, used) = read_varint(block, pos)?;
    pos += used;
    let (_segments, used) = read_varint(block, pos)?;
    pos += used;
    let (_write_counter, used) = read_varint(block, pos)?;
    pos += used;
    if levels > MAX_FTS_LEVELS {
        return None;
    }
    let mut entries = Vec::new();
    for level in 0..levels {
        let (_merging, used) = read_varint(block, pos)?;
        pos += used;
        let (count, used) = read_varint(block, pos)?;
        pos += used;
        if count > MAX_FTS_SEGMENTS {
            return None;
        }
        for _ in 0..count {
            let (segid, used) = read_varint(block, pos)?;
            pos += used;
            let (first, used) = read_varint(block, pos)?;
            pos += used;
            let (last, used) = read_varint(block, pos)?;
            pos += used;
            let (Ok(first), Ok(last)) = (u32::try_from(first), u32::try_from(last)) else {
                continue;
            };
            if first == 0 || last < first {
                continue;
            }
            let Ok(segid) = i64::try_from(segid) else {
                continue;
            };
            entries.push(Fts5SegmentEntry {
                level: level as i64,
                segid,
                first,
                last,
            });
        }
        if v2 {
            for _ in 0..3 {
                let (_, used) = read_varint(block, pos)?;
                pos += used;
            }
        }
    }
    Some(entries)
}

/// Decode an FTS varint: little-endian 7-bit groups, up to 10 bytes. It is
/// not the SQLite varint used elsewhere in the file.
fn read_fts_varint(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for index in 0..10 {
        let byte = *bytes.get(offset.checked_add(index)?)?;
        value |= u64::from(byte & 0x7F) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// Drop one trailing NUL from a stored term.
fn strip_nul(term: &[u8]) -> &[u8] {
    match term.split_last() {
        Some((0, rest)) => rest,
        _ => term,
    }
}

/// Text of a decoded value, keeping blobs as lossy text.
fn value_plain_text(value: Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Integer(number) => number.to_string(),
        Value::Real(number) => number.to_string(),
        Value::Text(text) => text,
        Value::Blob(blob) => String::from_utf8_lossy(&blob).into_owned(),
    }
}

/// Token counts per column from a `%_docsize` blob.
fn fts_docsize_columns(version: FtsVersion, value: Option<&Value>) -> Vec<String> {
    let Some(Value::Blob(blob)) = value else {
        return Vec::new();
    };
    let mut columns = Vec::new();
    let mut pos = 0usize;
    while pos < blob.len() {
        let read = match version {
            FtsVersion::Fts5 => read_varint(blob, pos),
            FtsVersion::Fts3 | FtsVersion::Fts4 => read_fts_varint(blob, pos),
        };
        let Some((count, used)) = read else {
            break;
        };
        pos += used;
        columns.push(count.to_string());
        if columns.len() > MAX_FTS_TERMS {
            break;
        }
    }
    columns
}

fn value_as_i64(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Integer(number) => Some(*number),
        _ => None,
    }
}

fn value_as_u32(value: Option<&Value>) -> u32 {
    value_as_i64(value)
        .and_then(|number| u32::try_from(number).ok())
        .unwrap_or(0)
}

/// Parse a `CREATE VIRTUAL TABLE ... USING ftsN(...)` declaration.
fn parse_fts_declaration(sql: &str) -> Option<(FtsVersion, Vec<String>)> {
    let using = find_keyword(sql, "using")?;
    let after = sql.get(using + "using".len()..)?;
    let trimmed = after.trim_start();
    let module_end = trimmed
        .find(|ch: char| ch.is_whitespace() || ch == '(')
        .unwrap_or(trimmed.len());
    let version = FtsVersion::from_module(&trimmed[..module_end])?;
    let columns = match trimmed[module_end..].find('(') {
        Some(open) => {
            let open = module_end + open;
            let args = matching_parens(trimmed, open)?;
            fts_column_names(args)
        }
        None => vec!["content".to_string()],
    };
    Some((version, columns))
}

/// Find `keyword` in `text` as a whole word, ignoring case.
fn find_keyword(text: &str, keyword: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(index) = lower[start..].find(keyword) {
        let position = start + index;
        let before = lower[..position].chars().next_back();
        let after = lower[position + keyword.len()..].chars().next();
        let boundary =
            |ch: Option<char>| ch.is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        if boundary(before) && boundary(after) {
            return Some(position);
        }
        start = position + keyword.len();
    }
    None
}

/// The text between the parenthesis at `open` and its partner.
fn matching_parens(text: &str, open: usize) -> Option<&str> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = text.get(open..)?.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match quote {
            Some(active) => {
                if ch == active {
                    if active != ']' && chars.peek().is_some_and(|&(_, next)| next == active) {
                        chars.next();
                    } else {
                        quote = None;
                    }
                }
            }
            None => match ch {
                '\'' | '"' | '`' => quote = Some(ch),
                '[' => quote = Some(']'),
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return text.get(open + 1..open + offset);
                    }
                }
                _ => {}
            },
        }
    }
    None
}

/// Split `text` on `separator` outside quotes and parentheses.
fn split_top_level(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        match quote {
            Some(active) => {
                if ch == active {
                    if active != ']' && chars.peek().is_some_and(|&(_, next)| next == active) {
                        chars.next();
                    } else {
                        quote = None;
                    }
                }
            }
            None => match ch {
                '\'' | '"' | '`' => quote = Some(ch),
                '[' => quote = Some(']'),
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ch if ch == separator && depth == 0 => {
                    parts.push(&text[start..offset]);
                    start = offset + ch.len_utf8();
                }
                _ => {}
            },
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Column names of an FTS declaration, without module options.
fn fts_column_names(args: &str) -> Vec<String> {
    let mut columns = Vec::new();
    for part in split_top_level(args, ',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        // Module options are `name=value`; a quoted identifier may contain
        // anything.
        if !part.starts_with('"')
            && !part.starts_with('\'')
            && !part.starts_with('`')
            && !part.starts_with('[')
            && part.contains('=')
        {
            continue;
        }
        let name = unquote_identifier(first_identifier(part));
        if !name.is_empty() {
            columns.push(name);
        }
    }
    columns
}

// --- damaged-database repair -------------------------------------------

/// What one damaged-database repair pass read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairReport {
    /// Pages scanned as b-tree pages.
    pub pages_read: usize,
    /// Pages that could not be used and were skipped.
    pub pages_skipped: usize,
    /// Records decoded from the pages that could be read.
    pub rows_recovered: usize,
}

impl<'a> Sqlite<'a> {
    /// Best-effort repair of a damaged database: scan every page, skip the
    /// corrupt ones and keep the rows of the rest, at most `limit` rows.
    pub fn repair(&self, limit: usize) -> RepairReport {
        self.repair_rows(limit).0
    }

    /// [`Sqlite::repair`] with the recovered rows, in page order.
    pub fn repair_rows(&self, limit: usize) -> (RepairReport, Vec<Vec<Value>>) {
        let limit = limit.min(MAX_ROWS);
        let mut report = RepairReport::default();
        let mut rows = Vec::new();
        let mut budget = RecoveryBudget::default();
        let mut touched = BTreeSet::new();
        let mut failed = Vec::new();
        for page in 1..=self.pages.min(MAX_RECOVERY_PAGES) {
            if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                break;
            }
            report.pages_read += 1;
            let Ok(tree) = self.btree_page(page) else {
                failed.push(page);
                continue;
            };
            let Ok(data) = self.page(page) else {
                failed.push(page);
                continue;
            };
            if !matches!(
                tree.kind,
                PageKind::LeafTable | PageKind::LeafIndex | PageKind::InteriorIndex
            ) {
                continue;
            }
            let mut page_rows = 0usize;
            let mut page_failures = 0usize;
            for &offset in &tree.cell_offsets {
                if rows.len() >= limit || budget.attempts >= MAX_RECOVERY_ATTEMPTS {
                    break;
                }
                match self.try_cell_tracked(
                    page,
                    data,
                    offset,
                    tree.kind,
                    &mut budget,
                    &mut touched,
                ) {
                    Some(values) => {
                        rows.push(values);
                        page_rows += 1;
                    }
                    None => page_failures += 1,
                }
            }
            if page_rows == 0 && page_failures > 0 {
                failed.push(page);
            }
        }
        report.rows_recovered = rows.len();
        report.pages_skipped = failed.iter().filter(|page| !touched.contains(page)).count();
        (report, rows)
    }

    /// Decode one candidate cell, recording the overflow pages it reads.
    fn try_cell_tracked(
        &self,
        page: u32,
        data: &[u8],
        offset: usize,
        kind: PageKind,
        budget: &mut RecoveryBudget,
        touched: &mut BTreeSet<u32>,
    ) -> Option<Vec<Value>> {
        if !budget.attempt() {
            return None;
        }
        // The child pointer of a damaged interior cell may be stale; only
        // the payload is recovered.
        let cell = self
            .read_cell_checked(page, data, kind, offset, false)
            .ok()?;
        if !budget.charge(cell.payload_size) {
            return None;
        }
        let payload = self.read_payload_tracked(&cell, touched).ok()?;
        let values = self.read_record(&payload).ok()?;
        if values.is_empty() {
            return None;
        }
        Some(values)
    }
}

// --- integrity check ----------------------------------------------------

/// One problem found by [`Sqlite::integrity_check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntegrityIssue {
    /// A page is reachable twice: a cycle or a page shared by two trees.
    PageCycle { page: u32 },
    /// A child page number is zero or beyond the database.
    InvalidPage { page: u32 },
    /// A cell pointer or cell payload lies outside its page.
    CellBounds { page: u32, offset: usize },
    /// Keys are not strictly increasing in b-tree order.
    KeyOrder { page: u32 },
    /// A page header or freeblock chain is inconsistent.
    MalformedPage { page: u32 },
    /// An overflow chain is broken or loops.
    OverflowChain { page: u32 },
    /// A freelist page is invalid or also reachable.
    Freelist { page: u32 },
    /// A page is neither reachable from a schema root nor on the freelist.
    OrphanPage { page: u32 },
}

/// Issues one integrity check records at most.
const MAX_INTEGRITY_ISSUES: usize = 1000;

/// A key compared in b-tree order.
enum IntegrityKey {
    Rowid(i64),
    Record(Vec<Value>),
}

impl<'a> Sqlite<'a> {
    /// Basic b-tree integrity checks: page cycles and sharing, child page
    /// ranges, cell bounds, key order and unreachable pages.
    ///
    /// This is a structural check, not SQLite's `PRAGMA integrity_check`:
    /// it does not verify every record's encoding, the freelist contents
    /// beyond its page numbers, or the schema's consistency with the pages.
    pub fn integrity_check(&self) -> Vec<IntegrityIssue> {
        let mut issues = Vec::new();
        let tables = match self.try_tables() {
            Ok(tables) => tables,
            Err(_) => {
                issues.push(IntegrityIssue::MalformedPage { page: 1 });
                return issues;
            }
        };
        let roots: BTreeSet<u32> = tables
            .iter()
            .filter(|table| matches!(table.kind, TableKind::Table | TableKind::Index))
            .map(|table| table.root_page)
            .filter(|&root| root != 0)
            .collect();
        let mut visited = BTreeSet::new();
        for root in std::iter::once(1).chain(roots) {
            if issues.len() >= MAX_INTEGRITY_ISSUES {
                break;
            }
            self.check_tree(root, &mut visited, &mut issues);
        }
        let mut free = BTreeSet::new();
        match self.freelist() {
            Ok(pages) => {
                for page in pages {
                    if visited.contains(&page) || !free.insert(page) {
                        push_issue(&mut issues, IntegrityIssue::Freelist { page });
                    }
                }
            }
            Err(_) => push_issue(
                &mut issues,
                IntegrityIssue::Freelist {
                    page: self.header.freelist_trunk,
                },
            ),
        }
        for page in 1..=self.pages {
            if issues.len() >= MAX_INTEGRITY_ISSUES {
                break;
            }
            if !visited.contains(&page) && !free.contains(&page) {
                push_issue(&mut issues, IntegrityIssue::OrphanPage { page });
            }
        }
        issues
    }

    /// Walk one b-tree in key order, checking pages, cells and keys.
    fn check_tree(&self, root: u32, visited: &mut BTreeSet<u32>, issues: &mut Vec<IntegrityIssue>) {
        enum Work {
            Page(u32),
            Cell {
                page: u32,
                offset: usize,
                kind: PageKind,
            },
        }
        if root == 0 || root > self.pages {
            push_issue(issues, IntegrityIssue::InvalidPage { page: root });
            return;
        }
        let mut stack = vec![Work::Page(root)];
        let mut last_key: Option<IntegrityKey> = None;
        while let Some(work) = stack.pop() {
            if issues.len() >= MAX_INTEGRITY_ISSUES || stack.len() > MAX_WORK_ITEMS {
                return;
            }
            match work {
                Work::Page(page) => {
                    if !visited.insert(page) {
                        push_issue(issues, IntegrityIssue::PageCycle { page });
                        continue;
                    }
                    let tree = match self.btree_page(page) {
                        Ok(tree) => tree,
                        Err(_) => {
                            push_issue(issues, IntegrityIssue::MalformedPage { page });
                            continue;
                        }
                    };
                    let data = match self.page(page) {
                        Ok(data) => data,
                        Err(_) => {
                            push_issue(issues, IntegrityIssue::MalformedPage { page });
                            continue;
                        }
                    };
                    match tree.kind {
                        PageKind::LeafTable | PageKind::LeafIndex => {
                            for &offset in tree.cell_offsets.iter().rev() {
                                stack.push(Work::Cell {
                                    page,
                                    offset,
                                    kind: tree.kind,
                                });
                            }
                        }
                        PageKind::InteriorTable | PageKind::InteriorIndex => {
                            let mut items = Vec::with_capacity(tree.cell_offsets.len() * 2 + 1);
                            for &offset in &tree.cell_offsets {
                                match be32_at(data, offset) {
                                    Some(child) if child != 0 && child <= self.pages => {
                                        items.push(Work::Page(child))
                                    }
                                    Some(child) => push_issue(
                                        issues,
                                        IntegrityIssue::InvalidPage { page: child },
                                    ),
                                    None => push_issue(
                                        issues,
                                        IntegrityIssue::CellBounds { page, offset },
                                    ),
                                }
                                items.push(Work::Cell {
                                    page,
                                    offset,
                                    kind: tree.kind,
                                });
                            }
                            if let Some(right) = tree.right_most {
                                items.push(Work::Page(right));
                            }
                            for item in items.into_iter().rev() {
                                stack.push(item);
                            }
                        }
                    }
                }
                Work::Cell { page, offset, kind } => {
                    match self.integrity_key(page, offset, kind, visited) {
                        Ok(key) => {
                            if let Some(previous) = &last_key {
                                if let Some(order) = compare_integrity_keys(previous, &key) {
                                    // A table interior cell repeats the largest
                                    // key of its left subtree, so equality is
                                    // legal only there.
                                    let bad = match order {
                                        std::cmp::Ordering::Less => false,
                                        std::cmp::Ordering::Equal => {
                                            kind != PageKind::InteriorTable
                                        }
                                        std::cmp::Ordering::Greater => true,
                                    };
                                    if bad {
                                        push_issue(issues, IntegrityIssue::KeyOrder { page });
                                    }
                                }
                            }
                            last_key = Some(key);
                        }
                        Err(issue) => push_issue(issues, issue),
                    }
                }
            }
        }
    }

    /// Decode the key of one cell, visiting overflow pages.
    fn integrity_key(
        &self,
        page: u32,
        offset: usize,
        kind: PageKind,
        visited: &mut BTreeSet<u32>,
    ) -> Result<IntegrityKey, IntegrityIssue> {
        let data = self
            .page(page)
            .map_err(|_| IntegrityIssue::MalformedPage { page })?;
        match kind {
            PageKind::LeafTable => {
                let mut pos = offset;
                let (_, used) =
                    read_varint(data, pos).ok_or(IntegrityIssue::CellBounds { page, offset })?;
                pos += used;
                let (rowid, _) =
                    read_varint(data, pos).ok_or(IntegrityIssue::CellBounds { page, offset })?;
                // Follow the payload's overflow chain so every page it uses
                // is accounted for.
                let cell = self
                    .read_cell(page, data, kind, offset)
                    .map_err(|_| IntegrityIssue::CellBounds { page, offset })?;
                self.read_payload_tracked(&cell, visited)
                    .map_err(|error| match error {
                        SqliteError::OverflowLoop(page) => IntegrityIssue::OverflowChain { page },
                        _ => IntegrityIssue::CellBounds { page, offset },
                    })?;
                Ok(IntegrityKey::Rowid(rowid as i64))
            }
            PageKind::InteriorTable => {
                let key = offset
                    .checked_add(4)
                    .ok_or(IntegrityIssue::CellBounds { page, offset })?;
                let (rowid, _) =
                    read_varint(data, key).ok_or(IntegrityIssue::CellBounds { page, offset })?;
                Ok(IntegrityKey::Rowid(rowid as i64))
            }
            PageKind::LeafIndex | PageKind::InteriorIndex => {
                let cell =
                    self.read_cell(page, data, kind, offset)
                        .map_err(|error| match error {
                            SqliteError::InvalidPage(child) => {
                                IntegrityIssue::InvalidPage { page: child }
                            }
                            _ => IntegrityIssue::CellBounds { page, offset },
                        })?;
                let payload =
                    self.read_payload_tracked(&cell, visited)
                        .map_err(|error| match error {
                            SqliteError::OverflowLoop(page) => {
                                IntegrityIssue::OverflowChain { page }
                            }
                            _ => IntegrityIssue::CellBounds { page, offset },
                        })?;
                let values = self
                    .read_record(&payload)
                    .map_err(|_| IntegrityIssue::CellBounds { page, offset })?;
                Ok(IntegrityKey::Record(values))
            }
        }
    }
}

fn push_issue(issues: &mut Vec<IntegrityIssue>, issue: IntegrityIssue) {
    if issues.len() < MAX_INTEGRITY_ISSUES {
        issues.push(issue);
    }
}

/// Compare two keys of the same b-tree, `None` across key types.
fn compare_integrity_keys(a: &IntegrityKey, b: &IntegrityKey) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (IntegrityKey::Rowid(a), IntegrityKey::Rowid(b)) => Some(a.cmp(b)),
        (IntegrityKey::Record(a), IntegrityKey::Record(b)) => {
            let mut left = a.iter();
            let mut right = b.iter();
            loop {
                match (left.next(), right.next()) {
                    (Some(a), Some(b)) => {
                        let order = compare_values(a, b);
                        if order != std::cmp::Ordering::Equal {
                            return Some(order);
                        }
                    }
                    (None, None) => return Some(std::cmp::Ordering::Equal),
                    (None, Some(_)) => return Some(std::cmp::Ordering::Less),
                    (Some(_), None) => return Some(std::cmp::Ordering::Greater),
                }
            }
        }
        _ => None,
    }
}

/// Compare values with SQLite's storage-class ordering.
fn compare_values(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let rank = |value: &Value| match value {
        Value::Null => 0,
        Value::Integer(_) | Value::Real(_) => 1,
        Value::Text(_) => 2,
        Value::Blob(_) => 3,
    };
    let (rank_a, rank_b) = (rank(a), rank(b));
    if rank_a != rank_b {
        return rank_a.cmp(&rank_b);
    }
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Integer(a), Value::Integer(b)) => a.cmp(b),
        (Value::Real(a), Value::Real(b)) => a.partial_cmp(b).unwrap_or(Ordering::Equal),
        (Value::Integer(a), Value::Real(b)) => (*a as f64)
            .partial_cmp(b)
            .unwrap_or(Ordering::Equal)
            .then(Ordering::Less),
        (Value::Real(a), Value::Integer(b)) => a
            .partial_cmp(&(*b as f64))
            .unwrap_or(Ordering::Equal)
            .then(Ordering::Greater),
        (Value::Text(a), Value::Text(b)) => a.cmp(b),
        (Value::Blob(a), Value::Blob(b)) => a.cmp(b),
        _ => Ordering::Equal,
    }
}

// --- chat application artifacts ---------------------------------------

/// Messages one chat extraction returns at most.
pub const MAX_CHAT_MESSAGES: usize = 100_000;
/// Bytes kept per chat text field; longer values are truncated.
pub const MAX_CHAT_TEXT: usize = 64 * 1024;
/// Warnings one extraction records at most.
const MAX_CHAT_WARNINGS: usize = 32;
/// The earliest timestamp treated as plausible when recovering rows.
const MIN_PLAUSIBLE_TIMESTAMP: i64 = 1_000_000_000;
/// The latest timestamp treated as plausible, covering seconds and
/// milliseconds.
const MAX_PLAUSIBLE_TIMESTAMP: i64 = 99_999_999_999_999;

/// A chat application recognised from a database's table names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChatApp {
    /// WhatsApp Android `msgstore.db`.
    WhatsApp,
    /// Signal Android `signal.db`.
    Signal,
    /// Telegram Desktop `cache4.db`, or a SQLite file found in `tdata`.
    Telegram,
    /// A database with generic message tables.
    Generic,
}

impl ChatApp {
    /// Stable lower-case identifier, used in JSONL.
    pub fn id(self) -> &'static str {
        match self {
            ChatApp::WhatsApp => "whatsapp",
            ChatApp::Signal => "signal",
            ChatApp::Telegram => "telegram",
            ChatApp::Generic => "generic",
        }
    }

    /// Human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            ChatApp::WhatsApp => "WhatsApp",
            ChatApp::Signal => "Signal",
            ChatApp::Telegram => "Telegram",
            ChatApp::Generic => "generic chat",
        }
    }
}

/// Which side of a conversation a message came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChatDirection {
    Incoming,
    Outgoing,
    #[default]
    Unknown,
}

impl ChatDirection {
    /// Stable lower-case identifier, used in JSONL.
    pub fn id(self) -> &'static str {
        match self {
            ChatDirection::Incoming => "incoming",
            ChatDirection::Outgoing => "outgoing",
            ChatDirection::Unknown => "unknown",
        }
    }
}

/// One message read from a chat database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatMessage {
    pub app: ChatApp,
    /// Conversation or thread identifier/name, when the table records one.
    pub chat: Option<String>,
    /// Sender address, name or numeric id.
    pub sender: Option<String>,
    /// Timestamp exactly as stored: seconds for Telegram, milliseconds for
    /// WhatsApp and Signal.
    pub timestamp: Option<i64>,
    /// Message text, truncated to the extraction's text cap.
    pub body: String,
    /// Attachment path, MIME type or media type, when recorded.
    pub attachment: Option<String>,
    pub direction: ChatDirection,
    /// Whether the row is flagged deleted or was recovered from free space.
    pub deleted: bool,
}

/// The messages extracted from one database.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChatExtract {
    /// The recognised application, or `None` when the schema is unknown.
    pub app: Option<ChatApp>,
    pub messages: Vec<ChatMessage>,
    /// Problems that did not stop the extraction, such as an unknown schema
    /// or a skipped table.
    pub warnings: Vec<String>,
}

/// Caps and recovery settings for one chat extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChatOptions {
    /// Messages to return at most; capped by [`MAX_CHAT_MESSAGES`].
    pub limit: usize,
    /// Bytes kept per text field; capped by [`MAX_CHAT_TEXT`].
    pub max_text: usize,
    /// Also recover deleted rows from free space.
    pub recover_deleted: bool,
}

impl Default for ChatOptions {
    fn default() -> Self {
        Self {
            limit: DEFAULT_ROW_LIMIT,
            max_text: MAX_CHAT_TEXT,
            recover_deleted: false,
        }
    }
}

/// A failure while extracting chat messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatError {
    /// The database could not be read.
    Sqlite(SqliteError),
    /// A column index is outside the values of the decoded row.
    MissingColumn { index: usize, columns: usize },
}

impl fmt::Display for ChatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChatError::Sqlite(error) => write!(f, "{error}"),
            ChatError::MissingColumn { index, columns } => {
                write!(
                    f,
                    "column {index} is beyond the {columns} values in the row"
                )
            }
        }
    }
}

impl std::error::Error for ChatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ChatError::Sqlite(error) => Some(error),
            ChatError::MissingColumn { .. } => None,
        }
    }
}

impl From<SqliteError> for ChatError {
    fn from(error: SqliteError) -> Self {
        ChatError::Sqlite(error)
    }
}

/// Read column `index` of a decoded row, reporting an out-of-range index
/// instead of panicking.
pub fn chat_column(row: &[Value], index: usize) -> Result<&Value, ChatError> {
    row.get(index).ok_or(ChatError::MissingColumn {
        index,
        columns: row.len(),
    })
}

/// How a direction column encodes the side of a message.
#[derive(Clone, Copy)]
enum DirectionRule {
    /// A non-zero value means outgoing; the first present column wins.
    Boolean(&'static [&'static str]),
    /// One of these values means outgoing; any other known value is incoming.
    Codes {
        column: &'static str,
        outgoing: &'static [i64],
    },
}

/// Column names tried for each field of a message table, in order.
#[derive(Clone, Copy)]
struct ChatColumns {
    chat: &'static [&'static str],
    sender: &'static [&'static str],
    timestamp: &'static [&'static str],
    body: &'static [&'static str],
    attachment: &'static [&'static str],
    direction: Option<DirectionRule>,
    deleted: &'static [&'static str],
}

/// One table holding chat messages.
struct ChatTableSpec {
    table: &'static str,
    columns: ChatColumns,
}

/// One chat application: the table groups that identify it and where its
/// messages live. Adding an application means adding one row to
/// [`CHAT_APPS`].
struct ChatAppSpec {
    app: ChatApp,
    /// Any one of these groups identifies the app; all tables in a group must
    /// be present.
    signatures: &'static [&'static [&'static str]],
    tables: &'static [ChatTableSpec],
}

/// Columns shared by generic message tables.
const GENERIC_COLUMNS: ChatColumns = ChatColumns {
    chat: &[
        "chat",
        "chat_id",
        "conversation",
        "conversation_id",
        "thread_id",
        "room",
    ],
    sender: &[
        "sender",
        "sender_id",
        "from",
        "author",
        "user",
        "user_id",
        "address",
        "person",
    ],
    timestamp: &["timestamp", "date", "time", "created_at", "sent_at", "ts"],
    body: &["body", "text", "content", "message", "data"],
    attachment: &[
        "attachment",
        "media",
        "file",
        "filename",
        "file_path",
        "mime_type",
        "content_type",
    ],
    direction: Some(DirectionRule::Boolean(&[
        "from_me",
        "is_from_me",
        "outgoing",
        "sent",
    ])),
    deleted: &["deleted", "is_deleted", "deleted_at"],
};

/// The application schemas, in detection priority order. Each row names one
/// application and the message tables it uses.
const CHAT_APPS: &[ChatAppSpec] = &[
    ChatAppSpec {
        app: ChatApp::WhatsApp,
        signatures: &[&["message", "jid"]],
        tables: &[ChatTableSpec {
            table: "message",
            columns: ChatColumns {
                chat: &["chat_row_id"],
                sender: &["sender_jid_row_id"],
                timestamp: &["timestamp", "received_timestamp", "send_timestamp"],
                body: &["text_data", "media_caption"],
                attachment: &["media_mime_type", "media_wa_type", "file_path"],
                direction: Some(DirectionRule::Boolean(&["from_me"])),
                deleted: &["revoked", "deleted"],
            },
        }],
    },
    ChatAppSpec {
        app: ChatApp::Signal,
        signatures: &[&["sms", "thread"]],
        tables: &[
            ChatTableSpec {
                table: "sms",
                columns: ChatColumns {
                    chat: &["thread_id"],
                    sender: &["address", "person"],
                    timestamp: &["date", "date_sent"],
                    body: &["body", "subject"],
                    attachment: &[],
                    direction: Some(DirectionRule::Codes {
                        column: "type",
                        outgoing: &[2],
                    }),
                    deleted: &["deleted"],
                },
            },
            ChatTableSpec {
                table: "mms",
                columns: ChatColumns {
                    chat: &["thread_id"],
                    sender: &["address"],
                    timestamp: &["date", "date_received"],
                    body: &["body", "subject"],
                    attachment: &["content_type"],
                    direction: Some(DirectionRule::Codes {
                        column: "msg_box",
                        outgoing: &[2, 4],
                    }),
                    deleted: &["deleted"],
                },
            },
        ],
    },
    ChatAppSpec {
        app: ChatApp::Telegram,
        signatures: &[&["messages", "chats"]],
        tables: &[ChatTableSpec {
            table: "messages",
            columns: ChatColumns {
                chat: &["dialog_id", "peer_id", "chat_id"],
                sender: &["from_id", "post_author"],
                timestamp: &["date"],
                body: &["text", "message"],
                attachment: &["media"],
                direction: None,
                deleted: &["deleted"],
            },
        }],
    },
    ChatAppSpec {
        app: ChatApp::Generic,
        signatures: &[&["messages"], &["message"]],
        tables: &[
            ChatTableSpec {
                table: "messages",
                columns: GENERIC_COLUMNS,
            },
            ChatTableSpec {
                table: "message",
                columns: GENERIC_COLUMNS,
            },
        ],
    },
];

/// Recognise the chat application whose tables are present in `tables`.
pub fn detect_chat_app(tables: &[Table]) -> Option<ChatApp> {
    let present = |name: &str| {
        tables
            .iter()
            .any(|table| table.kind == TableKind::Table && table.name == name)
    };
    CHAT_APPS
        .iter()
        .find(|spec| {
            spec.signatures
                .iter()
                .any(|group| group.iter().all(|name| present(name)))
        })
        .map(|spec| spec.app)
}

impl<'a> Sqlite<'a> {
    /// The chat application whose tables this database has, if any.
    pub fn chat_app(&self) -> Option<ChatApp> {
        detect_chat_app(&self.tables())
    }

    /// Extract chat messages from the application's message tables.
    ///
    /// `limit` is capped by [`MAX_CHAT_MESSAGES`] and text fields by
    /// [`MAX_CHAT_TEXT`]. An unrecognised schema yields an empty extraction
    /// with a warning. Deleted rows are not read; use
    /// [`Sqlite::extract_chat_with_recovery`] for those.
    pub fn extract_chat(&self, limit: usize) -> Result<ChatExtract, ChatError> {
        self.extract_chat_with_options(&ChatOptions {
            limit,
            ..ChatOptions::default()
        })
    }

    /// Extract chat messages, also recovering deleted ones from freelist
    /// pages, freeblocks and unallocated space.
    pub fn extract_chat_with_recovery(&self, limit: usize) -> Result<ChatExtract, ChatError> {
        self.extract_chat_with_options(&ChatOptions {
            limit,
            recover_deleted: true,
            ..ChatOptions::default()
        })
    }

    /// Extract chat messages with explicit caps and recovery settings.
    pub fn extract_chat_with_options(
        &self,
        options: &ChatOptions,
    ) -> Result<ChatExtract, ChatError> {
        let tables = self.try_tables().map_err(ChatError::Sqlite)?;
        let Some(app) = detect_chat_app(&tables) else {
            return Ok(ChatExtract {
                app: None,
                messages: Vec::new(),
                warnings: vec!["no known chat application schema in this database".to_string()],
            });
        };
        let Some(spec) = CHAT_APPS.iter().find(|spec| spec.app == app) else {
            return Ok(ChatExtract {
                app: Some(app),
                messages: Vec::new(),
                warnings: vec![format!("{} has no message schema", app.label())],
            });
        };
        let limit = options.limit.min(MAX_CHAT_MESSAGES);
        let max_text = options.max_text.min(MAX_CHAT_TEXT);
        let mut extract = ChatExtract {
            app: Some(app),
            messages: Vec::new(),
            warnings: Vec::new(),
        };
        let mut seen = BTreeSet::new();

        for table_spec in spec.tables {
            if extract.messages.len() >= limit {
                break;
            }
            let Some(table) = tables.iter().find(|table| {
                table.kind == TableKind::Table && table.name.as_str() == table_spec.table
            }) else {
                continue;
            };
            let Some(sql) = table.sql.as_deref() else {
                push_warning(
                    &mut extract,
                    format!(
                        "table {} has no CREATE TABLE statement; skipped",
                        table.name
                    ),
                );
                continue;
            };
            let layout = table_columns(sql);
            if layout.is_empty() {
                push_warning(
                    &mut extract,
                    format!("table {} has no readable column list; skipped", table.name),
                );
                continue;
            }
            let rows = self
                .rows(table, limit - extract.messages.len())
                .map_err(ChatError::Sqlite)?;
            for values in &rows {
                match message_from_row(app, table_spec, &layout, values, max_text, false) {
                    Ok(Some(message)) => {
                        if seen.insert(message_key(&message)) {
                            extract.messages.push(message);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        push_warning(&mut extract, format!("{}: {error}", table_spec.table));
                    }
                }
            }
        }

        if options.recover_deleted && extract.messages.len() < limit {
            let layouts: Vec<(&ChatTableSpec, Vec<String>)> = spec
                .tables
                .iter()
                .filter_map(|table_spec| {
                    let table = tables.iter().find(|table| {
                        table.kind == TableKind::Table && table.name.as_str() == table_spec.table
                    })?;
                    let layout = table_columns(table.sql.as_deref()?);
                    (!layout.is_empty()).then_some((table_spec, layout))
                })
                .collect();
            if !layouts.is_empty() {
                let remaining = limit - extract.messages.len();
                // Recovery yields rows from every table, so read more
                // candidates than the messages still wanted.
                let recovery_limit = remaining
                    .saturating_mul(4)
                    .clamp(remaining.max(64), MAX_CHAT_MESSAGES);
                let recovered = self
                    .recover_rows(recovery_limit)
                    .map_err(ChatError::Sqlite)?;
                'recovered: for row in recovered {
                    let Some(message) = recovered_message(app, &layouts, &row.values, max_text)
                    else {
                        continue;
                    };
                    if seen.insert(message_key(&message)) {
                        extract.messages.push(message);
                        if extract.messages.len() >= limit {
                            break 'recovered;
                        }
                    }
                }
            }
        }
        Ok(extract)
    }
}

impl ChatMessage {
    /// The message as one JSON object, with a stable field order.
    pub fn to_json(&self) -> String {
        let timestamp = self
            .timestamp
            .map_or_else(|| "null".to_string(), |value| value.to_string());
        format!(
            "{{\"app\":{},\"chat\":{},\"sender\":{},\"timestamp\":{},\"body\":{},\"attachment\":{},\"direction\":{},\"deleted\":{}}}",
            json_string(self.app.id()),
            json_option(&self.chat),
            json_option(&self.sender),
            timestamp,
            json_string(&self.body),
            json_option(&self.attachment),
            json_string(self.direction.id()),
            self.deleted,
        )
    }
}

impl ChatExtract {
    /// One JSON object per message, each on its own line.
    pub fn jsonl(&self) -> String {
        let mut out = String::new();
        for message in &self.messages {
            out.push_str(&message.to_json());
            out.push('\n');
        }
        out
    }

    /// A human-readable summary with one line per message and the warnings.
    pub fn text_summary(&self) -> String {
        let mut out = String::new();
        match self.app {
            Some(app) => out.push_str(&format!("app: {}\n", app.label())),
            None => out.push_str("app: unknown\n"),
        }
        let deleted = self
            .messages
            .iter()
            .filter(|message| message.deleted)
            .count();
        out.push_str(&format!(
            "messages: {} ({deleted} deleted)\n",
            self.messages.len()
        ));
        for message in &self.messages {
            let timestamp = message
                .timestamp
                .map_or_else(|| "-".to_string(), |value| value.to_string());
            let attachment = message
                .attachment
                .as_deref()
                .map(|value| format!(" [{value}]"))
                .unwrap_or_default();
            let deleted = if message.deleted { " (deleted)" } else { "" };
            out.push_str(&format!(
                "[{timestamp}] {} {} {}: {}{attachment}{deleted}\n",
                message.chat.as_deref().unwrap_or("-"),
                message.sender.as_deref().unwrap_or("-"),
                message.direction.id(),
                message.body,
            ));
        }
        for warning in &self.warnings {
            out.push_str(&format!("warning: {warning}\n"));
        }
        out
    }
}

/// The fields that identify a message, used to drop duplicates between the
/// live rows and recovered ones.
type MessageKey = (
    ChatApp,
    Option<String>,
    Option<String>,
    Option<i64>,
    String,
    Option<String>,
    ChatDirection,
);

fn message_key(message: &ChatMessage) -> MessageKey {
    (
        message.app,
        message.chat.clone(),
        message.sender.clone(),
        message.timestamp,
        message.body.clone(),
        message.attachment.clone(),
        message.direction,
    )
}

fn push_warning(extract: &mut ChatExtract, warning: String) {
    if extract.warnings.len() < MAX_CHAT_WARNINGS {
        extract.warnings.push(warning);
    }
}

/// Decode one row as a message, trying each mapped table in turn and
/// accepting only recovered rows that look like real messages.
fn recovered_message(
    app: ChatApp,
    layouts: &[(&ChatTableSpec, Vec<String>)],
    values: &[Value],
    max_text: usize,
) -> Option<ChatMessage> {
    for (table_spec, layout) in layouts {
        let Ok(Some(message)) = message_from_row(app, table_spec, layout, values, max_text, true)
        else {
            continue;
        };
        if plausible_recovered_message(&message) {
            return Some(message);
        }
    }
    None
}

fn plausible_recovered_message(message: &ChatMessage) -> bool {
    let Some(timestamp) = message.timestamp else {
        return false;
    };
    (MIN_PLAUSIBLE_TIMESTAMP..=MAX_PLAUSIBLE_TIMESTAMP).contains(&timestamp)
        && (!message.body.is_empty() || message.attachment.is_some())
}

#[allow(clippy::too_many_arguments)]
fn message_from_row(
    app: ChatApp,
    spec: &ChatTableSpec,
    layout: &[String],
    values: &[Value],
    max_text: usize,
    deleted: bool,
) -> Result<Option<ChatMessage>, ChatError> {
    let columns = &spec.columns;
    let chat = text_column(values, layout, columns.chat, max_text)?;
    let sender = text_column(values, layout, columns.sender, max_text)?;
    let timestamp = integer_column(values, layout, columns.timestamp)?;
    let body = text_column(values, layout, columns.body, max_text)?.unwrap_or_default();
    let attachment = text_column(values, layout, columns.attachment, max_text)?;
    let direction = direction_column(values, layout, columns.direction)?;
    let deleted = deleted || flag_column(values, layout, columns.deleted)?;
    if chat.is_none()
        && sender.is_none()
        && timestamp.is_none()
        && body.is_empty()
        && attachment.is_none()
    {
        return Ok(None);
    }
    Ok(Some(ChatMessage {
        app,
        chat,
        sender,
        timestamp,
        body,
        attachment,
        direction,
        deleted,
    }))
}

/// The index of the first column named by `names` that the table has.
fn column_index(layout: &[String], names: &[&str]) -> Option<usize> {
    names
        .iter()
        .find_map(|name| layout.iter().position(|column| column.as_str() == *name))
}

fn column_value<'a>(
    values: &'a [Value],
    layout: &[String],
    names: &[&str],
) -> Result<Option<&'a Value>, ChatError> {
    let Some(index) = column_index(layout, names) else {
        return Ok(None);
    };
    chat_column(values, index).map(Some)
}

fn text_column(
    values: &[Value],
    layout: &[String],
    names: &[&str],
    max_text: usize,
) -> Result<Option<String>, ChatError> {
    Ok(column_value(values, layout, names)?
        .and_then(value_text)
        .map(|text| truncate_text(text, max_text)))
}

fn integer_column(
    values: &[Value],
    layout: &[String],
    names: &[&str],
) -> Result<Option<i64>, ChatError> {
    Ok(column_value(values, layout, names)?.and_then(value_integer))
}

fn direction_column(
    values: &[Value],
    layout: &[String],
    rule: Option<DirectionRule>,
) -> Result<ChatDirection, ChatError> {
    let Some(rule) = rule else {
        return Ok(ChatDirection::Unknown);
    };
    match rule {
        DirectionRule::Boolean(names) => match column_value(values, layout, names)? {
            Some(Value::Integer(number)) if *number != 0 => Ok(ChatDirection::Outgoing),
            Some(Value::Integer(_)) => Ok(ChatDirection::Incoming),
            Some(value) if value_truthy(value) => Ok(ChatDirection::Outgoing),
            Some(_) | None => Ok(ChatDirection::Unknown),
        },
        DirectionRule::Codes { column, outgoing } => {
            match column_value(values, layout, &[column])?.and_then(value_integer) {
                Some(code) if outgoing.contains(&code) => Ok(ChatDirection::Outgoing),
                Some(_) => Ok(ChatDirection::Incoming),
                None => Ok(ChatDirection::Unknown),
            }
        }
    }
}

fn flag_column(values: &[Value], layout: &[String], names: &[&str]) -> Result<bool, ChatError> {
    Ok(column_value(values, layout, names)?.is_some_and(value_truthy))
}

fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::Text(text) if !text.is_empty() => Some(text.clone()),
        Value::Integer(number) => Some(number.to_string()),
        Value::Real(number) => Some(number.to_string()),
        _ => None,
    }
}

fn value_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        Value::Real(number) if number.is_finite() => Some(*number as i64),
        Value::Text(text) => text.trim().parse().ok(),
        _ => None,
    }
}

fn value_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Integer(number) => *number != 0,
        Value::Real(number) => *number != 0.0,
        Value::Text(text) => {
            !text.is_empty()
                && text != "0"
                && !text.eq_ignore_ascii_case("false")
                && !text.eq_ignore_ascii_case("null")
        }
        Value::Blob(blob) => !blob.is_empty(),
    }
}

/// Cut `text` to at most `max` bytes, on a character boundary.
fn truncate_text(mut text: String, max: usize) -> String {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn json_option(text: &Option<String>) -> String {
    match text {
        Some(text) => json_string(text),
        None => "null".to_string(),
    }
}

/// Column names of a table, in record order, parsed from its CREATE TABLE
/// statement. Table constraints are skipped and quoted names are unquoted.
fn table_columns(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let mut columns = Vec::new();
    let mut depth = 0usize;
    let mut start = open + 1;
    let mut quote: Option<char> = None;
    let mut chars = sql[open..].char_indices().peekable();
    while let Some((offset, ch)) = chars.next() {
        let position = open + offset;
        match quote {
            Some(active) => {
                if ch == active {
                    if active != ']' && chars.peek().is_some_and(|&(_, next)| next == active) {
                        chars.next();
                    } else {
                        quote = None;
                    }
                }
            }
            None => match ch {
                '\'' | '"' | '`' => quote = Some(ch),
                '[' => quote = Some(']'),
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        push_column(&mut columns, &sql[start..position]);
                        break;
                    }
                }
                ',' if depth == 1 => {
                    push_column(&mut columns, &sql[start..position]);
                    start = position + 1;
                }
                _ => {}
            },
        }
    }
    columns
}

fn push_column(columns: &mut Vec<String>, part: &str) {
    let name = unquote_identifier(first_identifier(part));
    if name.is_empty() {
        return;
    }
    if matches!(
        name.to_ascii_uppercase().as_str(),
        "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN" | "CONSTRAINT"
    ) {
        return;
    }
    columns.push(name.to_ascii_lowercase());
}

/// The leading identifier of a column definition or table constraint.
fn first_identifier(part: &str) -> &str {
    let part = part.trim();
    let Some(first) = part.chars().next() else {
        return "";
    };
    match first {
        quote @ ('"' | '\'' | '`') => {
            let mut chars = part[1..].char_indices();
            while let Some((index, ch)) = chars.next() {
                if ch != quote {
                    continue;
                }
                if chars.clone().next().is_some_and(|(_, next)| next == quote) {
                    chars.next();
                    continue;
                }
                return &part[..1 + index + ch.len_utf8()];
            }
            part
        }
        '[' => {
            let end = part.find(']').map_or(part.len(), |index| index + 1);
            &part[..end]
        }
        _ => {
            let end = part
                .find(|ch: char| ch.is_whitespace() || ch == '(')
                .unwrap_or(part.len());
            &part[..end]
        }
    }
}

fn unquote_identifier(name: &str) -> String {
    let name = name.trim();
    let Some(first) = name.chars().next() else {
        return String::new();
    };
    let Some(last) = name.chars().last() else {
        return String::new();
    };
    if name.len() < 2
        || !matches!(
            (first, last),
            ('"', '"') | ('\'', '\'') | ('`', '`') | ('[', ']')
        )
    {
        return name.to_string();
    }
    let inner = &name[first.len_utf8()..name.len() - last.len_utf8()];
    let doubled = format!("{first}{first}");
    inner.replace(&doubled, &first.to_string())
}

/// Decode a SQLite varint (up to 9 bytes, big-endian 7-bit groups).
fn read_varint(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut value: u64 = 0;
    for index in 0..9 {
        let byte = *bytes.get(offset.checked_add(index)?)?;
        if index == 8 {
            return Some(((value << 8) | u64::from(byte), 9));
        }
        value = (value << 7) | u64::from(byte & 0x7F);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// Big-endian signed integer of 1 to 8 bytes, sign-extended.
fn be_signed_int(bytes: &[u8]) -> i64 {
    let mut value: i64 = 0;
    for &byte in bytes {
        value = (value << 8) | i64::from(byte);
    }
    let bits = 8 * bytes.len() as u32;
    if bits < 64 && value & (1 << (bits - 1)) != 0 {
        value -= 1 << bits;
    }
    value
}

fn be16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn be32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Which free-space sources a recovery call reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryMode {
    Freelist,
    Deleted,
    Both,
}

/// Work limits shared by one recovery call.
#[derive(Default)]
struct RecoveryBudget {
    attempts: usize,
    bytes: usize,
}

impl RecoveryBudget {
    /// Take one candidate attempt; false once the cap is reached.
    fn attempt(&mut self) -> bool {
        if self.attempts >= MAX_RECOVERY_ATTEMPTS {
            return false;
        }
        self.attempts += 1;
        true
    }

    /// Reserve payload bytes; false when the byte cap would be exceeded.
    fn charge(&mut self, bytes: usize) -> bool {
        match self.bytes.checked_add(bytes) {
            Some(total) if total <= MAX_RECOVERED_BYTES => {
                self.bytes = total;
                true
            }
            _ => false,
        }
    }
}

/// Decode a SQLite varint at `offset`, returning the value and its length.
///
/// A varint is up to nine bytes of big-endian 7-bit groups; the ninth byte
/// contributes all eight bits.
pub fn decode_varint(bytes: &[u8], offset: usize) -> Option<(u64, usize)> {
    read_varint(bytes, offset)
}

/// Cumulative WAL checksum over `data`, which must be a whole number of
/// 8-byte pairs. `big_endian` selects the word order declared by the WAL
/// magic.
fn wal_checksum(big_endian: bool, mut sum1: u32, mut sum2: u32, data: &[u8]) -> Option<(u32, u32)> {
    if !data.len().is_multiple_of(8) {
        return None;
    }
    for pair in data.chunks_exact(8) {
        let word = |bytes: &[u8]| -> u32 {
            let bytes = [bytes[0], bytes[1], bytes[2], bytes[3]];
            if big_endian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            }
        };
        let first = word(&pair[..4]);
        let second = word(&pair[4..]);
        sum1 = sum1.wrapping_add(first).wrapping_add(sum2);
        sum2 = sum2.wrapping_add(second).wrapping_add(sum1);
    }
    Some((sum1, sum2))
}

/// Checksum of one rollback journal record: the nonce plus one byte every 200
/// bytes from `page_size - 200` down, exactly as the SQLite pager computes it.
fn journal_checksum(data: &[u8], nonce: u32) -> u32 {
    let mut sum = nonce;
    let mut index = data.len();
    while index > 200 {
        index -= 200;
        sum = sum.wrapping_add(u32::from(data[index]));
    }
    sum
}

// --- Windows activity history (ActivitiesCache.db) ---------------------

/// Activities one extraction returns at most.
pub const MAX_ACTIVITIES: usize = 100_000;
/// Bytes kept per activity text field; longer values are truncated.
pub const MAX_ACTIVITY_TEXT: usize = 64 * 1024;
/// Largest payload JSON parsed for one activity; bigger payloads are skipped.
pub const MAX_ACTIVITY_PAYLOAD: usize = 1024 * 1024;
/// Warnings one activity extraction records at most.
const MAX_ACTIVITY_WARNINGS: usize = 32;
/// Nesting depth accepted in a payload JSON document.
const MAX_JSON_DEPTH: usize = 32;
/// 100 ns ticks in a second, the FILETIME resolution.
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;
/// Seconds from the FILETIME epoch (1601-01-01) to the Unix epoch.
const FILETIME_UNIX_EPOCH_SECONDS: i128 = 11_644_473_600;
/// The `OperationType` of a deleted activity in `ActivityOperation`.
const ACTIVITY_OPERATION_DELETE: i64 = 3;

/// One Windows activity (Timeline) record.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActivityRecord {
    /// `AppId` or `PackageId` of the application, or a package name from
    /// `Activity_PackageId`.
    pub app: Option<String>,
    /// Executable path, from the row or the payload.
    pub executable: Option<String>,
    /// Display text from the payload, or its command line when it has none.
    pub title: Option<String>,
    /// Start time as Unix seconds, converted from FILETIME.
    pub start: Option<i64>,
    /// End time as Unix seconds, converted from FILETIME.
    pub end: Option<i64>,
    /// Last modification time as Unix seconds, converted from FILETIME.
    pub last_modified: Option<i64>,
    /// The `ActivityType` code as stored.
    pub activity_type: Option<i64>,
    /// Clipboard content from `ClipboardPayload`.
    pub clipboard: Option<String>,
}

impl ActivityRecord {
    /// The record as one JSON object, with a stable field order.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"app\":{},\"executable\":{},\"title\":{},\"start\":{},\"end\":{},\"last_modified\":{},\"activity_type\":{},\"clipboard\":{}}}",
            json_option(&self.app),
            json_option(&self.executable),
            json_option(&self.title),
            json_i64(self.start),
            json_i64(self.end),
            json_i64(self.last_modified),
            json_i64(self.activity_type),
            json_option(&self.clipboard),
        )
    }
}

/// An optional integer as a JSON literal.
fn json_i64(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_string(), |value| value.to_string())
}

/// A failure while extracting Windows activities.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivityError {
    /// The database could not be read.
    Sqlite(SqliteError),
    /// A column mapped from the schema is beyond the values of the decoded
    /// row, which a truncated record can leave short.
    MissingColumn { index: usize, columns: usize },
}

impl fmt::Display for ActivityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActivityError::Sqlite(error) => write!(f, "{error}"),
            ActivityError::MissingColumn { index, columns } => {
                write!(
                    f,
                    "column {index} is beyond the {columns} values in the row"
                )
            }
        }
    }
}

impl std::error::Error for ActivityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ActivityError::Sqlite(error) => Some(error),
            ActivityError::MissingColumn { .. } => None,
        }
    }
}

impl From<SqliteError> for ActivityError {
    fn from(error: SqliteError) -> Self {
        ActivityError::Sqlite(error)
    }
}

/// Caps and recovery settings for one activity extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivityOptions {
    /// Records to return at most; capped by [`MAX_ACTIVITIES`].
    pub limit: usize,
    /// Bytes kept per text field; capped by [`MAX_ACTIVITY_TEXT`].
    pub max_text: usize,
    /// Also read delete operations and recover deleted rows from free space.
    pub recover_deleted: bool,
}

impl Default for ActivityOptions {
    fn default() -> Self {
        Self {
            limit: MAX_ACTIVITIES,
            max_text: MAX_ACTIVITY_TEXT,
            recover_deleted: false,
        }
    }
}

/// The activities extracted from one database.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActivityExtract {
    pub records: Vec<ActivityRecord>,
    /// Records read from `ActivityOperation` or recovered from free space.
    pub recovered: usize,
    /// Problems that did not stop the extraction.
    pub warnings: Vec<String>,
}

impl ActivityExtract {
    /// One JSON object per record, each on its own line.
    pub fn jsonl(&self) -> String {
        let mut out = String::new();
        for record in &self.records {
            out.push_str(&record.to_json());
            out.push('\n');
        }
        out
    }

    /// A human-readable summary with one line per record and the warnings.
    pub fn text_summary(&self) -> String {
        let mut out = format!(
            "activities: {} ({} recovered)\n",
            self.records.len(),
            self.recovered
        );
        for record in &self.records {
            let timestamp = record
                .start
                .map_or_else(|| "-".to_string(), |value| value.to_string());
            out.push_str(&format!(
                "[{timestamp}] {} {}: {}\n",
                record.app.as_deref().unwrap_or("-"),
                record.executable.as_deref().unwrap_or("-"),
                record.title.as_deref().unwrap_or("-"),
            ));
            if let Some(clipboard) = &record.clipboard {
                out.push_str(&format!("    clipboard: {}\n", one_line(clipboard)));
            }
        }
        for warning in &self.warnings {
            out.push_str(&format!("warning: {warning}\n"));
        }
        out
    }
}

/// Column names tried for each field of an activity table, in order.
#[derive(Clone, Copy)]
struct ActivityColumns {
    id: &'static [&'static str],
    app: &'static [&'static str],
    executable: &'static [&'static str],
    activity_type: &'static [&'static str],
    start: &'static [&'static str],
    end: &'static [&'static str],
    last_modified: &'static [&'static str],
    payload: &'static [&'static str],
    clipboard: &'static [&'static str],
    operation_type: &'static [&'static str],
}

/// One table holding activities or pending activity operations.
#[derive(Clone, Copy)]
struct ActivityTableSpec {
    table: &'static str,
    /// Rows are pending or recovered versions of activities, counted in
    /// [`ActivityExtract::recovered`].
    recovered: bool,
    columns: ActivityColumns,
}

const ACTIVITY_TABLE: ActivityTableSpec = ActivityTableSpec {
    table: "activity",
    recovered: false,
    columns: ActivityColumns {
        id: &["id"],
        app: &["appid", "packageid"],
        executable: &["executable"],
        activity_type: &["activitytype"],
        start: &["starttime"],
        end: &["endtime"],
        last_modified: &["lastmodifiedtime", "lastmodifiedonclient"],
        payload: &["payload"],
        clipboard: &["clipboardpayload"],
        operation_type: &[],
    },
};

const ACTIVITY_OPERATION_TABLE: ActivityTableSpec = ActivityTableSpec {
    table: "activityoperation",
    recovered: true,
    columns: ActivityColumns {
        id: &["id"],
        app: &["appid", "packageid"],
        executable: &["executable"],
        activity_type: &["activitytype"],
        start: &["starttime"],
        end: &["endtime"],
        last_modified: &["lastmodifiedtime"],
        payload: &["payload"],
        clipboard: &["clipboardpayload"],
        operation_type: &["operationtype"],
    },
};

/// The table linking activities to the packages that own them.
#[derive(Clone, Copy)]
struct PackageTableSpec {
    table: &'static str,
    activity: &'static [&'static str],
    package: &'static [&'static str],
}

const ACTIVITY_PACKAGE_TABLE: PackageTableSpec = PackageTableSpec {
    table: "activity_packageid",
    activity: &["activityid"],
    package: &["packagename"],
};

/// Payload members holding the display text, in order of preference.
const ACTIVITY_TITLE_KEYS: &[&str] = &["displayText", "title", "description"];
/// Payload members holding the command line.
const ACTIVITY_COMMAND_LINE_KEYS: &[&str] = &["commandLine", "command_line"];
/// Payload members holding an executable path.
const ACTIVITY_EXECUTABLE_KEYS: &[&str] = &["executable", "application", "processPath"];
/// Clipboard payload members holding the copied text.
const CLIPBOARD_CONTENT_KEYS: &[&str] = &["content", "text", "clipboardContent", "value", "data"];

/// Whether `tables` describe a Windows ActivitiesCache database: it has an
/// `Activity` table.
pub fn is_activities_cache(tables: &[Table]) -> bool {
    find_table(tables, ACTIVITY_TABLE.table).is_some()
}

/// [`Sqlite::activities`] as a free function.
pub fn activities(db: &Sqlite<'_>) -> Vec<ActivityRecord> {
    db.activities()
}

/// The first table named `name`, ignoring case, that is a real table.
fn find_table<'a>(tables: &'a [Table], name: &str) -> Option<&'a Table> {
    tables
        .iter()
        .find(|table| table.kind == TableKind::Table && table.name.eq_ignore_ascii_case(name))
}

/// Settings shared while decoding activity rows.
struct ActivityContext<'a> {
    max_text: usize,
    packages: &'a BTreeMap<String, String>,
}

/// Records accepted by one extraction, with the ids and field sets already
/// seen, so the same activity is not reported twice.
#[derive(Default)]
struct ActivitySink {
    extract: ActivityExtract,
    seen_ids: BTreeSet<String>,
    seen: BTreeSet<ActivityRecord>,
}

impl ActivitySink {
    /// Add `record` unless it was already reported; returns whether it was.
    /// Rows with an id are deduplicated by it, rows without one by their
    /// fields.
    fn push(&mut self, id: Option<&str>, record: ActivityRecord) -> bool {
        if let Some(id) = id {
            if !self.seen_ids.insert(id.to_string()) {
                return false;
            }
        } else if !self.seen.insert(record.clone()) {
            return false;
        }
        self.extract.records.push(record);
        true
    }
}

/// One activity row decoded from a table.
struct DecodedActivity {
    id: Option<String>,
    record: ActivityRecord,
}

impl<'a> Sqlite<'a> {
    /// Activities from an ActivitiesCache database with the default caps,
    /// dropping errors: unreadable input yields an empty list.
    pub fn activities(&self) -> Vec<ActivityRecord> {
        self.extract_activities_with_options(&ActivityOptions::default())
            .map(|extract| extract.records)
            .unwrap_or_default()
    }

    /// Extract at most `limit` activities.
    pub fn extract_activities(&self, limit: usize) -> Result<ActivityExtract, ActivityError> {
        self.extract_activities_with_options(&ActivityOptions {
            limit,
            ..ActivityOptions::default()
        })
    }

    /// Extract activities, also reading delete operations and recovering
    /// deleted rows from free space.
    pub fn extract_activities_with_recovery(
        &self,
        limit: usize,
    ) -> Result<ActivityExtract, ActivityError> {
        self.extract_activities_with_options(&ActivityOptions {
            limit,
            recover_deleted: true,
            ..ActivityOptions::default()
        })
    }

    /// Extract activities from `Activity` and `ActivityOperation` with
    /// explicit caps. `Activity_PackageId` supplies the package name of
    /// activities whose row has no app column.
    pub fn extract_activities_with_options(
        &self,
        options: &ActivityOptions,
    ) -> Result<ActivityExtract, ActivityError> {
        let tables = self.try_tables().map_err(ActivityError::Sqlite)?;
        if !is_activities_cache(&tables) {
            let mut extract = ActivityExtract::default();
            push_activity_warning(
                &mut extract,
                "no Activity table in this database".to_string(),
            );
            return Ok(extract);
        }
        let limit = options.limit.min(MAX_ACTIVITIES);
        let max_text = options.max_text.min(MAX_ACTIVITY_TEXT);
        let packages = self
            .activity_packages(&tables, limit)
            .map_err(ActivityError::Sqlite)?;
        let context = ActivityContext {
            max_text,
            packages: &packages,
        };
        let mut sink = ActivitySink::default();

        if let Some(table) = find_table(&tables, ACTIVITY_TABLE.table) {
            self.read_activity_table(&ACTIVITY_TABLE, table, &context, limit, false, &mut sink)?;
        }
        if sink.extract.records.len() < limit
            && let Some(table) = find_table(&tables, ACTIVITY_OPERATION_TABLE.table)
        {
            self.read_activity_table(
                &ACTIVITY_OPERATION_TABLE,
                table,
                &context,
                limit,
                options.recover_deleted,
                &mut sink,
            )?;
        }
        if options.recover_deleted && sink.extract.records.len() < limit {
            self.recover_activities(&tables, &context, limit, &mut sink)?;
        }
        Ok(sink.extract)
    }

    /// Package names recorded per activity id in `Activity_PackageId`.
    fn activity_packages(
        &self,
        tables: &[Table],
        limit: usize,
    ) -> Result<BTreeMap<String, String>, SqliteError> {
        let mut packages = BTreeMap::new();
        let Some(table) = find_table(tables, ACTIVITY_PACKAGE_TABLE.table) else {
            return Ok(packages);
        };
        let Some(sql) = table.sql.as_deref() else {
            return Ok(packages);
        };
        let layout = table_columns(sql);
        if layout.is_empty() {
            return Ok(packages);
        }
        for values in self.rows(table, limit)? {
            let field = |names: &[&str]| {
                column_index(&layout, names)
                    .and_then(|index| values.get(index))
                    .and_then(value_text)
            };
            let (Some(id), Some(package)) = (
                field(ACTIVITY_PACKAGE_TABLE.activity),
                field(ACTIVITY_PACKAGE_TABLE.package),
            ) else {
                continue;
            };
            packages.entry(id).or_insert(package);
        }
        Ok(packages)
    }

    /// Read one activity table into `sink`, stopping at `limit`. A delete
    /// operation is only kept when `include_deletes` is set.
    fn read_activity_table(
        &self,
        spec: &ActivityTableSpec,
        table: &Table,
        context: &ActivityContext<'_>,
        limit: usize,
        include_deletes: bool,
        sink: &mut ActivitySink,
    ) -> Result<(), ActivityError> {
        let Some(sql) = table.sql.as_deref() else {
            push_activity_warning(
                &mut sink.extract,
                format!(
                    "table {} has no CREATE TABLE statement; skipped",
                    table.name
                ),
            );
            return Ok(());
        };
        let layout = table_columns(sql);
        if layout.is_empty() {
            push_activity_warning(
                &mut sink.extract,
                format!("table {} has no readable column list; skipped", table.name),
            );
            return Ok(());
        }
        let remaining = limit.saturating_sub(sink.extract.records.len());
        let rows = self.rows(table, remaining).map_err(ActivityError::Sqlite)?;
        for values in &rows {
            if sink.extract.records.len() >= limit {
                break;
            }
            let operation = match activity_integer(values, &layout, spec.columns.operation_type) {
                Ok(operation) => operation,
                Err(error) => {
                    push_activity_warning(&mut sink.extract, format!("{}: {error}", table.name));
                    continue;
                }
            };
            if operation == Some(ACTIVITY_OPERATION_DELETE) && !include_deletes {
                continue;
            }
            match decode_activity(spec, &layout, values, context, &mut sink.extract.warnings) {
                Ok(Some(decoded)) => {
                    if sink.push(decoded.id.as_deref(), decoded.record) && spec.recovered {
                        sink.extract.recovered += 1;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    push_activity_warning(&mut sink.extract, format!("{}: {error}", table.name));
                }
            }
        }
        Ok(())
    }

    /// Recover deleted activities from free space, decoding recovered rows
    /// with the `Activity` and `ActivityOperation` layouts.
    fn recover_activities(
        &self,
        tables: &[Table],
        context: &ActivityContext<'_>,
        limit: usize,
        sink: &mut ActivitySink,
    ) -> Result<(), ActivityError> {
        let layouts: Vec<(ActivityTableSpec, Vec<String>)> =
            [ACTIVITY_TABLE, ACTIVITY_OPERATION_TABLE]
                .into_iter()
                .filter_map(|spec| {
                    let table = find_table(tables, spec.table)?;
                    let layout = table_columns(table.sql.as_deref()?);
                    (!layout.is_empty()).then_some((spec, layout))
                })
                .collect();
        if layouts.is_empty() {
            return Ok(());
        }
        let remaining = limit.saturating_sub(sink.extract.records.len());
        // Recovery yields rows from every table, so read more candidates than
        // the records still wanted.
        let recovery_limit = remaining
            .saturating_mul(4)
            .clamp(remaining.max(64), MAX_ACTIVITIES);
        let recovered = self
            .recover_rows(recovery_limit)
            .map_err(ActivityError::Sqlite)?;
        for row in recovered {
            if sink.extract.records.len() >= limit {
                break;
            }
            for (spec, layout) in &layouts {
                let Ok(Some(decoded)) = decode_activity(
                    spec,
                    layout,
                    &row.values,
                    context,
                    &mut sink.extract.warnings,
                ) else {
                    continue;
                };
                if !plausible_recovered_activity(&decoded.record) {
                    continue;
                }
                if sink.push(decoded.id.as_deref(), decoded.record) {
                    sink.extract.recovered += 1;
                    break;
                }
            }
        }
        Ok(())
    }
}

/// Decode one row; `None` when it carries no activity data.
fn decode_activity(
    spec: &ActivityTableSpec,
    layout: &[String],
    values: &[Value],
    context: &ActivityContext<'_>,
    warnings: &mut Vec<String>,
) -> Result<Option<DecodedActivity>, ActivityError> {
    let columns = &spec.columns;
    let id = activity_text(values, layout, columns.id, context.max_text)?;
    let app = activity_text(values, layout, columns.app, context.max_text)?;
    let mut executable = activity_text(values, layout, columns.executable, context.max_text)?;
    let activity_type = activity_integer(values, layout, columns.activity_type)?;
    let start = activity_filetime(values, layout, columns.start)?;
    let end = activity_filetime(values, layout, columns.end)?;
    let last_modified = activity_filetime(values, layout, columns.last_modified)?;

    let payload = activity_payload(values, layout, columns.payload, warnings, "Payload")?;
    let clipboard_raw = activity_value(values, layout, columns.clipboard)?;
    let clipboard_payload = payload_from_value(clipboard_raw, warnings, "ClipboardPayload");

    let title = payload_field(&payload, ACTIVITY_TITLE_KEYS, context.max_text)
        .or_else(|| payload_field(&payload, ACTIVITY_COMMAND_LINE_KEYS, context.max_text));
    if executable.is_none() {
        executable = payload_field(&payload, ACTIVITY_EXECUTABLE_KEYS, context.max_text);
    }
    let app = app.or_else(|| {
        id.as_deref()
            .and_then(|id| context.packages.get(id).cloned())
    });
    let clipboard = clipboard_text(clipboard_payload.as_ref(), clipboard_raw, context.max_text);

    if app.is_none()
        && executable.is_none()
        && title.is_none()
        && start.is_none()
        && end.is_none()
        && last_modified.is_none()
        && activity_type.is_none()
        && clipboard.is_none()
    {
        return Ok(None);
    }
    Ok(Some(DecodedActivity {
        id,
        record: ActivityRecord {
            app,
            executable,
            title,
            start,
            end,
            last_modified,
            activity_type,
            clipboard,
        },
    }))
}

/// A recovered row is kept only when it looks like a real activity.
fn plausible_recovered_activity(record: &ActivityRecord) -> bool {
    let Some(timestamp) = record.start.or(record.last_modified) else {
        return false;
    };
    (MIN_PLAUSIBLE_TIMESTAMP..=MAX_PLAUSIBLE_TIMESTAMP).contains(&timestamp)
        && (record.title.is_some()
            || record.app.is_some()
            || record.executable.is_some()
            || record.clipboard.is_some())
}

/// One bounds-checked column of a row, by any of `names`.
fn activity_value<'a>(
    values: &'a [Value],
    layout: &[String],
    names: &[&str],
) -> Result<Option<&'a Value>, ActivityError> {
    let Some(index) = column_index(layout, names) else {
        return Ok(None);
    };
    values
        .get(index)
        .map(Some)
        .ok_or(ActivityError::MissingColumn {
            index,
            columns: values.len(),
        })
}

fn activity_text(
    values: &[Value],
    layout: &[String],
    names: &[&str],
    max_text: usize,
) -> Result<Option<String>, ActivityError> {
    Ok(activity_value(values, layout, names)?
        .and_then(value_text)
        .map(|text| truncate_text(text, max_text)))
}

fn activity_integer(
    values: &[Value],
    layout: &[String],
    names: &[&str],
) -> Result<Option<i64>, ActivityError> {
    Ok(activity_value(values, layout, names)?.and_then(value_integer))
}

fn activity_filetime(
    values: &[Value],
    layout: &[String],
    names: &[&str],
) -> Result<Option<i64>, ActivityError> {
    Ok(activity_value(values, layout, names)?.and_then(value_filetime))
}

/// Windows FILETIME (100 ns ticks since 1601-01-01) as Unix seconds.
fn value_filetime(value: &Value) -> Option<i64> {
    let ticks = match value {
        Value::Integer(number) => i128::from(*number),
        Value::Real(number) if number.is_finite() => *number as i128,
        Value::Text(text) => text.trim().parse::<i128>().ok()?,
        _ => return None,
    };
    filetime_to_unix(ticks)
}

/// 100 ns ticks since 1601-01-01 as Unix seconds; zero and negative ticks are
/// no time at all.
fn filetime_to_unix(ticks: i128) -> Option<i64> {
    if ticks <= 0 {
        return None;
    }
    let seconds = ticks / FILETIME_TICKS_PER_SECOND - FILETIME_UNIX_EPOCH_SECONDS;
    i64::try_from(seconds).ok()
}

fn activity_payload(
    values: &[Value],
    layout: &[String],
    names: &[&str],
    warnings: &mut Vec<String>,
    what: &str,
) -> Result<Option<Json>, ActivityError> {
    let raw = activity_value(values, layout, names)?;
    Ok(payload_from_value(raw, warnings, what))
}

/// Parse a payload value as bounded JSON; oversized payloads are skipped with
/// a warning.
fn payload_from_value(
    value: Option<&Value>,
    warnings: &mut Vec<String>,
    what: &str,
) -> Option<Json> {
    let text = match value? {
        Value::Text(text) => text.clone(),
        Value::Blob(bytes) => blob_text(bytes),
        _ => return None,
    };
    if text.len() > MAX_ACTIVITY_PAYLOAD {
        push_warning_capped(
            warnings,
            format!("{what} of {} bytes exceeds the cap", text.len()),
        );
        return None;
    }
    let trimmed = text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    if trimmed.is_empty() {
        return None;
    }
    JsonParser::parse(trimmed.as_bytes())
}

/// Text of a blob: UTF-16 little-endian when it looks like it, UTF-8 lossily
/// otherwise; trailing NUL padding is dropped.
fn blob_text(bytes: &[u8]) -> String {
    if let Some(text) = utf16_le_text(bytes) {
        return text;
    }
    String::from_utf8_lossy(bytes)
        .trim_end_matches('\0')
        .to_string()
}

/// Decode a UTF-16LE blob, with or without a BOM, when most of its code units
/// are ASCII; `None` otherwise.
fn utf16_le_text(bytes: &[u8]) -> Option<String> {
    let data = if bytes.starts_with(&[0xFF, 0xFE]) {
        &bytes[2..]
    } else {
        bytes
    };
    if data.len() < 2 || data.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let ascii = units
        .iter()
        .filter(|&&unit| unit != 0 && unit < 0x80)
        .count();
    if ascii * 2 < units.len() {
        return None;
    }
    Some(
        String::from_utf16_lossy(&units)
            .trim_end_matches('\0')
            .to_string(),
    )
}

/// The first string member of `payload` among `names`, truncated to
/// `max_text`.
fn payload_field(payload: &Option<Json>, names: &[&str], max_text: usize) -> Option<String> {
    payload
        .as_ref()?
        .first_str(names)
        .map(|text| truncate_text(text.to_string(), max_text))
}

/// Clipboard content: the first text member of a JSON payload, or the raw
/// value when it is plain text.
fn clipboard_text(payload: Option<&Json>, raw: Option<&Value>, max_text: usize) -> Option<String> {
    if let Some(text) = payload.and_then(|payload| payload.first_str(CLIPBOARD_CONTENT_KEYS)) {
        let text = text.trim_matches('\0');
        if !text.is_empty() {
            return Some(truncate_text(text.to_string(), max_text));
        }
    }
    let text = match raw? {
        Value::Text(text) => text.clone(),
        Value::Blob(bytes) => blob_text(bytes),
        _ => return None,
    };
    let text = text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    if text.is_empty() || text.starts_with('{') || text.starts_with('[') {
        return None;
    }
    Some(truncate_text(text.to_string(), max_text))
}

fn push_warning_capped(warnings: &mut Vec<String>, warning: String) {
    if warnings.len() < MAX_ACTIVITY_WARNINGS {
        warnings.push(warning);
    }
}

fn push_activity_warning(extract: &mut ActivityExtract, warning: String) {
    push_warning_capped(&mut extract.warnings, warning);
}

/// `text` with control characters replaced by spaces, cut to 120 bytes.
fn one_line(text: &str) -> String {
    let line: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    truncate_text(line, 120)
}

/// A minimal JSON value, enough to read activity payloads: objects, arrays
/// and strings are kept, other scalars collapse to [`Json::Other`].
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Other,
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// Case-insensitive member lookup on an object.
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Object(fields) => fields
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    /// The first string member among `names`.
    fn first_str(&self, names: &[&str]) -> Option<&str> {
        names
            .iter()
            .find_map(|name| self.get(name).and_then(Json::as_str))
    }
}

/// A bounded JSON reader over payload bytes: nesting is capped and every
/// access is checked, so malformed input yields `None`, never a panic.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    /// Parse one JSON document; trailing whitespace and NUL padding is
    /// accepted, anything else after the value is not.
    fn parse(bytes: &'a [u8]) -> Option<Json> {
        let mut parser = Self { bytes, pos: 0 };
        let value = parser.value(0)?;
        parser.skip_whitespace();
        (parser.pos == bytes.len()).then_some(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n' | 0)) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.skip_whitespace();
        match self.peek()? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::String),
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, word: &str) -> Option<Json> {
        let end = self.pos.checked_add(word.len())?;
        if self.bytes.get(self.pos..end)? != word.as_bytes() {
            return None;
        }
        self.pos = end;
        Some(Json::Other)
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        if self.bump()? != b'{' {
            return None;
        }
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(Json::Object(fields));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump()? != b':' {
                return None;
            }
            fields.push((key, self.value(depth + 1)?));
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b'}' => return Some(Json::Object(fields)),
                _ => return None,
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        if self.bump()? != b'[' {
            return None;
        }
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b']' {
            self.pos += 1;
            return Some(Json::Array(values));
        }
        loop {
            values.push(self.value(depth + 1)?);
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b']' => return Some(Json::Array(values)),
                _ => return None,
            }
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.pos += 1;
        }
        let text = std::str::from_utf8(self.bytes.get(start..self.pos)?).ok()?;
        text.parse::<f64>().ok().map(|_| Json::Other)
    }

    fn string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut out = String::new();
        loop {
            let start = self.pos;
            while matches!(self.peek(), Some(byte) if byte != b'"' && byte != b'\\' && byte >= 0x20)
            {
                self.pos += 1;
            }
            out.push_str(std::str::from_utf8(self.bytes.get(start..self.pos)?).ok()?);
            match self.bump()? {
                b'"' => return Some(out),
                b'\\' => self.escape(&mut out)?,
                _ => return None,
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Option<()> {
        match self.bump()? {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.hex4()?;
                let code = if (0xD800..=0xDBFF).contains(&first) {
                    if self.bump()? != b'\\' || self.bump()? != b'u' {
                        return None;
                    }
                    let second = self.hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&second) {
                        return None;
                    }
                    0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                } else {
                    first
                };
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
        Some(())
    }

    fn hex4(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let text = std::str::from_utf8(self.bytes.get(self.pos..end)?).ok()?;
        let value = u32::from_str_radix(text, 16).ok()?;
        self.pos = end;
        Some(value)
    }
}
