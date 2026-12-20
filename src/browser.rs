//! Browser artifact extraction from profile stores.
//!
//! [`BrowserDb::parse`] takes the bytes of a Chromium (Chrome, Edge, Brave and
//! other Chromium derivatives), Firefox or Safari profile database and detects
//! the browser from the table names in its schema, never from a file name. It
//! then reads the tables that browser uses for history, visits, downloads,
//! search terms, cookies, autofill, credit-card metadata, logins, favicons,
//! bookmarks and local storage.
//!
//! Every table is read with a row limit ([`MAX_ROWS_PER_TABLE`] unless
//! [`BrowserDb::parse_with_row_limit`] sets another), missing tables and
//! columns are skipped so older schema versions still yield their artifacts,
//! and a malformed database becomes a [`BrowserError`] naming the table being
//! read instead of a panic. [`BrowserDb::parse_with_recovery`] additionally
//! recovers deleted records from freelist pages, freeblocks and unallocated
//! space through [`crate::sqlite`]'s recovery APIs, keeping the page and offset
//! each record was found at.
//!
//! [`BrowserDb::artifacts`] flattens every extracted record into one
//! [`BrowserArtifact`] type with its browser, kind, timestamp, URL, title,
//! store, detail and source offset, capped at [`MAX_ARTIFACTS`]. The other
//! stores of a browser profile have their own readers: [`BinaryCookies`] for
//! Safari's `Cookies.binarycookies`, [`SessionFile`] for
//! Chromium/Brave/Edge SNSS session and tab files, [`SafariSession`] for
//! `LastSession.plist`, [`SafariDownloads`] for `Downloads.plist`,
//! [`SafariBookmarks`] for `Bookmarks.plist`, [`ChromiumBookmarks`] and
//! [`ChromiumPreferences`] for the `Bookmarks` and `Preferences` JSON files,
//! [`FirefoxLogins`] for `logins.json`, [`FirefoxSession`] for
//! `sessionstore-backups/recovery.json`, and [`LevelDbScan`] for the Local
//! Storage and Session Storage LevelDB directories.
//!
//! Every JSON store is read with a bounded parser: nesting depth, value count,
//! string length and container size are capped, so a hostile document yields
//! a [`JsonError`] instead of a panic or unbounded memory. The LevelDB scan is
//! bounded the same way, and a file it cannot read is counted as skipped.
//!
//! Timestamps keep the browser's own unit and epoch in a `*_raw` field and are
//! also converted to Unix seconds: WebKit/Chrome (and Safari here) store
//! microseconds since 1601-01-01, Firefox microseconds since 1970-01-01.
//! Firefox cookie expiry and Cocoa/plist dates are the exceptions: those are
//! already stored in seconds. Cookie values are reported only by their
//! encrypted length; the plaintext needs the OS key store, which this module
//! does not touch. Safari's binary cookies are the exception, since that file
//! stores the value itself.
//!
//! Cross-table joins are not possible through [`crate::sqlite`], which does
//! not return rowid keys: `urls.id`, `moz_places.id` and `history_items.id`
//! are stored as NULL in their records, so tables that reference them
//! (`visits`, `moz_historyvisits`, `history_visits`) are kept as separate
//! records that carry the unresolved id.

use crate::plist::{Plist, PlistError, Value as PlistValue};
use crate::sqlite::{RecoverySource, Sqlite, SqliteError, Table, TableKind, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Rows read from one table at most; a hostile database cannot make
/// extraction grow without bound.
pub const MAX_ROWS_PER_TABLE: usize = 10_000;

/// Unified artifacts one [`BrowserDb::artifacts`] call returns at most.
pub const MAX_ARTIFACTS: usize = 100_000;

/// Note reported for every cookie: the stored value is not readable here.
pub const COOKIE_DECRYPTION_NOTE: &str =
    "cookie values are encrypted; decryption needs the OS key store (DPAPI, Keychain or libsecret)";

const MICROS_PER_SECOND: i64 = 1_000_000;
/// Seconds from 1601-01-01 to 1970-01-01.
const WEBKIT_EPOCH_OFFSET: i64 = 11_644_473_600;
/// Seconds from 1970-01-01 to 2001-01-01, the Cocoa reference date.
const APPLE_EPOCH_OFFSET: i64 = 978_307_200;

/// Tabs one session file or plist yields at most.
const MAX_SESSION_TABS: usize = 100_000;
/// Session commands read from one SNSS file at most.
const MAX_SESSION_COMMANDS: usize = 1_000_000;
/// Navigations kept for one session tab at most.
const MAX_SESSION_NAVIGATIONS: usize = 10_000;
/// Bytes of one session URL or title at most.
const MAX_SESSION_STRING: usize = 1 << 20;
/// Pages one binary cookies file may declare.
const MAX_COOKIE_PAGES: usize = 10_000;
/// Cookies read from one binary cookies file at most.
const MAX_BINARY_COOKIES: usize = 100_000;
/// Bytes of one binary cookie string at most.
const MAX_COOKIE_STRING: usize = 1 << 20;
/// Header of one binary cookie record, through the creation date; the four
/// strings follow it.
const BINARY_COOKIE_RECORD_HEADER: usize = 56;
/// Page header and cookie count before the record offset array.
const BINARY_COOKIE_PAGE_HEADER: usize = 8;

/// Convert a WebKit/Chrome timestamp (microseconds since 1601-01-01) to Unix
/// seconds, or `None` when the value cannot be represented.
pub fn webkit_micros_to_unix(micros: i64) -> Option<i64> {
    micros
        .checked_div(MICROS_PER_SECOND)?
        .checked_sub(WEBKIT_EPOCH_OFFSET)
}

/// Convert a Firefox timestamp (microseconds since 1970-01-01) to Unix
/// seconds, or `None` when the value cannot be represented.
pub fn firefox_micros_to_unix(micros: i64) -> Option<i64> {
    micros.checked_div(MICROS_PER_SECOND)
}

/// Convert a Cocoa timestamp (seconds since 2001-01-01) to Unix seconds, or
/// `None` when the value cannot be represented.
pub fn apple_seconds_to_unix(seconds: i64) -> Option<i64> {
    seconds.checked_add(APPLE_EPOCH_OFFSET)
}

/// The browser a database was detected as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserKind {
    /// Chrome, Edge, Brave and other Chromium derivatives.
    Chromium,
    Firefox,
    Safari,
}

impl BrowserKind {
    pub fn label(self) -> &'static str {
        match self {
            BrowserKind::Chromium => "Chromium",
            BrowserKind::Firefox => "Firefox",
            BrowserKind::Safari => "Safari",
        }
    }
}

/// A failure while reading a browser database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserError {
    /// The bytes are not a readable SQLite database.
    Sqlite(SqliteError),
    /// A table of the detected browser could not be read.
    Table { table: String, error: SqliteError },
    /// The schema holds no table of a supported browser.
    Unsupported,
}

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrowserError::Sqlite(error) => write!(f, "not a browser database: {error}"),
            BrowserError::Table { table, error } => {
                write!(f, "failed to read table {table}: {error}")
            }
            BrowserError::Unsupported => {
                write!(f, "the schema matches no supported browser")
            }
        }
    }
}

impl std::error::Error for BrowserError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            BrowserError::Sqlite(error) | BrowserError::Table { error, .. } => Some(error),
            BrowserError::Unsupported => None,
        }
    }
}

impl From<SqliteError> for BrowserError {
    fn from(error: SqliteError) -> Self {
        BrowserError::Sqlite(error)
    }
}

/// One history entry: a visited URL with its title and visit information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub visits: i64,
    /// The stored timestamp, in the browser's own unit and epoch.
    pub last_visit_raw: Option<i64>,
    /// Unix seconds, converted from `last_visit_raw`.
    pub last_visit: Option<i64>,
}

/// One download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadEntry {
    /// The URL the download came from.
    pub url: String,
    /// Where the file was written.
    pub target: String,
    pub total_bytes: i64,
    pub state: i64,
    pub start_raw: Option<i64>,
    pub start: Option<i64>,
    pub end_raw: Option<i64>,
    pub end: Option<i64>,
}

/// One search term recorded by the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchTerm {
    pub term: String,
    pub lower_term: String,
    /// The `urls.id` the term was recorded against. The reader does not
    /// return rowid keys, so it cannot be resolved to a URL.
    pub url_id: i64,
}

/// One cookie. The value is never decrypted: only its encrypted length is
/// reported, because the plaintext needs the OS key store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieEntry {
    pub host: String,
    pub name: String,
    /// Plain-text value, when the database stores one unencrypted.
    pub value: String,
    /// Length in bytes of the stored encrypted blob, 0 when there is none.
    pub encrypted_value_len: usize,
    /// The stored expiry, in the browser's own unit for that column.
    pub expires_raw: Option<i64>,
    /// Unix seconds, converted from `expires_raw`.
    pub expires: Option<i64>,
    pub secure: bool,
}

impl CookieEntry {
    /// Why the cookie value is not readable here.
    pub fn decryption_note(&self) -> &'static str {
        COOKIE_DECRYPTION_NOTE
    }

    /// Whether the stored value is an encrypted blob rather than plain text.
    /// The flag is all that is exposed: the blob itself is never read.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted_value_len > 0
    }
}

/// The kind of one unified browser artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtifactKind {
    History,
    Visit,
    Download,
    Search,
    /// A search-engine keyword, such as a custom search shortcut.
    Keyword,
    Cookie,
    Autofill,
    CreditCard,
    Login,
    Bookmark,
    Favicon,
    SessionTab,
    LocalStorage,
    /// A page of the browser's session storage key space.
    SessionStorage,
    /// An entry of the new-tab page's most-visited list.
    TopSite,
    /// An omnibox shortcut.
    Shortcut,
    /// An installed extension.
    Extension,
    /// A bookmark annotation or tag.
    Annotation,
}

impl ArtifactKind {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactKind::History => "history",
            ArtifactKind::Visit => "visit",
            ArtifactKind::Download => "download",
            ArtifactKind::Search => "search",
            ArtifactKind::Keyword => "keyword",
            ArtifactKind::Cookie => "cookie",
            ArtifactKind::Autofill => "autofill",
            ArtifactKind::CreditCard => "credit card",
            ArtifactKind::Login => "login",
            ArtifactKind::Bookmark => "bookmark",
            ArtifactKind::Favicon => "favicon",
            ArtifactKind::SessionTab => "session tab",
            ArtifactKind::LocalStorage => "local storage",
            ArtifactKind::SessionStorage => "session storage",
            ArtifactKind::TopSite => "top site",
            ArtifactKind::Shortcut => "shortcut",
            ArtifactKind::Extension => "extension",
            ArtifactKind::Annotation => "annotation",
        }
    }
}

/// One artifact from any browser store, normalized to the same fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserArtifact {
    /// The browser the record came from, as [`BrowserKind::label`]; empty when
    /// the store does not identify one.
    pub browser: String,
    pub kind: ArtifactKind,
    /// Unix seconds, when the store records a time.
    pub timestamp: Option<i64>,
    /// The stored timestamp, in the store's own unit and epoch.
    pub timestamp_raw: Option<i64>,
    pub url: String,
    pub title: String,
    /// The store the record came from, such as `urls` or `session`.
    pub profile: String,
    /// Extra information about the record: counts, flags or a note. Values
    /// that may hold secrets are only measured, never copied here.
    pub detail: String,
    /// Byte offset of the record in the input, when the reader can locate it.
    /// Records read from a b-tree have no offset; recovered records do.
    pub source_offset: Option<usize>,
}

impl BrowserArtifact {
    fn new(
        kind: ArtifactKind,
        profile: &str,
        url: &str,
        title: &str,
        timestamp_raw: Option<i64>,
        timestamp: Option<i64>,
    ) -> Self {
        Self {
            browser: String::new(),
            kind,
            timestamp,
            timestamp_raw,
            url: url.to_string(),
            title: title.to_string(),
            profile: profile.to_string(),
            detail: String::new(),
            source_offset: None,
        }
    }

    /// Set the browser label and return the artifact.
    fn with_browser(mut self, browser: BrowserKind) -> Self {
        self.browser = browser.label().to_string();
        self
    }

    /// Set the detail line and return the artifact.
    fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }
}

/// One bookmark or bookmark folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookmarkEntry {
    /// Empty for a folder, whose target cannot be resolved without a join.
    pub url: String,
    pub title: String,
    /// Parent folder id, empty at the root.
    pub folder: String,
    pub is_folder: bool,
    pub added_raw: Option<i64>,
    pub added: Option<i64>,
    pub modified_raw: Option<i64>,
    pub modified: Option<i64>,
}

/// One favicon or favicon bitmap. A row of one table carries one half of the
/// pair, since the tables are joined by rowid, which the reader cannot use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaviconEntry {
    pub page_url: String,
    pub icon_url: String,
    pub width: i64,
    pub height: i64,
    pub last_updated_raw: Option<i64>,
    pub last_updated: Option<i64>,
    /// Length of the stored image data, 0 when the row has none.
    pub data_len: usize,
}

/// One history visit. The URL lives behind `url_id`, which the reader cannot
/// resolve without the b-tree rowid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisitEntry {
    pub url_id: i64,
    pub title: String,
    /// The browser's visit or transition code, 0 when the store has none.
    pub visit_type: i64,
    /// Firefox session id, 0 when the store has none.
    pub session: i64,
    pub visit_raw: Option<i64>,
    pub visit: Option<i64>,
}

/// One restored tab, from a Chromium SNSS session file or a Safari session
/// plist.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionTab {
    pub window_id: i64,
    pub tab_id: i64,
    /// Position of the tab in its window.
    pub index: i64,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub timestamp_raw: Option<i64>,
    pub timestamp: Option<i64>,
}

/// One local storage key. The value is only measured, since it can hold
/// tokens and other secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalStorageEntry {
    /// The page origin or scope the key belongs to, empty when the store does
    /// not record it.
    pub origin: String,
    pub key: String,
    pub value_len: usize,
}

/// Credit-card metadata. The card number itself is encrypted and is only
/// measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreditCardEntry {
    pub name_on_card: String,
    pub nickname: String,
    pub expiry_month: i64,
    pub expiry_year: i64,
    /// Length of the encrypted card number.
    pub number_encrypted_len: usize,
    pub last_used_raw: Option<i64>,
    pub last_used: Option<i64>,
}

/// Saved-login metadata. The password is encrypted and is only measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginEntry {
    pub origin_url: String,
    pub username: String,
    /// Length of the encrypted password blob; the password itself is never
    /// read or decrypted.
    pub password_len: usize,
    pub times_used: i64,
    pub created_raw: Option<i64>,
    pub created: Option<i64>,
    pub last_used_raw: Option<i64>,
    pub last_used: Option<i64>,
}

impl LoginEntry {
    /// Whether a password blob is stored. It stays encrypted: this reader
    /// exposes only its length, never its content.
    pub fn password_is_encrypted(&self) -> bool {
        self.password_len > 0
    }
}

/// A record recovered from free space in a SQLite database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredArtifact {
    /// The normalized artifact, with `source_offset` set.
    pub artifact: BrowserArtifact,
    /// 1-based page the record was found on.
    pub page: u32,
    /// Byte offset of the cell on the page.
    pub offset: usize,
    /// Which free space held the record.
    pub source: RecoverySource,
    /// Table whose record shape matched.
    pub table: String,
}

/// One stored form field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutofillEntry {
    pub name: String,
    pub value: String,
    /// Times the entry was used, 0 when the table does not record it.
    pub count: i64,
    pub last_used_raw: Option<i64>,
    pub last_used: Option<i64>,
}

/// One entry of the new-tab page's most-visited list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopSiteEntry {
    pub url: String,
    pub title: String,
    /// Position in the list; 0 when the table does not record one.
    pub rank: i64,
}

/// One omnibox shortcut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortcutEntry {
    /// What the user typed.
    pub text: String,
    /// The URL opened for it.
    pub url: String,
    /// The completed text shown in the omnibox.
    pub fill_into_edit: String,
}

/// One search-engine keyword.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeywordEntry {
    pub short_name: String,
    pub keyword: String,
    /// The search URL template, with `%s` for the query.
    pub url: String,
}

/// One Firefox bookmark annotation. The annotation attribute name lives in
/// `moz_anno_attributes`, which cannot be joined because its rowid alias is
/// stored as NULL, so only the attribute id is carried here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationEntry {
    /// The annotated place id, 0 when the record stores none.
    pub place_id: i64,
    pub attribute_id: i64,
    pub content: String,
    pub flags: i64,
    pub added_raw: Option<i64>,
    pub added: Option<i64>,
    pub modified_raw: Option<i64>,
    pub modified: Option<i64>,
}

/// One installed extension, from a Chromium `Preferences` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionEntry {
    pub id: String,
    pub name: String,
    /// The permissions the manifest requests, in manifest order.
    pub permissions: Vec<String>,
    /// Where the extension is installed, when recorded.
    pub path: String,
}

/// Artifacts extracted from one browser profile database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserDb {
    kind: BrowserKind,
    tables: Vec<String>,
    row_limit: usize,
    history: Vec<HistoryEntry>,
    visits: Vec<VisitEntry>,
    downloads: Vec<DownloadEntry>,
    searches: Vec<SearchTerm>,
    keywords: Vec<KeywordEntry>,
    cookies: Vec<CookieEntry>,
    autofill: Vec<AutofillEntry>,
    credit_cards: Vec<CreditCardEntry>,
    logins: Vec<LoginEntry>,
    bookmarks: Vec<BookmarkEntry>,
    favicons: Vec<FaviconEntry>,
    local_storage: Vec<LocalStorageEntry>,
    top_sites: Vec<TopSiteEntry>,
    shortcuts: Vec<ShortcutEntry>,
    annotations: Vec<AnnotationEntry>,
    tombstones: Vec<HistoryEntry>,
    recovered: Vec<RecoveredArtifact>,
}

impl BrowserDb {
    /// Detect the browser from the schema and extract its artifacts, reading
    /// at most [`MAX_ROWS_PER_TABLE`] rows from each table.
    pub fn parse(bytes: &[u8]) -> Result<Self, BrowserError> {
        Self::parse_with_row_limit(bytes, MAX_ROWS_PER_TABLE)
    }

    /// Like [`BrowserDb::parse`], with an explicit per-table row cap.
    pub fn parse_with_row_limit(bytes: &[u8], row_limit: usize) -> Result<Self, BrowserError> {
        Self::parse_inner(bytes, row_limit, false)
    }

    /// Like [`BrowserDb::parse`], and also recovers deleted records left in
    /// SQLite free space (freelist pages, freeblocks and unallocated space).
    /// The row cap bounds both the rows read per table and the recovered
    /// records.
    pub fn parse_with_recovery(bytes: &[u8]) -> Result<Self, BrowserError> {
        Self::parse_with_recovery_and_row_limit(bytes, MAX_ROWS_PER_TABLE)
    }

    /// Like [`BrowserDb::parse_with_recovery`], with an explicit row cap.
    pub fn parse_with_recovery_and_row_limit(
        bytes: &[u8],
        row_limit: usize,
    ) -> Result<Self, BrowserError> {
        Self::parse_inner(bytes, row_limit, true)
    }

    fn parse_inner(bytes: &[u8], row_limit: usize, recover: bool) -> Result<Self, BrowserError> {
        let sqlite = Sqlite::parse(bytes)?;
        let schema = sqlite.try_tables()?;
        let tables: Vec<String> = schema
            .iter()
            .filter(|table| table.kind == TableKind::Table && !is_internal_table(&table.name))
            .map(|table| table.name.clone())
            .collect();
        let kind = detect_browser(&tables).ok_or(BrowserError::Unsupported)?;
        let mut browser = Self {
            kind,
            tables,
            row_limit,
            history: Vec::new(),
            visits: Vec::new(),
            downloads: Vec::new(),
            searches: Vec::new(),
            keywords: Vec::new(),
            cookies: Vec::new(),
            autofill: Vec::new(),
            credit_cards: Vec::new(),
            logins: Vec::new(),
            bookmarks: Vec::new(),
            favicons: Vec::new(),
            local_storage: Vec::new(),
            top_sites: Vec::new(),
            shortcuts: Vec::new(),
            annotations: Vec::new(),
            tombstones: Vec::new(),
            recovered: Vec::new(),
        };
        match kind {
            BrowserKind::Chromium => browser.read_chromium(&sqlite, &schema)?,
            BrowserKind::Firefox => browser.read_firefox(&sqlite, &schema)?,
            BrowserKind::Safari => browser.read_safari(&sqlite, &schema)?,
        }
        if recover {
            browser.recover(&sqlite, &schema, row_limit)?;
        }
        Ok(browser)
    }

    /// Recover deleted history records from the free space of allocated pages.
    ///
    /// This is the history-only view of [`BrowserDb::parse_with_recovery`]:
    /// it reads the freeblock chain (and the unallocated gap) of every
    /// allocated page through [`Sqlite::deleted_rows`], keeps only records
    /// whose table shape is a history table (`urls`, `moz_places`,
    /// `history_items` or `history_tombstones`) and that decode to a history
    /// artifact, and keeps the page and offset each record was found at.
    pub fn recover_history_from_freeblocks(
        bytes: &[u8],
    ) -> Result<Vec<RecoveredArtifact>, BrowserError> {
        let sqlite = Sqlite::parse(bytes)?;
        let schema = sqlite.try_tables()?;
        let tables: Vec<String> = schema
            .iter()
            .filter(|table| table.kind == TableKind::Table && !is_internal_table(&table.name))
            .map(|table| table.name.clone())
            .collect();
        let kind = detect_browser(&tables).ok_or(BrowserError::Unsupported)?;
        let rows = sqlite
            .deleted_rows(MAX_ARTIFACTS)
            .map_err(BrowserError::Sqlite)?;
        let shapes: Vec<(&str, Vec<String>)> = candidate_shapes(&schema)
            .into_iter()
            .filter(|(table, _)| is_history_table(table))
            .collect();
        let mut recovered = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for row in rows {
            if recovered.len() >= MAX_ARTIFACTS {
                break;
            }
            for (table, columns) in &shapes {
                if columns.len() != row.values.len() {
                    continue;
                }
                let key = format!("{table}:{:?}", row.values);
                if !seen.insert(key) {
                    continue;
                }
                let Some(mut artifact) = artifact_from_row(table, columns, &row.values) else {
                    continue;
                };
                if artifact.kind != ArtifactKind::History {
                    continue;
                }
                artifact.browser = kind.label().to_string();
                artifact.source_offset = source_offset(&sqlite, row.page, row.offset);
                recovered.push(RecoveredArtifact {
                    artifact,
                    page: row.page,
                    offset: row.offset,
                    source: row.source,
                    table: table.to_string(),
                });
                break;
            }
        }
        Ok(recovered)
    }

    pub fn kind(&self) -> BrowserKind {
        self.kind
    }

    /// The row cap each table was read with.
    pub fn row_limit(&self) -> usize {
        self.row_limit
    }

    pub fn history(&self) -> Vec<HistoryEntry> {
        self.history.clone()
    }

    pub fn downloads(&self) -> Vec<DownloadEntry> {
        self.downloads.clone()
    }

    pub fn searches(&self) -> Vec<SearchTerm> {
        self.searches.clone()
    }

    pub fn cookies(&self) -> Vec<CookieEntry> {
        self.cookies.clone()
    }

    pub fn autofill(&self) -> Vec<AutofillEntry> {
        self.autofill.clone()
    }

    pub fn visits(&self) -> Vec<VisitEntry> {
        self.visits.clone()
    }

    pub fn credit_cards(&self) -> Vec<CreditCardEntry> {
        self.credit_cards.clone()
    }

    pub fn logins(&self) -> Vec<LoginEntry> {
        self.logins.clone()
    }

    pub fn bookmarks(&self) -> Vec<BookmarkEntry> {
        self.bookmarks.clone()
    }

    pub fn favicons(&self) -> Vec<FaviconEntry> {
        self.favicons.clone()
    }

    pub fn local_storage(&self) -> Vec<LocalStorageEntry> {
        self.local_storage.clone()
    }

    /// Search-engine keywords.
    pub fn keywords(&self) -> Vec<KeywordEntry> {
        self.keywords.clone()
    }

    /// New-tab most-visited entries.
    pub fn top_sites(&self) -> Vec<TopSiteEntry> {
        self.top_sites.clone()
    }

    /// Omnibox shortcuts.
    pub fn shortcuts(&self) -> Vec<ShortcutEntry> {
        self.shortcuts.clone()
    }

    /// Firefox bookmark annotations.
    pub fn annotations(&self) -> Vec<AnnotationEntry> {
        self.annotations.clone()
    }

    /// URLs deleted from a Safari history database, kept by its tombstone
    /// table.
    pub fn tombstones(&self) -> Vec<HistoryEntry> {
        self.tombstones.clone()
    }

    /// Records recovered from free space, in the order they were found. Empty
    /// unless the database was parsed with [`BrowserDb::parse_with_recovery`].
    pub fn recovered(&self) -> Vec<RecoveredArtifact> {
        self.recovered.clone()
    }

    /// Every extracted record as one artifact type, capped at
    /// [`MAX_ARTIFACTS`].
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.artifacts_with_limit(MAX_ARTIFACTS)
    }

    /// Like [`BrowserDb::artifacts`], with an explicit cap (itself capped at
    /// [`MAX_ARTIFACTS`]).
    pub fn artifacts_with_limit(&self, limit: usize) -> Vec<BrowserArtifact> {
        self.artifact_iter()
            .take(limit.min(MAX_ARTIFACTS))
            .collect()
    }

    fn artifact_iter(&self) -> impl Iterator<Item = BrowserArtifact> + '_ {
        let history = self.history.iter().map(|entry| {
            let detail = if entry.visits > 0 {
                format!("{} visits", entry.visits)
            } else {
                String::new()
            };
            BrowserArtifact::new(
                ArtifactKind::History,
                "history",
                &entry.url,
                &entry.title,
                entry.last_visit_raw,
                entry.last_visit,
            )
            .with_detail(detail)
        });
        let visits = self.visits.iter().map(|entry| {
            let mut detail = Vec::new();
            if entry.url_id != 0 {
                detail.push(format!("url_id {}", entry.url_id));
            }
            if entry.visit_type != 0 {
                detail.push(format!("transition {}", entry.visit_type));
            }
            if entry.session != 0 {
                detail.push(format!("session {}", entry.session));
            }
            BrowserArtifact::new(
                ArtifactKind::Visit,
                "visits",
                "",
                &entry.title,
                entry.visit_raw,
                entry.visit,
            )
            .with_detail(detail.join(", "))
        });
        let downloads = self.downloads.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Download,
                "downloads",
                &entry.url,
                &entry.target,
                entry.start_raw,
                entry.start,
            )
            .with_detail(download_detail(entry.total_bytes, entry.state))
        });
        let searches = self.searches.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Search,
                "searches",
                "",
                &entry.term,
                None,
                None,
            )
            .with_detail(format!("url_id {}", entry.url_id))
        });
        let keywords = self.keywords.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Keyword,
                "keywords",
                &entry.url,
                &entry.short_name,
                None,
                None,
            )
            .with_detail(format!("keyword {}", entry.keyword))
        });
        let cookies = self.cookies.iter().map(|entry| {
            let detail = if entry.is_encrypted() {
                format!(
                    "value encrypted ({} bytes){}",
                    entry.encrypted_value_len,
                    if entry.secure { ", secure" } else { "" }
                )
            } else if entry.secure {
                "value in plain text, secure".to_string()
            } else {
                "value in plain text".to_string()
            };
            BrowserArtifact::new(
                ArtifactKind::Cookie,
                "cookies",
                &entry.host,
                &entry.name,
                entry.expires_raw,
                entry.expires,
            )
            .with_detail(detail)
        });
        let autofill = self.autofill.iter().map(|entry| {
            let detail = if entry.count > 0 {
                format!("used {} times", entry.count)
            } else {
                String::new()
            };
            BrowserArtifact::new(
                ArtifactKind::Autofill,
                "autofill",
                "",
                &entry.name,
                entry.last_used_raw,
                entry.last_used,
            )
            .with_detail(detail)
        });
        let credit_cards = self.credit_cards.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::CreditCard,
                "credit_cards",
                "",
                &entry.name_on_card,
                entry.last_used_raw,
                entry.last_used,
            )
            .with_detail(format!(
                "expires {:02}/{:02}, card number encrypted ({} bytes)",
                entry.expiry_month, entry.expiry_year, entry.number_encrypted_len
            ))
        });
        let logins = self.logins.iter().map(|entry| {
            let detail = if entry.password_is_encrypted() {
                format!("password encrypted ({} bytes)", entry.password_len)
            } else {
                "no stored password".to_string()
            };
            BrowserArtifact::new(
                ArtifactKind::Login,
                "logins",
                &entry.origin_url,
                &entry.username,
                entry.last_used_raw,
                entry.last_used,
            )
            .with_detail(detail)
        });
        let bookmarks = self.bookmarks.iter().map(|entry| {
            let detail = if entry.is_folder {
                format!("folder {}", entry.folder)
            } else {
                entry.folder.clone()
            };
            BrowserArtifact::new(
                ArtifactKind::Bookmark,
                "bookmarks",
                &entry.url,
                &entry.title,
                entry.modified_raw.or(entry.added_raw),
                entry.modified.or(entry.added),
            )
            .with_detail(detail)
        });
        let favicons = self.favicons.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Favicon,
                "favicons",
                &entry.icon_url,
                &entry.page_url,
                entry.last_updated_raw,
                entry.last_updated,
            )
            .with_detail(format!(
                "{}x{}, {} bytes of image data",
                entry.width, entry.height, entry.data_len
            ))
        });
        let local_storage = self.local_storage.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::LocalStorage,
                "local_storage",
                &entry.origin,
                &entry.key,
                None,
                None,
            )
            .with_detail(format!("{} byte value", entry.value_len))
        });
        let top_sites = self.top_sites.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::TopSite,
                "top_sites",
                &entry.url,
                &entry.title,
                None,
                None,
            )
            .with_detail(format!("rank {}", entry.rank))
        });
        let shortcuts = self.shortcuts.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Shortcut,
                "shortcuts",
                &entry.url,
                &entry.text,
                None,
                None,
            )
            .with_detail(entry.fill_into_edit.clone())
        });
        let annotations = self.annotations.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::Annotation,
                "annotations",
                "",
                &entry.content,
                entry.modified_raw,
                entry.modified,
            )
            .with_detail(format!(
                "attribute {}, place {}, flags {}",
                entry.attribute_id, entry.place_id, entry.flags
            ))
        });
        let tombstones = self.tombstones.iter().map(|entry| {
            BrowserArtifact::new(
                ArtifactKind::History,
                "history_tombstones",
                &entry.url,
                &entry.title,
                entry.last_visit_raw,
                entry.last_visit,
            )
            .with_detail("deleted from the browser's history")
        });
        let recovered = self.recovered.iter().map(|hit| hit.artifact.clone());
        let browser = self.kind;
        history
            .chain(visits)
            .chain(downloads)
            .chain(searches)
            .chain(keywords)
            .chain(cookies)
            .chain(autofill)
            .chain(credit_cards)
            .chain(logins)
            .chain(bookmarks)
            .chain(favicons)
            .chain(local_storage)
            .chain(top_sites)
            .chain(shortcuts)
            .chain(annotations)
            .chain(tombstones)
            .chain(recovered)
            .map(move |artifact| artifact.with_browser(browser))
    }

    /// The user tables of the database, in schema order. Internal
    /// `sqlite_*` tables are left out.
    pub fn tables(&self) -> Vec<String> {
        self.tables.clone()
    }

    pub fn summary(&self) -> String {
        format!(
            "{} database: {} tables, {} history, {} downloads, {} searches, {} cookies, {} autofill",
            self.kind.label(),
            self.tables.len(),
            self.history.len(),
            self.downloads.len(),
            self.searches.len(),
            self.cookies.len(),
            self.autofill.len()
        )
    }

    /// Counts of the unified artifacts by kind, recovered records included.
    pub fn artifact_summary(&self) -> String {
        let artifacts = self.artifacts();
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for artifact in &artifacts {
            *counts.entry(artifact.kind.label()).or_insert(0) += 1;
        }
        let kinds: Vec<String> = counts
            .iter()
            .map(|(kind, count)| format!("{count} {kind}"))
            .collect();
        let detail = if kinds.is_empty() {
            String::new()
        } else {
            format!(": {}", kinds.join(", "))
        };
        format!(
            "{} artifacts ({} recovered){}",
            artifacts.len(),
            self.recovered.len(),
            detail
        )
    }

    fn read_chromium(&mut self, sqlite: &Sqlite, schema: &[Table]) -> Result<(), BrowserError> {
        if let Some(rows) = Rows::read(sqlite, schema, "urls", self.row_limit)? {
            for row in rows.iter() {
                let Some(url) = row.text("url") else {
                    continue;
                };
                let last_visit_raw = row.integer("last_visit_time");
                self.history.push(HistoryEntry {
                    url,
                    title: row.text_or_empty("title"),
                    visits: row.integer("visit_count").unwrap_or(0),
                    last_visit_raw,
                    last_visit: last_visit_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "visits", self.row_limit)? {
            for row in rows.iter() {
                let visit_raw = row.integer("visit_time");
                self.visits.push(VisitEntry {
                    url_id: row.integer("url").unwrap_or(0),
                    title: String::new(),
                    visit_type: row.integer("transition").unwrap_or(0),
                    session: 0,
                    visit_raw,
                    visit: visit_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "downloads", self.row_limit)? {
            for row in rows.iter() {
                self.downloads
                    .push(download_from_row(&row, webkit_micros_to_unix));
            }
        }
        let mut download_urls: BTreeSet<String> = self
            .downloads
            .iter()
            .filter(|download| !download.url.is_empty())
            .map(|download| download.url.clone())
            .collect();
        if let Some(rows) = Rows::read(sqlite, schema, "downloads_url_chains", self.row_limit)? {
            for row in rows.iter() {
                let Some(url) = row.text("url") else {
                    continue;
                };
                if url.is_empty() || !download_urls.insert(url.clone()) {
                    continue;
                }
                self.downloads.push(DownloadEntry {
                    url,
                    target: String::new(),
                    total_bytes: 0,
                    state: 0,
                    start_raw: None,
                    start: None,
                    end_raw: None,
                    end: None,
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "keyword_search_terms", self.row_limit)? {
            for row in rows.iter() {
                let term = row.text_or_empty("term");
                let lower_term = row.text_or_empty("lower_term");
                if term.is_empty() && lower_term.is_empty() {
                    continue;
                }
                self.searches.push(SearchTerm {
                    term,
                    lower_term,
                    url_id: row.integer("url_id").unwrap_or(0),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "keywords", self.row_limit)? {
            for row in rows.iter() {
                let keyword = row.text_or_empty("keyword");
                let short_name = row.text_or_empty("short_name");
                if keyword.is_empty() && short_name.is_empty() {
                    continue;
                }
                self.keywords.push(KeywordEntry {
                    short_name,
                    keyword,
                    url: row.text_or_empty("url"),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "top_sites", self.row_limit)? {
            for row in rows.iter() {
                let url = row.text_or_empty("url");
                if url.is_empty() {
                    continue;
                }
                self.top_sites.push(TopSiteEntry {
                    url,
                    title: row.text_or_empty("title"),
                    rank: row.integer("url_rank").unwrap_or(0),
                });
            }
        }
        // The Shortcuts store keeps the omnibox's typed shortcut list.
        if let Some(rows) = Rows::read(sqlite, schema, "omni_box_shortcuts", self.row_limit)? {
            for row in rows.iter() {
                let text = row.text_or_empty("text");
                let url = row.text_or_empty("url");
                if text.is_empty() && url.is_empty() {
                    continue;
                }
                self.shortcuts.push(ShortcutEntry {
                    text,
                    url,
                    fill_into_edit: row.text_or_empty("fill_into_edit"),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "cookies", self.row_limit)? {
            for row in rows.iter() {
                let expires_raw = row.integer("expires_utc");
                self.cookies.push(CookieEntry {
                    host: row.text_or_empty("host_key"),
                    name: row.text_or_empty("name"),
                    value: row.text_or_empty("value"),
                    encrypted_value_len: row.value_len("encrypted_value"),
                    expires_raw,
                    expires: expires_raw.and_then(webkit_micros_to_unix),
                    secure: row.flag("is_secure"),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "autofill", self.row_limit)? {
            for row in rows.iter() {
                let last_used_raw = row.integer("date_last_used");
                self.autofill.push(AutofillEntry {
                    name: row.text_or_empty("name"),
                    value: row.text_or_empty("value"),
                    count: row.integer("count").unwrap_or(0),
                    last_used_raw,
                    last_used: last_used_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        // Edge keeps extra form data in its own tables of the Web Data store.
        if let Some(rows) =
            Rows::read(sqlite, schema, "autofill_edge_field_values", self.row_limit)?
        {
            for row in rows.iter() {
                let name = row
                    .text("name")
                    .or_else(|| row.text("field_name"))
                    .unwrap_or_default();
                let value = row
                    .text("value")
                    .or_else(|| row.text("field_value"))
                    .unwrap_or_default();
                if name.is_empty() && value.is_empty() {
                    continue;
                }
                let last_used_raw = row
                    .integer("date_last_used")
                    .or_else(|| row.integer("last_used"));
                self.autofill.push(AutofillEntry {
                    name,
                    value,
                    count: row
                        .integer("count")
                        .or_else(|| row.integer("times_used"))
                        .unwrap_or(0),
                    last_used_raw,
                    last_used: last_used_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "autofill_profiles", self.row_limit)? {
            for row in rows.iter() {
                let last_used_raw = row.integer("use_date");
                let count = row.integer("use_count").unwrap_or(0);
                for name in [
                    "company_name",
                    "street_address",
                    "city",
                    "state",
                    "zipcode",
                    "country_code",
                ] {
                    let value = row.text_or_empty(name);
                    if value.is_empty() {
                        continue;
                    }
                    self.autofill.push(AutofillEntry {
                        name: name.to_string(),
                        value,
                        count,
                        last_used_raw,
                        last_used: last_used_raw.and_then(webkit_micros_to_unix),
                    });
                }
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "credit_cards", self.row_limit)? {
            for row in rows.iter() {
                let last_used_raw = row
                    .integer("use_date")
                    .or_else(|| row.integer("date_modified"));
                self.credit_cards.push(CreditCardEntry {
                    name_on_card: row.text_or_empty("name_on_card"),
                    nickname: row.text_or_empty("nickname"),
                    expiry_month: row.integer("expiration_month").unwrap_or(0),
                    expiry_year: row.integer("expiration_year").unwrap_or(0),
                    number_encrypted_len: row.value_len("card_number_encrypted"),
                    last_used_raw,
                    last_used: last_used_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        for table in ["logins", "login_data"] {
            if let Some(rows) = Rows::read(sqlite, schema, table, self.row_limit)? {
                for row in rows.iter() {
                    let origin = row
                        .text("origin_url")
                        .or_else(|| row.text("signon_realm"))
                        .unwrap_or_default();
                    let username = row.text_or_empty("username_value");
                    let password_len = row.value_len("password_value");
                    if origin.is_empty() && username.is_empty() && password_len == 0 {
                        continue;
                    }
                    let created_raw = row.integer("date_created");
                    let last_used_raw = row
                        .integer("date_last_used")
                        .or_else(|| row.integer("date_password_modified"));
                    self.logins.push(LoginEntry {
                        origin_url: origin,
                        username,
                        password_len,
                        times_used: row.integer("times_used").unwrap_or(0),
                        created_raw,
                        created: created_raw.and_then(webkit_micros_to_unix),
                        last_used_raw,
                        last_used: last_used_raw.and_then(webkit_micros_to_unix),
                    });
                }
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "favicons", self.row_limit)? {
            for row in rows.iter() {
                let icon_url = row
                    .text("url")
                    .or_else(|| row.text("icon_url"))
                    .unwrap_or_default();
                if icon_url.is_empty() {
                    continue;
                }
                self.favicons.push(FaviconEntry {
                    page_url: String::new(),
                    icon_url,
                    width: 0,
                    height: 0,
                    last_updated_raw: None,
                    last_updated: None,
                    data_len: 0,
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "favicon_bitmaps", self.row_limit)? {
            for row in rows.iter() {
                let last_updated_raw = row.integer("last_updated");
                self.favicons.push(FaviconEntry {
                    page_url: String::new(),
                    icon_url: String::new(),
                    width: row.integer("width").unwrap_or(0),
                    height: row.integer("height").unwrap_or(0),
                    last_updated_raw,
                    last_updated: last_updated_raw.and_then(webkit_micros_to_unix),
                    data_len: row.value_len("image_data"),
                });
            }
        }
        Ok(())
    }

    fn read_firefox(&mut self, sqlite: &Sqlite, schema: &[Table]) -> Result<(), BrowserError> {
        if let Some(rows) = Rows::read(sqlite, schema, "moz_places", self.row_limit)? {
            for row in rows.iter() {
                let Some(url) = row.text("url") else {
                    continue;
                };
                let last_visit_raw = row.integer("last_visit_date");
                self.history.push(HistoryEntry {
                    url,
                    title: row.text_or_empty("title"),
                    visits: row.integer("visit_count").unwrap_or(0),
                    last_visit_raw,
                    last_visit: last_visit_raw.and_then(firefox_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_historyvisits", self.row_limit)? {
            for row in rows.iter() {
                let visit_raw = row.integer("visit_date");
                self.visits.push(VisitEntry {
                    url_id: row.integer("place_id").unwrap_or(0),
                    title: String::new(),
                    visit_type: row.integer("visit_type").unwrap_or(0),
                    session: row.integer("session").unwrap_or(0),
                    visit_raw,
                    visit: visit_raw.and_then(firefox_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_downloads", self.row_limit)? {
            for row in rows.iter() {
                self.downloads
                    .push(download_from_row(&row, firefox_micros_to_unix));
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_cookies", self.row_limit)? {
            for row in rows.iter() {
                // Firefox stores cookie expiry in Unix seconds, not the
                // microsecond stamps used elsewhere.
                let expires_raw = row.integer("expiry");
                self.cookies.push(CookieEntry {
                    host: row.text_or_empty("host"),
                    name: row.text_or_empty("name"),
                    value: row.text_or_empty("value"),
                    encrypted_value_len: row.value_len("encrypted_value"),
                    expires_raw,
                    expires: expires_raw,
                    secure: row.flag("isSecure"),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_formhistory", self.row_limit)? {
            for row in rows.iter() {
                let last_used_raw = row.integer("lastUsed");
                self.autofill.push(AutofillEntry {
                    name: row.text_or_empty("fieldname"),
                    value: row.text_or_empty("value"),
                    count: row.integer("timesUsed").unwrap_or(0),
                    last_used_raw,
                    last_used: last_used_raw.and_then(firefox_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_bookmarks", self.row_limit)? {
            for row in rows.iter() {
                let added_raw = row.integer("dateAdded");
                let modified_raw = row.integer("lastModified");
                let kind = row.integer("type").unwrap_or(0);
                self.bookmarks.push(BookmarkEntry {
                    url: String::new(),
                    title: row.text_or_empty("title"),
                    folder: row
                        .integer("parent")
                        .map(|parent| parent.to_string())
                        .unwrap_or_default(),
                    is_folder: kind == 2,
                    added_raw,
                    added: added_raw.and_then(firefox_micros_to_unix),
                    modified_raw,
                    modified: modified_raw.and_then(firefox_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_icons", self.row_limit)? {
            for row in rows.iter() {
                let last_updated_raw = row.integer("last_updated");
                self.favicons.push(FaviconEntry {
                    page_url: String::new(),
                    icon_url: row.text_or_empty("icon_url"),
                    width: row.integer("width").unwrap_or(0),
                    height: row.integer("height").unwrap_or(0),
                    last_updated_raw,
                    last_updated: last_updated_raw.and_then(firefox_micros_to_unix),
                    data_len: row.value_len("data"),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_pages_w_icons", self.row_limit)? {
            for row in rows.iter() {
                let page_url = row.text_or_empty("page_url");
                if page_url.is_empty() {
                    continue;
                }
                self.favicons.push(FaviconEntry {
                    page_url,
                    icon_url: String::new(),
                    width: 0,
                    height: 0,
                    last_updated_raw: None,
                    last_updated: None,
                    data_len: 0,
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_keywords", self.row_limit)? {
            for row in rows.iter() {
                let keyword = row.text_or_empty("keyword");
                if keyword.is_empty() {
                    continue;
                }
                self.searches.push(SearchTerm {
                    lower_term: keyword.to_lowercase(),
                    term: keyword,
                    url_id: row.integer("place_id").unwrap_or(0),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "moz_annos", self.row_limit)? {
            for row in rows.iter() {
                let content = row.text_or_empty("content");
                let attribute_id = row.integer("anno_attribute_id").unwrap_or(0);
                if content.is_empty() && attribute_id == 0 {
                    continue;
                }
                let added_raw = row.integer("dateAdded");
                let modified_raw = row.integer("lastModified");
                self.annotations.push(AnnotationEntry {
                    place_id: row.integer("place_id").unwrap_or(0),
                    attribute_id,
                    content,
                    flags: row.integer("flags").unwrap_or(0),
                    added_raw,
                    added: added_raw.and_then(firefox_micros_to_unix),
                    modified_raw,
                    modified: modified_raw.and_then(firefox_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "webappsstore2", self.row_limit)? {
            for row in rows.iter() {
                self.local_storage.push(LocalStorageEntry {
                    origin: row.text_or_empty("scope"),
                    key: row.text_or_empty("key"),
                    value_len: row.value_len("value"),
                });
            }
        }
        Ok(())
    }

    fn read_safari(&mut self, sqlite: &Sqlite, schema: &[Table]) -> Result<(), BrowserError> {
        if let Some(rows) = Rows::read(sqlite, schema, "history_items", self.row_limit)? {
            for row in rows.iter() {
                let Some(url) = row.text("url") else {
                    continue;
                };
                let last_visit_raw = row.integer("last_visit_time");
                self.history.push(HistoryEntry {
                    url,
                    title: row
                        .text("title")
                        .or_else(|| row.text("display_title"))
                        .unwrap_or_default(),
                    visits: row.integer("visit_count").unwrap_or(0),
                    last_visit_raw,
                    last_visit: last_visit_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "history_visits", self.row_limit)? {
            for row in rows.iter() {
                let visit_raw = row.integer("visit_time");
                self.visits.push(VisitEntry {
                    url_id: row.integer("history_item").unwrap_or(0),
                    title: row.text_or_empty("title"),
                    visit_type: 0,
                    session: 0,
                    visit_raw,
                    visit: visit_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "history_tombstones", self.row_limit)? {
            for row in rows.iter() {
                let url = row.text_or_empty("url");
                let title = row.text_or_empty("title");
                if url.is_empty() && title.is_empty() {
                    continue;
                }
                let last_visit_raw = row
                    .integer("last_visit_time")
                    .or_else(|| row.integer("visit_time"));
                self.tombstones.push(HistoryEntry {
                    url,
                    title,
                    visits: row.integer("visit_count").unwrap_or(0),
                    last_visit_raw,
                    last_visit: last_visit_raw.and_then(webkit_micros_to_unix),
                });
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "downloads", self.row_limit)? {
            for row in rows.iter() {
                self.downloads
                    .push(download_from_row(&row, webkit_micros_to_unix));
            }
        }
        if let Some(rows) = Rows::read(sqlite, schema, "ItemTable", self.row_limit)? {
            for row in rows.iter() {
                let key = row.text_or_empty("key");
                if key.is_empty() {
                    continue;
                }
                self.local_storage.push(LocalStorageEntry {
                    origin: String::new(),
                    key,
                    value_len: row.value_len("value"),
                });
            }
        }
        Ok(())
    }

    /// Scan free space for records shaped like a known table and keep the
    /// ones that decode to an artifact.
    fn recover(
        &mut self,
        sqlite: &Sqlite,
        schema: &[Table],
        limit: usize,
    ) -> Result<(), BrowserError> {
        let limit = limit.min(MAX_ARTIFACTS);
        if limit == 0 {
            return Ok(());
        }
        let rows = sqlite.recover_rows(limit).map_err(BrowserError::Sqlite)?;
        let shapes = candidate_shapes(schema);
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for row in rows {
            if self.recovered.len() >= limit {
                break;
            }
            for (table, columns) in &shapes {
                if columns.len() != row.values.len() {
                    continue;
                }
                // The same record is reachable from several candidate offsets
                // of a free region; keep the first.
                let key = format!("{table}:{:?}", row.values);
                if !seen.insert(key) {
                    continue;
                }
                let Some(mut artifact) = artifact_from_row(table, columns, &row.values) else {
                    continue;
                };
                artifact.browser = self.kind.label().to_string();
                artifact.source_offset = source_offset(sqlite, row.page, row.offset);
                self.recovered.push(RecoveredArtifact {
                    artifact,
                    page: row.page,
                    offset: row.offset,
                    source: row.source,
                    table: table.to_string(),
                });
                break;
            }
        }
        Ok(())
    }
}

/// Detail line of a download artifact: the recorded size and state, or a note
/// when the row carries neither (a `downloads_url_chains` entry has no
/// metadata of its own).
fn download_detail(total_bytes: i64, state: i64) -> String {
    let mut detail = Vec::new();
    if total_bytes != 0 {
        detail.push(format!("{total_bytes} bytes"));
    }
    if state != 0 {
        detail.push(format!("state {state}"));
    }
    if detail.is_empty() {
        detail.push("no size or state recorded".to_string());
    }
    detail.join(", ")
}

/// A download row of any browser, its timestamps converted with `convert`.
fn download_from_row(row: &Row<'_>, convert: fn(i64) -> Option<i64>) -> DownloadEntry {
    let start_raw = row
        .integer("start_time")
        .or_else(|| row.integer("dateAdded"))
        .or_else(|| row.integer("date_added"));
    let end_raw = row
        .integer("end_time")
        .or_else(|| row.integer("lastModified"))
        .or_else(|| row.integer("date_finished"));
    DownloadEntry {
        url: row
            .text("tab_url")
            .or_else(|| row.text("url"))
            .or_else(|| row.text("source"))
            .unwrap_or_default(),
        target: row
            .text("target_path")
            .or_else(|| row.text("path"))
            .or_else(|| row.text("target"))
            .unwrap_or_default(),
        total_bytes: row
            .integer("total_bytes")
            .or_else(|| row.integer("totalBytes"))
            .unwrap_or(0),
        state: row.integer("state").unwrap_or(0),
        start_raw,
        start: start_raw.and_then(convert),
        end_raw,
        end: end_raw.and_then(convert),
    }
}

/// Decode one recovered record by the table shape it matched. Only records
/// with plausible content become artifacts, so random free-space bytes do
/// not flood the result.
fn artifact_from_row(table: &str, columns: &[String], values: &[Value]) -> Option<BrowserArtifact> {
    let row = Row { columns, values };
    let profile = format!("{table} (recovered)");
    match table {
        "urls" | "moz_places" => {
            let url = row.text("url")?;
            if !looks_like_url(&url) {
                return None;
            }
            let raw = row
                .integer("last_visit_time")
                .or_else(|| row.integer("last_visit_date"));
            let convert = if table == "urls" {
                webkit_micros_to_unix
            } else {
                firefox_micros_to_unix
            };
            Some(BrowserArtifact::new(
                ArtifactKind::History,
                &profile,
                &url,
                &row.text_or_empty("title"),
                raw,
                raw.and_then(convert),
            ))
        }
        "history_items" => {
            let url = row.text("url")?;
            if !looks_like_url(&url) {
                return None;
            }
            let raw = row.integer("last_visit_time");
            Some(BrowserArtifact::new(
                ArtifactKind::History,
                &profile,
                &url,
                &row.text("title")
                    .or_else(|| row.text("display_title"))
                    .unwrap_or_default(),
                raw,
                raw.and_then(webkit_micros_to_unix),
            ))
        }
        "history_tombstones" => {
            let url = row.text("url")?;
            if !looks_like_url(&url) {
                return None;
            }
            Some(BrowserArtifact::new(
                ArtifactKind::History,
                &profile,
                &url,
                &row.text_or_empty("title"),
                None,
                None,
            ))
        }
        "visits" | "history_visits" | "moz_historyvisits" => {
            let raw = row
                .integer("visit_time")
                .or_else(|| row.integer("visit_date"))?;
            let convert = if table == "moz_historyvisits" {
                firefox_micros_to_unix
            } else {
                webkit_micros_to_unix
            };
            Some(BrowserArtifact::new(
                ArtifactKind::Visit,
                &profile,
                "",
                &row.text_or_empty("title"),
                Some(raw),
                convert(raw),
            ))
        }
        "downloads" | "moz_downloads" | "downloads_url_chains" => {
            let url = row
                .text("tab_url")
                .or_else(|| row.text("url"))
                .or_else(|| row.text("source"))?;
            if url.is_empty() {
                return None;
            }
            let convert = if table == "moz_downloads" {
                firefox_micros_to_unix
            } else {
                webkit_micros_to_unix
            };
            let raw = row
                .integer("start_time")
                .or_else(|| row.integer("dateAdded"));
            Some(BrowserArtifact::new(
                ArtifactKind::Download,
                &profile,
                &url,
                &row.text("target_path")
                    .or_else(|| row.text("target"))
                    .unwrap_or_default(),
                raw,
                raw.and_then(convert),
            ))
        }
        "keyword_search_terms" | "moz_keywords" => {
            let term = row
                .text("term")
                .or_else(|| row.text("keyword"))
                .unwrap_or_default();
            if term.is_empty() {
                return None;
            }
            Some(BrowserArtifact::new(
                ArtifactKind::Search,
                &profile,
                "",
                &term,
                None,
                None,
            ))
        }
        "cookies" | "moz_cookies" => {
            let host = row
                .text("host_key")
                .or_else(|| row.text("host"))
                .unwrap_or_default();
            let name = row.text_or_empty("name");
            if host.is_empty() && name.is_empty() {
                return None;
            }
            let raw = row.integer("expires_utc").or_else(|| row.integer("expiry"));
            // Firefox stores cookie expiry in Unix seconds; Chromium in
            // microseconds since 1601-01-01.
            let timestamp = if table == "moz_cookies" {
                raw
            } else {
                raw.and_then(webkit_micros_to_unix)
            };
            Some(BrowserArtifact::new(
                ArtifactKind::Cookie,
                &profile,
                &host,
                &name,
                raw,
                timestamp,
            ))
        }
        "autofill" | "moz_formhistory" | "autofill_edge_field_values" => {
            let name = row
                .text("name")
                .or_else(|| row.text("fieldname"))
                .or_else(|| row.text("field_name"))
                .unwrap_or_default();
            let value = row
                .text("value")
                .or_else(|| row.text("field_value"))
                .unwrap_or_default();
            if name.is_empty() && value.is_empty() {
                return None;
            }
            Some(BrowserArtifact::new(
                ArtifactKind::Autofill,
                &profile,
                "",
                &name,
                None,
                None,
            ))
        }
        "autofill_profiles" => {
            let name = row
                .text("company_name")
                .or_else(|| row.text("city"))
                .or_else(|| row.text("country_code"))?;
            let raw = row.integer("use_date");
            Some(BrowserArtifact::new(
                ArtifactKind::Autofill,
                &profile,
                "",
                &name,
                raw,
                raw.and_then(webkit_micros_to_unix),
            ))
        }
        "credit_cards" => {
            let name = row.text("name_on_card").or_else(|| row.text("nickname"))?;
            let raw = row.integer("use_date");
            Some(BrowserArtifact::new(
                ArtifactKind::CreditCard,
                &profile,
                "",
                &name,
                raw,
                raw.and_then(webkit_micros_to_unix),
            ))
        }
        "logins" | "login_data" => {
            let origin = row
                .text("origin_url")
                .or_else(|| row.text("signon_realm"))?;
            if origin.is_empty() {
                return None;
            }
            let raw = row.integer("date_last_used");
            Some(BrowserArtifact::new(
                ArtifactKind::Login,
                &profile,
                &origin,
                &row.text_or_empty("username_value"),
                raw,
                raw.and_then(webkit_micros_to_unix),
            ))
        }
        "moz_bookmarks" => {
            let title = row.text_or_empty("title");
            if title.is_empty() {
                return None;
            }
            let raw = row.integer("lastModified");
            Some(BrowserArtifact::new(
                ArtifactKind::Bookmark,
                &profile,
                "",
                &title,
                raw,
                raw.and_then(firefox_micros_to_unix),
            ))
        }
        "favicons" | "moz_icons" | "favicon_bitmaps" | "moz_pages_w_icons" => {
            let icon_url = row
                .text("url")
                .or_else(|| row.text("icon_url"))
                .unwrap_or_default();
            let page_url = row.text_or_empty("page_url");
            if icon_url.is_empty() && page_url.is_empty() {
                return None;
            }
            let raw = row.integer("last_updated");
            let convert = if table == "favicons" || table == "favicon_bitmaps" {
                webkit_micros_to_unix
            } else {
                firefox_micros_to_unix
            };
            Some(BrowserArtifact::new(
                ArtifactKind::Favicon,
                &profile,
                &icon_url,
                &page_url,
                raw,
                raw.and_then(convert),
            ))
        }
        "webappsstore2" | "ItemTable" => {
            let key = row.text("key")?;
            if key.is_empty() {
                return None;
            }
            Some(BrowserArtifact::new(
                ArtifactKind::LocalStorage,
                &profile,
                &row.text_or_empty("scope"),
                &key,
                None,
                None,
            ))
        }
        "keywords" => {
            let short_name = row.text_or_empty("short_name");
            let keyword = row.text_or_empty("keyword");
            if short_name.is_empty() && keyword.is_empty() {
                return None;
            }
            Some(
                BrowserArtifact::new(
                    ArtifactKind::Keyword,
                    &profile,
                    &row.text_or_empty("url"),
                    &short_name,
                    None,
                    None,
                )
                .with_detail(format!("keyword {keyword}")),
            )
        }
        "top_sites" => {
            let url = row.text("url")?;
            if !looks_like_url(&url) {
                return None;
            }
            Some(
                BrowserArtifact::new(
                    ArtifactKind::TopSite,
                    &profile,
                    &url,
                    &row.text_or_empty("title"),
                    None,
                    None,
                )
                .with_detail(format!("rank {}", row.integer("url_rank").unwrap_or(0))),
            )
        }
        "omni_box_shortcuts" => {
            let text = row.text("text").or_else(|| row.text("url"))?;
            if text.is_empty() {
                return None;
            }
            Some(BrowserArtifact::new(
                ArtifactKind::Shortcut,
                &profile,
                &row.text_or_empty("url"),
                &text,
                None,
                None,
            ))
        }
        "moz_annos" => {
            let content = row.text("content")?;
            if content.is_empty() {
                return None;
            }
            let raw = row.integer("lastModified");
            Some(
                BrowserArtifact::new(
                    ArtifactKind::Annotation,
                    &profile,
                    "",
                    &content,
                    raw,
                    raw.and_then(firefox_micros_to_unix),
                )
                .with_detail(format!(
                    "attribute {}, place {}",
                    row.integer("anno_attribute_id").unwrap_or(0),
                    row.integer("place_id").unwrap_or(0)
                )),
            )
        }
        _ => None,
    }
}

/// Whether text looks like a navigable URL rather than arbitrary recovered
/// bytes.
fn looks_like_url(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    lowered.contains("://")
        || [
            "about:",
            "file:",
            "chrome:",
            "edge:",
            "brave:",
            "moz-extension:",
        ]
        .iter()
        .any(|scheme| lowered.starts_with(scheme))
}
fn detect_browser(tables: &[String]) -> Option<BrowserKind> {
    let has = |name: &str| tables.iter().any(|table| table == name);
    const FIREFOX: [&str; 11] = [
        "moz_places",
        "moz_historyvisits",
        "moz_downloads",
        "moz_cookies",
        "moz_formhistory",
        "moz_bookmarks",
        "moz_icons",
        "moz_pages_w_icons",
        "moz_keywords",
        "moz_annos",
        "webappsstore2",
    ];
    const SAFARI: [&str; 4] = [
        "history_items",
        "history_visits",
        "history_tombstones",
        "ItemTable",
    ];
    const CHROMIUM: [&str; 16] = [
        "urls",
        "visits",
        "downloads",
        "downloads_url_chains",
        "keyword_search_terms",
        "cookies",
        "login_data",
        "logins",
        "autofill",
        "autofill_profiles",
        "autofill_edge_field_values",
        "credit_cards",
        "favicons",
        "favicon_bitmaps",
        "top_sites",
        "omni_box_shortcuts",
    ];
    if FIREFOX.iter().any(|&name| has(name)) {
        Some(BrowserKind::Firefox)
    } else if SAFARI.iter().any(|&name| has(name)) {
        Some(BrowserKind::Safari)
    } else if CHROMIUM.iter().any(|&name| has(name)) {
        Some(BrowserKind::Chromium)
    } else {
        None
    }
}

fn is_internal_table(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("sqlite_")
}

/// The tables whose records can be decoded by shape, with their columns.
fn candidate_shapes(schema: &[Table]) -> Vec<(&str, Vec<String>)> {
    schema
        .iter()
        .filter(|table| table.kind == TableKind::Table && !is_internal_table(&table.name))
        .filter_map(|table| {
            let columns = column_names(table);
            if columns.is_empty() {
                None
            } else {
                Some((table.name.as_str(), columns))
            }
        })
        .collect()
}

/// Byte offset of a recovered cell in the input, from its page and page
/// offset.
fn source_offset(sqlite: &Sqlite, page: u32, offset: usize) -> Option<usize> {
    (page as usize)
        .saturating_sub(1)
        .checked_mul(sqlite.page_size())
        .and_then(|base| base.checked_add(offset))
}

/// Tables whose records are history entries.
fn is_history_table(name: &str) -> bool {
    matches!(
        name,
        "urls" | "moz_places" | "history_items" | "history_tombstones"
    )
}

fn find_table<'a>(schema: &'a [Table], name: &str) -> Option<&'a Table> {
    schema
        .iter()
        .find(|table| table.kind == TableKind::Table && table.name == name)
}

/// The decoded rows of one table together with its column names.
struct Rows {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
}

impl Rows {
    /// Read `name` with at most `limit` rows, or `None` when the schema has no
    /// such table.
    fn read(
        sqlite: &Sqlite,
        schema: &[Table],
        name: &str,
        limit: usize,
    ) -> Result<Option<Self>, BrowserError> {
        let Some(table) = find_table(schema, name) else {
            return Ok(None);
        };
        let rows = sqlite
            .rows(table, limit)
            .map_err(|error| BrowserError::Table {
                table: name.to_string(),
                error,
            })?;
        Ok(Some(Rows {
            columns: column_names(table),
            rows,
        }))
    }

    fn iter(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|values| Row {
            columns: &self.columns,
            values,
        })
    }
}

/// One record addressed by column name.
struct Row<'a> {
    columns: &'a [String],
    values: &'a [Value],
}

impl Row<'_> {
    fn get(&self, name: &str) -> Option<&Value> {
        let index = self
            .columns
            .iter()
            .position(|column| column.eq_ignore_ascii_case(name))?;
        self.values.get(index)
    }

    fn text(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            Value::Text(text) => Some(text.clone()),
            Value::Blob(blob) => Some(String::from_utf8_lossy(blob).into_owned()),
            _ => None,
        }
    }

    fn text_or_empty(&self, name: &str) -> String {
        self.text(name).unwrap_or_default()
    }

    fn integer(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            Value::Integer(value) => Some(*value),
            Value::Real(value)
                if value.is_finite() && *value >= i64::MIN as f64 && *value <= i64::MAX as f64 =>
            {
                Some(*value as i64)
            }
            _ => None,
        }
    }

    /// Length of a blob or text value; 0 for NULL and numbers.
    fn value_len(&self, name: &str) -> usize {
        match self.get(name) {
            Some(Value::Blob(blob)) => blob.len(),
            Some(Value::Text(text)) => text.len(),
            _ => 0,
        }
    }

    fn flag(&self, name: &str) -> bool {
        self.integer(name).is_some_and(|value| value != 0)
    }
}

/// The column names of a table, in record order, from its `CREATE TABLE` SQL.
fn column_names(table: &Table) -> Vec<String> {
    table
        .sql
        .as_deref()
        .map(sql_column_names)
        .unwrap_or_default()
}

/// The column names in the parenthesised definition list of a `CREATE TABLE`
/// statement, in order, without table constraints.
fn sql_column_names(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let Some(close) = matching_paren(sql, open) else {
        return Vec::new();
    };
    split_top_level(&sql[open + 1..close])
        .into_iter()
        .filter_map(column_name)
        .collect()
}

/// The closing parenthesis that matches the one at `open`, skipping quoted
/// strings and identifiers.
fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut index = open;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(end) => {
                if byte == end {
                    if bytes.get(index + 1) == Some(&end) {
                        index += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => match byte {
                b'\'' | b'"' | b'`' => quote = Some(byte),
                b'[' => quote = Some(b']'),
                b'(' => depth += 1,
                b')' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(index);
                    }
                }
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// Split on commas that are outside parentheses and quotes.
fn split_top_level(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(end) => {
                if byte == end {
                    if bytes.get(index + 1) == Some(&end) {
                        index += 1;
                    } else {
                        quote = None;
                    }
                }
            }
            None => match byte {
                b'\'' | b'"' | b'`' => quote = Some(byte),
                b'[' => quote = Some(b']'),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&body[start..index]);
                    start = index + 1;
                }
                _ => {}
            },
        }
        index += 1;
    }
    parts.push(&body[start..]);
    parts
}

/// The column name at the start of one definition, or `None` for a table
/// constraint.
fn column_name(definition: &str) -> Option<String> {
    let definition = definition.trim();
    let first = *definition.as_bytes().first()?;
    let name = match first {
        b'"' | b'\'' | b'`' | b'[' => {
            let close = if first == b'[' { b']' } else { first };
            let end = definition[1..].find(close as char)? + 1;
            definition[1..end].to_string()
        }
        _ => {
            let end = definition
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
                .unwrap_or(definition.len());
            definition[..end].to_string()
        }
    };
    if name.is_empty() {
        return None;
    }
    let upper = name.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CONSTRAINT" | "PRIMARY" | "UNIQUE" | "CHECK" | "FOREIGN"
    ) {
        return None;
    }
    Some(name)
}

fn be32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn le_int_at(bytes: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from(le32_at(bytes, offset)? as i32))
}

fn le_int64_at(bytes: &[u8], offset: usize) -> Option<i64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(slice);
    Some(i64::from_le_bytes(array))
}

fn le_f64_at(bytes: &[u8], offset: usize) -> Option<f64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(slice);
    Some(f64::from_le_bytes(array))
}

/// A failure while reading Safari's binary cookies file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BinaryCookiesError {
    TooShort,
    BadMagic,
    Malformed(&'static str),
    LimitExceeded(&'static str),
}

impl fmt::Display for BinaryCookiesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BinaryCookiesError::TooShort => write!(f, "the input is too short"),
            BinaryCookiesError::BadMagic => write!(f, "not a Safari binary cookies file"),
            BinaryCookiesError::Malformed(what) => write!(f, "malformed binary cookies: {what}"),
            BinaryCookiesError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for BinaryCookiesError {}

/// Cookies read from Safari's `Cookies.binarycookies` file.
///
/// The file stores cookie values in plain text, so [`CookieEntry::value`] is
/// filled here, unlike the encrypted values of a SQLite cookie store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BinaryCookies {
    cookies: Vec<CookieEntry>,
}

impl BinaryCookies {
    /// Parse the file. A truncated page ends the read with the cookies found
    /// so far; a bad file header is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, BinaryCookiesError> {
        if bytes.len() < 8 {
            return Err(BinaryCookiesError::TooShort);
        }
        if bytes.get(..4) != Some(b"cook".as_slice()) {
            return Err(BinaryCookiesError::BadMagic);
        }
        let page_count = be32_at(bytes, 4).ok_or(BinaryCookiesError::TooShort)? as usize;
        if page_count > MAX_COOKIE_PAGES {
            return Err(BinaryCookiesError::LimitExceeded("cookie pages"));
        }
        let sizes_end = page_count
            .checked_mul(4)
            .and_then(|sizes| sizes.checked_add(8))
            .ok_or(BinaryCookiesError::Malformed("page table"))?;
        if sizes_end > bytes.len() {
            return Err(BinaryCookiesError::TooShort);
        }
        let mut cookies = Vec::new();
        let mut page_start = sizes_end;
        for index in 0..page_count {
            let size = be32_at(bytes, 8 + index * 4).ok_or(BinaryCookiesError::TooShort)? as usize;
            if size == 0 {
                break;
            }
            let page_end = page_start
                .checked_add(size)
                .ok_or(BinaryCookiesError::Malformed("page size"))?;
            let Some(page) = bytes.get(page_start..page_end) else {
                break;
            };
            page_start = page_end;
            if page.len() < BINARY_COOKIE_PAGE_HEADER {
                continue;
            }
            let count =
                le32_at(page, 4).ok_or(BinaryCookiesError::Malformed("cookie count"))? as usize;
            let offsets_end = count
                .checked_mul(4)
                .and_then(|offsets| offsets.checked_add(BINARY_COOKIE_PAGE_HEADER))
                .ok_or(BinaryCookiesError::Malformed("cookie offsets"))?;
            if offsets_end > page.len() {
                continue;
            }
            for cookie_index in 0..count {
                if cookies.len() >= MAX_BINARY_COOKIES {
                    return Err(BinaryCookiesError::LimitExceeded("binary cookies"));
                }
                let offset = le32_at(page, BINARY_COOKIE_PAGE_HEADER + cookie_index * 4)
                    .ok_or(BinaryCookiesError::Malformed("cookie offset"))?
                    as usize;
                if let Some(cookie) = parse_binary_cookie(page, offset) {
                    cookies.push(cookie);
                }
            }
        }
        Ok(Self { cookies })
    }

    pub fn cookies(&self) -> Vec<CookieEntry> {
        self.cookies.clone()
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// The cookies as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.cookies
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|cookie| {
                BrowserArtifact::new(
                    ArtifactKind::Cookie,
                    "binarycookies",
                    &cookie.host,
                    &cookie.name,
                    cookie.expires_raw,
                    cookie.expires,
                )
                .with_browser(BrowserKind::Safari)
                .with_detail(if cookie.secure {
                    "value in plain text, secure"
                } else {
                    "value in plain text"
                })
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Safari binary cookies: {} cookies", self.cookies.len())
    }
}

/// Decode one cookie record at `offset` in a page. Offsets in the record are
/// relative to the record start.
fn parse_binary_cookie(page: &[u8], offset: usize) -> Option<CookieEntry> {
    let size = le32_at(page, offset)? as usize;
    if size < BINARY_COOKIE_RECORD_HEADER {
        return None;
    }
    let end = offset.checked_add(size)?;
    let record = page.get(offset..end)?;
    let flags = le32_at(record, 8)?;
    let domain_offset = le32_at(record, 16)? as usize;
    let name_offset = le32_at(record, 20)? as usize;
    let path_offset = le32_at(record, 24)? as usize;
    let value_offset = le32_at(record, 28)? as usize;
    let expiry = le_f64_at(record, 40)?;
    let host = cookie_string(record, domain_offset)?;
    let name = cookie_string(record, name_offset)?;
    let _path = cookie_string(record, path_offset);
    let value = cookie_string(record, value_offset).unwrap_or_default();
    let expires_raw = if expiry.is_finite() && expiry > 0.0 && expiry <= i64::MAX as f64 {
        Some(expiry as i64)
    } else {
        None
    };
    Some(CookieEntry {
        host,
        name,
        value,
        encrypted_value_len: 0,
        expires_raw,
        expires: expires_raw.and_then(apple_seconds_to_unix),
        secure: flags & 1 != 0,
    })
}

/// A NUL-terminated string inside one cookie record.
fn cookie_string(record: &[u8], offset: usize) -> Option<String> {
    let bytes = record.get(offset..)?;
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    if end > MAX_COOKIE_STRING {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

/// A failure while reading an SNSS session file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    TooShort,
    BadMagic,
    LimitExceeded(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::TooShort => write!(f, "the input is too short for an SNSS file"),
            SessionError::BadMagic => write!(f, "not an SNSS session file"),
            SessionError::LimitExceeded(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// The `SNSS` magic at the start of a Chromium session file.
const SNSS_MAGIC: &[u8; 4] = b"SNSS";
/// Magic and version.
const SNSS_HEADER_SIZE: usize = 8;

/// Session service command ids, from Chromium's
/// `components/sessions/core/session_service_commands.cc`.
const CMD_SET_TAB_WINDOW: u8 = 0;
const CMD_SET_TAB_INDEX_IN_WINDOW: u8 = 2;
const CMD_UPDATE_TAB_NAVIGATION: u8 = 6;
const CMD_SET_SELECTED_NAVIGATION_INDEX: u8 = 7;
const CMD_SET_PINNED_STATE: u8 = 12;
const CMD_TAB_CLOSED: u8 = 16;
const CMD_WINDOW_CLOSED: u8 = 17;
const CMD_SET_ACTIVE_WINDOW: u8 = 20;
const CMD_LAST_ACTIVE_TIME: u8 = 21;

/// Tabs restored from a Chromium-family (Chrome, Edge, Brave) `SNSS` session
/// or tabs file.
///
/// The file is a command log, so it is replayed: tab/window creation and
/// removal, navigation updates and selection, pinning and last-active times
/// are applied in file order. Each restored tab reports its selected
/// navigation, or the highest one recorded when that cannot be resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionFile {
    tabs: Vec<SessionTab>,
    active_window: Option<i64>,
}

impl SessionFile {
    /// Replay an SNSS file. A truncated tail ends the replay with the tabs
    /// restored so far; a bad header is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, SessionError> {
        if bytes.len() < SNSS_HEADER_SIZE {
            return Err(SessionError::TooShort);
        }
        if bytes.get(..4) != Some(SNSS_MAGIC.as_slice()) {
            return Err(SessionError::BadMagic);
        }
        // The version (1 or 3 in practice) does not change the command framing
        // that is read here.
        let mut tabs: BTreeMap<i64, SessionTabState> = BTreeMap::new();
        let mut active_window = None;
        let mut commands = 0usize;
        let mut offset = SNSS_HEADER_SIZE;
        while offset.saturating_add(3) <= bytes.len() {
            if commands >= MAX_SESSION_COMMANDS {
                return Err(SessionError::LimitExceeded("session commands"));
            }
            commands += 1;
            let size = usize::from(le16_at(bytes, offset).ok_or(SessionError::TooShort)?);
            if size == 0 {
                break;
            }
            let start = offset
                .checked_add(2)
                .ok_or(SessionError::LimitExceeded("session command size"))?;
            let end = start
                .checked_add(size)
                .ok_or(SessionError::LimitExceeded("session command size"))?;
            let Some(command) = bytes.get(start..end) else {
                break;
            };
            let Some((&id, payload)) = command.split_first() else {
                break;
            };
            match id {
                CMD_SET_TAB_WINDOW => {
                    if let (Some(window), Some(tab)) =
                        (le_int_at(payload, 0), le_int_at(payload, 4))
                    {
                        tab_entry(&mut tabs, tab).tab.window_id = window;
                    }
                }
                CMD_SET_TAB_INDEX_IN_WINDOW => {
                    if let (Some(tab), Some(index)) = (le_int_at(payload, 0), le_int_at(payload, 4))
                    {
                        tab_entry(&mut tabs, tab).tab.index = index;
                    }
                }
                CMD_UPDATE_TAB_NAVIGATION => {
                    if let Some((tab, index, url, title, timestamp_raw)) =
                        decode_navigation(payload)
                    {
                        let state = tab_entry(&mut tabs, tab);
                        if state.navigations.len() >= MAX_SESSION_NAVIGATIONS {
                            return Err(SessionError::LimitExceeded("session navigations"));
                        }
                        state.navigations.insert(
                            index,
                            SessionNavigation {
                                url,
                                title,
                                timestamp_raw,
                            },
                        );
                    }
                }
                CMD_SET_SELECTED_NAVIGATION_INDEX => {
                    if let (Some(tab), Some(index)) = (le_int_at(payload, 0), le_int_at(payload, 4))
                    {
                        tab_entry(&mut tabs, tab).selected = Some(index);
                    }
                }
                CMD_SET_PINNED_STATE => {
                    if let Some(tab) = le_int_at(payload, 0)
                        && let Some(&pinned) = payload.get(4)
                    {
                        tab_entry(&mut tabs, tab).tab.pinned = pinned != 0;
                    }
                }
                CMD_TAB_CLOSED => {
                    if let Some(tab) = le_int_at(payload, 0) {
                        tabs.remove(&tab);
                    }
                }
                CMD_WINDOW_CLOSED => {
                    if let Some(window) = le_int_at(payload, 0) {
                        tabs.retain(|_, state| state.tab.window_id != window);
                    }
                }
                CMD_SET_ACTIVE_WINDOW => {
                    if let Some(window) = le_int_at(payload, 0) {
                        active_window = Some(window);
                    }
                }
                CMD_LAST_ACTIVE_TIME => {
                    if let (Some(tab), Some(raw)) =
                        (le_int_at(payload, 0), last_active_time(payload))
                    {
                        let entry = &mut tab_entry(&mut tabs, tab).tab;
                        entry.timestamp_raw = Some(raw);
                        entry.timestamp = webkit_micros_to_unix(raw);
                    }
                }
                _ => {}
            }
            if tabs.len() > MAX_SESSION_TABS {
                return Err(SessionError::LimitExceeded("session tabs"));
            }
            offset = end;
        }
        Ok(Self {
            tabs: tabs.into_values().map(SessionTabState::finish).collect(),
            active_window,
        })
    }

    /// The tabs still open after the replay, ordered by tab id.
    pub fn tabs(&self) -> Vec<SessionTab> {
        self.tabs.clone()
    }

    /// The window active at the end of the log, when one was selected.
    pub fn active_window(&self) -> Option<i64> {
        self.active_window
    }

    /// Distinct window ids of the restored tabs.
    pub fn window_count(&self) -> usize {
        self.tabs
            .iter()
            .map(|tab| tab.window_id)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// The tabs as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        session_artifacts(&self.tabs)
            .into_iter()
            .map(|artifact| artifact.with_browser(BrowserKind::Chromium))
            .collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "SNSS session: {} tabs in {} windows",
            self.tabs.len(),
            self.window_count()
        )
    }
}

/// The replayed state of one tab: its visual fields and every navigation the
/// log recorded, so the selected one can be resolved at the end.
#[derive(Default)]
struct SessionTabState {
    tab: SessionTab,
    navigations: BTreeMap<i64, SessionNavigation>,
    selected: Option<i64>,
}

/// One navigation entry of a session tab.
#[derive(Clone)]
struct SessionNavigation {
    url: String,
    title: String,
    timestamp_raw: Option<i64>,
}

impl SessionTabState {
    /// The selected navigation, or the highest one when the selected index
    /// was never recorded.
    fn current(&self) -> Option<&SessionNavigation> {
        if let Some(index) = self.selected
            && let Some(navigation) = self.navigations.get(&index)
        {
            return Some(navigation);
        }
        self.navigations.values().next_back()
    }

    /// The tab with its current navigation applied.
    fn finish(mut self) -> SessionTab {
        let current = self.current().cloned();
        if let Some(navigation) = current {
            self.tab.url = navigation.url;
            self.tab.title = navigation.title;
            if self.tab.timestamp_raw.is_none() {
                self.tab.timestamp_raw = navigation.timestamp_raw;
                self.tab.timestamp = navigation.timestamp_raw.and_then(webkit_micros_to_unix);
            }
        }
        self.tab
    }
}

/// The state of `tab_id`, created empty when the log mentions it first.
fn tab_entry(tabs: &mut BTreeMap<i64, SessionTabState>, tab_id: i64) -> &mut SessionTabState {
    tabs.entry(tab_id).or_insert_with(|| SessionTabState {
        tab: SessionTab {
            tab_id,
            ..SessionTab::default()
        },
        ..SessionTabState::default()
    })
}

/// The timestamp of a `LastActiveTime` payload: the raw struct has four bytes
/// of padding after the tab id, while older pickled versions do not.
fn last_active_time(payload: &[u8]) -> Option<i64> {
    if payload.len() >= 16 {
        le_int64_at(payload, 8)
    } else {
        le_int64_at(payload, 4)
    }
}

/// Decode an `UpdateTabNavigation` payload: the pickle size, tab id,
/// navigation index, URL, title and, when the record is long enough, the
/// navigation timestamp.
fn decode_navigation(payload: &[u8]) -> Option<(i64, i64, String, String, Option<i64>)> {
    let mut pickle = Pickle::new(payload)?;
    let tab = i64::from(pickle.int()?);
    let index = i64::from(pickle.int()?);
    let url = pickle.string()?;
    let title = pickle.string16()?;
    let timestamp_raw = pickle.navigation_timestamp();
    Some((tab, index, url, title, timestamp_raw))
}

/// A reader for Chromium's `base::Pickle`, which pads fields to four bytes.
struct Pickle<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Pickle<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let size = le32_at(bytes, 0)? as usize;
        let end = 4usize.checked_add(size)?;
        if end > bytes.len() {
            return None;
        }
        Some(Self {
            bytes: &bytes[..end],
            pos: 4,
        })
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    /// Skip the padding that brings the next field to a four-byte boundary.
    fn align(&mut self) {
        self.pos = self.pos.saturating_add(3) & !3;
    }

    fn int(&mut self) -> Option<i32> {
        let bytes = self.take(4)?;
        Some(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn int64(&mut self) -> Option<i64> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Some(i64::from_le_bytes(array))
    }

    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.int()?).ok()?;
        if len > MAX_SESSION_STRING {
            return None;
        }
        let text = String::from_utf8_lossy(self.take(len)?).into_owned();
        self.align();
        Some(text)
    }

    fn string16(&mut self) -> Option<String> {
        let len = usize::try_from(self.int()?).ok()?;
        if len > MAX_SESSION_STRING / 2 {
            return None;
        }
        let bytes = self.take(len.checked_mul(2)?)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        self.align();
        Some(String::from_utf16_lossy(&units))
    }

    /// The optional tail of a navigation entry, up to its timestamp.
    fn navigation_timestamp(&mut self) -> Option<i64> {
        self.string()?; // encoded page state
        self.int()?; // transition type
        self.int()?; // type mask
        self.string()?; // referrer
        self.int()?; // obsolete referrer policy
        self.string()?; // original request URL
        self.int()?; // is overriding user agent
        self.int64() // microseconds since 1601-01-01
    }
}

/// Map session tabs to unified artifacts.
fn session_artifacts(tabs: &[SessionTab]) -> Vec<BrowserArtifact> {
    tabs.iter()
        .take(MAX_ARTIFACTS)
        .map(|tab| {
            BrowserArtifact::new(
                ArtifactKind::SessionTab,
                "session",
                &tab.url,
                &tab.title,
                tab.timestamp_raw,
                tab.timestamp,
            )
        })
        .collect()
}

/// Downloads recorded in Safari's `Downloads.plist`.
///
/// Each `DownloadHistory` entry is a dictionary; the known
/// `DownloadEntry*` keys are read, with a case-insensitive key match as the
/// fallback for other versions. Plist dates are already Unix seconds, so
/// `start_raw`/`end_raw` and `start`/`end` carry the same value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafariDownloads {
    downloads: Vec<DownloadEntry>,
}

impl SafariDownloads {
    pub fn parse(bytes: &[u8]) -> Result<Self, PlistError> {
        let plist = Plist::parse(bytes)?;
        let items = match plist.get("DownloadHistory") {
            Some(PlistValue::Array(items)) => items.as_slice(),
            _ => match plist.value() {
                PlistValue::Array(items) => items.as_slice(),
                _ => return Ok(Self::default()),
            },
        };
        let mut downloads = Vec::new();
        for item in items.iter().take(MAX_ROWS_PER_TABLE) {
            let PlistValue::Dict(map) = item else {
                continue;
            };
            let url = plist_text(map, &["DownloadEntryURL"], "url").unwrap_or_default();
            let target = plist_text(map, &["DownloadEntryPath"], "path").unwrap_or_default();
            if url.is_empty() && target.is_empty() {
                continue;
            }
            let start_raw = plist_date(map, &["DownloadEntryDateAddedKey"], "dateadded");
            let end_raw = plist_date(map, &["DownloadEntryDateFinishedKey"], "datefinished");
            downloads.push(DownloadEntry {
                url: url.to_string(),
                target: target.to_string(),
                total_bytes: plist_integer(
                    map,
                    &["DownloadEntryProgressTotalToLoad"],
                    "totaltoload",
                )
                .unwrap_or(0),
                state: plist_integer(map, &["DownloadEntryState"], "state").unwrap_or(0),
                start_raw,
                start: start_raw,
                end_raw,
                end: end_raw,
            });
        }
        Ok(Self { downloads })
    }

    pub fn downloads(&self) -> Vec<DownloadEntry> {
        self.downloads.clone()
    }

    pub fn len(&self) -> usize {
        self.downloads.len()
    }

    pub fn is_empty(&self) -> bool {
        self.downloads.is_empty()
    }

    /// The downloads as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.downloads
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|download| {
                BrowserArtifact::new(
                    ArtifactKind::Download,
                    "downloads_plist",
                    &download.url,
                    &download.target,
                    download.start_raw,
                    download.start,
                )
                .with_browser(BrowserKind::Safari)
                .with_detail(download_detail(download.total_bytes, download.state))
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Safari downloads: {} entries", self.downloads.len())
    }
}

/// Tabs restored from Safari's `LastSession.plist`.
///
/// `SessionWindows` holds the windows and each window's `SessionTabs` the tabs;
/// `TabURL` and `TabTitle` are read, with a case-insensitive key match as the
/// fallback. Window and tab ids are the array positions, since the plist has
/// no numeric ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafariSession {
    tabs: Vec<SessionTab>,
}

impl SafariSession {
    pub fn parse(bytes: &[u8]) -> Result<Self, PlistError> {
        let plist = Plist::parse(bytes)?;
        let mut tabs = Vec::new();
        let Some(PlistValue::Array(windows)) = plist.get("SessionWindows") else {
            return Ok(Self::default());
        };
        for (window_index, window) in windows.iter().enumerate() {
            let PlistValue::Dict(window_map) = window else {
                continue;
            };
            let Some(PlistValue::Array(session_tabs)) = window_map.get("SessionTabs") else {
                continue;
            };
            for (index, tab) in session_tabs.iter().enumerate() {
                if tabs.len() >= MAX_SESSION_TABS {
                    return Ok(Self { tabs });
                }
                let PlistValue::Dict(tab_map) = tab else {
                    continue;
                };
                let url = plist_text(tab_map, &["TabURL"], "url").unwrap_or_default();
                let title = plist_text(tab_map, &["TabTitle"], "title").unwrap_or_default();
                if url.is_empty() && title.is_empty() {
                    continue;
                }
                tabs.push(SessionTab {
                    window_id: window_index as i64,
                    tab_id: tabs.len() as i64,
                    index: index as i64,
                    url: url.to_string(),
                    title: title.to_string(),
                    pinned: false,
                    timestamp_raw: None,
                    timestamp: None,
                });
            }
        }
        Ok(Self { tabs })
    }

    pub fn tabs(&self) -> Vec<SessionTab> {
        self.tabs.clone()
    }

    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        session_artifacts(&self.tabs)
            .into_iter()
            .map(|artifact| artifact.with_browser(BrowserKind::Safari))
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Safari session: {} tabs", self.tabs.len())
    }
}

/// The first string value named by `names`, else the first string whose key
/// contains `needle`.
fn plist_text<'a>(
    map: &'a BTreeMap<String, PlistValue>,
    names: &[&str],
    needle: &str,
) -> Option<&'a str> {
    for name in names {
        if let Some(text) = map.get(*name).and_then(PlistValue::as_str) {
            return Some(text);
        }
    }
    let needle = needle.to_ascii_lowercase();
    map.iter()
        .find(|(key, _)| key.to_ascii_lowercase().contains(&needle))
        .and_then(|(_, value)| value.as_str())
}

/// The first integer value named by `names`, else the first integer whose key
/// contains `needle`.
fn plist_integer(map: &BTreeMap<String, PlistValue>, names: &[&str], needle: &str) -> Option<i64> {
    let integer = |value: &PlistValue| match value {
        PlistValue::Integer(number) => Some(*number),
        PlistValue::Real(number) if number.is_finite() => Some(*number as i64),
        _ => None,
    };
    for name in names {
        if let Some(number) = map.get(*name).and_then(integer) {
            return Some(number);
        }
    }
    let needle = needle.to_ascii_lowercase();
    map.iter()
        .find(|(key, _)| key.to_ascii_lowercase().contains(&needle))
        .and_then(|(_, value)| integer(value))
}

/// The first date value named by `names`, else the first date whose key
/// contains `needle`. Plist dates are Unix seconds.
fn plist_date(map: &BTreeMap<String, PlistValue>, names: &[&str], needle: &str) -> Option<i64> {
    let date = |value: &PlistValue| match value {
        PlistValue::Date(seconds) => Some(*seconds),
        PlistValue::Integer(seconds) => Some(*seconds),
        PlistValue::Real(seconds) if seconds.is_finite() => Some(*seconds as i64),
        _ => None,
    };
    for name in names {
        if let Some(seconds) = map.get(*name).and_then(date) {
            return Some(seconds);
        }
    }
    let needle = needle.to_ascii_lowercase();
    map.iter()
        .find(|(key, _)| key.to_ascii_lowercase().contains(&needle))
        .and_then(|(_, value)| date(value))
}

// ---------------------------------------------------------------------------
// JSON stores (Chromium Bookmarks and Preferences, Firefox logins and
// sessionstore)
// ---------------------------------------------------------------------------

/// Nesting of JSON arrays and objects read at most.
pub const MAX_JSON_DEPTH: usize = 64;
/// Values one JSON document may materialize.
const MAX_JSON_NODES: usize = 2_000_000;
/// Bytes of one JSON string at most.
const MAX_JSON_STRING: usize = 1 << 20;
/// Elements of one JSON array or object at most.
const MAX_JSON_ENTRIES: usize = 500_000;
/// Decompressed bytes of a Firefox session store at most.
const MAX_JSON_DECOMPRESSED: usize = 64 << 20;

/// A failure while reading a JSON browser store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    /// The input ends inside a value.
    TooShort,
    /// The input is not valid JSON.
    Malformed(&'static str),
    /// Nesting exceeds [`MAX_JSON_DEPTH`].
    TooDeep,
    /// A count or length exceeds its cap.
    TooLarge(&'static str),
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JsonError::TooShort => write!(f, "the JSON input is truncated"),
            JsonError::Malformed(what) => write!(f, "malformed JSON: {what}"),
            JsonError::TooDeep => write!(f, "the JSON document is nested too deeply"),
            JsonError::TooLarge(what) => write!(f, "limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for JsonError {}

/// Limits one JSON parse applies.
#[derive(Clone, Copy, Debug)]
struct JsonLimits {
    max_depth: usize,
    max_nodes: usize,
    max_string: usize,
    max_entries: usize,
}

impl Default for JsonLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_JSON_DEPTH,
            max_nodes: MAX_JSON_NODES,
            max_string: MAX_JSON_STRING,
            max_entries: MAX_JSON_ENTRIES,
        }
    }
}

/// One parsed JSON value. Objects keep their keys sorted.
#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn str_field(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(JsonValue::as_str)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_array(&self) -> &[JsonValue] {
        match self {
            JsonValue::Array(items) => items,
            _ => &[],
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// A number, or a string holding one (Chromium stores its dates as digit
    /// strings).
    fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(value)
                if value.is_finite() && *value >= i64::MIN as f64 && *value <= i64::MAX as f64 =>
            {
                Some(*value as i64)
            }
            JsonValue::String(text) => text.trim().parse().ok(),
            _ => None,
        }
    }
}

/// Parse one complete JSON document, bounded by [`JsonLimits::default`].
fn parse_json(bytes: &[u8]) -> Result<JsonValue, JsonError> {
    JsonParser {
        bytes,
        pos: 0,
        nodes: 0,
        limits: JsonLimits::default(),
    }
    .parse()
}

/// A bounded JSON reader over a byte slice.
struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    nodes: usize,
    limits: JsonLimits,
}

impl<'a> JsonParser<'a> {
    fn parse(mut self) -> Result<JsonValue, JsonError> {
        let value = self.value(0)?;
        self.whitespace();
        if self.pos != self.bytes.len() {
            return Err(JsonError::Malformed("trailing data"));
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn charge_node(&mut self) -> Result<(), JsonError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.limits.max_nodes {
            return Err(JsonError::TooLarge("JSON values"));
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > self.limits.max_depth {
            return Err(JsonError::TooDeep);
        }
        self.charge_node()?;
        self.whitespace();
        match self.peek() {
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(JsonError::Malformed("expected a value")),
            None => Err(JsonError::TooShort),
        }
    }

    fn literal(&mut self, text: &[u8]) -> Result<(), JsonError> {
        let end = self
            .pos
            .checked_add(text.len())
            .ok_or(JsonError::TooShort)?;
        if self.bytes.get(self.pos..end) != Some(text) {
            return Err(JsonError::Malformed("invalid literal"));
        }
        self.pos = end;
        Ok(())
    }

    fn string(&mut self) -> Result<String, JsonError> {
        if self.bump() != Some(b'"') {
            return Err(JsonError::Malformed("expected a string"));
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.bump().ok_or(JsonError::TooShort)?;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self.bump().ok_or(JsonError::TooShort)?;
                    match escape {
                        b'"' | b'\\' | b'/' => out.push(escape),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let unit = self.unicode_escape()?;
                            let character = char::from_u32(unit)
                                .ok_or(JsonError::Malformed("invalid code point"))?;
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        _ => return Err(JsonError::Malformed("invalid escape")),
                    }
                }
                _ => out.push(byte),
            }
            if out.len() > self.limits.max_string {
                return Err(JsonError::TooLarge("JSON string"));
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// One `\uXXXX` escape, joining a surrogate pair into its code point.
    fn unicode_escape(&mut self) -> Result<u32, JsonError> {
        let first = self.hex4()?;
        if (0xDC00..0xE000).contains(&first) {
            return Err(JsonError::Malformed("unpaired surrogate"));
        }
        if !(0xD800..0xDC00).contains(&first) {
            return Ok(first);
        }
        if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
            return Err(JsonError::Malformed("unpaired surrogate"));
        }
        let second = self.hex4()?;
        if !(0xDC00..0xE000).contains(&second) {
            return Err(JsonError::Malformed("invalid surrogate pair"));
        }
        Ok(0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let byte = self.bump().ok_or(JsonError::TooShort)?;
            let digit = (byte as char)
                .to_digit(16)
                .ok_or(JsonError::Malformed("invalid \\u escape"))?;
            value = value * 16 + digit;
        }
        Ok(value)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        if self.digits() == 0 {
            return Err(JsonError::Malformed("invalid number"));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(JsonError::Malformed("invalid fraction"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(JsonError::Malformed("invalid exponent"));
            }
        }
        let text = std::str::from_utf8(self.bytes.get(start..self.pos).unwrap_or_default())
            .map_err(|_| JsonError::Malformed("invalid number"))?;
        let value: f64 = text
            .parse()
            .map_err(|_| JsonError::Malformed("invalid number"))?;
        if !value.is_finite() {
            return Err(JsonError::Malformed("number out of range"));
        }
        Ok(JsonValue::Number(value))
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.whitespace();
            match self.bump() {
                Some(b',') => {
                    if items.len() >= self.limits.max_entries {
                        return Err(JsonError::TooLarge("JSON array"));
                    }
                }
                Some(b']') => break,
                _ => return Err(JsonError::Malformed("expected , or ]")),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.whitespace();
            let key = self.string()?;
            self.whitespace();
            if self.bump() != Some(b':') {
                return Err(JsonError::Malformed("expected :"));
            }
            let value = self.value(depth + 1)?;
            map.insert(key, value);
            self.whitespace();
            match self.bump() {
                Some(b',') => {
                    if map.len() >= self.limits.max_entries {
                        return Err(JsonError::TooLarge("JSON object"));
                    }
                }
                Some(b'}') => break,
                _ => return Err(JsonError::Malformed("expected , or }")),
            }
        }
        Ok(JsonValue::Object(map))
    }
}

/// Bookmarks one plist or JSON store yields at most.
pub const MAX_BOOKMARKS: usize = 100_000;
/// Nesting of bookmark folders read at most.
const MAX_BOOKMARK_DEPTH: usize = 64;
/// Extensions read from one Preferences file at most.
pub const MAX_EXTENSIONS: usize = 10_000;
/// Permissions kept for one extension at most.
const MAX_EXTENSION_PERMISSIONS: usize = 1024;
/// Bytes of a detail line at most.
const MAX_DETAIL: usize = 4096;

/// `text` cut to `max` bytes on a character boundary.
fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// A folder path with `name` appended.
fn join_folder(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        folder.to_string()
    } else {
        format!("{folder}/{name}")
    }
}

/// Milliseconds since 1970-01-01 to Unix seconds.
fn millis_to_unix(millis: i64) -> Option<i64> {
    millis.checked_div(1000)
}

/// Bookmarks read from a Chromium `Bookmarks` JSON file.
///
/// The tree under `roots` is walked in order; a folder is recorded as an entry
/// with `is_folder` set, and its children carry the folder path. Dates are
/// microseconds since 1601-01-01, stored as digit strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChromiumBookmarks {
    bookmarks: Vec<BookmarkEntry>,
}

impl ChromiumBookmarks {
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        let document = parse_json(bytes)?;
        let mut bookmarks = Vec::new();
        if let Some(roots) = document.get("roots").and_then(JsonValue::as_object) {
            for (name, root) in roots {
                if bookmarks.len() >= MAX_BOOKMARKS {
                    break;
                }
                let label = root.str_field("name").unwrap_or(name);
                walk_chromium_bookmark(root, "", label, 0, &mut bookmarks);
            }
        }
        Ok(Self { bookmarks })
    }

    pub fn bookmarks(&self) -> Vec<BookmarkEntry> {
        self.bookmarks.clone()
    }

    pub fn len(&self) -> usize {
        self.bookmarks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bookmarks.is_empty()
    }

    /// The bookmarks as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.bookmarks
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|entry| {
                let detail = if entry.is_folder {
                    format!("folder {}", entry.folder)
                } else {
                    entry.folder.clone()
                };
                BrowserArtifact::new(
                    ArtifactKind::Bookmark,
                    "bookmarks_json",
                    &entry.url,
                    &entry.title,
                    entry.modified_raw.or(entry.added_raw),
                    entry.modified.or(entry.added),
                )
                .with_browser(BrowserKind::Chromium)
                .with_detail(detail)
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Chromium bookmarks: {} entries", self.bookmarks.len())
    }
}

/// Walk one node of a Chromium bookmark tree. `root` names the root the node
/// belongs to; `folder` is the path of its parent folder.
fn walk_chromium_bookmark(
    node: &JsonValue,
    folder: &str,
    root: &str,
    depth: usize,
    out: &mut Vec<BookmarkEntry>,
) {
    if depth > MAX_BOOKMARK_DEPTH || out.len() >= MAX_BOOKMARKS {
        return;
    }
    let Some(object) = node.as_object() else {
        return;
    };
    let name = object.get("name").and_then(JsonValue::as_str).unwrap_or("");
    let node_type = object.get("type").and_then(JsonValue::as_str).unwrap_or("");
    let url = object.get("url").and_then(JsonValue::as_str).unwrap_or("");
    let children = object.get("children").map(JsonValue::as_array);
    let is_folder = node_type == "folder" || (url.is_empty() && children.is_some());
    let added_raw = object.get("date_added").and_then(JsonValue::as_i64);
    let modified_raw = object
        .get("date_modified")
        .and_then(JsonValue::as_i64)
        .or_else(|| object.get("date_last_used").and_then(JsonValue::as_i64));
    if !name.is_empty() || !url.is_empty() || is_folder {
        out.push(BookmarkEntry {
            url: url.to_string(),
            title: name.to_string(),
            folder: folder.to_string(),
            is_folder,
            added_raw,
            added: added_raw.and_then(webkit_micros_to_unix),
            modified_raw,
            modified: modified_raw.and_then(webkit_micros_to_unix),
        });
    }
    let Some(children) = children else {
        return;
    };
    let child_folder = if is_folder {
        join_folder(folder, if name.is_empty() { root } else { name })
    } else {
        folder.to_string()
    };
    for child in children {
        if out.len() >= MAX_BOOKMARKS {
            break;
        }
        walk_chromium_bookmark(child, &child_folder, root, depth + 1, out);
    }
}

/// Installed extensions read from a Chromium `Preferences` (or
/// `Secure Preferences`) JSON file.
///
/// Each entry of `extensions.settings` is read for its manifest name, its
/// requested permissions and its install path. Nothing else of the manifest is
/// copied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChromiumPreferences {
    extensions: Vec<ExtensionEntry>,
}

impl ChromiumPreferences {
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        let document = parse_json(bytes)?;
        let mut extensions = Vec::new();
        let settings = document
            .get("extensions")
            .and_then(|extensions| extensions.get("settings"))
            .and_then(JsonValue::as_object);
        if let Some(settings) = settings {
            for (id, setting) in settings {
                if extensions.len() >= MAX_EXTENSIONS {
                    break;
                }
                let manifest = setting.get("manifest");
                let name = manifest
                    .and_then(|manifest| manifest.str_field("name"))
                    .unwrap_or(id);
                let permissions = manifest
                    .and_then(|manifest| manifest.get("permissions"))
                    .map(permission_list)
                    .unwrap_or_default();
                let path = setting.str_field("path").unwrap_or("");
                extensions.push(ExtensionEntry {
                    id: id.clone(),
                    name: name.to_string(),
                    permissions,
                    path: path.to_string(),
                });
            }
        }
        Ok(Self { extensions })
    }

    pub fn extensions(&self) -> Vec<ExtensionEntry> {
        self.extensions.clone()
    }

    pub fn len(&self) -> usize {
        self.extensions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
    }

    /// The extensions as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.extensions
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|extension| {
                let permissions = clip(&extension.permissions.join(", "), MAX_DETAIL);
                BrowserArtifact::new(
                    ArtifactKind::Extension,
                    "preferences",
                    &extension.path,
                    &extension.name,
                    None,
                    None,
                )
                .with_browser(BrowserKind::Chromium)
                .with_detail(format!(
                    "id {}{}",
                    extension.id,
                    if permissions.is_empty() {
                        String::new()
                    } else {
                        format!("; permissions: {permissions}")
                    }
                ))
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Chromium preferences: {} extensions", self.extensions.len())
    }
}

/// The string permissions of a manifest permission list.
fn permission_list(value: &JsonValue) -> Vec<String> {
    value
        .as_array()
        .iter()
        .take(MAX_EXTENSION_PERMISSIONS)
        .filter_map(JsonValue::as_str)
        .map(str::to_string)
        .collect()
}

/// One saved login from Firefox's `logins.json`.
///
/// The user name and password are stored encrypted and are never decoded: only
/// the host, the form field names and whether each encrypted blob is present
/// are reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirefoxLoginEntry {
    pub hostname: String,
    pub form_submit_url: String,
    /// Name of the form field that holds the user name.
    pub username_field: String,
    pub guid: String,
    pub has_encrypted_username: bool,
    pub has_encrypted_password: bool,
    /// Milliseconds since 1970-01-01, as stored.
    pub created_raw: Option<i64>,
    /// Unix seconds, converted from `created_raw`.
    pub created: Option<i64>,
    pub last_used_raw: Option<i64>,
    pub last_used: Option<i64>,
}

/// Saved logins read from Firefox's `logins.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirefoxLogins {
    logins: Vec<FirefoxLoginEntry>,
}

impl FirefoxLogins {
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        let document = parse_json(bytes)?;
        let mut logins = Vec::new();
        let items = document
            .get("logins")
            .map(JsonValue::as_array)
            .unwrap_or(&[]);
        for item in items.iter().take(MAX_ROWS_PER_TABLE) {
            let hostname = item.str_field("hostname").unwrap_or("");
            let username_field = item.str_field("usernameField").unwrap_or("");
            if hostname.is_empty() && username_field.is_empty() {
                continue;
            }
            let created_raw = item.get("timeCreated").and_then(JsonValue::as_i64);
            let last_used_raw = item.get("timeLastUsed").and_then(JsonValue::as_i64);
            logins.push(FirefoxLoginEntry {
                hostname: hostname.to_string(),
                form_submit_url: item.str_field("formSubmitURL").unwrap_or("").to_string(),
                username_field: username_field.to_string(),
                guid: item.str_field("guid").unwrap_or("").to_string(),
                has_encrypted_username: item
                    .str_field("encryptedUsername")
                    .is_some_and(|value| !value.is_empty()),
                has_encrypted_password: item
                    .str_field("encryptedPassword")
                    .is_some_and(|value| !value.is_empty()),
                created_raw,
                created: created_raw.and_then(millis_to_unix),
                last_used_raw,
                last_used: last_used_raw.and_then(millis_to_unix),
            });
        }
        Ok(Self { logins })
    }

    pub fn logins(&self) -> Vec<FirefoxLoginEntry> {
        self.logins.clone()
    }

    pub fn len(&self) -> usize {
        self.logins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.logins.is_empty()
    }

    /// The logins as unified artifacts, with no secret in any field.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.logins
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|login| {
                let detail = match (login.has_encrypted_username, login.has_encrypted_password) {
                    (true, true) => "user name and password encrypted",
                    (true, false) => "user name encrypted",
                    (false, true) => "password encrypted",
                    (false, false) => "no stored secret",
                };
                BrowserArtifact::new(
                    ArtifactKind::Login,
                    "logins_json",
                    &login.hostname,
                    &login.username_field,
                    login.last_used_raw,
                    login.last_used,
                )
                .with_browser(BrowserKind::Firefox)
                .with_detail(detail)
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Firefox logins: {} entries", self.logins.len())
    }
}

/// `mozLz40\0` header of Firefox's compressed session stores.
const MOZLZ4_MAGIC: &[u8; 8] = b"mozLz40\0";

/// Decompress a `mozLz4`-wrapped Firefox session file, or `None` when the
/// input is not one or exceeds the size cap.
fn decode_mozlz4(bytes: &[u8]) -> Option<Vec<u8>> {
    if !bytes.starts_with(MOZLZ4_MAGIC) {
        return None;
    }
    let size = le32_at(bytes, 8)? as usize;
    if size > MAX_JSON_DECOMPRESSED {
        return None;
    }
    let payload = bytes.get(12..)?;
    lz4_flex::block::decompress(payload, size).ok()
}

/// Open tabs restored from a Firefox `sessionstore-backups/recovery.json`
/// file (or a `mozLz4`-compressed sessionstore file).
///
/// Each window's tabs are replayed in order; a tab reports the entry the
/// stored index selects, or its last entry when the index is out of range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirefoxSession {
    tabs: Vec<SessionTab>,
}

impl FirefoxSession {
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        let document = match decode_mozlz4(bytes) {
            Some(decoded) => parse_json(&decoded)?,
            None => parse_json(bytes)?,
        };
        let mut tabs = Vec::new();
        let windows = document
            .get("windows")
            .map(JsonValue::as_array)
            .unwrap_or(&[]);
        for (window_index, window) in windows.iter().take(MAX_SESSION_TABS).enumerate() {
            if tabs.len() >= MAX_SESSION_TABS {
                break;
            }
            let window_tabs = window.get("tabs").map(JsonValue::as_array).unwrap_or(&[]);
            for (tab_index, tab) in window_tabs.iter().enumerate() {
                if tabs.len() >= MAX_SESSION_TABS {
                    break;
                }
                let entries = tab.get("entries").map(JsonValue::as_array).unwrap_or(&[]);
                let Some(last) = entries.len().checked_sub(1) else {
                    continue;
                };
                let selected = tab
                    .get("index")
                    .and_then(JsonValue::as_i64)
                    .and_then(|index| usize::try_from(index.saturating_sub(1)).ok())
                    .unwrap_or(0)
                    .min(last);
                let entry = &entries[selected];
                let url = entry.str_field("url").unwrap_or("");
                let title = entry.str_field("title").unwrap_or("");
                if url.is_empty() && title.is_empty() {
                    continue;
                }
                let last_accessed = entry.get("lastAccessed").and_then(JsonValue::as_i64);
                tabs.push(SessionTab {
                    window_id: window_index as i64,
                    tab_id: tabs.len() as i64,
                    index: tab_index as i64,
                    url: url.to_string(),
                    title: title.to_string(),
                    pinned: tab
                        .get("pinned")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                    timestamp_raw: last_accessed,
                    timestamp: last_accessed.and_then(millis_to_unix),
                });
            }
        }
        Ok(Self { tabs })
    }

    pub fn tabs(&self) -> Vec<SessionTab> {
        self.tabs.clone()
    }

    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        session_artifacts(&self.tabs)
            .into_iter()
            .map(|artifact| artifact.with_browser(BrowserKind::Firefox))
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Firefox session: {} tabs", self.tabs.len())
    }
}

/// Bookmarks read from Safari's `Bookmarks.plist`.
///
/// `Children` arrays are walked recursively; a `WebBookmarkTypeList` is a
/// folder and a `WebBookmarkTypeLeaf` carries `URLString` and its title, from
/// `URIDictionary` or `Title`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafariBookmarks {
    bookmarks: Vec<BookmarkEntry>,
}

impl SafariBookmarks {
    pub fn parse(bytes: &[u8]) -> Result<Self, PlistError> {
        let plist = Plist::parse(bytes)?;
        let mut bookmarks = Vec::new();
        match plist.value() {
            PlistValue::Dict(map) => {
                if let Some(children) = map.get("Children") {
                    walk_safari_bookmarks(children, "", 0, &mut bookmarks);
                }
            }
            PlistValue::Array(items) => {
                for item in items {
                    walk_safari_bookmark(item, "", 0, &mut bookmarks);
                }
            }
            _ => {}
        }
        Ok(Self { bookmarks })
    }

    pub fn bookmarks(&self) -> Vec<BookmarkEntry> {
        self.bookmarks.clone()
    }

    pub fn len(&self) -> usize {
        self.bookmarks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bookmarks.is_empty()
    }

    /// The bookmarks as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.bookmarks
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|entry| {
                BrowserArtifact::new(
                    ArtifactKind::Bookmark,
                    "bookmarks_plist",
                    &entry.url,
                    &entry.title,
                    entry.modified_raw.or(entry.added_raw),
                    entry.modified.or(entry.added),
                )
                .with_browser(BrowserKind::Safari)
                .with_detail(if entry.is_folder {
                    format!("folder {}", entry.folder)
                } else {
                    entry.folder.clone()
                })
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!("Safari bookmarks: {} entries", self.bookmarks.len())
    }
}

/// Walk a `Children` value of Safari's bookmarks plist.
fn walk_safari_bookmarks(
    value: &PlistValue,
    folder: &str,
    depth: usize,
    out: &mut Vec<BookmarkEntry>,
) {
    if depth > MAX_BOOKMARK_DEPTH || out.len() >= MAX_BOOKMARKS {
        return;
    }
    match value {
        PlistValue::Array(items) => {
            for item in items {
                if out.len() >= MAX_BOOKMARKS {
                    break;
                }
                walk_safari_bookmark(item, folder, depth, out);
            }
        }
        other => walk_safari_bookmark(other, folder, depth, out),
    }
}

/// Walk one node of Safari's bookmark tree.
fn walk_safari_bookmark(
    node: &PlistValue,
    folder: &str,
    depth: usize,
    out: &mut Vec<BookmarkEntry>,
) {
    if depth > MAX_BOOKMARK_DEPTH || out.len() >= MAX_BOOKMARKS {
        return;
    }
    let PlistValue::Dict(map) = node else {
        return;
    };
    let kind = map
        .get("WebBookmarkType")
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    let title = map
        .get("Title")
        .and_then(PlistValue::as_str)
        .or_else(|| {
            map.get("URIDictionary").and_then(|value| match value {
                PlistValue::Dict(uri) => uri.get("title").and_then(PlistValue::as_str),
                _ => None,
            })
        })
        .unwrap_or("");
    let children = map.get("Children");
    let is_folder = kind.contains("List") || children.is_some();
    if is_folder {
        if !title.is_empty() {
            out.push(BookmarkEntry {
                url: String::new(),
                title: title.to_string(),
                folder: folder.to_string(),
                is_folder: true,
                added_raw: None,
                added: None,
                modified_raw: None,
                modified: None,
            });
        }
        if let Some(children) = children {
            let child_folder = join_folder(folder, title);
            walk_safari_bookmarks(children, &child_folder, depth + 1, out);
        }
        return;
    }
    let url = map
        .get("URLString")
        .and_then(PlistValue::as_str)
        .unwrap_or("");
    if url.is_empty() && title.is_empty() {
        return;
    }
    out.push(BookmarkEntry {
        url: url.to_string(),
        title: title.to_string(),
        folder: folder.to_string(),
        is_folder: false,
        added_raw: None,
        added: None,
        modified_raw: None,
        modified: None,
    });
}

// ---------------------------------------------------------------------------
// LevelDB key scan (Chromium Local Storage and Session Storage)
// ---------------------------------------------------------------------------

/// Files one LevelDB scan reads at most.
pub const MAX_LEVELDB_FILES: usize = 10_000;
/// Keys one LevelDB scan returns at most.
pub const MAX_LEVELDB_KEYS: usize = 100_000;
/// Bytes of one LevelDB key at most.
const MAX_LEVELDB_KEY: usize = 64 * 1024;
/// Bytes of one LevelDB value at most; values are measured, never kept.
const MAX_LEVELDB_VALUE: usize = 16 * 1024 * 1024;
/// Bytes of one decompressed table block at most.
const MAX_LEVELDB_BLOCK: usize = 16 * 1024 * 1024;
/// Bytes of one reassembled log record at most.
const MAX_LEVELDB_RECORD: usize = 64 * 1024 * 1024;
/// Blocks or log records read from one file at most.
const MAX_LEVELDB_BLOCKS: usize = 1_000_000;
/// LevelDB's log block size.
const LEVELDB_BLOCK_SIZE: usize = 32 * 1024;
/// Header of one log record: CRC, length and type.
const LEVELDB_LOG_HEADER: usize = 7;
/// Footer of a table file: two block handles and the magic.
const LEVELDB_FOOTER: usize = 48;
/// Magic number at the end of a table file.
const LEVELDB_TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
/// Log record types.
const LEVELDB_LOG_FULL: u8 = 1;
const LEVELDB_LOG_FIRST: u8 = 2;
const LEVELDB_LOG_MIDDLE: u8 = 3;
const LEVELDB_LOG_LAST: u8 = 4;

/// Which Chromium storage a LevelDB directory belongs to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LevelDbStore {
    /// `Local Storage/leveldb`.
    #[default]
    LocalStorage,
    /// `Session Storage`.
    SessionStorage,
}

impl LevelDbStore {
    pub fn label(self) -> &'static str {
        match self {
            LevelDbStore::LocalStorage => "local storage",
            LevelDbStore::SessionStorage => "session storage",
        }
    }

    fn artifact_kind(self) -> ArtifactKind {
        match self {
            LevelDbStore::LocalStorage => ArtifactKind::LocalStorage,
            LevelDbStore::SessionStorage => ArtifactKind::SessionStorage,
        }
    }
}

/// One key read from a LevelDB store. The value is only measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelDbEntry {
    /// Page origin the key belongs to, decoded from Chromium's key encoding.
    pub origin: String,
    pub key: String,
    pub value_len: usize,
    /// File the entry was read from.
    pub source: String,
    /// Store the file was scanned as.
    pub store: LevelDbStore,
    /// True for a record deleted by a later write batch.
    pub deleted: bool,
}

/// Keys read from the files of one LevelDB directory.
///
/// Tables (`.ldb`, `.sst`) and write-ahead logs (`.log`) are both read; the
/// manifest, `CURRENT`, `LOCK` and the text `LOG` are skipped. A file that is
/// neither a table nor a log, or one that is malformed, is counted as skipped
/// instead of failing the scan, so a partial directory still yields its keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelDbScan {
    entries: Vec<LevelDbEntry>,
    files_read: usize,
    files_skipped: usize,
}

impl LevelDbScan {
    /// Scan the files of a Local Storage LevelDB directory.
    pub fn scan(files: &[(&str, &[u8])]) -> Self {
        Self::scan_store(files, LevelDbStore::LocalStorage)
    }

    /// Scan the files of one LevelDB directory as `store`.
    pub fn scan_store(files: &[(&str, &[u8])], store: LevelDbStore) -> Self {
        let mut scan = Self::default();
        for &(name, bytes) in files.iter().take(MAX_LEVELDB_FILES) {
            if scan.entries.len() >= MAX_LEVELDB_KEYS {
                break;
            }
            if scan_leveldb_file(name, bytes, store, &mut scan.entries) {
                scan.files_read += 1;
            } else {
                scan.files_skipped += 1;
            }
        }
        scan
    }

    pub fn entries(&self) -> Vec<LevelDbEntry> {
        self.entries.clone()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Files recognized as a LevelDB table or log.
    pub fn files_read(&self) -> usize {
        self.files_read
    }

    /// Files that were not recognized or could not be read.
    pub fn files_skipped(&self) -> usize {
        self.files_skipped
    }

    /// The keys as unified artifacts.
    pub fn artifacts(&self) -> Vec<BrowserArtifact> {
        self.entries
            .iter()
            .take(MAX_ARTIFACTS)
            .map(|entry| {
                let mut detail = format!("{} byte value", entry.value_len);
                if entry.deleted {
                    detail.push_str(", deleted");
                }
                if !entry.source.is_empty() {
                    detail.push_str(&format!(", from {}", entry.source));
                }
                BrowserArtifact::new(
                    entry.store.artifact_kind(),
                    entry.store.label(),
                    &entry.origin,
                    &entry.key,
                    None,
                    None,
                )
                .with_browser(BrowserKind::Chromium)
                .with_detail(detail)
            })
            .collect()
    }

    pub fn summary(&self) -> String {
        format!(
            "LevelDB: {} keys from {} files ({} skipped)",
            self.entries.len(),
            self.files_read,
            self.files_skipped
        )
    }
}

fn le64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice = bytes.get(offset..end)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(slice);
    Some(u64::from_le_bytes(array))
}

/// Scan one file, returning whether it was recognized as a LevelDB table or
/// log.
fn scan_leveldb_file(
    source: &str,
    bytes: &[u8],
    store: LevelDbStore,
    entries: &mut Vec<LevelDbEntry>,
) -> bool {
    // The manifest and the bookkeeping files share the log framing but hold
    // no key/value batches.
    if matches!(source, "CURRENT" | "LOCK" | "LOG" | "LOG.old") || source.starts_with("MANIFEST") {
        return false;
    }
    if is_leveldb_table(bytes) {
        scan_leveldb_table(source, bytes, store, entries);
        return true;
    }
    if source.ends_with(".log") || looks_like_leveldb_log(bytes) {
        scan_leveldb_log(source, bytes, store, entries);
        return true;
    }
    false
}

fn is_leveldb_table(bytes: &[u8]) -> bool {
    let Some(start) = bytes.len().checked_sub(8) else {
        return false;
    };
    le64_at(bytes, start) == Some(LEVELDB_TABLE_MAGIC)
}

/// Whether the bytes start with a plausible log record header.
fn looks_like_leveldb_log(bytes: &[u8]) -> bool {
    let Some(header) = bytes.get(..LEVELDB_LOG_HEADER) else {
        return false;
    };
    let length = usize::from(u16::from_le_bytes([header[4], header[5]]));
    let kind = header[6];
    matches!(
        kind,
        LEVELDB_LOG_FULL | LEVELDB_LOG_FIRST | LEVELDB_LOG_MIDDLE | LEVELDB_LOG_LAST
    ) && length
        .checked_add(LEVELDB_LOG_HEADER)
        .is_some_and(|end| end <= bytes.len())
}

/// Read the data blocks of one table file and keep their keys.
fn scan_leveldb_table(
    source: &str,
    bytes: &[u8],
    store: LevelDbStore,
    entries: &mut Vec<LevelDbEntry>,
) {
    let Some(footer_start) = bytes.len().checked_sub(LEVELDB_FOOTER) else {
        return;
    };
    let Some(footer) = bytes.get(footer_start..) else {
        return;
    };
    if le64_at(footer, 40) != Some(LEVELDB_TABLE_MAGIC) {
        return;
    }
    let mut pos = 0usize;
    let Some((_meta_offset, _meta_size)) = read_block_handle(footer, &mut pos) else {
        return;
    };
    let Some((index_offset, index_size)) = read_block_handle(footer, &mut pos) else {
        return;
    };
    let Some(index_block) = read_leveldb_block(bytes, index_offset, index_size) else {
        return;
    };
    let mut handles = Vec::new();
    walk_leveldb_block(&index_block, |_, value| {
        let mut pos = 0usize;
        if let Some(handle) = read_block_handle(value, &mut pos) {
            handles.push(handle);
        }
    });
    for (offset, size) in handles {
        if entries.len() >= MAX_LEVELDB_KEYS {
            break;
        }
        let Some(block) = read_leveldb_block(bytes, offset, size) else {
            continue;
        };
        walk_leveldb_block(&block, |key, value| {
            if entries.len() >= MAX_LEVELDB_KEYS {
                return;
            }
            push_leveldb_entry(source, store, key, value.len(), false, entries);
        });
    }
}

/// One block, decompressed when needed. `offset`/`size` address the block
/// data; the compression type byte follows it.
fn read_leveldb_block(bytes: &[u8], offset: usize, size: usize) -> Option<Vec<u8>> {
    if size > MAX_LEVELDB_BLOCK {
        return None;
    }
    let end = offset.checked_add(size)?;
    let data = bytes.get(offset..end)?;
    let compression = *bytes.get(end)?;
    match compression {
        0 => Some(data.to_vec()),
        1 => snappy_decompress(data),
        _ => None,
    }
}

/// Walk the entries of one table block, calling `visit` with each key and
/// value. Prefix-compressed keys are rebuilt, every length is checked against
/// the block, and the restart array at its end is left out of the walk.
fn walk_leveldb_block(block: &[u8], mut visit: impl FnMut(&[u8], &[u8])) {
    // The trailer is the restart count followed by that many offsets.
    let Some(restart_count) = block
        .len()
        .checked_sub(4)
        .and_then(|start| le32_at(block, start))
    else {
        return;
    };
    let Some(trailer) = (restart_count as usize)
        .checked_mul(4)
        .and_then(|offsets| offsets.checked_add(4))
    else {
        return;
    };
    let Some(data_end) = block.len().checked_sub(trailer) else {
        return;
    };
    let data = block.get(..data_end).unwrap_or_default();
    let mut pos = 0usize;
    let mut previous: Vec<u8> = Vec::new();
    let mut count = 0usize;
    while count < MAX_LEVELDB_ENTRIES_PER_BLOCK {
        let Some(shared) = read_varint32(data, &mut pos) else {
            break;
        };
        let Some(non_shared) = read_varint32(data, &mut pos) else {
            break;
        };
        let Some(value_len) = read_varint32(data, &mut pos) else {
            break;
        };
        let (shared, non_shared, value_len) =
            (shared as usize, non_shared as usize, value_len as usize);
        if shared > previous.len() || non_shared > MAX_LEVELDB_KEY || value_len > MAX_LEVELDB_VALUE
        {
            break;
        }
        let Some(key_end) = pos.checked_add(non_shared) else {
            break;
        };
        let Some(key_delta) = data.get(pos..key_end) else {
            break;
        };
        pos = key_end;
        let Some(value_end) = pos.checked_add(value_len) else {
            break;
        };
        let Some(value) = data.get(pos..value_end) else {
            break;
        };
        pos = value_end;
        let mut key = Vec::with_capacity(shared.saturating_add(non_shared));
        key.extend_from_slice(previous.get(..shared).unwrap_or_default());
        key.extend_from_slice(key_delta);
        visit(&key, value);
        previous = key;
        count += 1;
    }
}

/// Entries read from one table block at most.
const MAX_LEVELDB_ENTRIES_PER_BLOCK: usize = MAX_LEVELDB_KEYS;

/// Snappy decompression (the only block compression Chromium's LevelDB
/// writes), bounded by [`MAX_LEVELDB_BLOCK`].
fn snappy_decompress(input: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let declared = read_varint32(input, &mut pos)? as usize;
    if declared > MAX_LEVELDB_BLOCK {
        return None;
    }
    let mut output: Vec<u8> = Vec::new();
    while pos < input.len() {
        if output.len() >= declared {
            return None;
        }
        let tag = *input.get(pos)?;
        pos += 1;
        match tag & 3 {
            0 => {
                let mut len = usize::from(tag >> 2);
                if len < 60 {
                    len += 1;
                } else {
                    let extra = len - 59;
                    let end = pos.checked_add(extra)?;
                    let bytes = input.get(pos..end)?;
                    pos = end;
                    let mut value = 0usize;
                    for (index, byte) in bytes.iter().enumerate() {
                        value |= usize::from(*byte) << (index * 8);
                    }
                    len = value.checked_add(1)?;
                }
                if len > MAX_LEVELDB_BLOCK {
                    return None;
                }
                let end = pos.checked_add(len)?;
                let literal = input.get(pos..end)?;
                pos = end;
                if output.len().checked_add(len)? > declared {
                    return None;
                }
                output.extend_from_slice(literal);
            }
            copy => {
                let (len, offset) = match copy {
                    1 => {
                        let byte = *input.get(pos)?;
                        pos += 1;
                        (
                            4 + usize::from((tag >> 2) & 7),
                            (usize::from(tag >> 5) << 8) | usize::from(byte),
                        )
                    }
                    2 => {
                        let end = pos.checked_add(2)?;
                        let bytes = input.get(pos..end)?;
                        pos = end;
                        (
                            1 + usize::from(tag >> 2),
                            usize::from(u16::from_le_bytes([bytes[0], bytes[1]])),
                        )
                    }
                    _ => {
                        let end = pos.checked_add(4)?;
                        let bytes = input.get(pos..end)?;
                        pos = end;
                        (
                            1 + usize::from(tag >> 2),
                            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize,
                        )
                    }
                };
                if offset == 0 || offset > output.len() {
                    return None;
                }
                if output.len().checked_add(len)? > declared {
                    return None;
                }
                for _ in 0..len {
                    let byte = output[output.len() - offset];
                    output.push(byte);
                }
            }
        }
    }
    if output.len() != declared {
        return None;
    }
    Some(output)
}

/// Scan one write-ahead log, reassembling records that span blocks.
fn scan_leveldb_log(
    source: &str,
    bytes: &[u8],
    store: LevelDbStore,
    entries: &mut Vec<LevelDbEntry>,
) {
    let mut scratch: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut records = 0usize;
    while offset.saturating_add(LEVELDB_LOG_HEADER) <= bytes.len() {
        if records >= MAX_LEVELDB_BLOCKS {
            break;
        }
        records += 1;
        let block_end = (offset / LEVELDB_BLOCK_SIZE)
            .saturating_add(1)
            .saturating_mul(LEVELDB_BLOCK_SIZE)
            .min(bytes.len());
        if block_end.saturating_sub(offset) < LEVELDB_LOG_HEADER {
            offset = block_end;
            continue;
        }
        let Some(header) = bytes.get(offset..offset + LEVELDB_LOG_HEADER) else {
            break;
        };
        let length = usize::from(u16::from_le_bytes([header[4], header[5]]));
        let kind = header[6];
        if length == 0 && kind == 0 {
            // Zero padding to the end of the block.
            offset = block_end;
            continue;
        }
        let start = offset + LEVELDB_LOG_HEADER;
        let Some(end) = start.checked_add(length) else {
            break;
        };
        if end > block_end || end > bytes.len() {
            break;
        }
        let payload = &bytes[start..end];
        match kind {
            LEVELDB_LOG_FULL => parse_leveldb_batch(source, store, payload, entries),
            LEVELDB_LOG_FIRST => {
                scratch.clear();
                if payload.len() <= MAX_LEVELDB_RECORD {
                    scratch.extend_from_slice(payload);
                }
            }
            LEVELDB_LOG_MIDDLE => {
                if scratch.len().saturating_add(payload.len()) <= MAX_LEVELDB_RECORD {
                    scratch.extend_from_slice(payload);
                } else {
                    scratch.clear();
                }
            }
            LEVELDB_LOG_LAST => {
                if scratch.len().saturating_add(payload.len()) <= MAX_LEVELDB_RECORD {
                    scratch.extend_from_slice(payload);
                    parse_leveldb_batch(source, store, &scratch, entries);
                }
                scratch.clear();
            }
            _ => {}
        }
        offset = end;
    }
}

/// Decode one WriteBatch: sequence, count, then put/delete entries.
fn parse_leveldb_batch(
    source: &str,
    store: LevelDbStore,
    batch: &[u8],
    entries: &mut Vec<LevelDbEntry>,
) {
    if batch.len() < 12 {
        return;
    }
    let Some(count) = le32_at(batch, 8) else {
        return;
    };
    let count = count as usize;
    let mut pos = 12usize;
    for _ in 0..count {
        if entries.len() >= MAX_LEVELDB_KEYS {
            break;
        }
        let Some(&tag) = batch.get(pos) else {
            break;
        };
        pos += 1;
        let Some(key_len) = read_varint32(batch, &mut pos) else {
            break;
        };
        let key_len = key_len as usize;
        if key_len > MAX_LEVELDB_KEY {
            break;
        }
        let Some(key_end) = pos.checked_add(key_len) else {
            break;
        };
        let Some(key) = batch.get(pos..key_end) else {
            break;
        };
        pos = key_end;
        let mut value_len = 0usize;
        match tag {
            0 => {}
            1 => {
                let Some(len) = read_varint32(batch, &mut pos) else {
                    break;
                };
                value_len = len as usize;
                if value_len > MAX_LEVELDB_VALUE {
                    break;
                }
                let Some(value_end) = pos.checked_add(value_len) else {
                    break;
                };
                if batch.get(pos..value_end).is_none() {
                    break;
                }
                pos = value_end;
            }
            _ => break,
        }
        push_leveldb_entry(source, store, key, value_len, tag == 0, entries);
    }
}

/// Keep one key, splitting Chromium's encoded origin and name out of it.
fn push_leveldb_entry(
    source: &str,
    store: LevelDbStore,
    key: &[u8],
    value_len: usize,
    deleted: bool,
    entries: &mut Vec<LevelDbEntry>,
) {
    if entries.len() >= MAX_LEVELDB_KEYS {
        return;
    }
    let (origin, name) = split_storage_key(key);
    if origin.is_empty() && name.is_empty() {
        return;
    }
    entries.push(LevelDbEntry {
        origin,
        key: name,
        value_len,
        source: source.to_string(),
        store,
        deleted,
    });
}

/// Split Chromium's storage key encoding: `_<origin>\0[\x01]<key>` for page
/// data and `META:<origin>` for the origin's metadata.
fn split_storage_key(key: &[u8]) -> (String, String) {
    let key = key.get(..MAX_LEVELDB_KEY).unwrap_or(key);
    if key.starts_with(b"META:") {
        return (
            bounded_text(key.get(5..).unwrap_or_default()),
            "META".to_string(),
        );
    }
    if let Some(rest) = key.strip_prefix(b"_") {
        if let Some(nul) = rest.iter().position(|&byte| byte == 0) {
            let origin = rest.get(..nul).unwrap_or_default();
            let name = rest.get(nul + 1..).unwrap_or_default();
            let name = name.strip_prefix(&[1u8]).unwrap_or(name);
            return (bounded_text(origin), bounded_text(name));
        }
        return (String::new(), bounded_text(rest));
    }
    (String::new(), bounded_text(key))
}

/// Lossy text of a key part, capped at [`MAX_LEVELDB_KEY`].
fn bounded_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes.get(..MAX_LEVELDB_KEY).unwrap_or(bytes)).into_owned()
}

fn read_varint32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    for shift in (0..=28).step_by(7) {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift == 28 && byte > 0x0f {
            return None;
        }
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

fn read_varint64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    for shift in (0..=63).step_by(7) {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return None;
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

/// One block handle: offset and size, both varints.
fn read_block_handle(bytes: &[u8], pos: &mut usize) -> Option<(usize, usize)> {
    let offset = usize::try_from(read_varint64(bytes, pos)?).ok()?;
    let size = usize::try_from(read_varint64(bytes, pos)?).ok()?;
    Some((offset, size))
}
