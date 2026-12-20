//! Mobile device backups: iTunes/Finder iOS backups and Android backups.
//!
//! [`IosBackup`] opens an iOS backup directory and reads its metadata from
//! `Manifest.plist`, `Info.plist` and `Status.plist`, and its file index from
//! `Manifest.db` through [`crate::sqlite`]. File content lives outside the
//! database in a sharded layout (`<aa>/<bbbb...>` for a file id `aabbbb...`),
//! which [`storage_path`] builds and [`IosBackup::extract`] reads, by domain and
//! relative path. An encrypted backup (`IsEncrypted`) is reported as
//! [`MobileError::Encrypted`]; no key derivation is attempted.
//!
//! [`AndroidBackup`] parses an `adb backup` stream: the `ANDROID BACKUP`
//! header, an optional zlib-compressed payload through [`crate::inflate`], and
//! the TAR inside it through [`crate::tar`]. [`AndroidDirectory`] reads the
//! same app data when it is given as a plain `data/data` directory tree.
//!
//! Every source produces the unified [`MobileFile`] (domain, relative path,
//! size, flags and optionally the content), and [`MobileReport`] counts
//! contacts, messages and media by domain. [`MobileBackup::open`] recognises
//! the three layouts from a path.
//!
//! All input is untrusted: header fields, file ids and paths are
//! bounds-checked, entry counts, path lengths and file sizes are capped
//! ([`MAX_FILES`], [`MAX_PATH_BYTES`], [`MAX_FILE_BYTES`], [`MAX_TOTAL_BYTES`])
//! and malformed data becomes a [`MobileError`], never a panic.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use crate::inflate::{InflateError, zlib_decompress};
use crate::plist::{Plist, PlistError, Value as PlistValue};
use crate::sqlite::{Sqlite, SqliteError, Value as SqliteValue};
use crate::tar::{Archive, ArchiveError, EntryKind};

/// Largest single file [`IosBackup::extract`], [`AndroidBackup::extract`] and
/// [`AndroidDirectory::extract`] read into memory.
pub const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Most bytes one [`AndroidDirectory`] tree may hold.
pub const MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Most entries one manifest, archive or directory walk returns.
pub const MAX_FILES: usize = 1_000_000;

/// Longest domain or relative path accepted.
pub const MAX_PATH_BYTES: usize = 4096;

/// A regular file, matching the iOS `Manifest.db` flag.
pub const FLAG_FILE: u64 = 1;
/// A directory, matching the iOS `Manifest.db` flag.
pub const FLAG_DIRECTORY: u64 = 2;
/// A symbolic link, matching the iOS `Manifest.db` flag.
pub const FLAG_SYMLINK: u64 = 4;

/// Longest file id accepted; iOS uses 40 hex characters.
const MAX_FILE_ID_BYTES: usize = 128;
/// Largest metadata property list read from the backup directory.
const MAX_PLIST_BYTES: u64 = 16 * 1024 * 1024;
/// Largest `Manifest.db` read.
const MAX_MANIFEST_DB_BYTES: u64 = 256 * 1024 * 1024;
/// Largest `file` column metadata blob kept; larger ones are dropped.
const MAX_METADATA_BYTES: usize = 1024 * 1024;
/// Longest `adb backup` header line.
const MAX_ANDROID_HEADER_LINE: usize = 1024;
/// Newest `adb backup` format version understood.
const MAX_ANDROID_VERSION: u32 = 5;
/// Deepest directory tree walked under an Android app directory.
const MAX_DIRECTORY_DEPTH: usize = 32;
/// Largest `adb backup` file [`MobileBackup::open`] reads at once.
const MAX_BACKUP_BYTES: u64 = 1024 * 1024 * 1024;
/// Nesting searched for a `Size` key in metadata property lists.
const MAX_METADATA_DEPTH: usize = 8;

/// `adb backup` stream magic, the first header line.
const ANDROID_MAGIC: &[u8] = b"ANDROID BACKUP";
const IOS_MANIFEST: &str = "Manifest.plist";
const IOS_INFO: &str = "Info.plist";
const IOS_STATUS: &str = "Status.plist";
const IOS_MANIFEST_DB: &str = "Manifest.db";

/// Why a mobile backup could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MobileError {
    /// The input ends before a header or a declared field is complete.
    TooShort(&'static str),
    /// The bytes are not the container they claim to be.
    BadMagic,
    /// A header field has an invalid value.
    BadHeader(&'static str),
    /// A file id is not a short hex string and cannot name a storage path.
    BadFileId,
    /// The backup is encrypted; this module does not derive keys.
    Encrypted,
    /// The format uses a feature or a version this module does not read.
    Unsupported(&'static str),
    /// More entries, bytes or depth than the caps allow.
    Limit(&'static str),
    /// A table, entry or file the operation needs is absent.
    Missing(&'static str),
    /// Reading from the backup directory failed.
    Io(ErrorKind),
    /// A property list is malformed.
    Plist(PlistError),
    /// The backup manifest is not a readable SQLite database.
    Sqlite(SqliteError),
    /// The compressed Android payload is malformed.
    Inflate(InflateError),
    /// The Android payload is not a readable TAR archive.
    Tar(ArchiveError),
}

impl fmt::Display for MobileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MobileError::TooShort(context) => write!(f, "the input is truncated ({context})"),
            MobileError::BadMagic => f.write_str("not a mobile backup"),
            MobileError::BadHeader(context) => write!(f, "invalid backup header ({context})"),
            MobileError::BadFileId => f.write_str("the file id is not a hex string"),
            MobileError::Encrypted => {
                f.write_str("the backup is encrypted; key derivation is not supported")
            }
            MobileError::Unsupported(what) => write!(f, "unsupported: {what}"),
            MobileError::Limit(what) => write!(f, "the backup exceeds the limit on {what}"),
            MobileError::Missing(what) => write!(f, "the backup has no {what}"),
            MobileError::Io(kind) => write!(f, "reading the backup failed: {kind:?}"),
            MobileError::Plist(error) => write!(f, "invalid property list: {error}"),
            MobileError::Sqlite(error) => write!(f, "invalid manifest database: {error}"),
            MobileError::Inflate(error) => write!(f, "invalid compressed payload: {error}"),
            MobileError::Tar(error) => write!(f, "invalid backup archive: {error}"),
        }
    }
}

impl std::error::Error for MobileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MobileError::Plist(error) => Some(error),
            MobileError::Sqlite(error) => Some(error),
            MobileError::Inflate(error) => Some(error),
            MobileError::Tar(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PlistError> for MobileError {
    fn from(error: PlistError) -> Self {
        MobileError::Plist(error)
    }
}

impl From<SqliteError> for MobileError {
    fn from(error: SqliteError) -> Self {
        MobileError::Sqlite(error)
    }
}

impl From<InflateError> for MobileError {
    fn from(error: InflateError) -> Self {
        MobileError::Inflate(error)
    }
}

impl From<ArchiveError> for MobileError {
    fn from(error: ArchiveError) -> Self {
        MobileError::Tar(error)
    }
}

/// One file of a mobile backup, in the form every source shares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileFile {
    /// The store the file belongs to: an iOS domain such as `HomeDomain`, or
    /// an Android package such as `apps/com.android.providers.contacts`.
    pub domain: String,
    /// Path inside the domain.
    pub path: String,
    /// Declared size in bytes; the content length once [`Self::data`] is read.
    pub size: u64,
    /// [`FLAG_FILE`], [`FLAG_DIRECTORY`], [`FLAG_SYMLINK`] or the source's own
    /// bits (iOS keeps `Manifest.db`'s value).
    pub flags: u64,
    /// Content, when the file was extracted rather than listed.
    pub data: Option<Vec<u8>>,
}

impl MobileFile {
    pub fn is_directory(&self) -> bool {
        self.flags & FLAG_DIRECTORY != 0
    }

    pub fn is_symlink(&self) -> bool {
        self.flags & FLAG_SYMLINK != 0
    }

    /// Whether this is neither a directory nor a link, so it can be extracted.
    pub fn is_regular(&self) -> bool {
        !self.is_directory() && !self.is_symlink()
    }

    /// What kind of artifact the file holds, from its domain and path.
    pub fn category(&self) -> MobileCategory {
        classify(&self.domain, &self.path)
    }
}

/// The artifact classes counted by [`MobileReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MobileCategory {
    Contacts,
    Messages,
    Media,
    Other,
}

impl MobileCategory {
    pub fn label(self) -> &'static str {
        match self {
            MobileCategory::Contacts => "contacts",
            MobileCategory::Messages => "messages",
            MobileCategory::Media => "media",
            MobileCategory::Other => "other",
        }
    }
}

/// Files and bytes of one domain, with the artifact classes among them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainReport {
    pub domain: String,
    pub files: usize,
    pub bytes: u64,
    pub contacts: usize,
    pub messages: usize,
    pub media: usize,
}

/// What a backup contains, by artifact class and by domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileReport {
    pub files: usize,
    pub bytes: u64,
    pub contacts: usize,
    pub messages: usize,
    pub media: usize,
    /// One entry per domain, sorted by domain name.
    pub domains: Vec<DomainReport>,
}

impl MobileReport {
    /// Count the regular files of a listing; directories and links are
    /// skipped.
    pub fn from_files(files: &[MobileFile]) -> Self {
        let mut report = MobileReport::default();
        let mut domains: BTreeMap<String, DomainReport> = BTreeMap::new();
        for file in files {
            if !file.is_regular() {
                continue;
            }
            let stored = file.data.as_ref().map_or(0, |data| data.len() as u64);
            let size = file.size.max(stored);
            let category = file.category();
            report.files += 1;
            report.bytes = report.bytes.saturating_add(size);
            match category {
                MobileCategory::Contacts => report.contacts += 1,
                MobileCategory::Messages => report.messages += 1,
                MobileCategory::Media => report.media += 1,
                MobileCategory::Other => {}
            }
            let domain = domains
                .entry(file.domain.clone())
                .or_insert_with(|| DomainReport {
                    domain: file.domain.clone(),
                    ..DomainReport::default()
                });
            domain.files += 1;
            domain.bytes = domain.bytes.saturating_add(size);
            match category {
                MobileCategory::Contacts => domain.contacts += 1,
                MobileCategory::Messages => domain.messages += 1,
                MobileCategory::Media => domain.media += 1,
                MobileCategory::Other => {}
            }
        }
        report.domains = domains.into_values().collect();
        report
    }

    /// A short human-readable summary.
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "{} files, {} bytes\ncontacts: {}, messages: {}, media: {}\n",
            self.files, self.bytes, self.contacts, self.messages, self.media
        );
        for domain in &self.domains {
            out.push_str(&format!(
                "{}: {} files, {} bytes (contacts {}, messages {}, media {})\n",
                domain.domain,
                domain.files,
                domain.bytes,
                domain.contacts,
                domain.messages,
                domain.media
            ));
        }
        out
    }
}

/// Classify a domain and path as contacts, messages, media or other.
///
/// iOS domains (`HomeDomain`, `CameraRollDomain`, `MediaDomain`) and Android
/// packages (`apps/com.android.providers.contacts`) both name their store, so
/// the domain decides most files; a media extension decides the rest.
pub fn classify(domain: &str, path: &str) -> MobileCategory {
    let domain = domain.to_ascii_lowercase();
    let path = path.to_ascii_lowercase();
    if is_contacts(&domain, &path) {
        MobileCategory::Contacts
    } else if is_messages(&domain, &path) {
        MobileCategory::Messages
    } else if is_media(&domain, &path) {
        MobileCategory::Media
    } else {
        MobileCategory::Other
    }
}

fn is_contacts(domain: &str, path: &str) -> bool {
    domain.contains("addressbook")
        || domain.contains("contacts")
        || path.contains("addressbook")
        || path.contains("contacts")
}

fn is_messages(domain: &str, path: &str) -> bool {
    domain.contains("sms")
        || domain.contains("message")
        || domain.contains("telephony")
        || domain.contains("mms")
        || path.contains("sms")
        || path.contains("message")
        || path.contains("mmssms")
}

fn is_media(domain: &str, path: &str) -> bool {
    if has_media_extension(path) {
        return true;
    }
    domain.contains("cameraroll")
        || domain.contains("photodata")
        || domain.contains("photosdomain")
        || path.starts_with("media/dcim")
        || path.starts_with("media/photodata")
        || path.starts_with("dcim/")
        || path.starts_with("pictures/")
        || path.starts_with("movies/")
        || path.starts_with("music/")
}

fn has_media_extension(path: &str) -> bool {
    let extension = path.rsplit('.').next().filter(|ext| *ext != path);
    matches!(
        extension,
        Some(
            "jpg"
                | "jpeg"
                | "png"
                | "gif"
                | "heic"
                | "heif"
                | "webp"
                | "bmp"
                | "tif"
                | "tiff"
                | "dng"
                | "raw"
                | "mp4"
                | "mov"
                | "m4v"
                | "3gp"
                | "mkv"
                | "avi"
                | "webm"
                | "mp3"
                | "m4a"
                | "wav"
                | "aac"
                | "flac"
                | "ogg"
                | "opus"
        )
    )
}

// ---------------------------------------------------------------------------
// iTunes / Finder iOS backups
// ---------------------------------------------------------------------------

/// Metadata of an iOS backup, from `Manifest.plist`, `Info.plist` and
/// `Status.plist`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosBackupInfo {
    pub device_name: Option<String>,
    pub product_version: Option<String>,
    /// The device's unique identifier, from `Target Identifier` or
    /// `Unique Identifier`.
    pub udid: Option<String>,
    /// Whether the device had a passcode when the backup was made.
    pub passcode_set: bool,
    /// Whether the backup is encrypted. [`IosBackup::open`] refuses these.
    pub encrypted: bool,
    pub build_version: Option<String>,
    pub serial_number: Option<String>,
    pub phone_number: Option<String>,
    /// Unix seconds of the backup date.
    pub last_backup_date: Option<i64>,
    pub status: Option<IosBackupStatus>,
}

impl IosBackupInfo {
    /// Parse the backup metadata. `manifest` is required; `info` and `status`
    /// are the optional companion property lists.
    pub fn parse(
        manifest: &[u8],
        info: Option<&[u8]>,
        status: Option<&[u8]>,
    ) -> Result<Self, MobileError> {
        let manifest = parse_plist(manifest, IOS_MANIFEST)?;
        let info = info.map(|bytes| parse_plist(bytes, IOS_INFO)).transpose()?;
        let status = status
            .map(|bytes| parse_plist(bytes, IOS_STATUS))
            .transpose()?;
        let secondary = info.as_ref();
        Ok(IosBackupInfo {
            device_name: first_string(&manifest, secondary, &["Device Name", "Display Name"]),
            product_version: first_string(&manifest, secondary, &["Product Version"]),
            udid: first_string(
                &manifest,
                secondary,
                &["Target Identifier", "Unique Identifier"],
            ),
            passcode_set: first_bool(&manifest, secondary, &["Passcode Set", "WasPasscodeSet"])
                .unwrap_or(false),
            encrypted: first_bool(&manifest, secondary, &["IsEncrypted"]).unwrap_or(false),
            build_version: first_string(&manifest, secondary, &["Build Version"]),
            serial_number: first_string(&manifest, secondary, &["Serial Number"]),
            phone_number: first_string(&manifest, secondary, &["Phone Number"]),
            last_backup_date: first_date(&manifest, secondary, &["Last Backup Date", "Date"]),
            status: status.as_ref().map(IosBackupStatus::from_plist),
        })
    }
}

/// The fields of `Status.plist` that describe the state of a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosBackupStatus {
    pub backup_state: Option<String>,
    /// Unix seconds.
    pub date: Option<i64>,
    pub full_backup: Option<bool>,
    pub snapshot_state: Option<String>,
    pub version: Option<String>,
    pub uuid: Option<String>,
}

impl IosBackupStatus {
    fn from_plist(plist: &Plist) -> Self {
        IosBackupStatus {
            backup_state: plist_string(plist, &["BackupState", "State"]),
            date: plist_date(plist, &["Date"]),
            full_backup: plist_bool(plist, &["IsFullBackup"]),
            snapshot_state: plist_string(plist, &["SnapshotState"]),
            version: plist_string(plist, &["Version"]),
            uuid: plist_string(plist, &["UUID"]),
        }
    }
}

/// One row of `Manifest.db`'s `Files` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IosManifestEntry {
    /// The storage id: the file lives at `<aa>/<rest>` for this id.
    pub file_id: String,
    pub domain: String,
    /// `relativePath` in the database.
    pub path: String,
    pub flags: u64,
    /// The `file` column, a property list of metadata (not the content).
    pub metadata: Option<Vec<u8>>,
}

impl IosManifestEntry {
    /// The size recorded in the metadata property list.
    pub fn size(&self) -> Option<u64> {
        metadata_size(self.metadata.as_deref())
    }

    /// The listing form: no content, and the declared size when known.
    pub fn to_mobile_file(&self) -> MobileFile {
        MobileFile {
            domain: self.domain.clone(),
            path: self.path.clone(),
            size: self.size().unwrap_or(0),
            flags: self.flags,
            data: None,
        }
    }
}

/// The file index of an iOS backup, read from `Manifest.db`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosManifest {
    entries: Vec<IosManifestEntry>,
}

impl IosManifest {
    /// Read the `Files` table. Rows that are not `(text, text, text, integer,
    /// blob)` in the expected columns are skipped; oversized paths are
    /// rejected.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        if bytes.len() as u64 > MAX_MANIFEST_DB_BYTES {
            return Err(MobileError::Limit("Manifest.db size"));
        }
        let database = Sqlite::parse(bytes)?;
        let tables = database.try_tables()?;
        let table = tables
            .iter()
            .find(|table| table.name == "Files")
            .ok_or(MobileError::Missing("Manifest.db Files table"))?;
        let rows = database.rows(table, MAX_FILES)?;
        if rows.len() >= MAX_FILES {
            return Err(MobileError::Limit("Manifest.db rows"));
        }
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(entry) = manifest_entry(row)? else {
                continue;
            };
            entries.push(entry);
        }
        Ok(IosManifest { entries })
    }

    pub fn entries(&self) -> &[IosManifestEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The first entry with this domain and relative path.
    pub fn lookup(&self, domain: &str, path: &str) -> Option<&IosManifestEntry> {
        self.entries
            .iter()
            .find(|entry| entry.domain == domain && entry.path == path)
    }

    /// Every entry of one domain, in database order.
    pub fn in_domain<'a>(&'a self, domain: &'a str) -> impl Iterator<Item = &'a IosManifestEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.domain == domain)
    }
}

fn manifest_entry(row: Vec<SqliteValue>) -> Result<Option<IosManifestEntry>, MobileError> {
    let mut fields = row.into_iter();
    let Some(file_id) = fields.next().and_then(sqlite_text) else {
        return Ok(None);
    };
    let Some(domain) = fields.next().and_then(sqlite_text) else {
        return Ok(None);
    };
    let Some(path) = fields.next().and_then(sqlite_text) else {
        return Ok(None);
    };
    let flags = match fields.next() {
        Some(SqliteValue::Integer(value)) => u64::try_from(value).unwrap_or(0),
        _ => 0,
    };
    let metadata = match fields.next() {
        Some(SqliteValue::Blob(blob)) if blob.len() <= MAX_METADATA_BYTES => Some(blob),
        _ => None,
    };
    if file_id.len() > MAX_FILE_ID_BYTES
        || domain.len() > MAX_PATH_BYTES
        || path.len() > MAX_PATH_BYTES
    {
        return Err(MobileError::Limit("manifest path"));
    }
    Ok(Some(IosManifestEntry {
        file_id,
        domain,
        path,
        flags,
        metadata,
    }))
}

fn sqlite_text(value: SqliteValue) -> Option<String> {
    match value {
        SqliteValue::Text(text) => Some(text),
        _ => None,
    }
}

/// The sharded storage path of a `Manifest.db` file id.
///
/// The id must be a hex string of 3 to 128 characters, so the result stays
/// below `root`: `<root>/<first two characters>/<the rest>`.
pub fn storage_path(root: &Path, file_id: &str) -> Result<PathBuf, MobileError> {
    if file_id.len() < 3
        || file_id.len() > MAX_FILE_ID_BYTES
        || !file_id.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(MobileError::BadFileId);
    }
    let (shard, rest) = file_id.split_at(2);
    Ok(root.join(shard).join(rest))
}

/// An iOS backup directory, opened for listing and extraction.
#[derive(Clone, Debug)]
pub struct IosBackup {
    root: PathBuf,
    info: IosBackupInfo,
    manifest: IosManifest,
}

impl IosBackup {
    /// Read the metadata and the manifest of a backup directory.
    ///
    /// An encrypted backup is rejected with [`MobileError::Encrypted`] before
    /// `Manifest.db` is touched; no key derivation is attempted.
    pub fn open(root: &Path) -> Result<Self, MobileError> {
        let manifest_plist =
            read_required(&root.join(IOS_MANIFEST), MAX_PLIST_BYTES, "Manifest.plist")?;
        let info_plist = read_optional(&root.join(IOS_INFO), MAX_PLIST_BYTES)?;
        let status_plist = read_optional(&root.join(IOS_STATUS), MAX_PLIST_BYTES)?;
        let info = IosBackupInfo::parse(
            &manifest_plist,
            info_plist.as_deref(),
            status_plist.as_deref(),
        )?;
        if info.encrypted {
            return Err(MobileError::Encrypted);
        }
        let manifest_db = read_required(
            &root.join(IOS_MANIFEST_DB),
            MAX_MANIFEST_DB_BYTES,
            "Manifest.db",
        )?;
        let manifest = IosManifest::parse(&manifest_db)?;
        Ok(IosBackup {
            root: root.to_path_buf(),
            info,
            manifest,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn info(&self) -> &IosBackupInfo {
        &self.info
    }

    pub fn manifest(&self) -> &IosManifest {
        &self.manifest
    }

    /// Every indexed entry as a listing without content.
    pub fn files(&self) -> Vec<MobileFile> {
        self.manifest
            .entries()
            .iter()
            .map(IosManifestEntry::to_mobile_file)
            .collect()
    }

    /// Read one file by domain and relative path.
    ///
    /// Directories and links are refused, the storage path is derived from the
    /// validated file id, and the content is capped at [`MAX_FILE_BYTES`].
    pub fn extract(&self, domain: &str, path: &str) -> Result<MobileFile, MobileError> {
        check_lookup(domain, path)?;
        let entry = self
            .manifest
            .lookup(domain, path)
            .ok_or(MobileError::Missing("manifest entry"))?;
        if entry.flags & FLAG_DIRECTORY != 0 {
            return Err(MobileError::Unsupported("a directory has no content"));
        }
        if entry.flags & FLAG_SYMLINK != 0 {
            return Err(MobileError::Unsupported("symbolic link content"));
        }
        let storage = storage_path(&self.root, &entry.file_id)?;
        let data = match read_limited(&storage, MAX_FILE_BYTES as u64) {
            Ok(data) => data,
            Err(MobileError::Io(ErrorKind::NotFound)) => {
                return Err(MobileError::Missing("file in the backup"));
            }
            Err(error) => return Err(error),
        };
        Ok(MobileFile {
            domain: entry.domain.clone(),
            path: entry.path.clone(),
            size: data.len() as u64,
            flags: entry.flags,
            data: Some(data),
        })
    }

    /// The report of everything indexed.
    pub fn report(&self) -> MobileReport {
        MobileReport::from_files(&self.files())
    }
}

fn check_lookup(domain: &str, path: &str) -> Result<(), MobileError> {
    if domain.is_empty() || path.is_empty() {
        return Err(MobileError::Missing("domain or path"));
    }
    if domain.len() > MAX_PATH_BYTES || path.len() > MAX_PATH_BYTES {
        return Err(MobileError::Limit("path length"));
    }
    Ok(())
}

fn parse_plist(bytes: &[u8], what: &'static str) -> Result<Plist, MobileError> {
    if bytes.len() as u64 > MAX_PLIST_BYTES {
        return Err(MobileError::Limit("property list size"));
    }
    Plist::parse(bytes).map_err(|error| match error {
        PlistError::Empty => MobileError::Missing(what),
        other => MobileError::Plist(other),
    })
}

fn plist_string(plist: &Plist, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| match plist.get(key) {
        Some(PlistValue::String(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    })
}

fn first_string(primary: &Plist, secondary: Option<&Plist>, keys: &[&str]) -> Option<String> {
    plist_string(primary, keys).or_else(|| secondary.and_then(|plist| plist_string(plist, keys)))
}

fn plist_bool(plist: &Plist, keys: &[&str]) -> Option<bool> {
    keys.iter().find_map(|key| match plist.get(key) {
        Some(PlistValue::Bool(value)) => Some(*value),
        Some(PlistValue::Integer(value)) => Some(*value != 0),
        Some(PlistValue::String(text)) => match text.as_str() {
            "true" | "YES" | "1" => Some(true),
            "false" | "NO" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

fn first_bool(primary: &Plist, secondary: Option<&Plist>, keys: &[&str]) -> Option<bool> {
    plist_bool(primary, keys).or_else(|| secondary.and_then(|plist| plist_bool(plist, keys)))
}

fn plist_date(plist: &Plist, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|key| match plist.get(key) {
        Some(PlistValue::Date(seconds)) => Some(*seconds),
        Some(PlistValue::Integer(seconds)) => Some(*seconds),
        Some(PlistValue::Real(seconds)) if seconds.is_finite() => Some(*seconds as i64),
        _ => None,
    })
}

fn first_date(primary: &Plist, secondary: Option<&Plist>, keys: &[&str]) -> Option<i64> {
    plist_date(primary, keys).or_else(|| secondary.and_then(|plist| plist_date(plist, keys)))
}

fn metadata_size(metadata: Option<&[u8]>) -> Option<u64> {
    let bytes = metadata?;
    if bytes.is_empty() || bytes.len() > MAX_METADATA_BYTES {
        return None;
    }
    let plist = Plist::parse(bytes).ok()?;
    find_size(plist.value(), 0)
}

fn find_size(value: &PlistValue, depth: usize) -> Option<u64> {
    if depth > MAX_METADATA_DEPTH {
        return None;
    }
    match value {
        PlistValue::Dict(map) => {
            if let Some(size) = map.get("Size").and_then(plist_u64) {
                return Some(size);
            }
            map.values().find_map(|value| find_size(value, depth + 1))
        }
        PlistValue::Array(items) => items.iter().find_map(|value| find_size(value, depth + 1)),
        _ => None,
    }
}

fn plist_u64(value: &PlistValue) -> Option<u64> {
    match value {
        PlistValue::Integer(number) => u64::try_from(*number).ok(),
        PlistValue::Real(number) if number.is_finite() && *number >= 0.0 => Some(*number as u64),
        _ => None,
    }
}

/// Read a whole file, refusing anything above `limit` bytes.
fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, MobileError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| MobileError::Io(error.kind()))?;
    if !metadata.is_file() {
        return Err(MobileError::Unsupported("not a regular file"));
    }
    if metadata.len() > limit {
        return Err(MobileError::Limit("file size"));
    }
    let file = fs::File::open(path).map_err(|error| MobileError::Io(error.kind()))?;
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|error| MobileError::Io(error.kind()))?;
    if data.len() as u64 > limit {
        return Err(MobileError::Limit("file size"));
    }
    Ok(data)
}

fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, MobileError> {
    match read_limited(path, limit) {
        Ok(data) => Ok(Some(data)),
        Err(MobileError::Io(ErrorKind::NotFound)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_required(path: &Path, limit: u64, what: &'static str) -> Result<Vec<u8>, MobileError> {
    match read_limited(path, limit) {
        Ok(data) => Ok(data),
        Err(MobileError::Io(ErrorKind::NotFound)) => Err(MobileError::Missing(what)),
        Err(error) => Err(error),
    }
}

// ---------------------------------------------------------------------------
// Android backups
// ---------------------------------------------------------------------------

/// The header of an `adb backup` stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidHeader {
    /// Format version, 1 to 5.
    pub version: u32,
    /// Whether the TAR payload is zlib-compressed.
    pub compressed: bool,
    /// The encryption algorithm from the header; `none` when readable.
    pub encryption: String,
}

impl AndroidHeader {
    /// Parse the four header lines and return the header with the payload
    /// offset.
    ///
    /// A header naming any encryption but `none` becomes
    /// [`MobileError::Encrypted`]: the salt, checksum and blob that follow are
    /// left unread and no key is derived.
    pub fn parse(bytes: &[u8]) -> Result<(AndroidHeader, usize), MobileError> {
        let mut offset = 0;
        let magic = header_line(bytes, &mut offset)?;
        if magic != ANDROID_MAGIC {
            return Err(MobileError::BadMagic);
        }
        let version = header_line(bytes, &mut offset)?;
        let version = decimal(version).ok_or(MobileError::BadHeader("version"))?;
        if version == 0 || version > MAX_ANDROID_VERSION {
            return Err(MobileError::Unsupported("adb backup version"));
        }
        let compressed = match header_line(bytes, &mut offset)? {
            b"0" => false,
            b"1" => true,
            _ => return Err(MobileError::BadHeader("compression flag")),
        };
        let algorithm = header_line(bytes, &mut offset)?;
        let encryption = std::str::from_utf8(algorithm)
            .map_err(|_| MobileError::BadHeader("encryption algorithm"))?
            .to_string();
        if encryption.is_empty() {
            return Err(MobileError::BadHeader("encryption algorithm"));
        }
        if encryption != "none" {
            return Err(MobileError::Encrypted);
        }
        Ok((
            AndroidHeader {
                version,
                compressed,
                encryption,
            },
            offset,
        ))
    }
}

/// One `\n`-terminated header line, bounded in length.
fn header_line<'a>(bytes: &'a [u8], offset: &mut usize) -> Result<&'a [u8], MobileError> {
    let rest = bytes
        .get(*offset..)
        .ok_or(MobileError::TooShort("adb backup header"))?;
    let end = rest
        .iter()
        .position(|&byte| byte == b'\n')
        .ok_or(MobileError::TooShort("adb backup header"))?;
    if end > MAX_ANDROID_HEADER_LINE {
        return Err(MobileError::Limit("adb backup header line"));
    }
    *offset = offset.saturating_add(end + 1);
    Ok(&rest[..end])
}

fn decimal(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 9 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: u32 = 0;
    for &digit in bytes {
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(digit - b'0'))?;
    }
    Some(value)
}

/// An `adb backup` file parsed into its TAR payload.
#[derive(Clone, Debug)]
pub struct AndroidBackup {
    header: AndroidHeader,
    archive: Archive,
}

impl AndroidBackup {
    /// Parse a backup, decompressing the payload when its header says so.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        let (header, offset) = AndroidHeader::parse(bytes)?;
        let payload = bytes
            .get(offset..)
            .ok_or(MobileError::TooShort("adb backup payload"))?;
        let tar: Cow<'_, [u8]> = if header.compressed {
            Cow::Owned(zlib_decompress(payload)?)
        } else {
            Cow::Borrowed(payload)
        };
        let archive = Archive::parse(tar.as_ref())?;
        Ok(AndroidBackup { header, archive })
    }

    pub fn header(&self) -> &AndroidHeader {
        &self.header
    }

    /// Every archive member as a listing without content, split into domain
    /// and path and skipping unsafe paths.
    pub fn files(&self) -> Vec<MobileFile> {
        self.archive
            .entries()
            .iter()
            .filter_map(android_file)
            .collect()
    }

    /// Read one member by domain and relative path, capped at
    /// [`MAX_FILE_BYTES`].
    pub fn extract(&self, domain: &str, path: &str) -> Result<MobileFile, MobileError> {
        check_lookup(domain, path)?;
        let entry = self
            .archive
            .entries()
            .iter()
            .find(|entry| {
                android_file(entry).is_some_and(|file| file.domain == domain && file.path == path)
            })
            .ok_or(MobileError::Missing("archive member"))?;
        if entry.is_dir() {
            return Err(MobileError::Unsupported("a directory has no content"));
        }
        if entry.is_symlink() {
            return Err(MobileError::Unsupported("link content"));
        }
        if entry.size > MAX_FILE_BYTES as u64 {
            return Err(MobileError::Limit("file size"));
        }
        let data = if entry.is_sparse() {
            self.archive
                .read_all(entry)
                .ok_or(MobileError::Limit("sparse file size"))?
        } else {
            self.archive
                .read(entry)
                .map(<[u8]>::to_vec)
                .ok_or(MobileError::Missing("archive member data"))?
        };
        if data.len() > MAX_FILE_BYTES {
            return Err(MobileError::Limit("file size"));
        }
        let mut file = android_file(entry).ok_or(MobileError::BadHeader("archive path"))?;
        file.size = data.len() as u64;
        file.data = Some(data);
        Ok(file)
    }

    /// The report of every archive member.
    pub fn report(&self) -> MobileReport {
        MobileReport::from_files(&self.files())
    }
}

fn android_file(entry: &crate::tar::ArchiveEntry) -> Option<MobileFile> {
    let path = safe_path(&entry.path)?;
    let (domain, path) = split_android_path(&path);
    let flags = match entry.kind {
        EntryKind::Directory => FLAG_DIRECTORY,
        EntryKind::Symlink | EntryKind::HardLink => FLAG_SYMLINK,
        _ => FLAG_FILE,
    };
    Some(MobileFile {
        domain,
        path,
        size: entry.size,
        flags,
        data: None,
    })
}

/// Split an Android path into the store and the path inside it.
///
/// `apps/<package>/files/x` becomes domain `apps/<package>` and path
/// `files/x`; anything else uses its first component as the domain.
fn split_android_path(path: &str) -> (String, String) {
    let mut parts = path.splitn(3, '/');
    let first = parts.next().unwrap_or_default();
    let second = parts.next();
    let rest = parts.next();
    if first == "apps"
        && let Some(package) = second
    {
        return (
            format!("apps/{package}"),
            rest.unwrap_or_default().to_string(),
        );
    }
    match (second, rest) {
        (Some(second), Some(rest)) => (first.to_string(), format!("{second}/{rest}")),
        (Some(second), None) => (first.to_string(), second.to_string()),
        (None, _) => (first.to_string(), String::new()),
    }
}

/// Normalise a path from an archive or directory walk, refusing absolute
/// paths, `.`/`..` components, empty components, backslashes and NUL bytes.
fn safe_path(path: &str) -> Option<String> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
    {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return None;
        }
        parts.push(part);
    }
    Some(parts.join("/"))
}

/// A `data/data` style Android app directory tree.
#[derive(Clone, Debug)]
pub struct AndroidDirectory {
    root: PathBuf,
    entries: Vec<AndroidDirectoryEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AndroidDirectoryEntry {
    domain: String,
    path: String,
    size: u64,
    relative: PathBuf,
}

impl AndroidDirectory {
    /// Walk `root` without following symbolic links.
    ///
    /// The first component below `root` is the domain, so `root` is normally
    /// `data/data`. Files deeper than [`MAX_DIRECTORY_DEPTH`], beyond
    /// [`MAX_FILES`] or [`MAX_TOTAL_BYTES`] are errors; names that are not
    /// UTF-8, links and special files are skipped.
    pub fn open(root: &Path) -> Result<Self, MobileError> {
        let metadata = fs::symlink_metadata(root).map_err(|error| MobileError::Io(error.kind()))?;
        if !metadata.is_dir() {
            return Err(MobileError::Unsupported("not a directory tree"));
        }
        let mut entries = Vec::new();
        let mut total: u64 = 0;
        let mut pending: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
        while let Some((relative, depth)) = pending.pop() {
            if depth > MAX_DIRECTORY_DEPTH {
                return Err(MobileError::Limit("directory depth"));
            }
            let directory = root.join(&relative);
            let mut children = Vec::new();
            for child in fs::read_dir(&directory).map_err(|error| MobileError::Io(error.kind()))? {
                children.push(child.map_err(|error| MobileError::Io(error.kind()))?);
            }
            children.sort_by_key(|child| child.file_name());
            for child in children {
                let Ok(name) = child.file_name().into_string() else {
                    continue;
                };
                if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
                    continue;
                }
                let child_relative = relative.join(&name);
                let file_type = child
                    .file_type()
                    .map_err(|error| MobileError::Io(error.kind()))?;
                if file_type.is_symlink() {
                    continue;
                }
                if file_type.is_dir() {
                    pending.push((child_relative, depth + 1));
                } else if file_type.is_file() {
                    let size = child
                        .metadata()
                        .map_err(|error| MobileError::Io(error.kind()))?
                        .len();
                    total = total
                        .checked_add(size)
                        .ok_or(MobileError::Limit("directory bytes"))?;
                    if total > MAX_TOTAL_BYTES {
                        return Err(MobileError::Limit("directory bytes"));
                    }
                    if entries.len() >= MAX_FILES {
                        return Err(MobileError::Limit("directory files"));
                    }
                    let Some(text) = child_relative.to_str().and_then(safe_path) else {
                        continue;
                    };
                    let (domain, path) = split_android_path(&text);
                    entries.push(AndroidDirectoryEntry {
                        domain,
                        path,
                        size,
                        relative: child_relative,
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.domain.cmp(&b.domain).then_with(|| a.path.cmp(&b.path)));
        Ok(AndroidDirectory {
            root: root.to_path_buf(),
            entries,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every file as a listing without content.
    pub fn files(&self) -> Vec<MobileFile> {
        self.entries
            .iter()
            .map(|entry| MobileFile {
                domain: entry.domain.clone(),
                path: entry.path.clone(),
                size: entry.size,
                flags: FLAG_FILE,
                data: None,
            })
            .collect()
    }

    /// Read one file by domain and path, capped at [`MAX_FILE_BYTES`].
    ///
    /// The path read is the one recorded by the walk, never the caller's
    /// strings joined together, and it is read without following links.
    pub fn extract(&self, domain: &str, path: &str) -> Result<MobileFile, MobileError> {
        check_lookup(domain, path)?;
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.domain == domain && entry.path == path)
            .ok_or(MobileError::Missing("directory file"))?;
        let data = read_limited(&self.root.join(&entry.relative), MAX_FILE_BYTES as u64)?;
        Ok(MobileFile {
            domain: entry.domain.clone(),
            path: entry.path.clone(),
            size: data.len() as u64,
            flags: FLAG_FILE,
            data: Some(data),
        })
    }

    /// The report of every file.
    pub fn report(&self) -> MobileReport {
        MobileReport::from_files(&self.files())
    }
}

// ---------------------------------------------------------------------------
// Unified entry point
// ---------------------------------------------------------------------------

/// A mobile backup recognised from a path.
#[derive(Clone, Debug)]
pub enum MobileBackup {
    /// An iTunes/Finder backup directory.
    Ios(IosBackup),
    /// An `adb backup` file.
    AndroidAdb(AndroidBackup),
    /// An Android app data directory tree.
    AndroidDirectory(AndroidDirectory),
}

impl MobileBackup {
    /// Open a backup.
    ///
    /// A directory with `Manifest.plist` or `Manifest.db` is an iOS backup,
    /// any other directory an Android app tree, and a file an `adb backup`
    /// stream (read up to [`MAX_BACKUP_BYTES`]).
    pub fn open(path: &Path) -> Result<Self, MobileError> {
        let metadata = fs::symlink_metadata(path).map_err(|error| MobileError::Io(error.kind()))?;
        if metadata.is_dir() {
            if path.join(IOS_MANIFEST).exists() || path.join(IOS_MANIFEST_DB).exists() {
                IosBackup::open(path).map(MobileBackup::Ios)
            } else {
                AndroidDirectory::open(path).map(MobileBackup::AndroidDirectory)
            }
        } else if metadata.is_file() {
            let bytes = read_limited(path, MAX_BACKUP_BYTES)?;
            AndroidBackup::parse(&bytes).map(MobileBackup::AndroidAdb)
        } else {
            Err(MobileError::Unsupported("not a file or directory"))
        }
    }

    /// Every entry as a listing without content.
    pub fn files(&self) -> Vec<MobileFile> {
        match self {
            MobileBackup::Ios(backup) => backup.files(),
            MobileBackup::AndroidAdb(backup) => backup.files(),
            MobileBackup::AndroidDirectory(directory) => directory.files(),
        }
    }

    /// Read one file by domain and path.
    pub fn extract(&self, domain: &str, path: &str) -> Result<MobileFile, MobileError> {
        match self {
            MobileBackup::Ios(backup) => backup.extract(domain, path),
            MobileBackup::AndroidAdb(backup) => backup.extract(domain, path),
            MobileBackup::AndroidDirectory(directory) => directory.extract(domain, path),
        }
    }

    /// The report of everything in the backup.
    pub fn report(&self) -> MobileReport {
        MobileReport::from_files(&self.files())
    }
}
