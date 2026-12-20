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
//! [`IosMessages`] reads an iOS `sms.db` Messages database (the file behind
//! `HomeDomain/Library/SMS/sms.db` in a backup) into [`IosMessage`]s joined
//! with their handles, chats and attachments, and renders one message as
//! EML through [`IosMessage::to_eml`].
//!
//! [`IosVoicemails`] reads an iOS `voicemail.db` Visual Voicemail database
//! (`HomeDomain/Library/Voicemail/voicemail.db`) into [`IosVoicemail`]s; a
//! row's recording and transcript live beside the database as
//! `Library/Voicemail/<ROWID>.amr` and `.transcript`, and
//! [`IosVoicemail::to_eml`] renders one voicemail as EML.
//!
//! [`InstagramConversation`] reads one shard of an Instagram "Download Your
//! Information" export (`messages/inbox/<conversation>/message_<N>.json`)
//! into [`InstagramMessage`]s, and merges shards with
//! [`InstagramConversation::parse_shards`]. [`InstagramProfile`] reads the
//! standalone profile shard of the same export
//! (`personal_information/personal_information/personal_information.json`,
//! with its `profile_photos.json` history) into username, name, bio, links
//! and profile photos.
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

use crate::encoding::base64_encode;
use crate::inflate::{InflateError, zlib_decompress};
use crate::plist::{Plist, PlistError, Value as PlistValue};
use crate::pst::format_rfc2822;
use crate::sqlite::{Sqlite, SqliteError, Table, TableKind, Value as SqliteValue, table_columns};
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
        || domain.contains("voicemail")
        || path.contains("sms")
        || path.contains("message")
        || path.contains("mmssms")
        || path.contains("voicemail")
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
                | "amr"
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

// ---------------------------------------------------------------------------
// iOS Messages database (sms.db)
// ---------------------------------------------------------------------------

/// Most messages [`IosMessages::parse`] returns.
pub const MAX_IOS_MESSAGES: usize = 1_000_000;

/// Longest message body kept; longer bodies are cut at a character boundary.
pub const MAX_IOS_MESSAGE_TEXT_BYTES: usize = 1_000_000;

/// Largest EML [`IosMessage::to_eml`] builds.
pub const MAX_IOS_EML_BYTES: usize = 128 * 1024 * 1024;

/// Seconds from the Messages epoch (2001-01-01) to the Unix epoch.
const APPLE_EPOCH_UNIX: i64 = 978_307_200;
/// Above this, an iOS `date` value is nanoseconds since 2001-01-01 rather than
/// seconds: a seconds value reaches it only in the year 5138, a nanoseconds
/// value passed it 100 seconds after the epoch.
const IOS_DATE_NANOSECONDS_ABOVE: i64 = 100_000_000_000;

/// Convert a stored iOS `message.date` value to Unix seconds.
///
/// Newer databases store nanoseconds since 2001-01-01, older ones seconds;
/// the magnitude separates the two. Zero and negative values have no date.
pub fn ios_message_date(raw: i64) -> Option<i64> {
    if raw <= 0 {
        return None;
    }
    if raw > IOS_DATE_NANOSECONDS_ABOVE {
        APPLE_EPOCH_UNIX.checked_add(raw / 1_000_000_000)
    } else {
        APPLE_EPOCH_UNIX.checked_add(raw)
    }
}

/// One attachment a message points at, as listed in the `attachment` table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosAttachmentRef {
    /// Stored filename, a tilde path into the backup's SMS attachments.
    pub filename: String,
    /// Declared MIME type, when the table carries one.
    pub mime_type: Option<String>,
    /// Original filename given at send time, when recorded.
    pub transfer_name: Option<String>,
}

/// One message of an `sms.db` database, joined with its handle, chat and
/// attachments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosMessage {
    /// `message.ROWID`, the join key the other tables reference.
    pub rowid: i64,
    /// Message text, from the `text` column or an `attributedBody` blob;
    /// `None` when neither yielded text.
    pub text: Option<String>,
    /// `date` as Unix seconds, when the stored value carries one.
    pub date_unix: Option<i64>,
    /// Whether the device owner sent this message.
    pub is_from_me: bool,
    /// The other party's handle id (a phone number or an email address),
    /// resolved through the `handle` table.
    pub handle_id: Option<String>,
    /// The service the message travelled over, e.g. `iMessage` or `SMS`.
    pub service: Option<String>,
    /// The first chat this message belongs to, from `chat_message_join`.
    pub chat_id: Option<i64>,
    /// Whether an `attributedBody` blob was stored, even when no text could
    /// be read from it.
    pub has_attributed_body: bool,
    /// Attachments joined through `message_attachment_join`.
    pub attachments: Vec<IosAttachmentRef>,
}

impl IosMessage {
    /// The other party's handle id, or `"unknown"` when none is recorded.
    pub fn counterpart(&self) -> String {
        self.handle_id
            .clone()
            .unwrap_or_else(|| "unknown".to_string())
    }

    /// This message as EML: the other party and the device owner (`me`)
    /// coded into the `From`/`To` headers by direction, the body as plain
    /// text, and any supplied attachments embedded as MIME parts.
    ///
    /// Fails with [`MobileError::Limit`] when the result would pass
    /// [`MAX_IOS_EML_BYTES`].
    pub fn to_eml(&self, attachments: &[IosMessageAttachmentData]) -> Result<Vec<u8>, MobileError> {
        let mut out = IosEmlWriter::new(MAX_IOS_EML_BYTES);
        let other = self.counterpart();
        let (from, to) = if self.is_from_me {
            ("me", other.as_str())
        } else {
            (other.as_str(), "me")
        };
        out.header("From", from)?;
        out.header("To", to)?;
        if let Some(date) = self.date_unix {
            out.header("Date", &format_rfc2822(date))?;
        }
        out.header(
            "Message-ID",
            &format!("<ios-sms-{}@hexcraft.local>", self.rowid),
        )?;
        out.push_str("MIME-Version: 1.0\r\n")?;
        let body = self.text.as_deref().unwrap_or_default();
        if attachments.is_empty() {
            write_ios_text_part(&mut out, body)?;
            return Ok(out.finish());
        }
        let boundary = format!("=hexcraft-ios-sms-{}", self.rowid);
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
        ))?;
        write_ios_text_part(&mut out, body)?;
        for (index, attachment) in attachments.iter().enumerate() {
            out.push_str(&format!("--{boundary}\r\n"))?;
            let fallback = format!("attachment-{index}.bin");
            let filename = sanitize_ios_parameter(if attachment.name.is_empty() {
                &fallback
            } else {
                &attachment.name
            });
            let filename = if filename.is_empty() {
                fallback
            } else {
                filename
            };
            out.push_str(&format!(
                "Content-Type: {}; name=\"{filename}\"\r\n",
                sanitize_ios_mime(attachment.mime_type.as_deref())
            ))?;
            out.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
            ))?;
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n")?;
            write_ios_base64(&mut out, &base64_encode(&attachment.bytes))?;
            out.push_str("\r\n")?;
        }
        out.push_str(&format!("--{boundary}--\r\n"))?;
        Ok(out.finish())
    }
}

/// The bytes of one attachment to embed in an EML message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosMessageAttachmentData {
    /// Filename for the MIME part; empty names get a generated one.
    pub name: String,
    /// MIME type of the part; an absent or implausible one becomes
    /// `application/octet-stream`.
    pub mime_type: Option<String>,
    /// Attachment content.
    pub bytes: Vec<u8>,
}

/// The messages of an `sms.db` database, in date order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosMessages {
    messages: Vec<IosMessage>,
}

impl IosMessages {
    /// Parse an `sms.db` database, reading at most [`MAX_IOS_MESSAGES`]
    /// messages.
    ///
    /// The `message` table is required; `handle`, `chat_message_join`,
    /// `attachment` and `message_attachment_join` are joined when present
    /// and left empty when absent. Messages come out sorted by date (a
    /// missing date sorts first), then by rowid. When the limit cuts the
    /// database short it is the lowest rowids that survive.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        Self::parse_with_limit(bytes, MAX_IOS_MESSAGES)
    }

    /// [`Self::parse`] reading at most `limit` rows of each table.
    pub fn parse_with_limit(bytes: &[u8], limit: usize) -> Result<Self, MobileError> {
        let limit = limit.min(MAX_IOS_MESSAGES);
        let db = Sqlite::parse(bytes)?;
        let tables = db.try_tables()?;
        let Some(message_table) = find_ios_table(&tables, "message") else {
            return Err(MobileError::Missing("sms.db message table"));
        };

        let mut handles: BTreeMap<i64, String> = BTreeMap::new();
        if let Some(handle_table) = find_ios_table(&tables, "handle") {
            let layout = ios_table_layout(handle_table);
            for (rowid, values) in db.rows_with_rowids(handle_table, limit)? {
                if let Some(id) = ios_column_text(&values, &layout, &["id"]) {
                    handles.insert(rowid, id);
                }
            }
        }

        let mut chat_of: BTreeMap<i64, i64> = BTreeMap::new();
        if let Some(join_table) = find_ios_table(&tables, "chat_message_join") {
            let layout = ios_table_layout(join_table);
            for (_, values) in db.rows_with_rowids(join_table, limit)? {
                let chat_id = ios_column_integer(&values, &layout, &["chat_id"]);
                let message_id = ios_column_integer(&values, &layout, &["message_id"]);
                if let (Some(chat_id), Some(message_id)) = (chat_id, message_id) {
                    chat_of.entry(message_id).or_insert(chat_id);
                }
            }
        }

        let mut attachment_of: BTreeMap<i64, Vec<IosAttachmentRef>> = BTreeMap::new();
        if let (Some(attachment_table), Some(join_table)) = (
            find_ios_table(&tables, "attachment"),
            find_ios_table(&tables, "message_attachment_join"),
        ) {
            let layout = ios_table_layout(attachment_table);
            let mut by_rowid: BTreeMap<i64, IosAttachmentRef> = BTreeMap::new();
            for (rowid, values) in db.rows_with_rowids(attachment_table, limit)? {
                let filename = ios_column_text(&values, &layout, &["filename"]).unwrap_or_default();
                if filename.is_empty() {
                    continue;
                }
                by_rowid.insert(
                    rowid,
                    IosAttachmentRef {
                        filename,
                        mime_type: ios_column_text(&values, &layout, &["mime_type"]),
                        transfer_name: ios_column_text(&values, &layout, &["transfer_name"]),
                    },
                );
            }
            let layout = ios_table_layout(join_table);
            for (_, values) in db.rows_with_rowids(join_table, limit)? {
                let message_id = ios_column_integer(&values, &layout, &["message_id"]);
                let attachment_id = ios_column_integer(&values, &layout, &["attachment_id"]);
                if let (Some(message_id), Some(attachment_id)) = (message_id, attachment_id)
                    && let Some(attachment) = by_rowid.get(&attachment_id)
                {
                    attachment_of
                        .entry(message_id)
                        .or_default()
                        .push(attachment.clone());
                }
            }
        }

        let layout = ios_table_layout(message_table);
        let mut messages = Vec::new();
        for (rowid, values) in db.rows_with_rowids(message_table, limit)? {
            let blob = ios_column_blob(&values, &layout, &["attributedbody"]);
            let has_attributed_body = blob.is_some_and(|blob| !blob.is_empty());
            let mut text = ios_column_text(&values, &layout, &["text"]);
            if text.is_none()
                && let Some(blob) = blob
                && let Some(decoded) = attributed_body_text(blob)
            {
                text = Some(decoded);
            }
            if let Some(text) = &mut text {
                truncate_ios_text(text, MAX_IOS_MESSAGE_TEXT_BYTES);
            }
            let handle_rowid = ios_column_integer(&values, &layout, &["handle_id"]);
            messages.push(IosMessage {
                rowid,
                text,
                date_unix: ios_column_integer(&values, &layout, &["date"])
                    .and_then(ios_message_date),
                is_from_me: ios_column_integer(&values, &layout, &["is_from_me"])
                    .is_some_and(|number| number != 0),
                handle_id: handle_rowid.and_then(|id| handles.get(&id).cloned()),
                service: ios_column_text(&values, &layout, &["service"]),
                chat_id: chat_of.get(&rowid).copied(),
                has_attributed_body,
                attachments: attachment_of.remove(&rowid).unwrap_or_default(),
            });
        }
        messages.sort_by(|left, right| {
            left.date_unix
                .cmp(&right.date_unix)
                .then_with(|| left.rowid.cmp(&right.rowid))
        });
        Ok(Self { messages })
    }

    /// The messages, in date order.
    pub fn messages(&self) -> &[IosMessage] {
        &self.messages
    }

    /// How many messages there are.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Whether there are no messages.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Message counts by counterpart, sorted by handle id.
    pub fn counterparts(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for message in &self.messages {
            *counts.entry(message.counterpart()).or_default() += 1;
        }
        counts.into_iter().collect()
    }

    /// The first and last message dates, when any message carries one.
    pub fn date_range(&self) -> Option<(i64, i64)> {
        self.messages
            .iter()
            .filter_map(|message| message.date_unix)
            .fold(None::<(i64, i64)>, |range, date| {
                Some(match range {
                    None => (date, date),
                    Some((first, last)) => (first.min(date), last.max(date)),
                })
            })
    }
}

// ---------------------------------------------------------------------------
// iOS Visual Voicemail database (voicemail.db)
// ---------------------------------------------------------------------------

/// Most voicemails [`IosVoicemails::parse`] returns.
pub const MAX_IOS_VOICEMAILS: usize = MAX_IOS_MESSAGES;

/// Domain of the Visual Voicemail database in an iOS backup.
pub const IOS_VOICEMAIL_DOMAIN: &str = "HomeDomain";
/// Backup path of the Visual Voicemail database.
pub const IOS_VOICEMAIL_PATH: &str = "Library/Voicemail/voicemail.db";
/// Backup directory holding the database and, per row, its recording and
/// transcript files.
pub const IOS_VOICEMAIL_DIR: &str = "Library/Voicemail";

/// Convert a stored `voicemail.date` value to Unix seconds.
///
/// The column already holds Unix seconds, unlike `message.date` in
/// `sms.db`, which is relative to 2001-01-01; zero and negative values
/// have no date.
pub fn ios_voicemail_date(raw: i64) -> Option<i64> {
    (raw > 0).then_some(raw)
}

/// Convert a stored `voicemail.trashed_date` value to Unix seconds.
///
/// Unlike `date`, this column holds seconds since 2001-01-01 when it is
/// set; zero and negative values mean the voicemail was not trashed.
pub fn ios_voicemail_trashed_date(raw: i64) -> Option<i64> {
    if raw <= 0 {
        None
    } else {
        APPLE_EPOCH_UNIX.checked_add(raw)
    }
}

fn voicemail_recording_path(rowid: i64) -> String {
    format!("{IOS_VOICEMAIL_DIR}/{rowid}.amr")
}

fn voicemail_transcript_path(rowid: i64) -> String {
    format!("{IOS_VOICEMAIL_DIR}/{rowid}.transcript")
}

/// The transcript of one voicemail, from its `<ROWID>.transcript` plist.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IosVoicemailTranscript {
    /// The `transcriptionString` value, cut at [`MAX_IOS_MESSAGE_TEXT_BYTES`].
    pub text: String,
    /// The `confidence` value, when the plist records a finite one.
    pub confidence: Option<f64>,
}

impl IosVoicemailTranscript {
    /// Read a transcript plist (binary or XML). Returns `None` when the
    /// bytes are oversized, malformed or carry no transcription text.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_PLIST_BYTES {
            return None;
        }
        let plist = Plist::parse(bytes).ok()?;
        let mut text = plist.get("transcriptionString")?.as_str()?.to_string();
        if text.is_empty() {
            return None;
        }
        truncate_ios_text(&mut text, MAX_IOS_MESSAGE_TEXT_BYTES);
        let confidence = match plist.get("confidence") {
            Some(PlistValue::Real(value)) if value.is_finite() => Some(*value),
            Some(PlistValue::Integer(value)) => Some(*value as f64),
            _ => None,
        };
        Some(IosVoicemailTranscript { text, confidence })
    }
}

/// One voicemail of a `voicemail.db` database.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosVoicemail {
    /// `voicemail.ROWID`; the recording and transcript files are named
    /// after it.
    pub rowid: i64,
    /// `remote_uid`, the carrier-side message identifier, when recorded.
    pub remote_uid: Option<i64>,
    /// `date` as Unix seconds, when the stored value carries one.
    pub date_unix: Option<i64>,
    /// `sender`, the caller's number, when recorded.
    pub sender: Option<String>,
    /// `callback_num`, the number left for a callback, when recorded.
    pub callback_num: Option<String>,
    /// `receiver`, the number the voicemail was left for, in newer schemas.
    pub receiver: Option<String>,
    /// `map.account` for this row's `label`, when the database carries a
    /// `map` table and the row joins to one of its entries.
    pub account: Option<String>,
    /// `duration` in seconds, when recorded and not negative.
    pub duration_seconds: Option<i64>,
    /// `trashed_date` as Unix seconds, when the voicemail was trashed.
    pub trashed_date_unix: Option<i64>,
    /// `flags` exactly as stored; their meaning varies by iOS version, so
    /// no label is derived from them.
    pub flags: Option<i64>,
    /// `Library/Voicemail/<ROWID>.amr` in the backup's
    /// [`IOS_VOICEMAIL_DOMAIN`].
    pub recording_path: String,
    /// `Library/Voicemail/<ROWID>.transcript` beside the recording.
    pub transcript_path: String,
}

impl IosVoicemail {
    /// The caller's number, or `"unknown"` when none is recorded.
    pub fn caller(&self) -> String {
        self.sender.clone().unwrap_or_else(|| "unknown".to_string())
    }

    /// This voicemail as EML: the caller in `From`, `me` in `To`, the
    /// transcript as the body when one is supplied (otherwise a summary of
    /// the recorded fields), and the recording embedded as an attachment
    /// when its bytes are supplied.
    ///
    /// Fails with [`MobileError::Limit`] when the result would pass
    /// [`MAX_IOS_EML_BYTES`].
    pub fn to_eml(
        &self,
        recording: Option<&[u8]>,
        transcript: Option<&str>,
    ) -> Result<Vec<u8>, MobileError> {
        let mut out = IosEmlWriter::new(MAX_IOS_EML_BYTES);
        let caller = self.caller();
        out.header("From", &caller)?;
        out.header("To", "me")?;
        if let Some(date) = self.date_unix {
            out.header("Date", &format_rfc2822(date))?;
        }
        out.header("Subject", &format!("Voicemail from {caller}"))?;
        out.header(
            "Message-ID",
            &format!("<ios-voicemail-{}@hexcraft.local>", self.rowid),
        )?;
        out.push_str("MIME-Version: 1.0\r\n")?;
        let body = match transcript.filter(|text| !text.is_empty()) {
            Some(text) => text.to_string(),
            None => {
                let mut body = format!("Voicemail from {caller}\n");
                if let Some(duration) = self.duration_seconds {
                    body.push_str(&format!("Duration: {duration} seconds\n"));
                }
                if let Some(callback) = &self.callback_num {
                    body.push_str(&format!("Callback: {callback}\n"));
                }
                body.push_str(&format!("Recording: {}\n", self.recording_path));
                body
            }
        };
        let Some(recording) = recording else {
            write_ios_text_part(&mut out, &body)?;
            return Ok(out.finish());
        };
        let boundary = format!("=hexcraft-ios-voicemail-{}", self.rowid);
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
        ))?;
        write_ios_text_part(&mut out, &body)?;
        let name = self
            .recording_path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or("recording.amr");
        let attachments = [IosMessageAttachmentData {
            name: name.to_string(),
            mime_type: Some("audio/amr".to_string()),
            bytes: recording.to_vec(),
        }];
        write_ios_attachment_parts(&mut out, &boundary, &attachments)?;
        Ok(out.finish())
    }
}

/// The voicemails of a `voicemail.db` database, in date order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosVoicemails {
    voicemails: Vec<IosVoicemail>,
}

impl IosVoicemails {
    /// Parse a `voicemail.db` database, reading at most
    /// [`MAX_IOS_VOICEMAILS`] voicemails.
    ///
    /// The `voicemail` table is required; the newer `map` table, when
    /// present, is joined on `label` to fill [`IosVoicemail::account`].
    /// The `deleted` table some versions carry is not read. Voicemails
    /// come out sorted by date (a missing date sorts first), then by
    /// rowid; when the limit cuts the database short it is the lowest
    /// rowids that survive.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        Self::parse_with_limit(bytes, MAX_IOS_VOICEMAILS)
    }

    /// [`Self::parse`] reading at most `limit` rows of each table.
    pub fn parse_with_limit(bytes: &[u8], limit: usize) -> Result<Self, MobileError> {
        let limit = limit.min(MAX_IOS_VOICEMAILS);
        let db = Sqlite::parse(bytes)?;
        let tables = db.try_tables()?;
        let Some(voicemail_table) = find_ios_table(&tables, "voicemail") else {
            return Err(MobileError::Missing("voicemail.db voicemail table"));
        };

        let mut account_of: BTreeMap<String, String> = BTreeMap::new();
        if let Some(map_table) = find_ios_table(&tables, "map") {
            let layout = ios_table_layout(map_table);
            for (_, values) in db.rows_with_rowids(map_table, limit)? {
                let label = ios_column_text(&values, &layout, &["label"]);
                let account = ios_column_text(&values, &layout, &["account"]);
                if let (Some(label), Some(account)) = (label, account) {
                    account_of.entry(label).or_insert(account);
                }
            }
        }

        let layout = ios_table_layout(voicemail_table);
        let mut voicemails = Vec::new();
        for (rowid, values) in db.rows_with_rowids(voicemail_table, limit)? {
            let duration = ios_column_integer(&values, &layout, &["duration"])
                .filter(|duration| *duration >= 0);
            let label = ios_column_text(&values, &layout, &["label"]);
            voicemails.push(IosVoicemail {
                rowid,
                remote_uid: ios_column_integer(&values, &layout, &["remote_uid"]),
                date_unix: ios_column_integer(&values, &layout, &["date"])
                    .and_then(ios_voicemail_date),
                sender: ios_column_text(&values, &layout, &["sender"]),
                callback_num: ios_column_text(&values, &layout, &["callback_num"]),
                receiver: ios_column_text(&values, &layout, &["receiver"]),
                account: label.and_then(|label| account_of.get(&label).cloned()),
                duration_seconds: duration,
                trashed_date_unix: ios_column_integer(&values, &layout, &["trashed_date"])
                    .and_then(ios_voicemail_trashed_date),
                flags: ios_column_integer(&values, &layout, &["flags"]),
                recording_path: voicemail_recording_path(rowid),
                transcript_path: voicemail_transcript_path(rowid),
            });
        }
        voicemails.sort_by(|left, right| {
            left.date_unix
                .cmp(&right.date_unix)
                .then_with(|| left.rowid.cmp(&right.rowid))
        });
        Ok(Self { voicemails })
    }

    /// Read `Library/Voicemail/voicemail.db` from an iOS backup and parse it.
    pub fn from_backup(backup: &IosBackup) -> Result<Self, MobileError> {
        let file = backup.extract(IOS_VOICEMAIL_DOMAIN, IOS_VOICEMAIL_PATH)?;
        let data = file
            .data
            .as_deref()
            .ok_or(MobileError::Missing("voicemail.db content"))?;
        Self::parse(data)
    }

    /// The voicemails, in date order.
    pub fn voicemails(&self) -> &[IosVoicemail] {
        &self.voicemails
    }

    /// How many voicemails there are.
    pub fn len(&self) -> usize {
        self.voicemails.len()
    }

    /// Whether there are no voicemails.
    pub fn is_empty(&self) -> bool {
        self.voicemails.is_empty()
    }

    /// Voicemail counts by caller, sorted by caller.
    pub fn callers(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for voicemail in &self.voicemails {
            *counts.entry(voicemail.caller()).or_default() += 1;
        }
        counts.into_iter().collect()
    }

    /// The first and last voicemail dates, when any voicemail carries one.
    pub fn date_range(&self) -> Option<(i64, i64)> {
        self.voicemails
            .iter()
            .filter_map(|voicemail| voicemail.date_unix)
            .fold(None::<(i64, i64)>, |range, date| {
                Some(match range {
                    None => (date, date),
                    Some((first, last)) => (first.min(date), last.max(date)),
                })
            })
    }
}

/// Write already-built attachment parts after the text part of a multipart
/// EML body, closing the boundary.
fn write_ios_attachment_parts(
    out: &mut IosEmlWriter,
    boundary: &str,
    attachments: &[IosMessageAttachmentData],
) -> Result<(), MobileError> {
    for (index, attachment) in attachments.iter().enumerate() {
        out.push_str(&format!("--{boundary}\r\n"))?;
        let fallback = format!("attachment-{index}.bin");
        let filename = sanitize_ios_parameter(if attachment.name.is_empty() {
            &fallback
        } else {
            &attachment.name
        });
        let filename = if filename.is_empty() {
            fallback
        } else {
            filename
        };
        out.push_str(&format!(
            "Content-Type: {}; name=\"{filename}\"\r\n",
            sanitize_ios_mime(attachment.mime_type.as_deref())
        ))?;
        out.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{filename}\"\r\n"
        ))?;
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n")?;
        write_ios_base64(out, &base64_encode(&attachment.bytes))?;
        out.push_str("\r\n")?;
    }
    out.push_str(&format!("--{boundary}--\r\n"))
}

// ---------------------------------------------------------------------------
// Instagram export conversations (message_<N>.json)
// ---------------------------------------------------------------------------

/// Most messages [`InstagramConversation::parse`] returns.
pub const MAX_INSTAGRAM_MESSAGES: usize = 1_000_000;

/// Largest single export shard [`InstagramConversation::parse`] reads.
pub const MAX_INSTAGRAM_EXPORT_BYTES: usize = 64 * 1024 * 1024;

/// Longest message text kept; longer values are cut at a character boundary.
pub const MAX_INSTAGRAM_TEXT_BYTES: usize = MAX_IOS_MESSAGE_TEXT_BYTES;

/// Convert a stored `timestamp_ms` value to Unix seconds, when it is positive.
pub fn instagram_timestamp_date(timestamp_ms: i64) -> Option<i64> {
    (timestamp_ms > 0).then_some(timestamp_ms / 1000)
}

/// Undo the double encoding Meta's exports write for non-ASCII text.
///
/// In the export, the UTF-8 bytes of a string appear as individual Latin-1
/// characters (an emoji shows as four characters in U+00F0..U+00FF), so the
/// text only reads correctly once those characters are taken back as bytes
/// and decoded as UTF-8. The repair is strict: a string holding any
/// character above U+00FF is returned unchanged, and so is one whose bytes
/// are not valid UTF-8, which covers plain Latin-1 text such as "café"
/// written as proper Unicode.
pub fn fix_instagram_mojibake(text: &str) -> String {
    if text.chars().any(|c| (c as u32) > 0xFF) {
        return text.to_string();
    }
    let bytes: Vec<u8> = text.chars().map(|c| c as u8).collect();
    match std::str::from_utf8(&bytes) {
        Ok(decoded) => decoded.to_string(),
        Err(_) => text.to_string(),
    }
}

/// One reaction to an Instagram message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstagramReaction {
    /// Who reacted, after the mojibake repair.
    pub actor: Option<String>,
    /// The reaction text (usually an emoji), after the repair.
    pub reaction: Option<String>,
}

/// One message of an Instagram export conversation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstagramMessage {
    /// `sender_name`, after the mojibake repair.
    pub sender_name: Option<String>,
    /// `timestamp_ms` exactly as stored (milliseconds since the Unix epoch).
    pub timestamp_ms: Option<i64>,
    /// `timestamp_ms` as Unix seconds, when it carries one.
    pub date_unix: Option<i64>,
    /// `content`, after the mojibake repair; absent on media-only messages.
    pub content: Option<String>,
    /// The `type` field, e.g. `Generic`, when recorded.
    pub message_type: Option<String>,
    /// `photos[].uri` values, in export order.
    pub photos: Vec<String>,
    /// `videos[].uri` values, in export order.
    pub videos: Vec<String>,
    /// `audio_files[].uri` values, in export order.
    pub audio_files: Vec<String>,
    /// `files[].uri` values, in export order.
    pub files: Vec<String>,
    /// `gifs[].uri` values, in export order.
    pub gifs: Vec<String>,
    /// `media[].uri` values, in export order.
    pub media: Vec<String>,
    /// `sticker.uri`, when a sticker was sent.
    pub sticker: Option<String>,
    /// `share.link`, when a post, reel or profile was shared.
    pub share_link: Option<String>,
    /// `share.share_text`, when recorded beside the link.
    pub share_text: Option<String>,
    /// `call_duration` in seconds, for call messages.
    pub call_duration_seconds: Option<i64>,
    /// The `missed` flag of a call message, when recorded.
    pub missed: Option<bool>,
    /// `reactions`, in export order.
    pub reactions: Vec<InstagramReaction>,
}

impl InstagramMessage {
    /// The sender's name, or `"unknown"` when none is recorded.
    pub fn sender(&self) -> String {
        self.sender_name
            .clone()
            .unwrap_or_else(|| "unknown".to_string())
    }

    /// Every attachment reference of the message: `(kind, uri)` pairs for
    /// photos, videos, audio files, files, gifs, generic media and the
    /// sticker, in that order.
    pub fn attachment_refs(&self) -> Vec<(&'static str, &str)> {
        let mut refs = Vec::new();
        for uri in &self.photos {
            refs.push(("photo", uri.as_str()));
        }
        for uri in &self.videos {
            refs.push(("video", uri.as_str()));
        }
        for uri in &self.audio_files {
            refs.push(("audio", uri.as_str()));
        }
        for uri in &self.files {
            refs.push(("file", uri.as_str()));
        }
        for uri in &self.gifs {
            refs.push(("gif", uri.as_str()));
        }
        for uri in &self.media {
            refs.push(("media", uri.as_str()));
        }
        if let Some(sticker) = &self.sticker {
            refs.push(("sticker", sticker.as_str()));
        }
        refs
    }

    /// The message body as text: its content when it has one, otherwise a
    /// rendering of its share, call and attachment references, so a
    /// media-only message still has a body.
    pub fn body_text(&self) -> String {
        if let Some(content) = &self.content
            && !content.is_empty()
        {
            return content.clone();
        }
        let mut lines: Vec<String> = Vec::new();
        if let Some(link) = &self.share_link {
            lines.push(format!("Shared: {link}"));
        }
        if let Some(text) = &self.share_text
            && !text.is_empty()
        {
            lines.push(text.clone());
        }
        if let Some(duration) = self.call_duration_seconds {
            lines.push(format!("Call duration: {duration} seconds"));
        }
        for (kind, uri) in self.attachment_refs() {
            lines.push(format!("[{kind}] {uri}"));
        }
        lines.join("\n")
    }

    /// This message as EML between the given `from` and `to` parties (the
    /// export does not say which participant is the account owner, so the
    /// caller supplies both), with any supplied attachments embedded as
    /// MIME parts.
    ///
    /// Fails with [`MobileError::Limit`] when the result would pass
    /// [`MAX_IOS_EML_BYTES`].
    pub fn to_eml(
        &self,
        from: &str,
        to: &str,
        attachments: &[IosMessageAttachmentData],
    ) -> Result<Vec<u8>, MobileError> {
        let mut out = IosEmlWriter::new(MAX_IOS_EML_BYTES);
        out.header("From", from)?;
        out.header("To", to)?;
        if let Some(date) = self.date_unix {
            out.header("Date", &format_rfc2822(date))?;
        }
        let id_part = match self.timestamp_ms {
            Some(timestamp_ms) => timestamp_ms.to_string(),
            None => "unknown".to_string(),
        };
        out.header(
            "Message-ID",
            &format!("<instagram-{id_part}@hexcraft.local>"),
        )?;
        out.push_str("MIME-Version: 1.0\r\n")?;
        let body = self.body_text();
        if attachments.is_empty() {
            write_ios_text_part(&mut out, &body)?;
            return Ok(out.finish());
        }
        let boundary = format!("=hexcraft-instagram-{id_part}");
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
        ))?;
        write_ios_text_part(&mut out, &body)?;
        write_ios_attachment_parts(&mut out, &boundary, attachments)?;
        Ok(out.finish())
    }
}

/// One conversation of an Instagram export: a single `message_<N>.json`
/// shard as read, or several shards merged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstagramConversation {
    /// The conversation `title`, after the mojibake repair.
    pub title: Option<String>,
    /// The `thread_path` (its folder inside the export), after the repair.
    pub thread_path: Option<String>,
    /// `participants[].name` values, after the repair, in export order.
    pub participants: Vec<String>,
    /// The messages, oldest first (the export lists them newest first).
    pub messages: Vec<InstagramMessage>,
}

impl InstagramConversation {
    /// Parse one export shard, reading at most [`MAX_INSTAGRAM_MESSAGES`]
    /// messages (in export order, newest first).
    ///
    /// Fails with [`MobileError::Limit`] over [`MAX_INSTAGRAM_EXPORT_BYTES`]
    /// and with [`MobileError::Missing`] when the document has no
    /// `messages` array.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        Self::parse_with_limit(bytes, MAX_INSTAGRAM_MESSAGES)
    }

    /// [`Self::parse`] reading at most `limit` messages.
    pub fn parse_with_limit(bytes: &[u8], limit: usize) -> Result<Self, MobileError> {
        let limit = limit.min(MAX_INSTAGRAM_MESSAGES);
        if bytes.len() > MAX_INSTAGRAM_EXPORT_BYTES {
            return Err(MobileError::Limit("instagram export size"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| MobileError::BadHeader("instagram export"))?;
        let root =
            parse_instagram_json(text).map_err(|_| MobileError::BadHeader("instagram export"))?;
        let Some(message_values) = root.get("messages").and_then(InstagramJson::as_array) else {
            return Err(MobileError::Missing("instagram messages array"));
        };
        let mut participants = Vec::new();
        if let Some(values) = root.get("participants").and_then(InstagramJson::as_array) {
            for value in values {
                let name = match value {
                    InstagramJson::Object(_) => value.get("name").and_then(instagram_text),
                    InstagramJson::String(_) => value.as_str().map(instagram_text_str),
                    _ => None,
                };
                if let Some(name) = name
                    && !name.is_empty()
                {
                    participants.push(name);
                }
            }
        }
        let mut messages = Vec::new();
        for value in message_values {
            if messages.len() >= limit {
                break;
            }
            if let Some(message) = instagram_message(value) {
                messages.push(message);
            }
        }
        messages.sort_by(|left, right| left.timestamp_ms.cmp(&right.timestamp_ms));
        Ok(InstagramConversation {
            title: root.get("title").and_then(instagram_text),
            thread_path: root.get("thread_path").and_then(instagram_text),
            participants,
            messages,
        })
    }

    /// Merge the shards of one conversation (`message_1.json`,
    /// `message_2.json`, … in any order) into a single conversation.
    ///
    /// Participants are unioned in first-seen order, the title and thread
    /// path come from the first shard that records them, and the messages
    /// are sorted oldest first. At most `limit` messages are kept, taken
    /// shard by shard in the order given.
    pub fn parse_shards(shards: &[&[u8]]) -> Result<Self, MobileError> {
        Self::parse_shards_with_limit(shards, MAX_INSTAGRAM_MESSAGES)
    }

    /// [`Self::parse_shards`] keeping at most `limit` messages.
    pub fn parse_shards_with_limit(shards: &[&[u8]], limit: usize) -> Result<Self, MobileError> {
        let limit = limit.min(MAX_INSTAGRAM_MESSAGES);
        if shards.is_empty() {
            return Err(MobileError::Missing("instagram messages array"));
        }
        let mut merged = InstagramConversation::default();
        for shard in shards {
            let remaining = limit.saturating_sub(merged.messages.len());
            let conversation = Self::parse_with_limit(shard, remaining)?;
            if merged.title.is_none() {
                merged.title = conversation.title;
            }
            if merged.thread_path.is_none() {
                merged.thread_path = conversation.thread_path;
            }
            for participant in conversation.participants {
                if !merged.participants.contains(&participant) {
                    merged.participants.push(participant);
                }
            }
            merged.messages.extend(conversation.messages);
        }
        merged
            .messages
            .sort_by(|left, right| left.timestamp_ms.cmp(&right.timestamp_ms));
        Ok(merged)
    }

    /// How many messages there are.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Whether there are no messages.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Message counts by sender, sorted by sender name.
    pub fn senders(&self) -> Vec<(String, usize)> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for message in &self.messages {
            *counts.entry(message.sender()).or_default() += 1;
        }
        counts.into_iter().collect()
    }

    /// The first and last message dates, when any message carries one.
    pub fn date_range(&self) -> Option<(i64, i64)> {
        self.messages
            .iter()
            .filter_map(|message| message.date_unix)
            .fold(None::<(i64, i64)>, |range, date| {
                Some(match range {
                    None => (date, date),
                    Some((first, last)) => (first.min(date), last.max(date)),
                })
            })
    }
}

fn instagram_message(value: &InstagramJson) -> Option<InstagramMessage> {
    if !matches!(value, InstagramJson::Object(_)) {
        return None;
    }
    let timestamp_ms = value.get("timestamp_ms").and_then(InstagramJson::as_i64);
    let share = value.get("share");
    Some(InstagramMessage {
        sender_name: value.get("sender_name").and_then(instagram_text),
        timestamp_ms,
        date_unix: timestamp_ms.and_then(instagram_timestamp_date),
        content: value.get("content").and_then(instagram_text),
        message_type: value
            .get("type")
            .and_then(InstagramJson::as_str)
            .map(str::to_string),
        photos: instagram_uri_list(value.get("photos")),
        videos: instagram_uri_list(value.get("videos")),
        audio_files: instagram_uri_list(value.get("audio_files")),
        files: instagram_uri_list(value.get("files")),
        gifs: instagram_uri_list(value.get("gifs")),
        media: instagram_uri_list(value.get("media")),
        sticker: value
            .get("sticker")
            .and_then(|sticker| sticker.get("uri"))
            .and_then(instagram_text),
        share_link: share
            .and_then(|share| share.get("link"))
            .and_then(instagram_text),
        share_text: share
            .and_then(|share| share.get("share_text"))
            .and_then(instagram_text),
        call_duration_seconds: value.get("call_duration").and_then(InstagramJson::as_i64),
        missed: value.get("missed").and_then(InstagramJson::as_bool),
        reactions: value
            .get("reactions")
            .and_then(InstagramJson::as_array)
            .map(|reactions| {
                reactions
                    .iter()
                    .filter_map(|reaction| {
                        if !matches!(reaction, InstagramJson::Object(_)) {
                            return None;
                        }
                        Some(InstagramReaction {
                            actor: reaction.get("actor").and_then(instagram_text),
                            reaction: reaction.get("reaction").and_then(instagram_text),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// The text of a JSON string value, mojibake-repaired and truncated;
/// empty strings keep their place as `Some("")` here, callers decide.
fn instagram_text(value: &InstagramJson) -> Option<String> {
    value.as_str().map(instagram_text_str)
}

fn instagram_text_str(text: &str) -> String {
    let mut text = fix_instagram_mojibake(text);
    truncate_ios_text(&mut text, MAX_INSTAGRAM_TEXT_BYTES);
    text
}

/// The `uri` of every entry of a media array, which the export writes as
/// objects; a bare string entry is taken as the uri itself. Empty values
/// are skipped.
fn instagram_uri_list(value: Option<&InstagramJson>) -> Vec<String> {
    let Some(values) = value.and_then(InstagramJson::as_array) else {
        return Vec::new();
    };
    let mut uris = Vec::new();
    for entry in values {
        let uri = match entry {
            InstagramJson::Object(_) => entry.get("uri").and_then(instagram_text),
            InstagramJson::String(_) => entry.as_str().map(instagram_text_str),
            _ => None,
        };
        if let Some(uri) = uri
            && !uri.is_empty()
        {
            uris.push(uri);
        }
    }
    uris
}

/// One JSON value of an Instagram export shard, in the small subset the
/// reader needs. Numbers without a fraction or exponent stay integers so
/// `timestamp_ms` keeps full precision.
#[derive(Clone, Debug, PartialEq)]
enum InstagramJson {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<InstagramJson>),
    Object(Vec<(String, InstagramJson)>),
}

impl InstagramJson {
    /// The member of an object, or `None` for any other value.
    fn get(&self, name: &str) -> Option<&InstagramJson> {
        match self {
            InstagramJson::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            InstagramJson::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            InstagramJson::Int(value) => Some(*value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            InstagramJson::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[InstagramJson]> {
        match self {
            InstagramJson::Array(values) => Some(values),
            _ => None,
        }
    }
}

/// Deepest JSON nesting the export parser accepts.
const MAX_INSTAGRAM_JSON_DEPTH: usize = 64;
/// Most JSON values the export parser accepts in one shard.
const MAX_INSTAGRAM_JSON_VALUES: usize = 4_000_000;
/// Longest single JSON string the export parser accepts.
const MAX_INSTAGRAM_JSON_STRING_BYTES: usize = 8 * 1024 * 1024;

/// Parse one JSON value from an export shard, rejecting trailing data.
fn parse_instagram_json(text: &str) -> Result<InstagramJson, ()> {
    let mut parser = InstagramJsonParser {
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
        values: 0,
    };
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(());
    }
    Ok(value)
}

struct InstagramJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    values: usize,
}

impl<'a> InstagramJsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), ()> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(())
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn enter(&mut self) -> Result<(), ()> {
        if self.depth >= MAX_INSTAGRAM_JSON_DEPTH {
            return Err(());
        }
        self.depth += 1;
        Ok(())
    }

    fn value(&mut self) -> Result<InstagramJson, ()> {
        self.skip_whitespace();
        self.values = self.values.saturating_add(1);
        if self.values > MAX_INSTAGRAM_JSON_VALUES {
            return Err(());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(InstagramJson::String(self.string()?)),
            Some(b't') => self.literal("true", InstagramJson::Bool(true)),
            Some(b'f') => self.literal("false", InstagramJson::Bool(false)),
            Some(b'n') => self.literal("null", InstagramJson::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(()),
        }
    }

    fn literal(&mut self, word: &str, value: InstagramJson) -> Result<InstagramJson, ()> {
        if self
            .bytes
            .get(self.pos..self.pos.saturating_add(word.len()))
            .is_some_and(|rest| rest == word.as_bytes())
        {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(())
        }
    }

    fn object(&mut self) -> Result<InstagramJson, ()> {
        self.enter()?;
        self.expect(b'{')?;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(InstagramJson::Object(fields));
        }
        loop {
            self.skip_whitespace();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.value()?;
            fields.push((key, value));
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(InstagramJson::Object(fields));
                }
                _ => return Err(()),
            }
        }
    }

    fn array(&mut self) -> Result<InstagramJson, ()> {
        self.enter()?;
        self.expect(b'[')?;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(InstagramJson::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(InstagramJson::Array(values));
                }
                _ => return Err(()),
            }
        }
    }

    fn string(&mut self) -> Result<String, ()> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek().ok_or(())?;
            self.pos += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self.peek().ok_or(())?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let code = self.hex4()?;
                            let ch = if (0xD800..0xDC00).contains(&code) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(());
                                }
                                let combined = 0x10000
                                    + ((u32::from(code - 0xD800)) << 10)
                                    + u32::from(second - 0xDC00);
                                char::from_u32(combined).ok_or(())?
                            } else if (0xDC00..0xE000).contains(&code) {
                                return Err(());
                            } else {
                                char::from_u32(u32::from(code)).ok_or(())?
                            };
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
                        }
                        _ => return Err(()),
                    }
                }
                0..=0x1F => return Err(()),
                _ => out.push(byte),
            }
            if out.len() > MAX_INSTAGRAM_JSON_STRING_BYTES {
                return Err(());
            }
        }
        String::from_utf8(out).map_err(|_| ())
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        let end = self.pos.checked_add(4).ok_or(())?;
        let digits = self.bytes.get(self.pos..end).ok_or(())?;
        let text = std::str::from_utf8(digits).map_err(|_| ())?;
        let value = u16::from_str_radix(text, 16).map_err(|_| ())?;
        self.pos = end;
        Ok(value)
    }

    fn number(&mut self) -> Result<InstagramJson, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == int_start {
            return Err(());
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(());
            }
        }
        let token =
            std::str::from_utf8(self.bytes.get(start..self.pos).ok_or(())?).map_err(|_| ())?;
        if !is_float && let Ok(value) = token.parse::<i64>() {
            return Ok(InstagramJson::Int(value));
        }
        let value: f64 = token.parse().map_err(|_| ())?;
        if value.is_finite() {
            Ok(InstagramJson::Float(value))
        } else {
            Err(())
        }
    }
}

// ---------------------------------------------------------------------------
// Instagram export profiles (personal_information.json, profile_photos.json)
// ---------------------------------------------------------------------------

/// Most profile photos [`InstagramProfile::parse`] returns.
pub const MAX_INSTAGRAM_PROFILE_PHOTOS: usize = MAX_INSTAGRAM_MESSAGES;

/// One profile photo reference of an Instagram export.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstagramProfilePhoto {
    /// The `uri` of the photo inside the export.
    pub uri: String,
    /// `creation_timestamp` exactly as stored (Unix seconds), when recorded.
    pub creation_timestamp: Option<i64>,
}

/// The standalone profile of an Instagram "Download Your Information"
/// export: the account's `personal_information.json` (or the older
/// `profile_information/profile.json`) and, when the same shard carries
/// them, its profile-photo history (`ig_profile_picture` entries, as in
/// `profile_photos.json`).
///
/// Only the public-facing fields are kept — username, name, bio, links and
/// profile photos — and only when the export records them; the contact,
/// gender and birth-date entries of `string_map_data` are not read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstagramProfile {
    /// `Username`, after the mojibake repair.
    pub username: Option<String>,
    /// `Name` (or `Full Name`), after the mojibake repair.
    pub name: Option<String>,
    /// `Bio`, after the mojibake repair.
    pub bio: Option<String>,
    /// `Website` and any flat `links` entries, in export order without
    /// duplicates.
    pub links: Vec<String>,
    /// The current profile photo (`media_map_data["Profile Photo"]`,
    /// spelled `Profile photo` in newer exports).
    pub profile_photo: Option<InstagramProfilePhoto>,
    /// The profile-photo history, in export order.
    pub profile_photos: Vec<InstagramProfilePhoto>,
}

impl InstagramProfile {
    /// Parse one standalone profile shard.
    ///
    /// Recognised envelopes, all of which Meta has shipped: a
    /// `profile_user` array whose entries carry `string_map_data` text
    /// entries (`Username`, `Name`, `Bio`, `Website`, each a
    /// `{value, href, timestamp}` object) and a `media_map_data`
    /// `Profile Photo` entry; the same fields as `label_values`
    /// `{label, value}` entries; a `profile_information` object (or array
    /// of them) or a bare object with flat
    /// `username`/`bio`/`links`/`profile_photo` fields; and root-level
    /// `ig_profile_picture`/`profile_photos` media arrays for the photo
    /// history. A `personal_information`/`personal_info` wrapper around
    /// `profile_user` is unwrapped once.
    ///
    /// Fails with [`MobileError::Limit`] over [`MAX_INSTAGRAM_EXPORT_BYTES`]
    /// and with [`MobileError::BadHeader`] when the bytes are not one JSON
    /// document, and with [`MobileError::Missing`] when no recognised
    /// profile field is present.
    pub fn parse(bytes: &[u8]) -> Result<Self, MobileError> {
        let root = parse_instagram_export(bytes)?;
        let mut profile = InstagramProfile::default();
        let unwrapped = instagram_profile_unwrapped(&root);
        // label_values may sit beside the wrapper rather than inside it.
        instagram_profile_label_values(&mut profile, unwrapped.get("label_values"));
        instagram_profile_label_values(&mut profile, root.get("label_values"));
        for user in instagram_profile_users(unwrapped) {
            instagram_profile_from_user(&mut profile, user);
        }
        // The profile_information envelope names its user object(s) itself;
        // anything else at the root is tried as a flat profile object.
        if let Some(information) = instagram_profile_get(unwrapped, "profile_information") {
            for user in instagram_profile_objects(information) {
                instagram_profile_from_user(&mut profile, user);
            }
        } else if matches!(unwrapped, InstagramJson::Object(_))
            && unwrapped.get("profile_user").is_none()
        {
            instagram_profile_from_user(&mut profile, unwrapped);
        }
        for key in [
            "ig_profile_picture",
            "profile_photos",
            "changed_profile_photos",
        ] {
            if let Some(photos) = instagram_profile_get(unwrapped, key) {
                instagram_profile_collect_photos(photos, None, &mut profile.profile_photos);
            }
            if let Some(photos) = instagram_profile_get(&root, key) {
                instagram_profile_collect_photos(photos, None, &mut profile.profile_photos);
            }
        }
        if profile.is_empty() {
            return Err(MobileError::Missing("instagram profile"));
        }
        Ok(profile)
    }

    /// Parse a `profile_photos.json` media shard (the changed-profile-photos
    /// history) whose entries wrap their media in a `media` array, or carry
    /// a `uri` directly. Unlike [`Self::parse`] this accepts a bare
    /// top-level array, which by content alone is indistinguishable from a
    /// posts shard; the caller asserts the file kind by name.
    ///
    /// Fails like [`Self::parse`], and with [`MobileError::Missing`]
    /// (`"instagram profile photos"`) when no photo reference is present.
    pub fn parse_profile_photos(bytes: &[u8]) -> Result<Self, MobileError> {
        let root = parse_instagram_export(bytes)?;
        let mut profile = InstagramProfile::default();
        match &root {
            InstagramJson::Array(_) => {
                instagram_profile_collect_photos(&root, None, &mut profile.profile_photos)
            }
            InstagramJson::Object(_) => {
                for key in [
                    "ig_profile_picture",
                    "profile_photos",
                    "changed_profile_photos",
                    "media",
                ] {
                    if let Some(photos) = instagram_profile_get(&root, key) {
                        instagram_profile_collect_photos(photos, None, &mut profile.profile_photos);
                    }
                }
            }
            _ => {}
        }
        if profile.profile_photos.is_empty() {
            return Err(MobileError::Missing("instagram profile photos"));
        }
        Ok(profile)
    }

    /// Whether no profile field was recorded.
    pub fn is_empty(&self) -> bool {
        self.username.is_none()
            && self.name.is_none()
            && self.bio.is_none()
            && self.links.is_empty()
            && self.profile_photo.is_none()
            && self.profile_photos.is_empty()
    }
}

/// The size, encoding and JSON checks every Instagram export reader shares.
fn parse_instagram_export(bytes: &[u8]) -> Result<InstagramJson, MobileError> {
    if bytes.len() > MAX_INSTAGRAM_EXPORT_BYTES {
        return Err(MobileError::Limit("instagram export size"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| MobileError::BadHeader("instagram export"))?;
    parse_instagram_json(text).map_err(|_| MobileError::BadHeader("instagram export"))
}

/// The member of an object named case-insensitively; profile keys have been
/// shipped in both `Profile Photo` and `Profile photo` spellings.
fn instagram_profile_get<'a>(value: &'a InstagramJson, name: &str) -> Option<&'a InstagramJson> {
    match value {
        InstagramJson::Object(fields) => fields
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, entry)| entry),
        _ => None,
    }
}

/// The object inside a `personal_information`/`personal_info` wrapper, or
/// the root itself when there is none.
fn instagram_profile_unwrapped<'a>(root: &'a InstagramJson) -> &'a InstagramJson {
    for key in ["personal_information", "personal_info"] {
        if let Some(inner) = instagram_profile_get(root, key)
            && matches!(inner, InstagramJson::Object(_))
            && (inner.get("profile_user").is_some() || inner.get("label_values").is_some())
        {
            return inner;
        }
    }
    root
}

/// The user objects of a `profile_user` array, or of a bare top-level array.
fn instagram_profile_users(root: &InstagramJson) -> Vec<&InstagramJson> {
    let entries = match root {
        InstagramJson::Array(values) => values,
        _ => match root.get("profile_user").and_then(InstagramJson::as_array) {
            Some(values) => values,
            None => return Vec::new(),
        },
    };
    entries
        .iter()
        .filter(|entry| matches!(entry, InstagramJson::Object(_)))
        .collect()
}

/// One object, or the object entries of an array.
fn instagram_profile_objects(value: &InstagramJson) -> Vec<&InstagramJson> {
    match value {
        InstagramJson::Object(_) => vec![value],
        InstagramJson::Array(values) => values
            .iter()
            .filter(|entry| matches!(entry, InstagramJson::Object(_)))
            .collect(),
        _ => Vec::new(),
    }
}

/// Merge one user object into the profile, keeping the first value recorded
/// for each field.
fn instagram_profile_from_user(profile: &mut InstagramProfile, user: &InstagramJson) {
    if let Some(InstagramJson::Object(fields)) = user.get("string_map_data") {
        for (label, entry) in fields {
            let text = instagram_profile_entry_text(entry);
            let label = label.trim().to_ascii_lowercase();
            match label.as_str() {
                "username" if profile.username.is_none() => profile.username = text,
                "name" | "full name" if profile.name.is_none() => profile.name = text,
                "bio" | "biography" if profile.bio.is_none() => profile.bio = text,
                "website" | "url" | "link" | "links" => instagram_profile_push_link(profile, text),
                _ => {}
            }
        }
    }
    if let Some(InstagramJson::Object(fields)) = user.get("media_map_data") {
        for (label, entry) in fields {
            if label.eq_ignore_ascii_case("profile photo") && profile.profile_photo.is_none() {
                profile.profile_photo = instagram_profile_photo(entry);
            }
        }
    }
    instagram_profile_label_values(profile, user.get("label_values"));
    if profile.username.is_none() {
        profile.username = instagram_profile_flat_text(user, &["username"]);
    }
    if profile.name.is_none() {
        profile.name = instagram_profile_flat_text(user, &["name", "full name", "full_name"]);
    }
    if profile.bio.is_none() {
        profile.bio = instagram_profile_flat_text(user, &["bio", "biography"]);
    }
    for key in ["website", "websites", "link", "links", "url"] {
        if let Some(value) = instagram_profile_get(user, key) {
            instagram_profile_collect_links(profile, value);
        }
    }
    if profile.profile_photo.is_none() {
        for key in ["profile_photo", "profile picture", "avatar"] {
            if let Some(value) = instagram_profile_get(user, key)
                && let Some(photo) = instagram_profile_photo(value)
            {
                profile.profile_photo = Some(photo);
                break;
            }
        }
    }
    for key in [
        "profile_photos",
        "changed_profile_photos",
        "changed profile photos",
    ] {
        if let Some(value) = instagram_profile_get(user, key) {
            instagram_profile_collect_photos(value, None, &mut profile.profile_photos);
        }
    }
}

/// Merge a `label_values` array of `{label, value}` entries into the profile.
fn instagram_profile_label_values(profile: &mut InstagramProfile, value: Option<&InstagramJson>) {
    let Some(InstagramJson::Array(entries)) = value else {
        return;
    };
    for entry in entries {
        let Some(label) = entry.get("label").and_then(InstagramJson::as_str) else {
            continue;
        };
        let Some(text) = entry.get("value").and_then(instagram_profile_entry_text) else {
            continue;
        };
        let label = label.trim().to_ascii_lowercase();
        match label.as_str() {
            "username" if profile.username.is_none() => profile.username = Some(text),
            "name" | "full name" if profile.name.is_none() => profile.name = Some(text),
            "bio" | "biography" if profile.bio.is_none() => profile.bio = Some(text),
            "website" | "url" | "link" | "links" => {
                instagram_profile_push_link(profile, Some(text))
            }
            _ => {}
        }
    }
}

/// The text of one profile entry: a bare string, or the `value` (then
/// `href`, then `uri`) of a `{value, href, timestamp}` object, repaired and
/// truncated like every other export string. Empty text reads as absent.
fn instagram_profile_entry_text(value: &InstagramJson) -> Option<String> {
    let text = match value {
        InstagramJson::String(_) => value.as_str().map(instagram_text_str),
        InstagramJson::Object(_) => value
            .get("value")
            .and_then(instagram_text)
            .or_else(|| value.get("href").and_then(instagram_text))
            .or_else(|| value.get("uri").and_then(instagram_text)),
        _ => None,
    };
    text.filter(|text| !text.trim().is_empty())
}

/// The first recorded flat field of a user object, by any of its spellings.
fn instagram_profile_flat_text(user: &InstagramJson, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| instagram_profile_get(user, name).and_then(instagram_profile_entry_text))
}

fn instagram_profile_push_link(profile: &mut InstagramProfile, text: Option<String>) {
    if let Some(link) = text
        && !link.trim().is_empty()
        && !profile.links.contains(&link)
    {
        profile.links.push(link);
    }
}

/// Every link of a flat `links` value: a string, an array of strings or
/// `{uri}`-style objects, or one such object.
fn instagram_profile_collect_links(profile: &mut InstagramProfile, value: &InstagramJson) {
    match value {
        InstagramJson::Array(values) => {
            for entry in values {
                instagram_profile_push_link(profile, instagram_profile_entry_text(entry));
            }
        }
        InstagramJson::String(_) | InstagramJson::Object(_) => {
            instagram_profile_push_link(profile, instagram_profile_entry_text(value));
        }
        _ => {}
    }
}

/// The `creation_timestamp` (or plain `timestamp`) of a media object.
fn instagram_profile_timestamp(value: &InstagramJson) -> Option<i64> {
    value
        .get("creation_timestamp")
        .and_then(InstagramJson::as_i64)
        .or_else(|| value.get("timestamp").and_then(InstagramJson::as_i64))
}

/// One profile photo reference: a `{uri, creation_timestamp}` object, a bare
/// uri string, or the first reference of an array of either.
fn instagram_profile_photo(value: &InstagramJson) -> Option<InstagramProfilePhoto> {
    match value {
        InstagramJson::String(_) => {
            instagram_profile_entry_text(value).map(|uri| InstagramProfilePhoto {
                uri,
                creation_timestamp: None,
            })
        }
        InstagramJson::Object(_) => {
            let uri = value.get("uri").and_then(instagram_profile_entry_text)?;
            Some(InstagramProfilePhoto {
                uri,
                creation_timestamp: instagram_profile_timestamp(value),
            })
        }
        InstagramJson::Array(values) => values.iter().find_map(instagram_profile_photo),
        _ => None,
    }
}

fn instagram_profile_push_photo(
    out: &mut Vec<InstagramProfilePhoto>,
    photo: InstagramProfilePhoto,
) {
    if !photo.uri.trim().is_empty() && !out.contains(&photo) {
        out.push(photo);
    }
}

/// Every photo reference of a media value, in export order: direct
/// `{uri, ...}` entries and entries wrapping theirs in a `media` array,
/// whose own timestamp stands in for a missing one on its media.
fn instagram_profile_collect_photos(
    value: &InstagramJson,
    inherited: Option<i64>,
    out: &mut Vec<InstagramProfilePhoto>,
) {
    match value {
        InstagramJson::Array(values) => {
            for entry in values {
                if out.len() >= MAX_INSTAGRAM_PROFILE_PHOTOS {
                    return;
                }
                instagram_profile_collect_photos(entry, inherited, out);
            }
        }
        InstagramJson::String(_) => {
            if let Some(uri) = instagram_profile_entry_text(value) {
                instagram_profile_push_photo(
                    out,
                    InstagramProfilePhoto {
                        uri,
                        creation_timestamp: inherited,
                    },
                );
            }
        }
        InstagramJson::Object(_) => {
            if let Some(media) = value.get("media") {
                let own = instagram_profile_timestamp(value).or(inherited);
                instagram_profile_collect_photos(media, own, out);
            } else if let Some(mut photo) = instagram_profile_photo(value) {
                if photo.creation_timestamp.is_none() {
                    photo.creation_timestamp = inherited;
                }
                instagram_profile_push_photo(out, photo);
            }
        }
        _ => {}
    }
}

fn find_ios_table<'a>(tables: &'a [Table], name: &str) -> Option<&'a Table> {
    tables
        .iter()
        .find(|table| table.kind == TableKind::Table && table.name.eq_ignore_ascii_case(name))
}

fn ios_table_layout(table: &Table) -> Vec<String> {
    table.sql.as_deref().map(table_columns).unwrap_or_default()
}

fn ios_column_value<'a>(
    values: &'a [SqliteValue],
    layout: &[String],
    names: &[&str],
) -> Option<&'a SqliteValue> {
    let index = names
        .iter()
        .find_map(|name| layout.iter().position(|column| column == name))?;
    values.get(index)
}

fn ios_column_text(values: &[SqliteValue], layout: &[String], names: &[&str]) -> Option<String> {
    match ios_column_value(values, layout, names) {
        Some(SqliteValue::Text(text)) if !text.is_empty() => Some(text.clone()),
        Some(SqliteValue::Integer(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn ios_column_integer(values: &[SqliteValue], layout: &[String], names: &[&str]) -> Option<i64> {
    match ios_column_value(values, layout, names) {
        Some(SqliteValue::Integer(number)) => Some(*number),
        Some(SqliteValue::Real(number)) if number.is_finite() => Some(*number as i64),
        Some(SqliteValue::Text(text)) => text.trim().parse().ok(),
        _ => None,
    }
}

fn ios_column_blob<'a>(
    values: &'a [SqliteValue],
    layout: &[String],
    names: &[&str],
) -> Option<&'a [u8]> {
    match ios_column_value(values, layout, names) {
        Some(SqliteValue::Blob(blob)) => Some(blob),
        _ => None,
    }
}

/// Cut `text` to at most `max` bytes, on a character boundary.
fn truncate_ios_text(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
}

/// The plain-text `NSString` an `attributedBody` typedstream carries, when
/// it is stored as UTF-8 behind a `+` marker with a typedstream length.
/// Other encodings yield `None`; the caller reports the blob's presence
/// through [`IosMessage::has_attributed_body`].
fn attributed_body_text(blob: &[u8]) -> Option<String> {
    const MARKER: &[u8] = b"NSString";
    let mut search_from = 0usize;
    while search_from + MARKER.len() <= blob.len() {
        let found = blob[search_from..]
            .windows(MARKER.len())
            .position(|window| window == MARKER)?;
        let after = search_from + found + MARKER.len();
        let window_end = (after + 64).min(blob.len());
        if let Some(plus) = blob[after..window_end]
            .iter()
            .position(|&byte| byte == b'+')
        {
            let length_at = after + plus + 1;
            if let Some((length, used)) = typedstream_length(blob, length_at)
                && (1..=MAX_IOS_MESSAGE_TEXT_BYTES).contains(&length)
                && let Some(raw) = blob.get(length_at + used..length_at + used + length)
                && let Ok(text) = std::str::from_utf8(raw)
                && text
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
            {
                return Some(text.to_string());
            }
        }
        search_from = after;
    }
    None
}

/// A typedstream length at `at`: one byte below 0x80, a little-endian u16
/// after 0x81, or a little-endian u32 after 0x82.
fn typedstream_length(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    match *bytes.get(at)? {
        first @ 0..=0x7f => Some((usize::from(first), 1)),
        0x81 => {
            let pair = bytes.get(at + 1..at + 3)?;
            Some((usize::from(u16::from_le_bytes([pair[0], pair[1]])), 3))
        }
        0x82 => {
            let quad = bytes.get(at + 1..at + 5)?;
            Some((
                u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]) as usize,
                5,
            ))
        }
        _ => None,
    }
}

/// A capped byte sink for one EML message; growing past the cap is an error,
/// never a silent truncation.
struct IosEmlWriter {
    out: Vec<u8>,
    limit: usize,
}

impl IosEmlWriter {
    fn new(limit: usize) -> Self {
        Self {
            out: Vec::new(),
            limit,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), MobileError> {
        if bytes.len() > self.limit.saturating_sub(self.out.len()) {
            return Err(MobileError::Limit("ios message eml"));
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn push_str(&mut self, text: &str) -> Result<(), MobileError> {
        self.push(text.as_bytes())
    }

    fn header(&mut self, name: &str, value: &str) -> Result<(), MobileError> {
        let value = sanitize_ios_header(value);
        if value.is_empty() {
            return Ok(());
        }
        self.push_str(name)?;
        self.push_str(": ")?;
        self.push_str(&value)?;
        self.push_str("\r\n")
    }

    fn finish(self) -> Vec<u8> {
        self.out
    }
}

fn write_ios_text_part(out: &mut IosEmlWriter, text: &str) -> Result<(), MobileError> {
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n")?;
    out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n")?;
    out.push_str(text)?;
    if !text.is_empty() {
        out.push_str("\r\n")?;
    }
    Ok(())
}

/// Write base64 in 76-character lines.
fn write_ios_base64(out: &mut IosEmlWriter, encoded: &str) -> Result<(), MobileError> {
    for line in encoded.as_bytes().chunks(76) {
        out.push(line)?;
        out.push_str("\r\n")?;
    }
    Ok(())
}

/// Strip line breaks and other control characters from a header value.
fn sanitize_ios_header(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Strip the characters that would end or escape a quoted MIME parameter.
fn sanitize_ios_parameter(value: &str) -> String {
    value
        .chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\r' | '\n'))
        .take(255)
        .collect()
}

fn sanitize_ios_mime(value: Option<&str>) -> String {
    let value = value.unwrap_or_default().trim();
    if value.is_empty() || !value.is_ascii() || value.contains(['\r', '\n', ';', ' ']) {
        "application/octet-stream".to_string()
    } else {
        value.to_ascii_lowercase()
    }
}

// ---------------------------------------------------------------------------
// Extraction containers (generic ZIP layer)
// ---------------------------------------------------------------------------
//
// No MSAB XRY or Magnet Axiom sample bytes exist in this tree
// (`tests/data/mobile/` holds only a synthetic `voicemail.db`), so no
// vendor-native sub-format is claimed or parsed here. What is verifiable
// from the tree is the generic shape such dumps often take on disk: a ZIP
// archive holding loose files (SQLite databases, media, exports). This
// section is that layer only — [`ExtractionContainer`] opens a ZIP through
// [`crate::zip::ZipArchive`], lists its entries, extracts entry bytes under
// the caps below, and dispatches recognisable entries to the readers this
// module already has ([`IosMessages`], [`IosVoicemails`] and
// [`InstagramConversation`]); media and other files ride along as
// [`MobileFile`]s for [`MobileReport`] and the gallery/media code.
//
// Precisely what remains unsupported without samples:
// - any non-ZIP XRY container variant, and the native Magnet Axiom case
//   format (`.axdata` and kin): [`ExtractionContainer::parse`] fails in
//   [`crate::zip`] before any vendor interpretation is attempted;
// - a vendor index/metadata file inside an otherwise ZIP dump (its name
//   and schema are unknown without a sample): listed as
//   [`ExtractionEntryKind::Other`], never interpreted;
// - encrypted entries — ZIP traditional/AES/strong encryption, including
//   password-protected dumps: [`ExtractionError::EncryptedEntry`]; no
//   password is taken and no key derivation is attempted;
// - spanned/multi-disk ZIP sets past the single archive given, and
//   compression methods [`crate::zip`] has no decoder for:
//   [`ExtractionError::UnsupportedEntry`];
// - nested containers (a ZIP inside the ZIP): listed by name only, not
//   recursed into;
// - SQLite databases whose schema is not `sms.db` or `voicemail.db` —
//   Android chat stores (WhatsApp/Signal/Telegram), the Android Instagram
//   app database and Axiom's own case databases among them: listed as
//   [`ExtractionEntryKind::SqliteDatabase`] with their bytes extractable,
//   but no parser is dispatched to them;
// - entries past [`MAX_EXTRACTION_ENTRY_BYTES`], containers past
//   [`MAX_EXTRACTION_TOTAL_BYTES`] declared bytes or
//   [`MAX_EXTRACTION_ENTRIES`] entries: [`ExtractionError::Limit`],
//   decided from the central directory before anything is decompressed.
// Dispatch by content (a renamed `sms.db`) works once the entry is read;
// dispatch by a vendor-specific internal layout does not exist here.

use crate::zip::{ZipArchive, ZipEntry, ZipError};

/// Most entries one extraction container may hold; the ZIP parser's own cap.
pub const MAX_EXTRACTION_ENTRIES: usize = MAX_FILES;

/// Largest single entry [`ExtractionContainer::extract`] reads into memory,
/// the mobile module's one-file cap and the ZIP reader's default ceiling.
pub const MAX_EXTRACTION_ENTRY_BYTES: usize = MAX_FILE_BYTES;

/// Most declared (uncompressed) bytes one extraction container may hold,
/// checked from the central directory at open so a declared-size bomb is
/// refused before any entry is decompressed.
pub const MAX_EXTRACTION_TOTAL_BYTES: u64 = MAX_TOTAL_BYTES;

/// Why an extraction container could not be opened, listed or dispatched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtractionError {
    /// The ZIP layer could not parse the archive or read the entry.
    Zip(ZipError),
    /// A dispatched entry failed its mobile reader (`sms.db` and kin).
    Mobile(MobileError),
    /// The entry is encrypted (traditional, AES or strong ZIP encryption)
    /// and this layer takes no password; the name is the entry's.
    EncryptedEntry(String),
    /// The entry cannot be read as bytes here: it is a directory or a
    /// symbolic link, its compression method has no decoder, or it starts
    /// on another disk of a spanned set; the name is the entry's.
    UnsupportedEntry(String),
    /// More entries or declared bytes than the container caps allow.
    Limit(&'static str),
    /// No entry carries the name asked for.
    Missing(&'static str),
}

impl fmt::Display for ExtractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExtractionError::Zip(error) => write!(f, "invalid extraction container: {error}"),
            ExtractionError::Mobile(error) => write!(f, "invalid contained database: {error}"),
            ExtractionError::EncryptedEntry(name) => {
                write!(f, "the entry {name} is encrypted and cannot be read")
            }
            ExtractionError::UnsupportedEntry(name) => {
                write!(f, "the entry {name} is not readable as a file")
            }
            ExtractionError::Limit(what) => {
                write!(f, "the extraction container exceeds the limit on {what}")
            }
            ExtractionError::Missing(what) => {
                write!(f, "the extraction container has no {what}")
            }
        }
    }
}

impl std::error::Error for ExtractionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ExtractionError::Zip(error) => Some(error),
            ExtractionError::Mobile(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ZipError> for ExtractionError {
    fn from(error: ZipError) -> Self {
        ExtractionError::Zip(error)
    }
}

impl From<MobileError> for ExtractionError {
    fn from(error: MobileError) -> Self {
        ExtractionError::Mobile(error)
    }
}

/// What kind of file one container entry appears to hold, from its name.
/// Content is consulted again at dispatch (see
/// [`ExtractionContainer::dispatch`]); this classification alone never
/// feeds bytes to a parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtractionEntryKind {
    /// A directory entry.
    Directory,
    /// A `<...>/sms.db` entry: an iOS Messages database by name.
    IosMessagesDatabase,
    /// A `<...>/voicemail.db` entry: an iOS Visual Voicemail database.
    IosVoicemailDatabase,
    /// A `message_<N>.json` entry: one Instagram export shard by name.
    InstagramShard,
    /// A `.db`/`.sqlite`/`.sqlite3` entry that is neither of the two iOS
    /// databases above, by name only.
    SqliteDatabase,
    /// An entry whose name carries a media extension (see
    /// [`classify`]).
    Media,
    /// Anything else, including any vendor index or metadata file.
    Other,
}

impl ExtractionEntryKind {
    pub fn label(self) -> &'static str {
        match self {
            ExtractionEntryKind::Directory => "directory",
            ExtractionEntryKind::IosMessagesDatabase => "ios messages database",
            ExtractionEntryKind::IosVoicemailDatabase => "ios voicemail database",
            ExtractionEntryKind::InstagramShard => "instagram export shard",
            ExtractionEntryKind::SqliteDatabase => "sqlite database",
            ExtractionEntryKind::Media => "media",
            ExtractionEntryKind::Other => "other",
        }
    }
}

/// One entry of an extraction container, as listed from the ZIP central
/// directory without reading its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractionEntry {
    /// The entry name exactly as stored in the archive.
    pub name: String,
    /// What kind of file the name claims it holds.
    pub kind: ExtractionEntryKind,
    /// Declared uncompressed size in bytes.
    pub size: u64,
    /// Declared compressed size in bytes.
    pub compressed_size: u64,
    /// Whether the entry is encrypted (traditional, AES or strong).
    pub encrypted: bool,
    /// Whether the entry is a Unix symbolic link.
    pub symlink: bool,
}

impl ExtractionEntry {
    pub fn is_directory(&self) -> bool {
        self.kind == ExtractionEntryKind::Directory
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    pub fn is_symlink(&self) -> bool {
        self.symlink
    }
}

/// One contained entry read and handed to the reader its content calls
/// for, or carried as a plain [`MobileFile`] when no reader claims it.
#[derive(Clone, Debug, PartialEq)]
pub enum ExtractionDispatch {
    /// An `sms.db` entry parsed by [`IosMessages`].
    IosMessages(IosMessages),
    /// A `voicemail.db` entry parsed by [`IosVoicemails`].
    IosVoicemails(IosVoicemails),
    /// A `message_<N>.json` entry parsed by [`InstagramConversation`].
    InstagramConversation(InstagramConversation),
    /// A media entry's bytes, categorised by [`MobileFile::category`].
    Media(MobileFile),
    /// A SQLite entry no mobile reader claimed; its bytes are the file's.
    Sqlite(MobileFile),
    /// Any other entry's bytes.
    Other(MobileFile),
}

/// A ZIP extraction container: the generic layer over a dump held in one
/// ZIP archive (see the section note above for what this does not claim).
///
/// The archive is parsed once through [`ZipArchive::parse`]; entry count
/// and total declared bytes are then checked against
/// [`MAX_EXTRACTION_ENTRIES`] and [`MAX_EXTRACTION_TOTAL_BYTES`] before
/// any entry is decompressed, and each extraction is capped at
/// [`MAX_EXTRACTION_ENTRY_BYTES`] through
/// [`ZipArchive::read_with_limit`]. Nothing is ever written to the
/// filesystem: entry names are lookup keys into the in-memory archive,
/// never paths.
#[derive(Clone, Debug)]
pub struct ExtractionContainer {
    archive: ZipArchive,
    entries: Vec<ExtractionEntry>,
}

impl ExtractionContainer {
    /// Open the ZIP archive held in `bytes` and list its entries.
    ///
    /// Fails with [`ExtractionError::Zip`] when the bytes are not a
    /// readable ZIP archive (including any non-ZIP vendor container), and
    /// with [`ExtractionError::Limit`] when the central directory declares
    /// more entries or uncompressed bytes than the caps allow.
    pub fn parse(bytes: &[u8]) -> Result<Self, ExtractionError> {
        let archive = ZipArchive::parse(bytes)?;
        if archive.entries().len() > MAX_EXTRACTION_ENTRIES {
            return Err(ExtractionError::Limit("extraction container entries"));
        }
        let mut total: u64 = 0;
        let mut entries = Vec::with_capacity(archive.entries().len());
        for entry in archive.entries() {
            if !entry.is_directory() {
                total = total
                    .checked_add(entry.uncompressed_size)
                    .ok_or(ExtractionError::Limit("extraction container bytes"))?;
                if total > MAX_EXTRACTION_TOTAL_BYTES {
                    return Err(ExtractionError::Limit("extraction container bytes"));
                }
            }
            entries.push(ExtractionEntry {
                name: entry.name.clone(),
                kind: extraction_entry_kind(entry),
                size: entry.uncompressed_size,
                compressed_size: entry.compressed_size,
                encrypted: entry.encryption().is_some() || entry.is_encrypted(),
                symlink: extraction_is_symlink(entry),
            });
        }
        Ok(ExtractionContainer { archive, entries })
    }

    /// Read a container file (up to [`MAX_BACKUP_BYTES`]) and open it as
    /// [`Self::parse`] does.
    pub fn open(path: &Path) -> Result<Self, ExtractionError> {
        let bytes = read_limited(path, MAX_BACKUP_BYTES)?;
        Self::parse(&bytes)
    }

    /// Every entry as listed from the central directory, in archive order.
    pub fn entries(&self) -> &[ExtractionEntry] {
        &self.entries
    }

    /// The listed entry called `name`, when the container holds one.
    pub fn entry(&self, name: &str) -> Option<&ExtractionEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// How many entries the container lists.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the container lists no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every entry as a [`MobileFile`] listing without content, split
    /// into domain and path like an Android backup's files; entries whose
    /// names are not safe relative paths are skipped, as in
    /// [`AndroidBackup::files`].
    pub fn files(&self) -> Vec<MobileFile> {
        self.entries
            .iter()
            .filter_map(extraction_mobile_file)
            .collect()
    }

    /// The report of everything the container lists.
    pub fn report(&self) -> MobileReport {
        MobileReport::from_files(&self.files())
    }

    /// Read the entry called `name` into memory, capped at
    /// [`MAX_EXTRACTION_ENTRY_BYTES`].
    ///
    /// Directories and symbolic links become
    /// [`ExtractionError::UnsupportedEntry`], encrypted entries become
    /// [`ExtractionError::EncryptedEntry`] without a read being attempted,
    /// and a missing name becomes [`ExtractionError::Missing`].
    pub fn extract(&self, name: &str) -> Result<MobileFile, ExtractionError> {
        let entry = self.zip_entry(name)?;
        let data = self.read_entry(entry)?;
        Ok(extraction_file(entry, data))
    }

    /// Read the entry called `name` and hand it to the reader its name
    /// calls for: `sms.db` to [`IosMessages`], `voicemail.db` to
    /// [`IosVoicemails`], a `message_<N>.json` shard to
    /// [`InstagramConversation`].
    ///
    /// An entry named for one of those readers but failing it is an
    /// [`ExtractionError::Mobile`], not a fallback. Any other entry is
    /// sniffed by content: SQLite bytes are tried against the two iOS
    /// readers in turn (so a renamed `sms.db` still dispatches), and a
    /// `.json` entry is tried against the Instagram reader; bytes no
    /// reader claims come back as [`ExtractionDispatch::Media`],
    /// [`ExtractionDispatch::Sqlite`] or [`ExtractionDispatch::Other`]
    /// carrying the entry's [`MobileFile`].
    pub fn dispatch(&self, name: &str) -> Result<ExtractionDispatch, ExtractionError> {
        let entry = self.zip_entry(name)?;
        let info = self
            .entry(&entry.name)
            .ok_or(ExtractionError::Missing("extraction entry"))?;
        let kind = info.kind;
        let data = self.read_entry(entry)?;
        match kind {
            ExtractionEntryKind::IosMessagesDatabase => {
                return Ok(ExtractionDispatch::IosMessages(IosMessages::parse(&data)?));
            }
            ExtractionEntryKind::IosVoicemailDatabase => {
                return Ok(ExtractionDispatch::IosVoicemails(IosVoicemails::parse(
                    &data,
                )?));
            }
            ExtractionEntryKind::InstagramShard => {
                return Ok(ExtractionDispatch::InstagramConversation(
                    InstagramConversation::parse(&data)?,
                ));
            }
            _ => {}
        }
        if data.starts_with(b"SQLite format 3\0") {
            if let Ok(messages) = IosMessages::parse(&data) {
                return Ok(ExtractionDispatch::IosMessages(messages));
            }
            if let Ok(voicemails) = IosVoicemails::parse(&data) {
                return Ok(ExtractionDispatch::IosVoicemails(voicemails));
            }
        } else if kind == ExtractionEntryKind::Other
            && entry.name.to_ascii_lowercase().ends_with(".json")
            && let Ok(conversation) = InstagramConversation::parse(&data)
        {
            return Ok(ExtractionDispatch::InstagramConversation(conversation));
        }
        let file = extraction_file(entry, data);
        Ok(match kind {
            ExtractionEntryKind::Media => ExtractionDispatch::Media(file),
            ExtractionEntryKind::SqliteDatabase => ExtractionDispatch::Sqlite(file),
            _ => ExtractionDispatch::Other(file),
        })
    }

    fn zip_entry(&self, name: &str) -> Result<&ZipEntry, ExtractionError> {
        self.archive
            .entries()
            .iter()
            .find(|entry| entry.name == name)
            .ok_or(ExtractionError::Missing("extraction entry"))
    }

    fn read_entry(&self, entry: &ZipEntry) -> Result<Vec<u8>, ExtractionError> {
        if entry.is_directory() || extraction_is_symlink(entry) {
            return Err(ExtractionError::UnsupportedEntry(entry.name.clone()));
        }
        if entry.encryption().is_some() || entry.is_encrypted() {
            return Err(ExtractionError::EncryptedEntry(entry.name.clone()));
        }
        if entry.uncompressed_size > MAX_EXTRACTION_ENTRY_BYTES as u64 {
            return Err(ExtractionError::Limit("extraction entry size"));
        }
        match self
            .archive
            .read_with_limit(entry, MAX_EXTRACTION_ENTRY_BYTES)
        {
            Ok(data) => Ok(data),
            Err(
                ZipError::Encrypted
                | ZipError::WrongPassword
                | ZipError::AuthenticationFailed
                | ZipError::AesEncrypted { .. }
                | ZipError::StrongEncryption,
            ) => Err(ExtractionError::EncryptedEntry(entry.name.clone())),
            Err(ZipError::UnsupportedMethod(_) | ZipError::EntryOnOtherDisk(_)) => {
                Err(ExtractionError::UnsupportedEntry(entry.name.clone()))
            }
            Err(error) => Err(ExtractionError::Zip(error)),
        }
    }
}

fn extraction_is_symlink(entry: &ZipEntry) -> bool {
    entry
        .unix_mode()
        .is_some_and(|mode| mode & 0o170000 == 0o120000)
}

/// Classify one central-directory entry by name; see
/// [`ExtractionEntryKind`].
fn extraction_entry_kind(entry: &ZipEntry) -> ExtractionEntryKind {
    if entry.is_directory() {
        return ExtractionEntryKind::Directory;
    }
    let lower = entry.name.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if base == "sms.db" {
        ExtractionEntryKind::IosMessagesDatabase
    } else if base == "voicemail.db" {
        ExtractionEntryKind::IosVoicemailDatabase
    } else if is_instagram_shard_name(base) {
        ExtractionEntryKind::InstagramShard
    } else if base.ends_with(".db") || base.ends_with(".sqlite") || base.ends_with(".sqlite3") {
        ExtractionEntryKind::SqliteDatabase
    } else if has_media_extension(&lower) {
        ExtractionEntryKind::Media
    } else {
        ExtractionEntryKind::Other
    }
}

/// Whether `base` is an Instagram export shard name, `message_<N>.json`
/// with `N` a non-empty run of digits.
fn is_instagram_shard_name(base: &str) -> bool {
    let Some(digits) = base
        .strip_prefix("message_")
        .and_then(|rest| rest.strip_suffix(".json"))
    else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

/// The [`MobileFile`] listing form of one entry, without content.
fn extraction_mobile_file(entry: &ExtractionEntry) -> Option<MobileFile> {
    let name = entry.name.trim_end_matches('/');
    let safe = safe_path(name)?;
    let (domain, path) = split_android_path(&safe);
    let flags = if entry.is_directory() {
        FLAG_DIRECTORY
    } else if entry.is_symlink() {
        FLAG_SYMLINK
    } else {
        FLAG_FILE
    };
    Some(MobileFile {
        domain,
        path,
        size: entry.size,
        flags,
        data: None,
    })
}

/// The [`MobileFile`] form of one extracted entry, content included.
fn extraction_file(entry: &ZipEntry, data: Vec<u8>) -> MobileFile {
    let name = entry.name.trim_end_matches('/');
    let (domain, path) = match safe_path(name) {
        Some(safe) => split_android_path(&safe),
        None => (String::new(), entry.name.clone()),
    };
    let flags = if entry.is_directory() {
        FLAG_DIRECTORY
    } else if extraction_is_symlink(entry) {
        FLAG_SYMLINK
    } else {
        FLAG_FILE
    };
    MobileFile {
        domain,
        path,
        size: data.len() as u64,
        flags,
        data: Some(data),
    }
}
