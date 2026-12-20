//! Case and evidence management: acquired evidence with hashes and tags, a
//! timeline of events, analyst annotations and saved searches, examiners with
//! roles, an append-only audit log, a password collection with optional
//! encryption at rest, and deterministic text, HTML, CSV and JSONL exports,
//! plus a portable HTML package a reviewer can open without HexCraft.
//!
//! # Case file format (text)
//!
//! [`Case::save`] writes a UTF-8 text file with one record per line and
//! [`Case::load`] reads it back. The first line is `hexcraft-case 1` (magic
//! and format version) and the last is `end`, so a truncated file is an
//! error rather than a silently shorter case. In between:
//!
//! ```text
//! hexcraft-case 1
//! case name "Investigation"
//! case examiner "A. Examiner"
//! case notes "chain of custody"
//! case created 1700000000
//! case modified 1700000100
//! examiner "X-1" "A. Examiner" lead true
//! evidence "E-1" "disk.img" "/cases/disk.img" 4096 1700000000 image true "write blocker"
//! evidence-tag "E-1" "priority"
//! evidence-hash "E-1" "sha256" "AB12..."
//! password-protection "plain"
//! password "P-1" "laptop" "alice" "hunter2" "browser" "recovered" "X-1" 1700000000
//! event 1700000000 "filesystem" "modified" "/etc/passwd" "content changed"
//! annotation "AN-1" evidence "E-1" 1700000000 "A. Examiner" "amber" false "acquired through a write blocker"
//! annotation "AN-2" event 0 1700000000 "A. Examiner" "" true "unexpected change"
//! annotation "AN-3" offset 4096 8192 1700000000 "A. Examiner" "" false "carved config block"
//! annotation "AN-4" password "P-1" 1700000000 "A. Examiner" "" false "weak, reused"
//! annotation-tag "AN-1" "chain-of-custody"
//! saved-search "registry changes" "source:registry"
//! audit 1700000000 "A. Examiner" "add-evidence" "E-1 disk.img" "AB12..."
//! end
//! ```
//!
//! Strings are double-quoted, with `\\`, `\"`, `\n`, `\r` and `\t` escaped;
//! numbers, booleans, kinds, roles and algorithm names are bare. Evidence
//! kinds are `file`, `image` and `device`; event kinds are `created`,
//! `modified`, `accessed`, `changed` and `other`; hash algorithms are `crc16`,
//! `crc32`, `adler32`, `md5`, `sha1`, `sha256` and `sha512`; roles are `lead`,
//! `examiner`, `analyst`, `reviewer` and `viewer`. Tags and hashes are records
//! of their own, after the evidence record they belong to. Blank lines are
//! ignored and unknown records are skipped with a warning. Paths are stored as
//! text, so a path that is not valid UTF-8 does not round-trip exactly.
//!
//! An `annotation` record names its target as `evidence "<id>"`,
//! `event <index>` (the zero-based index of an event record earlier in the
//! file), `offset <start> <end>` (a half-open byte range, `end >= start`) or
//! `password "<id>"`, followed by the creation time, author, color, starred
//! flag and text. `annotation-tag` records add tags to the annotation before
//! them, and `saved-search` records name a reusable timeline query.
//! A case holds at most [`MAX_ANNOTATIONS`] annotations, each with at most
//! [`MAX_ANNOTATION_TEXT_CHARS`] characters of text, and at most
//! [`MAX_SAVED_SEARCHES`] saved searches with queries of at most
//! [`MAX_SEARCH_QUERY_CHARS`] characters.
//!
//! `audit` records written by this version carry the acting examiner and the
//! SHA-256 chain hash; three-field records from older files are still read,
//! and their hashes are recomputed. A password store marked `encrypted` holds
//! no password records: [`Case::save`] refuses to write those secrets in clear
//! text and asks for [`Case::save_archive`] instead. A `plain` store writes
//! the secrets as they are.
//!
//! # Case archive format (JSONL)
//!
//! [`Case::save_archive`] writes a UTF-8 JSONL file: one compact JSON object
//! per line, the first a header and the last `end`, so a truncated archive is
//! an error. [`Case::load_archive`] reads it back. In between:
//!
//! ```text
//! {"record":"header","format":"hexcraft-case-archive","version":1}
//! {"record":"case","name":"Investigation","examiner":"A. Examiner","notes":"","created":1700000000,"modified":1700000100}
//! {"record":"examiner","id":"X-1","name":"A. Examiner","role":"lead","active":true}
//! {"record":"evidence","id":"E-1","name":"disk.img","source":"/cases/disk.img","size":4096,"acquired":1700000000,"kind":"image","read_only":true,"notes":"","tags":["priority"],"hashes":[{"algorithm":"sha256","digest":"AB12..."}]}
//! {"record":"event","timestamp":1700000000,"source":"Filesystem","kind":"modified","subject":"/etc/passwd","detail":"content changed"}
//! {"record":"annotation","id":"AN-1","target":{"kind":"event","index":0},"text":"unexpected change","tags":["priority"],"color":"amber","author":"A. Examiner","created":1700000000,"starred":true}
//! {"record":"saved-search","name":"registry changes","query":"source:registry"}
//! {"record":"password-store","protection":"plain","entries":[{"id":"P-1","subject":"laptop","username":"alice","secret":"hunter2","source":"browser","note":"","recorded":1700000000,"recorded_by":"X-1"}]}
//! {"record":"audit","seq":0,"timestamp":1700000000,"actor":"A. Examiner","action":"add-evidence","detail":"E-1 disk.img","prev":"","hash":"AB12..."}
//! {"record":"end"}
//! ```
//!
//! Unknown records and unknown fields are skipped with a warning. A missing or
//! duplicated record, a bad field type, a duplicate evidence or password id,
//! and a broken audit chain are [`io::ErrorKind::InvalidData`] errors naming
//! their line.
//!
//! # Audit log
//!
//! [`Case::audit`] appends one entry with the current time and the active
//! examiner's name. Entry `i` hashes the previous hash, its sequence number,
//! timestamp, actor, action and detail with SHA-256, so an edited or reordered
//! entry breaks [`Case::verify_audit`]. [`Case::audit_jsonl`] exports the log
//! as JSONL, and [`Case::append_audit_log`] appends one line to a file only
//! when that file still ends with the case's last hash.
//!
//! # Password store
//!
//! A case holds a password collection with the secrets private to this module:
//! [`Case::reveal_password`] is the only way to read one and it requires an
//! examiner whose role may read secrets. [`Case::add_password`],
//! [`Case::remove_password`] and [`Case::set_password_protection`] check the
//! acting examiner in the same way. Roles are a workflow control, not
//! authentication: anyone who can edit the case file can rewrite it, so use
//! [`SecretProtection::Encrypted`] for an archive that leaves the machine.
//!
//! An encrypted archive stores the entries in a `password-store` record with
//! `"protection":"encrypted"`, a PBKDF2-HMAC-SHA256 salt and iteration count,
//! AES-256-CBC ciphertext and an HMAC-SHA256 tag. The 64-byte derived key is
//! split into an encryption key and a MAC key; the tag covers the IV and the
//! ciphertext. The salt and IV come from `/dev/urandom`, with a hashed
//! time/process fallback when that device cannot be read.
//!
//! # Annotations and saved searches
//!
//! An annotation attaches an analyst's note, tags, a color and a star to an
//! evidence item, a timeline event, an offset range or a password. Role
//! checks work like the password store's: every role may read annotations,
//! and only roles that can modify the case may add, remove or star one.
//! Saved searches are named timeline queries, like Timesketch's saved views.
//!
//! # Portable export
//!
//! [`Case::export_portable`] writes a self-contained directory a reviewer can
//! open without HexCraft: `index.html` with the case metadata, evidence,
//! sortable timeline, redacted passwords, examiners, annotations and the
//! audit chain result, plus `events.csv`, `audit.jsonl`, `evidence.csv`,
//! `annotations.jsonl` and a `manifest.json` holding the size and SHA-256 of
//! every file but itself. The output is deterministic: the same case writes
//! the same bytes. At most [`MAX_PORTABLE_EVENTS`] events and
//! [`MAX_PORTABLE_ANNOTATIONS`] annotations are exported, the rest are left
//! out of the package.

use crate::checksums::{Algorithm, hash_reader};
use crate::forensics::escape_html;
use crate::inspector::format_unix_time;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Format version written by [`Case::save`] and the only one [`Case::load`]
/// reads.
pub const CASE_FORMAT_VERSION: u32 = 1;

/// Format version written by [`Case::save_archive`] and the only one
/// [`Case::load_archive`] reads.
pub const CASE_ARCHIVE_FORMAT_VERSION: u32 = 1;

/// PBKDF2-HMAC-SHA256 iterations used for a new encrypted password store.
pub const PASSWORD_KDF_ITERATIONS: u32 = 210_000;

/// Largest PBKDF2 iteration count an archive may ask for. A hostile file
/// cannot turn a load into an unbounded computation.
pub const MAX_PASSWORD_KDF_ITERATIONS: u32 = 10_000_000;

/// Most annotations one case may hold.
pub const MAX_ANNOTATIONS: usize = 4_096;

/// Longest annotation text, in characters.
pub const MAX_ANNOTATION_TEXT_CHARS: usize = 4_096;

/// Most saved searches one case may hold.
pub const MAX_SAVED_SEARCHES: usize = 256;

/// Longest saved-search query, in characters.
pub const MAX_SEARCH_QUERY_CHARS: usize = 1_024;

/// Most timeline events one portable export includes, in time order; the
/// rest are left out.
pub const MAX_PORTABLE_EVENTS: usize = 10_000;

/// Most annotations one portable export includes; the rest are left out.
pub const MAX_PORTABLE_ANNOTATIONS: usize = 1_000;

/// Manifest version written by [`Case::export_portable`].
pub const PORTABLE_CASE_FORMAT_VERSION: u32 = 1;

/// What an evidence item was acquired from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    File,
    Image,
    Device,
}

impl EvidenceKind {
    pub fn label(self) -> &'static str {
        match self {
            EvidenceKind::File => "File",
            EvidenceKind::Image => "Image",
            EvidenceKind::Device => "Device",
        }
    }

    /// The name used in saved case files.
    fn token(self) -> &'static str {
        match self {
            EvidenceKind::File => "file",
            EvidenceKind::Image => "image",
            EvidenceKind::Device => "device",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "file" => Some(EvidenceKind::File),
            "image" => Some(EvidenceKind::Image),
            "device" => Some(EvidenceKind::Device),
            _ => None,
        }
    }
}

/// One acquired piece of evidence with the hashes recorded at acquisition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub id: String,
    pub name: String,
    pub source: PathBuf,
    pub size: u64,
    /// Unix seconds when the item was acquired.
    pub acquired: i64,
    pub hashes: Vec<(Algorithm, String)>,
    pub kind: EvidenceKind,
    pub read_only: bool,
    pub tags: BTreeSet<String>,
    pub notes: String,
}

impl Evidence {
    /// Hash a file and record it as evidence. The item is marked read-only,
    /// as acquired evidence should not be modified.
    pub fn from_file(
        id: impl Into<String>,
        path: impl AsRef<Path>,
        kind: EvidenceKind,
        acquired: i64,
    ) -> io::Result<Self> {
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let hashes = hash_reader(&mut file)?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        Ok(Self {
            id: id.into(),
            name,
            source: path.to_path_buf(),
            size,
            acquired,
            hashes,
            kind,
            read_only: true,
            tags: BTreeSet::new(),
            notes: String::new(),
        })
    }

    /// The recorded digest for one algorithm, if it was computed.
    pub fn digest(&self, algorithm: Algorithm) -> Option<&str> {
        self.hashes
            .iter()
            .find(|(candidate, _)| *candidate == algorithm)
            .map(|(_, digest)| digest.as_str())
    }

    /// Whether the recorded digest for `algorithm` equals `expected`. The
    /// comparison ignores case and surrounding whitespace.
    pub fn verify(&self, algorithm: Algorithm, expected: &str) -> bool {
        self.digest(algorithm)
            .is_some_and(|digest| digest.eq_ignore_ascii_case(expected.trim()))
    }

    /// A one-line description for lists and reports.
    pub fn summary(&self) -> String {
        let mut line = format!(
            "{}  {}  {}  {} bytes  acquired {}",
            self.id,
            self.name,
            self.kind.label(),
            self.size,
            format_unix_time(self.acquired)
        );
        if let Some(digest) = self.digest(Algorithm::Sha256) {
            let _ = write!(line, "  SHA-256 {digest}");
        }
        if !self.tags.is_empty() {
            let tags: Vec<&str> = self.tags.iter().map(String::as_str).collect();
            let _ = write!(line, "  [{}]", tags.join(", "));
        }
        line
    }
}

/// What an examiner may do in a case.
///
/// Roles gate the password store and examiner management, not the evidence
/// list: the case file itself is not an authentication boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExaminerRole {
    /// Owns the case: every operation, including examiner management.
    Lead,
    /// Acquires evidence and handles passwords.
    Examiner,
    /// Adds findings and reads passwords, but does not manage examiners.
    Analyst,
    /// Reads the case and its passwords, and changes nothing.
    Reviewer,
    /// Reads the case metadata and evidence, never a password secret.
    Viewer,
}

impl ExaminerRole {
    pub const ALL: [ExaminerRole; 5] = [
        ExaminerRole::Lead,
        ExaminerRole::Examiner,
        ExaminerRole::Analyst,
        ExaminerRole::Reviewer,
        ExaminerRole::Viewer,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ExaminerRole::Lead => "Lead",
            ExaminerRole::Examiner => "Examiner",
            ExaminerRole::Analyst => "Analyst",
            ExaminerRole::Reviewer => "Reviewer",
            ExaminerRole::Viewer => "Viewer",
        }
    }

    /// The name used in saved case files.
    pub fn token(self) -> &'static str {
        match self {
            ExaminerRole::Lead => "lead",
            ExaminerRole::Examiner => "examiner",
            ExaminerRole::Analyst => "analyst",
            ExaminerRole::Reviewer => "reviewer",
            ExaminerRole::Viewer => "viewer",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "lead" => Some(ExaminerRole::Lead),
            "examiner" => Some(ExaminerRole::Examiner),
            "analyst" => Some(ExaminerRole::Analyst),
            "reviewer" => Some(ExaminerRole::Reviewer),
            "viewer" => Some(ExaminerRole::Viewer),
            _ => None,
        }
    }

    /// Whether the role may add or remove evidence, events and passwords.
    pub fn can_modify(self) -> bool {
        matches!(
            self,
            ExaminerRole::Lead | ExaminerRole::Examiner | ExaminerRole::Analyst
        )
    }

    /// Whether the role may read a password secret.
    pub fn can_read_secrets(self) -> bool {
        !matches!(self, ExaminerRole::Viewer)
    }

    /// Whether the role may add, remove or re-role examiners, and change how
    /// the password store is protected.
    pub fn can_manage_examiners(self) -> bool {
        matches!(self, ExaminerRole::Lead)
    }
}

/// One person working on a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Examiner {
    pub id: String,
    pub name: String,
    pub role: ExaminerRole,
}

impl Examiner {
    pub fn new(id: impl Into<String>, name: impl Into<String>, role: ExaminerRole) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            role,
        }
    }
}

/// The kind of change a timeline event describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventKind {
    Created,
    Modified,
    Accessed,
    Changed,
    Other,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            EventKind::Created => "Created",
            EventKind::Modified => "Modified",
            EventKind::Accessed => "Accessed",
            EventKind::Changed => "Changed",
            EventKind::Other => "Other",
        }
    }

    /// The name used in saved case files.
    fn token(self) -> &'static str {
        match self {
            EventKind::Created => "created",
            EventKind::Modified => "modified",
            EventKind::Accessed => "accessed",
            EventKind::Changed => "changed",
            EventKind::Other => "other",
        }
    }

    fn from_token(token: &str) -> Option<Self> {
        match token {
            "created" => Some(EventKind::Created),
            "modified" => Some(EventKind::Modified),
            "accessed" => Some(EventKind::Accessed),
            "changed" => Some(EventKind::Changed),
            "other" => Some(EventKind::Other),
            _ => None,
        }
    }
}

/// One dated event in the case timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineEvent {
    /// Unix seconds.
    pub timestamp: i64,
    /// Where the event came from: "filesystem", "registry", "carved", ...
    pub source: String,
    pub kind: EventKind,
    pub subject: String,
    pub detail: String,
}

impl TimelineEvent {
    pub fn new(
        timestamp: i64,
        source: impl Into<String>,
        kind: EventKind,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            timestamp,
            source: source.into(),
            kind,
            subject: subject.into(),
            detail: detail.into(),
        }
    }
}

/// One action recorded in a case's audit log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditEntry {
    /// Unix seconds when the action happened.
    pub timestamp: i64,
    /// Name of the examiner who performed the action, if one is known.
    pub actor: String,
    /// Short verb for the action, such as `add-evidence` or `save`.
    pub action: String,
    /// What the action was performed on, in free text.
    pub detail: String,
    /// Hash of the entry before this one, empty for the first entry.
    pub prev_hash: String,
    /// SHA-256 over the previous hash and this entry's sequence number,
    /// timestamp, actor, action and detail, as lowercase hex.
    pub hash: String,
}

/// Whether a password store is written in clear text or encrypted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecretProtection {
    /// Secrets are written as they are. Access control still applies in the
    /// API, but the file itself is readable.
    #[default]
    Plain,
    /// Secrets are encrypted with a passphrase when an archive is written.
    Encrypted,
}

impl SecretProtection {
    pub fn label(self) -> &'static str {
        match self {
            SecretProtection::Plain => "Plain",
            SecretProtection::Encrypted => "Encrypted",
        }
    }

    /// The name used in saved case files.
    pub fn token(self) -> &'static str {
        match self {
            SecretProtection::Plain => "plain",
            SecretProtection::Encrypted => "encrypted",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "plain" => Some(SecretProtection::Plain),
            "encrypted" => Some(SecretProtection::Encrypted),
            _ => None,
        }
    }
}

/// One credential recovered during an investigation.
///
/// The secret is private: read it through [`Case::reveal_password`], which
/// checks the acting examiner's role and records the access.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PasswordEntry {
    pub id: String,
    /// What the credential belongs to, such as a host or an application.
    pub subject: String,
    pub username: String,
    secret: String,
    /// Where it was recovered from, such as `browser` or `sam`.
    pub source: String,
    pub note: String,
    /// Unix seconds when the entry was added.
    pub recorded: i64,
    /// Id of the examiner who added it.
    pub recorded_by: String,
}

impl PasswordEntry {
    pub fn new(
        id: impl Into<String>,
        subject: impl Into<String>,
        username: impl Into<String>,
        secret: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            subject: subject.into(),
            username: username.into(),
            secret: secret.into(),
            source: source.into(),
            note: String::new(),
            recorded: 0,
            recorded_by: String::new(),
        }
    }
}

impl std::fmt::Debug for PasswordEntry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PasswordEntry")
            .field("id", &self.id)
            .field("subject", &self.subject)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .field("source", &self.source)
            .field("note", &self.note)
            .field("recorded", &self.recorded)
            .field("recorded_by", &self.recorded_by)
            .finish()
    }
}

/// A case's password collection and how it should be written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PasswordStore {
    protection: SecretProtection,
    entries: Vec<PasswordEntry>,
}

/// What an annotation is attached to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnnotationTarget {
    /// An evidence item, by id.
    Evidence(String),
    /// A timeline event, by its index in [`Case::events`].
    Event(usize),
    /// A half-open byte range in some source: `start..end`.
    Offset { start: u64, end: u64 },
    /// A password entry, by id.
    Password(String),
}

impl AnnotationTarget {
    /// A short description for lists, reports and audit details.
    pub fn summary(&self) -> String {
        match self {
            AnnotationTarget::Evidence(id) => format!("evidence {id}"),
            AnnotationTarget::Event(index) => format!("event #{index}"),
            AnnotationTarget::Offset { start, end } => format!("offset {start}..{end}"),
            AnnotationTarget::Password(id) => format!("password {id}"),
        }
    }
}

/// An analyst's note attached to something in the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Annotation {
    pub id: String,
    pub target: AnnotationTarget,
    pub text: String,
    pub tags: BTreeSet<String>,
    /// Free-form display color, such as "amber"; empty when unset.
    pub color: String,
    /// Name of the examiner who wrote it.
    pub author: String,
    /// Unix seconds when it was written.
    pub created: i64,
    /// Whether an analyst pinned it.
    pub starred: bool,
}

impl Annotation {
    pub fn new(id: impl Into<String>, target: AnnotationTarget, text: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            target,
            text: text.into(),
            tags: BTreeSet::new(),
            color: String::new(),
            author: String::new(),
            created: 0,
            starred: false,
        }
    }

    /// A one-line description for lists and reports.
    pub fn summary(&self) -> String {
        let author = if self.author.is_empty() {
            "-"
        } else {
            self.author.as_str()
        };
        let mut line = format!(
            "{}  {}  {}  by {author}",
            self.id,
            self.target.summary(),
            format_unix_time(self.created)
        );
        if !self.color.is_empty() {
            let _ = write!(line, "  color {}", self.color);
        }
        if self.starred {
            line.push_str("  [starred]");
        }
        if !self.tags.is_empty() {
            let tags: Vec<&str> = self.tags.iter().map(String::as_str).collect();
            let _ = write!(line, "  [{}]", tags.join(", "));
        }
        line
    }
}

/// A named timeline query an analyst can reuse, like a Timesketch saved view.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedSearch {
    pub name: String,
    pub query: String,
}

/// One file of a portable case package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortableFile {
    /// File name relative to the package directory.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256 of the contents, as lowercase hex.
    pub sha256: String,
}

/// What [`Case::export_portable`] wrote into a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortableCase {
    /// Directory holding the package.
    pub directory: PathBuf,
    /// Every file written, sorted by name, `manifest.json` included. The
    /// manifest itself lists every file but itself, since it cannot carry its
    /// own hash.
    pub files: Vec<PortableFile>,
    /// Sum of the files' sizes in bytes.
    pub total_bytes: u64,
}

/// A named investigation: evidence items, their timeline, examiners, a
/// password collection and an append-only audit log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Case {
    pub name: String,
    pub examiner: String,
    pub notes: String,
    /// Unix seconds.
    pub created: i64,
    /// Unix seconds of the last content change.
    pub modified: i64,
    /// Evidence keyed by id, so iteration is sorted by id.
    pub evidence: BTreeMap<String, Evidence>,
    pub events: Vec<TimelineEvent>,
    /// Examiners in the order they were added.
    pub examiners: Vec<Examiner>,
    /// Id of the examiner currently acting, if one is selected.
    pub active_examiner: Option<String>,
    /// Actions performed on the case, oldest first.
    pub audit: Vec<AuditEntry>,
    passwords: PasswordStore,
    /// Analyst annotations in the order they were added.
    annotations: Vec<Annotation>,
    /// Named timeline queries in the order they were saved.
    saved_searches: Vec<SavedSearch>,
}

impl Case {
    pub fn new(name: impl Into<String>, examiner: impl Into<String>, created: i64) -> Self {
        Self {
            name: name.into(),
            examiner: examiner.into(),
            created,
            modified: created,
            ..Self::default()
        }
    }

    /// Append an entry to the audit log, stamped with the current time.
    ///
    /// Mutating operations call this themselves. The log is metadata, so
    /// `modified` is left alone; it tracks changes to the case content.
    pub fn audit(&mut self, action: impl Into<String>, detail: impl Into<String>) {
        let action = action.into();
        let detail = detail.into();
        let actor = self
            .active_examiner
            .clone()
            .unwrap_or_else(|| self.examiner.clone());
        let sequence = self.audit.len();
        let prev_hash = self
            .audit
            .last()
            .map(|entry| entry.hash.clone())
            .unwrap_or_default();
        let entry = chain_audit_entry(sequence, &prev_hash, now(), &actor, &action, &detail);
        self.audit.push(entry);
    }

    /// The audit log, oldest entry first.
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Record that the case content changed.
    fn touch(&mut self) {
        self.modified = now();
    }

    /// Add an evidence item, replacing any item with the same id and
    /// returning the replaced one.
    pub fn add_evidence(&mut self, evidence: Evidence) -> Option<Evidence> {
        let id = evidence.id.clone();
        let name = evidence.name.clone();
        let replaced = self.evidence.insert(id.clone(), evidence);
        self.touch();
        self.audit("add-evidence", format!("{id} {name}"));
        replaced
    }

    pub fn remove_evidence(&mut self, id: &str) -> Option<Evidence> {
        let removed = self.evidence.remove(id)?;
        self.touch();
        self.audit("remove-evidence", format!("{id} {}", removed.name));
        Some(removed)
    }

    pub fn find_evidence(&self, id: &str) -> Option<&Evidence> {
        self.evidence.get(id)
    }

    /// Add a tag to an evidence item. Returns false when no item has that id.
    pub fn tag_evidence(&mut self, id: &str, tag: impl Into<String>) -> bool {
        let tag = tag.into();
        match self.evidence.get_mut(id) {
            Some(evidence) => {
                evidence.tags.insert(tag.clone());
            }
            None => return false,
        }
        self.touch();
        self.audit("tag-evidence", format!("{id} {tag}"));
        true
    }

    pub fn add_event(&mut self, event: TimelineEvent) {
        let detail = format!("{} {}", event.kind.label(), event.subject);
        self.events.push(event);
        self.touch();
        self.audit("add-event", detail);
    }

    fn timeline_where(&self, predicate: impl Fn(&TimelineEvent) -> bool) -> Vec<&TimelineEvent> {
        self.timeline_sorted()
            .into_iter()
            .filter(|event| predicate(event))
            .collect()
    }

    /// Events ordered by time, with source, kind, subject and detail as
    /// tie-breakers so the order is deterministic.
    pub fn timeline_sorted(&self) -> Vec<&TimelineEvent> {
        let mut events: Vec<&TimelineEvent> = self.events.iter().collect();
        events.sort_by(|a, b| event_order(a, b));
        events
    }

    /// Events with `from <= timestamp <= to`, sorted by time.
    pub fn timeline_between(&self, from: i64, to: i64) -> Vec<&TimelineEvent> {
        self.timeline_where(|event| from <= event.timestamp && event.timestamp <= to)
    }

    /// Events from one source, such as "filesystem", sorted by time.
    pub fn timeline_by_source(&self, source: &str) -> Vec<&TimelineEvent> {
        self.timeline_where(|event| event.source == source)
    }

    /// Events of one kind, sorted by time.
    pub fn timeline_by_kind(&self, kind: EventKind) -> Vec<&TimelineEvent> {
        self.timeline_where(|event| event.kind == kind)
    }

    // -----------------------------------------------------------------------
    // Examiners and the password store
    // -----------------------------------------------------------------------

    /// Role of the acting examiner, or Lead when none is selected, so a case
    /// without an examiner list stays usable.
    fn acting_role(&self) -> ExaminerRole {
        self.active_examiner
            .as_deref()
            .and_then(|id| self.examiners.iter().find(|examiner| examiner.id == id))
            .map(|examiner| examiner.role)
            .unwrap_or(ExaminerRole::Lead)
    }

    /// The examiner currently acting, if one is selected.
    pub fn active_examiner(&self) -> Option<&Examiner> {
        let id = self.active_examiner.as_deref()?;
        self.examiners.iter().find(|examiner| examiner.id == id)
    }

    /// Find an examiner by id.
    pub fn find_examiner(&self, id: &str) -> Option<&Examiner> {
        self.examiners.iter().find(|examiner| examiner.id == id)
    }

    /// Add an examiner, making them active when none is yet. Returns false
    /// when the id is already taken.
    pub fn add_examiner(&mut self, examiner: Examiner) -> bool {
        if self
            .examiners
            .iter()
            .any(|existing| existing.id == examiner.id)
        {
            return false;
        }
        let id = examiner.id.clone();
        let name = examiner.name.clone();
        self.examiners.push(examiner);
        if self.active_examiner.is_none() {
            self.active_examiner = Some(id.clone());
        }
        self.audit("add-examiner", format!("{id} {name}"));
        true
    }

    /// Remove an examiner, clearing the active selection when it was theirs.
    pub fn remove_examiner(&mut self, id: &str) -> Option<Examiner> {
        let index = self
            .examiners
            .iter()
            .position(|examiner| examiner.id == id)?;
        let removed = self.examiners.remove(index);
        if self.active_examiner.as_deref() == Some(id) {
            self.active_examiner = None;
        }
        self.audit("remove-examiner", format!("{id} {}", removed.name));
        Some(removed)
    }

    /// Select the acting examiner; `None` clears the selection. An unknown id
    /// changes nothing and returns false.
    pub fn set_active_examiner(&mut self, id: Option<&str>) -> bool {
        match id {
            None => {
                self.active_examiner = None;
                true
            }
            Some(id) if self.examiners.iter().any(|examiner| examiner.id == id) => {
                self.active_examiner = Some(id.to_string());
                true
            }
            Some(_) => false,
        }
    }

    /// The password collection; secrets are redacted by `PasswordEntry`'s
    /// `Debug` and stay private.
    pub fn passwords(&self) -> &[PasswordEntry] {
        &self.passwords.entries
    }

    /// How the password store is written.
    pub fn password_protection(&self) -> SecretProtection {
        self.passwords.protection
    }

    /// Add a password. The acting role must be allowed to modify the case, and
    /// the id must be unused; returns false otherwise.
    pub fn add_password(&mut self, entry: PasswordEntry) -> bool {
        if !self.acting_role().can_modify()
            || self
                .passwords
                .entries
                .iter()
                .any(|existing| existing.id == entry.id)
        {
            return false;
        }
        let id = entry.id.clone();
        let subject = entry.subject.clone();
        self.passwords.entries.push(entry);
        self.audit("add-password", format!("{id} {subject}"));
        true
    }

    /// Remove a password by id. The acting role must be allowed to modify the
    /// case.
    pub fn remove_password(&mut self, id: &str) -> Option<PasswordEntry> {
        if !self.acting_role().can_modify() {
            return None;
        }
        let index = self
            .passwords
            .entries
            .iter()
            .position(|entry| entry.id == id)?;
        let removed = self.passwords.entries.remove(index);
        self.audit("remove-password", id.to_string());
        Some(removed)
    }

    /// Read a password's secret. The acting role must be allowed to read
    /// secrets, and the access is recorded in the audit log.
    pub fn reveal_password(&mut self, id: &str) -> Option<&str> {
        if !self.acting_role().can_read_secrets() {
            return None;
        }
        let index = self
            .passwords
            .entries
            .iter()
            .position(|entry| entry.id == id)?;
        self.audit("reveal-password", id.to_string());
        Some(self.passwords.entries[index].secret.as_str())
    }

    /// Change how the password store is written. Only a role that may manage
    /// examiners can, and an encrypted store cannot be switched back to plain
    /// text while it holds secrets.
    pub fn set_password_protection(&mut self, protection: SecretProtection) -> bool {
        if !self.acting_role().can_manage_examiners() {
            return false;
        }
        self.passwords.protection = protection;
        self.audit("password-protection", protection.token().to_string());
        true
    }

    // -----------------------------------------------------------------------
    // Annotations and saved searches
    // -----------------------------------------------------------------------

    /// Whether an annotation fits the case's limits: a non-empty unused id, a
    /// resolvable target and text within [`MAX_ANNOTATION_TEXT_CHARS`].
    fn annotation_fits(&self, annotation: &Annotation) -> bool {
        if annotation.id.is_empty()
            || self
                .annotations
                .iter()
                .any(|existing| existing.id == annotation.id)
            || self.annotations.len() >= MAX_ANNOTATIONS
            || annotation.text.chars().count() > MAX_ANNOTATION_TEXT_CHARS
        {
            return false;
        }
        match annotation.target {
            AnnotationTarget::Event(index) => index < self.events.len(),
            AnnotationTarget::Offset { start, end } => start <= end,
            AnnotationTarget::Evidence(_) | AnnotationTarget::Password(_) => true,
        }
    }

    /// Add an annotation. The acting role must be allowed to modify the case,
    /// the id must be unused and the text within the cap; returns false
    /// otherwise.
    pub fn annotate(&mut self, annotation: Annotation) -> bool {
        if !self.acting_role().can_modify() || !self.annotation_fits(&annotation) {
            return false;
        }
        let id = annotation.id.clone();
        let target = annotation.target.summary();
        self.annotations.push(annotation);
        self.touch();
        self.audit("annotate", format!("{id} {target}"));
        true
    }

    /// Annotations in the order they were added. Every role may read them.
    pub fn annotations(&self) -> &[Annotation] {
        &self.annotations
    }

    /// Annotations attached to `target`, in the order they were added.
    pub fn annotations_for(&self, target: &AnnotationTarget) -> Vec<&Annotation> {
        self.annotations
            .iter()
            .filter(|annotation| &annotation.target == target)
            .collect()
    }

    /// Remove an annotation by id. The acting role must be allowed to modify
    /// the case.
    pub fn remove_annotation(&mut self, id: &str) -> Option<Annotation> {
        if !self.acting_role().can_modify() {
            return None;
        }
        let index = self
            .annotations
            .iter()
            .position(|annotation| annotation.id == id)?;
        let removed = self.annotations.remove(index);
        self.touch();
        self.audit("remove-annotation", removed.id.clone());
        Some(removed)
    }

    /// Star or unstar an annotation. Returns false when no annotation has that
    /// id or the acting role may not modify the case.
    pub fn set_starred(&mut self, id: &str, starred: bool) -> bool {
        if !self.acting_role().can_modify() {
            return false;
        }
        let Some(annotation) = self
            .annotations
            .iter_mut()
            .find(|annotation| annotation.id == id)
        else {
            return false;
        };
        annotation.starred = starred;
        let action = if starred {
            "star-annotation"
        } else {
            "unstar-annotation"
        };
        self.touch();
        self.audit(action, id.to_string());
        true
    }

    /// The starred annotations, in the order they were added.
    pub fn starred(&self) -> Vec<&Annotation> {
        self.annotations
            .iter()
            .filter(|annotation| annotation.starred)
            .collect()
    }

    /// Timeline events carrying an annotation tagged `tag`, in time order.
    ///
    /// An event is tagged when an annotation that targets it by index has
    /// `tag`.
    pub fn filter_events_by_tag(&self, tag: &str) -> Vec<&TimelineEvent> {
        let tagged: BTreeSet<usize> = self
            .annotations
            .iter()
            .filter(|annotation| annotation.tags.contains(tag))
            .filter_map(|annotation| match &annotation.target {
                AnnotationTarget::Event(index) => Some(*index),
                _ => None,
            })
            .collect();
        let mut events: Vec<&TimelineEvent> = self
            .events
            .iter()
            .enumerate()
            .filter(|(index, _)| tagged.contains(index))
            .map(|(_, event)| event)
            .collect();
        events.sort_by(|a, b| event_order(a, b));
        events
    }

    /// Save a named timeline query, replacing the query of an existing name.
    /// The acting role must be allowed to modify the case; returns false when
    /// denied, when the name is empty or when the limits are reached.
    pub fn save_search(&mut self, name: impl Into<String>, query: impl Into<String>) -> bool {
        if !self.acting_role().can_modify() {
            return false;
        }
        let name = name.into();
        let query = query.into();
        if name.is_empty() || query.chars().count() > MAX_SEARCH_QUERY_CHARS {
            return false;
        }
        match self
            .saved_searches
            .iter()
            .position(|search| search.name == name)
        {
            Some(index) => self.saved_searches[index].query = query,
            None if self.saved_searches.len() >= MAX_SAVED_SEARCHES => return false,
            None => self.saved_searches.push(SavedSearch {
                name: name.clone(),
                query,
            }),
        }
        self.touch();
        self.audit("save-search", name);
        true
    }

    /// Saved searches in the order they were saved. Every role may read them.
    pub fn saved_searches(&self) -> &[SavedSearch] {
        &self.saved_searches
    }

    /// Remove a saved search by name. The acting role must be allowed to
    /// modify the case.
    pub fn remove_search(&mut self, name: &str) -> Option<SavedSearch> {
        if !self.acting_role().can_modify() {
            return None;
        }
        let index = self
            .saved_searches
            .iter()
            .position(|search| search.name == name)?;
        let removed = self.saved_searches.remove(index);
        self.touch();
        self.audit("remove-search", removed.name.clone());
        Some(removed)
    }

    // -----------------------------------------------------------------------
    // Archive (JSONL) export and import
    // -----------------------------------------------------------------------

    /// Write the case as the JSONL archive documented at the top of this
    /// module.
    ///
    /// With a `passphrase` the password entries are encrypted at rest
    /// (PBKDF2-HMAC-SHA256, AES-256-CBC and an HMAC-SHA256 tag); without one an
    /// encrypted store that holds secrets is refused, because writing them in
    /// clear text would defeat the protection.
    pub fn save_archive(&self, path: &Path, passphrase: Option<&str>) -> io::Result<()> {
        let store = self.archive_password_store(passphrase)?;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{{\"record\":\"header\",\"format\":\"hexcraft-case-archive\",\"version\":{CASE_ARCHIVE_FORMAT_VERSION}}}"
        );
        let _ = writeln!(
            out,
            "{{\"record\":\"case\",\"name\":{},\"examiner\":{},\"notes\":{},\"created\":{},\"modified\":{}}}",
            quote_json(&self.name),
            quote_json(&self.examiner),
            quote_json(&self.notes),
            self.created,
            self.modified
        );
        for examiner in &self.examiners {
            let _ = writeln!(
                out,
                "{{\"record\":\"examiner\",\"id\":{},\"name\":{},\"role\":{},\"active\":{}}}",
                quote_json(&examiner.id),
                quote_json(&examiner.name),
                quote_json(examiner.role.token()),
                self.active_examiner.as_deref() == Some(examiner.id.as_str())
            );
        }
        for evidence in self.evidence.values() {
            let tags: Vec<String> = evidence.tags.iter().map(|tag| quote_json(tag)).collect();
            let hashes: Vec<String> = evidence
                .hashes
                .iter()
                .map(|(algorithm, digest)| {
                    format!(
                        "{{\"algorithm\":{},\"digest\":{}}}",
                        quote_json(algorithm_token(*algorithm)),
                        quote_json(digest)
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "{{\"record\":\"evidence\",\"id\":{},\"name\":{},\"source\":{},\"size\":{},\"acquired\":{},\"kind\":{},\"read_only\":{},\"notes\":{},\"tags\":[{}],\"hashes\":[{}]}}",
                quote_json(&evidence.id),
                quote_json(&evidence.name),
                quote_json(&evidence.source.to_string_lossy()),
                evidence.size,
                evidence.acquired,
                quote_json(evidence.kind.token()),
                evidence.read_only,
                quote_json(&evidence.notes),
                tags.join(","),
                hashes.join(",")
            );
        }
        for event in &self.events {
            let _ = writeln!(
                out,
                "{{\"record\":\"event\",\"timestamp\":{},\"source\":{},\"kind\":{},\"subject\":{},\"detail\":{}}}",
                event.timestamp,
                quote_json(&event.source),
                quote_json(event.kind.token()),
                quote_json(&event.subject),
                quote_json(&event.detail)
            );
        }
        for annotation in &self.annotations {
            let _ = writeln!(out, "{}", annotation_archive_record(annotation));
        }
        for search in &self.saved_searches {
            let _ = writeln!(
                out,
                "{{\"record\":\"saved-search\",\"name\":{},\"query\":{}}}",
                quote_json(&search.name),
                quote_json(&search.query)
            );
        }
        let _ = writeln!(out, "{store}");
        for (sequence, entry) in self.audit.iter().enumerate() {
            let _ = writeln!(
                out,
                "{{\"record\":\"audit\",\"seq\":{},\"timestamp\":{},\"actor\":{},\"action\":{},\"detail\":{},\"prev\":{},\"hash\":{}}}",
                sequence,
                entry.timestamp,
                quote_json(&entry.actor),
                quote_json(&entry.action),
                quote_json(&entry.detail),
                quote_json(&entry.prev_hash),
                quote_json(&entry.hash)
            );
        }
        let _ = writeln!(out, "{{\"record\":\"end\"}}");
        crate::fileio::write_file(path, out)
    }

    /// The `password-store` archive record.
    fn archive_password_store(&self, passphrase: Option<&str>) -> io::Result<String> {
        let entries: Vec<String> = self
            .passwords
            .entries
            .iter()
            .map(|entry| {
                format!(
                    "{{\"id\":{},\"subject\":{},\"username\":{},\"secret\":{},\"source\":{},\"note\":{},\"recorded\":{},\"recorded_by\":{}}}",
                    quote_json(&entry.id),
                    quote_json(&entry.subject),
                    quote_json(&entry.username),
                    quote_json(&entry.secret),
                    quote_json(&entry.source),
                    quote_json(&entry.note),
                    entry.recorded,
                    quote_json(&entry.recorded_by)
                )
            })
            .collect();
        let entries_json = format!("[{}]", entries.join(","));
        match passphrase {
            Some(passphrase) => {
                let sealed = seal_secret_store(&entries_json, passphrase)?;
                Ok(format!(
                    "{{\"record\":\"password-store\",\"protection\":\"encrypted\",\"kdf\":\"pbkdf2-hmac-sha256\",\"salt\":{},\"iterations\":{},\"iv\":{},\"ciphertext\":{},\"tag\":{}}}",
                    quote_json(&hex_lower(&sealed.salt)),
                    sealed.iterations,
                    quote_json(&hex_lower(&sealed.iv)),
                    quote_json(&hex_lower(&sealed.ciphertext)),
                    quote_json(&hex_lower(&sealed.tag))
                ))
            }
            None => {
                if self.passwords.protection == SecretProtection::Encrypted
                    && !self.passwords.entries.is_empty()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "the password store is encrypted: save_archive needs a passphrase",
                    ));
                }
                Ok(format!(
                    "{{\"record\":\"password-store\",\"protection\":{},\"entries\":{entries_json}}}",
                    quote_json(self.passwords.protection.token())
                ))
            }
        }
    }

    /// Read an archive written by [`Self::save_archive`].
    pub fn load_archive(path: &Path, passphrase: Option<&str>) -> io::Result<Self> {
        Ok(Self::load_archive_reporting(path, passphrase)?.0)
    }

    /// Like [`Self::load_archive`], also returning a warning for every unknown
    /// record or field that was skipped.
    pub fn load_archive_reporting(
        path: &Path,
        passphrase: Option<&str>,
    ) -> io::Result<(Self, Vec<String>)> {
        let text = read_case_text(path)?;
        let mut case = Case::default();
        let mut warnings = Vec::new();
        let mut header_seen = false;
        let mut ended = false;
        for (index, raw) in text.lines().enumerate() {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if ended {
                return Err(line_error(number, "record after 'end'"));
            }
            let value = parse_json(line)
                .map_err(|reason| line_error(number, &format!("invalid JSON: {reason}")))?;
            if !matches!(&value, JsonValue::Object(_)) {
                return Err(line_error(number, "each line must be a JSON object"));
            }
            let record = value
                .get("record")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| line_error(number, "record without a \"record\" name"))?;
            match record {
                "header" => {
                    let format = value.get("format").and_then(JsonValue::as_str);
                    if format != Some("hexcraft-case-archive") {
                        return Err(line_error(number, "not a hexcraft case archive"));
                    }
                    let version = value
                        .get("version")
                        .and_then(JsonValue::as_u64)
                        .ok_or_else(|| line_error(number, "header without a version"))?;
                    if version != CASE_ARCHIVE_FORMAT_VERSION as u64 {
                        return Err(line_error(
                            number,
                            &format!(
                                "unsupported archive version {version}, expected {CASE_ARCHIVE_FORMAT_VERSION}"
                            ),
                        ));
                    }
                    header_seen = true;
                }
                "case" => {
                    case.name = json_string(&value, "name", number)?;
                    case.examiner = json_string(&value, "examiner", number)?;
                    case.notes = value
                        .get("notes")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string();
                    case.created = json_i64(&value, "created", number)?;
                    case.modified = json_i64(&value, "modified", number)?;
                }
                "examiner" => {
                    let id = json_string(&value, "id", number)?;
                    if case.examiners.iter().any(|examiner| examiner.id == id) {
                        return Err(line_error(number, &format!("duplicate examiner id {id:?}")));
                    }
                    let name = json_string(&value, "name", number)?;
                    let role_token = json_string(&value, "role", number)?;
                    let role = ExaminerRole::from_token(&role_token).ok_or_else(|| {
                        line_error(number, &format!("unknown examiner role {role_token:?}"))
                    })?;
                    let active = value
                        .get("active")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    if active {
                        case.active_examiner = Some(id.clone());
                    }
                    case.examiners.push(Examiner::new(id, name, role));
                }
                "evidence" => {
                    let id = json_string(&value, "id", number)?;
                    if case.evidence.contains_key(&id) {
                        return Err(line_error(number, &format!("duplicate evidence id {id:?}")));
                    }
                    let kind_token = json_string(&value, "kind", number)?;
                    let kind = EvidenceKind::from_token(&kind_token).ok_or_else(|| {
                        line_error(number, &format!("unknown evidence kind {kind_token:?}"))
                    })?;
                    let mut evidence = Evidence {
                        id: id.clone(),
                        name: json_string(&value, "name", number)?,
                        source: PathBuf::from(json_string(&value, "source", number)?),
                        size: json_u64(&value, "size", number)?,
                        acquired: json_i64(&value, "acquired", number)?,
                        hashes: Vec::new(),
                        kind,
                        read_only: value
                            .get("read_only")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false),
                        tags: BTreeSet::new(),
                        notes: value
                            .get("notes")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    };
                    for tag in value
                        .get("tags")
                        .and_then(JsonValue::as_array)
                        .unwrap_or_default()
                    {
                        if let Some(tag) = tag.as_str() {
                            evidence.tags.insert(tag.to_string());
                        }
                    }
                    for hash in value
                        .get("hashes")
                        .and_then(JsonValue::as_array)
                        .unwrap_or_default()
                    {
                        let algorithm_token = hash
                            .get("algorithm")
                            .and_then(JsonValue::as_str)
                            .ok_or_else(|| {
                                line_error(number, "evidence hash without an algorithm")
                            })?;
                        let algorithm = algorithm_from_token(algorithm_token).ok_or_else(|| {
                            line_error(
                                number,
                                &format!("unknown hash algorithm {algorithm_token:?}"),
                            )
                        })?;
                        let digest = hash
                            .get("digest")
                            .and_then(JsonValue::as_str)
                            .ok_or_else(|| line_error(number, "evidence hash without a digest"))?;
                        evidence.hashes.push((algorithm, digest.to_string()));
                    }
                    case.evidence.insert(id, evidence);
                }
                "event" => {
                    let kind_token = json_string(&value, "kind", number)?;
                    let kind = EventKind::from_token(&kind_token).ok_or_else(|| {
                        line_error(number, &format!("unknown event kind {kind_token:?}"))
                    })?;
                    case.events.push(TimelineEvent {
                        timestamp: json_i64(&value, "timestamp", number)?,
                        source: json_string(&value, "source", number)?,
                        kind,
                        subject: json_string(&value, "subject", number)?,
                        detail: value
                            .get("detail")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    });
                }
                "annotation" => {
                    if case.annotations.len() >= MAX_ANNOTATIONS {
                        return Err(line_error(
                            number,
                            &format!("more than {MAX_ANNOTATIONS} annotations"),
                        ));
                    }
                    let id = json_string(&value, "id", number)?;
                    if case
                        .annotations
                        .iter()
                        .any(|annotation| annotation.id == id)
                    {
                        return Err(line_error(
                            number,
                            &format!("duplicate annotation id {id:?}"),
                        ));
                    }
                    let target_value = value
                        .get("target")
                        .ok_or_else(|| line_error(number, "annotation without a target"))?;
                    let kind = target_value
                        .get("kind")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| line_error(number, "annotation target without a kind"))?;
                    let target = match kind {
                        "evidence" => {
                            AnnotationTarget::Evidence(json_string(target_value, "id", number)?)
                        }
                        "event" => {
                            let index: usize = json_u64(target_value, "index", number)?
                                .try_into()
                                .map_err(|_| line_error(number, "event index too large"))?;
                            if index >= case.events.len() {
                                return Err(line_error(
                                    number,
                                    &format!("annotation for unknown event index {index}"),
                                ));
                            }
                            AnnotationTarget::Event(index)
                        }
                        "offset" => {
                            let start = json_u64(target_value, "start", number)?;
                            let end = json_u64(target_value, "end", number)?;
                            if end < start {
                                return Err(line_error(
                                    number,
                                    "offset range ends before it starts",
                                ));
                            }
                            AnnotationTarget::Offset { start, end }
                        }
                        "password" => {
                            AnnotationTarget::Password(json_string(target_value, "id", number)?)
                        }
                        other => {
                            return Err(line_error(
                                number,
                                &format!("unknown annotation target {other:?}"),
                            ));
                        }
                    };
                    let text = json_string(&value, "text", number)?;
                    if text.chars().count() > MAX_ANNOTATION_TEXT_CHARS {
                        return Err(line_error(
                            number,
                            &format!(
                                "annotation text longer than {MAX_ANNOTATION_TEXT_CHARS} characters"
                            ),
                        ));
                    }
                    let mut tags = BTreeSet::new();
                    for tag in value
                        .get("tags")
                        .and_then(JsonValue::as_array)
                        .unwrap_or_default()
                    {
                        if let Some(tag) = tag.as_str() {
                            tags.insert(tag.to_string());
                        }
                    }
                    case.annotations.push(Annotation {
                        id,
                        target,
                        text,
                        tags,
                        color: value
                            .get("color")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        author: value
                            .get("author")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        created: json_i64(&value, "created", number)?,
                        starred: value
                            .get("starred")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false),
                    });
                }
                "saved-search" => {
                    let name = json_string(&value, "name", number)?;
                    if case.saved_searches.len() >= MAX_SAVED_SEARCHES {
                        return Err(line_error(
                            number,
                            &format!("more than {MAX_SAVED_SEARCHES} saved searches"),
                        ));
                    }
                    if case.saved_searches.iter().any(|search| search.name == name) {
                        return Err(line_error(
                            number,
                            &format!("duplicate saved search {name:?}"),
                        ));
                    }
                    let query = json_string(&value, "query", number)?;
                    if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
                        return Err(line_error(
                            number,
                            &format!(
                                "saved search query longer than {MAX_SEARCH_QUERY_CHARS} characters"
                            ),
                        ));
                    }
                    case.saved_searches.push(SavedSearch { name, query });
                }
                "password-store" => {
                    let protection_token = value
                        .get("protection")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("plain");
                    let protection =
                        SecretProtection::from_token(protection_token).ok_or_else(|| {
                            line_error(
                                number,
                                &format!("unknown password protection {protection_token:?}"),
                            )
                        })?;
                    case.passwords.protection = protection;
                    let entries_value = match value.get("ciphertext") {
                        Some(_) => {
                            let passphrase = passphrase.ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "line {number}: the password store is encrypted; a passphrase is required"
                                    ),
                                )
                            })?;
                            let sealed = SealedSecretStore {
                                salt: json_hex(&value, "salt", number)?,
                                iterations: json_u64(&value, "iterations", number)?
                                    .try_into()
                                    .map_err(|_| line_error(number, "iteration count too large"))?,
                                iv: json_hex(&value, "iv", number)?
                                    .try_into()
                                    .map_err(|_| line_error(number, "the IV must be 16 bytes"))?,
                                ciphertext: json_hex(&value, "ciphertext", number)?,
                                tag: json_hex(&value, "tag", number)?,
                            };
                            let plaintext = open_secret_store(&sealed, passphrase)
                                .map_err(|error| line_error(number, &error.to_string()))?;
                            parse_json(&plaintext).map_err(|reason| {
                                line_error(number, &format!("invalid password entries: {reason}"))
                            })?
                        }
                        None => value
                            .get("entries")
                            .cloned()
                            .unwrap_or(JsonValue::Array(Vec::new())),
                    };
                    let JsonValue::Array(entries) = entries_value else {
                        return Err(line_error(number, "\"entries\" must be an array"));
                    };
                    for entry in entries {
                        let id = entry
                            .get("id")
                            .and_then(JsonValue::as_str)
                            .ok_or_else(|| line_error(number, "password entry without an id"))?
                            .to_string();
                        if case
                            .passwords
                            .entries
                            .iter()
                            .any(|existing| existing.id == id)
                        {
                            return Err(line_error(
                                number,
                                &format!("duplicate password id {id:?}"),
                            ));
                        }
                        let mut password = PasswordEntry::new(
                            id,
                            entry
                                .get("subject")
                                .and_then(JsonValue::as_str)
                                .unwrap_or_default(),
                            entry
                                .get("username")
                                .and_then(JsonValue::as_str)
                                .unwrap_or_default(),
                            entry
                                .get("secret")
                                .and_then(JsonValue::as_str)
                                .unwrap_or_default(),
                            entry
                                .get("source")
                                .and_then(JsonValue::as_str)
                                .unwrap_or_default(),
                        );
                        password.note = entry
                            .get("note")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string();
                        password.recorded = entry
                            .get("recorded")
                            .and_then(JsonValue::as_i64)
                            .unwrap_or(0);
                        password.recorded_by = entry
                            .get("recorded_by")
                            .and_then(JsonValue::as_str)
                            .unwrap_or_default()
                            .to_string();
                        case.passwords.entries.push(password);
                    }
                }
                "audit" => {
                    let timestamp = json_i64(&value, "timestamp", number)?;
                    let actor = value
                        .get("actor")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let action = json_string(&value, "action", number)?;
                    let detail = value
                        .get("detail")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let stored_prev = value
                        .get("prev")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let stored_hash = json_string(&value, "hash", number)?;
                    let sequence = case.audit.len();
                    let prev_hash = case
                        .audit
                        .last()
                        .map(|entry| entry.hash.clone())
                        .unwrap_or_default();
                    if stored_prev != prev_hash {
                        return Err(line_error(
                            number,
                            "audit prev_hash does not match the previous entry",
                        ));
                    }
                    let entry = chain_audit_entry(
                        sequence, &prev_hash, timestamp, &actor, &action, &detail,
                    );
                    if stored_hash != entry.hash {
                        return Err(line_error(
                            number,
                            "audit hash does not match the chained hash",
                        ));
                    }
                    case.audit.push(entry);
                }
                "end" => {
                    fields(&[], 0, number, "end")?;
                    ended = true;
                }
                other => warnings.push(format!("line {number}: ignoring unknown record {other:?}")),
            }
        }
        if !header_seen {
            return Err(line_error(1, "missing archive header"));
        }
        if !ended {
            return Err(line_error(
                text.lines().count() + 1,
                "archive ends without an 'end' record",
            ));
        }
        Ok((case, warnings))
    }

    // -----------------------------------------------------------------------
    // Audit verification and export
    // -----------------------------------------------------------------------

    /// Index of the first audit entry whose chain is broken, if any.
    pub fn audit_chain_break(&self) -> Option<usize> {
        let mut prev_hash = String::new();
        for (sequence, entry) in self.audit.iter().enumerate() {
            if entry.prev_hash != prev_hash {
                return Some(sequence);
            }
            let expected = audit_hash(
                &prev_hash,
                sequence,
                entry.timestamp,
                &entry.actor,
                &entry.action,
                &entry.detail,
            );
            if entry.hash != expected {
                return Some(sequence);
            }
            prev_hash = entry.hash.clone();
        }
        None
    }

    /// Whether every audit entry still matches the chained hash.
    pub fn verify_audit(&self) -> bool {
        self.audit_chain_break().is_none()
    }

    /// The evidence list as CSV, one row per item in id order.
    ///
    /// Columns: `id,name,source,size,acquired,kind,read_only,notes,tags,hashes`.
    /// Tags are separated by `;` and hashes are `algorithm=digest` pairs.
    pub fn evidence_csv(&self) -> String {
        let mut out =
            String::from("id,name,source,size,acquired,kind,read_only,notes,tags,hashes\n");
        for evidence in self.evidence.values() {
            let tags: Vec<&str> = evidence.tags.iter().map(String::as_str).collect();
            let hashes: Vec<String> = evidence
                .hashes
                .iter()
                .map(|(algorithm, digest)| format!("{}={digest}", algorithm_token(*algorithm)))
                .collect();
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{}",
                csv_field(&evidence.id),
                csv_field(&evidence.name),
                csv_field(&evidence.source.to_string_lossy()),
                evidence.size,
                evidence.acquired,
                csv_field(evidence.kind.token()),
                evidence.read_only,
                csv_field(&evidence.notes),
                csv_field(&tags.join(";")),
                csv_field(&hashes.join(";"))
            );
        }
        out
    }

    /// The timeline as CSV, one row per event in time order.
    ///
    /// Columns: `timestamp,source,kind,subject,detail`.
    pub fn timeline_csv(&self) -> String {
        let mut out = String::from("timestamp,source,kind,subject,detail\n");
        for event in self.timeline_sorted() {
            push_event_csv(&mut out, event);
        }
        out
    }

    /// The audit log as CSV, one row per entry in chain order.
    ///
    /// Columns: `seq,timestamp,actor,action,detail,prev,hash`.
    pub fn audit_csv(&self) -> String {
        let mut out = String::from("seq,timestamp,actor,action,detail,prev,hash\n");
        for (sequence, entry) in self.audit.iter().enumerate() {
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{}",
                sequence,
                entry.timestamp,
                csv_field(&entry.actor),
                csv_field(&entry.action),
                csv_field(&entry.detail),
                csv_field(&entry.prev_hash),
                csv_field(&entry.hash)
            );
        }
        out
    }

    /// The audit log as compact JSON objects, one per line.
    pub fn audit_jsonl(&self) -> String {
        let mut out = String::new();
        for (sequence, entry) in self.audit.iter().enumerate() {
            let _ = writeln!(
                out,
                "{{\"seq\":{},\"timestamp\":{},\"actor\":{},\"action\":{},\"detail\":{},\"prev\":{},\"hash\":{}}}",
                sequence,
                entry.timestamp,
                quote_json(&entry.actor),
                quote_json(&entry.action),
                quote_json(&entry.detail),
                quote_json(&entry.prev_hash),
                quote_json(&entry.hash)
            );
        }
        out
    }

    /// Append the newest audit entry to the JSONL log at `path`.
    ///
    /// An absent file receives the whole log. An existing file is extended
    /// only when its last line carries the hash the newest entry chains from,
    /// so a log edited elsewhere is never silently continued; returns whether
    /// a line was appended.
    pub fn append_audit_log(&self, path: &Path) -> io::Result<bool> {
        let Some(newest) = self.audit.last() else {
            return Ok(false);
        };
        if !path.exists() {
            crate::fileio::write_file(path, self.audit_jsonl())?;
            return Ok(true);
        }
        let text = std::fs::read_to_string(path)?;
        let last = text.lines().rev().find(|line| !line.trim().is_empty());
        let last_hash = last.and_then(|line| json_string_field(line, "hash"));
        if last_hash.as_deref() != Some(newest.prev_hash.as_str()) {
            return Ok(false);
        }
        let mut line = String::new();
        let _ = writeln!(
            line,
            "{{\"seq\":{},\"timestamp\":{},\"actor\":{},\"action\":{},\"detail\":{},\"prev\":{},\"hash\":{}}}",
            self.audit.len() - 1,
            newest.timestamp,
            quote_json(&newest.actor),
            quote_json(&newest.action),
            quote_json(&newest.detail),
            quote_json(&newest.prev_hash),
            quote_json(&newest.hash)
        );
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
        file.write_all(line.as_bytes())?;
        Ok(true)
    }

    /// Re-hash every evidence source and report `(id, matches recorded hashes)`
    /// in id order. A source that cannot be read does not match.
    pub fn verify_all(&self) -> Vec<(String, bool)> {
        self.evidence
            .values()
            .map(|evidence| {
                let verified = File::open(&evidence.source)
                    .and_then(|mut file| hash_reader(&mut file))
                    .map(|hashes| hashes == evidence.hashes)
                    .unwrap_or(false);
                (evidence.id.clone(), verified)
            })
            .collect()
    }

    /// Write the case to `path` in the versioned text format documented at
    /// the top of this module.
    ///
    /// This takes `&self`, so the save cannot be appended to the in-memory
    /// log; it is written as the last audit record of the saved file instead.
    /// Loading that file records the load in the returned case.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if self.passwords.protection == SecretProtection::Encrypted
            && !self.passwords.entries.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the password store is encrypted: use save_archive with a passphrase",
            ));
        }
        let actor = self
            .active_examiner
            .clone()
            .unwrap_or_else(|| self.examiner.clone());
        let sequence = self.audit.len();
        let prev_hash = self
            .audit
            .last()
            .map(|entry| entry.hash.clone())
            .unwrap_or_default();
        let save = chain_audit_entry(
            sequence,
            &prev_hash,
            now(),
            &actor,
            "save",
            &path.display().to_string(),
        );
        crate::fileio::write_file(path, self.serialize(Some(&save)))
    }

    /// Read a case written by [`Self::save`]. The returned case carries a
    /// `load` entry in its audit log.
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(Self::load_reporting(path)?.0)
    }

    /// Like [`Self::load`], also returning a warning for every unknown record
    /// or case field that was skipped.
    pub fn load_reporting(path: &Path) -> io::Result<(Self, Vec<String>)> {
        let text = read_case_text(path)?;
        let (mut case, warnings) = Self::parse(&text)?;
        case.audit("load", path.display().to_string());
        Ok((case, warnings))
    }

    /// The file contents [`Self::save`] writes, with `trailing_audit` appended
    /// to the log after the in-memory entries.
    fn serialize(&self, trailing_audit: Option<&AuditEntry>) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "hexcraft-case {CASE_FORMAT_VERSION}");
        let _ = writeln!(out, "case name {}", quote(&self.name));
        let _ = writeln!(out, "case examiner {}", quote(&self.examiner));
        let _ = writeln!(out, "case notes {}", quote(&self.notes));
        let _ = writeln!(out, "case created {}", self.created);
        let _ = writeln!(out, "case modified {}", self.modified);
        for examiner in &self.examiners {
            let _ = writeln!(
                out,
                "examiner {} {} {} {}",
                quote(&examiner.id),
                quote(&examiner.name),
                examiner.role.token(),
                self.active_examiner.as_deref() == Some(examiner.id.as_str())
            );
        }
        let _ = writeln!(
            out,
            "password-protection {}",
            quote(self.passwords.protection.token())
        );
        if self.passwords.protection == SecretProtection::Plain {
            for entry in &self.passwords.entries {
                let _ = writeln!(
                    out,
                    "password {} {} {} {} {} {} {} {}",
                    quote(&entry.id),
                    quote(&entry.subject),
                    quote(&entry.username),
                    quote(&entry.secret),
                    quote(&entry.source),
                    quote(&entry.note),
                    quote(&entry.recorded_by),
                    entry.recorded
                );
            }
        }
        for evidence in self.evidence.values() {
            let _ = writeln!(
                out,
                "evidence {} {} {} {} {} {} {} {}",
                quote(&evidence.id),
                quote(&evidence.name),
                quote(&evidence.source.to_string_lossy()),
                evidence.size,
                evidence.acquired,
                evidence.kind.token(),
                evidence.read_only,
                quote(&evidence.notes)
            );
            for tag in &evidence.tags {
                let _ = writeln!(out, "evidence-tag {} {}", quote(&evidence.id), quote(tag));
            }
            for (algorithm, digest) in &evidence.hashes {
                let _ = writeln!(
                    out,
                    "evidence-hash {} {} {}",
                    quote(&evidence.id),
                    quote(algorithm_token(*algorithm)),
                    quote(digest)
                );
            }
        }
        for event in &self.events {
            let _ = writeln!(
                out,
                "event {} {} {} {} {}",
                event.timestamp,
                quote(&event.source),
                quote(event.kind.token()),
                quote(&event.subject),
                quote(&event.detail)
            );
        }
        for annotation in &self.annotations {
            let (kind, target) = match &annotation.target {
                AnnotationTarget::Evidence(id) => ("evidence", quote(id)),
                AnnotationTarget::Event(index) => ("event", index.to_string()),
                AnnotationTarget::Offset { start, end } => ("offset", format!("{start} {end}")),
                AnnotationTarget::Password(id) => ("password", quote(id)),
            };
            let _ = writeln!(
                out,
                "annotation {} {} {} {} {} {} {} {}",
                quote(&annotation.id),
                kind,
                target,
                annotation.created,
                quote(&annotation.author),
                quote(&annotation.color),
                annotation.starred,
                quote(&annotation.text)
            );
            for tag in &annotation.tags {
                let _ = writeln!(
                    out,
                    "annotation-tag {} {}",
                    quote(&annotation.id),
                    quote(tag)
                );
            }
        }
        for search in &self.saved_searches {
            let _ = writeln!(
                out,
                "saved-search {} {}",
                quote(&search.name),
                quote(&search.query)
            );
        }
        for entry in self.audit.iter().chain(trailing_audit) {
            let _ = writeln!(
                out,
                "audit {} {} {} {} {} {}",
                entry.timestamp,
                quote(&entry.actor),
                quote(&entry.action),
                quote(&entry.detail),
                quote(&entry.prev_hash),
                quote(&entry.hash)
            );
        }
        let _ = writeln!(out, "end");
        out
    }

    /// Parse the format documented at the top of this module. Unknown records
    /// and case fields become warnings; everything else that does not make
    /// sense is an [`io::ErrorKind::InvalidData`] error naming its line.
    fn parse(text: &str) -> io::Result<(Self, Vec<String>)> {
        let mut case = Case::default();
        let mut warnings = Vec::new();
        let mut lines = text.lines().enumerate();

        let Some((_, header)) = lines.next() else {
            return Err(line_error(1, "empty file, expected 'hexcraft-case' header"));
        };
        let header = header.trim();
        let Some(version) = header.strip_prefix("hexcraft-case ") else {
            return Err(line_error(
                1,
                &format!("expected 'hexcraft-case <version>', found {header:?}"),
            ));
        };
        let version: u32 = version
            .trim()
            .parse()
            .map_err(|_| line_error(1, &format!("invalid format version {version:?}")))?;
        if version != CASE_FORMAT_VERSION {
            return Err(line_error(1, &version_message(version)));
        }

        let mut ended = false;
        for (index, raw) in lines {
            let number = index + 1;
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if ended {
                return Err(line_error(number, "record after 'end'"));
            }
            let tokens = tokenize(line).map_err(|reason| line_error(number, &reason))?;
            let Some(key) = tokens.first().map(String::as_str) else {
                continue;
            };
            match key {
                "case" => {
                    let fields = fields(&tokens, 2, number, key)?;
                    let value = fields[1].clone();
                    match fields[0].as_str() {
                        "name" => case.name = value,
                        "examiner" => case.examiner = value,
                        "notes" => case.notes = value,
                        "created" => case.created = parse_i64(&value, number, "created")?,
                        "modified" => case.modified = parse_i64(&value, number, "modified")?,
                        other => {
                            warnings.push(format!(
                                "line {number}: ignoring unknown case field {other:?}"
                            ));
                        }
                    }
                }
                "evidence" => {
                    let fields = fields(&tokens, 8, number, key)?;
                    let id = fields[0].clone();
                    if case.evidence.contains_key(&id) {
                        return Err(line_error(number, &format!("duplicate evidence id {id:?}")));
                    }
                    let kind = EvidenceKind::from_token(&fields[5]).ok_or_else(|| {
                        line_error(number, &format!("unknown evidence kind {:?}", fields[5]))
                    })?;
                    let evidence = Evidence {
                        id: id.clone(),
                        name: fields[1].clone(),
                        source: PathBuf::from(&fields[2]),
                        size: parse_u64(&fields[3], number, "size")?,
                        acquired: parse_i64(&fields[4], number, "acquired")?,
                        hashes: Vec::new(),
                        kind,
                        read_only: parse_bool(&fields[6], number, "read_only")?,
                        tags: BTreeSet::new(),
                        notes: fields[7].clone(),
                    };
                    case.evidence.insert(id, evidence);
                }
                "evidence-tag" => {
                    let fields = fields(&tokens, 2, number, key)?;
                    let evidence = case.evidence.get_mut(&fields[0]).ok_or_else(|| {
                        line_error(number, &format!("tag for unknown evidence {:?}", fields[0]))
                    })?;
                    evidence.tags.insert(fields[1].clone());
                }
                "evidence-hash" => {
                    let fields = fields(&tokens, 3, number, key)?;
                    let algorithm = algorithm_from_token(&fields[1]).ok_or_else(|| {
                        line_error(number, &format!("unknown hash algorithm {:?}", fields[1]))
                    })?;
                    let evidence = case.evidence.get_mut(&fields[0]).ok_or_else(|| {
                        line_error(
                            number,
                            &format!("hash for unknown evidence {:?}", fields[0]),
                        )
                    })?;
                    evidence.hashes.push((algorithm, fields[2].clone()));
                }
                "examiner" => {
                    let fields = fields(&tokens, 4, number, key)?;
                    let role = ExaminerRole::from_token(&fields[2]).ok_or_else(|| {
                        line_error(number, &format!("unknown examiner role {:?}", fields[2]))
                    })?;
                    let id = fields[0].clone();
                    if case.examiners.iter().any(|examiner| examiner.id == id) {
                        return Err(line_error(number, &format!("duplicate examiner id {id:?}")));
                    }
                    let active = parse_bool(&fields[3], number, "active")?;
                    case.examiners
                        .push(Examiner::new(id.clone(), fields[1].clone(), role));
                    if active {
                        case.active_examiner = Some(id);
                    }
                }
                "password-protection" => {
                    let fields = fields(&tokens, 1, number, key)?;
                    case.passwords.protection = SecretProtection::from_token(&fields[0])
                        .ok_or_else(|| {
                            line_error(
                                number,
                                &format!("unknown password protection {:?}", fields[0]),
                            )
                        })?;
                }
                "password" => {
                    let fields = fields(&tokens, 8, number, key)?;
                    if case
                        .passwords
                        .entries
                        .iter()
                        .any(|entry| entry.id == fields[0])
                    {
                        return Err(line_error(
                            number,
                            &format!("duplicate password id {:?}", fields[0]),
                        ));
                    }
                    let mut entry = PasswordEntry::new(
                        fields[0].clone(),
                        fields[1].clone(),
                        fields[2].clone(),
                        fields[3].clone(),
                        fields[4].clone(),
                    );
                    entry.note = fields[5].clone();
                    entry.recorded_by = fields[6].clone();
                    entry.recorded = parse_i64(&fields[7], number, "recorded")?;
                    case.passwords.entries.push(entry);
                }
                "event" => {
                    let fields = fields(&tokens, 5, number, key)?;
                    let kind = EventKind::from_token(&fields[2]).ok_or_else(|| {
                        line_error(number, &format!("unknown event kind {:?}", fields[2]))
                    })?;
                    case.events.push(TimelineEvent {
                        timestamp: parse_i64(&fields[0], number, "timestamp")?,
                        source: fields[1].clone(),
                        kind,
                        subject: fields[3].clone(),
                        detail: fields[4].clone(),
                    });
                }
                "annotation" => {
                    if case.annotations.len() >= MAX_ANNOTATIONS {
                        return Err(line_error(
                            number,
                            &format!("more than {MAX_ANNOTATIONS} annotations"),
                        ));
                    }
                    let id = tokens
                        .get(1)
                        .cloned()
                        .ok_or_else(|| line_error(number, "annotation without an id"))?;
                    if case
                        .annotations
                        .iter()
                        .any(|annotation| annotation.id == id)
                    {
                        return Err(line_error(
                            number,
                            &format!("duplicate annotation id {id:?}"),
                        ));
                    }
                    let kind = tokens.get(2).map(String::as_str).unwrap_or_default();
                    let (target, next) = match kind {
                        "evidence" => (
                            AnnotationTarget::Evidence(
                                annotation_field(&tokens, 3, number, "an evidence id")?.clone(),
                            ),
                            4,
                        ),
                        "event" => {
                            let index = parse_usize(
                                annotation_field(&tokens, 3, number, "an event index")?,
                                number,
                                "event index",
                            )?;
                            if index >= case.events.len() {
                                return Err(line_error(
                                    number,
                                    &format!("annotation for unknown event index {index}"),
                                ));
                            }
                            (AnnotationTarget::Event(index), 4)
                        }
                        "offset" => {
                            let start = parse_u64(
                                annotation_field(&tokens, 3, number, "an offset start")?,
                                number,
                                "offset start",
                            )?;
                            let end = parse_u64(
                                annotation_field(&tokens, 4, number, "an offset end")?,
                                number,
                                "offset end",
                            )?;
                            if end < start {
                                return Err(line_error(
                                    number,
                                    "offset range ends before it starts",
                                ));
                            }
                            (AnnotationTarget::Offset { start, end }, 5)
                        }
                        "password" => (
                            AnnotationTarget::Password(
                                annotation_field(&tokens, 3, number, "a password id")?.clone(),
                            ),
                            4,
                        ),
                        other => {
                            return Err(line_error(
                                number,
                                &format!("unknown annotation target {other:?}"),
                            ));
                        }
                    };
                    // After the target: created, author, color, starred, text.
                    let tail = tokens.get(next..).unwrap_or(&[]);
                    if tail.len() != ANNOTATION_TAIL_FIELDS {
                        return Err(line_error(
                            number,
                            &format!(
                                "annotation record takes {} fields, found {}",
                                next + ANNOTATION_TAIL_FIELDS - 1,
                                tokens.len() - 1
                            ),
                        ));
                    }
                    let created = parse_i64(&tail[0], number, "created")?;
                    let starred = parse_bool(&tail[3], number, "starred")?;
                    let text = tail[4].clone();
                    if text.chars().count() > MAX_ANNOTATION_TEXT_CHARS {
                        return Err(line_error(
                            number,
                            &format!(
                                "annotation text longer than {MAX_ANNOTATION_TEXT_CHARS} characters"
                            ),
                        ));
                    }
                    case.annotations.push(Annotation {
                        id,
                        target,
                        text,
                        tags: BTreeSet::new(),
                        color: tail[2].clone(),
                        author: tail[1].clone(),
                        created,
                        starred,
                    });
                }
                "annotation-tag" => {
                    let fields = fields(&tokens, 2, number, key)?;
                    let annotation = case
                        .annotations
                        .iter_mut()
                        .find(|annotation| annotation.id == fields[0])
                        .ok_or_else(|| {
                            line_error(
                                number,
                                &format!("tag for unknown annotation {:?}", fields[0]),
                            )
                        })?;
                    annotation.tags.insert(fields[1].clone());
                }
                "saved-search" => {
                    let fields = fields(&tokens, 2, number, key)?;
                    if case.saved_searches.len() >= MAX_SAVED_SEARCHES {
                        return Err(line_error(
                            number,
                            &format!("more than {MAX_SAVED_SEARCHES} saved searches"),
                        ));
                    }
                    if case
                        .saved_searches
                        .iter()
                        .any(|search| search.name == fields[0])
                    {
                        return Err(line_error(
                            number,
                            &format!("duplicate saved search {:?}", fields[0]),
                        ));
                    }
                    if fields[1].chars().count() > MAX_SEARCH_QUERY_CHARS {
                        return Err(line_error(
                            number,
                            &format!(
                                "saved search query longer than {MAX_SEARCH_QUERY_CHARS} characters"
                            ),
                        ));
                    }
                    case.saved_searches.push(SavedSearch {
                        name: fields[0].clone(),
                        query: fields[1].clone(),
                    });
                }
                "audit" => {
                    if tokens.len() == 4 {
                        // Three-field record from an older file: the actor
                        // is unknown, so the chain is recomputed.
                        let timestamp = parse_i64(&tokens[1], number, "timestamp")?;
                        let action = tokens[2].clone();
                        let detail = tokens[3].clone();
                        let actor = String::new();
                        let sequence = case.audit.len();
                        let prev_hash = case
                            .audit
                            .last()
                            .map(|entry| entry.hash.clone())
                            .unwrap_or_default();
                        let entry = chain_audit_entry(
                            sequence, &prev_hash, timestamp, &actor, &action, &detail,
                        );
                        case.audit.push(entry);
                    } else if tokens.len() == 7 {
                        let timestamp = parse_i64(&tokens[1], number, "timestamp")?;
                        let actor = tokens[2].clone();
                        let action = tokens[3].clone();
                        let detail = tokens[4].clone();
                        let stored_prev = tokens[5].clone();
                        let stored_hash = tokens[6].clone();
                        let sequence = case.audit.len();
                        let prev_hash = case
                            .audit
                            .last()
                            .map(|entry| entry.hash.clone())
                            .unwrap_or_default();
                        if stored_prev != prev_hash {
                            return Err(line_error(
                                number,
                                "audit prev_hash does not match the previous entry",
                            ));
                        }
                        let entry = chain_audit_entry(
                            sequence, &prev_hash, timestamp, &actor, &action, &detail,
                        );
                        if stored_hash != entry.hash {
                            return Err(line_error(
                                number,
                                "audit hash does not match the chained hash",
                            ));
                        }
                        case.audit.push(entry);
                    } else {
                        return Err(line_error(
                            number,
                            &format!(
                                "audit record takes 3 or 6 fields, found {}",
                                tokens.len() - 1
                            ),
                        ));
                    }
                }
                "end" => {
                    fields(&tokens, 0, number, key)?;
                    ended = true;
                }
                other => warnings.push(format!("line {number}: ignoring unknown record {other:?}")),
            }
        }
        if !ended {
            return Err(line_error(
                text.lines().count() + 1,
                "file ends without an 'end' record",
            ));
        }
        Ok((case, warnings))
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "Case: {}", self.name);
        let _ = writeln!(out, "Examiner: {}", self.examiner);
        let _ = writeln!(out, "Created: {}", format_unix_time(self.created));
        let _ = writeln!(out, "Notes: {}", self.notes);
        let _ = writeln!(out);
        let _ = writeln!(out, "Evidence ({}):", self.evidence.len());
        for evidence in self.evidence.values() {
            let _ = writeln!(out, "  {}", evidence.summary());
            let _ = writeln!(out, "    source: {}", evidence.source.display());
            let _ = writeln!(out, "    read-only: {}", evidence.read_only);
            for (algorithm, digest) in &evidence.hashes {
                let _ = writeln!(out, "    {}: {digest}", algorithm.label());
            }
            if !evidence.notes.is_empty() {
                let _ = writeln!(out, "    notes: {}", evidence.notes);
            }
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "Timeline ({}):", self.events.len());
        for event in self.timeline_sorted() {
            let _ = writeln!(
                out,
                "  {}  {}  {}  {}  {}",
                format_unix_time(event.timestamp),
                event.source,
                event.kind.label(),
                event.subject,
                event.detail
            );
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "Annotations ({}):", self.annotations.len());
        for annotation in &self.annotations {
            let _ = writeln!(out, "  {}", annotation.summary());
            let _ = writeln!(out, "    {}", annotation.text);
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "Saved searches ({}):", self.saved_searches.len());
        for search in &self.saved_searches {
            let _ = writeln!(out, "  {}: {}", search.name, search.query);
        }
        out
    }

    pub fn to_html(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html>");
        let _ = writeln!(out, "<html><head><meta charset=\"utf-8\">");
        let _ = writeln!(out, "<title>Case: {}</title>", escape_html(&self.name));
        let _ = writeln!(
            out,
            "<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}\
             h1{{font-size:1.4rem}}h2{{font-size:1.1rem;margin-top:2rem}}\
             table{{border-collapse:collapse;margin:1rem 0}}\
             th,td{{border:1px solid #bbb;padding:.3rem .6rem;text-align:left;vertical-align:top}}\
             code{{font-family:ui-monospace,monospace}}thead{{background:#eee}}</style>"
        );
        let _ = writeln!(out, "</head><body>");
        let _ = writeln!(out, "<h1>Case: {}</h1>", escape_html(&self.name));
        let _ = writeln!(
            out,
            "<p><b>Examiner:</b> {}<br><b>Created:</b> {}<br><b>Notes:</b> {}</p>",
            escape_html(&self.examiner),
            format_unix_time(self.created),
            escape_html(&self.notes)
        );

        let _ = writeln!(out, "<h2>Evidence ({})</h2>", self.evidence.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Name</th><th>Kind</th><th>Size</th>\
             <th>Acquired</th><th>Read-only</th><th>Source</th><th>Tags</th>\
             <th>Hashes</th><th>Notes</th></tr></thead><tbody>"
        );
        for evidence in self.evidence.values() {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&evidence.id),
                escape_html(&evidence.name),
                escape_html(evidence.kind.label()),
                evidence.size,
                format_unix_time(evidence.acquired),
                if evidence.read_only { "yes" } else { "no" },
                escape_html(&evidence.source.display().to_string()),
                escape_tags(&evidence.tags),
                escape_hashes(&evidence.hashes),
                escape_html(&evidence.notes)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(out, "<h2>Timeline ({})</h2>", self.events.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Time</th><th>Source</th><th>Kind</th>\
             <th>Subject</th><th>Detail</th></tr></thead><tbody>"
        );
        for event in self.timeline_sorted() {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                format_unix_time(event.timestamp),
                escape_html(&event.source),
                escape_html(event.kind.label()),
                escape_html(&event.subject),
                escape_html(&event.detail)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(out, "<h2>Annotations ({})</h2>", self.annotations.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Target</th><th>Starred</th><th>Tags</th>\
             <th>Color</th><th>Author</th><th>Created</th><th>Text</th></tr></thead><tbody>"
        );
        for annotation in &self.annotations {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td>{}</td></tr>",
                escape_html(&annotation.id),
                escape_html(&annotation.target.summary()),
                if annotation.starred { "yes" } else { "no" },
                escape_tags(&annotation.tags),
                escape_html(&annotation.color),
                escape_html(&annotation.author),
                format_unix_time(annotation.created),
                escape_html(&annotation.text)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(
            out,
            "<h2>Saved searches ({})</h2>",
            self.saved_searches.len()
        );
        let _ = writeln!(
            out,
            "<table><thead><tr><th>Name</th><th>Query</th></tr></thead><tbody>"
        );
        for search in &self.saved_searches {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td></tr>",
                escape_html(&search.name),
                escape_html(&search.query)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        let _ = writeln!(out, "</body></html>");
        out
    }

    /// Write a self-contained package a reviewer can open without HexCraft.
    ///
    /// The directory holds `index.html` (metadata, evidence, sortable
    /// timeline, passwords with the secrets redacted, examiners, annotations
    /// and the audit chain result), `events.csv`, `audit.jsonl`,
    /// `evidence.csv`, `annotations.jsonl` and a `manifest.json` listing
    /// every file but itself with its size and SHA-256. At most
    /// [`MAX_PORTABLE_EVENTS`] events and [`MAX_PORTABLE_ANNOTATIONS`]
    /// annotations are exported. The output is deterministic: the same case
    /// writes the same bytes.
    pub fn export_portable(&self, directory: &Path) -> io::Result<PortableCase> {
        std::fs::create_dir_all(directory)?;

        let mut events: Vec<(usize, &TimelineEvent)> = self.events.iter().enumerate().collect();
        events.sort_by(|(_, a), (_, b)| event_order(a, b));
        events.truncate(MAX_PORTABLE_EVENTS);
        let annotations: Vec<&Annotation> = self
            .annotations
            .iter()
            .take(MAX_PORTABLE_ANNOTATIONS)
            .collect();

        let mut contents: Vec<(&str, String)> = vec![
            ("annotations.jsonl", annotations_jsonl(&annotations)),
            ("audit.jsonl", self.audit_jsonl()),
            ("events.csv", events_csv(&events)),
            ("evidence.csv", self.evidence_csv()),
            ("index.html", self.portable_html(&events, &annotations)),
        ];
        contents.sort_by_key(|(a, _)| *a);

        let mut files = Vec::with_capacity(contents.len() + 1);
        for (name, content) in &contents {
            std::fs::write(directory.join(name), content)?;
            files.push(portable_file(name, content));
        }
        let manifest = portable_manifest(&self.name, &files);
        std::fs::write(directory.join("manifest.json"), &manifest)?;
        files.push(portable_file("manifest.json", &manifest));
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let total_bytes = files.iter().map(|file| file.size).sum();
        Ok(PortableCase {
            directory: directory.to_path_buf(),
            files,
            total_bytes,
        })
    }

    /// The `index.html` of a portable package. `events` are the exported
    /// events with their index in [`Case::events`], and `annotations` the
    /// exported annotations.
    fn portable_html(
        &self,
        events: &[(usize, &TimelineEvent)],
        annotations: &[&Annotation],
    ) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "<!DOCTYPE html>");
        let _ = writeln!(out, "<html><head><meta charset=\"utf-8\">");
        let _ = writeln!(
            out,
            "<title>Portable case: {}</title>",
            escape_html(&self.name)
        );
        let _ = writeln!(
            out,
            "<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222;max-width:90rem}}\
             h1{{font-size:1.4rem}}h2{{font-size:1.1rem;margin-top:2rem}}\
             table{{border-collapse:collapse;margin:1rem 0}}\
             th,td{{border:1px solid #bbb;padding:.3rem .6rem;text-align:left;vertical-align:top}}\
             code{{font-family:ui-monospace,monospace}}thead{{background:#eee}}\
             table.sortable th{{cursor:pointer}}table.sortable th:hover{{background:#ddd}}\
             .ok{{color:#0a6}}.bad{{color:#a00;font-weight:bold}}.muted{{color:#666}}</style>"
        );
        let _ = writeln!(out, "</head><body>");
        let _ = writeln!(out, "<h1>Case: {}</h1>", escape_html(&self.name));
        let _ = writeln!(
            out,
            "<p><b>Examiner:</b> {}<br><b>Created:</b> {}<br><b>Modified:</b> {}<br><b>Notes:</b> {}</p>",
            escape_html(&self.examiner),
            format_unix_time(self.created),
            format_unix_time(self.modified),
            escape_html(&self.notes)
        );

        let _ = writeln!(out, "<h2>Audit chain</h2>");
        match self.audit_chain_break() {
            None => {
                let _ = writeln!(
                    out,
                    "<p class=\"ok\">Verified: {} entries, chain intact.</p>",
                    self.audit.len()
                );
            }
            Some(index) => {
                let _ = writeln!(
                    out,
                    "<p class=\"bad\">BROKEN at entry {index}: the chain does not verify.</p>"
                );
            }
        }

        let _ = writeln!(out, "<h2>Evidence ({})</h2>", self.evidence.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Name</th><th>Kind</th><th>Size</th>\
             <th>Acquired</th><th>Read-only</th><th>Source</th><th>Tags</th>\
             <th>Hashes</th><th>Notes</th></tr></thead><tbody>"
        );
        for evidence in self.evidence.values() {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&evidence.id),
                escape_html(&evidence.name),
                escape_html(evidence.kind.label()),
                evidence.size,
                format_unix_time(evidence.acquired),
                if evidence.read_only { "yes" } else { "no" },
                escape_html(&evidence.source.display().to_string()),
                escape_tags(&evidence.tags),
                escape_hashes(&evidence.hashes),
                escape_html(&evidence.notes)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(
            out,
            "<h2>Timeline ({} of {})</h2>",
            events.len(),
            self.events.len()
        );
        if events.len() < self.events.len() {
            let _ = writeln!(
                out,
                "<p class=\"muted\">Only the first {MAX_PORTABLE_EVENTS} events in time order are exported.</p>"
            );
        }
        let _ = writeln!(
            out,
            "<table class=\"sortable\"><thead><tr><th>#</th><th>Time</th><th>Source</th>\
             <th>Kind</th><th>Subject</th><th>Detail</th></tr></thead><tbody>"
        );
        for (index, event) in events {
            let _ = writeln!(
                out,
                "<tr><td data-sort=\"{index}\">{index}</td><td data-sort=\"{}\">{}</td>\
                 <td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                event.timestamp,
                format_unix_time(event.timestamp),
                escape_html(&event.source),
                escape_html(event.kind.label()),
                escape_html(&event.subject),
                escape_html(&event.detail)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(out, "<h2>Passwords ({})</h2>", self.passwords.entries.len());
        let _ = writeln!(
            out,
            "<p class=\"muted\">Secrets are not exported: every secret is redacted.</p>"
        );
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Subject</th><th>Username</th><th>Source</th>\
             <th>Note</th><th>Recorded</th><th>Recorded by</th><th>Secret</th></tr></thead><tbody>"
        );
        for entry in &self.passwords.entries {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td><i>redacted</i></td></tr>",
                escape_html(&entry.id),
                escape_html(&entry.subject),
                escape_html(&entry.username),
                escape_html(&entry.source),
                escape_html(&entry.note),
                format_unix_time(entry.recorded),
                escape_html(&entry.recorded_by)
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(out, "<h2>Examiners ({})</h2>", self.examiners.len());
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Name</th><th>Role</th><th>Active</th>\
             </tr></thead><tbody>"
        );
        for examiner in &self.examiners {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&examiner.id),
                escape_html(&examiner.name),
                escape_html(examiner.role.label()),
                if self.active_examiner.as_deref() == Some(examiner.id.as_str()) {
                    "yes"
                } else {
                    "no"
                }
            );
        }
        let _ = writeln!(out, "</tbody></table>");

        let _ = writeln!(
            out,
            "<h2>Annotations ({} of {})</h2>",
            annotations.len(),
            self.annotations.len()
        );
        if annotations.len() < self.annotations.len() {
            let _ = writeln!(
                out,
                "<p class=\"muted\">Only the first {MAX_PORTABLE_ANNOTATIONS} annotations are exported.</p>"
            );
        }
        let _ = writeln!(
            out,
            "<table><thead><tr><th>ID</th><th>Target</th><th>Starred</th><th>Tags</th>\
             <th>Color</th><th>Author</th><th>Created</th><th>Text</th></tr></thead><tbody>"
        );
        for annotation in annotations {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td><td>{}</td></tr>",
                escape_html(&annotation.id),
                escape_html(&annotation.target.summary()),
                if annotation.starred { "yes" } else { "no" },
                escape_tags(&annotation.tags),
                escape_html(&annotation.color),
                escape_html(&annotation.author),
                format_unix_time(annotation.created),
                escape_html(&annotation.text)
            );
        }
        let _ = writeln!(out, "</tbody></table>");
        let _ = writeln!(out, "{SORT_SCRIPT}");
        let _ = writeln!(out, "</body></html>");
        out
    }
}

/// Total order on timeline events: time first, then the fields that make the
/// order deterministic.
fn event_order(a: &TimelineEvent, b: &TimelineEvent) -> Ordering {
    a.timestamp
        .cmp(&b.timestamp)
        .then_with(|| a.source.cmp(&b.source))
        .then_with(|| a.kind.cmp(&b.kind))
        .then_with(|| a.subject.cmp(&b.subject))
        .then_with(|| a.detail.cmp(&b.detail))
}

/// Inline sorter for the portable package's timeline table. It is fixed code
/// that reads `data-sort` attributes, so no case data reaches it.
const SORT_SCRIPT: &str = r#"<script>
document.querySelectorAll("table.sortable").forEach(function (table) {
  var headers = table.querySelectorAll("thead th");
  headers.forEach(function (header, column) {
    header.addEventListener("click", function () {
      var body = table.tBodies[0];
      var rows = Array.prototype.slice.call(body.rows);
      var ascending = header.getAttribute("data-order") !== "asc";
      rows.sort(function (a, b) {
        var leftCell = a.cells[column];
        var rightCell = b.cells[column];
        var left = leftCell.getAttribute("data-sort") || leftCell.textContent;
        var right = rightCell.getAttribute("data-sort") || rightCell.textContent;
        var leftNumber = Number(left);
        var rightNumber = Number(right);
        var order;
        if (left !== "" && right !== "" && !isNaN(leftNumber) && !isNaN(rightNumber)) {
          order = leftNumber - rightNumber;
        } else {
          order = String(left).localeCompare(String(right));
        }
        return ascending ? order : -order;
      });
      rows.forEach(function (row) { body.appendChild(row); });
      headers.forEach(function (other) { other.removeAttribute("data-order"); });
      header.setAttribute("data-order", ascending ? "asc" : "desc");
    });
  });
});
</script>"#;

/// Append one timeline event as a CSV row.
fn push_event_csv(out: &mut String, event: &TimelineEvent) {
    let _ = writeln!(
        out,
        "{},{},{},{},{}",
        event.timestamp,
        csv_field(&event.source),
        csv_field(event.kind.token()),
        csv_field(&event.subject),
        csv_field(&event.detail)
    );
}

/// The exported events as CSV, in the order given.
fn events_csv(events: &[(usize, &TimelineEvent)]) -> String {
    let mut out = String::from("timestamp,source,kind,subject,detail\n");
    for (_, event) in events {
        push_event_csv(&mut out, event);
    }
    out
}

/// The exported annotations as JSONL, one archive record per line.
fn annotations_jsonl(annotations: &[&Annotation]) -> String {
    let mut out = String::new();
    for annotation in annotations {
        let _ = writeln!(out, "{}", annotation_archive_record(annotation));
    }
    out
}

/// The `annotation` archive record for one annotation.
fn annotation_archive_record(annotation: &Annotation) -> String {
    let target = match &annotation.target {
        AnnotationTarget::Evidence(id) => {
            format!("{{\"kind\":\"evidence\",\"id\":{}}}", quote_json(id))
        }
        AnnotationTarget::Event(index) => format!("{{\"kind\":\"event\",\"index\":{index}}}"),
        AnnotationTarget::Offset { start, end } => {
            format!("{{\"kind\":\"offset\",\"start\":{start},\"end\":{end}}}")
        }
        AnnotationTarget::Password(id) => {
            format!("{{\"kind\":\"password\",\"id\":{}}}", quote_json(id))
        }
    };
    let tags: Vec<String> = annotation.tags.iter().map(|tag| quote_json(tag)).collect();
    format!(
        "{{\"record\":\"annotation\",\"id\":{},\"target\":{},\"text\":{},\"tags\":[{}],\"color\":{},\"author\":{},\"created\":{},\"starred\":{}}}",
        quote_json(&annotation.id),
        target,
        quote_json(&annotation.text),
        tags.join(","),
        quote_json(&annotation.color),
        quote_json(&annotation.author),
        annotation.created,
        annotation.starred
    )
}

/// One package file entry: its name, size and SHA-256.
fn portable_file(name: &str, content: &str) -> PortableFile {
    PortableFile {
        name: name.to_string(),
        size: content.len() as u64,
        sha256: hex_lower(&Algorithm::Sha256.raw(content.as_bytes())),
    }
}

/// The manifest of a package: the case name and every file but the manifest
/// itself, each with its size and SHA-256.
fn portable_manifest(case_name: &str, files: &[PortableFile]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{{\"format\":\"hexcraft-portable-case\",\"version\":{PORTABLE_CASE_FORMAT_VERSION},\"case\":{},",
        quote_json(case_name)
    );
    let _ = writeln!(out, "\"files\":[");
    for (index, file) in files.iter().enumerate() {
        let comma = if index + 1 == files.len() { "" } else { "," };
        let _ = writeln!(
            out,
            "{{\"name\":{},\"size\":{},\"sha256\":{}}}{comma}",
            quote_json(&file.name),
            file.size,
            quote_json(&file.sha256)
        );
    }
    let _ = writeln!(out, "]}}");
    out
}

fn escape_tags(tags: &BTreeSet<String>) -> String {
    tags.iter()
        .map(|tag| escape_html(tag))
        .collect::<Vec<_>>()
        .join(", ")
}

fn escape_hashes(hashes: &[(Algorithm, String)]) -> String {
    hashes
        .iter()
        .map(|(algorithm, digest)| {
            format!(
                "<code>{}: {}</code>",
                escape_html(algorithm.label()),
                escape_html(digest)
            )
        })
        .collect::<Vec<_>>()
        .join("<br>")
}

/// SHA-256 over the previous hash, the entry's sequence number, timestamp,
/// actor, action and detail, as lowercase hex.
fn audit_hash(
    previous_hash: &str,
    sequence: usize,
    timestamp: i64,
    actor: &str,
    action: &str,
    detail: &str,
) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(previous_hash.as_bytes());
    input.extend_from_slice(&(sequence as u64).to_be_bytes());
    input.extend_from_slice(&timestamp.to_be_bytes());
    input.extend_from_slice(actor.as_bytes());
    input.extend_from_slice(action.as_bytes());
    input.extend_from_slice(detail.as_bytes());
    hex_lower(&Algorithm::Sha256.raw(&input))
}

/// One audit entry chained onto `previous_hash`, sequence `sequence`.
fn chain_audit_entry(
    sequence: usize,
    previous_hash: &str,
    timestamp: i64,
    actor: &str,
    action: &str,
    detail: &str,
) -> AuditEntry {
    let hash = audit_hash(previous_hash, sequence, timestamp, actor, action, detail);
    AuditEntry {
        timestamp,
        actor: actor.to_string(),
        action: action.to_string(),
        detail: detail.to_string(),
        prev_hash: previous_hash.to_string(),
        hash,
    }
}

/// Lowercase hex, unlike [`crate::checksums::to_hex`].
fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}",);
    }
    out
}

/// Wall-clock seconds, or 0 if the clock is before the Unix epoch.
/// One JSON value from an archive line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, name: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(fields) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(values) => Some(values),
            _ => None,
        }
    }
}

/// Deepest JSON nesting accepted, so a hostile line cannot exhaust the stack.
const MAX_JSON_DEPTH: usize = 64;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at byte {}", byte as char, self.pos))
        }
    }

    fn value(&mut self) -> Result<JsonValue, String> {
        self.skip_whitespace();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("JSON nested too deeply".to_string());
        }
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!(
                "unexpected byte {:?} at {}",
                other as char, self.pos
            )),
            None => Err("unexpected end of JSON".to_string()),
        }
    }

    fn literal(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("expected {word:?} at byte {}", self.pos))
        }
    }

    fn object(&mut self) -> Result<JsonValue, String> {
        self.expect(b'{')?;
        self.depth += 1;
        let mut fields = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_whitespace();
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
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn array(&mut self) -> Result<JsonValue, String> {
        self.expect(b'[')?;
        self.depth += 1;
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(values));
        }
        loop {
            values.push(self.value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or("unterminated string")?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    self.expect(b'u')?;
                                    let second = self.hex4()?;
                                    0x10000
                                        + (((first as u32) - 0xD800) << 10)
                                        + ((second as u32).saturating_sub(0xDC00))
                                } else {
                                    0xFFFD
                                }
                            } else {
                                first as u32
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                        other => return Err(format!("bad escape {:?}", other as char)),
                    }
                }
                other if other < 0x80 => out.push(other as char),
                _ => {
                    // Re-decode the multi-byte UTF-8 sequence from the start.
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in string")?;
                    let ch = rest.chars().next().ok_or("unterminated string")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let text = std::str::from_utf8(digits).map_err(|_| "bad \\u escape")?;
        let value = u16::from_str_radix(text, 16).map_err(|_| "bad \\u escape")?;
        self.pos += 4;
        Ok(value)
    }

    fn number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(
            self.peek(),
            Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        ) {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "bad number")?;
        if text.is_empty() || text == "-" {
            return Err("empty number".to_string());
        }
        Ok(JsonValue::Number(text.to_string()))
    }
}

/// Parse one JSON value from `text`.
fn parse_json(text: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(text);
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing data at byte {}", parser.pos));
    }
    Ok(value)
}

fn json_string(value: &JsonValue, name: &str, line: usize) -> io::Result<String> {
    value
        .get(name)
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .ok_or_else(|| line_error(line, &format!("missing string field {name:?}")))
}

fn json_i64(value: &JsonValue, name: &str, line: usize) -> io::Result<i64> {
    value
        .get(name)
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| line_error(line, &format!("missing number field {name:?}")))
}

fn json_u64(value: &JsonValue, name: &str, line: usize) -> io::Result<u64> {
    value
        .get(name)
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| line_error(line, &format!("missing number field {name:?}")))
}

fn json_hex(value: &JsonValue, name: &str, line: usize) -> io::Result<Vec<u8>> {
    let text = json_string(value, name, line)?;
    decode_hex(&text).ok_or_else(|| line_error(line, &format!("{name:?} is not hex")))
}

/// Decode an even-length hex string.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let bytes = text.as_bytes();
    (0..bytes.len() / 2)
        .map(|index| {
            let high = (bytes[index * 2] as char).to_digit(16)?;
            let low = (bytes[index * 2 + 1] as char).to_digit(16)?;
            Some((high * 16 + low) as u8)
        })
        .collect::<Option<Vec<u8>>>()
}

/// A password store sealed for an archive.
struct SealedSecretStore {
    salt: Vec<u8>,
    iterations: u32,
    iv: [u8; 16],
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

/// Salt length for the archive key derivation.
const ARCHIVE_SALT_BYTES: usize = 16;

/// Fill `buffer` from the operating system's random device, falling back to a
/// hash of the time and process when it cannot be read.
fn random_bytes(buffer: &mut [u8]) -> io::Result<()> {
    use std::io::Read as _;
    let read = File::open("/dev/urandom").and_then(|mut file| file.read_exact(buffer));
    if read.is_ok() {
        return Ok(());
    }
    let seed = format!("{}:{}:{}", now(), std::process::id(), buffer.len());
    let mut hashed = crate::checksums::Algorithm::Sha256.raw(seed.as_bytes());
    while hashed.len() < buffer.len() {
        let next = crate::checksums::Algorithm::Sha256.raw(&hashed);
        hashed.extend_from_slice(&next);
    }
    buffer.copy_from_slice(&hashed[..buffer.len()]);
    Ok(())
}

fn pkcs7_pad(data: &mut Vec<u8>) {
    let padding = 16 - (data.len() % 16);
    data.extend(std::iter::repeat_n(padding as u8, padding));
}

fn pkcs7_unpad(data: &[u8]) -> Option<&[u8]> {
    let padding = *data.last()? as usize;
    if padding == 0 || padding > 16 || padding > data.len() {
        return None;
    }
    if data[data.len() - padding..]
        .iter()
        .any(|&byte| byte as usize != padding)
    {
        return None;
    }
    Some(&data[..data.len() - padding])
}

/// Derive the AES and MAC keys for an archive passphrase.
fn derive_archive_keys(
    passphrase: &str,
    salt: &[u8],
    iterations: u32,
) -> io::Result<([u8; 32], [u8; 32])> {
    let mut output = [0u8; 64];
    crate::luks::pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, iterations, &mut output)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    let mut encryption_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    encryption_key.copy_from_slice(&output[..32]);
    mac_key.copy_from_slice(&output[32..]);
    Ok((encryption_key, mac_key))
}

/// Encrypt the password entries for an archive.
fn seal_secret_store(entries_json: &str, passphrase: &str) -> io::Result<SealedSecretStore> {
    let mut salt = vec![0u8; ARCHIVE_SALT_BYTES];
    random_bytes(&mut salt)?;
    let mut iv = [0u8; 16];
    random_bytes(&mut iv)?;
    let iterations = PASSWORD_KDF_ITERATIONS;
    let (encryption_key, mac_key) = derive_archive_keys(passphrase, &salt, iterations)?;

    let mut plaintext = entries_json.as_bytes().to_vec();
    pkcs7_pad(&mut plaintext);
    let cipher = crate::luks::Aes::new(&encryption_key)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
    cipher
        .encrypt_cbc(&iv, &mut plaintext)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;

    let mut authenticated = iv.to_vec();
    authenticated.extend_from_slice(&plaintext);
    let tag = crate::luks::hmac_sha256(&mac_key, &authenticated).to_vec();

    Ok(SealedSecretStore {
        salt,
        iterations,
        iv,
        ciphertext: plaintext,
        tag,
    })
}

/// Decrypt the password entries of an archive.
fn open_secret_store(sealed: &SealedSecretStore, passphrase: &str) -> io::Result<String> {
    if sealed.iterations == 0 || sealed.iterations > MAX_PASSWORD_KDF_ITERATIONS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported PBKDF2 iteration count {}", sealed.iterations),
        ));
    }
    if sealed.tag.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the tag must be 32 bytes",
        ));
    }
    let (encryption_key, mac_key) =
        derive_archive_keys(passphrase, &sealed.salt, sealed.iterations)?;
    let mut authenticated = sealed.iv.to_vec();
    authenticated.extend_from_slice(&sealed.ciphertext);
    let expected = crate::luks::hmac_sha256(&mac_key, &authenticated);
    if expected.as_slice() != sealed.tag.as_slice() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong passphrase: the archive tag does not match",
        ));
    }
    let cipher = crate::luks::Aes::new(&encryption_key)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let mut plaintext = sealed.ciphertext.clone();
    cipher
        .decrypt_cbc(&sealed.iv, &mut plaintext)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    let unpadded = pkcs7_unpad(&plaintext).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "bad padding after decryption")
    })?;
    String::from_utf8(unpadded.to_vec())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "password entries are not UTF-8"))
}

/// Quote a CSV field that contains a comma, quote or newline.
fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// Escape a string as a JSON string literal.
fn quote_json(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", control as u32);
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// Value of a string field in one flat JSON line, if present.
fn json_string_field(line: &str, name: &str) -> Option<String> {
    let needle = format!("\"{name}\":\"");
    let start = line.find(&needle)? + needle.len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// A string field: double-quoted, with the characters that would break the
/// line format escaped.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Split one record into fields. Quoted fields may contain spaces; bare
/// fields end at the next space.
fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            break;
        };
        if first != '"' {
            let mut token = String::new();
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    break;
                }
                token.push(c);
                chars.next();
            }
            tokens.push(token);
            continue;
        }
        chars.next();
        let mut token = String::new();
        loop {
            match chars.next() {
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some('\\') => token.push('\\'),
                    Some('"') => token.push('"'),
                    Some('n') => token.push('\n'),
                    Some('r') => token.push('\r'),
                    Some('t') => token.push('\t'),
                    Some(other) => return Err(format!("unknown escape '\\{other}'")),
                    None => return Err("unterminated escape".to_string()),
                },
                Some(c) => token.push(c),
                None => return Err("unterminated string".to_string()),
            }
        }
        if chars.peek().is_some_and(|&c| c != ' ') {
            return Err("expected a space after a quoted field".to_string());
        }
        tokens.push(token);
    }
    Ok(tokens)
}

fn line_error(number: usize, message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("line {number}: {message}"),
    )
}

fn version_message(version: u32) -> String {
    if version < CASE_FORMAT_VERSION {
        format!(
            "case format version {version} is older than the supported version \
             {CASE_FORMAT_VERSION}; re-save the file with this build"
        )
    } else {
        format!(
            "case format version {version} is newer than the supported version \
             {CASE_FORMAT_VERSION}"
        )
    }
}

/// The fields after the record name, checked to be exactly `count` long.
fn fields<'a>(
    tokens: &'a [String],
    count: usize,
    number: usize,
    record: &str,
) -> io::Result<&'a [String]> {
    let fields = tokens.get(1..).unwrap_or(&[]);
    if fields.len() != count {
        return Err(line_error(
            number,
            &format!(
                "{record} record takes {count} fields, found {}",
                fields.len()
            ),
        ));
    }
    Ok(fields)
}

fn parse_i64(value: &str, number: usize, field: &str) -> io::Result<i64> {
    value
        .parse()
        .map_err(|_| line_error(number, &format!("{field}: not an integer: {value:?}")))
}

fn parse_u64(value: &str, number: usize, field: &str) -> io::Result<u64> {
    value
        .parse()
        .map_err(|_| line_error(number, &format!("{field}: not a number: {value:?}")))
}

fn parse_usize(value: &str, number: usize, field: &str) -> io::Result<usize> {
    value.parse().map_err(|_| {
        line_error(
            number,
            &format!("{field}: not a non-negative integer: {value:?}"),
        )
    })
}

/// Fields after the target of an annotation record: created, author, color,
/// starred and text.
const ANNOTATION_TAIL_FIELDS: usize = 5;

/// One token of an annotation record, or a line error when it is missing.
fn annotation_field<'a>(
    tokens: &'a [String],
    index: usize,
    number: usize,
    what: &str,
) -> io::Result<&'a String> {
    tokens
        .get(index)
        .ok_or_else(|| line_error(number, &format!("annotation without {what}")))
}

fn parse_bool(value: &str, number: usize, field: &str) -> io::Result<bool> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(line_error(
            number,
            &format!("{field}: expected true or false: {value:?}"),
        )),
    }
}

fn algorithm_token(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Crc16 => "crc16",
        Algorithm::Crc32 => "crc32",
        Algorithm::Adler32 => "adler32",
        Algorithm::Md5 => "md5",
        Algorithm::Sha1 => "sha1",
        Algorithm::Sha256 => "sha256",
        Algorithm::Sha512 => "sha512",
        Algorithm::Sha3_256 => "sha3_256",
        Algorithm::Sha3_512 => "sha3_512",
        Algorithm::Blake2b512 => "blake2b512",
        Algorithm::Ripemd160 => "ripemd160",
    }
}

fn algorithm_from_token(token: &str) -> Option<Algorithm> {
    match token {
        "crc16" => Some(Algorithm::Crc16),
        "crc32" => Some(Algorithm::Crc32),
        "adler32" => Some(Algorithm::Adler32),
        "md5" => Some(Algorithm::Md5),
        "sha1" => Some(Algorithm::Sha1),
        "sha256" => Some(Algorithm::Sha256),
        "sha512" => Some(Algorithm::Sha512),
        "sha3_256" => Some(Algorithm::Sha3_256),
        "sha3_512" => Some(Algorithm::Sha3_512),
        "blake2b512" => Some(Algorithm::Blake2b512),
        "ripemd160" => Some(Algorithm::Ripemd160),
        _ => None,
    }
}

/// Read a case file as UTF-8, naming the line of the first invalid byte.
fn read_case_text(path: &Path) -> io::Result<String> {
    let bytes = std::fs::read(path)?;
    String::from_utf8(bytes).map_err(|error| {
        let valid = error.utf8_error().valid_up_to();
        let line = error
            .as_bytes()
            .get(..valid)
            .unwrap_or(&[])
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count()
            + 1;
        line_error(line, "invalid UTF-8")
    })
}
