//! Known-file hash sets, for filtering out files that are not interesting.
//!
//! [`KnownFiles`] holds reference digests from collections such as the NSRL.
//! It imports NSRL-style CSV, EnCase hash sets (the CSV text form and the
//! legacy binary form), HashKeeper (`.hsh` alone or paired with its `.hke`
//! category companion) and ILook text sets, Project VIC JSON
//! sets and a plain text form, looks digests up by algorithm, classifies
//! files as known or not known, and exports CSV and a summary. Each entry
//! also carries a [`HashSetCategory`] (irrelevant, notable or
//! uncategorized). Importers assign the category their format defines:
//! NSRL entries are irrelevant (a known-good reference library), Project
//! VIC entries are notable, an EnCase binary set's category text maps
//! `notable`/`known bad` to notable and `irrelevant`/`known good` to
//! irrelevant, and HashKeeper's companion `.hke` file maps each
//! `hashset_id`'s `notable_flag` to notable or irrelevant. The remaining
//! importers leave entries uncategorized for callers to assign with
//! [`KnownFiles::set_category`].
//! Inputs that hold no rows at all are rejected with [`HashSetError`], while
//! individual bad rows are skipped and counted in the [`ImportReport`].
//!
//! A set persists as a directory of bucket files, one per
//! category-and-algorithm pair; see [`KnownFiles::save_to_dir`] for the
//! layout. Bucket reads are bounds-checked record by record, so a hostile
//! or truncated bucket file yields [`HashSetError::Malformed`] instead of
//! a panic or an unbounded allocation.
//!
//! Every importer is bounded: a line longer than [`MAX_LINE_LENGTH`] is
//! counted as an error row instead of being split into fields, and a set
//! never grows past [`MAX_ENTRIES`] entries.

use crate::checksums::{Algorithm, Checksummer, to_hex};
use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry};
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The longest line a text importer parses, in bytes. Longer lines are
/// counted as error rows, so hostile input cannot force an allocation
/// proportional to the line.
pub const MAX_LINE_LENGTH: usize = 64 * 1024;

/// The most entries one set holds. An import that would exceed it stops and
/// reports [`ImportReport::truncated`].
pub const MAX_ENTRIES: usize = 1 << 22;

/// The most characters kept from a file name or source label per entry.
/// Real names are far shorter; the cap bounds hostile metadata.
pub const MAX_METADATA_LENGTH: usize = 512;

/// The most bytes one name or source field may occupy in a bucket file.
/// Entries are clipped to [`MAX_METADATA_LENGTH`] characters (at most
/// 2048 bytes of UTF-8), so this bound never rejects a file this module
/// wrote, and a hostile length prefix cannot force a large allocation.
pub const MAX_BUCKET_STRING_BYTES: usize = 4096;

/// The magic bytes every bucket file starts with.
const BUCKET_MAGIC: &[u8] = b"HXHB";
/// The bucket layout version written by this module.
const BUCKET_VERSION: u16 = 1;
/// The bucket file name suffix: `{category}-{algorithm}.hxb`.
const BUCKET_SUFFIX: &str = ".hxb";
/// How deep a Project VIC value may nest before it is malformed.
const VIC_MAX_DEPTH: usize = 32;

/// Offset of the first record in an EnCase legacy binary hash set.
const ENCASE_HASHES_OFFSET: usize = 0x480;
/// An EnCase legacy record: a 16-byte MD5 digest and two separator bytes.
const ENCASE_RECORD_LENGTH: usize = 18;
/// The 8 magic bytes every EnCase legacy hash set starts with.
const ENCASE_MAGIC: &[u8] = b"HASH\r\n\xff\x00";
/// Offset and byte length of the UTF-16LE hash set name.
const ENCASE_NAME: (usize, usize) = (0x408, 0x50);
/// Offset and byte length of the UTF-16LE hash set category.
const ENCASE_CATEGORY: (usize, usize) = (0x458, 0x26);

/// The digest length in bytes, matching the output of [`Algorithm::raw`].
fn digest_length(algorithm: Algorithm) -> usize {
    match algorithm {
        Algorithm::Crc16 => 2,
        Algorithm::Crc32 | Algorithm::Adler32 => 4,
        Algorithm::Md5 => 16,
        Algorithm::Sha1 => 20,
        Algorithm::Sha256 => 32,
        Algorithm::Sha512 => 64,
        Algorithm::Sha3_256 => 32,
        Algorithm::Sha3_512 => 64,
        Algorithm::Blake2b512 => 64,
        Algorithm::Ripemd160 => 20,
    }
}

/// Checksums are numbers written as hex, so sources often drop leading zeros
/// (NSRL's CRC32 column does). Cryptographic digests are fixed width.
fn is_numeric_checksum(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::Crc16 | Algorithm::Crc32 | Algorithm::Adler32
    )
}

/// Decode a hex digest, left-padding short numeric checksums to full width.
/// The hex is case-insensitive and an optional `0x` prefix is accepted.
fn parse_digest(algorithm: Algorithm, text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let width = digest_length(algorithm) * 2;
    if text.len() > width || (text.len() < width && !is_numeric_checksum(algorithm)) {
        return None;
    }
    let mut nibbles = std::iter::repeat_n(b'0', width - text.len()).chain(text.bytes());
    let mut digest = Vec::with_capacity(width / 2);
    while let (Some(high), Some(low)) = (nibbles.next(), nibbles.next()) {
        digest.push(hex_value(high)? << 4 | hex_value(low)?);
    }
    Some(digest)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// A hashable stand-in for [`Algorithm`], which derives neither `Hash` nor
/// `Ord`. The value is private to the map key and never interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AlgorithmTag(u8);

impl AlgorithmTag {
    fn of(algorithm: Algorithm) -> Self {
        Self(match algorithm {
            Algorithm::Crc16 => 0,
            Algorithm::Crc32 => 1,
            Algorithm::Adler32 => 2,
            Algorithm::Md5 => 3,
            Algorithm::Sha1 => 4,
            Algorithm::Sha256 => 5,
            Algorithm::Sha512 => 6,
            Algorithm::Sha3_256 => 7,
            Algorithm::Sha3_512 => 8,
            Algorithm::Blake2b512 => 9,
            Algorithm::Ripemd160 => 10,
        })
    }

    /// The algorithm for this tag, or `None` for a tag no algorithm has.
    /// The codes are part of the bucket file format and must not change.
    fn algorithm(self) -> Option<Algorithm> {
        match self.0 {
            0 => Some(Algorithm::Crc16),
            1 => Some(Algorithm::Crc32),
            2 => Some(Algorithm::Adler32),
            3 => Some(Algorithm::Md5),
            4 => Some(Algorithm::Sha1),
            5 => Some(Algorithm::Sha256),
            6 => Some(Algorithm::Sha512),
            7 => Some(Algorithm::Sha3_256),
            8 => Some(Algorithm::Sha3_512),
            9 => Some(Algorithm::Blake2b512),
            10 => Some(Algorithm::Ripemd160),
            _ => None,
        }
    }
}

/// The slug used for an algorithm in a bucket file name.
fn algorithm_slug(algorithm: Algorithm) -> &'static str {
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

fn algorithm_from_slug(slug: &str) -> Option<Algorithm> {
    match slug {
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

/// The map key: algorithm and raw digest, never hex text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct DigestKey {
    algorithm: AlgorithmTag,
    digest: Box<[u8]>,
}

impl DigestKey {
    fn new(algorithm: Algorithm, digest: &[u8]) -> Self {
        Self {
            algorithm: AlgorithmTag::of(algorithm),
            digest: digest.into(),
        }
    }
}

/// What an entry in a hash set means, as in a categorized hash database:
/// files that are not interesting, files worth a closer look, and files
/// nobody has classified yet. This is per entry and independent of the
/// known/not-known [`HashCategory`] verdict for a file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HashSetCategory {
    /// A file that is not interesting, such as a known system file.
    Irrelevant,
    /// A file worth looking at, such as a known bad file.
    Notable,
    /// No classification has been assigned.
    #[default]
    Uncategorized,
}

impl HashSetCategory {
    /// Every category, in bucket-code order.
    pub const ALL: [HashSetCategory; 3] = [
        HashSetCategory::Irrelevant,
        HashSetCategory::Notable,
        HashSetCategory::Uncategorized,
    ];

    /// The category as shown to a user.
    pub fn label(self) -> &'static str {
        match self {
            HashSetCategory::Irrelevant => "irrelevant",
            HashSetCategory::Notable => "notable",
            HashSetCategory::Uncategorized => "uncategorized",
        }
    }

    /// The code stored in a bucket file header. Part of the on-disk
    /// format and must not change.
    fn code(self) -> u8 {
        match self {
            HashSetCategory::Irrelevant => 0,
            HashSetCategory::Notable => 1,
            HashSetCategory::Uncategorized => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(HashSetCategory::Irrelevant),
            1 => Some(HashSetCategory::Notable),
            2 => Some(HashSetCategory::Uncategorized),
            _ => None,
        }
    }

    /// The slug used for a category in a bucket file name.
    fn slug(self) -> &'static str {
        self.label()
    }

    fn from_slug(slug: &str) -> Option<Self> {
        match slug {
            "irrelevant" => Some(HashSetCategory::Irrelevant),
            "notable" => Some(HashSetCategory::Notable),
            "uncategorized" => Some(HashSetCategory::Uncategorized),
            _ => None,
        }
    }
}

/// One known file: the metadata stored for a digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashEntry {
    /// The algorithm the digest belongs to.
    pub algorithm: Algorithm,
    /// The file name recorded by the source set.
    pub name: String,
    /// The file size in bytes, 0 when the source did not record it.
    pub size: u64,
    /// The product or source label, such as the NSRL product code.
    pub source: String,
    /// The classification assigned to this entry.
    pub category: HashSetCategory,
}

/// What one import did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Non-empty data rows read, valid or not.
    pub rows: usize,
    /// New entries inserted.
    pub imported: usize,
    /// Entries already present; the first row for a digest wins.
    pub duplicates: usize,
    /// Rows that carried no usable digest.
    pub errors: usize,
    /// Whether a row, entry or record cap stopped the import early.
    pub truncated: bool,
}

/// The known/not-known verdict for a file, as WinHex's hash database gives
/// it: a file is known when any of its digests is in the set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashCategory {
    /// At least one digest is in the set.
    Known,
    /// No digest is in the set.
    NotKnown,
}

impl HashCategory {
    pub fn is_known(self) -> bool {
        self == HashCategory::Known
    }

    /// The category as shown to a user.
    pub fn label(self) -> &'static str {
        match self {
            HashCategory::Known => "known",
            HashCategory::NotKnown => "not known",
        }
    }
}

/// Why an import rejected its whole input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashSetError {
    /// The input held no rows at all.
    Empty,
    /// Rows were present but none carried a usable digest.
    NoValidRows,
    /// The input is not a hash set in the format that was asked for.
    Malformed,
    /// A persistent database could not be read or written.
    Io,
}

impl fmt::Display for HashSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashSetError::Empty => write!(formatter, "the hash set input is empty"),
            HashSetError::NoValidRows => write!(formatter, "the hash set input has no valid rows"),
            HashSetError::Malformed => write!(formatter, "the hash set input is malformed"),
            HashSetError::Io => {
                write!(formatter, "the hash database could not be read or written")
            }
        }
    }
}

impl std::error::Error for HashSetError {}

/// Aggregate numbers for a known-file set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HashSetStats {
    /// Entries per algorithm, in [`Algorithm::ALL`] order, including zeros.
    pub per_algorithm: Vec<(Algorithm, usize)>,
    /// Distinct (algorithm, digest) pairs.
    pub unique_digests: usize,
    /// Distinct non-empty product or source labels.
    pub sources: BTreeSet<String>,
    /// The sum of the recorded sizes over the entries. A file known under
    /// several algorithms contributes its size once per digest.
    pub total_size: u64,
    /// Entries per category, in [`HashSetCategory::ALL`] order.
    pub per_category: Vec<(HashSetCategory, usize)>,
}

impl HashSetStats {
    /// The number of entries for one algorithm.
    pub fn count(&self, algorithm: Algorithm) -> usize {
        self.per_algorithm
            .iter()
            .find(|(candidate, _)| *candidate == algorithm)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    }

    /// The number of entries in one category.
    pub fn category_count(&self, category: HashSetCategory) -> usize {
        self.per_category
            .iter()
            .find(|(candidate, _)| *candidate == category)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    }
}

/// A file offered for filtering: its path, size and computed digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHashes {
    pub path: String,
    pub size: u64,
    pub hashes: Vec<(Algorithm, String)>,
}

impl FileHashes {
    pub fn new(path: impl Into<String>, size: u64, hashes: Vec<(Algorithm, String)>) -> Self {
        Self {
            path: path.into(),
            size,
            hashes,
        }
    }
}

/// The result of [`KnownFiles::filter`], in input order within each list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterResult {
    pub known: Vec<FileHashes>,
    pub unknown: Vec<FileHashes>,
}

/// A set of known-file digests.
///
/// Digests are stored as `Box<[u8]>` keys rather than hex strings: a SHA-1
/// digest takes 20 bytes instead of a 40 byte string plus its allocation, and
/// lookups compare raw bytes. The key carries the algorithm, so the same
/// bytes under two algorithms stay distinct. The first row for a digest wins;
/// later duplicates are counted, not merged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KnownFiles {
    entries: HashMap<DigestKey, HashEntry>,
}

impl KnownFiles {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entries, in no particular order.
    pub fn entries(&self) -> impl Iterator<Item = &HashEntry> {
        self.entries.values()
    }

    /// Every digest in the set as (algorithm, hex) pairs, sorted by
    /// algorithm tag then digest bytes — the form
    /// [`set_category`](Self::set_category) takes and the order
    /// [`to_csv`](Self::to_csv) writes. Entries alone carry no digest,
    /// so this is how a caller lists the set for assignment.
    pub fn digests(&self) -> Vec<(Algorithm, String)> {
        let mut rows: Vec<(&DigestKey, &HashEntry)> = self.entries.iter().collect();
        rows.sort_by(|(left, _), (right, _)| {
            left.algorithm
                .cmp(&right.algorithm)
                .then_with(|| left.digest.cmp(&right.digest))
        });
        rows.into_iter()
            .filter_map(|(key, _)| {
                key.algorithm
                    .algorithm()
                    .map(|algorithm| (algorithm, to_hex(&key.digest)))
            })
            .collect()
    }

    /// Import NSRL-style CSV, adding to the set.
    ///
    /// The header is matched by column name, so column order, a BOM, CRLF
    /// line endings and extra columns do not matter. Recognised digest
    /// columns are SHA-1, MD5, CRC32, SHA-256, SHA-512, CRC16 and Adler32.
    /// Without a header the classic NSRL layout (SHA-1, MD5, CRC32, FileName,
    /// FileSize, ProductCode, ...) is assumed. `max_rows` caps the number of
    /// non-empty data rows read; pass `usize::MAX` for no cap.
    pub fn import_nsrl_csv(
        &mut self,
        csv: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let mut lines = csv.lines();
        let mut first = None;
        for line in lines.by_ref() {
            let line = line.strip_prefix('\u{feff}').unwrap_or(line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !line.trim().is_empty() {
                first = Some(line);
                break;
            }
        }
        let Some(first) = first else {
            return Err(HashSetError::Empty);
        };

        let (columns, first_is_data) = if first.len() > MAX_LINE_LENGTH {
            (NsrlColumns::nsrl_default(), true)
        } else {
            match NsrlColumns::from_header(&parse_csv_line(first)) {
                Some(columns) => {
                    if columns.digests.is_empty() {
                        return Err(HashSetError::NoValidRows);
                    }
                    (columns, false)
                }
                None => (NsrlColumns::nsrl_default(), true),
            }
        };

        let data_lines = first_is_data
            .then_some(first)
            .into_iter()
            .chain(lines.map(|line| line.strip_suffix('\r').unwrap_or(line)));
        let mut report = ImportReport::default();
        for line in data_lines {
            if line.trim().is_empty() {
                continue;
            }
            if report.rows >= max_rows {
                report.truncated = true;
                break;
            }
            report.rows += 1;
            if line.len() > MAX_LINE_LENGTH {
                report.errors += 1;
                continue;
            }
            let fields = parse_csv_line(line);
            if !self.import_csv_fields(&columns, &fields, &mut report) {
                break;
            }
        }

        if report.imported == 0 && report.duplicates == 0 && report.errors > 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Import an EnCase hash set in its text forms, adding to the set.
    ///
    /// Two layouts are read: the CSV export with a header row, where the
    /// `hash` column may hold MD5 or SHA-1 (or another digest, recognised by
    /// its width) and `md5`/`sha1` columns name their algorithm, and
    /// headerless lines of digest values (MD5, SHA-1, SHA-256 or SHA-512,
    /// recognised by their width) separated by commas, tabs or spaces, as
    /// EnCase's text import accepts. `file_name`, `file_size` and
    /// `hashset_id` columns are kept as the entry's name, size and source.
    /// Blank lines and lines starting with `#` are ignored. `max_rows` caps
    /// the non-empty data rows read.
    pub fn import_encase_text(
        &mut self,
        text: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let mut lines = text.lines();
        let mut first = None;
        for line in lines.by_ref() {
            let line = line.strip_prefix('\u{feff}').unwrap_or(line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                first = Some(line);
                break;
            }
        }
        let Some(first) = first else {
            return Err(HashSetError::Empty);
        };

        let columns = if first.len() > MAX_LINE_LENGTH {
            None
        } else {
            match EncaseColumns::from_header(&parse_csv_line(first)) {
                Some(columns) => {
                    if columns.digests.is_empty() {
                        return Err(HashSetError::NoValidRows);
                    }
                    Some(columns)
                }
                None => None,
            }
        };
        let first_is_data = columns.is_none();
        let data_lines = first_is_data
            .then_some(first)
            .into_iter()
            .chain(lines.map(|line| line.strip_suffix('\r').unwrap_or(line)));
        let mut report = ImportReport::default();
        for line in data_lines {
            let line = line.strip_prefix('\u{feff}').unwrap_or(line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if report.rows >= max_rows {
                report.truncated = true;
                break;
            }
            report.rows += 1;
            if line.len() > MAX_LINE_LENGTH {
                report.errors += 1;
                continue;
            }
            let valid = match &columns {
                Some(columns) => self.import_encase_fields(columns, line, &mut report),
                None => self.import_encase_loose(line, &mut report),
            };
            if !valid {
                report.errors += 1;
            }
            if report.truncated {
                break;
            }
        }

        if report.rows == 0 {
            return if report.truncated || columns.is_some() {
                Ok(report)
            } else {
                Err(HashSetError::Empty)
            };
        }
        if report.imported == 0 && report.duplicates == 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Map an EnCase binary set's category text to a [`HashSetCategory`]:
    /// `notable` and `known bad` are notable, `irrelevant` and
    /// `known good` are irrelevant, anything else stays uncategorized.
    fn encase_set_category(text: &str) -> HashSetCategory {
        let lowered = text.trim().to_ascii_lowercase();
        if lowered.contains("notable") || lowered == "known bad" {
            HashSetCategory::Notable
        } else if lowered.contains("irrelevant") || lowered == "known good" {
            HashSetCategory::Irrelevant
        } else {
            HashSetCategory::Uncategorized
        }
    }

    /// Import an EnCase legacy binary hash set, adding to the set.
    ///
    /// The file starts with the `HASH\r\n\xff\x00` magic, holds the MD5 count
    /// at offset 0x10, a UTF-16LE set name at 0x408 and category at 0x458,
    /// and 18-byte records (MD5 plus two separator bytes) from 0x480. Only
    /// the MD5 digest is stored per record, so entries carry the set name and
    /// category with size 0, categorized by [`KnownFiles::encase_set_category`]
    /// from the set's category text. A count larger than the records present
    /// or than `max_entries` imports what is there and reports it truncated.
    pub fn import_encase_binary(
        &mut self,
        data: &[u8],
        max_entries: usize,
    ) -> Result<ImportReport, HashSetError> {
        if data.len() < ENCASE_HASHES_OFFSET || !data.starts_with(ENCASE_MAGIC) {
            return Err(HashSetError::Malformed);
        }
        let declared = read_u32_le(data, 0x10).unwrap_or(0) as usize;
        if declared == 0 {
            return Err(HashSetError::NoValidRows);
        }
        let available = (data.len() - ENCASE_HASHES_OFFSET) / ENCASE_RECORD_LENGTH;
        let count = declared.min(available).min(max_entries).min(MAX_ENTRIES);
        let name = utf16le_string(data, ENCASE_NAME);
        let source = utf16le_string(data, ENCASE_CATEGORY);
        let category = Self::encase_set_category(&source);
        let mut report = ImportReport {
            rows: count,
            truncated: declared > count,
            ..ImportReport::default()
        };
        if count == 0 {
            return Err(HashSetError::NoValidRows);
        }
        for index in 0..count {
            let start = ENCASE_HASHES_OFFSET + index * ENCASE_RECORD_LENGTH;
            let Some(digest) = data.get(start..start + 16) else {
                break;
            };
            match self.insert_categorized(Algorithm::Md5, digest, &name, 0, &source, category) {
                InsertOutcome::New => report.imported += 1,
                InsertOutcome::Duplicate => report.duplicates += 1,
                InsertOutcome::Full => {
                    report.truncated = true;
                    break;
                }
            }
        }
        Ok(report)
    }

    /// Import plain text lines, adding to the set.
    ///
    /// Each line is `algorithm:hexdigest [name]` or `hexdigest [name]`, where
    /// a bare digest uses `default`. Algorithm names are matched loosely
    /// ("SHA-1", "sha1" and "SHA 1" are the same). Blank lines and lines
    /// starting with `#` are ignored; lines that do not parse are counted as
    /// errors. The set grows by at most [`MAX_ENTRIES`] entries.
    pub fn import_plain_text(
        &mut self,
        text: &str,
        default: Algorithm,
    ) -> Result<ImportReport, HashSetError> {
        self.import_plain_text_capped(text, default, MAX_ENTRIES)
    }

    /// [`import_plain_text`](Self::import_plain_text) with a row cap, so a
    /// caller can bound a hostile or unbounded input explicitly.
    pub fn import_plain_text_capped(
        &mut self,
        text: &str,
        default: Algorithm,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let mut report = ImportReport::default();
        for line in text.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line).trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if report.rows >= max_rows {
                report.truncated = true;
                break;
            }
            report.rows += 1;
            if line.len() > MAX_LINE_LENGTH {
                report.errors += 1;
                continue;
            }
            let (head, name) = line
                .split_once(char::is_whitespace)
                .map(|(head, rest)| (head, rest.trim()))
                .unwrap_or((line, ""));
            let (algorithm, hex) = match head.split_once(':') {
                Some((prefix, digest)) => match algorithm_from_name(&normalize_name(prefix)) {
                    Some(algorithm) => (algorithm, digest),
                    None => (default, head),
                },
                None => (default, head),
            };
            match parse_digest(algorithm, hex) {
                Some(digest) => match self.insert(algorithm, &digest, name, 0, "") {
                    InsertOutcome::New => report.imported += 1,
                    InsertOutcome::Duplicate => report.duplicates += 1,
                    InsertOutcome::Full => {
                        report.truncated = true;
                        break;
                    }
                },
                None => report.errors += 1,
            }
        }
        if report.rows == 0 {
            return if report.truncated {
                Ok(report)
            } else {
                Err(HashSetError::Empty)
            };
        }
        if report.imported == 0 && report.duplicates == 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Import a HashKeeper hash set (`.hsh`), adding to the set.
    ///
    /// HashKeeper sets are CSV with a header row, as in hashdeep's sample
    /// `Z00236.hsh` and the Sleuth Kit's `hashkeeper.c` parser:
    /// `"file_id","hashset_id","file_name","directory","hash","file_size",...`.
    /// Columns are matched by name. NIST documents Hashkeeper as supplying
    /// only the file name and the MD5 hash, so the `hash` column is read as
    /// MD5 only; `file_name`, `file_size` and `hashset_id` are kept as the
    /// entry's name, size and source, and the directory, dates and comments
    /// columns are ignored. Entries stay uncategorized: a row's `comments`
    /// is free text (documented examples are "KNOWN CHILD PORN" and
    /// "hacker tools"), not a category, and the per-set category of a
    /// HashKeeper export sits in the companion `.hke` file's `notable_flag`
    /// column, keyed by `hashset_id`, which this single-file importer does
    /// not receive. The header row is required and must carry a
    /// `hash` column. Blank lines are ignored; `max_rows` caps the
    /// non-empty data rows read. To apply the per-set `notable_flag`
    /// category from the companion `.hke` file, use
    /// [`KnownFiles::import_hashkeeper_with_hke`].
    pub fn import_hashkeeper(
        &mut self,
        text: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        self.import_hashkeeper_inner(text, max_rows, None)
    }

    /// Import a HashKeeper `.hsh` set together with its companion `.hke`
    /// header file, assigning each set's category from `notable_flag`.
    ///
    /// Both files come from the same HashKeeper export: `.hsh` rows carry a
    /// `hashset_id`, and the `.hke` CSV maps each `hashset_id` to a
    /// `notable_flag` (1 = notable, 0 = known/irrelevant), as documented by
    /// the NIST and Maresware HashKeeper formats. A `.hsh` row whose
    /// `hashset_id` has no `.hke` entry stays uncategorized. Categories are
    /// applied to newly inserted digests only, so the first row for a digest
    /// wins. `max_rows` bounds the non-empty data rows of each file.
    pub fn import_hashkeeper_with_hke(
        &mut self,
        hsh: &str,
        hke: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let categories = parse_hashkeeper_hke(hke, max_rows)?;
        self.import_hashkeeper_inner(hsh, max_rows, Some(&categories))
    }

    fn import_hashkeeper_inner(
        &mut self,
        text: &str,
        max_rows: usize,
        categories: Option<&HashMap<String, HashSetCategory>>,
    ) -> Result<ImportReport, HashSetError> {
        let mut lines = text.lines();
        let mut first = None;
        for line in lines.by_ref() {
            let line = line.strip_prefix('\u{feff}').unwrap_or(line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !line.trim().is_empty() {
                first = Some(line);
                break;
            }
        }
        let Some(first) = first else {
            return Err(HashSetError::Empty);
        };
        if first.len() > MAX_LINE_LENGTH {
            return Err(HashSetError::NoValidRows);
        }
        let fields = parse_csv_line(first);
        let mut hash: Option<usize> = None;
        let mut name: Option<usize> = None;
        let mut size: Option<usize> = None;
        let mut source: Option<usize> = None;
        for (index, field) in fields.iter().enumerate() {
            match normalize_name(field).as_str() {
                "hash" => hash = Some(index),
                "filename" | "name" => name = Some(index),
                "filesize" | "size" => size = Some(index),
                "hashsetid" | "hashset" => source = Some(index),
                _ => {}
            }
        }
        let Some(hash) = hash else {
            return Err(HashSetError::NoValidRows);
        };

        let mut report = ImportReport::default();
        for line in lines {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() {
                continue;
            }
            if report.rows >= max_rows {
                report.truncated = true;
                break;
            }
            report.rows += 1;
            if line.len() > MAX_LINE_LENGTH {
                report.errors += 1;
                continue;
            }
            let fields = parse_csv_line(line);
            let field = |index: Option<usize>| {
                index
                    .and_then(|index| fields.get(index))
                    .map(String::as_str)
                    .unwrap_or("")
            };
            let digest = fields
                .get(hash)
                .and_then(|text| parse_digest(Algorithm::Md5, text));
            match digest {
                Some(digest) => {
                    let set_id = field(source).trim();
                    match self.insert(
                        Algorithm::Md5,
                        &digest,
                        field(name).trim(),
                        field(size).trim().parse::<u64>().unwrap_or(0),
                        set_id,
                    ) {
                        InsertOutcome::New => {
                            if let Some(category) = categories.and_then(|map| map.get(set_id)) {
                                self.set_category(Algorithm::Md5, &to_hex(&digest), *category);
                            }
                            report.imported += 1;
                        }
                        InsertOutcome::Duplicate => report.duplicates += 1,
                        InsertOutcome::Full => {
                            report.truncated = true;
                            break;
                        }
                    }
                }
                None => report.errors += 1,
            }
        }
        if report.imported == 0 && report.duplicates == 0 && report.errors > 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Import an ILook hash set, adding to the set.
    ///
    /// The header row names the generation, as recognised by hashdeep's
    /// `files.cpp`: v1 is
    /// `V1Hash,HashType,SetDescription,FileName,FilePath,FileSize`, v3 is
    /// `V3Hash,HashSHA1,FileName,FilePath,FileSize,HashSHA256,HashSHA384,HashSHA512`
    /// and v4 adds `CreateTime,ModTime,LastAccessTime`. In v3/v4 the first
    /// column carries the MD5 (hashdeep reads it as the MD5 column), and
    /// the SHA-1, SHA-256 and SHA-512 columns are imported under their own
    /// algorithms; a SHA-384 column is recognised but skipped, as no
    /// [`Algorithm`] covers it. In v1, `HashType` names the algorithm of
    /// `V1Hash` when it names one this module knows, and MD5 is assumed
    /// otherwise. `FileName`, `FileSize` and (v1) `SetDescription` are kept
    /// as the entry's name, size and source; `FilePath` and the time
    /// columns are ignored. Entries stay uncategorized: the v1
    /// `SetDescription` is a free-text set label, kept as the source but
    /// not parsed for a category, and v3/v4 have no description column
    /// at all. The header row is required. Blank lines are
    /// ignored; `max_rows` caps the non-empty data rows read.
    pub fn import_ilook(
        &mut self,
        text: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let mut lines = text.lines();
        let mut first = None;
        for line in lines.by_ref() {
            let line = line.strip_prefix('\u{feff}').unwrap_or(line);
            let line = line.strip_suffix('\r').unwrap_or(line);
            if !line.trim().is_empty() {
                first = Some(line);
                break;
            }
        }
        let Some(first) = first else {
            return Err(HashSetError::Empty);
        };
        if first.len() > MAX_LINE_LENGTH {
            return Err(HashSetError::NoValidRows);
        }
        let Some(columns) = IlookColumns::from_header(&parse_csv_line(first)) else {
            return Err(HashSetError::NoValidRows);
        };

        let mut report = ImportReport::default();
        for line in lines {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() {
                continue;
            }
            if report.rows >= max_rows {
                report.truncated = true;
                break;
            }
            report.rows += 1;
            if line.len() > MAX_LINE_LENGTH {
                report.errors += 1;
                continue;
            }
            if !self.import_ilook_line(&columns, line, &mut report) {
                break;
            }
        }
        if report.imported == 0 && report.duplicates == 0 && report.errors > 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Import one ILook data row. Returns false when the entry cap stopped it.
    fn import_ilook_line(
        &mut self,
        columns: &IlookColumns,
        line: &str,
        report: &mut ImportReport,
    ) -> bool {
        let fields = parse_csv_line(line);
        let field = |index: Option<usize>| {
            index
                .and_then(|index| fields.get(index))
                .map(String::as_str)
                .unwrap_or("")
        };
        let name = field(columns.name).trim();
        let source = field(columns.source).trim();
        let size = field(columns.size).trim().parse::<u64>().unwrap_or(0);

        let mut valid = false;
        for &(index, fixed) in &columns.digests {
            let Some(text) = fields.get(index) else {
                continue;
            };
            let algorithm = match fixed {
                Some(algorithm) => algorithm,
                None => algorithm_from_name(&normalize_name(field(columns.hash_type)))
                    .unwrap_or(Algorithm::Md5),
            };
            let Some(digest) = parse_digest(algorithm, text) else {
                continue;
            };
            valid = true;
            match self.insert(algorithm, &digest, name, size, source) {
                InsertOutcome::New => report.imported += 1,
                InsertOutcome::Duplicate => report.duplicates += 1,
                InsertOutcome::Full => {
                    report.truncated = true;
                    return false;
                }
            }
        }
        if !valid {
            report.errors += 1;
        }
        true
    }

    /// Import Project VIC hash data in its JSON/OData form, adding to the
    /// set.
    ///
    /// The layout is the one Project VIC (VICS) distributes and that
    /// X-Ways imports: a top-level object whose `value` array holds one
    /// media object per file, as in VIC-CatParser's
    /// `example-VIC-data.json`. A bare top-level array of media objects is
    /// also accepted. Each object may carry `MD5` and `SHA1` (a `SHA256`
    /// value is read too), imported under those algorithms, a numeric
    /// `MediaSize` kept as the entry size, a numeric `Category` kept in
    /// the source label as `VIC category <n>` (or `Project VIC` when the
    /// object has none), and a `FileName` kept as the entry name when
    /// present. `PhotoDNA` and every other field are skipped: this module
    /// has no PhotoDNA algorithm. Media objects with no usable digest are
    /// counted as errors and skipped; JSON that cannot be read at all is
    /// [`HashSetError::Malformed`], with entries imported before the break
    /// kept, as with the other importers. `max_rows` caps the media
    /// objects read.
    pub fn import_project_vic_json(
        &mut self,
        text: &str,
        max_rows: usize,
    ) -> Result<ImportReport, HashSetError> {
        let mut parser = VicParser::new(text.strip_prefix('\u{feff}').unwrap_or(text));
        parser.skip_whitespace();
        if parser.at_end() {
            return Err(HashSetError::Empty);
        }
        let mut report = ImportReport::default();
        match parser.peek() {
            Some('{') => {
                parser.bump();
                parser.import_vic_object(self, &mut report, max_rows)?;
            }
            Some('[') => {
                parser.import_vic_array(self, &mut report, max_rows)?;
            }
            _ => return Err(HashSetError::Malformed),
        }
        if report.truncated {
            return Ok(report);
        }
        parser.skip_whitespace();
        if !parser.at_end() {
            return Err(HashSetError::Malformed);
        }
        if report.imported == 0 && report.duplicates == 0 && report.errors > 0 {
            return Err(HashSetError::NoValidRows);
        }
        Ok(report)
    }

    /// Whether the set knows this digest. The hex is case-insensitive.
    pub fn contains(&self, algorithm: Algorithm, digest: &str) -> bool {
        self.find(algorithm, digest).is_some()
    }

    /// Whether the set knows this raw digest, as [`Algorithm::raw`] returns
    /// it. Unlike [`contains`](Self::contains) the bytes are exact: a short
    /// hex string is not left-padded.
    pub fn contains_digest(&self, algorithm: Algorithm, digest: &[u8]) -> bool {
        self.entries
            .contains_key(&DigestKey::new(algorithm, digest))
    }

    /// The entry for this digest, if the set knows it.
    pub fn find(&self, algorithm: Algorithm, digest: &str) -> Option<&HashEntry> {
        let digest = parse_digest(algorithm, digest)?;
        self.entries.get(&DigestKey::new(algorithm, &digest))
    }

    /// The category assigned to this digest, if the set knows it.
    pub fn category_of(&self, algorithm: Algorithm, digest: &str) -> Option<HashSetCategory> {
        self.find(algorithm, digest).map(|entry| entry.category)
    }

    /// Assign a category to a digest the set knows. Returns whether the
    /// digest was present.
    pub fn set_category(
        &mut self,
        algorithm: Algorithm,
        digest: &str,
        category: HashSetCategory,
    ) -> bool {
        let Some(digest) = parse_digest(algorithm, digest) else {
            return false;
        };
        match self.entries.get_mut(&DigestKey::new(algorithm, &digest)) {
            Some(entry) => {
                entry.category = category;
                true
            }
            None => false,
        }
    }

    /// Whether any of a file's digests is known.
    pub fn is_known(&self, hashes: &[(Algorithm, String)]) -> bool {
        hashes
            .iter()
            .any(|(algorithm, digest)| self.contains(*algorithm, digest))
    }

    /// Classify a file by its digests, as WinHex's hash database does.
    pub fn classify(&self, hashes: &[(Algorithm, String)]) -> HashCategory {
        if self.is_known(hashes) {
            HashCategory::Known
        } else {
            HashCategory::NotKnown
        }
    }

    /// [`classify`](Self::classify) for a file with its path and size.
    pub fn classify_file(&self, file: &FileHashes) -> HashCategory {
        self.classify(&file.hashes)
    }

    /// Split files into the known and the unknown ones, keeping their order.
    pub fn filter(&self, files: impl IntoIterator<Item = FileHashes>) -> FilterResult {
        let mut result = FilterResult::default();
        for file in files {
            if self.is_known(&file.hashes) {
                result.known.push(file);
            } else {
                result.unknown.push(file);
            }
        }
        result
    }

    /// Counts per algorithm, unique digests, source labels and total size.
    pub fn stats(&self) -> HashSetStats {
        let mut per_algorithm: Vec<(Algorithm, usize)> = Algorithm::ALL
            .iter()
            .map(|algorithm| (*algorithm, 0))
            .collect();
        let mut per_category: Vec<(HashSetCategory, usize)> = HashSetCategory::ALL
            .iter()
            .map(|category| (*category, 0))
            .collect();
        let mut sources = BTreeSet::new();
        let mut total_size = 0u64;
        for entry in self.entries.values() {
            if let Some(slot) = per_algorithm
                .iter_mut()
                .find(|(algorithm, _)| *algorithm == entry.algorithm)
            {
                slot.1 += 1;
            }
            if let Some(slot) = per_category
                .iter_mut()
                .find(|(category, _)| *category == entry.category)
            {
                slot.1 += 1;
            }
            if !entry.source.is_empty() {
                sources.insert(entry.source.clone());
            }
            total_size += entry.size;
        }
        HashSetStats {
            per_algorithm,
            unique_digests: self.entries.len(),
            sources,
            total_size,
            per_category,
        }
    }

    /// Export the set as CSV with one row per entry, importable back as is.
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        let mut header: Vec<String> = CSV_ORDER
            .iter()
            .map(|algorithm| csv_column_name(*algorithm).to_string())
            .collect();
        header.push("FileName".to_string());
        header.push("FileSize".to_string());
        header.push("ProductCode".to_string());
        header.push("HashCategory".to_string());
        write_csv_row(&mut out, &header);

        let mut rows: Vec<(&DigestKey, &HashEntry)> = self.entries.iter().collect();
        rows.sort_by(|(left, _), (right, _)| {
            left.algorithm
                .cmp(&right.algorithm)
                .then_with(|| left.digest.cmp(&right.digest))
        });
        for (key, entry) in rows {
            let mut fields: Vec<String> = CSV_ORDER
                .iter()
                .map(|algorithm| {
                    if entry.algorithm == *algorithm {
                        to_hex(&key.digest)
                    } else {
                        String::new()
                    }
                })
                .collect();
            fields.push(entry.name.clone());
            fields.push(entry.size.to_string());
            fields.push(entry.source.clone());
            fields.push(entry.category.slug().to_string());
            write_csv_row(&mut out, &fields);
        }
        out
    }

    /// A short human-readable summary of the set.
    pub fn summary(&self) -> String {
        let stats = self.stats();
        let mut out = String::new();
        let _ = writeln!(out, "Known-file hash set");
        let _ = writeln!(out, "  entries: {}", stats.unique_digests);
        let _ = writeln!(out, "  sources: {}", stats.sources.len());
        let _ = writeln!(out, "  total size: {} bytes", stats.total_size);
        for (algorithm, count) in &stats.per_algorithm {
            if *count > 0 {
                let _ = writeln!(out, "  {}: {count}", algorithm.label());
            }
        }
        for (category, count) in &stats.per_category {
            if *count > 0 {
                let _ = writeln!(out, "  {}: {count}", category.label());
            }
        }
        out
    }

    /// Save the set as a directory of bucket files, creating the directory
    /// if needed.
    ///
    /// The layout is one bucket file per (category, algorithm) pair that
    /// holds entries, named `{category}-{algorithm}.hxb` (for example
    /// `irrelevant-sha1.hxb` or `notable-md5.hxb`), in a flat directory
    /// this module owns. An empty set writes no buckets. Each bucket is
    /// written all-or-nothing: the content goes to a temporary file in the
    /// same directory and is renamed over the bucket file, so an
    /// interrupted save never leaves a torn bucket. Buckets left over from
    /// an earlier save that this set no longer writes are removed after
    /// the new buckets are in place. Other files in the directory are left
    /// alone. This is HexCraft's own format, not X-Ways' `.xhd` layout.
    ///
    /// Bucket layout (all integers little-endian, CRC-32 big-endian):
    ///
    /// ```text
    /// offset  size  field
    /// 0       4     magic "HXHB"
    /// 4       2     version (1)
    /// 6       1     algorithm code (see AlgorithmTag)
    /// 7       1     category code (0 irrelevant, 1 notable, 2 uncategorized)
    /// 8       4     entry count
    /// 12      ..    records, digest bytes strictly ascending:
    ///               digest (algorithm width), size u64,
    ///               name length u16 + UTF-8 bytes,
    ///               source length u16 + UTF-8 bytes
    /// last    4     CRC-32 (IEEE) of all preceding bytes
    /// ```
    pub fn save_to_dir(&self, dir: &Path) -> Result<(), HashSetError> {
        fs::create_dir_all(dir).map_err(|_| HashSetError::Io)?;

        let mut groups: BTreeMap<(u8, u8), Vec<(&[u8], &HashEntry)>> = BTreeMap::new();
        for (key, entry) in &self.entries {
            groups
                .entry((entry.category.code(), key.algorithm.0))
                .or_default()
                .push((&key.digest, entry));
        }

        let mut written: BTreeSet<String> = BTreeSet::new();
        for ((category_code, algorithm_code), records) in groups.iter_mut() {
            let category =
                HashSetCategory::from_code(*category_code).ok_or(HashSetError::Malformed)?;
            let algorithm = AlgorithmTag(*algorithm_code)
                .algorithm()
                .ok_or(HashSetError::Malformed)?;
            records.sort_by(|left, right| left.0.cmp(right.0));
            let file_name = bucket_file_name(category, algorithm);
            write_bucket(&dir.join(&file_name), category, algorithm, records)?;
            written.insert(file_name);
        }

        // Remove buckets an earlier save wrote that this set no longer has,
        // so a later load does not resurrect them.
        let read_dir = fs::read_dir(dir).map_err(|_| HashSetError::Io)?;
        for entry in read_dir {
            let entry = entry.map_err(|_| HashSetError::Io)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(BUCKET_SUFFIX) && !written.contains(&name) {
                fs::remove_file(entry.path()).map_err(|_| HashSetError::Io)?;
            }
        }
        Ok(())
    }

    /// Load a set saved by [`save_to_dir`](Self::save_to_dir).
    ///
    /// Every `.hxb` file in the directory must be a bucket named for the
    /// category and algorithm its header declares, and is checked record
    /// by record: magic, version, codes, the entry cap, string lengths,
    /// ascending digests, the CRC-32 trailer and the absence of trailing
    /// bytes. Anything else is [`HashSetError::Malformed`]; a directory
    /// that cannot be read is [`HashSetError::Io`]. Other files are
    /// ignored, and an empty directory loads as an empty set. Buckets are
    /// read in file-name order; should a digest appear in two buckets, the
    /// first bucket read wins, as with duplicate import rows.
    pub fn load_from_dir(dir: &Path) -> Result<Self, HashSetError> {
        let mut buckets: Vec<(String, PathBuf)> = Vec::new();
        let read_dir = fs::read_dir(dir).map_err(|_| HashSetError::Io)?;
        for entry in read_dir {
            let entry = entry.map_err(|_| HashSetError::Io)?;
            if !entry.file_type().map_err(|_| HashSetError::Io)?.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(BUCKET_SUFFIX) {
                buckets.push((name, entry.path()));
            }
        }
        buckets.sort();

        let mut set = Self::new();
        for (name, path) in &buckets {
            let (category, algorithm) =
                parse_bucket_file_name(name).ok_or(HashSetError::Malformed)?;
            read_bucket(path, category, algorithm, &mut set)?;
        }
        Ok(set)
    }

    /// Import one EnCase CSV row against a header. Returns whether the row
    /// carried a usable digest.
    fn import_encase_fields(
        &mut self,
        columns: &EncaseColumns,
        line: &str,
        report: &mut ImportReport,
    ) -> bool {
        let fields = parse_csv_line(line);
        let field = |index: Option<usize>| {
            index
                .and_then(|index| fields.get(index))
                .map(String::as_str)
                .unwrap_or("")
        };
        let name = field(columns.name).trim();
        let source = field(columns.source).trim();
        let size = field(columns.size).trim().parse::<u64>().unwrap_or(0);

        let mut valid = false;
        for &(index, algorithm) in &columns.digests {
            let Some(text) = fields.get(index) else {
                continue;
            };
            let digest = match algorithm {
                Some(algorithm) => parse_digest(algorithm, text).map(|digest| (algorithm, digest)),
                None => parse_encase_digest(text),
            };
            let Some((algorithm, digest)) = digest else {
                continue;
            };
            valid = true;
            match self.insert(algorithm, &digest, name, size, source) {
                InsertOutcome::New => report.imported += 1,
                InsertOutcome::Duplicate => report.duplicates += 1,
                InsertOutcome::Full => {
                    report.truncated = true;
                    break;
                }
            }
        }
        valid
    }

    /// Import one headerless EnCase line: digest tokens separated by commas,
    /// tabs or spaces, with an optional file name. Returns whether the row
    /// carried a usable digest.
    fn import_encase_loose(&mut self, line: &str, report: &mut ImportReport) -> bool {
        let mut name = String::new();
        let mut valid = false;
        'fields: for field in parse_csv_line(line) {
            for token in field.split_whitespace() {
                if let Some((algorithm, digest)) = parse_encase_digest(token) {
                    valid = true;
                    match self.insert(algorithm, &digest, &name, 0, "") {
                        InsertOutcome::New => report.imported += 1,
                        InsertOutcome::Duplicate => report.duplicates += 1,
                        InsertOutcome::Full => {
                            report.truncated = true;
                            break 'fields;
                        }
                    }
                } else if name.is_empty() && !token.chars().all(|c| c.is_ascii_digit()) {
                    name = token.to_string();
                }
            }
        }
        valid
    }

    /// Import one NSRL CSV row. Returns false when the entry cap stopped it.
    fn import_csv_fields(
        &mut self,
        columns: &NsrlColumns,
        fields: &[String],
        report: &mut ImportReport,
    ) -> bool {
        let field = |index: Option<usize>| {
            index
                .and_then(|index| fields.get(index))
                .map(String::as_str)
                .unwrap_or("")
        };
        let name = field(columns.name).trim();
        let source = field(columns.product).trim();
        let size = field(columns.size).trim().parse::<u64>().unwrap_or(0);
        // A HashCategory column (as [`KnownFiles::to_csv`] writes) wins;
        // plain NSRL rows are known-good, hence irrelevant.
        let category = HashSetCategory::from_slug(field(columns.category).trim())
            .unwrap_or(HashSetCategory::Irrelevant);

        let mut valid = false;
        for &(index, algorithm) in &columns.digests {
            let Some(text) = fields.get(index) else {
                continue;
            };
            let Some(digest) = parse_digest(algorithm, text) else {
                continue;
            };
            valid = true;
            match self.insert_categorized(algorithm, &digest, name, size, source, category) {
                InsertOutcome::New => report.imported += 1,
                InsertOutcome::Duplicate => report.duplicates += 1,
                InsertOutcome::Full => {
                    report.truncated = true;
                    return false;
                }
            }
        }
        if !valid {
            report.errors += 1;
        }
        true
    }

    fn insert(
        &mut self,
        algorithm: Algorithm,
        digest: &[u8],
        name: &str,
        size: u64,
        source: &str,
    ) -> InsertOutcome {
        self.insert_categorized(
            algorithm,
            digest,
            name,
            size,
            source,
            HashSetCategory::Uncategorized,
        )
    }

    fn insert_categorized(
        &mut self,
        algorithm: Algorithm,
        digest: &[u8],
        name: &str,
        size: u64,
        source: &str,
        category: HashSetCategory,
    ) -> InsertOutcome {
        let at_capacity = self.entries.len() >= MAX_ENTRIES;
        match self.entries.entry(DigestKey::new(algorithm, digest)) {
            Entry::Occupied(_) => InsertOutcome::Duplicate,
            Entry::Vacant(slot) => {
                if at_capacity {
                    return InsertOutcome::Full;
                }
                slot.insert(HashEntry {
                    algorithm,
                    name: clip(name, MAX_METADATA_LENGTH).to_string(),
                    size,
                    source: clip(source, MAX_METADATA_LENGTH).to_string(),
                    category,
                });
                InsertOutcome::New
            }
        }
    }
}

/// What an insert did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InsertOutcome {
    New,
    Duplicate,
    /// The set is at [`MAX_ENTRIES`].
    Full,
}

/// The algorithm columns written by [`KnownFiles::to_csv`], NSRL order first.
const CSV_ORDER: [Algorithm; 7] = [
    Algorithm::Sha1,
    Algorithm::Md5,
    Algorithm::Crc32,
    Algorithm::Sha256,
    Algorithm::Sha512,
    Algorithm::Crc16,
    Algorithm::Adler32,
];

fn csv_column_name(algorithm: Algorithm) -> &'static str {
    match algorithm {
        Algorithm::Crc16 => "CRC16",
        Algorithm::Crc32 => "CRC32",
        Algorithm::Adler32 => "Adler32",
        Algorithm::Md5 => "MD5",
        Algorithm::Sha1 => "SHA-1",
        Algorithm::Sha256 => "SHA-256",
        Algorithm::Sha512 => "SHA-512",
        Algorithm::Sha3_256 => "SHA3-256",
        Algorithm::Sha3_512 => "SHA3-512",
        Algorithm::Blake2b512 => "BLAKE2b-512",
        Algorithm::Ripemd160 => "RIPEMD-160",
    }
}

fn write_csv_row(out: &mut String, fields: &[String]) {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('"');
        for character in field.chars() {
            if character == '"' {
                out.push('"');
            }
            out.push(character);
        }
        out.push('"');
    }
    out.push_str("\r\n");
}

/// Which CSV columns carry what, matched by header name.
#[derive(Clone, Debug, Default)]
struct NsrlColumns {
    /// (column index, algorithm) for every digest column.
    digests: Vec<(usize, Algorithm)>,
    name: Option<usize>,
    size: Option<usize>,
    product: Option<usize>,
    category: Option<usize>,
}

impl NsrlColumns {
    /// The column layout NSRL files use when they carry no header.
    fn nsrl_default() -> Self {
        Self {
            digests: vec![
                (0, Algorithm::Sha1),
                (1, Algorithm::Md5),
                (2, Algorithm::Crc32),
            ],
            name: Some(3),
            size: Some(4),
            product: Some(5),
            category: None,
        }
    }

    /// Match a header row by name. Returns `None` when no field is a column
    /// we know, which means the line is data, not a header.
    fn from_header(fields: &[String]) -> Option<Self> {
        let mut columns = Self::default();
        let mut recognized = false;
        for (index, field) in fields.iter().enumerate() {
            let key = normalize_name(field);
            if let Some(algorithm) = algorithm_from_name(&key) {
                columns.digests.push((index, algorithm));
                recognized = true;
                continue;
            }
            match key.as_str() {
                "filename" | "name" => {
                    columns.name = Some(index);
                    recognized = true;
                }
                "filesize" | "size" => {
                    columns.size = Some(index);
                    recognized = true;
                }
                "productcode" | "product" | "source" => {
                    columns.product = Some(index);
                    recognized = true;
                }
                "hashcategory" | "category" => {
                    columns.category = Some(index);
                    recognized = true;
                }
                "opsystemcode" | "specialcode" => recognized = true,
                _ => {}
            }
        }
        recognized.then_some(columns)
    }
}

/// Which EnCase CSV columns carry what, matched by header name.
#[derive(Clone, Debug, Default)]
struct EncaseColumns {
    /// (column index, algorithm) for every digest column; a `None`
    /// algorithm is the generic `hash` column, whose digest width decides.
    digests: Vec<(usize, Option<Algorithm>)>,
    name: Option<usize>,
    size: Option<usize>,
    source: Option<usize>,
}

impl EncaseColumns {
    /// Match a header row by name. Returns `None` when no field is a column
    /// we know, which means the line is data, not a header.
    fn from_header(fields: &[String]) -> Option<Self> {
        let mut columns = Self::default();
        let mut recognized = false;
        for (index, field) in fields.iter().enumerate() {
            let key = normalize_name(field);
            if key == "hash" {
                columns.digests.push((index, None));
                recognized = true;
                continue;
            }
            if let Some(algorithm) = algorithm_from_name(&key) {
                columns.digests.push((index, Some(algorithm)));
                recognized = true;
                continue;
            }
            match key.as_str() {
                "filename" | "name" => {
                    columns.name = Some(index);
                    recognized = true;
                }
                "filesize" | "size" => {
                    columns.size = Some(index);
                    recognized = true;
                }
                "hashsetid" | "hashset" | "category" => {
                    columns.source = Some(index);
                    recognized = true;
                }
                _ => {}
            }
        }
        recognized.then_some(columns)
    }
}

/// Which ILook columns carry what, matched by header name.
#[derive(Clone, Debug, Default)]
struct IlookColumns {
    /// (column index, algorithm) for every digest column; a `None`
    /// algorithm is the v1 `V1Hash` column, whose algorithm the row's
    /// `HashType` value names.
    digests: Vec<(usize, Option<Algorithm>)>,
    hash_type: Option<usize>,
    name: Option<usize>,
    size: Option<usize>,
    source: Option<usize>,
}

impl IlookColumns {
    /// Match an ILook header row by name. Returns `None` when the row
    /// carries no ILook digest column, which means it is not a header.
    fn from_header(fields: &[String]) -> Option<Self> {
        let mut columns = Self::default();
        for (index, field) in fields.iter().enumerate() {
            match normalize_name(field).as_str() {
                "v1hash" => columns.digests.push((index, None)),
                "v3hash" | "v4hash" => columns.digests.push((index, Some(Algorithm::Md5))),
                "hashsha1" => columns.digests.push((index, Some(Algorithm::Sha1))),
                "hashsha256" => columns.digests.push((index, Some(Algorithm::Sha256))),
                "hashsha512" => columns.digests.push((index, Some(Algorithm::Sha512))),
                // Recognised in v3/v4, but no Algorithm covers SHA-384.
                "hashsha384" => {}
                "hashtype" => columns.hash_type = Some(index),
                "filename" | "name" => columns.name = Some(index),
                "filesize" | "size" => columns.size = Some(index),
                "setdescription" => columns.source = Some(index),
                _ => {}
            }
        }
        if columns.digests.is_empty() {
            None
        } else {
            Some(columns)
        }
    }
}

/// Parse a HashKeeper `.hke` header file into `hashset_id -> category`.
/// The CSV header carries `hashset_id` and `notable_flag` (1 notable,
/// 0 known); rows with an unknown flag get no category.
fn parse_hashkeeper_hke(
    text: &str,
    max_rows: usize,
) -> Result<HashMap<String, HashSetCategory>, HashSetError> {
    let mut lines = text.lines();
    let mut first = None;
    for line in lines.by_ref() {
        let line = line.strip_prefix('\u{feff}').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.trim().is_empty() {
            first = Some(line);
            break;
        }
    }
    let Some(first) = first else {
        return Err(HashSetError::Empty);
    };
    if first.len() > MAX_LINE_LENGTH {
        return Err(HashSetError::NoValidRows);
    }
    let fields = parse_csv_line(first);
    let mut id_column = None;
    let mut notable_column = None;
    for (index, field) in fields.iter().enumerate() {
        match normalize_name(field).as_str() {
            "hashsetid" => id_column = Some(index),
            "notableflag" => notable_column = Some(index),
            _ => {}
        }
    }
    if id_column.is_none() || notable_column.is_none() {
        return Err(HashSetError::NoValidRows);
    }
    let (id_column, notable_column) = (id_column.unwrap(), notable_column.unwrap());
    let mut categories = HashMap::new();
    let mut rows = 0;
    for line in lines {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        if rows >= max_rows {
            break;
        }
        rows += 1;
        if line.len() > MAX_LINE_LENGTH {
            continue;
        }
        let fields = parse_csv_line(line);
        let Some(id) = fields.get(id_column).map(String::as_str).map(str::trim) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let flag = fields
            .get(notable_column)
            .map(String::as_str)
            .unwrap_or("")
            .trim();
        let category = match flag {
            "1" | "true" | "yes" => HashSetCategory::Notable,
            "0" | "false" | "no" => HashSetCategory::Irrelevant,
            _ => HashSetCategory::Uncategorized,
        };
        categories.insert(id.to_owned(), category);
    }
    Ok(categories)
}

/// Names are compared loosely: case, spaces, dashes and quotes do not matter,
/// so "SHA-1", "sha1" and "SHA 1" are the same name.
fn normalize_name(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn algorithm_from_name(name: &str) -> Option<Algorithm> {
    match name {
        "crc16" => Some(Algorithm::Crc16),
        "crc32" => Some(Algorithm::Crc32),
        "adler32" => Some(Algorithm::Adler32),
        "md5" => Some(Algorithm::Md5),
        "sha1" => Some(Algorithm::Sha1),
        "sha256" => Some(Algorithm::Sha256),
        "sha512" => Some(Algorithm::Sha512),
        _ => None,
    }
}

/// Split one CSV line, honouring quotes and doubled quotes inside them.
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '"' if quoted => {
                if characters.peek() == Some(&'"') {
                    characters.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            }
            '"' => quoted = true,
            ',' if !quoted => fields.push(std::mem::take(&mut field)),
            _ => field.push(character),
        }
    }
    fields.push(field);
    fields
}

/// Parse a digest of unknown algorithm by its hex width, the way EnCase's
/// `hash` column and its headerless text lists carry them.
fn parse_encase_digest(text: &str) -> Option<(Algorithm, Vec<u8>)> {
    let text = text.trim();
    let bare = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let algorithm = match bare.len() {
        32 => Algorithm::Md5,
        40 => Algorithm::Sha1,
        64 => Algorithm::Sha256,
        128 => Algorithm::Sha512,
        _ => return None,
    };
    parse_digest(algorithm, bare).map(|digest| (algorithm, digest))
}

/// The digest fields one Project VIC media object contributed.
#[derive(Clone, Debug, Default)]
struct VicItem {
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    size: u64,
    category: Option<String>,
    name: Option<String>,
}

/// A bounded JSON reader for Project VIC data. It reads the `value` array
/// items one at a time and skips everything else, so nesting is capped at
/// [`VIC_MAX_DEPTH`], captured strings at [`MAX_LINE_LENGTH`] bytes, and
/// nothing is allocated in proportion to fields that are skipped. Any
/// structural problem is [`HashSetError::Malformed`].
struct VicParser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> VicParser<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, pos: 0 }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn peek_byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.pos += character.len_utf8();
        Some(character)
    }

    fn bump_byte(&mut self) -> Option<u8> {
        let byte = self.peek_byte()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while let Some(character) = self.peek() {
            if !character.is_ascii_whitespace() {
                break;
            }
            self.pos += character.len_utf8();
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), HashSetError> {
        self.skip_whitespace();
        if self.peek_byte() == Some(expected) {
            self.bump_byte();
            Ok(())
        } else {
            Err(HashSetError::Malformed)
        }
    }

    fn literal(&mut self, word: &str) -> Result<(), HashSetError> {
        if self.text[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(HashSetError::Malformed)
        }
    }

    /// Parse the media array after `value`, or a bare top-level array.
    /// Stops early, with `report.truncated` set, at the row cap or the
    /// entry cap; the caller then stops reading altogether.
    fn import_vic_array(
        &mut self,
        set: &mut KnownFiles,
        report: &mut ImportReport,
        max_rows: usize,
    ) -> Result<(), HashSetError> {
        self.expect(b'[')?;
        self.skip_whitespace();
        if self.peek_byte() == Some(b']') {
            self.bump_byte();
            return Ok(());
        }
        loop {
            if report.rows >= max_rows {
                report.truncated = true;
                return Ok(());
            }
            report.rows += 1;
            self.skip_whitespace();
            if self.peek_byte() == Some(b'{') {
                let item = self.parse_vic_item()?;
                let source = match &item.category {
                    Some(category) if !category.is_empty() => {
                        format!("VIC category {category}")
                    }
                    _ => "Project VIC".to_string(),
                };
                let name = item.name.as_deref().unwrap_or("");
                let mut valid = false;
                for (algorithm, text) in [
                    (Algorithm::Md5, &item.md5),
                    (Algorithm::Sha1, &item.sha1),
                    (Algorithm::Sha256, &item.sha256),
                ] {
                    let Some(text) = text else {
                        continue;
                    };
                    let Some(digest) = parse_digest(algorithm, text) else {
                        continue;
                    };
                    valid = true;
                    match set.insert_categorized(
                        algorithm,
                        &digest,
                        name,
                        item.size,
                        &source,
                        HashSetCategory::Notable,
                    ) {
                        InsertOutcome::New => report.imported += 1,
                        InsertOutcome::Duplicate => report.duplicates += 1,
                        InsertOutcome::Full => {
                            report.truncated = true;
                            return Ok(());
                        }
                    }
                }
                if !valid {
                    report.errors += 1;
                }
            } else {
                self.skip_value(0)?;
                report.errors += 1;
            }
            self.skip_whitespace();
            match self.bump_byte() {
                Some(b',') => continue,
                Some(b']') => return Ok(()),
                _ => return Err(HashSetError::Malformed),
            }
        }
    }

    /// Parse the top-level object, importing its `value` array and
    /// skipping every other key. The opening brace is already consumed.
    fn import_vic_object(
        &mut self,
        set: &mut KnownFiles,
        report: &mut ImportReport,
        max_rows: usize,
    ) -> Result<(), HashSetError> {
        let mut seen_value = false;
        self.skip_whitespace();
        if self.peek_byte() == Some(b'}') {
            self.bump_byte();
            return Err(HashSetError::Malformed);
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            if key == "value" {
                seen_value = true;
                self.import_vic_array(set, report, max_rows)?;
                if report.truncated {
                    return Ok(());
                }
            } else {
                self.skip_value(0)?;
            }
            self.skip_whitespace();
            match self.bump_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(HashSetError::Malformed),
            }
        }
        if seen_value {
            Ok(())
        } else {
            Err(HashSetError::Malformed)
        }
    }

    /// Parse one media object. The caller has checked for the brace.
    fn parse_vic_item(&mut self) -> Result<VicItem, HashSetError> {
        self.expect(b'{')?;
        let mut item = VicItem::default();
        self.skip_whitespace();
        if self.peek_byte() == Some(b'}') {
            self.bump_byte();
            return Ok(item);
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            match key.as_str() {
                "MD5" => item.md5 = self.optional_string()?,
                "SHA1" | "SHA-1" => item.sha1 = self.optional_string()?,
                "SHA256" | "SHA-256" => item.sha256 = self.optional_string()?,
                "FileName" => item.name = self.optional_string()?,
                "MediaSize" => {
                    item.size = self
                        .number_or_skip()?
                        .and_then(|token| token.parse::<u64>().ok())
                        .unwrap_or(0);
                }
                "Category" => {
                    self.skip_whitespace();
                    item.category = if self.peek_byte() == Some(b'"') {
                        Some(self.parse_string()?)
                    } else if matches!(self.peek_byte(), Some(b'0'..=b'9') | Some(b'-')) {
                        Some(self.number_token()?.to_string())
                    } else {
                        self.skip_value(0)?;
                        None
                    };
                }
                _ => self.skip_value(0)?,
            }
            self.skip_whitespace();
            match self.bump_byte() {
                Some(b',') => continue,
                Some(b'}') => return Ok(item),
                _ => return Err(HashSetError::Malformed),
            }
        }
    }

    /// A string value, or `None` when the value is not a string (it is
    /// skipped either way).
    fn optional_string(&mut self) -> Result<Option<String>, HashSetError> {
        self.skip_whitespace();
        if self.peek_byte() == Some(b'"') {
            Ok(Some(self.parse_string()?))
        } else {
            self.skip_value(0)?;
            Ok(None)
        }
    }

    /// A number token, or `None` when the value is not a number (it is
    /// skipped either way).
    fn number_or_skip(&mut self) -> Result<Option<&'a str>, HashSetError> {
        self.skip_whitespace();
        if matches!(self.peek_byte(), Some(b'0'..=b'9') | Some(b'-')) {
            Ok(Some(self.number_token()?))
        } else {
            self.skip_value(0)?;
            Ok(None)
        }
    }

    fn number_token(&mut self) -> Result<&'a str, HashSetError> {
        let start = self.pos;
        let mut digits = 0;
        while let Some(byte) = self.peek_byte() {
            if byte.is_ascii_digit() {
                digits += 1;
            } else if !matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
                break;
            }
            self.pos += 1;
        }
        if digits == 0 {
            Err(HashSetError::Malformed)
        } else {
            Ok(&self.text[start..self.pos])
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), HashSetError> {
        if depth > VIC_MAX_DEPTH {
            return Err(HashSetError::Malformed);
        }
        self.skip_whitespace();
        match self.peek_byte() {
            Some(b'"') => self.skip_string(),
            Some(b'{') => {
                self.bump_byte();
                self.skip_whitespace();
                if self.peek_byte() == Some(b'}') {
                    self.bump_byte();
                    return Ok(());
                }
                loop {
                    self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_whitespace();
                    match self.bump_byte() {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(()),
                        _ => return Err(HashSetError::Malformed),
                    }
                }
            }
            Some(b'[') => {
                self.bump_byte();
                self.skip_whitespace();
                if self.peek_byte() == Some(b']') {
                    self.bump_byte();
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_whitespace();
                    match self.bump_byte() {
                        Some(b',') => continue,
                        Some(b']') => return Ok(()),
                        _ => return Err(HashSetError::Malformed),
                    }
                }
            }
            Some(b't') => self.literal("true"),
            Some(b'f') => self.literal("false"),
            Some(b'n') => self.literal("null"),
            Some(b'0'..=b'9') | Some(b'-') => {
                self.number_token()?;
                Ok(())
            }
            _ => Err(HashSetError::Malformed),
        }
    }

    /// Parse a JSON string, decoding escapes. The decoded bytes are
    /// capped at [`MAX_LINE_LENGTH`]; a longer string is malformed.
    fn parse_string(&mut self) -> Result<String, HashSetError> {
        self.skip_whitespace();
        if self.bump() != Some('"') {
            return Err(HashSetError::Malformed);
        }
        let mut out = String::new();
        loop {
            let character = self.bump().ok_or(HashSetError::Malformed)?;
            match character {
                '"' => return Ok(out),
                '\\' => {
                    let escape = self.bump().ok_or(HashSetError::Malformed)?;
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
                                    return Err(HashSetError::Malformed);
                                }
                                let second = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(HashSetError::Malformed);
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(HashSetError::Malformed);
                            } else {
                                first
                            };
                            let decoded = char::from_u32(code).ok_or(HashSetError::Malformed)?;
                            out.push(decoded);
                        }
                        _ => return Err(HashSetError::Malformed),
                    }
                }
                character if (character as u32) < 0x20 => {
                    return Err(HashSetError::Malformed);
                }
                character => out.push(character),
            }
            if out.len() > MAX_LINE_LENGTH {
                return Err(HashSetError::Malformed);
            }
        }
    }

    /// Scan past a JSON string without building it.
    fn skip_string(&mut self) -> Result<(), HashSetError> {
        self.skip_whitespace();
        if self.bump() != Some('"') {
            return Err(HashSetError::Malformed);
        }
        loop {
            let character = self.bump().ok_or(HashSetError::Malformed)?;
            match character {
                '"' => return Ok(()),
                '\\' => {
                    self.bump().ok_or(HashSetError::Malformed)?;
                }
                character if (character as u32) < 0x20 => {
                    return Err(HashSetError::Malformed);
                }
                _ => {}
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, HashSetError> {
        let mut value = 0u32;
        for _ in 0..4 {
            let character = self.bump().ok_or(HashSetError::Malformed)?;
            let digit = character.to_digit(16).ok_or(HashSetError::Malformed)?;
            value = (value << 4) | digit;
        }
        Ok(value)
    }
}

/// A little-endian `u32` at `offset`, or `None` when the input is too short.
fn read_u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

/// The first `max` characters of `text`, cut at a character boundary.
fn clip(text: &str, max: usize) -> &str {
    match text.char_indices().nth(max) {
        Some((index, _)) => &text[..index],
        None => text,
    }
}

/// Decode a NUL-terminated UTF-16LE field, lossily, within its bounds.
fn utf16le_string(data: &[u8], (offset, length): (usize, usize)) -> String {
    let Some(bytes) = data.get(offset..offset + length) else {
        return String::new();
    };
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// The bucket file name for a category and algorithm.
fn bucket_file_name(category: HashSetCategory, algorithm: Algorithm) -> String {
    format!(
        "{}-{}{}",
        category.slug(),
        algorithm_slug(algorithm),
        BUCKET_SUFFIX
    )
}

/// The category and algorithm a bucket file name declares.
fn parse_bucket_file_name(name: &str) -> Option<(HashSetCategory, Algorithm)> {
    let stem = name.strip_suffix(BUCKET_SUFFIX)?;
    let (category, algorithm) = stem.rsplit_once('-')?;
    Some((
        HashSetCategory::from_slug(category)?,
        algorithm_from_slug(algorithm)?,
    ))
}

/// The CRC-32 trailer for a bucket: the digest [`Checksummer`] computes
/// over everything written before it, rendered as raw big-endian bytes
/// like [`Algorithm::raw`]. The hex round-trip through `finish` is exact:
/// it always renders eight hex digits for CRC-32.
fn bucket_crc32(checksummer: Checksummer) -> [u8; 4] {
    let hex = checksummer
        .finish()
        .into_iter()
        .find(|(algorithm, _)| *algorithm == Algorithm::Crc32)
        .map(|(_, hex)| hex)
        .unwrap_or_default();
    parse_digest(Algorithm::Crc32, &hex)
        .and_then(|digest| digest.try_into().ok())
        .unwrap_or([0; 4])
}

/// Write one bucket to `target`, all-or-nothing: the content is written
/// to a temporary file beside the target, synced, and renamed over it.
/// The temporary file is removed on any failure. `records` must be sorted
/// by digest bytes.
fn write_bucket(
    target: &Path,
    category: HashSetCategory,
    algorithm: Algorithm,
    records: &[(&[u8], &HashEntry)],
) -> Result<(), HashSetError> {
    static TEMP_SERIAL: AtomicU64 = AtomicU64::new(0);

    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let mut temp_path: Option<PathBuf> = None;
    let mut file: Option<File> = None;
    for _ in 0..16 {
        let candidate = parent.join(format!(
            ".{file_name}.hexcraft-{}-{}.tmp",
            std::process::id(),
            TEMP_SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(opened) => {
                temp_path = Some(candidate);
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(HashSetError::Io),
        }
    }
    let (Some(temp_path), Some(file)) = (temp_path, file) else {
        return Err(HashSetError::Io);
    };

    let written = {
        let mut writer = BufWriter::new(file);
        let mut checksummer = Checksummer::new();

        write_bucket_contents(&mut writer, &mut checksummer, category, algorithm, records)
            .and_then(|()| {
                writer
                    .write_all(&bucket_crc32(checksummer))
                    .map_err(|_| HashSetError::Io)
            })
            .and_then(|()| writer.flush().map_err(|_| HashSetError::Io))
            .and_then(|()| writer.get_ref().sync_all().map_err(|_| HashSetError::Io))
    };
    match written {
        Ok(()) => match fs::rename(&temp_path, target) {
            Ok(()) => Ok(()),
            Err(_) => {
                let _ = fs::remove_file(&temp_path);
                Err(HashSetError::Io)
            }
        },
        Err(error) => {
            let _ = fs::remove_file(&temp_path);
            Err(error)
        }
    }
}

fn write_bucket_contents(
    writer: &mut impl io::Write,
    checksummer: &mut Checksummer,
    category: HashSetCategory,
    algorithm: Algorithm,
    records: &[(&[u8], &HashEntry)],
) -> Result<(), HashSetError> {
    fn put(
        writer: &mut impl io::Write,
        checksummer: &mut Checksummer,
        bytes: &[u8],
    ) -> Result<(), HashSetError> {
        writer.write_all(bytes).map_err(|_| HashSetError::Io)?;
        checksummer.update(bytes);
        Ok(())
    }

    let count = u32::try_from(records.len()).map_err(|_| HashSetError::Malformed)?;
    let mut header = Vec::with_capacity(12);
    header.extend_from_slice(BUCKET_MAGIC);
    header.extend_from_slice(&BUCKET_VERSION.to_le_bytes());
    header.push(AlgorithmTag::of(algorithm).0);
    header.push(category.code());
    header.extend_from_slice(&count.to_le_bytes());
    put(writer, checksummer, &header)?;

    for (digest, entry) in records {
        put(writer, checksummer, digest)?;
        put(writer, checksummer, &entry.size.to_le_bytes())?;
        for text in [&entry.name, &entry.source] {
            let length = u16::try_from(text.len()).map_err(|_| HashSetError::Malformed)?;
            put(writer, checksummer, &length.to_le_bytes())?;
            put(writer, checksummer, text.as_bytes())?;
        }
    }
    Ok(())
}

/// Read one bucket file into `set`, checking it against the category and
/// algorithm its file name declares. Reads are streamed record by
/// record; the only allocations are the capped strings of one record.
fn read_bucket(
    path: &Path,
    expected_category: HashSetCategory,
    expected_algorithm: Algorithm,
    set: &mut KnownFiles,
) -> Result<(), HashSetError> {
    let file = File::open(path).map_err(|_| HashSetError::Io)?;
    let mut reader = BucketReader {
        inner: BufReader::new(file),
        checksummer: Checksummer::new(),
    };

    let mut magic = [0u8; 4];
    reader.read_checked(&mut magic)?;
    if magic != BUCKET_MAGIC {
        return Err(HashSetError::Malformed);
    }
    if reader.read_u16_le()? != BUCKET_VERSION {
        return Err(HashSetError::Malformed);
    }
    let algorithm = AlgorithmTag(reader.read_u8()?)
        .algorithm()
        .ok_or(HashSetError::Malformed)?;
    if algorithm != expected_algorithm {
        return Err(HashSetError::Malformed);
    }
    let category = HashSetCategory::from_code(reader.read_u8()?).ok_or(HashSetError::Malformed)?;
    if category != expected_category {
        return Err(HashSetError::Malformed);
    }
    let count = reader.read_u32_le()? as usize;
    if count > MAX_ENTRIES {
        return Err(HashSetError::Malformed);
    }

    let digest_length = digest_length(algorithm);
    let mut previous: Option<Vec<u8>> = None;
    for _ in 0..count {
        let mut digest = vec![0u8; digest_length];
        reader.read_checked(&mut digest)?;
        if let Some(previous) = &previous
            && digest.as_slice() <= previous.as_slice()
        {
            return Err(HashSetError::Malformed);
        }
        previous = Some(digest.clone());
        let size = reader.read_u64_le()?;
        let name = reader.read_string()?;
        let source = reader.read_string()?;
        match set.insert_categorized(algorithm, &digest, &name, size, &source, category) {
            InsertOutcome::New | InsertOutcome::Duplicate => {}
            InsertOutcome::Full => return Err(HashSetError::Malformed),
        }
    }

    let expected_crc = bucket_crc32(reader.checksummer.clone());
    let mut trailer = [0u8; 4];
    reader
        .inner
        .read_exact(&mut trailer)
        .map_err(bucket_read_error)?;
    if trailer != expected_crc {
        return Err(HashSetError::Malformed);
    }
    let mut extra = [0u8; 1];
    match reader.inner.read(&mut extra) {
        Ok(0) => Ok(()),
        Ok(_) => Err(HashSetError::Malformed),
        Err(error) => Err(bucket_read_error(error)),
    }
}

fn bucket_read_error(error: io::Error) -> HashSetError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        HashSetError::Malformed
    } else {
        HashSetError::Io
    }
}

/// A bucket reader that checksums everything it hands out, so the CRC-32
/// trailer covers the header and every record byte exactly once.
struct BucketReader {
    inner: BufReader<File>,
    checksummer: Checksummer,
}

impl BucketReader {
    fn read_checked(&mut self, buffer: &mut [u8]) -> Result<(), HashSetError> {
        self.inner.read_exact(buffer).map_err(bucket_read_error)?;
        self.checksummer.update(buffer);
        Ok(())
    }

    fn read_u8(&mut self) -> Result<u8, HashSetError> {
        let mut buffer = [0u8; 1];
        self.read_checked(&mut buffer)?;
        Ok(buffer[0])
    }

    fn read_u16_le(&mut self) -> Result<u16, HashSetError> {
        let mut buffer = [0u8; 2];
        self.read_checked(&mut buffer)?;
        Ok(u16::from_le_bytes(buffer))
    }

    fn read_u32_le(&mut self) -> Result<u32, HashSetError> {
        let mut buffer = [0u8; 4];
        self.read_checked(&mut buffer)?;
        Ok(u32::from_le_bytes(buffer))
    }

    fn read_u64_le(&mut self) -> Result<u64, HashSetError> {
        let mut buffer = [0u8; 8];
        self.read_checked(&mut buffer)?;
        Ok(u64::from_le_bytes(buffer))
    }

    fn read_string(&mut self) -> Result<String, HashSetError> {
        let length = self.read_u16_le()? as usize;
        if length > MAX_BUCKET_STRING_BYTES {
            return Err(HashSetError::Malformed);
        }
        let mut bytes = vec![0u8; length];
        self.read_checked(&mut bytes)?;
        String::from_utf8(bytes).map_err(|_| HashSetError::Malformed)
    }
}
