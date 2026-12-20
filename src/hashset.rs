//! Known-file hash sets, for filtering out files that are not interesting.
//!
//! [`KnownFiles`] holds reference digests from collections such as the NSRL.
//! It imports NSRL-style CSV, EnCase hash sets (the CSV text form and the
//! legacy binary form) and a plain text form, looks digests up by algorithm,
//! classifies files as known or not known, and exports CSV and a summary.
//! Inputs that hold no rows at all are rejected with [`HashSetError`], while
//! individual bad rows are skipped and counted in the [`ImportReport`].
//!
//! Every importer is bounded: a line longer than [`MAX_LINE_LENGTH`] is
//! counted as an error row instead of being split into fields, and a set
//! never grows past [`MAX_ENTRIES`] entries.

use crate::checksums::{Algorithm, to_hex};
use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::fmt::{self, Write as _};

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
        })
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
}

impl fmt::Display for HashSetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashSetError::Empty => write!(formatter, "the hash set input is empty"),
            HashSetError::NoValidRows => write!(formatter, "the hash set input has no valid rows"),
            HashSetError::Malformed => write!(formatter, "the hash set input is malformed"),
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

    /// Import an EnCase legacy binary hash set, adding to the set.
    ///
    /// The file starts with the `HASH\r\n\xff\x00` magic, holds the MD5 count
    /// at offset 0x10, a UTF-16LE set name at 0x408 and category at 0x458,
    /// and 18-byte records (MD5 plus two separator bytes) from 0x480. Only
    /// the MD5 digest is stored per record, so entries carry the set name and
    /// category with size 0. A count larger than the records present or than
    /// `max_entries` imports what is there and reports it truncated.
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
            match self.insert(Algorithm::Md5, digest, &name, 0, &source) {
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
        let mut sources = BTreeSet::new();
        let mut total_size = 0u64;
        for entry in self.entries.values() {
            if let Some(slot) = per_algorithm
                .iter_mut()
                .find(|(algorithm, _)| *algorithm == entry.algorithm)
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
        out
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

        let mut valid = false;
        for &(index, algorithm) in &columns.digests {
            let Some(text) = fields.get(index) else {
                continue;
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

    fn insert(
        &mut self,
        algorithm: Algorithm,
        digest: &[u8],
        name: &str,
        size: u64,
        source: &str,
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
