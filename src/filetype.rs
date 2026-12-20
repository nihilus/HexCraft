//! File type identification in the spirit of the UNIX `file` command.
//!
//! [`identify`] reads at most the first 64 KiB of the input plus a few small
//! structures (a boot sector, a ZIP end record, a compound-file directory)
//! and returns a [`FileType`]: a `file`-style description, a MIME type, an
//! extension, a category and the details that were actually read.
//!
//! The checks are layered, strongest evidence first: executables and
//! documents, archives, media, Windows artifacts, filesystems, disk images
//! and encryption, then text, and finally `data` with its entropy. Every
//! call into one of the crate's format parsers is treated as a guess that
//! may fail: a malformed or hostile file falls through to the next layer
//! instead of panicking.
//!
//! # How a type is decided
//!
//! Identification starts from a magic signature: fixed bytes at a known
//! offset (`PK\x03\x04`, `\x89PNG`, ...) or a small header parsed by the
//! matching module of this crate. A signature only proposes a type; the
//! structure behind it decides how much to trust the answer, recorded as a
//! [`Confidence`]:
//!
//! - [`Confidence::High`]: a signature and a successful structure parse
//!   agreed.
//! - [`Confidence::Medium`]: a heuristic decided it, such as a text
//!   encoding or a header that could only be read in part.
//! - [`Confidence::Low`]: only the first bytes matched, or nothing did and
//!   the answer is `data`.
//!
//! # Extension hints and mismatch detection
//!
//! The content always decides the type; an extension is only a hint.
//! [`describe_path`] lets the extension of a path refine a generic answer
//! when the bytes agree with it (comma-separated text named `table.csv`),
//! and [`summarize`] compares the extension with the identified type
//! instead of trusting it, recording a [`FindingKind::ExtensionMismatch`]
//! [`Finding`] when they disagree. The same summary reports a second file
//! format at a later offset ([`FindingKind::Polyglot`]) and near-random
//! data under a plain-text name ([`FindingKind::EntropyContradiction`]).
//!
//! # Bounded reads
//!
//! No check reads the whole input: at most 64 KiB are sampled for text and
//! scanning, a compound file is capped at 4 MiB for the OLE parser, and a
//! ZIP central directory at 1 MiB and 512 entries. Offsets are clamped to
//! the input before every read, so truncated or hostile input yields a
//! short answer, never a panic.

use std::fmt;
use std::ops::Range;

use crate::analysis::{EntropyClass, EntropyConfig, entropy_regions_with};

/// Re-exported content findings: one anomaly seen at an offset
/// ([`Finding`]) and the kinds it can have ([`FindingKind`]).
pub use crate::analysis::{Finding, FindingKind};

/// How much of the input is inspected for text and for scanning.
const SAMPLE_LIMIT: usize = 64 * 1024;

/// How much of a compound file is handed to the OLE parser.
///
/// Its directory can sit anywhere in the file and it reads every stream, so
/// the input is capped; a directory beyond the cap costs the stream names,
/// not the identification.
const OLE_LIMIT: usize = 4 * 1024 * 1024;

/// The most ZIP central-directory entries whose names are collected.
const MAX_ZIP_ENTRIES: usize = 512;

/// The most ZIP central-directory bytes walked.
const MAX_ZIP_DIRECTORY: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// What a file was identified as, as returned by [`identify`].
///
/// `Display` renders `description (mime)`. Even a truncated or hostile
/// input gets an answer: when nothing structural matches, the type falls
/// back to text or `data` with [`Confidence::Low`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileType {
    /// A `file`-style description, such as `PDF document, version 1.7`.
    pub description: String,
    /// The MIME type, such as `application/pdf`.
    pub mime: String,
    /// The usual extension for this type, without the dot; `None` when the
    /// type has no conventional extension.
    pub extension: Option<String>,
    /// The broad family the type belongs to.
    pub category: Category,
    /// How much the answer is backed by structure rather than a guess.
    pub confidence: Confidence,
    /// What was actually read, as `(label, value)` pairs in the order the
    /// identification produced them, with values already formatted for a UI.
    pub details: Vec<(String, String)>,
}

impl FileType {
    fn new(description: impl Into<String>, mime: &str, category: Category) -> FileType {
        FileType {
            description: description.into(),
            mime: mime.to_string(),
            extension: None,
            category,
            confidence: Confidence::High,
            details: Vec::new(),
        }
    }

    fn extension(mut self, extension: &str) -> Self {
        self.extension = Some(extension.to_string());
        self
    }

    fn confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    fn detail(mut self, label: &str, value: impl ToString) -> Self {
        self.details.push((label.to_string(), value.to_string()));
        self
    }

    fn push_detail(&mut self, label: &str, value: impl ToString) {
        self.details.push((label.to_string(), value.to_string()));
    }

    /// Whether the MIME type equals `mime`, ignoring case and surrounding
    /// whitespace.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::filetype::identify;
    ///
    /// let png = identify(b"\x89PNG\r\n\x1A\n");
    /// assert!(png.has_mime("image/png"));
    /// assert!(png.has_mime("IMAGE/PNG"));
    /// assert!(!png.has_mime("image/jpeg"));
    /// ```
    pub fn has_mime(&self, mime: &str) -> bool {
        self.mime.eq_ignore_ascii_case(mime.trim())
    }

    /// Whether the extension equals `extension`, ignoring case and an
    /// optional leading dot. A type with no conventional extension never
    /// matches.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::filetype::identify;
    ///
    /// let png = identify(b"\x89PNG\r\n\x1A\n");
    /// assert!(png.has_extension("png"));
    /// assert!(png.has_extension(".PNG"));
    /// assert!(!png.has_extension("jpg"));
    /// ```
    pub fn has_extension(&self, extension: &str) -> bool {
        let extension = extension.trim().trim_start_matches('.');
        self.extension
            .as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(extension))
    }
}

impl fmt::Display for FileType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.description, self.mime)
    }
}

/// The broad family of an identified type, from [`FileType`].
///
/// It groups types for filtering and display; the MIME type carries the
/// precise answer. [`Category::label`] gives a stable lower-case name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    /// Pictures and graphics: PNG, JPEG, TIFF, SVG and the like.
    Image,
    /// Sound: WAV, FLAC, Ogg audio, MP3.
    Audio,
    /// Moving pictures: MP4, Matroska, MPEG, AVI.
    Video,
    /// Containers and compressed streams: ZIP, tar, gzip, ar.
    Archive,
    /// Documents and structured containers: PDF, OLE, OOXML, XML, JSON.
    Document,
    /// Executables and objects: ELF, PE, Mach-O, Java class, COFF.
    Executable,
    /// Database files: SQLite.
    Database,
    /// On-disk filesystems: FAT, ext, NTFS, ISO 9660.
    Filesystem,
    /// Virtual disk and partition images: QCOW2, VHD, VMDK, MBR.
    DiskImage,
    /// Encrypted volumes: LUKS, BitLocker.
    Encrypted,
    /// Readable text, including scripts and markup.
    Text,
    /// Unrecognised binary data, reported with its entropy.
    Data,
    /// Windows-specific artifacts: registry hives, EVTX, LNK, Prefetch.
    WindowsArtifact,
    /// A type that fits nowhere else.
    Other,
}

impl Category {
    /// A short lower-case name, matching the signature database's categories.
    ///
    /// Returns a `'static` string such as `"image"`; `"disk image"` and
    /// `"windows artifact"` are the labels that contain a space.
    pub fn label(self) -> &'static str {
        match self {
            Category::Image => "image",
            Category::Audio => "audio",
            Category::Video => "video",
            Category::Archive => "archive",
            Category::Document => "document",
            Category::Executable => "executable",
            Category::Database => "database",
            Category::Filesystem => "filesystem",
            Category::DiskImage => "disk image",
            Category::Encrypted => "encrypted",
            Category::Text => "text",
            Category::Data => "data",
            Category::WindowsArtifact => "windows artifact",
            Category::Other => "other",
        }
    }
}

/// How much the answer is backed by structure rather than a guess.
///
/// Ordered from weakest to strongest evidence, so `confidence >=
/// Confidence::Medium` is a usable filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Only the first bytes matched, or the type is unknown.
    Low,
    /// A heuristic (text encoding, partial header) decided it.
    Medium,
    /// A signature and a successful structure parse agreed.
    High,
}

/// A magic signature: fixed bytes expected at a fixed offset.
///
/// Matching is bounds-checked, so a signature can be tested against any
/// input, however short or hostile. [`crate::template::TemplateRepository`]
/// uses signatures to index templates by file-type magic.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Signature {
    offset: usize,
    bytes: Vec<u8>,
}

impl Signature {
    /// The longest pattern accepted, so matching stays cheap.
    pub const MAX_BYTES: usize = 4096;

    /// The signature of `pattern` at `offset`, or `None` when the pattern is
    /// empty or longer than [`Signature::MAX_BYTES`].
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::filetype::Signature;
    ///
    /// let ntfs = Signature::at(3, b"NTFS    ").unwrap();
    /// assert_eq!(ntfs.offset(), 3);
    /// assert!(ntfs.matches(b"\xEB\x52\x90NTFS    rest"));
    /// assert!(!ntfs.matches(b"NTFS"));
    /// ```
    pub fn at(offset: usize, pattern: impl AsRef<[u8]>) -> Option<Signature> {
        let pattern = pattern.as_ref();
        if pattern.is_empty() || pattern.len() > Signature::MAX_BYTES {
            return None;
        }
        Some(Signature {
            offset,
            bytes: pattern.to_vec(),
        })
    }

    /// The signature of `pattern` at offset 0.
    ///
    /// # Examples
    ///
    /// ```
    /// use hexcraft::filetype::Signature;
    ///
    /// let elf = Signature::prefix(b"\x7FELF").unwrap();
    /// assert!(elf.matches(b"\x7FELF\x02\x01\x01"));
    /// assert!(!elf.matches(b"MZ"));
    /// ```
    pub fn prefix(pattern: impl AsRef<[u8]>) -> Option<Signature> {
        Signature::at(0, pattern)
    }

    /// Where the pattern must appear.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// The bytes the signature expects.
    pub fn pattern(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether `data` holds the pattern at the offset.
    ///
    /// The read is bounds-checked, so truncated input is a miss, not a panic.
    pub fn matches(&self, data: &[u8]) -> bool {
        self.offset
            .checked_add(self.bytes.len())
            .and_then(|end| data.get(self.offset..end))
            .is_some_and(|window| window == self.bytes.as_slice())
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Identify `bytes` as a file type.
///
/// Only the first 64 KiB and a few small structures are inspected. Hostile
/// or truncated input always yields an answer (`data` at worst), never a
/// panic.
///
/// # Examples
///
/// ```
/// use hexcraft::filetype::{identify, Category};
///
/// let file_type = identify(b"%PDF-1.7\n");
/// assert_eq!(file_type.mime, "application/pdf");
/// assert_eq!(file_type.category, Category::Document);
/// assert_eq!(file_type.extension.as_deref(), Some("pdf"));
/// ```
pub fn identify(bytes: &[u8]) -> FileType {
    if bytes.is_empty() {
        return empty_file();
    }
    // A BOM for a wide encoding is conclusive and cannot be confused with
    // any of the binary formats below; single-byte text still goes through
    // the markup and script checks later on.
    if let Some(kind) = bom_text_kind(&bytes[..bytes.len().min(SAMPLE_LIMIT)])
        && !kind.is_single_byte()
    {
        return text_file(bytes, kind);
    }
    identify_structured(bytes)
        .or_else(|| identify_text(bytes))
        .unwrap_or_else(|| data_file(bytes))
}

/// Whether `bytes` can be read as text (ASCII, UTF-8, UTF-16/32 or Latin-1).
///
/// A file with a recognised binary structure is never text, even when its
/// bytes happen to be printable; an empty file is trivially text.
///
/// # Examples
///
/// ```
/// use hexcraft::filetype::is_text;
///
/// assert!(is_text(b"hello, world\n"));
/// assert!(!is_text(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
/// ```
pub fn is_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bom_text_kind(&bytes[..bytes.len().min(SAMPLE_LIMIT)]).is_some() {
        return true;
    }
    identify_structured(bytes).is_none() && text_kind(bytes).is_some()
}

/// Identify `bytes` and let the extension of `path` refine a generic answer.
///
/// The extension is only used when the content agrees with it: a PDF named
/// `notes.docx` stays a PDF document, while consistent comma-separated text
/// named `table.csv` is reported as CSV text.
///
/// `path` is only used for its extension; the file is never opened here.
///
/// # Examples
///
/// ```
/// use hexcraft::filetype::describe_path;
///
/// assert_eq!(describe_path(b"name,age\nAda,36\n", "table.csv"), "CSV text");
/// assert_eq!(
///     describe_path(b"%PDF-1.4\n", "notes.docx"),
///     "PDF document, version 1.4"
/// );
/// ```
pub fn describe_path(bytes: &[u8], path: &str) -> String {
    let mut file_type = identify(bytes);
    refine_from_path(&mut file_type, bytes, path);
    file_type.description
}

fn empty_file() -> FileType {
    FileType::new("empty", "inode/x-empty", Category::Data)
        .confidence(Confidence::High)
        .detail("size", 0)
}

fn data_file(bytes: &[u8]) -> FileType {
    let sample = &bytes[..bytes.len().min(SAMPLE_LIMIT)];
    let entropy = shannon_entropy(sample);
    let prefix: Vec<String> = sample
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02X}"))
        .collect();
    FileType::new("data", "application/octet-stream", Category::Data)
        .confidence(Confidence::Low)
        .detail("entropy", format!("{entropy:.2}"))
        .detail("first bytes", prefix.join(" "))
        .detail("size", bytes.len())
}

/// Shannon entropy in bits per byte, over the whole of `data`.
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

fn refine_from_path(file_type: &mut FileType, bytes: &[u8], path: &str) {
    let Some(extension) = path_extension(path) else {
        return;
    };
    // The content's own answer always wins. An extension may only make a
    // generic answer more specific, and only when the bytes back it up.
    if file_type.category == Category::Text {
        match extension.as_str() {
            "csv" if looks_like_delimited(bytes, b',') => {
                file_type.description = "CSV text".to_string();
                file_type.mime = "text/csv".to_string();
                file_type.extension = Some("csv".to_string());
                file_type.push_detail("path extension", ".csv (confirmed by content)");
            }
            "tsv" if looks_like_delimited(bytes, b'\t') => {
                file_type.description = "TSV text".to_string();
                file_type.mime = "text/tab-separated-values".to_string();
                file_type.extension = Some("tsv".to_string());
                file_type.push_detail("path extension", ".tsv (confirmed by content)");
            }
            _ => {}
        }
    }
}

fn path_extension(path: &str) -> Option<String> {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let (stem, extension) = name.rsplit_once('.')?;
    // A leading dot names a hidden file, not an extension.
    if stem.is_empty() || extension.is_empty() {
        return None;
    }
    Some(extension.to_ascii_lowercase())
}

/// Whether the text has at least two lines with the same field count.
fn looks_like_delimited(bytes: &[u8], delimiter: u8) -> bool {
    let sample = &bytes[..bytes.len().min(SAMPLE_LIMIT)];
    let text = match std::str::from_utf8(sample) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            match std::str::from_utf8(&sample[..error.valid_up_to()]) {
                Ok(text) => text,
                Err(_) => return false,
            }
        }
        Err(_) => return false,
    };
    let separator = char::from(delimiter);
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    let fields = first.split(separator).count();
    if fields < 2 {
        return false;
    }
    let mut rows = 0;
    for line in lines.take(100) {
        if line.split(separator).count() != fields {
            return false;
        }
        rows += 1;
    }
    rows > 0
}

// ---------------------------------------------------------------------------
// Layered identification
// ---------------------------------------------------------------------------

fn identify_structured(bytes: &[u8]) -> Option<FileType> {
    identify_executable(bytes)
        .or_else(|| identify_document(bytes))
        .or_else(|| identify_archive(bytes))
        .or_else(|| identify_media(bytes))
        .or_else(|| identify_artifact(bytes))
        .or_else(|| identify_filesystem(bytes))
        .or_else(|| identify_disk_image(bytes))
        .or_else(|| identify_encrypted(bytes))
}

/// Run a parser from another module, treating a panic like a parse error.
///
/// Identification runs on arbitrary, often hostile input; a file type guess
/// must never take the application down. The parsers return errors for bad
/// input, so this only guards against a parser bug.
fn guarded<T, E>(parse: impl FnOnce() -> Result<T, E>) -> Option<T> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(parse)) {
        Ok(Ok(value)) => Some(value),
        Ok(Err(_)) | Err(_) => None,
    }
}

// ---------------------------------------------------------------------------
// Byte access
// ---------------------------------------------------------------------------

fn array_at<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let slice = bytes.get(offset..offset.checked_add(N)?)?;
    let mut array = [0u8; N];
    array.copy_from_slice(slice);
    Some(array)
}

fn le16(bytes: &[u8], offset: usize) -> Option<u16> {
    array_at::<2>(bytes, offset).map(u16::from_le_bytes)
}

fn be16(bytes: &[u8], offset: usize) -> Option<u16> {
    array_at::<2>(bytes, offset).map(u16::from_be_bytes)
}

fn le32(bytes: &[u8], offset: usize) -> Option<u32> {
    array_at::<4>(bytes, offset).map(u32::from_le_bytes)
}

fn be32(bytes: &[u8], offset: usize) -> Option<u32> {
    array_at::<4>(bytes, offset).map(u32::from_be_bytes)
}

fn le64(bytes: &[u8], offset: usize) -> Option<u64> {
    array_at::<8>(bytes, offset).map(u64::from_le_bytes)
}

fn be64(bytes: &[u8], offset: usize) -> Option<u64> {
    array_at::<8>(bytes, offset).map(u64::from_be_bytes)
}

/// Whether `expected` sits exactly at `offset`.
fn has_at(bytes: &[u8], offset: usize, expected: &[u8]) -> bool {
    offset
        .checked_add(expected.len())
        .and_then(|end| bytes.get(offset..end))
        == Some(expected)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn starts_with_ci(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// A NUL-terminated ASCII string starting at `start`.
fn cstring(bytes: &[u8], start: usize) -> Option<String> {
    let rest = bytes.get(start..)?;
    let end = rest.iter().position(|&byte| byte == 0)?;
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// A NUL-terminated UTF-16LE string of at most `max_bytes` bytes.
fn utf16le_string(bytes: &[u8], offset: usize, max_bytes: usize) -> Option<String> {
    let data = bytes.get(offset..offset.checked_add(max_bytes)?)?;
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn trim_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.trim_matches(|c: char| c == ' ' || c == '\0')
        .to_string()
}

fn uuid_text(uuid: &[u8]) -> Option<String> {
    if uuid.len() != 16 {
        return None;
    }
    let mut hex = String::with_capacity(32);
    for byte in uuid {
        use fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

// ---------------------------------------------------------------------------
// Executables
// ---------------------------------------------------------------------------

fn identify_executable(bytes: &[u8]) -> Option<FileType> {
    let mut file_type = identify_unpacked_executable(bytes)?;
    if let Some(packed) = crate::upx::detect(bytes) {
        file_type.description.push_str(&format!(
            ", UPX packed ({}, {} bytes unpacked)",
            packed.method, packed.unpacked_size
        ));
        file_type.push_detail("packer", format!("UPX, {}", packed.method));
        file_type.push_detail("unpacked size", packed.unpacked_size);
    }
    Some(file_type)
}

fn identify_unpacked_executable(bytes: &[u8]) -> Option<FileType> {
    if bytes.starts_with(&crate::elf::ELF_MAGIC) {
        return Some(describe_elf(bytes));
    }
    if bytes.starts_with(b"MZ") {
        return Some(describe_pe(bytes));
    }
    if is_java_class(bytes) {
        return Some(describe_java_class(bytes));
    }
    if is_macho_magic(bytes) {
        return Some(describe_macho(bytes));
    }
    if bytes.starts_with(crate::dyld_cache::MAGIC) {
        return Some(describe_dyld_cache(bytes));
    }
    if let Some(image) = crate::img4::parse(bytes) {
        return Some(describe_img4(&image));
    }
    if bytes.starts_with(crate::ar::MAGIC) {
        return Some(describe_archive(bytes));
    }
    // COFF has only a two-byte magic, so the whole headers must parse.
    guarded(|| crate::coff::Coff::parse(bytes)).map(|coff| describe_coff(&coff))
}

fn describe_dyld_cache(bytes: &[u8]) -> FileType {
    let description = match guarded(|| crate::dyld_cache::DyldCache::parse(bytes)) {
        Some(cache) => format!(
            "dyld shared cache ({}), {} images",
            cache.architecture,
            cache.images.len()
        ),
        None => "dyld shared cache".to_string(),
    };
    FileType::new(
        description,
        "application/x-dyld-shared-cache",
        Category::Executable,
    )
    .confidence(Confidence::High)
}

fn describe_img4(image: &crate::img4::Image<'_>) -> FileType {
    let state = if image.encrypted {
        "encrypted".to_string()
    } else if image.compression == crate::img4::Compression::None {
        "not compressed".to_string()
    } else {
        format!("{} compressed", image.compression.name())
    };
    let description = match image.container {
        Some(container) => format!("Apple {container} {} image, {state}", image.kind),
        None => format!("{} stream", image.compression.name()),
    };
    let mut file_type = FileType::new(description, "application/x-img4", Category::Archive)
        .confidence(Confidence::High)
        .detail("payload bytes", image.payload.len());
    if !image.description.is_empty() {
        file_type.push_detail("description", &image.description);
    }
    file_type
}

fn describe_archive(bytes: &[u8]) -> FileType {
    let members = guarded(|| crate::ar::Archive::parse(bytes)).map(|archive| archive.members);
    // A Debian package is an ar archive with a fixed first member.
    let debian = members
        .as_ref()
        .and_then(|members| members.first())
        .is_some_and(|first| first.name == "debian-binary");
    let (description, mime, extension) = if debian {
        (
            "Debian binary package",
            "application/vnd.debian.binary-package",
            "deb",
        )
    } else {
        ("ar archive (static library)", "application/x-archive", "a")
    };
    let mut file_type = FileType::new(description, mime, Category::Archive)
        .extension(extension)
        .confidence(Confidence::High);
    if let Some(members) = members {
        file_type.push_detail("members", members.len());
    }
    file_type
}

fn describe_coff(coff: &crate::coff::Coff) -> FileType {
    let mut file_type = FileType::new(
        coff.description(),
        "application/x-coff",
        Category::Executable,
    )
    .confidence(Confidence::Medium)
    .detail("machine", coff.machine.name())
    .detail("sections", coff.sections.len())
    .detail("symbols", coff.symbols.len());
    if let Some(entry) = coff.entry {
        file_type.push_detail("entry", format!("{entry:#x}"));
    }
    file_type
}

fn describe_elf(bytes: &[u8]) -> FileType {
    match guarded(|| crate::elf::Elf::parse(bytes)) {
        Some(elf) => {
            let bits = if elf.is_64() { 64 } else { 32 };
            let order = if elf.is_little_endian() { "LSB" } else { "MSB" };
            let kind = match elf.file_type() {
                crate::elf::Elf::ET_EXEC => "executable",
                crate::elf::Elf::ET_DYN if elf.interpreter().is_some() => "pie executable",
                crate::elf::Elf::ET_DYN => "shared object",
                crate::elf::Elf::ET_REL => "relocatable",
                crate::elf::Elf::ET_CORE => "core file",
                _ => "executable",
            };
            let mut description = format!("ELF {bits}-bit {order} {kind}, {}", elf.machine_name());
            if let Some(interpreter) = elf.interpreter() {
                description.push_str(&format!(", dynamically linked, interpreter {interpreter}"));
            } else if !elf.needed_libraries().is_empty() {
                description.push_str(", dynamically linked");
            } else {
                description.push_str(", statically linked");
            }
            let mut file_type =
                FileType::new(description, "application/x-elf", Category::Executable)
                    .extension("elf")
                    .confidence(Confidence::High)
                    .detail("class", elf.class_name())
                    .detail(
                        "endianness",
                        if elf.is_little_endian() {
                            "little-endian"
                        } else {
                            "big-endian"
                        },
                    )
                    .detail("type", elf.file_type_name())
                    .detail("machine", elf.machine_name());
            if let Some(interpreter) = elf.interpreter() {
                file_type.push_detail("interpreter", interpreter);
            }
            if !elf.needed_libraries().is_empty() {
                file_type.push_detail("needed libraries", elf.needed_libraries().join(", "));
            }
            file_type
        }
        None => describe_elf_header(bytes),
    }
}

/// ELF identification when the full parse fails: enough for the header line.
fn describe_elf_header(bytes: &[u8]) -> FileType {
    let class = bytes.get(4).copied().unwrap_or(0);
    let encoding = bytes.get(5).copied().unwrap_or(0);
    let bits = match class {
        crate::elf::ELFCLASS32 => 32,
        crate::elf::ELFCLASS64 => 64,
        _ => 0,
    };
    let order = match encoding {
        crate::elf::ELFDATA2LSB => "LSB",
        crate::elf::ELFDATA2MSB => "MSB",
        _ => "unknown",
    };
    let (file_type, machine) = if encoding == crate::elf::ELFDATA2LSB {
        (le16(bytes, 16).unwrap_or(0), le16(bytes, 18).unwrap_or(0))
    } else if encoding == crate::elf::ELFDATA2MSB {
        (be16(bytes, 16).unwrap_or(0), be16(bytes, 18).unwrap_or(0))
    } else {
        (0, 0)
    };
    let kind = match file_type {
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core file",
        _ => "executable",
    };
    let description = if bits == 0 {
        "ELF data".to_string()
    } else {
        format!(
            "ELF {bits}-bit {order} {kind}, {}",
            crate::elf::machine_name(machine)
        )
    };
    FileType::new(description, "application/x-elf", Category::Executable)
        .extension("elf")
        .confidence(Confidence::Medium)
        .detail("machine", crate::elf::machine_name(machine))
}

fn describe_pe(bytes: &[u8]) -> FileType {
    match guarded(|| crate::pe::Pe::parse(bytes)) {
        Some(pe) => {
            let format = if pe.optional_header().is_pe32_plus() {
                "PE32+"
            } else {
                "PE32"
            };
            let dll = if pe.is_dll() { " (DLL)" } else { "" };
            let subsystem = match pe.subsystem() {
                crate::pe::OptionalHeader::SUBSYSTEM_WINDOWS_GUI => "GUI".to_string(),
                crate::pe::OptionalHeader::SUBSYSTEM_WINDOWS_CUI => "console".to_string(),
                other => pe
                    .subsystem_name()
                    .to_string()
                    .to_lowercase()
                    .replace("windows ", "")
                    .to_string()
                    .replace("unknown", &format!("subsystem {other}")),
            };
            let machine = match pe.machine_name() {
                "x64" => "x86-64",
                other => other,
            };
            let extension = if pe.is_dll() { "dll" } else { "exe" };
            FileType::new(
                format!("{format} executable{dll} ({subsystem}) {machine}, for MS Windows"),
                "application/vnd.microsoft.portable-executable",
                Category::Executable,
            )
            .extension(extension)
            .confidence(Confidence::High)
            .detail("machine", pe.machine_name())
            .detail("subsystem", pe.subsystem_name())
            .detail("bits", if pe.is_64bit() { "64-bit" } else { "32-bit" })
            .detail("sections", pe.sections().len())
        }
        None => describe_dos_executable(bytes),
    }
}

fn describe_dos_executable(bytes: &[u8]) -> FileType {
    let has_pe_signature = le32(bytes, 0x3C)
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| bytes.get(offset..offset.checked_add(4)?))
        .is_some_and(|signature| signature == b"PE\0\0");
    let description = if has_pe_signature {
        "PE executable"
    } else {
        "MS-DOS executable"
    };
    FileType::new(description, "application/x-dosexec", Category::Executable)
        .extension("exe")
        .confidence(Confidence::Low)
        .detail("signature", "MZ")
}

fn is_java_class(bytes: &[u8]) -> bool {
    // A Java class starts with CAFEBABE like a big-endian fat Mach-O; its
    // major version at offset 6 tells them apart (a fat binary would have to
    // declare 45 or more architectures).
    bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && be16(bytes, 6).is_some_and(|major| major >= 45)
}

fn describe_java_class(bytes: &[u8]) -> FileType {
    let minor = be16(bytes, 4).unwrap_or(0);
    let major = be16(bytes, 6).unwrap_or(0);
    FileType::new(
        format!("Java class data, version {major}.{minor}"),
        "application/java-vm",
        Category::Executable,
    )
    .extension("class")
    .confidence(Confidence::High)
    .detail("major version", major)
    .detail("minor version", minor)
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    let Some(magic) = bytes.get(..4) else {
        return false;
    };
    matches!(
        magic,
        [0xFE, 0xED, 0xFA, 0xCE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
            | [0xCA, 0xFE, 0xBA, 0xBF]
            | [0xBF, 0xBA, 0xFE, 0xCA]
    )
}

fn macho_kind(file_type: u32) -> &'static str {
    match file_type {
        crate::macho::MachHeader::MH_EXECUTE => "executable",
        crate::macho::MachHeader::MH_DYLIB => "dynamically linked shared library",
        crate::macho::MachHeader::MH_BUNDLE => "bundle",
        crate::macho::MachHeader::MH_OBJECT => "object",
        crate::macho::MachHeader::MH_CORE => "core",
        crate::macho::MachHeader::MH_DYLINKER => "dynamic linker",
        crate::macho::MachHeader::MH_PRELOAD => "preloaded executable",
        crate::macho::MachHeader::MH_DSYM => "debug symbols",
        _ => "binary",
    }
}

fn describe_macho(bytes: &[u8]) -> FileType {
    match guarded(|| crate::macho::MachO::parse(bytes)) {
        Some(macho) if macho.is_fat() => {
            let slices = macho.slices();
            let description = format!(
                "Mach-O universal binary with {} architecture{}",
                slices.len(),
                if slices.len() == 1 { "" } else { "s" }
            );
            let mut file_type = FileType::new(
                description,
                "application/x-mach-binary",
                Category::Executable,
            )
            .extension("macho")
            .confidence(Confidence::High);
            for (index, slice) in slices.iter().enumerate() {
                file_type.push_detail(
                    &format!("architecture {index}"),
                    format!(
                        "{} ({}-bit)",
                        slice.cpu_name(),
                        if slice.is_64() { 64 } else { 32 }
                    ),
                );
            }
            file_type
        }
        Some(macho) => {
            let Some(thin) = macho.thin(0) else {
                return describe_macho_magic(bytes);
            };
            let header = thin.header();
            let bits = if header.is_64() { 64 } else { 32 };
            let cpu = header.cpu_name().to_ascii_lowercase();
            FileType::new(
                format!("Mach-O {bits}-bit {} {cpu}", macho_kind(header.filetype)),
                "application/x-mach-binary",
                Category::Executable,
            )
            .extension("macho")
            .confidence(Confidence::High)
            .detail("cpu", header.cpu_name())
            .detail("file type", header.file_type_name())
        }
        // A universal static library has archives where images would be.
        None => match crate::macho::MachO::fat_table(bytes) {
            Ok(Some(slices))
                if slices
                    .iter()
                    .all(|slice| bytes[slice.range.clone()].starts_with(crate::ar::MAGIC)) =>
            {
                FileType::new(
                    format!(
                        "Mach-O universal static library with {} architectures",
                        slices.len()
                    ),
                    "application/x-mach-binary",
                    Category::Archive,
                )
                .extension("a")
                .confidence(Confidence::High)
            }
            _ => describe_macho_magic(bytes),
        },
    }
}

fn describe_macho_magic(bytes: &[u8]) -> FileType {
    let described = match bytes.get(..4) {
        Some([0xFE, 0xED, 0xFA, 0xCE] | [0xCE, 0xFA, 0xED, 0xFE]) => "Mach-O 32-bit object",
        Some([0xFE, 0xED, 0xFA, 0xCF] | [0xCF, 0xFA, 0xED, 0xFE]) => "Mach-O 64-bit object",
        _ => "Mach-O universal binary",
    };
    FileType::new(described, "application/x-mach-binary", Category::Executable)
        .extension("macho")
        .confidence(Confidence::Low)
}

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

fn identify_document(bytes: &[u8]) -> Option<FileType> {
    if find(&bytes[..bytes.len().min(1024)], b"%PDF-").is_some() {
        return Some(describe_pdf(bytes));
    }
    if bytes.starts_with(&crate::ole::SIGNATURE) {
        return Some(describe_ole(bytes));
    }
    if bytes.starts_with(b"{\\rtf") {
        return Some(describe_rtf(bytes));
    }
    None
}

fn describe_pdf(bytes: &[u8]) -> FileType {
    let window = &bytes[..bytes.len().min(1024)];
    let offset = find(window, b"%PDF-").unwrap_or(0);
    let version: String = window
        .get(offset + 5..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| byte.is_ascii_digit() || **byte == b'.')
        .map(|&byte| char::from(byte))
        .collect();
    let version = version.trim_end_matches('.').to_string();
    let version = if version.is_empty() {
        "unknown".to_string()
    } else {
        version
    };
    let mut file_type = FileType::new(
        format!("PDF document, version {version}"),
        "application/pdf",
        Category::Document,
    )
    .extension("pdf")
    .confidence(Confidence::High)
    .detail("version", &version);
    if offset > 0 {
        file_type.push_detail("header offset", offset);
    }
    file_type
}

fn describe_rtf(bytes: &[u8]) -> FileType {
    let version = bytes
        .get(5)
        .copied()
        .filter(|byte| byte.is_ascii_digit())
        .map(char::from)
        .unwrap_or('1');
    FileType::new(
        format!("Rich Text Format data, version {version}"),
        "application/rtf",
        Category::Document,
    )
    .extension("rtf")
    .confidence(Confidence::High)
    .detail("charset", "ansi")
}

fn describe_ole(bytes: &[u8]) -> FileType {
    let slice = &bytes[..bytes.len().min(OLE_LIMIT)];
    match guarded(|| crate::ole::CompoundFile::parse(slice)) {
        Some(compound) => {
            let has_stream = |name: &str| compound.stream(name).is_some();
            if has_stream("WordDocument") {
                return FileType::new(
                    "Microsoft Word 97-2003 document",
                    "application/msword",
                    Category::Document,
                )
                .extension("doc")
                .confidence(Confidence::High)
                .detail("stream", "WordDocument");
            }
            if has_stream("Workbook") || has_stream("Book") {
                let stream = if has_stream("Workbook") {
                    "Workbook"
                } else {
                    "Book"
                };
                return FileType::new(
                    "Microsoft Excel 97-2003 spreadsheet",
                    "application/vnd.ms-excel",
                    Category::Document,
                )
                .extension("xls")
                .confidence(Confidence::High)
                .detail("stream", stream);
            }
            if has_stream("PowerPoint Document") {
                return FileType::new(
                    "Microsoft PowerPoint 97-2003 presentation",
                    "application/vnd.ms-powerpoint",
                    Category::Document,
                )
                .extension("ppt")
                .confidence(Confidence::High)
                .detail("stream", "PowerPoint Document");
            }
            if has_stream("__properties_version1.0")
                || compound
                    .entries()
                    .iter()
                    .any(|entry| entry.name.starts_with("__substg1.0_"))
            {
                return FileType::new(
                    "Microsoft Outlook message",
                    "application/vnd.ms-outlook",
                    Category::Document,
                )
                .extension("msg")
                .confidence(Confidence::High)
                .detail("container", "OLE 2 Compound Document");
            }
            let streams = compound
                .entries()
                .iter()
                .filter(|entry| entry.is_stream())
                .count();
            FileType::new(
                "OLE 2 Compound Document",
                "application/x-ole-storage",
                Category::Document,
            )
            .confidence(Confidence::Medium)
            .detail("streams", streams)
            .detail("sector size", compound.sector_size())
        }
        None => FileType::new(
            "OLE 2 Compound Document",
            "application/x-ole-storage",
            Category::Document,
        )
        .confidence(Confidence::Low)
        .detail("signature", "D0 CF 11 E0 A1 B1 1A E1"),
    }
}

// ---------------------------------------------------------------------------
// Archives (including ZIP-based documents)
// ---------------------------------------------------------------------------

fn identify_archive(bytes: &[u8]) -> Option<FileType> {
    if is_zip(bytes) {
        return Some(describe_zip(bytes));
    }
    if bytes.starts_with(&[0x1F, 0x8B]) {
        return Some(describe_gzip(bytes));
    }
    if bytes.starts_with(b"BZh") {
        return Some(describe_bzip2(bytes));
    }
    if bytes.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some(describe_xz(bytes));
    }
    if bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some(describe_zstd());
    }
    if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(describe_7z(bytes));
    }
    if bytes.starts_with(b"Rar!\x1A\x07") {
        return Some(describe_rar(bytes));
    }
    if let Some(kind) = tar_kind(bytes) {
        return Some(describe_tar(bytes, kind));
    }
    None
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
}

struct ZipSummary {
    entries: usize,
    zip64: bool,
    names: Vec<String>,
    mimetype: Option<String>,
}

fn summarize_zip(bytes: &[u8]) -> Option<ZipSummary> {
    let search_start = bytes.len().saturating_sub(SAMPLE_LIMIT + 22);
    let window = bytes.get(search_start..)?;
    let eocd = search_start.checked_add(rfind(window, b"PK\x05\x06")?)?;
    let mut entries = u64::from(le16(bytes, eocd + 10)?);
    let mut directory_size = u64::from(le32(bytes, eocd + 12)?);
    let mut directory_offset = u64::from(le32(bytes, eocd + 16)?);
    let mut zip64 = false;
    if entries == 0xFFFF || directory_size == 0xFFFF_FFFF || directory_offset == 0xFFFF_FFFF {
        // The Zip64 end record locator sits just before the classic EOCD.
        let locator = eocd.checked_sub(20)?;
        if has_at(bytes, locator, b"PK\x06\x07")
            && let Some(zip64_eocd) =
                le64(bytes, locator + 8).and_then(|offset| usize::try_from(offset).ok())
            && has_at(bytes, zip64_eocd, b"PK\x06\x06")
        {
            entries = le64(bytes, zip64_eocd + 32)?;
            directory_size = le64(bytes, zip64_eocd + 40)?;
            directory_offset = le64(bytes, zip64_eocd + 48)?;
            zip64 = true;
        }
    }
    let mut names = Vec::new();
    let mut mimetype = None;
    let mut position = usize::try_from(directory_offset).ok()?;
    let end = position
        .checked_add(usize::try_from(directory_size).ok()?.min(MAX_ZIP_DIRECTORY))?
        .min(bytes.len());
    while position.checked_add(46).is_some_and(|next| next <= end) && names.len() < MAX_ZIP_ENTRIES
    {
        if !has_at(bytes, position, b"PK\x01\x02") {
            break;
        }
        let method = le16(bytes, position + 10)?;
        let compressed_size = le32(bytes, position + 20)? as usize;
        let name_len = le16(bytes, position + 28)? as usize;
        let extra_len = le16(bytes, position + 30)? as usize;
        let comment_len = le16(bytes, position + 32)? as usize;
        let local_offset =
            le32(bytes, position + 42).and_then(|offset| usize::try_from(offset).ok());
        let Some(name_bytes) = bytes.get(position + 46..position + 46 + name_len) else {
            break;
        };
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name == "mimetype"
            && method == 0
            && let Some(data_start) = local_offset.and_then(|local| local_data_start(bytes, local))
        {
            mimetype = bytes
                .get(data_start..data_start + compressed_size.min(128))
                .map(|data| String::from_utf8_lossy(data).trim().to_string());
        }
        names.push(name);
        position = position.checked_add(46 + name_len + extra_len + comment_len)?;
    }
    Some(ZipSummary {
        entries: usize::try_from(entries).unwrap_or(usize::MAX),
        zip64,
        names,
        mimetype,
    })
}

fn local_data_start(bytes: &[u8], local: usize) -> Option<usize> {
    if !has_at(bytes, local, b"PK\x03\x04") {
        return None;
    }
    let name_len = le16(bytes, local + 26)? as usize;
    let extra_len = le16(bytes, local + 28)? as usize;
    local
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)
}

fn describe_zip(bytes: &[u8]) -> FileType {
    let summary = summarize_zip(bytes);
    if let Some(summary) = &summary {
        let has = |name: &str| summary.names.iter().any(|candidate| candidate == name);
        if has("word/document.xml") {
            return ooxml(
                "Microsoft Word 2007+ document",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "docx",
                "word/document.xml",
            );
        }
        if has("xl/workbook.xml") {
            return ooxml(
                "Microsoft Excel 2007+ spreadsheet",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                "xlsx",
                "xl/workbook.xml",
            );
        }
        if has("ppt/presentation.xml") {
            return ooxml(
                "Microsoft PowerPoint 2007+ presentation",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                "pptx",
                "ppt/presentation.xml",
            );
        }
        if has("META-INF/MANIFEST.MF") {
            return FileType::new(
                "Java archive data (JAR)",
                "application/java-archive",
                Category::Archive,
            )
            .extension("jar")
            .confidence(Confidence::High)
            .detail("marker", "META-INF/MANIFEST.MF");
        }
        if has("AndroidManifest.xml") {
            return FileType::new(
                "Android package (APK)",
                "application/vnd.android.package-archive",
                Category::Archive,
            )
            .extension("apk")
            .confidence(Confidence::High)
            .detail("marker", "AndroidManifest.xml");
        }
        if let Some(mimetype) = &summary.mimetype {
            match mimetype.as_str() {
                "application/epub+zip" => {
                    return FileType::new(
                        "EPUB document",
                        "application/epub+zip",
                        Category::Document,
                    )
                    .extension("epub")
                    .confidence(Confidence::High)
                    .detail("mimetype", mimetype);
                }
                "application/vnd.oasis.opendocument.text" => {
                    return FileType::new(
                        "OpenDocument Text",
                        "application/vnd.oasis.opendocument.text",
                        Category::Document,
                    )
                    .extension("odt")
                    .confidence(Confidence::High)
                    .detail("mimetype", mimetype);
                }
                "application/vnd.oasis.opendocument.spreadsheet" => {
                    return FileType::new(
                        "OpenDocument Spreadsheet",
                        "application/vnd.oasis.opendocument.spreadsheet",
                        Category::Document,
                    )
                    .extension("ods")
                    .confidence(Confidence::High)
                    .detail("mimetype", mimetype);
                }
                "application/vnd.oasis.opendocument.presentation" => {
                    return FileType::new(
                        "OpenDocument Presentation",
                        "application/vnd.oasis.opendocument.presentation",
                        Category::Document,
                    )
                    .extension("odp")
                    .confidence(Confidence::High)
                    .detail("mimetype", mimetype);
                }
                _ => {}
            }
        }
    }
    let description = match &summary {
        Some(summary) => format!(
            "ZIP archive data, {} entr{}",
            summary.entries,
            if summary.entries == 1 { "y" } else { "ies" }
        ),
        None => "ZIP archive data".to_string(),
    };
    let mut file_type = FileType::new(description, "application/zip", Category::Archive)
        .extension("zip")
        .confidence(if summary.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        });
    if let Some(summary) = &summary {
        file_type.push_detail("entries", summary.entries);
        if summary.zip64 {
            file_type.push_detail("zip64", "yes");
        }
        if let Some(first) = summary.names.first() {
            file_type.push_detail("first entry", first);
        }
    }
    file_type
}

fn ooxml(description: &str, mime: &str, extension: &str, marker: &str) -> FileType {
    FileType::new(description, mime, Category::Document)
        .extension(extension)
        .confidence(Confidence::High)
        .detail("marker", marker)
}

fn describe_gzip(bytes: &[u8]) -> FileType {
    let method = bytes.get(2).copied().unwrap_or(0);
    let flags = bytes.get(3).copied().unwrap_or(0);
    let method_name = match method {
        8 => "deflate",
        other => {
            return FileType::new(
                format!("gzip compressed data, unknown method {other}"),
                "application/gzip",
                Category::Archive,
            )
            .extension("gz")
            .confidence(Confidence::Medium);
        }
    };
    let mut description = format!("gzip compressed data, {method_name}");
    if flags & 0x08 != 0 {
        // FNAME follows the fixed header, FEXTRA and its length.
        let mut position = 10usize;
        if flags & 0x04 != 0
            && let Some(extra_len) = le16(bytes, position)
        {
            position = position.saturating_add(2 + extra_len as usize);
        }
        if let Some(name) = cstring(bytes, position) {
            description.push_str(&format!(", was \"{name}\""));
        }
    }
    if let Some(mtime) = le32(bytes, 4).filter(|&mtime| mtime != 0) {
        description.push_str(&format!(", last modified {mtime}"));
    }
    FileType::new(description, "application/gzip", Category::Archive)
        .extension("gz")
        .confidence(Confidence::High)
        .detail("method", method_name)
        .detail("flags", format!("{flags:#04x}"))
}

fn describe_bzip2(bytes: &[u8]) -> FileType {
    let level = bytes
        .get(3)
        .copied()
        .filter(|byte| (b'1'..=b'9').contains(byte))
        .map(|byte| byte - b'0');
    let description = match level {
        Some(level) => format!("bzip2 compressed data, block size = {level}00k"),
        None => "bzip2 compressed data".to_string(),
    };
    let mut file_type = FileType::new(description, "application/x-bzip2", Category::Archive)
        .extension("bz2")
        .confidence(if level.is_some() {
            Confidence::High
        } else {
            Confidence::Medium
        });
    if let Some(level) = level {
        file_type.push_detail("block size", format!("{level}00k"));
    }
    file_type
}

fn describe_xz(bytes: &[u8]) -> FileType {
    // Stream flags follow the six magic bytes; the low nibble of the second
    // byte is the integrity check type.
    let check = bytes.get(7).map(|byte| byte & 0x0F);
    let check_name = match check {
        Some(0) => "none",
        Some(1) => "CRC32",
        Some(4) => "CRC64",
        Some(10) => "SHA-256",
        Some(_) => "unknown",
        None => "unknown",
    };
    let description = if check_name == "unknown" {
        "XZ compressed data".to_string()
    } else {
        format!("XZ compressed data, {check_name} check")
    };
    FileType::new(description, "application/x-xz", Category::Archive)
        .extension("xz")
        .confidence(Confidence::High)
        .detail("check", check_name)
}

fn describe_zstd() -> FileType {
    FileType::new(
        "Zstandard compressed data",
        "application/zstd",
        Category::Archive,
    )
    .extension("zst")
    .confidence(Confidence::High)
    .detail("magic", "28 B5 2F FD")
}

fn describe_7z(bytes: &[u8]) -> FileType {
    let major = bytes.get(6).copied().unwrap_or(0);
    let minor = bytes.get(7).copied().unwrap_or(0);
    FileType::new(
        format!("7-zip archive data, version {major}.{minor}"),
        "application/x-7z-compressed",
        Category::Archive,
    )
    .extension("7z")
    .confidence(Confidence::High)
    .detail("version", format!("{major}.{minor}"))
}

fn describe_rar(bytes: &[u8]) -> FileType {
    let (description, extension, version) = if bytes.starts_with(b"Rar!\x1A\x07\x01\x00") {
        ("RAR archive data, v5", "rar", 5)
    } else {
        ("RAR archive data, v4", "rar", 4)
    };
    FileType::new(description, "application/vnd.rar", Category::Archive)
        .extension(extension)
        .confidence(Confidence::High)
        .detail("version", version)
}

fn tar_kind(bytes: &[u8]) -> Option<&'static str> {
    let magic = bytes.get(257..263)?;
    if magic == b"ustar\0" {
        Some("POSIX tar archive")
    } else if magic == b"ustar " {
        Some("GNU tar archive")
    } else {
        None
    }
}

fn tar_octal(bytes: &[u8], offset: usize, len: usize) -> Option<u64> {
    let field = bytes.get(offset..offset.checked_add(len)?)?;
    let text: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&byte| (b'0'..=b'7').contains(&byte))
        .collect();
    if text.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for digit in text {
        value = value.checked_mul(8)?.checked_add(u64::from(digit - b'0'))?;
    }
    Some(value)
}

fn describe_tar(bytes: &[u8], kind: &str) -> FileType {
    let mut file_type = FileType::new(kind, "application/x-tar", Category::Archive)
        .extension("tar")
        .confidence(Confidence::High);
    if let Some(name) = bytes
        .get(..100)
        .map(trim_text)
        .filter(|name| !name.is_empty())
    {
        file_type.push_detail("first entry", name);
    }
    if let Some(size) = tar_octal(bytes, 124, 12) {
        file_type.push_detail("first entry size", size);
    }
    file_type
}

// ---------------------------------------------------------------------------
// Media
// ---------------------------------------------------------------------------

fn identify_media(bytes: &[u8]) -> Option<FileType> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(describe_png(bytes));
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(describe_jpeg(bytes));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(describe_gif(bytes));
    }
    if bytes.starts_with(b"BM")
        && let Some(file_type) = describe_bmp(bytes)
    {
        return Some(file_type);
    }
    if bytes.starts_with(&[0x49, 0x49, 0x2A, 0x00]) {
        return Some(describe_tiff(true));
    }
    if bytes.starts_with(&[0x4D, 0x4D, 0x00, 0x2A]) {
        return Some(describe_tiff(false));
    }
    if bytes.starts_with(b"RIFF")
        && let Some(file_type) = describe_riff(bytes)
    {
        return Some(file_type);
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
        && let Some(file_type) = describe_ico(bytes)
    {
        return Some(file_type);
    }
    if bytes.starts_with(b"fLaC") {
        return Some(describe_flac(bytes));
    }
    if bytes.starts_with(b"OggS") {
        return Some(describe_ogg(bytes));
    }
    if bytes.starts_with(b"ID3")
        && bytes
            .get(3)
            .is_some_and(|&version| (2..=4).contains(&version))
    {
        return Some(describe_mp3_id3(bytes));
    }
    if mpeg_audio_header(bytes).is_some() {
        return Some(describe_mp3_frame(bytes));
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(describe_mkv(bytes));
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0xBA]) {
        return Some(
            FileType::new("MPEG program stream", "video/mpeg", Category::Video)
                .extension("mpg")
                .confidence(Confidence::High),
        );
    }
    if bytes.starts_with(b"FLV\x01") {
        return Some(
            FileType::new("Flash Video", "video/x-flv", Category::Video)
                .extension("flv")
                .confidence(Confidence::High),
        );
    }
    if has_at(bytes, 4, b"ftyp") {
        return Some(describe_mp4(bytes));
    }
    if bytes.starts_with(b"FORM") && has_at(bytes, 8, b"AIFF") {
        return Some(describe_aiff(bytes));
    }
    None
}

fn describe_png(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new("PNG image data", "image/png", Category::Image)
        .extension("png")
        .confidence(Confidence::High);
    if has_at(bytes, 12, b"IHDR")
        && let (Some(width), Some(height), Some(depth), Some(color), Some(interlace)) = (
            be32(bytes, 16),
            be32(bytes, 20),
            bytes.get(24).copied(),
            bytes.get(25).copied(),
            bytes.get(28).copied(),
        )
    {
        let color_name = match color {
            0 => "grayscale",
            2 => "truecolor",
            3 => "colormap",
            4 => "grayscale+alpha",
            6 => "RGBA",
            _ => "unknown",
        };
        file_type.description = format!(
            "PNG image data, {width} x {height}, {depth}-bit/color {color_name}, {}",
            if interlace == 0 {
                "non-interlaced"
            } else {
                "interlaced"
            }
        );
        file_type.push_detail("dimensions", format!("{width} x {height}"));
    }
    file_type
}

fn describe_jpeg(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new("JPEG image data", "image/jpeg", Category::Image)
        .extension("jpg")
        .confidence(Confidence::High);
    if let Some((width, height, precision, components, jfif, exif)) = jpeg_info(bytes) {
        let standard = if exif {
            ", Exif standard"
        } else if jfif {
            ", JFIF standard"
        } else {
            ""
        };
        file_type.description = format!(
            "JPEG image data{standard}, {width} x {height}, {precision}-bit, {components} component{}",
            if components == 1 { "" } else { "s" }
        );
        file_type.push_detail("dimensions", format!("{width} x {height}"));
    }
    file_type
}

type JpegInfo = (u32, u32, u8, u8, bool, bool);

fn jpeg_info(bytes: &[u8]) -> Option<JpegInfo> {
    let mut position = 2usize;
    let mut jfif = false;
    let mut exif = false;
    while position
        .checked_add(4)
        .is_some_and(|end| end <= bytes.len())
        && position < SAMPLE_LIMIT
    {
        if bytes.get(position) != Some(&0xFF) {
            position += 1;
            continue;
        }
        let marker = *bytes.get(position + 1)?;
        if marker == 0xFF {
            position += 1;
            continue;
        }
        if marker == 0x00 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            position += 2;
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let length = be16(bytes, position + 2)? as usize;
        if length < 2 {
            break;
        }
        if marker == 0xE0 && has_at(bytes, position + 4, b"JFIF\0") {
            jfif = true;
        }
        if marker == 0xE1 && has_at(bytes, position + 4, b"Exif\0\0") {
            exif = true;
        }
        if (0xC0..=0xCF).contains(&marker) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            let precision = *bytes.get(position + 4)?;
            let height = u32::from(be16(bytes, position + 5)?);
            let width = u32::from(be16(bytes, position + 7)?);
            let components = *bytes.get(position + 9)?;
            return Some((width, height, precision, components, jfif, exif));
        }
        position = position.checked_add(2 + length)?;
    }
    (jfif || exif).then_some((0, 0, 0, 0, jfif, exif))
}

fn describe_gif(bytes: &[u8]) -> FileType {
    let version = bytes
        .get(3..6)
        .map(|version| String::from_utf8_lossy(version).into_owned())
        .unwrap_or_default();
    let mut file_type = FileType::new(
        format!("GIF image data, version {version}"),
        "image/gif",
        Category::Image,
    )
    .extension("gif")
    .confidence(Confidence::High)
    .detail("version", &version);
    if let (Some(width), Some(height)) = (le16(bytes, 6), le16(bytes, 8)) {
        file_type
            .description
            .push_str(&format!(", {width} x {height}"));
        file_type.push_detail("dimensions", format!("{width} x {height}"));
    }
    file_type
}

fn describe_bmp(bytes: &[u8]) -> Option<FileType> {
    let dib_size = le32(bytes, 14)?;
    let format = match dib_size {
        12 => "OS/2 1.x",
        40 => "Windows 3.x",
        52 => "Windows 3.x",
        56 => "Windows 3.x",
        64 => "OS/2 2.x",
        108 => "Windows NT",
        124 => "Windows 4.x",
        _ => return None,
    };
    let mut file_type = FileType::new(
        format!("PC bitmap, {format} format"),
        "image/bmp",
        Category::Image,
    )
    .extension("bmp")
    .confidence(Confidence::High)
    .detail("header size", dib_size);
    if dib_size >= 40
        && let (Some(width), Some(height), Some(bits)) =
            (le32(bytes, 18), le32(bytes, 22), le16(bytes, 28))
    {
        file_type
            .description
            .push_str(&format!(", {} x {} x {bits}", width as i32, height as i32));
        file_type.push_detail(
            "dimensions",
            format!("{} x {}", width as i32, height as i32),
        );
        file_type.push_detail("bits per pixel", bits);
    }
    Some(file_type)
}

fn describe_tiff(little_endian: bool) -> FileType {
    FileType::new(
        format!(
            "TIFF image data, {}",
            if little_endian {
                "little-endian"
            } else {
                "big-endian"
            }
        ),
        "image/tiff",
        Category::Image,
    )
    .extension("tif")
    .confidence(Confidence::High)
    .detail("byte order", if little_endian { "II" } else { "MM" })
}

fn describe_riff(bytes: &[u8]) -> Option<FileType> {
    let kind = bytes.get(8..12)?;
    if kind == b"WAVE" {
        return Some(describe_wav(bytes));
    }
    if kind == b"AVI " {
        return Some(
            FileType::new(
                "RIFF (little-endian) data, AVI",
                "video/x-msvideo",
                Category::Video,
            )
            .extension("avi")
            .confidence(Confidence::High)
            .detail("riff size", le32(bytes, 4).unwrap_or(0)),
        );
    }
    if kind == b"WEBP" {
        return Some(describe_webp(bytes));
    }
    Some(
        FileType::new(
            format!(
                "RIFF (little-endian) data, {}",
                String::from_utf8_lossy(kind).trim()
            ),
            "application/octet-stream",
            Category::Data,
        )
        .confidence(Confidence::Medium),
    )
}

fn describe_wav(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new(
        "RIFF (little-endian) data, WAVE audio",
        "audio/x-wav",
        Category::Audio,
    )
    .extension("wav")
    .confidence(Confidence::High);
    if let Some((format, channels, rate, bits)) = wav_format(bytes) {
        let format_name = match format {
            1 => "Microsoft PCM",
            3 => "IEEE Float",
            6 => "A-law",
            7 => "mu-law",
            0xFFFE => "extensible",
            _ => "unknown",
        };
        let channel_name = match channels {
            1 => "mono".to_string(),
            2 => "stereo".to_string(),
            other => format!("{other} channels"),
        };
        file_type.description = format!(
            "RIFF (little-endian) data, WAVE audio, {format_name}, {bits} bit, {channel_name} {rate} Hz"
        );
        file_type.push_detail("sample rate", rate);
        file_type.push_detail("channels", channels);
        file_type.push_detail("bits per sample", bits);
    }
    file_type
}

fn wav_format(bytes: &[u8]) -> Option<(u16, u16, u32, u16)> {
    let mut position = 12usize;
    while position
        .checked_add(8)
        .is_some_and(|end| end <= bytes.len())
        && position < SAMPLE_LIMIT
    {
        let id = bytes.get(position..position + 4)?;
        let size = le32(bytes, position + 4)? as usize;
        if id == b"fmt " {
            let format = le16(bytes, position + 8)?;
            let channels = le16(bytes, position + 10)?;
            let rate = le32(bytes, position + 12)?;
            let bits = le16(bytes, position + 22)?;
            return Some((format, channels, rate, bits));
        }
        position = position.checked_add(8)?.checked_add(size)?;
    }
    None
}

fn describe_webp(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new(
        "RIFF (little-endian) data, Web/P image",
        "image/webp",
        Category::Image,
    )
    .extension("webp")
    .confidence(Confidence::High);
    if let Some((width, height)) = webp_size(bytes) {
        file_type
            .description
            .push_str(&format!(", {width} x {height}"));
        file_type.push_detail("dimensions", format!("{width} x {height}"));
    }
    file_type
}

fn webp_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let chunk = bytes.get(12..16)?;
    if chunk == b"VP8X" {
        let width = 1
            + u32::from(*bytes.get(24)?)
            + (u32::from(*bytes.get(25)?) << 8)
            + (u32::from(*bytes.get(26)?) << 16);
        let height = 1
            + u32::from(*bytes.get(27)?)
            + (u32::from(*bytes.get(28)?) << 8)
            + (u32::from(*bytes.get(29)?) << 16);
        return Some((width, height));
    }
    if chunk == b"VP8 " {
        if !has_at(bytes, 23, &[0x9D, 0x01, 0x2A]) {
            return None;
        }
        let width = u32::from(le16(bytes, 26)? & 0x3FFF);
        let height = u32::from(le16(bytes, 28)? & 0x3FFF);
        return Some((width, height));
    }
    if chunk == b"VP8L" {
        let bits = le32(bytes, 21)?;
        let width = (bits & 0x3FFF) + 1;
        let height = ((bits >> 14) & 0x3FFF) + 1;
        return Some((width, height));
    }
    None
}

fn describe_ico(bytes: &[u8]) -> Option<FileType> {
    let count = le16(bytes, 4)? as usize;
    if count == 0 || count > 256 {
        return None;
    }
    let entries_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if entries_end > bytes.len() {
        return None;
    }
    let planes = le16(bytes, 10)?;
    let bits = le16(bytes, 12)?;
    if planes > 1 || !matches!(bits, 1 | 4 | 8 | 16 | 24 | 32) {
        return None;
    }
    let width = match bytes.get(6).copied()? {
        0 => 256,
        value => u32::from(value),
    };
    let height = match bytes.get(7).copied()? {
        0 => 256,
        value => u32::from(value),
    };
    Some(
        FileType::new(
            format!(
                "MS Windows icon resource, {count} icon{}, {width} x {height}",
                if count == 1 { "" } else { "s" }
            ),
            "image/vnd.microsoft.icon",
            Category::Image,
        )
        .extension("ico")
        .confidence(Confidence::High)
        .detail("icons", count)
        .detail("dimensions", format!("{width} x {height}")),
    )
}

fn describe_flac(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new("FLAC audio bitstream data", "audio/flac", Category::Audio)
        .extension("flac")
        .confidence(Confidence::High);
    if bytes.get(4).is_some_and(|header| *header & 0x7F == 0)
        && let (Some(b18), Some(b19), Some(b20), Some(b21)) = (
            bytes.get(18).copied(),
            bytes.get(19).copied(),
            bytes.get(20).copied(),
            bytes.get(21).copied(),
        )
    {
        let rate = (u32::from(b18) << 12) | (u32::from(b19) << 4) | (u32::from(b20) >> 4);
        let channels = ((b20 >> 1) & 0x07) + 1;
        let bits = (((u16::from(b20) & 0x01) << 4) | (u16::from(b21) >> 4)) + 1;
        if rate > 0 {
            file_type.description = format!(
                "FLAC audio bitstream data, {bits} bit, {channels} channel{}, {rate} Hz",
                if channels == 1 { "" } else { "s" }
            );
            file_type.push_detail("sample rate", rate);
            file_type.push_detail("channels", channels);
            file_type.push_detail("bits per sample", bits);
        }
    }
    file_type
}

fn describe_ogg(bytes: &[u8]) -> FileType {
    let head = &bytes[..bytes.len().min(512)];
    let (codec, mime, category) = if find(head, b"OpusHead").is_some() {
        ("Opus", "audio/ogg", Category::Audio)
    } else if find(head, b"\x01vorbis").is_some() {
        ("Vorbis", "audio/ogg", Category::Audio)
    } else if find(head, b"theora").is_some() {
        ("Theora", "video/ogg", Category::Video)
    } else if find(head, b"fLaC").is_some() {
        ("FLAC", "audio/ogg", Category::Audio)
    } else {
        ("unknown codec", "application/ogg", Category::Audio)
    };
    FileType::new(format!("Ogg data, {codec}"), mime, category)
        .extension("ogg")
        .confidence(Confidence::High)
        .detail("codec", codec)
}

fn describe_mp3_id3(bytes: &[u8]) -> FileType {
    let major = bytes.get(3).copied().unwrap_or(0);
    let revision = bytes.get(4).copied().unwrap_or(0);
    let mut file_type = FileType::new(
        format!("Audio file with ID3 version 2.{major}.{revision}"),
        "audio/mpeg",
        Category::Audio,
    )
    .extension("mp3")
    .confidence(Confidence::High)
    .detail("ID3 version", format!("2.{major}.{revision}"));
    if let Some(size) = id3_size(bytes)
        && let Some(frame) = bytes.get(10 + size..)
        && let Some(info) = mpeg_audio_header(frame)
    {
        file_type
            .description
            .push_str(&format!(", {}", info.summary()));
        file_type.push_detail("audio", info.summary());
    }
    file_type
}

fn id3_size(bytes: &[u8]) -> Option<usize> {
    let mut size = 0usize;
    for &byte in bytes.get(6..10)? {
        if byte & 0x80 != 0 {
            return None;
        }
        size = (size << 7) | usize::from(byte);
    }
    Some(size)
}

struct MpegAudio {
    version: u8,
    layer: &'static str,
    sample_rate: u32,
    channels: &'static str,
    bitrate: Option<u32>,
}

impl MpegAudio {
    fn summary(&self) -> String {
        let mut summary = format!(
            "MPEG ADTS, {}, v{}, {} kHz, {}",
            self.layer,
            self.version,
            self.sample_rate as f64 / 1000.0,
            self.channels
        );
        if let Some(bitrate) = self.bitrate {
            summary.push_str(&format!(", {bitrate} kbps"));
        }
        summary
    }
}

fn mpeg_audio_header(bytes: &[u8]) -> Option<MpegAudio> {
    if bytes.len() < 4 {
        return None;
    }
    let (b1, b2, b3, b4) = (bytes[0], bytes[1], bytes[2], bytes[3]);
    if b1 != 0xFF || b2 & 0xE0 != 0xE0 {
        return None;
    }
    let version = match (b2 >> 3) & 0x03 {
        0 => 25u8,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    let layer_index = match (b2 >> 1) & 0x03 {
        1 => 3,
        2 => 2,
        3 => 1,
        _ => return None,
    };
    let layer = match layer_index {
        1 => "layer I",
        2 => "layer II",
        _ => "layer III",
    };
    let rate_index = usize::from((b3 >> 2) & 0x03);
    if rate_index == 3 {
        return None;
    }
    let rates: [u32; 3] = match version {
        1 => [44_100, 48_000, 32_000],
        2 => [22_050, 24_000, 16_000],
        _ => [11_025, 12_000, 8_000],
    };
    let sample_rate = rates[rate_index];
    let bitrate_index = usize::from((b3 >> 4) & 0x0F);
    if bitrate_index == 0 || bitrate_index == 15 {
        return None;
    }
    // Bitrates in kbit/s, indexed by the header's bitrate index.
    const MPEG1_LAYER1: [u32; 15] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const MPEG1_LAYER2: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ];
    const MPEG1_LAYER3: [u32; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2_LAYER1: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ];
    const MPEG2_LAYER23: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let bitrate = match (version == 1, layer_index) {
        (true, 1) => MPEG1_LAYER1[bitrate_index],
        (true, 2) => MPEG1_LAYER2[bitrate_index],
        (true, _) => MPEG1_LAYER3[bitrate_index],
        (false, 1) => MPEG2_LAYER1[bitrate_index],
        (false, _) => MPEG2_LAYER23[bitrate_index],
    };
    let padding = u32::from((b3 >> 1) & 0x01);
    let bitrate_bps = bitrate.saturating_mul(1000);
    let frame_len = match layer_index {
        1 => ((12 * bitrate_bps / sample_rate) + padding) * 4,
        2 => 144 * bitrate_bps / sample_rate + padding,
        _ if version == 1 => 144 * bitrate_bps / sample_rate + padding,
        _ => 72 * bitrate_bps / sample_rate + padding,
    };
    // A frame has to fit in the input: this separates audio from text whose
    // bytes happen to look like a sync word.
    if frame_len < 24 || frame_len as usize > bytes.len() {
        return None;
    }
    let channels = match (b4 >> 6) & 0x03 {
        3 => "mono",
        _ => "stereo",
    };
    Some(MpegAudio {
        version,
        layer,
        sample_rate,
        channels,
        bitrate: Some(bitrate),
    })
}

fn describe_mp3_frame(bytes: &[u8]) -> FileType {
    let summary = mpeg_audio_header(bytes)
        .map(|info| info.summary())
        .unwrap_or_else(|| "MPEG audio".to_string());
    FileType::new(summary, "audio/mpeg", Category::Audio)
        .extension("mp3")
        .confidence(Confidence::High)
}

fn describe_mkv(bytes: &[u8]) -> FileType {
    let head = &bytes[..bytes.len().min(4096)];
    let webm = find(head, b"webm").is_some();
    let description = if webm { "WebM video" } else { "Matroska video" };
    FileType::new(
        description,
        if webm {
            "video/webm"
        } else {
            "video/x-matroska"
        },
        Category::Video,
    )
    .extension(if webm { "webm" } else { "mkv" })
    .confidence(Confidence::High)
    .detail("doc type", if webm { "webm" } else { "matroska" })
}

fn describe_mp4(bytes: &[u8]) -> FileType {
    let brand = bytes.get(8..12).unwrap_or(b"????");
    let (kind, mime, category, extension) = match brand {
        [b'M', b'4', b'A', b' '] => ("MPEG-4 audio", "audio/mp4", Category::Audio, "m4a"),
        [b'h', b'e', b'i', b'c']
        | [b'h', b'e', b'i', b'x']
        | [b'm', b'i', b'f', b'1']
        | [b'm', b's', b'f', b'1'] => ("HEIF Image", "image/heif", Category::Image, "heic"),
        [b'a', b'v', b'i', b'f'] => ("AVIF Image", "image/avif", Category::Image, "avif"),
        [b'q', b't', b' ', b' '] => (
            "Apple QuickTime movie",
            "video/quicktime",
            Category::Video,
            "mov",
        ),
        [b'3', b'g', b'p', _] => ("3GPP media", "video/3gpp", Category::Video, "3gp"),
        _ => ("MP4 media", "video/mp4", Category::Video, "mp4"),
    };
    FileType::new(format!("ISO Media, {kind}"), mime, category)
        .extension(extension)
        .confidence(Confidence::High)
        .detail("brand", String::from_utf8_lossy(brand).trim().to_string())
}

fn describe_aiff(bytes: &[u8]) -> FileType {
    let mut file_type = FileType::new("IFF data, AIFF audio", "audio/x-aiff", Category::Audio)
        .extension("aiff")
        .confidence(Confidence::High);
    if let Some(channels) = be16(bytes, 20) {
        file_type.push_detail("channels", channels);
    }
    file_type
}

// ---------------------------------------------------------------------------
// Windows artifacts and databases
// ---------------------------------------------------------------------------

fn identify_artifact(bytes: &[u8]) -> Option<FileType> {
    describe_sqlite(bytes)
        .or_else(|| describe_evtx(bytes))
        .or_else(|| describe_registry(bytes))
        .or_else(|| describe_lnk(bytes))
        .or_else(|| describe_prefetch(bytes))
        .or_else(|| describe_pst(bytes))
}

fn describe_sqlite(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let mut file_type = FileType::new(
        "SQLite 3.x database",
        "application/vnd.sqlite3",
        Category::Database,
    )
    .extension("sqlite")
    .confidence(Confidence::High);
    let parsed = guarded(|| crate::sqlite::Sqlite::parse(bytes));
    let (page_size, encoding, pages, write_version, library) = match &parsed {
        Some(sqlite) => {
            let header = sqlite.header();
            (
                Some(sqlite.page_size() as u64),
                Some(header.text_encoding),
                Some(sqlite.page_count()),
                Some(header.write_version),
                Some(header.sqlite_version),
            )
        }
        None => (
            le16(bytes, 16).map(|raw| if raw == 1 { 65536u64 } else { u64::from(raw) }),
            le32(bytes, 56),
            le32(bytes, 28),
            bytes.get(18).copied(),
            le32(bytes, 96),
        ),
    };
    if let Some(page_size) = page_size {
        file_type.push_detail("page size", page_size);
    }
    if let Some(encoding) = encoding {
        let name = match encoding {
            0 => "unset",
            1 => "UTF-8",
            2 => "UTF-16 LE",
            3 => "UTF-16 BE",
            other => return Some(file_type.detail("text encoding", format!("unknown ({other})"))),
        };
        file_type.push_detail("text encoding", name);
    }
    if let Some(pages) = pages {
        file_type.push_detail("pages", pages);
    }
    if write_version == Some(2) {
        file_type.push_detail("journal", "WAL");
    }
    if let Some(version) = library.filter(|&version| version != 0) {
        file_type.push_detail(
            "library version",
            format!(
                "{}.{}.{}",
                version / 1_000_000,
                version / 1000 % 1000,
                version % 1000
            ),
        );
    }
    Some(file_type)
}

fn describe_evtx(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"ElfFile\0") {
        return None;
    }
    let major = le16(bytes, 0x26).unwrap_or(0);
    let minor = le16(bytes, 0x24).unwrap_or(0);
    let chunks = le16(bytes, 0x2A);
    let mut file_type = FileType::new(
        format!("Microsoft Event Log file (EVTX), version {major}.{minor}"),
        "application/x-evtx",
        Category::WindowsArtifact,
    )
    .extension("evtx")
    .confidence(Confidence::High)
    .detail("version", format!("{major}.{minor}"));
    if let Some(chunks) = chunks {
        file_type.push_detail("chunks", chunks);
    }
    Some(file_type)
}

fn describe_registry(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"regf") {
        return None;
    }
    let major = le32(bytes, 20).unwrap_or(0);
    let minor = le32(bytes, 24).unwrap_or(0);
    let mut file_type = FileType::new(
        format!("Microsoft Windows registry hive, version {major}.{minor}"),
        "application/x-windows-registry",
        Category::WindowsArtifact,
    )
    .confidence(Confidence::High)
    .detail("format", "regf")
    .detail("version", format!("{major}.{minor}"));
    if let Some(sequence) = le32(bytes, 4) {
        file_type.push_detail("sequence", sequence);
    }
    if let Some(name) = utf16le_string(bytes, 48, 64) {
        file_type.push_detail("hive file", name);
    }
    Some(file_type)
}

fn describe_lnk(bytes: &[u8]) -> Option<FileType> {
    const HEADER: [u8; 20] = [
        0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x46,
    ];
    if !bytes.starts_with(&HEADER) {
        return None;
    }
    match guarded(|| crate::lnk::ShellLink::parse(bytes)) {
        Some(link) => {
            let flags = link.flags();
            let mut parts = Vec::new();
            if flags.has_link_target_id_list() {
                parts.push("Item id list present");
            }
            if flags.has_link_info() {
                parts.push("Has LinkInfo");
            }
            if flags.has_name() {
                parts.push("Has Description string");
            }
            if flags.has_relative_path() {
                parts.push("Has Relative path");
            }
            if flags.has_working_dir() {
                parts.push("Has Working directory");
            }
            if flags.has_arguments() {
                parts.push("Has Command line arguments");
            }
            if flags.has_icon_location() {
                parts.push("Icon location present");
            }
            if flags.is_unicode() {
                parts.push("Unicode");
            }
            if flags.contains(crate::lnk::LinkFlags::RUN_IN_SEPARATE_PROCESS) {
                parts.push("Run in separate process");
            }
            if flags.contains(crate::lnk::LinkFlags::RUN_AS_USER) {
                parts.push("Run as user");
            }
            let description = if parts.is_empty() {
                "MS Windows shortcut".to_string()
            } else {
                format!("MS Windows shortcut, {}", parts.join(", "))
            };
            let mut file_type = FileType::new(
                description,
                "application/x-ms-shortcut",
                Category::WindowsArtifact,
            )
            .extension("lnk")
            .confidence(Confidence::High)
            .detail("flags", format!("{:#010x}", flags.bits()));
            if let Some(name) = link.name() {
                file_type.push_detail("description", name);
            }
            if let Some(path) = link.relative_path() {
                file_type.push_detail("relative path", path);
            }
            if let Some(directory) = link.working_dir() {
                file_type.push_detail("working directory", directory);
            }
            if let Some(arguments) = link.arguments() {
                file_type.push_detail("arguments", arguments);
            }
            Some(file_type)
        }
        None => Some(
            FileType::new(
                "MS Windows shortcut",
                "application/x-ms-shortcut",
                Category::WindowsArtifact,
            )
            .extension("lnk")
            .confidence(Confidence::Medium),
        ),
    }
}

fn describe_prefetch(bytes: &[u8]) -> Option<FileType> {
    let scca = has_at(bytes, 4, b"SCCA");
    let compressed = bytes.starts_with(b"MAM\x04");
    if !scca && !compressed {
        return None;
    }
    if let Some(prefetch) = guarded(|| crate::prefetch::Prefetch::parse(bytes)) {
        return Some(
            FileType::new(
                format!("MS Windows Prefetch File (version {})", prefetch.version()),
                "application/x-ms-prefetch",
                Category::WindowsArtifact,
            )
            .extension("pf")
            .confidence(Confidence::High)
            .detail("version", prefetch.version())
            .detail("executable", prefetch.executable())
            .detail("run count", prefetch.run_count()),
        );
    }
    let version = if compressed {
        "unknown (compressed)".to_string()
    } else {
        match le32(bytes, 0) {
            Some(0) | None => "unknown".to_string(),
            Some(version) => version.to_string(),
        }
    };
    Some(
        FileType::new(
            format!("MS Windows Prefetch File (version {version})"),
            "application/x-ms-prefetch",
            Category::WindowsArtifact,
        )
        .extension("pf")
        .confidence(Confidence::Medium)
        .detail("version", version),
    )
}

fn describe_pst(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"!BDN") {
        return None;
    }
    let version = le16(bytes, 10).unwrap_or(0);
    let kind = match version {
        0x0E => "ANSI",
        0x17 => "Unicode",
        _ => "unknown",
    };
    Some(
        FileType::new(
            format!("Microsoft Outlook Personal Storage File (PST), {kind}"),
            "application/vnd.ms-outlook",
            Category::WindowsArtifact,
        )
        .extension("pst")
        .confidence(Confidence::High)
        .detail("version", format!("{version:#06x}")),
    )
}

// ---------------------------------------------------------------------------
// Filesystems
// ---------------------------------------------------------------------------

fn identify_filesystem(bytes: &[u8]) -> Option<FileType> {
    describe_ntfs(bytes)
        .or_else(|| describe_exfat(bytes))
        .or_else(|| describe_fat(bytes))
        .or_else(|| describe_ext(bytes))
        .or_else(|| describe_hfs(bytes))
        .or_else(|| describe_apfs(bytes))
        .or_else(|| describe_btrfs(bytes))
        .or_else(|| describe_xfs(bytes))
        .or_else(|| describe_iso9660(bytes))
}

fn describe_ntfs(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 3, b"NTFS    ") {
        return None;
    }
    let mut file_type = FileType::new(
        "NTFS filesystem",
        "application/x-ntfs",
        Category::Filesystem,
    )
    .extension("img")
    .confidence(Confidence::High);
    if let Some(sector) = le16(bytes, 11).filter(|&sector| sector != 0) {
        file_type.push_detail("sector size", sector);
        if let Some(per_cluster) = bytes.get(13).copied().filter(|&count| count != 0) {
            file_type.push_detail("cluster size", u32::from(sector) * u32::from(per_cluster));
        }
        if let Some(total) = le64(bytes, 40) {
            file_type.push_detail("size", total.saturating_mul(u64::from(sector)));
        }
    }
    if let Some(serial) = le64(bytes, 72) {
        file_type.push_detail("serial", format!("{serial:016X}"));
    }
    Some(file_type)
}

fn describe_exfat(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 3, b"EXFAT   ") {
        return None;
    }
    let sector_shift = bytes.get(108).copied().unwrap_or(9);
    let cluster_shift = bytes.get(109).copied().unwrap_or(0);
    let sector_size = 1u32.checked_shl(u32::from(sector_shift)).unwrap_or(512);
    let cluster_size = sector_size
        .checked_shl(u32::from(cluster_shift))
        .unwrap_or(sector_size);
    let mut file_type = FileType::new(
        "exFAT filesystem",
        "application/x-exfat",
        Category::Filesystem,
    )
    .extension("img")
    .confidence(Confidence::High)
    .detail("sector size", sector_size)
    .detail("cluster size", cluster_size);
    if let Some(clusters) = le32(bytes, 92) {
        file_type.push_detail("clusters", clusters);
    }
    if let Some(serial) = le32(bytes, 100) {
        file_type.push_detail("serial", format!("{serial:08X}"));
    }
    Some(file_type)
}

fn describe_fat(bytes: &[u8]) -> Option<FileType> {
    // A FAT boot sector starts with a short jump and ends with 55 AA; the BPB
    // arithmetic then has to make sense.
    if !bytes
        .first()
        .is_some_and(|&byte| byte == 0xEB || byte == 0xE9)
        || !has_at(bytes, 510, &[0x55, 0xAA])
    {
        return None;
    }
    let sector_size = u32::from(le16(bytes, 11)?);
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let per_cluster = u32::from(*bytes.get(13)?);
    let reserved = u32::from(le16(bytes, 14)?);
    let fat_count = u32::from(*bytes.get(16)?);
    let root_entries = u32::from(le16(bytes, 17)?);
    let total = match le16(bytes, 19)? {
        0 => le32(bytes, 32)?,
        total16 => u32::from(total16),
    };
    let fat_size = match le16(bytes, 22)? {
        0 => le32(bytes, 36)?,
        fat16 => u32::from(fat16),
    };
    if per_cluster == 0 || fat_count == 0 || fat_size == 0 || total == 0 {
        return None;
    }
    let root_sectors = root_entries.saturating_mul(32).div_ceil(sector_size);
    let first_data = reserved
        .saturating_add(fat_count.saturating_mul(fat_size))
        .saturating_add(root_sectors);
    if first_data >= total {
        return None;
    }
    let clusters = (total - first_data) / per_cluster;
    let bits = if clusters < 4085 {
        12
    } else if clusters < 65_525 {
        16
    } else {
        32
    };
    let (label_offset, serial_offset) = if bits == 32 { (71, 67) } else { (43, 39) };
    let label = bytes
        .get(label_offset..label_offset + 11)
        .map(trim_text)
        .filter(|label| !label.is_empty() && label != "NO NAME");
    let mut file_type = FileType::new(
        format!("FAT{bits} filesystem"),
        "application/x-fat",
        Category::Filesystem,
    )
    .extension("img")
    .confidence(Confidence::High)
    .detail("cluster size", sector_size.saturating_mul(per_cluster))
    .detail("clusters", clusters);
    if let Some(label) = label {
        file_type
            .description
            .push_str(&format!(", volume label '{label}'"));
        file_type.push_detail("volume label", label);
    }
    if let Some(serial) = le32(bytes, serial_offset) {
        file_type.push_detail("serial", format!("{serial:08X}"));
    }
    Some(file_type)
}

fn describe_ext(bytes: &[u8]) -> Option<FileType> {
    let superblock = bytes.get(1024..)?;
    if le16(superblock, 56)? != 0xEF53 {
        return None;
    }
    let log_block_size = le32(superblock, 24)?;
    let block_size = 1024u64.checked_shl(log_block_size);
    let compat = le32(superblock, 92).unwrap_or(0);
    let incompat = le32(superblock, 96).unwrap_or(0);
    let read_only = le32(superblock, 100).unwrap_or(0);
    let kind = if incompat & (0x40 | 0x80 | 0x200) != 0 || read_only & 0x400 != 0 {
        "ext4"
    } else if compat & 0x4 != 0 {
        "ext3"
    } else {
        "ext2"
    };
    let mime = format!("application/x-{kind}");
    let mut file_type = FileType::new(format!("{kind} filesystem"), &mime, Category::Filesystem)
        .extension("img")
        .confidence(Confidence::High);
    if let Some(block_size) = block_size.filter(|size| (1024..=65_536).contains(size)) {
        file_type.push_detail("block size", block_size);
        if let Some(blocks) = le32(superblock, 4) {
            file_type.push_detail("size", u64::from(blocks).saturating_mul(block_size));
        }
    }
    if let Some(name) = superblock
        .get(120..136)
        .map(trim_text)
        .filter(|name| !name.is_empty())
    {
        file_type.push_detail("volume label", name);
    }
    if let Some(uuid) = superblock.get(104..120).and_then(uuid_text) {
        file_type.push_detail("UUID", uuid);
    }
    if let Some(inodes) = le32(superblock, 0) {
        file_type.push_detail("inodes", inodes);
    }
    Some(file_type)
}

fn describe_hfs(bytes: &[u8]) -> Option<FileType> {
    let signature = bytes.get(1024..1026)?;
    let (kind, extension) = if signature == b"H+" {
        ("HFS+", "hfs")
    } else if signature == b"HX" {
        ("HFSX", "hfs")
    } else {
        return None;
    };
    let mut file_type = FileType::new(
        format!("{kind} filesystem"),
        "application/x-hfsplus",
        Category::Filesystem,
    )
    .extension(extension)
    .confidence(Confidence::High);
    if let (Some(block_size), Some(total)) = (be32(bytes, 1024 + 40), be32(bytes, 1024 + 44)) {
        file_type.push_detail("block size", block_size);
        file_type.push_detail(
            "size",
            u64::from(block_size).saturating_mul(u64::from(total)),
        );
    }
    Some(file_type)
}

fn describe_apfs(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 32, b"NXSB") {
        return None;
    }
    let block_size = le32(bytes, 36).unwrap_or(4096);
    let mut file_type = FileType::new(
        "Apple APFS container",
        "application/x-apfs",
        Category::Filesystem,
    )
    .extension("img")
    .confidence(Confidence::High)
    .detail("block size", block_size);
    if let Some(blocks) = le64(bytes, 40) {
        file_type.push_detail("size", blocks.saturating_mul(u64::from(block_size)));
    }
    Some(file_type)
}

fn describe_btrfs(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 0x10040, b"_BHRfS_M") {
        return None;
    }
    let mut file_type = FileType::new(
        "Btrfs filesystem",
        "application/x-btrfs",
        Category::Filesystem,
    )
    .extension("img")
    .confidence(Confidence::High);
    if let Some(sector_size) = le32(bytes, 0x10090) {
        file_type.push_detail("sector size", sector_size);
    }
    if let Some(total) = le64(bytes, 0x10070) {
        file_type.push_detail("size", total);
    }
    if let Some(uuid) = bytes.get(0x10020..0x10030).and_then(uuid_text) {
        file_type.push_detail("UUID", uuid);
    }
    Some(file_type)
}

fn describe_xfs(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"XFSB") {
        return None;
    }
    let mut file_type = FileType::new("XFS filesystem", "application/x-xfs", Category::Filesystem)
        .extension("img")
        .confidence(Confidence::High);
    if let Some(block_size) = be32(bytes, 4) {
        file_type.push_detail("block size", block_size);
    }
    if let Some(blocks) = be64(bytes, 8) {
        file_type.push_detail("blocks", blocks);
    }
    if let Some(ag_count) = be32(bytes, 88) {
        file_type.push_detail("allocation groups", ag_count);
    }
    Some(file_type)
}

fn describe_iso9660(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 0x8001, b"CD001") {
        return None;
    }
    let mut volume = String::new();
    let mut joliet = false;
    for index in 0..32usize {
        let offset = (16 + index).checked_mul(2048)?;
        let Some(descriptor) = bytes.get(offset..offset.checked_add(2048)?) else {
            break;
        };
        if !descriptor
            .get(1..6)
            .is_some_and(|id| id.starts_with(b"CD001"))
        {
            break;
        }
        match descriptor.first() {
            Some(1) => {
                volume = descriptor.get(40..72).map(trim_text).unwrap_or_default();
                joliet = descriptor.get(88..91).is_some_and(|escape| {
                    escape[0] == b'%'
                        && escape[1] == b'/'
                        && matches!(escape[2], b'@' | b'C' | b'E')
                });
            }
            Some(255) => break,
            _ => {}
        }
    }
    let mut description = "ISO 9660 CD-ROM filesystem data".to_string();
    if !volume.is_empty() {
        description.push_str(&format!(" '{volume}'"));
    }
    if joliet {
        description.push_str(" (Joliet)");
    }
    Some(
        FileType::new(
            description,
            "application/x-iso9660-image",
            Category::Filesystem,
        )
        .extension("iso")
        .confidence(Confidence::High)
        .detail("volume", volume)
        .detail("Joliet", joliet),
    )
}

// ---------------------------------------------------------------------------
// Disk images
// ---------------------------------------------------------------------------

fn identify_disk_image(bytes: &[u8]) -> Option<FileType> {
    describe_qcow2(bytes)
        .or_else(|| describe_vhdx(bytes))
        .or_else(|| describe_vhd(bytes))
        .or_else(|| describe_vmdk(bytes))
        .or_else(|| describe_e01(bytes))
        .or_else(|| describe_mbr(bytes))
}

fn describe_qcow2(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"QFI\xFB") {
        return None;
    }
    let version = be32(bytes, 4).unwrap_or(0);
    let mut file_type = FileType::new(
        format!("QEMU QCOW Image (v{version})"),
        "application/x-qemu-disk",
        Category::DiskImage,
    )
    .extension("qcow2")
    .confidence(Confidence::High)
    .detail("version", version);
    if let Some(cluster_bits) = be32(bytes, 20)
        && let Some(cluster_size) = 1u64.checked_shl(cluster_bits)
    {
        file_type.push_detail("cluster size", cluster_size);
    }
    if let Some(size) = be64(bytes, 24) {
        file_type.push_detail("virtual size", size);
    }
    Some(file_type)
}

fn describe_vhdx(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"vhdxfile") {
        return None;
    }
    Some(
        FileType::new(
            "Microsoft VHDX hard disk image",
            "application/x-vhdx",
            Category::DiskImage,
        )
        .extension("vhdx")
        .confidence(Confidence::High),
    )
}

fn describe_vhd(bytes: &[u8]) -> Option<FileType> {
    // The VHD footer is the last 512 bytes of the file.
    let footer = bytes.get(bytes.len().checked_sub(512)?..)?;
    if !footer.starts_with(b"conectix") {
        return None;
    }
    let disk_type = be32(footer, 60).unwrap_or(0);
    let kind = match disk_type {
        2 => "fixed",
        3 => "dynamic",
        4 => "differencing",
        _ => "unknown",
    };
    let mut file_type = FileType::new(
        format!("Microsoft Virtual PC hard disk image (VHD, {kind})"),
        "application/x-vhd",
        Category::DiskImage,
    )
    .extension("vhd")
    .confidence(Confidence::High)
    .detail("disk type", kind);
    if let Some(size) = be64(footer, 48) {
        file_type.push_detail("virtual size", size);
    }
    Some(file_type)
}

fn describe_vmdk(bytes: &[u8]) -> Option<FileType> {
    if bytes.starts_with(b"KDMV") {
        let version = le32(bytes, 4).unwrap_or(0);
        let mut file_type = FileType::new(
            format!("VMware Virtual Disk (VMDK), sparse extent v{version}"),
            "application/x-vmdk",
            Category::DiskImage,
        )
        .extension("vmdk")
        .confidence(Confidence::High)
        .detail("version", version);
        if let Some(capacity) = le64(bytes, 12) {
            file_type.push_detail("capacity", format!("{capacity} sectors"));
        }
        return Some(file_type);
    }
    if bytes.starts_with(b"COWD") {
        return Some(
            FileType::new(
                "VMware Virtual Disk (VMDK), monolithic sparse",
                "application/x-vmdk",
                Category::DiskImage,
            )
            .extension("vmdk")
            .confidence(Confidence::High),
        );
    }
    if bytes.starts_with(b"# Disk DescriptorFile") {
        let window = &bytes[..bytes.len().min(4096)];
        let create_type = String::from_utf8_lossy(window)
            .lines()
            .find_map(|line| line.trim().strip_prefix("createType=").map(str::to_string));
        let mut file_type = FileType::new(
            "VMware Virtual Disk descriptor (VMDK)",
            "application/x-vmdk",
            Category::DiskImage,
        )
        .extension("vmdk")
        .confidence(Confidence::High);
        if let Some(create_type) = create_type {
            file_type.push_detail("create type", create_type);
        }
        return Some(file_type);
    }
    None
}

fn describe_e01(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(&[0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00]) {
        return None;
    }
    let mut file_type = FileType::new(
        "Expert Witness Compression Format (E01)",
        "application/x-ewf",
        Category::DiskImage,
    )
    .extension("e01")
    .confidence(Confidence::High)
    .detail("signature", "EVF");
    if let Some(segment) = le16(bytes, 9) {
        file_type.push_detail("segment", segment);
    }
    Some(file_type)
}

fn describe_mbr(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 510, &[0x55, 0xAA]) {
        return None;
    }
    let table = bytes.get(446..510)?;
    let mut partitions = Vec::new();
    for (index, entry) in table.chunks_exact(16).enumerate() {
        let partition_type = entry[4];
        if partition_type == 0 {
            continue;
        }
        let start = u64::from(le32(entry, 8).unwrap_or(0));
        let sectors = u64::from(le32(entry, 12).unwrap_or(0));
        let mut value = format!(
            "type {partition_type:#04x} ({}), {sectors} sectors at LBA {start}",
            partition_type_name(partition_type)
        );
        if let Some(offset) = start
            .checked_mul(512)
            .and_then(|offset| usize::try_from(offset).ok())
            && let Some(rest) = bytes.get(offset..)
            && let Some(hint) = filesystem_hint(rest)
        {
            value.push_str(&format!(", {hint}"));
        }
        partitions.push((index + 1, value));
    }
    if partitions.is_empty() {
        return None;
    }
    let mut file_type = FileType::new(
        "DOS/MBR boot sector",
        "application/x-raw-disk-image",
        Category::DiskImage,
    )
    .extension("img")
    .confidence(Confidence::High);
    for (index, value) in partitions {
        file_type.push_detail(&format!("partition {index}"), value);
    }
    Some(file_type)
}

fn partition_type_name(partition_type: u8) -> &'static str {
    match partition_type {
        0x05 | 0x0F => "extended",
        0x07 => "NTFS/exFAT/HPFS",
        0x0B | 0x0C => "FAT32",
        0x0E => "FAT16",
        0x11 => "hidden FAT",
        0x27 => "Windows recovery",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0x8E => "Linux LVM",
        0xA5 => "FreeBSD",
        0xAF => "HFS+",
        0xEE => "GPT protective",
        0xEF => "EFI FAT",
        0xFD => "Linux RAID",
        _ => "unknown",
    }
}

fn filesystem_hint(bytes: &[u8]) -> Option<&'static str> {
    if has_at(bytes, 3, b"NTFS    ") {
        return Some("NTFS");
    }
    if has_at(bytes, 3, b"EXFAT   ") {
        return Some("exFAT");
    }
    if has_at(bytes, 54, b"FAT") || has_at(bytes, 82, b"FAT32") {
        return Some("FAT");
    }
    if has_at(bytes, 1080, &[0x53, 0xEF]) {
        return Some("ext");
    }
    if has_at(bytes, 1024, b"H+") || has_at(bytes, 1024, b"HX") {
        return Some("HFS+");
    }
    if has_at(bytes, 32, b"NXSB") {
        return Some("APFS");
    }
    if has_at(bytes, 0x10040, b"_BHRfS_M") {
        return Some("Btrfs");
    }
    if bytes.starts_with(b"XFSB") {
        return Some("XFS");
    }
    if has_at(bytes, 0x8001, b"CD001") {
        return Some("ISO 9660");
    }
    None
}

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------

fn identify_encrypted(bytes: &[u8]) -> Option<FileType> {
    describe_luks(bytes).or_else(|| describe_bitlocker(bytes))
}

fn describe_luks(bytes: &[u8]) -> Option<FileType> {
    if !bytes.starts_with(b"LUKS\xBA\xBE") {
        return None;
    }
    let version = be16(bytes, 6).unwrap_or(0);
    let mut file_type = FileType::new(
        format!("LUKS encrypted volume (version {version})"),
        "application/x-luks",
        Category::Encrypted,
    )
    .confidence(Confidence::High)
    .detail("version", version);
    match version {
        1 => {
            if let Some(cipher) = bytes
                .get(8..40)
                .map(trim_text)
                .filter(|cipher| !cipher.is_empty())
            {
                file_type.push_detail("cipher", cipher);
            }
            if let Some(mode) = bytes
                .get(40..72)
                .map(trim_text)
                .filter(|mode| !mode.is_empty())
            {
                file_type.push_detail("mode", mode);
            }
            if let Some(hash) = bytes
                .get(72..104)
                .map(trim_text)
                .filter(|hash| !hash.is_empty())
            {
                file_type.push_detail("hash", hash);
            }
            if let Some(key_bytes) = be32(bytes, 108) {
                file_type.push_detail("key bytes", key_bytes);
            }
        }
        2 => {
            if let Some(label) = bytes
                .get(24..72)
                .map(trim_text)
                .filter(|label| !label.is_empty())
            {
                file_type.push_detail("label", label);
            }
            if let Some(uuid) = bytes
                .get(168..208)
                .map(trim_text)
                .filter(|uuid| !uuid.is_empty())
            {
                file_type.push_detail("UUID", uuid);
            }
            if let Some(subsystem) = bytes
                .get(208..256)
                .map(trim_text)
                .filter(|subsystem| !subsystem.is_empty())
            {
                file_type.push_detail("subsystem", subsystem);
            }
        }
        _ => {}
    }
    Some(file_type)
}

fn describe_bitlocker(bytes: &[u8]) -> Option<FileType> {
    if !has_at(bytes, 3, b"-FVE-FS-") {
        return None;
    }
    let mut file_type = FileType::new(
        "BitLocker encrypted volume",
        "application/x-bitlocker",
        Category::Encrypted,
    )
    .confidence(Confidence::High)
    .detail("signature", "-FVE-FS-");
    if let Some(sector) = le16(bytes, 11) {
        file_type.push_detail("sector size", sector);
    }
    Some(file_type)
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextKind {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Latin1,
}

impl TextKind {
    fn description(self) -> &'static str {
        match self {
            TextKind::Ascii => "ASCII text",
            TextKind::Utf8 => "UTF-8 Unicode text",
            TextKind::Utf16Le => "Unicode text, UTF-16, little-endian",
            TextKind::Utf16Be => "Unicode text, UTF-16, big-endian",
            TextKind::Utf32Le => "Unicode text, UTF-32, little-endian",
            TextKind::Utf32Be => "Unicode text, UTF-32, big-endian",
            TextKind::Latin1 => "ISO-8859 text",
        }
    }

    fn charset(self) -> &'static str {
        match self {
            TextKind::Ascii => "us-ascii",
            TextKind::Utf8 => "utf-8",
            TextKind::Utf16Le => "utf-16le",
            TextKind::Utf16Be => "utf-16be",
            TextKind::Utf32Le => "utf-32le",
            TextKind::Utf32Be => "utf-32be",
            TextKind::Latin1 => "iso-8859-1",
        }
    }

    fn confidence(self) -> Confidence {
        match self {
            TextKind::Ascii | TextKind::Utf8 => Confidence::High,
            _ => Confidence::Medium,
        }
    }

    fn is_single_byte(self) -> bool {
        matches!(self, TextKind::Ascii | TextKind::Utf8 | TextKind::Latin1)
    }
}

fn identify_text(bytes: &[u8]) -> Option<FileType> {
    let kind = text_kind(bytes)?;
    if let Some(markup) = identify_markup(bytes, kind) {
        return Some(markup);
    }
    Some(text_file(bytes, kind))
}

fn text_kind(bytes: &[u8]) -> Option<TextKind> {
    if bytes.is_empty() {
        return None;
    }
    let sample = &bytes[..bytes.len().min(SAMPLE_LIMIT)];
    if let Some(kind) = bom_text_kind(sample) {
        return Some(kind);
    }
    if let Some(kind) = guess_wide_text_by_nuls(sample) {
        return Some(kind);
    }
    if let Some(kind) = utf8_kind(sample) {
        return Some(kind);
    }
    latin1_kind(sample)
}

/// The encoding declared by a byte-order mark, when the bytes after it are
/// plausible for that encoding.
fn bom_text_kind(sample: &[u8]) -> Option<TextKind> {
    if sample.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return utf32_plausible(&sample[4..], true).then_some(TextKind::Utf32Le);
    }
    if sample.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        return utf32_plausible(&sample[4..], false).then_some(TextKind::Utf32Be);
    }
    if sample.starts_with(&[0xFF, 0xFE]) {
        return utf16_plausible(&sample[2..], true).then_some(TextKind::Utf16Le);
    }
    if sample.starts_with(&[0xFE, 0xFF]) {
        return utf16_plausible(&sample[2..], false).then_some(TextKind::Utf16Be);
    }
    if sample.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return utf8_kind(&sample[3..]);
    }
    None
}

fn utf8_kind(data: &[u8]) -> Option<TextKind> {
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            // The 64 KiB sample may end inside a multi-byte character.
            std::str::from_utf8(&data[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    if !plausible_characters(text) {
        return None;
    }
    Some(if data.iter().any(|&byte| byte >= 0x80) {
        TextKind::Utf8
    } else {
        TextKind::Ascii
    })
}

fn plausible_characters(text: &str) -> bool {
    let mut total = 0usize;
    let mut bad = 0usize;
    for character in text.chars() {
        total += 1;
        let acceptable = match character {
            '\t' | '\n' | '\r' | '\x0B' | '\x0C' => true,
            character if character.is_control() => false,
            _ => true,
        };
        if !acceptable {
            bad += 1;
        }
    }
    bad * 20 <= total
}

fn latin1_kind(data: &[u8]) -> Option<TextKind> {
    if data.contains(&0) {
        return None;
    }
    let mut okay = 0usize;
    let mut extended = 0usize;
    let mut high = 0usize;
    for &byte in data {
        match byte {
            0x09 | 0x0A | 0x0D | 0x0B | 0x0C | 0x20..=0x7E | 0xA0..=0xFF => okay += 1,
            0x80..=0x9F => extended += 1,
            _ => {}
        }
        if byte >= 0x80 {
            high += 1;
        }
    }
    if high == 0 || extended * 50 > data.len() {
        return None;
    }
    if (okay + extended) * 20 < data.len() * 19 {
        return None;
    }
    Some(TextKind::Latin1)
}

fn guess_wide_text_by_nuls(sample: &[u8]) -> Option<TextKind> {
    let wide_len = sample.len().min(4096) & !3;
    if wide_len < 8 {
        return None;
    }
    let groups = wide_len / 4;
    for (little_endian, kind) in [(true, TextKind::Utf32Le), (false, TextKind::Utf32Be)] {
        let mut zero_tail = 0usize;
        let mut characters = 0usize;
        for group in sample[..wide_len].chunks_exact(4) {
            let character_position = if little_endian { 0 } else { 3 };
            if group[character_position] != 0 {
                characters += 1;
            }
            zero_tail += (0..4)
                .zip(group)
                .filter(|&(index, &byte)| index != character_position && byte == 0)
                .count();
        }
        if zero_tail == groups * 3
            && characters * 4 >= groups * 3
            && utf32_plausible(&sample[..wide_len], little_endian)
        {
            return Some(kind);
        }
    }
    let pair_len = sample.len().min(4096) & !1;
    if pair_len < 4 {
        return None;
    }
    let pairs = pair_len / 2;
    let mut zero_even = 0usize;
    let mut zero_odd = 0usize;
    for (index, &byte) in sample[..pair_len].iter().enumerate() {
        if byte == 0 {
            if index % 2 == 0 {
                zero_even += 1;
            } else {
                zero_odd += 1;
            }
        }
    }
    if zero_odd * 4 >= pairs * 3
        && zero_even * 20 <= pairs
        && utf16_plausible(&sample[..pair_len], true)
    {
        return Some(TextKind::Utf16Le);
    }
    if zero_even * 4 >= pairs * 3
        && zero_odd * 20 <= pairs
        && utf16_plausible(&sample[..pair_len], false)
    {
        return Some(TextKind::Utf16Be);
    }
    None
}

fn utf16_plausible(data: &[u8], little_endian: bool) -> bool {
    let usable = data.len() & !1;
    if usable == 0 {
        return true;
    }
    let units = usable / 2;
    let mut bad = 0usize;
    let mut pending_high = false;
    for pair in data[..usable].chunks_exact(2) {
        let unit = if little_endian {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        };
        if pending_high {
            pending_high = false;
            if (0xDC00..=0xDFFF).contains(&unit) {
                continue;
            }
            bad += 1;
        }
        match unit {
            0 => bad += 1,
            0xD800..=0xDBFF => pending_high = true,
            0xDC00..=0xDFFF => bad += 1,
            0x09..=0x0D => {}
            0x20..=0x7E => {}
            0xA0.. => {}
            _ => bad += 1,
        }
    }
    bad * 20 <= units
}

fn utf32_plausible(data: &[u8], little_endian: bool) -> bool {
    let usable = data.len() & !3;
    if usable == 0 {
        return true;
    }
    let mut bad = 0usize;
    let mut groups = 0usize;
    for group in data[..usable].chunks_exact(4) {
        groups += 1;
        let value = if little_endian {
            u32::from_le_bytes([group[0], group[1], group[2], group[3]])
        } else {
            u32::from_be_bytes([group[0], group[1], group[2], group[3]])
        };
        let acceptable = match value {
            0 => false,
            0x09..=0x0D => true,
            value if char::from_u32(value).is_some_and(|c| !c.is_control()) => true,
            _ => false,
        };
        if !acceptable {
            bad += 1;
        }
    }
    bad * 20 <= groups
}

fn identify_markup(bytes: &[u8], kind: TextKind) -> Option<FileType> {
    if !kind.is_single_byte() {
        return None;
    }
    let sample = &bytes[..bytes.len().min(SAMPLE_LIMIT)];
    let start = sample
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(sample.len());
    let rest = &sample[start..];
    if rest.starts_with(b"<?xml") {
        let head = &rest[..rest.len().min(4096)];
        if find(head, b"<svg").is_some() {
            return Some(
                FileType::new(
                    "SVG Scalable Vector Graphics image",
                    "image/svg+xml",
                    Category::Image,
                )
                .extension("svg")
                .confidence(Confidence::High)
                .detail("charset", kind.charset()),
            );
        }
        return Some(
            FileType::new("XML document", "text/xml", Category::Document)
                .extension("xml")
                .confidence(Confidence::High)
                .detail("charset", kind.charset()),
        );
    }
    if starts_with_ci(rest, b"<!doctype html")
        || starts_with_ci(rest, b"<html")
        || starts_with_ci(rest, b"<head")
        || starts_with_ci(rest, b"<body")
    {
        return Some(
            FileType::new("HTML document", "text/html", Category::Document)
                .extension("html")
                .confidence(Confidence::High)
                .detail("charset", kind.charset()),
        );
    }
    if matches!(rest.first(), Some(b'{') | Some(b'[')) && json_like(rest) {
        return Some(
            FileType::new("JSON text data", "application/json", Category::Document)
                .extension("json")
                .confidence(Confidence::High)
                .detail("charset", kind.charset()),
        );
    }
    None
}

fn json_like(sample: &[u8]) -> bool {
    let Some(&open) = sample.first() else {
        return false;
    };
    let close = if open == b'{' { b'}' } else { b']' };
    let head = &sample[..sample.len().min(4096)];
    let has_quote = head.contains(&b'"');
    let has_separator = head.contains(&b':') || head.contains(&b',');
    if has_quote && has_separator {
        return true;
    }
    // An empty or tiny container closes within the inspected window.
    let last = head
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .and_then(|index| head.get(index));
    matches!(last, Some(&byte) if byte == close) && head.len() <= 64
}

struct Script {
    name: &'static str,
    mime: &'static str,
    extension: &'static str,
}

fn shebang(bytes: &[u8]) -> Option<(Script, String)> {
    let end = bytes
        .iter()
        .take(256)
        .position(|&byte| byte == b'\n')
        .unwrap_or_else(|| bytes.len().min(256));
    let line = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut words = line.strip_prefix("#!")?.split_whitespace();
    let mut program = words.next()?;
    let mut base = program.rsplit('/').next().unwrap_or(program);
    if base == "env" {
        program = words.find(|word| !word.starts_with('-'))?;
        base = program.rsplit('/').next().unwrap_or(program);
    }
    let script = match base {
        "sh" | "dash" | "ash" => Script {
            name: "POSIX shell script",
            mime: "text/x-shellscript",
            extension: "sh",
        },
        "bash" => Script {
            name: "Bourne-Again shell script",
            mime: "text/x-shellscript",
            extension: "sh",
        },
        "zsh" => Script {
            name: "Z shell script",
            mime: "text/x-shellscript",
            extension: "sh",
        },
        "ksh" | "ksh93" | "mksh" => Script {
            name: "Korn shell script",
            mime: "text/x-shellscript",
            extension: "sh",
        },
        "fish" => Script {
            name: "fish shell script",
            mime: "text/x-shellscript",
            extension: "sh",
        },
        base if base.starts_with("python") => Script {
            name: "Python script",
            mime: "text/x-python",
            extension: "py",
        },
        base if base.starts_with("perl") => Script {
            name: "Perl script",
            mime: "text/x-perl",
            extension: "pl",
        },
        base if base.starts_with("ruby") => Script {
            name: "Ruby script",
            mime: "text/x-ruby",
            extension: "rb",
        },
        "node" | "nodejs" => Script {
            name: "Node.js script",
            mime: "text/javascript",
            extension: "js",
        },
        base if base.starts_with("php") => Script {
            name: "PHP script",
            mime: "text/x-php",
            extension: "php",
        },
        "lua" | "luajit" => Script {
            name: "Lua script",
            mime: "text/x-lua",
            extension: "lua",
        },
        "awk" | "gawk" | "mawk" => Script {
            name: "awk script",
            mime: "text/x-awk",
            extension: "awk",
        },
        "sed" => Script {
            name: "sed script",
            mime: "text/x-sed",
            extension: "sed",
        },
        _ => Script {
            name: "script",
            mime: "text/plain",
            extension: "txt",
        },
    };
    Some((script, program.to_string()))
}

fn text_file(bytes: &[u8], kind: TextKind) -> FileType {
    let script = shebang(bytes);
    let (description, mime, extension) = match &script {
        Some((script, _)) => (
            format!("{}, {} executable", script.name, kind.description()),
            script.mime,
            script.extension,
        ),
        None => (kind.description().to_string(), "text/plain", "txt"),
    };
    let mut file_type = FileType::new(description, mime, Category::Text)
        .extension(extension)
        .confidence(kind.confidence())
        .detail("charset", kind.charset());
    if let Some((_, interpreter)) = script {
        file_type.push_detail("interpreter", interpreter);
    }
    file_type
}

// ---------------------------------------------------------------------------
// Summary and anomaly detection
// ---------------------------------------------------------------------------

/// Most findings one [`summarize`] call returns.
///
/// The list is sorted by offset and then kind and truncated to this many
/// entries, so a summary stays bounded even for a large input.
pub const MAX_FINDINGS: usize = 64;
/// Bytes scanned from each end of a large input for a second file format.
const POLYGLOT_SCAN_BYTES: usize = 64 * 1024;
/// Most magic hits examined for a polyglot.
const MAX_POLYGLOT_CANDIDATES: usize = 24;
/// Most polyglot findings reported.
const MAX_POLYGLOT_FINDINGS: usize = 8;
/// Entropy window used for the plain-text contradiction check.
const ANOMALY_ENTROPY_WINDOW: usize = 4096;
/// Most bytes the plain-text contradiction check profiles.
const ANOMALY_ENTROPY_BYTES: usize = 16 * 1024 * 1024;
/// Shortest near-random region reported under a plain-text name.
const MIN_RANDOM_REGION: usize = 4096;
/// Most entropy findings reported.
const MAX_ENTROPY_FINDINGS: usize = 8;

/// Extensions that promise readable text.
const TEXT_EXTENSIONS: &[&str] = &[
    "txt",
    "text",
    "md",
    "markdown",
    "rst",
    "log",
    "csv",
    "tsv",
    "json",
    "jsonl",
    "ndjson",
    "xml",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "config",
    "sh",
    "bash",
    "zsh",
    "py",
    "pl",
    "rb",
    "js",
    "mjs",
    "ts",
    "html",
    "htm",
    "css",
    "sql",
    "c",
    "h",
    "cc",
    "cpp",
    "hpp",
    "rs",
    "go",
    "java",
    "php",
    "lua",
    "awk",
    "sed",
    "tex",
    "srt",
    "vtt",
    "diff",
    "patch",
    "properties",
    "env",
    "bat",
    "ps1",
];

/// Whether an extension promises readable text, case-insensitively and with
/// or without the leading dot.
///
/// The extension is matched against a fixed list of text formats (`txt`,
/// `csv`, `json`, `sh`, source code and so on); only the name is inspected,
/// never the content.
///
/// # Examples
///
/// ```
/// use hexcraft::filetype::is_text_extension;
///
/// assert!(is_text_extension("csv"));
/// assert!(is_text_extension(".JSON"));
/// assert!(!is_text_extension("pdf"));
/// ```
pub fn is_text_extension(extension: &str) -> bool {
    let extension = extension.trim_start_matches('.');
    TEXT_EXTENSIONS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(extension))
}

/// The identification of one input and the anomalies found around it, as
/// returned by [`summarize`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSummary {
    /// The type the content was identified as.
    pub file_type: FileType,
    /// The extension the file name claims, lower-case and without the dot;
    /// `None` when the path has no extension.
    pub path_extension: Option<String>,
    /// Anomalies sorted by offset and then kind, at most [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
}

impl FileSummary {
    /// Whether anything anomalous was found.
    ///
    /// Equivalent to `!self.findings.is_empty()`.
    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }

    /// The findings as generic timeline events at `timestamp`, with
    /// `subject` (usually the evidence path) as each event's subject.
    ///
    /// `timestamp` is Unix seconds and is given to every event, because
    /// findings carry no time of their own. One event is returned per
    /// finding, in the findings' order.
    pub fn events(&self, timestamp: i64, subject: &str) -> Vec<crate::events::Event> {
        self.findings
            .iter()
            .map(|finding| finding.to_event(timestamp, subject))
            .collect()
    }
}

/// Identify `bytes` named `path` and check the answer for anomalies.
///
/// The content always decides the type; the extension is compared against it
/// rather than trusted. Work is bounded: the polyglot scan reads at most
/// 64 KiB from each end, the entropy scan at most 16 MiB, and at most
/// [`MAX_FINDINGS`] findings are returned. Hostile or truncated input yields
/// a short finding list, never a panic.
///
/// `path` is only used for its extension; the file is never opened here.
///
/// # Examples
///
/// ```
/// use hexcraft::filetype::{summarize, FindingKind};
///
/// let summary = summarize(b"%PDF-1.4\n", "report.txt");
/// assert!(summary.has_findings());
/// assert_eq!(summary.findings[0].kind, FindingKind::ExtensionMismatch);
/// assert_eq!(summary.path_extension.as_deref(), Some("txt"));
/// ```
pub fn summarize(bytes: &[u8], path: &str) -> FileSummary {
    let file_type = identify(bytes);
    let path_extension = path_extension(path);
    let mut findings = Vec::new();
    if let Some(named) = path_extension.as_deref()
        && let Some(detail) = extension_mismatch(&file_type, named)
    {
        findings.push(Finding::new(0, FindingKind::ExtensionMismatch, detail));
    }
    findings.extend(polyglot_findings(bytes, &file_type));
    if let Some(named) = path_extension.as_deref()
        && is_text_extension(named)
    {
        findings.extend(entropy_findings(bytes));
    }
    findings.sort_by_key(|a| (a.offset, a.kind));
    findings.truncate(MAX_FINDINGS);
    FileSummary {
        file_type,
        path_extension,
        findings,
    }
}

/// Why the content disagrees with `named`, when it does.
fn extension_mismatch(file_type: &FileType, named: &str) -> Option<String> {
    let detected = file_type.extension.as_deref()?;
    if named == detected || extension_aliases(detected).contains(&named) {
        return None;
    }
    if is_generic_extension(named) {
        return None;
    }
    if is_textual(file_type) && is_text_extension(named) {
        return None;
    }
    Some(format!(
        "content is {} (.{detected}), the name says .{named}",
        file_type.description
    ))
}

/// Extensions that are accepted for a detected extension.
fn extension_aliases(extension: &str) -> &'static [&'static str] {
    match extension {
        "jpg" => &["jpg", "jpeg", "jpe", "jfif"],
        "tif" => &["tif", "tiff"],
        "html" => &["html", "htm", "xhtml", "shtml"],
        "json" => &["json", "jsonl", "ndjson", "geojson"],
        "xml" => &["xml", "xsl", "xslt"],
        "txt" => TEXT_EXTENSIONS,
        "img" => &["img", "bin", "raw", "dd", "dsk", "hdd"],
        "elf" => &["elf", "so", "o", "ko"],
        "macho" => &["macho", "dylib", "o", "bundle"],
        "exe" => &["exe", "dll", "sys", "scr", "ocx", "cpl", "efi", "com"],
        "doc" => &["doc", "dot"],
        "xls" => &["xls", "xlt", "xlw"],
        "ppt" => &["ppt", "pps", "pot"],
        "mp3" => &["mp3", "mp2", "mpa"],
        "gz" => &["gz", "tgz"],
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "apk" | "jar" => &["zip"],
        _ => &[],
    }
}

/// Extensions that make no claim about the content.
fn is_generic_extension(extension: &str) -> bool {
    matches!(
        extension,
        "dat"
            | "bin"
            | "raw"
            | "tmp"
            | "temp"
            | "bak"
            | "old"
            | "save"
            | "out"
            | "blob"
            | "payload"
            | "dump"
            | "core"
            | "mem"
            | "sample"
            | "file"
            | "unknown"
    )
}

/// Whether the identified type is readable text.
fn is_textual(file_type: &FileType) -> bool {
    file_type.category == Category::Text
        || file_type.mime.starts_with("text/")
        || matches!(
            file_type.mime.as_str(),
            "application/json" | "application/xml"
        )
}

/// A strong file magic worth confirming as a second format inside a file.
struct PolyglotMagic {
    extension: &'static str,
    bytes: &'static [u8],
}

/// Magics that start a real file format, used to find a second format.
const POLYGLOT_MAGICS: &[PolyglotMagic] = &[
    PolyglotMagic {
        extension: "pdf",
        bytes: b"%PDF-",
    },
    PolyglotMagic {
        extension: "zip",
        bytes: b"PK\x03\x04",
    },
    PolyglotMagic {
        extension: "zip",
        bytes: b"PK\x05\x06",
    },
    PolyglotMagic {
        extension: "png",
        bytes: b"\x89PNG\r\n\x1A\n",
    },
    PolyglotMagic {
        extension: "jpg",
        bytes: b"\xFF\xD8\xFF",
    },
    PolyglotMagic {
        extension: "gif",
        bytes: b"GIF8",
    },
    PolyglotMagic {
        extension: "7z",
        bytes: b"7z\xBC\xAF\x27\x1C",
    },
    PolyglotMagic {
        extension: "rar",
        bytes: b"Rar!\x1A\x07",
    },
    PolyglotMagic {
        extension: "gz",
        bytes: b"\x1F\x8B\x08",
    },
    PolyglotMagic {
        extension: "bz2",
        bytes: b"BZh",
    },
    PolyglotMagic {
        extension: "xz",
        bytes: b"\xFD7zXZ\x00",
    },
    PolyglotMagic {
        extension: "zst",
        bytes: b"\x28\xB5\x2F\xFD",
    },
    PolyglotMagic {
        extension: "elf",
        bytes: b"\x7FELF",
    },
    PolyglotMagic {
        extension: "exe",
        bytes: b"MZ",
    },
    PolyglotMagic {
        extension: "sqlite",
        bytes: b"SQLite format 3\0",
    },
    PolyglotMagic {
        extension: "doc",
        bytes: b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
    },
    PolyglotMagic {
        extension: "wav",
        bytes: b"RIFF",
    },
    PolyglotMagic {
        extension: "class",
        bytes: b"\xCA\xFE\xBA\xBE",
    },
    PolyglotMagic {
        extension: "qcow2",
        bytes: b"QFI\xFB",
    },
    PolyglotMagic {
        extension: "img",
        bytes: b"LUKS\xBA\xBE",
    },
];

/// The ranges scanned for a second format: the whole input when it is small,
/// otherwise one bounded window at each end.
fn polyglot_ranges(len: usize) -> Vec<Range<usize>> {
    if len <= POLYGLOT_SCAN_BYTES * 2 {
        std::iter::once(0..len).collect()
    } else {
        vec![0..POLYGLOT_SCAN_BYTES, len - POLYGLOT_SCAN_BYTES..len]
    }
}

/// `find` starting at `from`.
fn find_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    let rest = haystack.get(from..)?;
    find(rest, needle).map(|offset| from + offset)
}

/// Whether the input itself starts as this magic's format, so further copies
/// are its own structure rather than a second format.
fn starts_with_magic(bytes: &[u8], magic: &PolyglotMagic) -> bool {
    bytes.starts_with(magic.bytes) || (magic.extension == "zip" && is_zip(bytes))
}

/// Offset of the ZIP end record, when one sits near the end.
fn find_zip_end(bytes: &[u8]) -> Option<usize> {
    let search_start = bytes.len().saturating_sub(SAMPLE_LIMIT + 22);
    let window = bytes.get(search_start..)?;
    search_start.checked_add(rfind(window, b"PK\x05\x06")?)
}

/// Second formats found inside the input, confirmed by identifying at the
/// magic's offset.
fn polyglot_findings(bytes: &[u8], first: &FileType) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut candidates = 0usize;
    let zip_end = if is_zip(bytes) {
        find_zip_end(bytes)
    } else {
        None
    };
    for range in polyglot_ranges(bytes.len()) {
        for magic in POLYGLOT_MAGICS {
            if starts_with_magic(bytes, magic) {
                continue;
            }
            let mut from = range.start;
            while let Some(offset) = find_from(&bytes[..range.end], magic.bytes, from) {
                from = offset + 1;
                if candidates >= MAX_POLYGLOT_CANDIDATES {
                    break;
                }
                if offset == 0 {
                    continue;
                }
                // A magic inside a ZIP body belongs to one of its entries.
                if zip_end.is_some_and(|end| offset < end) {
                    continue;
                }
                candidates += 1;
                let second = identify(&bytes[offset..]);
                if matches!(
                    second.category,
                    Category::Text
                        | Category::Data
                        | Category::Image
                        | Category::Audio
                        | Category::Video
                ) {
                    continue;
                }
                if second.confidence < Confidence::Medium {
                    continue;
                }
                let extension = second.extension.as_deref().unwrap_or(magic.extension);
                if seen.iter().any(|known| known == extension) {
                    continue;
                }
                seen.push(extension.to_string());
                findings.push(Finding::new(
                    offset,
                    FindingKind::Polyglot,
                    format!(
                        "{} at offset 0 and {} at offset 0x{offset:X}",
                        first.description, second.description
                    ),
                ));
                if findings.len() >= MAX_POLYGLOT_FINDINGS {
                    return findings;
                }
            }
        }
    }
    findings
}

/// Near-random regions under a plain-text name.
fn entropy_findings(bytes: &[u8]) -> Vec<Finding> {
    let config = EntropyConfig {
        max_bytes: ANOMALY_ENTROPY_BYTES,
        ..EntropyConfig::new(ANOMALY_ENTROPY_WINDOW)
    };
    entropy_regions_with(bytes, config)
        .into_iter()
        .filter(|region| {
            region.class == EntropyClass::Random && region.len() >= MIN_RANDOM_REGION
        })
        .take(MAX_ENTROPY_FINDINGS)
        .map(|region| {
            Finding::new(
                region.range.start,
                FindingKind::EntropyContradiction,
                format!(
                    "{} bytes of near-random data (entropy {:.2} bits/byte) under a plain-text name",
                    region.len(),
                    region.entropy
                ),
            )
        })
        .collect()
}
