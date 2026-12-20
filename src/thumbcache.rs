//! Windows thumbnail and icon cache parsing (`thumbcache_*.db`,
//! `iconcache_*.db`, `wide_thumbcache_*.db`).
//!
//! A cache file starts with a 24-byte header (28 bytes for format version
//! 0x1C) holding the `CMMM` signature, the format version, the cache type and
//! the offset of the first entry. Entries are chained rather than indexed:
//! each starts with its own `CMMM` signature and its total size, followed by
//! an entry header, an identifier, padding and the cached image (BMP, JPEG,
//! PNG or ICO).
//!
//! In a thumbnail cache the identifier is a UTF-16 string, usually the cache
//! ID written in hexadecimal; in an icon cache it is a shell item ID list.
//! Versions 0x14 (Vista), 0x15 (Windows 7) and 0x1A through 0x20 (Windows 8
//! through 11) are supported.
//!
//! Entries come in two widths. The 64-bit entry header holds an 8-byte entry
//! hash and 8-byte checksums; the compact 32-bit entry header holds 4-byte
//! ones. Both are parsed, detected per entry, and reported in
//! [`ThumbEntry::format`]. The files sit next to `Windows.edb` in the
//! Explorer cache directory and are named `thumbcache_<size>.db`,
//! `iconcache_<size>.db` or `wide_thumbcache_<size>.db` by the size class in
//! the header; [`Thumbcache::file_name`] and [`Thumbcache::wide_file_name`]
//! reconstruct those names.
//!
//! Some caches have no readable entry area: the header is still readable but
//! the entries are encrypted or otherwise unstructured. [`Thumbcache::parse`]
//! reports that as [`ThumbcacheError::Unsupported`] with
//! [`UnsupportedFeature::EncryptedEntries`] instead of returning garbage
//! entries, and [`encryption_diagnostic`] says how the area was recognised:
//! a DPAPI protected blob, or a high-entropy area with no entry structure.
//! Neither case is decryptable from the cache file alone. The header holds
//! only the signature, version, cache type and offsets — no key material —
//! and a DPAPI blob only names, by GUID, the external master key that
//! protects it.
//! [`windows_edb_items`] and [`lookup_windows_edb`] read the paths
//! indexed in a `Windows.edb`, for matching against [`Thumbcache::by_path`].
//!
//! Every offset and size is bounds-checked against the file, so truncated or
//! hostile input yields the entries that fit plus a warning in
//! [`Thumbcache::warnings`], never a panic.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::esedb::{EseDb, EseError, SearchExtract, SearchItem, SearchLimits};

/// The four-byte signature at the start of the file and of every entry.
pub const MAGIC: [u8; 4] = *b"CMMM";
/// The fixed part of the file header; format version 0x1C adds four bytes.
pub const HEADER_SIZE: usize = 24;
/// The file header size of format version 0x1C.
const HEADER_SIZE_V1C: usize = 28;
/// The most entries parsed from one file.
pub const MAX_ENTRIES: usize = 65_536;
/// The most shell items followed in one identifier.
const MAX_SHELL_ITEMS: usize = 256;
/// The most warnings kept.
const MAX_WARNINGS: usize = 64;
/// Dimensions above this are treated as garbage rather than as a size.
const MAX_DIMENSION: u32 = 1_000_000;

/// Windows Vista cache format.
pub const VERSION_VISTA: u32 = 0x14;
/// Windows 7 cache format.
pub const VERSION_WIN7: u32 = 0x15;
/// Early Windows 8 cache format.
pub const VERSION_WIN8: u32 = 0x1A;
/// Windows 8 cache format with the extended file header.
pub const VERSION_WIN8_V2: u32 = 0x1C;
/// Windows 8 cache format without a header entry count.
pub const VERSION_WIN8_V3: u32 = 0x1E;
/// Windows 8.1 cache format.
pub const VERSION_WIN81: u32 = 0x1F;
/// Windows 10 and 11 cache format.
pub const VERSION_WIN10: u32 = 0x20;

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
/// The `ICONDIR` header of an ICO file: reserved 0, type 1 (icon).
const ICO_SIGNATURE: &[u8] = &[0x00, 0x00, 0x01, 0x00];

/// A cache feature the parser recognises but cannot read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedFeature {
    /// The entries are encrypted; only the plaintext file header is readable.
    /// See [`encryption_diagnostic`] for how the entry area was recognised
    /// and what key material decryption would need.
    EncryptedEntries,
}

impl UnsupportedFeature {
    pub fn label(self) -> &'static str {
        match self {
            Self::EncryptedEntries => "encrypted entries",
        }
    }
}

/// How an unreadable entry area was recognised as encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptionEvidence {
    /// A DPAPI protected blob starts the entry area: the `CryptProtectData`
    /// version word (1) followed by the DPAPI provider GUID
    /// (`{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}`).
    DpapiBlob {
        /// Absolute file offset of the blob.
        offset: usize,
        /// GUID of the DPAPI master key that protects the blob, read from
        /// the blob header when the bytes for it are present. The master
        /// key itself is not in the cache file: it lives in the profile's
        /// `Microsoft\Protect\<SID>\` directory.
        master_key_guid: Option<String>,
    },
    /// The entry area holds no `CMMM` entry structure in the sampled bytes
    /// and has near-maximum byte entropy, as ciphertext does.
    HighEntropyEntryArea {
        /// Absolute file offset of the sampled area (the first entry).
        offset: usize,
        /// Number of bytes the entropy was computed over.
        sampled_bytes: usize,
        /// Shannon entropy of the sample, in milli-bits per byte
        /// (1000 per bit), so the value stays an exact integer.
        entropy_milli_bits_per_byte: u32,
    },
}

impl EncryptionEvidence {
    pub fn label(&self) -> &'static str {
        match self {
            Self::DpapiBlob { .. } => "DPAPI-protected entries",
            Self::HighEntropyEntryArea { .. } => "high-entropy entry area",
        }
    }

    /// Whether decryption needs key material that is not in the cache file.
    /// Always true for the recognised evidence: a DPAPI blob carries only
    /// the GUID of its external master key, and a high-entropy area carries
    /// no identifiable key, salt or IV structure at all.
    pub fn requires_external_key(&self) -> bool {
        match self {
            Self::DpapiBlob { .. } | Self::HighEntropyEntryArea { .. } => true,
        }
    }
}

/// Why a cache's entries cannot be read: the typed detail behind
/// [`UnsupportedFeature::EncryptedEntries`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionDiagnostic {
    /// The format version from the file header.
    pub version: u32,
    /// Offset of the first entry, from the header for a known format
    /// version; `None` when the version is unknown and only the DPAPI
    /// evidence at the start of the file was recognised.
    pub first_entry: Option<usize>,
    /// How the entry area was recognised as encrypted.
    pub evidence: EncryptionEvidence,
}

impl EncryptionDiagnostic {
    /// Whether reading the entries needs key material outside the file.
    pub fn requires_external_key(&self) -> bool {
        self.evidence.requires_external_key()
    }

    pub fn label(&self) -> &'static str {
        self.evidence.label()
    }
}

/// Errors returned for input that is not a cache file at all, or is a cache
/// this parser cannot read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThumbcacheError {
    /// The input ended before the header could be read.
    TooShort { len: usize, needed: usize },
    /// The signature is not `CMMM`.
    BadMagic,
    /// The format version is not one this parser knows.
    UnsupportedVersion(u32),
    /// A recognised cache feature, such as entry encryption, cannot be read.
    Unsupported(UnsupportedFeature),
}

impl fmt::Display for ThumbcacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len, needed } => {
                write!(f, "input is {len} bytes, need at least {needed}")
            }
            Self::BadMagic => write!(f, "not a thumbnail cache: bad signature"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported thumbnail cache version {version:#04X}")
            }
            Self::Unsupported(UnsupportedFeature::EncryptedEntries) => {
                write!(
                    f,
                    "unsupported thumbnail cache: encrypted entries; \
                     external key material required (none is stored in the cache file)"
                )
            }
        }
    }
}

impl std::error::Error for ThumbcacheError {}

/// What a cache file stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThumbcacheKind {
    /// `thumbcache_*.db`: the identifier is a name.
    Thumbnail,
    /// `iconcache_*.db`: the identifier is a shell item ID list.
    Icon,
}

impl ThumbcacheKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Thumbnail => "thumbnail cache",
            Self::Icon => "icon cache",
        }
    }

    /// The file name prefix: `thumbcache` or `iconcache`.
    pub fn file_prefix(self) -> &'static str {
        match self {
            Self::Thumbnail => "thumbcache",
            Self::Icon => "iconcache",
        }
    }
}

/// The type of the image stored in an entry, detected from its signature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImageKind {
    Bmp,
    Jpeg,
    Png,
    /// A Windows icon: an `ICONDIR` holding one or more images.
    Ico,
    #[default]
    Unknown,
}

impl ImageKind {
    /// Detect the image type from the first bytes of `data`.
    pub fn from_data(data: &[u8]) -> Self {
        if data.starts_with(PNG_SIGNATURE) {
            Self::Png
        } else if data.starts_with(b"BM") {
            Self::Bmp
        } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Self::Jpeg
        } else if data.starts_with(ICO_SIGNATURE) {
            Self::Ico
        } else {
            Self::Unknown
        }
    }

    /// The file extension to extract this image under.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Bmp => "bmp",
            Self::Jpeg => "jpg",
            Self::Png => "png",
            Self::Ico => "ico",
            Self::Unknown => "bin",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Bmp => "BMP",
            Self::Jpeg => "JPEG",
            Self::Png => "PNG",
            Self::Ico => "ICO",
            Self::Unknown => "unknown",
        }
    }
}

/// The width of an entry header's hash and checksum fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EntryFormat {
    /// The compact entry header: a 32-bit hash and 32-bit checksums.
    Bits32,
    /// The full entry header: a 64-bit hash and 64-bit checksums.
    #[default]
    Bits64,
}

impl EntryFormat {
    /// The field width in bits: 32 or 64.
    pub fn bits(self) -> u32 {
        match self {
            Self::Bits32 => 32,
            Self::Bits64 => 64,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Bits32 => "32-bit entry",
            Self::Bits64 => "64-bit entry",
        }
    }
}

/// One cache entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThumbEntry {
    /// Position in the cache, from zero.
    pub index: usize,
    /// Offset of the entry's `CMMM` signature in the file.
    pub offset: usize,
    /// The declared entry size, clamped to the file.
    pub entry_size: usize,
    /// Size of the fixed entry header.
    pub header_size: usize,
    /// The entry hash, the cache ID that the index file repeats. A 32-bit
    /// hash is zero-extended.
    pub hash: u64,
    /// Whether the entry header is the 32-bit or the 64-bit form.
    pub format: EntryFormat,
    /// The identifier as text, in a thumbnail cache; `None` in an icon cache.
    pub name: Option<String>,
    /// Size of the identifier field.
    pub identifier_size: usize,
    /// Size of the padding between the identifier and the data.
    pub padding_size: usize,
    /// The Vista source-extension field, such as `.jpg`.
    pub extension: Option<String>,
    /// Offset of the cached image data in the file.
    pub data_offset: usize,
    /// Length of the cached image data.
    pub data_length: usize,
    /// The detected image type.
    pub image_kind: ImageKind,
    /// Image width from the entry header or the image itself.
    pub width: Option<u32>,
    /// Image height from the entry header or the image itself.
    pub height: Option<u32>,
    /// The checksum of the image data, as stored: 64 or 32 bits wide
    /// depending on the entry format.
    pub data_checksum: u64,
    /// The checksum of the entry header, as stored: 64 or 32 bits wide
    /// depending on the entry format.
    pub header_checksum: u64,
    /// The raw shell item ID list of an icon-cache entry.
    pub shell_id_list: Option<Vec<u8>>,
    /// A best-effort path decoded from the shell item ID list.
    pub shell_path: Option<String>,
}

impl ThumbEntry {
    /// The cache ID of the entry; the same value as [`Self::hash`].
    pub fn cache_id(&self) -> u64 {
        self.hash
    }

    /// The entry hash when it is the 32-bit form.
    pub fn hash32(&self) -> Option<u32> {
        (self.format == EntryFormat::Bits32).then_some(self.hash as u32)
    }

    /// The image dimensions when both are known.
    pub fn dimensions(&self) -> Option<(u32, u32)> {
        match (self.width, self.height) {
            (Some(width), Some(height)) => Some((width, height)),
            _ => None,
        }
    }

    /// The best-effort path of an icon-cache entry.
    pub fn path(&self) -> Option<&str> {
        self.shell_path.as_deref()
    }

    /// The best path-like hint for the entry: the decoded shell path of an
    /// icon-cache entry, else the stored name when it looks like a path or a
    /// file name with an extension.
    pub fn path_hint(&self) -> Option<&str> {
        self.shell_path.as_deref().or_else(|| {
            self.name
                .as_deref()
                .filter(|name| name.contains(['\\', '/', '.']))
        })
    }

    /// The most specific extension known for the entry, without the dot: the
    /// stored Vista extension field, else the extension of the name or shell
    /// path, else the one implied by the cached image type.
    pub fn extension_hint(&self) -> Option<&str> {
        if let Some(extension) = self.extension.as_deref() {
            let extension = extension.trim_start_matches('.');
            if !extension.is_empty() {
                return Some(extension);
            }
        }
        let candidate = self.name.as_deref().or(self.shell_path.as_deref());
        let last =
            candidate.and_then(|text| text.rsplit(['\\', '/']).find(|part| !part.is_empty()));
        if let Some((_, extension)) = last.and_then(|name| name.rsplit_once('.'))
            && !extension.is_empty()
        {
            return Some(extension);
        }
        match self.image_kind {
            ImageKind::Unknown => None,
            kind => Some(kind.extension()),
        }
    }
}

/// A parsed thumbnail or icon cache.
#[derive(Clone, Debug)]
pub struct Thumbcache {
    bytes: Vec<u8>,
    kind: ThumbcacheKind,
    version: u32,
    cache_type: u32,
    first_entry: usize,
    first_available: usize,
    declared_entries: Option<usize>,
    entries: Vec<ThumbEntry>,
    warnings: Vec<String>,
}

impl Thumbcache {
    /// Parse a cache file. A truncated or corrupt entry body is reported as a
    /// warning; input without a usable header, or an encrypted cache, is an
    /// error.
    pub fn parse(bytes: &[u8]) -> Result<Thumbcache, ThumbcacheError> {
        if bytes.len() < 8 {
            return Err(ThumbcacheError::TooShort {
                len: bytes.len(),
                needed: 8,
            });
        }
        if bytes[..4] != MAGIC {
            return Err(ThumbcacheError::BadMagic);
        }
        let version = u32_at(bytes, 4).unwrap_or(0);
        let Some(layout) = Layout::for_version(version) else {
            if encryption_diagnostic(bytes).is_some() {
                return Err(ThumbcacheError::Unsupported(
                    UnsupportedFeature::EncryptedEntries,
                ));
            }
            return Err(ThumbcacheError::UnsupportedVersion(version));
        };
        if bytes.len() < layout.header_size {
            return Err(ThumbcacheError::TooShort {
                len: bytes.len(),
                needed: layout.header_size,
            });
        }
        let mut cache = Thumbcache {
            kind: ThumbcacheKind::Thumbnail,
            version,
            cache_type: u32_at(bytes, 8).unwrap_or(0),
            first_entry: u32_at(bytes, layout.first_entry_offset).unwrap_or(0) as usize,
            first_available: u32_at(bytes, layout.first_available_offset).unwrap_or(0) as usize,
            declared_entries: layout
                .count_offset
                .and_then(|offset| u32_at(bytes, offset))
                .map(|count| count as usize),
            entries: Vec::new(),
            warnings: Vec::new(),
            bytes: bytes.to_vec(),
        };
        if let Some(feature) = detect_unsupported(bytes) {
            return Err(ThumbcacheError::Unsupported(feature));
        }
        cache.parse_entries(&layout);
        Ok(cache)
    }

    pub fn kind(&self) -> ThumbcacheKind {
        self.kind
    }

    /// The format version from the file header, such as 0x20.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The cache type from the file header: the size class of the images.
    pub fn cache_type(&self) -> u32 {
        self.cache_type
    }

    /// The variant label of the cache type, such as `96`, `wide` or `exif`.
    pub fn variant_label(&self) -> Option<&'static str> {
        variant_label(self.kind, self.cache_type)
    }

    /// The image size class named by the cache type, in pixels: 32, 96, 256
    /// or 1024 for thumbnails; 16, 32, 48, 96, 256 or 1024 for icons. `None`
    /// for the sr/wide/exif variants and unknown types.
    pub fn size_class(&self) -> Option<u32> {
        self.variant_label()?.parse().ok()
    }

    /// The canonical cache file name for the header, such as
    /// `thumbcache_96.db`, `iconcache_32.db` or `thumbcache_wide.db`.
    pub fn file_name(&self) -> String {
        match self.variant_label() {
            Some(label) => format!("{}_{label}.db", self.kind.file_prefix()),
            None => format!("{}_{}.db", self.kind.file_prefix(), self.cache_type),
        }
    }

    /// The wide (16:9) cache file name for the same size class, such as
    /// `wide_thumbcache_96.db`, when the cache type names a numeric class.
    pub fn wide_file_name(&self) -> Option<String> {
        let size = self.size_class()?;
        Some(format!("wide_{}_{size}.db", self.kind.file_prefix()))
    }

    /// Whether the cache type names a wide (16:9) variant.
    pub fn is_wide(&self) -> bool {
        matches!(self.variant_label(), Some("wide" | "wide_alternate"))
    }

    /// The number of entries actually parsed.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// The entry count from the header, when the format has one. It is often
    /// larger than the number of live entries because freed entries count too.
    pub fn declared_entry_count(&self) -> Option<usize> {
        self.declared_entries
    }

    /// Offset of the first entry, from the header.
    pub fn first_entry(&self) -> usize {
        self.first_entry
    }

    /// Offset where free space starts, from the header.
    pub fn first_available(&self) -> usize {
        self.first_available
    }

    pub fn entries(&self) -> &[ThumbEntry] {
        &self.entries
    }

    /// The offsets of the parsed entries, in file order.
    pub fn entry_offsets(&self) -> Vec<usize> {
        self.entries.iter().map(|entry| entry.offset).collect()
    }

    pub fn entry(&self, index: usize) -> Option<&ThumbEntry> {
        self.entries.get(index)
    }

    /// The cached image data of an entry.
    pub fn data(&self, entry: &ThumbEntry) -> &[u8] {
        let end = entry.data_offset.saturating_add(entry.data_length);
        self.bytes.get(entry.data_offset..end).unwrap_or_default()
    }

    /// The cached image data of the entry at `index`.
    pub fn data_at(&self, index: usize) -> Option<&[u8]> {
        self.entries.get(index).map(|entry| self.data(entry))
    }

    /// The first entry whose name matches `name`, ignoring ASCII case.
    pub fn by_name(&self, name: &str) -> Option<&ThumbEntry> {
        self.entries.iter().find(|entry| {
            entry
                .name
                .as_deref()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
        })
    }

    /// The first entry with the given cache ID.
    pub fn by_hash(&self, hash: u64) -> Option<&ThumbEntry> {
        self.entries.iter().find(|entry| entry.hash == hash)
    }

    /// The first entry whose name or shell path matches `path`. Separators
    /// are normalised (`/` counts as `\`), case is ignored, and a query
    /// shorter than the stored path matches whole trailing components:
    /// `report.docx` matches `C:\Users\analyst\Desktop\report.docx`.
    pub fn by_path(&self, path: &str) -> Option<&ThumbEntry> {
        self.entries.iter().find(|entry| {
            [entry.name.as_deref(), entry.shell_path.as_deref()]
                .into_iter()
                .flatten()
                .any(|candidate| path_matches(candidate, path))
        })
    }

    /// The first entry matching a path indexed in a `Windows.edb`, read from
    /// the database bytes: the entry's own name or shell path must match the
    /// indexed path. Caches usually store only a hash, so this resolves icon
    /// caches and the caches that keep file names.
    pub fn by_edb_path(&self, edb: &[u8], path: &str) -> Result<Option<&ThumbEntry>, EseError> {
        let Some(item) = lookup_windows_edb(edb, path)? else {
            return Ok(None);
        };
        Ok(item.path.as_deref().and_then(|path| self.by_path(path)))
    }

    /// The first 32-bit entry with the given 32-bit cache ID.
    pub fn by_hash32(&self, hash: u32) -> Option<&ThumbEntry> {
        self.entries
            .iter()
            .find(|entry| entry.format == EntryFormat::Bits32 && entry.hash as u32 == hash)
    }

    /// The entry width of the first entry, when the cache has entries.
    pub fn entry_format(&self) -> Option<EntryFormat> {
        self.entries.first().map(|entry| entry.format)
    }

    /// The names of every named entry, in file order.
    pub fn names(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter_map(|entry| entry.name.as_deref())
            .collect()
    }

    /// Write every entry below `directory`, with the extension matching its
    /// image type. Returns the files written.
    pub fn extract_all(&self, directory: &Path) -> io::Result<Vec<PathBuf>> {
        fs::create_dir_all(directory)?;
        let mut used = HashSet::new();
        let mut written = Vec::new();
        for entry in &self.entries {
            let mut name = extract_name(entry);
            let lower = name.to_ascii_lowercase();
            let extension = entry.image_kind.extension();
            let has_extension = match entry.image_kind {
                ImageKind::Jpeg => lower.ends_with(".jpg") || lower.ends_with(".jpeg"),
                kind => lower.ends_with(&format!(".{}", kind.extension())),
            };
            if !has_extension {
                name.push('.');
                name.push_str(extension);
            }
            let target = unique_path(directory.join(name), &mut used);
            fs::write(&target, self.data(entry))?;
            used.insert(target.clone());
            written.push(target);
        }
        Ok(written)
    }

    /// Warnings for truncated or inconsistent entries. The parser keeps the
    /// entries that fit and records what it had to cut.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The cache as an embedded-image gallery, through the crate's existing
    /// gallery collector: every entry with a recognised payload becomes a
    /// [`GallerySource::ThumbnailCache`](crate::gallery::GallerySource::ThumbnailCache)
    /// item at the payload's offset.
    pub fn gallery(&self) -> crate::gallery::Gallery<'_> {
        crate::gallery::Gallery::collect(&self.bytes)
    }

    fn parse_entries(&mut self, layout: &Layout) {
        let file_len = self.bytes.len();
        if self.first_entry == 0 {
            if self.declared_entries.unwrap_or(0) > 0 {
                self.warn(
                    0,
                    "the header declares entries but the first entry offset is 0",
                );
            }
            return;
        }
        if self.first_entry >= file_len {
            if self.declared_entries.unwrap_or(0) > 0 {
                self.warn(
                    self.first_entry,
                    "the first entry offset lies past the end of the file",
                );
            }
            return;
        }
        let limit = if self.first_available > self.first_entry && self.first_available <= file_len {
            self.first_available
        } else {
            file_len
        };
        let mut pending: Vec<PendingEntry> = Vec::new();
        let mut offset = self.first_entry;
        while pending.len() < MAX_ENTRIES {
            if offset >= limit {
                break;
            }
            let Some(signature_end) = offset.checked_add(4) else {
                break;
            };
            if signature_end > file_len {
                self.warn(offset, "the entry signature is truncated");
                break;
            }
            if self.bytes[offset..signature_end] != MAGIC {
                self.warn(offset, "no CMMM entry signature");
                break;
            }
            let Some(entry_size) = u32_at(&self.bytes, offset + 4).map(|size| size as usize) else {
                self.warn(offset, "the entry size is truncated");
                break;
            };
            if entry_size == 0 {
                self.warn(offset, "the entry size is zero");
                break;
            }
            let declared_end = offset.saturating_add(entry_size);
            let mut entry_end = declared_end.min(file_len);
            let mut truncated = entry_end < declared_end;
            if entry_end > limit {
                entry_end = limit;
                truncated = true;
            }
            if truncated {
                self.warn(
                    offset,
                    format!(
                        "entry is truncated: {entry_size} bytes declared, {} available",
                        entry_end - offset
                    ),
                );
            }
            let candidates = [layout.entry_64, layout.entry_32];
            let entry_layout = choose_entry_layout(&self.bytes, offset, entry_end, &candidates);
            let header_len = entry_layout.header_size;
            if entry_end - offset < header_len {
                self.warn(offset, "the entry header is truncated");
                break;
            }
            let identifier_size =
                u32_field(&self.bytes, offset, entry_layout.identifier_size_offset);
            let padding_size = u32_field(&self.bytes, offset, entry_layout.padding_size_offset);
            let data_size = u32_field(&self.bytes, offset, entry_layout.data_size_offset);

            let identifier_start = offset + header_len;
            let declared_identifier_end = identifier_start.saturating_add(identifier_size);
            let declared_padding_end = declared_identifier_end.saturating_add(padding_size);
            let declared_data_end = declared_padding_end.saturating_add(data_size);
            if declared_data_end > entry_end {
                self.warn(
                    offset,
                    format!(
                        "entry fields need {} bytes but the entry holds {}",
                        declared_data_end - offset,
                        entry_end - offset
                    ),
                );
            }
            let identifier_end = declared_identifier_end.min(entry_end);
            let padding_end = declared_padding_end.min(entry_end);
            let data_start = padding_end;
            let data_end = declared_data_end.min(entry_end);
            let identifier = self.bytes[identifier_start..identifier_end].to_vec();
            let image_kind = ImageKind::from_data(&self.bytes[data_start..data_end]);

            let extension = entry_layout.extension_offset.and_then(|field_offset| {
                let start = offset.checked_add(field_offset)?;
                decode_utf16(self.bytes.get(start..start.checked_add(8)?)?)
            });
            let (header_width, header_height) =
                match (entry_layout.width_offset, entry_layout.height_offset) {
                    (Some(width_offset), Some(height_offset)) => (
                        u32_at(&self.bytes, offset + width_offset).unwrap_or(0),
                        u32_at(&self.bytes, offset + height_offset).unwrap_or(0),
                    ),
                    _ => (0, 0),
                };
            let mut width = valid_dimension(header_width);
            let mut height = valid_dimension(header_height);
            if (width.is_none() || height.is_none())
                && let Some((image_width, image_height)) =
                    image_dimensions(image_kind, &self.bytes[data_start..data_end])
            {
                width = width.or(Some(image_width));
                height = height.or(Some(image_height));
            }

            pending.push(PendingEntry {
                index: pending.len(),
                offset,
                entry_size: entry_end - offset,
                header_size: header_len,
                format: entry_layout.format,
                hash: hash_field(&self.bytes, offset, entry_layout.format),
                extension,
                identifier,
                identifier_size,
                padding_size,
                data_offset: data_start,
                data_length: data_end - data_start,
                image_kind,
                width,
                height,
                data_checksum: checksum_field(
                    &self.bytes,
                    offset,
                    entry_layout.format,
                    entry_layout.data_checksum_offset,
                ),
                header_checksum: checksum_field(
                    &self.bytes,
                    offset,
                    entry_layout.format,
                    entry_layout.header_checksum_offset,
                ),
            });
            if truncated {
                break;
            }
            offset = declared_end;
        }
        if pending.len() >= MAX_ENTRIES {
            self.warn(offset, format!("entry limit {MAX_ENTRIES} reached"));
        }
        self.finish(pending);
    }

    /// Classify the cache from its identifiers and turn the pending entries
    /// into public ones.
    fn finish(&mut self, pending: Vec<PendingEntry>) {
        let non_empty = pending
            .iter()
            .filter(|entry| !entry.identifier.is_empty())
            .count();
        let shell_lists: Vec<Option<ShellIdList>> = pending
            .iter()
            .map(|entry| parse_shell_id_list(&entry.identifier))
            .collect();
        let shell_count = shell_lists.iter().filter(|list| list.is_some()).count();
        self.kind = if shell_count > 0 && shell_count * 2 >= non_empty {
            ThumbcacheKind::Icon
        } else {
            ThumbcacheKind::Thumbnail
        };
        let kind = self.kind;
        self.entries = pending
            .into_iter()
            .zip(shell_lists)
            .map(|(pending, shell)| {
                let (name, shell_id_list, shell_path) = match kind {
                    ThumbcacheKind::Thumbnail => (decode_utf16(&pending.identifier), None, None),
                    ThumbcacheKind::Icon => {
                        let path = shell.as_ref().and_then(shell_path);
                        (
                            None,
                            (!pending.identifier.is_empty()).then(|| pending.identifier.clone()),
                            path,
                        )
                    }
                };
                ThumbEntry {
                    index: pending.index,
                    offset: pending.offset,
                    entry_size: pending.entry_size,
                    header_size: pending.header_size,
                    hash: pending.hash,
                    format: pending.format,
                    name,
                    identifier_size: pending.identifier_size,
                    padding_size: pending.padding_size,
                    extension: pending.extension,
                    data_offset: pending.data_offset,
                    data_length: pending.data_length,
                    image_kind: pending.image_kind,
                    width: pending.width,
                    height: pending.height,
                    data_checksum: pending.data_checksum,
                    header_checksum: pending.header_checksum,
                    shell_id_list,
                    shell_path,
                }
            })
            .collect();
    }

    fn warn(&mut self, offset: usize, message: impl Into<String>) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        self.warnings
            .push(format!("offset {offset:#x}: {}", message.into()));
    }
}

/// The entry fields before the cache is classified.
struct PendingEntry {
    index: usize,
    offset: usize,
    entry_size: usize,
    header_size: usize,
    format: EntryFormat,
    hash: u64,
    extension: Option<String>,
    identifier: Vec<u8>,
    identifier_size: usize,
    padding_size: usize,
    data_offset: usize,
    data_length: usize,
    image_kind: ImageKind,
    width: Option<u32>,
    height: Option<u32>,
    data_checksum: u64,
    header_checksum: u64,
}

/// Where the file header fields sit for one format version.
#[derive(Clone, Copy)]
struct Layout {
    header_size: usize,
    first_entry_offset: usize,
    first_available_offset: usize,
    count_offset: Option<usize>,
    /// The full 64-bit entry header.
    entry_64: EntryLayout,
    /// The compact 32-bit entry header.
    entry_32: EntryLayout,
}

impl Layout {
    fn for_version(version: u32) -> Option<Self> {
        let mut layout = Layout {
            header_size: HEADER_SIZE,
            first_entry_offset: 12,
            first_available_offset: 16,
            count_offset: Some(20),
            entry_64: EntryLayout::modern(EntryFormat::Bits64),
            entry_32: EntryLayout::modern(EntryFormat::Bits32),
        };
        match version {
            VERSION_VISTA => {
                layout.entry_64 = EntryLayout::vista(EntryFormat::Bits64);
                layout.entry_32 = EntryLayout::vista(EntryFormat::Bits32);
            }
            VERSION_WIN7 => {
                layout.entry_64 = EntryLayout::win7(EntryFormat::Bits64);
                layout.entry_32 = EntryLayout::win7(EntryFormat::Bits32);
            }
            VERSION_WIN8 => {}
            VERSION_WIN8_V2 => {
                layout.header_size = HEADER_SIZE_V1C;
                layout.first_entry_offset = 16;
                layout.first_available_offset = 20;
                layout.count_offset = Some(24);
            }
            VERSION_WIN8_V3 | VERSION_WIN81 | VERSION_WIN10 => {
                layout.first_entry_offset = 16;
                layout.first_available_offset = 20;
                layout.count_offset = None;
            }
            _ => return None,
        }
        Some(layout)
    }
}

/// Where one entry's fields sit for one entry width.
#[derive(Clone, Copy)]
struct EntryLayout {
    format: EntryFormat,
    header_size: usize,
    identifier_size_offset: usize,
    padding_size_offset: usize,
    data_size_offset: usize,
    width_offset: Option<usize>,
    height_offset: Option<usize>,
    /// The Vista UTF-16 source-extension field.
    extension_offset: Option<usize>,
    data_checksum_offset: usize,
    header_checksum_offset: usize,
}

impl EntryLayout {
    /// The Windows 8 and later header, with image dimensions.
    fn modern(format: EntryFormat) -> Self {
        match format {
            EntryFormat::Bits64 => Self {
                format,
                header_size: 56,
                identifier_size_offset: 16,
                padding_size_offset: 20,
                data_size_offset: 24,
                width_offset: Some(28),
                height_offset: Some(32),
                extension_offset: None,
                data_checksum_offset: 40,
                header_checksum_offset: 48,
            },
            EntryFormat::Bits32 => Self {
                format,
                header_size: 40,
                identifier_size_offset: 12,
                padding_size_offset: 16,
                data_size_offset: 20,
                width_offset: Some(24),
                height_offset: Some(28),
                extension_offset: None,
                data_checksum_offset: 32,
                header_checksum_offset: 36,
            },
        }
    }

    /// The Windows 7 header, without image dimensions.
    fn win7(format: EntryFormat) -> Self {
        match format {
            EntryFormat::Bits64 => Self {
                format,
                header_size: 48,
                identifier_size_offset: 16,
                padding_size_offset: 20,
                data_size_offset: 24,
                width_offset: None,
                height_offset: None,
                extension_offset: None,
                data_checksum_offset: 32,
                header_checksum_offset: 40,
            },
            EntryFormat::Bits32 => Self {
                format,
                header_size: 32,
                identifier_size_offset: 12,
                padding_size_offset: 16,
                data_size_offset: 20,
                width_offset: None,
                height_offset: None,
                extension_offset: None,
                data_checksum_offset: 24,
                header_checksum_offset: 28,
            },
        }
    }

    /// The Vista header, with the source-extension field.
    fn vista(format: EntryFormat) -> Self {
        match format {
            EntryFormat::Bits64 => Self {
                format,
                header_size: 56,
                identifier_size_offset: 24,
                padding_size_offset: 28,
                data_size_offset: 32,
                width_offset: None,
                height_offset: None,
                extension_offset: Some(16),
                data_checksum_offset: 40,
                header_checksum_offset: 48,
            },
            EntryFormat::Bits32 => Self {
                format,
                header_size: 40,
                identifier_size_offset: 20,
                padding_size_offset: 24,
                data_size_offset: 28,
                width_offset: None,
                height_offset: None,
                extension_offset: Some(12),
                data_checksum_offset: 32,
                header_checksum_offset: 36,
            },
        }
    }

    /// How well the entry at `offset` fits this layout: higher is better, and
    /// `None` when its declared fields run past `entry_end`.
    fn score(self, bytes: &[u8], offset: usize, entry_end: usize) -> Option<u32> {
        if entry_end.checked_sub(offset)? < self.header_size {
            return None;
        }
        let identifier = u32_field(bytes, offset, self.identifier_size_offset);
        let padding = u32_field(bytes, offset, self.padding_size_offset);
        let data = u32_field(bytes, offset, self.data_size_offset);
        let declared = self
            .header_size
            .checked_add(identifier)?
            .checked_add(padding)?
            .checked_add(data)?;
        if declared > entry_end - offset {
            return None;
        }
        let mut score = if declared == entry_end - offset { 3 } else { 1 };
        let data_start = offset
            .checked_add(self.header_size)?
            .checked_add(identifier)?
            .checked_add(padding)?;
        let data_end = data_start.checked_add(data)?;
        if data > 0
            && bytes
                .get(data_start..data_end)
                .is_some_and(|payload| ImageKind::from_data(payload) != ImageKind::Unknown)
        {
            score += 1;
        }
        Some(score)
    }
}

/// Pick the entry layout whose declared fields best fit the entry. Ties go to
/// the 64-bit layout, the one modern caches use.
fn choose_entry_layout(
    bytes: &[u8],
    offset: usize,
    entry_end: usize,
    candidates: &[EntryLayout; 2],
) -> EntryLayout {
    let mut chosen = candidates[0];
    let mut best = 0;
    for candidate in candidates {
        if let Some(score) = candidate.score(bytes, offset, entry_end)
            && score > best
        {
            chosen = *candidate;
            best = score;
        }
    }
    chosen
}

/// A shell item ID list split into its items, each without its size prefix.
#[derive(Clone, Debug)]
struct ShellIdList {
    items: Vec<Vec<u8>>,
}

/// Parse a shell item ID list, requiring its zero terminator.
fn parse_shell_id_list(bytes: &[u8]) -> Option<ShellIdList> {
    if bytes.len() < 4 {
        return None;
    }
    let mut items = Vec::new();
    let mut offset = 0usize;
    loop {
        let size = u16_at(bytes, offset)? as usize;
        offset += 2;
        if size == 0 {
            return (!items.is_empty()).then_some(ShellIdList { items });
        }
        if size < 2 || items.len() >= MAX_SHELL_ITEMS {
            return None;
        }
        let end = offset.checked_add(size - 2)?;
        items.push(bytes.get(offset..end)?.to_vec());
        offset = end;
    }
}

/// Join the names of a shell item ID list into a best-effort path.
fn shell_path(list: &ShellIdList) -> Option<String> {
    let mut path = String::new();
    for item in &list.items {
        let Some(name) = shell_item_name(item) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        if !path.is_empty() && !path.ends_with('\\') && !name.starts_with('\\') {
            path.push('\\');
        }
        path.push_str(&name);
    }
    (!path.is_empty()).then_some(path)
}

/// A best-effort name for one shell item.
fn shell_item_name(item: &[u8]) -> Option<String> {
    let kind = *item.first()?;
    match kind {
        0x1F => {
            let guid = item.get(2..18)?;
            Some(match root_folder_name(guid) {
                Some(name) => name.to_string(),
                None => format!("{{{}}}", format_guid(guid)),
            })
        }
        0x20..=0x2F => {
            if kind & 0x03 == 0 {
                return Some(format!("{{0x{kind:02X}}}"));
            }
            let text = ansi_cstring(item.get(1..)?);
            (!text.is_empty()).then_some(text)
        }
        0x30..=0x3F => file_entry_name(item),
        _ => Some(format!("{{0x{kind:02X}}}")),
    }
}

/// The name of a file-entry shell item: the long name when the extension
/// block carries one, else the 8.3 name.
fn file_entry_name(item: &[u8]) -> Option<String> {
    let short = item.get(12..).map(ansi_cstring).unwrap_or_default();
    let long = long_name(item);
    long.filter(|name| !name.is_empty())
        .or_else(|| (!short.is_empty()).then_some(short))
}

/// The UTF-16 long name in a `BEEF0004` extension block.
fn long_name(item: &[u8]) -> Option<String> {
    let position = item
        .windows(4)
        .position(|window| window == [0x04, 0x00, 0xEF, 0xBE])?;
    let extension = &item[position..];
    let units = u16_at(extension, 50)? as usize;
    let start = 52usize;
    let end = start.checked_add(units.checked_mul(2)?)?;
    decode_utf16(extension.get(start..end)?)
}

fn root_folder_name(guid: &[u8]) -> Option<&'static str> {
    const THIS_PC: [u8; 16] = [
        0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30,
        0x9D,
    ];
    const RECYCLE_BIN: [u8; 16] = [
        0x40, 0xF0, 0x5F, 0x64, 0x81, 0x50, 0x1B, 0x10, 0x9F, 0x08, 0x00, 0xAA, 0x00, 0x2F, 0x95,
        0x4E,
    ];
    const DESKTOP: [u8; 16] = [
        0x00, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ];
    const KNOWN: &[([u8; 16], &str)] = &[
        (THIS_PC, "This PC"),
        (RECYCLE_BIN, "Recycle Bin"),
        (DESKTOP, "Desktop"),
    ];
    KNOWN
        .iter()
        .find(|(known, _)| &known[..] == guid)
        .map(|(_, name)| *name)
}

fn format_guid(raw: &[u8]) -> String {
    let Some(bytes) = raw.get(0..16) else {
        return String::new();
    };
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

/// An ANSI string up to its NUL terminator.
fn ansi_cstring(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Decode UTF-16LE up to the first NUL, replacing unpaired surrogates.
fn decode_utf16(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0);
    let text: String = char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    (!text.is_empty()).then_some(text)
}

fn valid_dimension(value: u32) -> Option<u32> {
    (value != 0 && value <= MAX_DIMENSION).then_some(value)
}

/// The variant label of a cache type: a size in pixels or a named variant.
///
/// Thumbnail caches number their types 32, 96, 256, 1024, sr, wide, exif and
/// wide alternate; icon caches start at 16 (16, 32, 48, 96, 256, 1024) and
/// then use the same named variants.
fn variant_label(kind: ThumbcacheKind, cache_type: u32) -> Option<&'static str> {
    const THUMBNAIL: [&str; 8] = [
        "32",
        "96",
        "256",
        "1024",
        "sr",
        "wide",
        "exif",
        "wide_alternate",
    ];
    const ICON: [&str; 10] = [
        "16",
        "32",
        "48",
        "96",
        "256",
        "1024",
        "sr",
        "wide",
        "exif",
        "wide_alternate",
    ];
    let index = cache_type as usize;
    match kind {
        ThumbcacheKind::Thumbnail => THUMBNAIL.get(index).copied(),
        ThumbcacheKind::Icon => ICON.get(index).copied(),
    }
}

/// The DPAPI blob version word.
const DPAPI_VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// The DPAPI provider GUID that follows the version in a protected blob:
/// `{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}` in on-disk byte order, the same
/// constant [`crate::dpapi`] validates protected blobs against.
const DPAPI_PROVIDER: [u8; 16] = [
    0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB,
];
/// Shortest entry area checked for encryption, so a short corrupt tail is not
/// mistaken for ciphertext.
const ENCRYPTION_SAMPLE_MIN: usize = 256;
/// Longest entry area sampled by the entropy test.
const ENCRYPTION_SAMPLE_MAX: usize = 4096;
/// Entropy in bits per byte above which an unstructured area is treated as
/// encrypted.
const ENCRYPTION_ENTROPY: f64 = 7.5;

/// Detect a recognised but unreadable cache protection: currently encrypted
/// entries. Returns `None` for plaintext caches and for input that is not a
/// cache. For the detail behind the verdict, see [`encryption_diagnostic`].
pub fn detect_unsupported(bytes: &[u8]) -> Option<UnsupportedFeature> {
    encryption_diagnostic(bytes).map(|_| UnsupportedFeature::EncryptedEntries)
}

/// The typed detail behind [`UnsupportedFeature::EncryptedEntries`]: how the
/// entry area was recognised as encrypted, and whether reading it needs key
/// material from outside the file. Returns `None` for plaintext caches and
/// for input that is not a cache.
///
/// For a known format version the entry area starts at the header's
/// first-entry offset. For an unknown version only a DPAPI blob near the
/// start of the file is recognised, because the header layout — and so the
/// first-entry offset — is not known.
pub fn encryption_diagnostic(bytes: &[u8]) -> Option<EncryptionDiagnostic> {
    if !bytes.starts_with(&MAGIC) {
        return None;
    }
    let version = u32_at(bytes, 4)?;
    let Some(layout) = Layout::for_version(version) else {
        let offset = find_dpapi_blob(bytes)?;
        return Some(EncryptionDiagnostic {
            version,
            first_entry: None,
            evidence: dpapi_evidence(bytes, offset),
        });
    };
    if bytes.len() < layout.header_size {
        return None;
    }
    let first_entry = u32_at(bytes, layout.first_entry_offset)? as usize;
    let evidence = encryption_evidence(bytes, first_entry)?;
    Some(EncryptionDiagnostic {
        version,
        first_entry: Some(first_entry),
        evidence,
    })
}

/// Whether the entry area at `first_entry` looks encrypted rather than
/// merely corrupt: it starts with a DPAPI blob, or holds no `CMMM`
/// structure and has near-maximum byte entropy.
fn encryption_evidence(bytes: &[u8], first_entry: usize) -> Option<EncryptionEvidence> {
    let region = bytes.get(first_entry..)?;
    if region.is_empty() {
        return None;
    }
    if let Some(relative) = find_dpapi_blob(region) {
        return Some(dpapi_evidence(bytes, first_entry.checked_add(relative)?));
    }
    let sample = &region[..region.len().min(ENCRYPTION_SAMPLE_MAX)];
    if sample.len() < ENCRYPTION_SAMPLE_MIN {
        return None;
    }
    if sample
        .windows(MAGIC.len())
        .any(|window| window == &MAGIC[..])
    {
        return None;
    }
    let entropy = byte_entropy(sample);
    (entropy >= ENCRYPTION_ENTROPY).then(|| EncryptionEvidence::HighEntropyEntryArea {
        offset: first_entry,
        sampled_bytes: sample.len(),
        entropy_milli_bits_per_byte: (entropy * 1000.0).round() as u32,
    })
}

/// The offset at which a DPAPI blob starts within the first 256 window
/// positions of `bytes`, when one does. The cap keeps a short corrupt tail
/// from being mistaken for ciphertext.
fn find_dpapi_blob(bytes: &[u8]) -> Option<usize> {
    let needle = DPAPI_VERSION.len() + DPAPI_PROVIDER.len();
    bytes.windows(needle).take(256).position(|window| {
        window[..DPAPI_VERSION.len()] == DPAPI_VERSION[..]
            && window[DPAPI_VERSION.len()..] == DPAPI_PROVIDER[..]
    })
}

/// The evidence for a DPAPI blob at `offset`: the blob's master key GUID,
/// when the header bytes carrying it are present. The GUID sits after the
/// version (4), the provider GUID (16) and the master key version (4).
fn dpapi_evidence(bytes: &[u8], offset: usize) -> EncryptionEvidence {
    let master_key_guid = offset
        .checked_add(DPAPI_VERSION.len() + DPAPI_PROVIDER.len() + 4)
        .and_then(|start| bytes.get(start..start.checked_add(16)?))
        .map(format_guid);
    EncryptionEvidence::DpapiBlob {
        offset,
        master_key_guid,
    }
}

/// Shannon entropy of `data` in bits per byte.
fn byte_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / len;
            -probability * probability.log2()
        })
        .sum()
}

/// Whether a stored path refers to `query`, with Windows separators and case
/// ignored and whole trailing components matched.
fn path_matches(stored: &str, query: &str) -> bool {
    let stored = normalize_path(stored);
    let query = normalize_path(query);
    if query.is_empty() {
        return false;
    }
    stored == query || stored.ends_with(&format!("\\{query}"))
}

/// A path with a `file://` URL prefix removed, `/` folded into `\`, a
/// trailing separator dropped and ASCII case removed.
fn normalize_path(path: &str) -> String {
    let path = path
        .strip_prefix("file:///")
        .or_else(|| path.strip_prefix("file://"))
        .unwrap_or(path);
    let path = path.strip_prefix("\\\\?\\").unwrap_or(path);
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Read the Windows Search items of a `Windows.edb`, the paths and metadata
/// indexed next to the cache files.
pub fn windows_edb_items(bytes: &[u8], limits: SearchLimits) -> Result<SearchExtract, EseError> {
    let db = EseDb::parse(bytes)?;
    let reader = db.search_reader()?;
    reader.items(limits)
}

/// The first Windows Search item of a `Windows.edb` whose path matches
/// `path`, with the same matching as [`Thumbcache::by_path`].
pub fn lookup_windows_edb(bytes: &[u8], path: &str) -> Result<Option<SearchItem>, EseError> {
    let extract = windows_edb_items(bytes, SearchLimits::default())?;
    Ok(extract.items.into_iter().find(|item| {
        item.path
            .as_deref()
            .is_some_and(|stored| path_matches(stored, path))
    }))
}

/// The dimensions of a BMP, JPEG, PNG or ICO image, when they can be read
/// cheaply.
pub fn image_dimensions(kind: ImageKind, data: &[u8]) -> Option<(u32, u32)> {
    match kind {
        ImageKind::Bmp => bmp_dimensions(data),
        ImageKind::Jpeg => jpeg_dimensions(data),
        ImageKind::Png => png_dimensions(data),
        ImageKind::Ico => ico_dimensions(data),
        ImageKind::Unknown => None,
    }
}

fn bmp_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if !data.starts_with(b"BM") {
        return None;
    }
    match u32_at(data, 14)? {
        12 => Some((u16_at(data, 18)? as u32, u16_at(data, 20)? as u32)),
        40.. => {
            let width = i32_at(data, 18)?;
            let height = i32_at(data, 22)?;
            Some((width.unsigned_abs(), height.unsigned_abs()))
        }
        _ => None,
    }
}

fn jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if !data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return None;
    }
    let mut offset = 2usize;
    while offset + 4 <= data.len() {
        if data[offset] != 0xFF {
            return None;
        }
        let marker = data[offset + 1];
        if marker == 0xFF {
            offset += 1;
            continue;
        }
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            offset += 2;
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            return None;
        }
        let length = u16_at_be(data, offset + 2)? as usize;
        if length < 2 {
            return None;
        }
        let end = offset.checked_add(2)?.checked_add(length)?;
        let segment = data.get(offset + 2..end)?;
        if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            let height = u16::from_be_bytes(segment.get(3..5)?.try_into().ok()?) as u32;
            let width = u16::from_be_bytes(segment.get(5..7)?.try_into().ok()?) as u32;
            return Some((width, height));
        }
        offset = end;
    }
    None
}

fn png_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if !data.starts_with(PNG_SIGNATURE) || data.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((u32_at_be(data, 16)?, u32_at_be(data, 20)?))
}

/// The size of the first image in an ICO directory; a stored 0 means 256.
fn ico_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if !data.starts_with(ICO_SIGNATURE) {
        return None;
    }
    let count = u16_at(data, 4)?;
    if count == 0 {
        return None;
    }
    let side = |value: u8| match value {
        0 => 256,
        value => u32::from(value),
    };
    Some((side(*data.get(6)?), side(*data.get(7)?)))
}

/// The base name used when extracting an entry.
fn extract_name(entry: &ThumbEntry) -> String {
    let candidate = entry
        .name
        .as_deref()
        .or(entry.shell_path.as_deref())
        .unwrap_or("");
    let last = candidate
        .rsplit(['\\', '/'])
        .find(|part| !part.is_empty())
        .unwrap_or("");
    let mut out = String::with_capacity(last.len());
    for c in last.chars() {
        if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    let trimmed = out.trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        format!("entry-{:04}", entry.index)
    } else {
        trimmed.to_string()
    }
}

/// A target path that neither collides with an earlier entry nor with an
/// existing file.
fn unique_path(path: PathBuf, used: &mut HashSet<PathBuf>) -> PathBuf {
    if !used.contains(&path) && !path.exists() {
        return path;
    }
    let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "entry".to_string());
    let extension = path
        .extension()
        .map(|ext| ext.to_string_lossy().into_owned());
    let mut counter = 1u64;
    loop {
        let name = match &extension {
            Some(extension) => format!("{stem}-{counter}.{extension}"),
            None => format!("{stem}-{counter}"),
        };
        let candidate = parent.join(name);
        if !used.contains(&candidate) && !candidate.exists() {
            return candidate;
        }
        counter += 1;
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

/// A 32-bit entry field at `field_offset` from the entry start, as a size.
fn u32_field(bytes: &[u8], entry: usize, field_offset: usize) -> usize {
    entry
        .checked_add(field_offset)
        .and_then(|offset| u32_at(bytes, offset))
        .unwrap_or(0) as usize
}

/// The entry hash, zero-extending the 32-bit form.
fn hash_field(bytes: &[u8], entry: usize, format: EntryFormat) -> u64 {
    let offset = entry.saturating_add(8);
    match format {
        EntryFormat::Bits64 => u64_at(bytes, offset),
        EntryFormat::Bits32 => u32_at(bytes, offset).map(u64::from),
    }
    .unwrap_or(0)
}

/// A checksum field, zero-extending the 32-bit form.
fn checksum_field(bytes: &[u8], entry: usize, format: EntryFormat, field_offset: usize) -> u64 {
    let offset = entry.saturating_add(field_offset);
    match format {
        EntryFormat::Bits64 => u64_at(bytes, offset),
        EntryFormat::Bits32 => u32_at(bytes, offset).map(u64::from),
    }
    .unwrap_or(0)
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}

fn i32_at(bytes: &[u8], offset: usize) -> Option<i32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(raw))
}

fn u16_at_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

fn u32_at_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}
