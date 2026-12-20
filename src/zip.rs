//! ZIP archive parsing, recovery and writing.
//!
//! [`ZipArchive::parse`] finds the end-of-central-directory record (with its
//! Zip64 counterpart when present) and reads the central directory.
//! [`ZipArchive::read`] returns an entry's bytes for every method this build
//! can decompress (stored, deflate, Deflate64, bzip2, LZMA, XZ, Zstandard,
//! LZ4 frame data under method 20 and PPMd), and
//! [`ZipArchive::read_with`] decodes an entry as a caller-chosen format such
//! as LZ4. Encrypted entries are detected and reported;
//! [`ZipArchive::read_with_password`] decrypts traditional PKZIP and WinZip
//! AES (AE-1/AE-2) entries with a password.
//! [`ZipArchive::recover`] rebuilds entries from local file headers when the
//! central directory or end record is damaged, and
//! [`ZipArchive::read_recovered`] extracts entries from such an archive.
//!
//! Every offset and size read from the archive is bounds-checked, and the
//! output of every decoder is capped, so hostile input fails with an error
//! instead of panicking or exhausting memory.
//!
//! [`ZipWriter`] is the writer counterpart: it builds an archive from entries
//! with stored or deflate compression, Zip64 records when sizes, offsets or
//! entry counts need them, and optional data descriptors. A KAPE-style
//! compressed output is therefore possible now, though [`crate::kape`] still
//! collects into a directory only.

use crate::compress::{self, CompressError, Compression};
use crate::encoding::TextEncoding;
use crate::luks::{Aes, HashAlgorithm, hmac, pbkdf2};
use std::collections::HashSet;
use std::fmt;

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const DATA_DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;

const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_NTFS: u16 = 0x000A;
const EXTRA_EXTENDED_TIMESTAMP: u16 = 0x5455;
const EXTRA_UNICODE_PATH: u16 = 0x7075;
const EXTRA_UNIX_UID_GID: u16 = 0x7875;
const EXTRA_AES: u16 = 0x9901;

/// The most entries the parser accepts, to keep a hostile archive from
/// forcing an unbounded allocation.
const MAX_ENTRIES: u64 = 1_000_000;

/// The most entries recovery adds from local file headers, so that a garbage
/// input full of header signatures cannot grow the entry list without bound.
const MAX_RECOVERED_ENTRIES: usize = 4096;

/// The largest compressed entry recovery accepts, both when scanning and when
/// inflating: 64 MiB.
const MAX_RECOVERED_ENTRY_SIZE: usize = 64 * 1024 * 1024;

/// The largest entry [`ZipArchive::read`] extracts: 256 MiB, the inflate
/// module's output ceiling. [`ZipArchive::read_with_limit`] takes a tighter
/// caller-chosen cap.
pub const MAX_ENTRY_SIZE: usize = 256 * 1024 * 1024;

/// The traditional PKZIP encryption header: 12 bytes before the data.
const ZIPCRYPTO_HEADER_LENGTH: usize = 12;

/// PBKDF2-HMAC-SHA1 rounds for WinZip AES key derivation.
const AES_KEY_ROUNDS: u32 = 1000;

/// Length of the WinZip AES authentication code.
const AES_AUTH_LENGTH: usize = 10;

/// The compression method recorded for an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionMethod {
    Stored,
    Deflate,
    /// Enhanced deflate (method 9) with a 64 KiB window.
    Deflate64,
    Bzip2,
    Lzma,
    Xz,
    Zstd,
    /// LZ4 frame data. No LZ4 method is assigned in APPNOTE §4.4.5;
    /// method 20, deprecated there for Zstandard, is used for these
    /// entries (legacy Zstandard payloads under method 20 still decode).
    Lz4,
    Ppmd,
    Aes,
    Unknown(u16),
}

impl CompressionMethod {
    pub fn from_u16(value: u16) -> Self {
        match value {
            0 => CompressionMethod::Stored,
            8 => CompressionMethod::Deflate,
            9 => CompressionMethod::Deflate64,
            12 => CompressionMethod::Bzip2,
            14 => CompressionMethod::Lzma,
            20 => CompressionMethod::Lz4,
            93 => CompressionMethod::Zstd,
            95 => CompressionMethod::Xz,
            98 => CompressionMethod::Ppmd,
            99 => CompressionMethod::Aes,
            other => CompressionMethod::Unknown(other),
        }
    }

    pub fn value(self) -> u16 {
        match self {
            CompressionMethod::Stored => 0,
            CompressionMethod::Deflate => 8,
            CompressionMethod::Deflate64 => 9,
            CompressionMethod::Bzip2 => 12,
            CompressionMethod::Lzma => 14,
            CompressionMethod::Lz4 => 20,
            CompressionMethod::Xz => 95,
            CompressionMethod::Zstd => 93,
            CompressionMethod::Ppmd => 98,
            CompressionMethod::Aes => 99,
            CompressionMethod::Unknown(value) => value,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CompressionMethod::Stored => "stored",
            CompressionMethod::Deflate => "deflate",
            CompressionMethod::Deflate64 => "deflate64",
            CompressionMethod::Bzip2 => "bzip2",
            CompressionMethod::Lzma => "lzma",
            CompressionMethod::Lz4 => "lz4",
            CompressionMethod::Xz => "xz",
            CompressionMethod::Zstd => "zstd",
            CompressionMethod::Ppmd => "ppmd",
            CompressionMethod::Aes => "AES",
            CompressionMethod::Unknown(_) => "unknown",
        }
    }

    /// The generic compression format that decodes this method, when
    /// [`crate::compress`] has a decoder for it.
    ///
    /// LZMA is reported here too, but a ZIP entry prefixes it with its own
    /// header, which [`ZipArchive::read`] handles.
    pub fn compression(self) -> Option<Compression> {
        match self {
            CompressionMethod::Stored => Some(Compression::Store),
            CompressionMethod::Deflate => Some(Compression::Deflate),
            CompressionMethod::Deflate64 => Some(Compression::Deflate64),
            CompressionMethod::Bzip2 => Some(Compression::Bzip2),
            CompressionMethod::Lzma => Some(Compression::Lzma),
            CompressionMethod::Lz4 => Some(Compression::Lz4Frame),
            CompressionMethod::Xz => Some(Compression::Xz),
            CompressionMethod::Zstd => Some(Compression::Zstd),
            CompressionMethod::Aes | CompressionMethod::Ppmd | CompressionMethod::Unknown(_) => {
                None
            }
        }
    }
}

impl fmt::Display for CompressionMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompressionMethod::Unknown(value) => write!(f, "unknown (method {value})"),
            method => f.write_str(method.label()),
        }
    }
}

/// NTFS timestamps from extra field 0x000A, as Windows FILETIME values
/// (100 ns ticks since 1601-01-01).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NtfsTimes {
    pub mtime: u64,
    pub atime: u64,
    pub ctime: u64,
}

impl NtfsTimes {
    pub fn mtime_unix(&self) -> i64 {
        filetime_to_unix(self.mtime)
    }

    pub fn atime_unix(&self) -> i64 {
        filetime_to_unix(self.atime)
    }

    pub fn ctime_unix(&self) -> i64 {
        filetime_to_unix(self.ctime)
    }
}

/// Timestamps from the Info-ZIP extended timestamp extra field (0x5455), in
/// Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtendedTimestamp {
    pub mtime: Option<i64>,
    pub atime: Option<i64>,
    pub ctime: Option<i64>,
}

/// Owner IDs from the Info-ZIP Unix extra field (0x7875).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixOwnership {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// The AES encryption extra field (0x9901) written by WinZip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AesExtra {
    pub vendor_version: u16,
    pub vendor_id: String,
    pub strength: u8,
    pub compression_method: u16,
}

/// How an entry's data is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZipEncryption {
    /// Traditional PKWARE encryption (flag bit 0, no AES extra field).
    Traditional,
    /// WinZip AES (AE-1 or AE-2); the parameters come from extra field
    /// 0x9901, or are zero when it is missing.
    Aes {
        vendor_version: u16,
        strength: u8,
        compression_method: u16,
    },
    /// Strong encryption (flag bit 6), whose format is not public.
    Strong,
}

/// The recognised extra fields of one entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZipExtras {
    /// A Zip64 extra field (0x0001) is present.
    pub zip64: bool,
    pub ntfs: Option<NtfsTimes>,
    pub extended_timestamp: Option<ExtendedTimestamp>,
    pub unix_ownership: Option<UnixOwnership>,
    /// UTF-8 name from the Info-ZIP Unicode path field (0x7075), when its
    /// version and name CRC check out.
    pub unicode_path: Option<String>,
    pub aes: Option<AesExtra>,
}

/// One central directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    /// The decoded name: UTF-8 when flag bit 11 is set, CP437 otherwise,
    /// overridden by a valid Unicode path extra field.
    pub name: String,
    /// The name bytes as stored in the archive.
    pub raw_name: Vec<u8>,
    pub version_made_by: u16,
    pub version_needed: u16,
    pub flags: u16,
    pub method: CompressionMethod,
    pub dos_time: u16,
    pub dos_date: u16,
    /// The DOS timestamp converted to Unix seconds, when the fields are valid.
    pub modified_unix: Option<i64>,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub disk_number: u32,
    pub internal_attributes: u16,
    pub external_attributes: u32,
    pub local_header_offset: u64,
    pub comment: String,
    pub extras: ZipExtras,
    /// True when the entry was rebuilt from a local file header by
    /// [`ZipArchive::recover`] instead of read from the central directory.
    pub recovered: bool,
}

impl ZipEntry {
    /// Whether the entry came from [`ZipArchive::recover`] rather than the
    /// central directory.
    pub fn is_recovered(&self) -> bool {
        self.recovered
    }

    /// Flag bit 0: traditional encryption or an AES wrapper.
    pub fn is_encrypted(&self) -> bool {
        self.flags & 0x0001 != 0
    }

    /// Flag bit 11: the name is UTF-8.
    pub fn is_utf8(&self) -> bool {
        self.flags & 0x0800 != 0
    }

    /// Flag bit 3: sizes and CRC follow the data in a data descriptor.
    pub fn has_data_descriptor(&self) -> bool {
        self.flags & 0x0008 != 0
    }

    /// Flag bit 6: strong encryption, whose format is not public.
    pub fn is_strong_encrypted(&self) -> bool {
        self.flags & 0x0040 != 0
    }

    /// Flag bit 13: the local header's CRC and sizes are masked and must not
    /// be trusted.
    pub fn has_masked_header(&self) -> bool {
        self.flags & 0x2000 != 0
    }

    /// How the entry is encrypted, when it is.
    pub fn encryption(&self) -> Option<ZipEncryption> {
        if self.is_strong_encrypted() {
            return Some(ZipEncryption::Strong);
        }
        if let Some(aes) = &self.extras.aes {
            return Some(ZipEncryption::Aes {
                vendor_version: aes.vendor_version,
                strength: aes.strength,
                compression_method: aes.compression_method,
            });
        }
        if self.method == CompressionMethod::Aes {
            return Some(ZipEncryption::Aes {
                vendor_version: 0,
                strength: 0,
                compression_method: 0,
            });
        }
        self.is_encrypted().then_some(ZipEncryption::Traditional)
    }

    pub fn is_aes(&self) -> bool {
        self.method == CompressionMethod::Aes || self.extras.aes.is_some()
    }

    /// Whether the entry names a directory, by its trailing slash, its DOS
    /// directory attribute or its Unix file type bits.
    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/')
            || self.external_attributes & 0x10 != 0
            || self
                .unix_mode()
                .is_some_and(|mode| mode & 0o170000 == 0o040000)
    }

    /// The Unix permission and file type bits stored in the high half of the
    /// external attributes, when the archive recorded any.
    pub fn unix_mode(&self) -> Option<u32> {
        let mode = (self.external_attributes >> 16) & 0xFFFF;
        (mode != 0).then_some(mode)
    }

    /// The host system that created the archive (high byte of the version
    /// made by field): 0 is MS-DOS, 3 Unix, 10 NTFS, 19 OS X.
    pub fn host_system(&self) -> u8 {
        (self.version_made_by >> 8) as u8
    }

    /// Whether the entry's sizes or offset came from a Zip64 extra field.
    pub fn is_zip64(&self) -> bool {
        self.extras.zip64
    }
}

/// A parsed ZIP archive. It owns a copy of the input bytes so that entries can
/// be read after parsing.
#[derive(Clone)]
pub struct ZipArchive {
    data: Vec<u8>,
    entries: Vec<ZipEntry>,
    comment: String,
    zip64: bool,
    warnings: Vec<String>,
    /// The disk the end record was found on: the disk this file represents.
    disk_number: u32,
    /// The disk the central directory starts on.
    cd_disk: u32,
    entries_on_disk: u64,
    total_entries: u64,
}

impl fmt::Debug for ZipArchive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZipArchive")
            .field("entries", &self.entries.len())
            .field("comment", &self.comment)
            .field("zip64", &self.zip64)
            .field("disk_number", &self.disk_number)
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl ZipArchive {
    /// Parse the central directory of an archive held in memory.
    pub fn parse(bytes: &[u8]) -> Result<ZipArchive, ZipError> {
        let (eocd_offset, eocd) = find_eocd(bytes)?;

        let mut zip64 = false;
        let mut disk_number = u32::from(eocd.disk_number);
        let mut cd_disk = u32::from(eocd.cd_start_disk);
        let mut entries_on_disk = u64::from(eocd.entries_on_disk);
        let mut total_entries = u64::from(eocd.total_entries);
        let mut cd_offset = u64::from(eocd.cd_offset);
        let mut cd_size = u64::from(eocd.cd_size);

        let saturated = needs_zip64(&eocd);
        if saturated {
            let record = parse_zip64_eocd(bytes, eocd_offset)?;
            zip64 = true;
            disk_number = record.disk;
            cd_disk = record.cd_disk;
            entries_on_disk = record.entries_on_disk;
            total_entries = record.total_entries;
            cd_size = record.cd_size;
            cd_offset = record.cd_offset;
        } else if has_zip64_locator(bytes, eocd_offset) {
            // A locator can also be a coincidence in central directory data;
            // only trust it when the record itself parses.
            if let Ok(record) = parse_zip64_eocd(bytes, eocd_offset) {
                zip64 = true;
                disk_number = record.disk;
                cd_disk = record.cd_disk;
                entries_on_disk = record.entries_on_disk;
                total_entries = record.total_entries;
                cd_size = record.cd_size;
                cd_offset = record.cd_offset;
            }
        }

        if total_entries > MAX_ENTRIES || entries_on_disk > MAX_ENTRIES {
            return Err(ZipError::TooManyEntries(total_entries.max(entries_on_disk)));
        }
        let cd_start = usize::try_from(cd_offset).map_err(|_| ZipError::InvalidCentralDirectory)?;
        let cd_length = usize::try_from(cd_size).map_err(|_| ZipError::InvalidCentralDirectory)?;
        let cd_end = cd_start
            .checked_add(cd_length)
            .ok_or(ZipError::InvalidCentralDirectory)?;
        if cd_end > eocd_offset || cd_start > cd_end {
            return Err(ZipError::InvalidCentralDirectory);
        }

        let mut warnings = Vec::new();
        if disk_number != 0
            || cd_disk != 0
            || (entries_on_disk != 0 && entries_on_disk != total_entries)
        {
            warnings.push(format!(
                "the archive is part of a spanned (multi-disk) set: disk {disk_number}, \
                 central directory on disk {cd_disk}, {entries_on_disk} of {total_entries} \
                 entries on this disk"
            ));
        }
        // A spanned set's central directory only lists the entries of this
        // disk; a single-file archive is expected to list all of them.
        let entries_to_read = if (disk_number != 0 || cd_disk != 0)
            && entries_on_disk > 0
            && entries_on_disk < total_entries
        {
            entries_on_disk
        } else {
            total_entries
        };

        let mut reader = Reader::at(bytes, cd_start).ok_or(ZipError::InvalidCentralDirectory)?;
        let mut entries = Vec::with_capacity((entries_to_read as usize).min(4096));
        for _ in 0..entries_to_read {
            entries.push(parse_central_entry(&mut reader)?);
        }

        Ok(ZipArchive {
            data: bytes.to_vec(),
            entries,
            comment: decode_comment(&eocd.comment),
            zip64,
            warnings,
            disk_number,
            cd_disk,
            entries_on_disk,
            total_entries,
        })
    }

    /// Rebuild an archive from its local file headers, tolerating a missing or
    /// damaged central directory and end record.
    ///
    /// Every local header signature is scanned for, the data end is taken from
    /// the header's size (or from the next header when a data descriptor or a
    /// zero size makes the header's size unusable), and the entries found are
    /// deduplicated against the central directory when a valid end record
    /// still exists. The scan is bounded by [`MAX_RECOVERED_ENTRIES`] and
    /// [`MAX_RECOVERED_ENTRY_SIZE`]; problems are reported by
    /// [`ZipArchive::warnings`].
    pub fn recover(bytes: &[u8]) -> ZipArchive {
        let parsed = ZipArchive::parse(bytes).ok();
        let mut entries = parsed
            .as_ref()
            .map(|archive| archive.entries.clone())
            .unwrap_or_default();
        let mut warnings = Vec::new();
        if parsed.is_none() {
            warnings.push(
                "the central directory is missing or damaged; entries were recovered from local file headers"
                    .to_string(),
            );
        }
        let mut known: HashSet<(u64, Vec<u8>)> = entries
            .iter()
            .map(|entry| (entry.local_header_offset, entry.raw_name.clone()))
            .collect();

        // With a valid end record, stop at the central directory so that a
        // local header signature inside a name or extra field is not mistaken
        // for another entry.
        let limit = match &parsed {
            Some(_) => central_directory_offset(bytes).unwrap_or(bytes.len()),
            None => bytes.len(),
        };
        let mut recovered_count = 0usize;
        let mut position = 0usize;
        let disk_number = parsed.as_ref().map_or(0, |archive| archive.disk_number);
        while position + 4 <= limit {
            if read_u32(bytes, position) != Some(LOCAL_SIGNATURE) {
                position += 1;
                continue;
            }
            let Some(mut local) = parse_local_entry(bytes, position, limit) else {
                position += 1;
                continue;
            };
            if known.insert((
                local.entry.local_header_offset,
                local.entry.raw_name.clone(),
            )) {
                if recovered_count == MAX_RECOVERED_ENTRIES {
                    warnings.push(format!(
                        "recovery stopped after {MAX_RECOVERED_ENTRIES} entries"
                    ));
                    break;
                }
                recovered_count += 1;
                warnings.extend(local.warnings);
                // A recovered entry's data is in this file, on the disk the
                // end record (if any) describes.
                local.entry.disk_number = disk_number;
                entries.push(local.entry);
            }
            position = local.data_end.max(position + 4);
        }

        ZipArchive {
            data: bytes.to_vec(),
            entries,
            comment: parsed
                .as_ref()
                .map(|archive| archive.comment.clone())
                .unwrap_or_default(),
            zip64: parsed.as_ref().is_some_and(|archive| archive.zip64),
            warnings,
            disk_number,
            cd_disk: parsed.as_ref().map_or(0, |archive| archive.cd_disk),
            entries_on_disk: parsed.as_ref().map_or(0, |archive| archive.entries_on_disk),
            total_entries: parsed.as_ref().map_or(0, |archive| archive.total_entries),
        }
    }

    pub fn entries(&self) -> &[ZipEntry] {
        &self.entries
    }

    /// Problems found while parsing or recovering an archive: entries whose
    /// size had to be guessed or whose data is truncated, limits that stopped
    /// the scan, and notes about a spanned (multi-disk) archive. Empty for a
    /// single-disk archive read from a valid central directory.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Whether an entry came from recovery rather than the central directory.
    pub fn is_recovered(&self, entry: &ZipEntry) -> bool {
        entry.recovered
    }

    /// The archive comment, decoded as UTF-8 when valid and as CP437
    /// otherwise.
    pub fn comment(&self) -> &str {
        &self.comment
    }

    pub fn entry_by_name(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Whether a Zip64 end-of-central-directory record was used.
    pub fn is_zip64(&self) -> bool {
        self.zip64
    }

    /// The disk number recorded in the end record: the disk this file
    /// represents. Zero for a single-file archive.
    pub fn disk_number(&self) -> u32 {
        self.disk_number
    }

    /// Whether the end record describes a spanned (multi-disk) archive.
    pub fn is_multidisk(&self) -> bool {
        self.disk_number != 0
            || self.cd_disk != 0
            || (self.entries_on_disk != 0 && self.entries_on_disk != self.total_entries)
    }

    /// The bytes of an entry, decompressed.
    ///
    /// Stored, deflate, Deflate64, bzip2, LZMA, XZ, Zstandard, LZ4 frame and
    /// PPMd entries are decoded (the former through [`crate::compress`]). Encrypted entries and methods without a
    /// decoder are reported as errors rather than guessed at. The output is
    /// capped at [`MAX_ENTRY_SIZE`]; [`ZipArchive::read_with_limit`] takes a
    /// tighter cap and [`ZipArchive::read_with`] a caller-chosen format.
    pub fn read(&self, entry: &ZipEntry) -> Result<Vec<u8>, ZipError> {
        self.read_with_limit(entry, MAX_ENTRY_SIZE)
    }

    /// Like [`ZipArchive::read`], with a caller-chosen output cap.
    pub fn read_with_limit(&self, entry: &ZipEntry, limit: usize) -> Result<Vec<u8>, ZipError> {
        let entry = self.find_entry(entry)?;
        self.check_entry(entry)?;
        let extraction = self.locate_data(entry, limit)?;
        let output = decode_entry(
            entry.method,
            extraction.data,
            extraction.uncompressed_size,
            limit,
        )?;
        self.verify(entry, &extraction, &output)?;
        Ok(output)
    }

    /// The bytes of an entry decoded as `compression`, for entries whose
    /// method has no assigned decoder (an LZ4 frame or legacy stream, for
    /// example). The local header must still agree with the central
    /// directory, and the decoded size and CRC-32 are verified as for
    /// [`ZipArchive::read`]. Encrypted entries are refused.
    pub fn read_with(
        &self,
        entry: &ZipEntry,
        compression: Compression,
    ) -> Result<Vec<u8>, ZipError> {
        let entry = self.find_entry(entry)?;
        self.check_entry(entry)?;
        let extraction = self.locate_data(entry, MAX_ENTRY_SIZE)?;
        let output = decompress(compression, extraction.data, MAX_ENTRY_SIZE, entry.method)?;
        self.verify(entry, &extraction, &output)?;
        Ok(output)
    }

    /// The bytes of an entry whose data is a raw LZ4 block, decoded to the
    /// entry's recorded uncompressed size. This is the LZ4 form a ZIP writer
    /// stores without a frame header; use [`ZipArchive::read_with`] with
    /// [`Compression::Lz4Frame`] or [`Compression::Lz4Legacy`] for framed data.
    pub fn read_lz4_block(&self, entry: &ZipEntry) -> Result<Vec<u8>, ZipError> {
        let entry = self.find_entry(entry)?;
        self.check_entry(entry)?;
        let extraction = self.locate_data(entry, MAX_ENTRY_SIZE)?;
        let size =
            usize::try_from(extraction.uncompressed_size).map_err(|_| ZipError::LimitExceeded)?;
        let output = compress::decompress_lz4_block(extraction.data, size)
            .map_err(|_| ZipError::InvalidCompressedData(entry.method))?;
        self.verify(entry, &extraction, &output)?;
        Ok(output)
    }

    /// The bytes of an encrypted entry, decrypted with `password`.
    ///
    /// Traditional PKZIP encryption and WinZip AES (AE-1 and AE-2) are
    /// supported. AES data is authenticated before it is decrypted or
    /// decompressed, and a password that fails the entry's key check is
    /// reported as [`ZipError::WrongPassword`]. An unencrypted entry is read
    /// as [`ZipArchive::read`] does; strong encryption is refused.
    pub fn read_with_password(
        &self,
        entry: &ZipEntry,
        password: &[u8],
    ) -> Result<Vec<u8>, ZipError> {
        let entry = self.find_entry(entry)?;
        if entry.disk_number != self.disk_number {
            return Err(ZipError::EntryOnOtherDisk(entry.disk_number));
        }
        match entry.encryption() {
            None => self.read(entry),
            Some(ZipEncryption::Strong) => Err(ZipError::StrongEncryption),
            Some(ZipEncryption::Traditional) => self.read_zipcrypto(entry, password),
            Some(ZipEncryption::Aes {
                vendor_version,
                strength,
                compression_method,
            }) => self.read_aes(
                entry,
                password,
                vendor_version,
                strength,
                compression_method,
            ),
        }
    }

    /// Decrypt a traditional PKZIP entry and decode it.
    fn read_zipcrypto(&self, entry: &ZipEntry, password: &[u8]) -> Result<Vec<u8>, ZipError> {
        let extraction = self.locate_raw_data(entry, MAX_ENTRY_SIZE)?;
        if extraction.local_flags & 0x0001 == 0 {
            return Err(ZipError::LocalHeaderMismatch);
        }
        if extraction.data.len() < ZIPCRYPTO_HEADER_LENGTH {
            return Err(ZipError::Truncated("encryption header"));
        }
        let (header, encrypted) = extraction.data.split_at(ZIPCRYPTO_HEADER_LENGTH);

        let mut cipher = ZipCrypto::new(password);
        let mut check = 0u8;
        for &byte in header {
            check = cipher.decrypt(byte);
        }
        // A data descriptor or masked header hides the CRC, so the one-byte
        // check is the high byte of the modification time instead.
        let expected = if entry.has_data_descriptor() || entry.has_masked_header() {
            (extraction.dos_time >> 8) as u8
        } else {
            (extraction.crc32 >> 24) as u8
        };
        if check != expected {
            return Err(ZipError::WrongPassword);
        }

        let mut decrypted = Vec::with_capacity(encrypted.len());
        for &byte in encrypted {
            decrypted.push(cipher.decrypt(byte));
        }
        let output = decode_entry(
            entry.method,
            &decrypted,
            extraction.uncompressed_size,
            MAX_ENTRY_SIZE,
        )?;
        verify_decrypted(&extraction, &output, true)?;
        Ok(output)
    }

    /// Decrypt a WinZip AES entry and decode its real compression method.
    fn read_aes(
        &self,
        entry: &ZipEntry,
        password: &[u8],
        vendor_version: u16,
        strength: u8,
        compression_method: u16,
    ) -> Result<Vec<u8>, ZipError> {
        if entry.extras.aes.is_none() {
            return Err(ZipError::InvalidExtra("AES extra field"));
        }
        let (key_length, salt_length) = match strength {
            1 => (16usize, 8usize),
            2 => (24, 12),
            3 => (32, 16),
            _ => return Err(ZipError::InvalidExtra("AES key strength")),
        };

        let extraction = self.locate_raw_data(entry, MAX_ENTRY_SIZE)?;
        if extraction.local_flags & 0x0001 == 0 {
            return Err(ZipError::LocalHeaderMismatch);
        }
        let data = extraction.data;
        if data.len() < salt_length + 2 + AES_AUTH_LENGTH {
            return Err(ZipError::Truncated("AES encryption header"));
        }
        let salt = &data[..salt_length];
        let verifier = &data[salt_length..salt_length + 2];
        let ciphertext = &data[salt_length + 2..data.len() - AES_AUTH_LENGTH];
        let authentication = &data[data.len() - AES_AUTH_LENGTH..];

        let mut derived = vec![0u8; key_length * 2 + 2];
        pbkdf2(
            HashAlgorithm::Sha1,
            password,
            salt,
            AES_KEY_ROUNDS,
            &mut derived,
        )
        .map_err(|_| ZipError::InvalidExtra("AES key derivation"))?;
        let (keys, check) = derived.split_at(key_length * 2);
        if !constant_time_eq(check, verifier) {
            derived.fill(0);
            return Err(ZipError::WrongPassword);
        }
        let mac = hmac(HashAlgorithm::Sha1, &keys[key_length..], ciphertext);
        let authenticated = mac.len() >= AES_AUTH_LENGTH
            && constant_time_eq(&mac[..AES_AUTH_LENGTH], authentication);
        let cipher = Aes::new(&keys[..key_length]);
        derived.fill(0);
        if !authenticated {
            return Err(ZipError::AuthenticationFailed);
        }
        let cipher = cipher.map_err(|_| ZipError::InvalidExtra("AES key"))?;

        let mut plaintext = ciphertext.to_vec();
        aes_ctr_apply(&cipher, &mut plaintext);

        let method = CompressionMethod::from_u16(compression_method);
        let output = decode_entry(
            method,
            &plaintext,
            extraction.uncompressed_size,
            MAX_ENTRY_SIZE,
        )?;
        // AE-2 records no CRC; its authentication code already covers the data.
        verify_decrypted(&extraction, &output, vendor_version != 2)?;
        Ok(output)
    }

    /// The bytes of an entry, including entries rebuilt by
    /// [`ZipArchive::recover`].
    ///
    /// Stored, deflate, Deflate64, bzip2, LZMA, XZ, Zstandard, LZ4 frame and
    /// PPMd data is decoded. The
    /// CRC-32 is verified when the entry records one and all of its data is
    /// present; an entry recovered with a guessed size, or one cut short by a
    /// truncated input, has a warning in [`ZipArchive::warnings`] and its data
    /// is returned without that check. Encrypted entries are refused.
    pub fn read_recovered(&self, entry: &ZipEntry) -> Result<Vec<u8>, ZipError> {
        self.read_recovered_with_limit(entry, MAX_RECOVERED_ENTRY_SIZE)
    }

    /// Like [`ZipArchive::read_recovered`], with a caller-chosen output cap.
    pub fn read_recovered_with_limit(
        &self,
        entry: &ZipEntry,
        limit: usize,
    ) -> Result<Vec<u8>, ZipError> {
        let entry = self
            .entries
            .iter()
            .find(|candidate| {
                candidate.local_header_offset == entry.local_header_offset
                    && candidate.raw_name == entry.raw_name
            })
            .ok_or(ZipError::UnknownEntry)?;
        self.check_entry(entry)?;

        let local = parse_local_header(&self.data, entry.local_header_offset)?;
        if local.method != entry.method.value() || local.name != entry.raw_name.as_slice() {
            return Err(ZipError::LocalHeaderMismatch);
        }
        if local.flags & 0x0001 != 0 {
            return Err(ZipError::Encrypted);
        }
        if local.flags & 0x0040 != 0 {
            return Err(ZipError::StrongEncryption);
        }

        let declared =
            usize::try_from(entry.compressed_size).map_err(|_| ZipError::EntryOutOfBounds)?;
        if declared > limit {
            return Err(ZipError::LimitExceeded);
        }
        let available = self.data.len().saturating_sub(local.data_start);
        let length = declared.min(available);
        let data_end = local
            .data_start
            .checked_add(length)
            .ok_or(ZipError::EntryOutOfBounds)?;
        let data = self
            .data
            .get(local.data_start..data_end)
            .ok_or(ZipError::EntryOutOfBounds)?;

        let output = decode_entry(entry.method, data, entry.uncompressed_size, limit)?;

        // A recorded CRC is only checked against complete data; a truncated
        // entry or one whose size came from scanning is reported through the
        // archive's warnings instead.
        if length == declared && entry.crc32 != 0 && crc32fast::hash(&output) != entry.crc32 {
            return Err(ZipError::CrcMismatch);
        }

        Ok(output)
    }

    fn find_entry(&self, entry: &ZipEntry) -> Result<&ZipEntry, ZipError> {
        self.entries
            .iter()
            .find(|candidate| {
                candidate.local_header_offset == entry.local_header_offset
                    && candidate.raw_name == entry.raw_name
                    && candidate.compressed_size == entry.compressed_size
            })
            .ok_or(ZipError::UnknownEntry)
    }

    /// Refuse entries this file cannot hold: ones on another disk of a
    /// spanned set and ones whose data is encrypted.
    fn check_entry(&self, entry: &ZipEntry) -> Result<(), ZipError> {
        if entry.disk_number != self.disk_number {
            return Err(ZipError::EntryOnOtherDisk(entry.disk_number));
        }
        match encryption_error(entry) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// The entry's data, its trusted CRC and size, and the descriptor that
    /// supplied them when the headers carried none, refusing encrypted
    /// entries.
    fn locate_data(&self, entry: &ZipEntry, limit: usize) -> Result<Extraction<'_>, ZipError> {
        self.check_entry(entry)?;
        let extraction = self.locate_raw_data(entry, limit)?;
        if extraction.local_flags & 0x0001 != 0 {
            return Err(ZipError::Encrypted);
        }
        if extraction.local_flags & 0x0040 != 0 {
            return Err(ZipError::StrongEncryption);
        }
        Ok(extraction)
    }

    /// Locate an entry's data without judging its encryption, for
    /// [`ZipArchive::read_with_password`].
    fn locate_raw_data(&self, entry: &ZipEntry, limit: usize) -> Result<Extraction<'_>, ZipError> {
        let local = parse_local_header(&self.data, entry.local_header_offset)?;
        if local.method != entry.method.value() || local.name != entry.raw_name.as_slice() {
            return Err(ZipError::LocalHeaderMismatch);
        }

        let (data_end, descriptor) = entry_extent(&self.data, local.data_start, entry)?;
        let data = self
            .data
            .get(local.data_start..data_end)
            .ok_or(ZipError::EntryOutOfBounds)?;
        let crc32 = descriptor.map_or(entry.crc32, |descriptor| descriptor.crc32);
        let uncompressed_size = descriptor.map_or(entry.uncompressed_size, |descriptor| {
            descriptor.uncompressed_size
        });
        if uncompressed_size > limit as u64 {
            return Err(ZipError::LimitExceeded);
        }
        if !entry.has_data_descriptor() {
            check_local_sizes(&local, entry)?;
        }

        Ok(Extraction {
            data,
            data_end,
            crc32,
            uncompressed_size,
            descriptor,
            local_flags: local.flags,
            dos_time: local.dos_time,
        })
    }

    /// Check a decoded entry against its recorded size, CRC-32 and data
    /// descriptor.
    fn verify(
        &self,
        entry: &ZipEntry,
        extraction: &Extraction<'_>,
        output: &[u8],
    ) -> Result<(), ZipError> {
        if output.len() as u64 != extraction.uncompressed_size {
            return Err(ZipError::SizeMismatch);
        }
        if crc32fast::hash(output) != extraction.crc32 {
            return Err(ZipError::CrcMismatch);
        }
        if entry.has_data_descriptor() && extraction.descriptor.is_none() {
            check_data_descriptor(&self.data, extraction.data_end, entry)?;
        }
        Ok(())
    }
}

/// One entry's data located inside the archive.
struct Extraction<'a> {
    data: &'a [u8],
    data_end: usize,
    crc32: u32,
    uncompressed_size: u64,
    descriptor: Option<Descriptor>,
    local_flags: u16,
    dos_time: u16,
}

/// Where an entry's data ends, plus the data descriptor that supplied its
/// sizes when the headers carry none. The compressed data is capped at
/// [`MAX_ENTRY_SIZE`]; the decoded output is capped by the caller.
fn entry_extent(
    bytes: &[u8],
    data_start: usize,
    entry: &ZipEntry,
) -> Result<(usize, Option<Descriptor>), ZipError> {
    // A streamed entry whose central directory was written without seeking
    // back has no size anywhere but its descriptor.
    if entry.compressed_size == 0
        && entry.has_data_descriptor()
        && let Some((end, descriptor)) = descriptor_extent(bytes, data_start)
    {
        if end.saturating_sub(data_start) > MAX_ENTRY_SIZE {
            return Err(ZipError::LimitExceeded);
        }
        return Ok((end, Some(descriptor)));
    }
    if entry.compressed_size > MAX_ENTRY_SIZE as u64 {
        return Err(ZipError::LimitExceeded);
    }
    let length = usize::try_from(entry.compressed_size).map_err(|_| ZipError::EntryOutOfBounds)?;
    let end = data_start
        .checked_add(length)
        .ok_or(ZipError::EntryOutOfBounds)?;
    if end > bytes.len() {
        return Err(ZipError::EntryOutOfBounds);
    }
    Ok((end, None))
}

/// A data descriptor found between `data_start` and the next header.
fn descriptor_extent(bytes: &[u8], data_start: usize) -> Option<(usize, Descriptor)> {
    let next = find_next_header(bytes, data_start, bytes.len())?;
    let descriptor = data_descriptor_before(bytes, data_start, next)?;
    Some((descriptor.start, descriptor))
}

/// The error that stops an encrypted entry from being read, if any.
fn encryption_error(entry: &ZipEntry) -> Option<ZipError> {
    if entry.is_strong_encrypted() {
        return Some(ZipError::StrongEncryption);
    }
    if let Some(aes) = &entry.extras.aes {
        return Some(ZipError::AesEncrypted {
            vendor_version: aes.vendor_version,
            strength: aes.strength,
        });
    }
    if entry.method == CompressionMethod::Aes {
        return Some(ZipError::AesEncrypted {
            vendor_version: 0,
            strength: 0,
        });
    }
    entry.is_encrypted().then_some(ZipError::Encrypted)
}

/// Check a decrypted entry's size and CRC. An entry whose size or CRC was
/// never recorded (a streamed entry) is checked only where a value exists.
fn verify_decrypted(
    extraction: &Extraction<'_>,
    output: &[u8],
    check_crc: bool,
) -> Result<(), ZipError> {
    if (extraction.uncompressed_size != 0 || output.is_empty())
        && output.len() as u64 != extraction.uncompressed_size
    {
        return Err(ZipError::SizeMismatch);
    }
    if check_crc && extraction.crc32 != 0 && crc32fast::hash(output) != extraction.crc32 {
        return Err(ZipError::CrcMismatch);
    }
    Ok(())
}

/// Compare two byte strings without an early exit on the first difference.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// AES-CTR as WinZip AES defines it: a 16-byte little-endian block counter
/// that starts at 1 and increments per block.
fn aes_ctr_apply(cipher: &Aes, data: &mut [u8]) {
    let mut counter = 1u128;
    for block in data.chunks_mut(16) {
        let mut keystream = counter.to_le_bytes();
        cipher.encrypt_block(&mut keystream);
        for (byte, key) in block.iter_mut().zip(keystream) {
            *byte ^= key;
        }
        counter = counter.wrapping_add(1);
    }
}

/// The traditional PKZIP stream cipher, keyed by a password.
struct ZipCrypto {
    key0: u32,
    key1: u32,
    key2: u32,
}

impl ZipCrypto {
    fn new(password: &[u8]) -> Self {
        let mut cipher = ZipCrypto {
            key0: 0x1234_5678,
            key1: 0x2345_6789,
            key2: 0x3456_7890,
        };
        for &byte in password {
            cipher.update(byte);
        }
        cipher
    }

    fn update(&mut self, byte: u8) {
        self.key0 = crc32_update(self.key0, byte);
        self.key1 = self
            .key1
            .wrapping_add(self.key0 & 0xFF)
            .wrapping_mul(134_775_813)
            .wrapping_add(1);
        self.key2 = crc32_update(self.key2, (self.key1 >> 24) as u8);
    }

    fn keystream(&self) -> u8 {
        let temp = self.key2 | 2;
        ((temp.wrapping_mul(temp ^ 1)) >> 8) as u8
    }

    fn decrypt(&mut self, byte: u8) -> u8 {
        let plain = byte ^ self.keystream();
        self.update(plain);
        plain
    }
}

impl Drop for ZipCrypto {
    fn drop(&mut self) {
        self.key0 = 0;
        self.key1 = 0;
        self.key2 = 0;
    }
}

/// One byte of the raw CRC-32 update PKZIP's key schedule uses: no pre- or
/// post-inversion, just the polynomial step over the low byte.
fn crc32_update(crc: u32, byte: u8) -> u32 {
    (crc >> 8) ^ CRC32_TABLE[((crc ^ u32::from(byte)) & 0xFF) as usize]
}

const CRC32_TABLE: [u32; 256] = crc32_table();

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                (value >> 1) ^ 0xEDB8_8320
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

/// Decode an entry's data by its method, capped at `limit` bytes.
fn decode_entry(
    method: CompressionMethod,
    data: &[u8],
    uncompressed_size: u64,
    limit: usize,
) -> Result<Vec<u8>, ZipError> {
    match method {
        CompressionMethod::Stored => {
            if data.len() > limit {
                return Err(ZipError::LimitExceeded);
            }
            Ok(data.to_vec())
        }
        CompressionMethod::Deflate => decompress(Compression::Deflate, data, limit, method),
        CompressionMethod::Deflate64 => decompress(Compression::Deflate64, data, limit, method),
        CompressionMethod::Bzip2 => decompress(Compression::Bzip2, data, limit, method),
        CompressionMethod::Zstd => decompress(Compression::Zstd, data, limit, method),
        CompressionMethod::Lz4 => decode_zip_lz4(data, uncompressed_size, limit, method),
        CompressionMethod::Xz => decompress(Compression::Xz, data, limit, method),
        CompressionMethod::Lzma => decode_lzma(data, uncompressed_size, limit),
        CompressionMethod::Ppmd => decode_ppmd(data, uncompressed_size, limit),
        CompressionMethod::Aes => Err(ZipError::AesEncrypted {
            vendor_version: 0,
            strength: 0,
        }),
        CompressionMethod::Unknown(_) => Err(ZipError::UnsupportedMethod(method)),
    }
}

fn decompress(
    compression: Compression,
    data: &[u8],
    limit: usize,
    method: CompressionMethod,
) -> Result<Vec<u8>, ZipError> {
    compress::decompress_as(compression, data, limit).map_err(|error| match error {
        CompressError::Limit => ZipError::LimitExceeded,
        _ if matches!(
            method,
            CompressionMethod::Deflate | CompressionMethod::Deflate64
        ) =>
        {
            ZipError::InvalidDeflate
        }
        _ => ZipError::InvalidCompressedData(method),
    })
}

/// Decode a method-20 entry: an LZ4 frame, which may carry or omit the
/// frame's content-size and content-checksum fields. A legacy Zstandard
/// payload written under the deprecated method 20 (APPNOTE 6.3.7, moved to
/// method 93 in 6.3.8) is recognised by its magic and decoded as Zstandard.
fn decode_zip_lz4(
    data: &[u8],
    uncompressed_size: u64,
    limit: usize,
    method: CompressionMethod,
) -> Result<Vec<u8>, ZipError> {
    let compression = if compress::detect(data) == Some(Compression::Zstd) {
        Compression::Zstd
    } else {
        Compression::Lz4Frame
    };
    match decompress(compression, data, limit, method) {
        Ok(output) => Ok(output),
        Err(frame_error) => {
            // Some writers store a raw LZ4 block without a frame
            // header under method 20. The decoded bytes are still
            // size- and CRC-verified by the caller, so trying the
            // block form after a frame failure cannot produce a
            // silently wrong extraction.
            let size = usize::try_from(uncompressed_size)
                .map_err(|_| ZipError::InvalidCompressedData(method))?;
            if size > limit {
                return Err(ZipError::LimitExceeded);
            }
            compress::decompress_lz4_block(data, size).map_err(|_| frame_error)
        }
    }
}

/// A ZIP LZMA entry: a four-byte version and properties length, the five
/// LZMA properties, then range-coded data. Rebuild the LZMA-alone header that
/// [`crate::compress`] decodes.
fn decode_lzma(data: &[u8], uncompressed_size: u64, limit: usize) -> Result<Vec<u8>, ZipError> {
    let mut reader = Reader::new(data);
    let _version = reader.u16().ok_or(ZipError::InvalidLzmaHeader)?;
    let properties_length = reader.u16().ok_or(ZipError::InvalidLzmaHeader)?;
    if properties_length != 5 {
        return Err(ZipError::InvalidLzmaHeader);
    }
    let properties = reader.take(5).ok_or(ZipError::InvalidLzmaHeader)?;
    let body = reader
        .take(reader.remaining())
        .ok_or(ZipError::InvalidLzmaHeader)?;
    // An all-ones size tells the decoder to expect the end marker.
    let size = if uncompressed_size == 0 {
        u64::MAX
    } else {
        uncompressed_size
    };
    let mut stream = Vec::with_capacity(body.len().saturating_add(13));
    stream.extend_from_slice(properties);
    stream.extend_from_slice(&size.to_le_bytes());
    stream.extend_from_slice(body);
    decompress(Compression::Lzma, &stream, limit, CompressionMethod::Lzma)
}

// ---------------------------------------------------------------------------
// ZIP PPMd (method 98, PPMd variant I)
// ---------------------------------------------------------------------------
//
// Framing (APPNOTE 5.10): the compressed data starts with a two-byte
// little-endian properties word
//   wPPMd = (order - 1) + ((mem_mb - 1) << 4) + (restore_method << 12)
// so bits 0..4 hold order-1 (order 2..=16), bits 4..12 hold mem_mb-1
// (1..=256 MiB of model arena) and bits 12.. hold the model-restart method
// (0 = restart from scratch, 1 = cut off, 2 = freeze). The carryless range
// stream follows: four initial code bytes, then symbols coded against the
// PPMdI model. Symbols are raw bytes; an escape all the way to the root
// context (whose suffix is null) is the end-of-stream marker in place of a
// 257th alphabet symbol, after which the range coder must be finished
// (code == 0) with every input byte consumed. Restore method 2 (freeze) is
// not implemented by the usual decoders and is refused as unsupported;
// methods above 2 and order 1 are invalid headers.
//
// The model below is a self-contained port of the PPMdI (Ppmd8) model:
// contexts and states live in one 12-byte-unit arena exactly as the format's
// sub-allocator lays them out, so allocation failure, glue and restart or
// cut-off fall where the encoder's did. Every arena access is checked.

const ZIP_PPMD8_MAX_FREQ: u32 = 124;
const ZIP_PPMD8_UNIT_SIZE: u32 = 12;
const ZIP_PPMD8_STATE_SIZE: u32 = 6;
const ZIP_PPMD8_INT_BITS: u32 = 7;
const ZIP_PPMD8_PERIOD_BITS: u32 = 7;
const ZIP_PPMD8_BIN_SCALE: u32 = 1 << (ZIP_PPMD8_INT_BITS + ZIP_PPMD8_PERIOD_BITS);
const ZIP_PPMD8_NUM_INDEXES: usize = 38;
const ZIP_PPMD8_RC_TOP: u32 = 1 << 24;
const ZIP_PPMD8_RC_BOT: u32 = 1 << 15;
const ZIP_PPMD8_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const ZIP_PPMD8_INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const ZIP_PPMD8_FLAG_RESCALED: u8 = 1 << 2;
const ZIP_PPMD8_FLAG_PREV_HIGH: u8 = 1 << 4;
const ZIP_PPMD8_EMPTY_NODE: u32 = 0xFFFF_FFFF;

fn zip_ppmd_corrupt() -> ZipError {
    ZipError::InvalidCompressedData(CompressionMethod::Ppmd)
}

fn zip_ppmd_add(off: u32, delta: u32) -> Result<u32, ZipError> {
    off.checked_add(delta).ok_or_else(zip_ppmd_corrupt)
}

fn zip_ppmd_hi3(sym: u8) -> u8 {
    (((u32::from(sym) + 0xC0) >> (8 - 3)) & (1 << 3)) as u8
}

fn zip_ppmd_hi4(sym: u8) -> u8 {
    (((u32::from(sym) + 0xC0) >> (8 - 4)) & (1 << 4)) as u8
}

/// Decode a ZIP PPMd entry. `uncompressed_size` is the size the headers
/// claim (zero when a streamed entry recorded none); the end marker, not
/// that claim, terminates the stream, and `limit` caps the output.
fn decode_ppmd(data: &[u8], uncompressed_size: u64, limit: usize) -> Result<Vec<u8>, ZipError> {
    if data.len() < 2 {
        return Err(ZipError::InvalidPpmdHeader);
    }
    let properties = u16::from_le_bytes([data[0], data[1]]);
    let order = u32::from(properties & 0xF) + 1;
    let mem_mb = u32::from((properties >> 4) & 0xFF) + 1;
    let restore_method = u32::from(properties >> 12);
    if order < 2 || restore_method > 2 {
        return Err(ZipError::InvalidPpmdHeader);
    }
    if restore_method == 2 {
        return Err(ZipError::UnsupportedMethod(CompressionMethod::Ppmd));
    }
    let mem_size = mem_mb
        .checked_mul(1024 * 1024)
        .ok_or(ZipError::InvalidPpmdHeader)?;
    let mut model = ZipPpmd8Model::new(order, mem_size, restore_method)?;
    let mut reader = ZipPpmd8Reader { data, pos: 2 };
    model.rc_init(&mut reader)?;
    let mut output: Vec<u8> = Vec::new();
    loop {
        match model.decode_symbol(&mut reader)? {
            None => break,
            Some(byte) => {
                if output.len() >= limit {
                    return Err(ZipError::LimitExceeded);
                }
                if uncompressed_size != 0 && output.len() as u64 >= uncompressed_size {
                    return Err(zip_ppmd_corrupt());
                }
                output.push(byte);
            }
        }
    }
    if reader.pos != data.len() || model.rc_code != 0 {
        return Err(zip_ppmd_corrupt());
    }
    Ok(output)
}

/// A cursor over a PPMd entry's bytes for the range coder; running out of
/// input is a corrupt stream, never a guessed byte.
struct ZipPpmd8Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl ZipPpmd8Reader<'_> {
    fn read_byte(&mut self) -> Result<u8, ZipError> {
        let byte = self
            .data
            .get(self.pos)
            .copied()
            .ok_or_else(zip_ppmd_corrupt)?;
        self.pos += 1;
        Ok(byte)
    }
}

/// A SEE (secondary escape estimator) context.
#[derive(Clone, Copy)]
struct ZipPpmdSee {
    summ: u16,
    shift: u8,
    count: u8,
}

impl ZipPpmdSee {
    fn update(&mut self) {
        if self.shift < ZIP_PPMD8_PERIOD_BITS as u8 {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summ = self.summ.wrapping_shl(1);
                self.count = (3u16 << self.shift) as u8;
                self.shift += 1;
            }
        }
    }
}

/// Which SEE table a context uses.
#[derive(Clone, Copy)]
enum ZipPpmdSeeRef {
    Dummy,
    Table(usize, usize),
}

/// The PPMdI model. Arena offsets are byte offsets into `mem`; a context is
/// a 12-byte unit (num_stats, flags, summ_freq or one-state symbol/freq,
/// stats ref, suffix ref), with num_stats one less than the number of
/// states (0 marks a one-state context). A state is 6 bytes (symbol, freq,
/// successor ref). A successor is 0 for none, an offset into the raw-text
/// area, or a context offset at or above `units_start`.
struct ZipPpmd8Model {
    mem: Vec<u8>,
    size: u32,
    text: u32,
    units_start: u32,
    lo_unit: u32,
    hi_unit: u32,
    glue_count: u32,
    free_list: [u32; ZIP_PPMD8_NUM_INDEXES],
    stamps: [u32; ZIP_PPMD8_NUM_INDEXES],
    units2_indx: [u8; 128],
    indx2_units: [u8; ZIP_PPMD8_NUM_INDEXES],
    ns2bs_indx: [u8; 256],
    ns2_indx: [u8; 260],
    min_ctx: u32,
    max_ctx: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    run_length: i32,
    init_rl: i32,
    max_order: u32,
    restore_method: u32,
    bin_summ: [[u16; 64]; 25],
    see: [[ZipPpmdSee; 32]; 24],
    dummy_see: ZipPpmdSee,
    rc_low: u32,
    rc_code: u32,
    rc_range: u32,
}

impl ZipPpmd8Model {
    fn new(max_order: u32, mem_size: u32, restore_method: u32) -> Result<ZipPpmd8Model, ZipError> {
        let mut units2_indx = [0u8; 128];
        let mut indx2_units = [0u8; ZIP_PPMD8_NUM_INDEXES];
        let mut k = 0usize;
        for (i, units) in indx2_units.iter_mut().enumerate() {
            let step = if i >= 12 { 4 } else { (i >> 2) + 1 };
            for _ in 0..step {
                units2_indx[k] = i as u8;
                k += 1;
            }
            *units = k as u8;
        }
        let mut ns2bs_indx = [0u8; 256];
        ns2bs_indx[1] = 2;
        for value in &mut ns2bs_indx[2..11] {
            *value = 4;
        }
        for value in &mut ns2bs_indx[11..] {
            *value = 6;
        }
        let mut ns2_indx = [0u8; 260];
        for (i, value) in ns2_indx.iter_mut().enumerate().take(5) {
            *value = i as u8;
        }
        let mut m: u32 = 5;
        let mut count: i32 = 1;
        for value in ns2_indx.iter_mut().skip(5) {
            *value = m as u8;
            count -= 1;
            if count == 0 {
                m += 1;
                count = m as i32 - 4;
            }
        }
        let mut model = ZipPpmd8Model {
            mem: vec![0; mem_size as usize],
            size: mem_size,
            text: 0,
            units_start: 0,
            lo_unit: 0,
            hi_unit: 0,
            glue_count: 0,
            free_list: [0; ZIP_PPMD8_NUM_INDEXES],
            stamps: [0; ZIP_PPMD8_NUM_INDEXES],
            units2_indx,
            indx2_units,
            ns2bs_indx,
            ns2_indx,
            min_ctx: 0,
            max_ctx: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            run_length: 0,
            init_rl: 0,
            max_order,
            restore_method,
            bin_summ: [[0; 64]; 25],
            see: [[ZipPpmdSee {
                summ: 0,
                shift: 0,
                count: 0,
            }; 32]; 24],
            dummy_see: ZipPpmdSee {
                summ: 0,
                shift: ZIP_PPMD8_PERIOD_BITS as u8,
                count: 64,
            },
            rc_low: 0,
            rc_code: 0,
            rc_range: u32::MAX,
        };
        model.restart_model()?;
        Ok(model)
    }

    fn i2u(&self, index: usize) -> Result<u32, ZipError> {
        self.indx2_units
            .get(index)
            .map(|units| u32::from(*units))
            .ok_or_else(zip_ppmd_corrupt)
    }

    fn u2i(&self, units: u32) -> Result<usize, ZipError> {
        if units == 0 || units > 128 {
            return Err(zip_ppmd_corrupt());
        }
        Ok(usize::from(self.units2_indx[(units - 1) as usize]))
    }

    fn get_u8(&self, off: u32) -> Result<u8, ZipError> {
        self.mem
            .get(off as usize)
            .copied()
            .ok_or_else(zip_ppmd_corrupt)
    }

    fn set_u8(&mut self, off: u32, value: u8) -> Result<(), ZipError> {
        *self
            .mem
            .get_mut(off as usize)
            .ok_or_else(zip_ppmd_corrupt)? = value;
        Ok(())
    }

    fn get_u16(&self, off: u32) -> Result<u16, ZipError> {
        let start = off as usize;
        let end = start.checked_add(2).ok_or_else(zip_ppmd_corrupt)?;
        let bytes = self.mem.get(start..end).ok_or_else(zip_ppmd_corrupt)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn set_u16(&mut self, off: u32, value: u16) -> Result<(), ZipError> {
        let start = off as usize;
        let end = start.checked_add(2).ok_or_else(zip_ppmd_corrupt)?;
        let bytes = value.to_le_bytes();
        self.mem
            .get_mut(start..end)
            .ok_or_else(zip_ppmd_corrupt)?
            .copy_from_slice(&bytes);
        Ok(())
    }

    fn get_u32(&self, off: u32) -> Result<u32, ZipError> {
        let start = off as usize;
        let end = start.checked_add(4).ok_or_else(zip_ppmd_corrupt)?;
        let bytes = self.mem.get(start..end).ok_or_else(zip_ppmd_corrupt)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn set_u32(&mut self, off: u32, value: u32) -> Result<(), ZipError> {
        let start = off as usize;
        let end = start.checked_add(4).ok_or_else(zip_ppmd_corrupt)?;
        let bytes = value.to_le_bytes();
        self.mem
            .get_mut(start..end)
            .ok_or_else(zip_ppmd_corrupt)?
            .copy_from_slice(&bytes);
        Ok(())
    }

    fn copy_mem(&mut self, dst: u32, src: u32, len: u32) -> Result<(), ZipError> {
        let len = len as usize;
        let src_end = (src as usize)
            .checked_add(len)
            .ok_or_else(zip_ppmd_corrupt)?;
        let tmp: Vec<u8> = self
            .mem
            .get(src as usize..src_end)
            .ok_or_else(zip_ppmd_corrupt)?
            .to_vec();
        let dst_end = (dst as usize)
            .checked_add(len)
            .ok_or_else(zip_ppmd_corrupt)?;
        self.mem
            .get_mut(dst as usize..dst_end)
            .ok_or_else(zip_ppmd_corrupt)?
            .copy_from_slice(&tmp);
        Ok(())
    }

    fn read_state(&self, off: u32) -> Result<[u8; 6], ZipError> {
        let start = off as usize;
        let end = start.checked_add(6).ok_or_else(zip_ppmd_corrupt)?;
        let bytes = self.mem.get(start..end).ok_or_else(zip_ppmd_corrupt)?;
        let mut state = [0u8; 6];
        state.copy_from_slice(bytes);
        Ok(state)
    }

    fn write_state(&mut self, off: u32, state: &[u8; 6]) -> Result<(), ZipError> {
        let start = off as usize;
        let end = start.checked_add(6).ok_or_else(zip_ppmd_corrupt)?;
        self.mem
            .get_mut(start..end)
            .ok_or_else(zip_ppmd_corrupt)?
            .copy_from_slice(state);
        Ok(())
    }

    fn swap_states(&mut self, a: u32, b: u32) -> Result<(), ZipError> {
        if a == b {
            return Ok(());
        }
        let first = self.read_state(a)?;
        let second = self.read_state(b)?;
        self.write_state(a, &second)?;
        self.write_state(b, &first)
    }

    fn state_sym(&self, off: u32) -> Result<u8, ZipError> {
        self.get_u8(off)
    }

    fn state_freq(&self, off: u32) -> Result<u32, ZipError> {
        Ok(u32::from(self.get_u8(zip_ppmd_add(off, 1)?)?))
    }

    fn set_state_freq(&mut self, off: u32, freq: u32) -> Result<(), ZipError> {
        self.set_u8(zip_ppmd_add(off, 1)?, freq as u8)
    }

    fn state_succ(&self, off: u32) -> Result<u32, ZipError> {
        self.get_u32(zip_ppmd_add(off, 2)?)
    }

    fn set_state_succ(&mut self, off: u32, succ: u32) -> Result<(), ZipError> {
        self.set_u32(zip_ppmd_add(off, 2)?, succ)
    }

    fn ctx_num_stats(&self, ctx: u32) -> Result<u8, ZipError> {
        self.get_u8(ctx)
    }

    fn set_ctx_num_stats(&mut self, ctx: u32, value: u8) -> Result<(), ZipError> {
        self.set_u8(ctx, value)
    }

    fn ctx_flags(&self, ctx: u32) -> Result<u8, ZipError> {
        self.get_u8(zip_ppmd_add(ctx, 1)?)
    }

    fn set_ctx_flags(&mut self, ctx: u32, value: u8) -> Result<(), ZipError> {
        self.set_u8(zip_ppmd_add(ctx, 1)?, value)
    }

    fn ctx_summ_freq(&self, ctx: u32) -> Result<u32, ZipError> {
        Ok(u32::from(self.get_u16(zip_ppmd_add(ctx, 2)?)?))
    }

    fn set_ctx_summ_freq(&mut self, ctx: u32, summ: u32) -> Result<(), ZipError> {
        self.set_u16(zip_ppmd_add(ctx, 2)?, summ as u16)
    }

    fn ctx_suffix(&self, ctx: u32) -> Result<u32, ZipError> {
        self.get_u32(zip_ppmd_add(ctx, 8)?)
    }

    fn set_ctx_suffix(&mut self, ctx: u32, suffix: u32) -> Result<(), ZipError> {
        self.set_u32(zip_ppmd_add(ctx, 8)?, suffix)
    }

    fn ctx_stats_ref(&self, ctx: u32) -> Result<u32, ZipError> {
        self.get_u32(zip_ppmd_add(ctx, 4)?)
    }

    fn set_ctx_stats_ref(&mut self, ctx: u32, stats: u32) -> Result<(), ZipError> {
        self.set_u32(zip_ppmd_add(ctx, 4)?, stats)
    }

    /// The states of a context: the inline one-state slot for a binary
    /// context, otherwise the stats block the context points at.
    fn ctx_stats(&self, ctx: u32) -> Result<u32, ZipError> {
        if self.ctx_num_stats(ctx)? == 0 {
            zip_ppmd_add(ctx, 2)
        } else {
            self.ctx_stats_ref(ctx)
        }
    }

    fn ctx_state_count(&self, ctx: u32) -> Result<u32, ZipError> {
        Ok(u32::from(self.ctx_num_stats(ctx)?) + 1)
    }

    fn find_state(&self, ctx: u32, sym: u8) -> Result<u32, ZipError> {
        let base = self.ctx_stats(ctx)?;
        let count = self.ctx_state_count(ctx)?;
        for index in 0..count {
            let off = base
                .checked_add(index * ZIP_PPMD8_STATE_SIZE)
                .ok_or_else(zip_ppmd_corrupt)?;
            if self.state_sym(off)? == sym {
                return Ok(off);
            }
        }
        Err(zip_ppmd_corrupt())
    }

    // -- sub-allocator -------------------------------------------------------

    fn insert_node(&mut self, node: u32, index: usize) -> Result<(), ZipError> {
        if index >= ZIP_PPMD8_NUM_INDEXES {
            return Err(zip_ppmd_corrupt());
        }
        let units = self.i2u(index)?;
        self.set_u32(node, ZIP_PPMD8_EMPTY_NODE)?;
        self.set_u32(zip_ppmd_add(node, 4)?, self.free_list[index])?;
        self.set_u32(zip_ppmd_add(node, 8)?, units)?;
        self.free_list[index] = node;
        self.stamps[index] = self.stamps[index].wrapping_add(1);
        Ok(())
    }

    fn remove_node(&mut self, index: usize) -> Result<u32, ZipError> {
        if index >= ZIP_PPMD8_NUM_INDEXES {
            return Err(zip_ppmd_corrupt());
        }
        let node = self.free_list[index];
        if node == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let next = self.get_u32(zip_ppmd_add(node, 4)?)?;
        self.free_list[index] = next;
        self.stamps[index] = self.stamps[index].wrapping_sub(1);
        Ok(node)
    }

    fn split_block(
        &mut self,
        ptr: u32,
        old_index: usize,
        new_index: usize,
    ) -> Result<(), ZipError> {
        let nu = self
            .i2u(old_index)?
            .checked_sub(self.i2u(new_index)?)
            .ok_or_else(zip_ppmd_corrupt)?;
        if nu == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let ptr = zip_ppmd_add(ptr, self.i2u(new_index)? * ZIP_PPMD8_UNIT_SIZE)?;
        let mut index = self.u2i(nu)?;
        if self.i2u(index)? != nu {
            index -= 1;
            let k = self.i2u(index)?;
            let rest = nu
                .checked_sub(k)
                .and_then(|rest| rest.checked_sub(1))
                .ok_or_else(zip_ppmd_corrupt)?;
            self.insert_node(zip_ppmd_add(ptr, k * ZIP_PPMD8_UNIT_SIZE)?, rest as usize)?;
        }
        self.insert_node(ptr, index)
    }

    fn glue_free_blocks(&mut self) -> Result<(), ZipError> {
        self.glue_count = 1 << 13;
        self.stamps = [0; ZIP_PPMD8_NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.set_u32(self.lo_unit, 0)?;
        }
        let total_units = self.size / ZIP_PPMD8_UNIT_SIZE + 2;
        // `prev` is the field the next list link is written through: either
        // the head slot or the Next field (offset 4) of a linked node.
        enum Prev {
            Head,
            Node(u32),
        }
        let mut n: u32 = 0;
        let mut prev = Prev::Head;
        let mut steps: u32 = 0;
        for index in 0..ZIP_PPMD8_NUM_INDEXES {
            let mut next = self.free_list[index];
            self.free_list[index] = 0;
            while next != 0 {
                steps += 1;
                if steps > total_units {
                    return Err(zip_ppmd_corrupt());
                }
                let node = next;
                let mut nu = self.get_u32(zip_ppmd_add(node, 8)?)?;
                match prev {
                    Prev::Head => n = next,
                    Prev::Node(p) => self.set_u32(zip_ppmd_add(p, 4)?, next)?,
                }
                next = self.get_u32(zip_ppmd_add(node, 4)?)?;
                if nu != 0 {
                    prev = Prev::Node(node);
                    loop {
                        let node2 = zip_ppmd_add(node, nu * ZIP_PPMD8_UNIT_SIZE)?;
                        if self.get_u32(node2)? != ZIP_PPMD8_EMPTY_NODE {
                            break;
                        }
                        let nu2 = self.get_u32(zip_ppmd_add(node2, 8)?)?;
                        if nu2 == 0 {
                            return Err(zip_ppmd_corrupt());
                        }
                        nu = nu.wrapping_add(nu2);
                        self.set_u32(zip_ppmd_add(node2, 8)?, 0)?;
                        self.set_u32(zip_ppmd_add(node, 8)?, nu)?;
                    }
                }
            }
        }
        match prev {
            Prev::Head => n = 0,
            Prev::Node(p) => self.set_u32(zip_ppmd_add(p, 4)?, 0)?,
        }
        let mut steps = 0u32;
        while n != 0 {
            steps += 1;
            if steps > total_units {
                return Err(zip_ppmd_corrupt());
            }
            let node = n;
            let mut nu = self.get_u32(zip_ppmd_add(node, 8)?)?;
            n = self.get_u32(zip_ppmd_add(node, 4)?)?;
            if nu == 0 {
                continue;
            }
            let mut at = node;
            while nu > 128 {
                self.insert_node(at, ZIP_PPMD8_NUM_INDEXES - 1)?;
                nu -= 128;
                at = zip_ppmd_add(at, 128 * ZIP_PPMD8_UNIT_SIZE)?;
            }
            let mut index = self.u2i(nu)?;
            if self.i2u(index)? != nu {
                index -= 1;
                let k = self.i2u(index)?;
                let rest = nu
                    .checked_sub(k)
                    .and_then(|rest| rest.checked_sub(1))
                    .ok_or_else(zip_ppmd_corrupt)?;
                self.insert_node(zip_ppmd_add(at, k * ZIP_PPMD8_UNIT_SIZE)?, rest as usize)?;
            }
            self.insert_node(at, index)?;
        }
        Ok(())
    }

    fn alloc_units_rare(&mut self, index: usize) -> Result<Option<u32>, ZipError> {
        if self.glue_count == 0 {
            self.glue_free_blocks()?;
            if self.free_list[index] != 0 {
                return Ok(Some(self.remove_node(index)?));
            }
        }
        let mut i = index;
        loop {
            i += 1;
            if i == ZIP_PPMD8_NUM_INDEXES {
                let bytes = self.i2u(index)? * ZIP_PPMD8_UNIT_SIZE;
                self.glue_count = self.glue_count.wrapping_sub(1);
                return Ok(if self.units_start.wrapping_sub(self.text) > bytes {
                    self.units_start = self.units_start.wrapping_sub(bytes);
                    Some(self.units_start)
                } else {
                    None
                });
            }
            if self.free_list[i] != 0 {
                let block = self.remove_node(i)?;
                self.split_block(block, i, index)?;
                return Ok(Some(block));
            }
        }
    }

    fn alloc_units(&mut self, index: usize) -> Result<Option<u32>, ZipError> {
        if index >= ZIP_PPMD8_NUM_INDEXES {
            return Err(zip_ppmd_corrupt());
        }
        if self.free_list[index] != 0 {
            return Ok(Some(self.remove_node(index)?));
        }
        let bytes = self.i2u(index)? * ZIP_PPMD8_UNIT_SIZE;
        if self.hi_unit >= self.lo_unit && self.hi_unit - self.lo_unit >= bytes {
            let ptr = self.lo_unit;
            self.lo_unit += bytes;
            return Ok(Some(ptr));
        }
        self.alloc_units_rare(index)
    }

    fn alloc_context(&mut self) -> Result<Option<u32>, ZipError> {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= ZIP_PPMD8_UNIT_SIZE;
            Ok(Some(self.hi_unit))
        } else if self.free_list[0] != 0 {
            Ok(Some(self.remove_node(0)?))
        } else {
            self.alloc_units_rare(0)
        }
    }

    fn shrink_units(&mut self, old_ptr: u32, old_nu: u32, new_nu: u32) -> Result<u32, ZipError> {
        let i0 = self.u2i(old_nu)?;
        let i1 = self.u2i(new_nu)?;
        if i0 == i1 {
            return Ok(old_ptr);
        }
        if self.free_list[i1] != 0 {
            let ptr = self.remove_node(i1)?;
            self.copy_mem(ptr, old_ptr, new_nu * ZIP_PPMD8_UNIT_SIZE)?;
            self.insert_node(old_ptr, i0)?;
            return Ok(ptr);
        }
        self.split_block(old_ptr, i0, i1)?;
        Ok(old_ptr)
    }

    fn free_units(&mut self, ptr: u32, nu: u32) -> Result<(), ZipError> {
        let index = self.u2i(nu)?;
        self.insert_node(ptr, index)
    }

    fn special_free_unit(&mut self, ptr: u32) -> Result<(), ZipError> {
        if ptr != self.units_start {
            self.insert_node(ptr, 0)
        } else {
            self.units_start = zip_ppmd_add(self.units_start, ZIP_PPMD8_UNIT_SIZE)?;
            Ok(())
        }
    }

    fn expand_text_area(&mut self) -> Result<(), ZipError> {
        let total_units = self.size / ZIP_PPMD8_UNIT_SIZE + 2;
        let mut count = [0u32; ZIP_PPMD8_NUM_INDEXES];
        if self.lo_unit != self.hi_unit {
            self.set_u32(self.lo_unit, 0)?;
        }
        let mut node = self.units_start;
        let mut steps = 0u32;
        while self.get_u32(node)? == ZIP_PPMD8_EMPTY_NODE {
            steps += 1;
            if steps > total_units {
                return Err(zip_ppmd_corrupt());
            }
            let nu = self.get_u32(zip_ppmd_add(node, 8)?)?;
            let index = self.u2i(nu)?;
            self.set_u32(node, 0)?;
            count[index] += 1;
            node = zip_ppmd_add(node, nu * ZIP_PPMD8_UNIT_SIZE)?;
        }
        self.units_start = node;
        enum Prev {
            List(usize),
            Node(u32),
        }
        for index in 0..ZIP_PPMD8_NUM_INDEXES {
            let mut cnt = count[index];
            if cnt == 0 {
                continue;
            }
            let mut prev = Prev::List(index);
            let mut n = self.free_list[index];
            self.stamps[index] = self.stamps[index].wrapping_sub(cnt);
            let mut steps = 0u32;
            loop {
                steps += 1;
                if steps > total_units {
                    return Err(zip_ppmd_corrupt());
                }
                let node = n;
                if node == 0 {
                    return Err(zip_ppmd_corrupt());
                }
                let next = self.get_u32(zip_ppmd_add(node, 4)?)?;
                if self.get_u32(node)? != 0 {
                    prev = Prev::Node(node);
                    n = next;
                    continue;
                }
                match prev {
                    Prev::List(i) => self.free_list[i] = next,
                    Prev::Node(p) => self.set_u32(zip_ppmd_add(p, 4)?, next)?,
                }
                cnt -= 1;
                if cnt == 0 {
                    break;
                }
                n = next;
            }
        }
        Ok(())
    }

    fn get_used_memory(&self) -> u32 {
        let mut used_free: u32 = 0;
        for i in 0..ZIP_PPMD8_NUM_INDEXES {
            used_free =
                used_free.wrapping_add(self.stamps[i].wrapping_mul(u32::from(self.indx2_units[i])));
        }
        self.size
            .wrapping_sub(self.hi_unit.wrapping_sub(self.lo_unit))
            .wrapping_sub(self.units_start.wrapping_sub(self.text))
            .wrapping_sub(used_free * ZIP_PPMD8_UNIT_SIZE)
    }

    fn restart_model(&mut self) -> Result<(), ZipError> {
        self.free_list = [0; ZIP_PPMD8_NUM_INDEXES];
        self.stamps = [0; ZIP_PPMD8_NUM_INDEXES];
        self.text = 0;
        self.hi_unit = self.size;
        self.units_start =
            self.hi_unit - self.size / 8 / ZIP_PPMD8_UNIT_SIZE * 7 * ZIP_PPMD8_UNIT_SIZE;
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.init_rl = -i32::try_from(self.max_order.min(12)).unwrap_or(12) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= ZIP_PPMD8_UNIT_SIZE;
        let root = self.hi_unit;
        let stats = self.lo_unit;
        self.lo_unit += (256 / 2) * ZIP_PPMD8_UNIT_SIZE;
        self.max_ctx = root;
        self.min_ctx = root;
        self.found_state = stats;
        self.set_ctx_flags(root, 0)?;
        self.set_ctx_num_stats(root, 255)?;
        self.set_ctx_summ_freq(root, 257)?;
        self.set_ctx_stats_ref(root, stats)?;
        self.set_ctx_suffix(root, 0)?;
        for i in 0..256u32 {
            let off = stats + i * ZIP_PPMD8_STATE_SIZE;
            self.set_u8(off, i as u8)?;
            self.set_u8(zip_ppmd_add(off, 1)?, 1)?;
            self.set_u32(zip_ppmd_add(off, 2)?, 0)?;
        }
        let mut i = 0usize;
        for m in 0..25usize {
            while i < self.ns2_indx.len() && self.ns2_indx[i] == m as u8 {
                i += 1;
            }
            if i >= self.ns2_indx.len() {
                return Err(zip_ppmd_corrupt());
            }
            for k in 0..8usize {
                let value = (ZIP_PPMD8_BIN_SCALE
                    - u32::from(ZIP_PPMD8_INIT_BIN_ESC[k]) / (i as u32 + 1))
                    as u16;
                let mut r = k;
                while r < 64 {
                    self.bin_summ[m][r] = value;
                    r += 8;
                }
            }
        }
        let mut i = 0usize;
        for m in 0..24usize {
            while i + 3 < self.ns2_indx.len() && self.ns2_indx[i + 3] == (m + 3) as u8 {
                i += 1;
            }
            let summ = ((2 * i + 5) << (ZIP_PPMD8_PERIOD_BITS - 4)) as u16;
            for see in &mut self.see[m] {
                *see = ZipPpmdSee {
                    summ,
                    shift: (ZIP_PPMD8_PERIOD_BITS - 4) as u8,
                    count: 7,
                };
            }
        }
        self.dummy_see = ZipPpmdSee {
            summ: 0,
            shift: ZIP_PPMD8_PERIOD_BITS as u8,
            count: 64,
        };
        Ok(())
    }

    // -- model maintenance ---------------------------------------------------

    fn refresh(&mut self, ctx: u32, old_nu: u32, scale_in: u32) -> Result<(), ZipError> {
        let i_count = u32::from(self.ctx_num_stats(ctx)?);
        let stats = self.ctx_stats(ctx)?;
        let s_ptr = self.shrink_units(stats, old_nu, (i_count + 2) >> 1)?;
        self.set_ctx_stats_ref(ctx, s_ptr)?;
        let mut scale = scale_in;
        if self.ctx_summ_freq(ctx)? >= (1 << 15) {
            scale |= 1;
        }
        let mut flags = u32::from(self.state_sym(s_ptr)?) + 0xC0;
        let freq0 = self.state_freq(s_ptr)?;
        let mut esc_freq = self.ctx_summ_freq(ctx)?.wrapping_sub(freq0);
        let freq0 = (freq0 + scale) >> scale;
        let mut sum_freq = freq0;
        self.set_state_freq(s_ptr, freq0)?;
        for index in 1..=i_count {
            let off = zip_ppmd_add(s_ptr, index * ZIP_PPMD8_STATE_SIZE)?;
            flags |= u32::from(self.state_sym(off)?) + 0xC0;
            let freq = self.state_freq(off)?;
            esc_freq = esc_freq.wrapping_sub(freq);
            let freq = (freq + scale) >> scale;
            sum_freq = sum_freq.wrapping_add(freq);
            self.set_state_freq(off, freq)?;
        }
        let summ = sum_freq.wrapping_add((esc_freq.wrapping_add(scale)) >> scale);
        self.set_ctx_summ_freq(ctx, summ)?;
        let kept = u32::from(self.ctx_flags(ctx)?)
            & (u32::from(ZIP_PPMD8_FLAG_PREV_HIGH) + u32::from(ZIP_PPMD8_FLAG_RESCALED) * scale);
        let hi = (flags >> (8 - 3)) & (1 << 3);
        self.set_ctx_flags(ctx, (kept + hi) as u8)
    }

    fn cut_off(&mut self, ctx: u32, order: u32) -> Result<u32, ZipError> {
        let mut ns = i32::from(self.ctx_num_stats(ctx)?);
        if ns == 0 {
            let s = zip_ppmd_add(ctx, 2)?;
            let mut successor = self.state_succ(s)?;
            if successor >= self.units_start {
                if order < self.max_order {
                    successor = self.cut_off(successor, order + 1)?;
                } else {
                    successor = 0;
                }
                self.set_state_succ(s, successor)?;
                if successor != 0 || order <= 9 {
                    return Ok(ctx);
                }
            }
            self.special_free_unit(ctx)?;
            return Ok(0);
        }
        let orig_num = ns as u32;
        let nu = (orig_num + 2) >> 1;
        let indx = self.u2i(nu)?;
        let mut stats = self.ctx_stats(ctx)?;
        if stats.wrapping_sub(self.units_start) <= (1 << 14)
            && self.ctx_stats_ref(ctx)? <= self.free_list[indx]
        {
            let ptr = self.remove_node(indx)?;
            self.set_ctx_stats_ref(ctx, ptr)?;
            self.copy_mem(ptr, stats, nu * ZIP_PPMD8_UNIT_SIZE)?;
            if stats != self.units_start {
                self.insert_node(stats, indx)?;
            } else {
                self.units_start =
                    zip_ppmd_add(self.units_start, self.i2u(indx)? * ZIP_PPMD8_UNIT_SIZE)?;
            }
            stats = ptr;
        }
        let mut idx = orig_num as i32;
        loop {
            if idx < 0 || ns < 0 {
                return Err(zip_ppmd_corrupt());
            }
            let s_off = zip_ppmd_add(stats, idx as u32 * ZIP_PPMD8_STATE_SIZE)?;
            let successor = self.state_succ(s_off)?;
            if successor < self.units_start {
                let s2_off = zip_ppmd_add(stats, ns as u32 * ZIP_PPMD8_STATE_SIZE)?;
                ns -= 1;
                if order != 0 {
                    if s_off != s2_off {
                        let state = self.read_state(s2_off)?;
                        self.write_state(s_off, &state)?;
                    }
                } else {
                    self.swap_states(s_off, s2_off)?;
                    self.set_state_succ(s2_off, 0)?;
                }
            } else {
                let new_succ = if order < self.max_order {
                    self.cut_off(successor, order + 1)?
                } else {
                    0
                };
                self.set_state_succ(s_off, new_succ)?;
            }
            if idx == 0 {
                break;
            }
            idx -= 1;
        }
        if ns != orig_num as i32 && order != 0 {
            if ns < 0 {
                self.free_units(stats, nu)?;
                self.special_free_unit(ctx)?;
                return Ok(0);
            }
            let ns_u = ns as u32;
            self.set_ctx_num_stats(ctx, ns_u as u8)?;
            if ns_u == 0 {
                let sym = self.state_sym(stats)?;
                let freq = self.state_freq(stats)?;
                let succ = self.state_succ(stats)?;
                let flags = ((u32::from(self.ctx_flags(ctx)? & ZIP_PPMD8_FLAG_PREV_HIGH))
                    + u32::from(zip_ppmd_hi3(sym))) as u8;
                self.set_ctx_flags(ctx, flags)?;
                self.set_u8(zip_ppmd_add(ctx, 2)?, sym)?;
                self.set_u8(zip_ppmd_add(ctx, 3)?, ((freq + 11) >> 3) as u8)?;
                self.set_u32(zip_ppmd_add(ctx, 4)?, succ)?;
                self.free_units(stats, nu)?;
            } else {
                let scale = if self.ctx_summ_freq(ctx)? > 16 * ns_u {
                    1
                } else {
                    0
                };
                self.refresh(ctx, nu, scale)?;
            }
        }
        Ok(ctx)
    }

    fn restore_model(&mut self, ctx_error: u32) -> Result<(), ZipError> {
        self.text = 0;
        let mut c = self.max_ctx;
        let mut guard = 0u32;
        while c != ctx_error {
            guard += 1;
            if guard > 128 || c == 0 {
                return Err(zip_ppmd_corrupt());
            }
            let stats_ref = self.ctx_stats_ref(c)?;
            let ns_new = self.ctx_num_stats(c)?.wrapping_sub(1);
            self.set_ctx_num_stats(c, ns_new)?;
            if ns_new == 0 {
                let sym = self.state_sym(stats_ref)?;
                let freq = self.state_freq(stats_ref)?;
                let succ = self.state_succ(stats_ref)?;
                let flags = ((u32::from(self.ctx_flags(c)? & ZIP_PPMD8_FLAG_PREV_HIGH))
                    + u32::from(zip_ppmd_hi3(sym))) as u8;
                self.set_ctx_flags(c, flags)?;
                self.set_u8(zip_ppmd_add(c, 2)?, sym)?;
                self.set_u8(zip_ppmd_add(c, 3)?, ((freq + 11) >> 3) as u8)?;
                self.set_u32(zip_ppmd_add(c, 4)?, succ)?;
                self.special_free_unit(stats_ref)?;
            } else {
                self.refresh(c, (u32::from(ns_new) + 3) >> 1, 0)?;
            }
            c = self.ctx_suffix(c)?;
        }
        let mut guard = 0u32;
        while c != self.min_ctx {
            guard += 1;
            if guard > 128 || c == 0 {
                return Err(zip_ppmd_corrupt());
            }
            if self.ctx_num_stats(c)? == 0 {
                let s = zip_ppmd_add(c, 2)?;
                let freq = self.state_freq(s)?;
                self.set_state_freq(s, (freq + 1) >> 1)?;
            } else {
                let num = u32::from(self.ctx_num_stats(c)?);
                let summ = self.ctx_summ_freq(c)?.wrapping_add(4);
                self.set_ctx_summ_freq(c, summ)?;
                if summ > 128 + 4 * num {
                    self.refresh(c, (num + 2) >> 1, 1)?;
                }
            }
            c = self.ctx_suffix(c)?;
        }
        if self.restore_method == 0 || self.get_used_memory() < (self.size >> 1) {
            self.restart_model()?;
        } else {
            while self.ctx_suffix(self.max_ctx)? != 0 {
                self.max_ctx = self.ctx_suffix(self.max_ctx)?;
            }
            let root = self.max_ctx;
            let mut iterations = 0u32;
            loop {
                let used_before = self.get_used_memory();
                let units_before = self.units_start;
                self.cut_off(root, 0)?;
                self.expand_text_area()?;
                iterations += 1;
                if self.get_used_memory() <= 3 * (self.size >> 2) {
                    break;
                }
                if iterations > 64
                    || (self.units_start == units_before && self.get_used_memory() >= used_before)
                {
                    break;
                }
            }
            self.glue_count = 0;
            self.order_fall = self.max_order;
        }
        self.min_ctx = self.max_ctx;
        Ok(())
    }

    fn create_successors(
        &mut self,
        skip: bool,
        mut s1: Option<u32>,
        c_in: u32,
    ) -> Result<Option<u32>, ZipError> {
        let mut up_branch = self.state_succ(self.found_state)?;
        if up_branch == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let mut c = c_in;
        let mut ps = [0u32; 17];
        let mut num_ps = 0usize;
        if !skip {
            ps[num_ps] = self.found_state;
            num_ps += 1;
        }
        let mut guard = 0u32;
        while self.ctx_suffix(c)? != 0 {
            guard += 1;
            if guard > 128 {
                return Err(zip_ppmd_corrupt());
            }
            c = self.ctx_suffix(c)?;
            let s = if let Some(state) = s1.take() {
                state
            } else if self.ctx_num_stats(c)? != 0 {
                let sym = self.state_sym(self.found_state)?;
                let found = self.find_state(c, sym)?;
                if self.state_freq(found)? < ZIP_PPMD8_MAX_FREQ - 9 {
                    let freq = self.state_freq(found)?;
                    self.set_state_freq(found, freq + 1)?;
                    let summ = self.ctx_summ_freq(c)?;
                    self.set_ctx_summ_freq(c, summ.wrapping_add(1))?;
                }
                found
            } else {
                let suffix = self.ctx_suffix(c)?;
                if suffix == 0 {
                    return Err(zip_ppmd_corrupt());
                }
                let temp = u32::from(self.ctx_num_stats(suffix)? == 0);
                let s_one = zip_ppmd_add(c, 2)?;
                let freq = self.state_freq(s_one)?;
                self.set_state_freq(s_one, freq + (temp & u32::from(freq < 24)))?;
                s_one
            };
            let successor = self.state_succ(s)?;
            if successor != up_branch {
                c = successor;
                if num_ps == 0 {
                    if c == 0 {
                        return Err(zip_ppmd_corrupt());
                    }
                    return Ok(Some(c));
                }
                break;
            }
            if num_ps >= ps.len() {
                return Err(zip_ppmd_corrupt());
            }
            ps[num_ps] = s;
            num_ps += 1;
        }
        if c == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let new_sym = self.get_u8(up_branch)?;
        up_branch = zip_ppmd_add(up_branch, 1)?;
        let flags =
            zip_ppmd_hi4(self.state_sym(self.found_state)?).wrapping_add(zip_ppmd_hi3(new_sym));
        let new_freq = if self.ctx_num_stats(c)? == 0 {
            self.state_freq(zip_ppmd_add(c, 2)?)?
        } else {
            let num = u32::from(self.ctx_num_stats(c)?);
            let found = self.find_state(c, new_sym)?;
            let freq = self.state_freq(found)?;
            if freq == 0 {
                return Err(zip_ppmd_corrupt());
            }
            let cf = freq - 1;
            let s0 = self.ctx_summ_freq(c)?.wrapping_sub(num).wrapping_sub(cf);
            if s0 == 0 {
                return Err(zip_ppmd_corrupt());
            }
            let value = if 2 * cf <= s0 {
                1 + u32::from(5 * cf > s0)
            } else {
                1 + cf.wrapping_add(2 * s0).wrapping_sub(3) / s0
            };
            value as u8 as u32
        };
        loop {
            let Some(c1) = self.alloc_context()? else {
                return Ok(None);
            };
            self.set_ctx_flags(c1, flags)?;
            self.set_ctx_num_stats(c1, 0)?;
            self.set_u8(zip_ppmd_add(c1, 2)?, new_sym)?;
            self.set_u8(zip_ppmd_add(c1, 3)?, new_freq as u8)?;
            self.set_state_succ(zip_ppmd_add(c1, 2)?, up_branch)?;
            self.set_ctx_suffix(c1, c)?;
            num_ps -= 1;
            let target = ps[num_ps];
            self.set_state_succ(target, c1)?;
            c = c1;
            if num_ps == 0 {
                break;
            }
        }
        Ok(Some(c))
    }

    fn reduce_order(&mut self, mut s1: Option<u32>, c_in: u32) -> Result<Option<u32>, ZipError> {
        let c1 = c_in;
        let mut c = c_in;
        let up_branch = self.text;
        self.set_state_succ(self.found_state, up_branch)?;
        self.order_fall = self.order_fall.wrapping_add(1);
        let mut s_opt: Option<u32>;
        let mut guard = 0u32;
        loop {
            guard += 1;
            if guard > 128 {
                return Err(zip_ppmd_corrupt());
            }
            if let Some(state) = s1.take() {
                let suffix = self.ctx_suffix(c)?;
                if suffix == 0 {
                    return Err(zip_ppmd_corrupt());
                }
                c = suffix;
                s_opt = Some(state);
            } else {
                let suffix = self.ctx_suffix(c)?;
                if suffix == 0 {
                    return Ok(Some(c));
                }
                c = suffix;
                if self.ctx_num_stats(c)? != 0 {
                    let sym = self.state_sym(self.found_state)?;
                    let found = self.find_state(c, sym)?;
                    if self.state_freq(found)? < ZIP_PPMD8_MAX_FREQ - 9 {
                        let freq = self.state_freq(found)?;
                        self.set_state_freq(found, freq + 2)?;
                        let summ = self.ctx_summ_freq(c)?;
                        self.set_ctx_summ_freq(c, summ.wrapping_add(2))?;
                    }
                    s_opt = Some(found);
                } else {
                    let s_one = zip_ppmd_add(c, 2)?;
                    let freq = self.state_freq(s_one)?;
                    self.set_state_freq(s_one, freq + u32::from(freq < 32))?;
                    s_opt = Some(s_one);
                }
            }
            let s = s_opt.ok_or_else(zip_ppmd_corrupt)?;
            if self.state_succ(s)? != 0 {
                break;
            }
            self.set_state_succ(s, up_branch)?;
            self.order_fall = self.order_fall.wrapping_add(1);
        }
        let s = s_opt.ok_or_else(zip_ppmd_corrupt)?;
        if self.state_succ(s)? <= up_branch {
            let saved_found = self.found_state;
            self.found_state = s;
            let created = self.create_successors(false, None, c);
            self.found_state = saved_found;
            match created? {
                Some(ctx_ref) => self.set_state_succ(s, ctx_ref)?,
                None => self.set_state_succ(s, 0)?,
            }
        }
        let successor = self.state_succ(s)?;
        if self.order_fall == 1 && c1 == self.max_ctx {
            self.set_state_succ(self.found_state, successor)?;
            self.text = self.text.checked_sub(1).ok_or_else(zip_ppmd_corrupt)?;
        }
        if successor == 0 {
            return Ok(None);
        }
        Ok(Some(successor))
    }

    fn update_model(&mut self) -> Result<(), ZipError> {
        let mut min_successor = self.state_succ(self.found_state)?;
        let f_freq = self.state_freq(self.found_state)?;
        let f_symbol = self.state_sym(self.found_state)?;
        let mut s_opt: Option<u32> = None;
        if f_freq < ZIP_PPMD8_MAX_FREQ / 4 && self.ctx_suffix(self.min_ctx)? != 0 {
            let c = self.ctx_suffix(self.min_ctx)?;
            if self.ctx_num_stats(c)? == 0 {
                let s = zip_ppmd_add(c, 2)?;
                if self.state_freq(s)? < 32 {
                    let freq = self.state_freq(s)?;
                    self.set_state_freq(s, freq + 1)?;
                }
                s_opt = Some(s);
            } else {
                let base = self.ctx_stats(c)?;
                let mut s = self.find_state(c, f_symbol)?;
                if s != base {
                    let prev = s
                        .checked_sub(ZIP_PPMD8_STATE_SIZE)
                        .ok_or_else(zip_ppmd_corrupt)?;
                    if self.state_freq(s)? >= self.state_freq(prev)? {
                        self.swap_states(s, prev)?;
                        s = prev;
                    }
                }
                if self.state_freq(s)? < ZIP_PPMD8_MAX_FREQ - 9 {
                    let freq = self.state_freq(s)?;
                    self.set_state_freq(s, freq + 2)?;
                    let summ = self.ctx_summ_freq(c)?;
                    self.set_ctx_summ_freq(c, summ.wrapping_add(2))?;
                }
                s_opt = Some(s);
            }
        }
        let max_ctx_saved = self.max_ctx;
        if self.order_fall == 0 && min_successor != 0 {
            match self.create_successors(true, s_opt, self.min_ctx)? {
                Some(cs) => {
                    self.set_state_succ(self.found_state, cs)?;
                    self.min_ctx = cs;
                    self.max_ctx = cs;
                }
                None => {
                    self.set_state_succ(self.found_state, 0)?;
                    self.restore_model(max_ctx_saved)?;
                }
            }
            return Ok(());
        }
        self.set_u8(self.text, f_symbol)?;
        self.text = zip_ppmd_add(self.text, 1)?;
        if self.text >= self.units_start {
            self.restore_model(max_ctx_saved)?;
            return Ok(());
        }
        let mut max_successor = self.text;
        if min_successor == 0 {
            match self.reduce_order(s_opt, self.min_ctx)? {
                Some(cs) => min_successor = cs,
                None => {
                    self.restore_model(max_ctx_saved)?;
                    return Ok(());
                }
            }
        } else if min_successor < self.units_start {
            match self.create_successors(false, s_opt, self.min_ctx)? {
                Some(cs) => min_successor = cs,
                None => {
                    self.restore_model(max_ctx_saved)?;
                    return Ok(());
                }
            }
        }
        self.order_fall = self.order_fall.wrapping_sub(1);
        if self.order_fall == 0 {
            max_successor = min_successor;
            if self.max_ctx != self.min_ctx {
                self.text = self.text.checked_sub(1).ok_or_else(zip_ppmd_corrupt)?;
            }
        }
        let flag = zip_ppmd_hi3(f_symbol);
        let ns = u32::from(self.ctx_num_stats(self.min_ctx)?);
        let s0 = self
            .ctx_summ_freq(self.min_ctx)?
            .wrapping_sub(ns)
            .wrapping_sub(f_freq);
        let mut c = self.max_ctx;
        let mut guard = 0u32;
        while c != self.min_ctx {
            guard += 1;
            if guard > 128 || c == 0 {
                return Err(zip_ppmd_corrupt());
            }
            let ns1 = u32::from(self.ctx_num_stats(c)?);
            let sum: u32;
            if ns1 != 0 {
                if ns1 & 1 != 0 {
                    let old_nu = (ns1 + 1) >> 1;
                    let index = self.u2i(old_nu)?;
                    if index != self.u2i(old_nu + 1)? {
                        let Some(ptr) = self.alloc_units(index + 1)? else {
                            self.restore_model(c)?;
                            return Ok(());
                        };
                        let old_ptr = self.ctx_stats(c)?;
                        self.copy_mem(ptr, old_ptr, old_nu * ZIP_PPMD8_UNIT_SIZE)?;
                        self.insert_node(old_ptr, index)?;
                        self.set_ctx_stats_ref(c, ptr)?;
                    }
                }
                sum = self
                    .ctx_summ_freq(c)?
                    .wrapping_add(u32::from(3 * ns1 + 1 < ns));
            } else {
                let Some(ptr) = self.alloc_units(0)? else {
                    self.restore_model(c)?;
                    return Ok(());
                };
                let freq_one = self.state_freq(zip_ppmd_add(c, 2)?)?;
                let sym_one = self.state_sym(zip_ppmd_add(c, 2)?)?;
                let succ_one = self.state_succ(zip_ppmd_add(c, 2)?)?;
                self.set_u8(ptr, sym_one)?;
                self.set_u32(zip_ppmd_add(ptr, 2)?, succ_one)?;
                self.set_ctx_stats_ref(c, ptr)?;
                let freq = if freq_one < ZIP_PPMD8_MAX_FREQ / 4 - 1 {
                    freq_one << 1
                } else {
                    ZIP_PPMD8_MAX_FREQ - 4
                };
                self.set_state_freq(ptr, freq)?;
                sum = freq + self.init_esc + u32::from(ns > 2);
            }
            // The stats block just installed above, read from the stats
            // field directly: a just-converted context still has
            // num_stats == 0, so the one-state slot is not its stats.
            let base = self.ctx_stats_ref(c)?;
            let s_off = zip_ppmd_add(base, (ns1 + 1) * ZIP_PPMD8_STATE_SIZE)?;
            let cf = 2u32.wrapping_mul(sum.wrapping_add(6)).wrapping_mul(f_freq);
            let sf = s0.wrapping_add(sum);
            self.set_u8(s_off, f_symbol)?;
            self.set_ctx_num_stats(c, (ns1 + 1) as u8)?;
            self.set_state_succ(s_off, max_successor)?;
            let flags = self.ctx_flags(c)? | flag;
            self.set_ctx_flags(c, flags)?;
            let (new_freq, sum) = if cf < 6 * sf {
                (
                    1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf),
                    sum.wrapping_add(4),
                )
            } else {
                let value =
                    4 + u32::from(cf > 9 * sf) + u32::from(cf > 12 * sf) + u32::from(cf > 15 * sf);
                (value, sum.wrapping_add(value))
            };
            self.set_ctx_summ_freq(c, sum)?;
            self.set_state_freq(s_off, new_freq)?;
            c = self.ctx_suffix(c)?;
        }
        self.max_ctx = min_successor;
        self.min_ctx = min_successor;
        Ok(())
    }

    fn rescale(&mut self) -> Result<(), ZipError> {
        let stats = self.ctx_stats(self.min_ctx)?;
        let mut s_off = self.found_state;
        if s_off != stats {
            let tmp = self.read_state(s_off)?;
            let mut cur = s_off;
            let mut guard = 0u32;
            loop {
                guard += 1;
                if guard > 300 {
                    return Err(zip_ppmd_corrupt());
                }
                let prev = cur
                    .checked_sub(ZIP_PPMD8_STATE_SIZE)
                    .ok_or_else(zip_ppmd_corrupt)?;
                let state = self.read_state(prev)?;
                self.write_state(cur, &state)?;
                cur = prev;
                if cur == stats {
                    break;
                }
            }
            self.write_state(stats, &tmp)?;
            s_off = stats;
        }
        let mut sum_freq = self.state_freq(s_off)?;
        let mut esc_freq = self.ctx_summ_freq(self.min_ctx)?.wrapping_sub(sum_freq);
        let adder = u32::from(self.order_fall != 0);
        sum_freq = (sum_freq + 4 + adder) >> 1;
        let num_stats = u32::from(self.ctx_num_stats(self.min_ctx)?);
        self.set_state_freq(s_off, sum_freq)?;
        let mut remaining = num_stats;
        loop {
            s_off = zip_ppmd_add(s_off, ZIP_PPMD8_STATE_SIZE)?;
            let mut freq = self.state_freq(s_off)?;
            esc_freq = esc_freq.wrapping_sub(freq);
            freq = (freq + adder) >> 1;
            sum_freq = sum_freq.wrapping_add(freq);
            self.set_state_freq(s_off, freq)?;
            let prev_off = s_off
                .checked_sub(ZIP_PPMD8_STATE_SIZE)
                .ok_or_else(zip_ppmd_corrupt)?;
            if freq > self.state_freq(prev_off)? {
                let tmp = self.read_state(s_off)?;
                let mut s1 = s_off;
                loop {
                    let prev = s1
                        .checked_sub(ZIP_PPMD8_STATE_SIZE)
                        .ok_or_else(zip_ppmd_corrupt)?;
                    let state = self.read_state(prev)?;
                    self.write_state(s1, &state)?;
                    s1 = prev;
                    if s1 == stats {
                        break;
                    }
                    let prev2 = s1
                        .checked_sub(ZIP_PPMD8_STATE_SIZE)
                        .ok_or_else(zip_ppmd_corrupt)?;
                    if freq <= self.state_freq(prev2)? {
                        break;
                    }
                }
                self.write_state(s1, &tmp)?;
            }
            if remaining <= 1 {
                break;
            }
            remaining -= 1;
        }
        if self.state_freq(s_off)? == 0 {
            let mut removed = 0u32;
            let mut cur = s_off;
            loop {
                removed += 1;
                if removed > num_stats + 1 {
                    return Err(zip_ppmd_corrupt());
                }
                cur = cur
                    .checked_sub(ZIP_PPMD8_STATE_SIZE)
                    .ok_or_else(zip_ppmd_corrupt)?;
                if cur < stats {
                    return Err(zip_ppmd_corrupt());
                }
                if self.state_freq(cur)? != 0 {
                    break;
                }
            }
            esc_freq = esc_freq.wrapping_add(removed);
            let mc = self.min_ctx;
            let num_new = num_stats.wrapping_sub(removed);
            self.set_ctx_num_stats(mc, num_new as u8)?;
            let n0 = (num_stats + 2) >> 1;
            if num_new == 0 {
                if esc_freq == 0 {
                    return Err(zip_ppmd_corrupt());
                }
                let stats_freq = self.state_freq(stats)?;
                let mut freq_new = (2 * stats_freq).div_ceil(esc_freq);
                if freq_new > ZIP_PPMD8_MAX_FREQ / 3 {
                    freq_new = ZIP_PPMD8_MAX_FREQ / 3;
                }
                let flags = ((u32::from(self.ctx_flags(mc)? & ZIP_PPMD8_FLAG_PREV_HIGH))
                    + u32::from(zip_ppmd_hi3(self.state_sym(stats)?)))
                    as u8;
                self.set_ctx_flags(mc, flags)?;
                let mut state = self.read_state(stats)?;
                state[1] = freq_new as u8;
                let one = zip_ppmd_add(mc, 2)?;
                self.write_state(one, &state)?;
                self.found_state = one;
                self.insert_node(stats, self.u2i(n0)?)?;
                return Ok(());
            }
            let n1 = (num_new + 2) >> 1;
            if n0 != n1 {
                let new_ptr = self.shrink_units(stats, n0, n1)?;
                self.set_ctx_stats_ref(mc, new_ptr)?;
            }
        }
        let mc = self.min_ctx;
        let summ = sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1);
        self.set_ctx_summ_freq(mc, summ)?;
        let flags = self.ctx_flags(mc)? | ZIP_PPMD8_FLAG_RESCALED;
        self.set_ctx_flags(mc, flags)?;
        self.found_state = self.ctx_stats(mc)?;
        Ok(())
    }

    fn make_esc_freq(&mut self, num_masked: u32) -> Result<(ZipPpmdSeeRef, u32), ZipError> {
        let mc = self.min_ctx;
        let num_stats = u32::from(self.ctx_num_stats(mc)?);
        if num_stats == 0xFF {
            return Ok((ZipPpmdSeeRef::Dummy, 1));
        }
        let row_value = self.ns2_indx[(num_stats + 2) as usize];
        let row = usize::from(row_value)
            .checked_sub(3)
            .ok_or_else(zip_ppmd_corrupt)?;
        let suffix = self.ctx_suffix(mc)?;
        if suffix == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let index = usize::from(self.ctx_summ_freq(mc)? > 11 * (num_stats + 1))
            + 2 * usize::from(2 * num_stats < u32::from(self.ctx_num_stats(suffix)?) + num_masked)
            + usize::from(self.ctx_flags(mc)?);
        if row >= 24 || index >= 32 {
            return Err(zip_ppmd_corrupt());
        }
        let entry = &mut self.see[row][index];
        let summ = u32::from(entry.summ);
        let r = summ >> entry.shift;
        entry.summ = (summ - r) as u16;
        Ok((ZipPpmdSeeRef::Table(row, index), r + u32::from(r == 0)))
    }

    fn see_mut(&mut self, reference: ZipPpmdSeeRef) -> &mut ZipPpmdSee {
        match reference {
            ZipPpmdSeeRef::Dummy => &mut self.dummy_see,
            ZipPpmdSeeRef::Table(row, index) => &mut self.see[row][index],
        }
    }

    fn next_context(&mut self) -> Result<(), ZipError> {
        let c = self.state_succ(self.found_state)?;
        if self.order_fall == 0 && c >= self.units_start {
            self.max_ctx = c;
            self.min_ctx = c;
            Ok(())
        } else {
            self.update_model()
        }
    }

    fn update1(&mut self) -> Result<(), ZipError> {
        let s = self.found_state;
        let freq = self.state_freq(s)? + 4;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.set_ctx_summ_freq(self.min_ctx, summ.wrapping_add(4))?;
        self.set_state_freq(s, freq)?;
        let prev = s
            .checked_sub(ZIP_PPMD8_STATE_SIZE)
            .ok_or_else(zip_ppmd_corrupt)?;
        if freq > self.state_freq(prev)? {
            self.swap_states(s, prev)?;
            self.found_state = prev;
            if freq > ZIP_PPMD8_MAX_FREQ {
                self.rescale()?;
            }
        }
        self.next_context()
    }

    fn update1_0(&mut self) -> Result<(), ZipError> {
        let s = self.found_state;
        let freq = self.state_freq(s)?;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.prev_success = u32::from(2 * freq >= summ);
        self.run_length += self.prev_success as i32;
        self.set_ctx_summ_freq(self.min_ctx, summ.wrapping_add(4))?;
        let freq = freq + 4;
        self.set_state_freq(s, freq)?;
        if freq > ZIP_PPMD8_MAX_FREQ {
            self.rescale()?;
        }
        self.next_context()
    }

    fn update2(&mut self) -> Result<(), ZipError> {
        let s = self.found_state;
        let freq = self.state_freq(s)? + 4;
        self.run_length = self.init_rl;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.set_ctx_summ_freq(self.min_ctx, summ.wrapping_add(4))?;
        self.set_state_freq(s, freq)?;
        if freq > ZIP_PPMD8_MAX_FREQ {
            self.rescale()?;
        }
        self.update_model()
    }

    fn get_bin_summ(&mut self) -> Result<(usize, usize), ZipError> {
        let mc = self.min_ctx;
        let suffix = self.ctx_suffix(mc)?;
        if suffix == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let freq = self.state_freq(zip_ppmd_add(mc, 2)?)?;
        if freq == 0 {
            return Err(zip_ppmd_corrupt());
        }
        let row = usize::from(self.ns2_indx[(freq - 1) as usize]);
        if row >= 25 {
            return Err(zip_ppmd_corrupt());
        }
        let suffix_stats = u32::from(self.ctx_num_stats(suffix)?);
        let run_bits = ((self.run_length >> 26) & 0x20) as u32;
        let index = self.prev_success
            + run_bits
            + u32::from(self.ns2bs_indx[suffix_stats as usize])
            + u32::from(self.ctx_flags(mc)?);
        if index > 63 {
            return Err(zip_ppmd_corrupt());
        }
        Ok((row, index as usize))
    }

    // -- range coder ---------------------------------------------------------

    fn rc_init(&mut self, reader: &mut ZipPpmd8Reader<'_>) -> Result<(), ZipError> {
        self.rc_low = 0;
        self.rc_range = u32::MAX;
        self.rc_code = 0;
        for _ in 0..4 {
            let byte = reader.read_byte()?;
            self.rc_code = (self.rc_code << 8) | u32::from(byte);
        }
        if self.rc_code == u32::MAX {
            return Err(zip_ppmd_corrupt());
        }
        Ok(())
    }

    fn rc_normalize(&mut self, reader: &mut ZipPpmd8Reader<'_>) -> Result<(), ZipError> {
        loop {
            if self.rc_low ^ self.rc_low.wrapping_add(self.rc_range) >= ZIP_PPMD8_RC_TOP {
                if self.rc_range >= ZIP_PPMD8_RC_BOT {
                    return Ok(());
                }
                self.rc_range = 0u32.wrapping_sub(self.rc_low) & (ZIP_PPMD8_RC_BOT - 1);
            }
            let byte = reader.read_byte()?;
            self.rc_code = (self.rc_code << 8) | u32::from(byte);
            self.rc_range <<= 8;
            self.rc_low <<= 8;
        }
    }

    fn rc_decode(&mut self, start: u32, size: u32) {
        let shift = start.wrapping_mul(self.rc_range);
        self.rc_low = self.rc_low.wrapping_add(shift);
        self.rc_code = self.rc_code.wrapping_sub(shift);
        self.rc_range = self.rc_range.wrapping_mul(size);
    }

    fn rc_decode_final(
        &mut self,
        start: u32,
        size: u32,
        reader: &mut ZipPpmd8Reader<'_>,
    ) -> Result<(), ZipError> {
        self.rc_decode(start, size);
        self.rc_normalize(reader)
    }

    fn rc_threshold(&mut self, total: u32) -> Result<u32, ZipError> {
        if total == 0 {
            return Err(zip_ppmd_corrupt());
        }
        self.rc_range /= total;
        if self.rc_range == 0 {
            return Err(zip_ppmd_corrupt());
        }
        Ok(self.rc_code / self.rc_range)
    }

    /// Decode one symbol: `Ok(Some(byte))` for a data byte, `Ok(None)` for
    /// the end marker (an escape to the root context).
    fn decode_symbol(&mut self, reader: &mut ZipPpmd8Reader<'_>) -> Result<Option<u8>, ZipError> {
        let mut char_mask = [true; 256];
        if self.ctx_num_stats(self.min_ctx)? != 0 {
            let mut summ_freq = self.ctx_summ_freq(self.min_ctx)?;
            if summ_freq > self.rc_range {
                summ_freq = self.rc_range;
            }
            let threshold = self.rc_threshold(summ_freq)?;
            let hi_cnt = threshold;
            let mut count = i64::from(threshold);
            let stats = self.ctx_stats(self.min_ctx)?;
            let mut s = stats;
            count -= i64::from(self.state_freq(s)?);
            if count < 0 {
                let freq = self.state_freq(s)?;
                self.rc_decode_final(0, freq, reader)?;
                self.found_state = s;
                let sym = self.state_sym(s)?;
                self.update1_0()?;
                return Ok(Some(sym));
            }
            self.prev_success = 0;
            let num_stats = u32::from(self.ctx_num_stats(self.min_ctx)?);
            for _ in 0..num_stats {
                s = zip_ppmd_add(s, ZIP_PPMD8_STATE_SIZE)?;
                count -= i64::from(self.state_freq(s)?);
                if count < 0 {
                    let freq = self.state_freq(s)?;
                    let start = i64::from(hi_cnt) - count - i64::from(freq);
                    let start = u32::try_from(start).map_err(|_| zip_ppmd_corrupt())?;
                    self.rc_decode_final(start, freq, reader)?;
                    self.found_state = s;
                    let sym = self.state_sym(s)?;
                    self.update1()?;
                    return Ok(Some(sym));
                }
            }
            if hi_cnt >= summ_freq {
                return Err(zip_ppmd_corrupt());
            }
            let hi_cnt =
                u32::try_from(i64::from(hi_cnt) - count).map_err(|_| zip_ppmd_corrupt())?;
            self.rc_decode(hi_cnt, summ_freq - hi_cnt);
            let count_states = self.ctx_state_count(self.min_ctx)?;
            for index in 0..count_states {
                let off = zip_ppmd_add(stats, index * ZIP_PPMD8_STATE_SIZE)?;
                char_mask[usize::from(self.state_sym(off)?)] = false;
            }
        } else {
            let s = zip_ppmd_add(self.min_ctx, 2)?;
            let (row, col) = self.get_bin_summ()?;
            let prob = u32::from(self.bin_summ[row][col]);
            let size0 = (self.rc_range >> 14).wrapping_mul(prob);
            let mean = (prob + (1 << (ZIP_PPMD8_PERIOD_BITS - 2))) >> ZIP_PPMD8_PERIOD_BITS;
            let updated = prob.wrapping_sub(mean);
            if self.rc_code < size0 {
                self.bin_summ[row][col] = (updated + (1 << ZIP_PPMD8_INT_BITS)) as u16;
                self.rc_range = size0;
                self.rc_normalize(reader)?;
                let freq = self.state_freq(s)?;
                let next = self.state_succ(s)?;
                let sym = self.state_sym(s)?;
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                self.set_state_freq(s, freq + u32::from(freq < 196))?;
                if self.order_fall == 0 && next >= self.units_start {
                    self.max_ctx = next;
                    self.min_ctx = next;
                } else {
                    self.update_model()?;
                }
                return Ok(Some(sym));
            }
            self.bin_summ[row][col] = updated as u16;
            self.init_esc = u32::from(ZIP_PPMD8_EXP_ESCAPE[(updated >> 10) as usize]);
            self.rc_low = self.rc_low.wrapping_add(size0);
            self.rc_code = self.rc_code.wrapping_sub(size0);
            self.rc_range = (self.rc_range & !(ZIP_PPMD8_BIN_SCALE - 1)).wrapping_sub(size0);
            char_mask[usize::from(self.state_sym(s)?)] = false;
            self.prev_success = 0;
        }

        loop {
            self.rc_normalize(reader)?;
            let mut mc = self.min_ctx;
            let num_masked = u32::from(self.ctx_num_stats(mc)?);
            let mut guard = 0u32;
            loop {
                guard += 1;
                if guard > 128 {
                    return Err(zip_ppmd_corrupt());
                }
                self.order_fall = self.order_fall.wrapping_add(1);
                let suffix = self.ctx_suffix(mc)?;
                if suffix == 0 {
                    return Ok(None);
                }
                mc = suffix;
                if u32::from(self.ctx_num_stats(mc)?) != num_masked {
                    break;
                }
            }
            let stats = self.ctx_stats(mc)?;
            let count_stats = self.ctx_state_count(mc)?;
            let mut hi_cnt = 0u32;
            for index in 0..count_stats {
                let s = zip_ppmd_add(stats, index * ZIP_PPMD8_STATE_SIZE)?;
                if char_mask[usize::from(self.state_sym(s)?)] {
                    hi_cnt = hi_cnt.wrapping_add(self.state_freq(s)?);
                }
            }
            self.min_ctx = mc;
            let (see_ref, esc_freq) = self.make_esc_freq(num_masked)?;
            let freq_sum = esc_freq.wrapping_add(hi_cnt);
            let freq_sum2 = freq_sum.min(self.rc_range);
            let count = self.rc_threshold(freq_sum2)?;
            if count < hi_cnt {
                let hi_saved = count;
                let mut cnt = i64::from(count);
                let mut s = self.ctx_stats(self.min_ctx)?;
                loop {
                    if char_mask[usize::from(self.state_sym(s)?)] {
                        cnt -= i64::from(self.state_freq(s)?);
                    }
                    s = zip_ppmd_add(s, ZIP_PPMD8_STATE_SIZE)?;
                    if cnt < 0 {
                        break;
                    }
                    // The search must land inside this context's states.
                    let offset = s
                        .checked_sub(self.ctx_stats(self.min_ctx)?)
                        .ok_or_else(zip_ppmd_corrupt)?;
                    if offset > count_stats * ZIP_PPMD8_STATE_SIZE {
                        return Err(zip_ppmd_corrupt());
                    }
                }
                s = s
                    .checked_sub(ZIP_PPMD8_STATE_SIZE)
                    .ok_or_else(zip_ppmd_corrupt)?;
                let freq = self.state_freq(s)?;
                let start = i64::from(hi_saved) - cnt - i64::from(freq);
                let start = u32::try_from(start).map_err(|_| zip_ppmd_corrupt())?;
                self.rc_decode_final(start, freq, reader)?;
                self.see_mut(see_ref).update();
                self.found_state = s;
                let sym = self.state_sym(s)?;
                self.update2()?;
                return Ok(Some(sym));
            }
            if count >= freq_sum2 {
                return Err(zip_ppmd_corrupt());
            }
            self.rc_decode(hi_cnt, freq_sum2 - hi_cnt);
            let see = self.see_mut(see_ref);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            let base = self.ctx_stats(self.min_ctx)?;
            let states = self.ctx_state_count(self.min_ctx)?;
            for index in 0..states {
                let off = zip_ppmd_add(base, index * ZIP_PPMD8_STATE_SIZE)?;
                char_mask[usize::from(self.state_sym(off)?)] = false;
            }
        }
    }
}

/// Why a ZIP archive could not be parsed or an entry could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZipError {
    /// No end-of-central-directory record matched the end of the input.
    MissingEocd,
    /// A record ended before all of its fields were read.
    Truncated(&'static str),
    /// The central directory offset or size is outside the archive.
    InvalidCentralDirectory,
    /// The archive declares more entries than the parser accepts.
    TooManyEntries(u64),
    /// The Zip64 record the end record points at is missing or malformed.
    InvalidZip64,
    /// An extra field needed for an entry is malformed.
    InvalidExtra(&'static str),
    /// An entry's local header or data lies outside the archive.
    EntryOutOfBounds,
    /// A local file header disagrees with its central directory entry.
    LocalHeaderMismatch,
    /// The entry passed to [`ZipArchive::read`] is not from this archive.
    UnknownEntry,
    /// The entry is traditionally encrypted and needs a password.
    Encrypted,
    /// The password does not match the entry's key check.
    WrongPassword,
    /// The AES authentication code does not match the ciphertext.
    AuthenticationFailed,
    /// The entry is AES-encrypted (WinZip AE-1/AE-2) and needs a password.
    AesEncrypted { vendor_version: u16, strength: u8 },
    /// The entry uses strong encryption, whose format is not public.
    StrongEncryption,
    /// The entry starts on another disk of a spanned archive.
    EntryOnOtherDisk(u32),
    /// There is no decompressor for the entry's method.
    UnsupportedMethod(CompressionMethod),
    /// The entry's sizes contradict each other or its local header.
    SizeMismatch,
    /// The entry's data does not match its declared CRC-32.
    CrcMismatch,
    /// The data descriptor is missing or disagrees with the central directory.
    BadDataDescriptor,
    /// The deflate data is invalid or ends before the stream does.
    InvalidDeflate,
    /// The compressed data is invalid for the entry's method.
    InvalidCompressedData(CompressionMethod),
    /// The LZMA entry header is malformed.
    InvalidLzmaHeader,
    /// The PPMd entry header (its two properties bytes) is malformed.
    InvalidPpmdHeader,
    /// The entry would expand past the extraction limit.
    LimitExceeded,
    /// The writer has no encoder for this compression method.
    UnsupportedWriteMethod(CompressionMethod),
    /// An entry name is empty, contains a NUL, ends a file with `/`, or is
    /// longer than 64 KiB.
    InvalidEntryName,
    /// The archive comment is longer than 64 KiB.
    InvalidArchiveComment,
    /// The writer's entry limit was reached.
    EntryCountExceeded(usize),
    /// An entry is larger than the writer accepts.
    EntrySizeExceeded(u64),
    /// The archive would grow past the writer's limit.
    ArchiveSizeExceeded,
    /// A value does not fit the field being written.
    WriteOverflow,
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZipError::MissingEocd => write!(f, "no end-of-central-directory record found"),
            ZipError::Truncated(context) => write!(f, "the archive is truncated ({context})"),
            ZipError::InvalidCentralDirectory => {
                write!(f, "the central directory is out of bounds")
            }
            ZipError::TooManyEntries(count) => {
                write!(
                    f,
                    "the archive declares {count} entries, more than the parser accepts"
                )
            }
            ZipError::InvalidZip64 => {
                write!(
                    f,
                    "the Zip64 end-of-central-directory record is missing or invalid"
                )
            }
            ZipError::InvalidExtra(context) => write!(f, "invalid extra field ({context})"),
            ZipError::EntryOutOfBounds => write!(f, "an entry points outside the archive"),
            ZipError::LocalHeaderMismatch => {
                write!(
                    f,
                    "a local file header does not match its central directory entry"
                )
            }
            ZipError::UnknownEntry => write!(f, "the entry does not belong to this archive"),
            ZipError::Encrypted => write!(f, "the entry is encrypted and cannot be read"),
            ZipError::WrongPassword => write!(f, "the password is wrong"),
            ZipError::AuthenticationFailed => {
                write!(f, "the encrypted entry failed authentication")
            }
            ZipError::AesEncrypted {
                vendor_version,
                strength,
            } => write!(
                f,
                "the entry is AES-encrypted (AE-{vendor_version}, AES-{}) and cannot be read",
                aes_strength_bits(*strength)
            ),
            ZipError::StrongEncryption => {
                write!(f, "the entry uses strong encryption and cannot be read")
            }
            ZipError::EntryOnOtherDisk(disk) => {
                write!(
                    f,
                    "the entry starts on disk {disk}, which is not in this archive"
                )
            }
            ZipError::UnsupportedMethod(method) => {
                write!(f, "cannot read an entry compressed with {method}")
            }
            ZipError::SizeMismatch => write!(f, "the entry sizes are inconsistent"),
            ZipError::CrcMismatch => write!(f, "the entry data does not match its CRC-32"),
            ZipError::BadDataDescriptor => {
                write!(f, "the data descriptor is missing or inconsistent")
            }
            ZipError::InvalidDeflate => write!(f, "the deflate data is invalid or truncated"),
            ZipError::InvalidCompressedData(method) => {
                write!(f, "the {method} data is invalid or truncated")
            }
            ZipError::InvalidLzmaHeader => write!(f, "the LZMA entry header is invalid"),
            ZipError::InvalidPpmdHeader => write!(f, "the PPMd entry header is invalid"),
            ZipError::LimitExceeded => write!(f, "the entry is larger than the extraction limit"),
            ZipError::UnsupportedWriteMethod(method) => {
                write!(f, "cannot write an entry compressed with {method}")
            }
            ZipError::InvalidEntryName => write!(
                f,
                "an entry name is empty, contains a NUL, ends a file with '/', or is longer than 64 KiB"
            ),
            ZipError::InvalidArchiveComment => {
                write!(f, "the archive comment is longer than 64 KiB")
            }
            ZipError::EntryCountExceeded(limit) => {
                write!(f, "the archive holds more than {limit} entries")
            }
            ZipError::EntrySizeExceeded(limit) => {
                write!(f, "an entry is larger than {limit} bytes")
            }
            ZipError::ArchiveSizeExceeded => {
                write!(f, "the archive is larger than the writer accepts")
            }
            ZipError::WriteOverflow => write!(f, "a value does not fit the field being written"),
        }
    }
}

/// Key size in bits for a WinZip AES strength code (1, 2, 3 for 128, 192,
/// 256).
fn aes_strength_bits(strength: u8) -> u32 {
    match strength {
        1 => 128,
        2 => 192,
        3 => 256,
        _ => 0,
    }
}

impl std::error::Error for ZipError {}

struct Eocd {
    disk_number: u16,
    cd_start_disk: u16,
    entries_on_disk: u16,
    total_entries: u16,
    cd_size: u32,
    cd_offset: u32,
    comment: Vec<u8>,
}

struct Zip64Eocd {
    disk: u32,
    cd_disk: u32,
    entries_on_disk: u64,
    total_entries: u64,
    cd_size: u64,
    cd_offset: u64,
}

fn find_eocd(bytes: &[u8]) -> Result<(usize, Eocd), ZipError> {
    if bytes.len() < 22 {
        return Err(ZipError::MissingEocd);
    }
    let lowest = bytes.len().saturating_sub(22 + usize::from(u16::MAX));
    let mut offset = bytes.len() - 22;
    let mut incomplete_zip64 = false;
    loop {
        if read_u32(bytes, offset) == Some(EOCD_SIGNATURE)
            && let Some(eocd) = parse_eocd(bytes, offset)
        {
            if eocd_is_plausible(bytes, offset, &eocd) {
                return Ok((offset, eocd));
            }
            if needs_zip64(&eocd) && !has_zip64_locator(bytes, offset) {
                incomplete_zip64 = true;
            }
        }
        if offset == lowest {
            break;
        }
        offset -= 1;
    }
    if incomplete_zip64 {
        Err(ZipError::InvalidZip64)
    } else {
        Err(ZipError::MissingEocd)
    }
}

fn parse_eocd(bytes: &[u8], offset: usize) -> Option<Eocd> {
    let mut reader = Reader::at(bytes, offset)?;
    if reader.u32()? != EOCD_SIGNATURE {
        return None;
    }
    let disk_number = reader.u16()?;
    let cd_start_disk = reader.u16()?;
    let entries_on_disk = reader.u16()?;
    let total_entries = reader.u16()?;
    let cd_size = reader.u32()?;
    let cd_offset = reader.u32()?;
    let comment_length = usize::from(reader.u16()?);
    let comment = reader.take(comment_length)?.to_vec();
    if reader.remaining() != 0 {
        return None;
    }
    Some(Eocd {
        disk_number,
        cd_start_disk,
        entries_on_disk,
        total_entries,
        cd_size,
        cd_offset,
        comment,
    })
}

/// A candidate EOCD must be followed by exactly its comment, and its central
/// directory must fit before it. This rejects the signature appearing inside
/// arbitrary data, including inside the real archive comment.
fn eocd_is_plausible(bytes: &[u8], offset: usize, eocd: &Eocd) -> bool {
    if needs_zip64(eocd) {
        return has_zip64_locator(bytes, offset);
    }
    u64::from(eocd.cd_offset)
        .checked_add(u64::from(eocd.cd_size))
        .is_some_and(|end| end <= offset as u64)
}

/// Whether an end record's fields are the saturated values that a Zip64
/// record replaces.
fn needs_zip64(eocd: &Eocd) -> bool {
    eocd.disk_number == u16::MAX
        || eocd.cd_start_disk == u16::MAX
        || eocd.entries_on_disk == u16::MAX
        || eocd.total_entries == u16::MAX
        || eocd.cd_size == u32::MAX
        || eocd.cd_offset == u32::MAX
}

fn has_zip64_locator(bytes: &[u8], eocd_offset: usize) -> bool {
    eocd_offset
        .checked_sub(20)
        .and_then(|offset| read_u32(bytes, offset))
        == Some(ZIP64_LOCATOR_SIGNATURE)
}

fn parse_zip64_eocd(bytes: &[u8], eocd_offset: usize) -> Result<Zip64Eocd, ZipError> {
    let locator_offset = eocd_offset.checked_sub(20).ok_or(ZipError::InvalidZip64)?;
    let mut locator = Reader::at(bytes, locator_offset).ok_or(ZipError::InvalidZip64)?;
    if locator.u32() != Some(ZIP64_LOCATOR_SIGNATURE) {
        return Err(ZipError::InvalidZip64);
    }
    let _locator_disk = locator.u32().ok_or(ZipError::InvalidZip64)?;
    let record_offset = locator.u64().ok_or(ZipError::InvalidZip64)?;
    let _total_disks = locator.u32().ok_or(ZipError::InvalidZip64)?;

    let record_offset = usize::try_from(record_offset).map_err(|_| ZipError::InvalidZip64)?;
    let mut record = Reader::at(bytes, record_offset).ok_or(ZipError::InvalidZip64)?;
    if record.u32() != Some(ZIP64_EOCD_SIGNATURE) {
        return Err(ZipError::InvalidZip64);
    }
    let record_size = record.u64().ok_or(ZipError::InvalidZip64)?;
    if record_size < 44 {
        return Err(ZipError::InvalidZip64);
    }
    let _version_made = record.u16().ok_or(ZipError::InvalidZip64)?;
    let _version_needed = record.u16().ok_or(ZipError::InvalidZip64)?;
    let disk = record.u32().ok_or(ZipError::InvalidZip64)?;
    let cd_disk = record.u32().ok_or(ZipError::InvalidZip64)?;
    let entries_on_disk = record.u64().ok_or(ZipError::InvalidZip64)?;
    let total_entries = record.u64().ok_or(ZipError::InvalidZip64)?;
    let cd_size = record.u64().ok_or(ZipError::InvalidZip64)?;
    let cd_offset = record.u64().ok_or(ZipError::InvalidZip64)?;

    let record_size = usize::try_from(record_size).map_err(|_| ZipError::InvalidZip64)?;
    let record_end = record_offset
        .checked_add(12)
        .and_then(|end| end.checked_add(record_size))
        .ok_or(ZipError::InvalidZip64)?;
    if record_end > locator_offset {
        return Err(ZipError::InvalidZip64);
    }

    Ok(Zip64Eocd {
        disk,
        cd_disk,
        entries_on_disk,
        total_entries,
        cd_size,
        cd_offset,
    })
}

/// The offset of the central directory when the end record is valid.
fn central_directory_offset(bytes: &[u8]) -> Option<usize> {
    let (eocd_offset, eocd) = find_eocd(bytes).ok()?;
    let offset = if needs_zip64(&eocd) {
        parse_zip64_eocd(bytes, eocd_offset).ok()?.cd_offset
    } else {
        u64::from(eocd.cd_offset)
    };
    usize::try_from(offset).ok()
}

/// One entry rebuilt from a local file header by [`ZipArchive::recover`].
struct LocalEntry {
    entry: ZipEntry,
    /// Where the entry's data ends and the scan resumes.
    data_end: usize,
    warnings: Vec<String>,
}

fn parse_local_entry(bytes: &[u8], offset: usize, limit: usize) -> Option<LocalEntry> {
    let mut reader = Reader::at(bytes, offset)?;
    if reader.u32()? != LOCAL_SIGNATURE {
        return None;
    }
    let version_needed = reader.u16()?;
    let flags = reader.u16()?;
    let method = CompressionMethod::from_u16(reader.u16()?);
    let dos_time = reader.u16()?;
    let dos_date = reader.u16()?;
    let mut crc32 = reader.u32()?;
    let compressed_32 = reader.u32()?;
    let uncompressed_32 = reader.u32()?;
    let name_length = reader.u16()?;
    let extra_length = reader.u16()?;
    let name_bytes = reader.take(usize::from(name_length))?.to_vec();
    let extra_bytes = reader.take(usize::from(extra_length))?.to_vec();
    let data_start = reader.position();

    let extras = parse_extra_fields(&extra_bytes, &name_bytes);
    let mut compressed_size = u64::from(compressed_32);
    let mut uncompressed_size = u64::from(uncompressed_32);
    if (compressed_32 == u32::MAX || uncompressed_32 == u32::MAX)
        && let Some(field) = find_extra(&extra_bytes, EXTRA_ZIP64)
    {
        let mut zip64 = Reader::new(field);
        if uncompressed_32 == u32::MAX {
            uncompressed_size = zip64.u64()?;
        }
        if compressed_32 == u32::MAX {
            compressed_size = zip64.u64()?;
        }
    }

    let name = match extras.unicode_path.as_deref() {
        Some(path) => path.to_string(),
        None => decode_name(&name_bytes, flags),
    };

    // A masked header (bit 13) hides the sizes as a data descriptor does.
    let has_descriptor = flags & 0x0008 != 0 || flags & 0x2000 != 0;
    let mut warnings = Vec::new();
    let mut size_from_scan = false;
    let mut truncated = false;

    let data_end = if has_descriptor || compressed_size == 0 {
        size_from_scan = true;
        let next = find_next_header(bytes, data_start, limit)
            .or_else(|| find_next_header(bytes, data_start, bytes.len()))
            .unwrap_or(bytes.len());
        let mut end = next;
        if has_descriptor {
            if let Some(descriptor) = data_descriptor_before(bytes, data_start, next) {
                end = descriptor.start;
                crc32 = descriptor.crc32;
                compressed_size = descriptor.compressed_size;
                uncompressed_size = descriptor.uncompressed_size;
            } else {
                compressed_size = (next - data_start) as u64;
            }
        } else {
            compressed_size = (next - data_start) as u64;
        }
        end
    } else {
        let length = usize::try_from(compressed_size).ok()?;
        let declared_end = data_start.checked_add(length)?;
        truncated = declared_end > bytes.len();
        declared_end.min(bytes.len())
    };

    if compressed_size > MAX_RECOVERED_ENTRY_SIZE as u64
        || data_end.saturating_sub(data_start) > MAX_RECOVERED_ENTRY_SIZE
    {
        return None;
    }

    if truncated {
        warnings.push(format!(
            "entry '{name}': data is truncated ({} of {compressed_size} bytes available)",
            data_end - data_start
        ));
    }
    if size_from_scan && data_end > data_start {
        warnings.push(format!(
            "entry '{name}': size was recovered by scanning; the CRC-32 is not verified"
        ));
    }

    Some(LocalEntry {
        entry: ZipEntry {
            name,
            raw_name: name_bytes,
            version_made_by: 0,
            version_needed,
            flags,
            method,
            dos_time,
            dos_date,
            modified_unix: dos_to_unix(dos_date, dos_time),
            crc32,
            compressed_size,
            uncompressed_size,
            disk_number: 0,
            internal_attributes: 0,
            external_attributes: 0,
            local_header_offset: offset as u64,
            comment: String::new(),
            extras,
            recovered: true,
        },
        data_end,
        warnings,
    })
}

/// The fields of a local file header that extraction needs.
struct LocalHeader<'a> {
    flags: u16,
    method: u16,
    dos_time: u16,
    compressed_32: u32,
    uncompressed_32: u32,
    name: &'a [u8],
    /// Where the entry's data starts, after the name and extra field.
    data_start: usize,
    zip64_compressed: Option<u64>,
    zip64_uncompressed: Option<u64>,
}

impl LocalHeader<'_> {
    /// The local sizes, resolving saturated fields through the Zip64 extra
    /// field. A field is `None` when it is saturated but the extra field does
    /// not provide it.
    fn sizes(&self) -> (Option<u64>, Option<u64>) {
        let mut compressed = Some(u64::from(self.compressed_32));
        let mut uncompressed = Some(u64::from(self.uncompressed_32));
        if self.compressed_32 == u32::MAX {
            compressed = self.zip64_compressed;
        }
        if self.uncompressed_32 == u32::MAX {
            uncompressed = self.zip64_uncompressed;
        }
        (compressed, uncompressed)
    }
}

fn parse_local_header(data: &[u8], offset: u64) -> Result<LocalHeader<'_>, ZipError> {
    let offset = usize::try_from(offset).map_err(|_| ZipError::EntryOutOfBounds)?;
    let mut reader = Reader::at(data, offset).ok_or(ZipError::EntryOutOfBounds)?;
    if reader.u32() != Some(LOCAL_SIGNATURE) {
        return Err(ZipError::LocalHeaderMismatch);
    }
    let _version_needed = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let flags = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let method = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let dos_time = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let _date = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let _crc = reader
        .u32()
        .ok_or(ZipError::Truncated("local file header"))?;
    let compressed_32 = reader
        .u32()
        .ok_or(ZipError::Truncated("local file header"))?;
    let uncompressed_32 = reader
        .u32()
        .ok_or(ZipError::Truncated("local file header"))?;
    let name_length = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let extra_length = reader
        .u16()
        .ok_or(ZipError::Truncated("local file header"))?;
    let name = reader
        .take(usize::from(name_length))
        .ok_or(ZipError::Truncated("local file header"))?;
    let extra = reader
        .take(usize::from(extra_length))
        .ok_or(ZipError::Truncated("local file header"))?;
    let data_start = reader.position();

    // The local Zip64 field holds the uncompressed size, then the compressed
    // size, for the fields that are saturated.
    let mut zip64 = Reader::new(find_extra(extra, EXTRA_ZIP64).unwrap_or(&[]));
    let mut zip64_uncompressed = None;
    let mut zip64_compressed = None;
    if uncompressed_32 == u32::MAX {
        zip64_uncompressed = zip64.u64();
    }
    if compressed_32 == u32::MAX {
        zip64_compressed = zip64.u64();
    }

    Ok(LocalHeader {
        flags,
        method,
        dos_time,
        compressed_32,
        uncompressed_32,
        name,
        data_start,
        zip64_compressed,
        zip64_uncompressed,
    })
}

/// Compare the local header's sizes with the central directory's, where the
/// local header records them. A data descriptor or a masked header makes the
/// local values meaningless, and a saturated field without its Zip64 value is
/// left unchecked rather than guessed at.
fn check_local_sizes(local: &LocalHeader<'_>, entry: &ZipEntry) -> Result<(), ZipError> {
    if entry.has_data_descriptor() || entry.has_masked_header() {
        return Ok(());
    }
    let (compressed, uncompressed) = local.sizes();
    if compressed.is_some_and(|value| value != entry.compressed_size)
        || uncompressed.is_some_and(|value| value != entry.uncompressed_size)
    {
        return Err(ZipError::SizeMismatch);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Descriptor {
    start: usize,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
}

/// A data descriptor ending right before `next`, when its compressed size
/// agrees with the data that precedes it.
fn data_descriptor_before(bytes: &[u8], data_start: usize, next: usize) -> Option<Descriptor> {
    const LAYOUTS: [(usize, bool, bool); 4] = [
        (16, true, false),
        (12, false, false),
        (24, true, true),
        (20, false, true),
    ];
    for (width, signed, wide) in LAYOUTS {
        if next < data_start.saturating_add(width) {
            continue;
        }
        let start = next - width;
        let Some(mut reader) = Reader::at(bytes, start) else {
            continue;
        };
        if signed && reader.u32() != Some(DATA_DESCRIPTOR_SIGNATURE) {
            continue;
        }
        let Some(crc32) = reader.u32() else {
            continue;
        };
        let compressed_size = if wide {
            reader.u64()
        } else {
            reader.u32().map(u64::from)
        };
        let Some(compressed_size) = compressed_size else {
            continue;
        };
        let uncompressed_size = if wide {
            reader.u64()
        } else {
            reader.u32().map(u64::from)
        };
        let Some(uncompressed_size) = uncompressed_size else {
            continue;
        };
        if compressed_size == (start - data_start) as u64 {
            return Some(Descriptor {
                start,
                crc32,
                compressed_size,
                uncompressed_size,
            });
        }
    }
    None
}

/// The offset of the next local header, central directory or end record.
fn find_next_header(bytes: &[u8], start: usize, limit: usize) -> Option<usize> {
    let mut position = start;
    while position + 4 <= limit {
        match read_u32(bytes, position) {
            Some(LOCAL_SIGNATURE)
            | Some(CENTRAL_SIGNATURE)
            | Some(EOCD_SIGNATURE)
            | Some(ZIP64_EOCD_SIGNATURE)
            | Some(ZIP64_LOCATOR_SIGNATURE) => return Some(position),
            _ => position += 1,
        }
    }
    None
}

fn parse_central_entry(reader: &mut Reader<'_>) -> Result<ZipEntry, ZipError> {
    if reader.u32() != Some(CENTRAL_SIGNATURE) {
        return Err(ZipError::InvalidCentralDirectory);
    }
    let version_made_by = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let version_needed = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let flags = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let method = CompressionMethod::from_u16(
        reader
            .u16()
            .ok_or(ZipError::Truncated("central directory entry"))?,
    );
    let dos_time = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let dos_date = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let crc32 = reader
        .u32()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let compressed_32 = reader
        .u32()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let uncompressed_32 = reader
        .u32()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let name_length = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let extra_length = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let comment_length = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let disk_16 = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let internal_attributes = reader
        .u16()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let external_attributes = reader
        .u32()
        .ok_or(ZipError::Truncated("central directory entry"))?;
    let local_offset_32 = reader
        .u32()
        .ok_or(ZipError::Truncated("central directory entry"))?;

    let name_bytes = reader
        .take(usize::from(name_length))
        .ok_or(ZipError::Truncated("central directory entry"))?
        .to_vec();
    let extra_bytes = reader
        .take(usize::from(extra_length))
        .ok_or(ZipError::Truncated("central directory entry"))?
        .to_vec();
    let comment_bytes = reader
        .take(usize::from(comment_length))
        .ok_or(ZipError::Truncated("central directory entry"))?;

    let mut extras = parse_extra_fields(&extra_bytes, &name_bytes);

    let mut compressed_size = u64::from(compressed_32);
    let mut uncompressed_size = u64::from(uncompressed_32);
    let mut local_header_offset = u64::from(local_offset_32);
    let mut disk_number = u32::from(disk_16);
    let needs_zip64 = compressed_32 == u32::MAX
        || uncompressed_32 == u32::MAX
        || local_offset_32 == u32::MAX
        || disk_16 == u16::MAX;
    if let Some(field) = find_extra(&extra_bytes, EXTRA_ZIP64) {
        extras.zip64 = true;
        let mut zip64 = Reader::new(field);
        if uncompressed_32 == u32::MAX {
            uncompressed_size = zip64
                .u64()
                .ok_or(ZipError::InvalidExtra("Zip64 uncompressed size"))?;
        }
        if compressed_32 == u32::MAX {
            compressed_size = zip64
                .u64()
                .ok_or(ZipError::InvalidExtra("Zip64 compressed size"))?;
        }
        if local_offset_32 == u32::MAX {
            local_header_offset = zip64
                .u64()
                .ok_or(ZipError::InvalidExtra("Zip64 local header offset"))?;
        }
        if disk_16 == u16::MAX {
            disk_number = zip64
                .u32()
                .ok_or(ZipError::InvalidExtra("Zip64 disk number"))?;
        }
    } else if needs_zip64 {
        return Err(ZipError::InvalidExtra("missing Zip64 field"));
    }

    let name = match extras.unicode_path.as_deref() {
        Some(path) => path.to_string(),
        None => decode_name(&name_bytes, flags),
    };
    let comment = decode_name(comment_bytes, flags);

    Ok(ZipEntry {
        name,
        raw_name: name_bytes,
        version_made_by,
        version_needed,
        flags,
        method,
        dos_time,
        dos_date,
        modified_unix: dos_to_unix(dos_date, dos_time),
        crc32,
        compressed_size,
        uncompressed_size,
        disk_number,
        internal_attributes,
        external_attributes,
        local_header_offset,
        comment,
        extras,
        recovered: false,
    })
}

fn parse_extra_fields(data: &[u8], raw_name: &[u8]) -> ZipExtras {
    let mut extras = ZipExtras::default();
    let mut reader = Reader::new(data);
    while reader.remaining() >= 4 {
        let Some(id) = reader.u16() else { break };
        let Some(size) = reader.u16() else { break };
        let Some(field) = reader.take(usize::from(size)) else {
            break;
        };
        match id {
            EXTRA_ZIP64 => extras.zip64 = true,
            EXTRA_NTFS => {
                if extras.ntfs.is_none() {
                    extras.ntfs = parse_ntfs_times(field);
                }
            }
            EXTRA_EXTENDED_TIMESTAMP => {
                if extras.extended_timestamp.is_none() {
                    extras.extended_timestamp = parse_extended_timestamp(field);
                }
            }
            EXTRA_UNICODE_PATH => {
                if extras.unicode_path.is_none() {
                    extras.unicode_path = parse_unicode_path(field, raw_name);
                }
            }
            EXTRA_UNIX_UID_GID => {
                if extras.unix_ownership.is_none() {
                    extras.unix_ownership = parse_unix_ownership(field);
                }
            }
            EXTRA_AES if extras.aes.is_none() => {
                extras.aes = parse_aes_extra(field);
            }
            _ => {}
        }
    }
    extras
}

fn find_extra(data: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut reader = Reader::new(data);
    while reader.remaining() >= 4 {
        let id = reader.u16()?;
        let size = reader.u16()?;
        let field = reader.take(usize::from(size))?;
        if id == wanted {
            return Some(field);
        }
    }
    None
}

fn parse_ntfs_times(data: &[u8]) -> Option<NtfsTimes> {
    let mut reader = Reader::new(data);
    reader.u32()?; // reserved
    let mut times = None;
    while reader.remaining() >= 4 {
        let tag = reader.u16()?;
        let size = reader.u16()?;
        let field = reader.take(usize::from(size))?;
        if tag == 1 && field.len() >= 24 {
            let mut values = Reader::new(field);
            times = Some(NtfsTimes {
                mtime: values.u64()?,
                atime: values.u64()?,
                ctime: values.u64()?,
            });
        }
    }
    times
}

fn parse_extended_timestamp(data: &[u8]) -> Option<ExtendedTimestamp> {
    let mut reader = Reader::new(data);
    let flags = reader.u8()?;
    let mut timestamp = ExtendedTimestamp::default();
    if flags & 1 != 0 {
        timestamp.mtime = reader.u32().map(i64::from);
    }
    if flags & 2 != 0 {
        timestamp.atime = reader.u32().map(i64::from);
    }
    if flags & 4 != 0 {
        timestamp.ctime = reader.u32().map(i64::from);
    }
    Some(timestamp)
}

fn parse_unicode_path(data: &[u8], raw_name: &[u8]) -> Option<String> {
    let mut reader = Reader::new(data);
    let version = reader.u8()?;
    let name_crc = reader.u32()?;
    if version != 1 || name_crc != crc32fast::hash(raw_name) {
        return None;
    }
    let name = reader.take(reader.remaining())?;
    std::str::from_utf8(name).ok().map(str::to_string)
}

fn parse_unix_ownership(data: &[u8]) -> Option<UnixOwnership> {
    let mut reader = Reader::new(data);
    if reader.u8()? != 1 {
        return None;
    }
    let uid_size = reader.u8()?;
    let uid = read_le_number(reader.take(usize::from(uid_size))?)?;
    let gid_size = reader.u8()?;
    let gid = read_le_number(reader.take(usize::from(gid_size))?)?;
    Some(UnixOwnership {
        uid: Some(uid),
        gid: Some(gid),
    })
}

fn read_le_number(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut value = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        value |= u32::from(byte) << (8 * index);
    }
    Some(value)
}

fn parse_aes_extra(data: &[u8]) -> Option<AesExtra> {
    let mut reader = Reader::new(data);
    let vendor_version = reader.u16()?;
    let vendor_id = reader.take(2)?;
    let strength = reader.u8()?;
    let compression_method = reader.u16()?;
    Some(AesExtra {
        vendor_version,
        vendor_id: String::from_utf8_lossy(vendor_id).into_owned(),
        strength,
        compression_method,
    })
}

fn decode_name(bytes: &[u8], flags: u16) -> String {
    if flags & 0x0800 != 0 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        TextEncoding::ExtendedAscii.decode(bytes)
    }
}

fn decode_comment(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => TextEncoding::ExtendedAscii.decode(bytes),
    }
}

/// DOS date and time as Unix seconds. DOS timestamps have no time zone, so
/// they are interpreted as UTC; the conversion is the inverse of `gmtime`.
fn dos_to_unix(date: u16, time: u16) -> Option<i64> {
    let day = i64::from(date & 0x1F);
    let month = i64::from((date >> 5) & 0x0F);
    let year = i64::from(date >> 9) + 1980;
    let second = i64::from(time & 0x1F) * 2;
    let minute = i64::from((time >> 5) & 0x3F);
    let hour = i64::from(time >> 11);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month as u32, day as u32);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = i64::from((month + 9) % 12);
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

fn filetime_to_unix(filetime: u64) -> i64 {
    if filetime >= FILETIME_UNIX_EPOCH {
        ((filetime - FILETIME_UNIX_EPOCH) / FILETIME_TICKS_PER_SECOND) as i64
    } else {
        -(((FILETIME_UNIX_EPOCH - filetime) / FILETIME_TICKS_PER_SECOND) as i64)
    }
}

fn check_data_descriptor(data: &[u8], offset: usize, entry: &ZipEntry) -> Result<(), ZipError> {
    let has_signature = read_u32(data, offset) == Some(DATA_DESCRIPTOR_SIGNATURE);
    let layouts: &[(bool, bool)] = if has_signature {
        &[(true, false), (true, true), (false, false), (false, true)]
    } else {
        &[(false, false), (false, true)]
    };
    if layouts
        .iter()
        .any(|&(signature, wide)| descriptor_matches(data, offset, entry, signature, wide))
    {
        Ok(())
    } else {
        Err(ZipError::BadDataDescriptor)
    }
}

fn descriptor_matches(
    data: &[u8],
    offset: usize,
    entry: &ZipEntry,
    has_signature: bool,
    wide: bool,
) -> bool {
    let Some(mut reader) = Reader::at(data, offset) else {
        return false;
    };
    if has_signature && reader.u32() != Some(DATA_DESCRIPTOR_SIGNATURE) {
        return false;
    }
    let Some(crc) = reader.u32() else {
        return false;
    };
    let Some(compressed) = (if wide {
        reader.u64()
    } else {
        reader.u32().map(u64::from)
    }) else {
        return false;
    };
    let Some(uncompressed) = (if wide {
        reader.u64()
    } else {
        reader.u32().map(u64::from)
    }) else {
        return false;
    };
    crc == entry.crc32
        && compressed == entry.compressed_size
        && uncompressed == entry.uncompressed_size
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes = data.get(offset..end)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// A bounds-checked cursor over a byte slice: every read either advances
/// within the slice or returns `None`.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, position: 0 }
    }

    fn at(data: &'a [u8], position: usize) -> Option<Self> {
        (position <= data.len()).then_some(Reader { data, position })
    }

    fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(length)?;
        let slice = self.data.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|bytes| {
            u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ])
        })
    }
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// The most entries [`ZipWriter`] accepts, matching the parser's own limit so
/// that everything it writes can be read back.
pub const MAX_WRITE_ENTRIES: usize = 1_000_000;

/// The largest single entry [`ZipWriter`] accepts: 256 MiB, the parser's
/// default extraction ceiling.
pub const MAX_WRITE_ENTRY_SIZE: u64 = MAX_ENTRY_SIZE as u64;

/// The largest archive [`ZipWriter`] produces: 8 GiB.
pub const MAX_WRITE_ARCHIVE_SIZE: u64 = 8 * 1024 * 1024 * 1024;

/// A DOS timestamp as ZIP stores it. ZIP timestamps carry no time zone, and
/// [`ZipArchive`] reads them as UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DosTimestamp {
    pub date: u16,
    pub time: u16,
}

impl DosTimestamp {
    /// 1980-01-01 00:00:00, the earliest date a DOS timestamp represents and
    /// the writer's default, so equal input produces equal output.
    pub const DEFAULT: DosTimestamp = DosTimestamp {
        date: (1 << 5) | 1,
        time: 0,
    };
}

impl Default for DosTimestamp {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Options for a whole [`ZipWriter`] archive.
#[derive(Clone, Debug)]
pub struct ZipWriterOptions {
    /// The timestamp of every entry unless an entry overrides it.
    pub timestamp: DosTimestamp,
    /// How file entries are compressed: stored or deflate. Directory entries
    /// are always stored.
    pub method: CompressionMethod,
    /// Write sizes and CRC in a data descriptor after the data (flag bit 3)
    /// instead of the local header.
    pub data_descriptor: bool,
    /// Include the signature in data descriptors; only meaningful with
    /// [`ZipWriterOptions::data_descriptor`].
    pub descriptor_signature: bool,
    /// Store sizes and offsets in Zip64 fields even when they fit in 32 bits,
    /// and write the Zip64 end record. Exercises the Zip64 layout on small
    /// archives.
    pub force_zip64: bool,
    /// The archive comment, at most 64 KiB.
    pub comment: String,
}

impl Default for ZipWriterOptions {
    fn default() -> Self {
        ZipWriterOptions {
            timestamp: DosTimestamp::DEFAULT,
            method: CompressionMethod::Stored,
            data_descriptor: false,
            descriptor_signature: true,
            force_zip64: false,
            comment: String::new(),
        }
    }
}

/// Per-entry overrides for [`ZipWriter::add_file_with`]. The default uses the
/// writer's settings.
#[derive(Clone, Copy, Debug, Default)]
pub struct ZipFileOptions {
    /// Compression for this entry; `None` uses the writer's method.
    pub method: Option<CompressionMethod>,
    /// Timestamp for this entry; `None` uses the writer's timestamp.
    pub timestamp: Option<DosTimestamp>,
    /// Write a data descriptor for this entry; `None` uses the writer's
    /// setting.
    pub data_descriptor: Option<bool>,
}

/// One entry recorded while writing, kept for the central directory.
struct WrittenEntry {
    raw_name: Vec<u8>,
    flags: u16,
    method: CompressionMethod,
    dos_time: u16,
    dos_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    external_attributes: u32,
    version_needed: u16,
    zip64_uncompressed: bool,
    zip64_compressed: bool,
    zip64_offset: bool,
}

/// Builds a ZIP archive from entries.
///
/// Entries are added in order and the archive is produced by
/// [`ZipWriter::finish`]. Output is deterministic: no clock is read, and the
/// default timestamp is fixed ([`DosTimestamp::DEFAULT`]); caller-chosen
/// timestamps are the only variation.
///
/// Every entry is checked against [`MAX_WRITE_ENTRIES`],
/// [`MAX_WRITE_ENTRY_SIZE`] and [`MAX_WRITE_ARCHIVE_SIZE`], and every field
/// write goes through a checked cursor, so a caller error becomes a
/// [`ZipError`] instead of a panic or a wrapped length.
///
/// # Example
///
/// ```
/// use hexcraft::zip::{ZipArchive, ZipWriter};
///
/// let mut writer = ZipWriter::new();
/// writer.add_file("hello.txt", b"hello world").unwrap();
/// writer.add_dir("logs").unwrap();
/// let bytes = writer.finish().unwrap();
///
/// let archive = ZipArchive::parse(&bytes).unwrap();
/// assert_eq!(archive.entries().len(), 2);
/// assert_eq!(
///     archive.read(archive.entry_by_name("hello.txt").unwrap()).unwrap(),
///     b"hello world"
/// );
/// ```
pub struct ZipWriter {
    options: ZipWriterOptions,
    entries: Vec<WrittenEntry>,
    out: ByteWriter,
}

impl ZipWriter {
    pub fn new() -> Self {
        Self::with_options(ZipWriterOptions::default())
    }

    pub fn with_options(options: ZipWriterOptions) -> Self {
        ZipWriter {
            options,
            entries: Vec::new(),
            out: ByteWriter::new(),
        }
    }

    pub fn options(&self) -> &ZipWriterOptions {
        &self.options
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add a file entry, compressed as the writer's options say.
    pub fn add_file(&mut self, name: impl AsRef<str>, data: &[u8]) -> Result<(), ZipError> {
        self.add_file_with(name, data, ZipFileOptions::default())
    }

    /// Add a file entry with per-entry overrides.
    pub fn add_file_with(
        &mut self,
        name: impl AsRef<str>,
        data: &[u8],
        options: ZipFileOptions,
    ) -> Result<(), ZipError> {
        self.add_entry(name.as_ref(), data, options, false)
    }

    /// Add a directory entry. The trailing slash is added when missing.
    pub fn add_dir(&mut self, name: impl AsRef<str>) -> Result<(), ZipError> {
        let name = name.as_ref();
        if name.is_empty() {
            return Err(ZipError::InvalidEntryName);
        }
        let mut directory = String::with_capacity(name.len() + 1);
        directory.push_str(name);
        if !directory.ends_with('/') {
            directory.push('/');
        }
        self.add_entry(&directory, &[], ZipFileOptions::default(), true)
    }

    /// Finish the archive: write the central directory, the Zip64 end record
    /// when needed, and the end-of-central-directory record.
    pub fn finish(mut self) -> Result<Vec<u8>, ZipError> {
        if self.options.comment.len() > usize::from(u16::MAX) {
            return Err(ZipError::InvalidArchiveComment);
        }
        let cd_offset = self.out.len();
        // Take the entries out so the central-directory writer can borrow
        // self mutably while it reads them.
        let entries = std::mem::take(&mut self.entries);
        let entry_count = entries.len() as u64;
        for entry in &entries {
            self.write_central_entry(entry)?;
        }
        let cd_size = self.out.len() - cd_offset;
        let zip64_eocd = self.options.force_zip64
            || entry_count > u64::from(u16::MAX)
            || cd_offset as u64 > u64::from(u32::MAX)
            || cd_size as u64 > u64::from(u32::MAX);

        if zip64_eocd {
            let record_offset = self.out.len() as u64;
            self.out.u32(ZIP64_EOCD_SIGNATURE)?;
            self.out.u64(44)?;
            self.out.u16((3 << 8) | 45)?;
            self.out.u16(45)?;
            self.out.u32(0)?;
            self.out.u32(0)?;
            self.out.u64(entry_count)?;
            self.out.u64(entry_count)?;
            self.out.u64(cd_size as u64)?;
            self.out.u64(cd_offset as u64)?;

            self.out.u32(ZIP64_LOCATOR_SIGNATURE)?;
            self.out.u32(0)?;
            self.out.u64(record_offset)?;
            self.out.u32(1)?;
        }

        self.out.u32(EOCD_SIGNATURE)?;
        self.out.u16(0)?;
        self.out.u16(0)?;
        if zip64_eocd {
            self.out.u16(u16::MAX)?;
            self.out.u16(u16::MAX)?;
            self.out.u32(u32::MAX)?;
            self.out.u32(u32::MAX)?;
        } else {
            let count = u16::try_from(entry_count).map_err(|_| ZipError::WriteOverflow)?;
            self.out.u16(count)?;
            self.out.u16(count)?;
            self.out
                .u32(u32::try_from(cd_size).map_err(|_| ZipError::WriteOverflow)?)?;
            self.out
                .u32(u32::try_from(cd_offset).map_err(|_| ZipError::WriteOverflow)?)?;
        }
        let comment = self.options.comment.as_bytes();
        self.out
            .u16(u16::try_from(comment.len()).map_err(|_| ZipError::InvalidArchiveComment)?)?;
        self.out.bytes(comment)?;
        Ok(self.out.into_inner())
    }

    fn add_entry(
        &mut self,
        name: &str,
        data: &[u8],
        options: ZipFileOptions,
        directory: bool,
    ) -> Result<(), ZipError> {
        if self.entries.len() >= MAX_WRITE_ENTRIES {
            return Err(ZipError::EntryCountExceeded(MAX_WRITE_ENTRIES));
        }
        if !directory && name.ends_with('/') {
            return Err(ZipError::InvalidEntryName);
        }
        let raw_name = validate_entry_name(name)?;
        if data.len() as u64 > MAX_WRITE_ENTRY_SIZE {
            return Err(ZipError::EntrySizeExceeded(MAX_WRITE_ENTRY_SIZE));
        }
        let method = if directory {
            CompressionMethod::Stored
        } else {
            options.method.unwrap_or(self.options.method)
        };
        let compressed = compress_written_entry(method, data)?;
        let timestamp = options.timestamp.unwrap_or(self.options.timestamp);
        let descriptor = options
            .data_descriptor
            .unwrap_or(self.options.data_descriptor);
        let crc32 = crc32fast::hash(data);
        let uncompressed_size = data.len() as u64;
        let compressed_size = compressed.len() as u64;
        let local_header_offset = self.out.len() as u64;
        let name_length = u16::try_from(raw_name.len()).map_err(|_| ZipError::InvalidEntryName)?;

        let zip64_uncompressed =
            self.options.force_zip64 || uncompressed_size > u64::from(u32::MAX);
        let zip64_compressed = self.options.force_zip64 || compressed_size > u64::from(u32::MAX);
        let zip64_offset = self.options.force_zip64 || local_header_offset > u64::from(u32::MAX);
        let zip64 = zip64_uncompressed || zip64_compressed || zip64_offset;

        let mut flags = 0u16;
        if descriptor {
            flags |= 0x0008;
        }
        if !name.is_ascii() {
            flags |= 0x0800;
        }
        let version_needed = if zip64 {
            45
        } else if method == CompressionMethod::Deflate || descriptor {
            20
        } else {
            10
        };

        // The local Zip64 field carries the uncompressed size, then the
        // compressed size, for the fields that are saturated.
        let mut local_zip64 = Vec::new();
        if !descriptor {
            if zip64_uncompressed {
                local_zip64.extend_from_slice(&uncompressed_size.to_le_bytes());
            }
            if zip64_compressed {
                local_zip64.extend_from_slice(&compressed_size.to_le_bytes());
            }
        }
        let mut local_extra = Vec::new();
        if !local_zip64.is_empty() {
            local_extra.extend_from_slice(&EXTRA_ZIP64.to_le_bytes());
            local_extra.extend_from_slice(
                &u16::try_from(local_zip64.len())
                    .map_err(|_| ZipError::WriteOverflow)?
                    .to_le_bytes(),
            );
            local_extra.extend_from_slice(&local_zip64);
        }

        self.out.u32(LOCAL_SIGNATURE)?;
        self.out.u16(version_needed)?;
        self.out.u16(flags)?;
        self.out.u16(method.value())?;
        self.out.u16(timestamp.time)?;
        self.out.u16(timestamp.date)?;
        if descriptor {
            self.out.u32(0)?;
            self.out.u32(0)?;
            self.out.u32(0)?;
        } else {
            self.out.u32(crc32)?;
            if zip64_compressed {
                self.out.u32(u32::MAX)?;
            } else {
                self.out.u32(narrow(compressed_size)?)?;
            }
            if zip64_uncompressed {
                self.out.u32(u32::MAX)?;
            } else {
                self.out.u32(narrow(uncompressed_size)?)?;
            }
        }
        self.out.u16(name_length)?;
        self.out
            .u16(u16::try_from(local_extra.len()).map_err(|_| ZipError::WriteOverflow)?)?;
        self.out.bytes(&raw_name)?;
        self.out.bytes(&local_extra)?;
        self.out.bytes(&compressed)?;

        if descriptor {
            if self.options.descriptor_signature {
                self.out.u32(DATA_DESCRIPTOR_SIGNATURE)?;
            }
            self.out.u32(crc32)?;
            if zip64 {
                self.out.u64(compressed_size)?;
                self.out.u64(uncompressed_size)?;
            } else {
                self.out.u32(narrow(compressed_size)?)?;
                self.out.u32(narrow(uncompressed_size)?)?;
            }
        }

        let external_attributes = if directory {
            (0o040755u32 << 16) | 0x10
        } else {
            0o100644u32 << 16
        };
        self.entries.push(WrittenEntry {
            raw_name,
            flags,
            method,
            dos_time: timestamp.time,
            dos_date: timestamp.date,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            external_attributes,
            version_needed,
            zip64_uncompressed,
            zip64_compressed,
            zip64_offset,
        });
        Ok(())
    }

    fn write_central_entry(&mut self, entry: &WrittenEntry) -> Result<(), ZipError> {
        let mut zip64_values = Vec::new();
        if entry.zip64_uncompressed {
            zip64_values.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        }
        if entry.zip64_compressed {
            zip64_values.extend_from_slice(&entry.compressed_size.to_le_bytes());
        }
        if entry.zip64_offset {
            zip64_values.extend_from_slice(&entry.local_header_offset.to_le_bytes());
        }
        let mut extra = Vec::new();
        if !zip64_values.is_empty() {
            extra.extend_from_slice(&EXTRA_ZIP64.to_le_bytes());
            extra.extend_from_slice(
                &u16::try_from(zip64_values.len())
                    .map_err(|_| ZipError::WriteOverflow)?
                    .to_le_bytes(),
            );
            extra.extend_from_slice(&zip64_values);
        }
        let name_length =
            u16::try_from(entry.raw_name.len()).map_err(|_| ZipError::InvalidEntryName)?;
        let extra_length = u16::try_from(extra.len()).map_err(|_| ZipError::WriteOverflow)?;

        self.out.u32(CENTRAL_SIGNATURE)?;
        self.out.u16((3 << 8) | entry.version_needed)?;
        self.out.u16(entry.version_needed)?;
        self.out.u16(entry.flags)?;
        self.out.u16(entry.method.value())?;
        self.out.u16(entry.dos_time)?;
        self.out.u16(entry.dos_date)?;
        self.out.u32(entry.crc32)?;
        if entry.zip64_compressed {
            self.out.u32(u32::MAX)?;
        } else {
            self.out.u32(narrow(entry.compressed_size)?)?;
        }
        if entry.zip64_uncompressed {
            self.out.u32(u32::MAX)?;
        } else {
            self.out.u32(narrow(entry.uncompressed_size)?)?;
        }
        self.out.u16(name_length)?;
        self.out.u16(extra_length)?;
        self.out.u16(0)?; // entry comment
        self.out.u16(0)?; // disk number start
        self.out.u16(0)?; // internal attributes
        self.out.u32(entry.external_attributes)?;
        if entry.zip64_offset {
            self.out.u32(u32::MAX)?;
        } else {
            self.out.u32(narrow(entry.local_header_offset)?)?;
        }
        self.out.bytes(&entry.raw_name)?;
        self.out.bytes(&extra)?;
        Ok(())
    }
}

impl Default for ZipWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// A name must be non-empty, at most 64 KiB, and free of NUL bytes.
fn validate_entry_name(name: &str) -> Result<Vec<u8>, ZipError> {
    if name.is_empty() || name.len() > usize::from(u16::MAX) || name.contains('\0') {
        return Err(ZipError::InvalidEntryName);
    }
    Ok(name.as_bytes().to_vec())
}

/// A value that is known to fit, narrowed with an error instead of a
/// truncating cast.
fn narrow(value: u64) -> Result<u32, ZipError> {
    u32::try_from(value).map_err(|_| ZipError::WriteOverflow)
}

/// Compress one entry with the writer's supported methods.
fn compress_written_entry(method: CompressionMethod, data: &[u8]) -> Result<Vec<u8>, ZipError> {
    match method {
        CompressionMethod::Stored => Ok(data.to_vec()),
        CompressionMethod::Deflate => Ok(deflate_fixed(data)),
        other => Err(ZipError::UnsupportedWriteMethod(other)),
    }
}

/// An append-only byte buffer that refuses to grow past
/// [`MAX_WRITE_ARCHIVE_SIZE`].
struct ByteWriter {
    data: Vec<u8>,
}

impl ByteWriter {
    fn new() -> Self {
        ByteWriter { data: Vec::new() }
    }

    fn len(&self) -> usize {
        self.data.len()
    }

    fn into_inner(self) -> Vec<u8> {
        self.data
    }

    /// Check that `length` more bytes fit, without wrapping `usize` and
    /// without passing the archive limit.
    fn reserve(&mut self, length: usize) -> Result<(), ZipError> {
        let end = self
            .data
            .len()
            .checked_add(length)
            .ok_or(ZipError::ArchiveSizeExceeded)?;
        if end as u64 > MAX_WRITE_ARCHIVE_SIZE {
            return Err(ZipError::ArchiveSizeExceeded);
        }
        Ok(())
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<(), ZipError> {
        self.reserve(bytes.len())?;
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    fn u16(&mut self, value: u16) -> Result<(), ZipError> {
        self.bytes(&value.to_le_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), ZipError> {
        self.bytes(&value.to_le_bytes())
    }

    fn u64(&mut self, value: u64) -> Result<(), ZipError> {
        self.bytes(&value.to_le_bytes())
    }
}

/// Packs bits LSB-first, the order DEFLATE uses.
struct BitWriter {
    output: Vec<u8>,
    buffer: u64,
    bits: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            output: Vec::new(),
            buffer: 0,
            bits: 0,
        }
    }

    fn write_bits(&mut self, value: u32, count: u32) {
        debug_assert!(count < 32);
        let mask = (1u64 << count) - 1;
        self.buffer |= (u64::from(value) & mask) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.output.push(self.buffer as u8);
            self.buffer >>= 8;
            self.bits -= 8;
        }
    }

    /// Write a Huffman code, which RFC 1951 packs most-significant bit first.
    fn write_huffman(&mut self, code: u16, length: u8) {
        self.write_bits(u32::from(reverse_code(code, length)), u32::from(length));
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.output.push(self.buffer as u8);
        }
        self.output
    }
}

fn reverse_code(code: u16, length: u8) -> u16 {
    let mut reversed = 0u16;
    for index in 0..u32::from(length) {
        reversed = (reversed << 1) | ((code >> index) & 1);
    }
    reversed
}

/// The fixed-Huffman code and length of a literal byte (RFC 1951 §3.2.6).
fn fixed_literal_code(byte: u8) -> (u16, u8) {
    match byte {
        0..=143 => (0x30 + u16::from(byte), 8),
        _ => (0x190 + u16::from(byte - 144), 9),
    }
}

/// Encode `data` as one fixed-Huffman DEFLATE block of literals. There is no
/// match finder, so the output is never smaller than the input, but it is a
/// valid stream for any input and needs no tables.
fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bits = BitWriter::new();
    bits.write_bits(1, 1); // BFINAL
    bits.write_bits(1, 2); // BTYPE 01: fixed Huffman
    for &byte in data {
        let (code, length) = fixed_literal_code(byte);
        bits.write_huffman(code, length);
    }
    bits.write_huffman(0, 7); // end of block, symbol 256
    bits.finish()
}
