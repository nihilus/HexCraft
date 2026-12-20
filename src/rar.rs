//! Read-only RAR4 and RAR5 archive parsing and recovery.
//!
//! [`Rar::parse`] walks an archive held in memory: RAR 4.x blocks with their
//! 16-bit header checksums and DOS timestamps, and RAR 5.x blocks with
//! CRC-32, variable-length integers and an extra area. Entries carry their
//! metadata - name, sizes, CRC-32, timestamps and comments - and stored
//! members can be read through [`Rar::read`]. [`Rar::extract`] additionally
//! decodes compressed members, solid streams included: RAR5 with its delta,
//! x86 and ARM filters, and RAR4 LZ and PPMd streams with the VM filters
//! they queue.
//!
//! [`Rar::parse_volumes`] joins a multi-volume set in order, continuing members
//! that are split across volume boundaries so a stored member reads back as one
//! file. An encrypted archive reports [`Rar::is_encrypted`] and its
//! [`Rar::encryption`] parameters, and encrypted entries refuse to be read
//! unless [`Rar::extract_with_password`] is used to decrypt them.
//!
//! [`Rar::recover`] is meant for damaged archives: it finds the signature at
//! any offset, keeps whatever blocks still check out and resynchronises on the
//! next plausible header after a bad checksum or size, collecting warnings
//! instead of failing.

use std::collections::HashSet;
use std::fmt;

use sha1::{Digest, Sha1};

use crate::luks::{Aes, HashAlgorithm, hmac};

/// RAR 4.x marker: `Rar!` then the format bytes 0x1A 0x07 0x00.
const RAR4_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x00";
/// RAR 5.x marker: the RAR4 prefix with 0x01 0x00 as the format bytes.
const RAR5_SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// Blocks one archive may produce, keeping a hostile archive from forcing an
/// unbounded allocation.
const MAX_ENTRIES: usize = 1_000_000;
/// Total packed entry data one archive may declare.
const MAX_TOTAL_SIZE: u64 = 1 << 32;
/// Longest block header accepted; real headers are far smaller, and the cap
/// bounds the work a resynchronisation scan can be made to do.
const MAX_HEADER_SIZE: usize = 1 << 20;
/// Longest entry name accepted. NTFS allows paths of about 32 KiWCHARs; this
/// is generous and still keeps a hostile header from allocating megabytes.
const MAX_NAME_SIZE: usize = 64 * 1024;
/// Longest comment accepted, so a hostile archive cannot make the parser
/// build an unbounded string.
const MAX_COMMENT_SIZE: usize = 1 << 20;
/// Volumes one set may hold, so a hostile "set" cannot keep the parser busy.
const MAX_VOLUMES: usize = 4096;
/// Largest KDF exponent RAR accepts (the PBKDF2 count is 2 to this power).
const MAX_KDF_EXPONENT: u8 = 24;
/// Warnings one recovery may collect, so hostile input cannot grow them
/// without bound.
const MAX_WARNINGS: usize = 4096;
/// Signature candidates probed while looking for the archive start, so a file
/// full of fake signatures cannot make recovery scan it over and over.
const MAX_START_PROBES: usize = 64;

// RAR 4.x block types.
const RAR4_MARKER: u8 = 0x72;
const RAR4_MAIN: u8 = 0x73;
const RAR4_FILE: u8 = 0x74;
const RAR4_COMMENT: u8 = 0x75;
const RAR4_AV: u8 = 0x76;
const RAR4_SUB: u8 = 0x77;
const RAR4_PROTECT: u8 = 0x78;
const RAR4_SIGN: u8 = 0x79;
const RAR4_SERVICE: u8 = 0x7A;
const RAR4_ENDARC: u8 = 0x7B;

// RAR 4.x header flags.
const RAR4_MAIN_VOLUME: u16 = 0x0001;
const RAR4_MAIN_COMMENT: u16 = 0x0002;
const RAR4_MAIN_LOCK: u16 = 0x0004;
const RAR4_MAIN_SOLID: u16 = 0x0008;
const RAR4_MAIN_ENCRYPTED: u16 = 0x0080;
const RAR4_MAIN_PROTECT: u16 = 0x0040;
const RAR4_MAIN_FIRSTVOLUME: u16 = 0x0100;
const RAR4_FILE_SPLIT_BEFORE: u16 = 0x0001;
const RAR4_FILE_SPLIT_AFTER: u16 = 0x0002;
const RAR4_FILE_ENCRYPTED: u16 = 0x0004;
const RAR4_FILE_COMMENT: u16 = 0x0008;
const RAR4_FILE_SOLID: u16 = 0x0010;
/// Bits 5 to 7 are the dictionary size; all three set marks a directory.
const RAR4_FILE_DIRECTORY: u16 = 0x00E0;
const RAR4_FILE_LARGE: u16 = 0x0100;
const RAR4_FILE_UNICODE: u16 = 0x0200;
const RAR4_FILE_SALT: u16 = 0x0400;
const RAR4_FILE_EXT_TIME: u16 = 0x1000;
/// The block carries a 4-byte data size after its header.
const RAR4_LONG_BLOCK: u16 = 0x8000;

// RAR 4.x end-of-archive flags.
const RAR4_END_NEXT_VOLUME: u16 = 0x0001;
const RAR4_END_DATACRC: u16 = 0x0002;
const RAR4_END_VOLNUMBER: u16 = 0x0008;

// RAR 5.x block types.
const RAR5_MAIN: u64 = 1;
const RAR5_FILE: u64 = 2;
const RAR5_SERVICE: u64 = 3;
const RAR5_ENCRYPTION: u64 = 4;
const RAR5_END: u64 = 5;

// RAR 5.x header flags.
const RAR5_HEADER_EXTRA: u64 = 0x0001;
const RAR5_HEADER_DATA: u64 = 0x0002;
const RAR5_HEADER_SPLIT_BEFORE: u64 = 0x0008;
const RAR5_HEADER_SPLIT_AFTER: u64 = 0x0010;

// RAR 5.x archive flags.
const RAR5_MAIN_VOLUME: u64 = 0x0001;
const RAR5_MAIN_VOLUME_NUMBER: u64 = 0x0002;
const RAR5_MAIN_SOLID: u64 = 0x0004;
const RAR5_MAIN_RECOVERY: u64 = 0x0008;
const RAR5_MAIN_LOCKED: u64 = 0x0010;

// RAR 5.x end-of-archive flags.
const RAR5_END_NEXT_VOLUME: u64 = 0x0001;

// RAR 5.x encryption flags.
const RAR5_ENCRYPTION_CHECK: u64 = 0x0001;
const RAR5_ENCRYPTION_TWEAKED: u64 = 0x0002;

// RAR 5.x file flags.
const RAR5_FILE_DIRECTORY: u64 = 0x0001;
const RAR5_FILE_MTIME: u64 = 0x0002;
const RAR5_FILE_CRC: u64 = 0x0004;

// RAR 5.x extra area record types.
const RAR5_EXTRA_ENCRYPTION: u64 = 1;
const RAR5_EXTRA_HASH: u64 = 2;
const RAR5_EXTRA_TIME: u64 = 3;
const RAR5_EXTRA_REDIRECTION: u64 = 5;

/// The RAR format an archive was written in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RarVersion {
    /// No RAR signature was found.
    #[default]
    Unknown,
    /// RAR 4.x, signature `52 61 72 21 1A 07 00`.
    Rar4,
    /// RAR 5.x, signature `52 61 72 21 1A 07 01 00`.
    Rar5,
}

impl RarVersion {
    pub fn label(self) -> &'static str {
        match self {
            RarVersion::Unknown => "unknown",
            RarVersion::Rar4 => "RAR4",
            RarVersion::Rar5 => "RAR5",
        }
    }
}

impl fmt::Display for RarVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// The compression method recorded for an entry.
///
/// RAR's compression is proprietary, so a compressed entry keeps only its
/// method number; it is never decoded here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarMethod {
    /// No compression: the packed data is the file data.
    Stored,
    /// One of RAR's proprietary compression levels (1 to 5).
    Compressed(u8),
    /// A method this parser does not know.
    Unknown(u8),
}

impl RarMethod {
    fn from_rar4(value: u8) -> Self {
        match value {
            0x30 => RarMethod::Stored,
            0x31..=0x35 => RarMethod::Compressed(value - 0x30),
            other => RarMethod::Unknown(other),
        }
    }

    fn from_rar5(value: u64) -> Self {
        match value {
            0 => RarMethod::Stored,
            1..=5 => RarMethod::Compressed(value as u8),
            other => RarMethod::Unknown(other.min(u64::from(u8::MAX)) as u8),
        }
    }

    pub fn is_stored(self) -> bool {
        self == RarMethod::Stored
    }

    pub fn label(self) -> &'static str {
        match self {
            RarMethod::Stored => "stored",
            RarMethod::Compressed(_) => "compressed",
            RarMethod::Unknown(_) => "unknown",
        }
    }
}

impl fmt::Display for RarMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RarMethod::Stored => f.write_str("stored"),
            RarMethod::Compressed(level) => write!(f, "compressed (method {level})"),
            RarMethod::Unknown(value) => write!(f, "unknown (method {value})"),
        }
    }
}

/// The operating system that created an archive, as recorded per entry.
///
/// RAR4 and RAR5 number their host systems differently; the variants are the
/// decoded meaning, not the raw number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarHostOs {
    MsDos,
    Os2,
    Windows,
    Unix,
    MacOs,
    BeOs,
    WinCe,
    Unknown(u8),
}

impl RarHostOs {
    fn from_rar4(value: u8) -> Self {
        match value {
            0 => RarHostOs::MsDos,
            1 => RarHostOs::Os2,
            2 => RarHostOs::Windows,
            3 => RarHostOs::Unix,
            4 => RarHostOs::MacOs,
            5 => RarHostOs::BeOs,
            6 => RarHostOs::WinCe,
            other => RarHostOs::Unknown(other),
        }
    }

    fn from_rar5(value: u64) -> Self {
        match value {
            0 => RarHostOs::Windows,
            1 => RarHostOs::Unix,
            2 => RarHostOs::MacOs,
            other => RarHostOs::Unknown(other.min(u64::from(u8::MAX)) as u8),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            RarHostOs::MsDos => "MS-DOS",
            RarHostOs::Os2 => "OS/2",
            RarHostOs::Windows => "Windows",
            RarHostOs::Unix => "Unix",
            RarHostOs::MacOs => "Mac OS",
            RarHostOs::BeOs => "BeOS",
            RarHostOs::WinCe => "Windows CE",
            RarHostOs::Unknown(_) => "unknown",
        }
    }
}

impl fmt::Display for RarHostOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RarHostOs::Unknown(value) => write!(f, "unknown ({value})"),
            host => f.write_str(host.label()),
        }
    }
}

/// Encryption parameters recorded by a RAR5 header or extra record.
///
/// Encryption is reported, never undone: RAR's key derivation, its keyed
/// checksums and its compressed payload are specific to the format, so
/// encrypted headers end the walk and encrypted entries refuse to be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RarEncryption {
    /// Encryption version; 0 is AES-256, the only defined one.
    pub version: u64,
    /// Record flags: bit 0 marks a password check value, bit 1 (file data
    /// records only) keyed checksums.
    pub flags: u64,
    /// Binary logarithm of the PBKDF2 iteration count.
    pub kdf_count: u8,
    /// PBKDF2 salt, shared by everything the record covers.
    pub salt: [u8; 16],
    /// CBC initialisation vector; only file data records carry one.
    pub iv: Option<[u8; 16]>,
    /// Password check value, when the record holds one.
    pub check: Option<[u8; 12]>,
}

impl RarEncryption {
    /// PBKDF2-HMAC-SHA256 iterations the record asks for, or `None` when the
    /// exponent is past what RAR accepts.
    pub fn iterations(&self) -> Option<u32> {
        (self.kdf_count <= MAX_KDF_EXPONENT).then(|| 1u32 << self.kdf_count)
    }

    /// Whether the record holds a value that rejects a wrong password.
    pub fn has_password_check(&self) -> bool {
        self.check.is_some()
    }

    /// Whether the file checksums are keyed (file data records only).
    pub fn tweaked_checksums(&self) -> bool {
        self.flags & RAR5_ENCRYPTION_TWEAKED != 0
    }

    fn read(reader: &mut SliceReader<'_>, with_iv: bool) -> Result<Self, RarError> {
        let version = reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 encryption version"))?;
        let flags = reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 encryption flags"))?;
        let kdf_count = reader
            .u8()
            .ok_or(RarError::InvalidHeader("RAR5 encryption KDF count"))?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(
            reader
                .take(16)
                .ok_or(RarError::InvalidHeader("RAR5 encryption salt"))?,
        );
        let mut iv = None;
        if with_iv {
            let mut value = [0u8; 16];
            value.copy_from_slice(
                reader
                    .take(16)
                    .ok_or(RarError::InvalidHeader("RAR5 encryption IV"))?,
            );
            iv = Some(value);
        }
        let mut check = None;
        if flags & RAR5_ENCRYPTION_CHECK != 0 {
            let mut value = [0u8; 12];
            value.copy_from_slice(
                reader
                    .take(12)
                    .ok_or(RarError::InvalidHeader("RAR5 encryption check"))?,
            );
            check = Some(value);
        }
        Ok(RarEncryption {
            version,
            flags,
            kdf_count,
            salt,
            iv,
            check,
        })
    }
}

/// One member of a RAR archive.
///
/// `data_offset` points at the packed data inside the archive the entry was
/// parsed from; [`Rar::read`] returns it only for stored, unencrypted,
/// unsplit entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RarEntry {
    pub name: String,
    pub unpacked_size: u64,
    pub packed_size: u64,
    pub method: RarMethod,
    /// CRC-32 of the unpacked data (0 when the archive records none).
    pub crc: u32,
    /// Whether the archive recorded `crc`; RAR5 makes it optional.
    pub has_crc: bool,
    /// Modification time in Unix seconds, when the archive records one.
    pub mtime: Option<i64>,
    /// Creation time in Unix seconds, when the archive records one.
    pub ctime: Option<i64>,
    /// Last access time in Unix seconds, when the archive records one.
    pub atime: Option<i64>,
    pub is_dir: bool,
    pub is_stored: bool,
    pub is_encrypted: bool,
    /// The entry is compressed with reference to the previous one.
    pub solid: bool,
    /// The entry is one part of a file continued in another volume.
    pub split: bool,
    /// How many volumes the entry was assembled from (1 when it was not
    /// split).
    pub part_count: u32,
    /// Comment attached to the entry (RAR4 file comments).
    pub comment: Option<String>,
    /// Encryption parameters of the entry's data, when it is encrypted.
    pub encryption: Option<RarEncryption>,
    pub host_os: RarHostOs,
    pub data_offset: usize,
    /// RAR5 file hash record: BLAKE2sp of the data when the archive stores
    /// one.
    pub hash: Option<[u8; 32]>,
    /// RAR5 redirection target of a symlink, hard link or file copy.
    pub link_target: Option<String>,
    /// The data continues from the previous volume.
    split_before: bool,
    /// The data continues in the next volume.
    split_after: bool,
}

impl fmt::Display for RarEntry {
    /// One listing line: kind, time, unpacked and packed size, method,
    /// CRC-32, name and comment.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.is_dir { 'd' } else { '-' };
        match self.mtime {
            Some(time) => write!(f, "{kind} {} ", format_unix_time(time))?,
            None => write!(f, "{kind} ------------------- ")?,
        }
        write!(
            f,
            "{:>10} {:>10} {:>10} ",
            self.unpacked_size,
            self.packed_size,
            self.method.label()
        )?;
        if self.has_crc {
            write!(f, "{:08x} ", self.crc)?;
        } else {
            f.write_str("-------- ")?;
        }
        f.write_str(&self.name)?;
        if self.part_count > 1 {
            write!(f, " [{} parts]", self.part_count)?;
        }
        if let Some(comment) = &self.comment {
            write!(f, " # {comment}")?;
        }
        Ok(())
    }
}

/// RAR5 compression parameters of one entry, kept out of the public
/// [`RarEntry`] because only the decoder needs them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EntryInfo {
    /// Sliding dictionary size in bytes (0 when the format records none).
    dictionary_size: u64,
    /// The stream uses the extended distance alphabet of compression
    /// version 1.
    extended_distances: bool,
    /// RAR4 encryption salt recorded by the entry header.
    salt: Option<[u8; 8]>,
}

/// Why a RAR archive could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarError {
    /// The bytes do not start with a RAR4 or RAR5 signature.
    Unrecognized,
    /// A header, name or data region ended before its declared length.
    Truncated(&'static str),
    /// A block header checksum does not match its content.
    BadChecksum,
    /// A header field is malformed or inconsistent.
    InvalidHeader(&'static str),
    /// The archive declares more entries than the parser accepts.
    TooManyEntries,
    /// The archive declares more entry data than the parser accepts.
    TooLarge,
    /// The password does not decrypt the archive headers.
    WrongPassword,
    /// The stream uses a compression feature this parser does not decode.
    Unsupported(&'static str),
}

impl fmt::Display for RarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RarError::Unrecognized => write!(f, "not a RAR archive"),
            RarError::Truncated(context) => write!(f, "the archive is truncated ({context})"),
            RarError::BadChecksum => write!(f, "a header checksum does not match its content"),
            RarError::InvalidHeader(context) => write!(f, "invalid header ({context})"),
            RarError::TooManyEntries => write!(f, "the archive declares too many entries"),
            RarError::TooLarge => write!(f, "the archive declares too much entry data"),
            RarError::WrongPassword => {
                write!(f, "the password does not decrypt the archive headers")
            }
            RarError::Unsupported(feature) => write!(f, "unsupported ({feature})"),
        }
    }
}

impl std::error::Error for RarError {}

/// Why the bytes of an entry cannot be returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarReadError {
    /// The entry does not belong to this archive.
    UnknownEntry,
    /// Directories have no data.
    Directory,
    /// The entry is encrypted.
    Encrypted,
    /// The entry is one part of a file split across volumes.
    Split,
    /// RAR compression is proprietary; only stored entries can be read.
    UnsupportedMethod(RarMethod),
    /// The declared data lies outside the archive bytes.
    OutOfBounds,
    /// The compressed stream is malformed or its decoded data does not match
    /// the checksum the archive records.
    CorruptData,
    /// The entry would expand past the size the parser accepts.
    TooLarge,
    /// The password does not decrypt the data.
    WrongPassword,
}

impl fmt::Display for RarReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RarReadError::UnknownEntry => write!(f, "the entry does not belong to this archive"),
            RarReadError::Directory => write!(f, "a directory has no data"),
            RarReadError::Encrypted => write!(f, "the entry is encrypted"),
            RarReadError::Split => write!(f, "the entry is one part of a split file"),
            RarReadError::UnsupportedMethod(method) => write!(
                f,
                "RAR compression is proprietary and is not decoded here ({method}); only stored entries can be read"
            ),
            RarReadError::OutOfBounds => write!(f, "the entry data lies outside the archive"),
            RarReadError::CorruptData => {
                write!(
                    f,
                    "the compressed stream is malformed or its data does not match its checksum"
                )
            }
            RarReadError::TooLarge => {
                write!(f, "the entry would expand past the size the parser accepts")
            }
            RarReadError::WrongPassword => write!(f, "the password does not decrypt the data"),
        }
    }
}

impl std::error::Error for RarReadError {}

/// A parsed RAR archive.
///
/// The archive owns a copy of the input so entries stay readable after
/// parsing; [`Self::read`] returns slices into it.
#[derive(Clone)]
pub struct Rar {
    version: RarVersion,
    data: Vec<u8>,
    entries: Vec<RarEntry>,
    /// Compression parameters, parallel to `entries`.
    info: Vec<EntryInfo>,
    warnings: Vec<String>,
    encrypted: bool,
    comment: Option<String>,
    volume: bool,
    first_volume: bool,
    volume_number: Option<u64>,
    more_volumes: bool,
    solid: bool,
    locked: bool,
    recovery: bool,
    encryption: Option<RarEncryption>,
}

impl fmt::Debug for Rar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rar")
            .field("version", &self.version)
            .field("entries", &self.entries.len())
            .field("warnings", &self.warnings.len())
            .field("encrypted", &self.encrypted)
            .field("comment", &self.comment)
            .field("volume", &self.volume)
            .field("volume_number", &self.volume_number)
            .field("bytes", &self.data.len())
            .finish()
    }
}

impl fmt::Display for Rar {
    /// A short archive summary followed by one line per entry and the
    /// archive comment.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} archive, {} entries",
            self.version,
            self.entries.len()
        )?;
        if self.encrypted {
            f.write_str(", encrypted")?;
        }
        if self.volume {
            f.write_str(", volume")?;
        }
        writeln!(f)?;
        for entry in &self.entries {
            writeln!(f, "  {entry}")?;
        }
        if let Some(comment) = &self.comment {
            writeln!(f, "comment: {comment}")?;
        }
        Ok(())
    }
}

impl Rar {
    /// Parse a RAR archive held in memory, strictly.
    ///
    /// The signature must be at the start of the input, every block header
    /// must check out and the archive must reach an end block (or an
    /// encryption header, after which headers are encrypted).
    pub fn parse(bytes: &[u8]) -> Result<Rar, RarError> {
        let version = signature_at(bytes, 0).ok_or(RarError::Unrecognized)?;
        let mut walk = Walk::default();
        match version {
            RarVersion::Rar4 => walk4(bytes, 0, &mut walk, true)?,
            RarVersion::Rar5 => walk5(bytes, 0, &mut walk, true)?,
            RarVersion::Unknown => return Err(RarError::Unrecognized),
        }
        if !walk.ended && !walk.encrypted {
            return Err(RarError::Truncated("RAR end block"));
        }
        Ok(walk.into_rar(version, bytes))
    }

    /// Parse a RAR archive whose headers may be encrypted.
    ///
    /// RAR4 and RAR5 encrypted headers are decrypted with `password`; a wrong
    /// password reports [`RarError::WrongPassword`]. Archives with plain
    /// headers parse exactly as with [`Self::parse`].
    pub fn parse_with_password(bytes: &[u8], password: &[u8]) -> Result<Rar, RarError> {
        match signature_at(bytes, 0) {
            Some(RarVersion::Rar5) => {
                if let Some(archive) = Rar::parse_rar5_with_password(bytes, password)? {
                    return Ok(archive);
                }
            }
            Some(RarVersion::Rar4) => {
                if let Some(archive) = Rar::parse_rar4_with_password(bytes, password)? {
                    return Ok(archive);
                }
            }
            _ => {}
        }
        Rar::parse(bytes)
    }

    /// Parse a RAR5 archive with encrypted headers, or `None` when its headers
    /// are not encrypted.
    fn parse_rar5_with_password(bytes: &[u8], password: &[u8]) -> Result<Option<Rar>, RarError> {
        let Ok(header) = Header5::read(bytes, RAR5_SIGNATURE.len()) else {
            return Ok(None);
        };
        if header.head_type != RAR5_ENCRYPTION {
            return Ok(None);
        }
        let mut reader = SliceReader::new(header.fields);
        let encryption = RarEncryption::read(&mut reader, false)?;
        let key = rar5_derive_key(password, &encryption.salt, encryption.kdf_count)
            .ok_or(RarError::WrongPassword)?;
        if !rar5_check_password(&encryption, &key) {
            return Err(RarError::WrongPassword);
        }

        // Decrypt every header in place; data areas stay encrypted and are
        // decrypted per entry with their own records.
        let mut walk = Walk::default();
        walk5_encrypted(bytes, 0, &mut walk, true, password)?;
        Ok(Some(walk.into_rar(RarVersion::Rar5, bytes)))
    }

    /// Parse a RAR4 archive with encrypted headers, or `None` when its headers
    /// are not encrypted.
    fn parse_rar4_with_password(bytes: &[u8], password: &[u8]) -> Result<Option<Rar>, RarError> {
        let Ok(header) = Header4::read(bytes, RAR4_SIGNATURE.len()) else {
            return Ok(None);
        };
        if header.head_type != RAR4_MAIN || header.flags & RAR4_MAIN_ENCRYPTED == 0 {
            return Ok(None);
        }
        let mut walk = Walk::default();
        walk4_encrypted(bytes, 0, &mut walk, true, password)?;
        Ok(Some(walk.into_rar(RarVersion::Rar4, bytes)))
    }

    /// Parse a multi-volume set, volumes in order.
    ///
    /// Every volume must parse cleanly and share the first one's format. A
    /// member whose data continues from one volume into the next is merged
    /// into a single entry whose [`RarEntry::part_count`] says how many
    /// volumes it spanned, and a stored, unencrypted member reads back as one
    /// file through [`Self::read`]. A set that ends while a member continues
    /// keeps that member marked [`RarEntry::split`].
    pub fn parse_volumes(volumes: &[&[u8]]) -> Result<Rar, RarError> {
        let Some(first) = volumes.first() else {
            return Err(RarError::Unrecognized);
        };
        if volumes.len() > MAX_VOLUMES {
            return Err(RarError::TooManyEntries);
        }
        let mut archive = Rar::parse(first)?;
        if volumes.len() > 1 && !archive.volume {
            return Err(RarError::InvalidHeader("RAR volume set"));
        }
        let mut parts: Vec<Option<Vec<(usize, u64)>>> = vec![None; archive.entries.len()];
        for volume in &volumes[1..] {
            let next = Rar::parse(volume)?;
            if next.version != archive.version {
                return Err(RarError::InvalidHeader("RAR volume set format"));
            }
            if !next.volume {
                return Err(RarError::InvalidHeader("RAR volume set"));
            }
            if let (Some(previous), Some(following)) = (archive.volume_number, next.volume_number)
                && following != previous.saturating_add(1)
            {
                return Err(RarError::InvalidHeader("RAR volume order"));
            }
            archive.merge_volume(next, &mut parts)?;
        }
        archive.join_parts(&parts)?;
        Ok(archive)
    }

    /// Absorb the next volume of a set, merging continued members.
    ///
    /// `parts` keeps, per merged entry, the data ranges of its volumes so a
    /// complete stored member can be joined once the whole set is known.
    fn merge_volume(
        &mut self,
        next: Rar,
        parts: &mut Vec<Option<Vec<(usize, u64)>>>,
    ) -> Result<(), RarError> {
        // The per-volume caps do not bound a whole set on their own.
        if self.entries.len().saturating_add(next.entries.len()) > MAX_ENTRIES {
            return Err(RarError::TooManyEntries);
        }
        let base = self.data.len();
        self.data.extend_from_slice(&next.data);
        self.warnings.extend(next.warnings);
        self.encrypted |= next.encrypted;
        self.more_volumes = next.more_volumes;
        self.volume_number = next.volume_number.or(self.volume_number);
        self.locked |= next.locked;
        self.recovery |= next.recovery;
        if self.comment.is_none() {
            self.comment = next.comment;
        }
        if self.encryption.is_none() {
            self.encryption = next.encryption;
        }
        for (mut entry, info) in next.entries.into_iter().zip(next.info) {
            entry.data_offset = entry
                .data_offset
                .checked_add(base)
                .ok_or(RarError::TooLarge)?;
            let continues = self
                .entries
                .last()
                .map(|last| last.split_after && entry.split_before && last.name == entry.name)
                .unwrap_or(false);
            if !continues {
                self.entries.push(entry);
                self.info.push(info);
                parts.push(None);
                continue;
            }
            let index = self.entries.len() - 1;
            self.info[index].dictionary_size =
                self.info[index].dictionary_size.max(info.dictionary_size);
            self.info[index].extended_distances |= info.extended_distances;
            self.info[index].salt = self.info[index].salt.or(info.salt);
            let ranges = parts[index].get_or_insert_with(|| {
                let last = &self.entries[index];
                vec![(last.data_offset, last.packed_size)]
            });
            ranges.push((entry.data_offset, entry.packed_size));
            let comment = entry.comment.take();
            let last = &mut self.entries[index];
            last.packed_size = last.packed_size.saturating_add(entry.packed_size);
            last.unpacked_size = last.unpacked_size.saturating_add(entry.unpacked_size);
            last.part_count = last.part_count.saturating_add(entry.part_count);
            last.split_after = entry.split_after;
            last.split = last.split_before || last.split_after;
            last.ctime = last.ctime.or(entry.ctime);
            last.atime = last.atime.or(entry.atime);
            last.encryption = last.encryption.or(entry.encryption);
            // Only the last part hashes the unpacked data.
            last.hash = entry.hash.or(last.hash);
            if entry.has_crc {
                last.crc = entry.crc;
                last.has_crc = true;
            }
            if last.comment.is_none() {
                last.comment = comment;
            }
        }
        Ok(())
    }

    /// Join the data of complete members assembled from several volumes.
    ///
    /// The joined bytes are appended to the archive buffer and the entry is
    /// pointed at them, so [`Self::read`] keeps returning a slice. Entries
    /// whose data cannot be joined keep the split mark and refuse to be read.
    fn join_parts(&mut self, parts: &[Option<Vec<(usize, u64)>>]) -> Result<(), RarError> {
        let declared = self
            .entries
            .iter()
            .fold(0u64, |total, entry| total.saturating_add(entry.packed_size));
        if declared > MAX_TOTAL_SIZE {
            return Err(RarError::TooLarge);
        }
        for (index, ranges) in parts.iter().enumerate() {
            let Some(ranges) = ranges else {
                continue;
            };
            let (split_after, encrypted, directory) = {
                let entry = &self.entries[index];
                (entry.split_after, entry.is_encrypted, entry.is_dir)
            };
            if split_after || encrypted || directory {
                // An incomplete set stays a fragment, and an encrypted one
                // has nothing contiguous to hand out; reading it reports
                // that.
                if split_after {
                    self.entries[index].split = true;
                }
                continue;
            }
            let mut joined = Vec::new();
            let mut complete = true;
            for &(offset, size) in ranges {
                let end = usize::try_from(size)
                    .ok()
                    .and_then(|size| offset.checked_add(size));
                match end.and_then(|end| self.data.get(offset..end)) {
                    Some(slice) => joined.extend_from_slice(slice),
                    None => {
                        complete = false;
                        break;
                    }
                }
            }
            if !complete {
                self.entries[index].split = true;
                continue;
            }
            let start = self.data.len();
            self.data.extend_from_slice(&joined);
            let entry = &mut self.entries[index];
            entry.data_offset = start;
            entry.packed_size = joined.len() as u64;
            entry.split = false;
        }
        Ok(())
    }

    /// Recover what can be read from possibly damaged input.
    ///
    /// The signature is looked for at any offset, damaged blocks are skipped
    /// with a warning and the walk resynchronises on the next plausible
    /// header, so entries on both sides of the damage are kept. This never
    /// fails: with no signature at all the result is an empty archive of
    /// [`RarVersion::Unknown`] with a warning.
    pub fn recover(bytes: &[u8]) -> Rar {
        // A valid archive parses exactly, so recovery has nothing to repair.
        if let Ok(archive) = Rar::parse(bytes) {
            return archive;
        }
        let mut walk = Walk::default();
        let version = match find_start(bytes) {
            Some((offset, version)) => {
                // Recovery walks report problems as warnings and return Ok.
                let _ = match version {
                    RarVersion::Rar4 => walk4(bytes, offset, &mut walk, false),
                    RarVersion::Rar5 => walk5(bytes, offset, &mut walk, false),
                    RarVersion::Unknown => Ok(()),
                };
                version
            }
            None => {
                walk.warn(0, "no RAR signature found");
                RarVersion::Unknown
            }
        };
        walk.into_rar(version, bytes)
    }

    pub fn version(&self) -> RarVersion {
        self.version
    }

    /// Whether the headers or any entry are encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// The encryption parameters of the archive headers, when they are
    /// encrypted and a RAR5 encryption header describes them.
    pub fn encryption(&self) -> Option<&RarEncryption> {
        self.encryption.as_ref()
    }

    /// Whether the archive is one volume of a multi-volume set.
    pub fn is_volume(&self) -> bool {
        self.volume
    }

    /// Whether this is the first volume of its set; a single archive counts
    /// as its own first volume.
    pub fn is_first_volume(&self) -> bool {
        !self.volume || self.first_volume || self.volume_number.is_none()
    }

    /// Zero-based index of this volume in its set, when the format records
    /// one (the RAR5 main header numbers the second volume 1, the RAR4 end
    /// block numbers the first 0).
    pub fn volume_index(&self) -> Option<u64> {
        self.volume_number
    }

    /// Whether the end block says another volume follows.
    pub fn has_more_volumes(&self) -> bool {
        self.more_volumes
    }

    pub fn is_solid(&self) -> bool {
        self.solid
    }

    /// Whether the archive is locked against changes.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Whether a recovery record is present.
    pub fn has_recovery_record(&self) -> bool {
        self.recovery
    }

    pub fn entries(&self) -> &[RarEntry] {
        &self.entries
    }

    /// The first entry with this exact name.
    pub fn find(&self, name: &str) -> Option<&RarEntry> {
        self.entries.iter().find(|entry| entry.name == name)
    }

    /// Problems met while recovering a damaged archive; empty after a clean
    /// [`Self::parse`].
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The archive comment, when the archive carries an uncompressed one.
    pub fn comment(&self) -> Option<&str> {
        self.comment.as_deref()
    }

    /// The stored bytes of an entry.
    ///
    /// Only stored, unencrypted, unsplit regular entries can be read: RAR
    /// compression is proprietary and is not decoded here. An empty stored
    /// file yields `Ok(&[])`.
    pub fn read(&self, entry: &RarEntry) -> Result<&[u8], RarReadError> {
        let known = self.known_entry(entry)?;
        if known.is_dir {
            return Err(RarReadError::Directory);
        }
        if known.is_encrypted {
            return Err(RarReadError::Encrypted);
        }
        if known.split {
            return Err(RarReadError::Split);
        }
        if !known.is_stored {
            return Err(RarReadError::UnsupportedMethod(known.method));
        }
        let length = usize::try_from(known.packed_size).map_err(|_| RarReadError::OutOfBounds)?;
        let end = known
            .data_offset
            .checked_add(length)
            .ok_or(RarReadError::OutOfBounds)?;
        self.data
            .get(known.data_offset..end)
            .ok_or(RarReadError::OutOfBounds)
    }

    /// Whether the recorded CRC-32 matches the entry's stored data.
    ///
    /// Returns `Ok(true)` when the archive recorded no CRC (there is nothing
    /// to check) and for stored, readable entries whose CRC matches. Entries
    /// that cannot be read report the same error as [`Self::read`].
    pub fn verify(&self, entry: &RarEntry) -> Result<bool, RarReadError> {
        let known = self.known_entry(entry)?;
        if !known.has_crc {
            return Ok(true);
        }
        let data = self.read(entry)?;
        Ok(crc32fast::hash(data) == known.crc)
    }

    /// The unpacked bytes of an entry, decoding compressed data where
    /// feasible.
    ///
    /// Stored entries return their data directly. RAR4 LZ and PPMd and RAR5
    /// compressed entries are decoded, including solid streams: the preceding
    /// members of a solid run are decoded first to rebuild the dictionary.
    /// RAR4 VM filters queued by a stream are applied to the decoded bytes.
    /// Encryption without a password is refused with a typed error. The
    /// recorded CRC-32 is checked whenever the archive has one, so malformed
    /// data is never returned.
    pub fn extract(&self, entry: &RarEntry) -> Result<Vec<u8>, RarReadError> {
        let index = self.entry_index(entry)?;
        let known = &self.entries[index];
        if known.is_dir {
            return Err(RarReadError::Directory);
        }
        if known.is_encrypted {
            return Err(RarReadError::Encrypted);
        }
        if known.split {
            return Err(RarReadError::Split);
        }
        if known.is_stored {
            return self.read(entry).map(<[u8]>::to_vec);
        }
        match self.version {
            RarVersion::Rar5 => self.extract_rar5(index, None),
            RarVersion::Rar4 => self.extract_rar4(index, None),
            RarVersion::Unknown => Err(RarReadError::UnsupportedMethod(known.method)),
        }
    }

    /// The unpacked bytes of an entry decrypted with `password`.
    ///
    /// This is [`Self::extract`] for password-protected entries. RAR5 data is
    /// decrypted with AES-256-CBC after checking the password against the
    /// encryption record; a wrong password reports
    /// [`RarReadError::WrongPassword`]. RAR4 encryption and compression are
    /// not decrypted here, so those entries report
    /// [`RarReadError::UnsupportedMethod`]. Entries without encryption return
    /// the same data as [`Self::extract`].
    pub fn extract_with_password(
        &self,
        entry: &RarEntry,
        password: &[u8],
    ) -> Result<Vec<u8>, RarReadError> {
        let index = self.entry_index(entry)?;
        let known = &self.entries[index];
        if known.is_dir {
            return Err(RarReadError::Directory);
        }
        if known.split {
            return Err(RarReadError::Split);
        }
        if !known.is_encrypted {
            return self.extract(entry);
        }
        match self.version {
            RarVersion::Rar5 => self.extract_rar5(index, Some(password)),
            RarVersion::Rar4 if known.is_stored => self.extract_stored4(index, password),
            RarVersion::Rar4 => self.extract_rar4(index, Some(password)),
            RarVersion::Unknown => Err(RarReadError::UnsupportedMethod(known.method)),
        }
    }

    /// Decode the RAR4 entry at `index`, replaying the solid run before it and
    /// decrypting members with `password` when one is given.
    fn extract_rar4(&self, index: usize, password: Option<&[u8]>) -> Result<Vec<u8>, RarReadError> {
        let mut unpacker = Unpacker4::new(MAX_UNPACKED_SIZE);
        for current in self.solid_run_start(index)..=index {
            let entry = &self.entries[current];
            if entry.is_dir {
                continue;
            }
            if entry.split {
                return Err(RarReadError::Split);
            }
            if entry.is_stored {
                // Stored members bypass the unpacker, so they do not enter
                // the solid dictionary.
                continue;
            }
            let info = self.info[current];
            unpacker.start_entry(entry.solid, info.dictionary_size);
            let packed = self
                .entry_packed_data(entry)
                .ok_or(RarReadError::OutOfBounds)?;
            let packed = match (entry.is_encrypted, password, info.salt) {
                (false, _, _) => packed.to_vec(),
                (true, None, _) => return Err(RarReadError::Encrypted),
                (true, Some(password), salt) => {
                    let key = rar4_derive_key(password, salt.as_ref());
                    rar4_decrypt(&key, packed)?
                }
            };
            let (start, end, filters) = unpacker
                .decode(&packed, entry.unpacked_size, entry.solid)
                .map_err(|error| match error {
                    RarError::Unsupported(_) => RarReadError::UnsupportedMethod(entry.method),
                    RarError::TooLarge => RarReadError::TooLarge,
                    // Without a password check value, a stream that does not
                    // decode is most likely decrypted with the wrong password.
                    _ if entry.is_encrypted => RarReadError::WrongPassword,
                    error => map_unpack_error(error),
                })?;
            let declared =
                usize::try_from(entry.unpacked_size).map_err(|_| RarReadError::TooLarge)?;
            // VM filters transform a copy of the decoded bytes; the window
            // keeps the unfiltered stream for later solid matches.
            let output = if filters.is_empty() {
                unpacker
                    .window()
                    .get(start..start + declared)
                    .ok_or(RarReadError::CorruptData)?
                    .to_vec()
            } else {
                let raw = unpacker
                    .window()
                    .get(start..end)
                    .ok_or(RarReadError::CorruptData)?
                    .to_vec();
                let filtered = unpacker.apply_vm_filters(&raw, start, filters).map_err(
                    |error| match error {
                        RarError::TooLarge => RarReadError::TooLarge,
                        _ if entry.is_encrypted => RarReadError::WrongPassword,
                        error => map_unpack_error(error),
                    },
                )?;
                if filtered.len() != declared {
                    return Err(if entry.is_encrypted {
                        RarReadError::WrongPassword
                    } else {
                        RarReadError::CorruptData
                    });
                }
                filtered
            };
            if entry.has_crc && crc32fast::hash(&output) != entry.crc {
                return Err(if entry.is_encrypted {
                    RarReadError::WrongPassword
                } else {
                    RarReadError::CorruptData
                });
            }
            if current == index {
                return Ok(output);
            }
        }
        Err(RarReadError::UnknownEntry)
    }

    /// Decrypt and return one stored RAR4 entry.
    fn extract_stored4(&self, index: usize, password: &[u8]) -> Result<Vec<u8>, RarReadError> {
        let entry = &self.entries[index];
        let packed = self
            .entry_packed_data(entry)
            .ok_or(RarReadError::OutOfBounds)?;
        let key = rar4_derive_key(password, self.info[index].salt.as_ref());
        let decrypted = rar4_decrypt(&key, packed)?;
        let size = usize::try_from(entry.unpacked_size).map_err(|_| RarReadError::TooLarge)?;
        let output = decrypted
            .get(..size)
            .ok_or(RarReadError::CorruptData)?
            .to_vec();
        if entry.has_crc && crc32fast::hash(&output) != entry.crc {
            return Err(RarReadError::WrongPassword);
        }
        Ok(output)
    }

    /// The packed bytes of an entry, as far as the archive holds them.
    fn entry_packed_data(&self, entry: &RarEntry) -> Option<&[u8]> {
        let size = usize::try_from(entry.packed_size).ok()?;
        self.data
            .get(entry.data_offset..entry.data_offset.checked_add(size)?)
    }

    /// Decode the RAR5 entry at `index`, replaying the solid run before it and
    /// decrypting encrypted members with `password` when one is given.
    fn extract_rar5(&self, index: usize, password: Option<&[u8]>) -> Result<Vec<u8>, RarReadError> {
        let mut unpacker = Unpacker5::new(MAX_UNPACKED_SIZE);
        for current in self.solid_run_start(index)..=index {
            let entry = &self.entries[current];
            if entry.is_dir {
                continue;
            }
            if entry.split {
                return Err(RarReadError::Split);
            }
            if entry.is_stored {
                // Stored members bypass the unpacker in RAR, so they do not
                // enter the solid dictionary.
                if current == index {
                    return self.extract_stored(entry, password);
                }
                continue;
            }
            let info = self.info[current];
            unpacker.start_entry(entry.solid, info.dictionary_size);
            let packed = self
                .entry_packed_data(entry)
                .ok_or(RarReadError::OutOfBounds)?;
            let (packed, hash_key) = match (entry.is_encrypted, password, entry.encryption) {
                (false, _, _) => (packed.to_vec(), None),
                (true, None, _) => return Err(RarReadError::Encrypted),
                (true, Some(password), Some(encryption)) => {
                    let (plain, key) = rar5_decrypt(&encryption, password, packed)?;
                    (plain, Some(key.hash_key))
                }
                (true, Some(_), None) => return Err(RarReadError::CorruptData),
            };
            let (start, _, filters) = unpacker
                .decode(&packed, entry.unpacked_size, info.extended_distances)
                .map_err(map_unpack_error)?;
            let declared =
                usize::try_from(entry.unpacked_size).map_err(|_| RarReadError::TooLarge)?;
            let mut output = unpacker
                .window()
                .get(start..start + declared)
                .ok_or(RarReadError::CorruptData)?
                .to_vec();
            apply_filters(&mut output, start, &filters).map_err(map_unpack_error)?;
            if entry.has_crc {
                let crc = crc32fast::hash(&output);
                let recorded = match (hash_key, entry.encryption) {
                    (Some(hash_key), Some(encryption)) if encryption.tweaked_checksums() => {
                        rar5_tweaked_crc(&hash_key, crc)
                    }
                    _ => crc,
                };
                if recorded != entry.crc {
                    // With encryption the checksum also depends on the key, so
                    // a mismatch is most likely a wrong password.
                    return Err(if entry.is_encrypted {
                        RarReadError::WrongPassword
                    } else {
                        RarReadError::CorruptData
                    });
                }
            }
            if current == index {
                return Ok(output);
            }
        }
        Err(RarReadError::UnknownEntry)
    }

    /// Decrypt and return one stored RAR5 entry.
    fn extract_stored(
        &self,
        entry: &RarEntry,
        password: Option<&[u8]>,
    ) -> Result<Vec<u8>, RarReadError> {
        let packed = self
            .entry_packed_data(entry)
            .ok_or(RarReadError::OutOfBounds)?;
        if !entry.is_encrypted {
            return Ok(packed.to_vec());
        }
        let Some(password) = password else {
            return Err(RarReadError::Encrypted);
        };
        let encryption = entry.encryption.ok_or(RarReadError::CorruptData)?;
        let (decrypted, key) = rar5_decrypt(&encryption, password, packed)?;
        let size = usize::try_from(entry.unpacked_size).map_err(|_| RarReadError::TooLarge)?;
        let output = decrypted
            .get(..size)
            .ok_or(RarReadError::CorruptData)?
            .to_vec();
        if entry.has_crc {
            let crc = crc32fast::hash(&output);
            let recorded = if encryption.tweaked_checksums() {
                rar5_tweaked_crc(&key.hash_key, crc)
            } else {
                crc
            };
            if recorded != entry.crc {
                return Err(RarReadError::WrongPassword);
            }
        }
        Ok(output)
    }

    /// First entry of the solid run ending at `index`: the entry itself when
    /// it is not solid, else the earliest preceding solid entry.
    fn solid_run_start(&self, index: usize) -> usize {
        if !self.entries.get(index).is_some_and(|entry| entry.solid) {
            return index;
        }
        let mut first = index;
        while first > 0 && self.entries[first].solid {
            first -= 1;
        }
        first
    }

    /// The entry of this archive matching `entry` by identity fields.
    fn known_entry(&self, entry: &RarEntry) -> Result<&RarEntry, RarReadError> {
        self.entry_index(entry).map(|index| &self.entries[index])
    }

    /// Index of the entry matching `entry` by identity fields.
    fn entry_index(&self, entry: &RarEntry) -> Result<usize, RarReadError> {
        self.entries
            .iter()
            .position(|candidate| {
                candidate.data_offset == entry.data_offset
                    && candidate.name == entry.name
                    && candidate.packed_size == entry.packed_size
            })
            .ok_or(RarReadError::UnknownEntry)
    }
}

/// Map a decode failure onto the public read error.
fn map_unpack_error(error: RarError) -> RarReadError {
    match error {
        RarError::TooLarge => RarReadError::TooLarge,
        _ => RarReadError::CorruptData,
    }
}

/// State collected while walking an archive, in either mode.
#[derive(Default)]
struct Walk {
    entries: Vec<RarEntry>,
    info: Vec<EntryInfo>,
    warnings: Vec<String>,
    comment: Option<String>,
    encrypted: bool,
    solid: bool,
    ended: bool,
    total: u64,
    /// Data offsets already kept, so a resynchronised walk does not add the
    /// same member twice.
    seen: HashSet<usize>,
    volume: bool,
    first_volume: bool,
    volume_number: Option<u64>,
    more_volumes: bool,
    locked: bool,
    recovery: bool,
    encryption: Option<RarEncryption>,
}

impl Walk {
    fn into_rar(self, version: RarVersion, bytes: &[u8]) -> Rar {
        let encrypted = self.encrypted || self.entries.iter().any(|entry| entry.is_encrypted);
        Rar {
            version,
            data: bytes.to_vec(),
            entries: self.entries,
            info: self.info,
            warnings: self.warnings,
            encrypted,
            comment: self.comment,
            volume: self.volume,
            first_volume: self.first_volume,
            volume_number: self.volume_number,
            more_volumes: self.more_volumes,
            solid: self.solid,
            locked: self.locked,
            recovery: self.recovery,
            encryption: self.encryption,
        }
    }

    /// Keep an entry within the archive's limits. Returns whether the walk
    /// should continue.
    fn push_entry(
        &mut self,
        entry: RarEntry,
        info: EntryInfo,
        strict: bool,
    ) -> Result<bool, RarError> {
        if self.entries.len() >= MAX_ENTRIES {
            if strict {
                return Err(RarError::TooManyEntries);
            }
            self.warn(entry.data_offset, "entry limit reached; ignoring the rest");
            return Ok(false);
        }
        if !strict && !self.seen.insert(entry.data_offset) {
            // The same member was already collected before a resynchronisation.
            return Ok(true);
        }
        if self.total.saturating_add(entry.packed_size) > MAX_TOTAL_SIZE {
            if strict {
                return Err(RarError::TooLarge);
            }
            self.warn(
                entry.data_offset,
                "entry data limit reached; ignoring the rest",
            );
            return Ok(false);
        }
        self.total += entry.packed_size;
        self.entries.push(entry);
        self.info.push(info);
        Ok(true)
    }

    fn warn(&mut self, offset: usize, message: impl fmt::Display) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings
                .push(format!("offset 0x{offset:x}: {message}"));
        } else if self.warnings.len() == MAX_WARNINGS {
            self.warnings
                .push("further warnings suppressed".to_string());
        }
    }
}

// ---------------------------------------------------------------------------
// RAR 4.x
// ---------------------------------------------------------------------------

struct Header4<'a> {
    head_type: u8,
    flags: u16,
    header: &'a [u8],
    end: usize,
}

impl<'a> Header4<'a> {
    fn read(bytes: &'a [u8], offset: usize) -> Result<Header4<'a>, RarError> {
        let start_end = offset
            .checked_add(7)
            .ok_or(RarError::Truncated("RAR4 header"))?;
        let start = bytes
            .get(offset..start_end)
            .ok_or(RarError::Truncated("RAR4 header"))?;
        let head_type = start[2];
        let flags = u16::from_le_bytes([start[3], start[4]]);
        let head_size = usize::from(u16::from_le_bytes([start[5], start[6]]));
        if head_size < 7 {
            return Err(RarError::InvalidHeader("RAR4 header size"));
        }
        if head_size > MAX_HEADER_SIZE {
            return Err(RarError::TooLarge);
        }
        let end = offset
            .checked_add(head_size)
            .ok_or(RarError::Truncated("RAR4 header"))?;
        let header = bytes
            .get(offset..end)
            .ok_or(RarError::Truncated("RAR4 header"))?;
        let stored = u16::from_le_bytes([header[0], header[1]]);
        // RAR4 stores the lower 16 bits of a CRC-32 over the header after
        // the CRC field. Authenticity blocks define their own, narrower scope.
        if !matches!(head_type, RAR4_AV | RAR4_SIGN)
            && crc32fast::hash(&header[2..]) & 0xFFFF != u32::from(stored)
        {
            return Err(RarError::BadChecksum);
        }
        Ok(Header4 {
            head_type,
            flags,
            header,
            end,
        })
    }

    /// The data area size from ADD_SIZE. File headers store the packed size
    /// there, with its high bits in the header, so they use their own field.
    fn add_size(&self) -> Result<u64, RarError> {
        if self.flags & RAR4_LONG_BLOCK == 0 {
            return Ok(0);
        }
        u32_at(self.header, 7)
            .map(u64::from)
            .ok_or(RarError::InvalidHeader("RAR4 add size"))
    }
}

/// The fixed fields of a RAR4 file, old-style or service header.
struct File4 {
    name: String,
    packed_size: u64,
    unpacked_size: u64,
    host_os: RarHostOs,
    crc: u32,
    mtime: Option<i64>,
    ctime: Option<i64>,
    atime: Option<i64>,
    method: RarMethod,
    directory: bool,
    encrypted: bool,
    solid: bool,
    comment: bool,
    split_before: bool,
    split_after: bool,
    salt: Option<[u8; 8]>,
    /// Sliding window size from the dictionary bits.
    window_size: u64,
}

impl File4 {
    fn into_entry(self, data_offset: usize) -> RarEntry {
        RarEntry {
            name: self.name,
            unpacked_size: self.unpacked_size,
            packed_size: self.packed_size,
            method: self.method,
            crc: self.crc,
            has_crc: true,
            mtime: self.mtime,
            ctime: self.ctime,
            atime: self.atime,
            is_dir: self.directory,
            is_stored: self.method.is_stored(),
            is_encrypted: self.encrypted,
            solid: self.solid,
            split: self.split_before || self.split_after,
            part_count: 1,
            comment: None,
            encryption: None,
            host_os: self.host_os,
            data_offset,
            hash: None,
            link_target: None,
            split_before: self.split_before,
            split_after: self.split_after,
        }
    }
}

fn parse_file4(header: &Header4<'_>) -> Result<File4, RarError> {
    let bytes = header.header;
    let flags = header.flags;
    // RAR 1.5 file headers have no host OS byte; anything shorter than the
    // modern fixed part is the 31-byte legacy layout.
    let legacy = bytes.len() < 32;
    if legacy && bytes.len() < 31 {
        return Err(RarError::InvalidHeader("RAR4 file header"));
    }

    let (
        mut packed_size,
        mut unpacked_size,
        host_os,
        crc,
        dos_time,
        method,
        name_size,
        attributes,
        mut name_start,
    ) = if legacy {
        (
            u64::from(u32_at(bytes, 7).ok_or(RarError::InvalidHeader("RAR4 packed size"))?),
            u64::from(u32_at(bytes, 11).ok_or(RarError::InvalidHeader("RAR4 unpacked size"))?),
            RarHostOs::MsDos,
            u32_at(bytes, 15).ok_or(RarError::InvalidHeader("RAR4 file CRC"))?,
            u32_at(bytes, 19).ok_or(RarError::InvalidHeader("RAR4 file time"))?,
            bytes[24],
            usize::from(u16_at(bytes, 25).ok_or(RarError::InvalidHeader("RAR4 name size"))?),
            u32_at(bytes, 27).ok_or(RarError::InvalidHeader("RAR4 attributes"))?,
            31usize,
        )
    } else {
        (
            u64::from(u32_at(bytes, 7).ok_or(RarError::InvalidHeader("RAR4 packed size"))?),
            u64::from(u32_at(bytes, 11).ok_or(RarError::InvalidHeader("RAR4 unpacked size"))?),
            RarHostOs::from_rar4(bytes[15]),
            u32_at(bytes, 16).ok_or(RarError::InvalidHeader("RAR4 file CRC"))?,
            u32_at(bytes, 20).ok_or(RarError::InvalidHeader("RAR4 file time"))?,
            bytes[25],
            usize::from(u16_at(bytes, 26).ok_or(RarError::InvalidHeader("RAR4 name size"))?),
            u32_at(bytes, 28).ok_or(RarError::InvalidHeader("RAR4 attributes"))?,
            32usize,
        )
    };

    if !legacy && flags & RAR4_FILE_LARGE != 0 {
        packed_size |=
            u64::from(u32_at(bytes, 32).ok_or(RarError::InvalidHeader("RAR4 high packed size"))?)
                << 32;
        unpacked_size |=
            u64::from(u32_at(bytes, 36).ok_or(RarError::InvalidHeader("RAR4 high unpacked size"))?)
                << 32;
        name_start += 8;
    }
    let name_end = name_start
        .checked_add(name_size)
        .ok_or(RarError::InvalidHeader("RAR4 file name"))?;
    let name_field = bytes
        .get(name_start..name_end)
        .ok_or(RarError::InvalidHeader("RAR4 file name"))?;
    let name = decode_name4(name_field, flags & RAR4_FILE_UNICODE != 0);

    // SALT and EXT_TIME follow the name.
    let mut position = name_end;
    let mut salt = None;
    if flags & RAR4_FILE_SALT != 0 {
        let end = position
            .checked_add(8)
            .filter(|&end| end <= bytes.len())
            .ok_or(RarError::InvalidHeader("RAR4 salt"))?;
        let mut value = [0u8; 8];
        value.copy_from_slice(&bytes[position..end]);
        salt = Some(value);
        position = end;
    }
    let mut mtime = dos_to_unix((dos_time >> 16) as u16, dos_time as u16);
    let mut ctime = None;
    let mut atime = None;
    if flags & RAR4_FILE_EXT_TIME != 0 {
        (mtime, ctime, atime) = parse_ext_time4(bytes, position, mtime)?;
    }

    // The DOS directory attribute shares its bit with a Unix permission
    // bit, so only trust it on non-Unix hosts.
    let unix_host = matches!(
        host_os,
        RarHostOs::Unix | RarHostOs::BeOs | RarHostOs::MacOs
    );
    let directory = flags & RAR4_FILE_DIRECTORY == RAR4_FILE_DIRECTORY
        || (!unix_host && attributes & 0x10 != 0)
        || attributes & 0o170000 == 0o040000
        || is_dir_name(&name);
    let window_size = if directory {
        0
    } else {
        0x10000u64 << ((flags & 0x00E0) >> 5)
    };
    Ok(File4 {
        directory,
        name,
        packed_size,
        unpacked_size,
        host_os,
        crc,
        mtime,
        method: RarMethod::from_rar4(method),
        encrypted: flags & RAR4_FILE_ENCRYPTED != 0,
        solid: flags & RAR4_FILE_SOLID != 0,
        comment: flags & RAR4_FILE_COMMENT != 0,
        split_before: flags & RAR4_FILE_SPLIT_BEFORE != 0,
        split_after: flags & RAR4_FILE_SPLIT_AFTER != 0,
        ctime,
        atime,
        salt,
        window_size,
    })
}

/// Parse the RAR4 extended time field at `offset` and return the times it
/// refines.
///
/// The field is a 16-bit mode word with one 4-bit group per time, in the order
/// modification, creation, access and archive: bit 3 marks the time present,
/// bit 2 adds a second to the DOS time (which has two-second steps), and the
/// low two bits count the fractional-second bytes that follow. Only second
/// precision is kept, but every byte is consumed so a later field stays
/// aligned. Truncation is a malformed header, not a panic.
fn parse_ext_time4(
    bytes: &[u8],
    offset: usize,
    mtime: Option<i64>,
) -> Result<(Option<i64>, Option<i64>, Option<i64>), RarError> {
    let body = bytes
        .get(offset..)
        .ok_or(RarError::InvalidHeader("RAR4 extended time"))?;
    let mut reader = SliceReader::new(body);
    let modes = reader
        .u16()
        .ok_or(RarError::InvalidHeader("RAR4 extended time"))?;
    let mut times = [mtime, None, None, None];
    for (index, time) in times.iter_mut().enumerate() {
        let mode = u32::from((modes >> ((3 - index) * 4)) & 0x000F);
        if mode & 0x8 == 0 {
            continue;
        }
        if index != 0 {
            let dos = reader
                .u32()
                .ok_or(RarError::InvalidHeader("RAR4 extended time"))?;
            *time = dos_to_unix((dos >> 16) as u16, dos as u16);
        }
        if mode & 0x4 != 0 {
            *time = time.map(|time| time.saturating_add(1));
        }
        let fractional = usize::try_from(mode & 0x3).unwrap_or(0);
        reader
            .take(fractional)
            .ok_or(RarError::InvalidHeader("RAR4 extended time"))?;
    }
    Ok((times[0], times[1], times[2]))
}

fn walk4(bytes: &[u8], start: usize, walk: &mut Walk, strict: bool) -> Result<(), RarError> {
    let mut offset = start.saturating_add(RAR4_SIGNATURE.len());
    // A file header with LHD_COMMENT is followed by its old-style comment
    // block; the flag ties the next type 0x75 block to that entry.
    let mut pending_file_comment = false;
    loop {
        if offset >= bytes.len() {
            if strict {
                return Err(RarError::Truncated("RAR4 header"));
            }
            if !walk.ended {
                walk.warn(offset, "no RAR4 end block");
            }
            return Ok(());
        }
        let header = match Header4::read(bytes, offset) {
            Ok(header) => header,
            Err(error) => {
                if strict {
                    return Err(error);
                }
                walk.warn(offset, error);
                match resync4(bytes, offset + 1) {
                    Some(next) => {
                        offset = next;
                        continue;
                    }
                    None => return Ok(()),
                }
            }
        };
        match walk.handle_header4(
            &header,
            header.end,
            bytes,
            strict,
            &mut pending_file_comment,
            None,
        )? {
            Some(next) => offset = next,
            None => return Ok(()),
        }
    }
}

/// Walk a RAR4 archive whose block headers are encrypted.
///
/// The archive header itself is plaintext and carries the encryption flag;
/// every following block starts with an 8-byte salt and the AES-128-CBC
/// encrypted header. Entry data stays encrypted and is decrypted per entry.
fn walk4_encrypted(
    bytes: &[u8],
    start: usize,
    walk: &mut Walk,
    strict: bool,
    password: &[u8],
) -> Result<(), RarError> {
    let mut offset = start.saturating_add(RAR4_SIGNATURE.len());
    let header = Header4::read(bytes, offset)?;
    if header.head_type != RAR4_MAIN || header.flags & RAR4_MAIN_ENCRYPTED == 0 {
        return Ok(());
    }
    let mut pending_file_comment = false;
    match walk.handle_header4(
        &header,
        header.end,
        bytes,
        strict,
        &mut pending_file_comment,
        Some(password),
    )? {
        Some(next) => offset = next,
        None => return Ok(()),
    }
    loop {
        let (plain, data_start) = match decrypt_header4(bytes, offset, password) {
            Ok(header) => header,
            Err(error) => {
                if strict {
                    return Err(error);
                }
                walk.warn(offset, error);
                return Ok(());
            }
        };
        let header = Header4::read(&plain, 0)?;
        match walk.handle_header4(
            &header,
            data_start,
            bytes,
            strict,
            &mut pending_file_comment,
            Some(password),
        )? {
            Some(next) => offset = next,
            None => return Ok(()),
        }
    }
}

impl Walk {
    /// Handle one RAR4 block whose data area starts at `data_start`.
    ///
    /// Returns the offset after the block, or `None` when the walk ends.
    fn handle_header4(
        &mut self,
        header: &Header4<'_>,
        data_start: usize,
        bytes: &[u8],
        strict: bool,
        pending_file_comment: &mut bool,
        password: Option<&[u8]>,
    ) -> Result<Option<usize>, RarError> {
        match header.head_type {
            RAR4_MAIN => {
                if header.flags & RAR4_MAIN_ENCRYPTED != 0 {
                    self.encrypted = true;
                    // Without a password everything after this header is
                    // unreadable; the encrypted walk decrypts it instead.
                    if password.is_none() {
                        return Ok(None);
                    }
                }
                if header.flags & RAR4_MAIN_SOLID != 0 {
                    self.solid = true;
                }
                if header.flags & RAR4_MAIN_VOLUME != 0 {
                    self.volume = true;
                }
                if header.flags & RAR4_MAIN_FIRSTVOLUME != 0 {
                    self.first_volume = true;
                }
                if header.flags & RAR4_MAIN_LOCK != 0 {
                    self.locked = true;
                }
                if header.flags & RAR4_MAIN_PROTECT != 0 {
                    self.recovery = true;
                }
                if header.flags & RAR4_MAIN_COMMENT != 0 && self.comment.is_none() {
                    self.comment = comment_from_main4(header);
                }
                Ok(Some(data_start))
            }
            RAR4_FILE | RAR4_SERVICE => {
                let file = match parse_file4(header) {
                    Ok(file) => file,
                    Err(error) => {
                        if strict {
                            return Err(error);
                        }
                        self.warn(data_start, error);
                        return Ok(Some(data_start));
                    }
                };
                let packed = match usize::try_from(file.packed_size) {
                    Ok(packed) => packed,
                    Err(_) => {
                        if strict {
                            return Err(RarError::TooLarge);
                        }
                        self.warn(data_start, "entry data is too large");
                        return Ok(None);
                    }
                };
                let data_end = match data_start.checked_add(packed) {
                    Some(end) => end,
                    None => {
                        if strict {
                            return Err(RarError::Truncated("RAR4 entry data"));
                        }
                        self.warn(data_start, "entry data size overflows the input");
                        return Ok(None);
                    }
                };
                if header.head_type == RAR4_SERVICE {
                    if file.name == "RR" {
                        self.recovery = true;
                    }
                    if file.name == "CMT"
                        && file.method.is_stored()
                        && let Some(data) = bytes.get(data_start..data_end.min(bytes.len()))
                    {
                        let plain = match (file.encrypted, password, file.salt) {
                            (false, _, _) => Some(data.to_vec()),
                            (true, Some(password), salt) => {
                                let key = rar4_derive_key(password, salt.as_ref());
                                rar4_decrypt(&key, data).ok()
                            }
                            _ => None,
                        };
                        if let Some(plain) = plain {
                            let size = usize::try_from(file.unpacked_size)
                                .unwrap_or(usize::MAX)
                                .min(plain.len())
                                .min(MAX_COMMENT_SIZE);
                            let text = decode_comment(&plain[..size]);
                            if !text.is_empty() {
                                // A comment subblock after a member is
                                // that member's comment; before any
                                // member it is the archive comment.
                                if let Some(entry) = self.entries.last_mut() {
                                    if entry.comment.is_none() {
                                        entry.comment = Some(text);
                                    }
                                } else if self.comment.is_none() {
                                    self.comment = Some(text);
                                }
                            }
                        }
                    }
                } else {
                    let has_comment = file.comment;
                    let salt = file.salt;
                    let window_size = file.window_size;
                    let mut entry = file.into_entry(data_start);
                    entry.solid |= self.solid;
                    if !self.push_entry(
                        entry,
                        EntryInfo {
                            dictionary_size: window_size,
                            salt,
                            ..EntryInfo::default()
                        },
                        strict,
                    )? {
                        return Ok(None);
                    }
                    *pending_file_comment = has_comment;
                }
                if data_end > bytes.len() {
                    if strict {
                        return Err(RarError::Truncated("RAR4 entry data"));
                    }
                    self.warn(data_start, "entry data extends past the end of the input");
                    return Ok(None);
                }
                Ok(Some(data_end))
            }
            RAR4_ENDARC => {
                self.more_volumes = header.flags & RAR4_END_NEXT_VOLUME != 0;
                if header.flags & RAR4_END_VOLNUMBER != 0 {
                    let mut position = 7usize;
                    if header.flags & RAR4_END_DATACRC != 0 {
                        position = position.saturating_add(4);
                    }
                    self.volume_number = u16_at(header.header, position).map(u64::from);
                }
                self.ended = true;
                Ok(None)
            }
            RAR4_COMMENT => {
                let text = parse_comment4(header);
                if *pending_file_comment {
                    if let (Some(entry), Some(text)) = (self.entries.last_mut(), text)
                        && entry.comment.is_none()
                    {
                        entry.comment = Some(text);
                    }
                } else if self.comment.is_none() {
                    self.comment = text;
                }
                *pending_file_comment = false;
                self.skip_data4(header, data_start, bytes, strict)
            }
            RAR4_MARKER => Ok(Some(data_start)),
            // Authenticity, subblock, recovery and signature blocks, and any
            // type added later: skip the header and its optional data area.
            _ => self.skip_data4(header, data_start, bytes, strict),
        }
    }

    /// Skip a non-file RAR4 block's data area. Returns the next offset, or
    /// `None` when the data area runs past the input and the walk must stop.
    fn skip_data4(
        &mut self,
        header: &Header4<'_>,
        data_start: usize,
        bytes: &[u8],
        strict: bool,
    ) -> Result<Option<usize>, RarError> {
        let end = match header.add_size().and_then(|size| {
            usize::try_from(size)
                .map_err(|_| RarError::TooLarge)
                .and_then(|size| {
                    data_start
                        .checked_add(size)
                        .ok_or(RarError::Truncated("RAR4 block data"))
                })
        }) {
            Ok(end) => end,
            Err(error) => {
                if strict {
                    return Err(error);
                }
                self.warn(data_start, error);
                return Ok(None);
            }
        };
        if end > bytes.len() {
            if strict {
                return Err(RarError::Truncated("RAR4 block data"));
            }
            self.warn(data_start, "block data extends past the end of the input");
            return Ok(None);
        }
        Ok(Some(end))
    }
}

/// The comment embedded in a RAR4 main header (flag 0x0002).
fn comment_from_main4(header: &Header4<'_>) -> Option<String> {
    let mut start = 13usize;
    if header.flags & 0x0200 != 0 {
        start += 1;
    }
    let body = header.header.get(start..)?;
    if body.is_empty() {
        return None;
    }
    // The old-style comment block may be stored inside the main header.
    if body.len() >= 7
        && body[2] == RAR4_COMMENT
        && let Ok(nested) = Header4::read(body, 0)
        && let Some(comment) = parse_comment4(&nested)
    {
        return Some(comment);
    }
    let text = decode_text(body);
    (!text.is_empty()).then_some(text)
}

/// The text of an old-style comment block (type 0x75), when it is stored.
fn parse_comment4(header: &Header4<'_>) -> Option<String> {
    let bytes = header.header;
    let method = *bytes.get(10)?;
    if method != 0x30 {
        // Old comments may be compressed; RAR compression is not decoded.
        return None;
    }
    let text = decode_text(bytes.get(13..)?);
    (!text.is_empty()).then_some(text)
}

/// Whether a RAR4 header at `offset` has a known type, a sane size and the
/// stored checksum, making it a plausible resynchronisation point.
fn plausible4(bytes: &[u8], offset: usize) -> bool {
    match Header4::read(bytes, offset) {
        Ok(header) => matches!(
            header.head_type,
            RAR4_MAIN
                | RAR4_FILE
                | RAR4_SERVICE
                | RAR4_ENDARC
                | RAR4_MARKER
                | RAR4_COMMENT
                | RAR4_SUB
                | RAR4_PROTECT
        ),
        Err(_) => false,
    }
}

fn resync4(bytes: &[u8], from: usize) -> Option<usize> {
    (from.min(bytes.len())..bytes.len()).find(|&offset| plausible4(bytes, offset))
}

/// Decode a RAR4 name field. With the unicode flag the field is the ANSI name,
/// a NUL and an encoded UTF-16 name; see unrar's `EncodeFileName::Decode`.
fn decode_name4(field: &[u8], unicode: bool) -> String {
    if !unicode {
        return String::from_utf8_lossy(field).into_owned();
    }
    let Some(nul) = field.iter().position(|&byte| byte == 0) else {
        return String::from_utf8_lossy(field).into_owned();
    };
    let ansi = &field[..nul];
    let encoded = &field[nul + 1..];
    if encoded.is_empty() {
        return String::from_utf8_lossy(ansi).into_owned();
    }

    let mut units: Vec<u16> = Vec::new();
    let mut position = 1usize;
    let high = encoded[0];
    let mut flags = 0u8;
    let mut flag_bits = 0u32;
    while position < encoded.len() {
        if flag_bits == 0 {
            flags = encoded[position];
            position += 1;
            flag_bits = 8;
        }
        match flags >> 6 {
            0 => {
                let Some(&low) = encoded.get(position) else {
                    break;
                };
                position += 1;
                units.push(u16::from(low));
            }
            1 => {
                let Some(&low) = encoded.get(position) else {
                    break;
                };
                position += 1;
                units.push(u16::from(low) | (u16::from(high) << 8));
            }
            2 => {
                let Some(end) = position.checked_add(2) else {
                    break;
                };
                let Some(pair) = encoded.get(position..end) else {
                    break;
                };
                position = end;
                units.push(u16::from_le_bytes([pair[0], pair[1]]));
            }
            _ => {
                let Some(&length) = encoded.get(position) else {
                    break;
                };
                position += 1;
                if length & 0x80 != 0 {
                    let Some(&correction) = encoded.get(position) else {
                        break;
                    };
                    position += 1;
                    for _ in 0..(usize::from(length & 0x7F) + 2) {
                        let Some(&ansi_byte) = ansi.get(units.len()) else {
                            break;
                        };
                        units.push(
                            u16::from(ansi_byte.wrapping_add(correction)) | (u16::from(high) << 8),
                        );
                    }
                } else {
                    for _ in 0..(usize::from(length) + 2) {
                        let Some(&ansi_byte) = ansi.get(units.len()) else {
                            break;
                        };
                        units.push(u16::from(ansi_byte));
                    }
                }
            }
        }
        flags <<= 2;
        flag_bits -= 2;
    }
    char::decode_utf16(units)
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

// ---------------------------------------------------------------------------
// RAR 5.x
// ---------------------------------------------------------------------------

struct Header5<'a> {
    head_type: u64,
    flags: u64,
    fields: &'a [u8],
    extra: &'a [u8],
    data_size: u64,
    data_start: usize,
}

impl<'a> Header5<'a> {
    fn read(bytes: &'a [u8], offset: usize) -> Result<Header5<'a>, RarError> {
        let crc = u32_at(bytes, offset).ok_or(RarError::Truncated("RAR5 header"))?;
        let covered_start = offset
            .checked_add(4)
            .ok_or(RarError::Truncated("RAR5 header"))?;
        let (header_size, after_size) =
            read_vint(bytes, covered_start).ok_or(RarError::InvalidHeader("RAR5 header size"))?;
        let header_size = usize::try_from(header_size).map_err(|_| RarError::TooLarge)?;
        if header_size == 0 {
            return Err(RarError::InvalidHeader("RAR5 header size"));
        }
        if header_size > MAX_HEADER_SIZE {
            return Err(RarError::TooLarge);
        }
        let header_end = after_size
            .checked_add(header_size)
            .ok_or(RarError::Truncated("RAR5 header"))?;
        // The CRC covers the header size field through the extra area.
        let covered = bytes
            .get(covered_start..header_end)
            .ok_or(RarError::Truncated("RAR5 header"))?;
        if crc32fast::hash(covered) != crc {
            return Err(RarError::BadChecksum);
        }
        let mut reader = SliceReader::new(covered);
        reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 header size"))?;
        let head_type = reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 header type"))?;
        let flags = reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 header flags"))?;
        let extra_size = if flags & RAR5_HEADER_EXTRA != 0 {
            let value = reader
                .vint()
                .ok_or(RarError::InvalidHeader("RAR5 extra area size"))?;
            usize::try_from(value).map_err(|_| RarError::TooLarge)?
        } else {
            0
        };
        let data_size = if flags & RAR5_HEADER_DATA != 0 {
            reader
                .vint()
                .ok_or(RarError::InvalidHeader("RAR5 data size"))?
        } else {
            0
        };
        let fields_start = covered_start
            .checked_add(reader.position())
            .ok_or(RarError::InvalidHeader("RAR5 fields"))?;
        let fields_end = header_end
            .checked_sub(extra_size)
            .ok_or(RarError::InvalidHeader("RAR5 extra area"))?;
        if fields_end < fields_start {
            return Err(RarError::InvalidHeader("RAR5 extra area"));
        }
        Ok(Header5 {
            head_type,
            flags,
            fields: &bytes[fields_start..fields_end],
            extra: &bytes[fields_end..header_end],
            data_size,
            data_start: header_end,
        })
    }
}

/// A parsed RAR5 file or service header.
struct File5 {
    name: String,
    unpacked_size: u64,
    packed_size: u64,
    crc: u32,
    has_crc: bool,
    mtime: Option<i64>,
    ctime: Option<i64>,
    atime: Option<i64>,
    method: RarMethod,
    solid: bool,
    encrypted: bool,
    split_before: bool,
    split_after: bool,
    directory: bool,
    host_os: RarHostOs,
    hash: Option<[u8; 32]>,
    link_target: Option<String>,
    encryption: Option<RarEncryption>,
    info: EntryInfo,
}

impl File5 {
    fn into_entry(self, data_offset: usize) -> RarEntry {
        RarEntry {
            name: self.name,
            unpacked_size: self.unpacked_size,
            packed_size: self.packed_size,
            method: self.method,
            crc: self.crc,
            has_crc: self.has_crc,
            mtime: self.mtime,
            ctime: self.ctime,
            atime: self.atime,
            is_dir: self.directory,
            is_stored: self.method.is_stored(),
            is_encrypted: self.encrypted,
            solid: self.solid,
            split: self.split_before || self.split_after,
            part_count: 1,
            comment: None,
            encryption: self.encryption,
            host_os: self.host_os,
            data_offset,
            hash: self.hash,
            link_target: self.link_target,
            split_before: self.split_before,
            split_after: self.split_after,
        }
    }
}

/// Fields of the extra area this parser understands.
#[derive(Default)]
struct Extra5 {
    /// File data encryption parameters, when the data is encrypted.
    encryption: Option<RarEncryption>,
    /// Modification time in Unix seconds.
    mtime: Option<i64>,
    /// Creation time in Unix seconds.
    ctime: Option<i64>,
    /// Last access time in Unix seconds.
    atime: Option<i64>,
    hash: Option<[u8; 32]>,
    link_target: Option<String>,
}

fn parse_extra5(extra: &[u8]) -> Result<Extra5, RarError> {
    let mut parsed = Extra5::default();
    let mut reader = SliceReader::new(extra);
    while reader.remaining() > 0 {
        let record_size = reader
            .vint()
            .ok_or(RarError::InvalidHeader("RAR5 extra record size"))?;
        let record_size = usize::try_from(record_size).map_err(|_| RarError::TooLarge)?;
        let record = reader
            .take(record_size)
            .ok_or(RarError::InvalidHeader("RAR5 extra record"))?;
        let mut record_reader = SliceReader::new(record);
        let Some(record_type) = record_reader.vint() else {
            continue;
        };
        match record_type {
            RAR5_EXTRA_ENCRYPTION => {
                parsed.encryption = Some(RarEncryption::read(&mut record_reader, true)?);
            }
            RAR5_EXTRA_HASH => {
                let hash_type = record_reader
                    .vint()
                    .ok_or(RarError::InvalidHeader("RAR5 hash type"))?;
                if hash_type == 0 {
                    let data = record_reader
                        .take(32)
                        .ok_or(RarError::InvalidHeader("RAR5 hash data"))?;
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(data);
                    parsed.hash = Some(hash);
                }
            }
            RAR5_EXTRA_TIME => {
                let flags = record_reader
                    .vint()
                    .ok_or(RarError::InvalidHeader("RAR5 time flags"))?;
                let unix = flags & 0x0001 != 0;
                let mut times = [None; 3];
                for (index, present) in [(0usize, 0x0002u64), (1, 0x0004), (2, 0x0008)] {
                    if flags & present != 0 {
                        times[index] = Some(
                            extra_time_value(&mut record_reader, unix)
                                .ok_or(RarError::InvalidHeader("RAR5 file time"))?,
                        );
                    }
                }
                if unix && flags & 0x0010 != 0 {
                    // Nanoseconds follow all time values, one word per time.
                    for time in &times {
                        if time.is_some() {
                            record_reader
                                .u32()
                                .ok_or(RarError::InvalidHeader("RAR5 time nanoseconds"))?;
                        }
                    }
                }
                parsed.mtime = times[0].or(parsed.mtime);
                parsed.ctime = times[1].or(parsed.ctime);
                parsed.atime = times[2].or(parsed.atime);
            }
            RAR5_EXTRA_REDIRECTION => {
                let _kind = record_reader
                    .vint()
                    .ok_or(RarError::InvalidHeader("RAR5 redirection type"))?;
                let _flags = record_reader
                    .vint()
                    .ok_or(RarError::InvalidHeader("RAR5 redirection flags"))?;
                let name_size = record_reader
                    .vint()
                    .ok_or(RarError::InvalidHeader("RAR5 redirection name size"))?;
                let name_size = usize::try_from(name_size).map_err(|_| RarError::TooLarge)?;
                let name = record_reader
                    .take(name_size)
                    .ok_or(RarError::InvalidHeader("RAR5 redirection name"))?;
                parsed.link_target = Some(String::from_utf8_lossy(name).into_owned());
            }
            _ => {}
        }
    }
    Ok(parsed)
}

fn extra_time_value(reader: &mut SliceReader<'_>, unix: bool) -> Option<i64> {
    if unix {
        reader.u32().map(i64::from)
    } else {
        reader.u64().map(filetime_to_unix)
    }
}

fn parse_file5(header: &Header5<'_>, archive_solid: bool) -> Result<File5, RarError> {
    let mut reader = SliceReader::new(header.fields);
    let file_flags = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 file flags"))?;
    let unpacked_size = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 unpacked size"))?;
    let attributes = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 attributes"))?;
    let header_mtime = if file_flags & RAR5_FILE_MTIME != 0 {
        Some(reader.u32().ok_or(RarError::InvalidHeader("RAR5 mtime"))?)
    } else {
        None
    };
    let crc = if file_flags & RAR5_FILE_CRC != 0 {
        Some(
            reader
                .u32()
                .ok_or(RarError::InvalidHeader("RAR5 data CRC"))?,
        )
    } else {
        None
    };
    let compression = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 compression info"))?;
    let host = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 host OS"))?;
    let host_os = RarHostOs::from_rar5(host);
    let name_size = reader
        .vint()
        .ok_or(RarError::InvalidHeader("RAR5 name size"))?;
    let name_size = usize::try_from(name_size).map_err(|_| RarError::TooLarge)?;
    if name_size > MAX_NAME_SIZE {
        return Err(RarError::TooLarge);
    }
    let name = reader
        .take(name_size)
        .ok_or(RarError::InvalidHeader("RAR5 file name"))?;

    let extra = parse_extra5(header.extra)?;
    let name = String::from_utf8_lossy(name).into_owned();
    Ok(File5 {
        directory: file_flags & RAR5_FILE_DIRECTORY != 0
            || (!matches!(host_os, RarHostOs::Unix | RarHostOs::MacOs) && attributes & 0x10 != 0)
            || attributes & 0o170000 == 0o040000
            || is_dir_name(&name),
        name,
        unpacked_size,
        packed_size: header.data_size,
        crc: crc.unwrap_or(0),
        has_crc: crc.is_some(),
        mtime: extra.mtime.or(header_mtime.map(i64::from)),
        ctime: extra.ctime,
        atime: extra.atime,
        method: RarMethod::from_rar5((compression >> 7) & 0x7),
        solid: archive_solid || compression & 0x40 != 0,
        encrypted: extra.encryption.is_some(),
        split_before: header.flags & RAR5_HEADER_SPLIT_BEFORE != 0,
        split_after: header.flags & RAR5_HEADER_SPLIT_AFTER != 0,
        host_os,
        hash: extra.hash,
        link_target: extra.link_target,
        encryption: extra.encryption,
        info: EntryInfo {
            dictionary_size: rar5_dictionary_size(compression),
            extended_distances: rar5_extended_distances(compression),
            salt: None,
        },
    })
}

/// Sliding dictionary size announced by RAR5 compression information.
fn rar5_dictionary_size(compression: u64) -> u64 {
    let version = compression & 0x3F;
    let shift = if version == 0 { 0x0F } else { 0x1F };
    let mut size = 0x20000u64 << ((compression >> 10) & shift);
    if version == 1 {
        size = size.saturating_add(size / 32 * ((compression >> 15) & 0x1F));
    }
    size
}

/// Whether the stream uses the extended distance alphabet: compression
/// version 1 without the flag that marks a RAR5-compatible algorithm.
fn rar5_extended_distances(compression: u64) -> bool {
    compression & 0x3F == 1 && compression & 0x100000 == 0
}

fn parse_encryption5(header: &Header5<'_>) -> Result<RarEncryption, RarError> {
    let mut reader = SliceReader::new(header.fields);
    RarEncryption::read(&mut reader, false)
}

fn walk5(bytes: &[u8], start: usize, walk: &mut Walk, strict: bool) -> Result<(), RarError> {
    let mut offset = start.saturating_add(RAR5_SIGNATURE.len());
    loop {
        if offset >= bytes.len() {
            if strict {
                return Err(RarError::Truncated("RAR5 header"));
            }
            if !walk.ended {
                walk.warn(offset, "no RAR5 end block");
            }
            return Ok(());
        }
        let header = match Header5::read(bytes, offset) {
            Ok(header) => header,
            Err(error) => {
                if strict {
                    return Err(error);
                }
                walk.warn(offset, error);
                match resync5(bytes, offset + 1) {
                    Some(next) => {
                        offset = next;
                        continue;
                    }
                    None => return Ok(()),
                }
            }
        };
        match walk.handle_header5(&header, header.data_start, bytes, strict, None)? {
            Some(next) => offset = next,
            None => return Ok(()),
        }
    }
}

/// Walk a RAR5 archive whose headers are encrypted, decrypting each header
/// with `password`. Entry data stays encrypted and is decrypted per entry.
fn walk5_encrypted(
    bytes: &[u8],
    start: usize,
    walk: &mut Walk,
    strict: bool,
    password: &[u8],
) -> Result<(), RarError> {
    let mut offset = start.saturating_add(RAR5_SIGNATURE.len());
    let header = Header5::read(bytes, offset)?;
    if header.head_type != RAR5_ENCRYPTION {
        return Ok(());
    }
    let mut reader = SliceReader::new(header.fields);
    let encryption = RarEncryption::read(&mut reader, false)?;
    let key = rar5_derive_key(password, &encryption.salt, encryption.kdf_count)
        .ok_or(RarError::WrongPassword)?;
    if !rar5_check_password(&encryption, &key) {
        return Err(RarError::WrongPassword);
    }
    walk.encryption = Some(encryption);
    walk.encrypted = true;
    offset = header.data_start;
    loop {
        let (plain, data_start) = match decrypt_header5(bytes, offset, &key) {
            Ok(header) => header,
            Err(error) => {
                if strict {
                    return Err(error);
                }
                walk.warn(offset, error);
                return Ok(());
            }
        };
        let header = Header5::read(&plain, 0)?;
        match walk.handle_header5(&header, data_start, bytes, strict, Some(password))? {
            Some(next) => offset = next,
            None => return Ok(()),
        }
    }
}

impl Walk {
    /// Handle one RAR5 header whose data area starts at `data_start`.
    ///
    /// Returns the offset after the data area, or `None` when the walk ends.
    fn handle_header5(
        &mut self,
        header: &Header5<'_>,
        data_start: usize,
        bytes: &[u8],
        strict: bool,
        password: Option<&[u8]>,
    ) -> Result<Option<usize>, RarError> {
        let data_end = usize::try_from(header.data_size)
            .ok()
            .and_then(|size| data_start.checked_add(size));
        let Some(data_end) = data_end else {
            if strict {
                return Err(RarError::Truncated("RAR5 entry data"));
            }
            self.warn(data_start, "entry data size overflows the input");
            return Ok(None);
        };

        match header.head_type {
            RAR5_MAIN => {
                let mut reader = SliceReader::new(header.fields);
                match reader.vint() {
                    Some(flags) => {
                        if flags & RAR5_MAIN_SOLID != 0 {
                            self.solid = true;
                        }
                        if flags & RAR5_MAIN_VOLUME != 0 {
                            self.volume = true;
                        }
                        if flags & RAR5_MAIN_RECOVERY != 0 {
                            self.recovery = true;
                        }
                        if flags & RAR5_MAIN_LOCKED != 0 {
                            self.locked = true;
                        }
                        if flags & RAR5_MAIN_VOLUME_NUMBER != 0 {
                            self.volume_number = reader.vint();
                        }
                    }
                    None if strict => {
                        return Err(RarError::InvalidHeader("RAR5 archive flags"));
                    }
                    None => {}
                }
            }
            RAR5_FILE | RAR5_SERVICE => match parse_file5(header, self.solid) {
                Ok(file) => {
                    if header.head_type == RAR5_FILE {
                        let info = file.info;
                        let entry = file.into_entry(data_start);
                        if !self.push_entry(entry, info, strict)? {
                            return Ok(None);
                        }
                    } else if file.name == "CMT" && file.method.is_stored() {
                        if let Some(data) = bytes.get(data_start..data_end.min(bytes.len())) {
                            let plain = match (file.encrypted, password, file.encryption) {
                                (false, _, _) => Some(data.to_vec()),
                                (true, Some(password), Some(encryption)) => {
                                    rar5_decrypt(&encryption, password, data)
                                        .ok()
                                        .map(|(plain, _)| plain)
                                }
                                _ => None,
                            };
                            if let Some(plain) = plain {
                                let size = usize::try_from(file.unpacked_size)
                                    .unwrap_or(usize::MAX)
                                    .min(plain.len())
                                    .min(MAX_COMMENT_SIZE);
                                // A comment is NUL-terminated inside its
                                // padded data area.
                                let text = decode_comment(&plain[..size]);
                                if !text.is_empty() {
                                    self.comment = Some(text);
                                }
                            }
                        }
                    } else if file.name == "RR" {
                        self.recovery = true;
                    }
                }
                Err(error) => {
                    if strict {
                        return Err(error);
                    }
                    self.warn(data_start, error);
                }
            },
            RAR5_ENCRYPTION => {
                match parse_encryption5(header) {
                    Ok(encryption) => self.encryption = Some(encryption),
                    Err(error) => {
                        if strict {
                            return Err(error);
                        }
                        self.warn(data_start, error);
                    }
                }
                // Everything after the encryption header is encrypted.
                self.encrypted = true;
                return Ok(None);
            }
            RAR5_END => {
                if let Some(flags) = SliceReader::new(header.fields).vint() {
                    self.more_volumes = flags & RAR5_END_NEXT_VOLUME != 0;
                }
                self.ended = true;
                return Ok(None);
            }
            _ => {}
        }

        if data_end > bytes.len() {
            if strict {
                return Err(RarError::Truncated("RAR5 entry data"));
            }
            self.warn(data_start, "entry data extends past the end of the input");
            return Ok(None);
        }
        Ok(Some(data_end))
    }
}

/// Whether a RAR5 header at `offset` has a known type, a sane size and a
/// matching CRC-32, making it a plausible resynchronisation point.
fn plausible5(bytes: &[u8], offset: usize) -> bool {
    match Header5::read(bytes, offset) {
        Ok(header) => (RAR5_MAIN..=RAR5_END).contains(&header.head_type),
        Err(_) => false,
    }
}

fn resync5(bytes: &[u8], from: usize) -> Option<usize> {
    (from.min(bytes.len())..bytes.len()).find(|&offset| plausible5(bytes, offset))
}

// ---------------------------------------------------------------------------
// RAR5 decompression
// ---------------------------------------------------------------------------

/// RAR5 main alphabet: literals, length slots, filter and repeat codes.
const RAR5_NC: usize = 306;
/// Base distance alphabet (distances up to 4 GB).
const RAR5_DCB: usize = 64;
/// Extended distance alphabet used by compression version 1.
const RAR5_DCX: usize = 80;
/// Low distance bits alphabet.
const RAR5_LDC: usize = 16;
/// Repeat distance alphabet.
const RAR5_RC: usize = 44;
/// Bit length alphabet.
const RAR5_BC: usize = 20;
/// Code length table without and with the extended distance alphabet.
const RAR5_TABLE_SIZE_BASE: usize = RAR5_NC + RAR5_DCB + RAR5_RC + RAR5_LDC;
const RAR5_TABLE_SIZE_EXTENDED: usize = RAR5_NC + RAR5_DCX + RAR5_RC + RAR5_LDC;
/// Bits resolved by the quick decode table.
const RAR5_QUICK_BITS: usize = 9;
/// Largest filter block any RAR5 stream applies.
const RAR5_MAX_FILTER_BLOCK: usize = 0x400000;
/// Filters one entry may queue before it is treated as hostile.
const RAR5_MAX_FILTERS: usize = 8192;
/// Smallest window the RAR5 decompressor uses.
const RAR5_MIN_WINDOW: usize = 0x40000;
/// Largest unpacked solid stream the decompressor keeps in memory.
const MAX_UNPACKED_SIZE: usize = 1 << 29;

// RAR5 filter types, numbered as the format numbers them.
const RAR5_FILTER_DELTA: u32 = 0;
const RAR5_FILTER_E8: u32 = 1;
const RAR5_FILTER_E8E9: u32 = 2;
const RAR5_FILTER_ARM: u32 = 3;

/// MSB-first bit reader over packed data, mirroring unrar's `BitInput`.
struct BitReader<'a> {
    data: &'a [u8],
    position: usize,
    bit: u32,
    /// Bit position past which reads fail.
    limit: u64,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            position: 0,
            bit: 0,
            limit: data.len() as u64 * 8,
        }
    }

    fn bit_position(&self) -> u64 {
        self.position as u64 * 8 + u64::from(self.bit)
    }

    fn set_limit(&mut self, limit: u64) {
        self.limit = limit.min(self.data.len() as u64 * 8);
    }

    /// The next 16 bits without consuming them. Bits past the data read as
    /// zero, like unrar's padded input buffer.
    fn peek16(&self) -> u16 {
        let byte = |index: usize| self.data.get(index).copied().unwrap_or(0);
        let field = (u32::from(byte(self.position)) << 16)
            | (u32::from(byte(self.position + 1)) << 8)
            | u32::from(byte(self.position + 2));
        ((field >> (8 - self.bit)) & 0xFFFF) as u16
    }

    fn add_bits(&mut self, bits: u32) -> Option<()> {
        let next = self.bit_position().checked_add(u64::from(bits))?;
        if next > self.limit {
            return None;
        }
        let total = bits + self.bit;
        self.position = self.position.checked_add((total >> 3) as usize)?;
        self.bit = total & 7;
        Some(())
    }

    fn next_bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.position)?;
        let bit = u32::from((byte >> (7 - self.bit)) & 1);
        self.add_bits(1)?;
        Some(bit)
    }

    /// `count` bits (at most 32), most significant first.
    fn bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.next_bit()?;
        }
        Some(value)
    }

    /// `count` bits (at most 64), most significant first.
    fn bits64(&mut self, count: u32) -> Option<u64> {
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 1) | u64::from(self.next_bit()?);
        }
        Some(value)
    }

    /// Move to the next byte boundary.
    fn align(&mut self) {
        if self.bit != 0 {
            self.position = self.position.saturating_add(1);
            self.bit = 0;
        }
    }

    /// One whole byte; only valid on a byte boundary.
    fn read_byte(&mut self) -> Option<u8> {
        if self.bit != 0 {
            return None;
        }
        let byte = *self.data.get(self.position)?;
        self.position += 1;
        Some(byte)
    }
}

/// A canonical Huffman decoding table, as unrar's `DecodeTable`.
struct DecodeTable {
    max_num: usize,
    decode_len: [u32; 16],
    decode_pos: [u32; 16],
    quick_bits: usize,
    quick_len: [u8; 1 << RAR5_QUICK_BITS],
    quick_num: [u16; 1 << RAR5_QUICK_BITS],
    decode_num: [u16; RAR5_NC],
}

impl Default for DecodeTable {
    fn default() -> Self {
        DecodeTable {
            max_num: 0,
            decode_len: [0; 16],
            decode_pos: [0; 16],
            quick_bits: 0,
            quick_len: [0; 1 << RAR5_QUICK_BITS],
            quick_num: [0; 1 << RAR5_QUICK_BITS],
            decode_num: [0; RAR5_NC],
        }
    }
}

impl DecodeTable {
    /// Build a table from per-symbol code lengths, as unrar's
    /// `MakeDecodeTables` does. Over-subscribed and incomplete tables are
    /// accepted, like the original decoder, but never index out of bounds.
    fn build(lengths: &[u8], size: usize) -> DecodeTable {
        let mut table = DecodeTable {
            max_num: size,
            ..DecodeTable::default()
        };
        let available = size.min(lengths.len());
        let mut length_count = [0u32; 16];
        for &length in &lengths[..available] {
            length_count[usize::from(length & 0x0F)] += 1;
        }
        length_count[0] = 0;
        table.decode_pos[0] = 0;
        table.decode_len[0] = 0;
        let mut upper_limit = 0u32;
        for bits in 1..16 {
            upper_limit += length_count[bits];
            table.decode_len[bits] = upper_limit << (16 - bits);
            upper_limit *= 2;
            table.decode_pos[bits] = table.decode_pos[bits - 1] + length_count[bits - 1];
        }
        let mut next = table.decode_pos;
        for (symbol, &length) in lengths[..available].iter().enumerate() {
            let length = usize::from(length & 0x0F);
            if length != 0 {
                let position = next[length] as usize;
                if position < RAR5_NC {
                    table.decode_num[position] = symbol as u16;
                }
                next[length] += 1;
            }
        }

        table.quick_bits = if size == RAR5_NC {
            RAR5_QUICK_BITS
        } else {
            RAR5_QUICK_BITS - 3
        };
        let quick_size = 1usize << table.quick_bits;
        let mut current_bits = 1usize;
        for code in 0..quick_size {
            let bit_field = (code as u32) << (16 - table.quick_bits);
            while current_bits < 16 && bit_field >= table.decode_len[current_bits] {
                current_bits += 1;
            }
            table.quick_len[code] = current_bits as u8;
            table.quick_num[code] = if current_bits < 16 {
                let dist = (bit_field - table.decode_len[current_bits - 1]) >> (16 - current_bits);
                let position = (table.decode_pos[current_bits] + dist) as usize;
                if position < size && position < RAR5_NC {
                    table.decode_num[position]
                } else {
                    0
                }
            } else {
                0
            };
        }
        table
    }
}

/// Decode one symbol, as unrar's `DecodeNumber`.
fn decode_number(reader: &mut BitReader<'_>, table: &DecodeTable) -> Result<u32, RarError> {
    let bit_field = u32::from(reader.peek16()) & 0xFFFE;
    if bit_field < table.decode_len[table.quick_bits] {
        let code = (bit_field >> (16 - table.quick_bits)) as usize;
        reader
            .add_bits(u32::from(table.quick_len[code]))
            .ok_or(RarError::Truncated("RAR5 compressed data"))?;
        return Ok(u32::from(table.quick_num[code]));
    }
    let mut bits = 15usize;
    for index in table.quick_bits + 1..15 {
        if bit_field < table.decode_len[index] {
            bits = index;
            break;
        }
    }
    reader
        .add_bits(bits as u32)
        .ok_or(RarError::Truncated("RAR5 compressed data"))?;
    let mut dist = bit_field - table.decode_len[bits - 1];
    dist >>= 16 - bits;
    let mut position = (table.decode_pos[bits] + dist) as usize;
    if position >= table.max_num {
        position = 0;
    }
    Ok(u32::from(table.decode_num[position.min(RAR5_NC - 1)]))
}

/// One RAR5 compressed block header.
#[derive(Clone, Copy, Default)]
struct BlockHeader5 {
    block_start: usize,
    block_size: usize,
    block_bit_size: u32,
    last_block: bool,
    table_present: bool,
}

impl BlockHeader5 {
    /// First bit after the block's data.
    fn end_bit(&self) -> u64 {
        if self.block_size == 0 {
            self.block_start as u64 * 8
        } else {
            (self.block_start + self.block_size - 1) as u64 * 8 + u64::from(self.block_bit_size)
        }
    }
}

/// The Huffman tables of one RAR5 block.
#[derive(Default)]
struct BlockTables5 {
    literals: DecodeTable,
    distances: DecodeTable,
    low_distances: DecodeTable,
    repeats: DecodeTable,
}

/// A filter queued by a stream and applied to the written data.
struct Filter5 {
    /// Absolute position in the unpacked solid stream.
    block_start: usize,
    block_length: usize,
    kind: u32,
    channels: u32,
}

/// Decoder state of one RAR5 solid run.
///
/// The window keeps every unpacked byte of the run, so a match resolves with
/// ordinary slice indexing and solid entries share one dictionary.
struct Unpacker5 {
    window: Vec<u8>,
    max_window: usize,
    extended_distances: bool,
    tables: BlockTables5,
    tables_read: bool,
    old_dist: [u64; 4],
    last_length: usize,
    max_output: usize,
}

impl Unpacker5 {
    fn new(max_output: usize) -> Self {
        Unpacker5 {
            window: Vec::new(),
            max_window: RAR5_MIN_WINDOW,
            extended_distances: false,
            tables: BlockTables5::default(),
            tables_read: false,
            old_dist: [u64::MAX; 4],
            last_length: 0,
            max_output,
        }
    }

    fn window(&self) -> &[u8] {
        &self.window
    }

    /// Prepare for one entry: a non-solid entry starts a fresh stream, a
    /// solid one continues the previous dictionary and tables.
    fn start_entry(&mut self, solid: bool, dictionary_size: u64) {
        if !solid {
            self.window.clear();
            self.tables = BlockTables5::default();
            self.tables_read = false;
            self.old_dist = [u64::MAX; 4];
            self.last_length = 0;
        }
        // A solid stream keeps the window size of its first member.
        if !solid || self.window.is_empty() {
            let dictionary = usize::try_from(dictionary_size).unwrap_or(usize::MAX);
            self.max_window = dictionary.clamp(RAR5_MIN_WINDOW, MAX_UNPACKED_SIZE);
        }
    }

    /// Decode one entry's packed data, returning its range in the window and
    /// the filters the stream queued.
    fn decode(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        extended_distances: bool,
    ) -> Result<(usize, usize, Vec<Filter5>), RarError> {
        self.extended_distances = extended_distances;
        let start = self.window.len();
        let declared = usize::try_from(unpacked_size).map_err(|_| RarError::TooLarge)?;
        if start
            .checked_add(declared)
            .is_none_or(|end| end > self.max_output)
        {
            return Err(RarError::TooLarge);
        }
        let mut reader = BitReader::new(packed);
        let mut block = read_block_header5(&mut reader)?;
        reader.set_limit(block.end_bit());
        if block.table_present {
            self.read_tables(&mut reader)?;
        }
        if !self.tables_read {
            return Err(RarError::InvalidHeader("RAR5 Huffman tables"));
        }
        let mut filters = Vec::new();
        loop {
            if reader.bit_position() >= block.end_bit() {
                if block.last_block {
                    break;
                }
                reader.set_limit(reader.data.len() as u64 * 8);
                block = read_block_header5(&mut reader)?;
                reader.set_limit(block.end_bit());
                if block.table_present {
                    self.read_tables(&mut reader)?;
                }
                continue;
            }
            self.decode_symbol(&mut reader, &mut filters)?;
            if self.window.len() > self.max_output {
                return Err(RarError::TooLarge);
            }
        }
        let end = self.window.len();
        if end - start < declared {
            return Err(RarError::Truncated("RAR5 unpacked data"));
        }
        Ok((start, end, filters))
    }

    /// Read the code length table and the four Huffman tables of a block.
    fn read_tables(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        let mut bit_length = [0u8; RAR5_BC];
        let mut index = 0;
        while index < RAR5_BC {
            let length = reader
                .bits(4)
                .ok_or(RarError::Truncated("RAR5 Huffman table"))? as u8;
            if length == 15 {
                let zeros = reader
                    .bits(4)
                    .ok_or(RarError::Truncated("RAR5 Huffman table"))?;
                if zeros == 0 {
                    bit_length[index] = 15;
                    index += 1;
                } else {
                    let mut count = zeros + 2;
                    while count > 0 && index < RAR5_BC {
                        bit_length[index] = 0;
                        index += 1;
                        count -= 1;
                    }
                }
            } else {
                bit_length[index] = length;
                index += 1;
            }
        }
        let bit_length_table = DecodeTable::build(&bit_length, RAR5_BC);

        let table_size = if self.extended_distances {
            RAR5_TABLE_SIZE_EXTENDED
        } else {
            RAR5_TABLE_SIZE_BASE
        };
        let mut table = [0u8; RAR5_TABLE_SIZE_EXTENDED];
        let mut filled = 0;
        while filled < table_size {
            let number = decode_number(reader, &bit_length_table)?;
            match number {
                0..=15 => {
                    table[filled] = number as u8;
                    filled += 1;
                }
                16 | 17 => {
                    let extra = if number == 16 {
                        reader.bits(3)
                    } else {
                        reader.bits(7)
                    }
                    .ok_or(RarError::Truncated("RAR5 Huffman table"))?;
                    if filled == 0 {
                        return Err(RarError::InvalidHeader("RAR5 Huffman table"));
                    }
                    let mut count = extra + if number == 16 { 3 } else { 11 };
                    while count > 0 && filled < table_size {
                        table[filled] = table[filled - 1];
                        filled += 1;
                        count -= 1;
                    }
                }
                _ => {
                    let extra = if number == 18 {
                        reader.bits(3)
                    } else {
                        reader.bits(7)
                    }
                    .ok_or(RarError::Truncated("RAR5 Huffman table"))?;
                    let mut count = extra + if number == 18 { 3 } else { 11 };
                    while count > 0 && filled < table_size {
                        table[filled] = 0;
                        filled += 1;
                        count -= 1;
                    }
                }
            }
        }
        self.tables_read = true;
        let distance_size = if self.extended_distances {
            RAR5_DCX
        } else {
            RAR5_DCB
        };
        self.tables.literals = DecodeTable::build(&table[..RAR5_NC], RAR5_NC);
        self.tables.distances =
            DecodeTable::build(&table[RAR5_NC..RAR5_NC + distance_size], distance_size);
        self.tables.low_distances = DecodeTable::build(
            &table[RAR5_NC + distance_size..RAR5_NC + distance_size + RAR5_LDC],
            RAR5_LDC,
        );
        self.tables.repeats = DecodeTable::build(
            &table[RAR5_NC + distance_size + RAR5_LDC..][..RAR5_RC],
            RAR5_RC,
        );
        Ok(())
    }

    /// Decode and execute one symbol of the main alphabet.
    fn decode_symbol(
        &mut self,
        reader: &mut BitReader<'_>,
        filters: &mut Vec<Filter5>,
    ) -> Result<(), RarError> {
        let main_slot = decode_number(reader, &self.tables.literals)?;
        if main_slot < 256 {
            return self.push_byte(main_slot as u8);
        }
        if main_slot >= 262 {
            let mut length = slot_to_length(reader, main_slot - 262)?;
            let distance = self.decode_distance(reader)?;
            if distance > 0x100 {
                length += 1;
                if distance > 0x2000 {
                    length += 1;
                    if distance > 0x40000 {
                        length += 1;
                    }
                }
            }
            self.insert_old_dist(distance);
            self.last_length = length;
            return self.copy_string(length, distance);
        }
        match main_slot {
            256 => {
                let mut filter = read_filter5(reader)?;
                if filters.len() >= RAR5_MAX_FILTERS {
                    return Err(RarError::TooLarge);
                }
                // The block start is an offset from the current position.
                filter.block_start = self.window.len().saturating_add(filter.block_start);
                filters.push(filter);
            }
            257 => {
                if self.last_length != 0 {
                    let (length, distance) = (self.last_length, self.old_dist[0]);
                    self.copy_string(length, distance)?;
                }
            }
            _ => {
                let index = (main_slot - 258) as usize;
                let distance = self.old_dist[index];
                for shift in (1..=index).rev() {
                    self.old_dist[shift] = self.old_dist[shift - 1];
                }
                self.old_dist[0] = distance;
                let length_slot = decode_number(reader, &self.tables.repeats)?;
                let length = slot_to_length(reader, length_slot)?;
                self.last_length = length;
                self.copy_string(length, distance)?;
            }
        }
        Ok(())
    }

    /// Decode the distance of an ordinary match.
    fn decode_distance(&mut self, reader: &mut BitReader<'_>) -> Result<u64, RarError> {
        let slot = decode_number(reader, &self.tables.distances)?;
        let mut distance = 1u64;
        let dbits;
        if slot < 4 {
            dbits = 0;
            distance += u64::from(slot);
        } else {
            dbits = slot / 2 - 1;
            distance += u64::from(2 | (slot & 1)) << dbits;
        }
        if dbits > 0 {
            if dbits >= 4 {
                if dbits > 4 {
                    let high = reader
                        .bits64(dbits - 4)
                        .ok_or(RarError::Truncated("RAR5 compressed data"))?;
                    distance = distance.wrapping_add(high << 4);
                }
                let low = decode_number(reader, &self.tables.low_distances)?;
                distance = distance.wrapping_add(u64::from(low));
            } else {
                let bits = reader
                    .bits64(dbits)
                    .ok_or(RarError::Truncated("RAR5 compressed data"))?;
                distance = distance.wrapping_add(bits);
            }
        }
        Ok(distance)
    }

    /// Copy a match into the window, filling unknown history with zeros as
    /// unrar does.
    fn copy_string(&mut self, length: usize, distance: u64) -> Result<(), RarError> {
        window_copy(
            &mut self.window,
            self.max_window,
            self.max_output,
            length,
            distance,
        )
    }

    fn push_byte(&mut self, byte: u8) -> Result<(), RarError> {
        window_push(&mut self.window, self.max_output, byte)
    }

    fn insert_old_dist(&mut self, distance: u64) {
        insert_old_dist(&mut self.old_dist, distance);
    }
}

/// Append one byte to a window, respecting the output cap.
fn window_push(window: &mut Vec<u8>, max_output: usize, byte: u8) -> Result<(), RarError> {
    if window.len() >= max_output {
        return Err(RarError::TooLarge);
    }
    window.push(byte);
    Ok(())
}

/// Copy a match into a window, filling unknown or invalid history with zeros
/// as unrar does.
fn window_copy(
    window: &mut Vec<u8>,
    max_window: usize,
    max_output: usize,
    length: usize,
    distance: u64,
) -> Result<(), RarError> {
    if length == 0 {
        return Ok(());
    }
    let end = window.len().checked_add(length).ok_or(RarError::TooLarge)?;
    if end > max_output {
        return Err(RarError::TooLarge);
    }
    let available = window.len() as u64;
    if distance > max_window as u64 || distance > available {
        window.resize(end, 0);
        return Ok(());
    }
    let source = window.len() - distance as usize;
    for index in 0..length {
        let byte = window[source + index];
        window.push(byte);
    }
    Ok(())
}

/// Shift a new match distance into the repeat-distance history.
fn insert_old_dist(old_dist: &mut [u64; 4], distance: u64) {
    old_dist.copy_within(0..3, 1);
    old_dist[0] = distance;
}

/// Read one block header, as unrar's `ReadBlockHeader`.
fn read_block_header5(reader: &mut BitReader<'_>) -> Result<BlockHeader5, RarError> {
    reader.align();
    let flags = reader
        .read_byte()
        .ok_or(RarError::Truncated("RAR5 block header"))?;
    let byte_count = usize::from((flags >> 3) & 3) + 1;
    if byte_count == 4 {
        return Err(RarError::InvalidHeader("RAR5 block header"));
    }
    let block_bit_size = u32::from(flags & 7) + 1;
    let checksum = reader
        .read_byte()
        .ok_or(RarError::Truncated("RAR5 block header"))?;
    let mut block_size = 0usize;
    for index in 0..byte_count {
        let byte = reader
            .read_byte()
            .ok_or(RarError::Truncated("RAR5 block header"))?;
        block_size |= usize::from(byte) << (index * 8);
    }
    let expected =
        0x5a ^ flags ^ (block_size as u8) ^ ((block_size >> 8) as u8) ^ ((block_size >> 16) as u8);
    if checksum != expected {
        return Err(RarError::BadChecksum);
    }
    let block_start = reader.position;
    let end = block_start
        .checked_add(block_size)
        .ok_or(RarError::Truncated("RAR5 block"))?;
    if end > reader.data.len() {
        return Err(RarError::Truncated("RAR5 block"));
    }
    Ok(BlockHeader5 {
        block_start,
        block_size,
        block_bit_size,
        last_block: flags & 0x40 != 0,
        table_present: flags & 0x80 != 0,
    })
}

/// The length encoded by a length slot, as unrar's `SlotToLength`.
fn slot_to_length(reader: &mut BitReader<'_>, slot: u32) -> Result<usize, RarError> {
    let mut length = 2usize;
    let l_bits;
    if slot < 8 {
        l_bits = 0;
        length += slot as usize;
    } else {
        l_bits = slot / 4 - 1;
        length += ((4 | (slot & 3)) as usize) << l_bits;
    }
    if l_bits > 0 {
        let bits = reader
            .bits(l_bits)
            .ok_or(RarError::Truncated("RAR5 compressed data"))?;
        length += bits as usize;
    }
    Ok(length)
}

/// Read one filter record, as unrar's `ReadFilter`.
fn read_filter5(reader: &mut BitReader<'_>) -> Result<Filter5, RarError> {
    let block_start = read_filter_data5(reader)? as usize;
    let block_length = read_filter_data5(reader)? as usize;
    let kind = reader.bits(3).ok_or(RarError::Truncated("RAR5 filter"))?;
    let channels = if kind == RAR5_FILTER_DELTA {
        reader.bits(5).ok_or(RarError::Truncated("RAR5 filter"))? + 1
    } else {
        0
    };
    Ok(Filter5 {
        block_start,
        block_length: if block_length > RAR5_MAX_FILTER_BLOCK {
            0
        } else {
            block_length
        },
        kind,
        channels,
    })
}

/// A variable length little-endian number of at most four bytes.
fn read_filter_data5(reader: &mut BitReader<'_>) -> Result<u32, RarError> {
    let byte_count = (reader.bits(2).ok_or(RarError::Truncated("RAR5 filter"))? + 1) as usize;
    let mut data = 0u32;
    for index in 0..byte_count {
        let byte = reader.bits(8).ok_or(RarError::Truncated("RAR5 filter"))?;
        data |= byte << (index * 8);
    }
    Ok(data)
}

/// Apply an entry's filters to its decoded bytes.
fn apply_filters(data: &mut [u8], entry_start: usize, filters: &[Filter5]) -> Result<(), RarError> {
    for filter in filters {
        if filter.block_length == 0 {
            continue;
        }
        let start = filter.block_start.wrapping_sub(entry_start);
        if start >= data.len() {
            continue;
        }
        let length = filter.block_length.min(data.len() - start);
        if length == 0 {
            continue;
        }
        let block = &mut data[start..start + length];
        match filter.kind {
            RAR5_FILTER_DELTA => delta_filter(block, filter.channels),
            RAR5_FILTER_E8 | RAR5_FILTER_E8E9 => {
                e8_filter(block, start as u32, filter.kind == RAR5_FILTER_E8E9)
            }
            RAR5_FILTER_ARM => arm_filter(block, start as u32),
            _ => return Err(RarError::InvalidHeader("RAR5 filter type")),
        }
    }
    Ok(())
}

/// RAR5 delta filter: bytes of one channel are stored consecutively and are
/// interleaved back by undoing the differences.
fn delta_filter(data: &mut [u8], channels: u32) {
    let channels = channels.clamp(1, 32) as usize;
    let mut decoded = vec![0u8; data.len()];
    let mut source = 0;
    for channel in 0..channels {
        let mut previous = 0u8;
        let mut position = channel;
        while position < data.len() {
            previous = previous.wrapping_sub(data[source]);
            decoded[position] = previous;
            source += 1;
            position += channels;
        }
    }
    data.copy_from_slice(&decoded);
}

/// RAR5 x86 call filter, as unrar's `ApplyFilter` E8/E8E9 cases.
fn e8_filter(data: &mut [u8], file_offset: u32, e9: bool) {
    const FILE_SIZE: u32 = 0x1000000;
    let compare = if e9 { 0xE9 } else { 0xE8 };
    let mut position = 0;
    while position + 4 < data.len() {
        let byte = data[position];
        position += 1;
        if byte != 0xE8 && byte != compare {
            continue;
        }
        let offset = (position as u32).wrapping_add(file_offset) % FILE_SIZE;
        let addr = u32::from_le_bytes([
            data[position],
            data[position + 1],
            data[position + 2],
            data[position + 3],
        ]);
        let patched = if addr & 0x8000_0000 != 0 {
            if addr.wrapping_add(offset) & 0x8000_0000 == 0 {
                Some(addr.wrapping_add(FILE_SIZE))
            } else {
                None
            }
        } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
            Some(addr.wrapping_sub(offset))
        } else {
            None
        };
        if let Some(patched) = patched {
            data[position..position + 4].copy_from_slice(&patched.to_le_bytes());
        }
        position += 4;
    }
}

/// RAR5 ARM filter, as unrar's `ApplyFilter` ARM case.
fn arm_filter(data: &mut [u8], file_offset: u32) {
    let mut position = 0;
    while position + 3 < data.len() {
        if data[position + 3] == 0xEB {
            let offset = u32::from(data[position])
                | (u32::from(data[position + 1]) << 8)
                | (u32::from(data[position + 2]) << 16);
            let offset = offset.wrapping_sub((file_offset.wrapping_add(position as u32)) / 4);
            data[position] = offset as u8;
            data[position + 1] = (offset >> 8) as u8;
            data[position + 2] = (offset >> 16) as u8;
        }
        position += 4;
    }
}

// ---------------------------------------------------------------------------
// RAR4 (2.9/3.x) decompression
// ---------------------------------------------------------------------------

/// RAR4 main alphabet size.
const RAR4_NC: usize = 299;
/// RAR4 distance alphabet size.
const RAR4_DC: usize = 60;
/// RAR4 low distance bits alphabet size.
const RAR4_LDC: usize = 17;
/// RAR4 repeat distance alphabet size.
const RAR4_RC: usize = 28;
/// RAR4 bit length alphabet size.
const RAR4_BC: usize = 20;
/// Size of the RAR4 Huffman table.
const RAR4_TABLE_SIZE: usize = RAR4_NC + RAR4_DC + RAR4_RC + RAR4_LDC;
/// Smallest RAR4 dictionary.
const RAR4_MIN_WINDOW: usize = 0x10000;
/// How many times a low distance is repeated before it is read again.
const RAR4_LOW_DIST_REP_COUNT: usize = 16;

const RAR4_LDECODE: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const RAR4_LBITS: [u8; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const RAR4_SDDECODE: [u8; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const RAR4_SDBITS: [u8; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// The RAR4 distance base values and extra bit counts, built from the
/// length counts the format defines.
fn rar4_distance_tables() -> ([u32; RAR4_DC], [u8; RAR4_DC]) {
    const COUNTS: [u32; 19] = [4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12];
    let mut decode = [0u32; RAR4_DC];
    let mut bits = [0u8; RAR4_DC];
    let mut distance = 0u32;
    let mut slot = 0;
    for (bit_length, count) in (0u32..).zip(COUNTS) {
        for _ in 0..count {
            if slot < RAR4_DC {
                decode[slot] = distance;
                bits[slot] = bit_length as u8;
                slot += 1;
            }
            distance = distance.wrapping_add(1 << bit_length);
        }
    }
    (decode, bits)
}

/// The Huffman tables of one RAR4 block.
#[derive(Default)]
struct BlockTables4 {
    literals: DecodeTable,
    distances: DecodeTable,
    low_distances: DecodeTable,
    repeats: DecodeTable,
}

/// How a RAR4 block is decoded.
enum BlockKind {
    Lz,
    Ppmd,
}

/// How an LZ block's end-of-block codes dispose of the entry.
enum LzBlockEnd {
    /// The entry is finished; the next solid entry may continue this block.
    EndEntry,
    /// Another block follows in this entry.
    NextBlock,
}

/// How a PPMd block ended.
enum PpmdBlockEnd {
    /// Another block follows in this entry.
    Block,
    /// The entry is finished.
    File,
}

/// Decoder state of one RAR4 solid run.
///
/// The window keeps every unpacked byte of the run, so solid members share
/// one dictionary. PPMd blocks share their model across a solid run the same
/// way. VM filter definitions queue the programs of their slots for the
/// current entry; applying them transforms a copy of the entry's bytes and
/// leaves the window unfiltered, as unrar does.
struct Unpacker4 {
    window: Vec<u8>,
    max_window: usize,
    tables: BlockTables4,
    /// The next solid entry continues the current LZ block, tables and all.
    block_continues: bool,
    ppmd: Option<PpmdModel>,
    ppmd_esc: u8,
    old_table: [u8; RAR4_TABLE_SIZE],
    old_dist: [u64; 4],
    last_length: usize,
    prev_low_dist: usize,
    low_dist_rep_count: usize,
    max_output: usize,
    /// VM filter slots defined in this solid run, by slot index.
    vm_slots: Vec<VmSlot4>,
    /// Slot the most recent VM definition named.
    vm_last_filter: usize,
    /// VM definitions queued by the entry being decoded.
    vm_queue: Vec<VmFilter4>,
    /// VM memory, allocated once and kept between filter runs.
    vm_mem: Vec<u8>,
}

impl Unpacker4 {
    fn new(max_output: usize) -> Self {
        Unpacker4 {
            window: Vec::new(),
            max_window: RAR4_MIN_WINDOW,
            tables: BlockTables4::default(),
            block_continues: false,
            ppmd: None,
            ppmd_esc: 2,
            old_table: [0; RAR4_TABLE_SIZE],
            old_dist: [u64::MAX; 4],
            last_length: 0,
            prev_low_dist: 0,
            low_dist_rep_count: 0,
            max_output,
            vm_slots: Vec::new(),
            vm_last_filter: 0,
            vm_queue: Vec::new(),
            vm_mem: Vec::new(),
        }
    }

    fn window(&self) -> &[u8] {
        &self.window
    }

    /// Prepare for one entry: a non-solid entry starts a fresh stream, a
    /// solid one continues the previous dictionary and tables.
    fn start_entry(&mut self, solid: bool, dictionary_size: u64) {
        if !solid {
            self.window.clear();
            self.tables = BlockTables4::default();
            self.block_continues = false;
            self.ppmd = None;
            self.ppmd_esc = 2;
            self.old_table = [0; RAR4_TABLE_SIZE];
            self.old_dist = [u64::MAX; 4];
            self.last_length = 0;
            self.prev_low_dist = 0;
            self.low_dist_rep_count = 0;
            self.vm_slots.clear();
            self.vm_last_filter = 0;
            self.vm_queue.clear();
        }
        if !solid || self.window.is_empty() {
            let dictionary = usize::try_from(dictionary_size).unwrap_or(usize::MAX);
            self.max_window = dictionary.clamp(RAR4_MIN_WINDOW, MAX_UNPACKED_SIZE);
        }
    }

    /// Decode one entry, returning its range in the window and the VM
    /// filters its stream queued.
    fn decode(
        &mut self,
        packed: &[u8],
        unpacked_size: u64,
        solid: bool,
    ) -> Result<(usize, usize, Vec<VmFilter4>), RarError> {
        let start = self.window.len();
        let declared = usize::try_from(unpacked_size).map_err(|_| RarError::TooLarge)?;
        if start
            .checked_add(declared)
            .is_none_or(|end| end > self.max_output)
        {
            return Err(RarError::TooLarge);
        }
        self.vm_queue.clear();
        let (dist_decode, dist_bits) = rar4_distance_tables();
        let mut reader = BitReader::new(packed);
        let mut kind = if solid && self.block_continues {
            BlockKind::Lz
        } else {
            self.read_block_header(&mut reader)?
        };
        'blocks: loop {
            match kind {
                BlockKind::Lz => 'lz: loop {
                    let number = decode_number(&mut reader, &self.tables.literals)?;
                    if number < 256 {
                        self.push(number as u8)?;
                        continue;
                    }
                    if number >= 271 {
                        let index = (number - 271) as usize;
                        let mut length = usize::from(RAR4_LDECODE[index]) + 3;
                        let bits = u32::from(RAR4_LBITS[index]);
                        if bits > 0 {
                            length += reader
                                .bits(bits)
                                .ok_or(RarError::Truncated("RAR4 compressed data"))?
                                as usize;
                        }
                        let dist_number =
                            decode_number(&mut reader, &self.tables.distances)? as usize;
                        let mut distance = u64::from(dist_decode[dist_number]) + 1;
                        let dbits = u32::from(dist_bits[dist_number]);
                        if dbits > 0 {
                            if dist_number > 9 {
                                if dbits > 4 {
                                    let high = reader
                                        .bits64(dbits - 4)
                                        .ok_or(RarError::Truncated("RAR4 compressed data"))?;
                                    distance += high << 4;
                                }
                                if self.low_dist_rep_count > 0 {
                                    self.low_dist_rep_count -= 1;
                                    distance += self.prev_low_dist as u64;
                                } else {
                                    let low =
                                        decode_number(&mut reader, &self.tables.low_distances)?;
                                    if low == 16 {
                                        self.low_dist_rep_count = RAR4_LOW_DIST_REP_COUNT - 1;
                                        distance += self.prev_low_dist as u64;
                                    } else {
                                        distance += u64::from(low);
                                        self.prev_low_dist = low as usize;
                                    }
                                }
                            } else {
                                let low = reader
                                    .bits64(dbits)
                                    .ok_or(RarError::Truncated("RAR4 compressed data"))?;
                                distance += low;
                            }
                        }
                        if distance >= 0x2000 {
                            length += 1;
                            if distance >= 0x40000 {
                                length += 1;
                            }
                        }
                        insert_old_dist(&mut self.old_dist, distance);
                        self.last_length = length;
                        self.copy(length, distance)?;
                        continue;
                    }
                    match number {
                        256 => match self.read_end_of_block(&mut reader)? {
                            LzBlockEnd::EndEntry => break 'blocks,
                            LzBlockEnd::NextBlock => {
                                kind = self.read_block_header(&mut reader)?;
                                break 'lz;
                            }
                        },
                        // A VM filter definition follows the symbol.
                        257 => self.read_vm_code_lz(&mut reader)?,
                        258 => {
                            if self.last_length != 0 {
                                let (length, distance) = (self.last_length, self.old_dist[0]);
                                self.copy(length, distance)?;
                            }
                        }
                        259..=262 => {
                            let index = (number - 259) as usize;
                            let distance = self.old_dist[index];
                            for shift in (1..=index).rev() {
                                self.old_dist[shift] = self.old_dist[shift - 1];
                            }
                            self.old_dist[0] = distance;
                            let length_number =
                                decode_number(&mut reader, &self.tables.repeats)? as usize;
                            let mut length = usize::from(RAR4_LDECODE[length_number]) + 2;
                            let bits = u32::from(RAR4_LBITS[length_number]);
                            if bits > 0 {
                                length += reader
                                    .bits(bits)
                                    .ok_or(RarError::Truncated("RAR4 compressed data"))?
                                    as usize;
                            }
                            self.last_length = length;
                            self.copy(length, distance)?;
                        }
                        _ => {
                            let index = (number - 263) as usize;
                            let mut distance = u64::from(RAR4_SDDECODE[index]) + 1;
                            let bits = u32::from(RAR4_SDBITS[index]);
                            if bits > 0 {
                                distance += reader
                                    .bits64(bits)
                                    .ok_or(RarError::Truncated("RAR4 compressed data"))?;
                            }
                            insert_old_dist(&mut self.old_dist, distance);
                            self.last_length = 2;
                            self.copy(2, distance)?;
                        }
                    }
                },
                BlockKind::Ppmd => match self.decode_ppmd_block(&mut reader)? {
                    PpmdBlockEnd::Block => {
                        kind = self.read_block_header(&mut reader)?;
                    }
                    PpmdBlockEnd::File => {
                        self.block_continues = false;
                        break 'blocks;
                    }
                },
            }
        }
        let end = self.window.len();
        let filters = std::mem::take(&mut self.vm_queue);
        // A filter can change its block's length, so a stream that queued
        // filters is checked against the declared size after applying them.
        if filters.is_empty() && end - start < declared {
            return Err(RarError::Truncated("RAR4 unpacked data"));
        }
        Ok((start, end, filters))
    }

    /// Read the header of the next RAR4 block: a PPMd block when the top bit
    /// is set, an LZ block otherwise.
    fn read_block_header(&mut self, reader: &mut BitReader<'_>) -> Result<BlockKind, RarError> {
        reader.align();
        if reader.peek16() & 0x8000 != 0 {
            self.init_ppmd_block(reader)?;
            Ok(BlockKind::Ppmd)
        } else {
            self.read_tables(reader)?;
            Ok(BlockKind::Lz)
        }
    }

    /// Read a PPMd block header and ready the model. The reader is byte
    /// aligned on the PPM marker bit. Seven bits follow: an escape byte is
    /// stored when the 0x40 flag is set, the model is reset (with a memory
    /// size byte, in megabytes less one) when the 0x20 flag is set, and the
    /// low five bits hold the model order less one. The range coder then
    /// reads its four initial bytes. A continuing block keeps the model and
    /// its order; only the range coder restarts.
    fn init_ppmd_block(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        reader
            .add_bits(1)
            .ok_or(RarError::Truncated("RAR4 PPMd block"))?;
        let order_byte = reader
            .bits(7)
            .ok_or(RarError::Truncated("RAR4 PPMd block"))?;
        let reset = order_byte & 0x20 != 0;
        let mut memory_mb = 1u32;
        if reset {
            memory_mb = u32::from(
                reader
                    .read_byte()
                    .ok_or(RarError::Truncated("RAR4 PPMd block"))?,
            ) + 1;
        }
        if order_byte & 0x40 != 0 {
            self.ppmd_esc = reader
                .read_byte()
                .ok_or(RarError::Truncated("RAR4 PPMd block"))?;
        }
        let mut max_order = (order_byte & 0x1F) + 1;
        if max_order > 16 {
            max_order = 16 + (max_order - 16) * 3;
        }
        if reset {
            if max_order < 2 {
                return Err(RarError::InvalidHeader("RAR4 PPMd order"));
            }
            let memory = memory_mb
                .checked_mul(1024 * 1024)
                .ok_or(RarError::TooLarge)?;
            if memory as usize > MAX_UNPACKED_SIZE {
                return Err(RarError::TooLarge);
            }
            let mut model = PpmdModel::new(max_order, memory)?;
            model.rc_init(reader)?;
            self.ppmd = Some(model);
        } else {
            match &mut self.ppmd {
                Some(model) => model.rc_init(reader)?,
                None => {
                    if max_order < 2 {
                        return Err(RarError::InvalidHeader("RAR4 PPMd order"));
                    }
                    let mut model = PpmdModel::new(max_order, 1024 * 1024)?;
                    model.rc_init(reader)?;
                    self.ppmd = Some(model);
                }
            }
        }
        Ok(())
    }

    /// Decode one PPMd block into the window. Model bytes equal to the
    /// escape byte introduce a control code: 0 ends the block, 2 ends the
    /// entry, 3 starts a VM filter definition, 4 copies with a three-byte
    /// offset and a length byte, 5 repeats the last byte, and any other
    /// code is a literal escape byte.
    fn decode_ppmd_block(&mut self, reader: &mut BitReader<'_>) -> Result<PpmdBlockEnd, RarError> {
        let mut model = self.ppmd.take().ok_or(PPMD_CORRUPT)?;
        let escape = self.ppmd_esc;
        let outcome = loop {
            let byte = model.decode_symbol(reader)?;
            if byte != escape {
                self.push(byte)?;
                continue;
            }
            let code = model.decode_symbol(reader)?;
            match code {
                0 => break PpmdBlockEnd::Block,
                2 => break PpmdBlockEnd::File,
                3 => {
                    let first_byte = model.decode_symbol(reader)?;
                    let mut length = usize::from(first_byte & 7) + 1;
                    if length == 7 {
                        length = usize::from(model.decode_symbol(reader)?) + 7;
                    } else if length == 8 {
                        let high = usize::from(model.decode_symbol(reader)?);
                        let low = usize::from(model.decode_symbol(reader)?);
                        length = high * 256 + low;
                    }
                    if length == 0 {
                        return Err(RarError::InvalidHeader("RAR4 VM filter"));
                    }
                    let mut code = Vec::with_capacity(length);
                    for _ in 0..length {
                        code.push(model.decode_symbol(reader)?);
                    }
                    self.ppmd = Some(model);
                    self.add_vm_code(first_byte, &code)?;
                    // The model was stored back above; take it for the
                    // next symbol. It is always present here.
                    model = self.ppmd.take().ok_or(PPMD_CORRUPT)?;
                }
                4 => {
                    let mut offset = 0u32;
                    for _ in 0..3 {
                        offset = (offset << 8) | u32::from(model.decode_symbol(reader)?);
                    }
                    let length = model.decode_symbol(reader)?;
                    self.copy(usize::from(length) + 32, u64::from(offset) + 2)?;
                }
                5 => {
                    let length = model.decode_symbol(reader)?;
                    self.copy(usize::from(length) + 4, 1)?;
                }
                _ => self.push(escape)?,
            }
        };
        self.ppmd = Some(model);
        Ok(outcome)
    }

    /// Read the Huffman tables of the next RAR4 LZ block.
    fn read_tables(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        reader.align();
        let bit_field = reader.peek16();
        if bit_field & 0x4000 == 0 {
            self.old_table = [0; RAR4_TABLE_SIZE];
        }
        reader
            .add_bits(2)
            .ok_or(RarError::Truncated("RAR4 compressed data"))?;

        let mut bit_length = [0u8; RAR4_BC];
        let mut index = 0;
        while index < RAR4_BC {
            let length = reader
                .bits(4)
                .ok_or(RarError::Truncated("RAR4 Huffman table"))? as u8;
            if length == 15 {
                let zeros = reader
                    .bits(4)
                    .ok_or(RarError::Truncated("RAR4 Huffman table"))?;
                if zeros == 0 {
                    bit_length[index] = 15;
                    index += 1;
                } else {
                    let mut count = zeros + 2;
                    while count > 0 && index < RAR4_BC {
                        bit_length[index] = 0;
                        index += 1;
                        count -= 1;
                    }
                }
            } else {
                bit_length[index] = length;
                index += 1;
            }
        }
        let bit_length_table = DecodeTable::build(&bit_length, RAR4_BC);

        let mut table = [0u8; RAR4_TABLE_SIZE];
        let mut filled = 0;
        while filled < RAR4_TABLE_SIZE {
            let number = decode_number(reader, &bit_length_table)?;
            match number {
                0..=15 => {
                    table[filled] = ((number as u8) + self.old_table[filled]) & 0x0F;
                    filled += 1;
                }
                16 | 17 => {
                    let extra = if number == 16 {
                        reader.bits(3)
                    } else {
                        reader.bits(7)
                    }
                    .ok_or(RarError::Truncated("RAR4 Huffman table"))?;
                    if filled == 0 {
                        return Err(RarError::InvalidHeader("RAR4 Huffman table"));
                    }
                    let mut count = extra + if number == 16 { 3 } else { 11 };
                    while count > 0 && filled < RAR4_TABLE_SIZE {
                        table[filled] = table[filled - 1];
                        filled += 1;
                        count -= 1;
                    }
                }
                _ => {
                    let extra = if number == 18 {
                        reader.bits(3)
                    } else {
                        reader.bits(7)
                    }
                    .ok_or(RarError::Truncated("RAR4 Huffman table"))?;
                    let mut count = extra + if number == 18 { 3 } else { 11 };
                    while count > 0 && filled < RAR4_TABLE_SIZE {
                        table[filled] = 0;
                        filled += 1;
                        count -= 1;
                    }
                }
            }
        }
        self.tables.literals = DecodeTable::build(&table[..RAR4_NC], RAR4_NC);
        self.tables.distances = DecodeTable::build(&table[RAR4_NC..RAR4_NC + RAR4_DC], RAR4_DC);
        self.tables.low_distances = DecodeTable::build(
            &table[RAR4_NC + RAR4_DC..RAR4_NC + RAR4_DC + RAR4_LDC],
            RAR4_LDC,
        );
        self.tables.repeats = DecodeTable::build(&table[RAR4_NC + RAR4_DC + RAR4_LDC..], RAR4_RC);
        self.old_table = table;
        self.prev_low_dist = 0;
        self.low_dist_rep_count = 0;
        Ok(())
    }

    /// Handle an LZ end-of-block marker: one bit says whether another block
    /// follows in this entry; otherwise a second bit says whether the next
    /// solid member starts with new tables or continues this block.
    fn read_end_of_block(&mut self, reader: &mut BitReader<'_>) -> Result<LzBlockEnd, RarError> {
        let more = reader
            .bits(1)
            .ok_or(RarError::Truncated("RAR4 compressed data"))?;
        if more != 0 {
            return Ok(LzBlockEnd::NextBlock);
        }
        let new_table = reader
            .bits(1)
            .ok_or(RarError::Truncated("RAR4 compressed data"))?;
        self.block_continues = new_table == 0;
        Ok(LzBlockEnd::EndEntry)
    }

    fn copy(&mut self, length: usize, distance: u64) -> Result<(), RarError> {
        window_copy(
            &mut self.window,
            self.max_window,
            self.max_output,
            length,
            distance,
        )
    }

    fn push(&mut self, byte: u8) -> Result<(), RarError> {
        window_push(&mut self.window, self.max_output, byte)
    }

    /// Read a VM filter definition after LZ symbol 257: a first byte, a
    /// length implied by its low three bits, then that many code bytes,
    /// eight bits each from the packed stream.
    fn read_vm_code_lz(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        let first_byte = reader
            .bits(8)
            .ok_or(RarError::Truncated("RAR4 VM filter"))? as u8;
        let mut length = usize::from(first_byte & 7) + 1;
        if length == 7 {
            length = reader
                .bits(8)
                .ok_or(RarError::Truncated("RAR4 VM filter"))? as usize
                + 7;
        } else if length == 8 {
            length = reader
                .bits(16)
                .ok_or(RarError::Truncated("RAR4 VM filter"))? as usize;
        }
        if length == 0 {
            return Err(VM4_INVALID);
        }
        let mut code = Vec::with_capacity(length);
        for _ in 0..length {
            code.push(
                reader
                    .bits(8)
                    .ok_or(RarError::Truncated("RAR4 VM filter"))? as u8,
            );
        }
        self.add_vm_code(first_byte, &code)
    }

    /// Parse one VM filter definition from its code bytes and queue it.
    /// The first byte selects the slot, whether the block start carries the
    /// 258 bias, and whether the block length, initial registers, program
    /// (for a new slot) and parameter bytes follow, in that order.
    fn add_vm_code(&mut self, first_byte: u8, code: &[u8]) -> Result<(), RarError> {
        let mut reader = BitReader::new(code);
        let filter_pos = if first_byte & 0x80 != 0 {
            let number = read_vm_number4(&mut reader)?;
            if number == 0 {
                self.vm_slots.clear();
                self.vm_queue.clear();
                self.vm_last_filter = 0;
                0
            } else {
                (number - 1) as usize
            }
        } else {
            self.vm_last_filter
        };
        if filter_pos > self.vm_slots.len() {
            return Err(VM4_INVALID);
        }
        self.vm_last_filter = filter_pos;
        let new_filter = filter_pos == self.vm_slots.len();
        if new_filter {
            if filter_pos >= VM4_MAX_SLOTS {
                return Err(RarError::TooLarge);
            }
            self.vm_slots.push(VmSlot4 {
                program: VmProgram4::ret_only(),
                last_block_length: 0,
                exec_count: 0,
            });
        } else {
            self.vm_slots[filter_pos].exec_count =
                self.vm_slots[filter_pos].exec_count.wrapping_add(1);
        }
        if self.vm_queue.len() >= VM4_MAX_QUEUED {
            return Err(RarError::TooLarge);
        }
        let exec_count = self.vm_slots[filter_pos].exec_count;
        let mut block_start = u64::from(read_vm_number4(&mut reader)?);
        if first_byte & 0x40 != 0 {
            block_start += 258;
        }
        let block_start = (self.window.len() as u64)
            .checked_add(block_start)
            .and_then(|start| usize::try_from(start).ok())
            .ok_or(RarError::TooLarge)?;
        let block_length = if first_byte & 0x20 != 0 {
            let length = read_vm_number4(&mut reader)?;
            self.vm_slots[filter_pos].last_block_length = length;
            length
        } else {
            self.vm_slots[filter_pos].last_block_length
        };
        let mut init_regs = [0u32; 7];
        init_regs[3] = VM4_GLOBAL_OFFSET as u32;
        init_regs[4] = block_length;
        init_regs[5] = exec_count;
        if first_byte & 0x10 != 0 {
            let mask = reader.bits(7).ok_or(VM4_INVALID)?;
            for index in 0..7 {
                if mask & (1 << index) != 0 {
                    init_regs[index] = read_vm_number4(&mut reader)?;
                }
            }
        }
        if new_filter {
            let program_size = read_vm_number4(&mut reader)? as usize;
            if program_size == 0 || program_size >= 0x10000 || program_size > code.len() {
                return Err(VM4_INVALID);
            }
            let mut program_code = Vec::with_capacity(program_size);
            for _ in 0..program_size {
                program_code.push(reader.bits(8).ok_or(VM4_INVALID)? as u8);
            }
            self.vm_slots[filter_pos].program = prepare_vm_program4(&program_code)?;
        }
        let mut params = Vec::new();
        if first_byte & 0x08 != 0 {
            let count = read_vm_number4(&mut reader)?;
            if count as usize > VM4_GLOBAL_SIZE - VM4_FIXED_GLOBAL_SIZE {
                return Err(VM4_INVALID);
            }
            for _ in 0..count {
                params.push(reader.bits(8).ok_or(VM4_INVALID)? as u8);
            }
        }
        self.vm_queue.push(VmFilter4 {
            slot: filter_pos,
            block_start,
            block_length,
            exec_count,
            init_regs,
            params,
        });
        Ok(())
    }

    /// Apply one entry's queued VM filters to its unfiltered bytes. Blocks
    /// are taken in definition order; a definition repeating the block just
    /// filtered, with the result length as its block length, filters that
    /// result again, as unrar's write pass does.
    fn apply_vm_filters(
        &mut self,
        raw: &[u8],
        entry_start: usize,
        filters: Vec<VmFilter4>,
    ) -> Result<Vec<u8>, RarError> {
        let mut output = Vec::with_capacity(raw.len());
        let mut cursor = 0usize;
        let mut index = 0usize;
        while index < filters.len() {
            let filter = &filters[index];
            let relative = filter
                .block_start
                .checked_sub(entry_start)
                .ok_or(VM4_INVALID)?;
            if relative < cursor {
                index += 1;
                continue;
            }
            if relative > raw.len() {
                return Err(VM4_INVALID);
            }
            output.extend_from_slice(&raw[cursor..relative]);
            let block_length = filter.block_length as usize;
            if block_length > VM4_MEM_SIZE || block_length > raw.len() - relative {
                return Err(VM4_INVALID);
            }
            let mut result = self.run_vm_filter(
                &raw[relative..relative + block_length],
                filter,
                output.len() as u64,
            )?;
            let block_end = relative + block_length;
            while index + 1 < filters.len() {
                let next = &filters[index + 1];
                if next.block_start != filter.block_start
                    || next.block_length as usize != result.len()
                {
                    break;
                }
                result = self.run_vm_filter(&result.clone(), next, output.len() as u64)?;
                index += 1;
            }
            output.extend_from_slice(&result);
            cursor = block_end;
            index += 1;
        }
        output.extend_from_slice(&raw[cursor..]);
        Ok(output)
    }

    /// Run one filter over one block in the VM memory and return the bytes
    /// its result designates. `written` is the count of bytes already
    /// written for this entry, handed to the program as R6 and in the
    /// global area.
    fn run_vm_filter(
        &mut self,
        block: &[u8],
        filter: &VmFilter4,
        written: u64,
    ) -> Result<Vec<u8>, RarError> {
        if filter.slot >= self.vm_slots.len() || block.len() > VM4_MEM_SIZE {
            return Err(VM4_INVALID);
        }
        if self.vm_mem.is_empty() {
            self.vm_mem = vec![0; VM4_MEM_SIZE + 4];
        }
        self.vm_mem[..block.len()].copy_from_slice(block);
        let mut globals = [0u8; VM4_FIXED_GLOBAL_SIZE];
        for (index, value) in filter.init_regs.iter().enumerate() {
            globals[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        globals[0x1C..0x20].copy_from_slice(&filter.block_length.to_le_bytes());
        globals[0x24..0x28].copy_from_slice(&(written as u32).to_le_bytes());
        globals[0x28..0x2C].copy_from_slice(&((written >> 32) as u32).to_le_bytes());
        globals[0x2C..0x30].copy_from_slice(&filter.exec_count.to_le_bytes());
        let global = VM4_GLOBAL_OFFSET;
        self.vm_mem[global..global + VM4_FIXED_GLOBAL_SIZE].copy_from_slice(&globals);
        let param_len = filter
            .params
            .len()
            .min(VM4_GLOBAL_SIZE - VM4_FIXED_GLOBAL_SIZE);
        let static_at = global + VM4_FIXED_GLOBAL_SIZE + param_len;
        self.vm_mem[global + VM4_FIXED_GLOBAL_SIZE..static_at]
            .copy_from_slice(&filter.params[..param_len]);
        let static_len = self.vm_slots[filter.slot].program.static_data.len();
        for offset in 0..static_len {
            let destination = static_at + offset;
            if destination >= global + VM4_GLOBAL_SIZE {
                break;
            }
            self.vm_mem[destination] = self.vm_slots[filter.slot].program.static_data[offset];
        }
        let standard = self.vm_slots[filter.slot].program.standard;
        if standard != VmStandard4::None {
            let mut regs = filter.init_regs;
            regs[6] = written as u32;
            let (position, size) = execute_vm_standard4(&mut self.vm_mem, standard, &regs);
            return Ok(self.vm_mem[position..position + size].to_vec());
        }
        let mut regs = [0u32; 8];
        regs[..7].copy_from_slice(&filter.init_regs);
        regs[6] = written as u32;
        regs[7] = VM4_MEM_SIZE as u32;
        let exceeded = {
            let instructions = &self.vm_slots[filter.slot].program.instructions;
            execute_vm_program4(&mut self.vm_mem, instructions, &mut regs)
        };
        if exceeded {
            self.vm_slots[filter.slot].program = VmProgram4::ret_only();
        }
        let position = (vm_get_u32(&self.vm_mem, global + 0x20) & VM4_MEM_MASK) as usize;
        let size = (vm_get_u32(&self.vm_mem, global + 0x1C) & VM4_MEM_MASK) as usize;
        if position + size >= VM4_MEM_SIZE {
            return Ok(Vec::new());
        }
        Ok(self.vm_mem[position..position + size].to_vec())
    }
}

// ---------------------------------------------------------------------------
// RAR4 VM filters
// ---------------------------------------------------------------------------
//
// A filter definition queues a small program for the RAR virtual machine
// over one block of the unfiltered stream. Programs the packer emits are
// the standard ones, recognised by length and CRC-32 and run natively
// below, as unrar runs them; any other program with a valid checksum byte
// is decoded to instructions and interpreted. The machine has 256 KiB of
// memory, eight 32-bit registers (R7 is the stack pointer) and the flags
// FC, FZ and FS. Its global area at 0x3C000 carries the initial registers,
// the block length and result position, the written byte count and the
// use count.

/// VM memory size.
const VM4_MEM_SIZE: usize = 0x40000;
/// Mask keeping an address inside VM memory.
const VM4_MEM_MASK: u32 = 0x3FFFF;
/// Offset of the VM global area.
const VM4_GLOBAL_OFFSET: usize = 0x3C000;
/// Size of the VM global area.
const VM4_GLOBAL_SIZE: usize = 0x2000;
/// Fixed part of the global area at the start of a run.
const VM4_FIXED_GLOBAL_SIZE: usize = 64;
/// Most VM slots one solid run may define.
const VM4_MAX_SLOTS: usize = 8192;
/// Most definitions one entry may queue.
const VM4_MAX_QUEUED: usize = 1 << 20;
/// Instructions one generic program may execute before it is stopped.
const VM4_MAX_OPS: u32 = 25_000_000;
const VM4_FLAG_C: u32 = 1;
const VM4_FLAG_Z: u32 = 2;
const VM4_FLAG_S: u32 = 0x8000_0000;
const VM4_INVALID: RarError = RarError::InvalidHeader("RAR4 VM filter");

const VM4_OP_MOV: u8 = 0;
const VM4_OP_CMP: u8 = 1;
const VM4_OP_ADD: u8 = 2;
const VM4_OP_SUB: u8 = 3;
const VM4_OP_JZ: u8 = 4;
const VM4_OP_JNZ: u8 = 5;
const VM4_OP_INC: u8 = 6;
const VM4_OP_DEC: u8 = 7;
const VM4_OP_JMP: u8 = 8;
const VM4_OP_XOR: u8 = 9;
const VM4_OP_AND: u8 = 10;
const VM4_OP_OR: u8 = 11;
const VM4_OP_TEST: u8 = 12;
const VM4_OP_JS: u8 = 13;
const VM4_OP_JNS: u8 = 14;
const VM4_OP_JB: u8 = 15;
const VM4_OP_JBE: u8 = 16;
const VM4_OP_JA: u8 = 17;
const VM4_OP_JAE: u8 = 18;
const VM4_OP_PUSH: u8 = 19;
const VM4_OP_POP: u8 = 20;
const VM4_OP_CALL: u8 = 21;
const VM4_OP_RET: u8 = 22;
const VM4_OP_NOT: u8 = 23;
const VM4_OP_SHL: u8 = 24;
const VM4_OP_SHR: u8 = 25;
const VM4_OP_SAR: u8 = 26;
const VM4_OP_NEG: u8 = 27;
const VM4_OP_PUSHA: u8 = 28;
const VM4_OP_POPA: u8 = 29;
const VM4_OP_PUSHF: u8 = 30;
const VM4_OP_POPF: u8 = 31;
const VM4_OP_MOVZX: u8 = 32;
const VM4_OP_MOVSX: u8 = 33;
const VM4_OP_XCHG: u8 = 34;
const VM4_OP_MUL: u8 = 35;
const VM4_OP_DIV: u8 = 36;
const VM4_OP_ADC: u8 = 37;
const VM4_OP_SBB: u8 = 38;
const VM4_OP_PRINT: u8 = 39;

/// One queued VM filter application.
struct VmFilter4 {
    slot: usize,
    /// Absolute position of the block in the solid unfiltered stream.
    block_start: usize,
    block_length: u32,
    exec_count: u32,
    init_regs: [u32; 7],
    params: Vec<u8>,
}

/// A defined VM filter slot: its program and the block length last given.
struct VmSlot4 {
    program: VmProgram4,
    last_block_length: u32,
    exec_count: u32,
}

/// The standard filter programs, identified by length and CRC-32.
#[derive(Clone, Copy, PartialEq)]
enum VmStandard4 {
    None,
    E8,
    E8E9,
    Itanium,
    Delta,
    Rgb,
    Audio,
    Upcase,
}

impl VmStandard4 {
    fn identify(code: &[u8]) -> VmStandard4 {
        let crc = crc32fast::hash(code);
        match (code.len(), crc) {
            (53, 0xAD57_6887) => VmStandard4::E8,
            (57, 0x3CD7_E57E) => VmStandard4::E8E9,
            (120, 0x3769_893F) => VmStandard4::Itanium,
            (29, 0x0E06_077D) => VmStandard4::Delta,
            (149, 0x1C2C_5DC8) => VmStandard4::Rgb,
            (216, 0xBC85_E701) => VmStandard4::Audio,
            (40, 0x46B9_C560) => VmStandard4::Upcase,
            _ => VmStandard4::None,
        }
    }
}

/// One operand of a VM instruction.
#[derive(Clone, Copy)]
enum VmOperand4 {
    None,
    Register(u8),
    Immediate(u32),
    /// Memory at `register + base`; register 8 means the base alone.
    Memory {
        register: u8,
        base: u32,
    },
}

/// One decoded VM instruction.
#[derive(Clone, Copy)]
struct VmInstr4 {
    opcode: u8,
    byte_mode: bool,
    operands: [VmOperand4; 2],
}

/// A prepared VM program: the static data copied into the global area at
/// each run, and either a standard filter or decoded instructions.
struct VmProgram4 {
    standard: VmStandard4,
    static_data: Vec<u8>,
    instructions: Vec<VmInstr4>,
}

impl VmProgram4 {
    fn ret_only() -> VmProgram4 {
        VmProgram4 {
            standard: VmStandard4::None,
            static_data: Vec::new(),
            instructions: vec![VmInstr4 {
                opcode: VM4_OP_RET,
                byte_mode: false,
                operands: [VmOperand4::None; 2],
            }],
        }
    }
}

/// The variable-length number of filter definitions and program code: a
/// two-bit size prefix selects 4, 8, 16 or 32 bits, with the eight-bit
/// form's leading zero nibble naming the sign-extended range.
fn read_vm_number4(reader: &mut BitReader<'_>) -> Result<u32, RarError> {
    match reader.bits(2).ok_or(VM4_INVALID)? {
        0 => reader.bits(4).ok_or(VM4_INVALID),
        1 => {
            let high = reader.bits(4).ok_or(VM4_INVALID)?;
            if high == 0 {
                Ok(0xFFFF_FF00 | reader.bits(8).ok_or(VM4_INVALID)?)
            } else {
                Ok((high << 4) | reader.bits(4).ok_or(VM4_INVALID)?)
            }
        }
        2 => reader.bits(16).ok_or(VM4_INVALID),
        _ => reader.bits(32).ok_or(VM4_INVALID),
    }
}

fn vm_op_operand_count(opcode: u8) -> usize {
    match opcode {
        VM4_OP_RET | VM4_OP_PUSHA | VM4_OP_POPA | VM4_OP_PUSHF | VM4_OP_POPF | VM4_OP_PRINT => 0,
        VM4_OP_JZ | VM4_OP_JNZ | VM4_OP_INC | VM4_OP_DEC | VM4_OP_JMP | VM4_OP_JS | VM4_OP_JNS
        | VM4_OP_JB | VM4_OP_JBE | VM4_OP_JA | VM4_OP_JAE | VM4_OP_PUSH | VM4_OP_POP
        | VM4_OP_CALL | VM4_OP_NOT | VM4_OP_NEG => 1,
        _ => 2,
    }
}

fn vm_op_byte_mode(opcode: u8) -> bool {
    matches!(
        opcode,
        VM4_OP_MOV
            | VM4_OP_CMP
            | VM4_OP_ADD
            | VM4_OP_SUB
            | VM4_OP_INC
            | VM4_OP_DEC
            | VM4_OP_XOR
            | VM4_OP_AND
            | VM4_OP_OR
            | VM4_OP_TEST
            | VM4_OP_NOT
            | VM4_OP_SHL
            | VM4_OP_SHR
            | VM4_OP_SAR
            | VM4_OP_NEG
            | VM4_OP_XCHG
            | VM4_OP_MUL
            | VM4_OP_DIV
            | VM4_OP_ADC
            | VM4_OP_SBB
    )
}

fn vm_op_is_jump_or_call(opcode: u8) -> bool {
    matches!(
        opcode,
        VM4_OP_JZ
            | VM4_OP_JNZ
            | VM4_OP_JMP
            | VM4_OP_JS
            | VM4_OP_JNS
            | VM4_OP_JB
            | VM4_OP_JBE
            | VM4_OP_JA
            | VM4_OP_JAE
            | VM4_OP_CALL
    )
}

/// Map a jump operand constant to an instruction index: values from 256
/// are absolute, the rest are relative in the ranges the format defines.
fn vm_jump_target(constant: u32, index: usize) -> u32 {
    let constant = i64::from(constant);
    let index = index as i64;
    let target = if constant >= 256 {
        constant - 256
    } else if constant >= 136 {
        index + constant - 264
    } else if constant >= 16 {
        index + constant - 8
    } else if constant >= 8 {
        index + constant - 16
    } else {
        index + constant
    };
    target as u32
}

fn parse_vm_operand4(reader: &mut BitReader<'_>, byte_mode: bool) -> Result<VmOperand4, RarError> {
    if reader.bits(1).ok_or(VM4_INVALID)? != 0 {
        return Ok(VmOperand4::Register(
            reader.bits(3).ok_or(VM4_INVALID)? as u8
        ));
    }
    if reader.bits(1).ok_or(VM4_INVALID)? == 0 {
        return Ok(VmOperand4::Immediate(if byte_mode {
            reader.bits(8).ok_or(VM4_INVALID)?
        } else {
            read_vm_number4(reader)?
        }));
    }
    if reader.bits(1).ok_or(VM4_INVALID)? == 0 {
        return Ok(VmOperand4::Memory {
            register: reader.bits(3).ok_or(VM4_INVALID)? as u8,
            base: 0,
        });
    }
    if reader.bits(1).ok_or(VM4_INVALID)? == 0 {
        let register = reader.bits(3).ok_or(VM4_INVALID)? as u8;
        let base = read_vm_number4(reader)?;
        return Ok(VmOperand4::Memory { register, base });
    }
    Ok(VmOperand4::Memory {
        register: 8,
        base: read_vm_number4(reader)?,
    })
}

/// Decode a program: the first byte is the XOR checksum of the rest, then
/// optional static data, then instructions to the end of the code, with a
/// return appended. A checksum mismatch leaves a lone return. Standard
/// programs are recognised here and run natively instead.
fn prepare_vm_program4(code: &[u8]) -> Result<VmProgram4, RarError> {
    if code.is_empty() {
        return Err(VM4_INVALID);
    }
    let mut checksum = 0u8;
    for byte in &code[1..] {
        checksum ^= byte;
    }
    if checksum != code[0] {
        return Ok(VmProgram4::ret_only());
    }
    let standard = VmStandard4::identify(code);
    if standard != VmStandard4::None {
        return Ok(VmProgram4 {
            standard,
            static_data: Vec::new(),
            instructions: Vec::new(),
        });
    }
    let invalid = RarError::InvalidHeader("RAR4 VM program");
    // Unrar decodes from a zero-padded buffer, so the instruction that
    // crosses the last byte reads zero bits past the code. Pad the same
    // way, bounded; static data stops at the real end.
    let real_bits = (code.len() - 1) as u64 * 8;
    let mut padded = code[1..].to_vec();
    padded.resize(padded.len() + 16, 0);
    let mut reader = BitReader::new(&padded);
    let mut static_data = Vec::new();
    if reader.bits(1).ok_or(invalid)? != 0 {
        let count = read_vm_number4(&mut reader)
            .map_err(|_| invalid)?
            .wrapping_add(1);
        for _ in 0..count {
            if reader.bit_position() + 8 > real_bits {
                break;
            }
            static_data.push(reader.bits(8).ok_or(invalid)? as u8);
        }
    }
    let mut instructions = Vec::new();
    while reader.position + 1 < code.len() {
        let index = instructions.len();
        let opcode = if reader.bits(1).ok_or(invalid)? == 0 {
            reader.bits(3).ok_or(invalid)? as u8
        } else {
            8 + reader.bits(5).ok_or(invalid)? as u8
        };
        let byte_mode = vm_op_byte_mode(opcode) && reader.bits(1).ok_or(invalid)? != 0;
        let mut operands = [VmOperand4::None; 2];
        for (slot, operand) in operands
            .iter_mut()
            .take(vm_op_operand_count(opcode))
            .enumerate()
        {
            let mut parsed = parse_vm_operand4(&mut reader, byte_mode).map_err(|_| invalid)?;
            if slot == 0
                && vm_op_is_jump_or_call(opcode)
                && let VmOperand4::Immediate(value) = parsed
            {
                parsed = VmOperand4::Immediate(vm_jump_target(value, index));
            }
            *operand = parsed;
        }
        instructions.push(VmInstr4 {
            opcode,
            byte_mode,
            operands,
        });
    }
    instructions.push(VmInstr4 {
        opcode: VM4_OP_RET,
        byte_mode: false,
        operands: [VmOperand4::None; 2],
    });
    Ok(VmProgram4 {
        standard: VmStandard4::None,
        static_data,
        instructions,
    })
}

fn vm_get_u32(mem: &[u8], address: usize) -> u32 {
    let mut bytes = [0u8; 4];
    if let Some(slice) = mem.get(address..address + 4) {
        bytes.copy_from_slice(slice);
    }
    u32::from_le_bytes(bytes)
}

fn vm_put_u32(mem: &mut [u8], address: usize, value: u32) {
    if let Some(slice) = mem.get_mut(address..address + 4) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn vm_memory_address(regs: &[u32; 8], register: u8, base: u32) -> usize {
    let value = if register < 8 {
        regs[register as usize]
    } else {
        0
    };
    (base.wrapping_add(value) & VM4_MEM_MASK) as usize
}

fn vm_get_operand(mem: &[u8], regs: &[u32; 8], operand: &VmOperand4, byte_mode: bool) -> u32 {
    match *operand {
        VmOperand4::Register(register) => {
            let value = regs[register as usize & 7];
            if byte_mode { value & 0xFF } else { value }
        }
        VmOperand4::Immediate(value) => {
            if byte_mode {
                value & 0xFF
            } else {
                value
            }
        }
        VmOperand4::Memory { register, base } => {
            let address = vm_memory_address(regs, register, base);
            if byte_mode {
                u32::from(mem.get(address).copied().unwrap_or(0))
            } else {
                vm_get_u32(mem, address)
            }
        }
        VmOperand4::None => 0,
    }
}

fn vm_get_operand8(mem: &[u8], regs: &[u32; 8], operand: &VmOperand4) -> u32 {
    vm_get_operand(mem, regs, operand, true)
}

fn vm_set_operand(
    mem: &mut [u8],
    regs: &mut [u32; 8],
    operand: &VmOperand4,
    byte_mode: bool,
    value: u32,
) {
    match *operand {
        VmOperand4::Register(register) => {
            let slot = &mut regs[register as usize & 7];
            if byte_mode {
                *slot = (*slot & 0xFFFF_FF00) | (value & 0xFF);
            } else {
                *slot = value;
            }
        }
        VmOperand4::Memory { register, base } => {
            let address = vm_memory_address(regs, register, base);
            if byte_mode {
                if let Some(byte) = mem.get_mut(address) {
                    *byte = value as u8;
                }
            } else {
                vm_put_u32(mem, address, value);
            }
        }
        VmOperand4::Immediate(_) | VmOperand4::None => {}
    }
}

fn vm_sz_flags(result: u32, byte_mode: bool) -> u32 {
    if result == 0 {
        VM4_FLAG_Z
    } else if byte_mode {
        if result & 0x80 != 0 { VM4_FLAG_S } else { 0 }
    } else {
        result & VM4_FLAG_S
    }
}

fn vm_effective(result: u32, byte_mode: bool) -> u32 {
    if byte_mode { result & 0xFF } else { result }
}

/// Interpret a generic program. Returns true when the instruction budget
/// ran out, which leaves the program a lone return from then on.
fn execute_vm_program4(mem: &mut [u8], instructions: &[VmInstr4], regs: &mut [u32; 8]) -> bool {
    let mut flags = 0u32;
    let mut ip = 0usize;
    let mut executed = 0u32;
    loop {
        if ip >= instructions.len() {
            return false;
        }
        if executed >= VM4_MAX_OPS {
            return true;
        }
        let instruction = instructions[ip];
        executed += 1;
        let byte_mode = instruction.byte_mode;
        let op1 = &instruction.operands[0];
        let op2 = &instruction.operands[1];
        let mut next_ip = ip + 1;
        match instruction.opcode {
            VM4_OP_MOV => {
                let value = vm_get_operand(mem, regs, op2, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, value);
            }
            VM4_OP_CMP => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                let result = vm_effective(first.wrapping_sub(second), byte_mode);
                flags = if result == 0 {
                    VM4_FLAG_Z
                } else {
                    u32::from(result > first) | vm_sz_flags(result, byte_mode)
                };
            }
            VM4_OP_ADD => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                let result = vm_effective(first.wrapping_add(second), byte_mode);
                flags = u32::from(result < first) | vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_ADC => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                let carry = flags & VM4_FLAG_C;
                let result =
                    vm_effective(first.wrapping_add(second).wrapping_add(carry), byte_mode);
                flags = u32::from(result < first || (result == first && carry != 0))
                    | vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_SUB => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                let result = vm_effective(first.wrapping_sub(second), byte_mode);
                flags = if result == 0 {
                    VM4_FLAG_Z
                } else {
                    u32::from(result > first) | vm_sz_flags(result, byte_mode)
                };
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_SBB => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                let carry = flags & VM4_FLAG_C;
                let result =
                    vm_effective(first.wrapping_sub(second).wrapping_sub(carry), byte_mode);
                flags = u32::from(result > first || (result == first && carry != 0))
                    | vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_INC => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode).wrapping_add(1),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_DEC => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode).wrapping_sub(1),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_XOR => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode)
                        ^ vm_get_operand(mem, regs, op2, byte_mode),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_AND => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode)
                        & vm_get_operand(mem, regs, op2, byte_mode),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_OR => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode)
                        | vm_get_operand(mem, regs, op2, byte_mode),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_TEST => {
                let result = vm_effective(
                    vm_get_operand(mem, regs, op1, byte_mode)
                        & vm_get_operand(mem, regs, op2, byte_mode),
                    byte_mode,
                );
                flags = vm_sz_flags(result, byte_mode);
            }
            VM4_OP_NOT => {
                let value = vm_get_operand(mem, regs, op1, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, !value);
            }
            VM4_OP_NEG => {
                let result = vm_effective(
                    0u32.wrapping_sub(vm_get_operand(mem, regs, op1, byte_mode)),
                    byte_mode,
                );
                flags = if result == 0 {
                    VM4_FLAG_Z
                } else {
                    VM4_FLAG_C | vm_sz_flags(result, byte_mode)
                };
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_SHL => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let count = vm_get_operand(mem, regs, op2, byte_mode);
                let (result, carry) = if byte_mode {
                    let result = if count >= 8 {
                        0
                    } else {
                        (first as u8).wrapping_shl(count)
                    };
                    let carry = if (1..=8).contains(&count) {
                        (first >> (8 - count)) & 1
                    } else {
                        0
                    };
                    (u32::from(result), carry)
                } else {
                    let result = if count >= 32 {
                        0
                    } else {
                        first.wrapping_shl(count)
                    };
                    let carry = if (1..=32).contains(&count) {
                        (first << (count - 1)) >> 31
                    } else {
                        0
                    };
                    (result, carry)
                };
                flags = vm_sz_flags(result, byte_mode) | (carry * VM4_FLAG_C);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_SHR => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let count = vm_get_operand(mem, regs, op2, byte_mode);
                let (result, carry) = if byte_mode {
                    let result = if count >= 8 {
                        0
                    } else {
                        (first as u8).wrapping_shr(count)
                    };
                    let carry = if (1..=8).contains(&count) {
                        (first >> (count - 1)) & 1
                    } else {
                        0
                    };
                    (u32::from(result), carry)
                } else {
                    let result = if count >= 32 {
                        0
                    } else {
                        first.wrapping_shr(count)
                    };
                    let carry = if (1..=32).contains(&count) {
                        (first >> (count - 1)) & 1
                    } else {
                        0
                    };
                    (result, carry)
                };
                flags = vm_sz_flags(result, byte_mode) | (carry * VM4_FLAG_C);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_SAR => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let count = vm_get_operand(mem, regs, op2, byte_mode);
                let (result, carry) = if byte_mode {
                    let signed = first as u8 as i8;
                    let result = if count >= 8 {
                        if signed < 0 { 0xFF } else { 0 }
                    } else {
                        (signed >> count) as u8
                    };
                    let carry = if (1..=8).contains(&count) {
                        (first >> (count - 1)) & 1
                    } else {
                        0
                    };
                    (u32::from(result), carry)
                } else {
                    let signed = first as i32;
                    let result = if count >= 32 {
                        if signed < 0 { 0xFFFF_FFFF } else { 0 }
                    } else {
                        (signed >> count) as u32
                    };
                    let carry = if (1..=32).contains(&count) {
                        (first >> (count - 1)) & 1
                    } else {
                        0
                    };
                    (result, carry)
                };
                flags = vm_sz_flags(result, byte_mode) | (carry * VM4_FLAG_C);
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_JZ | VM4_OP_JNZ | VM4_OP_JS | VM4_OP_JNS | VM4_OP_JB | VM4_OP_JBE
            | VM4_OP_JA | VM4_OP_JAE | VM4_OP_JMP => {
                let taken = match instruction.opcode {
                    VM4_OP_JZ => flags & VM4_FLAG_Z != 0,
                    VM4_OP_JNZ => flags & VM4_FLAG_Z == 0,
                    VM4_OP_JS => flags & VM4_FLAG_S != 0,
                    VM4_OP_JNS => flags & VM4_FLAG_S == 0,
                    VM4_OP_JB => flags & VM4_FLAG_C != 0,
                    VM4_OP_JBE => flags & (VM4_FLAG_C | VM4_FLAG_Z) != 0,
                    VM4_OP_JA => flags & (VM4_FLAG_C | VM4_FLAG_Z) == 0,
                    VM4_OP_JAE => flags & VM4_FLAG_C == 0,
                    _ => true,
                };
                if taken {
                    let target = vm_get_operand(mem, regs, op1, false) as usize;
                    if target >= instructions.len() {
                        return false;
                    }
                    next_ip = target;
                }
            }
            VM4_OP_PUSH => {
                regs[7] = regs[7].wrapping_sub(4);
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                let value = vm_get_operand(mem, regs, op1, false);
                vm_put_u32(mem, address, value);
            }
            VM4_OP_POP => {
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                let value = vm_get_u32(mem, address);
                vm_set_operand(mem, regs, op1, false, value);
                regs[7] = regs[7].wrapping_add(4);
            }
            VM4_OP_CALL => {
                regs[7] = regs[7].wrapping_sub(4);
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                vm_put_u32(mem, address, (ip + 1) as u32);
                let target = vm_get_operand(mem, regs, op1, false) as usize;
                if target >= instructions.len() {
                    return false;
                }
                next_ip = target;
            }
            VM4_OP_RET => {
                if regs[7] >= VM4_MEM_SIZE as u32 {
                    return false;
                }
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                let target = vm_get_u32(mem, address) as usize;
                if target >= instructions.len() {
                    return false;
                }
                regs[7] = regs[7].wrapping_add(4);
                next_ip = target;
            }
            VM4_OP_PUSHA => {
                let stack = regs[7];
                for index in 0..8 {
                    let address =
                        (stack.wrapping_sub(4 * (index as u32 + 1)) & VM4_MEM_MASK) as usize;
                    vm_put_u32(mem, address, regs[index]);
                }
                regs[7] = stack.wrapping_sub(32);
            }
            VM4_OP_POPA => {
                let stack = regs[7];
                for index in 0..8 {
                    let address = (stack.wrapping_add(4 * index as u32) & VM4_MEM_MASK) as usize;
                    regs[7 - index] = vm_get_u32(mem, address);
                }
            }
            VM4_OP_PUSHF => {
                regs[7] = regs[7].wrapping_sub(4);
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                vm_put_u32(mem, address, flags);
            }
            VM4_OP_POPF => {
                let address = (regs[7] & VM4_MEM_MASK) as usize;
                flags = vm_get_u32(mem, address);
                regs[7] = regs[7].wrapping_add(4);
            }
            VM4_OP_MOVZX => {
                let value = vm_get_operand8(mem, regs, op2);
                vm_set_operand(mem, regs, op1, false, value);
            }
            VM4_OP_MOVSX => {
                let value = (vm_get_operand8(mem, regs, op2) as u8 as i8) as i32 as u32;
                vm_set_operand(mem, regs, op1, false, value);
            }
            VM4_OP_XCHG => {
                let first = vm_get_operand(mem, regs, op1, byte_mode);
                let second = vm_get_operand(mem, regs, op2, byte_mode);
                vm_set_operand(mem, regs, op1, byte_mode, second);
                vm_set_operand(mem, regs, op2, byte_mode, first);
            }
            VM4_OP_MUL => {
                let result = vm_get_operand(mem, regs, op1, byte_mode)
                    .wrapping_mul(vm_get_operand(mem, regs, op2, byte_mode));
                vm_set_operand(mem, regs, op1, byte_mode, result);
            }
            VM4_OP_DIV => {
                let divider = vm_get_operand(mem, regs, op2, byte_mode);
                if divider != 0 {
                    let result = vm_get_operand(mem, regs, op1, byte_mode) / divider;
                    vm_set_operand(mem, regs, op1, byte_mode, result);
                }
            }
            _ => {}
        }
        ip = next_ip;
    }
}

/// Run a standard filter over the VM memory. Returns the result's
/// position and size; a filter whose block or parameters are out of its
/// limits leaves the block unchanged at position zero, as unrar does.
fn execute_vm_standard4(mem: &mut [u8], standard: VmStandard4, regs: &[u32; 7]) -> (usize, usize) {
    let data_size = regs[4] as usize;
    let masked = data_size & VM4_MEM_MASK as usize;
    match standard {
        VmStandard4::E8 | VmStandard4::E8E9 => {
            if (4..=VM4_MEM_SIZE).contains(&data_size) {
                e8_filter(
                    &mut mem[..data_size],
                    regs[6],
                    standard == VmStandard4::E8E9,
                );
            }
            (0, masked)
        }
        VmStandard4::Itanium => {
            if (21..=VM4_MEM_SIZE).contains(&data_size) {
                vm_filter_itanium4(mem, data_size, regs[6]);
            }
            (0, masked)
        }
        VmStandard4::Delta => {
            let channels = regs[0] as usize;
            if data_size <= VM4_MEM_SIZE / 2 && (1..=1024).contains(&channels) {
                vm_filter_delta4(mem, data_size, channels);
                return (data_size, masked);
            }
            (0, masked)
        }
        VmStandard4::Rgb => {
            let position_red = regs[1] as usize;
            if (3..=VM4_MEM_SIZE / 2).contains(&data_size)
                && regs[0] >= 3
                && (regs[0] - 3) as usize <= data_size
                && position_red <= 2
            {
                vm_filter_rgb4(mem, data_size, (regs[0] - 3) as usize, position_red);
                return (data_size, masked);
            }
            (0, masked)
        }
        VmStandard4::Audio => {
            let channels = regs[0] as usize;
            if data_size <= VM4_MEM_SIZE / 2 && (1..=128).contains(&channels) {
                vm_filter_audio4(mem, data_size, channels);
                return (data_size, masked);
            }
            (0, masked)
        }
        VmStandard4::Upcase => {
            if data_size < VM4_MEM_SIZE / 2 {
                let size = vm_filter_upcase4(mem, data_size);
                return (data_size, size);
            }
            (0, masked)
        }
        VmStandard4::None => (0, masked),
    }
}

fn vm_filter_delta4(mem: &mut [u8], data_size: usize, channels: usize) {
    let mut source = 0usize;
    for channel in 0..channels {
        let mut previous = 0u8;
        let mut destination = data_size + channel;
        while destination < data_size * 2 {
            previous = previous.wrapping_sub(mem[source]);
            source += 1;
            mem[destination] = previous;
            destination += channels;
        }
    }
}

fn vm_filter_rgb4(mem: &mut [u8], data_size: usize, width: usize, position_red: usize) {
    let mut source = 0usize;
    for channel in 0..3 {
        let mut previous = 0u32;
        let mut index = channel;
        while index < data_size {
            let predicted = if index >= width + 3 {
                let upper = u32::from(mem[data_size + index - width]);
                let upper_left = u32::from(mem[data_size + index - width - 3]);
                let estimate = previous.wrapping_add(upper).wrapping_sub(upper_left);
                let pa = (estimate.wrapping_sub(previous) as i32).unsigned_abs();
                let pb = (estimate.wrapping_sub(upper) as i32).unsigned_abs();
                let pc = (estimate.wrapping_sub(upper_left) as i32).unsigned_abs();
                if pa <= pb && pa <= pc {
                    previous
                } else if pb <= pc {
                    upper
                } else {
                    upper_left
                }
            } else {
                previous
            };
            let current = u32::from(mem[source]);
            source += 1;
            previous = predicted.wrapping_sub(current) & 0xFF;
            mem[data_size + index] = previous as u8;
            index += 3;
        }
    }
    if data_size >= 3 {
        let mut index = position_red;
        while index < data_size - 2 {
            let green = mem[data_size + index + 1];
            mem[data_size + index] = mem[data_size + index].wrapping_add(green);
            mem[data_size + index + 2] = mem[data_size + index + 2].wrapping_add(green);
            index += 3;
        }
    }
}

fn vm_filter_audio4(mem: &mut [u8], data_size: usize, channels: usize) {
    let mut source = 0usize;
    for channel in 0..channels {
        let mut previous_byte = 0u32;
        let mut previous_delta = 0i32;
        let mut d1 = 0i32;
        let mut d2 = 0i32;
        let mut d3: i32;
        let mut k1 = 0i32;
        let mut k2 = 0i32;
        let mut k3 = 0i32;
        let mut dif = [0u32; 7];
        let mut byte_count = 0usize;
        let mut index = channel;
        while index < data_size {
            d3 = d2;
            d2 = previous_delta.wrapping_sub(d1);
            d1 = previous_delta;
            let mut predicted = 8u32
                .wrapping_mul(previous_byte)
                .wrapping_add((k1 as u32).wrapping_mul(d1 as u32))
                .wrapping_add((k2 as u32).wrapping_mul(d2 as u32))
                .wrapping_add((k3 as u32).wrapping_mul(d3 as u32));
            predicted = (predicted >> 3) & 0xFF;
            let current = u32::from(mem[source]);
            source += 1;
            predicted = predicted.wrapping_sub(current);
            mem[data_size + index] = predicted as u8;
            previous_delta = (predicted.wrapping_sub(previous_byte) as u8 as i8) as i32;
            previous_byte = predicted;
            let delta = (current as u8 as i8 as i32).wrapping_shl(3);
            dif[0] = dif[0].wrapping_add(delta.unsigned_abs());
            dif[1] = dif[1].wrapping_add(delta.wrapping_sub(d1).unsigned_abs());
            dif[2] = dif[2].wrapping_add(delta.wrapping_add(d1).unsigned_abs());
            dif[3] = dif[3].wrapping_add(delta.wrapping_sub(d2).unsigned_abs());
            dif[4] = dif[4].wrapping_add(delta.wrapping_add(d2).unsigned_abs());
            dif[5] = dif[5].wrapping_add(delta.wrapping_sub(d3).unsigned_abs());
            dif[6] = dif[6].wrapping_add(delta.wrapping_add(d3).unsigned_abs());
            if byte_count & 0x1F == 0 {
                let mut minimum = dif[0];
                let mut minimum_index = 0usize;
                dif[0] = 0;
                for slot in 1..7 {
                    if dif[slot] < minimum {
                        minimum = dif[slot];
                        minimum_index = slot;
                    }
                    dif[slot] = 0;
                }
                match minimum_index {
                    1 => {
                        if k1 >= -16 {
                            k1 -= 1;
                        }
                    }
                    2 => {
                        if k1 < 16 {
                            k1 += 1;
                        }
                    }
                    3 => {
                        if k2 >= -16 {
                            k2 -= 1;
                        }
                    }
                    4 => {
                        if k2 < 16 {
                            k2 += 1;
                        }
                    }
                    5 => {
                        if k3 >= -16 {
                            k3 -= 1;
                        }
                    }
                    6 if k3 < 16 => {
                        k3 += 1;
                    }
                    _ => {}
                }
            }
            index += channels;
            byte_count += 1;
        }
    }
}

fn vm_filter_upcase4(mem: &mut [u8], data_size: usize) -> usize {
    let mut source = 0usize;
    let mut destination = data_size;
    while source < data_size {
        let mut current = mem[source];
        source += 1;
        if current == 2 {
            current = mem[source];
            source += 1;
            if current != 2 {
                current = current.wrapping_sub(32);
            }
        }
        mem[destination] = current;
        destination += 1;
    }
    destination - data_size
}

fn vm_itanium_get(mem: &[u8], base: usize, bit_position: usize, count: u32) -> u32 {
    let field = vm_get_u32(mem, base + bit_position / 8);
    (field >> (bit_position & 7)) & ((1u32 << count) - 1)
}

fn vm_itanium_set(mem: &mut [u8], base: usize, value: u32, bit_position: usize, count: u32) {
    let shift = (bit_position & 7) as u32;
    let mut and_mask = !(((1u32 << count) - 1) << shift);
    let mut bit_field = value << shift;
    let mut address = base + bit_position / 8;
    for _ in 0..4 {
        if let Some(byte) = mem.get_mut(address) {
            *byte = (*byte & and_mask as u8) | bit_field as u8;
        }
        and_mask = (and_mask >> 8) | 0xFF00_0000;
        bit_field >>= 8;
        address += 1;
    }
}

fn vm_filter_itanium4(mem: &mut [u8], data_size: usize, file_offset: u32) {
    const MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
    let mut position = 0usize;
    let mut bundle_offset = file_offset >> 4;
    while position + 21 < data_size {
        let template = (mem[position] & 0x1F) as i32 - 0x10;
        if template >= 0 {
            let mask = MASKS[template as usize];
            for slot in 0..3u32 {
                if mask & (1 << slot) != 0 {
                    let start = slot as usize * 41 + 5;
                    if vm_itanium_get(mem, position, start + 37, 4) == 5 {
                        let offset = vm_itanium_get(mem, position, start + 13, 20);
                        vm_itanium_set(
                            mem,
                            position,
                            offset.wrapping_sub(bundle_offset) & 0xF_FFFF,
                            start + 13,
                            20,
                        );
                    }
                }
            }
        }
        position += 16;
        bundle_offset = bundle_offset.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------
// RAR4 PPMd (PPMdH) model
// ---------------------------------------------------------------------------
//
// The PPMdH context model (variant H of Shkarin's PPMd family, the model
// WinRAR uses for RAR4 text compression): an order-N suffix-linked context
// tree whose per-context symbol frequencies live in 12-byte units from a
// sub-allocator, a binary (one-symbol) probability table, and SEE escape
// frequency estimators, all driven by Subbotin's carryless range coder.
// Contexts and states are stored in one byte arena exactly as the format's
// unit allocator lays them out, so the restart point when the arena fills
// falls where the encoder's did; every access is bounds-checked.

const PPMD7_MAX_ORDER: u32 = 64;
const PPMD_MAX_FREQ: u32 = 124;
const PPMD_UNIT_SIZE: u32 = 12;
const PPMD_STATE_SIZE: u32 = 6;
const PPMD_INT_BITS: u32 = 7;
const PPMD_PERIOD_BITS: u32 = 7;
const PPMD_BIN_SCALE: u32 = 1 << (PPMD_INT_BITS + PPMD_PERIOD_BITS);
const PPMD_NUM_INDEXES: usize = 38;
const PPMD_RC_TOP: u32 = 1 << 24;
const PPMD_RC_BOT: u32 = 1 << 15;
const PPMD_EXP_ESCAPE: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const PPMD_INIT_BIN_ESC: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const PPMD_CORRUPT: RarError = RarError::InvalidHeader("RAR4 PPMd stream");

/// A SEE (secondary escape estimator) context.
#[derive(Clone, Copy)]
struct PpmdSee {
    summ: u16,
    shift: u8,
    count: u8,
}

impl PpmdSee {
    fn update(&mut self) {
        if self.shift < PPMD_PERIOD_BITS as u8 {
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
enum PpmdSeeRef {
    Dummy,
    Table(usize, usize),
}

/// The carryless range decoder. Normalisation shifts a byte in whenever the
/// interval straddles a byte boundary at the top or the range falls below
/// the bottom threshold.
struct PpmdRange {
    low: u32,
    code: u32,
    range: u32,
}

impl PpmdRange {
    fn new() -> PpmdRange {
        PpmdRange {
            low: 0,
            code: 0,
            range: u32::MAX,
        }
    }

    fn init(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        self.low = 0;
        self.range = u32::MAX;
        self.code = 0;
        for _ in 0..4 {
            let byte = reader
                .read_byte()
                .ok_or(RarError::Truncated("RAR4 PPMd stream"))?;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }

    fn normalize(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        loop {
            if self.low ^ self.low.wrapping_add(self.range) >= PPMD_RC_TOP {
                if self.range >= PPMD_RC_BOT {
                    return Ok(());
                }
                self.range = 0u32.wrapping_sub(self.low) & (PPMD_RC_BOT - 1);
            }
            let byte = reader
                .read_byte()
                .ok_or(RarError::Truncated("RAR4 PPMd stream"))?;
            self.code = (self.code << 8) | u32::from(byte);
            self.range <<= 8;
            self.low <<= 8;
        }
    }

    /// The range has already been divided by `total`; select the subrange.
    fn decode(&mut self, start: u32, size: u32) {
        let shift = start.wrapping_mul(self.range);
        self.low = self.low.wrapping_add(shift);
        self.code = self.code.wrapping_sub(shift);
        self.range = self.range.wrapping_mul(size);
    }

    fn decode_final(
        &mut self,
        start: u32,
        size: u32,
        reader: &mut BitReader<'_>,
    ) -> Result<(), RarError> {
        self.decode(start, size);
        self.normalize(reader)
    }

    fn threshold(&mut self, total: u32) -> Result<u32, RarError> {
        if total == 0 {
            return Err(PPMD_CORRUPT);
        }
        self.range /= total;
        if self.range == 0 {
            return Err(PPMD_CORRUPT);
        }
        Ok(self.code / self.range)
    }
}

/// The PPMdH model. Arena offsets are byte offsets into `mem`; a context is
/// a 12-byte unit (num_stats, summ_freq, stats ref, suffix ref), a state is
/// half a unit (symbol, freq, successor ref), and a one-state context packs
/// its state into the context unit starting at offset 2. A successor is 0
/// for none, an offset into the raw-text area, or a context offset.
struct PpmdModel {
    mem: Vec<u8>,
    size: u32,
    text: u32,
    units_start: u32,
    lo_unit: u32,
    hi_unit: u32,
    glue_count: u32,
    free_list: [u32; PPMD_NUM_INDEXES],
    units2_indx: [u8; 128],
    indx2_units: [u8; PPMD_NUM_INDEXES],
    ns2bs_indx: [u8; 256],
    ns2_indx: [u8; 256],
    min_ctx: u32,
    max_ctx: u32,
    found_state: u32,
    order_fall: u32,
    init_esc: u32,
    prev_success: u32,
    run_length: i32,
    init_rl: i32,
    hi_bits_flag: u32,
    max_order: u32,
    bin_summ: [[u16; 64]; 128],
    see: [[PpmdSee; 16]; 25],
    dummy_see: PpmdSee,
    rc: PpmdRange,
}

impl PpmdModel {
    fn new(max_order: u32, mem_size: u32) -> Result<PpmdModel, RarError> {
        let mut units2_indx = [0u8; 128];
        let mut indx2_units = [0u8; PPMD_NUM_INDEXES];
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
        let mut ns2_indx = [0u8; 256];
        ns2_indx[1] = 1;
        ns2_indx[2] = 2;
        let mut m: i32 = 3;
        let mut count: i32 = 1;
        for (i, value) in ns2_indx.iter_mut().enumerate().skip(3) {
            *value = m as u8;
            count -= 1;
            if count == 0 {
                m += 1;
                count = m - 2;
                let _ = i;
            }
        }
        let mut model = PpmdModel {
            mem: vec![0; mem_size as usize],
            size: mem_size,
            text: 0,
            units_start: 0,
            lo_unit: 0,
            hi_unit: 0,
            glue_count: 0,
            free_list: [0; PPMD_NUM_INDEXES],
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
            hi_bits_flag: 0,
            max_order,
            bin_summ: [[0; 64]; 128],
            see: [[PpmdSee {
                summ: 0,
                shift: 0,
                count: 0,
            }; 16]; 25],
            dummy_see: PpmdSee {
                summ: 0,
                shift: PPMD_PERIOD_BITS as u8,
                count: 64,
            },
            rc: PpmdRange::new(),
        };
        model.restart_model()?;
        Ok(model)
    }

    fn rc_init(&mut self, reader: &mut BitReader<'_>) -> Result<(), RarError> {
        self.rc.init(reader)
    }

    fn i2u(&self, index: usize) -> u32 {
        u32::from(self.indx2_units[index])
    }

    fn u2i(&self, units: u32) -> usize {
        usize::from(self.units2_indx[(units - 1) as usize])
    }

    fn get_u8(&self, off: u32) -> Result<u8, RarError> {
        self.mem.get(off as usize).copied().ok_or(PPMD_CORRUPT)
    }

    fn set_u8(&mut self, off: u32, value: u8) -> Result<(), RarError> {
        *self.mem.get_mut(off as usize).ok_or(PPMD_CORRUPT)? = value;
        Ok(())
    }

    fn get_u16(&self, off: u32) -> Result<u16, RarError> {
        let start = off as usize;
        let bytes = self
            .mem
            .get(start..start.checked_add(2).ok_or(PPMD_CORRUPT)?)
            .ok_or(PPMD_CORRUPT)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn set_u16(&mut self, off: u32, value: u16) -> Result<(), RarError> {
        let start = off as usize;
        let bytes = value.to_le_bytes();
        let slot = self
            .mem
            .get_mut(start..start.checked_add(2).ok_or(PPMD_CORRUPT)?)
            .ok_or(PPMD_CORRUPT)?;
        slot.copy_from_slice(&bytes);
        Ok(())
    }

    fn get_u32(&self, off: u32) -> Result<u32, RarError> {
        let start = off as usize;
        let bytes = self
            .mem
            .get(start..start.checked_add(4).ok_or(PPMD_CORRUPT)?)
            .ok_or(PPMD_CORRUPT)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn set_u32(&mut self, off: u32, value: u32) -> Result<(), RarError> {
        let start = off as usize;
        let bytes = value.to_le_bytes();
        let slot = self
            .mem
            .get_mut(start..start.checked_add(4).ok_or(PPMD_CORRUPT)?)
            .ok_or(PPMD_CORRUPT)?;
        slot.copy_from_slice(&bytes);
        Ok(())
    }

    fn copy_mem(&mut self, dst: u32, src: u32, len: u32) -> Result<(), RarError> {
        let len = len as usize;
        let tmp: Vec<u8> = self
            .mem
            .get(src as usize..src as usize + len)
            .ok_or(PPMD_CORRUPT)?
            .to_vec();
        let slot = self
            .mem
            .get_mut(dst as usize..dst as usize + len)
            .ok_or(PPMD_CORRUPT)?;
        slot.copy_from_slice(&tmp);
        Ok(())
    }

    fn read_state(&self, off: u32) -> Result<[u8; 6], RarError> {
        let bytes = self
            .mem
            .get(off as usize..off as usize + 6)
            .ok_or(PPMD_CORRUPT)?;
        let mut state = [0u8; 6];
        state.copy_from_slice(bytes);
        Ok(state)
    }

    fn write_state(&mut self, off: u32, state: &[u8; 6]) -> Result<(), RarError> {
        let slot = self
            .mem
            .get_mut(off as usize..off as usize + 6)
            .ok_or(PPMD_CORRUPT)?;
        slot.copy_from_slice(state);
        Ok(())
    }

    fn swap_states(&mut self, a: u32, b: u32) -> Result<(), RarError> {
        let first = self.read_state(a)?;
        let second = self.read_state(b)?;
        self.write_state(a, &second)?;
        self.write_state(b, &first)
    }

    fn state_sym(&self, off: u32) -> Result<u8, RarError> {
        self.get_u8(off)
    }

    fn state_freq(&self, off: u32) -> Result<u32, RarError> {
        Ok(u32::from(self.get_u8(off + 1)?))
    }

    fn set_state_freq(&mut self, off: u32, freq: u32) -> Result<(), RarError> {
        self.set_u8(off + 1, freq as u8)
    }

    fn state_succ(&self, off: u32) -> Result<u32, RarError> {
        self.get_u32(off + 2)
    }

    fn set_state_succ(&mut self, off: u32, succ: u32) -> Result<(), RarError> {
        self.set_u32(off + 2, succ)
    }

    fn ctx_num_stats(&self, ctx: u32) -> Result<u32, RarError> {
        Ok(u32::from(self.get_u16(ctx)?))
    }

    fn ctx_summ_freq(&self, ctx: u32) -> Result<u32, RarError> {
        Ok(u32::from(self.get_u16(ctx + 2)?))
    }

    fn set_ctx_summ_freq(&mut self, ctx: u32, summ: u32) -> Result<(), RarError> {
        self.set_u16(ctx + 2, summ as u16)
    }

    fn ctx_suffix(&self, ctx: u32) -> Result<u32, RarError> {
        self.get_u32(ctx + 8)
    }

    fn ctx_stats(&self, ctx: u32) -> Result<u32, RarError> {
        if self.ctx_num_stats(ctx)? == 1 {
            Ok(ctx + 2)
        } else {
            self.get_u32(ctx + 4)
        }
    }

    fn find_state(&self, ctx: u32, sym: u8) -> Result<u32, RarError> {
        let base = self.ctx_stats(ctx)?;
        let count = self.ctx_num_stats(ctx)?;
        for index in 0..count {
            let off = base + index * PPMD_STATE_SIZE;
            if self.state_sym(off)? == sym {
                return Ok(off);
            }
        }
        Err(PPMD_CORRUPT)
    }

    // -- sub-allocator -------------------------------------------------------

    fn insert_node(&mut self, node: u32, index: usize) -> Result<(), RarError> {
        let head = self.free_list[index];
        self.set_u32(node, head)?;
        self.free_list[index] = node;
        Ok(())
    }

    fn remove_node(&mut self, index: usize) -> Result<u32, RarError> {
        let node = self.free_list[index];
        let next = self.get_u32(node)?;
        self.free_list[index] = next;
        Ok(node)
    }

    fn split_block(
        &mut self,
        mut ptr: u32,
        old_index: usize,
        new_index: usize,
    ) -> Result<(), RarError> {
        let nu = self.i2u(old_index) - self.i2u(new_index);
        ptr += self.i2u(new_index) * PPMD_UNIT_SIZE;
        let mut index = self.u2i(nu);
        if self.i2u(index) != nu {
            index -= 1;
            let k = self.i2u(index);
            self.insert_node(ptr + k * PPMD_UNIT_SIZE, (nu - k - 1) as usize)?;
        }
        self.insert_node(ptr, index)
    }

    fn glue_free_blocks(&mut self) -> Result<(), RarError> {
        self.glue_count = 255;
        if self.lo_unit != self.hi_unit {
            self.set_u16(self.lo_unit, 1)?;
        }
        let mut list: u32 = 0;
        for index in 0..PPMD_NUM_INDEXES {
            let nu = self.i2u(index);
            let mut next = self.free_list[index];
            self.free_list[index] = 0;
            while next != 0 {
                let tmp = next;
                next = self.get_u32(tmp)?;
                self.set_u16(tmp, 0)?;
                self.set_u16(tmp + 2, nu as u16)?;
                self.set_u32(tmp + 4, list)?;
                list = tmp;
            }
        }
        let mut head = list;
        let mut prev: u32 = 0;
        let mut node = head;
        while node != 0 {
            let nu = u32::from(self.get_u16(node + 2)?);
            let next = self.get_u32(node + 4)?;
            if nu == 0 {
                if prev == 0 {
                    head = next;
                } else {
                    self.set_u32(prev + 4, next)?;
                }
                node = next;
                continue;
            }
            if prev == 0 {
                head = node;
            } else {
                self.set_u32(prev + 4, node)?;
            }
            prev = node;
            let mut total = nu;
            loop {
                let node2 = node + total * PPMD_UNIT_SIZE;
                total += u32::from(self.get_u16(node2 + 2)?);
                if self.get_u16(node2)? != 0 || total >= 0x1_0000 {
                    break;
                }
                self.set_u16(node + 2, total as u16)?;
                self.set_u16(node2 + 2, 0)?;
            }
            node = next;
        }
        let mut node = head;
        while node != 0 {
            let mut nu = u32::from(self.get_u16(node + 2)?);
            let next = self.get_u32(node + 4)?;
            if nu != 0 {
                let mut at = node;
                while nu > 128 {
                    self.insert_node(at, PPMD_NUM_INDEXES - 1)?;
                    nu -= 128;
                    at += 128 * PPMD_UNIT_SIZE;
                }
                let mut index = self.u2i(nu);
                if self.i2u(index) != nu {
                    index -= 1;
                    let k = self.i2u(index);
                    self.insert_node(at + k * PPMD_UNIT_SIZE, (nu - k - 1) as usize)?;
                }
                self.insert_node(at, index)?;
            }
            node = next;
        }
        Ok(())
    }

    fn alloc_units_rare(&mut self, index: usize) -> Result<Option<u32>, RarError> {
        if self.glue_count == 0 {
            self.glue_free_blocks()?;
            if self.free_list[index] != 0 {
                return Ok(Some(self.remove_node(index)?));
            }
        }
        let mut i = index;
        loop {
            i += 1;
            if i == PPMD_NUM_INDEXES {
                let bytes = self.i2u(index) * PPMD_UNIT_SIZE;
                self.glue_count = self.glue_count.wrapping_sub(1);
                return Ok(if self.units_start - self.text > bytes {
                    self.units_start -= bytes;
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

    fn alloc_units(&mut self, index: usize) -> Result<Option<u32>, RarError> {
        if self.free_list[index] != 0 {
            return Ok(Some(self.remove_node(index)?));
        }
        let bytes = self.i2u(index) * PPMD_UNIT_SIZE;
        if self.hi_unit.wrapping_sub(self.lo_unit) >= bytes && self.hi_unit >= self.lo_unit {
            let ptr = self.lo_unit;
            self.lo_unit += bytes;
            return Ok(Some(ptr));
        }
        self.alloc_units_rare(index)
    }

    fn alloc_context(&mut self) -> Result<Option<u32>, RarError> {
        if self.hi_unit != self.lo_unit {
            self.hi_unit -= PPMD_UNIT_SIZE;
            Ok(Some(self.hi_unit))
        } else if self.free_list[0] != 0 {
            Ok(Some(self.remove_node(0)?))
        } else {
            self.alloc_units_rare(0)
        }
    }

    fn restart_model(&mut self) -> Result<(), RarError> {
        self.free_list = [0; PPMD_NUM_INDEXES];
        self.text = 0;
        self.hi_unit = self.size;
        self.units_start = self.size - (self.size / 8 / PPMD_UNIT_SIZE) * 7 * PPMD_UNIT_SIZE;
        self.lo_unit = self.units_start;
        self.glue_count = 0;
        self.order_fall = self.max_order;
        self.init_rl = -i32::try_from(self.max_order.min(12)).unwrap_or(12) - 1;
        self.run_length = self.init_rl;
        self.prev_success = 0;

        self.hi_unit -= PPMD_UNIT_SIZE;
        let root = self.hi_unit;
        let stats = self.lo_unit;
        self.lo_unit += (256 / 2) * PPMD_UNIT_SIZE;
        self.max_ctx = root;
        self.min_ctx = root;
        self.found_state = stats;
        self.set_u16(root, 256)?;
        self.set_u16(root + 2, 257)?;
        self.set_u32(root + 4, stats)?;
        self.set_u32(root + 8, 0)?;
        for i in 0..256u32 {
            let off = stats + i * PPMD_STATE_SIZE;
            self.set_u8(off, i as u8)?;
            self.set_u8(off + 1, 1)?;
            self.set_u32(off + 2, 0)?;
        }
        for i in 0..128usize {
            for k in 0..8usize {
                let value =
                    (PPMD_BIN_SCALE - u32::from(PPMD_INIT_BIN_ESC[k]) / (i as u32 + 2)) as u16;
                let mut m = k;
                while m < 64 {
                    self.bin_summ[i][m] = value;
                    m += 8;
                }
            }
        }
        for i in 0..25usize {
            let summ = ((5 * i + 10) << (PPMD_PERIOD_BITS - 4)) as u16;
            for see in &mut self.see[i] {
                *see = PpmdSee {
                    summ,
                    shift: (PPMD_PERIOD_BITS - 4) as u8,
                    count: 4,
                };
            }
        }
        self.dummy_see = PpmdSee {
            summ: 0,
            shift: PPMD_PERIOD_BITS as u8,
            count: 64,
        };
        Ok(())
    }

    // -- model update --------------------------------------------------------

    fn create_successors(&mut self) -> Result<Option<u32>, RarError> {
        let mut c = self.min_ctx;
        let mut up_branch = self.state_succ(self.found_state)?;
        let mut ps: Vec<u32> = Vec::new();
        if self.order_fall != 0 {
            ps.push(self.found_state);
        }
        let mut guard = 0u32;
        while self.ctx_suffix(c)? != 0 {
            guard += 1;
            if guard > PPMD7_MAX_ORDER + 2 {
                return Err(PPMD_CORRUPT);
            }
            c = self.ctx_suffix(c)?;
            let s = if self.ctx_num_stats(c)? != 1 {
                self.find_state(c, self.state_sym(self.found_state)?)?
            } else {
                c + 2
            };
            if self.state_succ(s)? != up_branch {
                c = self.state_succ(s)?;
                if ps.is_empty() {
                    return Ok(Some(c));
                }
                break;
            }
            ps.push(s);
        }
        let new_sym = self.get_u8(up_branch)?;
        up_branch += 1;
        let new_freq = if self.ctx_num_stats(c)? == 1 {
            self.state_freq(c + 2)?
        } else {
            let s = self.find_state(c, new_sym)?;
            let cf = self.state_freq(s)?.wrapping_sub(1);
            let s0 = self
                .ctx_summ_freq(c)?
                .wrapping_sub(self.ctx_num_stats(c)?)
                .wrapping_sub(cf);
            if s0 == 0 {
                return Err(PPMD_CORRUPT);
            }
            if 2 * cf <= s0 {
                if 5 * cf > s0 { 2 } else { 1 }
            } else {
                2 + (2 * cf + s0 - 1) / (2 * s0)
            }
        };
        while let Some(s) = ps.pop() {
            let Some(c1) = self.alloc_context()? else {
                return Ok(None);
            };
            self.set_u16(c1, 1)?;
            self.set_u8(c1 + 2, new_sym)?;
            self.set_u8(c1 + 3, new_freq as u8)?;
            self.set_u32(c1 + 4, up_branch)?;
            self.set_u32(c1 + 8, c)?;
            self.set_state_succ(s, c1)?;
            c = c1;
        }
        Ok(Some(c))
    }

    fn update_model(&mut self) -> Result<(), RarError> {
        if self.state_freq(self.found_state)? < PPMD_MAX_FREQ / 4
            && self.ctx_suffix(self.min_ctx)? != 0
        {
            let c = self.ctx_suffix(self.min_ctx)?;
            if self.ctx_num_stats(c)? == 1 {
                let s = c + 2;
                if self.state_freq(s)? < 32 {
                    self.set_state_freq(s, self.state_freq(s)? + 1)?;
                }
            } else {
                let sym = self.state_sym(self.found_state)?;
                let base = self.ctx_stats(c)?;
                let mut s = self.find_state(c, sym)?;
                if s != base {
                    let prev = s - PPMD_STATE_SIZE;
                    if self.state_freq(s)? >= self.state_freq(prev)? {
                        self.swap_states(s, prev)?;
                        s = prev;
                    }
                }
                if self.state_freq(s)? < PPMD_MAX_FREQ - 9 {
                    self.set_state_freq(s, self.state_freq(s)? + 2)?;
                    let summ = self.ctx_summ_freq(c)?;
                    self.set_ctx_summ_freq(c, summ + 2)?;
                }
            }
        }

        if self.order_fall == 0 {
            match self.create_successors()? {
                Some(ctx) => {
                    self.max_ctx = ctx;
                    self.min_ctx = ctx;
                    self.set_state_succ(self.found_state, ctx)?;
                }
                None => self.restart_model()?,
            }
            return Ok(());
        }

        let found_sym = self.state_sym(self.found_state)?;
        self.set_u8(self.text, found_sym)?;
        self.text += 1;
        if self.text >= self.units_start {
            self.restart_model()?;
            return Ok(());
        }
        let mut max_succ = self.text;
        let mut min_succ = self.state_succ(self.found_state)?;
        if min_succ != 0 {
            if min_succ <= max_succ {
                match self.create_successors()? {
                    Some(cs) => min_succ = cs,
                    None => {
                        self.restart_model()?;
                        return Ok(());
                    }
                }
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                max_succ = min_succ;
                if self.max_ctx != self.min_ctx {
                    self.text -= 1;
                }
            }
        } else {
            self.set_state_succ(self.found_state, max_succ)?;
            min_succ = self.min_ctx;
        }

        let mc = self.min_ctx;
        let mut c = self.max_ctx;
        self.max_ctx = min_succ;
        self.min_ctx = min_succ;
        if c == mc {
            return Ok(());
        }
        let ns = self.ctx_num_stats(mc)?;
        let found_freq = self.state_freq(self.found_state)?;
        let s0 = self
            .ctx_summ_freq(mc)?
            .wrapping_sub(ns)
            .wrapping_sub(found_freq.wrapping_sub(1));
        let mut guard = 0u32;
        loop {
            guard += 1;
            if guard > PPMD7_MAX_ORDER + 2 {
                return Err(PPMD_CORRUPT);
            }
            let ns1 = self.ctx_num_stats(c)?;
            let mut sum;
            if ns1 != 1 {
                if ns1 & 1 == 0 {
                    let old_nu = ns1 >> 1;
                    let index = self.u2i(old_nu);
                    if index != self.u2i(old_nu + 1) {
                        let Some(ptr) = self.alloc_units(index + 1)? else {
                            self.restart_model()?;
                            return Ok(());
                        };
                        let old_ptr = self.ctx_stats(c)?;
                        self.copy_mem(ptr, old_ptr, old_nu * PPMD_UNIT_SIZE)?;
                        self.insert_node(old_ptr, index)?;
                        self.set_u32(c + 4, ptr)?;
                    }
                }
                let summ = self.ctx_summ_freq(c)?;
                sum = summ
                    + u32::from(2 * ns1 < ns)
                    + 2 * u32::from(4 * ns1 <= ns && summ <= 8 * ns1);
            } else {
                let Some(ptr) = self.alloc_units(0)? else {
                    self.restart_model()?;
                    return Ok(());
                };
                let symbol = self.get_u8(c + 2)?;
                let succ = self.get_u32(c + 4)?;
                self.set_u8(ptr, symbol)?;
                self.set_u32(ptr + 2, succ)?;
                self.set_u32(c + 4, ptr)?;
                let mut freq = self.state_freq(c + 2)?;
                if freq < PPMD_MAX_FREQ / 4 - 1 {
                    freq <<= 1;
                } else {
                    freq = PPMD_MAX_FREQ - 4;
                }
                self.set_state_freq(ptr, freq)?;
                sum = freq + self.init_esc + u32::from(ns > 3);
            }
            // The stats pointer field, not the inline one-state slot: a
            // just-converted context still reads as one-state.
            let s = self.get_u32(c + 4)? + ns1 * PPMD_STATE_SIZE;
            let cf = 2 * (sum + 6) * found_freq;
            let sf = s0 + sum;
            self.set_u8(s, found_sym)?;
            self.set_u16(c, (ns1 + 1) as u16)?;
            self.set_state_succ(s, max_succ)?;
            let new_freq = if cf < 6 * sf {
                sum += 3;
                1 + u32::from(cf > sf) + u32::from(cf >= 4 * sf)
            } else {
                let value = 4
                    + u32::from(cf >= 9 * sf)
                    + u32::from(cf >= 12 * sf)
                    + u32::from(cf >= 15 * sf);
                sum += value;
                value
            };
            self.set_ctx_summ_freq(c, sum)?;
            self.set_state_freq(s, new_freq)?;
            c = self.ctx_suffix(c)?;
            if c == mc {
                break;
            }
            if c == 0 {
                return Err(PPMD_CORRUPT);
            }
        }
        Ok(())
    }

    fn rescale(&mut self) -> Result<(), RarError> {
        let stats = self.ctx_stats(self.min_ctx)?;
        let mut s = self.found_state;
        if s != stats {
            let tmp = self.read_state(s)?;
            let mut dst = s;
            while dst != stats {
                let state = self.read_state(dst - PPMD_STATE_SIZE)?;
                self.write_state(dst, &state)?;
                dst -= PPMD_STATE_SIZE;
            }
            self.write_state(stats, &tmp)?;
            s = stats;
        }
        let mut sum_freq = self.state_freq(s)?;
        let mut esc_freq = self.ctx_summ_freq(self.min_ctx)?.wrapping_sub(sum_freq);
        let adder = u32::from(self.order_fall != 0);
        sum_freq = (sum_freq + 4 + adder) >> 1;
        let mut remaining = self.ctx_num_stats(self.min_ctx)? - 1;
        self.set_state_freq(s, sum_freq)?;
        loop {
            s += PPMD_STATE_SIZE;
            let mut freq = self.state_freq(s)?;
            esc_freq = esc_freq.wrapping_sub(freq);
            freq = (freq + adder) >> 1;
            sum_freq += freq;
            self.set_state_freq(s, freq)?;
            if freq > self.state_freq(s - PPMD_STATE_SIZE)? {
                let tmp = self.read_state(s)?;
                let mut s1 = s;
                loop {
                    let state = self.read_state(s1 - PPMD_STATE_SIZE)?;
                    self.write_state(s1, &state)?;
                    s1 -= PPMD_STATE_SIZE;
                    if s1 == stats || freq <= self.state_freq(s1 - PPMD_STATE_SIZE)? {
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
        if self.state_freq(s)? == 0 {
            let mut removed = 0u32;
            loop {
                removed += 1;
                s -= PPMD_STATE_SIZE;
                if self.state_freq(s)? != 0 {
                    break;
                }
            }
            esc_freq += removed;
            let num_stats = self.ctx_num_stats(self.min_ctx)?;
            let num_new = num_stats.wrapping_sub(removed);
            self.set_u16(self.min_ctx, num_new as u16)?;
            let n0 = (num_stats + 1) >> 1;
            if num_new == 1 {
                let mut freq = self.state_freq(stats)?;
                loop {
                    esc_freq >>= 1;
                    freq = (freq + 1) >> 1;
                    if esc_freq <= 1 {
                        break;
                    }
                }
                self.copy_mem(self.min_ctx + 2, stats, PPMD_STATE_SIZE)?;
                self.set_state_freq(self.min_ctx + 2, freq)?;
                self.found_state = self.min_ctx + 2;
                self.insert_node(stats, self.u2i(n0))?;
                return Ok(());
            }
            let n1 = (num_new + 1) >> 1;
            if n0 != n1 {
                let i0 = self.u2i(n0);
                let i1 = self.u2i(n1);
                if i0 != i1 {
                    if self.free_list[i1] != 0 {
                        let ptr = self.remove_node(i1)?;
                        self.set_u32(self.min_ctx + 4, ptr)?;
                        self.copy_mem(ptr, stats, n1 * PPMD_UNIT_SIZE)?;
                        self.insert_node(stats, i0)?;
                    } else {
                        self.split_block(stats, i0, i1)?;
                    }
                }
            }
        }
        let summ = sum_freq.wrapping_add(esc_freq).wrapping_sub(esc_freq >> 1);
        self.set_ctx_summ_freq(self.min_ctx, summ)?;
        self.found_state = self.ctx_stats(self.min_ctx)?;
        Ok(())
    }

    fn make_esc_freq(&mut self, num_masked: u32) -> Result<(PpmdSeeRef, u32), RarError> {
        let mc = self.min_ctx;
        let num_stats = self.ctx_num_stats(mc)?;
        if num_stats == 256 {
            return Ok((PpmdSeeRef::Dummy, 1));
        }
        if num_masked >= num_stats {
            return Err(PPMD_CORRUPT);
        }
        let non_masked = num_stats - num_masked;
        let suffix = self.ctx_suffix(mc)?;
        if suffix == 0 {
            return Err(PPMD_CORRUPT);
        }
        let suffix_stats = self.ctx_num_stats(suffix)?;
        let row = usize::from(self.ns2_indx[(non_masked - 1) as usize]);
        let index = usize::from(non_masked < suffix_stats.wrapping_sub(num_stats))
            + 2 * usize::from(self.ctx_summ_freq(mc)? < 11 * num_stats)
            + 4 * usize::from(num_masked > non_masked)
            + self.hi_bits_flag as usize;
        if row >= 25 || index >= 16 {
            return Err(PPMD_CORRUPT);
        }
        let entry = &mut self.see[row][index];
        let summ = u32::from(entry.summ);
        let r = summ >> entry.shift;
        entry.summ = (summ - r) as u16;
        Ok((PpmdSeeRef::Table(row, index), r + u32::from(r == 0)))
    }

    fn see_mut(&mut self, reference: PpmdSeeRef) -> &mut PpmdSee {
        match reference {
            PpmdSeeRef::Dummy => &mut self.dummy_see,
            PpmdSeeRef::Table(row, index) => &mut self.see[row][index],
        }
    }

    fn next_context(&mut self) -> Result<(), RarError> {
        let c = self.state_succ(self.found_state)?;
        if self.order_fall == 0 && c > self.text {
            self.max_ctx = c;
            self.min_ctx = c;
            Ok(())
        } else {
            self.update_model()
        }
    }

    fn update1(&mut self) -> Result<(), RarError> {
        let s = self.found_state;
        let freq = self.state_freq(s)? + 4;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.set_ctx_summ_freq(self.min_ctx, summ + 4)?;
        self.set_state_freq(s, freq)?;
        let base = self.ctx_stats(self.min_ctx)?;
        if s > base && freq > self.state_freq(s - PPMD_STATE_SIZE)? {
            let prev = s - PPMD_STATE_SIZE;
            self.swap_states(s, prev)?;
            self.found_state = prev;
            if freq > PPMD_MAX_FREQ {
                self.rescale()?;
            }
        }
        self.next_context()
    }

    fn update1_0(&mut self) -> Result<(), RarError> {
        let s = self.found_state;
        let freq = self.state_freq(s)?;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.prev_success = u32::from(2 * freq > summ);
        self.run_length += self.prev_success as i32;
        self.set_ctx_summ_freq(self.min_ctx, summ + 4)?;
        let freq = freq + 4;
        self.set_state_freq(s, freq)?;
        if freq > PPMD_MAX_FREQ {
            self.rescale()?;
        }
        self.next_context()
    }

    fn update2(&mut self) -> Result<(), RarError> {
        let s = self.found_state;
        let freq = self.state_freq(s)? + 4;
        self.run_length = self.init_rl;
        let summ = self.ctx_summ_freq(self.min_ctx)?;
        self.set_ctx_summ_freq(self.min_ctx, summ + 4)?;
        self.set_state_freq(s, freq)?;
        if freq > PPMD_MAX_FREQ {
            self.rescale()?;
        }
        self.update_model()
    }

    fn get_bin_summ(&mut self) -> Result<(usize, usize), RarError> {
        let mc = self.min_ctx;
        let suffix = self.ctx_suffix(mc)?;
        if suffix == 0 {
            return Err(PPMD_CORRUPT);
        }
        let one = mc + 2;
        let freq = self.state_freq(one)?;
        if freq == 0 || freq > 128 {
            return Err(PPMD_CORRUPT);
        }
        self.hi_bits_flag = ((u32::from(self.state_sym(self.found_state)?) + 0xC0) >> 5) & (1 << 3);
        let flag4 = ((u32::from(self.state_sym(one)?) + 0xC0) >> 4) & (1 << 4);
        let run_bits = ((self.run_length >> 26) & 0x20) as u32;
        let suffix_stats = self.ctx_num_stats(suffix)?;
        if suffix_stats == 0 || suffix_stats > 256 {
            return Err(PPMD_CORRUPT);
        }
        let index = self.prev_success
            + run_bits
            + u32::from(self.ns2bs_indx[(suffix_stats - 1) as usize])
            + flag4
            + self.hi_bits_flag;
        if index > 63 {
            return Err(PPMD_CORRUPT);
        }
        Ok(((freq - 1) as usize, index as usize))
    }

    fn decode_symbol(&mut self, reader: &mut BitReader<'_>) -> Result<u8, RarError> {
        let mut char_mask = [true; 256];
        if self.ctx_num_stats(self.min_ctx)? != 1 {
            let summ_freq = self.ctx_summ_freq(self.min_ctx)?;
            if summ_freq > self.rc.range {
                return Err(PPMD_CORRUPT);
            }
            let threshold = self.rc.threshold(summ_freq)?;
            let hi_cnt = threshold;
            let mut count = threshold as i64;
            let stats = self.ctx_stats(self.min_ctx)?;
            let mut s = stats;
            count -= i64::from(self.state_freq(s)?);
            if count < 0 {
                let freq = self.state_freq(s)?;
                self.rc.decode_final(0, freq, reader)?;
                self.found_state = s;
                let sym = self.state_sym(s)?;
                self.update1_0()?;
                return Ok(sym);
            }
            self.prev_success = 0;
            let num_stats = self.ctx_num_stats(self.min_ctx)?;
            let mut left = num_stats - 1;
            loop {
                s += PPMD_STATE_SIZE;
                count -= i64::from(self.state_freq(s)?);
                if count < 0 {
                    let freq = self.state_freq(s)?;
                    let start = (i64::from(hi_cnt) - count - i64::from(freq)) as u32;
                    self.rc.decode_final(start, freq, reader)?;
                    self.found_state = s;
                    let sym = self.state_sym(s)?;
                    self.update1()?;
                    return Ok(sym);
                }
                if left <= 1 {
                    break;
                }
                left -= 1;
            }
            if hi_cnt >= summ_freq {
                return Err(PPMD_CORRUPT);
            }
            let hi_cnt = (i64::from(hi_cnt) - count) as u32;
            self.rc.decode(hi_cnt, summ_freq - hi_cnt);
            self.hi_bits_flag =
                ((u32::from(self.state_sym(self.found_state)?) + 0xC0) >> 5) & (1 << 3);
            for index in 0..self.ctx_num_stats(self.min_ctx)? {
                let sym = self.state_sym(stats + index * PPMD_STATE_SIZE)?;
                char_mask[usize::from(sym)] = false;
            }
        } else {
            let s = self.min_ctx + 2;
            let (row, col) = self.get_bin_summ()?;
            let prob = u32::from(self.bin_summ[row][col]);
            let size0 = (self.rc.range >> 14).wrapping_mul(prob);
            let mean = (prob + (1 << (PPMD_PERIOD_BITS - 2))) >> PPMD_PERIOD_BITS;
            let updated = prob.wrapping_sub(mean);
            if self.rc.code < size0 {
                self.bin_summ[row][col] = (updated + (1 << PPMD_INT_BITS)) as u16;
                self.rc.range = size0;
                self.rc.normalize(reader)?;
                let freq = self.state_freq(s)?;
                let next = self.state_succ(s)?;
                let sym = self.state_sym(s)?;
                self.found_state = s;
                self.prev_success = 1;
                self.run_length += 1;
                self.set_state_freq(s, freq + u32::from(freq < 128))?;
                if self.order_fall == 0 && next > self.text {
                    self.max_ctx = next;
                    self.min_ctx = next;
                } else {
                    self.update_model()?;
                }
                return Ok(sym);
            }
            self.bin_summ[row][col] = updated as u16;
            self.init_esc = u32::from(PPMD_EXP_ESCAPE[(updated >> 10) as usize]);
            self.rc.low = self.rc.low.wrapping_add(size0);
            self.rc.code = self.rc.code.wrapping_sub(size0);
            self.rc.range = (self.rc.range & !(PPMD_BIN_SCALE - 1)).wrapping_sub(size0);
            char_mask[usize::from(self.state_sym(s)?)] = false;
            self.prev_success = 0;
        }

        loop {
            self.rc.normalize(reader)?;
            let mut mc = self.min_ctx;
            let num_masked = self.ctx_num_stats(mc)?;
            let mut guard = 0u32;
            loop {
                guard += 1;
                if guard > PPMD7_MAX_ORDER + 2 {
                    return Err(PPMD_CORRUPT);
                }
                self.order_fall += 1;
                let suffix = self.ctx_suffix(mc)?;
                if suffix == 0 {
                    return Err(PPMD_CORRUPT);
                }
                mc = suffix;
                if self.ctx_num_stats(mc)? != num_masked {
                    break;
                }
            }
            let stats = self.ctx_stats(mc)?;
            let count_stats = self.ctx_num_stats(mc)?;
            let mut hi_cnt = 0u32;
            for index in 0..count_stats {
                let s = stats + index * PPMD_STATE_SIZE;
                if char_mask[usize::from(self.state_sym(s)?)] {
                    hi_cnt += self.state_freq(s)?;
                }
            }
            self.min_ctx = mc;
            let (see_ref, esc_freq) = self.make_esc_freq(num_masked)?;
            let freq_sum = esc_freq + hi_cnt;
            if freq_sum > self.rc.range {
                return Err(PPMD_CORRUPT);
            }
            let count = self.rc.threshold(freq_sum)?;
            if count < hi_cnt {
                let mut cnt = i64::from(count);
                let base = self.ctx_stats(self.min_ctx)?;
                let mut s = base;
                loop {
                    if char_mask[usize::from(self.state_sym(s)?)] {
                        cnt -= i64::from(self.state_freq(s)?);
                    }
                    s += PPMD_STATE_SIZE;
                    if cnt < 0 {
                        break;
                    }
                }
                s -= PPMD_STATE_SIZE;
                let freq = self.state_freq(s)?;
                let start = (i64::from(count) - cnt - i64::from(freq)) as u32;
                self.rc.decode_final(start, freq, reader)?;
                self.see_mut(see_ref).update();
                self.found_state = s;
                let sym = self.state_sym(s)?;
                self.update2()?;
                return Ok(sym);
            }
            if count >= freq_sum {
                return Err(PPMD_CORRUPT);
            }
            self.rc.decode(hi_cnt, freq_sum - hi_cnt);
            let see = self.see_mut(see_ref);
            see.summ = see.summ.wrapping_add(freq_sum as u16);
            let base = self.ctx_stats(self.min_ctx)?;
            for index in 0..self.ctx_num_stats(self.min_ctx)? {
                let sym = self.state_sym(base + index * PPMD_STATE_SIZE)?;
                char_mask[usize::from(sym)] = false;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RAR5 password decryption
// ---------------------------------------------------------------------------

/// Key material a RAR5 password yields for one salt and KDF count.
struct Rar5Key {
    /// AES-256 key.
    key: [u8; 32],
    /// Key for keyed checksums.
    hash_key: [u8; 32],
    /// Password check value.
    check: [u8; 8],
}

/// Derive the RAR5 keys from a password.
///
/// PBKDF2-HMAC-SHA256 over the salt with 2^`kdf_count` iterations yields the
/// AES key, and the two following 16-iteration stretches of the same chain
/// yield the checksum key and the password check value, as unrar's KDF does.
fn rar5_derive_key(password: &[u8], salt: &[u8; 16], kdf_count: u8) -> Option<Rar5Key> {
    if kdf_count > MAX_KDF_EXPONENT {
        return None;
    }
    let iterations = 1u64 << kdf_count;
    let mut salted = [0u8; 20];
    salted[..16].copy_from_slice(salt);
    salted[19] = 1; // PBKDF2 block index, appended big-endian.

    let mut chain = hmac(HashAlgorithm::Sha256, password, &salted);
    let mut key = [0u8; 32];
    key.copy_from_slice(&chain);
    for _ in 1..iterations {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in key.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }

    let mut hash_key = key;
    for _ in 0..16 {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in hash_key.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }
    let mut check_value = hash_key;
    for _ in 0..16 {
        chain = hmac(HashAlgorithm::Sha256, password, &chain);
        for (byte, next) in check_value.iter_mut().zip(&chain) {
            *byte ^= next;
        }
    }
    let mut check = [0u8; 8];
    for (index, byte) in check_value.iter().enumerate() {
        check[index % 8] ^= byte;
    }
    Some(Rar5Key {
        key,
        hash_key,
        check,
    })
}

/// Whether a stored password check value belongs to the derived key.
///
/// The field is 8 check bytes plus a 4-byte checksum of them; a field whose
/// checksum does not match is ignored, as unrar ignores it, and the data
/// checksum decides later.
fn rar5_check_password(encryption: &RarEncryption, key: &Rar5Key) -> bool {
    let Some(check) = encryption.check else {
        return true;
    };
    let digest = HashAlgorithm::Sha256.digest(&check[..8]);
    if check[8..] != digest[..4] {
        return true;
    }
    key.check == check[..8]
}

/// The keyed checksum RAR5 stores instead of the plain CRC-32 when encryption
/// requests tweaked checksums (unrar's `ConvertHashToMAC`).
fn rar5_tweaked_crc(hash_key: &[u8; 32], crc: u32) -> u32 {
    let digest = hmac(HashAlgorithm::Sha256, hash_key, &crc.to_le_bytes());
    let mut mac = 0u32;
    for (index, byte) in digest.iter().enumerate() {
        mac ^= u32::from(*byte) << ((index & 3) * 8);
    }
    mac
}

/// One RAR5 data area decrypted with a password.
fn rar5_decrypt(
    encryption: &RarEncryption,
    password: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, Rar5Key), RarReadError> {
    if encryption.version != 0 {
        return Err(RarReadError::UnsupportedMethod(RarMethod::Unknown(0)));
    }
    let key = rar5_derive_key(password, &encryption.salt, encryption.kdf_count)
        .ok_or(RarReadError::WrongPassword)?;
    if !rar5_check_password(encryption, &key) {
        return Err(RarReadError::WrongPassword);
    }
    let iv = encryption.iv.ok_or(RarReadError::CorruptData)?;
    let mut output = data.to_vec();
    if output.is_empty() {
        return Ok((output, key));
    }
    if !output.len().is_multiple_of(16) {
        return Err(RarReadError::CorruptData);
    }
    let cipher = Aes::new(&key.key).map_err(|_| RarReadError::CorruptData)?;
    cipher
        .decrypt_cbc(&iv, &mut output)
        .map_err(|_| RarReadError::CorruptData)?;
    Ok((output, key))
}

/// Decrypt one encrypted RAR5 header, returning its plaintext and the offset
/// where its encrypted data area starts.
///
/// The header starts with a 16-byte initialization vector, followed by the
/// AES-256-CBC encrypted header padded to 16 bytes; the data area after it is
/// encrypted separately with the entry's own key.
fn decrypt_header5(
    bytes: &[u8],
    offset: usize,
    key: &Rar5Key,
) -> Result<(Vec<u8>, usize), RarError> {
    let iv_end = offset
        .checked_add(16)
        .ok_or(RarError::Truncated("RAR5 encrypted header"))?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(
        bytes
            .get(offset..iv_end)
            .ok_or(RarError::Truncated("RAR5 encrypted header"))?,
    );
    let cipher = Aes::new(&key.key).map_err(|_| RarError::InvalidHeader("RAR5 encryption key"))?;

    let available = bytes
        .get(iv_end..)
        .ok_or(RarError::Truncated("RAR5 encrypted header"))?;
    let mut first = [0u8; 16];
    first.copy_from_slice(
        available
            .get(..16)
            .ok_or(RarError::Truncated("RAR5 encrypted header"))?,
    );
    cipher
        .decrypt_cbc(&iv, &mut first)
        .map_err(|_| RarError::InvalidHeader("RAR5 encrypted header"))?;
    let (block_size, size_end) =
        read_vint(&first, 4).ok_or(RarError::InvalidHeader("RAR5 encrypted header size"))?;
    let block_size = usize::try_from(block_size).map_err(|_| RarError::TooLarge)?;
    if block_size == 0 || block_size > MAX_HEADER_SIZE {
        return Err(RarError::TooLarge);
    }
    let plain_size = size_end.checked_add(block_size).ok_or(RarError::TooLarge)?;
    let encrypted_size = plain_size.div_ceil(16) * 16;
    let mut buffer = available
        .get(..encrypted_size)
        .ok_or(RarError::Truncated("RAR5 encrypted header"))?
        .to_vec();
    cipher
        .decrypt_cbc(&iv, &mut buffer)
        .map_err(|_| RarError::InvalidHeader("RAR5 encrypted header"))?;

    let plain = &buffer[..plain_size];
    let crc = u32_at(plain, 0).ok_or(RarError::InvalidHeader("RAR5 encrypted header"))?;
    if crc32fast::hash(&plain[4..]) != crc {
        return Err(RarError::BadChecksum);
    }
    let data_start = iv_end
        .checked_add(encrypted_size)
        .ok_or(RarError::TooLarge)?;
    Ok((plain.to_vec(), data_start))
}

// ---------------------------------------------------------------------------
// RAR4 password decryption
// ---------------------------------------------------------------------------

/// RAR4 key derivation rounds; the format fixes this count.
const RAR4_KDF_ROUNDS: u32 = 0x40000;

/// AES-128 key and IV a RAR4 password yields.
struct Rar4Key {
    key: [u8; 16],
    iv: [u8; 16],
}

/// Derive the RAR4 AES key and IV.
///
/// RAR4 hashes the UTF-16LE password, followed by the 8-byte salt when the
/// header has one, with SHA-1 for a fixed 0x40000 rounds, appending the round
/// number in three little-endian bytes each time. The final digest is the key,
/// and the last byte of the digest every 1/16 of the rounds forms the IV.
fn rar4_derive_key(password: &[u8], salt: Option<&[u8; 8]>) -> Rar4Key {
    // Bound the hashed password so hostile input cannot force huge work.
    let password = &password[..password.len().min(1024)];
    let mut raw = Vec::with_capacity(password.len() * 2 + 8);
    for unit in String::from_utf8_lossy(password).encode_utf16() {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    if let Some(salt) = salt {
        raw.extend_from_slice(salt);
    }

    let mut context = Sha1::new();
    let mut iv = [0u8; 16];
    for round in 0..RAR4_KDF_ROUNDS {
        context.update(&raw);
        context.update([round as u8, (round >> 8) as u8, (round >> 16) as u8]);
        if round % (RAR4_KDF_ROUNDS / 16) == 0 {
            // The last byte of the big-endian digest is the low byte of
            // unrar's native-endian digest word on little-endian hosts.
            let digest = context.clone().finalize();
            iv[(round / (RAR4_KDF_ROUNDS / 16)) as usize] = digest[19];
        }
    }
    let digest = context.finalize();
    let mut key = [0u8; 16];
    for word in 0..4 {
        for byte in 0..4 {
            key[word * 4 + byte] = digest[word * 4 + 3 - byte];
        }
    }
    Rar4Key { key, iv }
}

/// Decrypt one RAR4 encrypted area.
fn rar4_decrypt(key: &Rar4Key, data: &[u8]) -> Result<Vec<u8>, RarReadError> {
    let mut output = data.to_vec();
    if output.is_empty() {
        return Ok(output);
    }
    if !output.len().is_multiple_of(16) {
        return Err(RarReadError::CorruptData);
    }
    let cipher = Aes::new(&key.key).map_err(|_| RarReadError::CorruptData)?;
    cipher
        .decrypt_cbc(&key.iv, &mut output)
        .map_err(|_| RarReadError::CorruptData)?;
    Ok(output)
}

/// Decrypt one encrypted RAR4 header, returning its plaintext and the offset
/// where its data area starts.
fn decrypt_header4(
    bytes: &[u8],
    offset: usize,
    password: &[u8],
) -> Result<(Vec<u8>, usize), RarError> {
    let salt_end = offset
        .checked_add(8)
        .ok_or(RarError::Truncated("RAR4 encrypted header"))?;
    let mut salt = [0u8; 8];
    salt.copy_from_slice(
        bytes
            .get(offset..salt_end)
            .ok_or(RarError::Truncated("RAR4 encrypted header"))?,
    );
    let key = rar4_derive_key(password, Some(&salt));
    let cipher = Aes::new(&key.key).map_err(|_| RarError::InvalidHeader("RAR4 encryption key"))?;

    let available = bytes
        .get(salt_end..)
        .ok_or(RarError::Truncated("RAR4 encrypted header"))?;
    let mut first = [0u8; 16];
    first.copy_from_slice(
        available
            .get(..16)
            .ok_or(RarError::Truncated("RAR4 encrypted header"))?,
    );
    cipher
        .decrypt_cbc(&key.iv, &mut first)
        .map_err(|_| RarError::InvalidHeader("RAR4 encrypted header"))?;
    let head_size = usize::from(u16::from_le_bytes([first[5], first[6]]));
    // A wrong password decrypts to an impossible size or checksum; the error
    // says so rather than pretending the archive is merely truncated.
    if !(7..=MAX_HEADER_SIZE).contains(&head_size) {
        return Err(RarError::WrongPassword);
    }
    let encrypted_size = head_size.div_ceil(16) * 16;
    let Some(ciphertext) = available.get(..encrypted_size) else {
        return Err(RarError::WrongPassword);
    };
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_cbc(&key.iv, &mut buffer)
        .map_err(|_| RarError::InvalidHeader("RAR4 encrypted header"))?;
    let plain = buffer[..head_size].to_vec();
    match Header4::read(&plain, 0) {
        Ok(_) => {}
        // A wrong password is the usual reason a decrypted header fails its
        // checksum.
        Err(RarError::BadChecksum) => return Err(RarError::WrongPassword),
        Err(error) => return Err(error),
    }
    let data_start = salt_end
        .checked_add(encrypted_size)
        .ok_or(RarError::TooLarge)?;
    Ok((plain, data_start))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// The RAR format whose signature starts at `offset`, RAR5 checked first
/// because its signature extends the RAR4 one.
fn signature_at(bytes: &[u8], offset: usize) -> Option<RarVersion> {
    let rest = bytes.get(offset..)?;
    if rest.starts_with(RAR5_SIGNATURE) {
        Some(RarVersion::Rar5)
    } else if rest.starts_with(RAR4_SIGNATURE) {
        Some(RarVersion::Rar4)
    } else {
        None
    }
}

fn signature_len(version: RarVersion) -> usize {
    match version {
        RarVersion::Rar4 => RAR4_SIGNATURE.len(),
        RarVersion::Rar5 => RAR5_SIGNATURE.len(),
        RarVersion::Unknown => 0,
    }
}

fn find_signature_from(bytes: &[u8], from: usize) -> Option<(usize, RarVersion)> {
    (from.min(bytes.len())..bytes.len())
        .find_map(|offset| signature_at(bytes, offset).map(|version| (offset, version)))
}

/// The signature to start recovery from: the first one followed by a
/// plausible main (or encryption) header, falling back to the first signature
/// so a damaged main header is still walked.
fn find_start(bytes: &[u8]) -> Option<(usize, RarVersion)> {
    let mut first = None;
    let mut offset = 0usize;
    let mut probes = 0usize;
    loop {
        let Some((at, version)) = find_signature_from(bytes, offset) else {
            return first;
        };
        first.get_or_insert((at, version));
        if probes >= MAX_START_PROBES {
            return first;
        }
        probes += 1;
        let after = at + signature_len(version);
        let plausible = match version {
            RarVersion::Rar4 => matches!(
                Header4::read(bytes, after),
                Ok(header) if matches!(header.head_type, RAR4_MAIN | RAR4_ENDARC)
            ),
            RarVersion::Rar5 => matches!(
                Header5::read(bytes, after),
                Ok(header)
                    if matches!(
                        header.head_type,
                        RAR5_MAIN | RAR5_ENCRYPTION | RAR5_END
                    )
            ),
            RarVersion::Unknown => false,
        };
        if plausible {
            return Some((at, version));
        }
        offset = at + 1;
    }
}

fn is_dir_name(name: &str) -> bool {
    name.ends_with('/') || name.ends_with('\\')
}

/// Comment bytes decoded as text up to the first NUL, which terminates a
/// comment stored in a padded data area.
fn decode_comment(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Bytes decoded as text with trailing NUL padding removed.
fn decode_text(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |index| index + 1);
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let field = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([field[0], field[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}

/// Read a RAR5 variable-length integer: little-endian base-128, at most ten
/// bytes for a `u64`.
fn read_vint(bytes: &[u8], mut position: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *bytes.get(position)?;
        position += 1;
        if shift == 63 && (byte & 0x7F) > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some((value, position));
        }
        shift += 7;
    }
    None
}

/// A bounds-checked cursor over a byte slice.
struct SliceReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        SliceReader { data, position: 0 }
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

    fn vint(&mut self) -> Option<u64> {
        let (value, position) = read_vint(self.data, self.position)?;
        self.position = position;
        Some(value)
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

/// Proleptic Gregorian date for days since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, the inverse of [`days_from_civil`]).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

/// `YYYY-MM-DD HH:MM:SS` in UTC for Unix seconds.
fn format_unix_time(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rest / 3_600,
        (rest % 3_600) / 60,
        rest % 60
    )
}

const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;

/// Windows FILETIME (100 ns ticks since 1601-01-01) as Unix seconds, flooring
/// sub-second precision.
fn filetime_to_unix(filetime: u64) -> i64 {
    let ticks = i128::from(filetime) - i128::from(FILETIME_UNIX_EPOCH);
    let seconds = ticks.div_euclid(i128::from(FILETIME_TICKS_PER_SECOND));
    seconds.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}
