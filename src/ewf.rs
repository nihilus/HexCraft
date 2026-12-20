//! EWF (Expert Witness Compression Format) evidence-file reader.
//!
//! Handles version 1 EWF sets (EWF-E01 and the original EWF) given as ordered
//! segment files: the 13-byte segment header, the 76-byte section descriptors
//! and the header, volume, sectors, table and hash sections. Chunk data is
//! read lazily through the chunk tables and decompressed with
//! [`crate::inflate`], so a multi-segment evidence set is never loaded whole.
//!
//! Version 2 EWF (EWF2-Ex01) segment files are read through their section
//! chain: device information, case data, sector data, sector tables and hash
//! sections.
//!
//! Logical evidence sets (EWF-L01 and EWF2-Lx01) reuse the same chunk
//! framing, but the chunk stream is the concatenation of the stored files
//! and an `ltree` (version 1) or single-files data (version 2) section
//! lists them. They are exposed through [`Ewf::logical_files`] and
//! [`Ewf::read_logical_file`]; [`Ewf::read_at`] still reads the underlying
//! concatenated stream.
//!
//! EWF sets can also be written: [`EwfWriter`] assembles E01 and Ex01
//! segments, and [`Ewf::save_to_paths`] or [`export_to_file`] write a set to
//! disk.
//!
//! An encrypted version 1 set is read with [`Ewf::open_with_password`] or
//! [`Ewf::from_segments_with_password`]: its `encryption` section names the
//! password-derived AES-256-CBC key of the chunk data (see [`EwfEncryption`]).
//! An encrypted version 2 set carries the same field set in an encryption
//! section (see `V2_SECTION_ENCRYPTION`) and encrypts whole sections flagged
//! [`V2_DATA_FLAG_ENCRYPTED`] with that key. Without a password an encrypted
//! set reports [`EwfError::PasswordRequired`]; a wrong one
//! [`EwfError::WrongPassword`]. [`EwfWriter::with_password`] writes such an
//! encrypted E01; version 2 output is never encrypted.

use crate::checksums::adler32;
use crate::inflate;
use crate::luks::{Aes, HashAlgorithm, pbkdf2};
use md5::{Digest, Md5};
use sha1::Sha1;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Signature of an EWF version 1 segment file (EWF-E01 and EWF-S01).
const V1_SIGNATURE: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\x00";
/// Signature of an EWF-L01 (logical evidence) segment file.
const LVF_SIGNATURE: &[u8; 8] = b"LVF\x09\x0d\x0a\xff\x00";
/// Signature of an EWF version 2 (EWF2-Ex01) segment file.
const V2_SIGNATURE: &[u8; 8] = b"EVF2\x0d\x0a\x81\x00";
/// Signature of an EWF-Lx01 (EWF2 logical evidence) segment file.
const LEF2_SIGNATURE: &[u8; 8] = b"LEF2\x0d\x0a\x81\x00";

/// Size of the EWF version 1 segment file header.
const V1_HEADER_LEN: usize = 13;
/// Size of the EWF version 2 segment file header.
const V2_HEADER_LEN: usize = 32;
/// Size of a version 1 section descriptor.
const SECTION_DESCRIPTOR_LEN: usize = 76;
/// Size of the volume section data in the original EWF specification.
const VOLUME_V1_LEN: usize = 94;
/// Size of the volume/disk section data written by FTK Imager and EnCase.
const VOLUME_E01_LEN: usize = 1052;
/// Size of an EWF2 section descriptor, stored after its section data.
const V2_DESCRIPTOR_LEN: usize = 64;

/// EWF2 section types.
const V2_SECTION_DEVICE_INFORMATION: u32 = 0x01;
const V2_SECTION_CASE_DATA: u32 = 0x02;
const V2_SECTION_SECTOR_DATA: u32 = 0x03;
const V2_SECTION_SECTOR_TABLE: u32 = 0x04;
/// Encryption parameters of an encrypted version 2 set: the serialized field
/// set of a version 1 `encryption` section, carried as (compressed) UTF-16
/// text like the other version 2 metadata sections. No type in the parsed
/// version 2 chain names these parameters, so this layout is the one this
/// reader defines for [`V2_DATA_FLAG_ENCRYPTED`] sections; the identifier is
/// unused by every other section type parsed here.
const V2_SECTION_ENCRYPTION: u32 = 0x06;
const V2_SECTION_MD5_HASH: u32 = 0x08;
const V2_SECTION_SHA1_HASH: u32 = 0x09;
const V2_SECTION_NEXT: u32 = 0x0d;
const V2_SECTION_DONE: u32 = 0x0f;
const V2_SECTION_SINGLE_FILES_DATA: u32 = 0x20;

/// Size of the version 1 `ltree` section header (MD5, data size, checksum).
const LTREE_HEADER_LEN: usize = 48;
/// Deepest file-entry nesting accepted in a single-files table, so a hostile
/// sub-entry count cannot drive the parser into unbounded recursion.
const MAX_LOGICAL_ENTRY_DEPTH: usize = 128;
/// The `opr` flag marking sparse logical file data (one repeated byte, or a
/// copy referenced by the duplicate data offset).
const LOGICAL_FLAG_SPARSE_DATA: u64 = 0x0400_0000;

/// EWF2 section data flags.
const V2_DATA_FLAG_MD5_HASHED: u32 = 0x01;
const V2_DATA_FLAG_ENCRYPTED: u32 = 0x02;

/// EWF2 chunk data flags.
const V2_CHUNK_COMPRESSED: u32 = 0x01;
const V2_CHUNK_CHECKSUMED: u32 = 0x02;
const V2_CHUNK_PATTERN_FILL: u32 = 0x04;

/// EWF2 compression methods from the segment file header.
const V2_COMPRESSION_NONE: u16 = 0;
const V2_COMPRESSION_DEFLATE: u16 = 1;
const V2_COMPRESSION_BZIP2: u16 = 2;

/// Largest uncompressed chunk accepted, covering the largest legal block
/// (32768 sectors of 2048 bytes would be 64 MiB; this leaves headroom).
const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
/// Largest stored chunk range accepted, compressed or padded.
const MAX_CHUNK_DATA_SIZE: u64 = 128 * 1024 * 1024;
/// Largest header/header2 text accepted after decompression.
const MAX_METADATA_SIZE: usize = 16 * 1024 * 1024;
/// Smallest bound on the media bytes a declared-but-missing tail may add to
/// verification and repair; a larger recovered media raises the bound to its
/// own size. It keeps a hostile volume from amplifying a tiny set into
/// gigabytes of zero fill.
const MIN_MISSING_BYTES: u64 = 16 * 1024 * 1024;

/// Largest encryption section accepted: a short serialized field set.
const MAX_ENCRYPTION_SECTION_SIZE: usize = 64 * 1024;
/// Largest PBKDF2 iteration count accepted from an encryption section, so a
/// hostile set cannot spend minutes deriving a key.
const MAX_ENCRYPTION_ITERATIONS: u32 = 1_000_000;
/// Iterations used when the encryption section records none; the EWF
/// specification documents 4000 as the default for encrypted sets.
const DEFAULT_ENCRYPTION_ITERATIONS: u32 = 4000;
/// Shortest and longest PBKDF2 salt accepted from an encryption section.
const MIN_ENCRYPTION_SALT: usize = 8;
const MAX_ENCRYPTION_SALT: usize = 64;
/// Salt length a written encrypted set uses.
const ENCRYPTION_SALT_LEN: usize = 16;
/// Bytes PBKDF2 derives: the AES-256 key, the chunk IV and the verifier IV.
const ENCRYPTION_KEY_SIZE: usize = 32;
const ENCRYPTION_IV_SIZE: usize = 16;
/// Known plaintext the encryption section stores encrypted; a password that
/// does not decrypt it back is rejected before any chunk is read.
const ENCRYPTION_VERIFIER: [u8; 32] = *b"HexCraft encrypted E01 verifier!";
/// The only cipher an encryption section may name.
const ENCRYPTION_MODE: &str = "aes256-cbc";

/// Everything that can stop an EWF set from being opened or read.
#[derive(Debug)]
pub enum EwfError {
    /// A segment file could not be read.
    Io(io::Error),
    /// The EWF structures are malformed.
    Invalid(String),
    /// A segment or section ends before the data it claims.
    Truncated(String),
    /// The format is recognised but not implemented.
    Unsupported(String),
    /// A stored Adler-32 checksum does not match its data.
    Checksum(String),
    /// The set carries no MD5 hash, so [`Ewf::verify_md5`] has nothing to check.
    MissingHash,
    /// The set is encrypted and no password was given.
    PasswordRequired,
    /// The password does not decrypt the set's encryption section.
    WrongPassword,
}

impl fmt::Display for EwfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Invalid(reason) => write!(f, "invalid EWF: {reason}"),
            Self::Truncated(reason) => write!(f, "truncated EWF: {reason}"),
            Self::Unsupported(reason) => write!(f, "unsupported EWF: {reason}"),
            Self::Checksum(reason) => write!(f, "EWF checksum mismatch: {reason}"),
            Self::MissingHash => f.write_str("the EWF set has no stored MD5 hash"),
            Self::PasswordRequired => {
                f.write_str("the EWF set is encrypted; a password is required")
            }
            Self::WrongPassword => f.write_str("the EWF password is wrong"),
        }
    }
}

impl std::error::Error for EwfError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for EwfError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<inflate::InflateError> for EwfError {
    fn from(error: inflate::InflateError) -> Self {
        Self::Invalid(format!("zlib data: {error}"))
    }
}

/// Descriptive metadata gathered from the header, volume and hash sections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EwfMetadata {
    /// Container format: `EWF (E01)` or `EWF2 (Ex01)`.
    pub format: String,
    /// Case number (`c`).
    pub case_number: Option<String>,
    /// Evidence number (`n`).
    pub evidence_number: Option<String>,
    /// Examiner name (`e`).
    pub examiner: Option<String>,
    /// Examiner notes (`t`).
    pub notes: Option<String>,
    /// Description of the evidence (`a`).
    pub description: Option<String>,
    /// Device model (`md`).
    pub model: Option<String>,
    /// Device serial number (`sn`).
    pub serial: Option<String>,
    /// Acquisition date and time (`m`).
    pub acquisition_date: Option<String>,
    /// Media type from the volume section.
    pub media_type: Option<String>,
    /// Compression level from the volume section.
    pub compression: Option<String>,
    /// Segment file set identifier GUID, when the format carries one.
    pub set_identifier: Option<String>,
    /// MD5 of the media data, as uppercase hex.
    pub md5: Option<String>,
    /// SHA1 of the media data, as uppercase hex.
    pub sha1: Option<String>,
    /// Number of segment files in the set.
    pub segment_count: usize,
}

/// What [`Ewf::verify`] found walking a set's chunk table.
///
/// Chunks that are out of bounds, fail their checksum or do not decompress are
/// listed in `bad_chunks` instead of stopping the walk. `md5_actual` is the MD5
/// of the media as recovered, with the lost parts zero-filled, so it equals
/// `md5_expected` exactly when the set is intact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EwfVerifyReport {
    /// Number of chunk slots walked.
    pub chunks: u64,
    /// Indexes of the chunks that failed, in order.
    pub bad_chunks: Vec<u64>,
    /// Chunk slots with no usable table entry or with a stored range outside
    /// their segment.
    pub bad_offsets: u64,
    /// MD5 stored in the set's hash section, as uppercase hex.
    pub md5_expected: Option<String>,
    /// MD5 of the recovered media, as uppercase hex.
    pub md5_actual: Option<String>,
}

impl EwfVerifyReport {
    /// Whether the stored MD5 matches the recovered media; `None` when the
    /// set carries no stored hash.
    pub fn md5_matches(&self) -> Option<bool> {
        match (&self.md5_expected, &self.md5_actual) {
            (Some(expected), Some(actual)) => Some(expected == actual),
            _ => None,
        }
    }

    /// Whether every chunk verified and any stored MD5 matches.
    pub fn is_ok(&self) -> bool {
        self.bad_chunks.is_empty() && self.bad_offsets == 0 && self.md5_matches() != Some(false)
    }
}

/// One file or directory entry of a logical evidence set (`L01`/`Lx01`).
///
/// Entries come from the set's file table (the version 1 `ltree` section or
/// the version 2 single-files data section). `name` is the entry's own name
/// as stored; the table root entry is not listed. Timestamps are POSIX
/// seconds. [`Ewf::read_logical_file`] returns a file's data and verifies
/// `md5`/`sha1` when they are present (an all-zero stored hash means unset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EwfLogicalFile {
    /// Entry name (`n`).
    pub name: String,
    /// File size in bytes (`ls`); zero for directories.
    pub size: u64,
    /// Whether the entry is a directory (`p` is set).
    pub is_directory: bool,
    /// MD5 of the file data as uppercase hex (`ha`), when set.
    pub md5: Option<String>,
    /// SHA1 of the file data as uppercase hex (`sha`), when set.
    pub sha1: Option<String>,
    /// Creation time (`cr`).
    pub creation_time: Option<i64>,
    /// Modification (last written) time (`wr`).
    pub modification_time: Option<i64>,
    /// Access time (`ac`).
    pub access_time: Option<i64>,
    /// Entry modification time (`mo`).
    pub entry_modification_time: Option<i64>,
    /// Data extents in the concatenated logical stream (`be`).
    extents: Vec<LogicalExtent>,
    /// Duplicate data offset (`du`) of a sparse entry, when set.
    duplicate_offset: Option<u64>,
    /// Whether the entry's data is sparse (`opr` flag or an `S` extent).
    sparse_data: bool,
}

/// One extent of a logical file in the concatenated stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LogicalExtent {
    offset: u64,
    size: u64,
    /// The extent carried the sparse (`S`) marker: its stored byte at
    /// `offset` is repeated `size` times in the file data.
    sparse: bool,
}

/// One chunk of media data, located in a segment by its table entry.
#[derive(Clone, Copy, Debug)]
struct Chunk {
    segment: usize,
    offset: u64,
    size: u64,
    compressed: bool,
    /// EWF2 pattern fill: the chunk is this 64-bit pattern repeated.
    pattern: Option<u64>,
}

/// Geometry and media description from a volume or disk section.
#[derive(Clone, Debug)]
struct Geometry {
    chunk_count: u64,
    bytes_per_sector: u64,
    chunk_size: u64,
    sector_count: u64,
    media_type: u8,
    compression_level: u8,
    set_identifier: Option<String>,
}

impl Geometry {
    fn new(
        chunk_count: u64,
        sectors_per_chunk: u64,
        bytes_per_sector: u64,
        sector_count: u64,
        media_type: u8,
        compression_level: u8,
        set_identifier: Option<String>,
    ) -> Result<Self, EwfError> {
        if sectors_per_chunk == 0 {
            return Err(EwfError::Invalid(
                "the volume section has zero sectors per chunk".into(),
            ));
        }
        if bytes_per_sector == 0 {
            return Err(EwfError::Invalid(
                "the volume section has a zero sector size".into(),
            ));
        }
        let chunk_size = sectors_per_chunk
            .checked_mul(bytes_per_sector)
            .ok_or_else(|| EwfError::Invalid("the chunk size overflows 64 bits".into()))?;
        if chunk_size > MAX_CHUNK_SIZE {
            return Err(EwfError::Unsupported(format!(
                "chunk size {chunk_size} exceeds the {MAX_CHUNK_SIZE}-byte limit"
            )));
        }
        sector_count
            .checked_mul(bytes_per_sector)
            .ok_or_else(|| EwfError::Invalid("the media size overflows 64 bits".into()))?;
        Ok(Self {
            chunk_count,
            bytes_per_sector,
            chunk_size,
            sector_count,
            media_type,
            compression_level,
            set_identifier,
        })
    }

    fn media_type_label(&self) -> String {
        match self.media_type {
            0 => "removable media".to_string(),
            1 => "fixed media".to_string(),
            3 => "optical disc".to_string(),
            0x0e => "logical evidence file".to_string(),
            0x10 => "physical memory".to_string(),
            other => format!("media type {other:#04x}"),
        }
    }

    fn compression_label(&self) -> String {
        match self.compression_level {
            0 => "none".to_string(),
            1 => "good".to_string(),
            2 => "best".to_string(),
            other => format!("level {other}"),
        }
    }
}

/// Encryption settings read from an E01 `encryption` section.
///
/// The section holds a serialized object string, the tab-separated form the
/// header sections use, with these identifiers:
///
/// - `mode`: `aes256-cbc`, the only cipher supported (the default).
/// - `hash`: the PBKDF2 PRF, `md5`, `sha1` (the default), `sha256`, `sha384`
///   or `sha512`; dashed spellings such as `sha-256` are accepted and stored
///   in canonical form.
/// - `iterations`: PBKDF2 rounds, 1 to 1,000,000; 4000 when absent, the
///   default the EWF specification documents for encrypted sets.
/// - `salt`: hex salt, 8 to 64 bytes.
/// - `iv`: hex base CBC IV, 16 bytes.
/// - `verify`: hex known plaintext, 32 bytes, encrypted under the password
///   key; it proves the password before any chunk is decrypted.
///
/// Unknown identifiers are ignored. PBKDF2 derives 64 bytes from the
/// password and salt: a 32-byte AES-256 key, the 16-byte base IV and a
/// 16-byte verifier IV. Chunk `i` is one AES-256-CBC stream with PKCS#7
/// padding, keyed with that key and with the base IV XORed with `i` in its
/// last 8 bytes (big-endian). In a version 2 set the same stream encrypts a
/// whole section, with `i` the section's ordinal in the set, and the stored
/// integrity hash of an encrypted section covers its ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EwfEncryption {
    /// PBKDF2 PRF name in canonical form: `md5`, `sha1`, `sha256`, `sha384`
    /// or `sha512`.
    pub hash: String,
    /// PBKDF2 iteration count.
    pub iterations: u32,
    /// PBKDF2 salt.
    pub salt: Vec<u8>,
    /// Base CBC IV, XORed with the chunk number for each chunk.
    iv: [u8; ENCRYPTION_IV_SIZE],
    /// The encrypted verifier plaintext.
    verifier: [u8; 32],
}

impl EwfEncryption {
    /// The cipher name, always `AES-256-CBC`.
    pub fn cipher(&self) -> &'static str {
        "AES-256-CBC"
    }

    /// Derive the chunk cipher and the CBC IVs from `password`.
    fn derive_keys(&self, password: &[u8]) -> Result<DerivedEncryption, EwfError> {
        if self.iterations == 0 || self.iterations > MAX_ENCRYPTION_ITERATIONS {
            return Err(EwfError::Invalid(format!(
                "PBKDF2 iteration count {} is outside 1..={MAX_ENCRYPTION_ITERATIONS}",
                self.iterations
            )));
        }
        let mut material = [0u8; ENCRYPTION_KEY_SIZE + 2 * ENCRYPTION_IV_SIZE];
        encryption_pbkdf2(
            &self.hash,
            password,
            &self.salt,
            self.iterations,
            &mut material,
        )?;
        let (key, rest) = material.split_at(ENCRYPTION_KEY_SIZE);
        let (chunk_iv, verifier_iv) = rest.split_at(ENCRYPTION_IV_SIZE);
        let mut chunk_iv_array = [0u8; ENCRYPTION_IV_SIZE];
        chunk_iv_array.copy_from_slice(chunk_iv);
        let mut verifier_iv_array = [0u8; ENCRYPTION_IV_SIZE];
        verifier_iv_array.copy_from_slice(verifier_iv);
        let aes =
            Aes::new(key).map_err(|error| EwfError::Invalid(format!("encryption key: {error}")))?;
        material.fill(0);
        Ok(DerivedEncryption {
            aes,
            chunk_iv: chunk_iv_array,
            verifier_iv: verifier_iv_array,
        })
    }

    /// Derive the chunk key from `password`, rejecting a wrong one.
    fn derive(&self, password: &[u8]) -> Result<EncryptionContext, EwfError> {
        let derived = self.derive_keys(password)?;
        let mut verifier = self.verifier;
        derived
            .aes
            .decrypt_cbc(&derived.verifier_iv, &mut verifier)
            .map_err(|error| EwfError::Invalid(format!("encryption verifier: {error}")))?;
        if verifier != ENCRYPTION_VERIFIER {
            return Err(EwfError::WrongPassword);
        }
        Ok(EncryptionContext {
            aes: derived.aes,
            info: self.clone(),
        })
    }

    /// The settings and chunk cipher for writing an encrypted set with
    /// `password`, `hash`, `iterations` and `salt`.
    fn for_writing(
        password: &[u8],
        hash: HashAlgorithm,
        iterations: u32,
        salt: &[u8],
    ) -> Result<EncryptionContext, EwfError> {
        if !(MIN_ENCRYPTION_SALT..=MAX_ENCRYPTION_SALT).contains(&salt.len()) {
            return Err(EwfError::Invalid(format!(
                "the encryption salt is {} bytes, outside {MIN_ENCRYPTION_SALT}..={MAX_ENCRYPTION_SALT}",
                salt.len()
            )));
        }
        let mut info = Self {
            hash: hash.name().to_string(),
            iterations,
            salt: salt.to_vec(),
            iv: [0u8; ENCRYPTION_IV_SIZE],
            verifier: [0u8; 32],
        };
        let derived = info.derive_keys(password)?;
        info.iv = derived.chunk_iv;
        let mut verifier = ENCRYPTION_VERIFIER;
        derived
            .aes
            .encrypt_cbc(&derived.verifier_iv, &mut verifier)
            .map_err(|error| EwfError::Invalid(format!("encryption verifier: {error}")))?;
        info.verifier = verifier;
        Ok(EncryptionContext {
            aes: derived.aes,
            info,
        })
    }
}

/// The canonical PBKDF2 PRF name for an encryption section's `hash` value:
/// case-insensitive, with dashes removed (`sha-256` is `sha256`).
fn canonical_encryption_hash(name: &str) -> Option<String> {
    let normalized: String = name
        .trim()
        .chars()
        .filter(|character| *character != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    match normalized.as_str() {
        "md5" | "sha1" | "sha256" | "sha384" | "sha512" => Some(normalized),
        _ => None,
    }
}

/// PBKDF2 (RFC 2898) over the PRF named by an encryption section's `hash`:
/// HMAC-MD5 for `md5`, the SHA-2 helpers of [`crate::luks::pbkdf2`] otherwise.
fn encryption_pbkdf2(
    hash: &str,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), EwfError> {
    let canonical = canonical_encryption_hash(hash)
        .ok_or_else(|| EwfError::Unsupported(format!("encryption hash {hash:?}")))?;
    if canonical == "md5" {
        return pbkdf2_hmac_md5(password, salt, iterations, output);
    }
    let hash = HashAlgorithm::from_name(&canonical)
        .map_err(|_| EwfError::Unsupported(format!("encryption hash {hash:?}")))?;
    pbkdf2(hash, password, salt, iterations, output)
        .map_err(|error| EwfError::Invalid(format!("encryption key derivation: {error}")))
}

/// HMAC-MD5 (RFC 2104) over the MD5 digest the reader already uses.
fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        key_block[..16].copy_from_slice(Md5::digest(key).as_slice());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x36).collect();
    inner.extend_from_slice(data);
    let inner_digest = Md5::digest(&inner);
    let mut outer: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x5c).collect();
    outer.extend_from_slice(inner_digest.as_slice());
    Md5::digest(&outer).into()
}

/// PBKDF2-HMAC-MD5, deriving `output.len()` bytes.
fn pbkdf2_hmac_md5(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), EwfError> {
    if iterations == 0 {
        return Err(EwfError::Invalid("PBKDF2 iteration count is zero".into()));
    }
    let mut block_index = 1u32;
    for chunk in output.chunks_mut(16) {
        let mut salt_block: Vec<u8> = salt.to_vec();
        salt_block.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_md5(password, &salt_block);
        let mut accumulator = u;
        for _ in 1..iterations {
            u = hmac_md5(password, &u);
            for (sum, byte) in accumulator.iter_mut().zip(&u) {
                *sum ^= byte;
            }
        }
        chunk.copy_from_slice(&accumulator[..chunk.len()]);
        block_index = block_index
            .checked_add(1)
            .ok_or_else(|| EwfError::Invalid("PBKDF2 block count overflows".into()))?;
    }
    Ok(())
}

/// Key material derived from a password and salt.
struct DerivedEncryption {
    aes: Aes,
    /// Base CBC IV of the chunk data.
    chunk_iv: [u8; ENCRYPTION_IV_SIZE],
    /// CBC IV of the verifier.
    verifier_iv: [u8; ENCRYPTION_IV_SIZE],
}

/// The derived key of an opened encrypted set.
struct EncryptionContext {
    aes: Aes,
    /// Base CBC IV, also used to report the encryption settings.
    info: EwfEncryption,
}

impl EncryptionContext {
    /// The CBC IV of chunk `index`: the base IV with the chunk number XORed
    /// into its last 8 bytes.
    fn chunk_iv(&self, index: usize) -> [u8; ENCRYPTION_IV_SIZE] {
        let mut iv = self.info.iv;
        for (byte, value) in iv[8..].iter_mut().zip((index as u64).to_be_bytes()) {
            *byte ^= value;
        }
        iv
    }

    /// Decrypt one stored chunk range and strip its PKCS#7 padding.
    fn decrypt_chunk(&self, raw: &[u8], index: usize) -> Result<Vec<u8>, EwfError> {
        self.decrypt_padded(raw, index, "chunk")
    }

    /// Decrypt one encrypted version 2 section range and strip its PKCS#7
    /// padding; `index` is the section's ordinal in the set.
    fn decrypt_section(&self, raw: &[u8], index: usize) -> Result<Vec<u8>, EwfError> {
        self.decrypt_padded(raw, index, "section")
    }

    fn decrypt_padded(&self, raw: &[u8], index: usize, what: &str) -> Result<Vec<u8>, EwfError> {
        if raw.is_empty() || !raw.len().is_multiple_of(16) {
            return Err(EwfError::Invalid(format!(
                "encrypted {what} {index} is {} bytes, not whole AES blocks",
                raw.len()
            )));
        }
        let mut data = raw.to_vec();
        self.aes
            .decrypt_cbc(&self.chunk_iv(index), &mut data)
            .map_err(|error| EwfError::Invalid(format!("{what} {index}: {error}")))?;
        let padding = usize::from(*data.last().expect("the range is not empty"));
        if padding == 0
            || padding > 16
            || padding > data.len()
            || data[data.len() - padding..]
                .iter()
                .any(|&byte| usize::from(byte) != padding)
        {
            return Err(EwfError::Invalid(format!(
                "encrypted {what} {index} does not decrypt to valid padding \
                 (corrupt data or wrong password)"
            )));
        }
        data.truncate(data.len() - padding);
        Ok(data)
    }

    /// Encrypt one chunk with PKCS#7 padding, keyed for chunk `index`.
    fn encrypt_chunk(&self, data: &[u8], index: usize) -> Vec<u8> {
        let mut padded = data.to_vec();
        let padding = 16 - padded.len() % 16;
        padded.resize(padded.len() + padding, padding as u8);
        self.aes
            .encrypt_cbc(&self.chunk_iv(index), &mut padded)
            .expect("the chunk is padded to whole AES blocks");
        padded
    }
}

/// Free-form header values keyed by their EWF identifier.
#[derive(Clone, Debug, Default)]
struct HeaderFields {
    case_number: Option<String>,
    evidence_number: Option<String>,
    examiner: Option<String>,
    notes: Option<String>,
    description: Option<String>,
    model: Option<String>,
    serial: Option<String>,
    acquisition_date: Option<String>,
}

impl HeaderFields {
    fn set(&mut self, identifier: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let slot = match identifier {
            "a" => &mut self.description,
            "c" => &mut self.case_number,
            "n" => &mut self.evidence_number,
            "e" => &mut self.examiner,
            "t" => &mut self.notes,
            "md" => &mut self.model,
            "sn" => &mut self.serial,
            "m" => &mut self.acquisition_date,
            _ => return,
        };
        *slot = Some(value.to_string());
    }

    fn apply(&self, metadata: &mut EwfMetadata) {
        if let Some(value) = &self.case_number {
            metadata.case_number = Some(value.clone());
        }
        if let Some(value) = &self.evidence_number {
            metadata.evidence_number = Some(value.clone());
        }
        if let Some(value) = &self.examiner {
            metadata.examiner = Some(value.clone());
        }
        if let Some(value) = &self.notes {
            metadata.notes = Some(value.clone());
        }
        if let Some(value) = &self.description {
            metadata.description = Some(value.clone());
        }
        if let Some(value) = &self.model {
            metadata.model = Some(value.clone());
        }
        if let Some(value) = &self.serial {
            metadata.serial = Some(value.clone());
        }
        if let Some(value) = &self.acquisition_date {
            metadata.acquisition_date = Some(value.clone());
        }
    }
}

/// A section of one segment file, located by its descriptor.
#[derive(Clone, Debug)]
struct Section {
    kind: String,
    /// Offset of the section descriptor within the segment.
    start: u64,
    /// Section size as stored in the descriptor (descriptor included).
    size: u64,
}

/// An opened EWF evidence set.
pub struct Ewf {
    segments: Vec<Vec<u8>>,
    v2: bool,
    /// EWF2 compression method from the segment file header (0 for EWF1).
    compression_method: u16,
    metadata: EwfMetadata,
    sector_size: u32,
    chunk_size: u64,
    data_length: u64,
    chunks: Vec<Chunk>,
    md5_digest: Option<[u8; 16]>,
    /// Key material when the set is encrypted.
    encryption: Option<EncryptionContext>,
    /// Encryption settings of a version 2 set whose sections were encrypted;
    /// the sections themselves are decrypted in place at open, so no chunk
    /// cipher is kept.
    section_encryption: Option<EwfEncryption>,
    /// The most recently decompressed chunk, shared by reads that need it again.
    cache: Option<(usize, Vec<u8>)>,
    /// Problems a damaged open tolerated; empty for a strict open.
    warnings: Vec<String>,
    /// Whether this is a logical evidence set (L01/Lx01) rather than a
    /// physical media image.
    logical: bool,
    /// File and directory entries of a logical set, in table order.
    logical_files: Vec<EwfLogicalFile>,
}

impl fmt::Debug for Ewf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ewf")
            .field("v2", &self.v2)
            .field("logical", &self.logical)
            .field("len", &self.data_length)
            .field("sector_size", &self.sector_size)
            .field("chunk_count", &self.chunks.len())
            .field(
                "encrypted",
                &(self.encryption.is_some() || self.section_encryption.is_some()),
            )
            .field("warnings", &self.warnings.len())
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl Ewf {
    /// Open a set of segment files given in order (`E01`, `E02`, ...).
    pub fn open(paths: &[PathBuf]) -> Result<Self, EwfError> {
        if paths.is_empty() {
            return Err(EwfError::Invalid("no segment files were given".into()));
        }
        let mut segments = Vec::with_capacity(paths.len());
        for path in paths {
            segments.push(std::fs::read(path)?);
        }
        Self::from_segments(segments)
    }

    /// Open an encrypted set of segment files with its password.
    pub fn open_with_password(paths: &[PathBuf], password: &[u8]) -> Result<Self, EwfError> {
        if paths.is_empty() {
            return Err(EwfError::Invalid("no segment files were given".into()));
        }
        let mut segments = Vec::with_capacity(paths.len());
        for path in paths {
            segments.push(std::fs::read(path)?);
        }
        Self::from_segments_with_password(segments, password)
    }

    /// Open a set of segment files already held in memory, in order.
    pub fn from_segments(segments: Vec<Vec<u8>>) -> Result<Self, EwfError> {
        Self::from_segments_inner(segments, None)
    }

    /// Open an encrypted set of segment files already held in memory, in
    /// order, with the password its `encryption` section was written for.
    ///
    /// An unencrypted set opens the same as without a password.
    pub fn from_segments_with_password(
        segments: Vec<Vec<u8>>,
        password: &[u8],
    ) -> Result<Self, EwfError> {
        Self::from_segments_inner(segments, Some(password))
    }

    fn from_segments_inner(
        segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
    ) -> Result<Self, EwfError> {
        let first = segments
            .first()
            .ok_or_else(|| EwfError::Invalid("no segment files were given".into()))?;
        if first.len() < 8 {
            return Err(EwfError::Truncated(
                "the first segment is shorter than the EWF signature".into(),
            ));
        }
        if first.starts_with(V2_SIGNATURE) {
            return Self::from_v2_segments(segments, password, false);
        }
        if first.starts_with(LEF2_SIGNATURE) {
            return Self::from_v2_segments(segments, password, true);
        }
        if first.starts_with(V1_SIGNATURE) {
            return Self::from_v1_segments(segments, password, false);
        }
        if first.starts_with(LVF_SIGNATURE) {
            return Self::from_v1_segments(segments, password, true);
        }
        Err(EwfError::Invalid(
            "the first segment does not start with an EWF signature".into(),
        ))
    }

    /// Open a damaged set from paths, tolerating truncated segments, broken
    /// section checksums and a missing final segment.
    ///
    /// The problems tolerated are recorded in [`Ewf::warnings`]; only a set
    /// with no recognisable EWF segment fails to open. Chunks that cannot be
    /// located are reported by [`Ewf::verify`] and zero-filled by
    /// [`Ewf::repair`].
    pub fn open_damaged(paths: &[PathBuf]) -> Result<Self, EwfError> {
        Self::from_segments_damaged(read_segments(paths)?)
    }

    /// Open a damaged encrypted set from paths with its password.
    pub fn open_damaged_with_password(
        paths: &[PathBuf],
        password: &[u8],
    ) -> Result<Self, EwfError> {
        Self::from_segments_damaged_with_password(read_segments(paths)?, password)
    }

    /// Open a damaged set already held in memory, tolerating the same
    /// problems as [`Ewf::open_damaged`].
    pub fn from_segments_damaged(segments: Vec<Vec<u8>>) -> Result<Self, EwfError> {
        Self::from_segments_damaged_inner(segments, None)
    }

    /// Open a damaged encrypted set already held in memory with its password.
    pub fn from_segments_damaged_with_password(
        segments: Vec<Vec<u8>>,
        password: &[u8],
    ) -> Result<Self, EwfError> {
        Self::from_segments_damaged_inner(segments, Some(password))
    }

    fn from_segments_damaged_inner(
        segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
    ) -> Result<Self, EwfError> {
        let first = segments
            .first()
            .ok_or_else(|| EwfError::Invalid("no segment files were given".into()))?;
        // The first recognisable segment decides the format, so a truncated
        // leading segment does not hide an otherwise readable set.
        let mut v2 = false;
        let mut logical = false;
        let mut recognised = false;
        for segment in &segments {
            if segment.starts_with(LEF2_SIGNATURE) {
                v2 = true;
                logical = true;
                recognised = true;
                break;
            }
            if segment.starts_with(LVF_SIGNATURE) {
                logical = true;
                recognised = true;
                break;
            }
            if segment.starts_with(V2_SIGNATURE) {
                v2 = true;
                recognised = true;
                break;
            }
            if segment.starts_with(V1_SIGNATURE) {
                recognised = true;
                break;
            }
        }
        if !recognised {
            return Err(if first.len() < 8 {
                EwfError::Truncated("the first segment is shorter than the EWF signature".into())
            } else {
                EwfError::Invalid("no segment starts with an EWF signature".into())
            });
        }
        let mut warnings = Vec::new();
        if v2 {
            Self::from_v2_segments_lenient(segments, password, logical, &mut warnings)
        } else {
            Self::from_v1_segments_lenient(segments, password, logical, &mut warnings)
        }
    }

    /// Problems a damaged open tolerated, in the order it found them.
    ///
    /// A strict open has no warnings; a damaged open lists every truncated
    /// segment, bad checksum and skipped section it could continue past.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Size of the media image in bytes.
    pub fn len(&self) -> u64 {
        self.data_length
    }

    /// Whether the media image is empty.
    pub fn is_empty(&self) -> bool {
        self.data_length == 0
    }

    /// Bytes per sector declared by the volume section.
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Metadata parsed from the header, volume and hash sections.
    pub fn metadata(&self) -> &EwfMetadata {
        &self.metadata
    }

    /// Number of chunks in the chunk tables.
    pub fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }

    /// Whether the set is an EWF version 2 (Ex01) set.
    pub fn is_v2(&self) -> bool {
        self.v2
    }

    /// Whether the set is a logical evidence set (L01/Lx01).
    ///
    /// For a logical set [`Ewf::len`] and [`Ewf::read_at`] cover the
    /// concatenated stream the files' data is stored in; use
    /// [`Ewf::logical_files`] and [`Ewf::read_logical_file`] for the files.
    pub fn is_logical(&self) -> bool {
        self.logical
    }

    /// The file and directory entries of a logical set, in table order.
    ///
    /// Empty for a physical (E01/Ex01) set.
    pub fn logical_files(&self) -> &[EwfLogicalFile] {
        &self.logical_files
    }

    /// Read the whole data of logical file `index` (see [`Ewf::logical_files`]).
    ///
    /// The entry's extents are reassembled from the chunk stream: ordinary
    /// extents are concatenated in order, a sparse entry with a duplicate
    /// data offset is copied from that offset, a sparse entry with a single
    /// extent repeats its stored byte to the entry size, and a sparse entry
    /// with several extents expands each sparse extent by repeating its
    /// stored byte `size` times between the ordinary extents. When the entry
    /// carries an MD5 or
    /// SHA1 hash the reassembled data is checked against it, and a mismatch
    /// is [`EwfError::Checksum`]. Reading a directory is
    /// [`EwfError::Invalid`].
    pub fn read_logical_file(&mut self, index: usize) -> Result<Vec<u8>, EwfError> {
        let entry = self.logical_files.get(index).ok_or_else(|| {
            EwfError::Invalid(format!("logical file index {index} is out of range"))
        })?;
        if entry.is_directory {
            return Err(EwfError::Invalid(format!(
                "logical entry {:?} is a directory",
                entry.name
            )));
        }
        let name = entry.name.clone();
        let size = entry.size;
        let sparse = entry.sparse_data;
        let duplicate_offset = entry.duplicate_offset;
        let extents = entry.extents.clone();
        let md5_expected = entry.md5.clone();
        let sha1_expected = entry.sha1.clone();

        let empty = Vec::new();
        let data = if size == 0 {
            empty
        } else if sparse {
            if let Some(duplicate) = duplicate_offset {
                let end = duplicate.checked_add(size).ok_or_else(|| {
                    EwfError::Invalid(format!("logical file {name:?} range overflows"))
                })?;
                if end > self.data_length {
                    return Err(EwfError::Invalid(format!(
                        "logical file {name:?} duplicate range {duplicate}..{end} is past the {}-byte logical stream",
                        self.data_length
                    )));
                }
                self.read_media_range(duplicate, size)?
            } else if extents.len() == 1 {
                let extent = &extents[0];
                if extent.size == 0 {
                    return Err(EwfError::Invalid(format!(
                        "sparse logical file {name:?} has an empty extent"
                    )));
                }
                let end = extent.offset.checked_add(1).ok_or_else(|| {
                    EwfError::Invalid(format!("logical file {name:?} extent overflows"))
                })?;
                if end > self.data_length {
                    return Err(EwfError::Invalid(format!(
                        "logical file {name:?} extent {}..{end} is past the {}-byte logical stream",
                        extent.offset, self.data_length
                    )));
                }
                let byte = self.read_media_range(extent.offset, 1)?[0];
                let total = usize::try_from(size).map_err(|_| {
                    EwfError::Invalid(format!("logical file {name:?} size {size} is too large"))
                })?;
                let mut repeated = Vec::new();
                repeated.try_reserve_exact(total).map_err(|error| {
                    EwfError::Io(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        format!("cannot allocate {total} bytes: {error}"),
                    ))
                })?;
                repeated.resize(total, byte);
                repeated
            } else {
                if extents.is_empty() {
                    return Err(EwfError::Invalid(format!(
                        "sparse logical file {name:?} has no extent"
                    )));
                }
                let mut total = 0u64;
                for extent in &extents {
                    total = total.checked_add(extent.size).ok_or_else(|| {
                        EwfError::Invalid(format!("logical file {name:?} extents overflow"))
                    })?;
                }
                if total != size {
                    return Err(EwfError::Invalid(format!(
                        "sparse logical file {name:?} extents expand to {total} bytes but its size is {size}"
                    )));
                }
                let capacity = usize::try_from(size).map_err(|_| {
                    EwfError::Invalid(format!("logical file {name:?} size {size} is too large"))
                })?;
                let mut assembled = Vec::new();
                assembled.try_reserve_exact(capacity).map_err(|error| {
                    EwfError::Io(io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        format!("cannot allocate {capacity} bytes: {error}"),
                    ))
                })?;
                // With no `S` marker anywhere the entry-level sparse flag
                // makes every extent a repeated-byte run.
                let any_sparse = extents.iter().any(|extent| extent.sparse);
                for extent in &extents {
                    if extent.sparse || !any_sparse {
                        if extent.size == 0 {
                            return Err(EwfError::Invalid(format!(
                                "sparse logical file {name:?} has an empty extent"
                            )));
                        }
                        let end = extent.offset.checked_add(1).ok_or_else(|| {
                            EwfError::Invalid(format!("logical file {name:?} extent overflows"))
                        })?;
                        if end > self.data_length {
                            return Err(EwfError::Invalid(format!(
                                "logical file {name:?} extent {}..{end} is past the {}-byte logical stream",
                                extent.offset, self.data_length
                            )));
                        }
                        let byte = self.read_media_range(extent.offset, 1)?[0];
                        let run = usize::try_from(extent.size).map_err(|_| {
                            EwfError::Invalid(format!(
                                "logical file {name:?} size {size} is too large"
                            ))
                        })?;
                        let grown = assembled.len() + run;
                        assembled.resize(grown, byte);
                    } else {
                        let end = extent.offset.checked_add(extent.size).ok_or_else(|| {
                            EwfError::Invalid(format!("logical file {name:?} extent overflows"))
                        })?;
                        if end > self.data_length {
                            return Err(EwfError::Invalid(format!(
                                "logical file {name:?} extent {}..{end} is past the {}-byte logical stream",
                                extent.offset, self.data_length
                            )));
                        }
                        assembled
                            .extend_from_slice(&self.read_media_range(extent.offset, extent.size)?);
                    }
                }
                assembled
            }
        } else {
            let mut total = 0u64;
            for extent in &extents {
                total = total.checked_add(extent.size).ok_or_else(|| {
                    EwfError::Invalid(format!("logical file {name:?} extents overflow"))
                })?;
            }
            if total != size {
                return Err(EwfError::Invalid(format!(
                    "logical file {name:?} extents hold {total} bytes but its size is {size}"
                )));
            }
            let capacity = usize::try_from(size).map_err(|_| {
                EwfError::Invalid(format!("logical file {name:?} size {size} is too large"))
            })?;
            let mut assembled = Vec::new();
            assembled.try_reserve_exact(capacity).map_err(|error| {
                EwfError::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("cannot allocate {capacity} bytes: {error}"),
                ))
            })?;
            for extent in &extents {
                let end = extent.offset.checked_add(extent.size).ok_or_else(|| {
                    EwfError::Invalid(format!("logical file {name:?} extent overflows"))
                })?;
                if end > self.data_length {
                    return Err(EwfError::Invalid(format!(
                        "logical file {name:?} extent {}..{end} is past the {}-byte logical stream",
                        extent.offset, self.data_length
                    )));
                }
                assembled.extend_from_slice(&self.read_media_range(extent.offset, extent.size)?);
            }
            assembled
        };

        if let Some(expected) = &md5_expected {
            let actual = crate::checksums::to_hex(Md5::digest(&data).as_slice());
            if actual != *expected {
                return Err(EwfError::Checksum(format!(
                    "logical file {name:?} MD5 mismatch: stored {expected}, computed {actual}"
                )));
            }
        }
        if let Some(expected) = &sha1_expected {
            let actual = crate::checksums::to_hex(Sha1::digest(&data).as_slice());
            if actual != *expected {
                return Err(EwfError::Checksum(format!(
                    "logical file {name:?} SHA1 mismatch: stored {expected}, computed {actual}"
                )));
            }
        }
        Ok(data)
    }

    /// Read `length` bytes of the chunk stream at `offset`.
    fn read_media_range(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, EwfError> {
        let length = usize::try_from(length).map_err(|_| {
            EwfError::Invalid(format!("logical range of {length} bytes is too large"))
        })?;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(length).map_err(|error| {
            EwfError::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("cannot allocate {length} bytes: {error}"),
            ))
        })?;
        buffer.resize(length, 0);
        let read = self.read_at(offset, &mut buffer).map_err(EwfError::Io)?;
        if read != length {
            return Err(EwfError::Truncated(format!(
                "the logical stream holds {read} of the {length} bytes at offset {offset}"
            )));
        }
        Ok(buffer)
    }

    /// Whether the set's chunk data (version 1) or sections (version 2) are
    /// encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.encryption.is_some() || self.section_encryption.is_some()
    }

    /// The encryption settings of an encrypted set.
    pub fn encryption(&self) -> Option<&EwfEncryption> {
        match &self.encryption {
            Some(context) => Some(&context.info),
            None => self.section_encryption.as_ref(),
        }
    }

    /// Read up to `buffer.len()` bytes at media offset `offset`.
    ///
    /// Returns a short count only at the end of the media, and zero at or past
    /// it. Within the media the buffer is filled completely or an error is
    /// returned.
    pub fn read_at(&mut self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let total = self.data_length;
        let chunk_size = self.chunk_size;
        let available = total.saturating_sub(offset);
        let take = usize::try_from(available.min(buffer.len() as u64)).unwrap_or(buffer.len());
        if take == 0 {
            return Ok(0);
        }
        let mut done = 0usize;
        while done < take {
            let position = offset + done as u64;
            let chunk_index = (position / chunk_size) as usize;
            let within = (position % chunk_size) as usize;
            self.load_chunk(chunk_index)?;
            let data = match &self.cache {
                Some((cached, data)) if *cached == chunk_index => data.as_slice(),
                _ => return Err(io::Error::other("chunk cache was not filled")),
            };
            let available = data.len().saturating_sub(within);
            if available == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("chunk {chunk_index} holds no data at offset {within}"),
                ));
            }
            let count = available.min(take - done);
            buffer[done..done + count].copy_from_slice(&data[within..within + count]);
            done += count;
        }
        Ok(done)
    }

    /// Read the whole media image, or its first `limit` bytes.
    pub fn read_all(&mut self, limit: u64) -> io::Result<Vec<u8>> {
        self.read_all_with_progress(limit, &mut |_, _| true)
    }

    /// Read the whole media image, or its first `limit` bytes, reporting
    /// progress after every chunk.
    ///
    /// `progress` receives the number of bytes read so far and the total
    /// requested. When it returns false the read stops with
    /// [`io::ErrorKind::Interrupted`].
    pub fn read_all_with_progress(
        &mut self,
        limit: u64,
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> io::Result<Vec<u8>> {
        let wanted = self.data_length.min(limit);
        let wanted = usize::try_from(wanted).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the requested image does not fit in memory",
            )
        })?;
        let mut out = Vec::new();
        out.try_reserve_exact(wanted).map_err(|error| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!("cannot allocate {wanted} bytes: {error}"),
            )
        })?;
        out.resize(wanted, 0);
        let step = usize::try_from(self.chunk_size)
            .unwrap_or(usize::MAX)
            .max(1);
        let mut done = 0usize;
        while done < wanted {
            let end = done.saturating_add(step).min(wanted);
            let count = self.read_at(done as u64, &mut out[done..end])?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the EWF data ended before its declared size",
                ));
            }
            done += count;
            if !progress(done as u64, wanted as u64) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "the read was cancelled",
                ));
            }
        }
        Ok(out)
    }

    /// Write the media image as a new E01 set named `base_name` in
    /// `directory`, returning the segment paths in order (`E01`, `E02`, ...).
    ///
    /// The set is written with the metadata of this one and stored chunks; the
    /// directory is created when missing. The output is never encrypted, so an
    /// encrypted source is decrypted by the write.
    pub fn save_to_paths(&mut self, directory: &Path, base_name: &str) -> io::Result<Vec<PathBuf>> {
        let data = self.read_all(u64::MAX)?;
        let mut writer = EwfWriter::new(self.metadata.clone());
        writer.write(&data);
        let segments = writer.finish();
        std::fs::create_dir_all(directory)?;
        let mut paths = Vec::with_capacity(segments.len());
        for (index, segment) in segments.iter().enumerate() {
            let path = directory.join(format!("{base_name}.E{:02}", index + 1));
            crate::fileio::write_file(&path, segment)?;
            paths.push(path);
        }
        Ok(paths)
    }

    /// Compare the stored MD5 hash with the MD5 of the media data.
    pub fn verify_md5(&mut self) -> Result<bool, EwfError> {
        let expected = self.md5_digest.ok_or(EwfError::MissingHash)?;
        let total = self.data_length;
        let chunk_size = self.chunk_size;
        let mut hasher = Md5::new();
        let mut offset = 0u64;
        while offset < total {
            let chunk_index = (offset / chunk_size) as usize;
            self.load_chunk(chunk_index).map_err(EwfError::Io)?;
            let data = match &self.cache {
                Some((cached, data)) if *cached == chunk_index => data.as_slice(),
                _ => {
                    return Err(EwfError::Io(io::Error::other("chunk cache was not filled")));
                }
            };
            let within = (offset % chunk_size) as usize;
            let remaining = total - offset;
            let wanted = remaining.min(chunk_size - within as u64) as usize;
            let available = data.len().saturating_sub(within);
            let count = available.min(wanted);
            if count == 0 {
                return Err(EwfError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("chunk {chunk_index} holds no data at offset {within}"),
                )));
            }
            hasher.update(&data[within..within + count]);
            offset += count as u64;
        }
        Ok(hasher.finalize().as_slice() == expected)
    }

    /// Walk every chunk of the set, checking its checksum and decompressing
    /// it, and compare the media MD5 with the stored one.
    ///
    /// A chunk that is out of bounds, fails its checksum or does not
    /// decompress is listed in [`EwfVerifyReport::bad_chunks`]; verification
    /// continues with the next one. The walk covers the chunk table plus the
    /// declared media tail that has no table entry any more (a missing final
    /// segment), up to a fixed cap so a hostile volume cannot make it run for
    /// ever.
    pub fn verify(&mut self) -> Result<EwfVerifyReport, EwfError> {
        let slots = self.media_chunk_slots();
        let mut report = EwfVerifyReport {
            chunks: slots,
            md5_expected: self
                .md5_digest
                .map(|digest| crate::checksums::to_hex(&digest)),
            ..EwfVerifyReport::default()
        };
        let mut hasher = Md5::new();
        let zeros = [0u8; 4096];
        for index in 0..slots {
            let media_size = self.chunk_media_size(index as usize) as usize;
            let valid = self
                .chunks
                .get(index as usize)
                .is_some_and(|chunk| self.chunk_range_is_valid(chunk));
            let decoded = if valid {
                self.decode_chunk(index as usize).ok()
            } else {
                None
            };
            match decoded {
                Some(data) => {
                    let available = data.len().min(media_size);
                    hasher.update(&data[..available]);
                    if available < media_size {
                        report.bad_chunks.push(index);
                        update_zeros(&mut hasher, media_size - available, &zeros);
                    }
                }
                None => {
                    report.bad_chunks.push(index);
                    if !valid {
                        report.bad_offsets = report.bad_offsets.saturating_add(1);
                    }
                    update_zeros(&mut hasher, media_size, &zeros);
                }
            }
        }
        report.md5_actual = Some(crate::checksums::to_hex(hasher.finalize().as_slice()));
        Ok(report)
    }

    /// Rebuild the set as a fresh E01 set from the chunks that survive.
    ///
    /// Every chunk is decoded; the chunks [`Ewf::verify`] lists as bad are
    /// zero-filled where they could not be recovered, so the repaired media
    /// keeps the declared length (up to the verification work bound). The
    /// report returned alongside the segments is the verification of the
    /// source, and its `bad_chunks` are exactly the not fully recovered ones.
    /// An encrypted source is decrypted by the repair; the output is never
    /// encrypted.
    pub fn repair(&mut self) -> Result<(EwfSet, EwfVerifyReport), EwfError> {
        let report = self.verify()?;
        let mut writer = EwfWriter::new(self.metadata.clone());
        for index in 0..report.chunks {
            let media_size = self.chunk_media_size(index as usize) as usize;
            let decoded = match self.chunks.get(index as usize) {
                Some(chunk) if self.chunk_range_is_valid(chunk) => {
                    self.decode_chunk(index as usize).ok()
                }
                _ => None,
            };
            match decoded {
                Some(data) => {
                    let available = data.len().min(media_size);
                    writer.write(&data[..available]);
                    if available < media_size {
                        writer.write(&vec![0u8; media_size - available]);
                    }
                }
                None => writer.write(&vec![0u8; media_size]),
            }
        }
        Ok((writer.finish(), report))
    }

    /// Repair the set and write the new E01 segments as `base_name.E01`,
    /// `base_name.E02`, ... in `directory`.
    ///
    /// The directory is created when missing. The returned paths are in
    /// order, with the verification report of the source set.
    pub fn repair_to_paths(
        &mut self,
        directory: &Path,
        base_name: &str,
    ) -> Result<(Vec<PathBuf>, EwfVerifyReport), EwfError> {
        let (segments, report) = self.repair()?;
        std::fs::create_dir_all(directory)?;
        let mut paths = Vec::with_capacity(segments.len());
        for (index, segment) in segments.iter().enumerate() {
            let path = directory.join(format!("{base_name}.E{:02}", index + 1));
            crate::fileio::write_file(&path, segment)?;
            paths.push(path);
        }
        Ok((paths, report))
    }

    /// Chunk slots verification walks: every table chunk plus the part of a
    /// declared-but-missing tail that stays within the work bound.
    fn media_chunk_slots(&self) -> u64 {
        let table = self.chunks.len() as u64;
        let chunk_size = self.chunk_size.max(1);
        let declared = if self.data_length > 0 {
            self.data_length.div_ceil(chunk_size)
        } else {
            0
        };
        let limit = table
            .saturating_mul(chunk_size)
            .max(MIN_MISSING_BYTES)
            .div_ceil(chunk_size);
        let missing = declared.saturating_sub(table).min(limit);
        table.saturating_add(missing)
    }

    /// Whether a chunk's stored range lies inside its segment and within the
    /// size caps.
    fn chunk_range_is_valid(&self, chunk: &Chunk) -> bool {
        if chunk.pattern.is_some() {
            return true;
        }
        if chunk.size == 0 || chunk.size > MAX_CHUNK_DATA_SIZE {
            return false;
        }
        let Some(segment) = self.segments.get(chunk.segment) else {
            return false;
        };
        match chunk.offset.checked_add(chunk.size) {
            Some(end) => end <= segment.len() as u64,
            None => false,
        }
    }

    /// Bytes of chunk `index` that belong to the media (the last chunk may be
    /// shorter than a full chunk).
    fn chunk_media_size(&self, index: usize) -> u64 {
        let start = (index as u64).saturating_mul(self.chunk_size);
        self.data_length.saturating_sub(start).min(self.chunk_size)
    }

    /// Decompress chunk `index` into the cache.
    fn load_chunk(&mut self, index: usize) -> io::Result<()> {
        if let Some((cached, _)) = &self.cache
            && *cached == index
        {
            return Ok(());
        }
        let data = self.decode_chunk(index)?;
        self.cache = Some((index, data));
        Ok(())
    }

    /// Decode chunk `index` from its segment without touching the cache.
    fn decode_chunk(&self, index: usize) -> io::Result<Vec<u8>> {
        let chunk = *self.chunks.get(index).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("chunk {index} is beyond the chunk table"),
            )
        })?;
        let segment = self
            .segments
            .get(chunk.segment)
            .ok_or_else(|| io::Error::other("chunk refers to a missing segment"))?;
        let media_size = self.chunk_media_size(index) as usize;
        let data = if let Some(pattern) = chunk.pattern {
            pattern_fill(pattern, media_size)
        } else {
            if chunk.size == 0 || chunk.size > MAX_CHUNK_DATA_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("chunk {index} has an invalid stored size {}", chunk.size),
                ));
            }
            let start = usize::try_from(chunk.offset).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "chunk offset too large")
            })?;
            let size = usize::try_from(chunk.size)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size too large"))?;
            let raw = start
                .checked_add(size)
                .and_then(|end| segment.get(start..end))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("chunk {index} extends past its segment"),
                    )
                })?;
            let decrypted;
            let raw = if let Some(encryption) = &self.encryption {
                decrypted = encryption.decrypt_chunk(raw, index).map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
                })?;
                decrypted.as_slice()
            } else {
                raw
            };
            if chunk.compressed {
                let data = if self.v2 {
                    decompress_v2(raw, self.compression_method)
                } else {
                    inflate::zlib_decompress(raw).map_err(EwfError::from)
                }
                .map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("chunk {index}: {error}"),
                    )
                })?;
                if data.len() as u64 > self.chunk_size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "chunk {index} inflates to {} bytes, more than the {}-byte chunk size",
                            data.len(),
                            self.chunk_size
                        ),
                    ));
                }
                if data.len() < media_size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!(
                            "chunk {index} inflates to {} bytes but {media_size} are needed",
                            data.len()
                        ),
                    ));
                }
                data
            } else {
                unpack_stored_chunk(raw, media_size, index)?
            }
        };
        Ok(data)
    }

    fn from_v1_segments(
        segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
        logical: bool,
    ) -> Result<Self, EwfError> {
        let signature = if logical { LVF_SIGNATURE } else { V1_SIGNATURE };
        let mut geometry: Option<Geometry> = None;
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut header_fields = HeaderFields::default();
        let mut header2_fields = HeaderFields::default();
        let mut md5_digest: Option<[u8; 16]> = None;
        let mut sha1_digest: Option<[u8; 20]> = None;
        let mut encryption: Option<EwfEncryption> = None;
        let mut single_files: Option<SingleFilesParse> = None;

        for (segment_index, segment) in segments.iter().enumerate() {
            parse_v1_file_header(segment, segment_index, signature)?;
            let sections = parse_sections(segment, segment_index)?;
            let has_table = sections.iter().any(|section| section.kind == "table");
            for section in &sections {
                match section.kind.as_str() {
                    "header" => {
                        let data = section_data(segment, section, segment_index)?;
                        let text = decompress_metadata(data)?;
                        let text = String::from_utf8(text).map_err(|_| {
                            EwfError::Invalid("header text is not valid UTF-8".into())
                        })?;
                        parse_header_text(&text, &mut header_fields)?;
                    }
                    "header2" => {
                        let data = section_data(segment, section, segment_index)?;
                        let text = decompress_metadata(data)?;
                        let text = decode_utf16(&text)?;
                        parse_header_text(&text, &mut header2_fields)?;
                    }
                    "volume" | "disk" => {
                        let data = section_data(segment, section, segment_index)?;
                        let parsed = parse_volume(data)?;
                        if geometry.is_none() {
                            geometry = Some(parsed);
                        }
                    }
                    // Later segments of an L01 set repeat the volume layout
                    // in a `data` section; use it only as a fallback.
                    "data" if logical && geometry.is_none() => {
                        let data = section_data(segment, section, segment_index)?;
                        geometry = Some(parse_volume(data)?);
                    }
                    "ltree" if logical => {
                        let data = section_data(segment, section, segment_index)?;
                        let parsed = parse_ltree_section(data)?;
                        if single_files.is_some() {
                            return Err(EwfError::Invalid(
                                "the set has more than one ltree section".into(),
                            ));
                        }
                        single_files = Some(parsed);
                    }
                    "table" => {
                        chunks.extend(parse_table(segment, segment_index, section, false)?);
                    }
                    // A set whose table section is missing can still be read
                    // from the mirrored table2, which sits after it.
                    "table2" if !has_table => {
                        chunks.extend(parse_table(segment, segment_index, section, true)?);
                    }
                    "hash" => {
                        let data = section_data(segment, section, segment_index)?;
                        let md5 = parse_hash_section(data)?;
                        if md5.is_some() {
                            md5_digest = md5;
                        }
                    }
                    "digest" => {
                        let data = section_data(segment, section, segment_index)?;
                        let (md5, sha1) = parse_digest_section(data)?;
                        if md5.is_some() {
                            md5_digest = md5;
                        }
                        if sha1.is_some() {
                            sha1_digest = sha1;
                        }
                    }
                    "encryption" => {
                        let data = section_data(segment, section, segment_index)?;
                        let parsed = parse_encryption_section(data)?;
                        match &encryption {
                            Some(existing) if *existing != parsed => {
                                return Err(EwfError::Invalid(
                                    "the segment files disagree on the encryption settings".into(),
                                ));
                            }
                            Some(_) => {}
                            None => encryption = Some(parsed),
                        }
                    }
                    _ => {}
                }
            }
        }

        let geometry = geometry.ok_or_else(|| {
            EwfError::Invalid("no volume section was found in the segment files".into())
        })?;
        let actual_chunks = chunks.len() as u64;
        // An L01 volume's chunk and sector counts do not describe the logical
        // stream (the counts are zero, and the stream size is the `rec`
        // total in the ltree), so they are not checked against the tables.
        if !logical && geometry.chunk_count > 0 && geometry.chunk_count != actual_chunks {
            return if geometry.chunk_count > actual_chunks {
                Err(EwfError::Truncated(format!(
                    "the volume declares {} chunks but the tables hold {actual_chunks}",
                    geometry.chunk_count
                )))
            } else {
                Err(EwfError::Invalid(format!(
                    "the volume declares {} chunks but the tables hold {actual_chunks}",
                    geometry.chunk_count
                )))
            };
        }
        let max_data = actual_chunks.saturating_mul(geometry.chunk_size);
        let (data_length, logical_files) = if logical {
            let parsed = single_files.ok_or_else(|| {
                EwfError::Invalid("no ltree section was found in the segment files".into())
            })?;
            let length = parsed.media_size.unwrap_or(max_data);
            if length > max_data {
                return Err(EwfError::Truncated(format!(
                    "the ltree describes {length} bytes but the tables hold at most {max_data}"
                )));
            }
            validate_logical_files(&parsed.files, length)?;
            (length, parsed.files)
        } else if geometry.sector_count > 0 {
            let length = geometry
                .sector_count
                .checked_mul(geometry.bytes_per_sector)
                .ok_or_else(|| EwfError::Invalid("the media size overflows 64 bits".into()))?;
            if length > max_data {
                return Err(EwfError::Truncated(format!(
                    "the volume describes {length} bytes but the tables hold at most {max_data}"
                )));
            }
            (length, Vec::new())
        } else {
            (max_data, Vec::new())
        };

        let mut metadata = EwfMetadata {
            format: if logical {
                "EWF (L01)".to_string()
            } else {
                "EWF (E01)".to_string()
            },
            segment_count: segments.len(),
            media_type: Some(geometry.media_type_label()),
            compression: Some(geometry.compression_label()),
            set_identifier: geometry.set_identifier.clone(),
            md5: md5_digest.map(|digest| crate::checksums::to_hex(&digest)),
            sha1: sha1_digest.map(|digest| crate::checksums::to_hex(&digest)),
            ..EwfMetadata::default()
        };
        header_fields.apply(&mut metadata);
        // header2 carries the same values in UTF-16 and is the more complete
        // of the two, so it wins where both are present.
        header2_fields.apply(&mut metadata);

        let encryption = match encryption {
            Some(settings) => {
                let password = password.ok_or(EwfError::PasswordRequired)?;
                Some(settings.derive(password)?)
            }
            None => None,
        };

        Ok(Self {
            segments,
            v2: false,
            compression_method: V2_COMPRESSION_NONE,
            metadata,
            sector_size: geometry.bytes_per_sector as u32,
            chunk_size: geometry.chunk_size,
            data_length,
            chunks,
            md5_digest,
            encryption,
            section_encryption: None,
            cache: None,
            warnings: Vec::new(),
            logical,
            logical_files,
        })
    }

    fn from_v2_segments(
        mut segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
        logical: bool,
    ) -> Result<Self, EwfError> {
        let signature = if logical {
            LEF2_SIGNATURE
        } else {
            V2_SIGNATURE
        };
        let first = segments
            .first()
            .ok_or_else(|| EwfError::Invalid("no segment files were given".into()))?;
        let (compression, guid) = parse_v2_file_header(first, 0, signature)?;
        let mut metadata = EwfMetadata {
            format: if logical {
                "EWF2 (Lx01)".to_string()
            } else {
                "EWF2 (Ex01)".to_string()
            },
            compression: Some(compression_label(compression)),
            set_identifier: format_guid(&guid),
            segment_count: segments.len(),
            ..EwfMetadata::default()
        };
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut md5_digest: Option<[u8; 16]> = None;
        let mut sha1_digest: Option<[u8; 20]> = None;
        let mut bytes_per_sector: Option<u64> = None;
        let mut sectors_per_chunk: Option<u64> = None;
        let mut sector_count: Option<u64> = None;
        let mut declared_chunks: Option<u64> = None;
        let mut target_seconds: Option<u32> = None;
        let mut actual_seconds: Option<u32> = None;
        let mut single_files: Option<SingleFilesParse> = None;

        // First pass: validate every segment header and section chain (the
        // integrity hash of an encrypted section covers its ciphertext) and
        // collect the encryption settings wherever they appear, so an
        // encrypted section can be decrypted whatever section precedes it.
        let mut all_sections: Vec<Vec<V2Section>> = Vec::with_capacity(segments.len());
        for (segment_index, segment) in segments.iter().enumerate() {
            let (segment_compression, segment_guid) =
                parse_v2_file_header(segment, segment_index, signature)?;
            if segment_compression != compression || segment_guid != guid {
                return Err(EwfError::Invalid(format!(
                    "segment {} does not belong to the same EWF2 set",
                    segment_index + 1
                )));
            }
            all_sections.push(parse_v2_sections(segment, segment_index)?);
        }
        let mut section_encryption: Option<EwfEncryption> = None;
        for (segment_index, sections) in all_sections.iter().enumerate() {
            for section in sections {
                if section.kind != V2_SECTION_ENCRYPTION {
                    continue;
                }
                if section.data_flags & V2_DATA_FLAG_ENCRYPTED != 0 {
                    return Err(EwfError::Invalid(
                        "the EWF2 encryption section is itself encrypted".into(),
                    ));
                }
                let text = decompress_metadata_v2(
                    section.data(&segments[segment_index], segment_index)?,
                    compression,
                )?;
                let parsed = parse_encryption_text(&text)?;
                match &section_encryption {
                    Some(existing) if *existing != parsed => {
                        return Err(EwfError::Invalid(
                            "the segment files disagree on the encryption settings".into(),
                        ));
                    }
                    Some(_) => {}
                    None => section_encryption = Some(parsed),
                }
            }
        }
        let section_context: Option<EncryptionContext> = match &section_encryption {
            Some(settings) => {
                let password = password.ok_or(EwfError::PasswordRequired)?;
                Some(settings.derive(password)?)
            }
            None => None,
        };
        let any_encrypted = all_sections
            .iter()
            .flatten()
            .any(|section| section.data_flags & V2_DATA_FLAG_ENCRYPTED != 0);
        if any_encrypted && section_context.is_none() {
            return Err(EwfError::Invalid(
                "an encrypted EWF2 section has no encryption section".into(),
            ));
        }

        let mut section_counter = 0usize;
        for (segment_index, (segment, mut sections)) in
            segments.iter_mut().zip(all_sections).enumerate()
        {
            // Decrypt encrypted sections in place: sector table offsets are
            // absolute segment offsets, so the plaintext must land where the
            // ciphertext was.
            for section in &mut sections {
                let index = section_counter;
                section_counter += 1;
                if section.data_flags & V2_DATA_FLAG_ENCRYPTED == 0 {
                    continue;
                }
                let context = section_context.as_ref().ok_or_else(|| {
                    EwfError::Invalid("an encrypted EWF2 section has no encryption section".into())
                })?;
                let ciphertext = section.data(segment, segment_index)?.to_vec();
                let plaintext = context.decrypt_section(&ciphertext, index)?;
                let start = section.data_start;
                let end = start + section.data_size;
                segment[start..start + plaintext.len()].copy_from_slice(&plaintext);
                segment[start + plaintext.len()..end].fill(0);
                section.plain_size = Some(plaintext.len());
            }
            for section in &sections {
                let data = section.data(segment, segment_index)?;
                match section.kind {
                    V2_SECTION_DEVICE_INFORMATION => {
                        let text = decompress_metadata_v2(data, compression)?;
                        apply_device_information(
                            &text,
                            &mut metadata,
                            &mut bytes_per_sector,
                            &mut sector_count,
                        );
                    }
                    V2_SECTION_CASE_DATA => {
                        let text = decompress_metadata_v2(data, compression)?;
                        apply_case_data(
                            &text,
                            &mut metadata,
                            &mut sectors_per_chunk,
                            &mut declared_chunks,
                            &mut target_seconds,
                            &mut actual_seconds,
                        );
                    }
                    V2_SECTION_SECTOR_TABLE => {
                        parse_v2_table(segment, segment_index, section, &mut chunks)?;
                    }
                    V2_SECTION_MD5_HASH => md5_digest = parse_v2_md5(data)?,
                    V2_SECTION_SHA1_HASH => sha1_digest = parse_v2_sha1(data)?,
                    // The Lx01 single-files section holds the same serialized
                    // file table as an L01 ltree, without its 48-byte header
                    // and without compression.
                    V2_SECTION_SINGLE_FILES_DATA if logical => {
                        let text = decode_utf16le_lossy(data)?;
                        let parsed = parse_single_files_text(&text)?;
                        if single_files.is_some() {
                            return Err(EwfError::Invalid(
                                "the set has more than one single files data section".into(),
                            ));
                        }
                        single_files = Some(parsed);
                    }
                    _ => {}
                }
            }
        }

        let bytes_per_sector = bytes_per_sector.unwrap_or(SECTOR_SIZE);
        if bytes_per_sector == 0 || bytes_per_sector > u32::MAX as u64 {
            return Err(EwfError::Invalid(
                "the device information has an unsupported sector size".into(),
            ));
        }
        let sectors_per_chunk =
            sectors_per_chunk.unwrap_or(CHUNK_SIZE as u64 / bytes_per_sector.max(1));
        let chunk_size = sectors_per_chunk
            .checked_mul(bytes_per_sector)
            .ok_or_else(|| EwfError::Invalid("the chunk size overflows 64 bits".into()))?;
        if chunk_size == 0 {
            return Err(EwfError::Invalid(
                "the case data has zero sectors per chunk".into(),
            ));
        }
        if chunk_size > MAX_CHUNK_SIZE {
            return Err(EwfError::Unsupported(format!(
                "chunk size {chunk_size} exceeds the {MAX_CHUNK_SIZE}-byte limit"
            )));
        }
        let actual_chunks = chunks.len() as u64;
        // As in L01, the case data count does not describe a logical stream,
        // whose size is the `rec` total in the single-files data.
        if !logical
            && let Some(declared) = declared_chunks
            && declared > 0
            && declared != actual_chunks
        {
            return if declared > actual_chunks {
                Err(EwfError::Truncated(format!(
                    "the case data declares {declared} chunks but the tables hold {actual_chunks}"
                )))
            } else {
                Err(EwfError::Invalid(format!(
                    "the case data declares {declared} chunks but the tables hold {actual_chunks}"
                )))
            };
        }
        let max_data = actual_chunks.saturating_mul(chunk_size);
        let (data_length, logical_files) = if logical {
            let parsed = single_files.ok_or_else(|| {
                EwfError::Invalid(
                    "no single files data section was found in the segment files".into(),
                )
            })?;
            let length = match parsed.media_size {
                Some(length) => length,
                None => match sector_count {
                    Some(count) => count.checked_mul(bytes_per_sector).ok_or_else(|| {
                        EwfError::Invalid("the media size overflows 64 bits".into())
                    })?,
                    None => max_data,
                },
            };
            if length > max_data {
                return Err(EwfError::Truncated(format!(
                    "the single files data describes {length} bytes but the tables hold at most {max_data}"
                )));
            }
            validate_logical_files(&parsed.files, length)?;
            (length, parsed.files)
        } else {
            let length = match sector_count {
                Some(count) => {
                    let length = count.checked_mul(bytes_per_sector).ok_or_else(|| {
                        EwfError::Invalid("the media size overflows 64 bits".into())
                    })?;
                    if length > max_data {
                        return Err(EwfError::Truncated(format!(
                            "the device information describes {length} bytes but the tables hold at most {max_data}"
                        )));
                    }
                    length
                }
                None => max_data,
            };
            (length, Vec::new())
        };
        metadata.acquisition_date = target_seconds.or(actual_seconds).map(timestamp_to_text);
        metadata.md5 = md5_digest.map(|digest| crate::checksums::to_hex(&digest));
        metadata.sha1 = sha1_digest.map(|digest| crate::checksums::to_hex(&digest));

        Ok(Self {
            segments,
            v2: true,
            compression_method: compression,
            metadata,
            sector_size: bytes_per_sector as u32,
            chunk_size,
            data_length,
            chunks,
            md5_digest,
            encryption: None,
            section_encryption,
            cache: None,
            warnings: Vec::new(),
            logical,
            logical_files,
        })
    }

    /// Tolerant version 1 parse: every recoverable section is used and every
    /// problem is pushed to `warnings` instead of failing the open.
    fn from_v1_segments_lenient(
        segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
        logical: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Self, EwfError> {
        let signature = if logical { LVF_SIGNATURE } else { V1_SIGNATURE };
        let mut geometry: Option<Geometry> = None;
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut header_fields = HeaderFields::default();
        let mut header2_fields = HeaderFields::default();
        let mut md5_digest: Option<[u8; 16]> = None;
        let mut sha1_digest: Option<[u8; 20]> = None;
        let mut encryption: Option<EwfEncryption> = None;
        let mut single_files: Option<SingleFilesParse> = None;
        let mut saw_segment = false;

        for (segment_index, segment) in segments.iter().enumerate() {
            let number = segment_index + 1;
            if segment.len() < V1_HEADER_LEN {
                warnings.push(format!(
                    "segment {number} is shorter than the EWF header; skipped"
                ));
                continue;
            }
            if !segment.starts_with(signature) {
                warnings.push(format!(
                    "segment {number} does not start with the EWF signature; skipped"
                ));
                continue;
            }
            saw_segment = true;
            let stored_number = u16::from_le_bytes([segment[9], segment[10]]);
            if stored_number != number as u16 {
                warnings.push(format!(
                    "segment {number} is numbered {stored_number}; continuing in file order"
                ));
            }
            let sections = parse_sections_lenient(segment, segment_index, warnings);
            let has_table = sections.iter().any(|section| section.kind == "table");
            let chunks_before = chunks.len();
            for section in &sections {
                match section.kind.as_str() {
                    "header" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        match decompress_metadata(data).and_then(|text| {
                            String::from_utf8(text).map_err(|_| {
                                EwfError::Invalid("header text is not valid UTF-8".into())
                            })
                        }) {
                            Ok(text) => {
                                if let Err(error) = parse_header_text(&text, &mut header_fields) {
                                    warnings.push(format!("segment {number}: {error}"));
                                }
                            }
                            Err(error) => {
                                warnings.push(format!("segment {number}: header: {error}"))
                            }
                        }
                    }
                    "header2" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        match decompress_metadata(data).and_then(|text| decode_utf16(&text)) {
                            Ok(text) => {
                                if let Err(error) = parse_header_text(&text, &mut header2_fields) {
                                    warnings.push(format!("segment {number}: {error}"));
                                }
                            }
                            Err(error) => {
                                warnings.push(format!("segment {number}: header2: {error}"))
                            }
                        }
                    }
                    "volume" | "disk" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        if let Some(parsed) = parse_volume_lenient(data, warnings)
                            && geometry.is_none()
                        {
                            geometry = Some(parsed);
                        }
                    }
                    "data" if logical && geometry.is_none() => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        if let Some(parsed) = parse_volume_lenient(data, warnings) {
                            geometry = Some(parsed);
                        }
                    }
                    "ltree" if logical => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        match parse_ltree_section(data) {
                            Ok(parsed) if single_files.is_none() => single_files = Some(parsed),
                            Ok(_) => {
                                warnings.push(format!("segment {number}: duplicate ltree section"))
                            }
                            Err(error) => {
                                warnings.push(format!("segment {number}: ltree: {error}"))
                            }
                        }
                    }
                    "table" => chunks.extend(parse_table_lenient(
                        segment,
                        segment_index,
                        section,
                        false,
                        warnings,
                    )),
                    "table2" if !has_table => chunks.extend(parse_table_lenient(
                        segment,
                        segment_index,
                        section,
                        true,
                        warnings,
                    )),
                    "hash" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        if let Some(md5) = parse_hash_lenient(data, warnings) {
                            md5_digest = Some(md5);
                        }
                    }
                    "digest" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        let (md5, sha1) = parse_digest_lenient(data, warnings);
                        if md5.is_some() {
                            md5_digest = md5;
                        }
                        if sha1.is_some() {
                            sha1_digest = sha1;
                        }
                    }
                    "encryption" => {
                        let Some(data) =
                            section_data_lenient(segment, section, segment_index, warnings)
                        else {
                            continue;
                        };
                        match parse_encryption_section(data) {
                            Ok(parsed) => match &encryption {
                                Some(existing) if *existing != parsed => warnings.push(format!(
                                    "segment {number}: the encryption settings differ from the earlier ones"
                                )),
                                Some(_) => {}
                                None => encryption = Some(parsed),
                            },
                            Err(error) => warnings
                                .push(format!("segment {number}: encryption section: {error}")),
                        }
                    }
                    _ => {}
                }
            }
            // A table that survived nothing can still be read from its mirror.
            if has_table && chunks.len() == chunks_before {
                for section in sections.iter().filter(|section| section.kind == "table2") {
                    chunks.extend(parse_table_lenient(
                        segment,
                        segment_index,
                        section,
                        true,
                        warnings,
                    ));
                }
            }
        }
        if !saw_segment {
            return Err(EwfError::Invalid(
                "no segment starts with the EWF signature".into(),
            ));
        }

        if geometry.is_none() {
            warnings.push("no usable volume section; chunk geometry inferred".into());
        }
        let chunk_size = geometry
            .as_ref()
            .map(|geometry| geometry.chunk_size)
            .filter(|&size| size > 0 && size <= MAX_CHUNK_SIZE)
            .unwrap_or_else(|| infer_chunk_size(&segments, &chunks, encryption.is_some()));
        let sector_size = geometry
            .as_ref()
            .map(|geometry| geometry.bytes_per_sector)
            .filter(|&size| size > 0 && size <= u32::MAX as u64)
            .unwrap_or(SECTOR_SIZE);
        let table_chunks = chunks.len() as u64;
        if !logical
            && let Some(geometry) = &geometry
            && geometry.chunk_count > 0
            && geometry.chunk_count != table_chunks
        {
            warnings.push(format!(
                "the volume declares {} chunks but the tables hold {table_chunks}",
                geometry.chunk_count
            ));
        }
        let max_data = table_chunks.saturating_mul(chunk_size);
        // A logical stream's size is the ltree `rec` total when one survived;
        // the volume sector count does not describe it.
        let declared = if logical {
            single_files.as_ref().and_then(|parsed| parsed.media_size)
        } else {
            geometry.as_ref().and_then(|geometry| {
                if geometry.sector_count == 0 {
                    return None;
                }
                match geometry.sector_count.checked_mul(geometry.bytes_per_sector) {
                    Some(length) => Some(length),
                    None => {
                        warnings.push("the declared media size overflows 64 bits".into());
                        None
                    }
                }
            })
        };
        let data_length = declared.unwrap_or(max_data);
        if data_length > max_data {
            warnings.push(format!(
                "the media declares {data_length} bytes but the surviving tables hold at most {max_data}; the missing tail is treated as lost"
            ));
        }

        let mut metadata = EwfMetadata {
            format: if logical {
                "EWF (L01)".to_string()
            } else {
                "EWF (E01)".to_string()
            },
            segment_count: segments.len(),
            media_type: geometry
                .as_ref()
                .map(|geometry| geometry.media_type_label()),
            compression: geometry
                .as_ref()
                .map(|geometry| geometry.compression_label()),
            set_identifier: geometry
                .as_ref()
                .and_then(|geometry| geometry.set_identifier.clone()),
            md5: md5_digest.map(|digest| crate::checksums::to_hex(&digest)),
            sha1: sha1_digest.map(|digest| crate::checksums::to_hex(&digest)),
            ..EwfMetadata::default()
        };
        header_fields.apply(&mut metadata);
        header2_fields.apply(&mut metadata);

        let encryption = match encryption {
            Some(settings) => {
                let password = password.ok_or(EwfError::PasswordRequired)?;
                match settings.derive(password) {
                    Ok(context) => Some(context),
                    Err(EwfError::WrongPassword) => return Err(EwfError::WrongPassword),
                    Err(error) => {
                        warnings.push(format!("the encryption section is unusable: {error}"));
                        None
                    }
                }
            }
            None => None,
        };

        Ok(Self {
            segments,
            v2: false,
            compression_method: V2_COMPRESSION_NONE,
            metadata,
            sector_size: sector_size as u32,
            chunk_size,
            data_length,
            chunks,
            md5_digest,
            encryption,
            section_encryption: None,
            cache: None,
            warnings: std::mem::take(warnings),
            logical,
            logical_files: single_files.map(|parsed| parsed.files).unwrap_or_default(),
        })
    }

    /// Tolerant EWF2 parse: truncated descriptors and sections are recorded
    /// and the recoverable sections are kept.
    fn from_v2_segments_lenient(
        mut segments: Vec<Vec<u8>>,
        password: Option<&[u8]>,
        logical: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Self, EwfError> {
        let signature = if logical {
            LEF2_SIGNATURE
        } else {
            V2_SIGNATURE
        };
        let mut compression: Option<u16> = None;
        let mut guid: Option<[u8; 16]> = None;
        let mut metadata = EwfMetadata {
            format: if logical {
                "EWF2 (Lx01)".to_string()
            } else {
                "EWF2 (Ex01)".to_string()
            },
            ..EwfMetadata::default()
        };
        let mut chunks: Vec<Chunk> = Vec::new();
        let mut md5_digest: Option<[u8; 16]> = None;
        let mut sha1_digest: Option<[u8; 20]> = None;
        let mut bytes_per_sector: Option<u64> = None;
        let mut sectors_per_chunk: Option<u64> = None;
        let mut sector_count: Option<u64> = None;
        let mut declared_chunks: Option<u64> = None;
        let mut target_seconds: Option<u32> = None;
        let mut actual_seconds: Option<u32> = None;
        let mut single_files: Option<SingleFilesParse> = None;
        let mut saw_segment = false;
        let mut section_encryption: Option<EwfEncryption> = None;
        let mut section_context: Option<EncryptionContext> = None;
        let mut section_counter = 0usize;

        for (segment_index, segment) in segments.iter_mut().enumerate() {
            let number = segment_index + 1;
            if segment.len() < V2_HEADER_LEN {
                warnings.push(format!(
                    "segment {number} is shorter than the 32-byte EWF2 header; skipped"
                ));
                continue;
            }
            if !segment.starts_with(signature) {
                warnings.push(format!(
                    "segment {number} does not start with the EWF2 signature; skipped"
                ));
                continue;
            }
            saw_segment = true;
            let segment_compression = u16::from_le_bytes([segment[10], segment[11]]);
            match compression {
                None => compression = Some(segment_compression),
                Some(first) if first != segment_compression => warnings.push(format!(
                    "segment {number} uses compression method {segment_compression}, not {first}"
                )),
                Some(_) => {}
            }
            let mut segment_guid = [0u8; 16];
            segment_guid.copy_from_slice(&segment[16..32]);
            match guid {
                None => guid = Some(segment_guid),
                Some(first) if first != segment_guid => {
                    warnings.push(format!("segment {number} belongs to another EWF2 set"))
                }
                Some(_) => {}
            }
            let stored_number =
                u32::from_le_bytes([segment[12], segment[13], segment[14], segment[15]]);
            if stored_number as usize != number {
                warnings.push(format!(
                    "segment {number} is numbered {stored_number}; continuing in file order"
                ));
            }
            let compression = compression.unwrap_or(V2_COMPRESSION_NONE);
            let mut sections = parse_v2_sections_lenient(segment, segment_index, warnings);
            for section in &sections {
                if section.kind != V2_SECTION_ENCRYPTION {
                    continue;
                }
                if section.data_flags & V2_DATA_FLAG_ENCRYPTED != 0 {
                    warnings.push(format!(
                        "segment {number}: the EWF2 encryption section is itself encrypted"
                    ));
                    continue;
                }
                let Some(data) = section.data_lenient(segment, segment_index, warnings) else {
                    continue;
                };
                match decompress_metadata_v2(data, compression)
                    .and_then(|text| parse_encryption_text(&text))
                {
                    Ok(parsed) => match &section_encryption {
                        Some(existing) if *existing != parsed => warnings.push(format!(
                            "segment {number}: the encryption settings differ from the earlier ones"
                        )),
                        Some(_) => {}
                        None => section_encryption = Some(parsed),
                    },
                    Err(error) => {
                        warnings.push(format!("segment {number}: encryption section: {error}"))
                    }
                }
            }
            if section_context.is_none()
                && let Some(settings) = &section_encryption
                && let Some(password) = password
            {
                match settings.derive(password) {
                    Ok(context) => section_context = Some(context),
                    Err(EwfError::WrongPassword) => return Err(EwfError::WrongPassword),
                    Err(error) => {
                        warnings.push(format!(
                            "segment {number}: the encryption section is unusable: {error}"
                        ));
                        section_encryption = None;
                    }
                }
            }
            let mut usable: Vec<bool> = vec![true; sections.len()];
            for (position, section) in sections.iter_mut().enumerate() {
                let index = section_counter;
                section_counter += 1;
                if section.data_flags & V2_DATA_FLAG_ENCRYPTED == 0 {
                    continue;
                }
                if section_context.is_none() {
                    // No usable key: record why and skip the section rather
                    // than feeding ciphertext to its processor.
                    if section_encryption.is_some() {
                        warnings.push(format!(
                            "segment {number}: encrypted section {index} needs a password"
                        ));
                    } else {
                        warnings.push(format!(
                            "segment {number}: encrypted section {index} has no encryption section"
                        ));
                    }
                    usable[position] = false;
                    continue;
                }
                let Some(ciphertext) = section
                    .data_lenient(segment, segment_index, warnings)
                    .map(<[u8]>::to_vec)
                else {
                    usable[position] = false;
                    continue;
                };
                match section_context
                    .as_ref()
                    .expect("the context was checked above")
                    .decrypt_section(&ciphertext, index)
                {
                    Ok(plaintext) => {
                        let start = section.data_start;
                        let end = start + section.data_size;
                        if end <= segment.len() {
                            segment[start..start + plaintext.len()].copy_from_slice(&plaintext);
                            segment[start + plaintext.len()..end].fill(0);
                            section.plain_size = Some(plaintext.len());
                        } else {
                            warnings.push(format!(
                                "segment {number}: encrypted section {index} is out of bounds"
                            ));
                            usable[position] = false;
                        }
                    }
                    Err(error) => {
                        warnings.push(format!(
                            "segment {number}: encrypted section {index}: {error}"
                        ));
                        usable[position] = false;
                    }
                }
            }
            for (section, usable) in sections.iter().zip(usable) {
                if !usable {
                    continue;
                }
                let Some(data) = section.data_lenient(segment, segment_index, warnings) else {
                    continue;
                };
                match section.kind {
                    V2_SECTION_DEVICE_INFORMATION => {
                        match decompress_metadata_v2(data, compression) {
                            Ok(text) => apply_device_information(
                                &text,
                                &mut metadata,
                                &mut bytes_per_sector,
                                &mut sector_count,
                            ),
                            Err(error) => warnings
                                .push(format!("segment {number}: device information: {error}")),
                        }
                    }
                    V2_SECTION_CASE_DATA => match decompress_metadata_v2(data, compression) {
                        Ok(text) => apply_case_data(
                            &text,
                            &mut metadata,
                            &mut sectors_per_chunk,
                            &mut declared_chunks,
                            &mut target_seconds,
                            &mut actual_seconds,
                        ),
                        Err(error) => {
                            warnings.push(format!("segment {number}: case data: {error}"))
                        }
                    },
                    V2_SECTION_SECTOR_TABLE => parse_v2_table_lenient(
                        segment,
                        segment_index,
                        section,
                        &mut chunks,
                        warnings,
                    ),
                    V2_SECTION_MD5_HASH => match parse_v2_md5(data) {
                        Ok(md5) => {
                            if md5.is_some() {
                                md5_digest = md5;
                            }
                        }
                        Err(error) => warnings.push(format!("segment {number}: MD5 hash: {error}")),
                    },
                    V2_SECTION_SHA1_HASH => match parse_v2_sha1(data) {
                        Ok(sha1) => {
                            if sha1.is_some() {
                                sha1_digest = sha1;
                            }
                        }
                        Err(error) => {
                            warnings.push(format!("segment {number}: SHA1 hash: {error}"))
                        }
                    },
                    V2_SECTION_SINGLE_FILES_DATA if logical => {
                        match decode_utf16le_lossy(data)
                            .and_then(|text| parse_single_files_text(&text))
                        {
                            Ok(parsed) if single_files.is_none() => single_files = Some(parsed),
                            Ok(_) => warnings.push(format!(
                                "segment {number}: duplicate single files data section"
                            )),
                            Err(error) => warnings
                                .push(format!("segment {number}: single files data: {error}")),
                        }
                    }
                    _ => {}
                }
            }
        }
        if !saw_segment {
            return Err(EwfError::Invalid(
                "no segment starts with the EWF2 signature".into(),
            ));
        }

        let compression = compression.unwrap_or(V2_COMPRESSION_NONE);
        let bytes_per_sector = bytes_per_sector
            .filter(|&size| size > 0 && size <= u32::MAX as u64)
            .unwrap_or(SECTOR_SIZE);
        let sectors_per_chunk =
            sectors_per_chunk.unwrap_or(CHUNK_SIZE as u64 / bytes_per_sector.max(1));
        let mut chunk_size = sectors_per_chunk.saturating_mul(bytes_per_sector);
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            warnings.push(format!(
                "chunk size {chunk_size} is unsupported; using {CHUNK_SIZE}"
            ));
            chunk_size = CHUNK_SIZE as u64;
        }
        let table_chunks = chunks.len() as u64;
        if !logical
            && let Some(declared) = declared_chunks
            && declared > 0
            && declared != table_chunks
        {
            warnings.push(format!(
                "the case data declares {declared} chunks but the tables hold {table_chunks}"
            ));
        }
        let max_data = table_chunks.saturating_mul(chunk_size);
        let data_length = if logical {
            match single_files.as_ref().and_then(|parsed| parsed.media_size) {
                Some(length) => length,
                None => match sector_count {
                    Some(count) => match count.checked_mul(bytes_per_sector) {
                        Some(length) => length,
                        None => {
                            warnings.push("the declared media size overflows 64 bits".into());
                            max_data
                        }
                    },
                    None => max_data,
                },
            }
        } else {
            match sector_count {
                Some(count) => match count.checked_mul(bytes_per_sector) {
                    Some(length) => length,
                    None => {
                        warnings.push("the declared media size overflows 64 bits".into());
                        max_data
                    }
                },
                None => max_data,
            }
        };
        if data_length > max_data {
            warnings.push(format!(
                "the media declares {data_length} bytes but the surviving tables hold at most {max_data}; the missing tail is treated as lost"
            ));
        }
        let mut metadata = EwfMetadata {
            compression: Some(compression_label(compression)),
            set_identifier: guid.and_then(|guid| format_guid(&guid)),
            segment_count: segments.len(),
            md5: md5_digest.map(|digest| crate::checksums::to_hex(&digest)),
            sha1: sha1_digest.map(|digest| crate::checksums::to_hex(&digest)),
            ..metadata
        };
        metadata.acquisition_date = target_seconds.or(actual_seconds).map(timestamp_to_text);

        Ok(Self {
            segments,
            v2: true,
            compression_method: compression,
            metadata,
            sector_size: bytes_per_sector as u32,
            chunk_size,
            data_length,
            chunks,
            md5_digest,
            encryption: None,
            section_encryption,
            cache: None,
            warnings: std::mem::take(warnings),
            logical,
            logical_files: single_files.map(|parsed| parsed.files).unwrap_or_default(),
        })
    }
}

/// One EWF2 section: its type and the range of its data, before its
/// descriptor.
#[derive(Clone, Debug)]
struct V2Section {
    kind: u32,
    data_flags: u32,
    data_start: usize,
    /// Stored size: the ciphertext length of an encrypted section.
    data_size: usize,
    /// Plaintext length once an encrypted section has been decrypted in
    /// place; `None` until then (and for plain sections).
    plain_size: Option<usize>,
}

impl V2Section {
    /// Length of the section data as the processors below it see it.
    fn effective_size(&self) -> usize {
        self.plain_size.unwrap_or(self.data_size)
    }

    fn data<'a>(&self, segment: &'a [u8], index: usize) -> Result<&'a [u8], EwfError> {
        let size = self.effective_size();
        segment
            .get(self.data_start..self.data_start + size)
            .ok_or_else(|| {
                EwfError::Truncated(format!(
                    "section data in segment {} is out of bounds",
                    index + 1
                ))
            })
    }

    /// The section data available in the segment, clamped to it.
    fn data_lenient<'a>(
        &self,
        segment: &'a [u8],
        index: usize,
        warnings: &mut Vec<String>,
    ) -> Option<&'a [u8]> {
        let start = self.data_start.min(segment.len());
        let end = self
            .data_start
            .saturating_add(self.effective_size())
            .min(segment.len());
        if end < start {
            warnings.push(format!(
                "section data in segment {} is out of bounds",
                index + 1
            ));
            return None;
        }
        Some(&segment[start..end])
    }
}

/// Read and validate the 32-byte EWF2 file header (`signature` selects the
/// physical Ex01 or the logical Lx01 form; both share this layout).
fn parse_v2_file_header(
    segment: &[u8],
    index: usize,
    signature: &[u8; 8],
) -> Result<(u16, [u8; 16]), EwfError> {
    let number = index + 1;
    if segment.len() < V2_HEADER_LEN {
        return Err(EwfError::Truncated(format!(
            "segment {number} is shorter than the 32-byte EWF2 header"
        )));
    }
    if !segment.starts_with(signature) {
        return Err(EwfError::Invalid(format!(
            "segment {number} does not start with the EWF2 signature"
        )));
    }
    let major = segment[8];
    let minor = segment[9];
    if major != 2 || minor != 1 {
        return Err(EwfError::Unsupported(format!(
            "EWF2 version {major}.{minor} is not supported"
        )));
    }
    let compression = u16::from_le_bytes([segment[10], segment[11]]);
    if compression > V2_COMPRESSION_BZIP2 {
        return Err(EwfError::Unsupported(format!(
            "EWF2 compression method {compression} is not supported"
        )));
    }
    let stored_number = u32::from_le_bytes([segment[12], segment[13], segment[14], segment[15]]);
    if stored_number as usize != number {
        return Err(EwfError::Invalid(format!(
            "segment {number} is numbered {stored_number}; segments must be passed in order"
        )));
    }
    let mut guid = [0u8; 16];
    guid.copy_from_slice(&segment[16..32]);
    Ok((compression, guid))
}

/// Walk the EWF2 section chain of one segment from its last descriptor
/// backwards, returning the sections in file order.
fn parse_v2_sections(segment: &[u8], index: usize) -> Result<Vec<V2Section>, EwfError> {
    if segment.len() == V2_HEADER_LEN {
        return Ok(Vec::new());
    }
    if segment.len() < V2_HEADER_LEN + V2_DESCRIPTOR_LEN {
        return Err(EwfError::Truncated(format!(
            "segment {} is shorter than an EWF2 section descriptor",
            index + 1
        )));
    }
    let mut sections = Vec::new();
    let mut offset = segment.len() - V2_DESCRIPTOR_LEN;
    loop {
        let descriptor = segment
            .get(offset..offset + V2_DESCRIPTOR_LEN)
            .ok_or_else(|| {
                EwfError::Truncated(format!(
                    "segment {} ends inside a section descriptor at offset {offset}",
                    index + 1
                ))
            })?;
        let stored_checksum = le_u32(descriptor, 60).ok_or_else(|| {
            EwfError::Truncated(format!("section descriptor at offset {offset} is short"))
        })?;
        let computed_checksum = adler32(&descriptor[..60]);
        if stored_checksum != computed_checksum {
            return Err(EwfError::Checksum(format!(
                "section descriptor at offset {offset} in segment {}: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}",
                index + 1
            )));
        }
        let kind = le_u32(descriptor, 0)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        let data_flags = le_u32(descriptor, 4)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        let previous = le_u64(descriptor, 8)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        let data_size = le_u64(descriptor, 16)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        let descriptor_size = le_u32(descriptor, 24)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        let padding_size = le_u32(descriptor, 28)
            .ok_or_else(|| EwfError::Truncated("section descriptor is short".into()))?;
        if descriptor_size as usize != V2_DESCRIPTOR_LEN {
            return Err(EwfError::Invalid(format!(
                "section descriptor at offset {offset} has size {descriptor_size}, not {V2_DESCRIPTOR_LEN}"
            )));
        }
        if u64::from(padding_size) > data_size {
            return Err(EwfError::Invalid(format!(
                "section descriptor at offset {offset} has more padding than data"
            )));
        }
        let data_start = if previous == 0 {
            V2_HEADER_LEN
        } else {
            let previous = usize::try_from(previous).map_err(|_| {
                EwfError::Invalid(format!(
                    "section descriptor at offset {offset} points too far back"
                ))
            })?;
            if previous < V2_HEADER_LEN || previous >= offset {
                return Err(EwfError::Invalid(format!(
                    "section descriptor at offset {offset} points back to {previous}"
                )));
            }
            previous + V2_DESCRIPTOR_LEN
        };
        if data_start > offset {
            return Err(EwfError::Invalid(format!(
                "section at offset {offset} starts after its descriptor"
            )));
        }
        let data_size = usize::try_from(data_size)
            .map_err(|_| EwfError::Invalid("section data size is too large".into()))?;
        if data_size > offset - data_start {
            return Err(EwfError::Truncated(format!(
                "section at offset {offset} in segment {} extends past its descriptor",
                index + 1
            )));
        }
        if data_flags & V2_DATA_FLAG_MD5_HASHED != 0 {
            let expected = &descriptor[32..48];
            let actual = Md5::digest(&segment[data_start..data_start + data_size]);
            if actual.as_slice() != expected {
                return Err(EwfError::Checksum(format!(
                    "section data at offset {offset} in segment {} does not match its integrity hash",
                    index + 1
                )));
            }
        }
        sections.push(V2Section {
            kind,
            data_flags,
            data_start,
            data_size,
            plain_size: None,
        });
        if previous == 0 {
            break;
        }
        offset = previous as usize;
    }
    sections.reverse();
    Ok(sections)
}

/// Walk the EWF2 section chain backwards, keeping every readable descriptor
/// and recording the problems instead of failing.
fn parse_v2_sections_lenient(
    segment: &[u8],
    index: usize,
    warnings: &mut Vec<String>,
) -> Vec<V2Section> {
    let number = index + 1;
    let mut sections = Vec::new();
    if segment.len() <= V2_HEADER_LEN {
        return sections;
    }
    let mut offset = segment.len() - V2_DESCRIPTOR_LEN;
    if offset < V2_HEADER_LEN {
        warnings.push(format!(
            "segment {number} is shorter than an EWF2 section descriptor"
        ));
        return sections;
    }
    let max_steps = segment.len() / V2_DESCRIPTOR_LEN + 1;
    let mut steps = 0usize;
    while let Some(descriptor) = segment.get(offset..offset + V2_DESCRIPTOR_LEN) {
        let stored_checksum = le_u32(descriptor, 60).unwrap_or(0);
        let computed_checksum = adler32(&descriptor[..60]);
        if stored_checksum != computed_checksum {
            warnings.push(format!(
                "section descriptor at offset {offset} in segment {number}: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}"
            ));
        }
        let kind = le_u32(descriptor, 0).unwrap_or(0);
        let data_flags = le_u32(descriptor, 4).unwrap_or(0);
        let previous = le_u64(descriptor, 8).unwrap_or(0);
        let stored_data_size = le_u64(descriptor, 16).unwrap_or(0);
        let descriptor_size = le_u32(descriptor, 24).unwrap_or(0);
        let padding_size = le_u32(descriptor, 28).unwrap_or(0);
        if descriptor_size as usize != V2_DESCRIPTOR_LEN {
            warnings.push(format!(
                "section descriptor at offset {offset} in segment {number} has size {descriptor_size}, not {V2_DESCRIPTOR_LEN}"
            ));
            break;
        }
        let data_start = if previous == 0 {
            V2_HEADER_LEN
        } else {
            match usize::try_from(previous) {
                Ok(previous) if previous >= V2_HEADER_LEN && previous < offset => {
                    previous + V2_DESCRIPTOR_LEN
                }
                _ => {
                    warnings.push(format!(
                        "section descriptor at offset {offset} in segment {number} points back to {previous}"
                    ));
                    break;
                }
            }
        };
        if data_start > offset {
            warnings.push(format!(
                "section at offset {offset} in segment {number} starts after its descriptor"
            ));
            break;
        }
        let data_size = usize::try_from(stored_data_size)
            .unwrap_or(usize::MAX)
            .min(offset - data_start);
        if data_size as u64 != stored_data_size {
            warnings.push(format!(
                "section at offset {offset} in segment {number} extends past its descriptor"
            ));
        }
        if u64::from(padding_size) > stored_data_size {
            warnings.push(format!(
                "section descriptor at offset {offset} in segment {number} has more padding than data"
            ));
        }
        if data_flags & V2_DATA_FLAG_MD5_HASHED != 0 {
            let expected = &descriptor[32..48];
            let actual = Md5::digest(&segment[data_start..data_start + data_size]);
            if actual.as_slice() != expected {
                warnings.push(format!(
                    "section data at offset {offset} in segment {number} does not match its integrity hash"
                ));
            }
        }
        sections.push(V2Section {
            kind,
            data_flags,
            data_start,
            data_size,
            plain_size: None,
        });
        if previous == 0 {
            break;
        }
        offset = previous as usize;
        steps += 1;
        if steps > max_steps {
            warnings.push(format!(
                "the section chain in segment {number} does not terminate"
            ));
            break;
        }
    }
    sections.reverse();
    sections
}

/// Parse one EWF2 sector table into chunk locations.
fn parse_v2_table(
    segment: &[u8],
    segment_index: usize,
    section: &V2Section,
    chunks: &mut Vec<Chunk>,
) -> Result<(), EwfError> {
    let data = section.data(segment, segment_index)?;
    if data.len() < 32 {
        return Err(EwfError::Truncated(
            "the EWF2 sector table is shorter than its header".into(),
        ));
    }
    let first_chunk = le_u64(data, 0)
        .ok_or_else(|| EwfError::Truncated("the sector table header is short".into()))?;
    let number_of_entries = le_u32(data, 8)
        .ok_or_else(|| EwfError::Truncated("the sector table header is short".into()))?
        as usize;
    let stored_header_checksum = le_u32(data, 16)
        .ok_or_else(|| EwfError::Truncated("the sector table header is short".into()))?;
    let computed_header_checksum = adler32(&data[..16]);
    if stored_header_checksum != computed_header_checksum {
        return Err(EwfError::Checksum(format!(
            "sector table header in segment {}: stored {stored_header_checksum:#010x}, computed {computed_header_checksum:#010x}",
            segment_index + 1
        )));
    }
    if first_chunk != chunks.len() as u64 {
        return Err(EwfError::Invalid(format!(
            "the sector table starts at chunk {first_chunk} but {} chunks were read",
            chunks.len()
        )));
    }
    let entries_start = 32usize;
    let entries_len = number_of_entries
        .checked_mul(16)
        .ok_or_else(|| EwfError::Invalid("the sector table entry count overflows".into()))?;
    let footer_start = entries_start
        .checked_add(entries_len)
        .ok_or_else(|| EwfError::Invalid("the sector table entry count overflows".into()))?;
    if footer_start + 16 > data.len() {
        return Err(EwfError::Truncated(format!(
            "the sector table in segment {} claims {number_of_entries} entries but holds only {} bytes",
            segment_index + 1,
            data.len()
        )));
    }
    let entries = &data[entries_start..footer_start];
    let stored_entries_checksum = le_u32(data, footer_start)
        .ok_or_else(|| EwfError::Truncated("the sector table footer is short".into()))?;
    let computed_entries_checksum = adler32(entries);
    if stored_entries_checksum != computed_entries_checksum {
        return Err(EwfError::Checksum(format!(
            "sector table entries in segment {}: stored {stored_entries_checksum:#010x}, computed {computed_entries_checksum:#010x}",
            segment_index + 1
        )));
    }
    let segment_len = segment.len() as u64;
    for (index, entry) in entries.chunks_exact(16).enumerate() {
        let offset = u64::from_le_bytes(entry[0..8].try_into().expect("8 bytes"));
        let size = u32::from_le_bytes(entry[8..12].try_into().expect("4 bytes"));
        let flags = u32::from_le_bytes(entry[12..16].try_into().expect("4 bytes"));
        if flags & !(V2_CHUNK_COMPRESSED | V2_CHUNK_CHECKSUMED | V2_CHUNK_PATTERN_FILL) != 0 {
            return Err(EwfError::Invalid(format!(
                "chunk {} has unsupported data flags {flags:#010x}",
                chunks.len() + index
            )));
        }
        let pattern = if flags & V2_CHUNK_PATTERN_FILL != 0 && flags & V2_CHUNK_COMPRESSED != 0 {
            Some(offset)
        } else {
            None
        };
        if pattern.is_none() {
            if size == 0 {
                return Err(EwfError::Invalid(format!(
                    "chunk {} has an empty stored range",
                    chunks.len() + index
                )));
            }
            let end = offset.checked_add(u64::from(size)).ok_or_else(|| {
                EwfError::Invalid(format!("chunk {} offset overflows", chunks.len() + index))
            })?;
            if end > segment_len {
                return Err(EwfError::Invalid(format!(
                    "chunk {} points outside segment {} (offset {offset}..{end})",
                    chunks.len() + index,
                    segment_index + 1
                )));
            }
        }
        chunks.push(Chunk {
            segment: segment_index,
            offset,
            size: u64::from(size),
            compressed: flags & V2_CHUNK_COMPRESSED != 0,
            pattern,
        });
    }
    Ok(())
}

/// Parse one EWF2 sector table, keeping every readable entry and recording
/// the problems instead of failing. Entries are not bounds-checked here.
fn parse_v2_table_lenient(
    segment: &[u8],
    segment_index: usize,
    section: &V2Section,
    chunks: &mut Vec<Chunk>,
    warnings: &mut Vec<String>,
) {
    let number = segment_index + 1;
    let Some(data) = section.data_lenient(segment, segment_index, warnings) else {
        return;
    };
    if data.len() < 32 {
        warnings.push(format!(
            "the EWF2 sector table in segment {number} is shorter than its header"
        ));
        return;
    }
    let first_chunk = le_u64(data, 0).unwrap_or(0);
    let number_of_entries = le_u32(data, 8).unwrap_or(0) as usize;
    let stored_header_checksum = le_u32(data, 16).unwrap_or(0);
    let computed_header_checksum = adler32(&data[..16]);
    if stored_header_checksum != computed_header_checksum {
        warnings.push(format!(
            "sector table header in segment {number}: stored {stored_header_checksum:#010x}, computed {computed_header_checksum:#010x}"
        ));
    }
    if first_chunk != chunks.len() as u64 {
        warnings.push(format!(
            "the sector table in segment {number} starts at chunk {first_chunk} but {} chunks were read",
            chunks.len()
        ));
    }
    let available = data.len().saturating_sub(32 + 16) / 16;
    let mut entries_count = number_of_entries.min(available);
    if number_of_entries > available {
        warnings.push(format!(
            "the sector table in segment {number} claims {number_of_entries} entries but holds at most {available}"
        ));
    }
    // A hostile count may swallow the footer; a leading word that is the
    // checksum of the entries before it is the footer, not an entry.
    if entries_count == available && entries_count > 0 {
        let entries = &data[32..32 + entries_count * 16];
        let (body, last) = entries.split_at(entries.len() - 16);
        if u32::from_le_bytes(last[..4].try_into().expect("4 bytes")) == adler32(body) {
            entries_count -= 1;
        }
    }
    let entries_start = 32;
    let entries_end = entries_start + entries_count * 16;
    let entries = &data[entries_start..entries_end];
    match le_u32(data, entries_end) {
        Some(stored) if stored == adler32(entries) => {}
        Some(stored) => warnings.push(format!(
            "sector table entries in segment {number}: stored {stored:#010x}, computed {:#010x}",
            adler32(entries)
        )),
        None => warnings.push(format!(
            "the sector table entries in segment {number} have no checksum"
        )),
    }
    for entry in entries.chunks_exact(16) {
        let offset = u64::from_le_bytes(entry[0..8].try_into().expect("8 bytes"));
        let size = u32::from_le_bytes(entry[8..12].try_into().expect("4 bytes"));
        let flags = u32::from_le_bytes(entry[12..16].try_into().expect("4 bytes"));
        if flags & !(V2_CHUNK_COMPRESSED | V2_CHUNK_CHECKSUMED | V2_CHUNK_PATTERN_FILL) != 0 {
            warnings.push(format!(
                "chunk {} has unsupported data flags {flags:#010x}",
                chunks.len()
            ));
        }
        let pattern = if flags & V2_CHUNK_PATTERN_FILL != 0 && flags & V2_CHUNK_COMPRESSED != 0 {
            Some(offset)
        } else {
            None
        };
        chunks.push(Chunk {
            segment: segment_index,
            offset,
            size: u64::from(size),
            compressed: flags & V2_CHUNK_COMPRESSED != 0,
            pattern,
        });
    }
}

/// Parse an EWF2 MD5 hash section.
fn parse_v2_md5(data: &[u8]) -> Result<Option<[u8; 16]>, EwfError> {
    if data.len() < 16 {
        return Err(EwfError::Truncated(
            "the MD5 hash section is shorter than its hash".into(),
        ));
    }
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&data[..16]);
    if data.len() >= 20
        && let Some(stored) = le_u32(data, 16)
        && stored != 0
        && stored != adler32(&data[..16])
    {
        return Err(EwfError::Checksum(
            "the MD5 hash section checksum does not match".into(),
        ));
    }
    Ok((!md5.iter().all(|&byte| byte == 0)).then_some(md5))
}

/// Parse an EWF2 SHA1 hash section.
fn parse_v2_sha1(data: &[u8]) -> Result<Option<[u8; 20]>, EwfError> {
    if data.len() < 20 {
        return Err(EwfError::Truncated(
            "the SHA1 hash section is shorter than its hash".into(),
        ));
    }
    let mut sha1 = [0u8; 20];
    sha1.copy_from_slice(&data[..20]);
    if data.len() >= 24
        && let Some(stored) = le_u32(data, 20)
        && stored != 0
        && stored != adler32(&data[..20])
    {
        return Err(EwfError::Checksum(
            "the SHA1 hash section checksum does not match".into(),
        ));
    }
    Ok((!sha1.iter().all(|&byte| byte == 0)).then_some(sha1))
}

/// A compression method's label for the metadata report.
fn compression_label(method: u16) -> String {
    match method {
        V2_COMPRESSION_NONE => "none".to_string(),
        V2_COMPRESSION_DEFLATE => "zlib/deflate".to_string(),
        V2_COMPRESSION_BZIP2 => "bzip2".to_string(),
        other => format!("method {other}"),
    }
}

/// The drive type label of an EWF2 device information enumeration value.
fn drive_type_label(value: &str) -> String {
    match value {
        "a" => "RAM disk".to_string(),
        "c" => "optical disc".to_string(),
        "f" => "fixed media".to_string(),
        "l" => "logical evidence file".to_string(),
        "m" => "physical memory".to_string(),
        "p" => "PALM".to_string(),
        "r" => "removable media".to_string(),
        other => format!("drive type {other}"),
    }
}

/// Decompress a serialized object string and decode its UTF-16 text.
fn decompress_metadata_v2(data: &[u8], compression: u16) -> Result<String, EwfError> {
    let decompressed = decompress_v2_limited(data, compression, MAX_METADATA_SIZE)?;
    decode_utf16(&decompressed)
}

/// Decompress EWF2 section data with the segment file's compression method.
fn decompress_v2(data: &[u8], compression: u16) -> Result<Vec<u8>, EwfError> {
    decompress_v2_limited(data, compression, MAX_CHUNK_SIZE as usize)
}

fn decompress_v2_limited(data: &[u8], compression: u16, limit: usize) -> Result<Vec<u8>, EwfError> {
    let output = match compression {
        V2_COMPRESSION_NONE => data.to_vec(),
        V2_COMPRESSION_DEFLATE => inflate::zlib_decompress(data)?,
        V2_COMPRESSION_BZIP2 => bzip2_decompress(data, limit)?,
        other => {
            return Err(EwfError::Unsupported(format!(
                "compression method {other} is not supported"
            )));
        }
    };
    if output.len() > limit {
        return Err(EwfError::Invalid(format!(
            "section data expands to {} bytes, over the {limit}-byte limit",
            output.len()
        )));
    }
    Ok(output)
}

/// Decompress a bzip2 stream, refusing to expand past `limit` bytes.
fn bzip2_decompress(data: &[u8], limit: usize) -> Result<Vec<u8>, EwfError> {
    use std::io::Read;
    let decoder = bzip2::read::BzDecoder::new(data);
    let mut limited = decoder.take(limit as u64 + 1);
    let mut output = Vec::new();
    limited
        .read_to_end(&mut output)
        .map_err(|error| EwfError::Invalid(format!("bzip2 data: {error}")))?;
    if output.len() > limit {
        return Err(EwfError::Invalid(format!(
            "bzip2 data expands past the {limit}-byte limit"
        )));
    }
    Ok(output)
}

/// The fields of a serialized object string (tags and values lines).
fn serialized_object_fields(text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    if lines.len() < 4 {
        return Vec::new();
    }
    let identifiers: Vec<&str> = lines[2].split('\t').collect();
    let values: Vec<&str> = lines[3].split('\t').collect();
    identifiers
        .into_iter()
        .zip(values)
        .map(|(identifier, value)| (identifier.trim().to_string(), unescape_object_value(value)))
        .collect()
}

/// Resolve the serialized escape characters of an object value.
fn unescape_object_value(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\u{01}' => '\n',
            '\u{02}' => '\r',
            '\u{03}' => '\t',
            other => other,
        })
        .collect()
}

/// Apply the device information object to the metadata and geometry.
fn apply_device_information(
    text: &str,
    metadata: &mut EwfMetadata,
    bytes_per_sector: &mut Option<u64>,
    sector_count: &mut Option<u64>,
) {
    for (identifier, value) in serialized_object_fields(text) {
        if value.is_empty() {
            continue;
        }
        match identifier.as_str() {
            "sn" => metadata.serial = Some(value),
            "md" => metadata.model = Some(value),
            "ts" => *sector_count = value.parse().ok(),
            "bp" => *bytes_per_sector = value.parse().ok(),
            "dt" => metadata.media_type = Some(drive_type_label(&value)),
            _ => {}
        }
    }
}

/// Apply the case data object to the metadata and geometry.
fn apply_case_data(
    text: &str,
    metadata: &mut EwfMetadata,
    sectors_per_chunk: &mut Option<u64>,
    declared_chunks: &mut Option<u64>,
    target_seconds: &mut Option<u32>,
    actual_seconds: &mut Option<u32>,
) {
    for (identifier, value) in serialized_object_fields(text) {
        match identifier.as_str() {
            "nm" if !value.is_empty() => metadata.description = Some(value),
            "cn" if !value.is_empty() => metadata.case_number = Some(value),
            "en" if !value.is_empty() => metadata.evidence_number = Some(value),
            "ex" if !value.is_empty() => metadata.examiner = Some(value),
            "nt" if !value.is_empty() => metadata.notes = Some(value),
            "sb" => *sectors_per_chunk = value.parse().ok(),
            "tb" => *declared_chunks = value.parse().ok(),
            "tt" => *target_seconds = value.parse().ok(),
            "at" => *actual_seconds = value.parse().ok(),
            _ => {}
        }
    }
}

/// Read and validate the 13-byte version 1 segment file header
/// (`signature` selects the physical E01 or the logical L01 form).
fn parse_v1_file_header(segment: &[u8], index: usize, signature: &[u8; 8]) -> Result<(), EwfError> {
    let number = index + 1;
    if segment.len() < V1_HEADER_LEN {
        return Err(EwfError::Truncated(format!(
            "segment {number} is shorter than the 13-byte EWF header"
        )));
    }
    if !segment.starts_with(signature) {
        return Err(EwfError::Invalid(format!(
            "segment {number} does not start with the EWF signature"
        )));
    }
    if segment[8] != 0x01 {
        return Err(EwfError::Invalid(format!(
            "segment {number} has an unexpected field marker {:#04x}",
            segment[8]
        )));
    }
    let stored_number = u16::from_le_bytes([segment[9], segment[10]]);
    let end_marker = u16::from_le_bytes([segment[11], segment[12]]);
    if end_marker != 0 {
        return Err(EwfError::Invalid(format!(
            "segment {number} has an unexpected header end marker {end_marker:#06x}"
        )));
    }
    if stored_number == 0 || stored_number as usize != number {
        return Err(EwfError::Invalid(format!(
            "segment {number} is numbered {stored_number}; segments must be passed in order"
        )));
    }
    Ok(())
}

/// Walk the section chain of one segment.
fn parse_sections(segment: &[u8], index: usize) -> Result<Vec<Section>, EwfError> {
    let segment_len = segment.len() as u64;
    let mut sections = Vec::new();
    let mut offset = V1_HEADER_LEN as u64;
    loop {
        if offset == segment_len {
            break;
        }
        let descriptor_end = offset
            .checked_add(SECTION_DESCRIPTOR_LEN as u64)
            .filter(|&end| end <= segment_len)
            .ok_or_else(|| {
                EwfError::Truncated(format!(
                    "segment {} ends inside a section descriptor at offset {offset}",
                    index + 1
                ))
            })?;
        let descriptor = &segment[offset as usize..descriptor_end as usize];
        let kind = parse_section_type(&descriptor[..16])?;
        let next = le_u64(descriptor, 16).ok_or_else(|| {
            EwfError::Truncated(format!("section descriptor at offset {offset} is short"))
        })?;
        let size = le_u64(descriptor, 24).ok_or_else(|| {
            EwfError::Truncated(format!("section descriptor at offset {offset} is short"))
        })?;
        let stored_checksum = le_u32(descriptor, 72).ok_or_else(|| {
            EwfError::Truncated(format!("section descriptor at offset {offset} is short"))
        })?;
        let computed_checksum = adler32(&descriptor[..72]);
        if stored_checksum != computed_checksum {
            return Err(EwfError::Checksum(format!(
                "section descriptor at offset {offset} in segment {}: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}",
                index + 1
            )));
        }
        let is_final = matches!(kind.as_str(), "next" | "done" | "incomplete");
        if next != 0 {
            if next < offset {
                return Err(EwfError::Invalid(format!(
                    "the section chain in segment {} runs backwards from {offset} to {next}",
                    index + 1
                )));
            }
            if next > offset && next < offset.saturating_add(SECTION_DESCRIPTOR_LEN as u64) {
                return Err(EwfError::Invalid(format!(
                    "the section chain in segment {} overlaps at offset {next}",
                    index + 1
                )));
            }
            if next > segment_len {
                return Err(EwfError::Truncated(format!(
                    "segment {} has {segment_len} bytes but a section points to {next}",
                    index + 1
                )));
            }
        }
        if next == offset && !is_final {
            return Err(EwfError::Invalid(format!(
                "the section chain in segment {} points at itself at offset {offset} before the final section",
                index + 1
            )));
        }
        sections.push(Section {
            kind,
            start: offset,
            size,
        });
        if next == 0 || next == offset {
            break;
        }
        offset = next;
    }
    Ok(sections)
}

/// Walk the section chain of one segment, keeping every descriptor that is
/// readable and recording the problems instead of failing.
fn parse_sections_lenient(
    segment: &[u8],
    index: usize,
    warnings: &mut Vec<String>,
) -> Vec<Section> {
    let number = index + 1;
    let segment_len = segment.len() as u64;
    let mut sections = Vec::new();
    let mut offset = V1_HEADER_LEN as u64;
    let max_steps = segment_len / SECTION_DESCRIPTOR_LEN as u64 + 1;
    let mut steps = 0u64;
    while offset < segment_len {
        if segment_len - offset < SECTION_DESCRIPTOR_LEN as u64 {
            warnings.push(format!(
                "segment {number} is truncated inside a section descriptor at offset {offset}"
            ));
            break;
        }
        let start = offset as usize;
        let descriptor = &segment[start..start + SECTION_DESCRIPTOR_LEN];
        let kind = match parse_section_type(&descriptor[..16]) {
            Ok(kind) => kind,
            Err(error) => {
                warnings.push(format!("segment {number}: {error}"));
                break;
            }
        };
        let stored_checksum = le_u32(descriptor, 72).unwrap_or(0);
        let computed_checksum = adler32(&descriptor[..72]);
        if stored_checksum != computed_checksum {
            warnings.push(format!(
                "section descriptor {kind:?} at offset {offset} in segment {number}: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}"
            ));
        }
        let next = le_u64(descriptor, 16).unwrap_or(0);
        let size = le_u64(descriptor, 24).unwrap_or(0);
        sections.push(Section {
            kind,
            start: offset,
            size,
        });
        if next <= offset {
            break;
        }
        if next > segment_len {
            warnings.push(format!(
                "segment {number} has {segment_len} bytes but a section points to {next}"
            ));
            break;
        }
        offset = next;
        steps += 1;
        if steps > max_steps {
            warnings.push(format!(
                "the section chain in segment {number} does not terminate"
            ));
            break;
        }
    }
    sections
}

/// The section type string, without its NUL padding.
fn parse_section_type(raw: &[u8]) -> Result<String, EwfError> {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let name = &raw[..end];
    if name.is_empty() {
        return Err(EwfError::Invalid("a section type is empty".into()));
    }
    if !name
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return Err(EwfError::Invalid(
            "a section type is not printable ASCII".into(),
        ));
    }
    Ok(String::from_utf8_lossy(name).trim_end().to_string())
}

/// The data of a section, after its 76-byte descriptor, bounded by the
/// segment.
fn section_data<'a>(
    segment: &'a [u8],
    section: &Section,
    index: usize,
) -> Result<&'a [u8], EwfError> {
    let start = usize::try_from(section.start)
        .ok()
        .and_then(|value| value.checked_add(SECTION_DESCRIPTOR_LEN))
        .filter(|&start| start <= segment.len())
        .ok_or_else(|| {
            EwfError::Truncated(format!(
                "section at offset {} in segment {} is past the segment end",
                section.start,
                index + 1
            ))
        })?;
    if section.size <= SECTION_DESCRIPTOR_LEN as u64 {
        return Ok(&segment[start..start]);
    }
    let end = section
        .start
        .checked_add(section.size)
        .and_then(|end| usize::try_from(end).ok())
        .filter(|&end| end <= segment.len() && end >= start)
        .ok_or_else(|| {
            EwfError::Truncated(format!(
                "section at offset {} in segment {} extends past the segment end",
                section.start,
                index + 1
            ))
        })?;
    Ok(&segment[start..end])
}

/// The data of a section, clamped to the segment so a truncated section still
/// yields its surviving prefix.
fn section_data_lenient<'a>(
    segment: &'a [u8],
    section: &Section,
    index: usize,
    warnings: &mut Vec<String>,
) -> Option<&'a [u8]> {
    let start = usize::try_from(section.start)
        .ok()
        .and_then(|value| value.checked_add(SECTION_DESCRIPTOR_LEN))
        .filter(|&start| start <= segment.len());
    let Some(start) = start else {
        warnings.push(format!(
            "section at offset {} in segment {} is past the segment end",
            section.start,
            index + 1
        ));
        return None;
    };
    let end = match section.start.checked_add(section.size) {
        Some(end) if end <= segment.len() as u64 => end as usize,
        Some(_) => {
            warnings.push(format!(
                "section at offset {} in segment {} is truncated",
                section.start,
                index + 1
            ));
            segment.len()
        }
        None => {
            warnings.push(format!(
                "section at offset {} in segment {} has an overflowing size",
                section.start,
                index + 1
            ));
            segment.len()
        }
    };
    Some(&segment[start..end.max(start)])
}

/// Decompress header/header2 text, with an output cap.
fn decompress_metadata(data: &[u8]) -> Result<Vec<u8>, EwfError> {
    if data.is_empty() {
        return Err(EwfError::Invalid("a header section is empty".into()));
    }
    let output = inflate::zlib_decompress(data)?;
    if output.len() > MAX_METADATA_SIZE {
        return Err(EwfError::Invalid(format!(
            "header text is {} bytes, over the {MAX_METADATA_SIZE}-byte limit",
            output.len()
        )));
    }
    Ok(output)
}

/// Parse the tab-separated header text:
/// category count, `main`, identifiers, values.
fn parse_header_text(text: &str, fields: &mut HeaderFields) -> Result<(), EwfError> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    if lines.len() < 4 {
        return Err(EwfError::Invalid(format!(
            "header text has {} lines; at least 4 are required",
            lines.len()
        )));
    }
    let identifiers: Vec<&str> = lines[2].split('\t').collect();
    let values: Vec<&str> = lines[3].split('\t').collect();
    for (identifier, value) in identifiers.iter().zip(values.iter()) {
        fields.set(identifier.trim(), value);
    }
    Ok(())
}

/// Decode UTF-16 text with a byte order mark.
fn decode_utf16(data: &[u8]) -> Result<String, EwfError> {
    if data.len() < 2 {
        return Err(EwfError::Invalid("header2 text is too short".into()));
    }
    let (little_endian, rest) = match (data[0], data[1]) {
        (0xff, 0xfe) => (true, &data[2..]),
        (0xfe, 0xff) => (false, &data[2..]),
        _ => {
            return Err(EwfError::Invalid(
                "header2 text has no UTF-16 byte order mark".into(),
            ));
        }
    };
    if rest.len() % 2 != 0 {
        return Err(EwfError::Invalid(
            "header2 text has an odd UTF-16 length".into(),
        ));
    }
    let units: Vec<u16> = rest
        .chunks_exact(2)
        .map(|pair| {
            if little_endian {
                u16::from_le_bytes([pair[0], pair[1]])
            } else {
                u16::from_be_bytes([pair[0], pair[1]])
            }
        })
        .collect();
    String::from_utf16(&units)
        .map_err(|_| EwfError::Invalid("header2 text is not valid UTF-16".into()))
}

/// Parse a volume or disk section.
fn parse_volume(data: &[u8]) -> Result<Geometry, EwfError> {
    if data.len() >= VOLUME_E01_LEN {
        let stored = le_u32(data, 1048)
            .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?;
        if stored != 0 {
            let computed = adler32(&data[..1048]);
            if stored != computed {
                return Err(EwfError::Checksum(format!(
                    "volume section: stored {stored:#010x}, computed {computed:#010x}"
                )));
            }
        }
        let media_type = data[0];
        let chunk_count = u64::from(
            le_u32(data, 4).ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let sectors_per_chunk = u64::from(
            le_u32(data, 8).ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let bytes_per_sector = u64::from(
            le_u32(data, 12)
                .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let sector_count = le_u64(data, 16)
            .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?;
        let compression_level = data[52];
        let set_identifier = format_guid(&data[64..80]);
        Geometry::new(
            chunk_count,
            sectors_per_chunk,
            bytes_per_sector,
            sector_count,
            media_type,
            compression_level,
            set_identifier,
        )
    } else if data.len() >= VOLUME_V1_LEN {
        let stored = le_u32(data, 90)
            .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?;
        if stored != 0 {
            let computed = adler32(&data[..90]);
            if stored != computed {
                return Err(EwfError::Checksum(format!(
                    "volume section: stored {stored:#010x}, computed {computed:#010x}"
                )));
            }
        }
        let chunk_count = u64::from(
            le_u32(data, 4).ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let sectors_per_chunk = u64::from(
            le_u32(data, 8).ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let bytes_per_sector = u64::from(
            le_u32(data, 12)
                .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        let sector_count = u64::from(
            le_u32(data, 16)
                .ok_or_else(|| EwfError::Truncated("volume section is short".into()))?,
        );
        Geometry::new(
            chunk_count,
            sectors_per_chunk,
            bytes_per_sector,
            sector_count,
            1,
            0,
            None,
        )
    } else {
        Err(EwfError::Truncated(format!(
            "volume section data is {} bytes; at least {VOLUME_V1_LEN} are required",
            data.len()
        )))
    }
}

/// Parse a volume or disk section without failing: a bad checksum is a
/// warning and a short section is salvaged field by field.
fn parse_volume_lenient(data: &[u8], warnings: &mut Vec<String>) -> Option<Geometry> {
    let (
        media_type,
        chunk_count,
        sectors_per_chunk,
        bytes_per_sector,
        sector_count,
        compression_level,
        set_identifier,
    ) = if data.len() >= VOLUME_E01_LEN {
        let stored = le_u32(data, 1048)?;
        if stored != 0 && stored != adler32(&data[..1048]) {
            warnings.push(format!(
                "volume section: stored {stored:#010x}, computed {:#010x}",
                adler32(&data[..1048])
            ));
        }
        (
            data[0],
            u64::from(le_u32(data, 4)?),
            u64::from(le_u32(data, 8)?),
            u64::from(le_u32(data, 12)?),
            le_u64(data, 16)?,
            data[52],
            format_guid(&data[64..80]),
        )
    } else if data.len() >= VOLUME_V1_LEN {
        let stored = le_u32(data, 90)?;
        if stored != 0 && stored != adler32(&data[..90]) {
            warnings.push(format!(
                "volume section: stored {stored:#010x}, computed {:#010x}",
                adler32(&data[..90])
            ));
        }
        (
            1,
            u64::from(le_u32(data, 4)?),
            u64::from(le_u32(data, 8)?),
            u64::from(le_u32(data, 12)?),
            u64::from(le_u32(data, 16)?),
            0,
            None,
        )
    } else if data.len() >= 20 {
        warnings.push(format!(
            "volume section data is {} bytes; salvaging its geometry fields",
            data.len()
        ));
        (
            data[0],
            u64::from(le_u32(data, 4)?),
            u64::from(le_u32(data, 8)?),
            u64::from(le_u32(data, 12)?),
            u64::from(le_u32(data, 16)?),
            0,
            None,
        )
    } else {
        warnings.push("volume section is too short to describe the media".into());
        return None;
    };
    match Geometry::new(
        chunk_count,
        sectors_per_chunk,
        bytes_per_sector,
        sector_count,
        media_type,
        compression_level,
        set_identifier.clone(),
    ) {
        Ok(geometry) => Some(geometry),
        Err(error) => {
            warnings.push(format!("volume section: {error}"));
            Some(Geometry {
                chunk_count,
                bytes_per_sector: bytes_per_sector.max(1),
                chunk_size: CHUNK_SIZE as u64,
                sector_count,
                media_type,
                compression_level,
                set_identifier,
            })
        }
    }
}

/// Best-effort chunk size when no volume section survived: the first chunk's
/// decoded size, or the 32 KiB default.
fn infer_chunk_size(segments: &[Vec<u8>], chunks: &[Chunk], encrypted: bool) -> u64 {
    let default = CHUNK_SIZE as u64;
    let Some(chunk) = chunks.first() else {
        return default;
    };
    if encrypted || chunk.pattern.is_some() {
        return default;
    }
    let Some(segment) = segments.get(chunk.segment) else {
        return default;
    };
    let (Ok(start), Ok(size)) = (usize::try_from(chunk.offset), usize::try_from(chunk.size)) else {
        return default;
    };
    let Some(raw) = start
        .checked_add(size)
        .and_then(|end| segment.get(start..end))
    else {
        return default;
    };
    let inferred = if chunk.compressed {
        match inflate::zlib_decompress(raw) {
            Ok(data) if !data.is_empty() => data.len() as u64,
            _ => default,
        }
    } else if raw.len() > CHUNK_CHECKSUM_LEN {
        (raw.len() - CHUNK_CHECKSUM_LEN) as u64
    } else {
        default
    };
    inferred.clamp(1, MAX_CHUNK_SIZE)
}

/// Parse a version 1 `encryption` section's serialized field set.
fn parse_encryption_section(data: &[u8]) -> Result<EwfEncryption, EwfError> {
    if data.len() > MAX_ENCRYPTION_SECTION_SIZE {
        return Err(EwfError::Invalid(format!(
            "the encryption section is {} bytes, over the {MAX_ENCRYPTION_SECTION_SIZE}-byte limit",
            data.len()
        )));
    }
    let text = std::str::from_utf8(data)
        .map_err(|_| EwfError::Invalid("the encryption section text is not valid UTF-8".into()))?;
    parse_encryption_text(text)
}

/// Parse an encryption section's serialized field set into its settings; the
/// version 2 form reaches this as decoded UTF-16 text.
fn parse_encryption_text(text: &str) -> Result<EwfEncryption, EwfError> {
    if text.len() > MAX_ENCRYPTION_SECTION_SIZE {
        return Err(EwfError::Invalid(format!(
            "the encryption section is {} bytes, over the {MAX_ENCRYPTION_SECTION_SIZE}-byte limit",
            text.len()
        )));
    }
    let mut mode: Option<String> = None;
    let mut hash: Option<String> = None;
    let mut iterations: Option<u32> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut iv: Option<Vec<u8>> = None;
    let mut verifier: Option<Vec<u8>> = None;
    for (identifier, value) in serialized_object_fields(text) {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match identifier.as_str() {
            "mode" => mode = Some(value.to_ascii_lowercase()),
            "hash" => hash = Some(value.to_ascii_lowercase()),
            "iterations" => {
                iterations = Some(value.parse().map_err(|_| {
                    EwfError::Invalid(format!("invalid PBKDF2 iteration count {value:?}"))
                })?)
            }
            "salt" => salt = Some(decode_hex(value, MAX_ENCRYPTION_SALT, "salt")?),
            "iv" => iv = Some(decode_hex(value, ENCRYPTION_IV_SIZE, "IV")?),
            "verify" => verifier = Some(decode_hex(value, 32, "verifier")?),
            _ => {}
        }
    }
    if let Some(mode) = &mode
        && mode.as_str() != ENCRYPTION_MODE
    {
        return Err(EwfError::Unsupported(format!(
            "encryption mode {mode:?} is not supported"
        )));
    }
    let hash = hash.unwrap_or_else(|| HashAlgorithm::Sha1.name().to_string());
    let hash = canonical_encryption_hash(&hash)
        .ok_or_else(|| EwfError::Unsupported(format!("encryption hash {hash:?}")))?;
    let iterations = iterations.unwrap_or(DEFAULT_ENCRYPTION_ITERATIONS);
    if iterations == 0 || iterations > MAX_ENCRYPTION_ITERATIONS {
        return Err(EwfError::Invalid(format!(
            "PBKDF2 iteration count {iterations} is outside 1..={MAX_ENCRYPTION_ITERATIONS}"
        )));
    }
    let salt =
        salt.ok_or_else(|| EwfError::Invalid("the encryption section has no salt".into()))?;
    if !(MIN_ENCRYPTION_SALT..=MAX_ENCRYPTION_SALT).contains(&salt.len()) {
        return Err(EwfError::Invalid(format!(
            "the encryption salt is {} bytes, outside {MIN_ENCRYPTION_SALT}..={MAX_ENCRYPTION_SALT}",
            salt.len()
        )));
    }
    let iv: [u8; ENCRYPTION_IV_SIZE] = iv
        .ok_or_else(|| EwfError::Invalid("the encryption section has no IV".into()))?
        .try_into()
        .map_err(|_| EwfError::Invalid("the encryption IV is not 16 bytes".into()))?;
    let verifier: [u8; 32] = verifier
        .ok_or_else(|| EwfError::Invalid("the encryption section has no verifier".into()))?
        .try_into()
        .map_err(|_| EwfError::Invalid("the encryption verifier is not 32 bytes".into()))?;
    Ok(EwfEncryption {
        hash,
        iterations,
        salt,
        iv,
        verifier,
    })
}

/// Decode a hex string, refusing anything longer than `max_len` bytes before
/// allocating for it.
fn decode_hex(text: &str, max_len: usize, what: &str) -> Result<Vec<u8>, EwfError> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(EwfError::Invalid(format!(
            "the encryption {what} has an odd hex length"
        )));
    }
    if digits.len() / 2 > max_len {
        return Err(EwfError::Invalid(format!(
            "the encryption {what} is longer than {max_len} bytes"
        )));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks_exact(2) {
        let high = hex_value(pair[0])
            .ok_or_else(|| EwfError::Invalid(format!("the encryption {what} is not hex")))?;
        let low = hex_value(pair[1])
            .ok_or_else(|| EwfError::Invalid(format!("the encryption {what} is not hex")))?;
        out.push(high << 4 | low);
    }
    Ok(out)
}

fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// Parse one table section into chunk locations.
///
/// `mirror` marks a table2, whose chunk data lies one table size before it.
fn parse_table(
    segment: &[u8],
    segment_index: usize,
    section: &Section,
    mirror: bool,
) -> Result<Vec<Chunk>, EwfError> {
    if section.size < SECTION_DESCRIPTOR_LEN as u64 {
        return Err(EwfError::Invalid(format!(
            "table section at offset {} has no data",
            section.start
        )));
    }
    let data_start = usize::try_from(section.start)
        .ok()
        .and_then(|value| value.checked_add(SECTION_DESCRIPTOR_LEN))
        .ok_or_else(|| EwfError::Truncated("table section offset is too large".into()))?;
    let data_end = section
        .start
        .checked_add(section.size)
        .and_then(|end| usize::try_from(end).ok())
        .filter(|&end| end <= segment.len() && end >= data_start)
        .ok_or_else(|| {
            EwfError::Truncated(format!(
                "table section at offset {} in segment {} extends past the segment end",
                section.start,
                segment_index + 1
            ))
        })?;
    let data = &segment[data_start..data_end];
    if data.len() < 24 {
        return Err(EwfError::Truncated(format!(
            "table section at offset {} is shorter than its 24-byte header",
            section.start
        )));
    }

    let number_of_entries = le_u32(data, 0)
        .ok_or_else(|| EwfError::Truncated("table header is short".into()))?
        as usize;
    if number_of_entries == 0 {
        return Err(EwfError::Invalid(format!(
            "table section at offset {} has no entries",
            section.start
        )));
    }
    let stored_header_checksum =
        le_u32(data, 20).ok_or_else(|| EwfError::Truncated("table header is short".into()))?;
    let computed_header_checksum = adler32(&data[..20]);
    if stored_header_checksum != computed_header_checksum {
        return Err(EwfError::Checksum(format!(
            "table header at offset {}: stored {stored_header_checksum:#010x}, computed {computed_header_checksum:#010x}",
            section.start
        )));
    }
    let base_offset =
        le_u64(data, 8).ok_or_else(|| EwfError::Truncated("table header is short".into()))?;
    let entries_len = number_of_entries
        .checked_mul(4)
        .ok_or_else(|| EwfError::Invalid("table entry count overflows".into()))?;
    let footer_offset = 24usize
        .checked_add(entries_len)
        .ok_or_else(|| EwfError::Invalid("table entry count overflows".into()))?;
    let table_end = footer_offset
        .checked_add(4)
        .ok_or_else(|| EwfError::Invalid("table entry count overflows".into()))?;
    if table_end > data.len() {
        return Err(EwfError::Truncated(format!(
            "table section at offset {} claims {number_of_entries} entries but holds only {} bytes",
            section.start,
            data.len()
        )));
    }
    let entries = &data[24..footer_offset];
    let stored_entries_checksum = le_u32(data, footer_offset)
        .ok_or_else(|| EwfError::Truncated("table footer is short".into()))?;
    let computed_entries_checksum = adler32(entries);
    if stored_entries_checksum != computed_entries_checksum {
        return Err(EwfError::Checksum(format!(
            "table entries at offset {}: stored {stored_entries_checksum:#010x}, computed {computed_entries_checksum:#010x}",
            section.start
        )));
    }

    let entry_values: Vec<u32> = entries
        .chunks_exact(4)
        .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .collect();
    let mut chunks = Vec::with_capacity(entry_values.len());
    let mut previous_start: Option<u64> = None;
    for (index, &stored) in entry_values.iter().enumerate() {
        let compressed = stored & 0x8000_0000 != 0;
        let current = u64::from(stored & 0x7fff_ffff);
        let start = base_offset
            .checked_add(current)
            .ok_or_else(|| EwfError::Invalid(format!("table entry {index} offset overflows")))?;
        if let Some(previous) = previous_start
            && start < previous
        {
            return Err(EwfError::Invalid(format!(
                "table entry {index} points before the previous chunk"
            )));
        }
        let end = match entry_values.get(index + 1) {
            Some(&next_stored) => {
                let next_masked = u64::from(next_stored & 0x7fff_ffff);
                // EnCase 6.7 stored offsets past 2 GiB without masking.
                let next = if next_masked < current && u64::from(next_stored) > current {
                    u64::from(next_stored)
                } else {
                    next_masked
                };
                base_offset.checked_add(next).ok_or_else(|| {
                    EwfError::Invalid(format!("table entry {} offset overflows", index + 1))
                })?
            }
            None if mirror => section.start.saturating_sub(section.size),
            None if start < section.start => section.start,
            None => section
                .start
                .checked_add(section.size)
                .ok_or_else(|| EwfError::Invalid("table section end overflows".into()))?,
        };
        if end <= start {
            return Err(EwfError::Invalid(format!(
                "table entry {index} has an empty or backwards chunk range"
            )));
        }
        let size = end - start;
        if size > MAX_CHUNK_DATA_SIZE {
            return Err(EwfError::Invalid(format!(
                "chunk {index} is {size} bytes, over the {MAX_CHUNK_DATA_SIZE}-byte cap"
            )));
        }
        if start < V1_HEADER_LEN as u64 || end > segment.len() as u64 {
            return Err(EwfError::Invalid(format!(
                "table entry {index} points outside segment {} (offset {start}..{end})",
                segment_index + 1
            )));
        }
        chunks.push(Chunk {
            segment: segment_index,
            offset: start,
            size,
            compressed,
            pattern: None,
        });
        previous_start = Some(start);
    }
    Ok(chunks)
}

/// Parse one table section, keeping every readable entry and recording the
/// problems instead of failing. Entries are not bounds-checked here: a range
/// outside the segment stays in the table for [`Ewf::verify`] to report.
fn parse_table_lenient(
    segment: &[u8],
    segment_index: usize,
    section: &Section,
    mirror: bool,
    warnings: &mut Vec<String>,
) -> Vec<Chunk> {
    let number = segment_index + 1;
    let Some(data) = section_data_lenient(segment, section, segment_index, warnings) else {
        return Vec::new();
    };
    if data.len() < 24 {
        warnings.push(format!(
            "table section at offset {} in segment {number} is shorter than its header",
            section.start
        ));
        return Vec::new();
    }
    let number_of_entries = le_u32(data, 0).unwrap_or(0) as usize;
    if number_of_entries == 0 {
        warnings.push(format!(
            "table section at offset {} in segment {number} has no entries",
            section.start
        ));
        return Vec::new();
    }
    let stored_header_checksum = le_u32(data, 20).unwrap_or(0);
    let computed_header_checksum = adler32(&data[..20]);
    if stored_header_checksum != computed_header_checksum {
        warnings.push(format!(
            "table header at offset {} in segment {number}: stored {stored_header_checksum:#010x}, computed {computed_header_checksum:#010x}",
            section.start
        ));
    }
    let base_offset = le_u64(data, 8).unwrap_or(0);
    let max_entries = (data.len() - 24) / 4;
    let mut entries_count = number_of_entries.min(max_entries);
    if number_of_entries > max_entries {
        warnings.push(format!(
            "table section at offset {} in segment {number} claims {number_of_entries} entries but holds at most {max_entries}",
            section.start
        ));
    }
    // A hostile count may swallow the footer; a trailing word that is the
    // checksum of the words before it is the footer, not an entry.
    if entries_count == max_entries && entries_count > 0 {
        let entries = &data[24..24 + entries_count * 4];
        let (body, last) = entries.split_at(entries.len() - 4);
        if u32::from_le_bytes(last.try_into().expect("4 bytes")) == adler32(body) {
            entries_count -= 1;
        }
    }
    let entries = &data[24..24 + entries_count * 4];
    match le_u32(data, 24 + entries_count * 4) {
        Some(stored) if stored == adler32(entries) => {}
        Some(stored) => warnings.push(format!(
            "table entries at offset {} in segment {number}: stored {stored:#010x}, computed {:#010x}",
            section.start,
            adler32(entries)
        )),
        None => warnings.push(format!(
            "table entries at offset {} in segment {number} have no checksum",
            section.start
        )),
    }

    let entry_values: Vec<u32> = entries
        .chunks_exact(4)
        .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .collect();
    let mut chunks = Vec::with_capacity(entry_values.len());
    for (index, &stored) in entry_values.iter().enumerate() {
        let compressed = stored & 0x8000_0000 != 0;
        let current = u64::from(stored & 0x7fff_ffff);
        let start = match base_offset.checked_add(current) {
            Some(start) => start,
            None => {
                warnings.push(format!(
                    "table entry {index} at offset {} overflows",
                    section.start
                ));
                chunks.push(Chunk {
                    segment: segment_index,
                    offset: 0,
                    size: 0,
                    compressed,
                    pattern: None,
                });
                continue;
            }
        };
        let end = match entry_values.get(index + 1) {
            Some(&next_stored) => {
                let next_masked = u64::from(next_stored & 0x7fff_ffff);
                // EnCase 6.7 stored offsets past 2 GiB without masking.
                let next = if next_masked < current && u64::from(next_stored) > current {
                    u64::from(next_stored)
                } else {
                    next_masked
                };
                base_offset.saturating_add(next)
            }
            None if mirror => section.start.saturating_sub(section.size),
            None if start < section.start => section.start,
            None => section.start.saturating_add(section.size),
        };
        let size = end.saturating_sub(start);
        if size == 0 {
            warnings.push(format!(
                "table entry {index} at offset {} has an empty or backwards chunk range",
                section.start
            ));
        }
        chunks.push(Chunk {
            segment: segment_index,
            offset: start,
            size,
            compressed,
            pattern: None,
        });
    }
    chunks
}

/// Parse a hash section: MD5, 16 unknown bytes, checksum.
fn parse_hash_section(data: &[u8]) -> Result<Option<[u8; 16]>, EwfError> {
    if data.len() < 16 {
        return Err(EwfError::Truncated(
            "hash section is shorter than its MD5 value".into(),
        ));
    }
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&data[..16]);
    if data.len() >= 36 {
        let stored =
            le_u32(data, 32).ok_or_else(|| EwfError::Truncated("hash section is short".into()))?;
        if stored != 0 {
            let computed = adler32(&data[..32]);
            if stored != computed {
                return Err(EwfError::Checksum(format!(
                    "hash section: stored {stored:#010x}, computed {computed:#010x}"
                )));
            }
        }
    }
    Ok((!md5.iter().all(|&byte| byte == 0)).then_some(md5))
}

/// Parse a digest section: MD5, SHA1, padding, checksum.
fn parse_digest_section(data: &[u8]) -> Result<(Option<[u8; 16]>, Option<[u8; 20]>), EwfError> {
    if data.len() < 36 {
        return Err(EwfError::Truncated(
            "digest section is shorter than its MD5 and SHA1 values".into(),
        ));
    }
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&data[..16]);
    let mut sha1 = [0u8; 20];
    sha1.copy_from_slice(&data[16..36]);
    if data.len() >= 80 {
        let stored = le_u32(data, 76)
            .ok_or_else(|| EwfError::Truncated("digest section is short".into()))?;
        if stored != 0 {
            let computed = adler32(&data[..76]);
            if stored != computed {
                return Err(EwfError::Checksum(format!(
                    "digest section: stored {stored:#010x}, computed {computed:#010x}"
                )));
            }
        }
    }
    let md5 = (!md5.iter().all(|&byte| byte == 0)).then_some(md5);
    let sha1 = (!sha1.iter().all(|&byte| byte == 0)).then_some(sha1);
    Ok((md5, sha1))
}

/// Parse a hash section without failing on a bad checksum.
fn parse_hash_lenient(data: &[u8], warnings: &mut Vec<String>) -> Option<[u8; 16]> {
    if data.len() < 16 {
        warnings.push("hash section is shorter than its MD5 value".into());
        return None;
    }
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&data[..16]);
    if data.len() >= 36 {
        let stored = le_u32(data, 32).unwrap_or(0);
        if stored != 0 && stored != adler32(&data[..32]) {
            warnings.push(format!(
                "hash section: stored {stored:#010x}, computed {:#010x}",
                adler32(&data[..32])
            ));
        }
    }
    (!md5.iter().all(|&byte| byte == 0)).then_some(md5)
}

/// Parse a digest section without failing on a bad checksum.
fn parse_digest_lenient(
    data: &[u8],
    warnings: &mut Vec<String>,
) -> (Option<[u8; 16]>, Option<[u8; 20]>) {
    if data.len() < 36 {
        warnings.push("digest section is shorter than its MD5 and SHA1 values".into());
        return (None, None);
    }
    let mut md5 = [0u8; 16];
    md5.copy_from_slice(&data[..16]);
    let mut sha1 = [0u8; 20];
    sha1.copy_from_slice(&data[16..36]);
    if data.len() >= 80 {
        let stored = le_u32(data, 76).unwrap_or(0);
        if stored != 0 && stored != adler32(&data[..76]) {
            warnings.push(format!(
                "digest section: stored {stored:#010x}, computed {:#010x}",
                adler32(&data[..76])
            ));
        }
    }
    let md5 = (!md5.iter().all(|&byte| byte == 0)).then_some(md5);
    let sha1 = (!sha1.iter().all(|&byte| byte == 0)).then_some(sha1);
    (md5, sha1)
}

/// The file table and stream size parsed from a single-files text.
struct SingleFilesParse {
    files: Vec<EwfLogicalFile>,
    /// The `rec` total bytes (`tb`), when the category carries one.
    media_size: Option<u64>,
}

/// Parse a version 1 `ltree` section: its 48-byte header (MD5 of the data,
/// data size, and the Adler-32 of the header with the checksum field
/// zeroed), followed by the UTF-16LE single-files text.
fn parse_ltree_section(data: &[u8]) -> Result<SingleFilesParse, EwfError> {
    if data.len() < LTREE_HEADER_LEN {
        return Err(EwfError::Truncated(format!(
            "ltree section data is {} bytes; at least {LTREE_HEADER_LEN} are required",
            data.len()
        )));
    }
    let stored_checksum =
        le_u32(data, 24).ok_or_else(|| EwfError::Truncated("ltree header is short".into()))?;
    let mut header = [0u8; LTREE_HEADER_LEN];
    header.copy_from_slice(&data[..LTREE_HEADER_LEN]);
    header[24..28].fill(0);
    let computed_checksum = adler32(&header);
    if stored_checksum != computed_checksum {
        return Err(EwfError::Checksum(format!(
            "ltree header: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}"
        )));
    }
    let data_size =
        le_u64(data, 16).ok_or_else(|| EwfError::Truncated("ltree header is short".into()))?;
    if data_size > (data.len() - LTREE_HEADER_LEN) as u64 {
        return Err(EwfError::Truncated(format!(
            "ltree section claims {data_size} bytes of data but holds {}",
            data.len() - LTREE_HEADER_LEN
        )));
    }
    let body = &data[LTREE_HEADER_LEN..LTREE_HEADER_LEN + data_size as usize];
    let expected_md5 = &data[..16];
    if !expected_md5.iter().all(|&byte| byte == 0) && Md5::digest(body).as_slice() != expected_md5 {
        return Err(EwfError::Checksum(
            "ltree data does not match the MD5 in its header".into(),
        ));
    }
    let text = decode_utf16le_lossy(body)?;
    parse_single_files_text(&text)
}

/// Decode UTF-16LE text without a byte order mark.
///
/// Unpaired surrogates, which the single-files text allows, become U+FFFD
/// rather than failing the whole table.
fn decode_utf16le_lossy(data: &[u8]) -> Result<String, EwfError> {
    if !data.len().is_multiple_of(2) {
        return Err(EwfError::Invalid(format!(
            "UTF-16LE text has an odd length of {} bytes",
            data.len()
        )));
    }
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units).to_owned();
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

/// Parse the serialized single-files text shared by L01 `ltree` data and
/// Lx01 single-files data: a category count line, then the `rec`, `perm`,
/// `srce`, `sub` and `entry` categories separated by empty lines. Only
/// `rec` (for the stream size) and `entry` (for the files) are interpreted;
/// the others are skipped by their category framing.
fn parse_single_files_text(text: &str) -> Result<SingleFilesParse, EwfError> {
    // Section alignment padding may follow the text as NUL characters.
    let text = text.trim_end_matches('\0');
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect();
    let mut position = 0usize;
    let first = lines
        .get(position)
        .ok_or_else(|| EwfError::Truncated("the single-files text is empty".into()))?;
    if first.trim() != "5" {
        return Err(EwfError::Invalid(format!(
            "the single-files text starts with {first:?}, not the category count 5"
        )));
    }
    position += 1;

    let mut seen_rec = false;
    let mut seen_perm = false;
    let mut seen_srce = false;
    let mut seen_sub = false;
    let mut seen_entry = false;
    let mut files: Vec<EwfLogicalFile> = Vec::new();
    let mut media_size: Option<u64> = None;

    while position < lines.len() {
        if lines[position].is_empty() {
            position += 1;
            continue;
        }
        let category = lines[position].trim();
        position += 1;
        let seen = match category {
            "rec" => &mut seen_rec,
            "perm" => &mut seen_perm,
            "srce" => &mut seen_srce,
            "sub" => &mut seen_sub,
            "entry" => &mut seen_entry,
            _ => {
                // Trailing data after all five categories is tolerated.
                if seen_rec && seen_perm && seen_srce && seen_sub && seen_entry {
                    break;
                }
                return Err(EwfError::Invalid(format!(
                    "unsupported category {category:?} in the single-files text"
                )));
            }
        };
        if *seen {
            return Err(EwfError::Invalid(format!(
                "duplicate {category:?} category in the single-files text"
            )));
        }
        *seen = true;
        let start = position;
        while position < lines.len() && !lines[position].is_empty() {
            position += 1;
        }
        let block = &lines[start..position];
        match category {
            "rec" => media_size = parse_rec_block(block)?,
            "entry" => files = parse_entry_block(block)?,
            _ => {}
        }
    }
    if !seen_entry {
        return Err(EwfError::Invalid(
            "the single-files text has no entry category".into(),
        ));
    }
    Ok(SingleFilesParse { files, media_size })
}

/// The stream size from a `rec` category: an identifier line and a values
/// line, of which only `tb` (total bytes) is read.
fn parse_rec_block(block: &[&str]) -> Result<Option<u64>, EwfError> {
    let (identifiers, values) = block
        .split_first()
        .and_then(|(first, rest)| rest.first().map(|second| (*first, *second)))
        .ok_or_else(|| {
            EwfError::Invalid("the rec category has no identifier and value lines".into())
        })?;
    let identifiers: Vec<&str> = identifiers.split('\t').map(|text| text.trim()).collect();
    let values: Vec<&str> = values.split('\t').collect();
    let Some(index) = identifiers
        .iter()
        .position(|identifier| *identifier == "tb")
    else {
        return Ok(None);
    };
    let value = values.get(index).copied().unwrap_or("").trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| EwfError::Invalid(format!("invalid rec total bytes value {value:?}")))
}

/// Parse an `entry` category into a flat file list.
///
/// After the count and identifier lines, entries follow in pre-order as
/// pairs of a count line (`<0 or 26>` tab `<number of sub-entries>`) and a
/// tab-separated values line. The first entry is the table root and is
/// parsed for its sub-entry count but not listed. An explicit stack keeps a
/// hostile nesting depth from recursing without bound, and a sub-entry
/// count the lines cannot satisfy is a truncation error.
fn parse_entry_block(block: &[&str]) -> Result<Vec<EwfLogicalFile>, EwfError> {
    let (count_line, rest) = block
        .split_first()
        .ok_or_else(|| EwfError::Truncated("the entry category is empty".into()))?;
    let counts: Vec<&str> = count_line.split('\t').collect();
    if counts.len() != 2 || counts[1].trim() != "1" {
        return Err(EwfError::Invalid(format!(
            "the entry category count line {count_line:?} is malformed"
        )));
    }
    counts[0].trim().parse::<u64>().map_err(|_| {
        EwfError::Invalid(format!(
            "invalid entry category count {:?}",
            counts[0].trim()
        ))
    })?;
    let (identifiers_line, entries) = rest
        .split_first()
        .ok_or_else(|| EwfError::Truncated("the entry category has no identifier line".into()))?;
    let identifiers: Vec<String> = identifiers_line
        .split('\t')
        .map(|text| text.trim().to_string())
        .collect();
    if !identifiers.iter().any(|identifier| identifier == "n") {
        return Err(EwfError::Invalid(
            "the entry category has no name identifier".into(),
        ));
    }

    let mut files = Vec::new();
    let mut position = 0usize;
    // Entries still to read at each depth, root level first.
    let mut remaining: Vec<u64> = vec![1];
    while !remaining.is_empty() {
        let depth = remaining.len() - 1;
        if depth > MAX_LOGICAL_ENTRY_DEPTH {
            return Err(EwfError::Invalid(format!(
                "logical file entries nest deeper than {MAX_LOGICAL_ENTRY_DEPTH}"
            )));
        }
        let Some(level) = remaining.last_mut() else {
            break;
        };
        if *level == 0 {
            remaining.pop();
            continue;
        }
        *level -= 1;
        let count_line = entries.get(position).copied().ok_or_else(|| {
            EwfError::Truncated("the entry category ends before its declared sub-entries".into())
        })?;
        position += 1;
        let counts: Vec<&str> = count_line.split('\t').collect();
        if counts.len() != 2 {
            return Err(EwfError::Invalid(format!(
                "logical file entry count line {count_line:?} is malformed"
            )));
        }
        let parent_marker = counts[0].trim().parse::<u64>().map_err(|_| {
            EwfError::Invalid(format!(
                "invalid logical file entry marker {:?}",
                counts[0].trim()
            ))
        })?;
        if parent_marker != 0 && parent_marker != 26 {
            return Err(EwfError::Invalid(format!(
                "unsupported logical file entry marker {parent_marker}"
            )));
        }
        let sub_entries = counts[1].trim().parse::<u64>().map_err(|_| {
            EwfError::Invalid(format!(
                "invalid logical file sub-entry count {:?}",
                counts[1].trim()
            ))
        })?;
        let values_line = entries.get(position).copied().ok_or_else(|| {
            EwfError::Truncated("the entry category ends after a count line".into())
        })?;
        position += 1;
        let entry = parse_logical_entry(&identifiers, values_line)?;
        if depth > 0 {
            files.push(entry);
        }
        if sub_entries > 0 {
            remaining.push(sub_entries);
        }
    }
    if position != entries.len() {
        return Err(EwfError::Invalid(format!(
            "the entry category has {} trailing lines after its file entries",
            entries.len() - position
        )));
    }
    Ok(files)
}

/// One logical file entry from its identifier-aligned values line.
fn parse_logical_entry(identifiers: &[String], line: &str) -> Result<EwfLogicalFile, EwfError> {
    let values: Vec<&str> = line.split('\t').collect();
    let get = |identifier: &str| -> &str {
        identifiers
            .iter()
            .position(|candidate| candidate == identifier)
            .and_then(|index| values.get(index).copied())
            .unwrap_or("")
    };
    let (extents, sparse_extent) = parse_binary_extents(get("be").trim())?;
    let duplicate_offset = match get("du").trim().parse::<i64>() {
        Ok(value) if value >= 0 => Some(value as u64),
        Ok(_) => None,
        Err(_) if get("du").trim().is_empty() => None,
        Err(_) => {
            return Err(EwfError::Invalid(format!(
                "invalid duplicate data offset {:?}",
                get("du").trim()
            )));
        }
    };
    let flags = parse_logical_u64(get("opr"), "flags")?;
    Ok(EwfLogicalFile {
        name: get("n").to_string(),
        size: parse_logical_u64(get("ls"), "size")?,
        is_directory: get("p").trim() == "1",
        md5: parse_hash_field(get("ha"), 16, "MD5")?,
        sha1: parse_hash_field(get("sha"), 20, "SHA1")?,
        creation_time: parse_logical_i64(get("cr"), "creation time")?,
        modification_time: parse_logical_i64(get("wr"), "modification time")?,
        access_time: parse_logical_i64(get("ac"), "access time")?,
        entry_modification_time: parse_logical_i64(get("mo"), "entry modification time")?,
        extents,
        duplicate_offset,
        sparse_data: sparse_extent || flags & LOGICAL_FLAG_SPARSE_DATA != 0,
    })
}

/// Parse a decimal unsigned field; an empty field is zero.
fn parse_logical_u64(value: &str, what: &str) -> Result<u64, EwfError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(0);
    }
    value
        .parse()
        .map_err(|_| EwfError::Invalid(format!("invalid logical file {what} {value:?}")))
}

/// Parse a decimal signed field; an empty field is unset.
fn parse_logical_i64(value: &str, what: &str) -> Result<Option<i64>, EwfError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse()
        .map(Some)
        .map_err(|_| EwfError::Invalid(format!("invalid logical file {what} {value:?}")))
}

/// Parse a stored hash field: uppercase hex, with an empty or all-zero
/// value meaning unset.
fn parse_hash_field(value: &str, bytes: usize, what: &str) -> Result<Option<String>, EwfError> {
    let value = value.trim();
    if value.is_empty() || value.chars().all(|character| character == '0') {
        return Ok(None);
    }
    if value.len() != bytes * 2 || !value.chars().all(|character| character.is_ascii_hexdigit()) {
        return Err(EwfError::Invalid(format!(
            "invalid logical file {what} hash {value:?}"
        )));
    }
    Ok(Some(value.to_ascii_uppercase()))
}

/// Parse a binary extents value: a hexadecimal extent count, then per
/// extent an optional `S` (sparse) marker and hexadecimal offset and size,
/// all relative to the start of the logical stream.
fn parse_binary_extents(value: &str) -> Result<(Vec<LogicalExtent>, bool), EwfError> {
    let tokens: Vec<&str> = value.split_whitespace().collect();
    let Some((first, rest)) = tokens.split_first() else {
        return Ok((Vec::new(), false));
    };
    let count = u64::from_str_radix(first, 16)
        .map_err(|_| EwfError::Invalid(format!("invalid binary extents count {first:?}")))?;
    let mut extents = Vec::new();
    let mut sparse_any = false;
    let mut index = 0usize;
    while index < rest.len() {
        let mut sparse = false;
        if rest[index] == "S" {
            sparse = true;
            index += 1;
        }
        let offset_token = rest
            .get(index)
            .ok_or_else(|| EwfError::Invalid("binary extents end after a sparse marker".into()))?;
        let offset = u64::from_str_radix(offset_token, 16).map_err(|_| {
            EwfError::Invalid(format!("invalid binary extent offset {offset_token:?}"))
        })?;
        index += 1;
        let size_token = rest
            .get(index)
            .ok_or_else(|| EwfError::Invalid("binary extents end after an offset".into()))?;
        let size = u64::from_str_radix(size_token, 16)
            .map_err(|_| EwfError::Invalid(format!("invalid binary extent size {size_token:?}")))?;
        index += 1;
        sparse_any |= sparse;
        extents.push(LogicalExtent {
            offset,
            size,
            sparse,
        });
    }
    if extents.len() as u64 != count {
        return Err(EwfError::Invalid(format!(
            "binary extents declare {count} extents but hold {}",
            extents.len()
        )));
    }
    Ok((extents, sparse_any))
}

/// Check a strict open's logical files against the stream size: every
/// extent (and sparse duplicate range) must lie inside it, and a
/// non-sparse file's extents must add up to its size.
fn validate_logical_files(files: &[EwfLogicalFile], media_size: u64) -> Result<(), EwfError> {
    for file in files {
        if file.is_directory {
            continue;
        }
        // A sparse run stores one byte: its stored footprint is that byte,
        // whatever its expanded size. With no `S` marker anywhere the
        // entry-level sparse flag makes every extent such a run.
        let any_sparse = file.extents.iter().any(|extent| extent.sparse);
        let mut total = 0u64;
        for extent in &file.extents {
            let sparse_run = extent.sparse || (file.sparse_data && !any_sparse);
            let stored = if sparse_run { 1 } else { extent.size };
            let end = extent.offset.checked_add(stored).ok_or_else(|| {
                EwfError::Invalid(format!("logical file {:?} extent overflows", file.name))
            })?;
            if end > media_size {
                return Err(EwfError::Invalid(format!(
                    "logical file {:?} extent {}..{end} is past the {media_size}-byte logical stream",
                    file.name, extent.offset
                )));
            }
            total = total.checked_add(extent.size).ok_or_else(|| {
                EwfError::Invalid(format!("logical file {:?} extents overflow", file.name))
            })?;
        }
        if file.sparse_data {
            if let Some(duplicate) = file.duplicate_offset {
                let end = duplicate.checked_add(file.size).ok_or_else(|| {
                    EwfError::Invalid(format!(
                        "logical file {:?} duplicate range overflows",
                        file.name
                    ))
                })?;
                if end > media_size {
                    return Err(EwfError::Invalid(format!(
                        "logical file {:?} duplicate range {duplicate}..{end} is past the {media_size}-byte logical stream",
                        file.name
                    )));
                }
                continue;
            }
            if file.extents.len() == 1 {
                if total != 1 && total != file.size {
                    return Err(EwfError::Invalid(format!(
                        "sparse logical file {:?} extents hold {total} bytes, neither 1 nor its size {}",
                        file.name, file.size
                    )));
                }
            } else if !file.extents.is_empty() && total != file.size {
                return Err(EwfError::Invalid(format!(
                    "sparse logical file {:?} extents expand to {total} bytes but its size is {}",
                    file.name, file.size
                )));
            }
        } else if file.size == 0 {
            if total > 1 {
                return Err(EwfError::Invalid(format!(
                    "logical file {:?} has no data but its extents hold {total} bytes",
                    file.name
                )));
            }
        } else if total != file.size {
            return Err(EwfError::Invalid(format!(
                "logical file {:?} extents hold {total} bytes but its size is {}",
                file.name, file.size
            )));
        }
    }
    Ok(())
}

/// Unpack a stored (uncompressed) chunk: media bytes followed by their
/// Adler-32 checksum, with optional alignment padding.
fn unpack_stored_chunk(raw: &[u8], media_size: usize, index: usize) -> io::Result<Vec<u8>> {
    if raw.len() < media_size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "chunk {index} holds {} bytes but {media_size} are needed",
                raw.len()
            ),
        ));
    }
    // The checksum normally follows the media data; some writers pad first,
    // so the end of the stored range is accepted as a second location.
    let candidates = [media_size, raw.len().saturating_sub(4)];
    for position in candidates {
        if position < media_size || position.saturating_add(4) > raw.len() {
            continue;
        }
        let stored = u32::from_le_bytes([
            raw[position],
            raw[position + 1],
            raw[position + 2],
            raw[position + 3],
        ]);
        if stored == adler32(&raw[..position]) {
            return Ok(raw[..media_size].to_vec());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("chunk {index} checksum does not match"),
    ))
}

/// Format a 16-byte GUID, returning `None` when it is empty.
fn format_guid(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 || raw.iter().all(|&byte| byte == 0) {
        return None;
    }
    let first = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let second = u16::from_le_bytes([raw[4], raw[5]]);
    let third = u16::from_le_bytes([raw[6], raw[7]]);
    Some(format!(
        "{first:08X}-{second:04X}-{third:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    ))
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes.get(offset..offset.checked_add(8)?)?;
    let mut value = [0u8; 8];
    value.copy_from_slice(raw);
    Some(u64::from_le_bytes(value))
}

/// Read the segment files of a set, in order.
fn read_segments(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, EwfError> {
    if paths.is_empty() {
        return Err(EwfError::Invalid("no segment files were given".into()));
    }
    paths
        .iter()
        .map(|path| std::fs::read(path).map_err(EwfError::from))
        .collect()
}

// ---------------------------------------------------------------------------
// EWF version 1 writing (E01 export)
// ---------------------------------------------------------------------------

/// Media bytes per written chunk: 64 sectors of 512 bytes.
const CHUNK_SIZE: usize = 32 * 1024;
/// Sector size assumed for sector-aligned media.
const SECTOR_SIZE: u64 = 512;
/// Bytes of Adler-32 checksum stored after each chunk.
const CHUNK_CHECKSUM_LEN: usize = 4;
/// Segment size used when none is configured: 1 GiB.
const DEFAULT_SEGMENT_SIZE: usize = 1024 * 1024 * 1024;
/// Largest segment offset a 31-bit table entry can address.
const MAX_SEGMENT_SIZE: usize = 0x7fff_ffff;
/// Smallest segment size that holds one stored chunk, its two tables and a
/// final section descriptor.
const MIN_SEGMENT_SIZE: usize = CHUNK_SIZE
    + CHUNK_CHECKSUM_LEN
    + 2 * (SECTION_DESCRIPTOR_LEN + 24 + 4 + 4)
    + SECTION_DESCRIPTOR_LEN
    + V1_HEADER_LEN;

/// The segment files of a written EWF set, in order (`E01`, `E02`, ...).
pub type EwfSet = Vec<Vec<u8>>;

/// Container format a writer produces.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EwfFormat {
    /// EWF version 1 (E01): zlib metadata, stored chunks, per-segment tables.
    #[default]
    V1,
    /// EWF version 2 (Ex01): bzip2 metadata and chunk compression with
    /// descriptors after each section.
    V2,
}

struct V2ChunkSpool {
    file: std::fs::File,
    path: PathBuf,
    count: usize,
}

impl V2ChunkSpool {
    fn create() -> Result<Self, EwfError> {
        let dir = std::env::temp_dir();
        let name = format!(
            "hexcraft-ewf2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let path = dir.join(name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(EwfError::Io)?;
        Ok(Self {
            file,
            path,
            count: 0,
        })
    }

    fn push(&mut self, chunk: &[u8]) -> Result<(), EwfError> {
        use std::io::Write;
        let len = u32::try_from(chunk.len())
            .map_err(|_| EwfError::Invalid("EWF2 chunk too large".into()))?;
        self.file
            .write_all(&len.to_le_bytes())
            .map_err(EwfError::Io)?;
        self.file.write_all(chunk).map_err(EwfError::Io)?;
        self.count += 1;
        Ok(())
    }

    fn iter_chunks(&mut self) -> Result<V2ChunkIter<'_>, EwfError> {
        use std::io::{Seek, SeekFrom};
        self.file.seek(SeekFrom::Start(0)).map_err(EwfError::Io)?;
        Ok(V2ChunkIter {
            file: &mut self.file,
            remaining: self.count,
        })
    }
}

struct V2ChunkIter<'a> {
    file: &'a mut std::fs::File,
    remaining: usize,
}

impl Iterator for V2ChunkIter<'_> {
    type Item = Result<Vec<u8>, EwfError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        use std::io::Read;
        let mut len_buf = [0u8; 4];
        if let Err(e) = self.file.read_exact(&mut len_buf) {
            return Some(Err(EwfError::Io(e)));
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        if let Err(e) = self.file.read_exact(&mut buf) {
            return Some(Err(EwfError::Io(e)));
        }
        Some(Ok(buf))
    }
}

impl Drop for V2ChunkSpool {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Streaming EWF writer for version 1 (E01) and version 2 (Ex01) sets.
///
/// Media data is buffered into 32 KiB chunks. Version 1 stores them
/// uncompressed with their Adler-32 checksum; version 2 bzip2-compresses each
/// chunk and falls back to a stored chunk with its checksum when compression
/// does not help. Segments are split at the configured size (see
/// [`EwfWriter::with_segment_size`]); a chunk is never split across segments.
/// The stored MD5 and SHA1 cover everything passed to [`EwfWriter::write`].
/// A password (see [`EwfWriter::with_password`]) encrypts the version 1 chunk
/// data with AES-256-CBC.
///
/// [`EwfWriter::finish`] returns the complete segment files in memory and
/// resets the writer. [`EwfWriter::finish_to_paths`] writes segments to disk;
/// for V1 it also flushes completed next segments during writing so at most two
/// segments are held in memory. V2 spools chunk data to a temporary file and
/// builds one segment at a time.
pub struct EwfWriter {
    metadata: EwfMetadata,
    format: EwfFormat,
    segment_size: usize,
    buffer: Vec<u8>,
    segments: Vec<SegmentBuilder>,
    /// Whole chunks spooled to a temporary file for the version 2 builder,
    /// which needs the final chunk count before it writes its metadata sections.
    v2_chunks: Option<V2ChunkSpool>,
    data_length: u64,
    chunk_count: u64,
    md5: Md5,
    sha1: Sha1,
    /// Chunk cipher and `encryption` section settings of an encrypted E01.
    encryption: Option<EncryptionContext>,
    /// When set, completed V1 "next" segments (except segment 0, which needs
    /// a volume patch at finish) are written to disk and freed from memory.
    stream_dir: Option<PathBuf>,
    stream_base: Option<String>,
    /// Paths of segments already flushed to disk.
    flushed: Vec<Option<PathBuf>>,
}

/// One E01 segment file under construction.
struct SegmentBuilder {
    data: Vec<u8>,
    /// Offset of the sectors descriptor, once the segment has chunk data.
    sectors_descriptor: Option<usize>,
    /// Offset where the chunk data starts, just after that descriptor.
    sectors_data_start: usize,
    /// Absolute offsets of the stored chunks in this segment.
    chunk_entries: Vec<u32>,
    /// Offset of the volume section data in the first segment.
    volume_data_start: Option<usize>,
}

impl EwfWriter {
    /// Create a version 1 writer with the default 1 GiB segment size.
    pub fn new(metadata: EwfMetadata) -> Self {
        Self {
            metadata,
            format: EwfFormat::V1,
            segment_size: DEFAULT_SEGMENT_SIZE,
            buffer: Vec::new(),
            segments: Vec::new(),
            v2_chunks: None,
            data_length: 0,
            chunk_count: 0,
            md5: Md5::new(),
            sha1: Sha1::new(),
            encryption: None,
            stream_dir: None,
            stream_base: None,
            flushed: Vec::new(),
        }
    }

    /// Write completed V1 segments to `output_dir` as they roll over, keeping
    /// at most two segments in memory (segment 0 and the active one). The
    /// final segment set is still returned by [`Self::finish`] / written by
    /// [`Self::finish_to_paths`].
    pub fn with_stream_output(
        mut self,
        output_dir: impl Into<PathBuf>,
        base_name: impl Into<String>,
    ) -> Self {
        self.stream_dir = Some(output_dir.into());
        self.stream_base = Some(base_name.into());
        self
    }

    /// Choose the container format to write.
    ///
    /// Encrypted output is E01 only, so a writer that already has a password
    /// keeps its version 1 format when version 2 is requested.
    pub fn with_format(mut self, format: EwfFormat) -> Self {
        if format == EwfFormat::V2 && self.encryption.is_some() {
            return self;
        }
        self.format = format;
        self
    }

    /// The configured container format.
    pub fn format(&self) -> EwfFormat {
        self.format
    }

    /// Set the segment size target in bytes.
    ///
    /// Sizes below [`MIN_SEGMENT_SIZE`] or above the 31-bit offset limit of
    /// the table entries are rejected with [`EwfError::Invalid`].
    pub fn with_segment_size(mut self, segment_size: usize) -> Result<Self, EwfError> {
        if !(MIN_SEGMENT_SIZE..=MAX_SEGMENT_SIZE).contains(&segment_size) {
            return Err(EwfError::Invalid(format!(
                "segment size {segment_size} is outside the supported range \
                 {MIN_SEGMENT_SIZE}..={MAX_SEGMENT_SIZE}"
            )));
        }
        self.segment_size = segment_size;
        Ok(self)
    }

    /// The configured segment size target in bytes.
    pub fn segment_size(&self) -> usize {
        self.segment_size
    }

    /// Encrypt the written E01 with `password`.
    ///
    /// The set keeps the EWF version 1 layout and gains an `encryption`
    /// section describing PBKDF2-SHA256 (4000 rounds over a fresh random
    /// 16-byte salt) and AES-256-CBC chunk data, so
    /// [`Ewf::open_with_password`] reads it back and a wrong password is
    /// rejected. Encrypted output is E01 only; a version 2 writer is
    /// rejected with [`EwfError::Unsupported`].
    ///
    /// The salt is drawn once per writer: create a new writer for a new set.
    pub fn with_password(mut self, password: &[u8]) -> Result<Self, EwfError> {
        self.require_e01()?;
        let mut salt = [0u8; ENCRYPTION_SALT_LEN];
        random_bytes(&mut salt)?;
        self.encryption = Some(EwfEncryption::for_writing(
            password,
            HashAlgorithm::Sha256,
            DEFAULT_ENCRYPTION_ITERATIONS,
            &salt,
        )?);
        Ok(self)
    }

    /// Encrypt the written E01 with explicit PBKDF2 parameters.
    ///
    /// `salt` must be 8 to 64 bytes and `iterations` 1 to 1,000,000, the
    /// range the reader accepts. The CBC IV and the verifier are derived
    /// from the password, salt and iteration count.
    pub fn with_encryption(
        mut self,
        password: &[u8],
        hash: HashAlgorithm,
        iterations: u32,
        salt: &[u8],
    ) -> Result<Self, EwfError> {
        self.require_e01()?;
        self.encryption = Some(EwfEncryption::for_writing(
            password, hash, iterations, salt,
        )?);
        Ok(self)
    }

    /// Encryption is only implemented for the version 1 E01 layout.
    fn require_e01(&self) -> Result<(), EwfError> {
        if self.format != EwfFormat::V1 {
            return Err(EwfError::Unsupported(
                "encrypted output is only supported for EWF version 1 (E01)".into(),
            ));
        }
        Ok(())
    }

    /// Buffer media data, writing every complete chunk into the set.
    pub fn write(&mut self, data: &[u8]) {
        self.write_with_progress(data, &mut |_, _| true)
            .expect("writing into memory only fails when cancelled");
    }

    /// Buffer media data like [`EwfWriter::write`], reporting progress after
    /// every complete chunk.
    ///
    /// `progress` receives the number of bytes consumed so far and the length
    /// of `data`. When it returns false the chunks written so far stay in the
    /// set, the rest of `data` is discarded, and the call returns an
    /// [`io::ErrorKind::Interrupted`] error; [`EwfWriter::finish`] then returns
    /// the prefix.
    pub fn write_with_progress(
        &mut self,
        data: &[u8],
        progress: &mut dyn FnMut(u64, u64) -> bool,
    ) -> Result<(), EwfError> {
        let total = data.len() as u64;
        let mut consumed = 0usize;
        while consumed < data.len() {
            let room = CHUNK_SIZE - self.buffer.len();
            let take = room.min(data.len() - consumed);
            let piece = &data[consumed..consumed + take];
            self.md5.update(piece);
            self.sha1.update(piece);
            self.data_length = self
                .data_length
                .checked_add(piece.len() as u64)
                .ok_or_else(|| EwfError::Invalid("the media length overflows 64 bits".into()))?;
            self.buffer.extend_from_slice(piece);
            consumed += take;
            if self.buffer.len() == CHUNK_SIZE {
                let chunk = std::mem::take(&mut self.buffer);
                match self.format {
                    EwfFormat::V1 => self.push_chunk(&chunk)?,
                    EwfFormat::V2 => self.push_v2_chunk(&chunk)?,
                }
                if !progress(consumed as u64, total) {
                    return Err(EwfError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "the write was cancelled",
                    )));
                }
            }
        }
        Ok(())
    }

    /// Finish the set, returning the segment files in order and resetting the
    /// writer for the next one.
    pub fn finish(&mut self) -> EwfSet {
        if !self.buffer.is_empty() {
            let tail = std::mem::take(&mut self.buffer);
            match self.format {
                EwfFormat::V1 => self
                    .push_chunk(&tail)
                    .expect("in-memory EWF write cannot fail"),
                EwfFormat::V2 => self
                    .push_v2_chunk(&tail)
                    .expect("in-memory EWF spool cannot fail"),
            }
        }
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&self.md5.clone().finalize());
        let mut sha1 = [0u8; 20];
        sha1.copy_from_slice(&self.sha1.clone().finalize());
        let segments = match self.format {
            EwfFormat::V1 => self.finish_v1(&md5, &sha1),
            EwfFormat::V2 => {
                self.build_v2_set(&md5, &sha1, None)
                    .expect("in-memory EWF spool cannot fail")
                    .0
            }
        };
        self.reset_state();
        segments
    }

    /// Finish the set and write segments to `output_dir/base_name.*`, flushing
    /// V1 segments to disk during the process to limit memory use.
    pub fn finish_to_paths(
        &mut self,
        output_dir: &Path,
        base_name: &str,
    ) -> Result<Vec<PathBuf>, EwfError> {
        self.stream_dir = Some(output_dir.to_path_buf());
        self.stream_base = Some(base_name.to_string());
        if !self.buffer.is_empty() {
            let tail = std::mem::take(&mut self.buffer);
            match self.format {
                EwfFormat::V1 => self.push_chunk(&tail)?,
                EwfFormat::V2 => self.push_v2_chunk(&tail)?,
            }
        }
        let mut md5 = [0u8; 16];
        md5.copy_from_slice(&self.md5.clone().finalize());
        let mut sha1 = [0u8; 20];
        sha1.copy_from_slice(&self.sha1.clone().finalize());
        let paths = match self.format {
            EwfFormat::V1 => self.finish_v1_to_paths(&md5, &sha1, output_dir, base_name)?,
            EwfFormat::V2 => {
                self.build_v2_set(&md5, &sha1, Some((output_dir, base_name)))?
                    .1
            }
        };
        self.reset_state();
        Ok(paths)
    }

    fn push_v2_chunk(&mut self, chunk: &[u8]) -> Result<(), EwfError> {
        if self.v2_chunks.is_none() {
            self.v2_chunks = Some(V2ChunkSpool::create()?);
        }
        self.v2_chunks
            .as_mut()
            .expect("the spool was just created")
            .push(chunk)
    }

    fn reset_state(&mut self) {
        self.v2_chunks = None;
        self.buffer.clear();
        self.data_length = 0;
        self.chunk_count = 0;
        self.md5 = Md5::new();
        self.sha1 = Sha1::new();
        self.flushed.clear();
        self.segments.clear();
        self.stream_dir = None;
        self.stream_base = None;
    }

    /// Finish the version 1 segment chain: patch the volume section and close
    /// every segment.
    fn finish_v1(&mut self, md5: &[u8; 16], sha1: &[u8; 20]) -> EwfSet {
        if self.segments.is_empty() {
            self.open_segment();
        }
        if let Some(segment) = self.segments.first_mut()
            && let Some(start) = segment.volume_data_start
        {
            patch_volume(
                &mut segment.data,
                start,
                self.chunk_count,
                self.data_length,
                md5,
            );
        }
        self.close_segment(Some((*md5, *sha1)))
            .expect("in-memory EWF close cannot fail");
        std::mem::take(&mut self.segments)
            .into_iter()
            .map(|segment| segment.data)
            .collect()
    }

    fn finish_v1_to_paths(
        &mut self,
        md5: &[u8; 16],
        sha1: &[u8; 20],
        output_dir: &Path,
        base_name: &str,
    ) -> Result<Vec<PathBuf>, EwfError> {
        if self.segments.is_empty() {
            self.open_segment();
        }
        if let Some(segment) = self.segments.first_mut()
            && let Some(start) = segment.volume_data_start
        {
            patch_volume(
                &mut segment.data,
                start,
                self.chunk_count,
                self.data_length,
                md5,
            );
        }
        // Segment 0 is now final-patched for volume; it may have been kept in
        // memory. Close the last segment as "done".
        self.close_segment(Some((*md5, *sha1)))?;
        std::fs::create_dir_all(output_dir).map_err(EwfError::Io)?;
        let mut paths: Vec<PathBuf> = Vec::new();
        let segments = std::mem::take(&mut self.segments);
        let flushed = std::mem::take(&mut self.flushed);
        for (index, segment) in segments.into_iter().enumerate() {
            if let Some(path) = flushed.get(index).and_then(|p| p.clone()) {
                // Already flushed (non-first, non-last next segment).
                paths.push(path);
                continue;
            }
            let path = segment_path_for(output_dir, base_name, self.format, index);
            std::fs::write(&path, &segment.data).map_err(EwfError::Io)?;
            paths.push(path);
        }
        Ok(paths)
    }

    /// Build a complete EWF2 (Ex01) segment set. With `output`, completed
    /// segments are written to disk one at a time instead of accumulated in
    /// memory; chunk data is always read from the spool one chunk at a time.
    fn build_v2_set(
        &mut self,
        md5: &[u8; 16],
        sha1: &[u8; 20],
        output: Option<(&Path, &str)>,
    ) -> Result<(EwfSet, Vec<PathBuf>), EwfError> {
        let (bytes_per_sector, sectors_per_chunk, sector_count) = sector_geometry(self.data_length);
        let chunk_count = self.v2_chunks.as_ref().map_or(0, |spool| spool.count);
        let guid = guid_from_md5(md5);
        let device_text =
            v2_device_information_text(&self.metadata, sector_count, bytes_per_sector);
        let case_text = v2_case_data_text(&self.metadata, chunk_count as u64, sectors_per_chunk);
        let device_payload = bzip2_compress(&utf16le(&device_text));
        let case_payload = bzip2_compress(&utf16le(&case_text));
        let mut chunks = match &mut self.v2_chunks {
            Some(spool) => Some(spool.iter_chunks()?),
            None => None,
        };
        let mut pending = match &mut chunks {
            Some(iter) => iter.next().transpose()?,
            None => None,
        };
        if let Some((dir, _)) = output {
            std::fs::create_dir_all(dir).map_err(EwfError::Io)?;
        }
        let mut segments: Vec<Vec<u8>> = Vec::new();
        let mut paths: Vec<PathBuf> = Vec::new();
        let mut first_chunk = 0u64;
        loop {
            let number = segments.len() + paths.len() + 1;
            let mut segment = V2SegmentBuilder::new(number as u32, &guid, V2_COMPRESSION_BZIP2);
            segment.append_section(V2_SECTION_DEVICE_INFORMATION, &device_payload);
            segment.append_section(V2_SECTION_CASE_DATA, &case_payload);
            while let Some(chunk) = pending.take() {
                let (stored, flags) = store_v2_chunk(&chunk);
                let aligned = stored.len() + (16 - stored.len() % 16) % 16;
                let tail = v2_tail_len(segment.chunk_entries.len() + 1);
                if !segment.chunk_entries.is_empty()
                    && segment.data.len() + segment.sector_payload.len() + aligned + tail
                        > self.segment_size
                {
                    pending = Some(chunk);
                    break;
                }
                segment.add_chunk(&stored, flags);
                pending = match &mut chunks {
                    Some(iter) => iter.next().transpose()?,
                    None => None,
                };
            }
            let last = pending.is_none();
            segment.finish(first_chunk, md5, sha1, last);
            first_chunk += segment.chunk_entries.len() as u64;
            match output {
                Some((dir, base)) => {
                    let path = segment_path_for(dir, base, self.format, paths.len());
                    std::fs::write(&path, &segment.data).map_err(EwfError::Io)?;
                    paths.push(path);
                }
                None => segments.push(segment.data),
            }
            if last {
                break;
            }
        }
        Ok((segments, paths))
    }

    /// Append one media chunk to the current segment, starting a new segment
    /// first when it would grow past the configured size.
    fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), EwfError> {
        if self.segments.is_empty() {
            self.open_segment();
        }
        let stored = self.stored_chunk(chunk);
        let may_split = self.segments.len() < u16::MAX as usize;
        let split = may_split && {
            let segment = self.segments.last().expect("a segment is open");
            !segment.chunk_entries.is_empty()
                && segment
                    .data
                    .len()
                    .saturating_add(stored.len())
                    .saturating_add(segment_tail_len(segment.chunk_entries.len() + 1))
                    > self.segment_size
        };
        if split {
            self.close_segment(None)?;
            self.open_segment();
        }
        let segment = self.segments.last_mut().expect("a segment is open");
        if segment.sectors_descriptor.is_none() {
            segment.sectors_descriptor = Some(segment.data.len());
            write_section_descriptor(&mut segment.data, "sectors", 0, 0);
            segment.sectors_data_start = segment.data.len();
        }
        let offset = u32::try_from(segment.data.len())
            .expect("chunk offsets stay below the 31-bit table limit");
        segment.chunk_entries.push(offset);
        segment.data.extend_from_slice(&stored);
        self.chunk_count += 1;
        Ok(())
    }

    /// The bytes stored for `chunk`: the media data and its Adler-32
    /// checksum, encrypted for the chunk's index when a password is set.
    fn stored_chunk(&self, chunk: &[u8]) -> Vec<u8> {
        let mut stored = Vec::with_capacity(chunk.len() + CHUNK_CHECKSUM_LEN + 16);
        stored.extend_from_slice(chunk);
        stored.extend_from_slice(&adler32(chunk).to_le_bytes());
        match &self.encryption {
            Some(encryption) => encryption.encrypt_chunk(&stored, self.chunk_count as usize),
            None => stored,
        }
    }

    /// Start a segment, writing the metadata sections into the first one.
    fn open_segment(&mut self) {
        let number = self.segments.len() + 1;
        let mut data = v1_segment_header(number as u16);
        let mut volume_data_start = None;
        if number == 1 {
            let text = header_text(&self.metadata);
            append_section(&mut data, "header2", &zlib_store(&utf16le(&text)));
            append_section(&mut data, "header", &zlib_store(text.as_bytes()));
            volume_data_start = Some(data.len() + SECTION_DESCRIPTOR_LEN);
            append_section(&mut data, "volume", &[0u8; VOLUME_E01_LEN]);
            if let Some(encryption) = &self.encryption {
                append_section(
                    &mut data,
                    "encryption",
                    &encryption_section_text(&encryption.info),
                );
            }
        }
        self.segments.push(SegmentBuilder {
            data,
            sectors_descriptor: None,
            sectors_data_start: 0,
            chunk_entries: Vec::new(),
            volume_data_start,
        });
    }

    /// Close the last segment: its sectors descriptor, tables and final
    /// section, plus the hash and digest when it is the last of the set.
    fn close_segment(&mut self, hashes: Option<([u8; 16], [u8; 20])>) -> Result<(), EwfError> {
        let Some(segment) = self.segments.last_mut() else {
            return Ok(());
        };
        if let Some(descriptor) = segment.sectors_descriptor {
            let table_start = segment.data.len();
            let size = table_start - segment.sectors_data_start;
            patch_section_descriptor(
                &mut segment.data,
                descriptor,
                table_start as u64,
                size as u64,
            );
            let entries = std::mem::take(&mut segment.chunk_entries);
            append_table_section(&mut segment.data, "table", &entries);
            append_table_section(&mut segment.data, "table2", &entries);
        }
        match hashes {
            Some((md5, sha1)) => {
                append_section(&mut segment.data, "hash", &hash_section(&md5));
                append_section(&mut segment.data, "digest", &digest_section(&md5, &sha1));
                append_final_section(&mut segment.data, "done");
            }
            None => append_final_section(&mut segment.data, "next"),
        }
        self.maybe_flush_closed_segment()?;
        Ok(())
    }

    fn maybe_flush_closed_segment(&mut self) -> Result<(), EwfError> {
        let (dir, base) = match (&self.stream_dir, &self.stream_base) {
            (Some(dir), Some(base)) => (dir.clone(), base.clone()),
            _ => return Ok(()),
        };
        // Segment 0 may need its volume section patched at finish; keep it.
        // Also keep the last segment (it may still be the active/final one).
        let last_index = self.segments.len().saturating_sub(1);
        for index in 1..last_index {
            let segment = &mut self.segments[index];
            if segment.data.is_empty() {
                continue;
            }
            let path = segment_path_for(&dir, &base, self.format, index);
            std::fs::create_dir_all(&dir).map_err(EwfError::Io)?;
            std::fs::write(&path, &segment.data).map_err(EwfError::Io)?;
            segment.data.clear();
            segment.data.shrink_to_fit();
            if self.flushed.len() <= index {
                self.flushed.resize(index + 1, None);
            }
            self.flushed[index] = Some(path);
        }
        Ok(())
    }
}

/// One EWF2 segment file under construction.
struct V2SegmentBuilder {
    data: Vec<u8>,
    /// Chunk data before the sector data section is appended.
    sector_payload: Vec<u8>,
    /// Chunk entries: offset within the payload, stored size and flags.
    chunk_entries: Vec<(u32, u32, u32)>,
    /// Offset of the last section descriptor, the previous offset of the next.
    last_descriptor_offset: u64,
}

impl V2SegmentBuilder {
    fn new(number: u32, guid: &[u8; 16], compression: u16) -> Self {
        let mut data = V2_SIGNATURE.to_vec();
        data.push(2);
        data.push(1);
        data.extend_from_slice(&compression.to_le_bytes());
        data.extend_from_slice(&number.to_le_bytes());
        data.extend_from_slice(guid);
        Self {
            data,
            sector_payload: Vec::new(),
            chunk_entries: Vec::new(),
            last_descriptor_offset: 0,
        }
    }

    /// Append a section and its descriptor, returning the data start offset.
    fn append_section(&mut self, kind: u32, payload: &[u8]) -> usize {
        let data_start = self.data.len();
        let padding = (16 - payload.len() % 16) % 16;
        let data_size = payload.len() + padding;
        let mut padded = Vec::with_capacity(data_size);
        padded.extend_from_slice(payload);
        padded.resize(data_size, 0);
        let hash = Md5::digest(&padded);
        self.data.extend_from_slice(&padded);
        let mut descriptor = [0u8; V2_DESCRIPTOR_LEN];
        descriptor[0..4].copy_from_slice(&kind.to_le_bytes());
        descriptor[4..8].copy_from_slice(&V2_DATA_FLAG_MD5_HASHED.to_le_bytes());
        descriptor[8..16].copy_from_slice(&self.last_descriptor_offset.to_le_bytes());
        descriptor[16..24].copy_from_slice(&(data_size as u64).to_le_bytes());
        descriptor[24..28].copy_from_slice(&(V2_DESCRIPTOR_LEN as u32).to_le_bytes());
        descriptor[28..32].copy_from_slice(&(padding as u32).to_le_bytes());
        descriptor[32..48].copy_from_slice(&hash);
        let checksum = adler32(&descriptor[..60]);
        descriptor[60..64].copy_from_slice(&checksum.to_le_bytes());
        self.last_descriptor_offset = self.data.len() as u64;
        self.data.extend_from_slice(&descriptor);
        data_start
    }

    /// Add one stored chunk, padded so the next one starts 16-byte aligned.
    fn add_chunk(&mut self, stored: &[u8], flags: u32) {
        let offset = self.sector_payload.len() as u32;
        self.sector_payload.extend_from_slice(stored);
        let padding = (16 - stored.len() % 16) % 16;
        self.sector_payload
            .resize(self.sector_payload.len() + padding, 0);
        self.chunk_entries
            .push((offset, stored.len() as u32, flags));
    }

    /// Append the sector data and table sections and the final section.
    fn finish(&mut self, first_chunk: u64, md5: &[u8; 16], sha1: &[u8; 20], last: bool) {
        if !self.chunk_entries.is_empty() {
            let payload = std::mem::take(&mut self.sector_payload);
            let data_start = self.append_section(V2_SECTION_SECTOR_DATA, &payload);
            let entries: Vec<(u64, u32, u32)> = self
                .chunk_entries
                .iter()
                .map(|(offset, size, flags)| {
                    (data_start as u64 + u64::from(*offset), *size, *flags)
                })
                .collect();
            let table = v2_table_payload(first_chunk, &entries);
            self.append_section(V2_SECTION_SECTOR_TABLE, &table);
        }
        if last {
            self.append_section(V2_SECTION_MD5_HASH, &v2_md5_payload(md5));
            self.append_section(V2_SECTION_SHA1_HASH, &v2_sha1_payload(sha1));
            self.append_section(V2_SECTION_DONE, &[]);
        } else {
            self.append_section(V2_SECTION_NEXT, &[]);
        }
    }
}

fn segment_path_for(dir: &Path, base_name: &str, format: EwfFormat, index: usize) -> PathBuf {
    let extension = match format {
        EwfFormat::V1 => "E",
        EwfFormat::V2 => "Ex",
    };
    dir.join(format!("{base_name}.{extension}{:02}", index + 1))
}

/// Upper bound of the sections a version 2 segment carries after its chunk
/// payload: sector data descriptor, table, hash sections and final section.
fn v2_tail_len(entries: usize) -> usize {
    let table = 48 + entries * 16;
    V2_DESCRIPTOR_LEN
        + table
        + V2_DESCRIPTOR_LEN
        + (V2_DESCRIPTOR_LEN + 32)
        + (V2_DESCRIPTOR_LEN + 32)
        + V2_DESCRIPTOR_LEN
}

/// A version 2 sector table: header, 12-byte padding, entries, footer checksum
/// and 12-byte padding.
fn v2_table_payload(first_chunk: u64, entries: &[(u64, u32, u32)]) -> Vec<u8> {
    let mut table = Vec::with_capacity(48 + entries.len() * 16);
    table.extend_from_slice(&first_chunk.to_le_bytes());
    table.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());
    let header_checksum = adler32(&table);
    table.extend_from_slice(&header_checksum.to_le_bytes());
    table.extend_from_slice(&[0u8; 12]);
    let entries_start = table.len();
    for (offset, size, flags) in entries {
        table.extend_from_slice(&offset.to_le_bytes());
        table.extend_from_slice(&size.to_le_bytes());
        table.extend_from_slice(&flags.to_le_bytes());
    }
    let footer_checksum = adler32(&table[entries_start..]);
    table.extend_from_slice(&footer_checksum.to_le_bytes());
    table.extend_from_slice(&[0u8; 12]);
    table
}

fn v2_md5_payload(md5: &[u8; 16]) -> Vec<u8> {
    let mut data = md5.to_vec();
    data.extend_from_slice(&adler32(md5).to_le_bytes());
    data
}

fn v2_sha1_payload(sha1: &[u8; 20]) -> Vec<u8> {
    let mut data = sha1.to_vec();
    data.extend_from_slice(&adler32(sha1).to_le_bytes());
    data
}

/// Compress one chunk for EWF2, keeping it stored with a checksum when
/// compression does not make it smaller.
fn store_v2_chunk(chunk: &[u8]) -> (Vec<u8>, u32) {
    let compressed = bzip2_compress(chunk);
    if compressed.len() < chunk.len() + CHUNK_CHECKSUM_LEN {
        (compressed, V2_CHUNK_COMPRESSED)
    } else {
        let mut stored = Vec::with_capacity(chunk.len() + CHUNK_CHECKSUM_LEN);
        stored.extend_from_slice(chunk);
        stored.extend_from_slice(&adler32(chunk).to_le_bytes());
        (stored, V2_CHUNK_CHECKSUMED)
    }
}

fn bzip2_compress(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    encoder
        .write_all(data)
        .expect("compressing into memory cannot fail");
    encoder
        .finish()
        .expect("compressing into memory cannot fail")
}

/// The serialized object string shared by device information and case data.
fn serialized_object_text(identifiers: &[&str], values: &[String]) -> String {
    format!(
        "1\nmain\n{}\n{}\n\n",
        identifiers.join("\t"),
        values.join("\t")
    )
}

fn v2_device_information_text(
    metadata: &EwfMetadata,
    sector_count: u64,
    bytes_per_sector: u32,
) -> String {
    let identifiers = ["sn", "md", "lb", "ts", "dt", "bp", "ph"];
    let values = [
        metadata.serial.clone().unwrap_or_default(),
        metadata.model.clone().unwrap_or_default(),
        String::new(),
        sector_count.to_string(),
        "f".to_string(),
        bytes_per_sector.to_string(),
        "1".to_string(),
    ];
    serialized_object_text(&identifiers, &values)
}

fn v2_case_data_text(metadata: &EwfMetadata, chunk_count: u64, sectors_per_chunk: u32) -> String {
    let timestamp = metadata
        .acquisition_date
        .as_deref()
        .and_then(timestamp_from_text)
        .map(|seconds| seconds.to_string())
        .unwrap_or_default();
    let identifiers = [
        "nm", "cn", "en", "ex", "nt", "av", "os", "tt", "at", "tb", "cp", "sb", "gr", "wb",
    ];
    let values = [
        sanitize_header_value(metadata.description.as_deref().unwrap_or("")),
        sanitize_header_value(metadata.case_number.as_deref().unwrap_or("")),
        sanitize_header_value(metadata.evidence_number.as_deref().unwrap_or("")),
        sanitize_header_value(metadata.examiner.as_deref().unwrap_or("")),
        sanitize_header_value(metadata.notes.as_deref().unwrap_or("")),
        "HexCraft".to_string(),
        String::new(),
        timestamp.clone(),
        timestamp,
        chunk_count.to_string(),
        V2_COMPRESSION_BZIP2.to_string(),
        sectors_per_chunk.to_string(),
        "1".to_string(),
        "0".to_string(),
    ];
    serialized_object_text(&identifiers, &values)
}

/// A set identifier derived from the media MD5, with version 4 GUID bits.
fn guid_from_md5(md5: &[u8; 16]) -> [u8; 16] {
    let mut guid = *md5;
    guid[6] = (guid[6] & 0x0f) | 0x40;
    guid[8] = (guid[8] & 0x3f) | 0x80;
    guid
}

/// Fill `size` bytes with a repeating 64-bit pattern.
fn pattern_fill(pattern: u64, size: usize) -> Vec<u8> {
    let bytes = pattern.to_le_bytes();
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let take = (size - out.len()).min(bytes.len());
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

/// Feed `len` zero bytes to `hasher` from a reusable buffer.
fn update_zeros(hasher: &mut Md5, len: usize, zeros: &[u8]) {
    let mut remaining = len;
    while remaining > 0 && !zeros.is_empty() {
        let take = remaining.min(zeros.len());
        hasher.update(&zeros[..take]);
        remaining -= take;
    }
}

/// Seconds since the Unix epoch for `YYYY M D H M S` (UTC) or a decimal
/// timestamp.
fn timestamp_from_text(text: &str) -> Option<u32> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    if parts.len() == 1 {
        return parts[0].parse().ok();
    }
    if parts.len() != 6 {
        return None;
    }
    let year: i64 = parts[0].parse().ok()?;
    let month: u32 = parts[1].parse().ok()?;
    let day: u32 = parts[2].parse().ok()?;
    let hour: u32 = parts[3].parse().ok()?;
    let minute: u32 = parts[4].parse().ok()?;
    let second: u32 = parts[5].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour * 3600 + minute * 60 + second))?;
    u32::try_from(seconds).ok()
}

/// Render epoch seconds as `YYYY M D H M S` in UTC, the form the reader's
/// metadata uses for EWF1 acquisition dates.
fn timestamp_to_text(seconds: u32) -> String {
    let days = i64::from(seconds / 86_400);
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year} {month} {day} {} {} {}",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's
/// algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = i64::from((month + 9) % 12);
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The proleptic Gregorian date of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Write `input` as a complete E01 set starting at `path` (`.E01`, then
/// `.E02`, ... when the set needs more than one segment).
pub fn export_to_file(input: &[u8], metadata: EwfMetadata, path: &Path) -> io::Result<()> {
    let mut writer = EwfWriter::new(metadata);
    writer.write(input);
    let segments = writer.finish();
    for (index, segment) in segments.iter().enumerate() {
        crate::fileio::write_file(numbered_path(path, index), segment)?;
    }
    Ok(())
}

/// The path of segment `offset` after `path`, bumping trailing digits so
/// `image.E01` becomes `image.E02`, and appending a number when there are none.
fn numbered_path(path: &Path, offset: usize) -> PathBuf {
    if offset == 0 {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.E01");
    let split = name
        .rfind(|character: char| !character.is_ascii_digit())
        .map_or(0, |index| index + 1);
    let (prefix, digits) = name.split_at(split);
    if digits.is_empty() {
        return parent.join(format!("{name}.{offset}"));
    }
    let number: u128 = digits.parse().unwrap_or(1);
    let width = digits.len();
    parent.join(format!(
        "{prefix}{:0width$}",
        number + offset as u128,
        width = width
    ))
}

/// The 13-byte version 1 segment header for segment `number`.
fn v1_segment_header(number: u16) -> Vec<u8> {
    let mut header = V1_SIGNATURE.to_vec();
    header.push(0x01);
    header.extend_from_slice(&number.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header
}

/// The `encryption` section text: the serialized field set the reader parses.
fn encryption_section_text(info: &EwfEncryption) -> Vec<u8> {
    serialized_object_text(
        &["mode", "hash", "iterations", "salt", "iv", "verify"],
        &[
            ENCRYPTION_MODE.to_string(),
            info.hash.clone(),
            info.iterations.to_string(),
            crate::checksums::to_hex(&info.salt),
            crate::checksums::to_hex(&info.iv),
            crate::checksums::to_hex(&info.verifier),
        ],
    )
    .into_bytes()
}

/// Fill `buffer` from the operating system's random device.
fn random_bytes(buffer: &mut [u8]) -> io::Result<()> {
    use std::io::Read as _;
    std::fs::File::open("/dev/urandom")?.read_exact(buffer)
}

/// Append a section descriptor with `next` and `size` already known.
fn write_section_descriptor(data: &mut Vec<u8>, kind: &str, next: u64, size: u64) {
    debug_assert!(kind.len() <= 16);
    let mut descriptor = [0u8; SECTION_DESCRIPTOR_LEN];
    descriptor[..kind.len()].copy_from_slice(kind.as_bytes());
    descriptor[16..24].copy_from_slice(&next.to_le_bytes());
    descriptor[24..32].copy_from_slice(&size.to_le_bytes());
    let checksum = adler32(&descriptor[..72]);
    descriptor[72..76].copy_from_slice(&checksum.to_le_bytes());
    data.extend_from_slice(&descriptor);
}

/// Fill in a descriptor whose section size was only known later.
fn patch_section_descriptor(data: &mut [u8], at: usize, next: u64, size: u64) {
    let descriptor = &mut data[at..at + SECTION_DESCRIPTOR_LEN];
    descriptor[16..24].copy_from_slice(&next.to_le_bytes());
    descriptor[24..32].copy_from_slice(&size.to_le_bytes());
    let checksum = adler32(&descriptor[..72]);
    descriptor[72..76].copy_from_slice(&checksum.to_le_bytes());
}

/// Append a complete section.
fn append_section(data: &mut Vec<u8>, kind: &str, payload: &[u8]) {
    let start = data.len();
    let size = SECTION_DESCRIPTOR_LEN + payload.len();
    write_section_descriptor(data, kind, (start + size) as u64, size as u64);
    data.extend_from_slice(payload);
}

/// Append a final section, whose next offset points at itself.
fn append_final_section(data: &mut Vec<u8>, kind: &str) {
    let start = data.len();
    write_section_descriptor(data, kind, start as u64, 0);
}

/// Upper bound of everything a segment carries after its chunk data: two
/// tables, the final descriptor and, on the last segment, hash and digest.
fn segment_tail_len(entries: usize) -> usize {
    let table = SECTION_DESCRIPTOR_LEN + 24 + entries * 4 + 4;
    2 * table
        + SECTION_DESCRIPTOR_LEN
        + (SECTION_DESCRIPTOR_LEN + 36)
        + (SECTION_DESCRIPTOR_LEN + 80)
}

/// Append a chunk table section (offsets are absolute, base offset zero).
fn append_table_section(data: &mut Vec<u8>, kind: &str, entries: &[u32]) {
    let mut table = Vec::with_capacity(24 + entries.len() * 4 + 4);
    table.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());
    table.extend_from_slice(&0u64.to_le_bytes());
    table.extend_from_slice(&0u32.to_le_bytes());
    let header_checksum = adler32(&table);
    table.extend_from_slice(&header_checksum.to_le_bytes());
    let entries_start = table.len();
    for entry in entries {
        table.extend_from_slice(&entry.to_le_bytes());
    }
    let entries_checksum = adler32(&table[entries_start..]);
    table.extend_from_slice(&entries_checksum.to_le_bytes());
    append_section(data, kind, &table);
}

/// The media geometry declared by the volume section.
///
/// Whole-sector media uses the conventional 512-byte sectors. An exact byte
/// length that is not a whole number of sectors is declared with one-byte
/// sectors, so a reader recovers the length unchanged instead of rounding it.
fn sector_geometry(data_length: u64) -> (u32, u32, u64) {
    if data_length.is_multiple_of(SECTOR_SIZE) {
        (
            SECTOR_SIZE as u32,
            (CHUNK_SIZE as u64 / SECTOR_SIZE) as u32,
            data_length / SECTOR_SIZE,
        )
    } else {
        (1, CHUNK_SIZE as u32, data_length)
    }
}

/// Fill the volume section in place once the media is complete.
fn patch_volume(data: &mut [u8], start: usize, chunk_count: u64, data_length: u64, md5: &[u8; 16]) {
    let (bytes_per_sector, sectors_per_chunk, sector_count) = sector_geometry(data_length);
    let volume = &mut data[start..start + VOLUME_E01_LEN];
    volume.fill(0);
    volume[0] = 1; // fixed media
    volume[4..8].copy_from_slice(&(chunk_count.min(u32::MAX as u64) as u32).to_le_bytes());
    volume[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
    volume[12..16].copy_from_slice(&bytes_per_sector.to_le_bytes());
    volume[16..24].copy_from_slice(&sector_count.to_le_bytes());
    volume[36] = 1; // image file
    volume[52] = 0; // no compression
    volume[64..80].copy_from_slice(&guid_from_md5(md5));
    let checksum = adler32(&volume[..1048]);
    volume[1048..1052].copy_from_slice(&checksum.to_le_bytes());
}

/// The tab-separated header text the reader parses: category count, `main`,
/// identifiers and their values.
fn header_text(metadata: &EwfMetadata) -> String {
    let fields = [
        ("c", &metadata.case_number),
        ("n", &metadata.evidence_number),
        ("e", &metadata.examiner),
        ("t", &metadata.notes),
        ("a", &metadata.description),
        ("md", &metadata.model),
        ("sn", &metadata.serial),
        ("m", &metadata.acquisition_date),
    ];
    let identifiers: Vec<&str> = fields.iter().map(|(identifier, _)| *identifier).collect();
    let values: Vec<String> = fields
        .iter()
        .map(|(_, value)| sanitize_header_value(value.as_deref().unwrap_or("")))
        .collect();
    format!(
        "1\nmain\n{}\n{}\n",
        identifiers.join("\t"),
        values.join("\t")
    )
}

/// Header values are tab-separated lines, so their separators become spaces.
fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .map(|character| match character {
            '\t' | '\n' | '\r' => ' ',
            other => other,
        })
        .collect()
}

/// UTF-16LE with a byte order mark, the encoding of header2.
fn utf16le(text: &str) -> Vec<u8> {
    let mut out = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// A valid zlib stream made of stored DEFLATE blocks.
fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut remaining = data;
    loop {
        let take = remaining.len().min(0xffff);
        let last = take == remaining.len();
        out.push(u8::from(last));
        let len = take as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(&remaining[..take]);
        remaining = &remaining[take..];
        if last {
            break;
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

/// Hash section: MD5, 16 reserved bytes and the header checksum.
fn hash_section(md5: &[u8; 16]) -> Vec<u8> {
    let mut data = vec![0u8; 36];
    data[..16].copy_from_slice(md5);
    let checksum = adler32(&data[..32]);
    data[32..36].copy_from_slice(&checksum.to_le_bytes());
    data
}

/// Digest section: MD5, SHA1, padding and the header checksum.
fn digest_section(md5: &[u8; 16], sha1: &[u8; 20]) -> Vec<u8> {
    let mut data = vec![0u8; 80];
    data[..16].copy_from_slice(md5);
    data[16..36].copy_from_slice(sha1);
    let checksum = adler32(&data[..76]);
    data[76..80].copy_from_slice(&checksum.to_le_bytes());
    data
}
