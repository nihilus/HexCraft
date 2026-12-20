//! VeraCrypt / TrueCrypt volume header parsing and sector decryption.
//!
//! A VeraCrypt (or legacy TrueCrypt) volume starts with a 512-byte header
//! (or a backup header at the end of the volume). The header is encrypted
//! with XTS using a header key derived from the password; after decryption it
//! begins with the ASCII magic `VERA` (VeraCrypt) or `TRUE` (TrueCrypt),
//! followed by the header version, minimum program version, CRC-32 of the
//! embedded key material, volume sizes and flags. The embedded master key
//! material (256 bytes at offset 192) is the data-area XTS key.
//!
//! This module parses a decrypted header and decrypts data sectors with the
//! embedded master key. Password-based key derivation is exposed as a hook
//! (`HeaderKeyDeriver`) so callers can supply a PBKDF2/HMAC implementation
//! for the hash algorithm used by the volume (SHA-512, Whirlpool, BLAKE2s-256
//! or Streebog in VeraCrypt; RIPEMD-160/SHA-512/Whirlpool in TrueCrypt).
//!
//! Cipher cascades: the data area is encrypted with one cipher or a cascade
//! of up to three, each in XTS mode with its own key pair. A cascade name
//! lists the ciphers from the outermost layer to the innermost
//! (`AES-Twofish-Serpent` encrypts with Serpent first, then Twofish, and
//! finally AES), so decryption applies them in name order and encryption in
//! reverse. The 256-byte key area holds every primary (data) key followed by
//! every secondary (tweak) key, each group in VeraCrypt's internal order,
//! which is the reverse of the display name. A volume header stores no
//! cipher identifier: as VeraCrypt does when mounting, a caller tries the
//! cascades in [`Cascade::ALL`] until one produces a valid header or a
//! recognizable data sector, or selects one by name with
//! [`Cascade::from_name`].
//!
//! Hidden volumes: a volume may also carry a hidden volume inside the outer
//! volume's encrypted area. Its header sits at [`HIDDEN_HEADER_OFFSET`] (and
//! its backup at [`hidden_backup_header_offset`]), encrypted with the hidden
//! volume's own password. A header is a hidden-volume header when its
//! `hidden_volume_size` field is non-zero; for a hidden header that field,
//! `volume_size` and `encrypted_area_size` are the hidden data-area size,
//! and `encrypted_area_start` is the absolute file offset of the hidden
//! data area, inside the outer encrypted area. Hidden data units are
//! numbered from [`HIDDEN_DATA_UNIT_BASE`] at the hidden area start; the
//! outer volume keeps this module's existing 0-based numbering.

use crate::luks::{LuksError, aes_xts_decrypt, aes_xts_decrypt_with_tweak};
use std::fmt;
use std::io::{Read, Seek, SeekFrom};

/// VeraCrypt header magic.
pub const MAGIC_VERA: &[u8; 4] = b"VERA";
/// TrueCrypt header magic.
pub const MAGIC_TRUE: &[u8; 4] = b"TRUE";
/// Size of one volume header on disk, in bytes (salt included).
pub const HEADER_SIZE: usize = 512;
/// Offset of the embedded master key material inside a decrypted header.
pub const MASTER_KEY_OFFSET: usize = 192;
/// Size of the embedded master key material, in bytes.
pub const MASTER_KEY_SIZE: usize = 256;
/// Salt size at the start of an encrypted header.
pub const SALT_SIZE: usize = 64;
/// Size of the encrypted part of a header: everything after the salt.
pub const ENCRYPTED_HEADER_SIZE: usize = HEADER_SIZE - SALT_SIZE;
/// Length of the XTS header key VeraCrypt derives.
pub const HEADER_KEY_SIZE: usize = 64;
/// PBKDF2 iterations for a volume made by VeraCrypt with PIM 0 (non-system).
pub const ITERATIONS_VERACRYPT: u32 = 500_000;
/// PBKDF2 iterations for a system-encryption volume with PIM 0.
pub const ITERATIONS_VERACRYPT_SYSTEM: u32 = 200_000;
/// PBKDF2 iterations for a volume made by TrueCrypt (non-system).
pub const ITERATIONS_TRUECRYPT: u32 = 2_000;
/// PBKDF2 iterations for a system volume made by TrueCrypt.
pub const ITERATIONS_TRUECRYPT_SYSTEM: u32 = 1_000;
/// Base iterations for a volume with a non-zero PIM.
pub const ITERATIONS_PIM_BASE: u32 = 15_000;
/// Extra iterations per PIM unit.
pub const ITERATIONS_PIM_STEP: u32 = 1_000;
/// Size of one reserved header area, in bytes.
pub const HEADER_AREA_SIZE: u64 = 64 * 1024;
/// Offset of the hidden volume's primary header.
pub const HIDDEN_HEADER_OFFSET: u64 = HEADER_AREA_SIZE;
/// Data-unit number of a hidden volume's first data unit.
pub const HIDDEN_DATA_UNIT_BASE: u64 = 1;
/// Offset where a standard volume's data area starts.
pub const VOLUME_DATA_OFFSET: u64 = 2 * HEADER_AREA_SIZE;
/// Total space reserved for the four headers (primary and backup, normal and
/// hidden) at the start and end of a volume.
pub const TOTAL_VOLUME_HEADERS_SIZE: u64 = 4 * HEADER_AREA_SIZE;
/// Offset of the header CRC-32 inside the decrypted header region.
pub const HEADER_CRC_OFFSET: usize = 188;

/// Offset of a normal volume's backup header at the end of a volume.
pub fn backup_header_offset(volume_size: u64) -> u64 {
    volume_size.saturating_sub(2 * HEADER_AREA_SIZE)
}

/// Offset of a hidden volume's backup header at the end of a volume.
pub fn hidden_backup_header_offset(volume_size: u64) -> u64 {
    volume_size.saturating_sub(HEADER_AREA_SIZE)
}

/// A parsed (decrypted) VeraCrypt/TrueCrypt volume header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VeraCryptHeader {
    /// `VERA` for VeraCrypt, `TRUE` for TrueCrypt.
    pub magic: [u8; 4],
    /// Header format version (5 for current VeraCrypt, 1-5 for TrueCrypt).
    pub version: u16,
    /// Minimum program version required to open the volume.
    pub min_program_version: u16,
    /// CRC-32 stored in the header over the master key material.
    pub key_area_crc32: u32,
    /// Volume creation time (reserved in modern headers).
    pub volume_create_time: u64,
    /// Header creation time (reserved in modern headers).
    pub header_create_time: u64,
    /// Hidden volume size in bytes, or 0.
    pub hidden_volume_size: u64,
    /// Normal volume size in bytes.
    pub volume_size: u64,
    /// Byte offset of the encrypted data area.
    pub encrypted_area_start: u64,
    /// Size of the encrypted data area in bytes.
    pub encrypted_area_size: u64,
    /// Flags (bit 0: system encryption, bit 1: non-system in-place).
    pub flags: u32,
    /// Sector size in bytes.
    pub sector_size: u32,
    /// Header CRC-32 stored in the header (checked from version 4 on).
    pub header_crc32: u32,
    /// CRC-32 computed over the header fields.
    pub computed_header_crc32: u32,
    /// Master key material (data key || tweak key for XTS).
    pub master_key_material: [u8; MASTER_KEY_SIZE],
}

impl VeraCryptHeader {
    /// True when the header magic is VeraCrypt.
    pub fn is_veracrypt(&self) -> bool {
        &self.magic == MAGIC_VERA
    }

    /// True when the header magic is TrueCrypt.
    pub fn is_truecrypt(&self) -> bool {
        &self.magic == MAGIC_TRUE
    }

    /// True when this is a hidden volume's header, marked by a non-zero
    /// `hidden_volume_size` (the rule VeraCrypt itself uses).
    pub fn is_hidden(&self) -> bool {
        self.hidden_volume_size != 0
    }

    /// Whether the stored header CRC matches the computed one.
    pub fn header_crc_ok(&self) -> bool {
        self.header_crc32 == self.computed_header_crc32
    }

    /// True when the two halves of the XTS key are identical, which makes
    /// the volume's master key weak (VeraCrypt reports this as vulnerable).
    pub fn is_xts_key_vulnerable(&self, key_bytes: usize) -> bool {
        match self.xts_key(key_bytes) {
            Some(key) => {
                let (data, tweak) = key.split_at(key.len() / 2);
                data == tweak
            }
            None => false,
        }
    }

    /// The XTS master key for a given cipher key size (16/32 bytes per half).
    /// Returns `None` when `key_bytes` is not 32 or 64.
    pub fn xts_key(&self, key_bytes: usize) -> Option<&[u8]> {
        if key_bytes != 32 && key_bytes != 64 {
            return None;
        }
        // master key material is laid out as primary key then secondary key,
        // each up to 32 bytes, for the total cipher key size.
        // For AES-XTS-256 the key is 64 bytes: 32 data + 32 tweak.
        // For AES-XTS-128 the key is 32 bytes: 16 data + 16 tweak.
        if MASTER_KEY_SIZE < key_bytes {
            return None;
        }
        Some(&self.master_key_material[..key_bytes])
    }
}

/// Errors from VeraCrypt header parsing/decryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VeraCryptError {
    TooShort {
        expected: usize,
        actual: usize,
    },
    BadMagic,
    UnsupportedVersion(u16),
    BadChecksum {
        expected: u32,
        actual: u32,
    },
    BadHeaderChecksum {
        expected: u32,
        actual: u32,
    },
    InvalidKeySize(usize),
    Crypto(LuksError),
    InvalidArgument(String),
    /// No password in the list opened the volume.
    NoMatchingPassword,
    /// A read or seek on the underlying source failed.
    Io(String),
    /// A read goes past the end of the encrypted area.
    ReadPastEnd {
        offset: u64,
        requested: u64,
        available: u64,
    },
    /// A read is larger than the configured cap.
    ReadTooLarge {
        requested: usize,
        limit: usize,
    },
    /// The hidden volume's declared size does not fit: it exceeds its own
    /// encrypted area, the outer volume's encrypted area, or the source.
    /// `available` is the size the violated bound leaves for the hidden area.
    HiddenVolumeOverflow {
        hidden_volume_size: u64,
        available: u64,
    },
}

impl fmt::Display for VeraCryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { expected, actual } => {
                write!(
                    f,
                    "VeraCrypt header too short: need {expected} bytes, got {actual}"
                )
            }
            Self::BadMagic => write!(f, "not a VeraCrypt/TrueCrypt header (bad magic)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported VeraCrypt header version {v}"),
            Self::BadChecksum { expected, actual } => write!(
                f,
                "VeraCrypt header key-area CRC mismatch: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::BadHeaderChecksum { expected, actual } => write!(
                f,
                "VeraCrypt header CRC mismatch: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::InvalidKeySize(n) => write!(f, "invalid VeraCrypt key size {n}"),
            Self::Crypto(e) => write!(f, "VeraCrypt crypto error: {e}"),
            Self::InvalidArgument(m) => write!(f, "invalid VeraCrypt argument: {m}"),
            Self::NoMatchingPassword => write!(f, "no password opened the VeraCrypt volume"),
            Self::Io(message) => write!(f, "VeraCrypt source I/O error: {message}"),
            Self::ReadPastEnd {
                offset,
                requested,
                available,
            } => write!(
                f,
                "VeraCrypt read of {requested} bytes at {offset} is past the encrypted area ({available} bytes)"
            ),
            Self::ReadTooLarge { requested, limit } => write!(
                f,
                "VeraCrypt read of {requested} bytes exceeds the {limit}-byte cap"
            ),
            Self::HiddenVolumeOverflow {
                hidden_volume_size,
                available,
            } => write!(
                f,
                "VeraCrypt hidden volume of {hidden_volume_size} bytes does not fit in the {available} bytes available"
            ),
        }
    }
}

impl std::error::Error for VeraCryptError {}

impl From<std::io::Error> for VeraCryptError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl From<LuksError> for VeraCryptError {
    fn from(value: LuksError) -> Self {
        Self::Crypto(value)
    }
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, VeraCryptError> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .ok_or(VeraCryptError::TooShort {
            expected: off + 2,
            actual: buf.len(),
        })?
        .try_into()
        .unwrap();
    Ok(u16::from_be_bytes(bytes))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, VeraCryptError> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or(VeraCryptError::TooShort {
            expected: off + 4,
            actual: buf.len(),
        })?
        .try_into()
        .unwrap();
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(buf: &[u8], off: usize) -> Result<u64, VeraCryptError> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or(VeraCryptError::TooShort {
            expected: off + 8,
            actual: buf.len(),
        })?
        .try_into()
        .unwrap();
    Ok(u64::from_be_bytes(bytes))
}

/// Parse the decrypted part of a VeraCrypt/TrueCrypt header.
///
/// `header` is the 448-byte region that followed the salt and was decrypted
/// with XTS data unit 0; it begins with the volume magic.
pub fn parse_decrypted_header(header: &[u8]) -> Result<VeraCryptHeader, VeraCryptError> {
    let needed = MASTER_KEY_OFFSET + MASTER_KEY_SIZE;
    if header.len() < needed {
        return Err(VeraCryptError::TooShort {
            expected: needed,
            actual: header.len(),
        });
    }
    let magic: [u8; 4] = header[0..4].try_into().unwrap();
    if &magic != MAGIC_VERA && &magic != MAGIC_TRUE {
        return Err(VeraCryptError::BadMagic);
    }
    let version = read_u16_be(header, 4)?;
    let min_program_version = read_u16_be(header, 6)?;
    let key_area_crc32 = read_u32_be(header, 8)?;
    let volume_create_time = read_u64_be(header, 12)?;
    let header_create_time = read_u64_be(header, 20)?;
    let hidden_volume_size = read_u64_be(header, 28)?;
    let volume_size = read_u64_be(header, 36)?;
    let encrypted_area_start = read_u64_be(header, 44)?;
    let encrypted_area_size = read_u64_be(header, 52)?;
    let flags = read_u32_be(header, 60)?;
    let mut sector_size = read_u32_be(header, 64)?;
    if version < 5 {
        sector_size = 512;
    }
    let header_crc32 = read_u32_be(header, HEADER_CRC_OFFSET)?;
    let computed_header_crc32 = crc32_ieee(&header[..HEADER_CRC_OFFSET]);
    if version >= 4 && header_crc32 != computed_header_crc32 {
        return Err(VeraCryptError::BadHeaderChecksum {
            expected: header_crc32,
            actual: computed_header_crc32,
        });
    }

    let mut master_key_material = [0u8; MASTER_KEY_SIZE];
    master_key_material
        .copy_from_slice(&header[MASTER_KEY_OFFSET..MASTER_KEY_OFFSET + MASTER_KEY_SIZE]);

    // Verify key area CRC over the master key material (bytes 192..448).
    let actual_crc = crc32_ieee(&header[MASTER_KEY_OFFSET..MASTER_KEY_OFFSET + MASTER_KEY_SIZE]);
    if actual_crc != key_area_crc32 {
        return Err(VeraCryptError::BadChecksum {
            expected: key_area_crc32,
            actual: actual_crc,
        });
    }

    Ok(VeraCryptHeader {
        magic,
        version,
        min_program_version,
        key_area_crc32,
        volume_create_time,
        header_create_time,
        hidden_volume_size,
        volume_size,
        encrypted_area_start,
        encrypted_area_size,
        flags,
        sector_size,
        header_crc32,
        computed_header_crc32,
        master_key_material,
    })
}

/// Decrypt an encrypted volume header with an already-derived XTS header key.
///
/// `encrypted_header` is the on-disk 512-byte header: a 64-byte salt
/// followed by 448 encrypted bytes. `header_key` must be 32 bytes
/// (AES-128-XTS) or 64 bytes (AES-256-XTS). The encrypted region is XTS data
/// unit 0.
pub fn decrypt_header(
    encrypted_header: &[u8],
    header_key: &[u8],
) -> Result<VeraCryptHeader, VeraCryptError> {
    if encrypted_header.len() < HEADER_SIZE {
        return Err(VeraCryptError::TooShort {
            expected: HEADER_SIZE,
            actual: encrypted_header.len(),
        });
    }
    if header_key.len() != 32 && header_key.len() != HEADER_KEY_SIZE {
        return Err(VeraCryptError::InvalidKeySize(header_key.len()));
    }
    let mut header = encrypted_header[SALT_SIZE..HEADER_SIZE].to_vec();
    aes_xts_decrypt_with_tweak(header_key, &[0u8; 16], &mut header)?;
    parse_decrypted_header(&header)
}

/// Decrypt an encrypted volume header with already-derived key material for
/// `cascade`.
///
/// The key material is the PBKDF2 output: every cipher's primary key followed
/// by every cipher's secondary key. The encrypted region is XTS data unit 0.
pub fn decrypt_header_with_cascade(
    encrypted_header: &[u8],
    key_material: &[u8],
    cascade: Cascade,
) -> Result<VeraCryptHeader, VeraCryptError> {
    if encrypted_header.len() < HEADER_SIZE {
        return Err(VeraCryptError::TooShort {
            expected: HEADER_SIZE,
            actual: encrypted_header.len(),
        });
    }
    let mut header = encrypted_header[SALT_SIZE..HEADER_SIZE].to_vec();
    cascade_crypt_material(key_material, cascade, 0, &mut header, true)?;
    parse_decrypted_header(&header)
}

/// Encrypt a decrypted header region into an on-disk 512-byte header.
///
/// `plain_header` is the 448-byte region that follows the salt (the output of
/// a header writer such as the layout parsed by [`parse_decrypted_header`]),
/// `salt` is the 64-byte salt, and `key_material` is the PBKDF2 output for
/// `cascade`. This is the inverse of [`decrypt_header_with_cascade`].
pub fn encrypt_header_with_cascade(
    plain_header: &[u8],
    salt: &[u8],
    key_material: &[u8],
    cascade: Cascade,
) -> Result<Vec<u8>, VeraCryptError> {
    if salt.len() != SALT_SIZE {
        return Err(VeraCryptError::InvalidArgument(format!(
            "the salt must be {SALT_SIZE} bytes, got {}",
            salt.len()
        )));
    }
    if plain_header.len() != ENCRYPTED_HEADER_SIZE {
        return Err(VeraCryptError::InvalidArgument(format!(
            "the plain header must be {ENCRYPTED_HEADER_SIZE} bytes, got {}",
            plain_header.len()
        )));
    }
    let mut header = plain_header.to_vec();
    cascade_crypt_material(key_material, cascade, 0, &mut header, false)?;
    let mut out = Vec::with_capacity(HEADER_SIZE);
    out.extend_from_slice(salt);
    out.extend_from_slice(&header);
    Ok(out)
}

/// Hash functions VeraCrypt and TrueCrypt derive header keys with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VeraCryptHash {
    /// SHA-512, the VeraCrypt default.
    Sha512,
    /// SHA-256.
    Sha256,
    /// RIPEMD-160, the TrueCrypt default.
    Ripemd160,
    /// Whirlpool.
    Whirlpool,
    /// BLAKE2s-256.
    Blake2s,
    /// Streebog (GOST R 34.11-2012) with a 256-bit digest.
    Streebog256,
    /// Streebog (GOST R 34.11-2012) with a 512-bit digest.
    Streebog512,
}

impl VeraCryptHash {
    /// Every supported hash, in the order `open_header` tries them.
    pub const ALL: [VeraCryptHash; 7] = [
        VeraCryptHash::Sha512,
        VeraCryptHash::Sha256,
        VeraCryptHash::Ripemd160,
        VeraCryptHash::Whirlpool,
        VeraCryptHash::Blake2s,
        VeraCryptHash::Streebog256,
        VeraCryptHash::Streebog512,
    ];

    /// A human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
            Self::Sha256 => "sha256",
            Self::Ripemd160 => "ripemd160",
            Self::Whirlpool => "whirlpool",
            Self::Blake2s => "blake2s-256",
            Self::Streebog256 => "streebog-256",
            Self::Streebog512 => "streebog-512",
        }
    }
}

/// PBKDF2 iteration count for a volume.
///
/// `pim` is VeraCrypt's Personal Iterations Multiplier (0 when unset),
/// `system` is true for system-partition encryption and `truecrypt` for a
/// volume made by TrueCrypt.
pub fn header_iterations(pim: u32, system: bool, truecrypt: bool) -> u32 {
    if pim > 0 {
        return ITERATIONS_PIM_BASE.saturating_add(pim.saturating_mul(ITERATIONS_PIM_STEP));
    }
    match (system, truecrypt) {
        (true, true) => ITERATIONS_TRUECRYPT_SYSTEM,
        (true, false) => ITERATIONS_VERACRYPT_SYSTEM,
        (false, true) => ITERATIONS_TRUECRYPT,
        (false, false) => ITERATIONS_VERACRYPT,
    }
}

// ---------------------------------------------------------------------------
// Whirlpool
// ---------------------------------------------------------------------------

const WHIRLPOOL_BLOCK_BYTES: usize = 64;
/// Circulant row of Whirlpool's diffusion matrix.
const WHIRLPOOL_MDS: [u8; 8] = [1, 1, 4, 1, 8, 5, 2, 9];
// ISO/IEC 10118-3 substitution, as used by TrueCrypt and VeraCrypt.
const WHIRLPOOL_S: [u8; 256] = [
    24, 35, 198, 232, 135, 184, 1, 79, 54, 166, 210, 245, 121, 111, 145, 82, 96, 188, 155, 142,
    163, 12, 123, 53, 29, 224, 215, 194, 46, 75, 254, 87, 21, 119, 55, 229, 159, 240, 74, 218, 88,
    201, 41, 10, 177, 160, 107, 133, 189, 93, 16, 244, 203, 62, 5, 103, 228, 39, 65, 139, 167, 125,
    149, 216, 251, 238, 124, 102, 221, 23, 71, 158, 202, 45, 191, 7, 173, 90, 131, 51, 99, 2, 170,
    113, 200, 25, 73, 217, 242, 227, 91, 136, 154, 38, 50, 176, 233, 15, 213, 128, 190, 205, 52,
    72, 255, 122, 144, 95, 32, 104, 26, 174, 180, 84, 147, 34, 100, 241, 115, 18, 64, 8, 195, 236,
    219, 161, 141, 61, 151, 0, 207, 43, 118, 130, 214, 27, 181, 175, 106, 80, 69, 243, 48, 239, 63,
    85, 162, 234, 101, 186, 47, 192, 222, 28, 253, 77, 146, 117, 6, 138, 178, 230, 14, 31, 98, 212,
    168, 150, 249, 197, 37, 89, 132, 114, 57, 76, 94, 120, 56, 140, 209, 165, 226, 97, 179, 33,
    156, 30, 67, 199, 252, 4, 81, 153, 109, 13, 250, 223, 126, 36, 59, 171, 206, 17, 143, 78, 183,
    235, 60, 129, 148, 247, 185, 19, 44, 211, 231, 110, 196, 3, 86, 68, 127, 169, 42, 187, 193, 83,
    220, 11, 157, 108, 49, 116, 246, 70, 172, 137, 20, 225, 22, 58, 105, 9, 112, 182, 208, 237,
    204, 66, 152, 164, 40, 92, 248, 134,
];
const WHIRLPOOL_RC: [u64; 10] = [
    0x1823c6e887b8014f,
    0x36a6d2f5796f9152,
    0x60bc9b8ea30c7b35,
    0x1de0d7c22e4bfe57,
    0x157737e59ff04ada,
    0x58c9290ab1a06b85,
    0xbd5d10f4cb3e0567,
    0xe427418ba77d95d8,
    0xfbee7c66dd17479e,
    0xca2dbf07ad5a8333,
];

/// Multiply two bytes in GF(2^8) modulo x^8 + x^4 + x^3 + x^2 + 1.
fn whirlpool_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    product
}

/// One Whirlpool round: SubBytes, ShiftColumns and MixRows.
fn whirlpool_round(state: &[u64; 8]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (row, word) in out.iter_mut().enumerate() {
        let mut substituted = [0u8; 8];
        for (column, byte) in substituted.iter_mut().enumerate() {
            let source = state[(row + 8 - column) % 8];
            *byte = WHIRLPOOL_S[((source >> (56 - 8 * column)) & 0xff) as usize];
        }
        let mut value = 0u64;
        for column in 0..8 {
            let mut mixed = 0u8;
            for (index, byte) in substituted.iter().enumerate() {
                mixed ^= whirlpool_mul(WHIRLPOOL_MDS[(column + 8 - index) % 8], *byte);
            }
            value = (value << 8) | mixed as u64;
        }
        *word = value;
    }
    out
}

/// The Miyaguchi-Preneel compression `h = h ^ m ^ E_h(m)`.
fn whirlpool_compress(hash: &mut [u64; 8], block: &[u8]) {
    let mut message = [0u64; 8];
    for (word, chunk) in message.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_be_bytes(chunk.try_into().expect("an 8-byte word"));
    }
    let mut key = *hash;
    let mut state = [0u64; 8];
    for index in 0..8 {
        state[index] = message[index] ^ hash[index];
    }
    for constant in WHIRLPOOL_RC {
        key = whirlpool_round(&key);
        key[0] ^= constant;
        state = whirlpool_round(&state);
        for (value, key_word) in state.iter_mut().zip(&key) {
            *value ^= key_word;
        }
    }
    for ((value, state_word), message_word) in hash.iter_mut().zip(&state).zip(&message) {
        *value ^= state_word ^ message_word;
    }
}

/// Whirlpool (ISO/IEC 10118-3), the 512-bit hash TrueCrypt and VeraCrypt use.
pub fn whirlpool(data: &[u8]) -> [u8; 64] {
    let mut state = [0u64; 8];
    let mut blocks = data.chunks_exact(WHIRLPOOL_BLOCK_BYTES);
    for block in &mut blocks {
        whirlpool_compress(&mut state, block);
    }
    let remainder = blocks.remainder();
    let mut tail = [0u8; 2 * WHIRLPOOL_BLOCK_BYTES];
    tail[..remainder.len()].copy_from_slice(remainder);
    tail[remainder.len()] = 0x80;
    // The length field is 256 bits: only the low 128 bits can be nonzero.
    let tail_len = if remainder.len() < 32 {
        WHIRLPOOL_BLOCK_BYTES
    } else {
        2 * WHIRLPOOL_BLOCK_BYTES
    };
    let bit_length = (data.len() as u128).saturating_mul(8);
    tail[tail_len - 16..tail_len].copy_from_slice(&bit_length.to_be_bytes());
    for block in tail[..tail_len].chunks_exact(WHIRLPOOL_BLOCK_BYTES) {
        whirlpool_compress(&mut state, block);
    }
    let mut digest = [0u8; 64];
    for (chunk, word) in digest.chunks_exact_mut(8).zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

// ---------------------------------------------------------------------------
// BLAKE2s-256 (RFC 7693)
// ---------------------------------------------------------------------------

const BLAKE2S_BLOCK_BYTES: usize = 64;
const BLAKE2S_DIGEST_BYTES: usize = 32;
const BLAKE2S_ROUNDS: usize = 10;
const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];
const BLAKE2S_SIGMA: [[usize; 16]; BLAKE2S_ROUNDS] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[allow(clippy::too_many_arguments)]
fn blake2s_g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    let mut va = v[a];
    let mut vb = v[b];
    let mut vc = v[c];
    let mut vd = v[d];
    va = va.wrapping_add(vb).wrapping_add(x);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(12);
    va = va.wrapping_add(vb).wrapping_add(y);
    vd = (vd ^ va).rotate_right(8);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(7);
    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
}

fn blake2s_compress(
    state: &mut [u32; 8],
    block: &[u8; BLAKE2S_BLOCK_BYTES],
    byte_count: u64,
    last: bool,
) {
    let mut message = [0u32; 16];
    for (word, chunk) in message.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("a 4-byte word"));
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= byte_count as u32;
    v[13] ^= (byte_count >> 32) as u32;
    if last {
        v[14] = !v[14];
    }
    for sigma in &BLAKE2S_SIGMA {
        blake2s_g(&mut v, 0, 4, 8, 12, message[sigma[0]], message[sigma[1]]);
        blake2s_g(&mut v, 1, 5, 9, 13, message[sigma[2]], message[sigma[3]]);
        blake2s_g(&mut v, 2, 6, 10, 14, message[sigma[4]], message[sigma[5]]);
        blake2s_g(&mut v, 3, 7, 11, 15, message[sigma[6]], message[sigma[7]]);
        blake2s_g(&mut v, 0, 5, 10, 15, message[sigma[8]], message[sigma[9]]);
        blake2s_g(&mut v, 1, 6, 11, 12, message[sigma[10]], message[sigma[11]]);
        blake2s_g(&mut v, 2, 7, 8, 13, message[sigma[12]], message[sigma[13]]);
        blake2s_g(&mut v, 3, 4, 9, 14, message[sigma[14]], message[sigma[15]]);
    }
    for (word, (low, high)) in state.iter_mut().zip(v[..8].iter().zip(&v[8..])) {
        *word ^= low ^ high;
    }
}

/// BLAKE2s-256 (RFC 7693), the 256-bit hash VeraCrypt uses.
pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut state = BLAKE2S_IV;
    state[0] ^= 0x0101_0000 ^ BLAKE2S_DIGEST_BYTES as u32;
    let mut offset = 0usize;
    while data.len() - offset > BLAKE2S_BLOCK_BYTES {
        let block: [u8; BLAKE2S_BLOCK_BYTES] = data[offset..offset + BLAKE2S_BLOCK_BYTES]
            .try_into()
            .expect("a 64-byte block");
        offset += BLAKE2S_BLOCK_BYTES;
        blake2s_compress(&mut state, &block, offset as u64, false);
    }
    let remaining = data.len() - offset;
    let mut block = [0u8; BLAKE2S_BLOCK_BYTES];
    block[..remaining].copy_from_slice(&data[offset..]);
    blake2s_compress(&mut state, &block, data.len() as u64, true);
    let mut digest = [0u8; BLAKE2S_DIGEST_BYTES];
    for (chunk, word) in digest.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    digest
}

// ---------------------------------------------------------------------------
// Streebog (GOST R 34.11-2012)
// ---------------------------------------------------------------------------

const STREEBOG_BLOCK_BYTES: usize = 64;
const STREEBOG_512: [u64; 8] = [512, 0, 0, 0, 0, 0, 0, 0];
// Substitution Pi of GOST R 34.11-2012 (RFC 6986, section 6.2).
const STREEBOG_PI: [u8; 256] = [
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 233, 119, 240, 219,
    147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193, 249, 24, 101, 90, 226, 92, 239, 33, 129,
    28, 60, 66, 139, 1, 142, 79, 5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212,
    211, 31, 235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204, 181, 112,
    14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161, 150, 41, 16, 123, 154,
    199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198,
    128, 195, 189, 13, 87, 223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185,
    3, 224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 167, 151, 96, 115,
    30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 173, 69, 70, 146, 39, 94, 85, 47, 140, 163,
    165, 125, 105, 213, 149, 59, 7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217,
    231, 137, 225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 32, 113,
    103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 89, 166, 116, 210, 230, 244,
    180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
];
// Rows of the linear transform matrix A (RFC 6986, section 6.4).
const STREEBOG_A: [u64; 64] = [
    0x8e20faa72ba0b470,
    0x47107ddd9b505a38,
    0xad08b0e0c3282d1c,
    0xd8045870ef14980e,
    0x6c022c38f90a4c07,
    0x3601161cf205268d,
    0x1b8e0b0e798c13c8,
    0x83478b07b2468764,
    0xa011d380818e8f40,
    0x5086e740ce47c920,
    0x2843fd2067adea10,
    0x14aff010bdd87508,
    0x0ad97808d06cb404,
    0x05e23c0468365a02,
    0x8c711e02341b2d01,
    0x46b60f011a83988e,
    0x90dab52a387ae76f,
    0x486dd4151c3dfdb9,
    0x24b86a840e90f0d2,
    0x125c354207487869,
    0x092e94218d243cba,
    0x8a174a9ec8121e5d,
    0x4585254f64090fa0,
    0xaccc9ca9328a8950,
    0x9d4df05d5f661451,
    0xc0a878a0a1330aa6,
    0x60543c50de970553,
    0x302a1e286fc58ca7,
    0x18150f14b9ec46dd,
    0x0c84890ad27623e0,
    0x0642ca05693b9f70,
    0x0321658cba93c138,
    0x86275df09ce8aaa8,
    0x439da0784e745554,
    0xafc0503c273aa42a,
    0xd960281e9d1d5215,
    0xe230140fc0802984,
    0x71180a8960409a42,
    0xb60c05ca30204d21,
    0x5b068c651810a89e,
    0x456c34887a3805b9,
    0xac361a443d1c8cd2,
    0x561b0d22900e4669,
    0x2b838811480723ba,
    0x9bcf4486248d9f5d,
    0xc3e9224312c8c1a0,
    0xeffa11af0964ee50,
    0xf97d86d98a327728,
    0xe4fa2054a80b329c,
    0x727d102a548b194e,
    0x39b008152acb8227,
    0x9258048415eb419d,
    0x492c024284fbaec0,
    0xaa16012142f35760,
    0x550b8e9e21f7a530,
    0xa48b474f9ef5dc18,
    0x70a6a56e2440598e,
    0x3853dc371220a247,
    0x1ca76e95091051ad,
    0x0edd37c48a08a6d8,
    0x07e095624504536c,
    0x8d70c431ac02a736,
    0xc83862965601dd1b,
    0x641c314b2b8ee083,
];
// Iteration constants C[1..=12] (RFC 6986, section 6.5), least significant
// limb first.
const STREEBOG_C: [[u64; 8]; 12] = [
    [
        0xdd806559f2a64507,
        0x05767436cc744d23,
        0xa2422a08a460d315,
        0x4b7ce09192676901,
        0x714eb88d7585c4fc,
        0x2f6a76432e45d016,
        0xebcb2f81c0657c1f,
        0xb1085bda1ecadae9,
    ],
    [
        0xe679047021b19bb7,
        0x55dda21bd7cbcd56,
        0x5cb561c2db0aa7ca,
        0x9ab5176b12d69958,
        0x61d55e0f16b50131,
        0xf3feea720a232b98,
        0x4fe39d460f70b5d7,
        0x6fa3b58aa99d2f1a,
    ],
    [
        0x991e96f50aba0ab2,
        0xc2b6f443867adb31,
        0xc1c93a376062db09,
        0xd3e20fe490359eb1,
        0xf2ea7514b1297b7b,
        0x06f15e5f529c1f8b,
        0x0a39fc286a3d8435,
        0xf574dcac2bce2fc7,
    ],
    [
        0x220cbebc84e3d12e,
        0x3453eaa193e837f1,
        0xd8b71333935203be,
        0xa9d72c82ed03d675,
        0x9d721cad685e353f,
        0x488e857e335c3c7d,
        0xf948e1a05d71e4dd,
        0xef1fdfb3e81566d2,
    ],
    [
        0x601758fd7c6cfe57,
        0x7a56a27ea9ea63f5,
        0xdfff00b723271a16,
        0xbfcd1747253af5a3,
        0x359e35d7800fffbd,
        0x7f151c1f1686104a,
        0x9a3f410c6ca92363,
        0x4bea6bacad474799,
    ],
    [
        0xfa68407a46647d6e,
        0xbf71c57236904f35,
        0x0af21f66c2bec6b6,
        0xcffaa6b71c9ab7b4,
        0x187f9ab49af08ec6,
        0x2d66c4f95142a46c,
        0x6fa4c33b7a3039c0,
        0xae4faeae1d3ad3d9,
    ],
    [
        0x8886564d3a14d493,
        0x3517454ca23c4af3,
        0x06476983284a0504,
        0x0992abc52d822c37,
        0xd3473e33197a93c9,
        0x399ec6c7e6bf87c9,
        0x51ac86febf240954,
        0xf4c70e16eeaac5ec,
    ],
    [
        0xa47f0dd4bf02e71e,
        0x36acc2355951a8d9,
        0x69d18d2bd1a5c42f,
        0xf4892bcb929b0690,
        0x89b4443b4ddbc49a,
        0x4eb7f8719c36de1e,
        0x03e7aa020c6e4141,
        0x9b1f5b424d93c9a7,
    ],
    [
        0x7261445183235adb,
        0x0e38dc92cb1f2a60,
        0x7b2b8a9aa6079c54,
        0x800a440bdbb2ceb1,
        0x3cd955b7e00d0984,
        0x3a7d3a1b25894224,
        0x944c9ad8ec165fde,
        0x378f5a541631229b,
    ],
    [
        0x74b4c7fb98459ced,
        0x3698fad1153bb6c3,
        0x7a1e6c303b7652f4,
        0x9fe76702af69334b,
        0x1fffe18a1b336103,
        0x8941e71cff8a78db,
        0x382ae548b2e4f3f3,
        0xabbedea680056f52,
    ],
    [
        0x6bcaa4cd81f32d1b,
        0xdea2594ac06fd85d,
        0xefbacd1d7d476e98,
        0x8a1d71efea48b9ca,
        0x2001802114846679,
        0xd8fa6bbbebab0761,
        0x3002c6cd635afe94,
        0x7bcd9ed0efc889fb,
    ],
    [
        0x48bc924af11bd720,
        0xfaf417d5d9b21b99,
        0xe71da4aa88e12852,
        0x5d80ef9d1891cc86,
        0xf82012d430219f9b,
        0xcda43c32bcdf1d77,
        0xd21380b00449b17a,
        0x378ee767f11631ba,
    ],
];

fn streebog_tau(index: usize) -> usize {
    8 * (index % 8) + index / 8
}

/// The linear transform L on one 64-bit word: XOR of the matrix rows selected
/// by the word's bits, most significant bit first.
fn streebog_l(word: u64) -> u64 {
    let mut out = 0u64;
    for (row_index, row) in STREEBOG_A.iter().enumerate() {
        if (word >> (63 - row_index)) & 1 != 0 {
            out ^= row;
        }
    }
    out
}

fn streebog_xor(left: &[u64; 8], right: &[u64; 8]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for index in 0..8 {
        out[index] = left[index] ^ right[index];
    }
    out
}

/// Add two 512-bit numbers, least significant limb first.
fn streebog_add(accumulator: &mut [u64; 8], addend: &[u64; 8]) {
    let mut carry = 0u64;
    for index in 0..8 {
        let (sum, carry_a) = accumulator[index].overflowing_add(addend[index]);
        let (sum, carry_b) = sum.overflowing_add(carry);
        accumulator[index] = sum;
        carry = u64::from(carry_a || carry_b);
    }
}

/// The combined S, P and L transform.
fn streebog_lps(state: &[u64; 8]) -> [u64; 8] {
    let mut substituted = [0u8; 64];
    for (index, byte) in substituted.iter_mut().enumerate() {
        *byte = STREEBOG_PI[((state[index / 8] >> (8 * (index % 8))) & 0xff) as usize];
    }
    let mut permuted = [0u8; 64];
    for (index, byte) in substituted.iter().enumerate() {
        permuted[streebog_tau(index)] = *byte;
    }
    let mut out = [0u64; 8];
    for (word_index, word) in out.iter_mut().enumerate() {
        let mut value = 0u64;
        for byte_index in 0..8 {
            value |= (permuted[8 * word_index + byte_index] as u64) << (8 * byte_index);
        }
        *word = streebog_l(value);
    }
    out
}

fn streebog_words(block: &[u8; STREEBOG_BLOCK_BYTES]) -> [u64; 8] {
    let mut words = [0u64; 8];
    for (word, chunk) in words.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().expect("an 8-byte word"));
    }
    words
}

fn streebog_g(h: &mut [u64; 8], n: &[u64; 8], m: &[u64; 8]) {
    let mut key = streebog_lps(&streebog_xor(h, n));
    let mut data = streebog_lps(&streebog_xor(&key, m));
    for constant in &STREEBOG_C[..11] {
        key = streebog_lps(&streebog_xor(&key, constant));
        data = streebog_lps(&streebog_xor(&data, &key));
    }
    key = streebog_lps(&streebog_xor(&key, &STREEBOG_C[11]));
    let data = streebog_xor(&streebog_xor(&data, &key), h);
    *h = streebog_xor(&data, m);
}

fn streebog(data: &[u8], digest_size: usize) -> [u8; 64] {
    let mut h = if digest_size == 32 {
        [0x0101_0101_0101_0101; 8]
    } else {
        [0u64; 8]
    };
    let mut n = [0u64; 8];
    let mut sigma = [0u64; 8];
    let mut offset = 0usize;
    while data.len() - offset >= STREEBOG_BLOCK_BYTES {
        let block: [u8; STREEBOG_BLOCK_BYTES] = data[offset..offset + STREEBOG_BLOCK_BYTES]
            .try_into()
            .expect("a 64-byte block");
        let message = streebog_words(&block);
        streebog_g(&mut h, &n, &message);
        streebog_add(&mut n, &STREEBOG_512);
        streebog_add(&mut sigma, &message);
        offset += STREEBOG_BLOCK_BYTES;
    }
    let remainder = &data[offset..];
    let mut block = [0u8; STREEBOG_BLOCK_BYTES];
    block[..remainder.len()].copy_from_slice(remainder);
    block[remainder.len()] = 0x01;
    let message = streebog_words(&block);
    streebog_g(&mut h, &n, &message);
    let mut remainder_bits = [0u64; 8];
    remainder_bits[0] = (remainder.len() as u64) << 3;
    streebog_add(&mut n, &remainder_bits);
    streebog_add(&mut sigma, &message);
    let zero = [0u64; 8];
    streebog_g(&mut h, &zero, &n);
    streebog_g(&mut h, &zero, &sigma);
    let mut digest = [0u8; 64];
    for (chunk, word) in digest.chunks_exact_mut(8).zip(h) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    digest
}

/// Streebog (GOST R 34.11-2012) with a 256-bit digest.
pub fn streebog256(data: &[u8]) -> [u8; 32] {
    let digest = streebog(data, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[32..]);
    out
}

/// Streebog (GOST R 34.11-2012) with a 512-bit digest.
pub fn streebog512(data: &[u8]) -> [u8; 64] {
    streebog(data, 64)
}

/// PBKDF2-HMAC with a pure-Rust digest of `DIGEST_LEN` bytes and a
/// `BLOCK_LEN`-byte HMAC block.
fn pbkdf2_hmac<const DIGEST_LEN: usize, const BLOCK_LEN: usize>(
    digest: impl Fn(&[u8]) -> [u8; DIGEST_LEN],
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), VeraCryptError> {
    if iterations == 0 {
        return Err(VeraCryptError::InvalidArgument(
            "PBKDF2 iteration count is zero".to_string(),
        ));
    }
    if DIGEST_LEN == 0 || DIGEST_LEN > BLOCK_LEN {
        return Err(VeraCryptError::InvalidArgument(
            "invalid hash geometry for PBKDF2".to_string(),
        ));
    }
    if output.is_empty() {
        return Ok(());
    }
    let mut key_block = [0u8; BLOCK_LEN];
    if password.len() > BLOCK_LEN {
        key_block[..DIGEST_LEN].copy_from_slice(&digest(password));
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut inner_pad = [0u8; BLOCK_LEN];
    let mut outer_pad = [0u8; BLOCK_LEN];
    for index in 0..BLOCK_LEN {
        inner_pad[index] = key_block[index] ^ 0x36;
        outer_pad[index] = key_block[index] ^ 0x5c;
    }
    let prf = |data: &[u8]| -> [u8; DIGEST_LEN] {
        let mut inner = Vec::with_capacity(BLOCK_LEN.saturating_add(data.len()));
        inner.extend_from_slice(&inner_pad);
        inner.extend_from_slice(data);
        let inner_digest = digest(&inner);
        let mut outer = Vec::with_capacity(BLOCK_LEN + DIGEST_LEN);
        outer.extend_from_slice(&outer_pad);
        outer.extend_from_slice(&inner_digest);
        digest(&outer)
    };
    for (block_index, chunk) in output.chunks_mut(DIGEST_LEN).enumerate() {
        let index = u32::try_from(block_index + 1)
            .map_err(|_| VeraCryptError::InvalidArgument("PBKDF2 output is too long".to_string()))?
            .to_be_bytes();
        let mut block = Vec::with_capacity(salt.len().saturating_add(4));
        block.extend_from_slice(salt);
        block.extend_from_slice(&index);
        let mut u = prf(&block);
        let mut accumulator = u;
        for _ in 1..iterations {
            u = prf(&u);
            for (sum, byte) in accumulator.iter_mut().zip(&u) {
                *sum ^= byte;
            }
        }
        chunk.copy_from_slice(&accumulator[..chunk.len()]);
    }
    Ok(())
}

/// PBKDF2-HMAC over `hash`, the PRF VeraCrypt uses for header keys.
fn pbkdf2_hash(
    hash: VeraCryptHash,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), VeraCryptError> {
    match hash {
        VeraCryptHash::Sha512 | VeraCryptHash::Sha256 => {
            let algorithm = if hash == VeraCryptHash::Sha512 {
                crate::luks::HashAlgorithm::Sha512
            } else {
                crate::luks::HashAlgorithm::Sha256
            };
            crate::luks::pbkdf2(algorithm, password, salt, iterations, output)?;
            Ok(())
        }
        VeraCryptHash::Ripemd160 => {
            if iterations == 0 {
                return Err(VeraCryptError::InvalidArgument(
                    "PBKDF2 iteration count is zero".to_string(),
                ));
            }
            let prf = |key: &[u8], data: &[u8]| -> [u8; 20] {
                // HMAC-RIPEMD-160: ipad/opad over the 64-byte block.
                let mut key_block = [0u8; 64];
                if key.len() > 64 {
                    key_block[..20].copy_from_slice(&crate::hashes::ripemd160(key));
                } else {
                    key_block[..key.len()].copy_from_slice(key);
                }
                let mut inner = Vec::with_capacity(64 + data.len());
                inner.extend(key_block.iter().map(|byte| byte ^ 0x36));
                inner.extend_from_slice(data);
                let inner_digest = crate::hashes::ripemd160(&inner);
                let mut outer = Vec::with_capacity(64 + 20);
                outer.extend(key_block.iter().map(|byte| byte ^ 0x5c));
                outer.extend_from_slice(&inner_digest);
                crate::hashes::ripemd160(&outer)
            };
            for (block_index, chunk) in output.chunks_mut(20).enumerate() {
                let index = (block_index as u32 + 1).to_be_bytes();
                let mut block = Vec::with_capacity(salt.len() + 4);
                block.extend_from_slice(salt);
                block.extend_from_slice(&index);
                let mut u = prf(password, &block);
                let mut accumulator = u;
                for _ in 1..iterations {
                    u = prf(password, &u);
                    for (sum, byte) in accumulator.iter_mut().zip(&u) {
                        *sum ^= byte;
                    }
                }
                chunk.copy_from_slice(&accumulator[..chunk.len()]);
            }
            Ok(())
        }
        VeraCryptHash::Whirlpool => {
            pbkdf2_hmac::<64, 64>(whirlpool, password, salt, iterations, output)
        }
        VeraCryptHash::Blake2s => {
            pbkdf2_hmac::<32, 64>(blake2s_256, password, salt, iterations, output)
        }
        VeraCryptHash::Streebog256 => {
            pbkdf2_hmac::<32, 64>(streebog256, password, salt, iterations, output)
        }
        VeraCryptHash::Streebog512 => {
            pbkdf2_hmac::<64, 64>(streebog512, password, salt, iterations, output)
        }
    }
}

/// Derive `output.len()` bytes of XTS header key material from a password and
/// the header salt.
///
/// A cascade of `n` ciphers needs `n` 64-byte key pairs, laid out as every
/// cipher's primary key followed by every cipher's secondary key.
pub fn derive_header_key_material(
    password: &[u8],
    salt: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
    output: &mut [u8],
) -> Result<(), VeraCryptError> {
    if salt.len() != SALT_SIZE {
        return Err(VeraCryptError::InvalidArgument(format!(
            "the salt must be {SALT_SIZE} bytes, got {}",
            salt.len()
        )));
    }
    pbkdf2_hash(hash, password, salt, iterations, output)
}

/// Derive the 64-byte XTS header key from a password and the header salt.
pub fn derive_header_key(
    password: &[u8],
    salt: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
) -> Result<[u8; HEADER_KEY_SIZE], VeraCryptError> {
    let mut key = [0u8; HEADER_KEY_SIZE];
    derive_header_key_material(password, salt, hash, iterations, &mut key)?;
    Ok(key)
}

/// Open a volume header with a password.
///
/// Tries `hash` first and, when `try_all_hashes` is set, the other supported
/// hashes as well, returning the header and the hash that decrypted it.
pub fn open_header(
    encrypted_header: &[u8],
    password: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
    try_all_hashes: bool,
) -> Result<(VeraCryptHeader, VeraCryptHash), VeraCryptError> {
    if encrypted_header.len() < HEADER_SIZE {
        return Err(VeraCryptError::TooShort {
            expected: HEADER_SIZE,
            actual: encrypted_header.len(),
        });
    }
    let salt = &encrypted_header[..SALT_SIZE];
    let mut candidates = vec![hash];
    if try_all_hashes {
        for other in VeraCryptHash::ALL {
            if !candidates.contains(&other) {
                candidates.push(other);
            }
        }
    }
    let mut last_error = VeraCryptError::BadMagic;
    for candidate in candidates {
        let key = derive_header_key(password, salt, candidate, iterations)?;
        match decrypt_header(encrypted_header, &key) {
            Ok(header) => return Ok((header, candidate)),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Decrypt one data sector using the master key material.
///
/// `key_bytes` is the total XTS key size (32 for AES-128-XTS, 64 for AES-256-XTS).
/// `sector_number` is the data-unit number (sector index within the encrypted area,
/// starting at 1 for the first data sector in a standard VeraCrypt layout).
pub fn decrypt_sector(
    header: &VeraCryptHeader,
    key_bytes: usize,
    sector_number: u64,
    data: &mut [u8],
) -> Result<(), VeraCryptError> {
    let key = header
        .xts_key(key_bytes)
        .ok_or(VeraCryptError::InvalidKeySize(key_bytes))?;
    aes_xts_decrypt(key, sector_number, data)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Ciphers and cascades
// ---------------------------------------------------------------------------

const BLOCK_BYTES: usize = 16;

/// A block cipher a VeraCrypt volume can use, alone or in a cascade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// AES.
    Aes,
    /// Serpent.
    Serpent,
    /// Twofish.
    Twofish,
}

impl Cipher {
    /// Every supported cipher, in VeraCrypt's cipher order.
    pub const ALL: [Cipher; 3] = [Cipher::Aes, Cipher::Serpent, Cipher::Twofish];

    /// The cipher name as VeraCrypt writes it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::Serpent => "Serpent",
            Self::Twofish => "Twofish",
        }
    }

    /// Block size in bytes.
    pub fn block_size(self) -> usize {
        BLOCK_BYTES
    }

    /// Size of one cipher's XTS key pair: a 32-byte data key followed by a
    /// 32-byte tweak key.
    pub fn xts_key_size(self) -> usize {
        2 * 32
    }

    /// Encrypt one block with a 16, 24 or 32-byte key.
    pub fn encrypt_block(
        self,
        key: &[u8],
        block: &mut [u8; BLOCK_BYTES],
    ) -> Result<(), VeraCryptError> {
        check_block_key(key)?;
        BlockCipher::new(self, key)?.encrypt_block(block);
        Ok(())
    }

    /// Decrypt one block with a 16, 24 or 32-byte key.
    pub fn decrypt_block(
        self,
        key: &[u8],
        block: &mut [u8; BLOCK_BYTES],
    ) -> Result<(), VeraCryptError> {
        check_block_key(key)?;
        BlockCipher::new(self, key)?.decrypt_block(block);
        Ok(())
    }
}

/// The block-level API accepts the standard AES/Serpent/Twofish key sizes.
fn check_block_key(key: &[u8]) -> Result<(), VeraCryptError> {
    if matches!(key.len(), 16 | 24 | 32) {
        Ok(())
    } else {
        Err(VeraCryptError::InvalidKeySize(key.len()))
    }
}

/// One expanded block cipher.
#[allow(clippy::large_enum_variant)] // short-lived, never collected
pub(crate) enum BlockCipher {
    Aes(crate::luks::Aes),
    Serpent(SerpentKey),
    Twofish(TwofishKey),
}

impl BlockCipher {
    pub(crate) fn new(cipher: Cipher, key: &[u8]) -> Result<Self, VeraCryptError> {
        match cipher {
            Cipher::Aes => Ok(Self::Aes(crate::luks::Aes::new(key)?)),
            Cipher::Serpent => Ok(Self::Serpent(SerpentKey::new(key)?)),
            Cipher::Twofish => Ok(Self::Twofish(TwofishKey::new(key)?)),
        }
    }

    pub(crate) fn encrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        match self {
            Self::Aes(aes) => aes.encrypt_block(block),
            Self::Serpent(serpent) => serpent.encrypt_block(block),
            Self::Twofish(twofish) => twofish.encrypt_block(block),
        }
    }

    pub(crate) fn decrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        match self {
            Self::Aes(aes) => aes.decrypt_block(block),
            Self::Serpent(serpent) => serpent.decrypt_block(block),
            Self::Twofish(twofish) => twofish.decrypt_block(block),
        }
    }
}

fn load_block_le(block: &[u8; BLOCK_BYTES]) -> [u32; 4] {
    let mut words = [0u32; 4];
    for (word, chunk) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_le_bytes(chunk.try_into().expect("a 4-byte word"));
    }
    words
}

fn store_block_le(block: &mut [u8; BLOCK_BYTES], words: &[u32; 4]) {
    for (chunk, word) in block.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

// ---------------------------------------------------------------------------
// XTS (IEEE 1619)
// ---------------------------------------------------------------------------

/// Multiply the 128-bit tweak by x in GF(2^128), with the XTS polynomial.
fn xts_multiply_alpha(tweak: &mut [u8; BLOCK_BYTES]) {
    let mut carry = 0u8;
    for byte in tweak.iter_mut() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

/// XTS-encrypt or decrypt one data unit with `cipher`.
///
/// `key` is the 64-byte XTS key pair (data key then tweak key) and
/// `data_unit` the 128-bit data-unit number, of which only the low 64 bits
/// are used, as VeraCrypt does.
fn xts_crypt(
    cipher: Cipher,
    key: &[u8],
    data_unit: u64,
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), VeraCryptError> {
    if key.len() != cipher.xts_key_size() {
        return Err(VeraCryptError::InvalidKeySize(key.len()));
    }
    if data.len() < BLOCK_BYTES || !data.len().is_multiple_of(BLOCK_BYTES) {
        return Err(VeraCryptError::InvalidArgument(format!(
            "XTS data length {} is not a non-zero multiple of {BLOCK_BYTES}",
            data.len()
        )));
    }
    let (data_key, tweak_key) = key.split_at(32);
    let data_cipher = BlockCipher::new(cipher, data_key)?;
    let tweak_cipher = BlockCipher::new(cipher, tweak_key)?;
    let mut tweak = [0u8; BLOCK_BYTES];
    tweak[..8].copy_from_slice(&data_unit.to_le_bytes());
    tweak_cipher.encrypt_block(&mut tweak);
    for block in data.chunks_exact_mut(BLOCK_BYTES) {
        for (byte, tweak_byte) in block.iter_mut().zip(&tweak) {
            *byte ^= tweak_byte;
        }
        let mut state = [0u8; BLOCK_BYTES];
        state.copy_from_slice(block);
        if decrypt {
            data_cipher.decrypt_block(&mut state);
        } else {
            data_cipher.encrypt_block(&mut state);
        }
        for (byte, tweak_byte) in state.iter_mut().zip(&tweak) {
            *byte ^= tweak_byte;
        }
        block.copy_from_slice(&state);
        xts_multiply_alpha(&mut tweak);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cascades
// ---------------------------------------------------------------------------

/// One of VeraCrypt's cipher cascades, with the ciphers listed from the
/// outermost layer to the innermost, exactly as the display name lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cascade {
    ciphers: &'static [Cipher],
}

impl Cascade {
    /// AES alone.
    pub const AES: Cascade = Cascade {
        ciphers: &[Cipher::Aes],
    };
    /// Serpent alone.
    pub const SERPENT: Cascade = Cascade {
        ciphers: &[Cipher::Serpent],
    };
    /// Twofish alone.
    pub const TWOFISH: Cascade = Cascade {
        ciphers: &[Cipher::Twofish],
    };
    /// AES-Twofish.
    pub const AES_TWOFISH: Cascade = Cascade {
        ciphers: &[Cipher::Aes, Cipher::Twofish],
    };
    /// AES-Twofish-Serpent.
    pub const AES_TWOFISH_SERPENT: Cascade = Cascade {
        ciphers: &[Cipher::Aes, Cipher::Twofish, Cipher::Serpent],
    };
    /// Serpent-AES.
    pub const SERPENT_AES: Cascade = Cascade {
        ciphers: &[Cipher::Serpent, Cipher::Aes],
    };
    /// Serpent-Twofish-AES.
    pub const SERPENT_TWOFISH_AES: Cascade = Cascade {
        ciphers: &[Cipher::Serpent, Cipher::Twofish, Cipher::Aes],
    };
    /// Twofish-Serpent.
    pub const TWOFISH_SERPENT: Cascade = Cascade {
        ciphers: &[Cipher::Twofish, Cipher::Serpent],
    };

    /// Every cascade VeraCrypt offers among the supported ciphers.
    pub const ALL: [Cascade; 8] = [
        Cascade::AES,
        Cascade::SERPENT,
        Cascade::TWOFISH,
        Cascade::AES_TWOFISH,
        Cascade::AES_TWOFISH_SERPENT,
        Cascade::SERPENT_AES,
        Cascade::SERPENT_TWOFISH_AES,
        Cascade::TWOFISH_SERPENT,
    ];

    /// Build a cascade from a cipher list (outermost first).
    ///
    /// Returns `None` for an empty list or for more ciphers than the 256-byte
    /// key area can key.
    pub fn from_ciphers(ciphers: &'static [Cipher]) -> Option<Self> {
        if ciphers.is_empty() || ciphers.len() > MASTER_KEY_SIZE / Cipher::Aes.xts_key_size() {
            return None;
        }
        Some(Self { ciphers })
    }

    /// Parse a cascade name such as `AES-Twofish-Serpent`, case-insensitively.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|cascade| cascade.name().eq_ignore_ascii_case(name))
    }

    /// The ciphers, outermost first.
    pub fn ciphers(self) -> &'static [Cipher] {
        self.ciphers
    }

    /// The name VeraCrypt displays, such as `AES-Twofish-Serpent`.
    pub fn name(self) -> String {
        self.ciphers
            .iter()
            .map(|cipher| cipher.name())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Bytes of master key material the cascade uses: one XTS key pair per
    /// cipher.
    pub fn key_material_size(self) -> usize {
        self.ciphers.len() * Cipher::Aes.xts_key_size()
    }

    /// The primary (data) and secondary (tweak) key of one cipher.
    ///
    /// VeraCrypt stores the key area in its internal cipher order, which is
    /// the reverse of the display name: every primary key, then every
    /// secondary key.
    fn key_pair(self, index: usize, material: &[u8]) -> Option<(&[u8], &[u8])> {
        let count = self.ciphers.len();
        if index >= count {
            return None;
        }
        let primary = (count - 1 - index).checked_mul(32)?;
        let secondary = count.checked_mul(32)?.checked_add(primary)?;
        Some((
            material.get(primary..primary.checked_add(32)?)?,
            material.get(secondary..secondary.checked_add(32)?)?,
        ))
    }
}

fn cascade_layer(
    material: &[u8],
    cascade: Cascade,
    index: usize,
    cipher: Cipher,
    sector_number: u64,
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), VeraCryptError> {
    let (data_key, tweak_key) = cascade.key_pair(index, material).ok_or_else(|| {
        VeraCryptError::InvalidArgument(
            "the cascade does not fit the header key material".to_string(),
        )
    })?;
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(data_key);
    key[32..].copy_from_slice(tweak_key);
    xts_crypt(cipher, &key, sector_number, data, decrypt)
}

fn cascade_crypt_material(
    material: &[u8],
    cascade: Cascade,
    sector_number: u64,
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), VeraCryptError> {
    if cascade.key_material_size() > material.len() {
        return Err(VeraCryptError::InvalidArgument(format!(
            "a cascade of {} ciphers needs {} bytes of key material, got {}",
            cascade.ciphers().len(),
            cascade.key_material_size(),
            material.len()
        )));
    }
    if data.len() < BLOCK_BYTES || !data.len().is_multiple_of(BLOCK_BYTES) {
        return Err(VeraCryptError::InvalidArgument(format!(
            "cascade data length {} is not a non-zero multiple of {BLOCK_BYTES}",
            data.len()
        )));
    }
    // Encryption peels the cascade from the innermost cipher outwards;
    // decryption undoes the outermost layer first.
    if decrypt {
        for (index, &cipher) in cascade.ciphers().iter().enumerate() {
            cascade_layer(material, cascade, index, cipher, sector_number, data, true)?;
        }
    } else {
        for (index, &cipher) in cascade.ciphers().iter().enumerate().rev() {
            cascade_layer(material, cascade, index, cipher, sector_number, data, false)?;
        }
    }
    Ok(())
}

fn cascade_crypt(
    header: &VeraCryptHeader,
    cascade: Cascade,
    sector_number: u64,
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), VeraCryptError> {
    cascade_crypt_material(
        &header.master_key_material,
        cascade,
        sector_number,
        data,
        decrypt,
    )
}

/// Decrypt one data unit with a cipher cascade.
///
/// Each cipher in the cascade runs in XTS mode with the data/tweak key pair
/// taken from the header's master key material, outermost cipher first.
/// `sector_number` is the XTS data-unit number; VeraCrypt processes the
/// volume in 512-byte data units, so a larger sector is decrypted one
/// 512-byte unit at a time with consecutive numbers.
pub fn decrypt_sector_with_cascade(
    header: &VeraCryptHeader,
    cascade: Cascade,
    sector_number: u64,
    data: &mut [u8],
) -> Result<(), VeraCryptError> {
    cascade_crypt(header, cascade, sector_number, data, true)
}

/// Encrypt one data unit with a cipher cascade.
///
/// This is the inverse of [`decrypt_sector_with_cascade`]: the ciphers are
/// applied from the innermost to the outermost, each in XTS mode.
pub fn encrypt_sector_with_cascade(
    header: &VeraCryptHeader,
    cascade: Cascade,
    sector_number: u64,
    data: &mut [u8],
) -> Result<(), VeraCryptError> {
    cascade_crypt(header, cascade, sector_number, data, false)
}

// ---------------------------------------------------------------------------
// Volume source
// ---------------------------------------------------------------------------

/// Size of one XTS data unit in bytes; VeraCrypt always encrypts these units.
pub const DATA_UNIT_SIZE: u64 = 512;
/// Default cap for one [`VeraCryptVolume::read_at`] call.
pub const DEFAULT_MAX_READ_BYTES: usize = 1024 * 1024;
/// Hard cap for one read, whatever the options ask for.
pub const MAX_READ_BYTES: usize = 16 * 1024 * 1024;
/// Most (hash, cascade) combinations an unlock tries by default.
pub const MAX_UNLOCK_CANDIDATES: usize = 64;

/// How a VeraCrypt volume is unlocked and read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockOptions {
    /// Personal Iterations Multiplier (0 when unset).
    pub pim: u32,
    /// Hashes to try, in order; empty means every supported hash.
    pub hashes: Vec<VeraCryptHash>,
    /// Cascades to try, in order; empty means every known cascade.
    pub cascades: Vec<Cascade>,
    /// Whether the volume is system-partition encryption (changes iterations).
    pub system_encryption: bool,
    /// Whether the volume was made by TrueCrypt (changes iterations).
    pub truecrypt: bool,
    /// Upper bound on the (hash, cascade) combinations tried.
    pub max_candidates: usize,
    /// Upper bound on the bytes one read returns.
    pub max_read: usize,
}

impl Default for UnlockOptions {
    fn default() -> Self {
        Self {
            pim: 0,
            hashes: Vec::new(),
            cascades: Vec::new(),
            system_encryption: false,
            truecrypt: false,
            max_candidates: MAX_UNLOCK_CANDIDATES,
            max_read: DEFAULT_MAX_READ_BYTES,
        }
    }
}

impl UnlockOptions {
    fn hashes(&self) -> &[VeraCryptHash] {
        if self.hashes.is_empty() {
            &VeraCryptHash::ALL
        } else {
            &self.hashes
        }
    }

    fn cascades(&self) -> &[Cascade] {
        if self.cascades.is_empty() {
            &Cascade::ALL
        } else {
            &self.cascades
        }
    }
}

fn read_header_block<S: Read + Seek>(source: &mut S) -> Result<[u8; HEADER_SIZE], VeraCryptError> {
    read_header_block_at(source, 0)
}

fn read_header_block_at<S: Read + Seek>(
    source: &mut S,
    offset: u64,
) -> Result<[u8; HEADER_SIZE], VeraCryptError> {
    source.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; HEADER_SIZE];
    source.read_exact(&mut header)?;
    Ok(header)
}

fn source_length<S: Read + Seek>(source: &mut S) -> Result<u64, VeraCryptError> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    Ok(length)
}

/// Header offsets at which a hidden header may sit in a source of
/// `source_length` bytes: the primary first, then the backup, each only
/// when a whole header fits.
fn hidden_header_offsets(source_length: u64) -> Vec<u64> {
    let header_bytes = HEADER_SIZE as u64;
    let mut offsets = Vec::new();
    if HIDDEN_HEADER_OFFSET
        .checked_add(header_bytes)
        .is_some_and(|end| end <= source_length)
    {
        offsets.push(HIDDEN_HEADER_OFFSET);
    }
    if source_length >= HEADER_AREA_SIZE + header_bytes {
        let backup = hidden_backup_header_offset(source_length);
        if !offsets.contains(&backup) {
            offsets.push(backup);
        }
    }
    offsets
}

/// Bounds a hidden header must satisfy on its own, before the outer area
/// (when known) is consulted.
fn validate_hidden_header(
    header: &VeraCryptHeader,
    source_length: u64,
) -> Result<(), VeraCryptError> {
    let overflow = |available: u64| VeraCryptError::HiddenVolumeOverflow {
        hidden_volume_size: header.hidden_volume_size,
        available,
    };
    if header.hidden_volume_size > header.encrypted_area_size {
        return Err(overflow(header.encrypted_area_size));
    }
    let remaining = source_length.saturating_sub(header.encrypted_area_start);
    let end = header
        .encrypted_area_start
        .checked_add(header.encrypted_area_size)
        .ok_or_else(|| overflow(remaining))?;
    if end > source_length {
        return Err(overflow(remaining));
    }
    Ok(())
}

/// Refuse a hidden area that does not lie inside `outer`'s encrypted area.
fn hidden_fits_in_outer(
    hidden: &VeraCryptHeader,
    outer: &VeraCryptHeader,
) -> Result<(), VeraCryptError> {
    let overflow = VeraCryptError::HiddenVolumeOverflow {
        hidden_volume_size: hidden.hidden_volume_size,
        available: outer.encrypted_area_size,
    };
    let hidden_end = hidden
        .encrypted_area_start
        .checked_add(hidden.encrypted_area_size)
        .ok_or_else(|| overflow.clone())?;
    let outer_end = outer
        .encrypted_area_start
        .checked_add(outer.encrypted_area_size)
        .ok_or_else(|| overflow.clone())?;
    if hidden.hidden_volume_size > outer.encrypted_area_size
        || hidden.encrypted_area_start < outer.encrypted_area_start
        || hidden_end > outer_end
    {
        return Err(overflow);
    }
    Ok(())
}

/// Try every configured (hash, cascade) combination, in order, up to the
/// candidate cap.
fn open_header_with_options(
    encrypted_header: &[u8],
    password: &[u8],
    options: &UnlockOptions,
) -> Result<(VeraCryptHeader, VeraCryptHash, Cascade), VeraCryptError> {
    if encrypted_header.len() < HEADER_SIZE {
        return Err(VeraCryptError::TooShort {
            expected: HEADER_SIZE,
            actual: encrypted_header.len(),
        });
    }
    let salt = &encrypted_header[..SALT_SIZE];
    let iterations = header_iterations(options.pim, options.system_encryption, options.truecrypt);
    let mut last_error = VeraCryptError::BadMagic;
    let mut tried = 0usize;
    for &hash in options.hashes() {
        if tried >= options.max_candidates {
            return Err(last_error);
        }
        // The derived material depends only on the hash, not the cascade:
        // derive the largest cascade's worth once and slice it per cascade
        // (PBKDF2 output is prefix-consistent across lengths).
        let material_size = options
            .cascades()
            .iter()
            .map(|cascade| cascade.key_material_size())
            .max()
            .unwrap_or(0);
        let mut material = vec![0u8; material_size];
        pbkdf2_hash(hash, password, salt, iterations, &mut material)?;
        for &cascade in options.cascades() {
            if tried >= options.max_candidates {
                return Err(last_error);
            }
            tried += 1;
            let sized = &material[..cascade.key_material_size()];
            match decrypt_header_with_cascade(encrypted_header, sized, cascade) {
                Ok(header) => return Ok((header, hash, cascade)),
                Err(error) => last_error = error,
            }
        }
    }
    Err(last_error)
}

/// A VeraCrypt volume opened for reading.
///
/// The source is the volume file or device; reads address the data area
/// (the encrypted area) described by the header, not the header itself.
pub struct VeraCryptVolume<S: Read + Seek> {
    source: S,
    header: VeraCryptHeader,
    hash: VeraCryptHash,
    cascade: Cascade,
    data_area_start: u64,
    data_area_size: u64,
    /// Data-unit number of the first data unit: 0 for an outer volume (this
    /// module's existing numbering), [`HIDDEN_DATA_UNIT_BASE`] for a hidden one.
    data_unit_base: u64,
    max_read: usize,
}

impl<S: Read + Seek> std::fmt::Debug for VeraCryptVolume<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VeraCryptVolume")
            .field("header", &"<redacted>")
            .field("hash", &self.hash)
            .field("cascade", &self.cascade.name())
            .field("data_area_start", &self.data_area_start)
            .field("data_area_size", &self.data_area_size)
            .field("data_unit_base", &self.data_unit_base)
            .field("max_read", &self.max_read)
            .finish()
    }
}

impl<S: Read + Seek> VeraCryptVolume<S> {
    /// Open a volume with one password, trying the configured hashes and
    /// cascades in bounded order.
    ///
    /// The outer header is tried first; when the password does not open it,
    /// the hidden headers are tried (primary, then backup). A header that
    /// decrypts commits to its volume: geometry errors are returned rather
    /// than falling through to the next header. When nothing decrypts, the
    /// outer header's error is returned, as before hidden support.
    pub fn open(
        mut source: S,
        password: &[u8],
        options: &UnlockOptions,
    ) -> Result<Self, VeraCryptError> {
        let length = source_length(&mut source)?;
        let encrypted_header = read_header_block(&mut source)?;
        let mut last_error = VeraCryptError::BadMagic;
        match open_header_with_options(&encrypted_header, password, options) {
            Ok((header, hash, cascade)) if !header.is_hidden() => {
                return Self::from_unlocked(source, header, hash, cascade, options);
            }
            Ok(_) => {}
            Err(error) => last_error = error,
        }
        for offset in hidden_header_offsets(length) {
            let encrypted = read_header_block_at(&mut source, offset)?;
            if let Ok((header, hash, cascade)) =
                open_header_with_options(&encrypted, password, options)
                && header.is_hidden()
            {
                return Self::from_unlocked_hidden(source, header, hash, cascade, options);
            }
        }
        Err(last_error)
    }

    /// Open only the hidden volume with one password, trying its primary
    /// header and then its backup.
    pub fn open_hidden(
        mut source: S,
        password: &[u8],
        options: &UnlockOptions,
    ) -> Result<Self, VeraCryptError> {
        let length = source_length(&mut source)?;
        let offsets = hidden_header_offsets(length);
        if offsets.is_empty() {
            return Err(VeraCryptError::TooShort {
                expected: usize::try_from(HIDDEN_HEADER_OFFSET)
                    .unwrap_or(usize::MAX)
                    .saturating_add(HEADER_SIZE),
                actual: usize::try_from(length).unwrap_or(usize::MAX),
            });
        }
        let mut last_error = VeraCryptError::BadMagic;
        for offset in offsets {
            let encrypted = read_header_block_at(&mut source, offset)?;
            match open_header_with_options(&encrypted, password, options) {
                Ok((header, hash, cascade)) if header.is_hidden() => {
                    return Self::from_unlocked_hidden(source, header, hash, cascade, options);
                }
                Ok(_) => last_error = VeraCryptError::BadMagic,
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn from_unlocked(
        source: S,
        header: VeraCryptHeader,
        hash: VeraCryptHash,
        cascade: Cascade,
        options: &UnlockOptions,
    ) -> Result<Self, VeraCryptError> {
        Self::from_unlocked_at(source, header, hash, cascade, options, 0)
    }

    fn from_unlocked_hidden(
        mut source: S,
        header: VeraCryptHeader,
        hash: VeraCryptHash,
        cascade: Cascade,
        options: &UnlockOptions,
    ) -> Result<Self, VeraCryptError> {
        let length = source_length(&mut source)?;
        validate_hidden_header(&header, length)?;
        Self::from_unlocked_at(
            source,
            header,
            hash,
            cascade,
            options,
            HIDDEN_DATA_UNIT_BASE,
        )
    }

    fn from_unlocked_at(
        mut source: S,
        header: VeraCryptHeader,
        hash: VeraCryptHash,
        cascade: Cascade,
        options: &UnlockOptions,
        data_unit_base: u64,
    ) -> Result<Self, VeraCryptError> {
        let sector_size = header.sector_size;
        if !(DATA_UNIT_SIZE as u32..=4096).contains(&sector_size)
            || !sector_size.is_multiple_of(DATA_UNIT_SIZE as u32)
        {
            return Err(VeraCryptError::InvalidArgument(format!(
                "invalid sector size {sector_size}"
            )));
        }
        if !header.encrypted_area_start.is_multiple_of(DATA_UNIT_SIZE)
            || !header.encrypted_area_size.is_multiple_of(DATA_UNIT_SIZE)
        {
            return Err(VeraCryptError::InvalidArgument(
                "the encrypted area is not a whole number of data units".to_string(),
            ));
        }
        let end = header
            .encrypted_area_start
            .checked_add(header.encrypted_area_size)
            .ok_or_else(|| {
                VeraCryptError::InvalidArgument("the encrypted area overflows".to_string())
            })?;
        let source_len = source.seek(SeekFrom::End(0))?;
        if end > source_len {
            return Err(VeraCryptError::ReadPastEnd {
                offset: header.encrypted_area_start,
                requested: header.encrypted_area_size,
                available: source_len,
            });
        }
        source.seek(SeekFrom::Start(0))?;
        Ok(Self {
            source,
            data_area_start: header.encrypted_area_start,
            data_area_size: header.encrypted_area_size,
            data_unit_base,
            header,
            hash,
            cascade,
            max_read: options.max_read.min(MAX_READ_BYTES),
        })
    }

    /// The decrypted volume header.
    pub fn header(&self) -> &VeraCryptHeader {
        &self.header
    }

    /// True when this volume was opened from a hidden volume header.
    pub fn is_hidden(&self) -> bool {
        self.header.is_hidden()
    }

    /// The hash that opened the header.
    pub fn hash(&self) -> VeraCryptHash {
        self.hash
    }

    /// The cascade that opened the header.
    pub fn cascade(&self) -> Cascade {
        self.cascade
    }

    /// The volume size recorded in the header, in bytes.
    pub fn volume_size(&self) -> u64 {
        self.header.volume_size
    }

    /// File offset of the first data byte, from the header.
    pub fn encrypted_area_start(&self) -> u64 {
        self.data_area_start
    }

    /// Size of the encrypted data area, in bytes.
    pub fn encrypted_area_size(&self) -> u64 {
        self.data_area_size
    }

    /// The volume's sector size, in bytes.
    pub fn sector_size(&self) -> u32 {
        self.header.sector_size
    }

    /// The effective per-read cap.
    pub fn max_read(&self) -> usize {
        self.max_read
    }

    /// The underlying source, positioned wherever the last read left it.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Give the source back.
    pub fn into_source(self) -> S {
        self.source
    }

    /// Read at `offset` relative to the start of the data area.
    ///
    /// Every covered 512-byte data unit is decrypted with the volume's cascade
    /// and its XTS data-unit number (the first unit of the encrypted area is
    /// number 0 for an outer volume and [`HIDDEN_DATA_UNIT_BASE`] for a hidden
    /// one). The read is refused when it is larger than the configured
    /// cap or reaches past the encrypted area.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), VeraCryptError> {
        if buf.len() > self.max_read {
            return Err(VeraCryptError::ReadTooLarge {
                requested: buf.len(),
                limit: self.max_read,
            });
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(VeraCryptError::ReadPastEnd {
                offset,
                requested: buf.len() as u64,
                available: self.data_area_size,
            })?;
        if end > self.data_area_size {
            return Err(VeraCryptError::ReadPastEnd {
                offset,
                requested: buf.len() as u64,
                available: self.data_area_size,
            });
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut raw = [0u8; DATA_UNIT_SIZE as usize];
        let mut plain = [0u8; DATA_UNIT_SIZE as usize];
        let first = offset / DATA_UNIT_SIZE;
        let last = (end - 1) / DATA_UNIT_SIZE;
        for unit in first..=last {
            let unit_start = unit * DATA_UNIT_SIZE;
            let file_offset = self.data_area_start.checked_add(unit_start).ok_or(
                VeraCryptError::ReadPastEnd {
                    offset,
                    requested: buf.len() as u64,
                    available: self.data_area_size,
                },
            )?;
            self.source.seek(SeekFrom::Start(file_offset))?;
            self.source.read_exact(&mut raw)?;
            plain.copy_from_slice(&raw);
            let data_unit =
                unit.checked_add(self.data_unit_base)
                    .ok_or(VeraCryptError::ReadPastEnd {
                        offset,
                        requested: buf.len() as u64,
                        available: self.data_area_size,
                    })?;
            decrypt_sector_with_cascade(&self.header, self.cascade, data_unit, &mut plain)?;
            let copy_start = offset.max(unit_start);
            let copy_end = end.min(unit_start + DATA_UNIT_SIZE);
            let from = (copy_start - unit_start) as usize;
            let to = (copy_end - unit_start) as usize;
            let out_start = (copy_start - offset) as usize;
            let out_end = out_start + (to - from);
            let target = buf.get_mut(out_start..out_end).ok_or_else(|| {
                VeraCryptError::InvalidArgument("read range does not fit the buffer".to_string())
            })?;
            target.copy_from_slice(&plain[from..to]);
        }
        Ok(())
    }

    /// Read at an offset in the underlying source, translated to the data area
    /// with the header's encrypted-area start.
    pub fn read_at_source(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), VeraCryptError> {
        let relative =
            offset
                .checked_sub(self.data_area_start)
                .ok_or(VeraCryptError::ReadPastEnd {
                    offset,
                    requested: buf.len() as u64,
                    available: self.data_area_size,
                })?;
        self.read_at(relative, buf)
    }
}

/// Try each password in order and return the volume opened by the first one.
///
/// Passwords are tried as UTF-8 bytes, as the case password store keeps them.
/// Each password is tried against the outer header first, then against the
/// hidden headers (primary, then backup), so the first password that opens
/// either volume wins and an outer password keeps opening the outer volume.
/// When a password opens a hidden header and another password in the list
/// opens the outer header, the hidden area must lie inside the outer
/// encrypted area, or [`VeraCryptError::HiddenVolumeOverflow`] is returned.
/// Returns [`VeraCryptError::NoMatchingPassword`] when none opens the volume.
pub fn unlock_from_passwords<S: Read + Seek>(
    source: S,
    passwords: &[String],
    options: &UnlockOptions,
) -> Result<VeraCryptVolume<S>, VeraCryptError> {
    let mut source = source;
    let length = source_length(&mut source)?;
    for (index, password) in passwords.iter().enumerate() {
        let encrypted_header = read_header_block(&mut source)?;
        if let Ok((header, hash, cascade)) =
            open_header_with_options(&encrypted_header, password.as_bytes(), options)
            && !header.is_hidden()
        {
            return VeraCryptVolume::from_unlocked(source, header, hash, cascade, options);
        }
        for offset in hidden_header_offsets(length) {
            let encrypted = read_header_block_at(&mut source, offset)?;
            let Ok((header, hash, cascade)) =
                open_header_with_options(&encrypted, password.as_bytes(), options)
            else {
                continue;
            };
            if !header.is_hidden() {
                continue;
            }
            // Cross-check against the outer header when another supplied
            // password opens it (earlier passwords already failed it).
            let outer_block = read_header_block(&mut source)?;
            for (other_index, other) in passwords.iter().enumerate() {
                if other_index == index {
                    continue;
                }
                if let Ok((outer, _, _)) =
                    open_header_with_options(&outer_block, other.as_bytes(), options)
                    && !outer.is_hidden()
                {
                    hidden_fits_in_outer(&header, &outer)?;
                    break;
                }
            }
            return VeraCryptVolume::from_unlocked_hidden(source, header, hash, cascade, options);
        }
    }
    Err(VeraCryptError::NoMatchingPassword)
}

// ---------------------------------------------------------------------------
// Serpent
// ---------------------------------------------------------------------------

const SERPENT_PHI: u32 = 0x9e37_79b9;
const SERPENT_ROUNDS: usize = 32;
/// The eight 4-bit S-boxes of the Serpent specification.
const SERPENT_SBOX: [[u8; 16]; 8] = [
    [3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12],
    [15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4],
    [8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2],
    [0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14],
    [1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13],
    [15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1],
    [7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0],
    [1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6],
];

/// Serpent's expanded key: 33 round keys of four 32-bit words.
pub(crate) struct SerpentKey {
    round_keys: [[u32; 4]; SERPENT_ROUNDS + 1],
}

impl SerpentKey {
    fn new(key: &[u8]) -> Result<Self, VeraCryptError> {
        if key.is_empty() || key.len() > 32 {
            return Err(VeraCryptError::InvalidKeySize(key.len()));
        }
        // The key is padded with a single one bit, as the specification says.
        let mut padded = [0u8; 32];
        padded[..key.len()].copy_from_slice(key);
        if key.len() < 32 {
            padded[key.len()] = 0x01;
        }
        let mut words = [0u32; 140];
        for (word, chunk) in words[..8].iter_mut().zip(padded.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("a 4-byte word"));
        }
        for index in 8..words.len() {
            words[index] = (words[index - 8]
                ^ words[index - 5]
                ^ words[index - 3]
                ^ words[index - 1]
                ^ SERPENT_PHI
                ^ (index - 8) as u32)
                .rotate_left(11);
        }
        for round in 0..=SERPENT_ROUNDS {
            let sbox = &SERPENT_SBOX[(3 + 8 - round % 8) % 8];
            let start = 8 + 4 * round;
            let group: &mut [u32; 4] = (&mut words[start..start + 4])
                .try_into()
                .expect("four words");
            serpent_substitute(group, sbox);
        }
        let mut round_keys = [[0u32; 4]; SERPENT_ROUNDS + 1];
        for (round_key, group) in round_keys.iter_mut().zip(words[8..].chunks_exact(4)) {
            round_key.copy_from_slice(group);
        }
        Ok(Self { round_keys })
    }

    fn encrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        let mut words = load_block_le(block);
        for (word, key) in words.iter_mut().zip(&self.round_keys[0]) {
            *word ^= key;
        }
        for round in 0..SERPENT_ROUNDS {
            serpent_substitute(&mut words, &SERPENT_SBOX[round % 8]);
            if round + 1 < SERPENT_ROUNDS {
                words = serpent_linear_transform(words);
            }
            for (word, key) in words.iter_mut().zip(&self.round_keys[round + 1]) {
                *word ^= key;
            }
        }
        store_block_le(block, &words);
    }

    fn decrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        let mut words = load_block_le(block);
        for (word, key) in words.iter_mut().zip(&self.round_keys[SERPENT_ROUNDS]) {
            *word ^= key;
        }
        for round in (0..SERPENT_ROUNDS).rev() {
            let sbox = serpent_invert_sbox(&SERPENT_SBOX[round % 8]);
            serpent_substitute(&mut words, &sbox);
            for (word, key) in words.iter_mut().zip(&self.round_keys[round]) {
                *word ^= key;
            }
            if round > 0 {
                words = serpent_inverse_linear_transform(words);
            }
        }
        store_block_le(block, &words);
    }
}

/// Apply a 4-bit S-box to the 128-bit block, one bit from each word per
/// S-box: bit `j` of the input nibble is bit `j` of word `j`.
fn serpent_substitute(words: &mut [u32; 4], sbox: &[u8; 16]) {
    for bit in 0..32 {
        let mut nibble = 0usize;
        for (index, word) in words.iter().enumerate() {
            nibble |= (((word >> bit) & 1) as usize) << index;
        }
        let substituted = sbox[nibble];
        for (index, word) in words.iter_mut().enumerate() {
            *word = (*word & !(1 << bit)) | ((((substituted >> index) & 1) as u32) << bit);
        }
    }
}

fn serpent_invert_sbox(sbox: &[u8; 16]) -> [u8; 16] {
    let mut inverse = [0u8; 16];
    for (input, &output) in sbox.iter().enumerate() {
        inverse[output as usize] = input as u8;
    }
    inverse
}

/// Serpent's linear transformation.
fn serpent_linear_transform(words: [u32; 4]) -> [u32; 4] {
    let mut x0 = words[0];
    let mut x1 = words[1];
    let mut x2 = words[2];
    let mut x3 = words[3];
    x0 = x0.rotate_left(13);
    x2 = x2.rotate_left(3);
    x1 ^= x0;
    let mut x4 = x0 << 3;
    x3 ^= x2;
    x1 ^= x2;
    x1 = x1.rotate_left(1);
    x3 ^= x4;
    x3 = x3.rotate_left(7);
    x4 = x1;
    x0 ^= x1;
    x4 <<= 7;
    x2 ^= x3;
    x0 ^= x3;
    x2 ^= x4;
    x0 = x0.rotate_left(5);
    x2 = x2.rotate_left(22);
    [x0, x1, x2, x3]
}

/// The inverse of [`serpent_linear_transform`].
fn serpent_inverse_linear_transform(words: [u32; 4]) -> [u32; 4] {
    let mut x0 = words[0];
    let mut x1 = words[1];
    let mut x2 = words[2];
    let mut x3 = words[3];
    x0 = x0.rotate_right(5);
    x2 = x2.rotate_right(22);
    let mut x4 = x1;
    x2 ^= x3;
    x0 ^= x3;
    x4 <<= 7;
    x0 ^= x1;
    x1 = x1.rotate_right(1);
    x2 ^= x4;
    x3 = x3.rotate_right(7);
    x4 = x0 << 3;
    x1 ^= x0;
    x3 ^= x4;
    x0 = x0.rotate_right(13);
    x1 ^= x2;
    x3 ^= x2;
    x2 = x2.rotate_right(3);
    [x0, x1, x2, x3]
}

// ---------------------------------------------------------------------------
// Twofish
// ---------------------------------------------------------------------------

const TWOFISH_Q0: [u8; 256] = [
    169, 103, 179, 232, 4, 253, 163, 118, 154, 146, 128, 120, 228, 221, 209, 56, 13, 198, 53, 152,
    24, 247, 236, 108, 67, 117, 55, 38, 250, 19, 148, 72, 242, 208, 139, 48, 132, 84, 223, 35, 25,
    91, 61, 89, 243, 174, 162, 130, 99, 1, 131, 46, 217, 81, 155, 124, 166, 235, 165, 190, 22, 12,
    227, 97, 192, 140, 58, 245, 115, 44, 37, 11, 187, 78, 137, 107, 83, 106, 180, 241, 225, 230,
    189, 69, 226, 244, 182, 102, 204, 149, 3, 86, 212, 28, 30, 215, 251, 195, 142, 181, 233, 207,
    191, 186, 234, 119, 57, 175, 51, 201, 98, 113, 129, 121, 9, 173, 36, 205, 249, 216, 229, 197,
    185, 77, 68, 8, 134, 231, 161, 29, 170, 237, 6, 112, 178, 210, 65, 123, 160, 17, 49, 194, 39,
    144, 32, 246, 96, 255, 150, 92, 177, 171, 158, 156, 82, 27, 95, 147, 10, 239, 145, 133, 73,
    238, 45, 79, 143, 59, 71, 135, 109, 70, 214, 62, 105, 100, 42, 206, 203, 47, 252, 151, 5, 122,
    172, 127, 213, 26, 75, 14, 167, 90, 40, 20, 63, 41, 136, 60, 76, 2, 184, 218, 176, 23, 85, 31,
    138, 125, 87, 199, 141, 116, 183, 196, 159, 114, 126, 21, 34, 18, 88, 7, 153, 52, 110, 80, 222,
    104, 101, 188, 219, 248, 200, 168, 43, 64, 220, 254, 50, 164, 202, 16, 33, 240, 211, 93, 15, 0,
    111, 157, 54, 66, 74, 94, 193, 224,
];
const TWOFISH_Q1: [u8; 256] = [
    117, 243, 198, 244, 219, 123, 251, 200, 74, 211, 230, 107, 69, 125, 232, 75, 214, 50, 216, 253,
    55, 113, 241, 225, 48, 15, 248, 27, 135, 250, 6, 63, 94, 186, 174, 91, 138, 0, 188, 157, 109,
    193, 177, 14, 128, 93, 210, 213, 160, 132, 7, 20, 181, 144, 44, 163, 178, 115, 76, 84, 146,
    116, 54, 81, 56, 176, 189, 90, 252, 96, 98, 150, 108, 66, 247, 16, 124, 40, 39, 140, 19, 149,
    156, 199, 36, 70, 59, 112, 202, 227, 133, 203, 17, 208, 147, 184, 166, 131, 32, 255, 159, 119,
    195, 204, 3, 111, 8, 191, 64, 231, 43, 226, 121, 12, 170, 130, 65, 58, 234, 185, 228, 154, 164,
    151, 126, 218, 122, 23, 102, 148, 161, 29, 61, 240, 222, 179, 11, 114, 167, 28, 239, 209, 83,
    62, 143, 51, 38, 95, 236, 118, 42, 73, 129, 136, 238, 33, 196, 26, 235, 217, 197, 57, 153, 205,
    173, 49, 139, 1, 24, 35, 221, 31, 78, 45, 249, 72, 79, 242, 101, 142, 120, 92, 88, 25, 141,
    229, 152, 87, 103, 127, 5, 100, 175, 99, 182, 254, 245, 183, 60, 165, 206, 233, 104, 68, 224,
    77, 67, 105, 41, 46, 172, 21, 89, 168, 10, 158, 110, 71, 223, 52, 53, 106, 207, 220, 34, 201,
    192, 155, 137, 212, 237, 171, 18, 162, 13, 82, 187, 2, 47, 169, 215, 97, 30, 180, 80, 4, 246,
    194, 22, 37, 134, 86, 85, 9, 190, 145,
];
/// Which q permutation each byte position uses at each stage of `h`
/// (`0` = q0, `1` = q1), from the Twofish paper's figure 2.
const TWOFISH_Q_SELECT: [[u8; 5]; 4] = [
    [1, 1, 0, 0, 1],
    [0, 1, 1, 0, 0],
    [0, 0, 0, 1, 1],
    [1, 0, 1, 1, 0],
];
/// The MDS matrix of the Twofish specification.
const TWOFISH_MDS: [[u8; 4]; 4] = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
];
/// The Reed-Solomon matrix RS of the Twofish specification.
const TWOFISH_RS: [[u8; 8]; 4] = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
];

/// Multiply two bytes in GF(2^8) modulo the polynomial whose low byte is
/// `modulus` (the implicit x^8 term is dropped by the 8-bit result).
fn twofish_gf_multiply(modulus: u8, mut a: u8, b: u8) -> u8 {
    let mut shift = b as u32;
    let mut result = 0u8;
    while a != 0 {
        if a & 1 != 0 {
            result ^= shift as u8;
        }
        a >>= 1;
        shift <<= 1;
        if shift & 0x100 != 0 {
            shift ^= modulus as u32;
        }
    }
    result
}

fn twofish_q(index: usize, stage: usize, value: u8) -> u8 {
    if TWOFISH_Q_SELECT[index][stage] == 0 {
        TWOFISH_Q0[value as usize]
    } else {
        TWOFISH_Q1[value as usize]
    }
}

fn twofish_h_byte(k: usize, i: usize, x: u8, l0: u8, l1: u8, l2: u8, l3: u8) -> u32 {
    let stage0 = twofish_q(i, 0, x);
    let stage1 = twofish_q(i, 1, if k == 3 { x } else { l3 ^ stage0 });
    let stage2 = twofish_q(i, 2, if k == 2 { x } else { l2 ^ stage1 });
    let stage3 = twofish_q(i, 3, l1 ^ stage2);
    let y = twofish_q(i, 4, l0 ^ stage3);
    let mut out = 0u32;
    for (j, row) in TWOFISH_MDS.iter().enumerate() {
        out |= (twofish_gf_multiply(0x69, row[i], y) as u32) << (8 * j);
    }
    out
}

fn twofish_h(k: usize, x: u8, l: [u32; 4]) -> u32 {
    let mut out = 0u32;
    for i in 0..4 {
        out ^= twofish_h_byte(
            k,
            i,
            x,
            (l[0] >> (8 * i)) as u8,
            (l[1] >> (8 * i)) as u8,
            (l[2] >> (8 * i)) as u8,
            (l[3] >> (8 * i)) as u8,
        );
    }
    out
}

/// `RS * M`, the key-dependent S words of Twofish.
fn twofish_compute_s(m1: u32, m2: u32) -> u32 {
    let mut s = 0u32;
    for (i, row) in TWOFISH_RS.iter().enumerate() {
        let mut byte = 0u8;
        for j in 0..4 {
            byte ^= twofish_gf_multiply(0x4d, (m1 >> (8 * j)) as u8, row[j]);
            byte ^= twofish_gf_multiply(0x4d, (m2 >> (8 * j)) as u8, row[j + 4]);
        }
        s |= (byte as u32) << (8 * i);
    }
    s
}

/// Twofish's expanded key: 40 subkeys and the four key-dependent S-boxes.
pub(crate) struct TwofishKey {
    keys: [u32; 40],
    s_box: [[u32; 256]; 4],
}

impl TwofishKey {
    fn new(key: &[u8]) -> Result<Self, VeraCryptError> {
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(VeraCryptError::InvalidKeySize(key.len()));
        }
        let mut key_copy = [0u8; 32];
        key_copy[..key.len()].copy_from_slice(key);
        let mut m = [0u32; 8];
        for (word, chunk) in m.iter_mut().zip(key_copy.chunks_exact(4)) {
            *word = u32::from_le_bytes(chunk.try_into().expect("a 4-byte word"));
        }
        let k = match key.len() {
            16 => 2,
            24 => 3,
            _ => 4,
        };
        let mut keys = [0u32; 40];
        for i in 0..20 {
            let mut t = twofish_h(k, (2 * i + 1) as u8, [m[1], m[3], m[5], m[7]]).rotate_left(8);
            let even = t.wrapping_add(twofish_h(k, (2 * i) as u8, [m[0], m[2], m[4], m[6]]));
            keys[2 * i] = even;
            t = t.wrapping_add(even).rotate_left(9);
            keys[2 * i + 1] = t;
        }
        let mut s = [0u32; 4];
        for i in 0..k {
            s[k - 1 - i] = twofish_compute_s(m[2 * i], m[2 * i + 1]);
        }
        let mut s_box = [[0u32; 256]; 4];
        for (i, row) in s_box.iter_mut().enumerate() {
            for (j, value) in row.iter_mut().enumerate() {
                *value = twofish_h_byte(
                    k,
                    i,
                    j as u8,
                    (s[0] >> (8 * i)) as u8,
                    (s[1] >> (8 * i)) as u8,
                    (s[2] >> (8 * i)) as u8,
                    (s[3] >> (8 * i)) as u8,
                );
            }
        }
        Ok(Self { keys, s_box })
    }

    fn g1(&self, value: u32) -> u32 {
        self.s_box[0][(value & 0xff) as usize]
            ^ self.s_box[1][((value >> 8) & 0xff) as usize]
            ^ self.s_box[2][((value >> 16) & 0xff) as usize]
            ^ self.s_box[3][(value >> 24) as usize]
    }

    fn g2(&self, value: u32) -> u32 {
        self.s_box[1][(value & 0xff) as usize]
            ^ self.s_box[2][((value >> 8) & 0xff) as usize]
            ^ self.s_box[3][((value >> 16) & 0xff) as usize]
            ^ self.s_box[0][(value >> 24) as usize]
    }

    fn encrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        let words = load_block_le(block);
        let mut r0 = words[0] ^ self.keys[0];
        let mut r1 = words[1] ^ self.keys[1];
        let mut r2 = words[2] ^ self.keys[2];
        let mut r3 = words[3] ^ self.keys[3];
        for i in 0..8 {
            let t1 = self.g2(r1);
            let t0 = self.g1(r0).wrapping_add(t1);
            r3 = (t1.wrapping_add(t0).wrapping_add(self.keys[4 * i + 9])) ^ r3.rotate_left(1);
            r2 ^= t0.wrapping_add(self.keys[4 * i + 8]);
            r2 = r2.rotate_right(1);
            let t1 = self.g2(r3);
            let t0 = self.g1(r2).wrapping_add(t1);
            r1 = (t1.wrapping_add(t0).wrapping_add(self.keys[4 * i + 11])) ^ r1.rotate_left(1);
            r0 ^= t0.wrapping_add(self.keys[4 * i + 10]);
            r0 = r0.rotate_right(1);
        }
        let out = [
            r2 ^ self.keys[4],
            r3 ^ self.keys[5],
            r0 ^ self.keys[6],
            r1 ^ self.keys[7],
        ];
        store_block_le(block, &out);
    }

    fn decrypt_block(&self, block: &mut [u8; BLOCK_BYTES]) {
        let words = load_block_le(block);
        let mut r0 = words[2] ^ self.keys[6];
        let mut r1 = words[3] ^ self.keys[7];
        let mut r2 = words[0] ^ self.keys[4];
        let mut r3 = words[1] ^ self.keys[5];
        for i in 0..8 {
            let t1 = self.g2(r3);
            let t0 = self.g1(r2).wrapping_add(t1);
            r1 ^= t1.wrapping_add(t0).wrapping_add(self.keys[39 - 4 * i]);
            r1 = r1.rotate_right(1);
            r0 = (t0.wrapping_add(self.keys[38 - 4 * i])) ^ r0.rotate_left(1);
            let t1 = self.g2(r1);
            let t0 = self.g1(r0).wrapping_add(t1);
            r3 ^= t1.wrapping_add(t0).wrapping_add(self.keys[37 - 4 * i]);
            r3 = r3.rotate_right(1);
            r2 = (t0.wrapping_add(self.keys[36 - 4 * i])) ^ r2.rotate_left(1);
        }
        let out = [
            r0 ^ self.keys[0],
            r1 ^ self.keys[1],
            r2 ^ self.keys[2],
            r3 ^ self.keys[3],
        ];
        store_block_le(block, &out);
    }
}

/// A minimal CRC-32 (IEEE) used by VeraCrypt headers.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
