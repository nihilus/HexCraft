//! BitLocker Drive Encryption volume decryption.
//!
//! Parses the FVE boot sector and metadata block of a BitLocker volume,
//! derives the volume master key (VMK) from a recovery password, a user
//! password, a startup key (external key / BEK file) or a clear key, and
//! decrypts the full volume encryption key (FVEK) and sector data.
//!
//! The cryptographic primitives are implemented here on top of the crate's
//! SHA-256 dependency and the AES implementation in [`crate::luks`]:
//! AES-CCM as Microsoft uses it for the key data (12-byte nonce, 16-byte
//! MAC), the BitLocker chain-hash key stretch, and the Elephant diffuser of
//! the Vista/7 AES-CBC scheme. Sector data is decrypted with AES-XTS
//! (Windows 8 and later) or AES-CBC with or without the diffuser.
//!
//! # Verification
//!
//! Windows interoperability is **not** end-to-end verified here: no real
//! BitLocker volume exists in this environment. The primitives are checked
//! against published vectors (RFC 3610) and reference implementations
//! (dislocker, libbde), and the volume handling against synthetic FVE
//! volumes built in the tests. Key material is never printed by `Debug`
//! and is wiped when the volume is dropped.

use sha2::{Digest, Sha256};

use crate::luks::{Aes, aes_xts_decrypt};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Size of the BitLocker boot sector.
const BOOT_SECTOR_SIZE: usize = 512;
/// The boot sector signature `-FVE-FS-` starts at this offset.
const BOOT_SIGNATURE_OFFSET: usize = 3;
const BOOT_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
/// FVE metadata block signature.
const METADATA_SIGNATURE: &[u8; 8] = b"-FVE-FS-";
/// Size of the FVE metadata block header that precedes the metadata header.
const METADATA_BLOCK_HEADER_SIZE: usize = 64;
/// Size of the metadata header itself (`bde_metadata_header_v1_t`).
const METADATA_HEADER_SIZE: usize = 48;
/// Size of one FVE metadata entry header.
const ENTRY_HEADER_SIZE: usize = 8;
/// Upper bound on a metadata block, so a hostile size cannot make us
/// allocate or scan without limit. Real blocks are at most 64 KiB.
const MAX_METADATA_SIZE: usize = 4 * 1024 * 1024;
/// Depth limit for nested metadata entries (VMK -> stretch -> AES-CCM).
const MAX_NESTING_DEPTH: usize = 4;
/// Size of the AES-CCM nonce in the key datums.
const CCM_NONCE_SIZE: usize = 12;
/// Size of the AES-CCM tag in the key datums.
const CCM_TAG_SIZE: usize = 16;
/// Iterations of the BitLocker chain hash.
pub const STRETCH_ITERATIONS: u64 = 0x100000;
/// Size of the chain-hash state that is hashed each iteration:
/// `updated_hash[32] || password_hash[32] || salt[16] || hash_count(u64)`.
const CHAIN_HASH_SIZE: usize = 88;

// FVE metadata entry types. Both the libbde numbering (startup key 0x0006,
// description 0x0007) and the variant with those two shifted by one are
// accepted, since only the value type makes the payload unambiguous.
const ENTRY_VMK: u16 = 0x0002;
const ENTRY_FVEK: u16 = 0x0003;
const ENTRY_FVEK_ALT: u16 = 0x0004;
const ENTRY_STARTUP_KEY: u16 = 0x0006;
const ENTRY_STARTUP_KEY_ALT: u16 = 0x0007;
const ENTRY_DESCRIPTION: u16 = 0x0007;
const ENTRY_DESCRIPTION_ALT: u16 = 0x0008;

// FVE metadata value types.
const VALUE_KEY: u16 = 0x0001;
const VALUE_UNICODE: u16 = 0x0002;
const VALUE_STRETCH_KEY: u16 = 0x0003;
const VALUE_AES_CCM: u16 = 0x0005;
const VALUE_VMK: u16 = 0x0008;
const VALUE_EXTERNAL_KEY: u16 = 0x0009;

// VMK protection types.
const PROTECTION_CLEAR_KEY: u16 = 0x0000;
const PROTECTION_TPM: u16 = 0x0100;
const PROTECTION_STARTUP_KEY: u16 = 0x0200;
const PROTECTION_TPM_PIN: u16 = 0x0500;
const PROTECTION_RECOVERY_PASSWORD: u16 = 0x0800;
const PROTECTION_PASSWORD: u16 = 0x2000;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a BitLocker volume could not be opened, unlocked or read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BitLockerError {
    /// The input ends before a structure that must be complete.
    Truncated { needed: usize, available: usize },
    /// The boot sector does not carry the BitLocker signature.
    BadSignature,
    /// The boot sector is signed but its geometry is unusable.
    InvalidBootSector(String),
    /// No FVE metadata block could be found.
    NoMetadata,
    /// A metadata block is present but inconsistent.
    InvalidMetadata(String),
    /// An FVE metadata block version this module does not handle.
    UnsupportedVersion(u16),
    /// An encryption method this module does not implement.
    UnsupportedEncryptionMethod(u16),
    /// The recovery password is malformed.
    InvalidRecoveryPassword(String),
    /// A key of a size the operation cannot use.
    InvalidKeySize(usize),
    /// No key protector of the requested kind exists.
    NoKeyProtector,
    /// The password or key opened no key protector.
    WrongPassword,
    /// The AES-CCM authentication tag did not match.
    MacMismatch,
    /// The volume has no usable key yet; unlock it first.
    Locked,
    /// A read range lies outside the volume.
    OffsetOutOfRange {
        offset: usize,
        length: usize,
        data_len: usize,
    },
    /// A cryptographic parameter or input is unusable.
    Crypto(String),
}

impl std::fmt::Display for BitLockerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BitLockerError::Truncated { needed, available } => {
                write!(
                    formatter,
                    "truncated BitLocker data: need {needed} bytes, have {available}"
                )
            }
            BitLockerError::BadSignature => {
                write!(formatter, "not a BitLocker volume (no -FVE-FS- signature)")
            }
            BitLockerError::InvalidBootSector(reason) => {
                write!(formatter, "invalid BitLocker boot sector: {reason}")
            }
            BitLockerError::NoMetadata => write!(formatter, "no FVE metadata block found"),
            BitLockerError::InvalidMetadata(reason) => {
                write!(formatter, "invalid FVE metadata: {reason}")
            }
            BitLockerError::UnsupportedVersion(version) => {
                write!(formatter, "unsupported FVE metadata version {version}")
            }
            BitLockerError::UnsupportedEncryptionMethod(method) => {
                write!(formatter, "unsupported encryption method 0x{method:04X}")
            }
            BitLockerError::InvalidRecoveryPassword(reason) => {
                write!(formatter, "invalid recovery password: {reason}")
            }
            BitLockerError::InvalidKeySize(size) => {
                write!(formatter, "invalid key size {size} bytes")
            }
            BitLockerError::NoKeyProtector => write!(formatter, "no usable key protector"),
            BitLockerError::WrongPassword => write!(formatter, "wrong password or key"),
            BitLockerError::MacMismatch => {
                write!(formatter, "AES-CCM authentication tag mismatch")
            }
            BitLockerError::Locked => write!(formatter, "volume is locked"),
            BitLockerError::OffsetOutOfRange {
                offset,
                length,
                data_len,
            } => write!(
                formatter,
                "range {offset}..{} lies outside the volume ({data_len} bytes)",
                offset.saturating_add(*length)
            ),
            BitLockerError::Crypto(reason) => write!(formatter, "cryptographic error: {reason}"),
        }
    }
}

impl std::error::Error for BitLockerError {}

impl From<crate::luks::LuksError> for BitLockerError {
    fn from(error: crate::luks::LuksError) -> Self {
        match error {
            crate::luks::LuksError::InvalidKeySize(size) => BitLockerError::InvalidKeySize(size),
            crate::luks::LuksError::InvalidDataLength { expected, actual } => {
                BitLockerError::Crypto(format!(
                    "invalid data length: expected {expected}, got {actual}"
                ))
            }
            other => BitLockerError::Crypto(other.to_string()),
        }
    }
}

fn truncated(needed: usize, available: usize) -> BitLockerError {
    BitLockerError::Truncated { needed, available }
}

// ---------------------------------------------------------------------------
// Secret handling
// ---------------------------------------------------------------------------

/// Overwrite a buffer with zeroes that the optimiser may not drop.
fn zero(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // Volatile: the wipe must survive dead-store elimination.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Heap buffer of key material, wiped when dropped.
struct Secret(Vec<u8>);

impl Secret {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Secret(<redacted, {} bytes>)", self.0.len())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zero(&mut self.0);
    }
}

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

// ---------------------------------------------------------------------------
// Bounds-checked readers
// ---------------------------------------------------------------------------

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let raw = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let raw = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let raw = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    let raw = data.get(offset..offset.checked_add(N)?)?;
    raw.try_into().ok()
}

/// Format a GUID the way Windows writes it: the first three fields are
/// little-endian, the last two are a byte string.
pub(crate) fn format_guid(raw: &[u8; 16]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        u16::from_le_bytes([raw[4], raw[5]]),
        u16::from_le_bytes([raw[6], raw[7]]),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

/// Decode a NUL-terminated UTF-16 little-endian string.
fn utf16le_string(raw: &[u8]) -> Option<String> {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    if units.is_empty() {
        return None;
    }
    let text: String = char::decode_utf16(units)
        .filter_map(|unit| unit.ok())
        .collect();
    let text = text.trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

// ---------------------------------------------------------------------------
// AES-CCM
// ---------------------------------------------------------------------------

/// Longest nonce CCM accepts (with a 2-byte length field).
const CCM_MIN_NONCE: usize = 7;
const CCM_MAX_NONCE: usize = 13;

fn ccm_tag_length_valid(tag_len: usize) -> bool {
    (4..=16).contains(&tag_len) && tag_len.is_multiple_of(2)
}

/// Length field size `L = 15 - nonce_len`, validated.
fn ccm_length_size(nonce: &[u8]) -> Result<usize, BitLockerError> {
    if nonce.len() < CCM_MIN_NONCE || nonce.len() > CCM_MAX_NONCE {
        return Err(BitLockerError::Crypto(format!(
            "AES-CCM nonce of {} bytes is not in {CCM_MIN_NONCE}..={CCM_MAX_NONCE}",
            nonce.len()
        )));
    }
    Ok(15 - nonce.len())
}

/// The counter block `A_i = flags || nonce || i`.
fn ccm_counter_block(nonce: &[u8], counter: u64, length_size: usize) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0] = (length_size - 1) as u8;
    block[1..1 + nonce.len()].copy_from_slice(nonce);
    let counter_bytes = counter.to_be_bytes();
    block[16 - length_size..].copy_from_slice(&counter_bytes[8 - length_size..]);
    block
}

/// One CBC-MAC step: `state = E(state XOR block)`.
fn ccm_mac_block(cipher: &Aes, state: &mut [u8; 16], block: &[u8; 16]) {
    for (byte, input) in state.iter_mut().zip(block) {
        *byte ^= input;
    }
    cipher.encrypt_block(state);
}

/// CBC-MAC over `B0`, the encoded associated data and the message.
fn ccm_mac(
    cipher: &Aes,
    nonce: &[u8],
    associated_data: &[u8],
    message: &[u8],
    tag_len: usize,
    length_size: usize,
) -> [u8; 16] {
    let mut state = [0u8; 16];

    let mut b0 = [0u8; 16];
    let adata_flag = if associated_data.is_empty() { 0 } else { 0x40 };
    b0[0] = adata_flag | (((tag_len as u8 - 2) / 2) << 3) | (length_size as u8 - 1);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let message_length = (message.len() as u64).to_be_bytes();
    b0[16 - length_size..].copy_from_slice(&message_length[8 - length_size..]);
    ccm_mac_block(cipher, &mut state, &b0);
    zero(&mut b0);

    if !associated_data.is_empty() {
        let mut encoded = Vec::with_capacity(associated_data.len() + 10);
        if associated_data.len() < 0xff00 {
            encoded.extend_from_slice(&(associated_data.len() as u16).to_be_bytes());
        } else if associated_data.len() <= u32::MAX as usize {
            encoded.extend_from_slice(&[0xff, 0xfe]);
            encoded.extend_from_slice(&(associated_data.len() as u32).to_be_bytes());
        } else {
            encoded.extend_from_slice(&[0xff, 0xff]);
            encoded.extend_from_slice(&(associated_data.len() as u64).to_be_bytes());
        }
        encoded.extend_from_slice(associated_data);
        for chunk in encoded.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            ccm_mac_block(cipher, &mut state, &block);
        }
        zero(&mut encoded);
    }

    for chunk in message.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        ccm_mac_block(cipher, &mut state, &block);
    }
    state
}

/// CTR keystream applied to `data`, starting at counter 1.
fn ccm_apply_keystream(cipher: &Aes, nonce: &[u8], length_size: usize, data: &mut [u8]) {
    let mut counter: u64 = 1;
    for chunk in data.chunks_mut(16) {
        let mut block = ccm_counter_block(nonce, counter, length_size);
        cipher.encrypt_block(&mut block);
        for (byte, key) in chunk.iter_mut().zip(block.iter()) {
            *byte ^= key;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Encrypt and authenticate with AES-CCM, returning `(ciphertext, tag)`.
///
/// The nonce may be 7 to 13 bytes (BitLocker uses 12); `tag_len` is one of
/// the even values 4 to 16 (BitLocker uses 16). Associated data is
/// authenticated but not encrypted, as in RFC 3610.
pub fn aes_ccm_encrypt(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    plaintext: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), BitLockerError> {
    let length_size = ccm_length_size(nonce)?;
    if !ccm_tag_length_valid(tag_len) {
        return Err(BitLockerError::Crypto(format!(
            "AES-CCM tag length {tag_len} is not an even value in 4..=16"
        )));
    }
    if length_size < 8 && (plaintext.len() as u64) >= (1u64 << (8 * length_size)) {
        return Err(BitLockerError::Crypto(format!(
            "message of {} bytes does not fit the AES-CCM length field",
            plaintext.len()
        )));
    }
    let cipher = Aes::new(key)?;

    let mac = ccm_mac(
        &cipher,
        nonce,
        associated_data,
        plaintext,
        tag_len,
        length_size,
    );
    let mut s0 = ccm_counter_block(nonce, 0, length_size);
    cipher.encrypt_block(&mut s0);
    let mut tag = mac;
    for (byte, stream) in tag.iter_mut().zip(&s0) {
        *byte ^= stream;
    }
    let tag = tag[..tag_len].to_vec();

    let mut ciphertext = plaintext.to_vec();
    ccm_apply_keystream(&cipher, nonce, length_size, &mut ciphertext);
    Ok((ciphertext, tag))
}

/// Decrypt and verify with AES-CCM. Nothing is returned unless the tag
/// matches.
pub fn aes_ccm_decrypt(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, BitLockerError> {
    let length_size = ccm_length_size(nonce)?;
    if !ccm_tag_length_valid(tag.len()) {
        return Err(BitLockerError::Crypto(format!(
            "AES-CCM tag length {} is not an even value in 4..=16",
            tag.len()
        )));
    }
    if length_size < 8 && (ciphertext.len() as u64) >= (1u64 << (8 * length_size)) {
        return Err(BitLockerError::Crypto(
            "ciphertext does not fit the AES-CCM length field".to_string(),
        ));
    }
    let cipher = Aes::new(key)?;

    let mut plaintext = ciphertext.to_vec();
    ccm_apply_keystream(&cipher, nonce, length_size, &mut plaintext);

    let mac = ccm_mac(
        &cipher,
        nonce,
        associated_data,
        &plaintext,
        tag.len(),
        length_size,
    );
    let mut s0 = ccm_counter_block(nonce, 0, length_size);
    cipher.encrypt_block(&mut s0);
    let mut expected = mac;
    for (byte, stream) in expected.iter_mut().zip(&s0) {
        *byte ^= stream;
    }
    if !constant_time_eq(&expected[..tag.len()], tag) {
        zero(&mut plaintext);
        return Err(BitLockerError::MacMismatch);
    }
    Ok(plaintext)
}

// ---------------------------------------------------------------------------
// Chain-hash key stretch and recovery password
// ---------------------------------------------------------------------------

/// The BitLocker chain hash: `iterations` rounds of SHA-256 over the
/// 88-byte state `updated_hash || password_hash || salt || hash_count`.
///
/// `password_hash` is `SHA256(distilled recovery password)` for a recovery
/// password and `SHA256(SHA256(UTF-16LE password))` for a user password.
/// BitLocker uses [`STRETCH_ITERATIONS`].
pub fn chain_hash(password_hash: &[u8; 32], salt: &[u8; 16], iterations: u64) -> [u8; 32] {
    let mut state = [0u8; CHAIN_HASH_SIZE];
    state[32..64].copy_from_slice(password_hash);
    state[64..80].copy_from_slice(salt);

    let mut updated = [0u8; 32];
    for count in 0..iterations {
        state[..32].copy_from_slice(&updated);
        state[80..88].copy_from_slice(&count.to_le_bytes());
        updated = Sha256::digest(state).into();
    }
    zero(&mut state);
    updated
}

/// The chain hash with BitLocker's fixed iteration count.
pub fn stretch_key(password_hash: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    chain_hash(password_hash, salt, STRETCH_ITERATIONS)
}

/// Distil an 8-block BitLocker recovery password into its 16-byte key.
///
/// Blocks may be separated by dashes, spaces or any mix of them. Each block
/// is six digits, divisible by 11 and below 720896; its last digit is the
/// checksum `(d0 - d1 + d2 - d3 + d4) mod 11`. The blocks divided by 11 are
/// the eight little-endian 16-bit words of the key.
pub fn distill_recovery_password(password: &str) -> Result<[u8; 16], BitLockerError> {
    const BLOCKS: usize = 8;
    const DIGITS: usize = 6;
    const MAX_BLOCK: u32 = 720_896; // 2^16 * 11

    let parts: Vec<&str> = password
        .split(|character: char| character == '-' || character.is_ascii_whitespace())
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() != BLOCKS {
        return Err(BitLockerError::InvalidRecoveryPassword(format!(
            "expected {BLOCKS} dash-separated blocks, got {}",
            parts.len()
        )));
    }
    let mut key = [0u8; 16];
    for (index, part) in parts.iter().enumerate() {
        let part = part.trim();
        if part.len() != DIGITS || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(BitLockerError::InvalidRecoveryPassword(format!(
                "block {} is not {DIGITS} digits",
                index + 1
            )));
        }
        let digits: Vec<u8> = part.bytes().map(|byte| byte - b'0').collect();
        let value: u32 = part.parse().map_err(|_| {
            BitLockerError::InvalidRecoveryPassword(format!("block {} is not a number", index + 1))
        })?;
        if !value.is_multiple_of(11) {
            return Err(BitLockerError::InvalidRecoveryPassword(format!(
                "block {} ({value}) is not divisible by 11",
                index + 1
            )));
        }
        if value >= MAX_BLOCK {
            return Err(BitLockerError::InvalidRecoveryPassword(format!(
                "block {} ({value}) is not below {MAX_BLOCK}",
                index + 1
            )));
        }
        let checksum = (i64::from(digits[0]) - i64::from(digits[1]) + i64::from(digits[2])
            - i64::from(digits[3])
            + i64::from(digits[4]))
        .rem_euclid(11) as u8;
        if checksum != digits[5] {
            return Err(BitLockerError::InvalidRecoveryPassword(format!(
                "block {} has checksum digit {}, expected {checksum}",
                index + 1,
                digits[5]
            )));
        }
        let word = (value / 11) as u16;
        key[index * 2..index * 2 + 2].copy_from_slice(&word.to_le_bytes());
    }
    Ok(key)
}

/// `SHA256(SHA256(UTF-16LE password))`, the chain-hash input for a user
/// password. The terminating NUL is not part of the UTF-16 data.
fn user_password_hash(password: &str) -> [u8; 32] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    let first = Sha256::digest(&utf16);
    let second = Sha256::digest(first);
    zero(&mut utf16);
    second.into()
}

// ---------------------------------------------------------------------------
// Elephant diffuser
// ---------------------------------------------------------------------------

/// Rotation amounts of diffuser A, indexed by word position.
const DIFFUSER_A_ROTATIONS: [u32; 4] = [9, 0, 13, 0];
/// Rotation amounts of diffuser B, indexed by word position.
const DIFFUSER_B_ROTATIONS: [u32; 4] = [0, 10, 0, 25];
/// A diffuser needs at least eight 32-bit words.
const DIFFUSER_MIN_WORDS: usize = 8;

fn to_words(data: &[u8]) -> Vec<u32> {
    data.chunks_exact(4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect()
}

fn from_words(words: &[u32], data: &mut [u8]) {
    for (chunk, word) in data.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

fn check_diffuser_length(data: &[u8]) -> Result<(), BitLockerError> {
    if !data.len().is_multiple_of(4) || data.len() / 4 < DIFFUSER_MIN_WORDS {
        return Err(BitLockerError::Crypto(format!(
            "diffuser needs a multiple of 4 bytes and at least {} bytes, got {}",
            DIFFUSER_MIN_WORDS * 4,
            data.len()
        )));
    }
    Ok(())
}

fn diffuser_a_decrypt(values: &mut [u32]) {
    let count = values.len();
    for _ in 0..5 {
        for index in 0..count {
            let left = values[(index + count - 2) % count];
            let rotated =
                values[(index + count - 5) % count].rotate_left(DIFFUSER_A_ROTATIONS[index % 4]);
            values[index] = values[index].wrapping_add(left ^ rotated);
        }
    }
}

fn diffuser_b_decrypt(values: &mut [u32]) {
    let count = values.len();
    for _ in 0..3 {
        for index in 0..count {
            let right = values[(index + 2) % count];
            let rotated = values[(index + 5) % count].rotate_left(DIFFUSER_B_ROTATIONS[index % 4]);
            values[index] = values[index].wrapping_add(right ^ rotated);
        }
    }
}

fn diffuser_a_encrypt(values: &mut [u32]) {
    let count = values.len();
    for _ in 0..5 {
        for index in (0..count).rev() {
            let left = values[(index + count - 2) % count];
            let rotated =
                values[(index + count - 5) % count].rotate_left(DIFFUSER_A_ROTATIONS[index % 4]);
            values[index] = values[index].wrapping_sub(left ^ rotated);
        }
    }
}

fn diffuser_b_encrypt(values: &mut [u32]) {
    let count = values.len();
    for _ in 0..3 {
        for index in (0..count).rev() {
            let right = values[(index + 2) % count];
            let rotated = values[(index + 5) % count].rotate_left(DIFFUSER_B_ROTATIONS[index % 4]);
            values[index] = values[index].wrapping_sub(right ^ rotated);
        }
    }
}

/// Apply the Elephant diffuser to a whole sector, as BitLocker does after
/// AES-CBC when decrypting (diffuser B, then A).
pub fn elephant_decrypt(data: &mut [u8]) -> Result<(), BitLockerError> {
    check_diffuser_length(data)?;
    let mut values = to_words(data);
    diffuser_b_decrypt(&mut values);
    diffuser_a_decrypt(&mut values);
    from_words(&values, data);
    Ok(())
}

/// Apply the Elephant diffuser for encryption (A, then B), the inverse of
/// [`elephant_decrypt`].
pub fn elephant_encrypt(data: &mut [u8]) -> Result<(), BitLockerError> {
    check_diffuser_length(data)?;
    let mut values = to_words(data);
    diffuser_a_encrypt(&mut values);
    diffuser_b_encrypt(&mut values);
    from_words(&values, data);
    Ok(())
}

// ---------------------------------------------------------------------------
// Metadata model
// ---------------------------------------------------------------------------

/// BitLocker encryption method codes, as stored in the metadata header and
/// key datums.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionMethod {
    /// Not encrypted, or an external key.
    None,
    /// Stretch key (0x1000/0x1001).
    StretchKey,
    /// AES-256-CCM key encryption (0x2000..=0x2005).
    AesCcmKey,
    /// AES-128-CBC with the Elephant diffuser.
    AesCbc128Diffuser,
    /// AES-256-CBC with the Elephant diffuser.
    AesCbc256Diffuser,
    /// AES-128-CBC.
    AesCbc128,
    /// AES-256-CBC.
    AesCbc256,
    /// AES-128-XTS.
    AesXts128,
    /// AES-256-XTS.
    AesXts256,
    /// A code this module does not know.
    Unknown(u16),
}

impl EncryptionMethod {
    /// Classify a 16-bit method code.
    pub fn from_code(code: u16) -> Self {
        match code {
            0x0000 => EncryptionMethod::None,
            0x1000 | 0x1001 => EncryptionMethod::StretchKey,
            0x2000..=0x2005 => EncryptionMethod::AesCcmKey,
            0x8000 => EncryptionMethod::AesCbc128Diffuser,
            0x8001 => EncryptionMethod::AesCbc256Diffuser,
            0x8002 => EncryptionMethod::AesCbc128,
            0x8003 => EncryptionMethod::AesCbc256,
            0x8004 => EncryptionMethod::AesXts128,
            0x8005 => EncryptionMethod::AesXts256,
            other => EncryptionMethod::Unknown(other),
        }
    }

    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            EncryptionMethod::None => "not encrypted",
            EncryptionMethod::StretchKey => "stretch key",
            EncryptionMethod::AesCcmKey => "AES-256-CCM key encryption",
            EncryptionMethod::AesCbc128Diffuser => "AES-128-CBC with Elephant diffuser",
            EncryptionMethod::AesCbc256Diffuser => "AES-256-CBC with Elephant diffuser",
            EncryptionMethod::AesCbc128 => "AES-128-CBC",
            EncryptionMethod::AesCbc256 => "AES-256-CBC",
            EncryptionMethod::AesXts128 => "AES-128-XTS",
            EncryptionMethod::AesXts256 => "AES-256-XTS",
            EncryptionMethod::Unknown(_) => "unknown",
        }
    }

    /// Whether sector data uses AES-XTS.
    pub fn is_xts(self) -> bool {
        matches!(
            self,
            EncryptionMethod::AesXts128 | EncryptionMethod::AesXts256
        )
    }

    /// Whether sector data uses the Elephant diffuser.
    pub fn is_diffuser(self) -> bool {
        matches!(
            self,
            EncryptionMethod::AesCbc128Diffuser | EncryptionMethod::AesCbc256Diffuser
        )
    }

    /// Size of the AES key used for the data cipher, in bytes.
    fn data_key_size(self) -> Option<usize> {
        match self {
            EncryptionMethod::AesCbc128 | EncryptionMethod::AesCbc128Diffuser => Some(16),
            EncryptionMethod::AesCbc256 | EncryptionMethod::AesCbc256Diffuser => Some(32),
            EncryptionMethod::AesXts128 => Some(32),
            EncryptionMethod::AesXts256 => Some(64),
            _ => None,
        }
    }

    /// Whether the method needs a separate tweak key.
    fn needs_tweak_key(self) -> bool {
        self.is_diffuser()
    }
}

/// What protects a volume master key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyProtectorKind {
    /// Clear key: the VMK is effectively unprotected.
    ClearKey,
    /// TPM.
    Tpm,
    /// Startup key (external key / BEK file).
    StartupKey,
    /// TPM and PIN.
    TpmPin,
    /// Recovery password.
    RecoveryPassword,
    /// User password.
    Password,
    /// A protection type this module does not know.
    Unknown(u16),
}

impl KeyProtectorKind {
    fn from_protection(value: u16) -> Self {
        match value {
            PROTECTION_CLEAR_KEY => KeyProtectorKind::ClearKey,
            PROTECTION_TPM => KeyProtectorKind::Tpm,
            PROTECTION_STARTUP_KEY => KeyProtectorKind::StartupKey,
            PROTECTION_TPM_PIN => KeyProtectorKind::TpmPin,
            PROTECTION_RECOVERY_PASSWORD => KeyProtectorKind::RecoveryPassword,
            PROTECTION_PASSWORD => KeyProtectorKind::Password,
            other => KeyProtectorKind::Unknown(other),
        }
    }

    /// Short human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            KeyProtectorKind::ClearKey => "clear key",
            KeyProtectorKind::Tpm => "TPM",
            KeyProtectorKind::StartupKey => "startup key",
            KeyProtectorKind::TpmPin => "TPM and PIN",
            KeyProtectorKind::RecoveryPassword => "recovery password",
            KeyProtectorKind::Password => "password",
            KeyProtectorKind::Unknown(_) => "unknown",
        }
    }
}

/// One key protector of a volume master key.
///
/// Key material is held privately, redacted in `Debug` and wiped on drop.
pub struct KeyProtector {
    kind: KeyProtectorKind,
    identifier: [u8; 16],
    description: Option<String>,
    stretch_salt: Option<[u8; 16]>,
    ccm: Option<CcmDatum>,
    key: Option<Secret>,
}

impl KeyProtector {
    /// Protection type.
    pub fn kind(&self) -> KeyProtectorKind {
        self.kind
    }

    /// Identifier of the protected volume master key.
    pub fn identifier(&self) -> &[u8; 16] {
        &self.identifier
    }

    /// Identifier formatted as a GUID.
    pub fn identifier_string(&self) -> String {
        format_guid(&self.identifier)
    }

    /// Optional UTF-16 description stored with the protector.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Whether this protector carries enough data to attempt an unlock.
    pub fn can_unlock(&self) -> bool {
        self.ccm.is_some()
            && (self.key.is_some()
                || self.stretch_salt.is_some()
                || self.kind == KeyProtectorKind::StartupKey)
    }

    fn debug_fields(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyProtector")
            .field("kind", &self.kind)
            .field("identifier", &format_guid(&self.identifier))
            .field("description", &self.description)
            .field("has_stretch_salt", &self.stretch_salt.is_some())
            .field("has_encrypted_key", &self.ccm.is_some())
            .field("key", &self.key)
            .finish()
    }
}

impl std::fmt::Debug for KeyProtector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.debug_fields(formatter)
    }
}

/// Metadata of the FVE block that was opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// FVE metadata block version: 1 (Vista) or 2 (Windows 7 and later).
    pub block_version: u16,
    /// Metadata header format version (1).
    pub header_version: u32,
    /// Declared metadata size, from the metadata header to the end of the
    /// entries.
    pub size: usize,
    /// Volume identifier GUID.
    pub volume_identifier: [u8; 16],
    /// Encryption method of the volume data.
    pub encryption_method: EncryptionMethod,
    /// Creation time as a Windows FILETIME.
    pub creation_time: u64,
    /// Number of metadata entries parsed.
    pub entry_count: usize,
    /// Volume description entry, when present.
    pub description: Option<String>,
}

impl Metadata {
    /// Volume identifier formatted as a GUID.
    pub fn volume_identifier_string(&self) -> String {
        format_guid(&self.volume_identifier)
    }
}

/// An AES-CCM encrypted key datum: nonce, tag and ciphertext.
#[derive(Clone)]
struct CcmDatum {
    nonce: [u8; CCM_NONCE_SIZE],
    tag: [u8; CCM_TAG_SIZE],
    data: Vec<u8>,
}

impl std::fmt::Debug for CcmDatum {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CcmDatum")
            .field("nonce", &self.nonce)
            .field("tag", &self.tag)
            .field("data_len", &self.data.len())
            .finish()
    }
}

fn parse_ccm_datum(data: &[u8]) -> Option<CcmDatum> {
    if data.len() <= CCM_NONCE_SIZE + CCM_TAG_SIZE {
        return None;
    }
    let nonce = read_array::<CCM_NONCE_SIZE>(data, 0)?;
    let tag = read_array::<CCM_TAG_SIZE>(data, CCM_NONCE_SIZE)?;
    Some(CcmDatum {
        nonce,
        tag,
        data: data[CCM_NONCE_SIZE + CCM_TAG_SIZE..].to_vec(),
    })
}

/// One metadata entry, borrowed from the metadata block.
#[derive(Clone, Copy)]
struct Entry<'a> {
    entry_type: u16,
    value_type: u16,
    data: &'a [u8],
}

fn parse_entries(data: &[u8]) -> Vec<Entry<'_>> {
    let mut entries = Vec::new();
    let mut position = 0usize;
    while let Some(header) = data.get(position..position.saturating_add(ENTRY_HEADER_SIZE)) {
        let size = u16::from_le_bytes([header[0], header[1]]) as usize;
        if size < ENTRY_HEADER_SIZE {
            break;
        }
        let Some(end) = position.checked_add(size).filter(|&end| end <= data.len()) else {
            break;
        };
        entries.push(Entry {
            entry_type: u16::from_le_bytes([header[2], header[3]]),
            value_type: u16::from_le_bytes([header[4], header[5]]),
            data: &data[position + ENTRY_HEADER_SIZE..end],
        });
        position = end;
    }
    entries
}

/// Values collected from the nested entries of a VMK, stretch key or
/// external key datum.
#[derive(Default)]
struct NestedValues {
    stretch_salt: Option<[u8; 16]>,
    ccm: Option<CcmDatum>,
    key: Option<Secret>,
    description: Option<String>,
}

fn collect_nested(entries: &[Entry<'_>], values: &mut NestedValues, depth: usize) {
    if depth > MAX_NESTING_DEPTH {
        return;
    }
    for entry in entries {
        match entry.value_type {
            VALUE_KEY => {
                if values.key.is_none()
                    && let Some(payload) = entry.data.get(4..)
                    && !payload.is_empty()
                {
                    values.key = Some(Secret::new(payload.to_vec()));
                }
            }
            VALUE_STRETCH_KEY => {
                if entry.data.len() >= 20 {
                    if values.stretch_salt.is_none()
                        && let Some(salt) = read_array::<16>(entry.data, 4)
                    {
                        values.stretch_salt = Some(salt);
                    }
                    collect_nested(&parse_entries(&entry.data[20..]), values, depth + 1);
                }
            }
            VALUE_AES_CCM => {
                if values.ccm.is_none() {
                    values.ccm = parse_ccm_datum(entry.data);
                }
            }
            VALUE_UNICODE => {
                if values.description.is_none() {
                    values.description = utf16le_string(entry.data);
                }
            }
            VALUE_EXTERNAL_KEY if entry.data.len() >= 24 => {
                collect_nested(&parse_entries(&entry.data[24..]), values, depth + 1);
            }
            _ => {}
        }
    }
}

fn parse_vmk(entry: &Entry<'_>) -> Option<KeyProtector> {
    // identifier(16) + modification time(8) + unknown(2) + protection(2)
    if entry.data.len() < 28 {
        return None;
    }
    let identifier = read_array::<16>(entry.data, 0)?;
    let protection = read_u16(entry.data, 26)?;
    let mut values = NestedValues::default();
    collect_nested(&parse_entries(&entry.data[28..]), &mut values, 0);
    Some(KeyProtector {
        kind: KeyProtectorKind::from_protection(protection),
        identifier,
        description: values.description,
        stretch_salt: values.stretch_salt,
        ccm: values.ccm,
        key: values.key,
    })
}

/// The key envelope inside an AES-CCM encrypted datum.
struct KeyEnvelope<'a> {
    key: &'a [u8],
}

fn parse_key_envelope(plaintext: &[u8]) -> Result<KeyEnvelope<'_>, BitLockerError> {
    // size(4) + version(2) + unknown(2) + encryption method(4) + key data
    if plaintext.len() < 12 {
        return Err(BitLockerError::InvalidMetadata(format!(
            "decrypted key is only {} bytes",
            plaintext.len()
        )));
    }
    let declared = read_u32(plaintext, 0).unwrap_or(0) as usize;
    let version = read_u16(plaintext, 4).unwrap_or(0);
    if version != 1 {
        return Err(BitLockerError::InvalidMetadata(format!(
            "key envelope version {version} is not 1"
        )));
    }
    if declared != plaintext.len() {
        return Err(BitLockerError::InvalidMetadata(format!(
            "key envelope declares {declared} bytes but holds {}",
            plaintext.len()
        )));
    }
    Ok(KeyEnvelope {
        key: &plaintext[12..],
    })
}

struct ParsedMetadata {
    metadata: Metadata,
    protectors: Vec<KeyProtector>,
    fvek_datums: Vec<CcmDatum>,
}

fn parse_metadata_block(data: &[u8], offset: usize) -> Result<ParsedMetadata, BitLockerError> {
    let signature = data
        .get(offset..offset.checked_add(8).ok_or_else(|| truncated(8, 0))?)
        .ok_or_else(|| truncated(offset.saturating_add(8), data.len()))?;
    if signature != METADATA_SIGNATURE {
        return Err(BitLockerError::InvalidMetadata(
            "metadata block signature is missing".to_string(),
        ));
    }
    let block_version =
        read_u16(data, offset + 10).ok_or_else(|| truncated(offset + 10 + 2, data.len()))?;
    if block_version != 1 && block_version != 2 {
        return Err(BitLockerError::UnsupportedVersion(block_version));
    }
    let metadata_size =
        read_u32(data, offset + 64).ok_or_else(|| truncated(offset + 64 + 4, data.len()))? as usize;
    let header_version =
        read_u32(data, offset + 68).ok_or_else(|| truncated(offset + 68 + 4, data.len()))?;
    let header_size =
        read_u32(data, offset + 72).ok_or_else(|| truncated(offset + 72 + 4, data.len()))? as usize;
    if header_size < METADATA_HEADER_SIZE {
        return Err(BitLockerError::InvalidMetadata(format!(
            "metadata header size {header_size} is smaller than {METADATA_HEADER_SIZE}"
        )));
    }
    if metadata_size < header_size || metadata_size > MAX_METADATA_SIZE {
        return Err(BitLockerError::InvalidMetadata(format!(
            "metadata size {metadata_size} is out of range"
        )));
    }
    let entries_start = offset
        .checked_add(METADATA_BLOCK_HEADER_SIZE)
        .and_then(|start| start.checked_add(header_size))
        .ok_or_else(|| BitLockerError::InvalidMetadata("metadata offset overflows".to_string()))?;
    let entries_end = offset
        .checked_add(METADATA_BLOCK_HEADER_SIZE)
        .and_then(|start| start.checked_add(metadata_size))
        .map(|end| end.min(data.len()))
        .ok_or_else(|| BitLockerError::InvalidMetadata("metadata size overflows".to_string()))?;
    if entries_start > entries_end {
        return Err(BitLockerError::InvalidMetadata(
            "metadata entries start after the end of the block".to_string(),
        ));
    }
    let entries = parse_entries(&data[entries_start..entries_end]);

    let volume_identifier = read_array::<16>(data, offset + 80)
        .ok_or_else(|| truncated(offset + 80 + 16, data.len()))?;
    let method_code =
        read_u16(data, offset + 100).ok_or_else(|| truncated(offset + 100 + 2, data.len()))?;
    let encryption_method = EncryptionMethod::from_code(method_code);
    let creation_time =
        read_u64(data, offset + 104).ok_or_else(|| truncated(offset + 104 + 8, data.len()))?;

    let mut protectors = Vec::new();
    let mut fvek_datums = Vec::new();
    let mut description = None;
    for entry in &entries {
        match entry.entry_type {
            ENTRY_VMK if entry.value_type == VALUE_VMK => {
                if let Some(protector) = parse_vmk(entry) {
                    protectors.push(protector);
                }
            }
            ENTRY_FVEK | ENTRY_FVEK_ALT if entry.value_type == VALUE_AES_CCM => {
                if let Some(datum) = parse_ccm_datum(entry.data) {
                    fvek_datums.push(datum);
                }
            }
            ENTRY_STARTUP_KEY | ENTRY_STARTUP_KEY_ALT if entry.value_type == VALUE_EXTERNAL_KEY => {
                let mut values = NestedValues::default();
                if entry.data.len() >= 24 {
                    collect_nested(&parse_entries(&entry.data[24..]), &mut values, 0);
                }
                if let Some(key) = values.key {
                    protectors.push(KeyProtector {
                        kind: KeyProtectorKind::StartupKey,
                        identifier: read_array::<16>(entry.data, 0).unwrap_or([0u8; 16]),
                        description: values.description,
                        stretch_salt: values.stretch_salt,
                        ccm: values.ccm,
                        key: Some(key),
                    });
                }
            }
            ENTRY_DESCRIPTION | ENTRY_DESCRIPTION_ALT
                if entry.value_type == VALUE_UNICODE && description.is_none() =>
            {
                description = utf16le_string(entry.data);
            }
            _ => {}
        }
    }

    Ok(ParsedMetadata {
        metadata: Metadata {
            block_version,
            header_version,
            size: metadata_size,
            volume_identifier,
            encryption_method,
            creation_time,
            entry_count: entries.len(),
            description,
        },
        protectors,
        fvek_datums,
    })
}

// ---------------------------------------------------------------------------
// Volume API
// ---------------------------------------------------------------------------

/// A parsed BitLocker volume, optionally unlocked.
///
/// `open` only parses the boot sector and metadata; `unlock_*` derives the
/// volume master key and decrypts the full volume encryption key; then
/// `read_decrypted` decrypts sector data. Key material is redacted in
/// `Debug` and wiped on drop.
pub struct BitLocker {
    data: Vec<u8>,
    sector_size: usize,
    metadata: Metadata,
    protectors: Vec<KeyProtector>,
    fvek_datums: Vec<CcmDatum>,
    vmk: Option<Secret>,
    fvek: Option<SectorKey>,
}

/// FVEK and, for the diffuser methods, the tweak key.
struct SectorKey {
    key: Secret,
    tweak: Option<Secret>,
}

impl BitLocker {
    /// Parse a BitLocker volume from its first bytes.
    ///
    /// The image is kept, so decrypted reads can be made later against the
    /// same buffer.
    pub fn open(bytes: &[u8]) -> Result<Self, BitLockerError> {
        if bytes.len() < BOOT_SECTOR_SIZE {
            return Err(truncated(BOOT_SECTOR_SIZE, bytes.len()));
        }
        if bytes.get(BOOT_SIGNATURE_OFFSET..BOOT_SIGNATURE_OFFSET + 8)
            != Some(BOOT_SIGNATURE.as_slice())
        {
            return Err(BitLockerError::BadSignature);
        }
        let sector_size = read_u16(bytes, 11).unwrap_or(0) as usize;
        if !(512..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(BitLockerError::InvalidBootSector(format!(
                "bytes per sector {sector_size} is not a power of two in 512..=4096"
            )));
        }
        let sectors_per_cluster = bytes.get(13).copied().unwrap_or(0) as u64;

        let mut candidates: Vec<u64> = Vec::new();
        for field in [176usize, 184, 192] {
            if let Some(value) = read_u64(bytes, field)
                && value != 0
            {
                candidates.push(value);
            }
        }
        // Windows Vista stores a cluster number at offset 56 instead.
        if let Some(cluster) = read_u64(bytes, 56).filter(|&value| value != 0)
            && let Some(offset) = cluster
                .checked_mul(sectors_per_cluster)
                .and_then(|value| value.checked_mul(sector_size as u64))
            && offset != 0
        {
            candidates.push(offset);
        }

        let mut last_error = BitLockerError::NoMetadata;
        for candidate in candidates {
            let Ok(offset) = usize::try_from(candidate) else {
                continue;
            };
            if offset
                .checked_add(METADATA_SIGNATURE.len())
                .is_none_or(|end| end > bytes.len())
            {
                continue;
            }
            if bytes.get(offset..offset + METADATA_SIGNATURE.len())
                != Some(METADATA_SIGNATURE.as_slice())
            {
                continue;
            }
            match parse_metadata_block(bytes, offset) {
                Ok(parsed) => {
                    return Ok(Self {
                        data: bytes.to_vec(),
                        sector_size,
                        metadata: parsed.metadata,
                        protectors: parsed.protectors,
                        fvek_datums: parsed.fvek_datums,
                        vmk: None,
                        fvek: None,
                    });
                }
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// Metadata of the opened FVE block.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// FVE metadata block version: 1 (Vista) or 2 (Windows 7 and later).
    pub fn metadata_version(&self) -> u32 {
        u32::from(self.metadata.block_version)
    }

    /// Encryption method of the volume data.
    pub fn encryption_method(&self) -> EncryptionMethod {
        self.metadata.encryption_method
    }

    /// Every key protector found in the metadata.
    pub fn key_protectors(&self) -> &[KeyProtector] {
        &self.protectors
    }

    /// Whether a key able to decrypt the volume is available.
    pub fn is_unlocked(&self) -> bool {
        self.fvek.is_some()
    }

    /// One-line summary of the volume and its state.
    pub fn describe(&self) -> String {
        let mut line = format!(
            "BitLocker metadata v{}, {}, {} key protector(s), {}",
            self.metadata.block_version,
            self.metadata.encryption_method.label(),
            self.protectors.len(),
            if self.is_unlocked() {
                "unlocked"
            } else {
                "locked"
            }
        );
        if let Some(description) = &self.metadata.description {
            line.push_str(", description=");
            line.push_str(description);
        }
        line
    }

    /// Unlock with a recovery password such as
    /// `471207-278498-422125-177177-561902-537405-468006-693451`.
    pub fn unlock_with_recovery_password(&mut self, password: &str) -> Result<(), BitLockerError> {
        if self.is_unlocked() {
            return Ok(());
        }
        let distilled = distill_recovery_password(password)?;
        let password_hash: [u8; 32] = Sha256::digest(distilled).into();
        self.unlock_stretched(KeyProtectorKind::RecoveryPassword, &password_hash)
    }

    /// Unlock with a user password (BitLocker To Go / password protector).
    pub fn unlock_with_password(&mut self, password: &str) -> Result<(), BitLockerError> {
        if self.is_unlocked() {
            return Ok(());
        }
        let password_hash = user_password_hash(password);
        self.unlock_stretched(KeyProtectorKind::Password, &password_hash)
    }

    /// Unlock with a startup key: the raw 32-byte external key or the
    /// contents of a `.BEK` file.
    pub fn unlock_with_key(&mut self, key: &[u8]) -> Result<(), BitLockerError> {
        if self.is_unlocked() {
            return Ok(());
        }
        let external_key = if key.len() == 32 {
            Secret::new(key.to_vec())
        } else {
            extract_bek_key(key).ok_or(BitLockerError::InvalidKeySize(key.len()))?
        };

        let mut had_candidate = false;
        let mut candidate = None;
        for protector in &self.protectors {
            if protector.kind != KeyProtectorKind::StartupKey {
                continue;
            }
            let Some(ccm) = &protector.ccm else {
                continue;
            };
            had_candidate = true;
            candidate = decrypt_vmk(ccm, external_key.bytes());
            if candidate.is_some() {
                break;
            }
        }
        match candidate {
            Some(vmk) => self.install_vmk(vmk),
            None if had_candidate => Err(BitLockerError::WrongPassword),
            None => Err(BitLockerError::NoKeyProtector),
        }
    }

    /// Unlock with the clear key stored in the metadata.
    pub fn unlock_with_clear_key(&mut self) -> Result<(), BitLockerError> {
        if self.is_unlocked() {
            return Ok(());
        }
        let mut had_candidate = false;
        let mut candidate = None;
        for protector in &self.protectors {
            if protector.kind != KeyProtectorKind::ClearKey {
                continue;
            }
            let (Some(ccm), Some(key)) = (&protector.ccm, &protector.key) else {
                continue;
            };
            had_candidate = true;
            candidate = decrypt_vmk(ccm, key.bytes());
            if candidate.is_some() {
                break;
            }
        }
        match candidate {
            Some(vmk) => self.install_vmk(vmk),
            None if had_candidate => Err(BitLockerError::WrongPassword),
            None => Err(BitLockerError::NoKeyProtector),
        }
    }

    fn unlock_stretched(
        &mut self,
        kind: KeyProtectorKind,
        password_hash: &[u8; 32],
    ) -> Result<(), BitLockerError> {
        let mut had_candidate = false;
        let mut candidate = None;
        for protector in &self.protectors {
            if protector.kind != kind {
                continue;
            }
            let (Some(ccm), Some(salt)) = (&protector.ccm, &protector.stretch_salt) else {
                continue;
            };
            had_candidate = true;
            let stretched = stretch_key(password_hash, salt);
            candidate = decrypt_vmk(ccm, &stretched);
            if candidate.is_some() {
                break;
            }
        }
        match candidate {
            Some(vmk) => self.install_vmk(vmk),
            None if had_candidate => Err(BitLockerError::WrongPassword),
            None => Err(BitLockerError::NoKeyProtector),
        }
    }

    fn install_vmk(&mut self, vmk: Secret) -> Result<(), BitLockerError> {
        self.vmk = Some(vmk);
        self.load_fvek()
    }

    fn load_fvek(&mut self) -> Result<(), BitLockerError> {
        let Some(vmk) = &self.vmk else {
            return Err(BitLockerError::Locked);
        };
        let method = self.metadata.encryption_method;
        if method.data_key_size().is_none() {
            return Err(BitLockerError::UnsupportedEncryptionMethod(method_code(
                method,
            )));
        }
        let datums = self.fvek_datums.clone();
        for datum in &datums {
            let Ok(plaintext) =
                aes_ccm_decrypt(vmk.bytes(), &datum.nonce, &[], &datum.data, &datum.tag)
            else {
                continue;
            };
            let Ok(envelope) = parse_key_envelope(&plaintext) else {
                continue;
            };
            if let Some(sector_key) = build_sector_key(method, envelope.key) {
                self.fvek = Some(sector_key);
                return Ok(());
            }
        }
        Err(BitLockerError::InvalidMetadata(
            "the FVEK could not be decrypted with the recovered VMK".to_string(),
        ))
    }

    /// Decrypt `len` bytes at absolute image offset `offset`.
    ///
    /// Offsets are volume-relative and sectors are addressed like BitLocker
    /// does: the sector number for XTS and the sector byte offset for CBC
    /// are derived from `offset`. The range must lie inside the image.
    /// Boot, metadata and virtualised sectors are not special-cased: read
    /// only encrypted payload ranges.
    pub fn read_decrypted(&self, offset: usize, len: usize) -> Result<Vec<u8>, BitLockerError> {
        let Some(sector_key) = &self.fvek else {
            return Err(BitLockerError::Locked);
        };
        let end = offset
            .checked_add(len)
            .ok_or(BitLockerError::OffsetOutOfRange {
                offset,
                length: len,
                data_len: self.data.len(),
            })?;
        if end > self.data.len() {
            return Err(BitLockerError::OffsetOutOfRange {
                offset,
                length: len,
                data_len: self.data.len(),
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let sector_size = self.sector_size;
        let first_sector = offset / sector_size;
        let last_sector = (end - 1) / sector_size;
        let mut buffer = Vec::with_capacity((last_sector - first_sector + 1) * sector_size);
        for sector in first_sector..=last_sector {
            let start = sector * sector_size;
            let available = (self.data.len() - start).min(sector_size);
            let mut unit = self.data[start..start + available].to_vec();
            self.decrypt_sector(sector_key, sector as u64, &mut unit)?;
            buffer.extend_from_slice(&unit);
        }
        let start = offset - first_sector * sector_size;
        Ok(buffer[start..start + len].to_vec())
    }

    fn decrypt_sector(
        &self,
        sector_key: &SectorKey,
        sector: u64,
        data: &mut [u8],
    ) -> Result<(), BitLockerError> {
        let method = self.metadata.encryption_method;
        let sector_size = self.sector_size as u64;
        match method {
            EncryptionMethod::AesXts128 | EncryptionMethod::AesXts256 => {
                aes_xts_decrypt(sector_key.key.bytes(), sector, data)?;
            }
            EncryptionMethod::AesCbc128
            | EncryptionMethod::AesCbc256
            | EncryptionMethod::AesCbc128Diffuser
            | EncryptionMethod::AesCbc256Diffuser => {
                let byte_offset = sector
                    .checked_mul(sector_size)
                    .ok_or_else(|| BitLockerError::Crypto("sector offset overflows".to_string()))?;
                let cipher = Aes::new(sector_key.key.bytes())?;
                let mut iv = [0u8; 16];
                iv[..8].copy_from_slice(&byte_offset.to_le_bytes());
                cipher.encrypt_block(&mut iv);
                cipher.decrypt_cbc(&iv, data)?;
                if method.is_diffuser() {
                    elephant_decrypt(data)?;
                    let Some(tweak) = &sector_key.tweak else {
                        return Err(BitLockerError::InvalidMetadata(
                            "diffuser method without a tweak key".to_string(),
                        ));
                    };
                    let tweak_cipher = Aes::new(tweak.bytes())?;
                    let mut block = [0u8; 16];
                    block[..8].copy_from_slice(&byte_offset.to_le_bytes());
                    let mut sector_key_data = [0u8; 32];
                    let mut first = block;
                    tweak_cipher.encrypt_block(&mut first);
                    sector_key_data[..16].copy_from_slice(&first);
                    block[15] = 0x80;
                    let mut second = block;
                    tweak_cipher.encrypt_block(&mut second);
                    sector_key_data[16..].copy_from_slice(&second);
                    for (index, byte) in data.iter_mut().enumerate() {
                        *byte ^= sector_key_data[index % 32];
                    }
                    zero(&mut sector_key_data);
                }
            }
            other => {
                return Err(BitLockerError::UnsupportedEncryptionMethod(method_code(
                    other,
                )));
            }
        }
        Ok(())
    }
}

fn method_code(method: EncryptionMethod) -> u16 {
    match method {
        EncryptionMethod::None => 0x0000,
        EncryptionMethod::StretchKey => 0x1000,
        EncryptionMethod::AesCcmKey => 0x2000,
        EncryptionMethod::AesCbc128Diffuser => 0x8000,
        EncryptionMethod::AesCbc256Diffuser => 0x8001,
        EncryptionMethod::AesCbc128 => 0x8002,
        EncryptionMethod::AesCbc256 => 0x8003,
        EncryptionMethod::AesXts128 => 0x8004,
        EncryptionMethod::AesXts256 => 0x8005,
        EncryptionMethod::Unknown(code) => code,
    }
}

impl std::fmt::Debug for BitLocker {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BitLocker")
            .field("sector_size", &self.sector_size)
            .field("metadata", &self.metadata)
            .field("key_protectors", &self.protectors.len())
            .field("vmk", &self.vmk)
            .field("fvek", &self.fvek.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Decrypt a VMK from an AES-CCM datum with `key`, returning it only when
/// the tag and the key envelope are valid.
fn decrypt_vmk(datum: &CcmDatum, key: &[u8]) -> Option<Secret> {
    let plaintext = aes_ccm_decrypt(key, &datum.nonce, &[], &datum.data, &datum.tag).ok()?;
    let envelope = parse_key_envelope(&plaintext).ok()?;
    if !matches!(envelope.key.len(), 16 | 24 | 32) {
        return None;
    }
    Some(Secret::new(envelope.key.to_vec()))
}

/// Split decrypted FVEK data into the data key and, for the diffuser
/// methods, the tweak key.
fn build_sector_key(method: EncryptionMethod, key_data: &[u8]) -> Option<SectorKey> {
    let key_size = method.data_key_size()?;
    let key = key_data.get(..key_size)?.to_vec();
    let tweak = if method.needs_tweak_key() {
        // The key datum holds 32 bytes of FVEK followed by 32 of tweak key;
        // only the first `key_size` bytes of each are used.
        Some(Secret::new(key_data.get(32..32 + key_size)?.to_vec()))
    } else {
        None
    };
    Some(SectorKey {
        key: Secret::new(key),
        tweak,
    })
}

/// Extract the unprotected external key from a `.BEK` file.
///
/// The file starts with an FVE metadata header (48 bytes) followed by the
/// same metadata entries as a volume, where an external key datum holds
/// the key.
fn extract_bek_key(bytes: &[u8]) -> Option<Secret> {
    let metadata_size = read_u32(bytes, 0)? as usize;
    let version = read_u32(bytes, 4)?;
    let header_size = read_u32(bytes, 8)? as usize;
    let size_copy = read_u32(bytes, 12)? as usize;
    if version != 1 || header_size != METADATA_HEADER_SIZE || metadata_size != size_copy {
        return None;
    }
    let entries = parse_entries(bytes.get(METADATA_HEADER_SIZE..metadata_size)?);
    let mut values = NestedValues::default();
    for entry in &entries {
        match entry.value_type {
            VALUE_EXTERNAL_KEY if entry.data.len() >= 24 => {
                collect_nested(&parse_entries(&entry.data[24..]), &mut values, 0);
            }
            VALUE_KEY => {
                collect_nested(std::slice::from_ref(entry), &mut values, 0);
            }
            _ => {}
        }
    }
    values.key
}
