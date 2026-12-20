//! LUKS volume unlocking.
//!
//! Parses LUKS1 and LUKS2 headers, derives keyslot keys with PBKDF2 or
//! Argon2, merges the anti-forensic stripes and decrypts payload data. The
//! cryptographic primitives are implemented here on top of the crate's SHA
//! dependencies: AES, Twofish and Serpent block ciphers, XTS, CBC with ESSIV,
//! HMAC, PBKDF2, BLAKE2b, Argon2, AES key wrap and the LUKS anti-forensic
//! splitter merge.
//!
//! Header parsing alone is available through [`LuksVolume::open`]; unlocking
//! needs the passphrase and returns a [`MasterKey`], whose contents are never
//! printed by its `Debug` implementation.

use crate::veracrypt::{BlockCipher, Cipher, VeraCryptError};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS2_SECOND_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
const LUKS1_HEADER_SIZE: usize = 592;
const LUKS1_KEY_SLOTS: usize = 8;
const LUKS1_KEY_SLOT_SIZE: usize = 48;
/// Value of an enabled LUKS1 keyslot (`LUKS_KEY_ENABLED`).
const LUKS1_KEY_ENABLED: u32 = 0x00ac_71f3;
const LUKS2_BINARY_HEADER_SIZE: usize = 4096;
const LUKS2_MIN_HEADER_SIZE: usize = 16 * 1024;
const LUKS2_MAX_HEADER_SIZE: usize = 4 * 1024 * 1024;
const LUKS2_CHECKSUM_OFFSET: usize = 448;
const LUKS2_CHECKSUM_LEN: usize = 64;
/// Sector size of keyslot-area encryption. Keyslot areas always use 512-byte
/// sectors, whatever sector size the payload uses; libcryptsetup also
/// initialises its keyslot storage with a fixed 512-byte sector size.
const SECTOR_SIZE: usize = 512;

/// Largest supported key, in bytes. LUKS keys are 128, 256 or 512 bits.
const MAX_KEY_BYTES: usize = 1024;
/// Upper bound on the ciphers of one cascade, so a hostile header cannot make
/// the chain grow without limit. Real cascades name at most three ciphers.
const MAX_CIPHER_CHAIN: usize = 8;
/// Largest key file accepted by [`LuksVolume::unlock_with_key_file`], in
/// bytes (8 MiB, the default limit of cryptsetup).
pub const MAX_KEY_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on anti-forensic stripes, so a hostile header cannot make the
/// merge allocate or loop without limit. Real volumes use 4000.
const MAX_AF_STRIPES: u32 = 1_000_000;
/// Upper bound on the material one keyslot may occupy (64 MiB).
const MAX_KEYSLOT_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on PBKDF2 iterations, so a hostile header cannot turn an
/// unlock into an unbounded computation. Real volumes stay well below this.
const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;

/// Largest memory cost [`argon2`] accepts, in KiB (2 GiB), so a hostile
/// header cannot request an unbounded allocation.
pub const ARGON2_MAX_MEMORY_KIB: u64 = 2 * 1024 * 1024;
/// Largest number of passes [`argon2`] accepts.
pub const ARGON2_MAX_TIME_COST: u64 = 10_000;
/// Largest parallelism RFC 9106 permits (2^24 - 1 lanes).
pub const ARGON2_MAX_PARALLELISM: u64 = (1 << 24) - 1;
/// Output tag length bounds accepted by [`argon2`], in bytes.
pub const ARGON2_MIN_TAG_BYTES: usize = 4;
pub const ARGON2_MAX_TAG_BYTES: usize = 1024;

// ---------------------------------------------------------------------------
// Errors and secret handling
// ---------------------------------------------------------------------------

/// Why a LUKS volume could not be opened or unlocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LuksError {
    /// The input ends before a structure that must be complete.
    TruncatedHeader { needed: usize, available: usize },
    /// The input does not start with the LUKS magic.
    BadMagic,
    /// A LUKS version this module does not handle.
    UnsupportedVersion(u16),
    /// A cipher, mode, KDF or hash that is recognised but not implemented.
    Unsupported { feature: String },
    /// The header is present but its values are inconsistent.
    InvalidHeader(String),
    /// A key of a size the cipher or XTS cannot use.
    InvalidKeySize(usize),
    /// A buffer whose length does not fit the requested operation.
    InvalidDataLength { expected: usize, actual: usize },
    /// A keyslot points its key material outside the volume.
    KeyslotOutOfRange {
        slot: usize,
        offset: u64,
        length: u64,
    },
    /// The passphrase opened no keyslot.
    WrongPassphrase,
    /// No keyslot can be tried at all.
    NoKeySlot,
    /// Neither LUKS2 header matched its stored checksum.
    ChecksumMismatch,
    /// A read or decrypt range lies outside the volume.
    OffsetOutOfRange {
        offset: usize,
        length: usize,
        data_len: usize,
    },
}

impl std::fmt::Display for LuksError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LuksError::TruncatedHeader { needed, available } => {
                write!(
                    formatter,
                    "truncated LUKS header: need {needed} bytes, have {available}"
                )
            }
            LuksError::BadMagic => write!(formatter, "not a LUKS volume (bad magic)"),
            LuksError::UnsupportedVersion(version) => {
                write!(formatter, "unsupported LUKS version {version}")
            }
            LuksError::Unsupported { feature } => write!(formatter, "unsupported {feature}"),
            LuksError::InvalidHeader(reason) => write!(formatter, "invalid LUKS header: {reason}"),
            LuksError::InvalidKeySize(size) => write!(formatter, "invalid key size {size} bytes"),
            LuksError::InvalidDataLength { expected, actual } => {
                write!(
                    formatter,
                    "invalid data length: expected {expected}, got {actual}"
                )
            }
            LuksError::KeyslotOutOfRange {
                slot,
                offset,
                length,
            } => write!(
                formatter,
                "keyslot {slot} material at {offset} (+{length} bytes) lies outside the volume"
            ),
            LuksError::WrongPassphrase => write!(formatter, "wrong passphrase"),
            LuksError::NoKeySlot => write!(formatter, "no usable keyslot"),
            LuksError::ChecksumMismatch => write!(formatter, "LUKS2 header checksum mismatch"),
            LuksError::OffsetOutOfRange {
                offset,
                length,
                data_len,
            } => write!(
                formatter,
                "range {offset}..{} lies outside the volume ({data_len} bytes)",
                offset.saturating_add(*length)
            ),
        }
    }
}

impl std::error::Error for LuksError {}

/// Overwrite a buffer with zeroes that the optimiser may not drop.
fn zero(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // Volatile: the wipe must survive dead-store elimination.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// A heap buffer holding key material, wiped when dropped.
struct Secret(Vec<u8>);

impl Secret {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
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
// Hash, HMAC and PBKDF2
// ---------------------------------------------------------------------------

/// Hash functions used by LUKS (PBKDF2, the master-key digest and the
/// anti-forensic splitter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    /// Parse a hash name as written in a LUKS header, case-insensitively.
    pub fn from_name(name: &str) -> Result<Self, LuksError> {
        match name.to_ascii_lowercase().as_str() {
            "sha1" => Ok(HashAlgorithm::Sha1),
            "sha256" => Ok(HashAlgorithm::Sha256),
            "sha384" => Ok(HashAlgorithm::Sha384),
            "sha512" => Ok(HashAlgorithm::Sha512),
            other => Err(LuksError::Unsupported {
                feature: format!("hash {other}"),
            }),
        }
    }

    /// Lowercase name, as stored in a header.
    pub fn name(self) -> &'static str {
        match self {
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::Sha256 => "sha256",
            HashAlgorithm::Sha384 => "sha384",
            HashAlgorithm::Sha512 => "sha512",
        }
    }

    /// Digest length in bytes.
    pub fn output_size(self) -> usize {
        match self {
            HashAlgorithm::Sha1 => 20,
            HashAlgorithm::Sha256 => 32,
            HashAlgorithm::Sha384 => 48,
            HashAlgorithm::Sha512 => 64,
        }
    }

    /// HMAC block size in bytes.
    fn block_size(self) -> usize {
        match self {
            HashAlgorithm::Sha1 | HashAlgorithm::Sha256 => 64,
            HashAlgorithm::Sha384 | HashAlgorithm::Sha512 => 128,
        }
    }

    /// One-shot digest.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlgorithm::Sha1 => Sha1::digest(data).to_vec(),
            HashAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
            HashAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
            HashAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// HMAC with any of the supported hashes.
pub fn hmac(hash: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
    let block_size = hash.block_size();
    let mut key_block = vec![0u8; block_size];
    if key.len() > block_size {
        key_block[..hash.output_size()].copy_from_slice(&hash.digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = vec![0u8; block_size + data.len()];
    for (out, key_byte) in inner.iter_mut().zip(&key_block) {
        *out = key_byte ^ 0x36;
    }
    inner[block_size..].copy_from_slice(data);
    let inner_digest = hash.digest(&inner);

    let mut outer = vec![0u8; block_size + inner_digest.len()];
    for (out, key_byte) in outer.iter_mut().zip(&key_block) {
        *out = key_byte ^ 0x5c;
    }
    outer[block_size..].copy_from_slice(&inner_digest);

    let result = hash.digest(&outer);
    zero(&mut key_block);
    zero(&mut inner);
    zero(&mut outer);
    result
}

/// HMAC-SHA256, the PBKDF2 PRF of modern LUKS headers.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let digest = hmac(HashAlgorithm::Sha256, key, data);
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// A hash state that has absorbed one HMAC pad block. PBKDF2 clones it per
/// PRF call instead of rehashing the pad blocks on every iteration.
enum PadState {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl PadState {
    fn new(hash: HashAlgorithm, pad: &[u8]) -> Self {
        match hash {
            HashAlgorithm::Sha1 => {
                let mut hasher = Sha1::new();
                hasher.update(pad);
                PadState::Sha1(hasher)
            }
            HashAlgorithm::Sha256 => {
                let mut hasher = Sha256::new();
                hasher.update(pad);
                PadState::Sha256(hasher)
            }
            HashAlgorithm::Sha384 => {
                let mut hasher = Sha384::new();
                hasher.update(pad);
                PadState::Sha384(hasher)
            }
            HashAlgorithm::Sha512 => {
                let mut hasher = Sha512::new();
                hasher.update(pad);
                PadState::Sha512(hasher)
            }
        }
    }

    fn digest(&self, data: &[u8]) -> Vec<u8> {
        match self {
            PadState::Sha1(hasher) => {
                let mut clone = hasher.clone();
                clone.update(data);
                clone.finalize().to_vec()
            }
            PadState::Sha256(hasher) => {
                let mut clone = hasher.clone();
                clone.update(data);
                clone.finalize().to_vec()
            }
            PadState::Sha384(hasher) => {
                let mut clone = hasher.clone();
                clone.update(data);
                clone.finalize().to_vec()
            }
            PadState::Sha512(hasher) => {
                let mut clone = hasher.clone();
                clone.update(data);
                clone.finalize().to_vec()
            }
        }
    }
}

/// PBKDF2 with HMAC over any of the supported hashes.
pub fn pbkdf2(
    hash: HashAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), LuksError> {
    if iterations == 0 {
        return Err(LuksError::InvalidHeader(
            "PBKDF2 iteration count is zero".to_string(),
        ));
    }
    if output.is_empty() {
        return Ok(());
    }
    let digest_size = hash.output_size();
    let output_len = output.len();
    let block_size = hash.block_size();
    let mut key_block = vec![0u8; block_size];
    if password.len() > block_size {
        key_block[..digest_size].copy_from_slice(&hash.digest(password));
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut inner_pad: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x36).collect();
    let mut outer_pad: Vec<u8> = key_block.iter().map(|byte| byte ^ 0x5c).collect();
    zero(&mut key_block);
    let inner = PadState::new(hash, &inner_pad);
    let outer = PadState::new(hash, &outer_pad);
    zero(&mut inner_pad);
    zero(&mut outer_pad);
    let prf = |data: &[u8]| -> Vec<u8> {
        let inner_digest = inner.digest(data);
        outer.digest(&inner_digest)
    };
    for (block_index, chunk) in output.chunks_mut(digest_size).enumerate() {
        let index = u32::try_from(block_index + 1)
            .map_err(|_| LuksError::InvalidDataLength {
                expected: u32::MAX as usize,
                actual: output_len,
            })?
            .to_be_bytes();
        let mut salt_block = Vec::with_capacity(salt.len() + index.len());
        salt_block.extend_from_slice(salt);
        salt_block.extend_from_slice(&index);

        let mut u = prf(&salt_block);
        let mut accumulator = u.clone();
        for _ in 1..iterations {
            u = prf(&u);
            for (sum, byte) in accumulator.iter_mut().zip(&u) {
                *sum ^= byte;
            }
        }
        chunk.copy_from_slice(&accumulator[..chunk.len()]);
        zero(&mut u);
        zero(&mut accumulator);
    }
    Ok(())
}

/// PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    output: &mut [u8],
) -> Result<(), LuksError> {
    pbkdf2(HashAlgorithm::Sha256, password, salt, iterations, output)
}

// ---------------------------------------------------------------------------
// BLAKE2b (RFC 7693) and Argon2 (RFC 9106)
// ---------------------------------------------------------------------------

const BLAKE2B_BLOCK_BYTES: usize = 128;
const BLAKE2B_MAX_OUTPUT_BYTES: usize = 64;
const BLAKE2B_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];
const BLAKE2B_SIGMA: [[usize; 16]; 10] = [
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
fn blake2b_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    let mut va = v[a];
    let mut vb = v[b];
    let mut vc = v[c];
    let mut vd = v[d];
    va = va.wrapping_add(vb).wrapping_add(x);
    vd = (vd ^ va).rotate_right(32);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(24);
    va = va.wrapping_add(vb).wrapping_add(y);
    vd = (vd ^ va).rotate_right(16);
    vc = vc.wrapping_add(vd);
    vb = (vb ^ vc).rotate_right(63);
    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
}

fn blake2b_compress(
    state: &mut [u64; 8],
    block: &[u8; BLAKE2B_BLOCK_BYTES],
    byte_count: u128,
    last: bool,
) {
    let mut message = [0u64; 16];
    for (word, chunk) in message.iter_mut().zip(block.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().expect("8-byte word"));
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(state);
    v[8..].copy_from_slice(&BLAKE2B_IV);
    v[12] ^= byte_count as u64;
    v[13] ^= (byte_count >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12usize {
        let sigma = &BLAKE2B_SIGMA[round % BLAKE2B_SIGMA.len()];
        blake2b_g(&mut v, 0, 4, 8, 12, message[sigma[0]], message[sigma[1]]);
        blake2b_g(&mut v, 1, 5, 9, 13, message[sigma[2]], message[sigma[3]]);
        blake2b_g(&mut v, 2, 6, 10, 14, message[sigma[4]], message[sigma[5]]);
        blake2b_g(&mut v, 3, 7, 11, 15, message[sigma[6]], message[sigma[7]]);
        blake2b_g(&mut v, 0, 5, 10, 15, message[sigma[8]], message[sigma[9]]);
        blake2b_g(&mut v, 1, 6, 11, 12, message[sigma[10]], message[sigma[11]]);
        blake2b_g(&mut v, 2, 7, 8, 13, message[sigma[12]], message[sigma[13]]);
        blake2b_g(&mut v, 3, 4, 9, 14, message[sigma[14]], message[sigma[15]]);
    }
    for (word, (low, high)) in state.iter_mut().zip(v[..8].iter().zip(&v[8..])) {
        *word ^= low ^ high;
    }
}

/// Unkeyed BLAKE2b (RFC 7693) with a variable digest length.
///
/// `output_len` is the digest length in bytes, from 1 to 64. BLAKE2b encodes
/// the length in its parameter block, so a 32-byte digest is not a truncation
/// of the 64-byte digest.
pub fn blake2b(data: &[u8], output_len: usize) -> Result<Vec<u8>, LuksError> {
    if output_len == 0 || output_len > BLAKE2B_MAX_OUTPUT_BYTES {
        return Err(LuksError::InvalidHeader(format!(
            "BLAKE2b output length {output_len} is outside 1..={BLAKE2B_MAX_OUTPUT_BYTES}"
        )));
    }
    let mut state = BLAKE2B_IV;
    state[0] ^= 0x0101_0000 ^ output_len as u64;
    if data.is_empty() {
        let block = [0u8; BLAKE2B_BLOCK_BYTES];
        blake2b_compress(&mut state, &block, 0, true);
    } else {
        let mut offset = 0usize;
        while data.len() - offset > BLAKE2B_BLOCK_BYTES {
            let block: [u8; BLAKE2B_BLOCK_BYTES] = data[offset..offset + BLAKE2B_BLOCK_BYTES]
                .try_into()
                .expect("128-byte chunk");
            offset += BLAKE2B_BLOCK_BYTES;
            blake2b_compress(&mut state, &block, offset as u128, false);
        }
        let remaining = data.len() - offset;
        let mut block = [0u8; BLAKE2B_BLOCK_BYTES];
        block[..remaining].copy_from_slice(&data[offset..]);
        blake2b_compress(&mut state, &block, data.len() as u128, true);
    }
    let mut output = Vec::with_capacity(BLAKE2B_MAX_OUTPUT_BYTES);
    for word in state {
        output.extend_from_slice(&word.to_le_bytes());
    }
    output.truncate(output_len);
    Ok(output)
}

/// Argon2 variant: data-dependent (`d`), data-independent (`i`) or the hybrid
/// (`id`) recommended for password hashing and disk encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Argon2Variant {
    D,
    I,
    Id,
}

impl Argon2Variant {
    /// Parse a LUKS2 KDF name (`argon2d`, `argon2i` or `argon2id`).
    pub fn from_name(name: &str) -> Result<Self, LuksError> {
        match name {
            "argon2d" => Ok(Argon2Variant::D),
            "argon2i" => Ok(Argon2Variant::I),
            "argon2id" => Ok(Argon2Variant::Id),
            other => Err(LuksError::Unsupported {
                feature: format!("KDF {other}"),
            }),
        }
    }

    /// Lowercase name as stored in LUKS2 metadata.
    pub fn name(self) -> &'static str {
        match self {
            Argon2Variant::D => "argon2d",
            Argon2Variant::I => "argon2i",
            Argon2Variant::Id => "argon2id",
        }
    }

    fn type_code(self) -> u32 {
        match self {
            Argon2Variant::D => 0,
            Argon2Variant::I => 1,
            Argon2Variant::Id => 2,
        }
    }
}

const ARGON2_VERSION: u32 = 0x13;
const ARGON2_BLOCK_WORDS: usize = 128;
const ARGON2_SYNC_POINTS: usize = 4;

fn zero_words(words: &mut [u64]) {
    for word in words.iter_mut() {
        // Volatile: the wipe must survive dead-store elimination.
        unsafe { std::ptr::write_volatile(word, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct Argon2Memory(Vec<u64>);

impl Argon2Memory {
    fn allocate(blocks: usize) -> Result<Self, LuksError> {
        let words = blocks
            .checked_mul(ARGON2_BLOCK_WORDS)
            .ok_or_else(|| LuksError::InvalidHeader("Argon2 memory size overflows".to_string()))?;
        let mut data = Vec::new();
        data.try_reserve_exact(words).map_err(|_| {
            LuksError::InvalidHeader(format!("Argon2 memory allocation of {words} words failed"))
        })?;
        data.resize(words, 0);
        Ok(Self(data))
    }

    fn as_slice(&self) -> &[u64] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u64] {
        &mut self.0
    }
}

impl Drop for Argon2Memory {
    fn drop(&mut self) {
        zero_words(&mut self.0);
    }
}

fn block_range(index: usize) -> std::ops::Range<usize> {
    let start = index * ARGON2_BLOCK_WORDS;
    start..start + ARGON2_BLOCK_WORDS
}

fn block_words(bytes: &[u8]) -> [u64; ARGON2_BLOCK_WORDS] {
    let mut block = [0u64; ARGON2_BLOCK_WORDS];
    for (word, chunk) in block
        .iter_mut()
        .zip(bytes.chunks_exact(std::mem::size_of::<u64>()))
    {
        *word = u64::from_le_bytes(chunk.try_into().expect("8-byte word"));
    }
    block
}

fn blamka(x: u64, y: u64) -> u64 {
    let product = (x & 0xffff_ffff).wrapping_mul(y & 0xffff_ffff);
    x.wrapping_add(y).wrapping_add(product.wrapping_mul(2))
}

#[allow(clippy::too_many_arguments)]
fn blamka_g(v: &mut [u64; ARGON2_BLOCK_WORDS], a: usize, b: usize, c: usize, d: usize) {
    let mut va = v[a];
    let mut vb = v[b];
    let mut vc = v[c];
    let mut vd = v[d];
    va = blamka(va, vb);
    vd = (vd ^ va).rotate_right(32);
    vc = blamka(vc, vd);
    vb = (vb ^ vc).rotate_right(24);
    va = blamka(va, vb);
    vd = (vd ^ va).rotate_right(16);
    vc = blamka(vc, vd);
    vb = (vb ^ vc).rotate_right(63);
    v[a] = va;
    v[b] = vb;
    v[c] = vc;
    v[d] = vd;
}

fn argon2_round(v: &mut [u64; ARGON2_BLOCK_WORDS], indices: &[usize; 16]) {
    blamka_g(v, indices[0], indices[4], indices[8], indices[12]);
    blamka_g(v, indices[1], indices[5], indices[9], indices[13]);
    blamka_g(v, indices[2], indices[6], indices[10], indices[14]);
    blamka_g(v, indices[3], indices[7], indices[11], indices[15]);
    blamka_g(v, indices[0], indices[5], indices[10], indices[15]);
    blamka_g(v, indices[1], indices[6], indices[11], indices[12]);
    blamka_g(v, indices[2], indices[7], indices[8], indices[13]);
    blamka_g(v, indices[3], indices[4], indices[9], indices[14]);
}

fn argon2_permute(block: &mut [u64; ARGON2_BLOCK_WORDS]) {
    for row in 0..8 {
        let base = 16 * row;
        let indices = [
            base,
            base + 1,
            base + 2,
            base + 3,
            base + 4,
            base + 5,
            base + 6,
            base + 7,
            base + 8,
            base + 9,
            base + 10,
            base + 11,
            base + 12,
            base + 13,
            base + 14,
            base + 15,
        ];
        argon2_round(block, &indices);
    }
    for column in 0..8 {
        let base = 2 * column;
        let indices = [
            base,
            base + 1,
            base + 16,
            base + 17,
            base + 32,
            base + 33,
            base + 48,
            base + 49,
            base + 64,
            base + 65,
            base + 80,
            base + 81,
            base + 96,
            base + 97,
            base + 112,
            base + 113,
        ];
        argon2_round(block, &indices);
    }
}

fn argon2_compress(
    previous: &[u64],
    reference: &[u64],
    old: Option<&[u64]>,
) -> [u64; ARGON2_BLOCK_WORDS] {
    let mut r = [0u64; ARGON2_BLOCK_WORDS];
    for (value, (left, right)) in r.iter_mut().zip(previous.iter().zip(reference)) {
        *value = left ^ right;
    }
    let mut z = r;
    argon2_permute(&mut z);
    if let Some(old) = old {
        for (value, (r_word, old_word)) in z.iter_mut().zip(r.iter().zip(old)) {
            *value ^= r_word ^ old_word;
        }
    } else {
        for (value, r_word) in z.iter_mut().zip(&r) {
            *value ^= r_word;
        }
    }
    z
}

fn argon2_hprime(output_len: usize, input: &[u8]) -> Result<Vec<u8>, LuksError> {
    let length = u32::try_from(output_len).map_err(|_| {
        LuksError::InvalidHeader(format!(
            "Argon2 hash output length {output_len} exceeds 2^32-1"
        ))
    })?;
    let mut initial = Vec::with_capacity(4 + input.len());
    initial.extend_from_slice(&length.to_le_bytes());
    initial.extend_from_slice(input);
    if output_len <= BLAKE2B_MAX_OUTPUT_BYTES {
        return blake2b(&initial, output_len);
    }
    let chunks = output_len.div_ceil(32) - 2;
    let mut output = Vec::with_capacity(output_len);
    let mut block = blake2b(&initial, BLAKE2B_MAX_OUTPUT_BYTES)?;
    output.extend_from_slice(&block[..32]);
    for _ in 1..chunks {
        block = blake2b(&block, BLAKE2B_MAX_OUTPUT_BYTES)?;
        output.extend_from_slice(&block[..32]);
    }
    let remaining = output_len - 32 * chunks;
    let final_block = blake2b(&block, remaining)?;
    output.extend_from_slice(&final_block);
    Ok(output)
}

struct Argon2Context {
    variant: Argon2Variant,
    time_cost: u32,
    lanes: usize,
    lane_length: usize,
    segment_length: usize,
    memory_blocks: usize,
}

fn argon2_index_alpha(
    context: &Argon2Context,
    pass: u32,
    slice: usize,
    index: usize,
    pseudo_rand: u32,
    same_lane: bool,
) -> usize {
    let lane_length = context.lane_length as u64;
    let segment_length = context.segment_length as u64;
    let slice_value = slice as u64;
    let index_value = index as u64;
    let reference_area_size = if pass == 0 {
        if slice == 0 {
            index_value - 1
        } else if same_lane {
            slice_value * segment_length + index_value - 1
        } else {
            slice_value * segment_length - u64::from(index == 0)
        }
    } else if same_lane {
        lane_length - segment_length + index_value - 1
    } else {
        lane_length - segment_length - u64::from(index == 0)
    };
    let pseudo = u64::from(pseudo_rand);
    let squared = (pseudo * pseudo) >> 32;
    let relative_position = reference_area_size - 1 - ((reference_area_size * squared) >> 32);
    let start_position = if pass == 0 || slice == ARGON2_SYNC_POINTS - 1 {
        0
    } else {
        (slice_value + 1) * segment_length
    };
    ((start_position + relative_position) % lane_length) as usize
}

fn next_addresses(
    address_block: &mut [u64; ARGON2_BLOCK_WORDS],
    input_block: &mut [u64; ARGON2_BLOCK_WORDS],
) {
    input_block[6] = input_block[6].wrapping_add(1);
    let zero = [0u64; ARGON2_BLOCK_WORDS];
    let first = argon2_compress(&zero, input_block, None);
    *address_block = argon2_compress(&zero, &first, None);
}

fn fill_argon2_segment(
    memory: &mut [u64],
    context: &Argon2Context,
    pass: u32,
    slice: usize,
    lane: usize,
) {
    let data_independent = context.variant == Argon2Variant::I
        || (context.variant == Argon2Variant::Id && pass == 0 && slice < 2);
    let mut input_block = [0u64; ARGON2_BLOCK_WORDS];
    if data_independent {
        input_block[0] = u64::from(pass);
        input_block[1] = lane as u64;
        input_block[2] = slice as u64;
        input_block[3] = context.memory_blocks as u64;
        input_block[4] = u64::from(context.time_cost);
        input_block[5] = u64::from(context.variant.type_code());
    }
    let mut address_block = [0u64; ARGON2_BLOCK_WORDS];
    let starting_index = if pass == 0 && slice == 0 { 2 } else { 0 };
    if data_independent && starting_index != 0 {
        next_addresses(&mut address_block, &mut input_block);
    }

    let segment_start = slice * context.segment_length;
    for index in starting_index..context.segment_length {
        let current_column = segment_start + index;
        let current_block = lane * context.lane_length + current_column;
        let previous_column = if current_column == 0 {
            context.lane_length - 1
        } else {
            current_column - 1
        };
        let previous_block = lane * context.lane_length + previous_column;

        let pseudo_rand = if data_independent {
            if index % ARGON2_BLOCK_WORDS == 0 {
                next_addresses(&mut address_block, &mut input_block);
            }
            address_block[index % ARGON2_BLOCK_WORDS]
        } else {
            memory[previous_block * ARGON2_BLOCK_WORDS]
        };
        let mut reference_lane = ((pseudo_rand >> 32) % context.lanes as u64) as usize;
        if pass == 0 && slice == 0 {
            reference_lane = lane;
        }
        let reference_index = argon2_index_alpha(
            context,
            pass,
            slice,
            index,
            pseudo_rand as u32,
            reference_lane == lane,
        );
        let reference_block = reference_lane * context.lane_length + reference_index;
        let current_offset = current_block * ARGON2_BLOCK_WORDS;
        let previous_offset = previous_block * ARGON2_BLOCK_WORDS;
        let reference_offset = reference_block * ARGON2_BLOCK_WORDS;
        let compressed = {
            let previous = &memory[previous_offset..previous_offset + ARGON2_BLOCK_WORDS];
            let reference = &memory[reference_offset..reference_offset + ARGON2_BLOCK_WORDS];
            let old = if pass == 0 {
                None
            } else {
                Some(&memory[current_offset..current_offset + ARGON2_BLOCK_WORDS])
            };
            argon2_compress(previous, reference, old)
        };
        memory[current_offset..current_offset + ARGON2_BLOCK_WORDS].copy_from_slice(&compressed);
    }
}

/// Derive an Argon2 tag per RFC 9106.
///
/// `password`, `salt`, `secret` and `ad` are the message P, nonce S and the
/// optional secret value K and associated data X (pass empty slices when
/// absent). `time_cost` is the number of passes, `memory_kib` the memory cost
/// in KiB, `parallelism` the number of lanes and `tag_len` the output length
/// in bytes.
///
/// Parameters are validated before any memory is allocated: `parallelism`
/// must be 1..=2^24-1, `time_cost` 1..=[`ARGON2_MAX_TIME_COST`],
/// `memory_kib` at least `8 * parallelism` and at most
/// [`ARGON2_MAX_MEMORY_KIB`] (2 GiB), and `tag_len`
/// [`ARGON2_MIN_TAG_BYTES`]..=[`ARGON2_MAX_TAG_BYTES`]. Out-of-range values
/// return [`LuksError::InvalidHeader`] instead of allocating or looping
/// without bound.
#[allow(clippy::too_many_arguments)]
pub fn argon2(
    variant: Argon2Variant,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    time_cost: u64,
    memory_kib: u64,
    parallelism: u64,
    tag_len: usize,
) -> Result<Vec<u8>, LuksError> {
    if parallelism == 0 || parallelism > ARGON2_MAX_PARALLELISM {
        return Err(LuksError::InvalidHeader(format!(
            "Argon2 parallelism {parallelism} is outside 1..={ARGON2_MAX_PARALLELISM}"
        )));
    }
    if time_cost == 0 || time_cost > ARGON2_MAX_TIME_COST {
        return Err(LuksError::InvalidHeader(format!(
            "Argon2 time cost {time_cost} is outside 1..={ARGON2_MAX_TIME_COST}"
        )));
    }
    if memory_kib > ARGON2_MAX_MEMORY_KIB {
        return Err(LuksError::InvalidHeader(format!(
            "Argon2 memory {memory_kib} KiB exceeds the {ARGON2_MAX_MEMORY_KIB} KiB cap"
        )));
    }
    let minimum_memory = parallelism
        .checked_mul(8)
        .ok_or_else(|| LuksError::InvalidHeader("Argon2 memory minimum overflows".to_string()))?;
    if memory_kib < minimum_memory {
        return Err(LuksError::InvalidHeader(format!(
            "Argon2 memory {memory_kib} KiB is below 8 * parallelism ({minimum_memory} KiB)"
        )));
    }
    if !(ARGON2_MIN_TAG_BYTES..=ARGON2_MAX_TAG_BYTES).contains(&tag_len) {
        return Err(LuksError::InvalidHeader(format!(
            "Argon2 tag length {tag_len} is outside {ARGON2_MIN_TAG_BYTES}..={ARGON2_MAX_TAG_BYTES}"
        )));
    }
    for (name, bytes) in [
        ("password", password),
        ("salt", salt),
        ("secret", secret),
        ("associated data", ad),
    ] {
        if u32::try_from(bytes.len()).is_err() {
            return Err(LuksError::InvalidHeader(format!(
                "Argon2 {name} length {} exceeds 2^32-1",
                bytes.len()
            )));
        }
    }
    let time_u32 = u32::try_from(time_cost)
        .map_err(|_| LuksError::InvalidHeader("Argon2 time cost exceeds 2^32-1".to_string()))?;
    let memory_u32 = u32::try_from(memory_kib)
        .map_err(|_| LuksError::InvalidHeader("Argon2 memory exceeds 2^32-1 KiB".to_string()))?;
    let parallelism_u32 = u32::try_from(parallelism)
        .map_err(|_| LuksError::InvalidHeader("Argon2 parallelism exceeds 2^32-1".to_string()))?;
    let tag_len_u32 = u32::try_from(tag_len)
        .map_err(|_| LuksError::InvalidHeader("Argon2 tag length exceeds 2^32-1".to_string()))?;

    let lanes = usize::try_from(parallelism)
        .map_err(|_| LuksError::InvalidHeader("Argon2 lanes do not fit in memory".to_string()))?;
    let segment_length_u64 = memory_kib / (4 * parallelism);
    let segment_length = usize::try_from(segment_length_u64).map_err(|_| {
        LuksError::InvalidHeader("Argon2 segment length does not fit in memory".to_string())
    })?;
    let lane_length = segment_length
        .checked_mul(ARGON2_SYNC_POINTS)
        .ok_or_else(|| LuksError::InvalidHeader("Argon2 lane length overflows".to_string()))?;
    let memory_blocks = lane_length
        .checked_mul(lanes)
        .ok_or_else(|| LuksError::InvalidHeader("Argon2 block count overflows".to_string()))?;

    let mut h0_input = Vec::with_capacity(64);
    h0_input.extend_from_slice(&parallelism_u32.to_le_bytes());
    h0_input.extend_from_slice(&tag_len_u32.to_le_bytes());
    h0_input.extend_from_slice(&memory_u32.to_le_bytes());
    h0_input.extend_from_slice(&time_u32.to_le_bytes());
    h0_input.extend_from_slice(&ARGON2_VERSION.to_le_bytes());
    h0_input.extend_from_slice(&variant.type_code().to_le_bytes());
    for bytes in [password, salt, secret, ad] {
        let length = u32::try_from(bytes.len()).expect("validated length");
        h0_input.extend_from_slice(&length.to_le_bytes());
        h0_input.extend_from_slice(bytes);
    }
    let h0 = blake2b(&h0_input, 64)?;

    let mut memory = Argon2Memory::allocate(memory_blocks)?;
    for lane in 0..lanes {
        for column in 0..2u32 {
            let mut input = Vec::with_capacity(h0.len() + 8);
            input.extend_from_slice(&h0);
            input.extend_from_slice(&column.to_le_bytes());
            input.extend_from_slice(&(lane as u32).to_le_bytes());
            let bytes = argon2_hprime(1024, &input)?;
            let words = block_words(&bytes);
            let block = lane * lane_length + column as usize;
            memory.as_mut_slice()[block_range(block)].copy_from_slice(&words);
        }
    }

    let context = Argon2Context {
        variant,
        time_cost: time_u32,
        lanes,
        lane_length,
        segment_length,
        memory_blocks,
    };
    for pass in 0..time_u32 {
        for slice in 0..ARGON2_SYNC_POINTS {
            for lane in 0..lanes {
                fill_argon2_segment(memory.as_mut_slice(), &context, pass, slice, lane);
            }
        }
    }

    let mut final_block = [0u64; ARGON2_BLOCK_WORDS];
    for lane in 0..lanes {
        let last_block = lane * lane_length + lane_length - 1;
        let slice = &memory.as_slice()[block_range(last_block)];
        for (accumulated, word) in final_block.iter_mut().zip(slice) {
            *accumulated ^= word;
        }
    }
    let mut final_bytes = vec![0u8; 1024];
    for (chunk, word) in final_bytes.chunks_exact_mut(8).zip(&final_block) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let tag = argon2_hprime(tag_len, &final_bytes)?;
    zero_words(&mut final_block);
    zero(&mut final_bytes);
    Ok(tag)
}

// ---------------------------------------------------------------------------
// AES
// ---------------------------------------------------------------------------

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    let mut bit = 0;
    while bit < 8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        bit += 1;
    }
    product
}

const fn gf_pow(base: u8, mut exponent: u8) -> u8 {
    let mut result = 1u8;
    let mut factor = base;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, factor);
        }
        factor = gf_mul(factor, factor);
        exponent >>= 1;
    }
    result
}

const fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    let mut index = 0;
    while index < 256 {
        let inverse = if index == 0 {
            0
        } else {
            gf_pow(index as u8, 254)
        };
        sbox[index] = inverse
            ^ inverse.rotate_left(1)
            ^ inverse.rotate_left(2)
            ^ inverse.rotate_left(3)
            ^ inverse.rotate_left(4)
            ^ 0x63;
        index += 1;
    }
    sbox
}

const fn build_inverse_sbox(sbox: [u8; 256]) -> [u8; 256] {
    let mut inverse = [0u8; 256];
    let mut index = 0;
    while index < 256 {
        inverse[sbox[index] as usize] = index as u8;
        index += 1;
    }
    inverse
}

const SBOX: [u8; 256] = build_sbox();
const INVERSE_SBOX: [u8; 256] = build_inverse_sbox(SBOX);

fn xtime(value: u8) -> u8 {
    (value << 1) ^ (((value >> 7) & 1) * 0x1b)
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    for (byte, key) in state.iter_mut().zip(round_key) {
        *byte ^= key;
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

fn inverse_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INVERSE_SBOX[*byte as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let original = *state;
    for row in 0..4 {
        for column in 0..4 {
            state[row + 4 * column] = original[row + 4 * ((column + row) % 4)];
        }
    }
}

fn inverse_shift_rows(state: &mut [u8; 16]) {
    let original = *state;
    for row in 0..4 {
        for column in 0..4 {
            state[row + 4 * column] = original[row + 4 * ((column + 4 - row) % 4)];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let index = 4 * column;
        let [a0, a1, a2, a3] = [
            state[index],
            state[index + 1],
            state[index + 2],
            state[index + 3],
        ];
        state[index] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        state[index + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        state[index + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        state[index + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

fn inverse_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let index = 4 * column;
        let [a0, a1, a2, a3] = [
            state[index],
            state[index + 1],
            state[index + 2],
            state[index + 3],
        ];
        state[index] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        state[index + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        state[index + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        state[index + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

/// AES block cipher with 128, 192 or 256-bit keys (FIPS-197).
pub struct Aes {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

impl Aes {
    /// Expand a 16, 24 or 32-byte key.
    pub fn new(key: &[u8]) -> Result<Self, LuksError> {
        let key_words = match key.len() {
            16 | 24 | 32 => key.len() / 4,
            other => return Err(LuksError::InvalidKeySize(other)),
        };
        let rounds = key_words + 6;
        let total_words = 4 * (rounds + 1);
        let mut words = [[0u8; 4]; 60];
        for (word, chunk) in words.iter_mut().zip(key.chunks_exact(4)) {
            word.copy_from_slice(chunk);
        }
        let mut round_constant = 1u8;
        for index in key_words..total_words {
            let mut temp = words[index - 1];
            if index % key_words == 0 {
                temp = [
                    SBOX[temp[1] as usize],
                    SBOX[temp[2] as usize],
                    SBOX[temp[3] as usize],
                    SBOX[temp[0] as usize],
                ];
                temp[0] ^= round_constant;
                round_constant = xtime(round_constant);
            } else if key_words > 6 && index % key_words == 4 {
                for byte in temp.iter_mut() {
                    *byte = SBOX[*byte as usize];
                }
            }
            for byte in 0..4 {
                words[index][byte] = words[index - key_words][byte] ^ temp[byte];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for round in 0..=rounds {
            for column in 0..4 {
                round_keys[round][column * 4..column * 4 + 4]
                    .copy_from_slice(&words[round * 4 + column]);
            }
        }
        for word in &mut words[..total_words] {
            zero(word);
        }
        Ok(Self { round_keys, rounds })
    }

    /// Encrypt one 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for round in 1..self.rounds {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, &self.round_keys[round]);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[self.rounds]);
    }

    /// Decrypt one 16-byte block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[self.rounds]);
        for round in (1..self.rounds).rev() {
            inverse_shift_rows(block);
            inverse_sub_bytes(block);
            add_round_key(block, &self.round_keys[round]);
            inverse_mix_columns(block);
        }
        inverse_shift_rows(block);
        inverse_sub_bytes(block);
        add_round_key(block, &self.round_keys[0]);
    }

    /// CBC encryption of a whole number of blocks.
    pub fn encrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), LuksError> {
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(LuksError::InvalidDataLength {
                expected: data.len().next_multiple_of(16).max(16),
                actual: data.len(),
            });
        }
        let mut previous = *iv;
        for block in data.chunks_exact_mut(16) {
            for (byte, chain) in block.iter_mut().zip(&previous) {
                *byte ^= chain;
            }
            let mut state = [0u8; 16];
            state.copy_from_slice(block);
            self.encrypt_block(&mut state);
            block.copy_from_slice(&state);
            previous = state;
        }
        Ok(())
    }

    /// CBC decryption of a whole number of blocks.
    pub fn decrypt_cbc(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), LuksError> {
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(LuksError::InvalidDataLength {
                expected: data.len().next_multiple_of(16).max(16),
                actual: data.len(),
            });
        }
        let mut previous = *iv;
        for block in data.chunks_exact_mut(16) {
            let mut ciphertext = [0u8; 16];
            ciphertext.copy_from_slice(block);
            let mut state = ciphertext;
            self.decrypt_block(&mut state);
            for (byte, chain) in state.iter_mut().zip(&previous) {
                *byte ^= chain;
            }
            block.copy_from_slice(&state);
            previous = ciphertext;
        }
        Ok(())
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        for round_key in &mut self.round_keys {
            zero(round_key);
        }
    }
}

// ---------------------------------------------------------------------------
// AES-XTS (IEEE 1619)
// ---------------------------------------------------------------------------

/// Multiply the 128-bit tweak by x in GF(2^128), with the XTS polynomial.
fn multiply_alpha(tweak: &mut [u8; 16]) {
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

fn xts_crypt(
    cipher: Cipher,
    key: &[u8],
    tweak: &[u8; 16],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), LuksError> {
    if !matches!(key.len(), 32 | 48 | 64) {
        return Err(LuksError::InvalidKeySize(key.len()));
    }
    if data.len() < 16 || !data.len().is_multiple_of(16) {
        return Err(LuksError::InvalidDataLength {
            expected: data.len().next_multiple_of(16).max(16),
            actual: data.len(),
        });
    }
    let (data_key, tweak_key) = key.split_at(key.len() / 2);
    let data_cipher = luks_block_cipher(cipher, data_key)?;
    let tweak_cipher = luks_block_cipher(cipher, tweak_key)?;

    let mut current = *tweak;
    tweak_cipher.encrypt_block(&mut current);
    for block in data.chunks_exact_mut(16) {
        for (byte, tweak_byte) in block.iter_mut().zip(&current) {
            *byte ^= tweak_byte;
        }
        let mut state = [0u8; 16];
        state.copy_from_slice(block);
        if decrypt {
            data_cipher.decrypt_block(&mut state);
        } else {
            data_cipher.encrypt_block(&mut state);
        }
        for (byte, tweak_byte) in state.iter_mut().zip(&current) {
            *byte ^= tweak_byte;
        }
        block.copy_from_slice(&state);
        multiply_alpha(&mut current);
    }
    Ok(())
}

fn sector_tweak(sector: u64) -> [u8; 16] {
    let mut tweak = [0u8; 16];
    tweak[..8].copy_from_slice(&sector.to_le_bytes());
    tweak
}

/// Encrypt one XTS data unit with the 128-bit data-unit number `tweak`.
pub fn aes_xts_encrypt_with_tweak(
    key: &[u8],
    tweak: &[u8; 16],
    data: &mut [u8],
) -> Result<(), LuksError> {
    xts_crypt(Cipher::Aes, key, tweak, data, false)
}

/// Decrypt one XTS data unit with the 128-bit data-unit number `tweak`.
pub fn aes_xts_decrypt_with_tweak(
    key: &[u8],
    tweak: &[u8; 16],
    data: &mut [u8],
) -> Result<(), LuksError> {
    xts_crypt(Cipher::Aes, key, tweak, data, true)
}

/// Encrypt one XTS data unit for the little-endian sector number `sector`.
pub fn aes_xts_encrypt(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), LuksError> {
    aes_xts_encrypt_with_tweak(key, &sector_tweak(sector), data)
}

/// Decrypt one XTS data unit for the little-endian sector number `sector`.
pub fn aes_xts_decrypt(key: &[u8], sector: u64, data: &mut [u8]) -> Result<(), LuksError> {
    aes_xts_decrypt_with_tweak(key, &sector_tweak(sector), data)
}

// ---------------------------------------------------------------------------
// AES key wrap (RFC 3394)
// ---------------------------------------------------------------------------

const KEY_WRAP_DEFAULT_IV: [u8; 8] = [0xa6; 8];

/// Wrap `plaintext` with AES key wrap. The plaintext must be a whole number of
/// 8-byte blocks, at least 16 bytes.
pub fn aes_key_wrap(kek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, LuksError> {
    if plaintext.len() < 16 || !plaintext.len().is_multiple_of(8) {
        return Err(LuksError::InvalidDataLength {
            expected: 16,
            actual: plaintext.len(),
        });
    }
    let cipher = Aes::new(kek)?;
    let blocks = plaintext.len() / 8;
    let mut a = KEY_WRAP_DEFAULT_IV;
    let mut r: Vec<[u8; 8]> = plaintext
        .chunks_exact(8)
        .map(|chunk| chunk.try_into().expect("8-byte chunk"))
        .collect();

    for round in 0..6u64 {
        for (index, block) in r.iter_mut().enumerate() {
            let mut state = [0u8; 16];
            state[..8].copy_from_slice(&a);
            state[8..].copy_from_slice(block);
            cipher.encrypt_block(&mut state);
            a.copy_from_slice(&state[..8]);
            let counter = (round * blocks as u64) + index as u64 + 1;
            for (byte, counter_byte) in a.iter_mut().zip(counter.to_be_bytes()) {
                *byte ^= counter_byte;
            }
            block.copy_from_slice(&state[8..]);
        }
    }

    let mut output = Vec::with_capacity(plaintext.len() + 8);
    output.extend_from_slice(&a);
    for block in &r {
        output.extend_from_slice(block);
    }
    zero(&mut a);
    for block in r.iter_mut() {
        zero(block);
    }
    Ok(output)
}

/// Unwrap an AES key-wrapped buffer, checking the RFC 3394 integrity value.
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, LuksError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(LuksError::InvalidDataLength {
            expected: 24,
            actual: wrapped.len(),
        });
    }
    let cipher = Aes::new(kek)?;
    let blocks = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().expect("8-byte prefix");
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|chunk| chunk.try_into().expect("8-byte chunk"))
        .collect();

    for round in (0..6u64).rev() {
        for index in (0..blocks).rev() {
            let counter = (round * blocks as u64) + index as u64 + 1;
            for (byte, counter_byte) in a.iter_mut().zip(counter.to_be_bytes()) {
                *byte ^= counter_byte;
            }
            let mut state = [0u8; 16];
            state[..8].copy_from_slice(&a);
            state[8..].copy_from_slice(&r[index]);
            cipher.decrypt_block(&mut state);
            a.copy_from_slice(&state[..8]);
            r[index].copy_from_slice(&state[8..]);
        }
    }

    if !constant_time_eq(&a, &KEY_WRAP_DEFAULT_IV) {
        zero(&mut a);
        for block in r.iter_mut() {
            zero(block);
        }
        return Err(LuksError::InvalidHeader(
            "AES key wrap integrity check failed".to_string(),
        ));
    }
    let mut output = Vec::with_capacity(blocks * 8);
    for block in &r {
        output.extend_from_slice(block);
    }
    zero(&mut a);
    for block in r.iter_mut() {
        zero(block);
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Anti-forensic merge
// ---------------------------------------------------------------------------

/// Apply the LUKS diffuse function to a key-sized buffer: every digest-sized
/// chunk is replaced by `Hash(big-endian chunk index || chunk)`.
fn diffuse(buffer: &mut [u8], hash: HashAlgorithm) {
    let digest_size = hash.output_size();
    let mut output = vec![0u8; buffer.len()];
    let mut index: u32 = 0;
    let mut position = 0;
    while position < buffer.len() {
        let length = (buffer.len() - position).min(digest_size);
        let mut input = Vec::with_capacity(4 + length);
        input.extend_from_slice(&index.to_be_bytes());
        input.extend_from_slice(&buffer[position..position + length]);
        let digest = hash.digest(&input);
        output[position..position + length].copy_from_slice(&digest[..length]);
        position += length;
        index += 1;
    }
    buffer.copy_from_slice(&output);
    zero(&mut output);
}

/// Size of the stored AF material: `key_len * stripes`, rounded up to a sector.
fn af_material_size(key_len: usize, stripes: u32) -> Result<usize, LuksError> {
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(LuksError::InvalidHeader(format!(
            "anti-forensic stripe count {stripes} is out of range"
        )));
    }
    let raw = key_len
        .checked_mul(stripes as usize)
        .ok_or_else(|| LuksError::InvalidHeader("anti-forensic size overflows".to_string()))?;
    let rounded = raw
        .checked_add(SECTOR_SIZE - 1)
        .map(|size| size / SECTOR_SIZE * SECTOR_SIZE)
        .ok_or_else(|| LuksError::InvalidHeader("anti-forensic size overflows".to_string()))?;
    if rounded > MAX_KEYSLOT_BYTES {
        return Err(LuksError::InvalidHeader(format!(
            "keyslot material of {rounded} bytes is too large"
        )));
    }
    Ok(rounded)
}

/// Merge AF stripes back into the key they were split from.
fn af_merge(
    material: &[u8],
    key_len: usize,
    stripes: u32,
    hash: HashAlgorithm,
) -> Result<Secret, LuksError> {
    if key_len == 0 {
        return Err(LuksError::InvalidHeader("empty key".to_string()));
    }
    if stripes == 0 || stripes > MAX_AF_STRIPES {
        return Err(LuksError::InvalidHeader(format!(
            "anti-forensic stripe count {stripes} is out of range"
        )));
    }
    let needed = key_len
        .checked_mul(stripes as usize)
        .ok_or_else(|| LuksError::InvalidHeader("anti-forensic size overflows".to_string()))?;
    if material.len() < needed {
        return Err(LuksError::InvalidDataLength {
            expected: needed,
            actual: material.len(),
        });
    }

    let mut buffer = Secret::new(vec![0u8; key_len]);
    for stripe in 0..stripes as usize - 1 {
        let start = stripe * key_len;
        for (accumulated, stored) in buffer
            .bytes_mut()
            .iter_mut()
            .zip(&material[start..start + key_len])
        {
            *accumulated ^= stored;
        }
        diffuse(buffer.bytes_mut(), hash);
    }

    let mut output = Secret::new(vec![0u8; key_len]);
    let last = (stripes as usize - 1) * key_len;
    for index in 0..key_len {
        output.bytes_mut()[index] = material[last + index] ^ buffer.bytes()[index];
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Cipher specifications and storage decryption
// ---------------------------------------------------------------------------

/// Cipher-mode names that split a specification into the cipher chain and the
/// mode with its IV generator.
const CIPHER_MODES: [&str; 3] = ["xts", "cbc", "ecb"];

/// A cipher specification such as `aes-xts-plain64`,
/// `aes-cbc-essiv:sha256` or the cascade `aes-twofish-serpent-xts-plain64`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CipherSpec {
    /// Whole cipher chain as written, e.g. `aes-twofish-serpent`.
    cipher: String,
    /// Individual ciphers of the chain, in encryption order.
    chain: Vec<String>,
    /// Mode and IV generator, e.g. `xts-plain64` or `cbc-essiv:sha256`.
    mode: String,
}

impl CipherSpec {
    fn parse(specification: &str) -> Result<Self, LuksError> {
        let tokens: Vec<&str> = specification.split('-').collect();
        if tokens.iter().any(|token| token.is_empty()) {
            return Err(LuksError::InvalidHeader(format!(
                "cipher specification {specification:?} is incomplete"
            )));
        }
        // The first known mode name ends the cipher chain. Without one, keep
        // the historical split of a single cipher and the rest as the mode,
        // so an unknown mode is reported by name at decryption time.
        let mode_index = match tokens.iter().position(|token| CIPHER_MODES.contains(token)) {
            Some(0) => {
                return Err(LuksError::InvalidHeader(format!(
                    "cipher specification {specification:?} has no cipher"
                )));
            }
            Some(index) => index,
            None => {
                if tokens.len() < 2 {
                    return Err(LuksError::InvalidHeader(format!(
                        "cipher specification {specification:?} has no mode"
                    )));
                }
                1
            }
        };
        if mode_index > MAX_CIPHER_CHAIN {
            return Err(LuksError::InvalidHeader(format!(
                "cipher specification {specification:?} names more than \
                 {MAX_CIPHER_CHAIN} ciphers"
            )));
        }
        let chain: Vec<String> = tokens[..mode_index]
            .iter()
            .map(|token| (*token).to_string())
            .collect();
        Ok(Self {
            cipher: chain.join("-"),
            chain,
            mode: tokens[mode_index..].join("-"),
        })
    }

    /// Split the mode into the cipher mode and the IV generator.
    fn mode_and_iv(&self) -> (&str, &str) {
        match self.mode.split_once('-') {
            Some((mode, iv)) => (mode, iv),
            None => (self.mode.as_str(), ""),
        }
    }

    /// Reject a chain naming a cipher this module cannot implement, before
    /// any data is decrypted.
    fn require_supported(&self) -> Result<(), LuksError> {
        for name in &self.chain {
            if supported_cipher(name).is_none() {
                return Err(LuksError::Unsupported {
                    feature: if self.chain.len() > 1 {
                        format!("cipher {name} in cascade {}", self.cipher)
                    } else {
                        format!("cipher {name}")
                    },
                });
            }
        }
        Ok(())
    }
}

/// The block cipher a lowercase LUKS cipher name selects, if supported.
fn supported_cipher(name: &str) -> Option<Cipher> {
    match name {
        "aes" => Some(Cipher::Aes),
        "twofish" => Some(Cipher::Twofish),
        "serpent" => Some(Cipher::Serpent),
        _ => None,
    }
}

fn veracrypt_error(error: VeraCryptError) -> LuksError {
    match error {
        VeraCryptError::InvalidKeySize(size) => LuksError::InvalidKeySize(size),
        VeraCryptError::Crypto(error) => error,
        other => LuksError::InvalidHeader(other.to_string()),
    }
}

/// One expanded cipher for a LUKS data key: 16, 24 or 32 bytes.
fn luks_block_cipher(cipher: Cipher, key: &[u8]) -> Result<BlockCipher, LuksError> {
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(LuksError::InvalidKeySize(key.len()));
    }
    BlockCipher::new(cipher, key).map_err(veracrypt_error)
}

/// The ESSIV cipher for a hashed sector key. ESSIV encrypts the sector
/// number with the hashed key under the sector's own cipher, so the hashed
/// key must be a key that cipher accepts: 16, 24 or 32 bytes for AES and
/// Twofish, and any non-empty length up to 32 bytes for Serpent.
fn essiv_block_cipher(cipher: Cipher, hash_key: &[u8]) -> Result<BlockCipher, LuksError> {
    let valid = match cipher {
        Cipher::Serpent => !hash_key.is_empty() && hash_key.len() <= 32,
        Cipher::Aes | Cipher::Twofish => matches!(hash_key.len(), 16 | 24 | 32),
    };
    if !valid {
        return Err(LuksError::Unsupported {
            feature: format!("ESSIV with a {}-byte hash key", hash_key.len()),
        });
    }
    BlockCipher::new(cipher, hash_key).map_err(veracrypt_error)
}

/// CBC decryption of a whole number of blocks with an expanded cipher.
fn decrypt_cbc_with(cipher: &BlockCipher, iv: &[u8; 16], data: &mut [u8]) -> Result<(), LuksError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(LuksError::InvalidDataLength {
            expected: data.len().next_multiple_of(16).max(16),
            actual: data.len(),
        });
    }
    let mut previous = *iv;
    for block in data.chunks_exact_mut(16) {
        let mut ciphertext = [0u8; 16];
        ciphertext.copy_from_slice(block);
        let mut state = ciphertext;
        cipher.decrypt_block(&mut state);
        for (byte, chain) in state.iter_mut().zip(&previous) {
            *byte ^= chain;
        }
        block.copy_from_slice(&state);
        previous = ciphertext;
    }
    Ok(())
}

/// Initialisation vector for one data unit, by IV generator name.
fn sector_iv(
    cipher: Cipher,
    iv_name: &str,
    key: &[u8],
    sector: u64,
) -> Result<[u8; 16], LuksError> {
    let mut iv = [0u8; 16];
    match iv_name {
        "plain" => {
            let value = sector as u32;
            iv[..4].copy_from_slice(&value.to_le_bytes());
        }
        "plain64" => iv[..8].copy_from_slice(&sector.to_le_bytes()),
        name if name.starts_with("essiv:") => {
            let hash = HashAlgorithm::from_name(&name["essiv:".len()..])?;
            let hash_key = hash.digest(key);
            let essiv_cipher = essiv_block_cipher(cipher, &hash_key)?;
            iv[..8].copy_from_slice(&sector.to_le_bytes());
            essiv_cipher.encrypt_block(&mut iv);
        }
        "" => {}
        other => {
            return Err(LuksError::Unsupported {
                feature: format!("IV generator {other}"),
            });
        }
    }
    Ok(iv)
}

/// Decrypt one data unit (a sector of `data.len()` bytes) in place.
///
/// `iv_sector` is the 512-byte sector number that seeds the IV or XTS tweak,
/// counted the way dm-crypt counts it. A cascade splits the key evenly among
/// its ciphers and is decrypted in reverse encryption order.
fn decrypt_data_unit(
    spec: &CipherSpec,
    key: &[u8],
    iv_sector: u64,
    data: &mut [u8],
) -> Result<(), LuksError> {
    spec.require_supported()?;
    let (mode, iv_name) = spec.mode_and_iv();
    let count = spec.chain.len();
    if count == 0 || key.is_empty() || !key.len().is_multiple_of(count) {
        return Err(LuksError::InvalidKeySize(key.len()));
    }
    let share = key.len() / count;
    for index in (0..count).rev() {
        let part = &key[index * share..index * share + share];
        let cipher =
            supported_cipher(&spec.chain[index]).ok_or_else(|| LuksError::Unsupported {
                feature: format!("cipher {}", spec.chain[index]),
            })?;
        match mode {
            "xts" => xts_crypt(cipher, part, &sector_tweak(iv_sector), data, true)?,
            "cbc" => {
                let expanded = luks_block_cipher(cipher, part)?;
                let iv = sector_iv(cipher, iv_name, part, iv_sector)?;
                decrypt_cbc_with(&expanded, &iv, data)?;
            }
            "ecb" => {
                if !data.len().is_multiple_of(16) {
                    return Err(LuksError::InvalidDataLength {
                        expected: data.len().next_multiple_of(16),
                        actual: data.len(),
                    });
                }
                let cipher = luks_block_cipher(cipher, part)?;
                for block in data.chunks_exact_mut(16) {
                    let mut state = [0u8; 16];
                    state.copy_from_slice(block);
                    cipher.decrypt_block(&mut state);
                    block.copy_from_slice(&state);
                }
            }
            other => {
                return Err(LuksError::Unsupported {
                    feature: format!("cipher mode {other}"),
                });
            }
        }
    }
    Ok(())
}

/// Decrypt keyslot material: 512-byte data units whose IV starts at zero.
fn decrypt_storage(spec: &CipherSpec, key: &[u8], data: &mut [u8]) -> Result<(), LuksError> {
    if !data.len().is_multiple_of(SECTOR_SIZE) {
        return Err(LuksError::InvalidDataLength {
            expected: data.len().next_multiple_of(SECTOR_SIZE),
            actual: data.len(),
        });
    }
    for (index, sector) in data.chunks_exact_mut(SECTOR_SIZE).enumerate() {
        decrypt_data_unit(spec, key, index as u64, sector)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bounds-checked readers
// ---------------------------------------------------------------------------

fn read_slice(data: &[u8], offset: usize, length: usize) -> Result<&[u8], LuksError> {
    let end = offset
        .checked_add(length)
        .ok_or(LuksError::TruncatedHeader {
            needed: usize::MAX,
            available: data.len(),
        })?;
    data.get(offset..end).ok_or(LuksError::TruncatedHeader {
        needed: end,
        available: data.len(),
    })
}

fn read_u16_be(data: &[u8], offset: usize) -> Result<u16, LuksError> {
    let raw = read_slice(data, offset, 2)?;
    Ok(u16::from_be_bytes([raw[0], raw[1]]))
}

fn read_u32_be(data: &[u8], offset: usize) -> Result<u32, LuksError> {
    let raw = read_slice(data, offset, 4)?;
    Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64_be(data: &[u8], offset: usize) -> Result<u64, LuksError> {
    let raw = read_slice(data, offset, 8)?;
    Ok(u64::from_be_bytes(raw.try_into().expect("8 bytes")))
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], LuksError> {
    let raw = read_slice(data, offset, N)?;
    let mut array = [0u8; N];
    array.copy_from_slice(raw);
    Ok(array)
}

/// NUL-terminated text field, trimmed of its padding.
fn text_field(data: &[u8], offset: usize, length: usize) -> Result<String, LuksError> {
    let raw = read_slice(data, offset, length)?;
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..end])
        .map_err(|_| LuksError::InvalidHeader(format!("field at offset {offset} is not UTF-8")))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(LuksError::InvalidHeader(format!(
            "field at offset {offset} is empty"
        )));
    }
    Ok(text.to_string())
}

fn checked_usize(value: u64, what: &str) -> Result<usize, LuksError> {
    usize::try_from(value)
        .map_err(|_| LuksError::InvalidHeader(format!("{what} {value} does not fit in memory")))
}

// ---------------------------------------------------------------------------
// Public volume model
// ---------------------------------------------------------------------------

/// What one keyslot of a LUKS volume contains, without any key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlotInfo {
    /// Slot number as stored in the volume.
    pub id: usize,
    /// Whether the slot is enabled (LUKS1) or defined in the metadata (LUKS2).
    pub active: bool,
    /// Key-derivation function, e.g. `pbkdf2` or `argon2id`.
    pub kdf: String,
    /// Hash used with the KDF, e.g. `sha256`.
    pub hash: String,
    /// KDF iteration count (PBKDF2) or time cost (Argon2).
    pub iterations: u64,
    /// Argon2 memory cost in KiB (0 for PBKDF2).
    pub memory_kib: u64,
    /// Argon2 parallelism (0 for PBKDF2).
    pub parallelism: u64,
    /// KDF salt.
    pub salt: Vec<u8>,
    /// Size of the volume key, in bytes.
    pub key_size: usize,
    /// Hash used by the anti-forensic splitter.
    pub af_hash: String,
    /// Anti-forensic stripe count.
    pub af_stripes: u32,
    /// Offset of the keyslot area, in bytes from the volume start.
    pub area_offset: u64,
    /// Size of the keyslot area, in bytes.
    pub area_size: u64,
    /// Cipher specification of the keyslot area, e.g. `aes-xts-plain64`.
    pub area_encryption: String,
    /// Digest that verifies this keyslot's volume key, when one is linked.
    pub digest_id: Option<usize>,
}

/// The volume key (master key) recovered by [`LuksVolume::unlock`].
///
/// Its `Debug` implementation never prints the key bytes, and the buffer is
/// wiped when the value is dropped.
pub struct MasterKey {
    bytes: Vec<u8>,
}

impl MasterKey {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The raw key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Key length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the key is empty (it never is for a real volume).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "MasterKey(<redacted, {} bytes>)",
            self.bytes.len()
        )
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        zero(&mut self.bytes);
    }
}

struct Luks1Slot {
    id: usize,
    active: bool,
    iterations: u32,
    salt: [u8; 32],
    key_material_offset: u64,
    stripes: u32,
}

struct Luks1Header {
    cipher: CipherSpec,
    hash: HashAlgorithm,
    payload_offset: u64,
    key_bytes: usize,
    master_digest: [u8; 20],
    master_digest_salt: [u8; 32],
    master_digest_iterations: u32,
    slots: Vec<Luks1Slot>,
}

struct Luks2Slot {
    id: usize,
    key_size: usize,
    kdf: Luks2Kdf,
    af_hash: HashAlgorithm,
    af_stripes: u32,
    area_offset: u64,
    area_size: u64,
    area_encryption: CipherSpec,
    area_key_size: usize,
}

enum Luks2Kdf {
    Pbkdf2 {
        hash: HashAlgorithm,
        iterations: u64,
        salt: Vec<u8>,
    },
    Argon2 {
        variant: Argon2Variant,
        salt: Vec<u8>,
        time: u64,
        memory: u64,
        cpus: u64,
    },
}

impl Luks2Kdf {
    fn name(&self) -> &str {
        match self {
            Luks2Kdf::Pbkdf2 { .. } => "pbkdf2",
            Luks2Kdf::Argon2 { variant, .. } => variant.name(),
        }
    }
}

struct Luks2Digest {
    id: usize,
    hash: HashAlgorithm,
    iterations: u64,
    salt: Vec<u8>,
    digest: Vec<u8>,
    keyslots: Vec<usize>,
}

struct Luks2Segment {
    offset: u64,
    sector_size: usize,
    iv_tweak: u64,
    encryption: CipherSpec,
}

struct Luks2Metadata {
    slots: Vec<Luks2Slot>,
    digests: Vec<Luks2Digest>,
    segment: Luks2Segment,
}

struct Luks2Header {
    metadata: Luks2Metadata,
}

enum Header {
    V1(Luks1Header),
    V2(Luks2Header),
}

/// A parsed LUKS1 or LUKS2 volume.
///
/// The volume owns the image bytes it was opened from, so decrypted reads can
/// be made later against the same buffer.
pub struct LuksVolume {
    /// Bytes holding the header and the keyslot areas.
    data: Vec<u8>,
    /// Payload device when the header is detached; keyslot areas stay in
    /// `data`.
    detached: Option<Vec<u8>>,
    header: Header,
}

impl LuksVolume {
    /// Parse a LUKS1 or LUKS2 header from the start of `bytes`.
    pub fn open(bytes: &[u8]) -> Result<Self, LuksError> {
        if bytes.len() < LUKS_MAGIC.len() {
            return Err(LuksError::TruncatedHeader {
                needed: LUKS_MAGIC.len(),
                available: bytes.len(),
            });
        }
        if &bytes[..LUKS_MAGIC.len()] != LUKS_MAGIC {
            return Err(LuksError::BadMagic);
        }
        let version = read_u16_be(bytes, 6)?;
        let header = match version {
            1 => Header::V1(parse_luks1(bytes)?),
            2 => Header::V2(parse_luks2(bytes)?),
            other => return Err(LuksError::UnsupportedVersion(other)),
        };
        Ok(Self {
            data: bytes.to_vec(),
            detached: None,
            header,
        })
    }

    /// Parse a LUKS header from `header` while the encrypted payload lives in
    /// `data`, the detached-header layout of `cryptsetup luksFormat --header`.
    ///
    /// Keyslot areas are read from `header` (which must contain them), and
    /// [`LuksVolume::read_decrypted`] reads payload bytes from `data`.
    pub fn open_detached(header: &[u8], data: &[u8]) -> Result<Self, LuksError> {
        let mut volume = Self::open(header)?;
        volume.detached = Some(data.to_vec());
        Ok(volume)
    }

    /// Bytes of the encrypted payload device.
    fn payload_data(&self) -> &[u8] {
        match &self.detached {
            Some(data) => data,
            None => &self.data,
        }
    }

    /// LUKS header version: 1 or 2.
    pub fn version(&self) -> u16 {
        match &self.header {
            Header::V1(_) => 1,
            Header::V2(_) => 2,
        }
    }

    /// Cipher chain, e.g. `aes` or `aes-twofish-serpent`.
    pub fn cipher(&self) -> &str {
        match &self.header {
            Header::V1(header) => &header.cipher.cipher,
            Header::V2(header) => &header.metadata.segment.encryption.cipher,
        }
    }

    /// Cipher mode with its IV generator, e.g. `xts-plain64`.
    pub fn mode(&self) -> &str {
        match &self.header {
            Header::V1(header) => &header.cipher.mode,
            Header::V2(header) => &header.metadata.segment.encryption.mode,
        }
    }

    /// Byte offset of the encrypted payload.
    pub fn payload_offset(&self) -> u64 {
        match &self.header {
            Header::V1(header) => header.payload_offset,
            Header::V2(header) => header.metadata.segment.offset,
        }
    }

    /// Size of one data unit, in bytes.
    pub fn sector_size(&self) -> usize {
        match &self.header {
            Header::V1(_) => SECTOR_SIZE,
            Header::V2(header) => header.metadata.segment.sector_size,
        }
    }

    /// Every keyslot, including disabled LUKS1 slots.
    pub fn key_slots(&self) -> Vec<KeySlotInfo> {
        match &self.header {
            Header::V1(header) => header
                .slots
                .iter()
                .map(|slot| {
                    let area_offset = slot.key_material_offset.saturating_mul(SECTOR_SIZE as u64);
                    KeySlotInfo {
                        id: slot.id,
                        active: slot.active,
                        kdf: "pbkdf2".to_string(),
                        hash: header.hash.name().to_string(),
                        iterations: u64::from(slot.iterations),
                        memory_kib: 0,
                        parallelism: 0,
                        salt: slot.salt.to_vec(),
                        key_size: header.key_bytes,
                        af_hash: header.hash.name().to_string(),
                        af_stripes: slot.stripes,
                        area_offset,
                        area_size: af_material_size(header.key_bytes, slot.stripes).unwrap_or(0)
                            as u64,
                        area_encryption: format!("{}-{}", header.cipher.cipher, header.cipher.mode),
                        digest_id: None,
                    }
                })
                .collect(),
            Header::V2(header) => header
                .metadata
                .slots
                .iter()
                .map(|slot| {
                    let (hash, iterations, memory_kib, parallelism, salt) = match &slot.kdf {
                        Luks2Kdf::Pbkdf2 {
                            hash,
                            iterations,
                            salt,
                        } => (hash.name().to_string(), *iterations, 0, 0, salt.clone()),
                        Luks2Kdf::Argon2 {
                            variant,
                            salt,
                            time,
                            memory,
                            cpus,
                        } => (
                            variant.name().to_string(),
                            *time,
                            *memory,
                            *cpus,
                            salt.clone(),
                        ),
                    };
                    KeySlotInfo {
                        id: slot.id,
                        active: true,
                        kdf: slot.kdf.name().to_string(),
                        hash,
                        iterations,
                        memory_kib,
                        parallelism,
                        salt,
                        key_size: slot.key_size,
                        af_hash: slot.af_hash.name().to_string(),
                        af_stripes: slot.af_stripes,
                        area_offset: slot.area_offset,
                        area_size: slot.area_size,
                        area_encryption: format!(
                            "{}-{}",
                            slot.area_encryption.cipher, slot.area_encryption.mode
                        ),
                        digest_id: header
                            .metadata
                            .digests
                            .iter()
                            .find(|digest| digest.keyslots.contains(&slot.id))
                            .map(|digest| digest.id),
                    }
                })
                .collect(),
        }
    }

    /// Derive and verify a volume key from `passphrase`.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<MasterKey, LuksError> {
        match &self.header {
            Header::V1(header) => self.unlock_luks1(header, passphrase),
            Header::V2(header) => self.unlock_luks2(header, passphrase),
        }
    }

    /// Derive and verify a volume key from `passphrase` followed by `key_file`.
    ///
    /// The key file's bytes are appended to the passphrase, so an empty key
    /// file behaves exactly like [`LuksVolume::unlock`]. Key files larger
    /// than [`MAX_KEY_FILE_BYTES`] are rejected before any derivation.
    pub fn unlock_with_key_file(
        &self,
        passphrase: &[u8],
        key_file: &[u8],
    ) -> Result<MasterKey, LuksError> {
        if key_file.len() > MAX_KEY_FILE_BYTES {
            return Err(LuksError::InvalidDataLength {
                expected: MAX_KEY_FILE_BYTES,
                actual: key_file.len(),
            });
        }
        let mut material = Vec::with_capacity(passphrase.len().saturating_add(key_file.len()));
        material.extend_from_slice(passphrase);
        material.extend_from_slice(key_file);
        let material = Secret::new(material);
        self.unlock(material.bytes())
    }

    fn unlock_luks1(
        &self,
        header: &Luks1Header,
        passphrase: &[u8],
    ) -> Result<MasterKey, LuksError> {
        let mut attempted = 0usize;
        let mut failure: Option<LuksError> = None;
        for slot in header.slots.iter().filter(|slot| slot.active) {
            attempted += 1;
            match self.unlock_luks1_slot(header, slot, passphrase) {
                Ok(master) => return Ok(master),
                Err(LuksError::WrongPassphrase) => {}
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        finish_unlock(attempted, failure)
    }

    fn unlock_luks1_slot(
        &self,
        header: &Luks1Header,
        slot: &Luks1Slot,
        passphrase: &[u8],
    ) -> Result<MasterKey, LuksError> {
        if slot.iterations == 0 {
            return Err(LuksError::InvalidHeader(format!(
                "keyslot {} has no PBKDF2 iterations",
                slot.id
            )));
        }
        if u64::from(slot.iterations) > MAX_PBKDF2_ITERATIONS {
            return Err(LuksError::InvalidHeader(format!(
                "keyslot {} PBKDF2 iterations are out of range",
                slot.id
            )));
        }
        let mut derived = Secret::new(vec![0u8; header.key_bytes]);
        pbkdf2(
            header.hash,
            passphrase,
            &slot.salt,
            slot.iterations,
            derived.bytes_mut(),
        )?;

        let material_size = af_material_size(header.key_bytes, slot.stripes)?;
        let offset = slot
            .key_material_offset
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(LuksError::KeyslotOutOfRange {
                slot: slot.id,
                offset: slot.key_material_offset,
                length: material_size as u64,
            })?;
        let offset = checked_usize(offset, "keyslot offset")?;
        let stored = read_slice(&self.data, offset, material_size).map_err(|_| {
            LuksError::KeyslotOutOfRange {
                slot: slot.id,
                offset: offset as u64,
                length: material_size as u64,
            }
        })?;
        let mut material = Secret::new(stored.to_vec());
        decrypt_storage(&header.cipher, derived.bytes(), material.bytes_mut())?;

        let candidate = af_merge(
            material.bytes(),
            header.key_bytes,
            slot.stripes,
            header.hash,
        )?;
        let mut check = [0u8; 20];
        pbkdf2(
            header.hash,
            candidate.bytes(),
            &header.master_digest_salt,
            header.master_digest_iterations,
            &mut check,
        )?;
        let matches = constant_time_eq(&check, &header.master_digest);
        zero(&mut check);
        if matches {
            Ok(MasterKey::new(candidate.into_inner()))
        } else {
            Err(LuksError::WrongPassphrase)
        }
    }

    fn unlock_luks2(
        &self,
        header: &Luks2Header,
        passphrase: &[u8],
    ) -> Result<MasterKey, LuksError> {
        let metadata = &header.metadata;
        let mut attempted = 0usize;
        let mut failure: Option<LuksError> = None;
        for slot in &metadata.slots {
            attempted += 1;
            match self.unlock_luks2_slot(metadata, slot, passphrase) {
                Ok(master) => return Ok(master),
                Err(LuksError::WrongPassphrase) => {}
                Err(error) => {
                    if failure.is_none() {
                        failure = Some(error);
                    }
                }
            }
        }
        finish_unlock(attempted, failure)
    }

    fn unlock_luks2_slot(
        &self,
        metadata: &Luks2Metadata,
        slot: &Luks2Slot,
        passphrase: &[u8],
    ) -> Result<MasterKey, LuksError> {
        let derived = match &slot.kdf {
            Luks2Kdf::Pbkdf2 {
                hash,
                iterations,
                salt,
            } => {
                let iterations = u32::try_from(*iterations)
                    .ok()
                    .filter(|iterations| u64::from(*iterations) <= MAX_PBKDF2_ITERATIONS)
                    .ok_or_else(|| {
                        LuksError::InvalidHeader(format!(
                            "keyslot {} PBKDF2 iterations are out of range",
                            slot.id
                        ))
                    })?;
                let mut derived = Secret::new(vec![0u8; slot.area_key_size]);
                pbkdf2(*hash, passphrase, salt, iterations, derived.bytes_mut())?;
                derived
            }
            Luks2Kdf::Argon2 {
                variant,
                salt,
                time,
                memory,
                cpus,
            } => {
                let tag = argon2(
                    *variant,
                    passphrase,
                    salt,
                    &[],
                    &[],
                    *time,
                    *memory,
                    *cpus,
                    slot.area_key_size,
                )?;
                Secret::new(tag)
            }
        };

        let material_size = af_material_size(slot.key_size, slot.af_stripes)?;
        if material_size as u64 > slot.area_size {
            return Err(LuksError::InvalidHeader(format!(
                "keyslot {} area is too small for its AF material",
                slot.id
            )));
        }
        let offset = checked_usize(slot.area_offset, "keyslot area offset")?;
        let stored = read_slice(&self.data, offset, material_size).map_err(|_| {
            LuksError::KeyslotOutOfRange {
                slot: slot.id,
                offset: slot.area_offset,
                length: material_size as u64,
            }
        })?;
        let mut material = Secret::new(stored.to_vec());
        decrypt_storage(&slot.area_encryption, derived.bytes(), material.bytes_mut())?;

        let candidate = af_merge(
            material.bytes(),
            slot.key_size,
            slot.af_stripes,
            slot.af_hash,
        )?;

        let digest = metadata
            .digests
            .iter()
            .find(|digest| digest.keyslots.contains(&slot.id))
            .ok_or_else(|| {
                LuksError::InvalidHeader(format!(
                    "keyslot {} has no PBKDF2 digest to verify against",
                    slot.id
                ))
            })?;
        let digest_iterations = u32::try_from(digest.iterations)
            .ok()
            .filter(|iterations| u64::from(*iterations) <= MAX_PBKDF2_ITERATIONS)
            .ok_or_else(|| {
                LuksError::InvalidHeader(format!(
                    "digest {} PBKDF2 iterations are out of range",
                    digest.id
                ))
            })?;
        let mut check = vec![0u8; digest.digest.len()];
        pbkdf2(
            digest.hash,
            candidate.bytes(),
            &digest.salt,
            digest_iterations,
            &mut check,
        )?;
        let matches = constant_time_eq(&check, &digest.digest);
        zero(&mut check);
        if matches {
            Ok(MasterKey::new(candidate.into_inner()))
        } else {
            Err(LuksError::WrongPassphrase)
        }
    }

    /// Decrypt one data unit in place.
    ///
    /// `sector` is the 512-byte sector number that seeds the IV or XTS tweak,
    /// payload-relative: the segment's `iv_tweak` is added here. `data` must be
    /// exactly one data unit ([`LuksVolume::sector_size`] bytes).
    pub fn decrypt_sector(
        &self,
        master: &MasterKey,
        sector: u64,
        data: &mut [u8],
    ) -> Result<(), LuksError> {
        let parameters = self.data_parameters()?;
        if data.len() != parameters.sector_size {
            return Err(LuksError::InvalidDataLength {
                expected: parameters.sector_size,
                actual: data.len(),
            });
        }
        let data_len = self.payload_data().len();
        let iv_sector =
            parameters
                .iv_tweak
                .checked_add(sector)
                .ok_or(LuksError::OffsetOutOfRange {
                    offset: usize::MAX,
                    length: 0,
                    data_len,
                })?;
        decrypt_data_unit(parameters.cipher, master.as_bytes(), iv_sector, data)
    }

    /// Decrypt `len` bytes starting at absolute image offset `offset`.
    ///
    /// The range must lie inside the encrypted payload. Unaligned ranges are
    /// supported: whole data units are decrypted and the requested slice is
    /// returned.
    pub fn read_decrypted(
        &self,
        master: &MasterKey,
        offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, LuksError> {
        let parameters = self.data_parameters()?;
        let payload = checked_usize(parameters.payload_offset, "payload offset")?;
        let payload_bytes = self.payload_data();
        let data_len = payload_bytes.len();
        let end = offset.checked_add(len).ok_or(LuksError::OffsetOutOfRange {
            offset,
            length: len,
            data_len,
        })?;
        if offset < payload || end > data_len {
            return Err(LuksError::OffsetOutOfRange {
                offset,
                length: len,
                data_len,
            });
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let sector_size = parameters.sector_size;
        let sectors_per_unit = sector_size / SECTOR_SIZE;
        let first_unit = (offset - payload) / sector_size;
        let last_unit = (end - 1 - payload) / sector_size;
        let unit_count = last_unit - first_unit + 1;
        let buffer_start = payload
            .checked_add(first_unit.checked_mul(sector_size).ok_or(
                LuksError::OffsetOutOfRange {
                    offset,
                    length: len,
                    data_len,
                },
            )?)
            .ok_or(LuksError::OffsetOutOfRange {
                offset,
                length: len,
                data_len,
            })?;
        let buffer_len =
            unit_count
                .checked_mul(sector_size)
                .ok_or(LuksError::OffsetOutOfRange {
                    offset,
                    length: len,
                    data_len,
                })?;
        let mut buffer = read_slice(payload_bytes, buffer_start, buffer_len)
            .map_err(|_| LuksError::OffsetOutOfRange {
                offset,
                length: len,
                data_len,
            })?
            .to_vec();

        for index in 0..unit_count {
            let unit = first_unit + index;
            let base = (unit as u64)
                .checked_mul(sectors_per_unit as u64)
                .and_then(|base| base.checked_add(parameters.iv_tweak))
                .ok_or(LuksError::OffsetOutOfRange {
                    offset,
                    length: len,
                    data_len,
                })?;
            let start = index * sector_size;
            decrypt_data_unit(
                parameters.cipher,
                master.as_bytes(),
                base,
                &mut buffer[start..start + sector_size],
            )?;
        }

        let start = offset - buffer_start;
        Ok(buffer[start..start + len].to_vec())
    }

    fn data_parameters(&self) -> Result<DataParameters<'_>, LuksError> {
        match &self.header {
            Header::V1(header) => Ok(DataParameters {
                cipher: &header.cipher,
                sector_size: SECTOR_SIZE,
                payload_offset: header.payload_offset,
                iv_tweak: 0,
            }),
            Header::V2(header) => Ok(DataParameters {
                cipher: &header.metadata.segment.encryption,
                sector_size: header.metadata.segment.sector_size,
                payload_offset: header.metadata.segment.offset,
                iv_tweak: header.metadata.segment.iv_tweak,
            }),
        }
    }
}

/// Result after every keyslot has been tried.
///
/// A wrong passphrase is only reported when each slot could actually be
/// tried; otherwise the first slot error explains why no key was recovered.
fn finish_unlock(attempted: usize, failure: Option<LuksError>) -> Result<MasterKey, LuksError> {
    if attempted == 0 {
        return Err(LuksError::NoKeySlot);
    }
    match failure {
        Some(error) => Err(error),
        None => Err(LuksError::WrongPassphrase),
    }
}

struct DataParameters<'a> {
    cipher: &'a CipherSpec,
    sector_size: usize,
    payload_offset: u64,
    iv_tweak: u64,
}

// ---------------------------------------------------------------------------
// LUKS1 header
// ---------------------------------------------------------------------------

fn parse_luks1(data: &[u8]) -> Result<Luks1Header, LuksError> {
    if data.len() < LUKS1_HEADER_SIZE {
        return Err(LuksError::TruncatedHeader {
            needed: LUKS1_HEADER_SIZE,
            available: data.len(),
        });
    }
    let cipher_name = text_field(data, 8, 32)?;
    let cipher_mode = text_field(data, 40, 32)?;
    let hash_name = text_field(data, 72, 32)?;
    let cipher = CipherSpec::parse(&format!("{cipher_name}-{cipher_mode}"))?;
    let hash = HashAlgorithm::from_name(&hash_name)?;

    let payload_sectors = u64::from(read_u32_be(data, 104)?);
    let key_bytes = read_u32_be(data, 108)? as usize;
    if key_bytes == 0 || key_bytes > MAX_KEY_BYTES {
        return Err(LuksError::InvalidHeader(format!(
            "key size {key_bytes} bytes is out of range"
        )));
    }
    let master_digest = read_array::<20>(data, 112)?;
    let master_digest_salt = read_array::<32>(data, 132)?;
    let master_digest_iterations = read_u32_be(data, 164)?;
    if master_digest_iterations == 0 {
        return Err(LuksError::InvalidHeader(
            "master-key digest iteration count is zero".to_string(),
        ));
    }
    if u64::from(master_digest_iterations) > MAX_PBKDF2_ITERATIONS {
        return Err(LuksError::InvalidHeader(
            "master-key digest iteration count is out of range".to_string(),
        ));
    }

    let mut slots = Vec::with_capacity(LUKS1_KEY_SLOTS);
    for id in 0..LUKS1_KEY_SLOTS {
        let base = 208 + id * LUKS1_KEY_SLOT_SIZE;
        let active = read_u32_be(data, base)?;
        let iterations = read_u32_be(data, base + 4)?;
        let salt = read_array::<32>(data, base + 8)?;
        let key_material_offset = u64::from(read_u32_be(data, base + 40)?);
        let stripes = read_u32_be(data, base + 44)?;
        slots.push(Luks1Slot {
            id,
            active: active == LUKS1_KEY_ENABLED,
            iterations,
            salt,
            key_material_offset,
            stripes,
        });
    }

    Ok(Luks1Header {
        cipher,
        hash,
        payload_offset: payload_sectors * SECTOR_SIZE as u64,
        key_bytes,
        master_digest,
        master_digest_salt,
        master_digest_iterations,
        slots,
    })
}

// ---------------------------------------------------------------------------
// LUKS2 header
// ---------------------------------------------------------------------------

struct Luks2Candidate {
    sequence_id: u64,
    metadata: Luks2Metadata,
}

fn parse_luks2(data: &[u8]) -> Result<Luks2Header, LuksError> {
    if data.len() < LUKS2_BINARY_HEADER_SIZE {
        return Err(LuksError::TruncatedHeader {
            needed: LUKS2_BINARY_HEADER_SIZE,
            available: data.len(),
        });
    }
    let header_size = checked_usize(read_u64_be(data, 8)?, "LUKS2 header size")?;
    if !(LUKS2_MIN_HEADER_SIZE..=LUKS2_MAX_HEADER_SIZE).contains(&header_size) {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 header size {header_size} is outside 16 KiB..4 MiB"
        )));
    }
    if data.len() < header_size {
        return Err(LuksError::TruncatedHeader {
            needed: header_size,
            available: data.len(),
        });
    }

    let primary = read_luks2_candidate(data, 0, header_size, false);
    let secondary = if data.len() >= header_size.saturating_mul(2) {
        read_luks2_candidate(data, header_size, header_size, true).ok()
    } else {
        None
    };

    let chosen = match (primary, secondary) {
        (Ok(primary), Some(secondary)) => {
            if secondary.sequence_id > primary.sequence_id {
                secondary
            } else {
                primary
            }
        }
        (Ok(primary), None) => primary,
        (Err(error), Some(secondary)) => {
            let _ = error;
            secondary
        }
        (Err(error), None) => return Err(error),
    };

    Ok(Luks2Header {
        metadata: chosen.metadata,
    })
}

fn read_luks2_candidate(
    data: &[u8],
    offset: usize,
    header_size: usize,
    secondary: bool,
) -> Result<Luks2Candidate, LuksError> {
    let magic = read_slice(data, offset, LUKS_MAGIC.len())?;
    let expected = if secondary {
        LUKS2_SECOND_MAGIC.as_slice()
    } else {
        LUKS_MAGIC.as_slice()
    };
    if magic != expected {
        return Err(if secondary {
            LuksError::InvalidHeader("secondary LUKS2 header magic is missing".to_string())
        } else {
            LuksError::BadMagic
        });
    }
    let version = read_u16_be(data, offset + 6)?;
    if version != 2 {
        return Err(LuksError::UnsupportedVersion(version));
    }
    let stored_size = checked_usize(read_u64_be(data, offset + 8)?, "LUKS2 header size")?;
    if stored_size != header_size {
        return Err(LuksError::InvalidHeader(format!(
            "LUKS2 header size {stored_size} does not match {header_size}"
        )));
    }
    if secondary {
        let header_offset = read_u64_be(data, offset + 256)?;
        if header_offset != offset as u64 {
            return Err(LuksError::InvalidHeader(format!(
                "secondary LUKS2 header offset {header_offset} does not match {offset}"
            )));
        }
    }

    let checksum_algorithm = text_field(data, offset + 72, 32)?;
    let output_size = match checksum_algorithm.to_ascii_lowercase().as_str() {
        "sha256" => 32,
        "sha512" => 64,
        other => {
            return Err(LuksError::Unsupported {
                feature: format!("checksum algorithm {other}"),
            });
        }
    };
    let stored = read_slice(data, offset + LUKS2_CHECKSUM_OFFSET, LUKS2_CHECKSUM_LEN)?;
    let computed = luks2_checksum(&checksum_algorithm, data, offset, header_size)?;
    if !constant_time_eq(&computed[..output_size], &stored[..output_size]) {
        return Err(LuksError::ChecksumMismatch);
    }

    let json_area = read_slice(
        data,
        offset + LUKS2_BINARY_HEADER_SIZE,
        header_size - LUKS2_BINARY_HEADER_SIZE,
    )?;
    let metadata = metadata_from_json(&parse_json_area(json_area)?, header_size)?;

    Ok(Luks2Candidate {
        sequence_id: read_u64_be(data, offset + 16)?,
        metadata,
    })
}

/// Hash of the binary header (checksum field zeroed) plus the JSON area.
fn luks2_checksum(
    algorithm: &str,
    data: &[u8],
    offset: usize,
    header_size: usize,
) -> Result<Vec<u8>, LuksError> {
    let binary_prefix = read_slice(data, offset, LUKS2_CHECKSUM_OFFSET)?;
    let after_checksum = read_slice(
        data,
        offset + LUKS2_CHECKSUM_OFFSET + LUKS2_CHECKSUM_LEN,
        header_size - LUKS2_CHECKSUM_OFFSET - LUKS2_CHECKSUM_LEN,
    )?;
    Ok(match algorithm.to_ascii_lowercase().as_str() {
        "sha256" => {
            let mut hasher = Sha256::new();
            hasher.update(binary_prefix);
            hasher.update([0u8; LUKS2_CHECKSUM_LEN]);
            hasher.update(after_checksum);
            hasher.finalize().to_vec()
        }
        "sha512" => {
            let mut hasher = Sha512::new();
            hasher.update(binary_prefix);
            hasher.update([0u8; LUKS2_CHECKSUM_LEN]);
            hasher.update(after_checksum);
            hasher.finalize().to_vec()
        }
        other => {
            return Err(LuksError::Unsupported {
                feature: format!("checksum algorithm {other}"),
            });
        }
    })
}

fn parse_json_area(area: &[u8]) -> Result<Json, LuksError> {
    let end = area
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(area.len());
    if end == 0 {
        return Err(LuksError::InvalidHeader(
            "LUKS2 JSON area is empty".to_string(),
        ));
    }
    std::str::from_utf8(&area[..end])
        .map_err(|_| LuksError::InvalidHeader("LUKS2 JSON area is not UTF-8".to_string()))?;
    JsonParser::parse(&area[..end]).ok_or_else(|| {
        LuksError::InvalidHeader("LUKS2 JSON metadata could not be parsed".to_string())
    })
}

fn metadata_from_json(root: &Json, header_size: usize) -> Result<Luks2Metadata, LuksError> {
    if let Some(config) = root.get("config")
        && let Some(declared) = config.get("json_size").and_then(Json::as_u64)
    {
        let expected = (header_size - LUKS2_BINARY_HEADER_SIZE) as u64;
        if declared != expected {
            return Err(LuksError::InvalidHeader(format!(
                "LUKS2 JSON size {declared} does not match the header size (expected {expected})"
            )));
        }
    }
    let segment = parse_luks2_segment(root)?;
    let digests = parse_luks2_digests(root)?;
    let slots = parse_luks2_slots(root)?;
    Ok(Luks2Metadata {
        slots,
        digests,
        segment,
    })
}

fn parse_luks2_segment(root: &Json) -> Result<Luks2Segment, LuksError> {
    let segments = root
        .get("segments")
        .and_then(Json::as_object)
        .ok_or_else(|| LuksError::InvalidHeader("LUKS2 metadata has no segments".to_string()))?;
    let mut numbered: Vec<(u64, &Json)> = segments
        .iter()
        .filter_map(|(id, value)| id.parse().ok().map(|id| (id, value)))
        .collect();
    numbered.sort_by_key(|(id, _)| *id);
    let (_, segment) = numbered.first().ok_or_else(|| {
        LuksError::InvalidHeader("LUKS2 metadata has no numbered segment".to_string())
    })?;

    let kind = required_str(segment, "type")?;
    if kind != "crypt" {
        return Err(LuksError::Unsupported {
            feature: format!("segment type {kind}"),
        });
    }
    if segment.get("integrity").is_some() {
        return Err(LuksError::Unsupported {
            feature: "dm-integrity segment".to_string(),
        });
    }
    let encryption = CipherSpec::parse(required_str(segment, "encryption")?)?;
    let offset = required_u64(segment, "offset")?;
    let sector_size = match segment.get("sector_size") {
        Some(value) => value.as_u64().ok_or_else(|| {
            LuksError::InvalidHeader("segment sector_size is not a number".to_string())
        })?,
        None => SECTOR_SIZE as u64,
    };
    let sector_size = checked_usize(sector_size, "sector size")?;
    if !(SECTOR_SIZE..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
        return Err(LuksError::InvalidHeader(format!(
            "sector size {sector_size} is not a supported power of two in 512..4096"
        )));
    }
    if offset % sector_size as u64 != 0 {
        return Err(LuksError::InvalidHeader(format!(
            "segment offset {offset} is not aligned to the {sector_size}-byte sector"
        )));
    }
    let iv_tweak = match segment.get("iv_tweak") {
        Some(value) => value.as_u64().ok_or_else(|| {
            LuksError::InvalidHeader("segment iv_tweak is not a number".to_string())
        })?,
        None => 0,
    };
    Ok(Luks2Segment {
        offset,
        sector_size,
        iv_tweak,
        encryption,
    })
}

fn parse_luks2_digests(root: &Json) -> Result<Vec<Luks2Digest>, LuksError> {
    let Some(digests) = root.get("digests").and_then(Json::as_object) else {
        return Ok(Vec::new());
    };
    let mut parsed = Vec::new();
    for (id_text, digest) in digests {
        let Ok(id) = id_text.parse::<usize>() else {
            continue;
        };
        let Some(kind) = digest.get("type").and_then(Json::as_str) else {
            continue;
        };
        if kind != "pbkdf2" {
            continue;
        }
        let hash = HashAlgorithm::from_name(required_str(digest, "hash")?)?;
        let iterations = required_u64(digest, "iterations")?;
        let salt = base64_decode(required_str(digest, "salt")?)?;
        let value = base64_decode(required_str(digest, "digest")?)?;
        if salt.is_empty() || value.is_empty() {
            return Err(LuksError::InvalidHeader(format!(
                "digest {id} has an empty salt or value"
            )));
        }
        let keyslots = digest
            .get("keyslots")
            .and_then(Json::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry.as_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        parsed.push(Luks2Digest {
            id,
            hash,
            iterations,
            salt,
            digest: value,
            keyslots,
        });
    }
    parsed.sort_by_key(|digest| digest.id);
    Ok(parsed)
}

fn parse_luks2_slots(root: &Json) -> Result<Vec<Luks2Slot>, LuksError> {
    let keyslots = root
        .get("keyslots")
        .and_then(Json::as_object)
        .ok_or_else(|| LuksError::InvalidHeader("LUKS2 metadata has no keyslots".to_string()))?;
    let mut slots = Vec::new();
    for (id_text, slot) in keyslots {
        let Ok(id) = id_text.parse::<usize>() else {
            continue;
        };
        let kind = required_str(slot, "type")?;
        if kind != "luks2" {
            return Err(LuksError::Unsupported {
                feature: format!("keyslot type {kind}"),
            });
        }
        let key_size = checked_usize(required_u64(slot, "key_size")?, "keyslot key size")?;
        if key_size == 0 || key_size > MAX_KEY_BYTES {
            return Err(LuksError::InvalidHeader(format!(
                "keyslot {id} key size {key_size} is out of range"
            )));
        }

        let kdf_object = required(slot, "kdf")?;
        let kdf_name = required_str(kdf_object, "type")?;
        let salt = match kdf_object.get("salt").and_then(Json::as_str) {
            Some(text) => base64_decode(text)?,
            None => Vec::new(),
        };
        let kdf = match kdf_name {
            "pbkdf2" => Luks2Kdf::Pbkdf2 {
                hash: HashAlgorithm::from_name(required_str(kdf_object, "hash")?)?,
                iterations: required_u64(kdf_object, "iterations")?,
                salt,
            },
            "argon2i" | "argon2id" | "argon2d" => Luks2Kdf::Argon2 {
                variant: Argon2Variant::from_name(kdf_name)?,
                salt,
                time: kdf_object.get("time").and_then(Json::as_u64).unwrap_or(0),
                memory: kdf_object.get("memory").and_then(Json::as_u64).unwrap_or(0),
                cpus: kdf_object
                    .get("cpus")
                    .or_else(|| kdf_object.get("parallelism"))
                    .and_then(Json::as_u64)
                    .unwrap_or(0),
            },
            other => {
                return Err(LuksError::Unsupported {
                    feature: format!("KDF {other}"),
                });
            }
        };

        let af = required(slot, "af")?;
        let af_type = required_str(af, "type")?;
        if af_type != "luks1" {
            return Err(LuksError::Unsupported {
                feature: format!("anti-forensic type {af_type}"),
            });
        }
        let af_hash = HashAlgorithm::from_name(required_str(af, "hash")?)?;
        let af_stripes = required_u64(af, "stripes")?;
        let af_stripes = u32::try_from(af_stripes)
            .ok()
            .filter(|stripes| *stripes > 0 && *stripes <= MAX_AF_STRIPES)
            .ok_or_else(|| {
                LuksError::InvalidHeader(format!(
                    "keyslot {id} anti-forensic stripe count is out of range"
                ))
            })?;

        let area = required(slot, "area")?;
        let area_type = required_str(area, "type")?;
        if area_type != "raw" {
            return Err(LuksError::Unsupported {
                feature: format!("keyslot area type {area_type}"),
            });
        }
        let area_offset = required_u64(area, "offset")?;
        let area_size = required_u64(area, "size")?;
        let area_encryption = CipherSpec::parse(required_str(area, "encryption")?)?;
        let area_key_size = checked_usize(required_u64(area, "key_size")?, "area key size")?;
        if area_key_size == 0 || area_key_size > MAX_KEY_BYTES {
            return Err(LuksError::InvalidHeader(format!(
                "keyslot {id} area key size {area_key_size} is out of range"
            )));
        }

        slots.push(Luks2Slot {
            id,
            key_size,
            kdf,
            af_hash,
            af_stripes,
            area_offset,
            area_size,
            area_encryption,
            area_key_size,
        });
    }
    slots.sort_by_key(|slot| slot.id);
    slots.dedup_by_key(|slot| slot.id);
    Ok(slots)
}

fn required<'a>(object: &'a Json, key: &str) -> Result<&'a Json, LuksError> {
    object
        .get(key)
        .ok_or_else(|| LuksError::InvalidHeader(format!("LUKS2 metadata is missing {key:?}")))
}

fn required_str<'a>(object: &'a Json, key: &str) -> Result<&'a str, LuksError> {
    required(object, key)?.as_str().ok_or_else(|| {
        LuksError::InvalidHeader(format!("LUKS2 metadata field {key:?} is not a string"))
    })
}

fn required_u64(object: &Json, key: &str) -> Result<u64, LuksError> {
    required(object, key)?.as_u64().ok_or_else(|| {
        LuksError::InvalidHeader(format!("LUKS2 metadata field {key:?} is not a number"))
    })
}

fn base64_decode(text: &str) -> Result<Vec<u8>, LuksError> {
    let mut output = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => {
                return Err(LuksError::InvalidHeader(
                    "invalid base64 in LUKS2 metadata".to_string(),
                ));
            }
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    Ok(output)
}

// ---------------------------------------------------------------------------
// Minimal JSON reader for the LUKS2 metadata area
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Number(raw) => raw.parse().ok(),
            Json::String(text) => text.parse().ok(),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(entries) => Some(entries),
            _ => None,
        }
    }
}

const MAX_JSON_DEPTH: usize = 32;

struct JsonParser<'a> {
    data: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(data: &'a [u8]) -> Option<Json> {
        let start = data.iter().position(|&byte| byte == b'{')?;
        let mut parser = Self {
            data,
            position: start,
            depth: 0,
        };
        parser.value()
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.position).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.position += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        if self.depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.skip_whitespace();
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Json::String),
            b't' => self.literal(b"true", Json::Bool(true)),
            b'f' => self.literal(b"false", Json::Bool(false)),
            b'n' => self.literal(b"null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, literal: &[u8], value: Json) -> Option<Json> {
        if self
            .data
            .get(self.position..self.position + literal.len())?
            == literal
        {
            self.position += literal.len();
            Some(value)
        } else {
            None
        }
    }

    fn object(&mut self) -> Option<Json> {
        self.bump()?;
        self.depth += 1;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b'}' {
            self.bump()?;
            self.depth -= 1;
            return Some(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            let key = self.string()?;
            self.skip_whitespace();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b'}' => break,
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(Json::Object(entries))
    }

    fn array(&mut self) -> Option<Json> {
        self.bump()?;
        self.depth += 1;
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek()? == b']' {
            self.bump()?;
            self.depth -= 1;
            return Some(Json::Array(entries));
        }
        loop {
            entries.push(self.value()?);
            self.skip_whitespace();
            match self.bump()? {
                b',' => continue,
                b']' => break,
                _ => return None,
            }
        }
        self.depth -= 1;
        Some(Json::Array(entries))
    }

    fn string(&mut self) -> Option<String> {
        if self.bump()? != b'"' {
            return None;
        }
        let mut output = Vec::new();
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(output).ok(),
                b'\\' => match self.bump()? {
                    b'"' => output.push(b'"'),
                    b'\\' => output.push(b'\\'),
                    b'/' => output.push(b'/'),
                    b'b' => output.push(0x08),
                    b'f' => output.push(0x0c),
                    b'n' => output.push(b'\n'),
                    b'r' => output.push(b'\r'),
                    b't' => output.push(b'\t'),
                    b'u' => {
                        let code = self.hex4()?;
                        let character = if (0xd800..=0xdbff).contains(&code) {
                            if self.bump()? != b'\\' || self.bump()? != b'u' {
                                return None;
                            }
                            let low = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return None;
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xd800) << 10)
                                + (u32::from(low) - 0xdc00);
                            char::from_u32(combined)?
                        } else {
                            char::from_u32(u32::from(code))?
                        };
                        let mut buffer = [0u8; 4];
                        output.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                    }
                    _ => return None,
                },
                0x00..=0x1f => return None,
                byte => output.push(byte),
            }
        }
    }

    fn hex4(&mut self) -> Option<u16> {
        let raw = self.data.get(self.position..self.position + 4)?;
        let text = std::str::from_utf8(raw).ok()?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.position += 4;
        Some(value)
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.position;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.position += 1;
        }
        if self.position == start {
            return None;
        }
        let raw = std::str::from_utf8(self.data.get(start..self.position)?).ok()?;
        Some(Json::Number(raw.to_string()))
    }
}
