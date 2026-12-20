//! DPAPI master-key and credential decryption.
//!
//! The Windows Data Protection API keeps a per-user master key in a Protect
//! file (`%APPDATA%\Microsoft\Protect\<SID>\<GUID>`): 64 random bytes,
//! encrypted with a key derived from the account password. Protected data
//! blobs, and the Credential Manager files that wrap one, are encrypted under
//! that master key. This module parses the master key file and recovers the
//! master key from the password and SID, then decrypts protected blobs and
//! credential files.
//!
//! The formats are the ones established by the DPAPI reverse-engineering
//! work of DPAPIck, impacket and mimikatz, not by Microsoft:
//!
//! * Master key file: a 128-byte header (`version`, two reserved words, the
//!   GUID as a 72-byte UTF-16LE string, three more words and four 64-bit
//!   sub-block lengths), then the master key block: `version`, a 16-byte
//!   salt, the round count, hash and cipher algorithm IDs, and the encrypted
//!   key.
//! * Protected blob: `version`, provider GUID, master key version and GUID,
//!   flags, description, cipher and hash IDs, salt, HMAC key, a second HMAC
//!   key, the encrypted data and its signature.
//! * Credential file: `version`, blob length, a reserved word, then the
//!   protected blob; its cleartext is the `CREDENTIAL` structure.
//!
//! The cryptography is built on [`crate::luks`]: AES-CBC and HMAC over the
//! crate's SHA implementations. DPAPI's key derivation is PBKDF2-shaped but
//! XORs the running block into the next HMAC input (`u = HMAC(key, t)`,
//! `t ^= u`) instead of feeding the previous HMAC output; standard PBKDF2
//! does not open real master key files.
//!
//! AES-128/192/256 and 3DES blobs are supported. DPAPI-NG (CMS enveloped
//! data under a domain KDS key) is recognised and reported as
//! [`DpapiError::Unsupported`].

use crate::filevault::TripleDes;
use crate::luks::{Aes, HashAlgorithm, LuksError, hmac};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Fixed master key file header: version, two reserved words, the GUID as a
/// 72-byte UTF-16LE string, three more words and four 64-bit lengths.
const MASTER_KEY_HEADER_BYTES: usize = 128;
/// Bytes of the UTF-16LE GUID string in the header.
const GUID_STRING_BYTES: usize = 72;
/// Master key block header: version, salt, rounds and two algorithm IDs.
const MASTER_KEY_BLOCK_HEADER_BYTES: usize = 32;
/// The 64-byte user master key at the end of a decrypted master key block.
const MASTER_KEY_BYTES: usize = 64;
/// AES block size, also the CBC IV size.
const AES_BLOCK_BYTES: usize = 16;
/// 3DES block size, also the CBC IV size.
const DES_BLOCK_BYTES: usize = 8;
/// Salt at the start of a master key block and of its decrypted plaintext.
const HMAC_SALT_BYTES: usize = 16;
/// Smallest `CREDENTIAL` header, up to the first inline field.
const CREDENTIAL_HEADER_BYTES: usize = 48;
/// The classic DPAPI provider GUID
/// `{df9d8cd0-1501-11d1-8c7a-00c04fc297eb}`, in on-disk byte order.
const DPAPI_PROVIDER_GUID: [u8; 16] = [
    0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb,
];

/// Largest master key file, credential file or protected blob accepted.
/// Real files are a few hundred bytes to a few kilobytes.
const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
/// Largest key derivation round count accepted from a file, so hostile input
/// cannot turn decryption into an unbounded computation. Real files use a few
/// thousand to a few hundred thousand rounds.
const MAX_KEY_ROUNDS: u32 = 10_000_000;

// Algorithm IDs, from `wincrypt.h`.
const CALG_3DES: u32 = 0x6603;
const CALG_AES_128: u32 = 0x660e;
const CALG_AES_192: u32 = 0x660f;
const CALG_AES_256: u32 = 0x6610;
const CALG_AES: u32 = 0x6611;
const CALG_SHA1: u32 = 0x8004;
const CALG_HMAC: u32 = 0x8009;
const CALG_SHA_256: u32 = 0x800c;
const CALG_SHA_512: u32 = 0x800e;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a DPAPI structure could not be parsed or decrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DpapiError {
    /// The input ends before a structure that must be complete.
    Truncated { needed: usize, available: usize },
    /// A structure carries a version this module does not handle.
    UnsupportedVersion { what: &'static str, version: u32 },
    /// A structure is present but its values are inconsistent.
    InvalidHeader(String),
    /// A cipher, hash or protection scheme recognised but not implemented.
    Unsupported { feature: String },
    /// A length field exceeds what the parser accepts.
    TooLarge { what: &'static str, size: u64 },
    /// A key derivation round count that is zero or above the cap.
    InvalidRoundCount(u32),
    /// The password and SID did not open the master key.
    WrongPassword,
    /// The protected blob's HMAC did not match its data.
    IntegrityMismatch,
    /// The master key file holds no user master key block.
    NoMasterKey,
    /// A key size AES cannot use.
    InvalidKeySize(usize),
    /// The decrypted data is not valid PKCS#7 padding.
    InvalidPadding,
    /// A cryptographic primitive failed.
    Crypto(String),
}

impl std::fmt::Display for DpapiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DpapiError::Truncated { needed, available } => write!(
                formatter,
                "truncated DPAPI data: need {needed} bytes, have {available}"
            ),
            DpapiError::UnsupportedVersion { what, version } => {
                write!(formatter, "unsupported {what} version {version}")
            }
            DpapiError::InvalidHeader(reason) => write!(formatter, "invalid DPAPI data: {reason}"),
            DpapiError::Unsupported { feature } => {
                write!(formatter, "unsupported DPAPI feature: {feature}")
            }
            DpapiError::TooLarge { what, size } => {
                write!(formatter, "{what} is too large: {size} bytes")
            }
            DpapiError::InvalidRoundCount(rounds) => {
                write!(formatter, "unusable key derivation round count {rounds}")
            }
            DpapiError::WrongPassword => write!(formatter, "wrong password or SID"),
            DpapiError::IntegrityMismatch => {
                write!(formatter, "protected blob signature mismatch")
            }
            DpapiError::NoMasterKey => write!(formatter, "master key file has no user key"),
            DpapiError::InvalidKeySize(size) => write!(formatter, "invalid key size {size} bytes"),
            DpapiError::InvalidPadding => write!(formatter, "invalid cipher padding"),
            DpapiError::Crypto(reason) => write!(formatter, "cryptographic error: {reason}"),
        }
    }
}

impl std::error::Error for DpapiError {}

impl From<LuksError> for DpapiError {
    fn from(error: LuksError) -> Self {
        match error {
            LuksError::InvalidKeySize(size) => DpapiError::InvalidKeySize(size),
            LuksError::InvalidDataLength { expected, actual } => DpapiError::Crypto(format!(
                "invalid data length: expected {expected}, got {actual}"
            )),
            other => DpapiError::Crypto(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A bounds-checked cursor over a byte slice.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn position(&self) -> usize {
        self.at
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DpapiError> {
        let end = self
            .at
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(DpapiError::Truncated {
                needed: len,
                available: self.remaining(),
            })?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, DpapiError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, DpapiError> {
        let bytes = self.take(8)?;
        let mut value = [0u8; 8];
        value.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(value))
    }

    /// A DWORD length followed by that many bytes.
    fn field(&mut self, what: &'static str) -> Result<&'a [u8], DpapiError> {
        let len = self.u32()? as usize;
        if len > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what,
                size: len as u64,
            });
        }
        self.take(len)
    }

    /// A 64-bit length followed by that many bytes.
    fn sub_block(&mut self, what: &'static str, len: u64) -> Result<&'a [u8], DpapiError> {
        let len = usize::try_from(len).map_err(|_| DpapiError::TooLarge { what, size: len })?;
        if len > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what,
                size: len as u64,
            });
        }
        self.take(len)
    }
}

// ---------------------------------------------------------------------------
// Algorithms
// ---------------------------------------------------------------------------

/// Hash algorithms named by DPAPI algorithm IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

impl Hash {
    fn from_id(id: u32) -> Result<Self, DpapiError> {
        match id {
            CALG_SHA1 | CALG_HMAC => Ok(Hash::Sha1),
            CALG_SHA_256 => Ok(Hash::Sha256),
            CALG_SHA_512 => Ok(Hash::Sha512),
            other => Err(DpapiError::Unsupported {
                feature: format!("hash algorithm 0x{other:08x}"),
            }),
        }
    }

    fn luks(self) -> HashAlgorithm {
        match self {
            Hash::Sha1 => HashAlgorithm::Sha1,
            Hash::Sha256 => HashAlgorithm::Sha256,
            Hash::Sha512 => HashAlgorithm::Sha512,
        }
    }

    fn output_size(self) -> usize {
        self.luks().output_size()
    }

    fn block_size(self) -> usize {
        match self {
            Hash::Sha1 | Hash::Sha256 => 64,
            Hash::Sha512 => 128,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        self.luks().digest(data)
    }
}

/// Block ciphers DPAPI blobs use that this module implements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    ThreeDes,
}

impl Cipher {
    fn from_id(id: u32) -> Result<Self, DpapiError> {
        match id {
            CALG_AES_128 | CALG_AES => Ok(Cipher::Aes128),
            CALG_AES_192 => Ok(Cipher::Aes192),
            CALG_AES_256 => Ok(Cipher::Aes256),
            CALG_3DES => Ok(Cipher::ThreeDes),
            other => Err(DpapiError::Unsupported {
                feature: format!("cipher algorithm 0x{other:08x}"),
            }),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Cipher::Aes128 => 16,
            Cipher::Aes192 => 24,
            Cipher::Aes256 => 32,
            Cipher::ThreeDes => 24,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Cipher::ThreeDes => DES_BLOCK_BYTES,
            _ => AES_BLOCK_BYTES,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn utf16le_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Decode UTF-16LE metadata, dropping a trailing NUL and replacing unpaired
/// surrogates.
fn utf16le_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_end_matches('\0')
        .to_string()
}

/// A GUID as Windows prints it: the first three fields little-endian, the
/// last two a byte string.
fn format_guid(raw: &[u8]) -> String {
    if raw.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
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

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn zero(bytes: &mut [u8]) {
    for byte in bytes {
        *byte = 0;
    }
}

/// DPAPI's key derivation: PBKDF2-shaped, but each round HMACs the running
/// block and XORs the result into it, rather than HMACing the last output.
fn dpapi_kdf(hash: Hash, password: &[u8], salt: &[u8], rounds: u32, output: &mut [u8]) {
    let digest_size = hash.output_size();
    for (index, chunk) in output.chunks_mut(digest_size).enumerate() {
        let mut message = Vec::with_capacity(salt.len() + 4);
        message.extend_from_slice(salt);
        message.extend_from_slice(&(index as u32 + 1).to_be_bytes());

        let mut u = hmac(hash.luks(), password, &message);
        let mut accumulated = u.clone();
        for _ in 1..rounds {
            u = hmac(hash.luks(), password, &accumulated);
            for (sum, byte) in accumulated.iter_mut().zip(&u) {
                *sum ^= byte;
            }
        }
        chunk.copy_from_slice(&accumulated[..chunk.len()]);
        zero(&mut u);
        zero(&mut accumulated);
    }
}

/// `CryptDeriveKey`: expand a session key to the cipher's key length.
fn derive_cipher_key(session_key: &[u8], key_len: usize, hash: Hash) -> Vec<u8> {
    let mut derived = if session_key.len() > hash.block_size() {
        hash.digest(session_key)
    } else {
        session_key.to_vec()
    };
    if derived.len() < key_len {
        let block = hash.block_size();
        let mut padded = vec![0u8; block];
        let copied = derived.len().min(block);
        padded[..copied].copy_from_slice(&derived[..copied]);
        let mut inner = padded.clone();
        let mut outer = padded;
        for byte in &mut inner {
            *byte ^= 0x36;
        }
        for byte in &mut outer {
            *byte ^= 0x5c;
        }
        derived = hash.digest(&inner);
        derived.extend_from_slice(&hash.digest(&outer));
        zero(&mut inner);
        zero(&mut outer);
    }
    derived.truncate(key_len);
    derived
}

/// The manual ipad/opad MAC form older blobs use instead of standard HMAC:
/// the inner digest covers only `first`, and `rest` is fed to the outer hash
/// after that digest.
fn manual_hmac(hash: Hash, key: &[u8], first: &[u8], rest: &[u8]) -> Vec<u8> {
    let block = hash.block_size();
    let mut padded = vec![0u8; block];
    if key.len() > block {
        let digest = hash.digest(key);
        padded[..digest.len()].copy_from_slice(&digest);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = padded.clone();
    let mut outer_pad = padded;
    for byte in &mut inner_pad {
        *byte ^= 0x36;
    }
    for byte in &mut outer_pad {
        *byte ^= 0x5c;
    }
    let mut inner_message = Vec::with_capacity(block + first.len());
    inner_message.extend_from_slice(&inner_pad);
    inner_message.extend_from_slice(first);
    let inner = hash.digest(&inner_message);
    let mut outer_message = Vec::with_capacity(block + inner.len() + rest.len());
    outer_message.extend_from_slice(&outer_pad);
    outer_message.extend_from_slice(&inner);
    outer_message.extend_from_slice(rest);
    let computed = hash.digest(&outer_message);
    zero(&mut inner_pad);
    zero(&mut outer_pad);
    computed
}

/// Remove and validate PKCS#7 padding for a `block_len`-byte block cipher.
fn unpad(data: &mut Vec<u8>, block_len: usize) -> Result<(), DpapiError> {
    let pad = data
        .last()
        .map(|&byte| usize::from(byte))
        .ok_or(DpapiError::InvalidPadding)?;
    if pad == 0 || pad > block_len || pad > data.len() {
        return Err(DpapiError::InvalidPadding);
    }
    let start = data.len() - pad;
    if !data[start..].iter().all(|&byte| usize::from(byte) == pad) {
        return Err(DpapiError::InvalidPadding);
    }
    data.truncate(start);
    Ok(())
}

// ---------------------------------------------------------------------------
// Master key file
// ---------------------------------------------------------------------------

/// A parsed DPAPI master key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasterKey {
    /// File format version (2 on XP and later).
    pub version: u32,
    /// Master key GUID as stored in the file, without braces.
    pub guid: String,
    /// The user master key block, when the file has one.
    master: Option<MasterKeyBlock>,
}

/// The encrypted user master key and the parameters that open it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MasterKeyBlock {
    salt: [u8; HMAC_SALT_BYTES],
    rounds: u32,
    hash_algo: u32,
    crypt_algo: u32,
    ciphertext: Vec<u8>,
}

impl MasterKeyBlock {
    fn parse(bytes: &[u8]) -> Result<Self, DpapiError> {
        if bytes.len() < MASTER_KEY_BLOCK_HEADER_BYTES {
            return Err(DpapiError::Truncated {
                needed: MASTER_KEY_BLOCK_HEADER_BYTES,
                available: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        if !matches!(version, 1 | 2) {
            return Err(DpapiError::UnsupportedVersion {
                what: "master key block",
                version,
            });
        }
        let mut salt = [0u8; HMAC_SALT_BYTES];
        salt.copy_from_slice(reader.take(HMAC_SALT_BYTES)?);
        let rounds = reader.u32()?;
        let hash_algo = reader.u32()?;
        let crypt_algo = reader.u32()?;
        let remaining = reader.remaining();
        let ciphertext = reader.take(remaining)?.to_vec();
        if ciphertext.is_empty() {
            return Err(DpapiError::InvalidHeader(
                "master key block has no ciphertext".to_string(),
            ));
        }
        Ok(Self {
            salt,
            rounds,
            hash_algo,
            crypt_algo,
            ciphertext,
        })
    }

    fn decrypt_with_password(&self, password: &str, sid: &str) -> Result<Vec<u8>, DpapiError> {
        let hash = Hash::from_id(self.hash_algo)?;
        let cipher = Cipher::from_id(self.crypt_algo)?;
        if self.rounds == 0 || self.rounds > MAX_KEY_ROUNDS {
            return Err(DpapiError::InvalidRoundCount(self.rounds));
        }
        if !self.ciphertext.len().is_multiple_of(cipher.block_len()) {
            return Err(DpapiError::InvalidHeader(
                "master key ciphertext is not whole cipher blocks".to_string(),
            ));
        }

        let mut password_key = password_key(password, sid);
        let mut derived = vec![0u8; cipher.key_len() + cipher.block_len()];
        dpapi_kdf(hash, &password_key, &self.salt, self.rounds, &mut derived);

        let (cipher_key, iv_bytes) = derived.split_at(cipher.key_len());
        let mut cleartext = self.ciphertext.clone();
        let decrypted = match cipher {
            Cipher::ThreeDes => {
                let mut iv = [0u8; DES_BLOCK_BYTES];
                iv.copy_from_slice(iv_bytes);
                match TripleDes::new(cipher_key) {
                    Some(des) => des
                        .decrypt_cbc(&iv, &mut cleartext)
                        .map_err(|error| DpapiError::Crypto(error.to_string())),
                    None => Err(DpapiError::InvalidKeySize(cipher_key.len())),
                }
            }
            _ => {
                let mut iv = [0u8; AES_BLOCK_BYTES];
                iv.copy_from_slice(iv_bytes);
                Aes::new(cipher_key)
                    .and_then(|aes| aes.decrypt_cbc(&iv, &mut cleartext))
                    .map_err(DpapiError::from)
            }
        };
        if let Err(error) = decrypted {
            zero(&mut password_key);
            zero(&mut derived);
            zero(&mut cleartext);
            return Err(error);
        }

        let hash_len = hash.output_size();
        if cleartext.len() < HMAC_SALT_BYTES + hash_len + MASTER_KEY_BYTES {
            zero(&mut password_key);
            zero(&mut derived);
            zero(&mut cleartext);
            return Err(DpapiError::InvalidHeader(
                "master key block is too short for its HMAC and key".to_string(),
            ));
        }
        let key = cleartext[cleartext.len() - MASTER_KEY_BYTES..].to_vec();
        let hmac_salt = &cleartext[..HMAC_SALT_BYTES];
        let stored = &cleartext[HMAC_SALT_BYTES..HMAC_SALT_BYTES + hash_len];
        let hmac_key = hmac(hash.luks(), &password_key, hmac_salt);
        let computed = hmac(hash.luks(), &hmac_key, &key);
        let matches = constant_time_eq(&computed, stored);

        zero(&mut password_key);
        zero(&mut derived);
        zero(&mut cleartext);
        if !matches {
            return Err(DpapiError::WrongPassword);
        }
        Ok(key)
    }
}

/// The password-derived key: SHA-1 of the UTF-16LE password, HMAC-SHA1'd
/// with the UTF-16LE SID and its terminating NUL.
fn password_key(password: &str, sid: &str) -> Vec<u8> {
    let mut password_utf16 = utf16le_bytes(password);
    let mut password_hash = HashAlgorithm::Sha1.digest(&password_utf16);
    let sid_utf16 = utf16le_bytes(&format!("{sid}\0"));
    let key = hmac(HashAlgorithm::Sha1, &password_hash, &sid_utf16);
    zero(&mut password_utf16);
    zero(&mut password_hash);
    key
}

impl MasterKey {
    /// Parse a Protect master key file.
    pub fn parse(bytes: &[u8]) -> Result<Self, DpapiError> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what: "master key file",
                size: bytes.len() as u64,
            });
        }
        if bytes.len() < MASTER_KEY_HEADER_BYTES {
            return Err(DpapiError::Truncated {
                needed: MASTER_KEY_HEADER_BYTES,
                available: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        if !matches!(version, 1 | 2) {
            return Err(DpapiError::UnsupportedVersion {
                what: "master key file",
                version,
            });
        }
        let _reserved0 = reader.u32()?;
        let _reserved1 = reader.u32()?;
        let guid = utf16le_string(reader.take(GUID_STRING_BYTES)?);
        let _reserved2 = reader.u32()?;
        let _reserved3 = reader.u32()?;
        let _reserved4 = reader.u32()?;
        let master_len = reader.u64()?;
        let backup_len = reader.u64()?;
        let cred_hist_len = reader.u64()?;
        let domain_len = reader.u64()?;

        let master = reader.sub_block("master key", master_len)?;
        let _backup = reader.sub_block("backup key", backup_len)?;
        let _cred_hist = reader.sub_block("credential history", cred_hist_len)?;
        let _domain = reader.sub_block("domain key", domain_len)?;

        let master = if master.is_empty() {
            None
        } else {
            Some(MasterKeyBlock::parse(master)?)
        };
        Ok(Self {
            version,
            guid,
            master,
        })
    }

    /// Recover the 64-byte user master key from the account password and SID.
    ///
    /// `password` is the account's plaintext password and `sid` its string
    /// security identifier (`S-1-5-21-...`). The password is hashed with
    /// SHA-1 and keyed with the SID, then DPAPI's iterated HMAC expands it
    /// over the master key block's salt and round count to key and IV the
    /// CBC decryption of the master key.
    pub fn decrypt_with_password(&self, password: &str, sid: &str) -> Result<Vec<u8>, DpapiError> {
        let master = self.master.as_ref().ok_or(DpapiError::NoMasterKey)?;
        master.decrypt_with_password(password, sid)
    }
}

// ---------------------------------------------------------------------------
// Protected blobs
// ---------------------------------------------------------------------------

/// A DPAPI protected blob, as `CryptProtectData` writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpapiBlob {
    /// GUID of the master key that decrypts the blob.
    pub master_key_guid: String,
    /// Protection flags.
    pub flags: u32,
    /// Optional description stored with the blob.
    pub description: String,
    crypt_algo: u32,
    hash_algo: u32,
    salt: Vec<u8>,
    signature_key: Vec<u8>,
    data: Vec<u8>,
    sign: Vec<u8>,
    /// Bytes covered by the signature: from the master key version field to
    /// the end of the encrypted data.
    signed: Vec<u8>,
}

impl DpapiBlob {
    /// Parse a protected blob.
    pub fn parse(bytes: &[u8]) -> Result<Self, DpapiError> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what: "protected blob",
                size: bytes.len() as u64,
            });
        }
        // DPAPI-NG blobs are CMS EnvelopedData (DER), unlike the classic
        // version-first blob.
        if bytes.first() == Some(&0x30) {
            return Err(DpapiError::Unsupported {
                feature: "DPAPI-NG (CMS enveloped data)".to_string(),
            });
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        if version != 1 {
            return Err(DpapiError::UnsupportedVersion {
                what: "protected blob",
                version,
            });
        }
        let provider = reader.take(16)?;
        if provider != DPAPI_PROVIDER_GUID {
            return Err(DpapiError::Unsupported {
                feature: format!("protection provider {{{}}}", format_guid(provider)),
            });
        }
        let signed_start = reader.position();

        let _master_key_version = reader.u32()?;
        let master_key_guid = format_guid(reader.take(16)?);
        let flags = reader.u32()?;
        let description = utf16le_string(reader.field("description")?);
        let crypt_algo = reader.u32()?;
        let _crypt_algo_len = reader.u32()?;
        let salt = reader.field("salt")?.to_vec();
        let _hmac_key = reader.field("HMAC key")?;
        let hash_algo = reader.u32()?;
        let _hash_algo_len = reader.u32()?;
        let signature_key = reader.field("signature key")?.to_vec();
        let data = reader.field("encrypted data")?.to_vec();
        let signed = bytes[signed_start..reader.position()].to_vec();
        let sign = reader.field("signature")?.to_vec();

        Ok(Self {
            master_key_guid,
            flags,
            description,
            crypt_algo,
            hash_algo,
            salt,
            signature_key,
            data,
            sign,
            signed,
        })
    }

    /// GUID of the master key that decrypts the blob.
    pub fn master_key_guid(&self) -> &str {
        &self.master_key_guid
    }

    /// Verify and decrypt the blob with a recovered master key.
    pub fn decrypt(&self, master_key: &[u8]) -> Result<Vec<u8>, DpapiError> {
        if master_key.is_empty() {
            return Err(DpapiError::InvalidKeySize(0));
        }
        let hash = Hash::from_id(self.hash_algo)?;
        let cipher = Cipher::from_id(self.crypt_algo)?;
        if self.data.is_empty() || !self.data.len().is_multiple_of(cipher.block_len()) {
            return Err(DpapiError::InvalidHeader(
                "protected data is not whole cipher blocks".to_string(),
            ));
        }

        // Integrity first: HMAC_h(SHA1(master key), second HMAC key || signed).
        // XP-era SHA-1 blobs instead carry the manual ipad/opad form, with
        // the signed bytes fed to the outer hash; accept either keyed form.
        let key_hash = HashAlgorithm::Sha1.digest(master_key);
        let mut message = Vec::with_capacity(self.signature_key.len() + self.signed.len());
        message.extend_from_slice(&self.signature_key);
        message.extend_from_slice(&self.signed);
        let computed = hmac(hash.luks(), &key_hash, &message);
        let manual = manual_hmac(hash, &key_hash, &self.signature_key, &self.signed);
        if !constant_time_eq(&computed, &self.sign) && !constant_time_eq(&manual, &self.sign) {
            return Err(DpapiError::IntegrityMismatch);
        }

        // Session key: HMAC_h(SHA1(master key), salt), then CryptDeriveKey.
        let session_key = hmac(hash.luks(), &key_hash, &self.salt);
        let derived = derive_cipher_key(&session_key, cipher.key_len(), hash);
        let mut cleartext = self.data.clone();
        match cipher {
            Cipher::ThreeDes => {
                let des = TripleDes::new(&derived)
                    .ok_or(DpapiError::InvalidKeySize(derived.len()))?;
                let iv = [0u8; DES_BLOCK_BYTES];
                des.decrypt_cbc(&iv, &mut cleartext)
                    .map_err(|error| DpapiError::Crypto(error.to_string()))?;
            }
            _ => {
                let aes = Aes::new(&derived)?;
                let iv = [0u8; AES_BLOCK_BYTES];
                aes.decrypt_cbc(&iv, &mut cleartext)?;
            }
        }
        unpad(&mut cleartext, cipher.block_len())?;
        Ok(cleartext)
    }
}

// ---------------------------------------------------------------------------
// Credential Manager files
// ---------------------------------------------------------------------------

/// A parsed Credential Manager file
/// (`%APPDATA%\Microsoft\Credentials\<GUID>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    blob: DpapiBlob,
}

impl Credential {
    /// Parse a credential file: a version header around a protected blob.
    pub fn parse(bytes: &[u8]) -> Result<Self, DpapiError> {
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what: "credential file",
                size: bytes.len() as u64,
            });
        }
        let mut reader = Reader::new(bytes);
        let version = reader.u32()?;
        if version != 1 {
            return Err(DpapiError::UnsupportedVersion {
                what: "credential file",
                version,
            });
        }
        let blob_len = reader.u32()? as usize;
        let _reserved = reader.u32()?;
        if blob_len > MAX_INPUT_BYTES {
            return Err(DpapiError::TooLarge {
                what: "credential blob",
                size: blob_len as u64,
            });
        }
        let blob = DpapiBlob::parse(reader.take(blob_len)?)?;
        Ok(Self { blob })
    }

    /// GUID of the master key that decrypts the credential.
    pub fn master_key_guid(&self) -> &str {
        self.blob.master_key_guid()
    }

    /// Verify and decrypt the credential with a recovered master key, then
    /// parse the `CREDENTIAL` structure it holds.
    pub fn decrypt(&self, master_key: &[u8]) -> Result<DecryptedCredential, DpapiError> {
        let cleartext = self.blob.decrypt(master_key)?;
        DecryptedCredential::parse(&cleartext)
    }
}

/// The cleartext `CREDENTIAL` structure of a credential file.
///
/// The layout follows mimikatz's `KULL_M_CRED_BLOB`: a fixed header, then
/// length-prefixed UTF-16LE target, a reserved string, description, target
/// alias and user name, the raw credential blob (usually the password) and
/// the attributes, which are not interpreted.
#[derive(Clone, PartialEq, Eq)]
pub struct DecryptedCredential {
    /// Target the credential is stored for.
    pub target: String,
    /// User name the credential belongs to.
    pub username: String,
    /// Description shown by the Credential Manager.
    pub description: String,
    /// Raw credential blob, usually a UTF-16LE password.
    pub password: Vec<u8>,
}

impl DecryptedCredential {
    fn parse(bytes: &[u8]) -> Result<Self, DpapiError> {
        if bytes.len() < CREDENTIAL_HEADER_BYTES {
            return Err(DpapiError::Truncated {
                needed: CREDENTIAL_HEADER_BYTES,
                available: bytes.len(),
            });
        }
        let mut reader = Reader::new(bytes);
        let _cred_flags = reader.u32()?;
        let _cred_size = reader.u32()?;
        let _cred_unknown = reader.u32()?;
        let _kind = reader.u32()?;
        let _flags = reader.u32()?;
        let _last_written = reader.u64()?;
        let _unknown_flags_or_size = reader.u32()?;
        let _persist = reader.u32()?;
        let _attribute_count = reader.u32()?;
        let _unknown0 = reader.u32()?;
        let _unknown1 = reader.u32()?;

        let target = utf16le_string(reader.field("target")?);
        let _reserved = reader.field("reserved string")?;
        let description = utf16le_string(reader.field("description")?);
        let _target_alias = reader.field("target alias")?;
        let username = utf16le_string(reader.field("user name")?);
        let password = reader.field("credential blob")?.to_vec();
        Ok(Self {
            target,
            username,
            description,
            password,
        })
    }

    /// The credential blob decoded as UTF-16LE text, without its trailing
    /// NULs, when it is valid text.
    pub fn password_text(&self) -> Option<String> {
        if !self.password.len().is_multiple_of(2) {
            return None;
        }
        let units: Vec<u16> = self
            .password
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let text = String::from_utf16(&units).ok()?;
        Some(text.trim_end_matches('\0').to_string())
    }
}

impl std::fmt::Debug for DecryptedCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DecryptedCredential")
            .field("target", &self.target)
            .field("username", &self.username)
            .field("description", &self.description)
            .field("password_len", &self.password.len())
            .finish()
    }
}
