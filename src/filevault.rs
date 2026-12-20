//! FileVault volume unlocking.
//!
//! Three Apple encryption layers are recognised:
//!
//! - **CoreStorage / FileVault 2** (macOS 10.7 – 10.15). The 512-byte
//!   CoreStorage physical-volume header points at the plaintext metadata,
//!   which in turn points at the encrypted metadata. That metadata is
//!   AES-XTS-128 encrypted with the header's key data and the physical-volume
//!   identifier; once decrypted it yields the encryption-context property
//!   list with the passphrase-wrapped key-encrypting key (KEK) and the
//!   KEK-wrapped volume master key (VMK). A passphrase is stretched with
//!   PBKDF2-HMAC-SHA256, unwraps the KEK and then the VMK with AES key wrap
//!   (RFC 3394), and the VMK plus the logical-volume family UUID are hashed
//!   into the AES-XTS tweak key used for the 512-byte data sectors.
//! - **APFS FileVault** (macOS 10.13+). The container keybag is read from
//!   `nx_keylocker` (AES-XTS keyed by the container UUID), each volume's
//!   keybag from its unlock records (keyed by the volume UUID), and a
//!   passphrase unwraps the KEK and then the volume key with PBKDF2-HMAC-SHA256
//!   and AES key wrap (RFC 3394). Volumes whose KEK is bound to a Secure
//!   Enclave cannot be unlocked from the passphrase alone. Once unlocked,
//!   container sectors are decrypted with the volume key, using the absolute
//!   512-byte sector index as the AES-XTS tweak.
//! - **FileVault 1 / encrypted disk images** (the legacy `encrcdsa` /
//!   `cdsaencr` format handled by `vfdecrypt`). The header is parsed and the
//!   passphrase is stretched with PBKDF2-HMAC-SHA1 into a wrapping key that
//!   unwraps the AES-CBC and HMAC-SHA1 keys: a CMS-style 3DES-EDE wrap for v1
//!   and older v2 headers, 3DES-EDE or AES-CBC for current v2 headers.
//!   Chunks are then decrypted with AES-CBC and a per-chunk HMAC-SHA1 IV.
//!   [`FileVault::unlock_with_keys`] also accepts keys recovered elsewhere
//!   (login keychain, `vfdecrypt -k`), and [`assemble_sparsebundle`] flattens
//!   an encrypted sparsebundle directory (token plus bands) for reading.
//!
//! Every offset and size read from the image is bounds-checked, on-disk
//! counts are capped, and key material is never printed by `Debug`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::apfs::{ApfsContainer, KeyHierarchy, KeybagError, ObjectHeader, verify_object_checksum};
use crate::inflate::zlib_decompress;
use crate::luks::{
    Aes, HashAlgorithm, aes_key_unwrap, aes_xts_decrypt, hmac, pbkdf2, pbkdf2_hmac_sha256,
};
use crate::plist::{Plist, Value};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// AES-XTS unit of the data sectors when the header does not say otherwise.
const SECTOR_SIZE: usize = 512;
/// Size of the CoreStorage physical-volume header.
const CS_HEADER_SIZE: usize = 512;
/// Size of a CoreStorage metadata block header.
const CS_BLOCK_HEADER_SIZE: usize = 64;
/// AES-XTS unit of the CoreStorage metadata.
const METADATA_UNIT_SIZE: usize = 8192;
/// CoreStorage block type of a physical-volume header.
const CS_BLOCK_TYPE: u16 = 0x0010;
/// CoreStorage encryption method for AES-XTS.
const CS_ENCRYPTION_AES_XTS: u32 = 2;
/// Mask keeping the low 48 bits of a CoreStorage block-number field.
const BLOCK_NUMBER_MASK: u64 = 0x0000_ffff_ffff_ffff;
/// CoreStorage block type of a commit (transaction-closing) block.
const CS_BLOCK_TYPE_COMMIT: u16 = 0x0011;
/// The most clear metadata copies a physical-volume header can name.
const CS_MAX_METADATA_COPIES: usize = 8;
/// The most objects kept from a CoreStorage transaction log.
const CS_MAX_LOG_OBJECTS: usize = 8192;
/// Data-area owner of the encrypted metadata in a 0x0405 area table (-3).
const CS_AREA_ENCRYPTED_METADATA: u64 = 0xffff_ffff_ffff_fffd;

/// APFS object blocks start at this granularity.
const APFS_BLOCK_SIZE: usize = 4096;
/// Offset of `nx_keylocker` (a `prange`) in the APFS container superblock.
const APFS_KEYLOCKER_OFFSET: usize = 0x510;

/// Upper bound on the scanned prefix, so huge images stay responsive.
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on the plaintext metadata region.
const MAX_METADATA_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound on the encrypted metadata region.
const MAX_ENCRYPTED_METADATA_BYTES: usize = 128 * 1024 * 1024;
/// Upper bound on one assembled encryption-context property list.
const MAX_PLIST_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on PBKDF2 iterations, so a hostile header cannot turn an
/// unlock into an unbounded computation. Real FileVault volumes use ~40k-100k.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
/// Upper bound on crypto users and wrapped volume keys in one context.
const MAX_CRYPTO_USERS: usize = 64;
const MAX_WRAPPED_KEYS: usize = 64;
/// Upper bound on logical-volume segments.
const MAX_SEGMENTS: usize = 65_536;
/// Upper bound on a chain of metadata continuation blocks.
const MAX_PLIST_CHAIN: usize = 4096;

/// Legacy FileVault 1: header of the `cdsaencr` format, stored at the end.
const LEGACY_V1_MAGIC: &[u8] = b"cdsaencr";
/// Legacy FileVault 1: header of the `encrcdsa` format, stored at the start.
const LEGACY_V2_MAGIC: &[u8] = b"encrcdsa";
/// Size of the v1 header (vfdecrypt's `cencrypted_v1_header`).
const LEGACY_V1_HEADER_SIZE: usize = 1276;
/// Size of the v2 header (vfdecrypt's `cencrypted_v2_pwheader`).
const LEGACY_V2_HEADER_SIZE: usize = 832;
/// Default data chunk size of the v1 format.
const LEGACY_V1_CHUNK_SIZE: usize = 4096;
/// PBKDF2 iteration count vfdecrypt uses for the legacy headers.
const LEGACY_PBKDF2_ITERATIONS: u32 = 1000;
/// Upper bound on one 3DES-wrapped legacy key blob.
const MAX_LEGACY_WRAPPED_KEY: usize = 64;
/// Fixed IV of the outer 3DES-CBC layer of Apple's legacy key wrap.
const LEGACY_UNWRAP_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];
/// Offset of the wrapped AES key in a v1 header.
const LEGACY_V1_AES_KEY_OFFSET: usize = 140;
/// Offset of the wrapped HMAC-SHA1 key in a v1 header.
const LEGACY_V1_HMAC_KEY_OFFSET: usize = 440;
/// `encrcdsa` v2 key-item descriptor: type, offset, size (all big-endian).
const LEGACY_V2_DESCRIPTOR_SIZE: usize = 20;
/// The most `encrcdsa` v2 key items read from one header.
const LEGACY_V2_MAX_ITEMS: u32 = 64;
/// Key-item type of a passphrase protector.
const LEGACY_V2_ITEM_PASSPHRASE: u32 = 1;
/// CSSM PBKDF2 identifier recorded by a v2 passphrase protector.
const LEGACY_V2_KDF_PBKDF2: u32 = 0x67;
/// CSSM 3DES-EDE identifier recorded by an older v2 passphrase protector.
const LEGACY_V2_WRAP_3DES: u32 = 0x11;
/// CSSM AES identifier recorded by a current v2 passphrase protector.
const LEGACY_V2_WRAP_AES: u32 = 0x8000_0001;
/// Marker stored after the keys inside a v2 passphrase key blob.
const LEGACY_V2_KEY_MARKER: &[u8] = b"CKIE\0";
/// Largest flat image assembled from a sparsebundle directory; matches the
/// unlock dispatcher's input cap (`encryption::MAX_UNLOCK_INPUT_BYTES`).
const MAX_ASSEMBLED_SPARSEBUNDLE: usize = 1 << 30;
/// Largest sparsebundle band count read from one directory.
const MAX_SPARSEBUNDLE_BANDS: u64 = 1 << 20;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a FileVault volume could not be opened, unlocked or read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileVaultError {
    /// The input is too short for the structure it should contain.
    TooSmall { needed: usize, available: usize },
    /// No FileVault, CoreStorage or APFS structure was found.
    NotFileVault,
    /// A structure that must be complete ends before the input does.
    Truncated {
        what: String,
        needed: usize,
        available: usize,
    },
    /// An offset, size or count read from the image is implausible.
    OutOfRange { what: String },
    /// The image is structurally present but inconsistent.
    InvalidStructure(String),
    /// A cipher, mode, KDF or protector that is recognised but not supported.
    Unsupported { feature: String },
    /// A property list could not be parsed.
    Plist(String),
    /// The zlib-compressed metadata could not be decompressed.
    Inflate(String),
    /// A cryptographic operation failed.
    Crypto(String),
    /// The volume has not been unlocked yet.
    Locked,
    /// The passphrase opened no crypto user.
    WrongPassphrase,
    /// The KEK is protected by the Secure Enclave, not by a passphrase.
    SeKeyRequired,
    /// AES key wrap integrity check failed for a key whose KEK was valid.
    KeyUnwrap { what: String },
    /// A read lies outside the volume.
    OffsetOutOfRange {
        offset: usize,
        length: usize,
        data_len: usize,
    },
}

impl fmt::Display for FileVaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileVaultError::TooSmall { needed, available } => {
                write!(
                    formatter,
                    "input too small: need {needed} bytes, have {available}"
                )
            }
            FileVaultError::NotFileVault => write!(formatter, "not a recognised FileVault volume"),
            FileVaultError::Truncated {
                what,
                needed,
                available,
            } => write!(
                formatter,
                "truncated {what}: need {needed} bytes, have {available}"
            ),
            FileVaultError::OutOfRange { what } => write!(formatter, "{what} is out of range"),
            FileVaultError::InvalidStructure(reason) => {
                write!(formatter, "invalid FileVault structure: {reason}")
            }
            FileVaultError::Unsupported { feature } => write!(formatter, "unsupported {feature}"),
            FileVaultError::Plist(reason) => write!(formatter, "invalid property list: {reason}"),
            FileVaultError::Inflate(reason) => write!(formatter, "decompression failed: {reason}"),
            FileVaultError::Crypto(reason) => write!(formatter, "cryptographic failure: {reason}"),
            FileVaultError::Locked => write!(formatter, "the volume is locked"),
            FileVaultError::WrongPassphrase => write!(formatter, "wrong passphrase"),
            FileVaultError::SeKeyRequired => write!(
                formatter,
                "the key is protected by the Secure Enclave; a passphrase alone cannot unlock it"
            ),
            FileVaultError::KeyUnwrap { what } => {
                write!(formatter, "AES key wrap integrity check failed for {what}")
            }
            FileVaultError::OffsetOutOfRange {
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

impl std::error::Error for FileVaultError {}

impl From<crate::plist::PlistError> for FileVaultError {
    fn from(error: crate::plist::PlistError) -> Self {
        FileVaultError::Plist(error.to_string())
    }
}

// ---------------------------------------------------------------------------
// Bounds-checked readers
// ---------------------------------------------------------------------------

fn bytes_at(data: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    data.get(offset..end)
}

fn u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes_at(data, offset, 2)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_le(data: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes_at(data, offset, 4)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_le(data: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes_at(data, offset, 8)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

fn u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes_at(data, offset, 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_be(data: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes_at(data, offset, 8)?;
    Some(u64::from_be_bytes(raw.try_into().ok()?))
}

fn checked_usize(value: u64, what: &str) -> Result<usize, FileVaultError> {
    usize::try_from(value).map_err(|_| FileVaultError::OutOfRange {
        what: format!("{what} {value} does not fit in memory"),
    })
}

fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Overwrite key material; `black_box` keeps the wipe from being optimised out.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// Canonical uppercase UUID string (`8-4-4-4-12`).
pub fn uuid_string(uuid: &[u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// Parse a UUID in canonical, brace-wrapped or plain 32-digit hex form.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let trimmed = text.trim().trim_matches(|c| c == '{' || c == '}');
    let digits: Vec<u8> = trimmed
        .bytes()
        .filter(|byte| *byte != b'-')
        .collect::<Vec<_>>();
    if digits.len() != 32 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut uuid = [0u8; 16];
    for (index, byte) in uuid.iter_mut().enumerate() {
        let text = std::str::from_utf8(&digits[index * 2..index * 2 + 2]).ok()?;
        *byte = u8::from_str_radix(text, 16).ok()?;
    }
    Some(uuid)
}

// ---------------------------------------------------------------------------
// Public data model
// ---------------------------------------------------------------------------

/// The FileVault generation a volume belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileVaultKind {
    /// Legacy FileVault 1 encrypted disk image (`encrcdsa`/`cdsaencr`).
    FileVault1,
    /// CoreStorage / FileVault 2 (AES-XTS on 512-byte sectors).
    CoreStorage,
    /// APFS container or volume (FileVault on APFS).
    Apfs,
}

impl FileVaultKind {
    /// Human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            FileVaultKind::FileVault1 => "FileVault 1",
            FileVaultKind::CoreStorage => "CoreStorage",
            FileVaultKind::Apfs => "APFS",
        }
    }
}

/// Password-independent metadata recovered from a volume.
///
/// Key material is deliberately absent: only sizes, identifiers, salts and
/// iteration counts are reported.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileVaultMetadata {
    /// Format name, e.g. `CoreStorage / FileVault 2`.
    pub format: String,
    /// Encryption description, e.g. `AES-XTS-128`.
    pub encryption: String,
    pub physical_volume_uuid: Option<String>,
    pub volume_group_uuid: Option<String>,
    pub family_uuid: Option<String>,
    pub volume_uuid: Option<String>,
    pub volume_name: Option<String>,
    pub block_size: Option<u64>,
    pub sector_size: Option<u64>,
    pub key_data_size: Option<usize>,
    pub metadata_offset: Option<u64>,
    pub metadata_size: Option<u64>,
    pub encrypted_metadata_offset: Option<u64>,
    pub encrypted_metadata_size: Option<u64>,
    pub data_offset: Option<u64>,
    pub data_size: Option<u64>,
    pub pbkdf2_iterations: Option<u32>,
    /// PBKDF2 salt of the first passphrase protector (not secret).
    pub pbkdf2_salt: Option<Vec<u8>>,
    pub crypto_users: usize,
    pub wrapped_volume_keys: usize,
    pub segments: usize,
    pub conversion_status: Option<String>,
    /// Additional named values, in the order they were found.
    pub fields: Vec<(String, String)>,
    /// Limits of what could be concluded.
    pub warnings: Vec<String>,
}

impl FileVaultMetadata {
    fn push_field(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.fields.push((name.into(), value.into()));
    }

    /// Value of the first field named `name`.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One PBKDF2-wrapped KEK protector (a crypto user).
struct CryptoUser {
    salt: Vec<u8>,
    iterations: u32,
    wrapped_kek: Vec<u8>,
    kek_ident: Option<String>,
    user_type: Option<u64>,
    hint: Option<String>,
}

impl fmt::Debug for CryptoUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CryptoUser")
            .field("salt", &hex(&self.salt))
            .field("iterations", &self.iterations)
            .field(
                "wrapped_kek",
                &format_args!("<redacted, {} bytes>", self.wrapped_kek.len()),
            )
            .field("kek_ident", &self.kek_ident)
            .field("user_type", &self.user_type)
            .finish()
    }
}

/// One KEK-wrapped volume master key.
struct WrappedVolumeKey {
    algorithm: String,
    wrapped_vmk: Vec<u8>,
    kek_ident: Option<String>,
    volume_ident: Option<String>,
    index: Option<u64>,
}

impl fmt::Debug for WrappedVolumeKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WrappedVolumeKey")
            .field("algorithm", &self.algorithm)
            .field(
                "wrapped_vmk",
                &format_args!("<redacted, {} bytes>", self.wrapped_vmk.len()),
            )
            .field("kek_ident", &self.kek_ident)
            .field("volume_ident", &self.volume_ident)
            .field("index", &self.index)
            .finish()
    }
}

/// One logical-to-physical extent of the logical volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Segment {
    logical: u64,
    physical: u64,
    blocks: u64,
    /// Physical volume the physical block number belongs to (the high
    /// 16 bits of the on-disk field). This single-image parser only
    /// keeps segments for physical volume 0.
    physical_volume_index: u16,
}

/// Keys recovered by an unlock, wiped on drop.
enum UnlockedKeys {
    CoreStorage { vmk: [u8; 16], tweak_key: [u8; 16] },
    Legacy { aes_key: Vec<u8>, hmac_key: Vec<u8> },
    Apfs { vek: [u8; 32] },
}

impl fmt::Debug for UnlockedKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnlockedKeys::CoreStorage { .. } => formatter.write_str("CoreStorageKeys(<redacted>)"),
            UnlockedKeys::Legacy { .. } => formatter.write_str("LegacyKeys(<redacted>)"),
            UnlockedKeys::Apfs { .. } => formatter.write_str("ApfsKeys(<redacted>)"),
        }
    }
}

impl Drop for UnlockedKeys {
    fn drop(&mut self) {
        match self {
            UnlockedKeys::CoreStorage { vmk, tweak_key } => {
                wipe(vmk);
                wipe(tweak_key);
            }
            UnlockedKeys::Legacy { aes_key, hmac_key } => {
                wipe(aes_key);
                wipe(hmac_key);
            }
            UnlockedKeys::Apfs { vek } => wipe(vek),
        }
    }
}

/// A parsed CoreStorage physical volume.
struct CoreStorage {
    header_offset: usize,
    block_size: usize,
    sector_size: usize,
    encryption_method: u32,
    physical_volume_uuid: [u8; 16],
    volume_group_uuid: [u8; 16],
    metadata_offset: u64,
    metadata_size: usize,
    encrypted_metadata_offset: u64,
    encrypted_metadata_size: usize,
    family_uuid: Option<[u8; 16]>,
    crypto_users: Vec<CryptoUser>,
    wrapped_keys: Vec<WrappedVolumeKey>,
    segments: Vec<Segment>,
    volume_size: Option<u64>,
}

impl fmt::Debug for CoreStorage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreStorage")
            .field("header_offset", &self.header_offset)
            .field("block_size", &self.block_size)
            .field("sector_size", &self.sector_size)
            .field("encryption_method", &self.encryption_method)
            .field(
                "physical_volume_uuid",
                &uuid_string(&self.physical_volume_uuid),
            )
            .field("volume_group_uuid", &uuid_string(&self.volume_group_uuid))
            .field("metadata_offset", &self.metadata_offset)
            .field("metadata_size", &self.metadata_size)
            .field("encrypted_metadata_offset", &self.encrypted_metadata_offset)
            .field("encrypted_metadata_size", &self.encrypted_metadata_size)
            .field("crypto_users", &self.crypto_users)
            .field("wrapped_keys", &self.wrapped_keys)
            .field("segments", &self.segments.len())
            .field("volume_size", &self.volume_size)
            .finish()
    }
}

impl CoreStorage {
    /// Logical volume byte range that the segment map describes.
    fn mapped_size(&self) -> u64 {
        self.segments
            .iter()
            .filter_map(|segment| segment.logical.checked_add(segment.blocks))
            .max()
            .unwrap_or(0)
            .saturating_mul(self.block_size as u64)
    }

    /// Physical byte offset of a logical byte offset through the segment map.
    fn map_logical(&self, logical: u64) -> Result<u64, FileVaultError> {
        let block_size = self.block_size as u64;
        let block = logical / block_size;
        let within = logical % block_size;
        for segment in &self.segments {
            let end = segment.logical.checked_add(segment.blocks);
            if end.is_some_and(|end| block >= segment.logical && block < end) {
                let physical_block = segment
                    .physical
                    .checked_add(block - segment.logical)
                    .ok_or_else(|| FileVaultError::OutOfRange {
                        what: "logical volume mapping".to_string(),
                    })?;
                return physical_block
                    .checked_mul(block_size)
                    .and_then(|offset| offset.checked_add(within))
                    .and_then(|offset| offset.checked_add(self.header_offset as u64))
                    .ok_or_else(|| FileVaultError::OutOfRange {
                        what: "logical volume mapping".to_string(),
                    });
            }
        }
        Err(FileVaultError::OffsetOutOfRange {
            offset: logical as usize,
            length: 0,
            data_len: self.mapped_size() as usize,
        })
    }

    fn read_decrypted(
        &self,
        image: &[u8],
        vmk: &[u8; 16],
        tweak_key: &[u8; 16],
        offset: usize,
        length: usize,
    ) -> Result<Vec<u8>, FileVaultError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let offset_u64 = offset as u64;
        let end =
            offset_u64
                .checked_add(length as u64)
                .ok_or(FileVaultError::OffsetOutOfRange {
                    offset,
                    length,
                    data_len: image.len(),
                })?;
        let volume_size = self.volume_size.unwrap_or_else(|| self.mapped_size());
        // Callers (the generic unlock payload extraction) ask for the whole
        // input length; a physical volume is larger than its logical volume
        // (it also holds the metadata), so clamp to the logical volume
        // instead of failing the unlock, as the APFS reader does. A read
        // starting at or past the end still fails.
        let end = if end > volume_size {
            if offset_u64 >= volume_size {
                return Err(FileVaultError::OffsetOutOfRange {
                    offset,
                    length,
                    data_len: volume_size as usize,
                });
            }
            volume_size
        } else {
            end
        };
        let sector_size = self.sector_size;
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(vmk);
        key[16..].copy_from_slice(tweak_key);

        let first_sector = offset_u64 / sector_size as u64;
        let last_sector = (end - 1) / sector_size as u64;
        let mut out = Vec::with_capacity((end - offset_u64) as usize);
        for sector in first_sector..=last_sector {
            let sector_start = sector * sector_size as u64;
            let physical = self.map_logical(sector_start)?;
            let physical = checked_usize(physical, "physical sector offset")?;
            let ciphertext =
                bytes_at(image, physical, sector_size).ok_or(FileVaultError::OffsetOutOfRange {
                    offset: physical,
                    length: sector_size,
                    data_len: image.len(),
                })?;
            let mut unit = ciphertext.to_vec();
            aes_xts_decrypt(&key, sector, &mut unit)
                .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
            let copy_start = offset_u64.max(sector_start);
            let copy_end = end.min(sector_start + sector_size as u64);
            let start = (copy_start - sector_start) as usize;
            let stop = (copy_end - sector_start) as usize;
            out.extend_from_slice(&unit[start..stop]);
        }
        wipe(&mut key);
        Ok(out)
    }
}

/// The passphrase protector of an `encrcdsa` v2 header (`PassphraseWrappedKey`).
#[derive(Clone, PartialEq, Eq)]
struct LegacyV2Protector {
    wrap_key_bits: u32,
    wrap_algorithm: u32,
    /// Wrapping IV field as stored (32 bytes); only `iv_len` bytes are used.
    iv: Vec<u8>,
    iv_len: usize,
    blob: Vec<u8>,
}

impl fmt::Debug for LegacyV2Protector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LegacyV2Protector")
            .field("wrap_key_bits", &self.wrap_key_bits)
            .field("wrap_algorithm", &self.wrap_algorithm)
            .field("iv_len", &self.iv_len)
            .field("blob_len", &self.blob.len())
            .finish()
    }
}

/// Parsed legacy FileVault 1 encrypted-image header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LegacyHeader {
    version: u32,
    /// Offset of the header in the image.
    header_offset: usize,
    block_size: usize,
    data_size: u64,
    data_offset: u64,
    kdf_salt: Vec<u8>,
    kdf_iterations: u32,
    wrapped_aes_key_size: usize,
    wrapped_hmac_key_size: usize,
    key_blob_size: usize,
    /// Data-key size from the v2 header (128 or 256); 0 when not recorded.
    aes_key_bits: u32,
    /// Per-block IV length from the v2 header; 0 means the AES block size.
    block_iv_len: usize,
    /// Sparsebundle band size when the image was assembled from bands: chunk
    /// numbering restarts at each band. 0 for a flat image.
    band_size: usize,
    /// The v2 passphrase protector, when a type-1 key item was found.
    v2_protector: Option<LegacyV2Protector>,
}

/// An opened FileVault volume over an in-memory image.
///
/// The volume owns the image bytes, so decrypted reads can be made later
/// against the same buffer. Its `Debug` implementation never prints keys.
pub struct FileVault {
    data: Vec<u8>,
    kind: FileVaultKind,
    metadata: FileVaultMetadata,
    core: Option<CoreStorage>,
    legacy: Option<LegacyHeader>,
    apfs: Option<ApfsFileVault>,
    apfs_hierarchy: Option<KeyHierarchy>,
    keys: Option<UnlockedKeys>,
}

/// Where an APFS container's volume key records were found.
struct ApfsFileVault {
    /// Offset of the container inside the image.
    base: usize,
    /// Index of the volume whose keybag records are present.
    volume_index: usize,
}

impl fmt::Debug for FileVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FileVault")
            .field("kind", &self.kind)
            .field("metadata", &self.metadata)
            .field("unlocked", &self.keys.is_some())
            .finish()
    }
}

impl FileVault {
    /// Detect and parse a FileVault, CoreStorage or APFS image.
    pub fn open(bytes: &[u8]) -> Result<FileVault, FileVaultError> {
        if bytes.len() < 8 {
            return Err(FileVaultError::TooSmall {
                needed: 8,
                available: bytes.len(),
            });
        }
        if bytes.starts_with(LEGACY_V2_MAGIC) {
            return open_legacy(bytes, 2);
        }
        if bytes.ends_with(LEGACY_V1_MAGIC) {
            return open_legacy(bytes, 1);
        }
        let apfs_offset = find_apfs(bytes);
        let core_offset = find_corestorage(bytes);
        match (apfs_offset, core_offset) {
            (Some(apfs), Some(core)) if core < apfs => open_corestorage(bytes, core),
            (Some(apfs), _) => open_apfs(bytes, apfs),
            (None, Some(core)) => open_corestorage(bytes, core),
            (None, None) => Err(FileVaultError::NotFileVault),
        }
    }

    /// Which FileVault generation this volume belongs to.
    pub fn kind(&self) -> FileVaultKind {
        self.kind
    }

    /// Password-independent metadata (never key material).
    pub fn metadata(&self) -> &FileVaultMetadata {
        &self.metadata
    }

    /// The APFS key hierarchy, once a volume was unlocked. `None` for the
    /// other FileVault generations and before an APFS unlock.
    pub fn key_hierarchy(&self) -> Option<&KeyHierarchy> {
        self.apfs_hierarchy.as_ref()
    }

    /// Whether a key has been recovered and data can be read.
    pub fn is_unlocked(&self) -> bool {
        self.keys.is_some()
    }

    /// Derive the keys from a passphrase.
    pub fn unlock(&mut self, passphrase: &[u8]) -> Result<(), FileVaultError> {
        match self.kind {
            FileVaultKind::CoreStorage => self.unlock_corestorage(passphrase),
            FileVaultKind::FileVault1 => self.unlock_legacy(passphrase),
            FileVaultKind::Apfs => self.unlock_apfs(passphrase),
        }
    }

    /// Open a legacy image assembled from a sparsebundle's token and bands.
    ///
    /// In an encrypted sparsebundle each band is encrypted on its own: the
    /// per-chunk block number restarts at zero at every band boundary, so a
    /// flat concatenation cannot be read with continuous numbering.
    /// `band_size` restores the per-band numbering; 0 keeps flat numbering.
    pub fn open_sparsebundle(bytes: &[u8], band_size: usize) -> Result<FileVault, FileVaultError> {
        let mut vault = Self::open(bytes)?;
        if band_size > 0 {
            if let Some(legacy) = vault.legacy.as_mut() {
                if !band_size.is_multiple_of(legacy.block_size) {
                    return Err(FileVaultError::InvalidStructure(format!(
                        "sparsebundle band size {band_size} is not a multiple of the \
                         FileVault 1 chunk size {}",
                        legacy.block_size
                    )));
                }
                legacy.band_size = band_size;
            }
        }
        Ok(vault)
    }

    /// Unlock a legacy FileVault 1 image with keys recovered elsewhere (the
    /// login keychain, or `vfdecrypt -k`): a 16- or 32-byte AES-CBC key and
    /// an HMAC-SHA1 key of at least 20 bytes.
    pub fn unlock_with_keys(
        &mut self,
        aes_key: &[u8],
        hmac_key: &[u8],
    ) -> Result<(), FileVaultError> {
        if self.kind != FileVaultKind::FileVault1 {
            return Err(FileVaultError::Unsupported {
                feature: "unlock_with_keys outside FileVault 1".to_string(),
            });
        }
        if self.legacy.is_none() {
            return Err(FileVaultError::InvalidStructure(
                "no legacy header was parsed".to_string(),
            ));
        }
        if !matches!(aes_key.len(), 16 | 32) {
            return Err(FileVaultError::InvalidStructure(format!(
                "AES-CBC needs a 16- or 32-byte key, got {}",
                aes_key.len()
            )));
        }
        if hmac_key.len() < 20 {
            return Err(FileVaultError::InvalidStructure(format!(
                "HMAC-SHA1 needs a 20-byte key, got {}",
                hmac_key.len()
            )));
        }
        self.keys = Some(UnlockedKeys::Legacy {
            aes_key: aes_key.to_vec(),
            hmac_key: hmac_key.to_vec(),
        });
        Ok(())
    }

    /// Read and decrypt `length` bytes at logical `offset`.
    pub fn read_decrypted(&self, offset: usize, length: usize) -> Result<Vec<u8>, FileVaultError> {
        let keys = self.keys.as_ref().ok_or(FileVaultError::Locked)?;
        match (self.kind, keys) {
            (FileVaultKind::CoreStorage, UnlockedKeys::CoreStorage { vmk, tweak_key }) => {
                let core = self.core.as_ref().ok_or_else(|| {
                    FileVaultError::InvalidStructure("CoreStorage was not parsed".to_string())
                })?;
                core.read_decrypted(&self.data, vmk, tweak_key, offset, length)
            }
            (FileVaultKind::FileVault1, UnlockedKeys::Legacy { aes_key, hmac_key }) => {
                let legacy = self.legacy.as_ref().ok_or_else(|| {
                    FileVaultError::InvalidStructure("legacy header was not parsed".to_string())
                })?;
                self.read_legacy(legacy, aes_key, hmac_key, offset, length)
            }
            (FileVaultKind::Apfs, UnlockedKeys::Apfs { vek }) => {
                self.read_apfs(vek, offset, length)
            }
            _ => Err(FileVaultError::InvalidStructure(
                "the unlocked keys do not match the volume type".to_string(),
            )),
        }
    }

    /// One-line summary of the volume and its state.
    pub fn describe(&self) -> String {
        let mut line = format!(
            "{} ({})",
            self.metadata.format,
            if self.is_unlocked() {
                "unlocked"
            } else {
                "locked"
            }
        );
        if let Some(uuid) = &self.metadata.physical_volume_uuid {
            line.push_str(&format!(", PV {uuid}"));
        }
        if let Some(uuid) = &self.metadata.family_uuid {
            line.push_str(&format!(", family {uuid}"));
        }
        if let Some(iterations) = self.metadata.pbkdf2_iterations {
            line.push_str(&format!(", PBKDF2 {iterations} iterations"));
        }
        if !self.metadata.encryption.is_empty() {
            line.push_str(&format!(", {}", self.metadata.encryption));
        }
        line
    }
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

fn corestorage_header_plausible(header: &[u8]) -> bool {
    if header.len() < CS_HEADER_SIZE || header.get(88..90) != Some(b"CS") {
        return false;
    }
    let version = u16_le(header, 8);
    let block_type = u16_le(header, 10);
    let block_size = u32_le(header, 96);
    let sector_size = u32_le(header, 48);
    version == Some(1)
        && block_type == Some(CS_BLOCK_TYPE)
        && block_size
            .is_some_and(|size| (512..=1024 * 1024).contains(&size) && size.is_power_of_two())
        && sector_size.is_some_and(|size| {
            (SECTOR_SIZE as u32..=4096).contains(&size) && size.is_power_of_two()
        })
}

fn find_corestorage(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_SCAN_BYTES);
    let mut offset = 0;
    while offset + CS_HEADER_SIZE <= limit {
        if corestorage_header_plausible(&data[offset..]) {
            return Some(offset);
        }
        offset += SECTOR_SIZE;
    }
    None
}

fn find_apfs(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(MAX_SCAN_BYTES);
    let mut offset = 0;
    while offset + APFS_BLOCK_SIZE <= limit {
        let block = &data[offset..offset + APFS_BLOCK_SIZE];
        if let Some(header) = ObjectHeader::parse(block) {
            let magic = &block[32..36];
            if (magic == b"NXSB" || magic == b"APSB")
                && header.object_type != 0
                && verify_object_checksum(block)
            {
                return Some(offset);
            }
        }
        offset += APFS_BLOCK_SIZE;
    }
    None
}

// ---------------------------------------------------------------------------
// CoreStorage / FileVault 2
// ---------------------------------------------------------------------------

fn open_corestorage(bytes: &[u8], base: usize) -> Result<FileVault, FileVaultError> {
    let header = bytes_at(bytes, base, CS_HEADER_SIZE).ok_or(FileVaultError::Truncated {
        what: "CoreStorage physical volume header".to_string(),
        needed: base + CS_HEADER_SIZE,
        available: bytes.len(),
    })?;
    let version = u16_le(header, 8).unwrap_or(0);
    let block_type = u16_le(header, 10).unwrap_or(0);
    if version != 1 || block_type != CS_BLOCK_TYPE {
        return Err(FileVaultError::InvalidStructure(format!(
            "CoreStorage version {version} / block type 0x{block_type:04x}"
        )));
    }
    // A real physical-volume header always carries the "CS" signature, a
    // CRC-32C (algorithm 1, initial value 0xffffffff over bytes 8..512)
    // checksum, as libfvde_volume_header.c requires; reject anything else
    // before trusting the offsets and key data it names.
    if header.get(88..90) != Some(b"CS") {
        return Err(FileVaultError::InvalidStructure(
            "CoreStorage physical volume header signature is not \"CS\"".to_string(),
        ));
    }
    if u32_le(header, 90) != Some(1) {
        return Err(FileVaultError::InvalidStructure(format!(
            "CoreStorage checksum algorithm {} is not 1 (CRC-32C)",
            u32_le(header, 90).unwrap_or(0)
        )));
    }
    if u32_le(header, 4) != Some(0xffff_ffff) {
        return Err(FileVaultError::InvalidStructure(format!(
            "CoreStorage checksum initial value 0x{:08x} is not 0xffffffff",
            u32_le(header, 4).unwrap_or(0)
        )));
    }
    if u32_le(header, 0) != Some(cs_block_crc(&header[8..CS_HEADER_SIZE])) {
        return Err(FileVaultError::InvalidStructure(
            "CoreStorage physical volume header checksum mismatch".to_string(),
        ));
    }
    let block_size = u32_le(header, 96).unwrap_or(0) as usize;
    if !(512..=1024 * 1024).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(FileVaultError::OutOfRange {
            what: format!("CoreStorage block size {block_size}"),
        });
    }
    let sector_size = u32_le(header, 48).unwrap_or(0) as usize;
    if !(SECTOR_SIZE..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
        return Err(FileVaultError::OutOfRange {
            what: format!("CoreStorage bytes per sector {sector_size}"),
        });
    }
    if sector_size > block_size {
        return Err(FileVaultError::OutOfRange {
            what: format!(
                "CoreStorage sector size {sector_size} exceeds its block size {block_size}"
            ),
        });
    }
    let metadata_size = u32_le(header, 100).unwrap_or(0) as usize;
    if !(METADATA_UNIT_SIZE..=MAX_METADATA_BYTES).contains(&metadata_size) {
        return Err(FileVaultError::OutOfRange {
            what: format!("CoreStorage metadata size {metadata_size}"),
        });
    }
    let encryption_method = u32_le(header, 172).unwrap_or(0);
    let key_data_size = u32_le(header, 168).unwrap_or(0) as usize;
    let mut key_data = [0u8; 16];
    if let Some(raw) = bytes_at(header, 176, 16) {
        key_data.copy_from_slice(raw);
    }
    let physical_volume_uuid = array16(header, 304)?;
    let volume_group_uuid = array16(header, 320)?;

    // The strict libfvde pointer-block layout is tried first, byte for byte.
    // Only when it does not validate do we fall back to the transaction-log
    // layout (clear commit copies naming the committed transaction, with the
    // encrypted area replayed up to that transaction), as written by other
    // CoreStorage writers. The decrypted blocks then go through the same
    // downstream scan either way.
    let resolved = match resolve_strict_pointer(
        bytes,
        base,
        block_size,
        metadata_size,
        header,
        &key_data,
        &physical_volume_uuid,
    ) {
        Ok(resolved) => resolved,
        Err(strict_error) => match resolve_log_model(
            bytes,
            base,
            block_size,
            metadata_size,
            header,
            &key_data,
            &physical_volume_uuid,
        ) {
            Ok(resolved) => resolved,
            Err(log_error) => {
                return Err(FileVaultError::InvalidStructure(format!(
                    "{strict_error}; log-model fallback: {log_error}"
                )));
            }
        },
    };
    let metadata_offset = resolved.metadata_offset;
    let encrypted_metadata_offset = resolved.encrypted_metadata_offset;
    let encrypted_metadata_size = resolved.encrypted_metadata_size;
    let primary_volume = resolved.primary_volume;
    let log_committed_tx = resolved.log_committed_tx;
    let plain = resolved.plain;
    let scan = scan_metadata(&plain, resolved.pv_index)?;

    let family_uuid = scan.family_uuid;
    let volume_size = scan.volume_size.filter(|size| *size != 0).or_else(|| {
        let mapped = scan
            .segments
            .iter()
            .filter_map(|segment| segment.logical.checked_add(segment.blocks))
            .max()
            .unwrap_or(0);
        (mapped != 0).then(|| mapped.saturating_mul(block_size as u64))
    });

    let conversion_status = scan.conversion_status.clone();
    let mut metadata = FileVaultMetadata {
        format: "CoreStorage / FileVault 2".to_string(),
        encryption: match encryption_method {
            CS_ENCRYPTION_AES_XTS => "AES-XTS-128".to_string(),
            0 => "none".to_string(),
            other => format!("unknown method {other}"),
        },
        physical_volume_uuid: Some(uuid_string(&physical_volume_uuid)),
        volume_group_uuid: Some(uuid_string(&volume_group_uuid)),
        family_uuid: family_uuid.map(|uuid| uuid_string(&uuid)),
        volume_uuid: scan.volume_uuid.clone(),
        volume_name: scan.volume_name.clone(),
        block_size: Some(block_size as u64),
        sector_size: Some(sector_size as u64),
        key_data_size: Some(key_data_size),
        metadata_offset: Some(metadata_offset),
        metadata_size: Some(metadata_size as u64),
        encrypted_metadata_offset: Some(encrypted_metadata_offset),
        encrypted_metadata_size: Some(encrypted_metadata_size as u64),
        data_offset: scan
            .segments
            .iter()
            .map(|segment| segment.physical)
            .min()
            .map(|block| {
                block
                    .saturating_mul(block_size as u64)
                    .saturating_add(base as u64)
            })
            .or(Some(base as u64)),
        data_size: volume_size,
        pbkdf2_iterations: scan.crypto_users.first().map(|user| user.iterations),
        pbkdf2_salt: scan.crypto_users.first().map(|user| user.salt.clone()),
        crypto_users: scan.crypto_users.len(),
        wrapped_volume_keys: scan.wrapped_keys.len(),
        segments: scan.segments.len(),
        conversion_status,
        fields: Vec::new(),
        warnings: scan.warnings,
    };
    if let Some(hint) = scan.crypto_users.first().and_then(|user| user.hint.clone()) {
        metadata.push_field("passphrase hint", hint);
    }
    for (index, user) in scan.crypto_users.iter().enumerate() {
        metadata.push_field(
            format!("crypto user {index}"),
            format!(
                "type {} PBKDF2 {} iterations{}",
                user.user_type.unwrap_or(0),
                user.iterations,
                user.kek_ident
                    .as_ref()
                    .map(|ident| format!(" KEK {ident}"))
                    .unwrap_or_default()
            ),
        );
    }
    for (index, key) in scan.wrapped_keys.iter().enumerate() {
        metadata.push_field(
            format!("wrapped key {index}"),
            format!(
                "{} {} bytes{}",
                key.algorithm,
                key.wrapped_vmk.len(),
                key.kek_ident
                    .as_ref()
                    .map(|ident| format!(" KEK {ident}"))
                    .unwrap_or_default()
            ),
        );
    }
    metadata.push_field(
        "encrypted metadata volume index",
        primary_volume.to_string(),
    );
    metadata.push_field(
        "encrypted metadata units",
        (encrypted_metadata_size / METADATA_UNIT_SIZE).to_string(),
    );
    metadata.push_field(
        "metadata block count",
        (metadata_size / block_size).to_string(),
    );
    if let Some(tx) = log_committed_tx {
        metadata.push_field("metadata model", "transaction log");
        metadata.push_field("committed transaction", tx.to_string());
    }

    let core = CoreStorage {
        header_offset: base,
        block_size,
        sector_size,
        encryption_method,
        physical_volume_uuid,
        volume_group_uuid,
        metadata_offset,
        metadata_size,
        encrypted_metadata_offset,
        encrypted_metadata_size,
        family_uuid,
        crypto_users: scan.crypto_users,
        wrapped_keys: scan.wrapped_keys,
        segments: scan.segments,
        volume_size,
    };
    Ok(FileVault {
        data: bytes.to_vec(),
        kind: FileVaultKind::CoreStorage,
        metadata,
        core: Some(core),
        legacy: None,
        apfs: None,
        apfs_hierarchy: None,
        keys: None,
    })
}

fn array16(data: &[u8], offset: usize) -> Result<[u8; 16], FileVaultError> {
    let raw = bytes_at(data, offset, 16).ok_or(FileVaultError::Truncated {
        what: "16-byte identifier".to_string(),
        needed: offset.saturating_add(16),
        available: data.len(),
    })?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(raw);
    Ok(uuid)
}

/// AES-XTS key for the encrypted CoreStorage metadata: the key data
/// and the physical-volume UUID (tweak key), 8192-byte units with
/// tweak = unit index.
fn metadata_key(key_data: &[u8; 16], physical_volume_uuid: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(key_data);
    key[16..].copy_from_slice(physical_volume_uuid);
    key
}

/// Encrypted metadata located by either layout below, decrypted and ready
/// for [`scan_metadata`].
struct ResolvedMetadata {
    metadata_offset: u64,
    encrypted_metadata_offset: u64,
    encrypted_metadata_size: usize,
    primary_volume: u16,
    /// Physical-volume index the segment scan selects: the pointer
    /// block's on strict copies, the descriptor's on the log path.
    pv_index: u16,
    /// `Some` only on the transaction-log fallback path.
    log_committed_tx: Option<u64>,
    plain: Vec<u8>,
}

/// Whether the first 8192 bytes pass libfvde's metadata-block checks
/// (`libfvde_metadata_block.c`): declared size 8192, initial value
/// `0xffffffff`, and CRC-32C over bytes 8..8192. A block wiped by the
/// FileVault conversion (`LVFwiped` in place of checksum and initial
/// value) needs only the declared size.
fn strict_block_valid(block: &[u8]) -> bool {
    let Some(unit) = block.get(..METADATA_UNIT_SIZE) else {
        return false;
    };
    if u32_le(unit, 48) != Some(METADATA_UNIT_SIZE as u32) {
        return false;
    }
    if cs_block_is_wiped(unit) {
        return true;
    }
    u32_le(unit, 4) == Some(0xffff_ffff)
        && u32_le(unit, 0) == Some(cs_block_crc(&unit[8..METADATA_UNIT_SIZE]))
}

/// One clear metadata copy whose pointer block validated, with the
/// encrypted-metadata areas its volume-group descriptor names.
struct StrictCopy {
    index: usize,
    tx: u64,
    metadata_offset: u64,
    encrypted_metadata_size: usize,
    primary_volume: u16,
    /// Physical-volume index this copy's pointer block names
    /// (payload+174, as libfvde reads it): the volume whose segments
    /// this image is.
    pv_index: u16,
    /// `(block, physical-volume index)` in the order to try them.
    areas: Vec<(u64, u16)>,
}

/// Decrypt one encrypted-metadata area and validate its blocks. Returns
/// the plaintext truncated at the first empty (uniform-ciphertext)
/// block, where libfvde stops reading the area; any other block that
/// fails the checksum/size checks makes the whole area invalid.
#[allow(clippy::too_many_arguments)]
fn strict_try_area(
    bytes: &[u8],
    base: usize,
    block_size: usize,
    area_block: u64,
    encrypted_metadata_size: usize,
    key_data: &[u8; 16],
    pv_uuid: &[u8; 16],
) -> Result<Vec<u8>, FileVaultError> {
    let encrypted_metadata_offset = area_block
        .checked_mul(block_size as u64)
        .and_then(|offset| offset.checked_add(base as u64))
        .ok_or_else(|| FileVaultError::OutOfRange {
            what: "encrypted metadata offset".to_string(),
        })?;
    let offset_usize = checked_usize(encrypted_metadata_offset, "encrypted metadata offset")?;
    let encrypted = bytes_at(bytes, offset_usize, encrypted_metadata_size).ok_or_else(|| {
        FileVaultError::Truncated {
            what: "encrypted metadata region".to_string(),
            needed: offset_usize.saturating_add(encrypted_metadata_size),
            available: bytes.len(),
        }
    })?;

    // Decrypt one unit at a time with key data (key 1) and the PV
    // identifier (tweak key), 8192-byte units, tweak = unit index:
    // a wrong key or a corrupt area fails at its first bad unit
    // instead of after decrypting the whole area.
    let mut key = metadata_key(key_data, pv_uuid);
    let mut plain = Vec::with_capacity(encrypted.len().min(MAX_ENCRYPTED_METADATA_BYTES));
    let mut stopped = false;
    for (index, ciphertext) in encrypted.chunks_exact(METADATA_UNIT_SIZE).enumerate() {
        if ciphertext.iter().all(|byte| *byte == ciphertext[0]) {
            stopped = true;
            break;
        }
        let mut unit = [0u8; METADATA_UNIT_SIZE];
        unit.copy_from_slice(ciphertext);
        if let Err(error) = aes_xts_decrypt(&key, index as u64, &mut unit) {
            wipe(&mut key);
            return Err(FileVaultError::Crypto(error.to_string()));
        }
        if !strict_block_valid(&unit) {
            wipe(&mut key);
            return Err(FileVaultError::InvalidStructure(format!(
                "encrypted metadata block {index} checksum/size validation failed"
            )));
        }
        plain.extend_from_slice(&unit);
    }
    if !stopped {
        let full_len = encrypted.len() / METADATA_UNIT_SIZE * METADATA_UNIT_SIZE;
        plain.extend_from_slice(&encrypted[full_len..]);
    }
    wipe(&mut key);
    Ok(plain)
}

/// The strict libfvde layout: the physical-volume header names four
/// clear metadata copies (block numbers at header offset 104, as
/// `libfvde_volume_header.c` reads them), each starting with a `0x0011`
/// pointer block whose payload names the metadata size and the
/// volume-group descriptor offset. Copies are tried newest transaction
/// first; for a copy, the primary encrypted-metadata area is tried
/// first, then the secondary one, and an area only counts when its
/// blocks validate and its scan yields a crypto user. This parser is
/// single-image: physical-volume index 0 is taken to be this volume
/// (areas naming another volume are skipped when a volume-0 area
/// exists, and multi-physical-volume groups remain unsupported).
#[allow(clippy::too_many_arguments)]
fn resolve_strict_pointer(
    bytes: &[u8],
    base: usize,
    block_size: usize,
    metadata_size: usize,
    header: &[u8],
    key_data: &[u8; 16],
    physical_volume_uuid: &[u8; 16],
) -> Result<ResolvedMetadata, FileVaultError> {
    let mut last_error =
        FileVaultError::InvalidStructure("no valid strict CoreStorage metadata copy".to_string());
    let mut candidates: Vec<StrictCopy> = Vec::new();
    for index in 0..4 {
        let Some(copy_block) = u64_le(header, 104 + index * 8) else {
            continue;
        };
        if copy_block == 0 {
            continue;
        }
        let Some(metadata_offset) = copy_block
            .checked_mul(block_size as u64)
            .and_then(|offset| offset.checked_add(base as u64))
        else {
            last_error = FileVaultError::OutOfRange {
                what: "CoreStorage metadata offset".to_string(),
            };
            continue;
        };
        let Ok(metadata_offset_usize) =
            checked_usize(metadata_offset, "CoreStorage metadata offset")
        else {
            last_error = FileVaultError::OutOfRange {
                what: "CoreStorage metadata offset".to_string(),
            };
            continue;
        };
        let Some(region) = bytes_at(bytes, metadata_offset_usize, metadata_size) else {
            last_error = FileVaultError::Truncated {
                what: "CoreStorage metadata region".to_string(),
                needed: metadata_offset_usize.saturating_add(metadata_size),
                available: bytes.len(),
            };
            continue;
        };
        let Some(unit) = region.get(..METADATA_UNIT_SIZE) else {
            continue;
        };
        // The first metadata block is a 0x0011 pointer: metadata size at
        // payload offset 0, volume-group descriptor offset at payload
        // offset 156.
        if u16_le(unit, 10) != Some(CS_BLOCK_TYPE_COMMIT) {
            last_error = FileVaultError::InvalidStructure(format!(
                "metadata copy {index} block has type 0x{:04x}, expected 0x0011",
                u16_le(unit, 10).unwrap_or(0)
            ));
            continue;
        }
        if !strict_block_valid(unit) {
            last_error = FileVaultError::InvalidStructure(format!(
                "metadata copy {index} pointer block checksum/size validation failed"
            ));
            continue;
        }
        let tx = u64_le(unit, 16).unwrap_or(0);
        let payload = CS_BLOCK_HEADER_SIZE;
        let declared_metadata_size = u32_le(unit, payload).unwrap_or(0) as usize;
        if declared_metadata_size != metadata_size {
            last_error = FileVaultError::InvalidStructure(format!(
                "metadata copy {index}: metadata size {metadata_size} in the header does not match {declared_metadata_size} in the metadata block"
            ));
            continue;
        }
        let descriptor_offset = u32_le(unit, payload + 156).unwrap_or(0) as usize;
        let Some(descriptor) = descriptor_offset
            .checked_add(48)
            .and_then(|end| region.get(descriptor_offset..end))
        else {
            last_error = FileVaultError::InvalidStructure(format!(
                "metadata copy {index}: volume-group descriptor offset {descriptor_offset} is outside the metadata"
            ));
            continue;
        };
        let encrypted_blocks = u64_le(descriptor, 8).unwrap_or(0);
        let Some(encrypted_metadata_size) = encrypted_blocks
            .checked_mul(block_size as u64)
            .filter(|size| *size > 0 && *size <= MAX_ENCRYPTED_METADATA_BYTES as u64)
            .and_then(|size| usize::try_from(size).ok())
        else {
            last_error = FileVaultError::OutOfRange {
                what: format!(
                    "metadata copy {index}: encrypted metadata block count {encrypted_blocks}"
                ),
            };
            continue;
        };
        let (primary_block, primary_volume) = le48_index(u64_le(descriptor, 32).unwrap_or(0));
        let (secondary_block, secondary_volume) = le48_index(u64_le(descriptor, 40).unwrap_or(0));
        let mut named = vec![(primary_block, primary_volume)];
        if secondary_block != 0 && secondary_block != primary_block {
            named.push((secondary_block, secondary_volume));
        }
        // Single-image scope: prefer the areas naming physical volume 0.
        // No descriptor entry names volume 0 on some writers, so when
        // none does the primary area is taken to be this volume, as
        // before.
        let own: Vec<(u64, u16)> = named
            .iter()
            .copied()
            .filter(|&(_, volume)| volume == 0)
            .collect();
        let areas = if own.is_empty() { named } else { own };
        candidates.push(StrictCopy {
            index,
            tx,
            metadata_offset,
            encrypted_metadata_size,
            primary_volume,
            pv_index: u16_le(unit, payload + 174).unwrap_or(primary_volume),
            areas,
        });
    }
    if candidates.is_empty() {
        return Err(last_error);
    }
    // Highest transaction first, as libfvde_volume.c keeps the copy
    // with the highest transaction identifier.
    candidates.sort_by(|a, b| b.tx.cmp(&a.tx).then(a.index.cmp(&b.index)));
    for copy in &candidates {
        for &(area_block, _volume) in &copy.areas {
            let plain = match strict_try_area(
                bytes,
                base,
                block_size,
                area_block,
                copy.encrypted_metadata_size,
                key_data,
                physical_volume_uuid,
            ) {
                Ok(plain) => plain,
                Err(error) => {
                    last_error = error;
                    continue;
                }
            };
            match scan_metadata(&plain, copy.pv_index) {
                Ok(scan) if !scan.crypto_users.is_empty() => {
                    let encrypted_metadata_offset = area_block
                        .checked_mul(block_size as u64)
                        .and_then(|offset| offset.checked_add(base as u64))
                        .ok_or_else(|| FileVaultError::OutOfRange {
                            what: "encrypted metadata offset".to_string(),
                        })?;
                    return Ok(ResolvedMetadata {
                        metadata_offset: copy.metadata_offset,
                        encrypted_metadata_offset,
                        encrypted_metadata_size: copy.encrypted_metadata_size,
                        primary_volume: copy.primary_volume,
                        pv_index: copy.pv_index,
                        log_committed_tx: None,
                        plain,
                    });
                }
                Ok(_) => {
                    last_error = FileVaultError::InvalidStructure(format!(
                        "metadata copy {} encrypted area yielded no crypto users",
                        copy.index
                    ));
                }
                Err(error) => last_error = error,
            }
        }
    }
    Err(last_error)
}

/// CRC-32C (Castagnoli, reflected polynomial) table for CoreStorage block
/// checksums, which start at `0xffffffff` and are not inverted at the end.
const CS_CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
};

fn cs_block_crc(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc = (crc >> 8) ^ CS_CRC32C_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
    }
    crc
}

/// The checked fields of a 64-byte CoreStorage metadata block header.
#[derive(Clone, Copy)]
struct CsBlockHeader {
    block_type: u16,
    tx: u64,
    oid: u64,
}

fn cs_block_header(block: &[u8]) -> Option<CsBlockHeader> {
    let stored = u32_le(block, 0)?;
    if u32_le(block, 4)? != 0xffff_ffff || u16_le(block, 8)? != 1 {
        return None;
    }
    let size = u32_le(block, 48)? as usize;
    if size < CS_BLOCK_HEADER_SIZE || size > block.len() {
        return None;
    }
    if cs_block_crc(block.get(8..size)?) != stored {
        return None;
    }
    Some(CsBlockHeader {
        block_type: u16_le(block, 10)?,
        tx: u64_le(block, 16)?,
        oid: u64_le(block, 24)?,
    })
}

fn cs_block_is_wiped(block: &[u8]) -> bool {
    block.starts_with(b"LVFwiped")
}

fn le48_index(value: u64) -> (u64, u16) {
    (value & BLOCK_NUMBER_MASK, (value >> 48) as u16)
}

/// One object recovered from the encrypted transaction log.
struct LogObject {
    block_type: u16,
    tx: u64,
    oid: u64,
    data: Vec<u8>,
}

fn log_put(objects: &mut Vec<LogObject>, new: LogObject) {
    match objects
        .iter_mut()
        .find(|old| old.oid == new.oid && old.block_type == new.block_type)
    {
        Some(old) => {
            if new.tx >= old.tx {
                *old = new;
            }
        }
        None => objects.push(new),
    }
}

fn log_wanted(block_type: u16) -> bool {
    matches!(
        block_type,
        0x0105 | 0x0305 | 0x0405 | 0x0505 | 0x0019 | 0x001a | 0x0024
    )
}

/// The encrypted-metadata areas named by one clear copy's descriptor.
struct LogArea {
    primary_block: u64,
    primary_volume: u16,
    tried: Vec<u64>,
    blocks: u64,
}

/// The volume-group member list of a clear copy, when it carries one.
/// A missing or unreadable list is empty: on a single physical volume,
/// index 0 is this volume.
fn log_read_order(
    bytes: &[u8],
    copy_start: usize,
    metadata_size: usize,
    head: &[u8],
) -> Vec<[u8; 16]> {
    let off = u32_le(head, CS_BLOCK_HEADER_SIZE + 160).unwrap_or(0) as usize;
    let len = u32_le(head, CS_BLOCK_HEADER_SIZE + 164).unwrap_or(0) as usize;
    if off == 0 || len == 0 || len > MAX_PLIST_BYTES {
        return Vec::new();
    }
    if off < METADATA_UNIT_SIZE || off.saturating_add(len) > metadata_size {
        return Vec::new();
    }
    let Some(start) = copy_start.checked_add(off) else {
        return Vec::new();
    };
    let Some(text) = bytes_at(bytes, start, len) else {
        return Vec::new();
    };
    let root = match Plist::parse(text) {
        Ok(plist) => plist,
        Err(_) => return Vec::new(),
    };
    let Some(list_value) = dict_get(root.value(), "com.apple.corestorage.lvg.physicalVolumes")
    else {
        return Vec::new();
    };
    let Some(list) = uuid_string_list(list_value) else {
        return Vec::new();
    };
    if list.len() > 64 {
        return Vec::new();
    }
    list
}

fn uuid_string_list(value: &Value) -> Option<Vec<[u8; 16]>> {
    let Value::Array(items) = value else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_uuid(&value_string(item)?)?);
    }
    Some(out)
}

/// Whether a descriptor's physical-volume index names this volume.
fn log_is_own(index: u16, order: &[[u8; 16]], pv_uuid: &[u8; 16]) -> bool {
    if order.is_empty() || order.len() == 1 {
        index == 0
    } else {
        order.get(usize::from(index)) == Some(pv_uuid)
    }
}

#[allow(clippy::too_many_arguments)]
fn log_read_area(
    bytes: &[u8],
    base: usize,
    block_size: usize,
    metadata_size: usize,
    copy_start: u64,
    pv_uuid: &[u8; 16],
) -> Result<LogArea, FileVaultError> {
    let copy_start_usize = checked_usize(copy_start, "clear metadata copy offset")?;
    let head = bytes_at(bytes, copy_start_usize, METADATA_UNIT_SIZE).ok_or_else(|| {
        FileVaultError::Truncated {
            what: "clear metadata copy".to_string(),
            needed: copy_start_usize.saturating_add(METADATA_UNIT_SIZE),
            available: bytes.len(),
        }
    })?;
    // The volume-group descriptor offset (payload offset 156) is relative
    // to the start of the clear copy.
    let descriptor_offset = u64::from(u32_le(head, CS_BLOCK_HEADER_SIZE + 156).unwrap_or(0));
    if descriptor_offset < METADATA_UNIT_SIZE as u64
        || descriptor_offset.saturating_add(64) > metadata_size as u64
    {
        return Err(FileVaultError::OutOfRange {
            what: format!("volume group descriptor offset {descriptor_offset}"),
        });
    }
    let descriptor_start =
        copy_start
            .checked_add(descriptor_offset)
            .ok_or_else(|| FileVaultError::OutOfRange {
                what: "volume group descriptor offset".to_string(),
            })?;
    let descriptor_start_usize = checked_usize(descriptor_start, "volume group descriptor offset")?;
    let descriptor =
        bytes_at(bytes, descriptor_start_usize, 64).ok_or_else(|| FileVaultError::Truncated {
            what: "volume group descriptor".to_string(),
            needed: descriptor_start_usize.saturating_add(64),
            available: bytes.len(),
        })?;
    let blocks = u64_le(descriptor, 8).unwrap_or(0);
    let (primary, primary_volume) = le48_index(u64_le(descriptor, 32).unwrap_or(0));
    let (secondary, secondary_volume) = le48_index(u64_le(descriptor, 40).unwrap_or(0));
    let order = log_read_order(bytes, copy_start_usize, metadata_size, head);
    let area_bytes = blocks
        .checked_mul(block_size as u64)
        .filter(|size| {
            *size > 0
                && *size <= MAX_ENCRYPTED_METADATA_BYTES as u64
                && size.is_multiple_of(METADATA_UNIT_SIZE as u64)
        })
        .ok_or_else(|| FileVaultError::OutOfRange {
            what: format!("encrypted metadata blocks {blocks}"),
        })?;
    let pv_len = (bytes.len() - base.min(bytes.len())) as u64;
    let fits = |first: u64| {
        first
            .checked_mul(block_size as u64)
            .and_then(|start| start.checked_add(area_bytes))
            .is_some_and(|end| end <= pv_len)
    };
    let mut tried: Vec<u64> = Vec::new();
    if log_is_own(primary_volume, &order, pv_uuid) {
        if !fits(primary) {
            return Err(FileVaultError::OutOfRange {
                what: format!("encrypted metadata block {primary}"),
            });
        }
        tried.push(primary);
    } else if !log_is_own(secondary_volume, &order, pv_uuid) {
        return Err(FileVaultError::Unsupported {
            feature: "encrypted metadata on another physical volume of the group".to_string(),
        });
    }
    if secondary != 0
        && secondary != primary
        && log_is_own(secondary_volume, &order, pv_uuid)
        && fits(secondary)
    {
        tried.push(secondary);
    }
    if tried.is_empty() {
        return Err(FileVaultError::InvalidStructure(
            "no readable copy of the encrypted metadata".to_string(),
        ));
    }
    Ok(LogArea {
        primary_block: primary,
        primary_volume,
        tried,
        blocks,
    })
}

fn log_check_areas(objects: &[LogObject], primary: u64, blocks: u64) -> Result<(), FileVaultError> {
    let Some(table) = objects
        .iter()
        .filter(|object| object.block_type == 0x0405)
        .max_by_key(|object| object.tx)
    else {
        return Ok(());
    };
    let count = u32_le(&table.data, CS_BLOCK_HEADER_SIZE).unwrap_or(0);
    let mut seen: Vec<(u64, u64)> = Vec::new();
    for index in 0..u64::from(count).min(330) {
        let Some(at) = index
            .checked_mul(48)
            .and_then(|offset| offset.checked_add(CS_BLOCK_HEADER_SIZE as u64 + 8))
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            break;
        };
        let Some(entry) = bytes_at(&table.data, at, 48) else {
            break;
        };
        if u64_le(entry, 16) == Some(CS_AREA_ENCRYPTED_METADATA) && u64_le(entry, 24) == Some(0) {
            if let (Some(block), Some(n)) = (u64_le(entry, 0), u64_le(entry, 8)) {
                seen.push((block, n));
            }
        }
    }
    match seen.as_slice() {
        [(block, n)] if *block != primary || *n != blocks => Err(FileVaultError::InvalidStructure(
            "the encrypted metadata is not where the volume group says".to_string(),
        )),
        _ => Ok(()),
    }
}

/// Decrypt one encrypted-metadata area and replay its log up to (and
/// including) the closing commit block of transaction `tx`.
#[allow(clippy::too_many_arguments)]
fn log_scan_area(
    bytes: &[u8],
    base: usize,
    block_size: usize,
    first_block: u64,
    blocks: u64,
    tx: u64,
    area: &LogArea,
    key_data: &[u8; 16],
    pv_uuid: &[u8; 16],
) -> Result<Vec<LogObject>, FileVaultError> {
    let area_start = first_block
        .checked_mul(block_size as u64)
        .and_then(|offset| offset.checked_add(base as u64))
        .ok_or_else(|| FileVaultError::OutOfRange {
            what: "encrypted metadata offset".to_string(),
        })?;
    let area_start_usize = checked_usize(area_start, "encrypted metadata offset")?;
    let area_len = checked_usize(
        blocks
            .checked_mul(block_size as u64)
            .ok_or_else(|| FileVaultError::OutOfRange {
                what: "encrypted metadata size".to_string(),
            })?,
        "encrypted metadata size",
    )?;
    let ciphertext =
        bytes_at(bytes, area_start_usize, area_len).ok_or_else(|| FileVaultError::Truncated {
            what: "encrypted metadata region".to_string(),
            needed: area_start_usize.saturating_add(area_len),
            available: bytes.len(),
        })?;
    // Decrypt one unit at a time during the scan, so the scan stops
    // at the commit block without decrypting the rest of the area.
    let mut key = metadata_key(key_data, pv_uuid);
    let result = (|| -> Result<Vec<LogObject>, FileVaultError> {
        let mut objects: Vec<LogObject> = Vec::new();
        let mut committed = false;
        for (unit_index, stored) in ciphertext.chunks_exact(METADATA_UNIT_SIZE).enumerate() {
            if stored.iter().all(|byte| *byte == 0) {
                continue;
            }
            let mut unit = [0u8; METADATA_UNIT_SIZE];
            unit.copy_from_slice(stored);
            aes_xts_decrypt(&key, unit_index as u64, &mut unit)
                .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
            let Some(header) = cs_block_header(&unit) else {
                if cs_block_is_wiped(&unit)
                    && let (Some(block_type), Some(block_tx), Some(oid)) =
                        (u16_le(&unit, 10), u64_le(&unit, 16), u64_le(&unit, 24))
                    && matches!(block_type, 0x0019 | 0x0024)
                    && oid != 0
                    && block_tx <= tx
                    && objects.len() < CS_MAX_LOG_OBJECTS
                {
                    log_put(
                        &mut objects,
                        LogObject {
                            block_type,
                            tx: block_tx,
                            oid,
                            data: unit[..].to_vec(),
                        },
                    );
                }
                continue;
            };
            if header.block_type == CS_BLOCK_TYPE_COMMIT && header.tx == tx {
                committed = true;
                break;
            }
            if header.oid != 0 && header.tx <= tx && log_wanted(header.block_type) {
                if objects.len() >= CS_MAX_LOG_OBJECTS {
                    return Err(FileVaultError::InvalidStructure(
                        "too many objects in the metadata log".to_string(),
                    ));
                }
                log_put(
                    &mut objects,
                    LogObject {
                        block_type: header.block_type,
                        tx: header.tx,
                        oid: header.oid,
                        data: unit[..].to_vec(),
                    },
                );
            }
        }
        if !committed {
            return Err(FileVaultError::InvalidStructure(format!(
                "transaction {tx} is not complete in the encrypted metadata"
            )));
        }
        log_check_areas(&objects, area.primary_block, area.blocks)?;
        Ok(objects)
    })();
    wipe(&mut key);
    result
}

/// The transaction-log layout: the clear copies named in the physical
/// volume header are commit blocks; the newest intact one names the
/// committed transaction, and its volume-group descriptor names the
/// encrypted-metadata areas to replay for that transaction.
#[allow(clippy::too_many_arguments)]
fn resolve_log_model(
    bytes: &[u8],
    base: usize,
    block_size: usize,
    metadata_size: usize,
    header: &[u8],
    key_data: &[u8; 16],
    pv_uuid: &[u8; 16],
) -> Result<ResolvedMetadata, FileVaultError> {
    let copies = usize::from(u16_le(header, 94).unwrap_or(0));
    if copies == 0 || copies > CS_MAX_METADATA_COPIES {
        return Err(FileVaultError::OutOfRange {
            what: format!("CoreStorage metadata copies {copies}"),
        });
    }
    let mut candidates: Vec<(u64, usize, u64)> = Vec::new();
    let mut seen_tx: Vec<u64> = Vec::new();
    for index in 0..copies {
        let Some(block) = u64_le(header, 104 + index * 8) else {
            continue;
        };
        let Some(rel) = block.checked_mul(block_size as u64) else {
            continue;
        };
        let Some(start) = rel.checked_add(base as u64) else {
            continue;
        };
        let Ok(start_usize) = checked_usize(start, "clear metadata copy offset") else {
            continue;
        };
        let Some(head) = bytes_at(bytes, start_usize, METADATA_UNIT_SIZE) else {
            continue;
        };
        if let Some(commit) = cs_block_header(head)
            && commit.block_type == CS_BLOCK_TYPE_COMMIT
            && !seen_tx.contains(&commit.tx)
        {
            seen_tx.push(commit.tx);
            candidates.push((commit.tx, index, start));
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    if candidates.is_empty() {
        return Err(FileVaultError::InvalidStructure(
            "no intact clear copy of the metadata header".to_string(),
        ));
    }
    let mut last = FileVaultError::InvalidStructure("the transaction is not complete".to_string());
    for (tx, _index, start) in candidates {
        let area = match log_read_area(bytes, base, block_size, metadata_size, start, pv_uuid) {
            Ok(area) => area,
            Err(error) => {
                last = error;
                continue;
            }
        };
        for first_block in &area.tried {
            match log_scan_area(
                bytes,
                base,
                block_size,
                *first_block,
                area.blocks,
                tx,
                &area,
                key_data,
                pv_uuid,
            ) {
                Ok(objects) => {
                    let capacity = objects.len().saturating_mul(METADATA_UNIT_SIZE);
                    let mut plain = Vec::with_capacity(capacity);
                    for object in &objects {
                        plain.extend_from_slice(&object.data);
                    }
                    let encrypted_offset = first_block
                        .checked_mul(block_size as u64)
                        .and_then(|offset| offset.checked_add(base as u64))
                        .ok_or_else(|| FileVaultError::OutOfRange {
                            what: "encrypted metadata offset".to_string(),
                        })?;
                    return Ok(ResolvedMetadata {
                        metadata_offset: start,
                        encrypted_metadata_offset: encrypted_offset,
                        encrypted_metadata_size: (area.blocks * block_size as u64) as usize,
                        primary_volume: area.primary_volume,
                        pv_index: area.primary_volume,
                        log_committed_tx: Some(tx),
                        plain,
                    });
                }
                Err(error) => last = error,
            }
        }
    }
    Err(last)
}

#[derive(Default)]
struct MetadataScan {
    family_uuid: Option<[u8; 16]>,
    volume_uuid: Option<String>,
    volume_name: Option<String>,
    volume_size: Option<u64>,
    conversion_status: Option<String>,
    crypto_users: Vec<CryptoUser>,
    wrapped_keys: Vec<WrappedVolumeKey>,
    segments: Vec<Segment>,
    warnings: Vec<String>,
}

/// One metadata block, located inside the decrypted region.
#[derive(Clone, Copy)]
struct BlockRef {
    offset: usize,
    block_type: u16,
}

/// Walk the decrypted CoreStorage metadata blocks and collect what unlocking
/// and reading need.
fn scan_metadata(plain: &[u8], pv_index: u16) -> Result<MetadataScan, FileVaultError> {
    let mut objects: BTreeMap<u64, BlockRef> = BTreeMap::new();
    let mut blocks: Vec<BlockRef> = Vec::new();
    let mut offset = 0;
    while offset + METADATA_UNIT_SIZE <= plain.len() {
        let block = &plain[offset..offset + METADATA_UNIT_SIZE];
        let block_type = u16_le(block, 10).unwrap_or(0);
        let object_id = u64_le(block, 24).unwrap_or(0);
        let reference = BlockRef { offset, block_type };
        blocks.push(reference);
        if object_id != 0 {
            objects.entry(object_id).or_insert(reference);
        }
        offset += METADATA_UNIT_SIZE;
    }

    let mut scan = MetadataScan::default();
    let mut segments_by_pv: BTreeMap<u16, Vec<Segment>> = BTreeMap::new();
    let mut context_candidates: Vec<(u64, Plist)> = Vec::new();
    let mut volume_candidates: Vec<(u64, Plist)> = Vec::new();

    for reference in &blocks {
        let block = &plain[reference.offset..reference.offset + METADATA_UNIT_SIZE];
        // Blocks wiped by the FileVault conversion carry "LVFwiped" where the
        // checksum would be; they hold no data.
        if block.starts_with(b"LVFwiped") {
            continue;
        }
        match reference.block_type {
            0x0019 => match collect_plist(block, plain, &objects) {
                Ok(plist) => {
                    let sequence = plist_integer(&plist, "com.apple.corestorage.lvf.sequence")
                        .unwrap_or(0) as u64;
                    context_candidates.push((sequence, plist));
                }
                Err(error) => scan
                    .warnings
                    .push(format!("encryption-context metadata block: {error}")),
            },
            0x001a => match parse_0x001a(block) {
                Ok(plist) => {
                    let sequence = plist_integer(&plist, "com.apple.corestorage.lv.sequence")
                        .unwrap_or(0) as u64;
                    volume_candidates.push((sequence, plist));
                }
                Err(error) => scan
                    .warnings
                    .push(format!("logical-volume metadata block: {error}")),
            },
            0x0305 => match parse_segment_block(block) {
                Ok(segments) => {
                    // Each 0x0305 block replaces the segment list for
                    // every physical volume it names, as libfvde does
                    // when it empties the previous list for a new block;
                    // later blocks do not append to earlier ones.
                    let mut groups: BTreeMap<u16, Vec<Segment>> = BTreeMap::new();
                    for segment in segments {
                        groups
                            .entry(segment.physical_volume_index)
                            .or_default()
                            .push(segment);
                    }
                    // libfvde empties the WHOLE segment list on every
                    // 0x0305 block, not per-volume: a later block naming
                    // only another volume must not resurrect stale
                    // segments for this one.
                    segments_by_pv.clear();
                    for (pv_index, mut list) in groups {
                        list.truncate(MAX_SEGMENTS);
                        segments_by_pv.insert(pv_index, list);
                    }
                }
                Err(error) => scan
                    .warnings
                    .push(format!("segment descriptor block: {error}")),
            },
            _ => {}
        }
    }
    // Single-image scope: only the resolved physical volume's
    // segments are this volume's; segments naming another physical
    // volume are ignored, not errors.
    scan.segments = segments_by_pv.remove(&pv_index).unwrap_or_default();
    scan.segments.sort_by_key(|segment| segment.logical);
    let mut covered_end = 0u64;
    for segment in &scan.segments {
        if segment.logical < covered_end {
            return Err(FileVaultError::InvalidStructure(format!(
                "overlapping logical-volume segments at logical block {}",
                segment.logical
            )));
        }
        covered_end = covered_end.max(segment.logical.saturating_add(segment.blocks));
    }

    context_candidates.sort_by_key(|(sequence, _)| *sequence);
    if let Some((_, plist)) = context_candidates.pop() {
        let context = parse_encryption_context(&plist)?;
        scan.family_uuid = context.family_uuid;
        scan.crypto_users = context.crypto_users;
        scan.wrapped_keys = context.wrapped_keys;
        scan.conversion_status = context.conversion_status;
    } else if !blocks.is_empty() {
        scan.warnings.push(
            "No encryption-context plist was found; a system volume may keep it in EncryptedRoot.plist.wipekey instead."
                .to_string(),
        );
    }

    volume_candidates.sort_by_key(|(sequence, _)| *sequence);
    if let Some((_, plist)) = volume_candidates.pop() {
        scan.family_uuid = scan.family_uuid.or_else(|| {
            plist_string(&plist, "com.apple.corestorage.lv.familyUUID")
                .and_then(|text| parse_uuid(&text))
        });
        scan.volume_uuid = plist_string(&plist, "com.apple.corestorage.lv.uuid");
        scan.volume_name = plist_string(&plist, "com.apple.corestorage.lv.name");
        scan.volume_size =
            plist_integer(&plist, "com.apple.corestorage.lv.size").map(|value| value as u64);
    }
    Ok(scan)
}

/// Assemble the plist of a 0x0019 block, following 0x0024 continuations when
/// the data is zlib-compressed.
///
/// libfvde and the transaction-log layout put the field group at payload
/// offset 32 (absolute 96): the fields are payload-relative. The synthetic
/// fixtures this parser was built against put the same group at absolute
/// offset 32, overlapping the block header. Try the payload layout first
/// and fall back to the header layout, so both validate.
fn collect_plist(
    block: &[u8],
    plain: &[u8],
    objects: &BTreeMap<u64, BlockRef>,
) -> Result<Plist, FileVaultError> {
    match collect_plist_at(block, plain, objects, CS_BLOCK_HEADER_SIZE) {
        Ok(plist) => Ok(plist),
        Err(_) => collect_plist_at(block, plain, objects, 0),
    }
}

fn collect_plist_at(
    block: &[u8],
    plain: &[u8],
    objects: &BTreeMap<u64, BlockRef>,
    field_base: usize,
) -> Result<Plist, FileVaultError> {
    let next_object = u64_le(block, field_base + 32).unwrap_or(0);
    let compressed_size = u32_le(block, field_base + 40).unwrap_or(0) as usize;
    let uncompressed_size = u32_le(block, field_base + 44).unwrap_or(0) as usize;
    let data_offset = u32_le(block, field_base + 48).unwrap_or(0) as usize;
    let data_size = u32_le(block, field_base + 52).unwrap_or(0) as usize;
    if !(CS_BLOCK_HEADER_SIZE + 80..METADATA_UNIT_SIZE).contains(&data_offset) {
        return Err(FileVaultError::OutOfRange {
            what: format!("plist data offset {data_offset}"),
        });
    }
    if data_size > METADATA_UNIT_SIZE - data_offset {
        return Err(FileVaultError::OutOfRange {
            what: format!("plist data size {data_size}"),
        });
    }
    if data_size > MAX_PLIST_BYTES {
        return Err(FileVaultError::OutOfRange {
            what: format!("plist data size {data_size}"),
        });
    }
    let mut assembled = block[data_offset..data_offset + data_size].to_vec();

    if compressed_size == uncompressed_size {
        return Plist::parse(&assembled).map_err(FileVaultError::from);
    }
    if uncompressed_size == 0 || uncompressed_size > MAX_PLIST_BYTES {
        return Err(FileVaultError::OutOfRange {
            what: format!("uncompressed plist size {uncompressed_size}"),
        });
    }
    if compressed_size == 0 || compressed_size > MAX_PLIST_BYTES {
        return Err(FileVaultError::OutOfRange {
            what: format!("compressed plist size {compressed_size}"),
        });
    }
    let mut next = next_object;
    let mut visited = std::collections::BTreeSet::new();
    for _ in 0..MAX_PLIST_CHAIN {
        if next == 0 || !visited.insert(next) {
            break;
        }
        let Some(reference) = objects.get(&next) else {
            break;
        };
        if reference.block_type != 0x0024 {
            break;
        }
        let continuation = &plain[reference.offset..reference.offset + METADATA_UNIT_SIZE];
        let next_object = u64_le(continuation, CS_BLOCK_HEADER_SIZE).unwrap_or(0);
        let size = u32_le(continuation, CS_BLOCK_HEADER_SIZE + 8).unwrap_or(0) as usize;
        let start = CS_BLOCK_HEADER_SIZE + 16;
        if size > METADATA_UNIT_SIZE - start {
            return Err(FileVaultError::OutOfRange {
                what: format!("continuation data size {size}"),
            });
        }
        if assembled.len().saturating_add(size) > MAX_PLIST_BYTES {
            return Err(FileVaultError::OutOfRange {
                what: "compressed plist exceeds its declared size".to_string(),
            });
        }
        assembled.extend_from_slice(&continuation[start..start + size]);
        next = next_object;
    }
    if assembled.len() < compressed_size {
        return Err(FileVaultError::Truncated {
            what: "compressed encryption-context plist".to_string(),
            needed: compressed_size,
            available: assembled.len(),
        });
    }
    let decompressed = zlib_decompress(&assembled[..compressed_size])
        .map_err(|error| FileVaultError::Inflate(error.to_string()))?;
    if decompressed.len() != uncompressed_size || decompressed.len() > MAX_PLIST_BYTES {
        return Err(FileVaultError::InvalidStructure(format!(
            "decompressed plist is {} bytes, expected {uncompressed_size}",
            decompressed.len()
        )));
    }
    Plist::parse(&decompressed).map_err(FileVaultError::from)
}

fn parse_0x001a(block: &[u8]) -> Result<Plist, FileVaultError> {
    let data_offset = u32_le(block, 128).unwrap_or(0) as usize;
    let data_size = u32_le(block, 132).unwrap_or(0) as usize;
    if !(CS_BLOCK_HEADER_SIZE + 72..METADATA_UNIT_SIZE).contains(&data_offset) {
        return Err(FileVaultError::OutOfRange {
            what: format!("0x001a plist offset {data_offset}"),
        });
    }
    if data_size == 0 || data_size > METADATA_UNIT_SIZE - data_offset || data_size > MAX_PLIST_BYTES
    {
        return Err(FileVaultError::OutOfRange {
            what: format!("0x001a plist size {data_size}"),
        });
    }
    Plist::parse(&block[data_offset..data_offset + data_size]).map_err(FileVaultError::from)
}

fn parse_segment_block(block: &[u8]) -> Result<Vec<Segment>, FileVaultError> {
    let payload = CS_BLOCK_HEADER_SIZE;
    let count = u32_le(block, payload).unwrap_or(0) as usize;
    let capacity = (METADATA_UNIT_SIZE - payload - 8) / 40;
    if count > capacity {
        return Err(FileVaultError::InvalidStructure(format!(
            "segment count {count} exceeds the block capacity {capacity}"
        )));
    }
    let count = count.min(MAX_SEGMENTS);
    let mut segments = Vec::with_capacity(count);
    for index in 0..count {
        let entry = payload + 8 + index * 40;
        let logical = u64_le(block, entry + 8).unwrap_or(0);
        let blocks = u32_le(block, entry + 16).unwrap_or(0) as u64;
        let (physical, physical_volume_index) = le48_index(u64_le(block, entry + 32).unwrap_or(0));
        if blocks == 0 {
            continue;
        }
        if logical.checked_add(blocks).is_none() || physical.checked_add(blocks).is_none() {
            continue;
        }
        segments.push(Segment {
            logical,
            physical,
            blocks,
            physical_volume_index,
        });
    }
    Ok(segments)
}

#[derive(Default)]
struct EncryptionContext {
    family_uuid: Option<[u8; 16]>,
    crypto_users: Vec<CryptoUser>,
    wrapped_keys: Vec<WrappedVolumeKey>,
    conversion_status: Option<String>,
}

fn dict_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Dict(map) => map.get(key),
        _ => None,
    }
}

fn value_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        _ => None,
    }
}

fn value_data(value: &Value) -> Option<&[u8]> {
    match value {
        Value::Data(bytes) => Some(bytes),
        _ => None,
    }
}

fn value_integer(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(*number),
        _ => None,
    }
}

fn plist_string(plist: &Plist, key: &str) -> Option<String> {
    dict_get(plist.value(), key).and_then(value_string)
}

fn plist_integer(plist: &Plist, key: &str) -> Option<i64> {
    dict_get(plist.value(), key).and_then(value_integer)
}

fn parse_encryption_context(plist: &Plist) -> Result<EncryptionContext, FileVaultError> {
    let root = plist.value();
    let mut context = EncryptionContext {
        family_uuid: dict_get(root, "com.apple.corestorage.lvf.uuid")
            .and_then(value_string)
            .and_then(|text| parse_uuid(&text)),
        ..EncryptionContext::default()
    };
    let Some(container) = dict_get(root, "com.apple.corestorage.lvf.encryption.context") else {
        return Ok(context);
    };

    if let Some(Value::Array(users)) = dict_get(container, "CryptoUsers") {
        for user in users.iter().take(MAX_CRYPTO_USERS) {
            if let Some(wrapped) = dict_get(user, "PassphraseWrappedKEKStruct").and_then(value_data)
            {
                match parse_passphrase_struct(wrapped) {
                    Ok((salt, iterations, wrapped_kek)) => context.crypto_users.push(CryptoUser {
                        salt,
                        iterations,
                        wrapped_kek,
                        kek_ident: dict_get(user, "KeyEncryptingKeyIdent").and_then(value_string),
                        user_type: dict_get(user, "UserType")
                            .and_then(value_integer)
                            .map(|value| value as u64),
                        hint: dict_get(user, "PassphraseHint").and_then(value_string),
                    }),
                    Err(error) => {
                        return Err(FileVaultError::InvalidStructure(format!(
                            "PassphraseWrappedKEKStruct: {error}"
                        )));
                    }
                }
            }
        }
    }

    if let Some(Value::Array(keys)) = dict_get(container, "WrappedVolumeKeys") {
        for key in keys.iter().take(MAX_WRAPPED_KEYS) {
            let Some(wrapped) = dict_get(key, "KEKWrappedVolumeKeyStruct").and_then(value_data)
            else {
                continue;
            };
            let algorithm = dict_get(key, "BlockAlgorithm")
                .and_then(value_string)
                .unwrap_or_default();
            // Writers emit a placeholder entry (algorithm "None",
            // empty struct) ahead of the real keys; it wraps nothing.
            if wrapped.is_empty() && (algorithm == "None" || algorithm.is_empty()) {
                continue;
            }
            match parse_wrapped_key(wrapped) {
                Ok(wrapped_vmk) => context.wrapped_keys.push(WrappedVolumeKey {
                    algorithm,
                    wrapped_vmk,
                    kek_ident: dict_get(key, "KeyEncryptingKeyIdent").and_then(value_string),
                    volume_ident: dict_get(key, "VolumeKeyIdent").and_then(value_string),
                    index: dict_get(key, "VolumeKeyIndex")
                        .and_then(value_integer)
                        .map(|value| value as u64),
                }),
                Err(error) => {
                    return Err(FileVaultError::InvalidStructure(format!(
                        "KEKWrappedVolumeKeyStruct: {error}"
                    )));
                }
            }
        }
    }

    if let Some(info) = dict_get(container, "ConversionInfo")
        && let Some(status) = dict_get(info, "ConversionStatus").and_then(value_string)
    {
        context.conversion_status = Some(status);
    }
    Ok(context)
}

/// Salt, iteration count and wrapped KEK of a 284-byte
/// `PassphraseWrappedKEKStruct`.
fn parse_passphrase_struct(data: &[u8]) -> Result<(Vec<u8>, u32, Vec<u8>), String> {
    if data.len() < 172 {
        return Err(format!(
            "{} bytes is too short (need at least 172)",
            data.len()
        ));
    }
    let salt_length = u32_le(data, 4).unwrap_or(0) as usize;
    if salt_length == 0 || salt_length > 64 || 8 + salt_length > data.len() {
        return Err(format!("salt length {salt_length} is out of range"));
    }
    let kek_length = u32_le(data, 28).unwrap_or(0) as usize;
    if kek_length != 24 || 32 + kek_length > data.len() {
        return Err(format!(
            "wrapped KEK length {kek_length} is not a 24-byte AES-KW blob"
        ));
    }
    let iterations = u32_le(data, 168).unwrap_or(0);
    if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
        return Err(format!(
            "PBKDF2 iteration count {iterations} is out of range"
        ));
    }
    Ok((
        data[8..8 + salt_length].to_vec(),
        iterations,
        data[32..32 + kek_length].to_vec(),
    ))
}

/// The wrapped VMK of a `KEKWrappedVolumeKeyStruct`.
fn parse_wrapped_key(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 8 {
        return Err(format!("{} bytes is too short", data.len()));
    }
    let size = u32_le(data, 4).unwrap_or(0) as usize;
    if !(24..=64).contains(&size) || !size.is_multiple_of(8) || 8 + size > data.len() {
        return Err(format!(
            "wrapped volume key length {size} is not an AES-KW blob of 24..64 bytes"
        ));
    }
    Ok(data[8..8 + size].to_vec())
}

impl FileVault {
    fn unlock_apfs(&mut self, passphrase: &[u8]) -> Result<(), FileVaultError> {
        let Some(state) = self.apfs.as_ref() else {
            return Err(FileVaultError::Unsupported {
                feature: "APFS keybag unlock without a container keybag in the input".to_string(),
            });
        };
        let base = state.base;
        let volume_index = state.volume_index;
        let container_bytes = self.data.get(base..).ok_or_else(|| {
            FileVaultError::InvalidStructure(
                "the APFS container offset is outside the image".to_string(),
            )
        })?;
        let container = ApfsContainer::parse(container_bytes)
            .map_err(|error| FileVaultError::InvalidStructure(error.to_string()))?;
        let mut hierarchy = container
            .unlock_hierarchy(volume_index, passphrase)
            .map_err(filevault_from_keybag)?;
        let key = hierarchy
            .take_volume_key()
            .ok_or_else(|| FileVaultError::KeyUnwrap {
                what: "volume key".to_string(),
            })?;
        let mut vek = [0u8; 32];
        vek.copy_from_slice(key.as_bytes());
        self.keys = Some(UnlockedKeys::Apfs { vek });
        self.apfs_hierarchy = Some(hierarchy);
        Ok(())
    }

    /// Decrypt APFS container data with the unlocked volume key.
    ///
    /// APFS encrypts only volume-owned blocks (volume omap, fs-tree,
    /// snapshot tree, file and data-stream extents); container
    /// metadata stays plaintext. The returned bytes are the slice of
    /// the container image with this volume's blocks decrypted in
    /// place (`ApfsContainer::decrypted_image`), so `offset`/`length`
    /// address the container as stored.
    fn read_apfs(
        &self,
        vek: &[u8; 32],
        offset: usize,
        length: usize,
    ) -> Result<Vec<u8>, FileVaultError> {
        let state = self.apfs.as_ref().ok_or_else(|| {
            FileVaultError::InvalidStructure("APFS container was not parsed".to_string())
        })?;
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(length)
            .ok_or(FileVaultError::OffsetOutOfRange {
                offset,
                length,
                data_len: self.data.len(),
            })?;
        let available = self.data.len().saturating_sub(state.base);
        if offset >= available {
            return Err(FileVaultError::OffsetOutOfRange {
                offset,
                length,
                data_len: available,
            });
        }
        // Callers (the generic unlock payload extraction) ask for
        // the whole input length; for a container inside a
        // partitioned disk that overruns the container, so clamp to
        // the container extent instead of failing the unlock.
        let end = end.min(available);
        let decrypted = crate::apfs::ApfsContainer::decrypted_image(
            &self.data[state.base..state.base + available],
            &[(state.volume_index, *vek)],
        )
        .ok_or_else(|| {
            FileVaultError::InvalidStructure(
                "APFS container could not be decrypted with the volume key".to_string(),
            )
        })?;
        Ok(decrypted[offset..end].to_vec())
    }

    fn unlock_corestorage(&mut self, passphrase: &[u8]) -> Result<(), FileVaultError> {
        let core = self.core.as_ref().ok_or_else(|| {
            FileVaultError::InvalidStructure("CoreStorage was not parsed".to_string())
        })?;
        if core.encryption_method != CS_ENCRYPTION_AES_XTS {
            return Err(FileVaultError::Unsupported {
                feature: format!(
                    "CoreStorage encryption method {} (only AES-XTS is supported)",
                    core.encryption_method
                ),
            });
        }
        if core.crypto_users.is_empty() {
            return Err(FileVaultError::Unsupported {
                feature: "no passphrase crypto user in the encryption context".to_string(),
            });
        }
        let family_uuid = core.family_uuid.ok_or_else(|| {
            FileVaultError::InvalidStructure(
                "the logical volume family UUID (the tweak-key input) was not found".to_string(),
            )
        })?;
        let mut kek_found = false;
        let mut last_error = None;
        for user in &core.crypto_users {
            let mut derived = vec![0u8; 16];
            pbkdf2_hmac_sha256(passphrase, &user.salt, user.iterations, &mut derived)
                .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
            match aes_key_unwrap(&derived, &user.wrapped_kek) {
                Ok(kek) if kek.len() == 16 => {
                    kek_found = true;
                    let result =
                        try_wrapped_keys(core, &kek, &family_uuid, user.kek_ident.as_deref());
                    wipe(&mut derived);
                    match result {
                        Ok(keys) => {
                            self.keys = Some(keys);
                            return Ok(());
                        }
                        Err(error) => last_error = Some(error),
                    }
                }
                Ok(kek) => {
                    kek_found = true;
                    wipe(&mut derived);
                    last_error = Some(FileVaultError::Unsupported {
                        feature: format!(
                            "{}-byte KEK (AES-128 is expected for CoreStorage)",
                            kek.len()
                        ),
                    });
                }
                Err(_) => wipe(&mut derived),
            }
        }
        if kek_found {
            Err(last_error.unwrap_or(FileVaultError::KeyUnwrap {
                what: "volume master key".to_string(),
            }))
        } else {
            Err(FileVaultError::WrongPassphrase)
        }
    }
}

fn try_wrapped_keys(
    core: &CoreStorage,
    kek: &[u8],
    family_uuid: &[u8; 16],
    kek_ident: Option<&str>,
) -> Result<UnlockedKeys, FileVaultError> {
    // Try the volume keys that name this KEK first; a mismatched key only costs
    // a failed integrity check, but the pairing is worth reporting.
    let mut order: Vec<usize> = (0..core.wrapped_keys.len()).collect();
    if let Some(ident) = kek_ident {
        order.sort_by_key(|&index| core.wrapped_keys[index].kek_ident.as_deref() != Some(ident));
    }
    for index in order {
        let key = &core.wrapped_keys[index];
        if !key.algorithm.eq_ignore_ascii_case("AES-XTS") {
            continue;
        }
        let Ok(vmk) = aes_key_unwrap(kek, &key.wrapped_vmk) else {
            continue;
        };
        if vmk.len() != 16 {
            return Err(FileVaultError::Unsupported {
                feature: format!("{}-byte volume master key", vmk.len()),
            });
        }
        let mut vmk_array = [0u8; 16];
        vmk_array.copy_from_slice(&vmk);
        let tweak_key = derive_tweak_key(&vmk_array, family_uuid);
        return Ok(UnlockedKeys::CoreStorage {
            vmk: vmk_array,
            tweak_key,
        });
    }
    Err(FileVaultError::KeyUnwrap {
        what: "volume master key".to_string(),
    })
}

/// `tweak_key = SHA256(VMK || family UUID)[0..16]`.
fn derive_tweak_key(vmk: &[u8; 16], family_uuid: &[u8; 16]) -> [u8; 16] {
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(vmk);
    input[16..].copy_from_slice(family_uuid);
    let digest = HashAlgorithm::Sha256.digest(&input);
    let mut tweak = [0u8; 16];
    tweak.copy_from_slice(&digest[..16]);
    tweak
}

// ---------------------------------------------------------------------------
// APFS
// ---------------------------------------------------------------------------

fn open_apfs(bytes: &[u8], base: usize) -> Result<FileVault, FileVaultError> {
    let block = bytes_at(bytes, base, APFS_BLOCK_SIZE).ok_or(FileVaultError::Truncated {
        what: "APFS block".to_string(),
        needed: base + APFS_BLOCK_SIZE,
        available: bytes.len(),
    })?;
    let header = ObjectHeader::parse(block).ok_or_else(|| {
        FileVaultError::InvalidStructure("APFS object header is unreadable".to_string())
    })?;
    let magic = &block[32..36];
    let mut metadata = FileVaultMetadata {
        format: "APFS".to_string(),
        encryption: "AES-XTS (volume keybag)".to_string(),
        ..FileVaultMetadata::default()
    };
    let mut apfs_state = None;

    match magic {
        b"NXSB" => {
            let block_size = u32_le(block, 36);
            let block_count = u64_le(block, 40);
            let keybag_offset = u64_le(block, APFS_KEYLOCKER_OFFSET);
            let keybag_blocks = u64_le(block, APFS_KEYLOCKER_OFFSET + 8);
            metadata.block_size = block_size.map(u64::from);
            metadata.fields.push((
                "superblock".to_string(),
                format!("NXSB container (oid {}, xid {})", header.oid, header.xid),
            ));
            if let Some(size) = block_size {
                metadata.push_field("container block size", size.to_string());
            }
            if let Some(count) = block_count {
                metadata.push_field("container block count", count.to_string());
            }
            if let Some(uuid) = bytes_at(block, 72, 16) {
                let mut array = [0u8; 16];
                array.copy_from_slice(uuid);
                metadata.volume_uuid = Some(uuid_string(&array));
                metadata.push_field("container uuid", uuid_string(&array));
            }
            if let Some(offset) = keybag_offset
                && offset != 0
            {
                metadata.push_field("keybag block", offset.to_string());
                if let Some(blocks) = keybag_blocks {
                    metadata.push_field("keybag blocks", blocks.to_string());
                    if let Some(size) = block_size {
                        metadata.push_field(
                            "keybag size (bytes)",
                            blocks.saturating_mul(u64::from(size)).to_string(),
                        );
                    }
                }
            }
            if let Some(container_bytes) = bytes.get(base..) {
                match ApfsContainer::parse(container_bytes) {
                    Ok(container) => {
                        report_keybag(&container, &mut metadata, base, &mut apfs_state);
                        for warning in container.warnings() {
                            metadata.warnings.push(warning.to_string());
                        }
                    }
                    Err(error) => metadata
                        .warnings
                        .push(format!("APFS container could not be parsed: {error}")),
                }
            }
        }
        b"APSB" => {
            let major = u16_le(block, 0x60);
            let minor = u16_le(block, 0x62);
            let flags = u32_le(block, 0x64);
            let persistent_class = u32_le(block, 0x68);
            let key_os_version = u32_le(block, 0x6c);
            let key_revision = u16_le(block, 0x70);
            // 0x72 is the unused final u16 of the 20-byte encryption
            // state, not a key length.
            let fs_flags = u64_le(block, 0x108);
            metadata.fields.push((
                "superblock".to_string(),
                format!("APSB volume (oid {}, xid {})", header.oid, header.xid),
            ));
            if let Some(uuid) = bytes_at(block, 0xF0, 16) {
                let mut array = [0u8; 16];
                array.copy_from_slice(uuid);
                metadata.volume_uuid = Some(uuid_string(&array));
            }
            if let Some(raw_name) = bytes_at(block, 0x2C0, 256) {
                let end = raw_name
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..end]).trim().to_string();
                if !name.is_empty() {
                    metadata.volume_name = Some(name);
                }
            }
            if let (Some(major), Some(minor)) = (major, minor) {
                metadata.push_field("meta crypto version", format!("{major}.{minor}"));
            }
            if let Some(value) = flags {
                metadata.push_field("meta crypto flags", format!("0x{value:08X}"));
            }
            if let Some(value) = persistent_class {
                metadata.push_field("persistent class", format!("0x{value:08X}"));
            }
            if let Some(value) = key_os_version {
                metadata.push_field("key OS version", format!("0x{value:08X}"));
            }
            if let Some(value) = key_revision {
                metadata.push_field("key revision", value.to_string());
            }
            if let Some(value) = fs_flags {
                metadata.push_field("fs flags", format!("0x{value:016X}"));
                let unencrypted = value & 0x1 != 0;
                metadata.push_field(
                    "encrypted",
                    if unencrypted {
                        "no (APFS_FS_UNENCRYPTED set)".to_string()
                    } else {
                        "yes (APFS_FS_UNENCRYPTED not set)".to_string()
                    },
                );
            }
            metadata.warnings.push(
                "A lone APFS volume superblock carries no keybag; open a container image to unlock it."
                    .to_string(),
            );
        }
        _ => {
            return Err(FileVaultError::InvalidStructure(
                "APFS block has no NXSB or APSB magic".to_string(),
            ));
        }
    }

    Ok(FileVault {
        data: bytes.to_vec(),
        kind: FileVaultKind::Apfs,
        metadata,
        core: None,
        legacy: None,
        apfs: apfs_state,
        apfs_hierarchy: None,
        keys: None,
    })
}

/// Report the container keybag and the volume key records it holds.
fn report_keybag(
    container: &ApfsContainer<'_>,
    metadata: &mut FileVaultMetadata,
    base: usize,
    state: &mut Option<ApfsFileVault>,
) {
    let block_size = container.block_size();
    let (keybag_block, keybag_blocks) = container.keylocker_extent();
    if keybag_block != 0 && keybag_blocks != 0 {
        metadata.push_field("keylocker block", keybag_block.to_string());
        metadata.push_field("keylocker blocks", keybag_blocks.to_string());
        metadata.push_field(
            "keylocker size (bytes)",
            keybag_blocks
                .saturating_mul(u64::from(block_size))
                .to_string(),
        );
    }
    match container.keybag() {
        Some(keybag) => {
            metadata.push_field("keybag version", keybag.version.to_string());
            metadata.push_field("keybag entries", keybag.entries().len().to_string());
            for (index, entry) in keybag.entries().iter().enumerate() {
                metadata.push_field(
                    format!("container keybag entry {index}"),
                    format!(
                        "{} {} ({} bytes)",
                        entry.tag.name(),
                        uuid_string(&entry.uuid),
                        entry.len()
                    ),
                );
            }
        }
        None if keybag_block != 0 => metadata
            .warnings
            .push("The container keybag could not be decrypted or parsed.".to_string()),
        None => {}
    }

    let volumes = container.volumes();
    let mut chosen = None;
    for (index, volume) in volumes.iter().enumerate() {
        let encryption = &volume.encryption;
        if !encryption.keybag_present && !encryption.encrypted {
            continue;
        }
        metadata.push_field(
            format!("volume {index}"),
            format!(
                "{} {} encrypted={} keybag={}",
                if volume.name.is_empty() {
                    "<unnamed>"
                } else {
                    volume.name.as_str()
                },
                uuid_string(&volume.uuid),
                encryption.encrypted,
                encryption.keybag_extent.is_some(),
            ),
        );
        if chosen.is_none()
            && encryption.keybag_present
            && encryption.wrapped_volume_key_len.is_some()
            && encryption.keybag_extent.is_some()
        {
            chosen = Some(index);
        }
    }
    let Some(index) = chosen else {
        metadata.warnings.push(
            "No volume with a wrapped key and its own keybag was found in the container keybag."
                .to_string(),
        );
        return;
    };
    let volume = &volumes[index];
    let encryption = &volume.encryption;
    metadata.volume_uuid = Some(uuid_string(&volume.uuid));
    if !volume.name.is_empty() {
        metadata.volume_name = Some(volume.name.clone());
    }
    metadata.crypto_users = encryption.users.len();
    metadata.wrapped_volume_keys = usize::from(encryption.wrapped_volume_key_len.is_some());
    metadata.pbkdf2_iterations = encryption.pbkdf2_iterations;
    metadata.pbkdf2_salt = encryption.pbkdf2_salt.clone();
    if encryption.se_protected_records > 0 {
        metadata.push_field(
            "Secure Enclave records",
            encryption.se_protected_records.to_string(),
        );
    }
    if encryption.corrupt_records > 0 {
        metadata.push_field(
            "corrupt key records",
            encryption.corrupt_records.to_string(),
        );
    }
    for (index, user) in encryption.users.iter().enumerate() {
        metadata.push_field(
            format!("volume crypto user {index}"),
            format!(
                "{} {} PBKDF2 {}{}",
                uuid_string(&user.uuid),
                user.protection.label(),
                user.iterations
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                user.hint
                    .as_ref()
                    .map(|hint| format!(" hint {hint:?}"))
                    .unwrap_or_default(),
            ),
        );
    }
    metadata.push_field(
        "volume crypto",
        format!(
            "v{}.{} flags 0x{:08X} class 0x{:08X} key OS 0x{:08X} revision {}",
            encryption.meta_crypto_major,
            encryption.meta_crypto_minor,
            encryption.crypto_flags,
            encryption.persistent_class,
            encryption.key_os_version,
            encryption.key_revision
        ),
    );
    metadata.push_field("encrypted", if encryption.encrypted { "yes" } else { "no" });
    if let Some(hint) = &encryption.passphrase_hint
        && !hint.is_empty()
    {
        metadata.push_field("passphrase hint", hint.clone());
    }
    metadata.push_field(
        "unlock volume",
        format!("{index} ({})", uuid_string(&volume.uuid)),
    );
    *state = Some(ApfsFileVault {
        base,
        volume_index: index,
    });
}

/// Map a keybag error onto the FileVault error vocabulary.
fn filevault_from_keybag(error: KeybagError) -> FileVaultError {
    match error {
        KeybagError::WrongPassphrase => FileVaultError::WrongPassphrase,
        KeybagError::KeyUnwrap { what } => FileVaultError::KeyUnwrap {
            what: what.to_string(),
        },
        KeybagError::Unsupported { feature } => FileVaultError::Unsupported { feature },
        KeybagError::Crypto(reason) => FileVaultError::Crypto(reason),
        KeybagError::OutOfRange { what } => FileVaultError::OutOfRange {
            what: what.to_string(),
        },
        KeybagError::SeKeyRequired => FileVaultError::SeKeyRequired,
        other => FileVaultError::InvalidStructure(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Legacy FileVault 1 encrypted images
// ---------------------------------------------------------------------------

/// Parse an `encrcdsa` v2 header: the fixed fields plus the passphrase
/// protector named by a type-1 key-item descriptor. Without one, the salt
/// and iteration count are read from the fixed protector position solely so
/// the metadata still describes the image; passphrase unlock then reports
/// the protector as unsupported.
fn parse_legacy_v2(bytes: &[u8], header: &[u8]) -> Result<LegacyHeader, FileVaultError> {
    let block_size = u32_be(header, 52).unwrap_or(0) as usize;
    let data_size = u64_be(header, 56).unwrap_or(0);
    let data_offset = u64_be(header, 64).unwrap_or(0);
    let aes_key_bits = u32_be(header, 24).unwrap_or(0);
    let block_iv_len = u32_be(header, 12).unwrap_or(0) as usize;
    // Descriptors and protectors live in the header region before the data.
    let region_len = match usize::try_from(data_offset) {
        Ok(offset) if offset > 0 && offset <= bytes.len() => offset,
        _ => bytes.len(),
    };
    let item_count = u32_be(header, 72).unwrap_or(0);
    if item_count > LEGACY_V2_MAX_ITEMS {
        return Err(FileVaultError::OutOfRange {
            what: format!("FileVault 1 v2 key item count {item_count}"),
        });
    }
    let descriptors_len = 76usize
        .checked_add((item_count as usize) * LEGACY_V2_DESCRIPTOR_SIZE)
        .ok_or_else(|| FileVaultError::OutOfRange {
            what: "FileVault 1 v2 key item table".to_string(),
        })?;
    if descriptors_len > region_len {
        return Err(FileVaultError::InvalidStructure(
            "the FileVault 1 v2 key item descriptors lie outside the header".to_string(),
        ));
    }
    let mut protector_item = None;
    for index in 0..item_count as usize {
        let at = 76 + index * LEGACY_V2_DESCRIPTOR_SIZE;
        let (item_type, item_offset, item_size) = (
            u32_be(bytes, at).unwrap_or(0),
            u64_be(bytes, at + 4).unwrap_or(0),
            u64_be(bytes, at + 12).unwrap_or(0),
        );
        if item_type == LEGACY_V2_ITEM_PASSPHRASE && protector_item.is_none() {
            protector_item = Some((item_offset, item_size));
        }
    }
    let (kdf_salt, kdf_iterations, v2_protector, key_blob_size) = match protector_item {
        Some((item_offset, item_size)) => {
            let (salt, iterations, protector) =
                parse_v2_protector(bytes, region_len, item_offset, item_size, aes_key_bits)?;
            let blob_len = protector.blob.len();
            (salt, iterations, Some(protector), blob_len)
        }
        None => {
            // No passphrase protector: keep the fixed-position readings
            // of the salt, iteration count and blob size for metadata.
            let iterations = u32_be(header, 688).unwrap_or(0);
            let salt_length = u32_be(header, 692).unwrap_or(0) as usize;
            let salt = bytes_at(header, 696, salt_length.min(32))
                .map(<[u8]>::to_vec)
                .unwrap_or_default();
            let blob_size = u32_be(header, 780).unwrap_or(0) as usize;
            (
                salt,
                if iterations == 0 {
                    LEGACY_PBKDF2_ITERATIONS
                } else {
                    iterations
                },
                None,
                blob_size.min(0x30),
            )
        }
    };
    Ok(LegacyHeader {
        version: 2,
        header_offset: 0,
        block_size: if block_size == 0 {
            LEGACY_V1_CHUNK_SIZE
        } else {
            block_size
        },
        data_size,
        data_offset,
        kdf_salt,
        kdf_iterations,
        wrapped_aes_key_size: 0,
        wrapped_hmac_key_size: 0,
        key_blob_size,
        aes_key_bits,
        block_iv_len,
        band_size: 0,
        v2_protector,
    })
}

/// Parse one v2 `PassphraseWrappedKey` at `offset .. offset + size`.
fn parse_v2_protector(
    bytes: &[u8],
    region_len: usize,
    offset: u64,
    size: u64,
    aes_key_bits: u32,
) -> Result<(Vec<u8>, u32, LegacyV2Protector), FileVaultError> {
    let offset = usize::try_from(offset).map_err(|_| FileVaultError::OutOfRange {
        what: "FileVault 1 v2 protector offset".to_string(),
    })?;
    let size = usize::try_from(size).map_err(|_| FileVaultError::OutOfRange {
        what: "FileVault 1 v2 protector size".to_string(),
    })?;
    let end = offset
        .checked_add(size)
        .ok_or_else(|| FileVaultError::OutOfRange {
            what: "FileVault 1 v2 protector end".to_string(),
        })?;
    if end > region_len || size < 104 {
        return Err(FileVaultError::InvalidStructure(
            "the FileVault 1 v2 passphrase protector lies outside the header".to_string(),
        ));
    }
    let item = bytes_at(bytes, offset, size).ok_or_else(|| FileVaultError::Truncated {
        what: "FileVault 1 v2 passphrase protector".to_string(),
        needed: end,
        available: bytes.len(),
    })?;
    let kdf_algorithm = u32_be(item, 0).unwrap_or(0);
    if kdf_algorithm != LEGACY_V2_KDF_PBKDF2 {
        return Err(FileVaultError::Unsupported {
            feature: format!("FileVault 1 v2 KDF algorithm {kdf_algorithm}"),
        });
    }
    let iterations = u64_be(item, 4).unwrap_or(0);
    let iterations = u32::try_from(iterations).map_err(|_| FileVaultError::OutOfRange {
        what: format!("FileVault 1 v2 PBKDF2 iteration count {iterations}"),
    })?;
    let salt_length = u32_be(item, 12).unwrap_or(0) as usize;
    if salt_length == 0 || salt_length > 32 {
        return Err(FileVaultError::InvalidStructure(format!(
            "FileVault 1 v2 PBKDF2 salt length {salt_length} is not in 1..=32"
        )));
    }
    let salt = bytes_at(item, 16, salt_length)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let iv_len = u32_be(item, 48).unwrap_or(0) as usize;
    if iv_len > 16 {
        return Err(FileVaultError::InvalidStructure(format!(
            "FileVault 1 v2 wrapping IV length {iv_len} exceeds 16"
        )));
    }
    let iv = bytes_at(item, 52, 32)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let wrap_key_bits = u32_be(item, 84).unwrap_or(0);
    let wrap_algorithm = u32_be(item, 88).unwrap_or(0);
    if !matches!(wrap_algorithm, LEGACY_V2_WRAP_3DES | LEGACY_V2_WRAP_AES) {
        return Err(FileVaultError::Unsupported {
            feature: format!("FileVault 1 v2 wrapping algorithm {wrap_algorithm:#x}"),
        });
    }
    if !matches!(wrap_key_bits, 128 | 192 | 256) {
        return Err(FileVaultError::InvalidStructure(format!(
            "FileVault 1 v2 wrapping key size {wrap_key_bits} bits is not supported"
        )));
    }
    let padding = u32_be(item, 92).unwrap_or(0);
    if padding != 7 {
        return Err(FileVaultError::Unsupported {
            feature: format!("FileVault 1 v2 wrapping padding {padding}"),
        });
    }
    let mode = u32_be(item, 96).unwrap_or(0);
    if mode != 6 {
        return Err(FileVaultError::Unsupported {
            feature: format!("FileVault 1 v2 wrapping mode {mode}"),
        });
    }
    let blob_length = u32_be(item, 100).unwrap_or(0) as usize;
    if !matches!(blob_length, 48 | 64) || 104 + blob_length > size {
        return Err(FileVaultError::InvalidStructure(format!(
            "FileVault 1 v2 key blob length {blob_length} does not fit its protector"
        )));
    }
    let blob = bytes_at(item, 104, blob_length)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    if !matches!(aes_key_bits, 128 | 256) {
        return Err(FileVaultError::Unsupported {
            feature: format!("FileVault 1 v2 data key size {aes_key_bits} bits"),
        });
    }
    Ok((
        salt,
        iterations,
        LegacyV2Protector {
            wrap_key_bits,
            wrap_algorithm,
            iv,
            iv_len,
            blob,
        },
    ))
}

fn open_legacy(bytes: &[u8], version: u32) -> Result<FileVault, FileVaultError> {
    let (header, header_offset) = if version == 1 {
        if bytes.len() < LEGACY_V1_HEADER_SIZE {
            return Err(FileVaultError::TooSmall {
                needed: LEGACY_V1_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        (
            &bytes[bytes.len() - LEGACY_V1_HEADER_SIZE..bytes.len() - 8],
            bytes.len() - LEGACY_V1_HEADER_SIZE,
        )
    } else {
        if bytes.len() < LEGACY_V2_HEADER_SIZE {
            return Err(FileVaultError::TooSmall {
                needed: LEGACY_V2_HEADER_SIZE,
                available: bytes.len(),
            });
        }
        (&bytes[..LEGACY_V2_HEADER_SIZE], 0)
    };

    let legacy = if version == 1 {
        let kdf_iterations = u32_be(header, 48).unwrap_or(0);
        let salt_length = u32_be(header, 52).unwrap_or(0) as usize;
        let salt = bytes_at(header, 56, salt_length.min(32))
            .map(<[u8]>::to_vec)
            .unwrap_or_default();
        let wrapped_aes = u32_be(header, 136).unwrap_or(0) as usize;
        let wrapped_hmac = u32_be(header, 436).unwrap_or(0) as usize;
        let header_block_size = u32_be(header, 16).unwrap_or(0) as usize;
        LegacyHeader {
            version: 1,
            header_offset,
            block_size: if header_block_size == 0 {
                LEGACY_V1_CHUNK_SIZE
            } else {
                header_block_size
            },
            data_size: (bytes.len() - LEGACY_V1_HEADER_SIZE) as u64,
            data_offset: 0,
            kdf_salt: salt,
            kdf_iterations: if kdf_iterations == 0 {
                LEGACY_PBKDF2_ITERATIONS
            } else {
                kdf_iterations
            },
            wrapped_aes_key_size: wrapped_aes,
            wrapped_hmac_key_size: wrapped_hmac,
            key_blob_size: wrapped_aes.saturating_add(wrapped_hmac),
            ..LegacyHeader::default()
        }
    } else {
        parse_legacy_v2(bytes, header)?
    };
    if !(512..=1024 * 1024).contains(&legacy.block_size) || !legacy.block_size.is_power_of_two() {
        return Err(FileVaultError::OutOfRange {
            what: format!("FileVault 1 chunk size {}", legacy.block_size),
        });
    }
    if legacy.kdf_iterations == 0 || legacy.kdf_iterations > MAX_PBKDF2_ITERATIONS {
        return Err(FileVaultError::OutOfRange {
            what: format!(
                "FileVault 1 PBKDF2 iteration count {}",
                legacy.kdf_iterations
            ),
        });
    }

    let mut metadata = FileVaultMetadata {
        format: format!("FileVault 1 (encrypted disk image, v{version})"),
        encryption: if legacy.aes_key_bits == 256 {
            "AES-256-CBC with HMAC-SHA1 IVs".to_string()
        } else {
            "AES-128-CBC with HMAC-SHA1 IVs".to_string()
        },
        block_size: Some(legacy.block_size as u64),
        sector_size: Some(16),
        data_offset: Some(legacy.data_offset),
        data_size: Some(legacy.data_size),
        pbkdf2_iterations: Some(legacy.kdf_iterations),
        pbkdf2_salt: Some(legacy.kdf_salt.clone()),
        ..FileVaultMetadata::default()
    };
    metadata.push_field("header offset", format!("0x{header_offset:X}"));
    metadata.push_field(
        "wrapped AES key size",
        legacy.wrapped_aes_key_size.to_string(),
    );
    metadata.push_field(
        "wrapped HMAC key size",
        legacy.wrapped_hmac_key_size.to_string(),
    );
    metadata.push_field("encrypted key blob size", legacy.key_blob_size.to_string());
    metadata.warnings.push(
        "The legacy key blob is wrapped with 3DES-EDE or AES: v1 and v2 passphrase headers can be unlocked from the passphrase."
            .to_string(),
    );

    Ok(FileVault {
        data: bytes.to_vec(),
        kind: FileVaultKind::FileVault1,
        metadata,
        core: None,
        legacy: Some(legacy),
        apfs: None,
        apfs_hierarchy: None,
        keys: None,
    })
}

/// A sparsebundle directory flattened to one image: `bytes` is the token
/// header (v2) or the bands alone (clear bundle), followed by every band in
/// order, and `band_size` is the band size the bands were cut at.
pub struct AssembledSparsebundle {
    pub bytes: Vec<u8>,
    pub band_size: usize,
}

fn sparsebundle_invalid(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

/// Flatten the sparsebundle at `dir` into one in-memory image.
///
/// `Info.plist` gives the band size and the logical size; band files are
/// named by their hex index (`0`, `1`, …, `f`, `10`, …) and a missing band
/// inside the logical extent reads as zeros, as it does on disk. An
/// encrypted bundle's token is the `encrcdsa` header: it is placed first,
/// resized to the header's data offset, and its data length — zero in a
/// token — is patched to the plist size, recovering the flat `.dmg` layout.
/// A `cdsaencr` v1 token instead goes last, where a flat v1 image keeps its
/// header. The result is capped at [`MAX_ASSEMBLED_SPARSEBUNDLE`] bytes.
pub fn assemble_sparsebundle(dir: &Path) -> std::io::Result<AssembledSparsebundle> {
    use std::io::Read as _;

    let bands_dir = dir.join("bands");
    if !bands_dir.is_dir() {
        return Err(sparsebundle_invalid(format!(
            "{} is not a sparsebundle (no bands directory)",
            dir.display()
        )));
    }
    let (plist_band_size, plist_size) = match std::fs::read(dir.join("Info.plist")) {
        Ok(bytes) => {
            let plist = Plist::parse(&bytes)
                .map_err(|error| sparsebundle_invalid(format!("Info.plist: {error}")))?;
            let value = |key: &str| match plist.value() {
                Value::Dict(map) => map.get(key).and_then(Value::as_i64),
                _ => None,
            };
            (value("band-size"), value("size"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(error) => return Err(error),
    };
    let mut bands: BTreeMap<u64, std::path::PathBuf> = BTreeMap::new();
    for entry in std::fs::read_dir(&bands_dir)? {
        let entry = entry?;
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Ok(index) = u64::from_str_radix(name, 16) {
            bands.insert(index, entry.path());
        }
    }
    let band_size = match plist_band_size {
        Some(size) if size > 0 => usize::try_from(size).map_err(|_| {
            sparsebundle_invalid(format!("sparsebundle band size {size} is out of range"))
        })?,
        _ => bands
            .values()
            .filter_map(|path| std::fs::metadata(path).ok().map(|meta| meta.len()))
            .max()
            .and_then(|len| usize::try_from(len).ok())
            .filter(|size| *size > 0)
            .unwrap_or(1024 * 1024),
    };
    if band_size > MAX_ASSEMBLED_SPARSEBUNDLE {
        return Err(sparsebundle_invalid(format!(
            "sparsebundle band size {band_size} exceeds the {MAX_ASSEMBLED_SPARSEBUNDLE}-byte assembled limit"
        )));
    }
    let token_path = dir.join("token");
    let token = match std::fs::metadata(&token_path) {
        Ok(meta) if meta.len() > MAX_ASSEMBLED_SPARSEBUNDLE as u64 => {
            return Err(sparsebundle_invalid(format!(
                "sparsebundle token exceeds the {MAX_ASSEMBLED_SPARSEBUNDLE}-byte assembled limit"
            )));
        }
        Ok(_) => std::fs::read(&token_path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let is_v2 = token.starts_with(LEGACY_V2_MAGIC);
    let is_v1 = token.len() >= LEGACY_V1_HEADER_SIZE && token.ends_with(LEGACY_V1_MAGIC);
    if !token.is_empty() && !is_v2 && !is_v1 {
        return Err(sparsebundle_invalid(format!(
            "{} holds an unrecognised token",
            dir.display()
        )));
    }
    let (header_len, token_data_len) = if is_v2 {
        let offset = u64_be(&token, 64).unwrap_or(0);
        let len = usize::try_from(offset)
            .ok()
            .filter(|len| *len > 0)
            .unwrap_or(token.len());
        (len, u64_be(&token, 56).unwrap_or(0))
    } else {
        (0, 0)
    };
    let band_count = |bytes: u64| bytes.div_ceil(band_size as u64);
    let mut nbands = plist_size
        .and_then(|size| u64::try_from(size).ok())
        .map(band_count)
        .unwrap_or(0);
    if token_data_len > 0 {
        nbands = nbands.max(band_count(token_data_len));
    }
    if nbands == 0 {
        // A band file named ffffffffffffffff parses to u64::MAX; the
        // +1 would overflow (panic in debug), so treat it as unusable
        // and let the zero check below reject the bundle.
        nbands = bands
            .keys()
            .next_back()
            .and_then(|last| last.checked_add(1))
            .unwrap_or(0);
    }
    if nbands == 0 || nbands > MAX_SPARSEBUNDLE_BANDS {
        return Err(sparsebundle_invalid(
            "the sparsebundle holds no usable bands".to_string(),
        ));
    }
    let bands_len = nbands
        .checked_mul(band_size as u64)
        .and_then(|len| usize::try_from(len).ok())
        .ok_or_else(|| sparsebundle_invalid("the sparsebundle is too large".to_string()))?;
    let suffix_len = if is_v1 { token.len() } else { 0 };
    let total = header_len
        .checked_add(bands_len)
        .and_then(|len| len.checked_add(suffix_len))
        .filter(|len| *len <= MAX_ASSEMBLED_SPARSEBUNDLE)
        .ok_or_else(|| {
            sparsebundle_invalid(format!(
                "the assembled sparsebundle exceeds the {MAX_ASSEMBLED_SPARSEBUNDLE}-byte limit"
            ))
        })?;
    let mut assembled = vec![0u8; total];
    if is_v2 {
        let take = token.len().min(header_len);
        assembled[..take].copy_from_slice(&token[..take]);
        // A token records no data length; the plist size is the length of
        // the data the bands hold, as in the flat image.
        if token_data_len == 0
            && let Some(size) = plist_size
            && let Ok(size) = u64::try_from(size)
            && assembled.len() >= 64
        {
            assembled[56..64].copy_from_slice(&size.to_be_bytes());
        }
    }
    let bands_at = if is_v1 {
        0
    } else if is_v2 {
        header_len
    } else {
        0
    };
    for index in 0..nbands {
        let Some(path) = bands.get(&index) else {
            continue;
        };
        let start = bands_at + (index as usize) * band_size;
        let mut file = std::fs::File::open(path)?;
        let mut remaining = band_size;
        let mut at = start;
        while remaining > 0 {
            let want = remaining.min(64 * 1024);
            let read = file.read(&mut assembled[at..at + want])?;
            if read == 0 {
                break;
            }
            at += read;
            remaining -= read;
        }
    }
    if is_v1 {
        let at = bands_len;
        assembled[at..at + token.len()].copy_from_slice(&token);
    }
    Ok(AssembledSparsebundle {
        bytes: assembled,
        band_size,
    })
}

impl FileVault {
    fn read_legacy(
        &self,
        header: &LegacyHeader,
        aes_key: &[u8],
        hmac_key: &[u8],
        offset: usize,
        length: usize,
    ) -> Result<Vec<u8>, FileVaultError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end =
            (offset as u64)
                .checked_add(length as u64)
                .ok_or(FileVaultError::OffsetOutOfRange {
                    offset,
                    length,
                    data_len: header.data_size as usize,
                })?;
        // Like the CoreStorage reader: a read of the whole input asks past
        // the plaintext end (header and padding included), so clamp to the
        // data size instead of failing. A read starting at or past the end
        // still fails.
        let end = if end > header.data_size {
            if offset as u64 >= header.data_size {
                return Err(FileVaultError::OffsetOutOfRange {
                    offset,
                    length,
                    data_len: header.data_size as usize,
                });
            }
            header.data_size
        } else {
            end
        };
        let iv_len = if header.block_iv_len == 0 {
            16
        } else {
            header.block_iv_len
        };
        if iv_len != 16 {
            return Err(FileVaultError::Unsupported {
                feature: format!("FileVault 1 block IV length {iv_len}"),
            });
        }
        let chunk_size = header.block_size as u64;
        let data_offset = checked_usize(header.data_offset, "FileVault 1 data offset")?;
        let first_chunk = offset as u64 / chunk_size;
        let last_chunk = (end - 1) / chunk_size;
        let cipher =
            Aes::new(aes_key).map_err(|error| FileVaultError::Crypto(error.to_string()))?;
        let mut out = Vec::with_capacity((end - offset as u64) as usize);
        for chunk in first_chunk..=last_chunk {
            let chunk_start = chunk * chunk_size;
            let stored = (header.data_size - chunk_start).min(chunk_size) as usize;
            let file_offset = data_offset
                .checked_add(checked_usize(chunk_start, "FileVault 1 chunk offset")?)
                .ok_or_else(|| FileVaultError::OutOfRange {
                    what: "FileVault 1 chunk offset".to_string(),
                })?;
            let ciphertext = bytes_at(&self.data, file_offset, stored).ok_or(
                FileVaultError::OffsetOutOfRange {
                    offset: file_offset,
                    length: stored,
                    data_len: self.data.len(),
                },
            )?;
            let whole = stored / 16 * 16;
            let mut unit = ciphertext[..whole].to_vec();
            if whole != 0 {
                // In a sparsebundle the block number restarts at each band.
                let block_index = if header.band_size > 0 {
                    (chunk_start % header.band_size as u64) / chunk_size
                } else {
                    chunk
                };
                let chunk_number =
                    u32::try_from(block_index).map_err(|_| FileVaultError::OutOfRange {
                        what: "FileVault 1 chunk number".to_string(),
                    })?;
                let digest = hmac(HashAlgorithm::Sha1, hmac_key, &chunk_number.to_be_bytes());
                let mut iv = [0u8; 16];
                iv.copy_from_slice(&digest[..iv_len]);
                cipher
                    .decrypt_cbc(&iv, &mut unit)
                    .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
            }
            let copy_start = (offset as u64).max(chunk_start);
            let copy_end = end.min(chunk_start + stored as u64);
            if copy_end > copy_start {
                let start = (copy_start - chunk_start) as usize;
                let stop = (copy_end - chunk_start) as usize;
                if stop > whole {
                    return Err(FileVaultError::Unsupported {
                        feature: "a read into the undecryptable tail of the last FileVault 1 chunk"
                            .to_string(),
                    });
                }
                out.extend_from_slice(&unit[start..stop]);
            }
        }
        Ok(out)
    }

    /// Unlock a legacy FileVault 1 (`cdsaencr`) volume from its passphrase.
    fn unlock_legacy(&mut self, passphrase: &[u8]) -> Result<(), FileVaultError> {
        let legacy = self.legacy.clone().ok_or_else(|| {
            FileVaultError::InvalidStructure("no legacy header was parsed".to_string())
        })?;
        if legacy.version == 2 {
            return self.unlock_legacy_v2(&legacy, passphrase);
        }
        if legacy.version != 1 {
            return Err(FileVaultError::Unsupported {
                feature: format!("FileVault 1 header version {}", legacy.version),
            });
        }
        if legacy.kdf_iterations == 0 || legacy.kdf_iterations > MAX_PBKDF2_ITERATIONS {
            return Err(FileVaultError::OutOfRange {
                what: format!(
                    "FileVault 1 PBKDF2 iteration count {}",
                    legacy.kdf_iterations
                ),
            });
        }
        if legacy.kdf_salt.is_empty() {
            return Err(FileVaultError::InvalidStructure(
                "the FileVault 1 header has no PBKDF2 salt".to_string(),
            ));
        }
        let header =
            bytes_at(&self.data, legacy.header_offset, LEGACY_V1_HEADER_SIZE).ok_or_else(|| {
                FileVaultError::Truncated {
                    what: "FileVault 1 header".to_string(),
                    needed: legacy.header_offset.saturating_add(LEGACY_V1_HEADER_SIZE),
                    available: self.data.len(),
                }
            })?;
        for (name, size) in [
            ("AES key", legacy.wrapped_aes_key_size),
            ("HMAC-SHA1 key", legacy.wrapped_hmac_key_size),
        ] {
            if size == 0 || size > MAX_LEGACY_WRAPPED_KEY || size % 8 != 0 {
                return Err(FileVaultError::InvalidStructure(format!(
                    "wrapped {name} length {size} is not a bounded 3DES-CBC blob"
                )));
            }
        }
        let wrapped_aes = bytes_at(
            header,
            LEGACY_V1_AES_KEY_OFFSET,
            legacy.wrapped_aes_key_size,
        )
        .ok_or_else(|| FileVaultError::Truncated {
            what: "wrapped AES key".to_string(),
            needed: LEGACY_V1_AES_KEY_OFFSET.saturating_add(legacy.wrapped_aes_key_size),
            available: header.len(),
        })?;
        let wrapped_hmac = bytes_at(
            header,
            LEGACY_V1_HMAC_KEY_OFFSET,
            legacy.wrapped_hmac_key_size,
        )
        .ok_or_else(|| FileVaultError::Truncated {
            what: "wrapped HMAC-SHA1 key".to_string(),
            needed: LEGACY_V1_HMAC_KEY_OFFSET.saturating_add(legacy.wrapped_hmac_key_size),
            available: header.len(),
        })?;

        // vfdecrypt derives a 192-bit 3DES-EDE key with PBKDF2-HMAC-SHA1.
        let mut derived = [0u8; 24];
        pbkdf2(
            HashAlgorithm::Sha1,
            passphrase,
            &legacy.kdf_salt,
            legacy.kdf_iterations,
            &mut derived,
        )
        .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
        let aes_key = des3_ede_unwrap_key(wrapped_aes, &derived);
        let hmac_key = des3_ede_unwrap_key(wrapped_hmac, &derived);
        wipe(&mut derived);

        let aes_key = aes_key?;
        let hmac_key = hmac_key?;
        if aes_key.len() < 16 || hmac_key.len() < 20 {
            return Err(FileVaultError::WrongPassphrase);
        }
        self.unlock_with_keys(&aes_key, &hmac_key)
    }

    /// Unlock an `encrcdsa` v2 volume from its passphrase protector.
    fn unlock_legacy_v2(
        &mut self,
        legacy: &LegacyHeader,
        passphrase: &[u8],
    ) -> Result<(), FileVaultError> {
        let protector =
            legacy
                .v2_protector
                .as_ref()
                .ok_or_else(|| FileVaultError::Unsupported {
                    feature: "FileVault 1 v2 passphrase unlock (no passphrase key item); \
                          use unlock_with_keys"
                        .to_string(),
                })?;
        if legacy.kdf_iterations == 0 || legacy.kdf_iterations > MAX_PBKDF2_ITERATIONS {
            return Err(FileVaultError::OutOfRange {
                what: format!(
                    "FileVault 1 PBKDF2 iteration count {}",
                    legacy.kdf_iterations
                ),
            });
        }
        if legacy.kdf_salt.is_empty() {
            return Err(FileVaultError::InvalidStructure(
                "the FileVault 1 header has no PBKDF2 salt".to_string(),
            ));
        }
        let wrap_bytes = (protector.wrap_key_bits / 8) as usize;
        let mut derived = [0u8; 32];
        pbkdf2(
            HashAlgorithm::Sha1,
            passphrase,
            &legacy.kdf_salt,
            legacy.kdf_iterations,
            &mut derived,
        )
        .map_err(|error| FileVaultError::Crypto(error.to_string()))?;
        let mut blob = protector.blob.clone();
        let decrypted = match protector.wrap_algorithm {
            LEGACY_V2_WRAP_AES => {
                if protector.iv_len > 16 {
                    wipe(&mut derived);
                    return Err(FileVaultError::Unsupported {
                        feature: format!(
                            "FileVault 1 v2 AES wrapping IV length {}",
                            protector.iv_len
                        ),
                    });
                }
                let mut iv = [0u8; 16];
                let take = protector.iv_len.min(protector.iv.len());
                iv[..take].copy_from_slice(&protector.iv[..take]);
                let cipher = Aes::new(&derived[..wrap_bytes]).map_err(|error| {
                    wipe(&mut derived);
                    FileVaultError::Crypto(error.to_string())
                });
                match cipher {
                    Ok(cipher) => cipher
                        .decrypt_cbc(&iv, &mut blob)
                        .map_err(|error| FileVaultError::Crypto(error.to_string())),
                    Err(error) => Err(error),
                }
                .and_then(|()| {
                    pkcs7_unpad(&mut blob, 16).map_err(|()| FileVaultError::WrongPassphrase)
                })
            }
            LEGACY_V2_WRAP_3DES => {
                if protector.iv_len != 8 {
                    wipe(&mut derived);
                    return Err(FileVaultError::Unsupported {
                        feature: format!(
                            "FileVault 1 v2 3DES wrapping IV length {}",
                            protector.iv_len
                        ),
                    });
                }
                let mut iv = [0u8; 8];
                iv.copy_from_slice(&protector.iv[..8]);
                match TripleDes::new(&derived[..wrap_bytes]) {
                    Some(cipher) => cipher
                        .decrypt_cbc(&iv, &mut blob)
                        .map_err(|error| FileVaultError::Crypto(error.to_string())),
                    None => Err(FileVaultError::Unsupported {
                        feature: format!(
                            "FileVault 1 v2 3DES wrapping key of {} bytes",
                            wrap_bytes
                        ),
                    }),
                }
                .and_then(|()| {
                    pkcs7_unpad(&mut blob, 8).map_err(|()| FileVaultError::WrongPassphrase)
                })
            }
            other => Err(FileVaultError::Unsupported {
                feature: format!("FileVault 1 v2 wrapping algorithm {other:#x}"),
            }),
        };
        wipe(&mut derived);
        decrypted?;
        if blob.len() < LEGACY_V2_KEY_MARKER.len() || !blob.ends_with(LEGACY_V2_KEY_MARKER) {
            wipe(&mut blob);
            return Err(FileVaultError::WrongPassphrase);
        }
        let keydata = &blob[..blob.len() - LEGACY_V2_KEY_MARKER.len()];
        let aes_len = (legacy.aes_key_bits / 8) as usize;
        if aes_len == 0 || keydata.len() < aes_len + 20 {
            wipe(&mut blob);
            return Err(FileVaultError::WrongPassphrase);
        }
        let result = self.unlock_with_keys(&keydata[..aes_len], &keydata[aes_len..]);
        wipe(&mut blob);
        result
    }
}

// ---------------------------------------------------------------------------
// DES and 3DES-EDE
// ---------------------------------------------------------------------------
//
// DES (FIPS 46-3) for the legacy FileVault key blob. The EFS reader in
// `ntfs.rs` has the same round, but it is private to that module, so the
// tables and round are repeated here.

const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const DES_SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Permute `input`, which has `input_bits` significant bits, through a 1-based
/// DES table.
fn permute_bits(input: u64, input_bits: u32, table: &[u8]) -> u64 {
    let mut output = 0u64;
    for (index, position) in table.iter().enumerate() {
        let bit = (input >> (input_bits - u32::from(*position))) & 1;
        output |= bit << (table.len() - 1 - index);
    }
    output
}

fn des_feistel(right: u32, subkey: u64) -> u32 {
    let expanded = permute_bits(u64::from(right), 32, &DES_E) ^ subkey;
    let mut substituted = 0u32;
    for (index, sbox) in DES_SBOX.iter().enumerate() {
        let six = ((expanded >> (42 - 6 * index)) & 0x3F) as usize;
        let row = ((six & 0x20) >> 4) | (six & 1);
        let column = (six >> 1) & 0xF;
        substituted = (substituted << 4) | u32::from(sbox[row * 16 + column]);
    }
    permute_bits(u64::from(substituted), 32, &DES_P) as u32
}

fn rotate_28(value: u32, shift: u32) -> u32 {
    ((value << shift) | (value >> (28 - shift))) & 0x0FFF_FFFF
}

fn des_crypt(block: u64, subkeys: &[u64; 16]) -> u64 {
    let permuted = permute_bits(block, 64, &DES_IP);
    let mut left = (permuted >> 32) as u32;
    let mut right = permuted as u32;
    for subkey in subkeys {
        let next = left ^ des_feistel(right, *subkey);
        left = right;
        right = next;
    }
    permute_bits((u64::from(right) << 32) | u64::from(left), 64, &DES_FP)
}

/// One DES key schedule.
#[derive(Clone)]
struct DesKey {
    subkeys: [u64; 16],
}

impl DesKey {
    fn new(key: &[u8]) -> Option<Self> {
        let key: [u8; 8] = key.try_into().ok()?;
        let permuted = permute_bits(u64::from_be_bytes(key), 64, &DES_PC1);
        let mut c = ((permuted >> 28) & 0x0FFF_FFFF) as u32;
        let mut d = (permuted & 0x0FFF_FFFF) as u32;
        let mut subkeys = [0u64; 16];
        for (index, shift) in DES_SHIFTS.iter().enumerate() {
            c = rotate_28(c, *shift);
            d = rotate_28(d, *shift);
            subkeys[index] = permute_bits((u64::from(c) << 28) | u64::from(d), 56, &DES_PC2);
        }
        Some(Self { subkeys })
    }

    fn encrypt(&self, block: u64) -> u64 {
        des_crypt(block, &self.subkeys)
    }

    fn decrypt(&self, block: u64) -> u64 {
        let mut subkeys = self.subkeys;
        subkeys.reverse();
        des_crypt(block, &subkeys)
    }
}

/// Triple DES-EDE: two-key (`K1, K2, K1`) for a 16-byte key, three-key
/// (`K1, K2, K3`) for a 24-byte key.
#[derive(Clone)]
pub struct TripleDes {
    keys: [DesKey; 3],
}

impl TripleDes {
    /// Build the cipher from a 16-byte (two-key) or 24-byte (three-key) key.
    pub fn new(key: &[u8]) -> Option<Self> {
        let keys = match key.len() {
            16 => [
                DesKey::new(&key[0..8])?,
                DesKey::new(&key[8..16])?,
                DesKey::new(&key[0..8])?,
            ],
            24 => [
                DesKey::new(&key[0..8])?,
                DesKey::new(&key[8..16])?,
                DesKey::new(&key[16..24])?,
            ],
            _ => return None,
        };
        Some(Self { keys })
    }

    /// Encrypt one 8-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 8]) {
        let mut value = u64::from_be_bytes(*block);
        value = self.keys[0].encrypt(value);
        value = self.keys[1].decrypt(value);
        value = self.keys[2].encrypt(value);
        *block = value.to_be_bytes();
    }

    /// Decrypt one 8-byte block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 8]) {
        let mut value = u64::from_be_bytes(*block);
        value = self.keys[2].decrypt(value);
        value = self.keys[1].encrypt(value);
        value = self.keys[0].decrypt(value);
        *block = value.to_be_bytes();
    }

    /// CBC-encrypt whole 8-byte blocks in place.
    pub fn encrypt_cbc(&self, iv: &[u8; 8], data: &mut [u8]) -> Result<(), FileVaultError> {
        if !data.len().is_multiple_of(8) {
            return Err(FileVaultError::InvalidStructure(format!(
                "3DES-CBC data of {} bytes is not a multiple of 8",
                data.len()
            )));
        }
        let mut chain = *iv;
        for chunk in data.chunks_exact_mut(8) {
            for (byte, previous) in chunk.iter_mut().zip(chain) {
                *byte ^= previous;
            }
            let mut block = [0u8; 8];
            block.copy_from_slice(chunk);
            self.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            chain = block;
        }
        Ok(())
    }

    /// CBC-decrypt whole 8-byte blocks in place.
    pub fn decrypt_cbc(&self, iv: &[u8; 8], data: &mut [u8]) -> Result<(), FileVaultError> {
        if !data.len().is_multiple_of(8) {
            return Err(FileVaultError::InvalidStructure(format!(
                "3DES-CBC data of {} bytes is not a multiple of 8",
                data.len()
            )));
        }
        let mut chain = *iv;
        for chunk in data.chunks_exact_mut(8) {
            let mut block = [0u8; 8];
            block.copy_from_slice(chunk);
            let ciphertext = block;
            self.decrypt_block(&mut block);
            for (byte, previous) in block.iter_mut().zip(chain) {
                *byte ^= previous;
            }
            chunk.copy_from_slice(&block);
            chain = ciphertext;
        }
        Ok(())
    }
}

/// Strip PKCS#7 padding for a `block`-byte block cipher; `Err(())` when invalid.
fn pkcs7_unpad(data: &mut Vec<u8>, block: usize) -> Result<(), ()> {
    let padding = usize::from(*data.last().ok_or(())?);
    if padding == 0 || padding > block || padding > data.len() {
        return Err(());
    }
    let start = data.len() - padding;
    if data[start..]
        .iter()
        .any(|byte| usize::from(*byte) != padding)
    {
        return Err(());
    }
    data.truncate(start);
    Ok(())
}

/// Strip PKCS#7 padding of an 8-byte block cipher; `None` when it is invalid.
fn pkcs7_unpad_8(data: &mut Vec<u8>) -> Option<()> {
    pkcs7_unpad(data, 8).ok()
}

/// Unwrap an Apple 3DES-EDE wrapped key: two CBC layers with PKCS#7 padding,
/// the inner ciphertext reversed and its IV moved in front, as vfdecrypt does.
fn des3_ede_unwrap_key(wrapped: &[u8], derived: &[u8]) -> Result<Vec<u8>, FileVaultError> {
    if wrapped.is_empty()
        || !wrapped.len().is_multiple_of(8)
        || wrapped.len() > MAX_LEGACY_WRAPPED_KEY
    {
        return Err(FileVaultError::InvalidStructure(format!(
            "wrapped key length {} is not a bounded 3DES-CBC blob",
            wrapped.len()
        )));
    }
    let cipher = TripleDes::new(derived).ok_or_else(|| {
        FileVaultError::InvalidStructure("3DES-EDE needs a 16 or 24 byte key".to_string())
    })?;
    let mut outer = wrapped.to_vec();
    cipher.decrypt_cbc(&LEGACY_UNWRAP_IV, &mut outer)?;
    if pkcs7_unpad_8(&mut outer).is_none() || outer.len() < 9 {
        wipe(&mut outer);
        return Err(FileVaultError::WrongPassphrase);
    }
    outer.reverse();
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&outer[..8]);
    let mut inner = outer[8..].to_vec();
    cipher.decrypt_cbc(&iv, &mut inner)?;
    if pkcs7_unpad_8(&mut inner).is_none() || inner.len() < 4 || inner[..4] != [0, 0, 0, 0] {
        wipe(&mut inner);
        wipe(&mut outer);
        return Err(FileVaultError::WrongPassphrase);
    }
    let key = inner[4..].to_vec();
    wipe(&mut inner);
    wipe(&mut outer);
    Ok(key)
}
