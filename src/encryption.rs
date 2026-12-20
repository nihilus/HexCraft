//! Encrypted-volume detection and metadata.
//!
//! Recognises the headers of LUKS1/LUKS2, BitLocker, APFS encrypted volumes,
//! FileVault/CoreStorage and high-entropy VeraCrypt/TrueCrypt candidates.
//!
//! Detection only inspects headers: it never derives keys or validates
//! passwords. Key material is reported by size, never by value. The one
//! exception is [`unlock_veracrypt`], which derives a header key from a
//! password the caller supplies and returns the parsed header.
//!
//! [`unlock`] is the unified dispatcher: it detects the container from its
//! signature and hands it to the matching unlocker (LUKS, BitLocker,
//! FileVault/APFS keybags, VeraCrypt, encrypted Office, PDF, ZIP, RAR or EWF)
//! with a caller-supplied password list.

use crate::bitlocker::{BitLocker, BitLockerError};
use crate::ewf::{Ewf, EwfError};
use crate::filevault::{FileVault, FileVaultError, FileVaultKind};
use crate::luks::{LuksError, LuksVolume};
use crate::ole::{CompoundFile, OfficeCryptoError};
use crate::pdf::{Pdf, PdfEncryptError, PdfValue};
use crate::rar::{Rar, RarError, RarReadError};
use crate::veracrypt::{
    self, Cascade, UnlockOptions as VeraCryptOptions, VeraCryptError, VeraCryptHash,
    VeraCryptHeader, VeraCryptVolume,
};
use crate::zip::{ZipArchive, ZipError};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::time::{Duration, Instant};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// How strongly a detection is supported by on-disk evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// A guess from indirect evidence, such as entropy alone.
    Low,
    /// A structure was recognised but is incomplete or only partly parsed.
    Medium,
    /// A documented signature and structure were recognised and parsed.
    High,
}

impl Confidence {
    /// Short lowercase name, as used in [`EncryptionInfo::describe`].
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// Encrypted-volume formats recognised by [`detect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionKind {
    /// LUKS1 (Linux Unified Key Setup, header version 1).
    Luks1,
    /// LUKS2 (header version 2, binary header plus JSON metadata).
    Luks2,
    /// Microsoft BitLocker Drive Encryption.
    BitLocker,
    /// An APFS container or volume superblock, with its encryption flags.
    Apfs,
    /// Apple FileVault 2 on a CoreStorage volume (AES-XTS).
    FileVault,
    /// A CoreStorage physical-volume header without a recognised encryption.
    CoreStorage,
    /// High-entropy data that could be a VeraCrypt/TrueCrypt volume.
    VeraCryptCandidate,
}

impl EncryptionKind {
    /// Every kind, in enum order.
    pub const ALL: [EncryptionKind; 7] = [
        EncryptionKind::Luks1,
        EncryptionKind::Luks2,
        EncryptionKind::BitLocker,
        EncryptionKind::Apfs,
        EncryptionKind::FileVault,
        EncryptionKind::CoreStorage,
        EncryptionKind::VeraCryptCandidate,
    ];

    /// Human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            EncryptionKind::Luks1 => "LUKS1",
            EncryptionKind::Luks2 => "LUKS2",
            EncryptionKind::BitLocker => "BitLocker",
            EncryptionKind::Apfs => "APFS",
            EncryptionKind::FileVault => "FileVault",
            EncryptionKind::CoreStorage => "CoreStorage",
            EncryptionKind::VeraCryptCandidate => "VeraCrypt/TrueCrypt candidate",
        }
    }
}

/// One detected encrypted volume or candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptionInfo {
    pub kind: EncryptionKind,
    pub confidence: Confidence,
    /// Offset of the recognised header, in bytes from the start of the input.
    pub header_offset: usize,
    /// Cipher family, when the header names one (empty otherwise).
    pub cipher: String,
    /// Cipher mode, when the header names one (empty otherwise).
    pub mode: String,
    /// Key-derivation function, when the header names one (empty otherwise).
    pub kdf: String,
    /// Additional named values, in the order they were found.
    pub fields: Vec<(String, String)>,
    /// Limits of what could be concluded, including uncertainty markers.
    pub warnings: Vec<String>,
}

impl EncryptionInfo {
    fn new(kind: EncryptionKind, confidence: Confidence, header_offset: usize) -> Self {
        Self {
            kind,
            confidence,
            header_offset,
            cipher: String::new(),
            mode: String::new(),
            kdf: String::new(),
            fields: Vec::new(),
            warnings: Vec::new(),
        }
    }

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

    /// One-line summary, e.g.
    /// `LUKS1 at 0x00000000 (high): cipher=aes mode=xts-plain64 kdf=pbkdf2-sha256`.
    pub fn describe(&self) -> String {
        let mut line = format!(
            "{} at 0x{:08X} ({})",
            self.kind.label(),
            self.header_offset,
            self.confidence.label()
        );
        for (label, value) in [
            ("cipher", &self.cipher),
            ("mode", &self.mode),
            ("kdf", &self.kdf),
        ] {
            if !value.is_empty() {
                line.push(' ');
                line.push_str(label);
                line.push('=');
                line.push_str(value);
            }
        }
        line
    }
}

// ---------------------------------------------------------------------------
// Bounds-checked readers
// ---------------------------------------------------------------------------

fn bytes_at(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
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

fn u16_be(data: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes_at(data, offset, 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}

fn u32_be(data: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes_at(data, offset, 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn u64_be(data: &[u8], offset: usize) -> Option<u64> {
    let raw = bytes_at(data, offset, 8)?;
    Some(u64::from_be_bytes(raw.try_into().ok()?))
}

/// Lowercase hex, the form used for salts and digests.
fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// NUL-terminated printable ASCII field, trimmed of padding.
fn text_field(data: &[u8], offset: usize, len: usize) -> Option<String> {
    let raw = bytes_at(data, offset, len)?;
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let text = &raw[..end];
    if text.is_empty()
        || !text
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return None;
    }
    Some(String::from_utf8_lossy(text).trim_end().to_string())
}

/// NUL-terminated UTF-8 field with control characters removed.
fn c_string(data: &[u8], offset: usize, len: usize) -> Option<String> {
    let raw = bytes_at(data, offset, len)?;
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..end]);
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// UTF-16 little-endian string, as used in BitLocker metadata entries.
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

/// Format a 16-byte UUID. Windows GUIDs store the first three fields
/// little-endian; Apple and most other UUIDs store all bytes big-endian.
fn uuid_string(raw: &[u8], mixed_endian: bool) -> Option<String> {
    let raw = raw.get(..16)?;
    let (first, second, third) = if mixed_endian {
        (
            u32::from_le_bytes(raw[0..4].try_into().ok()?),
            u16::from_le_bytes(raw[4..6].try_into().ok()?),
            u16::from_le_bytes(raw[6..8].try_into().ok()?),
        )
    } else {
        (
            u32::from_be_bytes(raw[0..4].try_into().ok()?),
            u16::from_be_bytes(raw[4..6].try_into().ok()?),
            u16::from_be_bytes(raw[6..8].try_into().ok()?),
        )
    };
    Some(format!(
        "{first:08X}-{second:04X}-{third:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    ))
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// Signature scan granularity for headers that start at a partition boundary.
const SCAN_ALIGNMENT: usize = 512;
/// APFS superblocks are objects inside 4096-byte blocks.
const APFS_ALIGNMENT: usize = 4096;
/// Upper bound on the scanned prefix, so huge images stay responsive.
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
/// Minimum input length before an entropy-only candidate is reported.
const MIN_ENTROPY_CANDIDATE_LEN: usize = 1024;
/// Entropy is measured on at most this many bytes.
const MAX_ENTROPY_SAMPLE: usize = 1024 * 1024;
/// Bits per byte above which data is treated as indistinguishable from random.
const HIGH_ENTROPY_BITS: f64 = 7.5;

/// Detect encrypted-volume headers and report their metadata.
///
/// Signatures are searched at offset 0 and, for LUKS and APFS, at aligned
/// offsets in the first [`MAX_SCAN_BYTES`] bytes. Only when nothing is found is
/// the data tested for a high-entropy VeraCrypt/TrueCrypt candidate, which is
/// always reported with [`Confidence::Low`].
pub fn detect(bytes: &[u8]) -> Vec<EncryptionInfo> {
    let mut found = Vec::new();
    let limit = bytes.len().min(MAX_SCAN_BYTES);

    if let Some(info) = parse_luks(bytes, 0) {
        found.push(info);
    }
    if let Some(info) = parse_bitlocker(bytes) {
        found.push(info);
    }
    if let Some(info) = parse_apfs(bytes, 0) {
        found.push(info);
    }
    if let Some(info) = parse_corestorage(bytes) {
        found.push(info);
    }

    let mut offset = SCAN_ALIGNMENT;
    while offset < limit {
        if bytes_at(bytes, offset, LUKS_MAGIC.len()) == Some(LUKS_MAGIC)
            && let Some(info) = parse_luks(bytes, offset)
        {
            found.push(info);
        }
        offset += SCAN_ALIGNMENT;
    }

    let mut offset = APFS_ALIGNMENT;
    while offset < limit {
        if let Some(info) = parse_apfs(bytes, offset) {
            found.push(info);
        }
        offset += APFS_ALIGNMENT;
    }

    if found.is_empty()
        && let Some(info) = veracrypt_candidate(bytes)
    {
        found.push(info);
    }
    found
}

/// Shannon entropy in bits per byte.
fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Whether the data starts with a filesystem or container signature we know.
fn has_known_signature(data: &[u8]) -> bool {
    const AT_ZERO: &[&[u8]] = &[
        b"XFSB",
        b"SQLite format 3\0",
        b"%PDF",
        b"PK\x03\x04",
        b"\x1f\x8b",
        b"\xfd7zXZ\x00",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF8",
        b"\x7fELF",
        b"MZ",
        b"QFI\xfb",
        b"KDMV",
        b"BZh",
    ];
    if AT_ZERO.iter().any(|signature| data.starts_with(signature)) {
        return true;
    }
    if data.get(3..11) == Some(b"NTFS    ") || data.get(3..11) == Some(b"-FVE-FS-") {
        return true;
    }
    if data.get(54..62) == Some(b"FAT12   ")
        || data.get(54..62) == Some(b"FAT16   ")
        || data.get(82..90) == Some(b"FAT32   ")
    {
        return true;
    }
    // ext2/3/4 superblock magic.
    if u16_le(data, 1080) == Some(0xef53) {
        return true;
    }
    // HFS+ / HFSX volume header.
    if data.get(1024..1026) == Some(b"H+") || data.get(1024..1026) == Some(b"HX") {
        return true;
    }
    // ISO 9660 primary volume descriptor.
    if data.get(32769..32774) == Some(b"CD001") {
        return true;
    }
    // Btrfs superblock magic.
    if data.get(0x10040..0x10048) == Some(b"_BHRfS_M") {
        return true;
    }
    // MBR: boot signature plus at least one non-empty partition entry.
    if data.get(510..512) == Some(&[0x55, 0xaa])
        && (0..4).any(|index| {
            data.get(446 + index * 16 + 4)
                .is_some_and(|&kind| kind != 0)
        })
    {
        return true;
    }
    false
}

/// Entropy-only guess for a VeraCrypt/TrueCrypt volume.
fn veracrypt_candidate(data: &[u8]) -> Option<EncryptionInfo> {
    if data.len() < MIN_ENTROPY_CANDIDATE_LEN {
        return None;
    }
    let sample = &data[..data.len().min(MAX_ENTROPY_SAMPLE)];
    let entropy = entropy(sample);
    if entropy < HIGH_ENTROPY_BITS || has_known_signature(data) {
        return None;
    }
    let mut info = EncryptionInfo::new(EncryptionKind::VeraCryptCandidate, Confidence::Low, 0);
    info.push_field("entropy (bits per byte)", format!("{entropy:.2}"));
    info.push_field("sample bytes", sample.len().to_string());
    info.push_field("known filesystem signature", "none");
    info.warnings.push(
        "No signature by design: VeraCrypt/TrueCrypt headers are encrypted and indistinguishable from random data."
            .to_string(),
    );
    info.warnings.push(
        "Random data, a compressed/encrypted archive or a wiped area would look the same; header fields cannot be read."
            .to_string(),
    );
    Some(info)
}

// ---------------------------------------------------------------------------
// LUKS1 / LUKS2
// ---------------------------------------------------------------------------

const LUKS_MAGIC: &[u8] = b"LUKS\xba\xbe";
const LUKS1_HEADER_SIZE: usize = 592;
const LUKS1_KEYS_LOT_SIZE: usize = 48;
const LUKS1_KEYS_LOTS: usize = 8;
/// Value of an enabled LUKS1 keyslot (`LUKS_KEY_ENABLED`).
const LUKS1_KEY_ENABLED: u32 = 0x00ac_71f3;
const LUKS2_BINARY_HEADER_SIZE: usize = 4096;
const LUKS2_MAX_HEADER_SIZE: u64 = 1024 * 1024;
const MAX_JSON_AREA: usize = 1024 * 1024;

fn parse_luks(data: &[u8], offset: usize) -> Option<EncryptionInfo> {
    if bytes_at(data, offset, LUKS_MAGIC.len())? != LUKS_MAGIC {
        return None;
    }
    match u16_be(data, offset + 6) {
        Some(1) => Some(parse_luks1(data, offset)),
        Some(2) => Some(parse_luks2(data, offset)),
        Some(version) => {
            let kind = if version > 2 {
                EncryptionKind::Luks2
            } else {
                EncryptionKind::Luks1
            };
            let mut info = EncryptionInfo::new(kind, Confidence::Low, offset);
            info.push_field("version", version.to_string());
            info.warnings.push(format!(
                "Unrecognised LUKS version {version}; the reported kind is a guess."
            ));
            Some(info)
        }
        None => {
            let mut info = EncryptionInfo::new(EncryptionKind::Luks1, Confidence::Low, offset);
            info.warnings.push(
                "LUKS signature found but the version field is missing (truncated header)."
                    .to_string(),
            );
            Some(info)
        }
    }
}

fn parse_luks1(data: &[u8], offset: usize) -> EncryptionInfo {
    let mut info = EncryptionInfo::new(EncryptionKind::Luks1, Confidence::High, offset);
    info.push_field("version", "1");
    if bytes_at(data, offset, LUKS1_HEADER_SIZE).is_none() {
        info.confidence = Confidence::Medium;
        info.warnings.push(format!(
            "LUKS1 header truncated: {} of {LUKS1_HEADER_SIZE} bytes present.",
            data.len().saturating_sub(offset)
        ));
    }

    if let Some(cipher) = text_field(data, offset + 8, 32) {
        info.cipher = cipher.clone();
        info.push_field("cipher name", cipher);
    }
    if let Some(mode) = text_field(data, offset + 40, 32) {
        info.mode = mode.clone();
        info.push_field("cipher mode", mode);
    }
    if let Some(hash) = text_field(data, offset + 72, 32) {
        info.kdf = format!("pbkdf2-{hash}");
        info.push_field("hash spec", hash);
    }
    if let Some(sectors) = u32_be(data, offset + 104) {
        info.push_field("payload offset (512-byte sectors)", sectors.to_string());
        info.push_field(
            "payload offset (bytes)",
            (u64::from(sectors) * 512).to_string(),
        );
    }
    if let Some(key_bytes) = u32_be(data, offset + 108) {
        info.push_field("key bytes", key_bytes.to_string());
    }
    if let Some(digest) = bytes_at(data, offset + 112, 20) {
        info.push_field("mk digest", hex(digest));
    }
    if let Some(salt) = bytes_at(data, offset + 132, 32) {
        info.push_field("mk digest salt", hex(salt));
    }
    if let Some(iterations) = u32_be(data, offset + 164) {
        info.push_field("mk digest iterations", iterations.to_string());
    }
    if let Some(uuid) = text_field(data, offset + 168, 40) {
        info.push_field("uuid", uuid);
    }

    for slot in 0..LUKS1_KEYS_LOTS {
        let base = offset + 208 + slot * LUKS1_KEYS_LOT_SIZE;
        let Some(active) = u32_be(data, base) else {
            break;
        };
        let iterations = u32_be(data, base + 4).unwrap_or(0);
        let salt = bytes_at(data, base + 8, 32);
        let key_offset = u32_be(data, base + 40);
        let stripes = u32_be(data, base + 44);
        let enabled = active == LUKS1_KEY_ENABLED;
        let unused = !enabled
            && iterations == 0
            && salt.is_none_or(|salt| salt.iter().all(|&byte| byte == 0))
            && key_offset.unwrap_or(0) == 0;
        if unused {
            continue;
        }
        info.push_field(
            format!("keyslot {slot} active"),
            if enabled { "yes" } else { "no" }.to_string(),
        );
        info.push_field(format!("keyslot {slot} iterations"), iterations.to_string());
        if let Some(salt) = salt {
            info.push_field(format!("keyslot {slot} salt"), hex(salt));
        }
        if let Some(key_offset) = key_offset {
            info.push_field(
                format!("keyslot {slot} key material offset (512-byte sectors)"),
                key_offset.to_string(),
            );
            info.push_field(
                format!("keyslot {slot} key material offset (bytes)"),
                (u64::from(key_offset) * 512).to_string(),
            );
        }
        if let Some(stripes) = stripes {
            info.push_field(format!("keyslot {slot} AF stripes"), stripes.to_string());
        }
    }

    info.warnings.push(
        "Metadata only: keyslots are reported, not unlocked; no decryption is attempted."
            .to_string(),
    );
    info
}

fn parse_luks2(data: &[u8], offset: usize) -> EncryptionInfo {
    let mut info = EncryptionInfo::new(EncryptionKind::Luks2, Confidence::High, offset);
    info.push_field("version", "2");

    let header_size = u64_be(data, offset + 8).and_then(|size| usize::try_from(size).ok());
    let plausible_size = header_size.filter(|&size| {
        (LUKS2_BINARY_HEADER_SIZE..=LUKS2_MAX_HEADER_SIZE as usize).contains(&size)
    });
    match header_size {
        Some(size) => info.push_field("header size", size.to_string()),
        None => {
            info.confidence = Confidence::Medium;
            info.warnings
                .push("LUKS2 binary header is truncated.".to_string());
        }
    }
    let header_end = plausible_size
        .and_then(|size| offset.checked_add(size))
        .filter(|&end| end <= data.len());
    if plausible_size.is_none() {
        info.warnings.push(
            "LUKS2 header size is missing or implausible; the JSON area was located with the default 4096-byte header size."
                .to_string(),
        );
    } else if header_end.is_none() {
        info.confidence = Confidence::Medium;
        info.warnings.push(
            "LUKS2 binary header extends past the end of the buffer; it is only partly parsed."
                .to_string(),
        );
    }

    if let Some(sequence) = u64_be(data, offset + 16) {
        info.push_field("sequence id", sequence.to_string());
    }
    if let Some(label) = c_string(data, offset + 24, 48) {
        info.push_field("label", label);
    }
    if let Some(algorithm) = text_field(data, offset + 72, 32) {
        info.push_field("checksum algorithm", algorithm);
    }
    if let Some(salt) = bytes_at(data, offset + 104, 64) {
        info.push_field("salt", hex(salt));
    }
    if let Some(uuid) = text_field(data, offset + 168, 40) {
        info.push_field("uuid", uuid);
    }
    if let Some(subsystem) = c_string(data, offset + 208, 48) {
        info.push_field("subsystem", subsystem);
    }
    if let Some(header_offset) = u64_be(data, offset + 256) {
        info.push_field("header offset", header_offset.to_string());
    }

    // The checksum is the last 64 bytes of the binary header; it covers the
    // header with its own field zeroed.
    match header_end {
        Some(end) => {
            let checksum_offset = end - 64;
            if let Some(stored) = bytes_at(data, checksum_offset, 32) {
                let mut hasher = Sha256::new();
                hasher.update(&data[offset..checksum_offset]);
                hasher.update([0u8; 64]);
                let digest = hasher.finalize();
                if digest.as_slice() == stored {
                    info.push_field("checksum", "sha256 verified");
                } else {
                    info.push_field("checksum", "sha256 mismatch");
                    info.warnings.push(
                        "LUKS2 header checksum does not match; the header may be damaged."
                            .to_string(),
                    );
                }
            }
        }
        None => info
            .warnings
            .push("LUKS2 header checksum not verified: header is incomplete.".to_string()),
    }

    let json_header_size = plausible_size.unwrap_or(LUKS2_BINARY_HEADER_SIZE);
    let area = json_area(data, offset, json_header_size);
    if area.is_empty() {
        info.warnings
            .push("LUKS2 JSON metadata area is missing or empty.".to_string());
    } else if std::str::from_utf8(area).is_err() {
        info.warnings
            .push("LUKS2 JSON metadata area is not valid UTF-8.".to_string());
    } else {
        match JsonParser::parse(area) {
            Some(json) => apply_luks2_json(&mut info, &json),
            None => info
                .warnings
                .push("LUKS2 JSON metadata area could not be parsed.".to_string()),
        }
    }

    info.warnings.push(
        "Metadata only: keys and passphrases are never derived; no decryption is attempted."
            .to_string(),
    );
    info
}

/// Bytes of the JSON area, up to the first NUL padding byte.
fn json_area(data: &[u8], offset: usize, header_size: usize) -> &[u8] {
    let start = offset.saturating_add(header_size);
    let available = data.len().saturating_sub(start);
    let len = available.min(MAX_JSON_AREA);
    let raw = bytes_at(data, start, len).unwrap_or(&[]);
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    &raw[..end]
}

fn set_cipher_mode(info: &mut EncryptionInfo, specification: &str) {
    if !info.cipher.is_empty() {
        return;
    }
    let mut parts = specification.splitn(2, '-');
    let cipher = parts.next().unwrap_or("");
    let mode = parts.next().unwrap_or("");
    if !cipher.is_empty() {
        info.cipher = cipher.to_string();
    }
    if !mode.is_empty() {
        info.mode = mode.to_string();
    }
}

fn apply_luks2_json(info: &mut EncryptionInfo, json: &Json) {
    if let Some(config) = json.get("config") {
        for key in ["json_size", "keyslots_size"] {
            if let Some(value) = config.get(key).and_then(Json::scalar) {
                info.push_field(format!("config {key}"), value);
            }
        }
    }

    if let Some(keyslots) = json.get("keyslots").and_then(Json::as_object) {
        info.push_field("keyslots", keyslots.len().to_string());
        for (id, slot) in keyslots {
            apply_luks2_keyslot(info, id, slot);
        }
    }

    if let Some(segments) = json.get("segments").and_then(Json::as_object) {
        info.push_field("segments", segments.len().to_string());
        for (id, segment) in segments {
            if let Some(encryption) = segment.get("encryption").and_then(Json::as_str) {
                info.push_field(format!("segment {id} encryption"), encryption);
                set_cipher_mode(info, encryption);
            }
            for key in ["offset", "size", "sector_size", "iv_tweak"] {
                if let Some(value) = segment.get(key).and_then(Json::scalar) {
                    info.push_field(format!("segment {id} {key}"), value);
                }
            }
        }
    }
}

fn apply_luks2_keyslot(info: &mut EncryptionInfo, id: &str, slot: &Json) {
    if let Some(kind) = slot.get("type").and_then(Json::as_str) {
        info.push_field(format!("keyslot {id} type"), kind);
    }
    if let Some(size) = slot.get("key_size").and_then(Json::as_u64) {
        info.push_field(format!("keyslot {id} key size"), size.to_string());
    }
    if let Some(kdf) = slot.get("kdf")
        && let Some(kind) = kdf.get("type").and_then(Json::as_str)
    {
        info.push_field(format!("keyslot {id} kdf"), kind);
        if info.kdf.is_empty() {
            info.kdf = kind.to_string();
        }
        let parameters: &[&str] = match kind {
            "argon2id" | "argon2i" | "argon2d" => &["time", "memory", "cpus", "salt"],
            "pbkdf2" => &["hash", "iterations", "salt"],
            _ => &[],
        };
        for key in parameters {
            if let Some(value) = kdf.get(key).and_then(Json::scalar) {
                info.push_field(format!("keyslot {id} kdf {key}"), value);
            }
        }
    }
    if let Some(area) = slot.get("area") {
        for key in ["type", "encryption", "key_size", "offset", "size"] {
            if let Some(value) = area.get(key).and_then(Json::scalar) {
                info.push_field(format!("keyslot {id} area {key}"), value);
            }
        }
        if let Some(encryption) = area.get("encryption").and_then(Json::as_str) {
            set_cipher_mode(info, encryption);
        }
    }
    if let Some(af) = slot.get("af") {
        if let Some(kind) = af.get("type").and_then(Json::as_str) {
            info.push_field(format!("keyslot {id} AF"), kind);
        }
        if let Some(stripes) = af.get("stripes").and_then(Json::as_u64) {
            info.push_field(format!("keyslot {id} AF stripes"), stripes.to_string());
        }
    }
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

    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Number(raw) => raw.parse().ok(),
            _ => None,
        }
    }

    /// String or number as text, for display only.
    fn scalar(&self) -> Option<String> {
        match self {
            Json::String(value) | Json::Number(value) => Some(value.clone()),
            Json::Bool(value) => Some(value.to_string()),
            _ => None,
        }
    }
}

const MAX_JSON_DEPTH: usize = 32;

struct JsonParser<'a> {
    data: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    /// Parse the first JSON value that starts at a `{` in `data`.
    fn parse(data: &'a [u8]) -> Option<Json> {
        let start = data.iter().position(|&byte| byte == b'{')?;
        let mut parser = Self {
            data,
            pos: start,
            depth: 0,
        };
        parser.value()
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn value(&mut self) -> Option<Json> {
        if self.depth >= MAX_JSON_DEPTH {
            return None;
        }
        self.skip_ws();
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
        if bytes_at(self.data, self.pos, literal.len())? == literal {
            self.pos += literal.len();
            Some(value)
        } else {
            None
        }
    }

    fn object(&mut self) -> Option<Json> {
        self.bump()?;
        self.depth += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek()? == b'}' {
            self.bump()?;
            self.depth -= 1;
            return Some(Json::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.bump()? != b':' {
                return None;
            }
            let value = self.value()?;
            entries.push((key, value));
            self.skip_ws();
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
        self.skip_ws();
        if self.peek()? == b']' {
            self.bump()?;
            self.depth -= 1;
            return Some(Json::Array(entries));
        }
        loop {
            entries.push(self.value()?);
            self.skip_ws();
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
        let mut out = Vec::new();
        loop {
            match self.bump()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => match self.bump()? {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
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
                        out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                    }
                    _ => return None,
                },
                0x00..=0x1f => return None,
                byte => out.push(byte),
            }
        }
    }

    fn hex4(&mut self) -> Option<u16> {
        let raw = bytes_at(self.data, self.pos, 4)?;
        let text = std::str::from_utf8(raw).ok()?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(value)
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let raw = std::str::from_utf8(bytes_at(self.data, start, self.pos - start)?).ok()?;
        Some(Json::Number(raw.to_string()))
    }
}

// ---------------------------------------------------------------------------
// BitLocker
// ---------------------------------------------------------------------------

const FVE_SIGNATURE: &[u8] = b"-FVE-FS-";

fn parse_bitlocker(data: &[u8]) -> Option<EncryptionInfo> {
    if bytes_at(data, 3, FVE_SIGNATURE.len())? != FVE_SIGNATURE {
        return None;
    }
    let mut info = EncryptionInfo::new(EncryptionKind::BitLocker, Confidence::Medium, 0);
    info.push_field("boot sector signature", "-FVE-FS-");

    let sector_size = u16_le(data, 11).unwrap_or(0);
    let sectors_per_cluster = data.get(13).copied().unwrap_or(0);
    if sector_size != 0 {
        info.push_field("bytes per sector", sector_size.to_string());
    }
    if sectors_per_cluster != 0 {
        info.push_field("sectors per cluster", sectors_per_cluster.to_string());
    }
    if let Some(identifier) = bytes_at(data, 160, 16).and_then(|raw| uuid_string(raw, true)) {
        info.push_field("boot-sector identifier", identifier);
    }
    if let Some(sectors) = u32_le(data, 32).filter(|&sectors| sectors != 0) {
        info.push_field("total sectors (BPB)", sectors.to_string());
        if sector_size != 0 {
            info.push_field(
                "volume size from BPB (bytes)",
                (u64::from(sectors) * u64::from(sector_size)).to_string(),
            );
        }
    }

    let metadata = bitlocker_metadata_offset(data, &mut info, sector_size, sectors_per_cluster);
    match metadata {
        Some(offset) => {
            parse_bitlocker_metadata(data, offset, sector_size, &mut info);
            info.confidence = Confidence::High;
        }
        None => info.warnings.push(
            "BitLocker boot sector found but no readable FVE metadata block; key protection and encryption method are unknown."
                .to_string(),
        ),
    }
    Some(info)
}

fn bitlocker_metadata_offset(
    data: &[u8],
    info: &mut EncryptionInfo,
    sector_size: u16,
    sectors_per_cluster: u8,
) -> Option<usize> {
    for (index, field_offset) in [176usize, 184, 192].into_iter().enumerate() {
        let Some(raw) = u64_le(data, field_offset) else {
            continue;
        };
        if raw == 0 {
            continue;
        }
        let Ok(offset) = usize::try_from(raw) else {
            info.warnings.push(format!(
                "FVE metadata block {} offset does not fit in memory; ignored.",
                index + 1
            ));
            continue;
        };
        if bytes_at(data, offset, FVE_SIGNATURE.len()) == Some(FVE_SIGNATURE) {
            info.push_field(
                format!("FVE metadata block {} offset", index + 1),
                format!("0x{offset:X}"),
            );
            return Some(offset);
        }
        info.warnings.push(format!(
            "FVE metadata block {} at 0x{offset:X} lies outside the buffer or has no signature.",
            index + 1
        ));
    }

    // Windows Vista stores a cluster number instead of a byte offset.
    let cluster = u64_le(data, 56).unwrap_or(0);
    let cluster_size = u64::from(sector_size) * u64::from(sectors_per_cluster);
    if cluster != 0
        && cluster_size != 0
        && let Some(offset) = cluster
            .checked_mul(cluster_size)
            .and_then(|offset| usize::try_from(offset).ok())
        && bytes_at(data, offset, FVE_SIGNATURE.len()) == Some(FVE_SIGNATURE)
    {
        info.push_field("FVE metadata block 1 offset", format!("0x{offset:X}"));
        info.push_field("FVE metadata offset source", "Vista cluster number");
        return Some(offset);
    }
    None
}

fn parse_bitlocker_metadata(
    data: &[u8],
    offset: usize,
    sector_size: u16,
    info: &mut EncryptionInfo,
) {
    let Some(block_version) = u16_le(data, offset + 10) else {
        info.warnings
            .push("FVE metadata block header is truncated.".to_string());
        return;
    };
    info.push_field("metadata block version", block_version.to_string());
    match block_version {
        1 => {
            for (index, field_offset) in [32usize, 40, 48].into_iter().enumerate() {
                if let Some(next) = u64_le(data, offset + field_offset).filter(|&value| value != 0)
                    && let Some(next) = usize::try_from(next).ok()
                    && bytes_at(data, next, FVE_SIGNATURE.len()) == Some(FVE_SIGNATURE)
                {
                    info.push_field(
                        format!("FVE metadata block {}", index + 1),
                        format!("0x{next:X}"),
                    );
                }
            }
            // Vista keeps the volume's 64-bit sector count in the boot sector.
            if let Some(sectors) = u64_le(data, 40).filter(|&value| value != 0)
                && sector_size != 0
            {
                info.push_field(
                    "volume size (bytes)",
                    (sectors * u64::from(sector_size)).to_string(),
                );
            }
        }
        2 => {
            if let Some(size) = u64_le(data, offset + 16) {
                info.push_field("encrypted volume size (bytes)", size.to_string());
            }
            if let Some(sectors) = u32_le(data, offset + 28) {
                info.push_field("volume header sectors", sectors.to_string());
            }
            if let Some(header_offset) = u64_le(data, offset + 56).filter(|&value| value != 0) {
                info.push_field("volume header offset", format!("0x{header_offset:X}"));
            }
        }
        other => info.warnings.push(format!(
            "Unrecognised FVE metadata block version {other}; fields may be misread."
        )),
    }

    let Some(metadata_size) = u32_le(data, offset + 64) else {
        info.warnings
            .push("FVE metadata header is truncated.".to_string());
        return;
    };
    let metadata_size = metadata_size as usize;
    info.push_field("metadata size", metadata_size.to_string());
    if let Some(version) = u32_le(data, offset + 68) {
        info.push_field("metadata version", version.to_string());
    }
    let header_size = u32_le(data, offset + 72).unwrap_or(48) as usize;
    info.push_field("metadata header size", header_size.to_string());
    if let Some(identifier) = bytes_at(data, offset + 80, 16).and_then(|raw| uuid_string(raw, true))
    {
        info.push_field("volume identifier", identifier);
    }
    if let Some(method) = u32_le(data, offset + 100) {
        let (cipher, mode, name) = bitlocker_encryption_method(method);
        info.cipher = cipher.to_string();
        info.mode = mode.to_string();
        info.push_field("encryption method", format!("0x{method:04X} ({name})"));
    }

    let Some(entries_start) = offset
        .checked_add(64)
        .and_then(|start| start.checked_add(header_size))
    else {
        info.warnings
            .push("FVE metadata entries start overflows; not parsed.".to_string());
        return;
    };
    let entries_end = offset
        .checked_add(metadata_size)
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    if entries_start > entries_end {
        info.warnings.push(
            "FVE metadata size is smaller than its header; entries are not parsed.".to_string(),
        );
        return;
    }

    let mut position = entries_start;
    let mut total = 0usize;
    let mut protection_index = 0usize;
    while position.saturating_add(8) <= entries_end {
        let Some(raw_size) = u16_le(data, position) else {
            break;
        };
        let size = raw_size as usize;
        if size < 8 {
            break;
        }
        let Some(end) = position.checked_add(size).filter(|&end| end <= entries_end) else {
            info.warnings.push(format!(
                "FVE metadata entry at 0x{position:X} extends past the metadata block; stopped."
            ));
            break;
        };
        let entry_type = u16_le(data, position + 2).unwrap_or(0);
        total += 1;
        match entry_type {
            0x0002 => {
                if let Some(guid) =
                    bytes_at(data, position + 8, 16).and_then(|raw| uuid_string(raw, true))
                {
                    info.push_field(format!("VMK {protection_index} identifier"), guid);
                }
                if size >= 36
                    && let Some(protection) = u16_le(data, position + 34)
                {
                    info.push_field(
                        format!("key protection {protection_index}"),
                        format!(
                            "{} (0x{protection:04X})",
                            bitlocker_protection_name(protection)
                        ),
                    );
                    protection_index += 1;
                }
            }
            0x0007 => {
                if let Some(text) = bytes_at(data, position + 8, size - 8).and_then(utf16le_string)
                {
                    info.push_field("description", text);
                }
            }
            _ => {}
        }
        position = end;
    }
    info.push_field("metadata entries", total.to_string());
    if protection_index == 0 {
        info.warnings
            .push("No VMK key-protection entries found; protection type is unknown.".to_string());
    }
}

fn bitlocker_encryption_method(value: u32) -> (&'static str, &'static str, &'static str) {
    match value {
        0x8000 => ("AES", "CBC-Elephant", "AES-128-CBC with Elephant Diffuser"),
        0x8001 => ("AES", "CBC-Elephant", "AES-256-CBC with Elephant Diffuser"),
        0x8002 => ("AES", "CBC", "AES-128-CBC"),
        0x8003 => ("AES", "CBC", "AES-256-CBC"),
        0x8004 => ("AES", "XTS", "AES-128-XTS"),
        0x8005 => ("AES", "XTS", "AES-256-XTS"),
        0x2000..=0x2005 => ("AES", "CCM", "AES-256-CCM (key encryption)"),
        0x1000..=0x1001 => ("", "", "stretch key"),
        0x0000 => ("", "", "not encrypted or external key"),
        _ => ("", "", "unknown"),
    }
}

fn bitlocker_protection_name(value: u16) -> &'static str {
    match value {
        0x0000 => "clear key",
        0x0100 => "TPM",
        0x0200 => "startup key",
        0x0500 => "TPM and PIN",
        0x0800 => "recovery password",
        0x2000 => "password",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// APFS
// ---------------------------------------------------------------------------

const APFS_OBJECT_HEADER_SIZE: usize = 32;
const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
const APFS_FS_PREVIOUSLY_LOCKED: u64 = 0x0000_0004;
const APFS_FS_ONEKEY: u64 = 0x0000_0008;
const APFS_INCOMPAT_ENC_ROLLED: u64 = 0x0000_0004;

fn parse_apfs(data: &[u8], base: usize) -> Option<EncryptionInfo> {
    let magic_offset = base.checked_add(APFS_OBJECT_HEADER_SIZE)?;
    match bytes_at(data, magic_offset, 4)? {
        b"APSB" => Some(parse_apfs_volume(data, base)),
        b"NXSB" => Some(parse_apfs_container(data, base)),
        _ => None,
    }
}

fn parse_apfs_volume(data: &[u8], base: usize) -> EncryptionInfo {
    let mut info = EncryptionInfo::new(EncryptionKind::Apfs, Confidence::High, base);
    info.push_field("superblock", "APSB volume");

    let flags = u64_le(data, base + 0x108).unwrap_or(0);
    let unencrypted = flags & APFS_FS_UNENCRYPTED != 0;
    info.push_field("fs flags", format!("0x{flags:016X}"));
    info.push_field(
        "encrypted",
        if unencrypted {
            "no (APFS_FS_UNENCRYPTED set)"
        } else {
            "yes (APFS_FS_UNENCRYPTED not set)"
        },
    );
    if flags & APFS_FS_PREVIOUSLY_LOCKED != 0 {
        info.push_field("previously locked", "yes");
    }
    if flags & APFS_FS_ONEKEY != 0 {
        info.push_field("one key", "yes (single volume encryption key)");
    }
    if u64_le(data, base + 0x38).is_some_and(|features| features & APFS_INCOMPAT_ENC_ROLLED != 0) {
        info.push_field("encryption rolled", "yes (APFS_INCOMPAT_ENC_ROLLED)");
    }

    let major = u16_le(data, base + 0x60);
    let minor = u16_le(data, base + 0x62);
    if let (Some(major), Some(minor)) = (major, minor) {
        info.push_field("meta crypto version", format!("{major}.{minor}"));
    }
    if let Some(value) = u32_le(data, base + 0x64) {
        info.push_field("meta crypto flags", format!("0x{value:08X}"));
    }
    if let Some(value) = u32_le(data, base + 0x68) {
        info.push_field("persistent class", format!("0x{value:08X}"));
    }
    if let Some(value) = u32_le(data, base + 0x6c) {
        info.push_field("key OS version", format!("0x{value:08X}"));
    }
    if let Some(value) = u16_le(data, base + 0x70) {
        info.push_field("key revision", value.to_string());
    }
    // The u16 at +0x72 is the encryption state's trailing `unused`
    // field (after key_revision at +16), not a key length; the same
    // correction as in filevault.rs — never reported.
    if let Some(uuid) = bytes_at(data, base + 0xF0, 16).and_then(|raw| uuid_string(raw, false)) {
        info.push_field("volume uuid", uuid);
    }
    if let Some(name) = c_string(data, base + 0x2C0, 256) {
        info.push_field("volume name", name);
    }
    if let Some(role) = u16_le(data, base + 0x3C4) {
        info.push_field("role", format!("0x{role:04X}"));
    }

    info.kdf = "unknown (keybag)".to_string();
    if !unencrypted {
        info.push_field(
            "data encryption",
            "AES-XTS per Apple documentation; not recorded in this superblock",
        );
        info.warnings.push(
            "Encrypted APFS volume: keys live in the keybag, not in this header; no decryption is attempted."
                .to_string(),
        );
        info.warnings.push(
            "Cipher and mode are not stored in the volume superblock; AES-XTS is assumed from Apple's published documentation."
                .to_string(),
        );
    } else {
        info.warnings.push(
            "APFS volume reports APFS_FS_UNENCRYPTED; per-file Data Protection may still apply."
                .to_string(),
        );
    }
    info
}

fn parse_apfs_container(data: &[u8], base: usize) -> EncryptionInfo {
    let mut info = EncryptionInfo::new(EncryptionKind::Apfs, Confidence::Medium, base);
    info.push_field("superblock", "NXSB container");
    if let Some(block_size) = u32_le(data, base + 36) {
        info.push_field("block size", block_size.to_string());
    }
    if let Some(block_count) = u64_le(data, base + 40) {
        info.push_field("block count", block_count.to_string());
    }
    if let Some(features) = u64_le(data, base + 48) {
        info.push_field("container features", format!("0x{features:016X}"));
    }
    if let Some(features) = u64_le(data, base + 64) {
        info.push_field(
            "container incompatible features",
            format!("0x{features:016X}"),
        );
    }
    if let Some(uuid) = bytes_at(data, base + 72, 16).and_then(|raw| uuid_string(raw, false)) {
        info.push_field("container uuid", uuid);
    }
    info.warnings.push(
        "Container superblock: encryption is a per-volume property, and no APFS volume superblock was parsed here."
            .to_string(),
    );
    info
}

// ---------------------------------------------------------------------------
// FileVault / CoreStorage
// ---------------------------------------------------------------------------

const CORESTORAGE_HEADER_SIZE: usize = 512;
const CORESTORAGE_SIGNATURE_OFFSET: usize = 88;
const CORESTORAGE_BLOCK_TYPE: u16 = 0x0010;
/// CoreStorage encryption method value for AES-XTS.
const CORESTORAGE_AES_XTS: u32 = 2;

fn parse_corestorage(data: &[u8]) -> Option<EncryptionInfo> {
    if data.len() < CORESTORAGE_HEADER_SIZE
        || bytes_at(data, CORESTORAGE_SIGNATURE_OFFSET, 2)? != b"CS"
    {
        return None;
    }
    let version = u16_le(data, 8);
    let block_type = u16_le(data, 10);
    let well_formed = version == Some(1) && block_type == Some(CORESTORAGE_BLOCK_TYPE);

    let encryption_method = u32_le(data, 172);
    let encrypted = encryption_method == Some(CORESTORAGE_AES_XTS);
    let kind = if encrypted {
        EncryptionKind::FileVault
    } else {
        EncryptionKind::CoreStorage
    };
    let mut info = EncryptionInfo::new(kind, Confidence::High, 0);
    if encrypted {
        info.push_field("container", "CoreStorage");
        info.cipher = "AES".to_string();
        info.mode = "XTS".to_string();
        info.push_field("filevault", "FileVault 2 (CoreStorage AES-XTS)");
    }
    if !well_formed {
        info.confidence = Confidence::Medium;
        info.warnings.push(
            "CoreStorage signature found, but the version or block type is not the documented value (1 / 0x0010)."
                .to_string(),
        );
    }

    if let Some(version) = version {
        info.push_field("version", version.to_string());
    }
    if let Some(block_type) = block_type {
        info.push_field("block type", format!("0x{block_type:04X}"));
    }
    if let Some(bytes_per_sector) = u32_le(data, 48) {
        info.push_field("bytes per sector", bytes_per_sector.to_string());
    }
    if let Some(size) = u64_le(data, 64) {
        info.push_field("physical volume size (bytes)", size.to_string());
    }
    if let Some(algorithm) = u32_le(data, 90) {
        let name = match algorithm {
            1 => "CRC-32C",
            _ => "unknown",
        };
        info.push_field("checksum algorithm", format!("{algorithm} ({name})"));
    }
    if let Some(blocks) = u16_le(data, 94) {
        info.push_field("metadata blocks", blocks.to_string());
    }
    if let Some(block_size) = u32_le(data, 96) {
        info.push_field("block size", block_size.to_string());
    }
    if let Some(metadata_size) = u32_le(data, 100) {
        info.push_field("metadata size", metadata_size.to_string());
    }
    for index in 0..8 {
        if let Some(block) = u32_le(data, 104 + index * 4).filter(|&block| block != 0) {
            info.push_field(format!("metadata block {index}"), block.to_string());
        }
    }
    if let Some(key_size) = u32_le(data, 168) {
        info.push_field("key data size", key_size.to_string());
    }
    if let Some(method) = encryption_method {
        let name = match method {
            CORESTORAGE_AES_XTS => "AES-XTS",
            0 => "none",
            _ => "unknown",
        };
        info.push_field("encryption method", format!("{method} ({name})"));
        if method != 0 && method != CORESTORAGE_AES_XTS {
            info.warnings.push(format!(
                "Unknown CoreStorage encryption method {method}; FileVault 2 is known to use AES-XTS (2)."
            ));
        }
    }
    if let Some(uuid) = bytes_at(data, 304, 16).and_then(|raw| uuid_string(raw, false)) {
        info.push_field("physical volume uuid", uuid);
    }
    if let Some(uuid) = bytes_at(data, 320, 16).and_then(|raw| uuid_string(raw, false)) {
        info.push_field("logical volume group uuid", uuid);
    }

    info.warnings.push(
        "CoreStorage/FileVault metadata is only partly publicly documented; fields outside the 512-byte physical volume header were not parsed."
            .to_string(),
    );
    if encrypted {
        info.warnings.push(
            "FileVault 2 encrypts volume data with AES-XTS; key data in the header is deliberately not displayed."
                .to_string(),
        );
    }
    Some(info)
}

/// Try to open a VeraCrypt/TrueCrypt volume header with a password.
///
/// The primary normal and hidden headers and their backups at the end of the
/// volume are tried in that order. `hash` and `iterations` select the PBKDF2
/// parameters (see [`crate::veracrypt::header_iterations`]); with
/// `try_all_hashes` the other supported hashes are tried as well. Returns the
/// parsed header, the offset it was read from and the hash that opened it.
///
/// The password is caller-supplied: nothing here guesses one, and a wrong
/// password simply returns `None`.
pub fn unlock_veracrypt(
    bytes: &[u8],
    password: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
    try_all_hashes: bool,
) -> Option<(VeraCryptHeader, u64, VeraCryptHash)> {
    let size = bytes.len() as u64;
    let offsets = [
        0,
        veracrypt::HIDDEN_HEADER_OFFSET,
        veracrypt::backup_header_offset(size),
        veracrypt::hidden_backup_header_offset(size),
    ];
    let mut tried: Vec<u64> = Vec::with_capacity(offsets.len());
    for offset in offsets {
        if tried.contains(&offset) {
            continue;
        }
        tried.push(offset);
        let start = usize::try_from(offset).ok()?;
        let slice = bytes.get(start..start.checked_add(veracrypt::HEADER_SIZE)?)?;
        if let Ok((header, found)) =
            veracrypt::open_header(slice, password, hash, iterations, try_all_hashes)
        {
            return Some((header, offset, found));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Unified unlock dispatcher
// ---------------------------------------------------------------------------

/// Default cap on the input the dispatcher accepts, in bytes.
///
/// This bounds the memory a hostile input can make the dispatcher hold,
/// not a format limit: real FileVault volumes are routinely multi-gigabyte,
/// and the whole-image architecture holds the input plus a decrypted copy
/// (about 2x the input, more where a format copies the image again before
/// slicing it), so 1 GiB already implies roughly 2-3 GiB held at peak.
pub const MAX_UNLOCK_INPUT_BYTES: usize = 1 << 30;
/// Default cap on the decrypted data the dispatcher returns, in bytes.
pub const MAX_UNLOCK_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// Highest VeraCrypt PIM the dispatcher runs.
///
/// The PBKDF2 iteration count is `15_000 + pim * 1_000`, so the cap keeps one
/// attempt near ten million iterations instead of letting a huge PIM run for
/// an unbounded time.
pub const MAX_UNLOCK_PIM: u32 = 10_000;
/// Time budget for the generic signature-less VeraCrypt sweep.
///
/// When the caller names no hashes, the fallback tries every hash in
/// turn; on signature-less garbage that is minutes of PBKDF2 before a
/// typed failure, so the sweep stops once the budget is spent (the
/// attempt in flight finishes). An explicit hash list is the caller's
/// own narrowing and is never cut short.
pub const MAX_GENERIC_VERACRYPT_SWEEP: Duration = Duration::from_secs(10);

/// ZIP signatures accepted as the start of an archive.
const ZIP_SIGNATURES: [&[u8]; 3] = [b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
/// EWF segment signatures (E01, Ex01, L01, Lx01).
const EWF_SIGNATURES: [&[u8]; 4] = [
    b"EVF\x09\x0d\x0a\xff\x00",
    b"EVF2\x0d\x0a\x81\x00",
    b"LVF\x09\x0d\x0a\xff\x00",
    b"LEF2\x0d\x0a\x81\x00",
];
/// Legacy FileVault magic at the start (v2) or end (v1) of the image.
const FILEVAULT_V2_MAGIC: &[u8] = b"encrcdsa";
const FILEVAULT_V1_MAGIC: &[u8] = b"cdsaencr";

/// Limits and password-derivation settings for [`unlock`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockOptions {
    /// Largest input accepted, in bytes. Larger inputs are refused before any
    /// parsing.
    pub max_input_bytes: usize,
    /// Largest amount of decrypted data returned.
    ///
    /// Volume prefixes are truncated to it; whole results that would exceed
    /// it (Office packages, decrypted PDF streams, ZIP and RAR entries) are
    /// refused with [`UnlockError::OutputTooLarge`] rather than silently cut.
    pub max_output_bytes: usize,
    /// Offset into the decrypted volume at which disk-container data is read
    /// (BitLocker, FileVault, APFS). The first byte of the volume is 0.
    pub data_offset: u64,
    /// VeraCrypt hashes to try, in order; empty means every supported hash.
    pub veracrypt_hashes: Vec<VeraCryptHash>,
    /// VeraCrypt cascades to try, in order; empty means every known cascade.
    pub veracrypt_cascades: Vec<Cascade>,
    /// Whether the VeraCrypt volume is system-partition encryption.
    pub veracrypt_system_encryption: bool,
    /// Whether the VeraCrypt volume was made by TrueCrypt.
    pub veracrypt_truecrypt: bool,
    /// Upper bound on the VeraCrypt (hash, cascade) combinations per password.
    pub max_candidates: usize,
}

impl Default for UnlockOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_UNLOCK_INPUT_BYTES,
            max_output_bytes: MAX_UNLOCK_OUTPUT_BYTES,
            data_offset: 0,
            veracrypt_hashes: Vec::new(),
            veracrypt_cascades: Vec::new(),
            veracrypt_system_encryption: false,
            veracrypt_truecrypt: false,
            max_candidates: veracrypt::MAX_UNLOCK_CANDIDATES,
        }
    }
}

/// A request to unlock one container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnlockRequest {
    /// Raw password, tried first. Empty is treated as "not given".
    pub password: Vec<u8>,
    /// Further passwords, tried in order after `password`.
    pub passwords: Vec<String>,
    /// VeraCrypt Personal Iterations Multiplier (0 when unset).
    pub pim: u32,
    /// Limits and derivation settings.
    pub options: UnlockOptions,
}

impl UnlockRequest {
    /// A request with one raw password and the default options.
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
            ..Self::default()
        }
    }
}

/// The container family that a successful [`unlock`] opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnlockKind {
    /// LUKS1 or LUKS2.
    Luks,
    /// Microsoft BitLocker.
    BitLocker,
    /// FileVault 1/2 or CoreStorage.
    FileVault,
    /// APFS keybags (FileVault on APFS).
    Apfs,
    /// VeraCrypt or TrueCrypt.
    VeraCrypt,
    /// Password-protected Office document in an OLE compound file.
    Office,
    /// Password-protected PDF.
    Pdf,
    /// Password-protected ZIP archive.
    Zip,
    /// Password-protected RAR archive.
    Rar,
    /// Password-protected EWF evidence container.
    Ewf,
    /// SQLCipher-encrypted SQLite database.
    Sqlite,
    /// Password-protected PST/OST mailbox.
    Pst,
}

impl UnlockKind {
    /// Every kind, in enum order.
    pub const ALL: [UnlockKind; 12] = [
        UnlockKind::Luks,
        UnlockKind::BitLocker,
        UnlockKind::FileVault,
        UnlockKind::Apfs,
        UnlockKind::VeraCrypt,
        UnlockKind::Office,
        UnlockKind::Pdf,
        UnlockKind::Zip,
        UnlockKind::Rar,
        UnlockKind::Ewf,
        UnlockKind::Sqlite,
        UnlockKind::Pst,
    ];

    /// Short lowercase name of the container family.
    pub fn label(self) -> &'static str {
        match self {
            UnlockKind::Luks => "luks",
            UnlockKind::BitLocker => "bitlocker",
            UnlockKind::FileVault => "filevault",
            UnlockKind::Apfs => "apfs",
            UnlockKind::VeraCrypt => "veracrypt",
            UnlockKind::Office => "office",
            UnlockKind::Pdf => "pdf",
            UnlockKind::Zip => "zip",
            UnlockKind::Rar => "rar",
            UnlockKind::Ewf => "ewf",
            UnlockKind::Sqlite => "sqlite",
            UnlockKind::Pst => "pst",
        }
    }
}

/// What a successful [`unlock`] recovered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unlocked {
    /// Container family that opened.
    pub kind: UnlockKind,
    /// Decrypted bytes: the volume key or decrypted volume data for disk
    /// containers, the file contents for file containers.
    pub data: Vec<u8>,
    /// Human-readable description of what was recovered and how.
    pub detail: String,
}

/// Why [`unlock`] returned nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockError {
    /// The input is empty.
    EmptyInput,
    /// The input is larger than [`UnlockOptions::max_input_bytes`].
    InputTooLarge { size: usize, limit: usize },
    /// No container signature matched, and no password opened a VeraCrypt
    /// header at a known offset.
    UnknownContainer,
    /// The container is encrypted but the request carries no password.
    NoPassword { container: UnlockKind },
    /// Every password was tried and none opened the container. This is the
    /// error for a wrong password: the container itself is intact.
    NoMatch { container: UnlockKind },
    /// The container was recognised but its structure is damaged or
    /// inconsistent, so no password could be checked properly.
    Corrupt {
        container: UnlockKind,
        reason: String,
    },
    /// The container is recognised and intact but carries no encryption.
    NotEncrypted { container: UnlockKind },
    /// The container uses a scheme this build does not implement.
    Unsupported {
        container: UnlockKind,
        feature: String,
    },
    /// The decrypted result is larger than [`UnlockOptions::max_output_bytes`].
    OutputTooLarge { size: usize, limit: usize },
}

impl std::fmt::Display for UnlockError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnlockError::EmptyInput => write!(formatter, "the input is empty"),
            UnlockError::InputTooLarge { size, limit } => write!(
                formatter,
                "the input is {size} bytes, above the {limit}-byte limit"
            ),
            UnlockError::UnknownContainer => {
                write!(formatter, "no supported container signature was found")
            }
            UnlockError::NoPassword { container } => write!(
                formatter,
                "the {} container is encrypted but no password was given",
                container.label()
            ),
            UnlockError::NoMatch { container } => {
                write!(
                    formatter,
                    "no password opened the {} container",
                    container.label()
                )
            }
            UnlockError::Corrupt { container, reason } => {
                write!(
                    formatter,
                    "the {} container is damaged: {reason}",
                    container.label()
                )
            }
            UnlockError::NotEncrypted { container } => {
                write!(
                    formatter,
                    "the {} container is not encrypted",
                    container.label()
                )
            }
            UnlockError::Unsupported { container, feature } => write!(
                formatter,
                "the {} container uses an unsupported feature: {feature}",
                container.label()
            ),
            UnlockError::OutputTooLarge { size, limit } => write!(
                formatter,
                "the decrypted data is {size} bytes, above the {limit}-byte limit"
            ),
        }
    }
}

impl std::error::Error for UnlockError {}

/// Unlock any supported container that `bytes` holds.
///
/// The container is detected from its signature only: LUKS at offset 0,
/// BitLocker (`-FVE-FS-`) at offset 3, an OLE compound file, a PDF, a ZIP or
/// RAR archive, an EWF segment or an APFS/CoreStorage header. The matching
/// unlocker is then given every password in order: [`UnlockRequest::password`]
/// first, then each of [`UnlockRequest::passwords`].
///
/// VeraCrypt and TrueCrypt headers are encrypted by design and carry no
/// signature, so they are tried only when nothing else matched: the first
/// password that decrypts a header at a known offset with a valid magic and
/// checksum wins. That is the expensive fallback; narrow it with
/// [`UnlockOptions::veracrypt_hashes`] and
/// [`UnlockOptions::veracrypt_cascades`]. Signature-less input whose
/// first page or header sectors cannot be ciphertext (zero-filled or
/// sparse garbage) is refused before any key derivation, and the
/// generic hash sweep stops at [`MAX_GENERIC_VERACRYPT_SWEEP`].
///
/// Nothing is written anywhere: the input is read-only and every result is
/// returned in memory. A wrong password is [`UnlockError::NoMatch`], a damaged
/// container [`UnlockError::Corrupt`].
pub fn unlock(bytes: &[u8], request: &UnlockRequest) -> Result<Unlocked, UnlockError> {
    if bytes.is_empty() {
        return Err(UnlockError::EmptyInput);
    }
    if bytes.len() > request.options.max_input_bytes {
        return Err(UnlockError::InputTooLarge {
            size: bytes.len(),
            limit: request.options.max_input_bytes,
        });
    }
    let candidates = password_candidates(request);
    let Some(detected) = detect_container(bytes) else {
        // SQLCipher carries no signature (its first page is salt), so it is
        // recognised only by a successful password+HMAC open; try it before
        // the expensive signature-less VeraCrypt fallback.
        if !candidates.is_empty()
            && let Ok(unlocked) = unlock_sqlite(bytes, &candidates, &request.options)
        {
            return Ok(unlocked);
        }
        return unlock_veracrypt_container(bytes, request, &candidates);
    };
    let attempt = match detected {
        UnlockKind::Luks => unlock_luks(bytes, &candidates),
        UnlockKind::BitLocker => unlock_bitlocker(bytes, &candidates, &request.options),
        UnlockKind::FileVault | UnlockKind::Apfs => {
            unlock_filevault(bytes, &candidates, &request.options)
        }
        UnlockKind::Office => unlock_office(bytes, &candidates, &request.options),
        UnlockKind::Pdf => unlock_pdf(bytes, &candidates, &request.options),
        UnlockKind::Zip => unlock_zip(bytes, &candidates, &request.options),
        UnlockKind::Rar => unlock_rar(bytes, &candidates, &request.options),
        UnlockKind::Ewf => unlock_ewf(bytes, &candidates, &request.options),
        UnlockKind::Sqlite => unlock_sqlite(bytes, &candidates, &request.options),
        UnlockKind::Pst => unlock_pst(bytes, &candidates, &request.options),
        UnlockKind::VeraCrypt => {
            return unlock_veracrypt_container(bytes, request, &candidates);
        }
    };
    attempt.map_err(|error| error.into_unlock_error(detected))
}

/// Detect the container family from fixed signatures, without guessing.
fn detect_container(bytes: &[u8]) -> Option<UnlockKind> {
    if bytes.starts_with(LUKS_MAGIC) {
        return Some(UnlockKind::Luks);
    }
    if bytes.get(3..3 + FVE_SIGNATURE.len()) == Some(FVE_SIGNATURE) {
        return Some(UnlockKind::BitLocker);
    }
    if bytes.starts_with(&crate::ole::SIGNATURE) {
        return Some(UnlockKind::Office);
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(UnlockKind::Pdf);
    }
    if ZIP_SIGNATURES
        .iter()
        .any(|&signature| bytes.starts_with(signature))
    {
        return Some(UnlockKind::Zip);
    }
    if bytes.starts_with(b"Rar!\x1a\x07") {
        return Some(UnlockKind::Rar);
    }
    if EWF_SIGNATURES
        .iter()
        .any(|&signature| bytes.starts_with(signature))
    {
        return Some(UnlockKind::Ewf);
    }
    let apfs_magic = bytes_at(bytes, APFS_OBJECT_HEADER_SIZE, 4);
    if apfs_magic == Some(b"NXSB") || apfs_magic == Some(b"APSB") {
        return Some(UnlockKind::Apfs);
    }
    // APFS containers and LUKS volumes inside partitioned disks sit
    // at aligned offsets (e.g. a GPT APFS partition at LBA 40): scan
    // like `detect` does instead of falling through to the expensive
    // signature-less VeraCrypt fallback.
    let limit = bytes.len().min(MAX_SCAN_BYTES);
    let mut offset = APFS_ALIGNMENT;
    while offset < limit {
        if parse_apfs(bytes, offset).is_some() {
            return Some(UnlockKind::Apfs);
        }
        offset += APFS_ALIGNMENT;
    }
    let mut offset = SCAN_ALIGNMENT;
    while offset < limit {
        if bytes_at(bytes, offset, LUKS_MAGIC.len()) == Some(LUKS_MAGIC)
            && parse_luks(bytes, offset).is_some()
        {
            return Some(UnlockKind::Luks);
        }
        offset += SCAN_ALIGNMENT;
    }
    if bytes.len() >= CORESTORAGE_HEADER_SIZE
        && bytes_at(bytes, CORESTORAGE_SIGNATURE_OFFSET, 2) == Some(b"CS")
    {
        return Some(UnlockKind::FileVault);
    }
    if bytes.starts_with(FILEVAULT_V2_MAGIC) || bytes.ends_with(FILEVAULT_V1_MAGIC) {
        return Some(UnlockKind::FileVault);
    }
    if bytes.starts_with(&crate::pst::MAGIC) {
        return Some(UnlockKind::Pst);
    }
    None
}

/// One password from the request, with its position in the try order.
struct PasswordCandidate {
    bytes: Vec<u8>,
    text: Option<String>,
    index: usize,
}

impl PasswordCandidate {
    fn describe(&self) -> String {
        format!("password {}", self.index + 1)
    }

    /// The password as text, for the formats whose API takes a string.
    fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }
}

/// The request's passwords in try order: the raw password first, then the
/// string list.
fn password_candidates(request: &UnlockRequest) -> Vec<PasswordCandidate> {
    let mut candidates = Vec::new();
    let mut push = |bytes: Vec<u8>| {
        let text = std::str::from_utf8(&bytes).ok().map(str::to_string);
        let index = candidates.len();
        candidates.push(PasswordCandidate { bytes, text, index });
    };
    if !request.password.is_empty() {
        push(request.password.clone());
    }
    for password in &request.passwords {
        push(password.as_bytes().to_vec());
    }
    candidates
}

/// Outcome of one container's unlocker, before it is labelled with the kind.
enum AttemptError {
    NoPassword,
    NoMatch,
    NotEncrypted,
    Corrupt(String),
    Unsupported(String),
    OutputTooLarge { size: usize, limit: usize },
}

impl AttemptError {
    fn into_unlock_error(self, container: UnlockKind) -> UnlockError {
        match self {
            AttemptError::NoPassword => UnlockError::NoPassword { container },
            AttemptError::NoMatch => UnlockError::NoMatch { container },
            AttemptError::NotEncrypted => UnlockError::NotEncrypted { container },
            AttemptError::Corrupt(reason) => UnlockError::Corrupt { container, reason },
            AttemptError::Unsupported(feature) => UnlockError::Unsupported { container, feature },
            AttemptError::OutputTooLarge { size, limit } => {
                UnlockError::OutputTooLarge { size, limit }
            }
        }
    }
}

/// Refuse a whole-file result that does not fit the output cap.
fn check_output(size: usize, limit: usize) -> Result<(), AttemptError> {
    if size > limit {
        Err(AttemptError::OutputTooLarge { size, limit })
    } else {
        Ok(())
    }
}

/// Offset and length of the decrypted volume prefix to return.
fn payload_range(input_len: usize, options: &UnlockOptions) -> (usize, usize) {
    let offset = usize::try_from(options.data_offset).unwrap_or(usize::MAX);
    let start = offset.min(input_len);
    let len = input_len
        .saturating_sub(start)
        .min(options.max_output_bytes);
    (start, len)
}

// ---------------------------------------------------------------------------
// Per-format unlockers
// ---------------------------------------------------------------------------

fn unlock_luks(bytes: &[u8], candidates: &[PasswordCandidate]) -> Result<Unlocked, AttemptError> {
    let volume = LuksVolume::open(bytes).map_err(|error| match error {
        LuksError::BadMagic => AttemptError::NoMatch,
        LuksError::UnsupportedVersion(version) => {
            AttemptError::Unsupported(format!("LUKS version {version}"))
        }
        LuksError::Unsupported { feature } => AttemptError::Unsupported(feature),
        other => AttemptError::Corrupt(other.to_string()),
    })?;
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        match volume.unlock(&candidate.bytes) {
            Ok(master) => {
                let data = master.as_bytes().to_vec();
                let detail = format!(
                    "LUKS{} volume key ({} bytes) recovered with {}",
                    volume.version(),
                    data.len(),
                    candidate.describe()
                );
                return Ok(Unlocked {
                    kind: UnlockKind::Luks,
                    data,
                    detail,
                });
            }
            Err(LuksError::WrongPassphrase | LuksError::NoKeySlot) => {}
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    match damaged {
        Some(reason) => Err(AttemptError::Corrupt(reason)),
        None => Err(AttemptError::NoMatch),
    }
}

fn unlock_bitlocker(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let mut volume = BitLocker::open(bytes).map_err(bitlocker_open_error)?;
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        let Some(text) = candidate.text() else {
            continue;
        };
        let mut failure: Option<BitLockerError> = None;
        match volume.unlock_with_password(text) {
            Ok(()) => {
                return bitlocker_unlocked(&volume, bytes.len(), options, &candidate.describe());
            }
            Err(BitLockerError::WrongPassword | BitLockerError::NoKeyProtector) => {}
            Err(error) => failure = Some(error),
        }
        match volume.unlock_with_recovery_password(text) {
            Ok(()) => {
                return bitlocker_unlocked(&volume, bytes.len(), options, &candidate.describe());
            }
            Err(
                BitLockerError::WrongPassword
                | BitLockerError::NoKeyProtector
                | BitLockerError::InvalidRecoveryPassword(_),
            ) => {}
            Err(error) => failure = Some(error),
        }
        if let Some(error) = failure {
            damaged.get_or_insert_with(|| error.to_string());
        }
    }
    // A clear-key protector needs no password at all.
    match volume.unlock_with_clear_key() {
        Ok(()) => return bitlocker_unlocked(&volume, bytes.len(), options, "its clear key"),
        Err(BitLockerError::WrongPassword | BitLockerError::NoKeyProtector) => {}
        Err(error) => {
            damaged.get_or_insert_with(|| error.to_string());
        }
    }
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    match damaged {
        Some(reason) => Err(AttemptError::Corrupt(reason)),
        None => Err(AttemptError::NoMatch),
    }
}

fn bitlocker_unlocked(
    volume: &BitLocker,
    input_len: usize,
    options: &UnlockOptions,
    how: &str,
) -> Result<Unlocked, AttemptError> {
    let (offset, len) = payload_range(input_len, options);
    let mut note = String::new();
    let data = if len == 0 {
        Vec::new()
    } else {
        match volume.read_decrypted(offset, len) {
            Ok(data) => data,
            Err(error) => {
                note = format!(" (payload read failed: {error})");
                Vec::new()
            }
        }
    };
    let detail = format!(
        "BitLocker volume (metadata v{}, {}) unlocked with {how}; {} decrypted bytes from offset {offset}{note}",
        volume.metadata_version(),
        volume.encryption_method().label(),
        data.len()
    );
    Ok(Unlocked {
        kind: UnlockKind::BitLocker,
        data,
        detail,
    })
}

fn bitlocker_open_error(error: BitLockerError) -> AttemptError {
    match &error {
        BitLockerError::BadSignature => AttemptError::NoMatch,
        BitLockerError::UnsupportedVersion(_) | BitLockerError::UnsupportedEncryptionMethod(_) => {
            AttemptError::Unsupported(error.to_string())
        }
        _ => AttemptError::Corrupt(error.to_string()),
    }
}

fn unlock_filevault(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let mut vault = FileVault::open(bytes).map_err(filevault_open_error)?;
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    let kind = vault.kind();
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        match vault.unlock(&candidate.bytes) {
            Ok(()) => {
                let (offset, len) = payload_range(bytes.len(), options);
                let mut note = String::new();
                let data = if len == 0 {
                    Vec::new()
                } else {
                    match vault.read_decrypted(offset, len) {
                        Ok(data) => data,
                        Err(error) => {
                            note = format!(" (payload read failed: {error})");
                            Vec::new()
                        }
                    }
                };
                let unlocked_kind = match kind {
                    FileVaultKind::Apfs => UnlockKind::Apfs,
                    FileVaultKind::CoreStorage | FileVaultKind::FileVault1 => UnlockKind::FileVault,
                };
                let detail = format!(
                    "{} unlocked with {}; {} decrypted bytes from offset {offset}{note}",
                    vault.describe(),
                    candidate.describe(),
                    data.len()
                );
                return Ok(Unlocked {
                    kind: unlocked_kind,
                    data,
                    detail,
                });
            }
            Err(FileVaultError::WrongPassphrase) => {}
            Err(FileVaultError::Unsupported { feature }) => {
                return Err(AttemptError::Unsupported(feature));
            }
            Err(FileVaultError::SeKeyRequired) => {
                return Err(AttemptError::Unsupported(
                    "the key is protected by the Secure Enclave".to_string(),
                ));
            }
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    match damaged {
        Some(reason) => Err(AttemptError::Corrupt(reason)),
        None => Err(AttemptError::NoMatch),
    }
}

fn filevault_open_error(error: FileVaultError) -> AttemptError {
    match &error {
        // The signature matched but no checksum-verified FileVault/APFS
        // structure could be parsed: the header is truncated or damaged.
        FileVaultError::NotFileVault => AttemptError::Corrupt(error.to_string()),
        FileVaultError::Unsupported { .. } => AttemptError::Unsupported(error.to_string()),
        _ => AttemptError::Corrupt(error.to_string()),
    }
}

fn unlock_office(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let compound = CompoundFile::parse(bytes).map_err(|error| match error {
        crate::ole::OleError::BadMagic => AttemptError::NoMatch,
        other => AttemptError::Corrupt(other.to_string()),
    })?;
    let info = match compound.office_encryption_info() {
        Ok(Some(info)) => info,
        Ok(None) => return Err(AttemptError::NotEncrypted),
        Err(error) => return Err(AttemptError::Corrupt(error.to_string())),
    };
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        let Some(text) = candidate.text() else {
            continue;
        };
        match compound.decrypt_office(text) {
            Ok(package) => {
                check_output(package.len(), options.max_output_bytes)?;
                let detail = format!(
                    "{} encrypted Office package ({} bytes) decrypted with {}",
                    info.kind.name(),
                    package.len(),
                    candidate.describe()
                );
                return Ok(Unlocked {
                    kind: UnlockKind::Office,
                    data: package,
                    detail,
                });
            }
            Err(OfficeCryptoError::WrongPassword) => {}
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    match damaged {
        Some(reason) => Err(AttemptError::Corrupt(reason)),
        None => Err(AttemptError::NoMatch),
    }
}

fn unlock_pdf(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let pdf = Pdf::parse(bytes).map_err(|error| AttemptError::Corrupt(error.to_string()))?;
    if !pdf.is_encrypted() {
        return Err(AttemptError::NotEncrypted);
    }
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    for candidate in candidates {
        match pdf.decrypt(&candidate.bytes) {
            Ok(decrypted) => {
                let data = collect_pdf_streams(&decrypted, options.max_output_bytes)?;
                let detail = format!(
                    "PDF decrypted with {}: {} bytes of decoded stream data from {} objects",
                    candidate.describe(),
                    data.len(),
                    decrypted.objects().len()
                );
                return Ok(Unlocked {
                    kind: UnlockKind::Pdf,
                    data,
                    detail,
                });
            }
            Err(error) => {
                let message = error.to_string();
                match error {
                    PdfEncryptError::WrongPassword => {}
                    PdfEncryptError::CorruptData => {
                        return Err(AttemptError::Corrupt(message));
                    }
                    PdfEncryptError::UnsupportedHandler(_)
                    | PdfEncryptError::UnsupportedCryptFilter(_)
                    | PdfEncryptError::UnsupportedVersion(_)
                    | PdfEncryptError::UnsupportedRevision(_)
                    | PdfEncryptError::LimitExceeded { .. } => {
                        return Err(AttemptError::Unsupported(message));
                    }
                    _ => return Err(AttemptError::Corrupt(message)),
                }
            }
        }
    }
    Err(AttemptError::NoMatch)
}

/// Concatenate the decoded streams of a decrypted PDF, up to `limit` bytes.
fn collect_pdf_streams(pdf: &Pdf, limit: usize) -> Result<Vec<u8>, AttemptError> {
    let mut out = Vec::new();
    for object in pdf.objects().iter().chain(pdf.compressed_objects()) {
        let PdfValue::Stream(stream) = &object.value else {
            continue;
        };
        let Ok(decoded) = pdf.decode_stream(stream) else {
            continue;
        };
        if decoded.is_empty() {
            continue;
        }
        let total = out.len().saturating_add(decoded.len());
        check_output(total, limit)?;
        out.extend_from_slice(&decoded);
    }
    Ok(out)
}

fn unlock_zip(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let archive =
        ZipArchive::parse(bytes).map_err(|error| AttemptError::Corrupt(error.to_string()))?;
    let encrypted: Vec<&crate::zip::ZipEntry> = archive
        .entries()
        .iter()
        .filter(|entry| entry.is_encrypted())
        .collect();
    if encrypted.is_empty() {
        return Err(AttemptError::NotEncrypted);
    }
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    let mut damaged: Option<String> = None;
    let mut unsupported: Option<String> = None;
    for candidate in candidates {
        for &entry in &encrypted {
            match archive.read_with_password(entry, &candidate.bytes) {
                Ok(data) => {
                    check_output(data.len(), options.max_output_bytes)?;
                    let method = entry
                        .encryption()
                        .map(|encryption| format!("{encryption:?}"))
                        .unwrap_or_else(|| "encryption".to_string());
                    let detail = format!(
                        "ZIP entry {:?} ({} bytes, {method}) decrypted with {}",
                        entry.name,
                        data.len(),
                        candidate.describe()
                    );
                    return Ok(Unlocked {
                        kind: UnlockKind::Zip,
                        data,
                        detail,
                    });
                }
                Err(
                    ZipError::WrongPassword
                    | ZipError::AuthenticationFailed
                    | ZipError::CrcMismatch,
                ) => {}
                Err(ZipError::StrongEncryption) => {
                    unsupported.get_or_insert_with(|| "strong ZIP encryption".to_string());
                }
                Err(ZipError::UnsupportedMethod(method)) => {
                    unsupported.get_or_insert_with(|| format!("ZIP compression method {method}"));
                }
                Err(error) => {
                    damaged.get_or_insert_with(|| error.to_string());
                }
            }
        }
    }
    if let Some(reason) = damaged {
        return Err(AttemptError::Corrupt(reason));
    }
    if let Some(feature) = unsupported {
        return Err(AttemptError::Unsupported(feature));
    }
    Err(AttemptError::NoMatch)
}

fn unlock_rar(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    if candidates.is_empty() {
        return match Rar::parse(bytes) {
            Ok(archive)
                if !archive.is_encrypted()
                    && archive.entries().iter().all(|entry| !entry.is_encrypted) =>
            {
                Err(AttemptError::NotEncrypted)
            }
            Ok(_) => Err(AttemptError::NoPassword),
            Err(RarError::Unrecognized) => Err(AttemptError::NoMatch),
            Err(error) => Err(AttemptError::Corrupt(error.to_string())),
        };
    }
    let mut damaged: Option<String> = None;
    let mut unsupported: Option<String> = None;
    for candidate in candidates {
        match Rar::parse_with_password(bytes, &candidate.bytes) {
            Ok(archive) => {
                if !archive.is_encrypted()
                    && archive.entries().iter().all(|entry| !entry.is_encrypted)
                {
                    return Err(AttemptError::NotEncrypted);
                }
                for entry in archive.entries() {
                    if entry.is_dir {
                        continue;
                    }
                    match archive.extract_with_password(entry, &candidate.bytes) {
                        Ok(data) => {
                            check_output(data.len(), options.max_output_bytes)?;
                            let detail = format!(
                                "RAR entry {:?} ({} bytes) decrypted with {}",
                                entry.name,
                                data.len(),
                                candidate.describe()
                            );
                            return Ok(Unlocked {
                                kind: UnlockKind::Rar,
                                data,
                                detail,
                            });
                        }
                        Err(RarReadError::WrongPassword | RarReadError::Encrypted) => {}
                        Err(RarReadError::UnsupportedMethod(method)) => {
                            unsupported.get_or_insert_with(|| format!("RAR method {method}"));
                        }
                        Err(error) => {
                            damaged.get_or_insert_with(|| error.to_string());
                        }
                    }
                }
            }
            Err(RarError::WrongPassword) => {}
            Err(RarError::Unrecognized) => return Err(AttemptError::NoMatch),
            Err(RarError::Unsupported(feature)) => {
                unsupported.get_or_insert_with(|| feature.to_string());
            }
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if let Some(reason) = damaged {
        return Err(AttemptError::Corrupt(reason));
    }
    if let Some(feature) = unsupported {
        return Err(AttemptError::Unsupported(feature));
    }
    Err(AttemptError::NoMatch)
}

/// Whether a sector could be encrypted data: ciphertext is
/// pseudorandom, so one byte value covering most of a sector (a
/// zero-filled or sparse garbage header) cannot be a real encrypted
/// header or first page.
fn cipher_sector_plausible(sector: &[u8]) -> bool {
    if sector.is_empty() {
        return false;
    }
    let mut counts = [0usize; 256];
    for &byte in sector {
        counts[usize::from(byte)] += 1;
    }
    counts.into_iter().max().unwrap_or(0) * 2 <= sector.len()
}

/// Whether `bytes` can be a SQLCipher database at all: at least one
/// minimum-size page, and either the plain SQLite magic (whose open
/// path needs no KDF) or a first page that looks encrypted.
fn sqlcipher_plausible(bytes: &[u8]) -> bool {
    bytes.len() >= 512
        && (bytes.starts_with(b"SQLite format 3\0") || cipher_sector_plausible(&bytes[..512]))
}

fn unlock_sqlite(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    if candidates.is_empty() {
        return match crate::sqlite::Sqlite::parse(bytes) {
            Ok(_) => Err(AttemptError::NotEncrypted),
            Err(_) => Err(AttemptError::NoPassword),
        };
    }
    if !sqlcipher_plausible(bytes) {
        return Err(AttemptError::NoMatch);
    }
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        let Some(password) = candidate.text() else {
            continue;
        };
        match crate::sqlite::Sqlite::parse_with_password(bytes, password) {
            Ok(db) => {
                let Some(version) = db.sqlcipher_version() else {
                    return Err(AttemptError::NotEncrypted);
                };
                let total = usize::try_from(db.page_count())
                    .ok()
                    .and_then(|pages| pages.checked_mul(db.page_size()))
                    .ok_or_else(|| {
                        AttemptError::Corrupt("SQLCipher image size overflow".to_string())
                    })?;
                check_output(total, options.max_output_bytes)?;
                let mut data = Vec::with_capacity(total);
                for page in 1..=db.page_count() {
                    let decrypted = db
                        .page(page)
                        .map_err(|error| AttemptError::Corrupt(error.to_string()))?;
                    data.extend_from_slice(decrypted);
                }
                let detail = format!(
                    "SQLCipher v{version} database decrypted with {}: {} bytes",
                    candidate.describe(),
                    data.len()
                );
                return Ok(Unlocked {
                    kind: UnlockKind::Sqlite,
                    data,
                    detail,
                });
            }
            Err(
                crate::sqlite::SqliteError::WrongPassword
                | crate::sqlite::SqliteError::HmacMismatch(_),
            ) => {}
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if let Some(reason) = damaged {
        return Err(AttemptError::Corrupt(reason));
    }
    Err(AttemptError::NoMatch)
}

fn unlock_pst(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    let pst =
        crate::pst::Pst::parse(bytes).map_err(|error| AttemptError::Corrupt(error.to_string()))?;
    if pst.password_checksum() == 0 {
        return Err(AttemptError::NotEncrypted);
    }
    if candidates.is_empty() {
        return Err(AttemptError::NoPassword);
    }
    let mut damaged: Option<String> = None;
    for candidate in candidates {
        match crate::pst::Pst::parse_with_password(bytes, &candidate.bytes) {
            Ok(pst) => {
                let messages = pst.messages();
                let mut data = Vec::new();
                for message in &messages {
                    data.extend_from_slice(message.subject.as_bytes());
                    data.push(b'\n');
                    data.extend_from_slice(message.body.as_bytes());
                    data.push(b'\n');
                }
                check_output(data.len(), options.max_output_bytes)?;
                let detail = format!(
                    "PST decrypted with {}: {} messages",
                    candidate.describe(),
                    messages.len()
                );
                return Ok(Unlocked {
                    kind: UnlockKind::Pst,
                    data,
                    detail,
                });
            }
            Err(crate::pst::PstError::WrongPassword) => {}
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if let Some(reason) = damaged {
        return Err(AttemptError::Corrupt(reason));
    }
    Err(AttemptError::NoMatch)
}

fn unlock_ewf(
    bytes: &[u8],
    candidates: &[PasswordCandidate],
    options: &UnlockOptions,
) -> Result<Unlocked, AttemptError> {
    if candidates.is_empty() {
        return match Ewf::from_segments(vec![bytes.to_vec()]) {
            Ok(ewf) if !ewf.is_encrypted() => Err(AttemptError::NotEncrypted),
            Ok(_) | Err(EwfError::PasswordRequired) => Err(AttemptError::NoPassword),
            Err(error) => Err(ewf_open_error(error)),
        };
    }
    let mut damaged: Option<String> = None;
    let mut unsupported: Option<String> = None;
    for candidate in candidates {
        match Ewf::from_segments_with_password(vec![bytes.to_vec()], &candidate.bytes) {
            Ok(mut ewf) => {
                if !ewf.is_encrypted() {
                    return Err(AttemptError::NotEncrypted);
                }
                let limit = u64::try_from(options.max_output_bytes).unwrap_or(u64::MAX);
                match ewf.read_all(limit) {
                    Ok(data) => {
                        let detail = format!(
                            "EWF media ({} bytes) decrypted with {}",
                            data.len(),
                            candidate.describe()
                        );
                        return Ok(Unlocked {
                            kind: UnlockKind::Ewf,
                            data,
                            detail,
                        });
                    }
                    Err(error) => return Err(AttemptError::Corrupt(error.to_string())),
                }
            }
            Err(EwfError::WrongPassword | EwfError::PasswordRequired) => {}
            Err(EwfError::Unsupported(reason)) => {
                unsupported.get_or_insert(reason);
            }
            Err(error) => {
                damaged.get_or_insert_with(|| error.to_string());
            }
        }
    }
    if let Some(reason) = damaged {
        return Err(AttemptError::Corrupt(reason));
    }
    if let Some(feature) = unsupported {
        return Err(AttemptError::Unsupported(feature));
    }
    Err(AttemptError::NoMatch)
}

fn ewf_open_error(error: EwfError) -> AttemptError {
    match &error {
        EwfError::Unsupported(reason) => AttemptError::Unsupported(reason.clone()),
        EwfError::PasswordRequired => AttemptError::NoPassword,
        _ => AttemptError::Corrupt(error.to_string()),
    }
}

/// Whether any header sector a VeraCrypt open would read could be an
/// encrypted header: at the primary offset, the hidden offset, or the
/// hidden backup offset.
fn veracrypt_header_plausible(bytes: &[u8]) -> bool {
    let size = bytes.len() as u64;
    [
        0,
        veracrypt::HIDDEN_HEADER_OFFSET,
        veracrypt::hidden_backup_header_offset(size),
    ]
    .into_iter()
    .any(|offset| {
        usize::try_from(offset)
            .ok()
            .and_then(|start| {
                start
                    .checked_add(veracrypt::HEADER_SIZE)
                    .and_then(|end| bytes.get(start..end))
            })
            .is_some_and(cipher_sector_plausible)
    })
}

/// Generic signature-less VeraCrypt sweep: one hash at a time, stopping
/// once [`MAX_GENERIC_VERACRYPT_SWEEP`] is spent, so garbage input
/// fails in bounded time instead of after every hash at full
/// iterations. The attempt in flight when the budget runs out
/// finishes; its result is simply not followed by more attempts.
fn generic_veracrypt_sweep<'a>(
    bytes: &'a [u8],
    passwords: &[String],
    options: &mut VeraCryptOptions,
) -> Result<VeraCryptVolume<Cursor<&'a [u8]>>, UnlockError> {
    let started = Instant::now();
    for hash in VeraCryptHash::ALL {
        options.hashes = vec![hash];
        for password in passwords {
            if started.elapsed() >= MAX_GENERIC_VERACRYPT_SWEEP {
                return Err(UnlockError::NoMatch {
                    container: UnlockKind::VeraCrypt,
                });
            }
            match veracrypt::unlock_from_passwords(
                Cursor::new(bytes),
                std::slice::from_ref(password),
                options,
            ) {
                Ok(volume) => return Ok(volume),
                Err(VeraCryptError::NoMatchingPassword) => {}
                Err(VeraCryptError::TooShort { .. }) => {
                    return Err(UnlockError::UnknownContainer);
                }
                Err(other) => {
                    return Err(UnlockError::Corrupt {
                        container: UnlockKind::VeraCrypt,
                        reason: other.to_string(),
                    });
                }
            }
        }
    }
    Err(UnlockError::NoMatch {
        container: UnlockKind::VeraCrypt,
    })
}

/// VeraCrypt/TrueCrypt fallback: their headers are encrypted and have no
/// signature, so the decrypted header's magic and checksum decide.
fn unlock_veracrypt_container(
    bytes: &[u8],
    request: &UnlockRequest,
    candidates: &[PasswordCandidate],
) -> Result<Unlocked, UnlockError> {
    if request.pim > MAX_UNLOCK_PIM {
        return Err(UnlockError::Unsupported {
            container: UnlockKind::VeraCrypt,
            feature: format!(
                "PIM {} is above the dispatcher limit of {MAX_UNLOCK_PIM}",
                request.pim
            ),
        });
    }
    if bytes.len() < veracrypt::HEADER_SIZE {
        return Err(UnlockError::UnknownContainer);
    }
    let passwords: Vec<String> = candidates
        .iter()
        .filter_map(|candidate| candidate.text.clone())
        .collect();
    if passwords.is_empty() {
        return Err(UnlockError::UnknownContainer);
    }
    if !veracrypt_header_plausible(bytes) {
        return Err(UnlockError::UnknownContainer);
    }
    let mut options = VeraCryptOptions {
        pim: request.pim,
        hashes: request.options.veracrypt_hashes.clone(),
        cascades: request.options.veracrypt_cascades.clone(),
        system_encryption: request.options.veracrypt_system_encryption,
        truecrypt: request.options.veracrypt_truecrypt,
        max_candidates: request.options.max_candidates,
        max_read: request.options.max_output_bytes,
    };
    // An explicit hash list is the caller's own narrowing and runs in
    // full; the generic sweep over every hash is time-budgeted.
    let volume: VeraCryptVolume<Cursor<&[u8]>> = if options.hashes.is_empty() {
        generic_veracrypt_sweep(bytes, &passwords, &mut options)?
    } else {
        veracrypt::unlock_from_passwords(Cursor::new(bytes), &passwords, &options).map_err(
            |error| match error {
                VeraCryptError::NoMatchingPassword => UnlockError::NoMatch {
                    container: UnlockKind::VeraCrypt,
                },
                VeraCryptError::TooShort { .. } => UnlockError::UnknownContainer,
                other => UnlockError::Corrupt {
                    container: UnlockKind::VeraCrypt,
                    reason: other.to_string(),
                },
            },
        )?
    };
    let header = volume.header();
    let data = header.master_key_material.to_vec();
    let detail = format!(
        "{} header unlocked with {} ({}){}; volume {} bytes, encrypted area {} bytes at {}",
        if header.is_veracrypt() {
            "VeraCrypt"
        } else {
            "TrueCrypt"
        },
        volume.hash().label(),
        volume.cascade().name(),
        if header.header_crc_ok() {
            ""
        } else {
            ", header CRC mismatch"
        },
        header.volume_size,
        header.encrypted_area_size,
        header.encrypted_area_start
    );
    Ok(Unlocked {
        kind: UnlockKind::VeraCrypt,
        data,
        detail,
    })
}
