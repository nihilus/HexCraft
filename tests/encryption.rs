//! Tests for encrypted-volume detection: LUKS1/2, BitLocker, APFS,
//! FileVault/CoreStorage and the entropy-only VeraCrypt candidate.

use hexcraft::checksums::Algorithm;
use hexcraft::encryption::{
    Confidence, EncryptionInfo, EncryptionKind, MAX_UNLOCK_INPUT_BYTES, UnlockError, UnlockKind,
    UnlockRequest, detect, unlock,
};

// ---------------------------------------------------------------------------
// Builders and helpers
// ---------------------------------------------------------------------------

fn put(buffer: &mut [u8], offset: usize, value: &[u8]) {
    buffer[offset..offset + value.len()].copy_from_slice(value);
}

fn put_u16_le(buffer: &mut [u8], offset: usize, value: u16) {
    put(buffer, offset, &value.to_le_bytes());
}

fn put_u16_be(buffer: &mut [u8], offset: usize, value: u16) {
    put(buffer, offset, &value.to_be_bytes());
}

fn put_u32_le(buffer: &mut [u8], offset: usize, value: u32) {
    put(buffer, offset, &value.to_le_bytes());
}

fn put_u32_be(buffer: &mut [u8], offset: usize, value: u32) {
    put(buffer, offset, &value.to_be_bytes());
}

fn put_u64_le(buffer: &mut [u8], offset: usize, value: u64) {
    put(buffer, offset, &value.to_le_bytes());
}

fn put_u64_be(buffer: &mut [u8], offset: usize, value: u64) {
    put(buffer, offset, &value.to_be_bytes());
}

fn field<'a>(info: &'a EncryptionInfo, name: &str) -> &'a str {
    info.field(name)
        .unwrap_or_else(|| panic!("missing field {name:?} in {info:?}"))
}

/// Deterministic 16-byte identifier.
fn uuid_bytes(seed: u8) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_add((index as u8).wrapping_mul(13));
    }
    out
}

/// Format a UUID the way the detector does. `mixed` is the Windows GUID order.
fn uuid_text(raw: &[u8], mixed: bool) -> String {
    let read32 = |slice: &[u8]| -> u32 {
        if mixed {
            u32::from_le_bytes(slice.try_into().unwrap())
        } else {
            u32::from_be_bytes(slice.try_into().unwrap())
        }
    };
    let read16 = |slice: &[u8]| -> u16 {
        if mixed {
            u16::from_le_bytes(slice.try_into().unwrap())
        } else {
            u16::from_be_bytes(slice.try_into().unwrap())
        }
    };
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        read32(&raw[0..4]),
        read16(&raw[4..6]),
        read16(&raw[6..8]),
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

/// Deterministic pseudo-random bytes (xorshift64).
fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

fn luks1_header() -> Vec<u8> {
    let mut header = vec![0u8; 592];
    put(&mut header, 0, b"LUKS\xba\xbe");
    put_u16_be(&mut header, 6, 1);
    put(&mut header, 8, b"aes");
    put(&mut header, 40, b"xts-plain64");
    put(&mut header, 72, b"sha256");
    put_u32_be(&mut header, 104, 4096);
    put_u32_be(&mut header, 108, 32);
    for index in 0..20 {
        header[112 + index] = index as u8;
    }
    for index in 0..32 {
        header[132 + index] = 0xA0u8.wrapping_add(index as u8);
    }
    put_u32_be(&mut header, 164, 100_000);
    put(&mut header, 168, b"12345678-1234-1234-1234-123456789abc");

    // Keyslot 0: enabled.
    put_u32_be(&mut header, 208, 0x00ac_71f3);
    put_u32_be(&mut header, 212, 120_000);
    for index in 0..32 {
        header[216 + index] = (index as u8).wrapping_mul(7);
    }
    put_u32_be(&mut header, 248, 8);
    put_u32_be(&mut header, 252, 4000);

    // Keyslot 1: disabled but carrying stale values.
    put_u32_be(&mut header, 256, 0x0000_dead);
    put_u32_be(&mut header, 260, 5);
    put(&mut header, 264, &[0x5A; 32]);
    put_u32_be(&mut header, 296, 16);
    put_u32_be(&mut header, 300, 1000);

    // Keyslot 2 stays all zero and must not be reported.
    header
}

const LUKS2_JSON: &str = r#"{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"argon2id","salt":"c2FsdA==","time":3,"memory":65536,"cpus":2},"af":{"type":"luks1","stripes":4000},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64}},"1":{"type":"luks2","key_size":32,"kdf":{"type":"pbkdf2","hash":"sha256","iterations":500000,"salt":"b3RoZXI="},"area":{"type":"raw","offset":"290816","size":"131072","encryption":"aes-xts-plain64","key_size":32}}},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","encryption":"aes-xts-plain64","sector_size":512,"iv_tweak":"0"}},"digests":{},"config":{"json_size":"12288","keyslots_size":"16744448"}}"#;

fn luks2_header() -> Vec<u8> {
    let mut header = vec![0u8; 16 * 1024];
    put(&mut header, 0, b"LUKS\xba\xbe");
    put_u16_be(&mut header, 6, 2);
    put_u64_be(&mut header, 8, 4096);
    put_u64_be(&mut header, 16, 42);
    put(&mut header, 24, b"hexcraft-test");
    put(&mut header, 72, b"sha256");
    for index in 0..64 {
        header[104 + index] = index as u8;
    }
    put(&mut header, 168, b"11111111-2222-3333-4444-555555555555");
    put(&mut header, 208, b"subq");
    put_u64_be(&mut header, 256, 0);
    put(&mut header, 4096, LUKS2_JSON.as_bytes());

    // The checksum is the last 64 bytes of the 4096-byte binary header and
    // covers the header with its own field zeroed.
    let digest = Algorithm::Sha256.raw(&header[..4096]);
    header[4032..4064].copy_from_slice(&digest);
    header
}

fn bitlocker_image(metadata_version: u16) -> Vec<u8> {
    const METADATA_OFFSET: usize = 0x1000;
    let mut boot = vec![0u8; 512];
    put(&mut boot, 0, &[0xEB, 0x58, 0x90]);
    put(&mut boot, 3, b"-FVE-FS-");
    put_u16_le(&mut boot, 11, 512);
    boot[13] = 8;
    put(&mut boot, 82, b"FAT32   ");
    put(&mut boot, 160, &uuid_bytes(0x40));
    put_u64_le(&mut boot, 176, METADATA_OFFSET as u64);
    boot[510] = 0x55;
    boot[511] = 0xAA;

    let mut metadata = vec![0u8; 4096];
    put(&mut metadata, 0, b"-FVE-FS-");
    put_u16_le(&mut metadata, 10, metadata_version);
    if metadata_version == 2 {
        put_u64_le(&mut metadata, 16, 8 * 1024 * 1024);
        put_u32_le(&mut metadata, 28, 16);
        put_u64_le(&mut metadata, 56, 0x2000);
    } else {
        // Vista keeps the 64-bit sector count in the boot sector.
        put_u64_le(&mut boot, 40, 4096);
    }

    let entry_offset = 64 + 48;
    let entry_size = 36usize;
    put_u32_le(&mut metadata, 64, (entry_offset + entry_size) as u32);
    put_u32_le(&mut metadata, 68, 1);
    put_u32_le(&mut metadata, 72, 48);
    put(&mut metadata, 80, &uuid_bytes(0x70));
    put_u32_le(&mut metadata, 100, 0x8005);

    // Volume Master Key entry with a recovery-password protector.
    put_u16_le(&mut metadata, entry_offset, entry_size as u16);
    put_u16_le(&mut metadata, entry_offset + 2, 0x0002);
    put_u16_le(&mut metadata, entry_offset + 4, 0x0008);
    put_u16_le(&mut metadata, entry_offset + 6, 1);
    put(&mut metadata, entry_offset + 8, &uuid_bytes(0x90));
    put_u16_le(&mut metadata, entry_offset + 34, 0x0800);

    let mut image = boot;
    image.resize(METADATA_OFFSET, 0);
    image.extend_from_slice(&metadata);
    image
}

fn apfs_volume(fs_flags: u64) -> Vec<u8> {
    let mut block = vec![0u8; 4096];
    put(&mut block, 32, b"APSB");
    put_u16_le(&mut block, 0x60, 1);
    put_u16_le(&mut block, 0x62, 0);
    put_u32_le(&mut block, 0x64, 1);
    put_u32_le(&mut block, 0x68, 3);
    put_u32_le(&mut block, 0x6c, 0x1234);
    put_u16_le(&mut block, 0x70, 1);
    put_u16_le(&mut block, 0x72, 32);
    put(&mut block, 0xF0, &uuid_bytes(0xAB));
    put_u64_le(&mut block, 0x108, fs_flags);
    put(&mut block, 0x2C0, b"Data");
    block
}

fn apfs_container() -> Vec<u8> {
    let mut block = vec![0u8; 4096];
    put(&mut block, 32, b"NXSB");
    put_u32_le(&mut block, 36, 4096);
    put_u64_le(&mut block, 40, 1024);
    put(&mut block, 72, &uuid_bytes(0xCD));
    block
}

fn corestorage_header(encryption_method: u32) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    put_u32_le(&mut header, 4, 0xffff_ffff);
    put_u16_le(&mut header, 8, 1);
    put_u16_le(&mut header, 10, 0x0010);
    put_u32_le(&mut header, 48, 512);
    put_u64_le(&mut header, 64, 500 * 1024 * 1024);
    put(&mut header, 88, b"CS");
    put_u32_le(&mut header, 90, 1);
    put_u16_le(&mut header, 94, 4);
    put_u32_le(&mut header, 96, 4096);
    put_u32_le(&mut header, 100, 4 * 1024 * 1024);
    put_u32_le(&mut header, 104, 1);
    put_u32_le(&mut header, 108, 65);
    put_u32_le(&mut header, 168, 16);
    put_u32_le(&mut header, 172, encryption_method);
    for index in 0..16 {
        header[176 + index] = 0xEE - index as u8;
    }
    put(&mut header, 304, &uuid_bytes(0x11));
    put(&mut header, 320, &uuid_bytes(0x22));
    header
}

// ---------------------------------------------------------------------------
// LUKS1 / LUKS2
// ---------------------------------------------------------------------------

#[test]
fn luks1_reports_header_and_keyslots() {
    let found = detect(&luks1_header());
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::Luks1);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.header_offset, 0);
    assert_eq!(info.cipher, "aes");
    assert_eq!(info.mode, "xts-plain64");
    assert_eq!(info.kdf, "pbkdf2-sha256");
    assert_eq!(field(info, "version"), "1");
    assert_eq!(field(info, "hash spec"), "sha256");
    assert_eq!(field(info, "payload offset (512-byte sectors)"), "4096");
    assert_eq!(field(info, "payload offset (bytes)"), "2097152");
    assert_eq!(field(info, "key bytes"), "32");
    assert_eq!(field(info, "mk digest iterations"), "100000");
    assert_eq!(field(info, "uuid"), "12345678-1234-1234-1234-123456789abc");
    assert_eq!(field(info, "keyslot 0 active"), "yes");
    assert_eq!(field(info, "keyslot 0 iterations"), "120000");
    assert_eq!(field(info, "keyslot 0 salt").len(), 64);
    assert_eq!(
        field(info, "keyslot 0 key material offset (512-byte sectors)"),
        "8"
    );
    assert_eq!(field(info, "keyslot 0 key material offset (bytes)"), "4096");
    assert_eq!(field(info, "keyslot 0 AF stripes"), "4000");
    assert_eq!(field(info, "keyslot 1 active"), "no");
    assert_eq!(field(info, "keyslot 1 iterations"), "5");
    assert!(info.field("keyslot 2 active").is_none());
    assert!(
        info.warnings
            .iter()
            .any(|warning| warning.contains("no decryption"))
    );
    assert!(info.describe().starts_with("LUKS1 at 0x00000000 (high)"));
    assert!(info.describe().contains("cipher=aes"));
}

#[test]
fn luks2_reports_binary_header_and_json_metadata() {
    let found = detect(&luks2_header());
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::Luks2);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.cipher, "aes");
    assert_eq!(info.mode, "xts-plain64");
    assert_eq!(info.kdf, "argon2id");
    assert_eq!(field(info, "version"), "2");
    assert_eq!(field(info, "header size"), "4096");
    assert_eq!(field(info, "sequence id"), "42");
    assert_eq!(field(info, "label"), "hexcraft-test");
    assert_eq!(field(info, "subsystem"), "subq");
    assert_eq!(field(info, "uuid"), "11111111-2222-3333-4444-555555555555");
    assert_eq!(field(info, "checksum algorithm"), "sha256");
    assert_eq!(field(info, "checksum"), "sha256 verified");
    assert_eq!(field(info, "keyslots"), "2");
    assert_eq!(field(info, "keyslot 0 kdf"), "argon2id");
    assert_eq!(field(info, "keyslot 0 kdf memory"), "65536");
    assert_eq!(field(info, "keyslot 0 kdf time"), "3");
    assert_eq!(field(info, "keyslot 0 key size"), "64");
    assert_eq!(field(info, "keyslot 0 area encryption"), "aes-xts-plain64");
    assert_eq!(field(info, "keyslot 1 kdf"), "pbkdf2");
    assert_eq!(field(info, "keyslot 1 kdf hash"), "sha256");
    assert_eq!(field(info, "keyslot 1 kdf iterations"), "500000");
    assert_eq!(field(info, "segment 0 encryption"), "aes-xts-plain64");
    assert_eq!(field(info, "segment 0 sector_size"), "512");
    assert_eq!(field(info, "config json_size"), "12288");
}

#[test]
fn luks2_checksum_mismatch_is_a_warning() {
    let mut header = luks2_header();
    header[4032] ^= 0xFF;
    let found = detect(&header);
    assert_eq!(found.len(), 1);
    assert_eq!(field(&found[0], "checksum"), "sha256 mismatch");
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("checksum does not match"))
    );
}

#[test]
fn luks2_unparseable_json_is_a_warning() {
    let mut header = luks2_header();
    put(&mut header, 4096, b"{not valid json");
    let found = detect(&header);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, EncryptionKind::Luks2);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("could not be parsed"))
    );
}

#[test]
fn truncated_luks_headers_are_never_high_confidence() {
    let header = luks1_header();
    for len in [0, 1, 5, 6, 7, 8, 20, 100, 208, 591] {
        let found = detect(&header[..len]);
        assert!(
            found.iter().all(|info| info.confidence != Confidence::High),
            "len {len}: {found:?}"
        );
    }
    let found = detect(&header);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].confidence, Confidence::High);

    let header = luks2_header();
    let found = detect(&header[..100]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, EncryptionKind::Luks2);
    assert_eq!(found[0].confidence, Confidence::Medium);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("extends past") || warning.contains("incomplete"))
    );
}

#[test]
fn luks_header_at_a_partition_offset_is_found() {
    let mut image = vec![0u8; 4096];
    image.extend_from_slice(&luks1_header());
    let found = detect(&image);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, EncryptionKind::Luks1);
    assert_eq!(found[0].header_offset, 4096);
}

// ---------------------------------------------------------------------------
// BitLocker
// ---------------------------------------------------------------------------

#[test]
fn bitlocker_boot_sector_and_metadata_are_reported() {
    let found = detect(&bitlocker_image(2));
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::BitLocker);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.header_offset, 0);
    assert_eq!(info.cipher, "AES");
    assert_eq!(info.mode, "XTS");
    assert_eq!(field(info, "boot sector signature"), "-FVE-FS-");
    assert_eq!(field(info, "bytes per sector"), "512");
    assert_eq!(field(info, "FVE metadata block 1 offset"), "0x1000");
    assert_eq!(field(info, "metadata block version"), "2");
    assert_eq!(field(info, "encrypted volume size (bytes)"), "8388608");
    assert_eq!(field(info, "volume header sectors"), "16");
    assert_eq!(field(info, "encryption method"), "0x8005 (AES-256-XTS)");
    assert_eq!(
        field(info, "volume identifier"),
        uuid_text(&uuid_bytes(0x70), true)
    );
    assert_eq!(
        field(info, "key protection 0"),
        "recovery password (0x0800)"
    );
    assert_eq!(field(info, "metadata entries"), "1");
}

#[test]
fn bitlocker_metadata_version_1_is_reported() {
    let found = detect(&bitlocker_image(1));
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::BitLocker);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(field(info, "metadata block version"), "1");
    assert_eq!(field(info, "volume size (bytes)"), "2097152");
}

#[test]
fn bitlocker_without_metadata_is_medium_confidence() {
    let image = bitlocker_image(2);
    let found = detect(&image[..100]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, EncryptionKind::BitLocker);
    assert_eq!(found[0].confidence, Confidence::Medium);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("no readable FVE metadata"))
    );
}

// ---------------------------------------------------------------------------
// APFS
// ---------------------------------------------------------------------------

#[test]
fn apfs_encrypted_volume_reports_flags_and_crypto_state() {
    // No APFS_FS_UNENCRYPTED bit, and the previously-locked bit set.
    let found = detect(&apfs_volume(0x0000_0004));
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::Apfs);
    assert_eq!(info.confidence, Confidence::High);
    assert!(field(info, "encrypted").starts_with("yes"));
    assert_eq!(field(info, "fs flags"), "0x0000000000000004");
    assert_eq!(field(info, "previously locked"), "yes");
    assert_eq!(field(info, "meta crypto version"), "1.0");
    assert_eq!(field(info, "persistent class"), "0x00000003");
    // The u16 at +0x72 is unused encryption-state padding, never a
    // reported key length (mirrors the filevault.rs assertion).
    assert_eq!(
        info.fields
            .iter()
            .find(|(key, _)| key == "key length")
            .map(|(_, value)| value.as_str()),
        None
    );
    assert_eq!(
        field(info, "volume uuid"),
        uuid_text(&uuid_bytes(0xAB), false)
    );
    assert_eq!(field(info, "volume name"), "Data");
    assert!(
        info.warnings
            .iter()
            .any(|warning| warning.contains("no decryption"))
    );
}

#[test]
fn apfs_unencrypted_volume_is_not_flagged() {
    let found = detect(&apfs_volume(0x0000_0001));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(field(&found[0], "encrypted").starts_with("no"));
}

#[test]
fn apfs_container_superblock_is_recognised_with_a_caveat() {
    let found = detect(&apfs_container());
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::Apfs);
    assert_eq!(info.confidence, Confidence::Medium);
    assert_eq!(field(info, "superblock"), "NXSB container");
    assert_eq!(field(info, "block size"), "4096");
    assert!(
        info.warnings
            .iter()
            .any(|warning| warning.contains("per-volume"))
    );
}

// ---------------------------------------------------------------------------
// FileVault / CoreStorage
// ---------------------------------------------------------------------------

#[test]
fn corestorage_aes_xts_header_is_filevault() {
    let found = detect(&corestorage_header(2));
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::FileVault);
    assert_eq!(info.confidence, Confidence::High);
    assert_eq!(info.cipher, "AES");
    assert_eq!(info.mode, "XTS");
    assert_eq!(field(info, "container"), "CoreStorage");
    assert_eq!(
        field(info, "filevault"),
        "FileVault 2 (CoreStorage AES-XTS)"
    );
    assert_eq!(field(info, "version"), "1");
    assert_eq!(field(info, "block type"), "0x0010");
    assert_eq!(field(info, "encryption method"), "2 (AES-XTS)");
    assert_eq!(field(info, "key data size"), "16");
    assert_eq!(
        field(info, "physical volume uuid"),
        uuid_text(&uuid_bytes(0x11), false)
    );
    assert_eq!(
        field(info, "logical volume group uuid"),
        uuid_text(&uuid_bytes(0x22), false)
    );
    // Key material is never printed.
    assert!(
        info.fields
            .iter()
            .all(|(_, value)| !value.contains("EEEDECEBEAE9E8E7"))
    );
}

#[test]
fn corestorage_without_encryption_stays_corestorage() {
    let found = detect(&corestorage_header(0));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, EncryptionKind::CoreStorage);
    assert_eq!(field(&found[0], "encryption method"), "0 (none)");
}

#[test]
fn corestorage_with_unexpected_version_is_medium_confidence() {
    let mut header = corestorage_header(2);
    put_u16_le(&mut header, 8, 9);
    let found = detect(&header);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].confidence, Confidence::Medium);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("not the documented value"))
    );
}

// ---------------------------------------------------------------------------
// VeraCrypt candidate and negative cases
// ---------------------------------------------------------------------------

#[test]
fn high_entropy_data_is_only_a_veracrypt_candidate() {
    let data = xorshift(8192, 0x1234_5678_9abc_def0);
    let found = detect(&data);
    assert_eq!(found.len(), 1, "{found:?}");
    let info = &found[0];
    assert_eq!(info.kind, EncryptionKind::VeraCryptCandidate);
    assert_eq!(info.confidence, Confidence::Low);
    assert!(info.cipher.is_empty());
    assert!(info.mode.is_empty());
    assert!(
        field(info, "entropy (bits per byte)")
            .parse::<f64>()
            .unwrap()
            > 7.5
    );
    assert_eq!(info.warnings.len(), 2);
    assert!(info.warnings[0].contains("No signature"));
    assert!(info.describe().contains("VeraCrypt/TrueCrypt candidate"));
}

#[test]
fn a_known_filesystem_signature_suppresses_the_candidate() {
    let mut data = xorshift(8192, 99);
    put(&mut data, 3, b"NTFS    ");
    assert!(detect(&data).is_empty());
}

#[test]
fn empty_and_short_inputs_find_nothing() {
    assert!(detect(&[]).is_empty());
    assert!(detect(&[0u8; 16]).is_empty());
    assert!(detect(&[0xFFu8; 64]).is_empty());
    assert!(detect(b"not an encrypted volume").is_empty());
}

#[test]
fn random_input_never_yields_a_high_confidence_hit() {
    for seed in 0..8u64 {
        let found = detect(&xorshift(4096, seed));
        assert!(
            found.iter().all(|info| info.confidence != Confidence::High),
            "seed {seed}: {found:?}"
        );
    }
}

#[test]
fn hostile_offsets_are_bounds_checked() {
    let mut image = bitlocker_image(2);
    put_u64_le(&mut image, 176, u64::MAX);
    put_u64_le(&mut image, 184, u64::MAX - 1);
    put_u64_le(&mut image, 192, 0x7fff_ffff_ffff_ffff);
    let found = detect(&image);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, EncryptionKind::BitLocker);
    assert_eq!(found[0].confidence, Confidence::Medium);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("outside the buffer"))
    );

    let mut header = luks2_header();
    put_u64_be(&mut header, 8, u64::MAX);
    let found = detect(&header);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, EncryptionKind::Luks2);
    assert!(
        found[0]
            .warnings
            .iter()
            .any(|warning| warning.contains("implausible"))
    );
}

#[test]
fn every_prefix_is_handled_without_panicking() {
    let headers = [
        luks1_header(),
        luks2_header(),
        bitlocker_image(2),
        apfs_volume(4),
        apfs_container(),
        corestorage_header(2),
    ];
    for header in &headers {
        let mut lengths: Vec<usize> = (0..header.len()).step_by(97).collect();
        for edge in [0, 3, 6, 8, 32, 88, 512, 4096, 16384, header.len()] {
            if edge <= header.len() {
                lengths.push(edge);
            }
        }
        for len in lengths {
            let _ = detect(&header[..len]);
        }
    }
}

#[test]
fn kinds_have_distinct_labels() {
    for (index, kind) in EncryptionKind::ALL.iter().enumerate() {
        assert!(!kind.label().is_empty());
        for other in &EncryptionKind::ALL[index + 1..] {
            assert_ne!(kind.label(), other.label());
        }
    }
}

// ---------------------------------------------------------------------------
// VeraCrypt unlock
// ---------------------------------------------------------------------------

fn veracrypt_header_bytes() -> Vec<u8> {
    use hexcraft::veracrypt::{
        HEADER_SIZE, MAGIC_VERA, MASTER_KEY_OFFSET, MASTER_KEY_SIZE, SALT_SIZE,
    };

    fn crc32_ieee(data: &[u8]) -> u32 {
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
    fn put_u16_be(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }
    fn put_u32_be(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn put_u64_be(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_be_bytes());
    }

    let key_material = [0x5Au8; MASTER_KEY_SIZE];
    let mut plain = vec![0u8; HEADER_SIZE - SALT_SIZE];
    plain[0..4].copy_from_slice(MAGIC_VERA);
    put_u16_be(&mut plain, 4, 5);
    put_u16_be(&mut plain, 6, 0x10b);
    put_u32_be(&mut plain, 8, crc32_ieee(&key_material));
    put_u64_be(&mut plain, 36, 1 << 20);
    put_u64_be(&mut plain, 44, 1 << 17);
    put_u64_be(&mut plain, 52, 1 << 19);
    put_u32_be(&mut plain, 64, 512);
    plain[MASTER_KEY_OFFSET..MASTER_KEY_OFFSET + MASTER_KEY_SIZE].copy_from_slice(&key_material);
    let header_crc = crc32_ieee(&plain[..188]);
    put_u32_be(&mut plain, 188, header_crc);
    plain
}

#[test]
fn unlock_veracrypt_finds_headers_at_known_offsets() {
    use hexcraft::luks::aes_xts_encrypt_with_tweak;
    use hexcraft::veracrypt::{
        HEADER_SIZE, HIDDEN_HEADER_OFFSET, SALT_SIZE, VeraCryptHash, derive_header_key,
    };

    let plain = veracrypt_header_bytes();
    let salt = [0x21u8; SALT_SIZE];
    let iterations = 200;
    let key = derive_header_key(b"pw", &salt, VeraCryptHash::Sha512, iterations).unwrap();
    let mut encrypted = plain;
    aes_xts_encrypt_with_tweak(&key, &[0u8; 16], &mut encrypted).unwrap();
    let mut header = salt.to_vec();
    header.extend_from_slice(&encrypted);

    // Primary header at offset 0.
    let mut image = header.clone();
    image.resize(HEADER_SIZE * 2, 0);
    let (parsed, offset, hash) =
        detect_unlock(&image, b"pw", iterations).expect("primary header unlocks");
    assert_eq!(offset, 0);
    assert_eq!(hash, VeraCryptHash::Sha512);
    assert!(parsed.is_veracrypt());

    // Hidden header at offset 64 KiB of a larger volume.
    let mut image = vec![0u8; HIDDEN_HEADER_OFFSET as usize];
    image.extend_from_slice(&header);
    image.resize(HIDDEN_HEADER_OFFSET as usize + HEADER_SIZE * 2, 0);
    let (_, offset, _) = detect_unlock(&image, b"pw", iterations).expect("hidden header unlocks");
    assert_eq!(offset, HIDDEN_HEADER_OFFSET);

    // Wrong password and too-short input find nothing.
    assert!(detect_unlock(&image, b"wrong", iterations).is_none());
    assert!(detect_unlock(&header[..10], b"pw", iterations).is_none());
}

fn detect_unlock(
    image: &[u8],
    password: &[u8],
    iterations: u32,
) -> Option<(
    hexcraft::veracrypt::VeraCryptHeader,
    u64,
    hexcraft::veracrypt::VeraCryptHash,
)> {
    hexcraft::encryption::unlock_veracrypt(
        image,
        password,
        hexcraft::veracrypt::VeraCryptHash::Sha512,
        iterations,
        true,
    )
}

// ---------------------------------------------------------------------------
// Unified unlock dispatcher
// ---------------------------------------------------------------------------

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digit")
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// qpdf 11.9.0 output for a sample document, user password `user`, owner
/// password `owner` (rc4-40.pdf), the fixture tests/pdf.rs uses.
const UNLOCK_PDF_RC4_40: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c66616338396665313032
    3e202f5469746c65203c6538633139356630303238356436396363633231336636623e203e3e0a656e646f626a0a3320
    30206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f547970
    65202f4d65746164617461202f4c656e67746820313630203e3e0a73747265616d0a78e0ea6bef3505b5135255e9349c
    bd38c7afe255c654a2237c1b48cd5b8b4fd71957ce5991432322a584e36d90dc410301fd622faa76d05ece118b2257ab
    c51d1ac64ce790f48fd4affe19eb2281438624399186e72cb8672fa7b2e49ff75ee29f703255ce6240476aad16d7d0d1
    942771f04ae0fd3ca8ad2607cdc3bde0f1fdab596716a1b74116971c39e7642b8693e8a88ef6fc953a0ad6a024540ecc
    659d656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3461363737643261
    6663353034316266373339643e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c36653334303238316430386338366438663231
    323e202f54797065202f46696c6573706563202f5546203c36653334303238316430386338366438663231323e203e3e
    0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052
    202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c617465
    4465636f6465202f53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c
    65202f4c656e677468203237203e3e0a73747265616d0a2591fceffad9e072ef076314242ed966bb04cc7c8712bd4801
    1dda656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f
    6465202f4c656e677468203530203e3e0a73747265616d0ab3c24f651f66d534ce3334a07b822cd956b2858219bc0a25
    ba4ce07d8531634feb5ef8288537ac74fd9976ed344c856eb3d3656e6473747265616d0a656e646f626a0a3130203020
    6f626a0a3c3c202f46696c746572202f5374616e64617264202f4c656e677468203430202f4f203c3934653830393434
    313936363261373734343432666230373265336439663139653964313330656330396134643030363165373866653932
    30663761623632663e202f50202d34202f522032202f55203c6231663632353638396263613133353664313235343533
    63343363666137353063303239366235633237316330336631636333353966613635386134666132313e202f56203120
    3e3e0a656e646f626a0a787265660a302031310a303030303030303030302036353533352066200a3030303030303030
    3135203030303030206e200a30303030303030313134203030303030206e200a30303030303030313930203030303030
    206e200a30303030303030343531203030303030206e200a30303030303030353132203030303030206e200a30303030
    303030353731203030303030206e200a30303030303030363830203030303030206e200a303030303030303734332030
    30303030206e200a30303030303030383833203030303030206e200a30303030303031303033203030303030206e200a
    747261696c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f494420
    5b3c30303131323233333434353536363737383839396161626263636464656566663e3c343133626364353239386638
    33356639323761383430666331633566343362383e5d202f456e637279707420313020302052203e3e0a737461727478
    7265660a313231300a2525454f460a
";

/// A real Info-ZIP archive of [`UNLOCK_ZIP_PLAIN`], encrypted with the
/// password "hunter2" and written with a data descriptor.
const UNLOCK_ZIP_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c, 0x98, 0x96, 0x5d, 0x2f, 0xfa,
    0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x1c, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x09, 0x00, 0x03, 0x8c, 0xbb, 0x2a,
    0x6b, 0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04,
    0xe8, 0x03, 0x00, 0x00, 0x98, 0xd9, 0xc2, 0xa8, 0xf9, 0x67, 0xa4, 0xa3, 0x97, 0x1e, 0x7f, 0xd1,
    0xa1, 0x58, 0x63, 0x76, 0x89, 0x05, 0x32, 0x00, 0xfd, 0xf5, 0xb8, 0x9a, 0x71, 0xf8, 0xe5, 0x46,
    0x8d, 0x0b, 0x18, 0xe1, 0x7c, 0x86, 0x2e, 0x37, 0x89, 0xf9, 0x09, 0x60, 0x20, 0xc4, 0x28, 0x63,
    0x07, 0xbc, 0xce, 0x50, 0x4b, 0x07, 0x08, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x1e, 0x03, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c,
    0x98, 0x96, 0x5d, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a,
    0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb4, 0x81, 0x00, 0x00, 0x00,
    0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x05, 0x00, 0x03,
    0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04, 0xe8,
    0x03, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x50,
    0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const UNLOCK_ZIP_PLAIN: &[u8] = b"hexcraft zipcrypto fixture payload\n";

#[test]
fn unlock_rejects_empty_and_oversized_inputs() {
    assert_eq!(
        unlock(&[], &UnlockRequest::default()),
        Err(UnlockError::EmptyInput)
    );
    let mut request = UnlockRequest::new(b"pw".to_vec());
    request.options.max_input_bytes = 16;
    assert_eq!(
        unlock(&[0u8; 32], &request),
        Err(UnlockError::InputTooLarge {
            size: 32,
            limit: 16
        })
    );
    // The default cap admits real multi-hundred-MiB FileVault volumes
    // (the 512 MiB dfVFS CoreStorage image) while still bounding memory:
    // 1 GiB of input is held together with its decrypted copy.
    assert_eq!(MAX_UNLOCK_INPUT_BYTES, 1 << 30);
    assert_eq!(
        UnlockRequest::default().options.max_input_bytes,
        MAX_UNLOCK_INPUT_BYTES
    );
    assert_eq!(
        UnlockRequest::new(b"pw".to_vec()).options.max_input_bytes,
        MAX_UNLOCK_INPUT_BYTES
    );
}

#[test]
fn unlock_reports_unknown_containers() {
    assert_eq!(
        unlock(b"not an encrypted volume", &UnlockRequest::default()),
        Err(UnlockError::UnknownContainer)
    );
    // A short blob cannot hold a VeraCrypt header, so nothing is attempted.
    let data = xorshift(64, 7);
    assert_eq!(
        unlock(&data, &UnlockRequest::new(b"pw".to_vec())),
        Err(UnlockError::UnknownContainer)
    );
}

#[test]
fn unlock_truncated_signatures_are_typed_errors_not_panics() {
    let mut apfs = vec![0u8; 36];
    apfs[32..36].copy_from_slice(b"NXSB");
    let mut corestorage = vec![0u8; 512];
    corestorage[88..90].copy_from_slice(b"CS");
    let cases: Vec<(Vec<u8>, UnlockKind)> = vec![
        (b"LUKS\xba\xbe".to_vec(), UnlockKind::Luks),
        (b"\x00\x00\x00-FVE-FS-".to_vec(), UnlockKind::BitLocker),
        (hexcraft::ole::SIGNATURE.to_vec(), UnlockKind::Office),
        (b"PK\x03\x04".to_vec(), UnlockKind::Zip),
        (b"Rar!\x1a\x07\x00".to_vec(), UnlockKind::Rar),
        (b"EVF\x09\x0d\x0a\xff\x00".to_vec(), UnlockKind::Ewf),
        (apfs, UnlockKind::Apfs),
        (corestorage, UnlockKind::FileVault),
    ];
    for (sample, kind) in cases {
        match unlock(&sample, &UnlockRequest::new(b"pw".to_vec())) {
            Err(UnlockError::Corrupt { container, .. }) => assert_eq!(container, kind),
            other => panic!("{kind:?}: unexpected {other:?}"),
        }
    }
}

#[test]
fn unlock_reports_unencrypted_containers() {
    // A minimal empty ZIP: end-of-central-directory only.
    let mut empty_zip = b"PK\x05\x06".to_vec();
    empty_zip.extend_from_slice(&[0u8; 18]);
    assert_eq!(
        unlock(&empty_zip, &UnlockRequest::default()),
        Err(UnlockError::NotEncrypted {
            container: UnlockKind::Zip
        })
    );
    let plain_pdf =
        b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n";
    assert_eq!(
        unlock(plain_pdf, &UnlockRequest::new(b"pw".to_vec())),
        Err(UnlockError::NotEncrypted {
            container: UnlockKind::Pdf
        })
    );
}

#[test]
fn unlock_decrypts_a_pdf_with_the_password() {
    let pdf = unhex(UNLOCK_PDF_RC4_40);
    let unlocked = unlock(&pdf, &UnlockRequest::new(b"user".to_vec())).expect("the PDF unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Pdf);
    assert!(unlocked.detail.contains("PDF decrypted"));
    assert!(contains(
        &unlocked.data,
        b"BT /F1 12 Tf (Hello encrypted world) Tj ET"
    ));
    assert_eq!(
        unlock(&pdf, &UnlockRequest::new(b"not the password".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Pdf
        })
    );
}

#[test]
fn unlock_tries_the_password_list_in_order() {
    let pdf = unhex(UNLOCK_PDF_RC4_40);
    let mut request = UnlockRequest::new(b"wrong".to_vec());
    request.passwords = vec!["also wrong".to_string(), "user".to_string()];
    let unlocked = unlock(&pdf, &request).expect("the list unlocks the PDF");
    assert_eq!(unlocked.kind, UnlockKind::Pdf);

    // The single password is tried before the list.
    let mut request = UnlockRequest::new(b"user".to_vec());
    request.passwords = vec!["wrong".to_string()];
    assert!(unlock(&pdf, &request).is_ok());
}

#[test]
fn unlock_enforces_the_output_cap() {
    let pdf = unhex(UNLOCK_PDF_RC4_40);
    let mut request = UnlockRequest::new(b"user".to_vec());
    request.options.max_output_bytes = 1;
    match unlock(&pdf, &request) {
        Err(UnlockError::OutputTooLarge { size, limit: 1 }) => assert!(size > 1),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn unlock_decrypts_a_zip_entry() {
    let unlocked = unlock(UNLOCK_ZIP_ARCHIVE, &UnlockRequest::new(b"hunter2".to_vec()))
        .expect("the ZIP unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Zip);
    assert_eq!(unlocked.data, UNLOCK_ZIP_PLAIN);
    assert!(unlocked.detail.contains("secret.txt"));
    assert_eq!(
        unlock(UNLOCK_ZIP_ARCHIVE, &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Zip
        })
    );
}

#[test]
fn unlock_decrypts_an_encrypted_ewf_set() {
    use hexcraft::ewf::{EwfMetadata, EwfWriter};

    let data: Vec<u8> = (0..4096u32)
        .map(|index| index.wrapping_mul(7) as u8)
        .collect();
    let password = b"evidence-password";
    let mut writer = EwfWriter::new(EwfMetadata::default())
        .with_password(password)
        .expect("encryption accepted");
    writer.write(&data);
    let segments = writer.finish();
    assert_eq!(segments.len(), 1, "the image fits one segment");

    let unlocked =
        unlock(&segments[0], &UnlockRequest::new(password.to_vec())).expect("the EWF set unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Ewf);
    assert_eq!(unlocked.data, data);
    assert_eq!(
        unlock(&segments[0], &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Ewf
        })
    );
}

#[test]
fn unlock_falls_back_to_veracrypt_with_a_pim() {
    use hexcraft::luks::aes_xts_encrypt_with_tweak;
    use hexcraft::veracrypt::{
        Cascade, SALT_SIZE, VeraCryptHash, derive_header_key, header_iterations,
    };

    let pim = 1;
    let iterations = header_iterations(pim, false, false);
    let plain = veracrypt_header_bytes();
    let salt = [0x21u8; SALT_SIZE];
    let key = derive_header_key(b"pw", &salt, VeraCryptHash::Sha512, iterations).unwrap();
    let mut encrypted = plain;
    aes_xts_encrypt_with_tweak(&key, &[0u8; 16], &mut encrypted).unwrap();
    let mut image = salt.to_vec();
    image.extend_from_slice(&encrypted);
    image.resize(2 * 1024 * 1024, 0);

    let mut request = UnlockRequest::new(b"pw".to_vec());
    request.pim = pim;
    request.options.veracrypt_hashes = vec![VeraCryptHash::Sha512];
    request.options.veracrypt_cascades = vec![Cascade::AES];
    let unlocked = unlock(&image, &request).expect("the VeraCrypt header unlocks");
    assert_eq!(unlocked.kind, UnlockKind::VeraCrypt);
    assert_eq!(unlocked.data.len(), 256);
    assert!(unlocked.detail.contains("sha512"));
    assert!(unlocked.detail.contains("AES"));

    let mut wrong = request.clone();
    wrong.password = b"wrong".to_vec();
    assert_eq!(
        unlock(&image, &wrong),
        Err(UnlockError::NoMatch {
            container: UnlockKind::VeraCrypt
        })
    );
}

#[test]
fn unlock_caps_the_veracrypt_pim() {
    let request = UnlockRequest {
        pim: hexcraft::encryption::MAX_UNLOCK_PIM + 1,
        password: b"pw".to_vec(),
        ..UnlockRequest::default()
    };
    assert!(matches!(
        unlock(&[0u8; 1024], &request),
        Err(UnlockError::Unsupported {
            container: UnlockKind::VeraCrypt,
            ..
        })
    ));
}

#[test]
fn unlock_kinds_have_distinct_labels() {
    for (index, kind) in UnlockKind::ALL.iter().enumerate() {
        assert!(!kind.label().is_empty());
        for other in &UnlockKind::ALL[index + 1..] {
            assert_ne!(kind.label(), other.label());
        }
    }
}

// ---------------------------------------------------------------------------
// Encrypted Office fixture (a minimal OLE compound file)
// ---------------------------------------------------------------------------

use hexcraft::luks::Aes;
use hexcraft::ole::{ENDOFCHAIN, FATSECT, FREESECT, NOSTREAM, SIGNATURE};

const OLE_SECTOR: usize = 512;
const OLE_ENTRY: usize = 128;
const OLE_FAT_SECTOR: usize = 0;
const OLE_DIR_SECTOR: usize = 1;
const OLE_MINI_FAT_SECTOR: usize = 2;

fn ole_sector_offset(sector: usize) -> usize {
    OLE_SECTOR + sector * OLE_SECTOR
}

fn ole_dir_entry_offset(index: usize) -> usize {
    ole_sector_offset(OLE_DIR_SECTOR) + index * OLE_ENTRY
}

fn ole_fat_offset(sector: usize) -> usize {
    ole_sector_offset(OLE_FAT_SECTOR) + sector * 4
}

fn ole_put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn ole_put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn ole_put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn ole_write_dir_entry(
    file: &mut [u8],
    index: usize,
    name: &str,
    entry_type: u8,
    left: u32,
    right: u32,
    child: u32,
    start_sector: u32,
    size: u64,
) {
    let base = ole_dir_entry_offset(index);
    let units: Vec<u16> = name.encode_utf16().collect();
    for (i, unit) in units.iter().enumerate() {
        ole_put_u16(file, base + i * 2, *unit);
    }
    ole_put_u16(file, base + 0x40, ((units.len() + 1) * 2) as u16);
    file[base + 0x42] = entry_type;
    file[base + 0x43] = 1; // black
    ole_put_u32(file, base + 0x44, left);
    ole_put_u32(file, base + 0x48, right);
    ole_put_u32(file, base + 0x4C, child);
    ole_put_u32(file, base + 0x74, start_sector);
    ole_put_u64(file, base + 0x78, size);
}

enum OleStreamLocation {
    Mini { first: u32, sectors: u32 },
    Regular { first: u32, sectors: usize },
}

/// A version-3 compound file with `streams` at the root, in the mini stream
/// below the 4096-byte cutoff and in the FAT above it.
fn ole_build_compound(streams: &[(&str, Vec<u8>)]) -> Vec<u8> {
    assert!(
        streams.len() <= 3,
        "one directory sector holds four entries"
    );

    let mut mini_stream: Vec<u8> = Vec::new();
    let mut locations = Vec::new();
    for (_, data) in streams {
        if data.len() < 4096 {
            let first = (mini_stream.len() / 64) as u32;
            let sectors = data.len().div_ceil(64) as u32;
            mini_stream.extend_from_slice(data);
            mini_stream.resize(mini_stream.len().div_ceil(64) * 64, 0);
            locations.push(OleStreamLocation::Mini { first, sectors });
        } else {
            locations.push(OleStreamLocation::Regular {
                first: 0,
                sectors: data.len().div_ceil(OLE_SECTOR),
            });
        }
    }
    let mini_stream_sectors = mini_stream.len().div_ceil(OLE_SECTOR);
    let mini_stream_start = OLE_MINI_FAT_SECTOR + 1;
    let mut next_sector = mini_stream_start + mini_stream_sectors;
    for location in &mut locations {
        if let OleStreamLocation::Regular { first, sectors } = location {
            *first = next_sector as u32;
            next_sector += *sectors;
        }
    }
    let total_sectors = next_sector;
    assert!(
        total_sectors <= OLE_SECTOR / 4,
        "one FAT sector holds every chain"
    );
    let mut file = vec![0u8; OLE_SECTOR + total_sectors * OLE_SECTOR];

    // Header.
    file[..8].copy_from_slice(&SIGNATURE);
    ole_put_u16(&mut file, 0x18, 0x3E);
    ole_put_u16(&mut file, 0x1A, 3);
    ole_put_u16(&mut file, 0x1C, 0xFFFE);
    ole_put_u16(&mut file, 0x1E, 9);
    ole_put_u16(&mut file, 0x20, 6);
    ole_put_u32(&mut file, 0x2C, 1);
    ole_put_u32(&mut file, 0x30, OLE_DIR_SECTOR as u32);
    ole_put_u32(&mut file, 0x38, 4096);
    ole_put_u32(&mut file, 0x3C, OLE_MINI_FAT_SECTOR as u32);
    ole_put_u32(&mut file, 0x40, 1);
    ole_put_u32(&mut file, 0x44, ENDOFCHAIN);
    ole_put_u32(&mut file, 0x48, 0);
    for i in 0..109 {
        ole_put_u32(&mut file, 0x4C + i * 4, FREESECT);
    }
    ole_put_u32(&mut file, 0x4C, OLE_FAT_SECTOR as u32);

    // FAT: the fixed sectors, the mini stream and every regular stream.
    for i in 0..OLE_SECTOR / 4 {
        ole_put_u32(
            &mut file,
            ole_sector_offset(OLE_FAT_SECTOR) + i * 4,
            FREESECT,
        );
    }
    ole_put_u32(&mut file, ole_fat_offset(OLE_FAT_SECTOR), FATSECT);
    ole_put_u32(&mut file, ole_fat_offset(OLE_DIR_SECTOR), ENDOFCHAIN);
    ole_put_u32(&mut file, ole_fat_offset(OLE_MINI_FAT_SECTOR), ENDOFCHAIN);
    for sector in 0..mini_stream_sectors {
        let index = mini_stream_start + sector;
        let next = if sector + 1 < mini_stream_sectors {
            (index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        ole_put_u32(&mut file, ole_fat_offset(index), next);
    }
    for (location, (_, data)) in locations.iter().zip(streams) {
        let OleStreamLocation::Regular { first, sectors } = location else {
            continue;
        };
        for sector in 0..*sectors {
            let index = *first as usize + sector;
            let next = if sector + 1 < *sectors {
                (index + 1) as u32
            } else {
                ENDOFCHAIN
            };
            ole_put_u32(&mut file, ole_fat_offset(index), next);
        }
        for (i, chunk) in data.chunks(OLE_SECTOR).enumerate() {
            let offset = ole_sector_offset(*first as usize + i);
            file[offset..offset + chunk.len()].copy_from_slice(chunk);
        }
    }

    // Mini FAT: one chain per mini stream.
    for i in 0..OLE_SECTOR / 4 {
        ole_put_u32(
            &mut file,
            ole_sector_offset(OLE_MINI_FAT_SECTOR) + i * 4,
            FREESECT,
        );
    }
    for location in &locations {
        let OleStreamLocation::Mini { first, sectors } = location else {
            continue;
        };
        for i in 0..*sectors {
            let next = if i + 1 < *sectors {
                *first + i + 1
            } else {
                ENDOFCHAIN
            };
            ole_put_u32(
                &mut file,
                ole_sector_offset(OLE_MINI_FAT_SECTOR) + (*first as usize + i as usize) * 4,
                next,
            );
        }
    }

    // Mini stream data (the root entry's data).
    let data_offset = ole_sector_offset(mini_stream_start);
    file[data_offset..data_offset + mini_stream.len()].copy_from_slice(&mini_stream);

    // Directory: the root with the streams as a right-sibling chain.
    let root_child = if streams.is_empty() { NOSTREAM } else { 1 };
    let root_start = if mini_stream.is_empty() {
        ENDOFCHAIN
    } else {
        mini_stream_start as u32
    };
    ole_write_dir_entry(
        &mut file,
        0,
        "Root Entry",
        5,
        NOSTREAM,
        NOSTREAM,
        root_child,
        root_start,
        mini_stream.len() as u64,
    );
    for (index, ((name, data), location)) in streams.iter().zip(&locations).enumerate() {
        let start = match location {
            OleStreamLocation::Mini { first, .. } => *first,
            OleStreamLocation::Regular { first, .. } => *first,
        };
        let right = if index + 1 < streams.len() {
            (index + 2) as u32
        } else {
            NOSTREAM
        };
        ole_write_dir_entry(
            &mut file,
            index + 1,
            name,
            2,
            NOSTREAM,
            right,
            NOSTREAM,
            start,
            data.len() as u64,
        );
    }
    file
}

const OLE_STANDARD_FLAGS: u32 = 0x24; // fCryptoAPI | fAES
const OLE_ALG_ID_HASH_SHA1: u32 = 0x8004;
const UNLOCK_OFFICE_PASSWORD: &str = "Password1234_";
const UNLOCK_OFFICE_SALT: &str = "e88266490c5bd1eebd2b4394e3f830ef";
const UNLOCK_OFFICE_KEY: &str = "40b13a71f90b966e375408f2d181a1aa";
const UNLOCK_OFFICE_VERIFIER: &str = "516f732e966fac17b1c5d7d8cc36c928";
const UNLOCK_OFFICE_VERIFIER_HASH: &str =
    "2b6168dabe2911ad2bd37c1746745c14d3cf1bb140a48f4e6f3d23880872b16a";

/// A Standard EncryptionInfo stream (MS-OFFCRYPTO 2.3.4.5).
fn standard_encryption_info(
    key_bits: u32,
    salt: &[u8],
    encrypted_verifier: &[u8],
    encrypted_verifier_hash: &[u8],
) -> Vec<u8> {
    let algorithm_id = match key_bits {
        192 => 0x660F,
        256 => 0x6610,
        _ => 0x660E,
    };
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&2u16.to_le_bytes());
    info.extend_from_slice(&OLE_STANDARD_FLAGS.to_le_bytes());
    info.extend_from_slice(&32u32.to_le_bytes());
    for value in [
        OLE_STANDARD_FLAGS,
        0,
        algorithm_id,
        OLE_ALG_ID_HASH_SHA1,
        key_bits,
        0x18,
        0,
        0,
    ] {
        info.extend_from_slice(&value.to_le_bytes());
    }
    info.extend_from_slice(&16u32.to_le_bytes());
    info.extend_from_slice(salt);
    info.extend_from_slice(encrypted_verifier);
    info.extend_from_slice(&20u32.to_le_bytes());
    info.extend_from_slice(encrypted_verifier_hash);
    info
}

/// AES-ECB encryption of `data`, zero-padded to whole blocks.
fn ecb_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = Aes::new(key).expect("valid AES key");
    let mut out = data.to_vec();
    out.resize(data.len().div_ceil(16) * 16, 0);
    for block in out.chunks_exact_mut(16) {
        cipher.encrypt_block(block.try_into().expect("16-byte chunk"));
    }
    out
}

/// A Standard-encrypted EncryptedPackage stream.
fn standard_encrypted_package(plaintext: &[u8], key: &[u8]) -> Vec<u8> {
    let mut package = (plaintext.len() as u64).to_le_bytes().to_vec();
    package.extend_from_slice(&ecb_encrypt(key, plaintext));
    package
}

#[test]
fn unlock_decrypts_an_encrypted_office_document() {
    let package = b"PK\x03\x04 a stand-in OOXML package payload";
    let key = unhex(UNLOCK_OFFICE_KEY);
    let info = standard_encryption_info(
        128,
        &unhex(UNLOCK_OFFICE_SALT),
        &unhex(UNLOCK_OFFICE_VERIFIER),
        &unhex(UNLOCK_OFFICE_VERIFIER_HASH),
    );
    let encrypted = standard_encrypted_package(package, &key);
    let compound = ole_build_compound(&[("EncryptionInfo", info), ("EncryptedPackage", encrypted)]);

    let unlocked = unlock(
        &compound,
        &UnlockRequest::new(UNLOCK_OFFICE_PASSWORD.as_bytes().to_vec()),
    )
    .expect("the Office document unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Office);
    assert_eq!(unlocked.data, package);
    assert!(unlocked.detail.contains("Standard"));
    assert_eq!(
        unlock(&compound, &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Office
        })
    );
}

// ---------------------------------------------------------------------------
// LUKS2 fixture (synthetic, with a real Argon2id keyslot)
// ---------------------------------------------------------------------------

use hexcraft::luks::{Argon2Variant, HashAlgorithm, aes_xts_encrypt, argon2, pbkdf2};

const SYNTHETIC_LUKS2_HEADER_SIZE: usize = 16 * 1024;
const SYNTHETIC_LUKS2_AREA_OFFSET: u64 = 32 * 1024;
const SYNTHETIC_LUKS2_PAYLOAD_OFFSET: u64 = 64 * 1024;
const SYNTHETIC_LUKS2_AREA_KEY_SIZE: usize = 32;
const SYNTHETIC_LUKS2_STRIPES: u32 = 8;
const SYNTHETIC_LUKS2_TIME: u64 = 2;
const SYNTHETIC_LUKS2_MEMORY_KIB: u64 = 64;
const SYNTHETIC_LUKS2_PARALLELISM: u64 = 1;
const SYNTHETIC_LUKS2_SALT: [u8; 16] = [0x5a; 16];
const SYNTHETIC_LUKS2_DIGEST_SALT: [u8; 16] = [0x77; 16];
const SYNTHETIC_LUKS2_PASSPHRASE: &[u8] = b"synthetic argon2id passphrase";
const SYNTHETIC_LUKS2_MASTER: [u8; 32] = [0x11; 32];

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        let value = (first << 16) | (second << 8) | third;
        output.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        output.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            ALPHABET[(value & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    output
}

fn test_diffuse(buffer: &mut [u8], hash: Algorithm) {
    let digest_size = hash.raw(&[]).len();
    let original = buffer.to_vec();
    let mut position = 0usize;
    let mut index = 0u32;
    while position < buffer.len() {
        let length = (buffer.len() - position).min(digest_size);
        let mut input = Vec::with_capacity(4 + length);
        input.extend_from_slice(&index.to_be_bytes());
        input.extend_from_slice(&original[position..position + length]);
        let digest = hash.raw(&input);
        buffer[position..position + length].copy_from_slice(&digest[..length]);
        position += length;
        index += 1;
    }
}

/// Split `key` into anti-forensic stripes, the inverse of the module's merge.
fn af_split(key: &[u8], stripes: u32, hash: Algorithm) -> Vec<u8> {
    assert!(stripes > 0);
    let key_len = key.len();
    let stripe_count = stripes as usize;
    let mut material = vec![0u8; key_len * stripe_count];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for byte in &mut material[..(stripe_count - 1) * key_len] {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = (state >> 32) as u8;
    }
    let mut buffer = vec![0u8; key_len];
    for stripe in 0..stripe_count - 1 {
        let start = stripe * key_len;
        for (accumulated, stored) in buffer.iter_mut().zip(&material[start..start + key_len]) {
            *accumulated ^= stored;
        }
        test_diffuse(&mut buffer, hash);
    }
    let last = (stripe_count - 1) * key_len;
    for index in 0..key_len {
        material[last + index] = key[index] ^ buffer[index];
    }
    material
}

fn synthetic_luks2_with(master: &[u8], segment_encryption: &str, area_encryption: &str) -> Vec<u8> {
    let area_key = argon2(
        Argon2Variant::Id,
        SYNTHETIC_LUKS2_PASSPHRASE,
        &SYNTHETIC_LUKS2_SALT,
        &[],
        &[],
        SYNTHETIC_LUKS2_TIME,
        SYNTHETIC_LUKS2_MEMORY_KIB,
        SYNTHETIC_LUKS2_PARALLELISM,
        SYNTHETIC_LUKS2_AREA_KEY_SIZE,
    )
    .expect("derive synthetic keyslot key");
    let material = af_split(master, SYNTHETIC_LUKS2_STRIPES, Algorithm::Sha256);
    let material_size = material.len().next_multiple_of(512);
    let mut area = vec![0u8; material_size];
    area[..material.len()].copy_from_slice(&material);
    if area_encryption == "aes-xts-plain64" {
        for (index, sector) in area.chunks_exact_mut(512).enumerate() {
            aes_xts_encrypt(&area_key, index as u64, sector).expect("encrypt keyslot material");
        }
    }

    let mut digest = [0u8; 32];
    pbkdf2(
        HashAlgorithm::Sha256,
        master,
        &SYNTHETIC_LUKS2_DIGEST_SALT,
        1000,
        &mut digest,
    )
    .expect("compute master-key digest");
    let template = r#"{
"keyslots":{"0":{"type":"luks2","key_size":@@MASTER_LEN@@,
"af":{"type":"luks1","stripes":8,"hash":"sha256"},
"area":{"type":"raw","offset":"32768","size":"@@AREA_SIZE@@","encryption":"@@AREA_ENCRYPTION@@","key_size":@@AREA_KEY_SIZE@@},
"kdf":{"type":"argon2id","time":2,"memory":64,"cpus":1,"salt":"@@KDF_SALT@@"}}},
"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":1000,"salt":"@@DIGEST_SALT@@","digest":"@@DIGEST@@"}},
"segments":{"0":{"type":"crypt","offset":"65536","size":"dynamic","iv_tweak":"0","encryption":"@@SEGMENT_ENCRYPTION@@","sector_size":512}},
"config":{"json_size":"12288","keyslots_size":"32768"}}"#;
    let json = template
        .replace("@@MASTER_LEN@@", &master.len().to_string())
        .replace("@@AREA_SIZE@@", &area.len().to_string())
        .replace("@@AREA_ENCRYPTION@@", area_encryption)
        .replace(
            "@@AREA_KEY_SIZE@@",
            &SYNTHETIC_LUKS2_AREA_KEY_SIZE.to_string(),
        )
        .replace("@@SEGMENT_ENCRYPTION@@", segment_encryption)
        .replace("@@KDF_SALT@@", &base64_encode(&SYNTHETIC_LUKS2_SALT))
        .replace(
            "@@DIGEST_SALT@@",
            &base64_encode(&SYNTHETIC_LUKS2_DIGEST_SALT),
        )
        .replace("@@DIGEST@@", &base64_encode(&digest));
    assert!(json.len() < SYNTHETIC_LUKS2_HEADER_SIZE - 4096);

    let mut image = vec![0u8; SYNTHETIC_LUKS2_PAYLOAD_OFFSET as usize + 4096];
    image[..6].copy_from_slice(b"LUKS\xba\xbe");
    image[6..8].copy_from_slice(&2u16.to_be_bytes());
    image[8..16].copy_from_slice(&(SYNTHETIC_LUKS2_HEADER_SIZE as u64).to_be_bytes());
    image[16..24].copy_from_slice(&1u64.to_be_bytes());
    image[72..78].copy_from_slice(b"sha256");
    image[4096..4096 + json.len()].copy_from_slice(json.as_bytes());
    image[SYNTHETIC_LUKS2_AREA_OFFSET as usize..SYNTHETIC_LUKS2_AREA_OFFSET as usize + area.len()]
        .copy_from_slice(&area);
    let checksum = 448;
    image[checksum..checksum + 64].fill(0);
    let digest = Algorithm::Sha256.raw(&image[..SYNTHETIC_LUKS2_HEADER_SIZE]);
    image[checksum..checksum + digest.len()].copy_from_slice(&digest);
    image
}

#[test]
fn unlock_recovers_a_luks2_volume_key() {
    let image = synthetic_luks2_with(
        &SYNTHETIC_LUKS2_MASTER,
        "aes-xts-plain64",
        "aes-xts-plain64",
    );
    let unlocked = unlock(
        &image,
        &UnlockRequest::new(SYNTHETIC_LUKS2_PASSPHRASE.to_vec()),
    )
    .expect("the LUKS2 volume unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Luks);
    assert_eq!(unlocked.data, SYNTHETIC_LUKS2_MASTER);
    assert!(unlocked.detail.contains("LUKS2 volume key"));
    assert_eq!(
        unlock(&image, &UnlockRequest::new(b"wrong passphrase".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Luks
        })
    );
}

// ---------------------------------------------------------------------------
// RAR5 fixture (a stored member encrypted with AES-256)
// ---------------------------------------------------------------------------

use hexcraft::luks::hmac;

fn rar_crc32(data: &[u8]) -> u32 {
    u32::from_be_bytes(Algorithm::Crc32.raw(data).try_into().unwrap())
}

fn push_vint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// A RAR5 block: CRC-32, size, then the content.
fn rar5_header_with_flags(
    head_type: u64,
    header_flags: u64,
    extra: &[u8],
    data_size: Option<u64>,
    fields: &[u8],
) -> Vec<u8> {
    let mut content = Vec::new();
    push_vint(&mut content, head_type);
    let mut flags = header_flags;
    if !extra.is_empty() {
        flags |= 0x0001;
    }
    if data_size.is_some() {
        flags |= 0x0002;
    }
    push_vint(&mut content, flags);
    if !extra.is_empty() {
        push_vint(&mut content, extra.len() as u64);
    }
    if let Some(size) = data_size {
        push_vint(&mut content, size);
    }
    content.extend_from_slice(fields);
    content.extend_from_slice(extra);

    let mut size_field = Vec::new();
    push_vint(&mut size_field, content.len() as u64);
    let mut covered = size_field.clone();
    covered.extend_from_slice(&content);

    let mut out = Vec::new();
    out.extend_from_slice(&rar_crc32(&covered).to_le_bytes());
    out.extend_from_slice(&size_field);
    out.extend_from_slice(&content);
    out
}

fn rar5_main() -> Vec<u8> {
    let mut fields = Vec::new();
    push_vint(&mut fields, 0);
    rar5_header_with_flags(1, 0, &[], None, &fields)
}

fn rar5_end() -> Vec<u8> {
    let mut fields = Vec::new();
    push_vint(&mut fields, 0);
    rar5_header_with_flags(5, 0, &[], None, &fields)
}

/// One record of the RAR5 extra area.
fn rar5_extra_record(record_type: u64, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    push_vint(&mut payload, record_type);
    payload.extend_from_slice(data);
    let mut out = Vec::new();
    push_vint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

struct Rar5FileSpec {
    name: String,
    data: Vec<u8>,
    unpacked: u64,
    method: u64,
    attributes: u64,
    host_os: u64,
    mtime: Option<u32>,
    extra: Vec<u8>,
    crc: Option<u32>,
    has_crc: bool,
}

impl Rar5FileSpec {
    fn file(name: &str, data: &[u8]) -> Self {
        Rar5FileSpec {
            name: name.to_string(),
            data: data.to_vec(),
            unpacked: data.len() as u64,
            method: 0,
            attributes: 0x20,
            host_os: 1,
            mtime: Some(1_700_000_000),
            extra: Vec::new(),
            crc: None,
            has_crc: true,
        }
    }
}

fn rar5_file_header(spec: &Rar5FileSpec) -> Vec<u8> {
    let mut fields = Vec::new();
    let mut file_flags = 0u64;
    if spec.mtime.is_some() {
        file_flags |= 0x0002;
    }
    if spec.has_crc {
        file_flags |= 0x0004;
    }
    push_vint(&mut fields, file_flags);
    push_vint(&mut fields, spec.unpacked);
    push_vint(&mut fields, spec.attributes);
    if let Some(mtime) = spec.mtime {
        fields.extend_from_slice(&mtime.to_le_bytes());
    }
    if spec.has_crc {
        let crc = spec.crc.unwrap_or_else(|| rar_crc32(&spec.data));
        fields.extend_from_slice(&crc.to_le_bytes());
    }
    push_vint(&mut fields, spec.method << 7);
    push_vint(&mut fields, spec.host_os);
    push_vint(&mut fields, spec.name.len() as u64);
    fields.extend_from_slice(spec.name.as_bytes());
    rar5_header_with_flags(2, 0, &spec.extra, Some(spec.data.len() as u64), &fields)
}

fn build_rar5(entries: &[Rar5FileSpec]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    out.extend_from_slice(&rar5_main());
    for spec in entries {
        out.extend_from_slice(&rar5_file_header(spec));
        out.extend_from_slice(&spec.data);
    }
    out.extend_from_slice(&rar5_end());
    out
}

/// Mirrors the RAR5 KDF: PBKDF2-HMAC-SHA256 for 2^kdf iterations, then two
/// 16-round continuations for the checksum key and the password check value.
fn rar5_fixture_key(password: &[u8], salt: &[u8; 16], kdf: u8) -> ([u8; 32], [u8; 32], [u8; 8]) {
    let mut salted = salt.to_vec();
    salted.extend_from_slice(&[0, 0, 0, 1]);
    let mut chain = hmac(HashAlgorithm::Sha256, password, &salted);
    let mut key = [0u8; 32];
    key.copy_from_slice(&chain);
    for _ in 1..(1u64 << kdf) {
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
    (key, hash_key, check)
}

/// A RAR5 member's encrypted data, encryption record and keyed CRC.
struct Rar5Encrypted {
    data: Vec<u8>,
    extra: Vec<u8>,
    crc: u32,
}

fn rar5_encrypt_fixture(
    password: &[u8],
    salt: [u8; 16],
    iv: [u8; 16],
    kdf: u8,
    plain: &[u8],
    unpacked_crc: u32,
) -> Rar5Encrypted {
    let (key, hash_key, check) = rar5_fixture_key(password, &salt, kdf);
    let data = encrypt_padded(&key, &iv, plain);

    let mut record = Vec::new();
    push_vint(&mut record, 0); // version
    push_vint(&mut record, 0x0003); // password check and tweaked checksums
    record.push(kdf);
    record.extend_from_slice(&salt);
    record.extend_from_slice(&iv);
    record.extend_from_slice(&check);
    record.extend_from_slice(&HashAlgorithm::Sha256.digest(&check)[..4]);

    let digest = hmac(
        HashAlgorithm::Sha256,
        &hash_key,
        &unpacked_crc.to_le_bytes(),
    );
    let mut crc = 0u32;
    for (index, byte) in digest.iter().enumerate() {
        crc ^= u32::from(*byte) << ((index & 3) * 8);
    }
    Rar5Encrypted {
        data,
        extra: rar5_extra_record(1, &record),
        crc,
    }
}

/// AES-CBC encryption with zero padding to a block boundary.
fn encrypt_padded(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(out.len().div_ceil(16) * 16, 0);
    Aes::new(key).unwrap().encrypt_cbc(iv, &mut out).unwrap();
    out
}

#[test]
fn unlock_decrypts_a_rar5_member() {
    let plain = b"RAR encrypted member payload";
    let encrypted = rar5_encrypt_fixture(
        b"rar-password",
        [0x11; 16],
        [0x22; 16],
        1,
        plain,
        rar_crc32(plain),
    );
    let mut spec = Rar5FileSpec::file("secret.bin", &encrypted.data);
    spec.unpacked = plain.len() as u64;
    spec.crc = Some(encrypted.crc);
    spec.extra = encrypted.extra;
    let archive = build_rar5(&[spec]);

    let unlocked = unlock(&archive, &UnlockRequest::new(b"rar-password".to_vec()))
        .expect("the RAR member decrypts");
    assert_eq!(unlocked.kind, UnlockKind::Rar);
    assert_eq!(unlocked.data, plain);
    assert_eq!(
        unlock(&archive, &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::Rar
        })
    );
}

// ---------------------------------------------------------------------------
// BitLocker fixture (synthetic FVE volume)
// ---------------------------------------------------------------------------

mod bitlocker_fixture {
    use super::*;
    use hexcraft::bitlocker::{aes_ccm_encrypt, distill_recovery_password, stretch_key};

    pub const SECTOR_SIZE: usize = 512;
    pub const METADATA_OFFSET: usize = 0x1000;
    pub const DATA_OFFSET: usize = 0x4000;
    pub const DATA_LEN: usize = 0x2000;
    const VOLUME_LEN: usize = 0x8000;
    const VOLUME_GUID: [u8; 16] = [
        0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0,
        0x01,
    ];

    pub fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| (index.wrapping_mul(37) ^ 0x5a) as u8)
            .collect()
    }

    fn sha256(data: &[u8]) -> [u8; 32] {
        HashAlgorithm::Sha256
            .digest(data)
            .try_into()
            .expect("32 bytes")
    }

    fn utf16le(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn metadata_entry(entry_type: u16, value_type: u16, payload: &[u8]) -> Vec<u8> {
        let size = 8 + payload.len();
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(&(size as u16).to_le_bytes());
        out.extend_from_slice(&entry_type.to_le_bytes());
        out.extend_from_slice(&value_type.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn key_envelope(method: u32, key: &[u8]) -> Vec<u8> {
        let size = 12 + key.len();
        let mut out = vec![0u8; 12];
        out[0..4].copy_from_slice(&(size as u32).to_le_bytes());
        out[4..6].copy_from_slice(&1u16.to_le_bytes());
        out[8..12].copy_from_slice(&method.to_le_bytes());
        out.extend_from_slice(key);
        out
    }

    fn ccm_entry(key: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
        let (ciphertext, tag) =
            aes_ccm_encrypt(key, nonce, &[], plaintext, 16).expect("ccm encrypt");
        let mut payload = Vec::with_capacity(12 + 16 + ciphertext.len());
        payload.extend_from_slice(nonce);
        payload.extend_from_slice(&tag);
        payload.extend_from_slice(&ciphertext);
        metadata_entry(0, 0x0005, &payload)
    }

    fn stretch_entry(salt: &[u8; 16], nested: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x1000u32.to_le_bytes());
        payload.extend_from_slice(salt);
        payload.extend_from_slice(nested);
        metadata_entry(0, 0x0003, &payload)
    }

    fn vmk_entry(protection: u16, nested: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&VOLUME_GUID);
        payload.extend_from_slice(&[0u8; 8]); // modification time
        payload.extend_from_slice(&[0u8; 2]); // unknown
        payload.extend_from_slice(&protection.to_le_bytes());
        payload.extend_from_slice(nested);
        metadata_entry(0x0002, 0x0008, &payload)
    }

    fn description_entry(text: &str) -> Vec<u8> {
        metadata_entry(0x0007, 0x0002, &utf16le(text))
    }

    /// What protects the VMK of a synthetic volume.
    #[derive(Clone)]
    pub enum Protector {
        Recovery { password: String, salt: [u8; 16] },
        ClearKey { key: Vec<u8> },
    }

    impl Protector {
        fn protection(&self) -> u16 {
            match self {
                Protector::Recovery { .. } => 0x0800,
                Protector::ClearKey { .. } => 0x0000,
            }
        }
    }

    pub struct VolumeSpec {
        pub method: u16,
        pub protectors: Vec<Protector>,
    }

    /// The VMK shared by every protector of a synthetic volume.
    const TEST_VMK: [u8; 32] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
        0xe1, 0xf0,
    ];

    /// FVEK of an XTS method (32 bytes for AES-128-XTS, 64 for AES-256-XTS).
    fn test_fvek(method: u16) -> Vec<u8> {
        let len = match method {
            0x8004 => 32,
            0x8005 => 64,
            other => panic!("unsupported test method 0x{other:04x}"),
        };
        (0..len)
            .map(|index| (index as u8).wrapping_mul(11).wrapping_add(3))
            .collect()
    }

    pub fn build_volume(spec: &VolumeSpec) -> Vec<u8> {
        let mut volume = vec![0u8; VOLUME_LEN];

        // Boot sector.
        volume[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        volume[3..11].copy_from_slice(b"-FVE-FS-");
        volume[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        volume[13] = 8; // sectors per cluster
        volume[160..176].copy_from_slice(&VOLUME_GUID);
        volume[176..184].copy_from_slice(&(METADATA_OFFSET as u64).to_le_bytes());
        volume[510..512].copy_from_slice(&[0x55, 0xaa]);

        let fvek = test_fvek(spec.method);
        let plaintext = pattern(DATA_LEN);
        volume[DATA_OFFSET..DATA_OFFSET + DATA_LEN].copy_from_slice(&plaintext);
        for sector in 0..(DATA_LEN / SECTOR_SIZE) {
            let start = DATA_OFFSET + sector * SECTOR_SIZE;
            let absolute_sector = (start / SECTOR_SIZE) as u64;
            aes_xts_encrypt(
                &fvek,
                absolute_sector,
                &mut volume[start..start + SECTOR_SIZE],
            )
            .expect("xts encrypt");
        }

        // Metadata entries.
        let mut entries = Vec::new();
        entries.extend(description_entry("Synthetic BitLocker volume"));
        for (index, protector) in spec.protectors.iter().enumerate() {
            let nonce: [u8; 12] = core::array::from_fn(|position| (index * 16 + position) as u8);
            let nested = match protector {
                Protector::Recovery { password, salt } => {
                    let distilled = distill_recovery_password(password).expect("valid recovery");
                    let password_hash = sha256(&distilled);
                    let stretched = stretch_key(&password_hash, salt);
                    let ccm = ccm_entry(&stretched, &nonce, &key_envelope(0x2000, &TEST_VMK));
                    stretch_entry(salt, &ccm)
                }
                Protector::ClearKey { key } => {
                    let mut payload = Vec::new();
                    payload.extend_from_slice(&0x2000u32.to_le_bytes());
                    payload.extend_from_slice(key);
                    let mut nested = metadata_entry(0, 0x0001, &payload);
                    nested.extend(ccm_entry(key, &nonce, &key_envelope(0x2000, &TEST_VMK)));
                    nested
                }
            };
            entries.extend(vmk_entry(protector.protection(), &nested));
        }
        let fvek_ccm = ccm_entry(
            &TEST_VMK,
            &[0xaa; 12],
            &key_envelope(spec.method as u32, &fvek),
        );
        entries.extend(metadata_entry(0x0003, 0x0005, &fvek_ccm[8..]));

        // Metadata header and block.
        let metadata_size = 48 + entries.len();
        let mut block = vec![0u8; 64 + metadata_size];
        block[0..8].copy_from_slice(b"-FVE-FS-");
        block[8..10].copy_from_slice(&((metadata_size / 16) as u16).to_le_bytes());
        block[10..12].copy_from_slice(&2u16.to_le_bytes());
        block[12..14].copy_from_slice(&4u16.to_le_bytes());
        block[14..16].copy_from_slice(&4u16.to_le_bytes());
        block[16..24].copy_from_slice(&((VOLUME_LEN / SECTOR_SIZE) as u64).to_le_bytes());
        block[28..32].copy_from_slice(&16u32.to_le_bytes());
        block[32..40].copy_from_slice(&(METADATA_OFFSET as u64).to_le_bytes());
        block[64..68].copy_from_slice(&(metadata_size as u32).to_le_bytes());
        block[68..72].copy_from_slice(&1u32.to_le_bytes());
        block[72..76].copy_from_slice(&48u32.to_le_bytes());
        block[76..80].copy_from_slice(&(metadata_size as u32).to_le_bytes());
        block[80..96].copy_from_slice(&VOLUME_GUID);
        block[96..100].copy_from_slice(&7u32.to_le_bytes());
        block[100..102].copy_from_slice(&spec.method.to_le_bytes());
        block[102..104].copy_from_slice(&spec.method.to_le_bytes());
        block[104..112].copy_from_slice(&132_000_000_000_000_000u64.to_le_bytes());
        block[112..].copy_from_slice(&entries);

        volume[METADATA_OFFSET..METADATA_OFFSET + block.len()].copy_from_slice(&block);
        volume
    }
}

#[test]
fn unlock_decrypts_a_bitlocker_volume() {
    use bitlocker_fixture::{DATA_LEN, DATA_OFFSET, Protector, VolumeSpec, build_volume, pattern};

    let spec = VolumeSpec {
        method: 0x8005, // AES-256-XTS
        protectors: vec![Protector::Recovery {
            password: "471207-278498-422125-177177-561902-537405-468006-693451".to_string(),
            salt: [0x01; 16],
        }],
    };
    let volume = build_volume(&spec);

    let mut request =
        UnlockRequest::new(b"471207-278498-422125-177177-561902-537405-468006-693451".to_vec());
    request.options.data_offset = DATA_OFFSET as u64;
    request.options.max_output_bytes = DATA_LEN;
    let unlocked = unlock(&volume, &request).expect("the BitLocker volume unlocks");
    assert_eq!(unlocked.kind, UnlockKind::BitLocker);
    assert_eq!(unlocked.data, pattern(DATA_LEN));
    assert!(unlocked.detail.contains("unlocked"));
}

#[test]
fn unlock_bitlocker_with_clear_key_needs_no_password() {
    use bitlocker_fixture::{DATA_OFFSET, Protector, VolumeSpec, build_volume};

    let spec = VolumeSpec {
        method: 0x8004, // AES-128-XTS
        protectors: vec![Protector::ClearKey {
            key: vec![0x5a; 32],
        }],
    };
    let volume = build_volume(&spec);

    let mut request = UnlockRequest::default();
    request.options.data_offset = DATA_OFFSET as u64;
    request.options.max_output_bytes = 512;
    let unlocked = unlock(&volume, &request).expect("the clear key unlocks");
    assert_eq!(unlocked.kind, UnlockKind::BitLocker);
    assert_eq!(unlocked.data.len(), 512);
    assert!(unlocked.detail.contains("clear key"));
}

// ---------------------------------------------------------------------------
// FileVault / CoreStorage fixture
// ---------------------------------------------------------------------------

mod filevault_fixture {
    use super::*;
    use hexcraft::filevault::parse_uuid;
    use hexcraft::luks::{aes_key_wrap, pbkdf2_hmac_sha256};

    const BLOCK: usize = 4096;
    const SECTOR: usize = 512;
    const UNIT: usize = 8192;
    const METADATA_BLOCKS: usize = 4;
    const ENCRYPTED_METADATA_BLOCKS: usize = 6;
    const LV_BLOCKS: usize = 8;
    const LV_BYTES: usize = LV_BLOCKS * BLOCK;

    const KEY_DATA: [u8; 16] = [0x11; 16];
    const PV_UUID: [u8; 16] = [0x22; 16];
    const LVG_UUID: [u8; 16] = [0x23; 16];
    const SALT: [u8; 16] = [0x33; 16];
    const KEK: [u8; 16] = [0x44; 16];
    const VMK: [u8; 16] = [0x55; 16];
    const ITERATIONS: u32 = 1000;
    pub const PASSPHRASE: &[u8] = b"correct horse battery staple";
    const FAMILY: &str = "1F01CA34-5F6C-4123-AC0C-B0A256889DB2";
    const LV_UUID: &str = "420AF122-CF73-4A30-8B0A-A593A65FBEF5";

    /// Layout of the log-model variant, in 4096-byte blocks (mirroring the
    /// atlas-corestorage writer): four 16-block clear copies from block 1,
    /// the encrypted transaction log at [`LOG_PRIMARY_BLOCK`] and its copy
    /// at [`LOG_SECONDARY_BLOCK`], and the logical volume from block 130.
    pub const LOG_PRIMARY_BLOCK: usize = 65;
    pub const LOG_SECONDARY_BLOCK: usize = 97;
    pub const LOG_AREA_BLOCKS: usize = 32;
    const LOG_DATA_BLOCK: usize = 130;

    pub struct Synthetic {
        pub image: Vec<u8>,
        pub plaintext_lv: Vec<u8>,
    }

    fn passphrase_struct(wrapped_kek: &[u8], iterations: u32) -> Vec<u8> {
        let mut data = vec![0u8; 284];
        data[0..4].copy_from_slice(&3u32.to_le_bytes());
        data[4..8].copy_from_slice(&16u32.to_le_bytes());
        data[8..24].copy_from_slice(&SALT);
        data[24..28].copy_from_slice(&16u32.to_le_bytes());
        data[28..32].copy_from_slice(&24u32.to_le_bytes());
        data[32..56].copy_from_slice(wrapped_kek);
        data[168..172].copy_from_slice(&iterations.to_le_bytes());
        data
    }

    fn wrapped_key_struct(wrapped_vmk: &[u8]) -> Vec<u8> {
        let mut data = vec![0u8; 256];
        data[0..4].copy_from_slice(&2u32.to_le_bytes());
        data[4..8].copy_from_slice(&24u32.to_le_bytes());
        data[8..32].copy_from_slice(wrapped_vmk);
        data
    }

    fn context_plist(passphrase: &[u8], vmk_struct: &[u8]) -> String {
        let passphrase = base64_encode(passphrase);
        let none = base64_encode(&wrapped_key_struct(&[0u8; 24]));
        let xts = base64_encode(vmk_struct);
        format!(
            "<dict>\
             <key>com.apple.corestorage.lvf.encryption.context</key>\
             <dict>\
             <key>CryptoUsers</key><array><dict>\
             <key>PassphraseWrappedKEKStruct</key><data>{passphrase}</data>\
             <key>KeyEncryptingKeyIdent</key><string>KEK-IDENT-1</string>\
             <key>UserType</key><integer>268435457</integer>\
             <key>PassphraseHint</key><string>synthetic hint</string>\
             </dict></array>\
             <key>WrappedVolumeKeys</key><array>\
             <dict>\
             <key>BlockAlgorithm</key><string>None</string>\
             <key>KEKWrappedVolumeKeyStruct</key><data>{none}</data>\
             <key>KeyEncryptingKeyIdent</key><string>none</string>\
             <key>VolumeKeyIndex</key><integer>0</integer>\
             </dict>\
             <dict>\
             <key>BlockAlgorithm</key><string>AES-XTS</string>\
             <key>KEKWrappedVolumeKeyStruct</key><data>{xts}</data>\
             <key>KeyEncryptingKeyIdent</key><string>KEK-IDENT-1</string>\
             <key>VolumeKeyIdent</key><string>VOLUME-KEY-1</string>\
             <key>VolumeKeyIndex</key><integer>1</integer>\
             </dict>\
             </array>\
             <key>ConversionInfo</key>\
             <dict><key>ConversionStatus</key><string>Complete</string></dict>\
             </dict>\
             <key>com.apple.corestorage.lvf.uuid</key><string>{FAMILY}</string>\
             <key>com.apple.corestorage.lvf.sequence</key><integer>2</integer>\
             </dict>"
        )
    }

    fn family_plist() -> String {
        format!(
            "<dict>\
             <key>com.apple.corestorage.lv.familyUUID</key><string>{FAMILY}</string>\
             <key>com.apple.corestorage.lv.groupUUID</key><string>ACC53457-40D1-417C-958A-DC6A04CFCBBB</string>\
             <key>com.apple.corestorage.lv.name</key><string>SyntheticLV</string>\
             <key>com.apple.corestorage.lv.size</key><integer>{LV_BYTES}</integer>\
             <key>com.apple.corestorage.lv.uuid</key><string>{LV_UUID}</string>\
             <key>com.apple.corestorage.lv.sequence</key><integer>5</integer>\
             </dict>"
        )
    }

    fn block_header(block: &mut [u8], block_type: u16, object_id: u64, tx: u64) {
        block[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        block[8..10].copy_from_slice(&1u16.to_le_bytes());
        block[10..12].copy_from_slice(&block_type.to_le_bytes());
        block[16..24].copy_from_slice(&tx.to_le_bytes());
        block[24..32].copy_from_slice(&object_id.to_le_bytes());
        block[32..40].copy_from_slice(&object_id.to_le_bytes());
        block[48..52].copy_from_slice(&(UNIT as u32).to_le_bytes());
    }

    pub fn build_image() -> Synthetic {
        let mut image =
            vec![0u8; (1 + METADATA_BLOCKS + ENCRYPTED_METADATA_BLOCKS + LV_BLOCKS) * BLOCK];
        let metadata_offset = BLOCK;
        let encrypted_offset = (1 + METADATA_BLOCKS) * BLOCK;
        let lv_offset = (1 + METADATA_BLOCKS + ENCRYPTED_METADATA_BLOCKS) * BLOCK;

        // 512-byte CoreStorage physical-volume header.
        let image_len = image.len() as u64;
        let header = &mut image[..512];
        header[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        header[8..10].copy_from_slice(&1u16.to_le_bytes());
        header[10..12].copy_from_slice(&0x0010u16.to_le_bytes());
        header[48..52].copy_from_slice(&(SECTOR as u32).to_le_bytes());
        header[64..72].copy_from_slice(&image_len.to_le_bytes());
        header[88..90].copy_from_slice(b"CS");
        header[90..94].copy_from_slice(&1u32.to_le_bytes());
        header[94..96].copy_from_slice(&4u16.to_le_bytes());
        header[96..100].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        header[100..104].copy_from_slice(&((METADATA_BLOCKS * BLOCK) as u32).to_le_bytes());
        header[104..112].copy_from_slice(&1u64.to_le_bytes());
        header[168..172].copy_from_slice(&16u32.to_le_bytes());
        header[172..176].copy_from_slice(&2u32.to_le_bytes());
        header[176..192].copy_from_slice(&KEY_DATA);
        header[304..320].copy_from_slice(&PV_UUID);
        header[320..336].copy_from_slice(&LVG_UUID);
        let header_crc = cs_block_crc(&header[8..512]);
        header[0..4].copy_from_slice(&header_crc.to_le_bytes());

        // Plaintext metadata: a 0x0011 pointer block whose volume-group
        // descriptor points at the encrypted metadata.
        let metadata = &mut image[metadata_offset..metadata_offset + METADATA_BLOCKS * BLOCK];
        block_header(metadata, 0x0011, 0x100, 7);
        metadata[64..68].copy_from_slice(&((METADATA_BLOCKS * BLOCK) as u32).to_le_bytes());
        let descriptor = 2 * BLOCK;
        metadata[64 + 156..64 + 160].copy_from_slice(&(descriptor as u32).to_le_bytes());
        metadata[descriptor..descriptor + 8].copy_from_slice(&1u64.to_le_bytes()); // encrypted
        metadata[descriptor + 8..descriptor + 16]
            .copy_from_slice(&(ENCRYPTED_METADATA_BLOCKS as u64).to_le_bytes());
        let primary = ((1 + METADATA_BLOCKS) as u64) | (0x1234u64 << 48);
        metadata[descriptor + 32..descriptor + 40].copy_from_slice(&primary.to_le_bytes());
        seal_log_block(&mut metadata[..UNIT]);

        // Keys of the synthetic hierarchy.
        let mut passphrase_key = [0u8; 16];
        pbkdf2_hmac_sha256(PASSPHRASE, &SALT, ITERATIONS, &mut passphrase_key).unwrap();
        let wrapped_kek = aes_key_wrap(&passphrase_key, &KEK).unwrap();
        let wrapped_vmk = aes_key_wrap(&KEK, &VMK).unwrap();

        // Encrypted metadata: 0x0019 (context plist), 0x001a (family UUID),
        // 0x0305 (segment map).
        let context = context_plist(
            &passphrase_struct(&wrapped_kek, ITERATIONS),
            &wrapped_key_struct(&wrapped_vmk),
        );
        let family = family_plist();

        let mut units = vec![0u8; ENCRYPTED_METADATA_BLOCKS * BLOCK];
        {
            let block = &mut units[..UNIT];
            block_header(block, 0x0019, 1, 1);
            // Payload-relative field group (absolute 104..120); the size
            // field at 48 stays 8192 so the block checksum validates.
            let data_offset = 144usize;
            block[104..108].copy_from_slice(&(context.len() as u32).to_le_bytes());
            block[108..112].copy_from_slice(&(context.len() as u32).to_le_bytes());
            block[112..116].copy_from_slice(&(data_offset as u32).to_le_bytes());
            block[116..120].copy_from_slice(&(context.len() as u32).to_le_bytes());
            block[data_offset..data_offset + context.len()].copy_from_slice(context.as_bytes());
            seal_log_block(block);
        }
        {
            let block = &mut units[UNIT..2 * UNIT];
            block_header(block, 0x001a, 2, 1);
            let data_offset = 192usize;
            block[128..132].copy_from_slice(&(data_offset as u32).to_le_bytes());
            block[132..136].copy_from_slice(&(family.len() as u32).to_le_bytes());
            block[data_offset..data_offset + family.len()].copy_from_slice(family.as_bytes());
            seal_log_block(block);
        }
        {
            let block = &mut units[2 * UNIT..3 * UNIT];
            block_header(block, 0x0305, 3, 1);
            block[64..68].copy_from_slice(&2u32.to_le_bytes());
            for (index, (logical, physical)) in [(0u64, 4 + 7u64), (4, 4 + 11)].iter().enumerate() {
                let entry = 64 + 8 + index * 40;
                block[entry + 8..entry + 16].copy_from_slice(&logical.to_le_bytes());
                block[entry + 16..entry + 20].copy_from_slice(&4u32.to_le_bytes());
                block[entry + 32..entry + 40].copy_from_slice(&physical.to_le_bytes());
            }
            seal_log_block(block);
        }

        // AES-XTS encrypt the metadata with key data + PV identifier.
        let mut metadata_key = [0u8; 32];
        metadata_key[..16].copy_from_slice(&KEY_DATA);
        metadata_key[16..].copy_from_slice(&PV_UUID);
        for (index, unit) in units.chunks_mut(UNIT).enumerate() {
            aes_xts_encrypt(&metadata_key, index as u64, unit).unwrap();
        }
        image[encrypted_offset..encrypted_offset + units.len()].copy_from_slice(&units);

        // Logical-volume plaintext and its AES-XTS ciphertext.
        let plaintext_lv: Vec<u8> = (0..LV_BYTES).map(|index| (index % 251) as u8).collect();
        let family_uuid = parse_uuid(FAMILY).unwrap();
        let mut tweak_input = [0u8; 32];
        tweak_input[..16].copy_from_slice(&VMK);
        tweak_input[16..].copy_from_slice(&family_uuid);
        let digest = HashAlgorithm::Sha256.digest(&tweak_input);
        let mut tweak_key = [0u8; 16];
        tweak_key.copy_from_slice(&digest[..16]);
        let mut lv_key = [0u8; 32];
        lv_key[..16].copy_from_slice(&VMK);
        lv_key[16..].copy_from_slice(&tweak_key);
        let mut ciphertext = plaintext_lv.clone();
        for (index, sector) in ciphertext.chunks_mut(SECTOR).enumerate() {
            aes_xts_encrypt(&lv_key, index as u64, sector).unwrap();
        }
        image[lv_offset..lv_offset + ciphertext.len()].copy_from_slice(&ciphertext);

        Synthetic {
            image,
            plaintext_lv,
        }
    }

    /// CRC-32C as CoreStorage block checksums use it: reflected, initial
    /// value `0xffffffff`, no final inversion.
    fn cs_block_crc(data: &[u8]) -> u32 {
        const TABLE: [u32; 256] = {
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
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc = (crc >> 8) ^ TABLE[((crc ^ u32::from(byte)) & 0xff) as usize];
        }
        crc
    }

    fn seal_log_block(block: &mut [u8]) {
        let size = u32::from_le_bytes(block[48..52].try_into().unwrap()) as usize;
        let crc = cs_block_crc(&block[8..size]);
        block[0..4].copy_from_slice(&crc.to_le_bytes());
    }

    fn log_block(block_type: u16, tx: u64, oid: u64, index: u64, body: &[u8]) -> Vec<u8> {
        let mut block = vec![0u8; UNIT];
        block[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        block[8..10].copy_from_slice(&1u16.to_le_bytes());
        block[10..12].copy_from_slice(&block_type.to_le_bytes());
        block[16..24].copy_from_slice(&tx.to_le_bytes());
        block[24..32].copy_from_slice(&oid.to_le_bytes());
        block[32..40].copy_from_slice(&index.to_le_bytes());
        block[40..48].copy_from_slice(&oid.to_le_bytes());
        block[48..52].copy_from_slice(&(UNIT as u32).to_le_bytes());
        block[64..64 + body.len()].copy_from_slice(body);
        seal_log_block(&mut block);
        block
    }

    /// The same keys and plists as [`build_image`], in the transaction-log
    /// layout an independent writer produces: the physical-volume header
    /// names four clear copies whose first block is a commit block (with
    /// the volume-group descriptor in the copy's second unit) rather than a
    /// pointer block declaring the metadata size, and the encrypted
    /// metadata is a transaction log closed by its commit block.
    pub fn build_image_log_model() -> Synthetic {
        const COPY_BLOCKS: usize = 16;
        let copies: [u64; 4] = [1, 17, 33, 49];
        let mut image = vec![0u8; (LOG_DATA_BLOCK + LV_BLOCKS) * BLOCK];

        {
            let image_len = image.len() as u64;
            let header = &mut image[..512];
            header[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            header[8..10].copy_from_slice(&1u16.to_le_bytes());
            header[10..12].copy_from_slice(&0x0010u16.to_le_bytes());
            header[48..52].copy_from_slice(&(SECTOR as u32).to_le_bytes());
            header[64..72].copy_from_slice(&image_len.to_le_bytes());
            header[88..90].copy_from_slice(b"CS");
            header[90..94].copy_from_slice(&1u32.to_le_bytes());
            header[94..96].copy_from_slice(&4u16.to_le_bytes());
            header[96..100].copy_from_slice(&(BLOCK as u32).to_le_bytes());
            header[100..104].copy_from_slice(&((COPY_BLOCKS * BLOCK) as u32).to_le_bytes());
            for (index, copy) in copies.iter().enumerate() {
                let at = 104 + 8 * index;
                header[at..at + 8].copy_from_slice(&copy.to_le_bytes());
            }
            header[168..172].copy_from_slice(&16u32.to_le_bytes());
            header[172..176].copy_from_slice(&2u32.to_le_bytes());
            header[176..192].copy_from_slice(&KEY_DATA);
            header[304..320].copy_from_slice(&PV_UUID);
            header[320..336].copy_from_slice(&LVG_UUID);
            let crc = cs_block_crc(&header[8..512]);
            header[0..4].copy_from_slice(&crc.to_le_bytes());
        }

        // Keys of the synthetic hierarchy (as in build_image).
        let mut passphrase_key = [0u8; 16];
        pbkdf2_hmac_sha256(PASSPHRASE, &SALT, ITERATIONS, &mut passphrase_key).unwrap();
        let wrapped_kek = aes_key_wrap(&passphrase_key, &KEK).unwrap();
        let wrapped_vmk = aes_key_wrap(&KEK, &VMK).unwrap();
        let context = context_plist(
            &passphrase_struct(&wrapped_kek, ITERATIONS),
            &wrapped_key_struct(&wrapped_vmk),
        );
        let family = family_plist();

        // One transaction, tx 2, closed by its commit block.
        let tx = 2u64;
        let mut units: Vec<Vec<u8>> = Vec::new();
        units.push(log_block(0x0013, tx, 0, 0, &[]));
        let mut list = vec![0u8; 16];
        list[0..4].copy_from_slice(&1u32.to_le_bytes());
        list[8..16].copy_from_slice(&10u64.to_le_bytes());
        units.push(log_block(0x0105, tx, 2, 1, &list));
        let mut areas = vec![0u8; 56];
        areas[0..4].copy_from_slice(&1u32.to_le_bytes());
        areas[8..16].copy_from_slice(&(LOG_PRIMARY_BLOCK as u64).to_le_bytes());
        areas[16..24].copy_from_slice(&(LOG_AREA_BLOCKS as u64).to_le_bytes());
        areas[24..32].copy_from_slice(&0xffff_ffff_ffff_fffdu64.to_le_bytes());
        units.push(log_block(0x0405, tx, 7, 2, &areas));
        let mut segs = vec![0u8; 48];
        segs[0..4].copy_from_slice(&1u32.to_le_bytes());
        segs[24..28].copy_from_slice(&(LV_BLOCKS as u32).to_le_bytes());
        segs[40..48].copy_from_slice(&(LOG_DATA_BLOCK as u64).to_le_bytes());
        units.push(log_block(0x0305, tx, 8, 3, &segs));
        {
            // The 0x0019 field group is payload-relative (payload offset
            // 40 here); the plist data offset is absolute from the block.
            let mut body = vec![0u8; UNIT - 64];
            body[40..44].copy_from_slice(&(context.len() as u32).to_le_bytes());
            body[44..48].copy_from_slice(&(context.len() as u32).to_le_bytes());
            body[48..52].copy_from_slice(&944u32.to_le_bytes());
            body[52..56].copy_from_slice(&(context.len() as u32).to_le_bytes());
            let mut block = log_block(0x0019, tx, 10, 4, &body);
            block[944..944 + context.len()].copy_from_slice(context.as_bytes());
            seal_log_block(&mut block);
            units.push(block);
        }
        {
            let mut head = vec![0u8; 72];
            head[0..8].copy_from_slice(&10u64.to_le_bytes());
            head[8..16].copy_from_slice(&8u64.to_le_bytes());
            head[64..68].copy_from_slice(&184u32.to_le_bytes());
            head[68..72].copy_from_slice(&(family.len() as u32).to_le_bytes());
            let mut block = log_block(0x001a, tx, 11, 5, &head);
            block[184..184 + family.len()].copy_from_slice(family.as_bytes());
            seal_log_block(&mut block);
            units.push(block);
        }
        units.push(log_block(0x0011, tx, 0, 6, &[]));

        let mut metadata_key = [0u8; 32];
        metadata_key[..16].copy_from_slice(&KEY_DATA);
        metadata_key[16..].copy_from_slice(&PV_UUID);
        let mut area = vec![0u8; LOG_AREA_BLOCKS * BLOCK];
        for (index, unit) in units.iter().enumerate() {
            let mut encrypted = unit.clone();
            aes_xts_encrypt(&metadata_key, index as u64, &mut encrypted).unwrap();
            area[index * UNIT..(index + 1) * UNIT].copy_from_slice(&encrypted);
        }
        for first in [LOG_PRIMARY_BLOCK, LOG_SECONDARY_BLOCK] {
            let at = first * BLOCK;
            image[at..at + area.len()].copy_from_slice(&area);
        }

        // Clear copies: a commit block naming the transaction (the first
        // copy knows the newest, the rest the one before it) and the
        // volume-group descriptor at offset 8192 in the copy.
        for (index, first) in copies.iter().enumerate() {
            let copy_tx = if index == 0 { tx } else { tx - 1 };
            let mut body = vec![0u8; UNIT - 64];
            body[156..160].copy_from_slice(&(UNIT as u32).to_le_bytes());
            let commit = log_block(0x0011, copy_tx, 0, 0, &body);
            let at = *first as usize * BLOCK;
            image[at..at + UNIT].copy_from_slice(&commit);
            let descriptor = at + UNIT;
            image[descriptor..descriptor + 8].copy_from_slice(&1u64.to_le_bytes());
            image[descriptor + 8..descriptor + 16]
                .copy_from_slice(&(LOG_AREA_BLOCKS as u64).to_le_bytes());
            image[descriptor + 32..descriptor + 40]
                .copy_from_slice(&(LOG_PRIMARY_BLOCK as u64).to_le_bytes());
            image[descriptor + 40..descriptor + 48]
                .copy_from_slice(&(LOG_SECONDARY_BLOCK as u64).to_le_bytes());
        }

        // Logical-volume plaintext and its AES-XTS ciphertext.
        let plaintext_lv: Vec<u8> = (0..LV_BYTES).map(|index| (index % 251) as u8).collect();
        let family_uuid = parse_uuid(FAMILY).unwrap();
        let mut tweak_input = [0u8; 32];
        tweak_input[..16].copy_from_slice(&VMK);
        tweak_input[16..].copy_from_slice(&family_uuid);
        let digest = HashAlgorithm::Sha256.digest(&tweak_input);
        let mut tweak_key = [0u8; 16];
        tweak_key.copy_from_slice(&digest[..16]);
        let mut lv_key = [0u8; 32];
        lv_key[..16].copy_from_slice(&VMK);
        lv_key[16..].copy_from_slice(&tweak_key);
        let mut ciphertext = plaintext_lv.clone();
        for (index, sector) in ciphertext.chunks_mut(SECTOR).enumerate() {
            aes_xts_encrypt(&lv_key, index as u64, sector).unwrap();
        }
        let lv_offset = LOG_DATA_BLOCK * BLOCK;
        image[lv_offset..lv_offset + ciphertext.len()].copy_from_slice(&ciphertext);

        Synthetic {
            image,
            plaintext_lv,
        }
    }

    /// First clear copy of the strict-variant layout (block 1, four
    /// metadata blocks), so the pointer block is at `BLOCK`.
    pub const STRICT_VARIANT_COPY_BLOCK: usize = 1;
    /// Primary encrypted-metadata block of a single-copy strict variant.
    pub const STRICT_VARIANT_PRIMARY_BLOCK: usize = 5;
    /// SegmentSpec physical value meaning "this copy's logical-volume block".
    pub const OWN_LV_BLOCK: u64 = u64::MAX;

    pub struct SegmentSpec {
        pub logical: u64,
        pub blocks: u32,
        pub physical: u64,
        pub pv_index: u16,
    }

    impl SegmentSpec {
        pub const fn new(logical: u64, blocks: u32, physical: u64) -> Self {
            Self {
                logical,
                blocks,
                physical,
                pv_index: 0,
            }
        }
    }

    pub struct StrictCopySpec {
        pub tx: u64,
        pub vmk: [u8; 16],
        pub lv_fill: u8,
        /// One inner vector per 0x0305 block, in area order.
        pub segment_blocks: Vec<Vec<SegmentSpec>>,
    }

    impl StrictCopySpec {
        pub fn new(
            tx: u64,
            vmk: [u8; 16],
            lv_fill: u8,
            segment_blocks: Vec<Vec<SegmentSpec>>,
        ) -> Self {
            Self {
                tx,
                vmk,
                lv_fill,
                segment_blocks,
            }
        }
    }

    /// A strict-layout image with one clear copy per spec (four blocks
    /// each, descriptor in the second unit), a sealed pointer block and
    /// sealed encrypted units (context, family, then one unit per
    /// segment block) per copy. With `with_secondary`, every primary
    /// area is duplicated into a secondary area named second in its
    /// descriptor. `plaintext_lv` is the plaintext of the copy with
    /// the highest transaction id.
    pub fn build_image_strict_variant(
        copies: &[StrictCopySpec],
        with_secondary: bool,
    ) -> Synthetic {
        assert!(!copies.is_empty(), "at least one strict copy");
        const METADATA_BLOCKS_VARIANT: usize = 4;
        let area_blocks = |copy: &StrictCopySpec| (2 + copy.segment_blocks.len()) * 2;
        let mut copy_blocks: Vec<usize> = Vec::new();
        let mut cursor = 1usize;
        for _ in copies {
            copy_blocks.push(cursor);
            cursor += METADATA_BLOCKS_VARIANT;
        }
        let mut primary_blocks: Vec<usize> = Vec::new();
        for copy in copies {
            primary_blocks.push(cursor);
            cursor += area_blocks(copy);
        }
        let mut secondary_blocks = vec![0usize; copies.len()];
        if with_secondary {
            for (index, copy) in copies.iter().enumerate() {
                secondary_blocks[index] = cursor;
                cursor += area_blocks(copy);
            }
        }
        let mut lv_blocks: Vec<usize> = Vec::new();
        for _ in copies {
            lv_blocks.push(cursor);
            cursor += LV_BLOCKS;
        }
        let mut image = vec![0u8; cursor * BLOCK];

        {
            let image_len = image.len() as u64;
            let header = &mut image[..512];
            header[4..8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
            header[8..10].copy_from_slice(&1u16.to_le_bytes());
            header[10..12].copy_from_slice(&0x0010u16.to_le_bytes());
            header[48..52].copy_from_slice(&(SECTOR as u32).to_le_bytes());
            header[64..72].copy_from_slice(&image_len.to_le_bytes());
            header[88..90].copy_from_slice(b"CS");
            header[90..94].copy_from_slice(&1u32.to_le_bytes());
            header[94..96].copy_from_slice(&4u16.to_le_bytes());
            header[96..100].copy_from_slice(&(BLOCK as u32).to_le_bytes());
            header[100..104]
                .copy_from_slice(&((METADATA_BLOCKS_VARIANT * BLOCK) as u32).to_le_bytes());
            for (index, copy_block) in copy_blocks.iter().enumerate() {
                let at = 104 + 8 * index;
                header[at..at + 8].copy_from_slice(&(*copy_block as u64).to_le_bytes());
            }
            header[168..172].copy_from_slice(&16u32.to_le_bytes());
            header[172..176].copy_from_slice(&2u32.to_le_bytes());
            header[176..192].copy_from_slice(&KEY_DATA);
            header[304..320].copy_from_slice(&PV_UUID);
            header[320..336].copy_from_slice(&LVG_UUID);
            let header_crc = cs_block_crc(&header[8..512]);
            header[0..4].copy_from_slice(&header_crc.to_le_bytes());
        }

        let mut passphrase_key = [0u8; 16];
        pbkdf2_hmac_sha256(PASSPHRASE, &SALT, ITERATIONS, &mut passphrase_key).unwrap();
        let wrapped_kek = aes_key_wrap(&passphrase_key, &KEK).unwrap();
        let family = family_plist();
        let family_uuid = parse_uuid(FAMILY).unwrap();
        let metadata_size = METADATA_BLOCKS_VARIANT * BLOCK;
        let mut plaintexts: Vec<Vec<u8>> = Vec::new();

        for (index, copy) in copies.iter().enumerate() {
            let copy_offset = copy_blocks[index] * BLOCK;
            {
                let metadata = &mut image[copy_offset..copy_offset + metadata_size];
                block_header(metadata, 0x0011, 0x100, copy.tx);
                metadata[64..68].copy_from_slice(&(metadata_size as u32).to_le_bytes());
                metadata[64 + 156..64 + 160].copy_from_slice(&(UNIT as u32).to_le_bytes());
                let descriptor = UNIT;
                metadata[descriptor..descriptor + 8].copy_from_slice(&1u64.to_le_bytes());
                metadata[descriptor + 8..descriptor + 16]
                    .copy_from_slice(&(area_blocks(copy) as u64).to_le_bytes());
                metadata[descriptor + 32..descriptor + 40]
                    .copy_from_slice(&(primary_blocks[index] as u64).to_le_bytes());
                metadata[descriptor + 40..descriptor + 48]
                    .copy_from_slice(&(secondary_blocks[index] as u64).to_le_bytes());
                seal_log_block(&mut metadata[..UNIT]);
            }

            let wrapped_vmk = aes_key_wrap(&KEK, &copy.vmk).unwrap();
            let context = context_plist(
                &passphrase_struct(&wrapped_kek, ITERATIONS),
                &wrapped_key_struct(&wrapped_vmk),
            );
            let mut units = vec![0u8; area_blocks(copy) * BLOCK];
            {
                let block = &mut units[..UNIT];
                block_header(block, 0x0019, 1, copy.tx);
                let data_offset = 144usize;
                block[104..108].copy_from_slice(&(context.len() as u32).to_le_bytes());
                block[108..112].copy_from_slice(&(context.len() as u32).to_le_bytes());
                block[112..116].copy_from_slice(&(data_offset as u32).to_le_bytes());
                block[116..120].copy_from_slice(&(context.len() as u32).to_le_bytes());
                block[data_offset..data_offset + context.len()].copy_from_slice(context.as_bytes());
                seal_log_block(block);
            }
            {
                let block = &mut units[UNIT..2 * UNIT];
                block_header(block, 0x001a, 2, copy.tx);
                let data_offset = 192usize;
                block[128..132].copy_from_slice(&(data_offset as u32).to_le_bytes());
                block[132..136].copy_from_slice(&(family.len() as u32).to_le_bytes());
                block[data_offset..data_offset + family.len()].copy_from_slice(family.as_bytes());
                seal_log_block(block);
            }
            for (seg_index, segments) in copy.segment_blocks.iter().enumerate() {
                let unit_at = (2 + seg_index) * UNIT;
                let block = &mut units[unit_at..unit_at + UNIT];
                block_header(block, 0x0305, 3 + seg_index as u64, copy.tx);
                block[64..68].copy_from_slice(&(segments.len() as u32).to_le_bytes());
                for (entry_index, segment) in segments.iter().enumerate() {
                    let entry = 64 + 8 + entry_index * 40;
                    let physical = if segment.physical == OWN_LV_BLOCK {
                        lv_blocks[index] as u64
                    } else {
                        segment.physical
                    };
                    let raw = physical | (u64::from(segment.pv_index) << 48);
                    block[entry + 8..entry + 16].copy_from_slice(&segment.logical.to_le_bytes());
                    block[entry + 16..entry + 20].copy_from_slice(&segment.blocks.to_le_bytes());
                    block[entry + 32..entry + 40].copy_from_slice(&raw.to_le_bytes());
                }
                seal_log_block(block);
            }

            let mut metadata_key = [0u8; 32];
            metadata_key[..16].copy_from_slice(&KEY_DATA);
            metadata_key[16..].copy_from_slice(&PV_UUID);
            for (unit_index, unit) in units.chunks_mut(UNIT).enumerate() {
                aes_xts_encrypt(&metadata_key, unit_index as u64, unit).unwrap();
            }
            let primary_offset = primary_blocks[index] * BLOCK;
            image[primary_offset..primary_offset + units.len()].copy_from_slice(&units);
            if with_secondary {
                let secondary_offset = secondary_blocks[index] * BLOCK;
                image[secondary_offset..secondary_offset + units.len()].copy_from_slice(&units);
            }

            let plaintext_lv: Vec<u8> = (0..LV_BYTES)
                .map(|pos| {
                    ((pos as u32)
                        .wrapping_mul(31)
                        .wrapping_add(u32::from(copy.lv_fill))
                        % 251) as u8
                })
                .collect();
            let mut tweak_input = [0u8; 32];
            tweak_input[..16].copy_from_slice(&copy.vmk);
            tweak_input[16..].copy_from_slice(&family_uuid);
            let digest = HashAlgorithm::Sha256.digest(&tweak_input);
            let mut tweak_key = [0u8; 16];
            tweak_key.copy_from_slice(&digest[..16]);
            let mut lv_key = [0u8; 32];
            lv_key[..16].copy_from_slice(&copy.vmk);
            lv_key[16..].copy_from_slice(&tweak_key);
            let mut ciphertext = plaintext_lv.clone();
            for (sector_index, sector) in ciphertext.chunks_mut(SECTOR).enumerate() {
                aes_xts_encrypt(&lv_key, sector_index as u64, sector).unwrap();
            }
            let lv_offset = lv_blocks[index] * BLOCK;
            image[lv_offset..lv_offset + ciphertext.len()].copy_from_slice(&ciphertext);
            plaintexts.push(plaintext_lv);
        }

        let mut best = 0usize;
        for (index, copy) in copies.iter().enumerate() {
            if copy.tx > copies[best].tx {
                best = index;
            }
        }
        Synthetic {
            image,
            plaintext_lv: plaintexts.remove(best),
        }
    }
}

#[test]
fn unlock_decrypts_a_corestorage_volume() {
    let synthetic = filevault_fixture::build_image();
    let mut request = UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec());
    request.options.max_output_bytes = 512;
    let unlocked = unlock(&synthetic.image, &request).expect("the CoreStorage volume unlocks");
    assert_eq!(unlocked.kind, UnlockKind::FileVault);
    assert_eq!(unlocked.data, &synthetic.plaintext_lv[..512]);
    assert_eq!(
        unlock(&synthetic.image, &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::FileVault
        })
    );
}

#[test]
fn unlock_decrypts_a_log_model_corestorage_volume() {
    let synthetic = filevault_fixture::build_image_log_model();
    let mut request = UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec());
    request.options.max_output_bytes = 512;
    let unlocked =
        unlock(&synthetic.image, &request).expect("the log-model CoreStorage volume unlocks");
    assert_eq!(unlocked.kind, UnlockKind::FileVault);
    assert_eq!(unlocked.data, &synthetic.plaintext_lv[..512]);
    assert_eq!(
        unlock(&synthetic.image, &UnlockRequest::new(b"wrong".to_vec())),
        Err(UnlockError::NoMatch {
            container: UnlockKind::FileVault
        })
    );
}

#[test]
fn log_model_corestorage_uses_secondary_area_when_primary_is_damaged() {
    let mut synthetic = filevault_fixture::build_image_log_model();
    let primary = filevault_fixture::LOG_PRIMARY_BLOCK * 4096;
    let damaged = primary + filevault_fixture::LOG_AREA_BLOCKS * 4096;
    synthetic.image[primary..damaged].fill(0);
    let mut request = UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec());
    request.options.max_output_bytes = 512;
    let unlocked = unlock(&synthetic.image, &request)
        .expect("the secondary encrypted-metadata area opens the volume");
    assert_eq!(unlocked.kind, UnlockKind::FileVault);
    assert_eq!(unlocked.data, &synthetic.plaintext_lv[..512]);
}

fn strict_fixture_unlock(synthetic: &filevault_fixture::Synthetic) -> Vec<u8> {
    let mut request = UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec());
    request.options.max_output_bytes = 512;
    let unlocked = unlock(&synthetic.image, &request).expect("the strict volume unlocks");
    assert_eq!(unlocked.kind, UnlockKind::FileVault);
    unlocked.data
}

#[test]
fn strict_highest_transaction_copy_wins() {
    use filevault_fixture::{OWN_LV_BLOCK, SegmentSpec, StrictCopySpec};
    let seg = || vec![SegmentSpec::new(0, 8, OWN_LV_BLOCK)];
    let synthetic = filevault_fixture::build_image_strict_variant(
        &[
            // tx 10, VMK 0x55.. and plaintext fill 0.
            StrictCopySpec::new(10, [0x55; 16], 0, vec![seg()]),
            // tx 20, a different VMK and plaintext: this copy must win.
            StrictCopySpec::new(20, [0x66; 16], 99, vec![seg()]),
        ],
        false,
    );
    assert_eq!(
        strict_fixture_unlock(&synthetic),
        synthetic.plaintext_lv[..512]
    );
}

#[test]
fn strict_corrupt_primary_area_crc_uses_secondary() {
    use filevault_fixture::{OWN_LV_BLOCK, SegmentSpec, StrictCopySpec};
    let mut synthetic = filevault_fixture::build_image_strict_variant(
        &[StrictCopySpec::new(
            10,
            [0x55; 16],
            0,
            vec![vec![SegmentSpec::new(0, 8, OWN_LV_BLOCK)]],
        )],
        true,
    );
    // Flip a ciphertext byte in the first primary-area unit: the
    // decrypted block then fails its CRC-32C, so only the identical
    // secondary area can open the volume.
    let at = filevault_fixture::STRICT_VARIANT_PRIMARY_BLOCK * 4096 + 100;
    synthetic.image[at] ^= 0xff;
    assert_eq!(
        strict_fixture_unlock(&synthetic),
        synthetic.plaintext_lv[..512]
    );
}

#[test]
fn strict_bad_pointer_crc_is_typed_error() {
    use filevault_fixture::{OWN_LV_BLOCK, SegmentSpec, StrictCopySpec};
    let mut synthetic = filevault_fixture::build_image_strict_variant(
        &[StrictCopySpec::new(
            10,
            [0x55; 16],
            0,
            vec![vec![SegmentSpec::new(0, 8, OWN_LV_BLOCK)]],
        )],
        false,
    );
    // Byte 200 of the pointer block is CRC-covered payload that no
    // other field reads, so only the checksum can reject this copy;
    // with no transaction-log areas either, opening is a typed error.
    let at = filevault_fixture::STRICT_VARIANT_COPY_BLOCK * 4096 + 200;
    synthetic.image[at] ^= 0xff;
    match unlock(
        &synthetic.image,
        &UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec()),
    ) {
        Err(UnlockError::Corrupt {
            container: UnlockKind::FileVault,
            reason,
        }) if reason.contains("checksum") => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

#[test]
fn strict_second_segment_block_replaces_first() {
    use filevault_fixture::{OWN_LV_BLOCK, SegmentSpec, StrictCopySpec};
    let synthetic = filevault_fixture::build_image_strict_variant(
        &[StrictCopySpec::new(
            10,
            [0x55; 16],
            0,
            vec![
                // First block maps logical 0 to the first metadata copy.
                vec![SegmentSpec::new(0, 8, 1)],
                // Second block replaces it with the real logical volume.
                vec![SegmentSpec::new(0, 8, OWN_LV_BLOCK)],
            ],
        )],
        false,
    );
    assert_eq!(
        strict_fixture_unlock(&synthetic),
        synthetic.plaintext_lv[..512]
    );
}

#[test]
fn strict_overlapping_segments_are_typed_error() {
    use filevault_fixture::{OWN_LV_BLOCK, SegmentSpec, StrictCopySpec};
    let synthetic = filevault_fixture::build_image_strict_variant(
        &[StrictCopySpec::new(
            10,
            [0x55; 16],
            0,
            vec![vec![
                SegmentSpec::new(0, 4, OWN_LV_BLOCK),
                SegmentSpec::new(2, 4, OWN_LV_BLOCK),
            ]],
        )],
        false,
    );
    match unlock(
        &synthetic.image,
        &UnlockRequest::new(filevault_fixture::PASSPHRASE.to_vec()),
    ) {
        Err(UnlockError::Corrupt {
            container: UnlockKind::FileVault,
            reason,
        }) if reason.contains("overlap") => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// SQLCipher / PST unlock dispatch
// ---------------------------------------------------------------------------

/// Minimal SQLCipher v4 database (page size 1024, one-row table),
/// generated at authoring time: plaintext built with sqlite3, then encrypted
/// per the SQLCipher v4 parameters (PBKDF2-HMAC-SHA512 256k, fast KDF x2
/// with salt XOR 0x3a, AES-256-CBC, 80-byte reserve IV+HMAC-SHA512).
const SQLCIPHER_V4_HEX: &str = concat!(
    "000102030405060708090a0b0c0d0e0f3bdaf1f5cc9b00f41ddf97f9e71309f3",
    "a1b4c0ea82381926396b2a5b725fff04107cd5a022927d30bebe665a2c7e6110",
    "76e5d7464b0e8abcc08b7340c0b1fc561d73c6519bb6eedf5552d0acb570024b",
    "fe5fd3e1ab4f0d9eceaae26f2016a49507eda0532fa117a5a88a23bc787b05b9",
    "4dee1a33843345018114f35638279459e57d336d6c5fc2352ee805dcb5d94065",
    "6d43823447d513f5f5d5d8e2d4a343a7aff81d188ec4eb994490fdd54b18d68d",
    "ce2361fd580ce0a5089d0922728996d42ee1ddd5ea4d8c98dba93f5ab2bf542d",
    "1d6c425c57fba732dc568c24999ce08d27d2d90cdcfae94a5726890e447f95fb",
    "8b5745e91d0327e66a71e5ac628de0531b533a6557b333a983c5e562a10a80d0",
    "31a43feb11cc13dac8267cfdcccd64a86ebbaf3596314d6d1f7aac857cbd1f3f",
    "ed6dc0f274ef879390d8c6f97cfbd91d115bba700e3aa510cb40ce1031047834",
    "8096acb438ffb65c6be3aa09cb7574c213059790f0b78f1df98bb61a35bac4b6",
    "2921706a5ae52db17211a85130badb53ec8d586bafa2328e8c9a79f38a64d986",
    "b93ff43fd5acd690131165ddcf6218a3168492b223050a66ba8d3f9e6db7fa56",
    "ea5feb98e7cf73d740bdc4a03a7acf69a9b8640d8e07f3d307518bedc16b7854",
    "0de967125e5431252aad65cdfe2ceb8170729937b391b37d60c50fac3f2bf604",
    "6579251699ae34abdeedac6cf63766e76ee852007596324cbba9f5cc95aff05c",
    "cff7b909fa0fa2a677130380509bbf6100b76c11aeae2acb11442bd7d2d4420f",
    "31c1468c821154be3539d0b7704329ff7bb999c4d739a312dfb4f414f6c1d30f",
    "2e2e317b9f5d74075051d979d76924a335c4b4d7f857eb6b68020ed2801a024f",
    "5cb82c7e04fda5149c318e21d461eb0e12866164bc55c75fe8daacb7f2cc9efa",
    "f692bc2618b88cb737bd43e983d58312476190ce40fb73193b1006b9fceb421a",
    "49a490b655f8275c7ad874eea0266abfadc7a7e09cd4652f5e42da77493606bb",
    "8b7080812b1b01ddfcbc3e4a99d9bf628140d57aae74014d8bd7844b3be872b8",
    "e8e7b88fceac7c3f74d9ceaa04d0515644ae6646132d61e6dc7760017e1ace6a",
    "e5c3c77b7bb0296c4b03c9881d7d6df375907ef34c09808d261fc8de2e836517",
    "36aab78ac8c4ec409d88471b1088f0b6cc8b6f8fbddeb1383595ad159c914d0e",
    "96519480ccbe983f365f714c37d291865d8f50f61b8b3641ac704fa77be1ac26",
    "2072cda207386f8a4bb66aa134320cbda52d52b55a7fd24cbd7d59c9335aa7ed",
    "96fca09980cc08d27a3791aadd901680202122232425262728292a2b2c2d2e2f",
    "cb96d6a8288a85e3a997d8b64ab614d298ec2dc31f1ad8f14c03800270db5928",
    "8a725948883bb64439098358c01f7756263b96ca5e557b3d962b1a7dd22572f4",
    "3826db2ee215880347d2b539dbc602a6781c1d04e4279dca48c91ac327737f9c",
    "604745b1c912f3ee3d97b408c22543f3960e79d8e0cd542d45aa2fe19d1ebe00",
    "f95f97c4e20937181ba92cf183d9815c15c9df2395184bad2bfd89369a385872",
    "8fcbf710f940d24055a3efff9eee80514247ba5ca3570150bf33ce3ee1239cee",
    "2a9300f9dab4a987dbd0bb6569a777677bcf3d6dcc536eac9095b73776196cdf",
    "5a635a7643e1c4f2328a7d2a6ee1a5e060e267fb9335470e363f89a80dde8560",
    "f2a345cc5176324aaeadc43476c29fd7e4a8c8b007cbeaaa7bc8c308a4e11b8f",
    "f061299e51cc6e8df2bce592131dc628be107ecf60a95ae9e0f6633e0f4046a0",
    "4dc1430f0c8825d5073ce5f229466808aac92ac76348b5ddf45e9a9d999666cb",
    "b7f1b5a795cc94953787d532063c2c0e48a5a6eaff0709463904f7c0d175a533",
    "da13e7eaea0ca51bdf160cd9215dc322144d94733580d8515a268deda88002ea",
    "81d3d4e5daf02a5391a06b89919722eeb6423e1c1177ca3f6a1f75afe4aac525",
    "48fabc1b07bc19dd1b48c59b1630729d3d98af63814546d8e6ee300fe8fb4aa2",
    "b3d9aedcd6f13e7b4d1f857f690e5770944c515870d9e9ccb8a333277ce5f1cf",
    "9d9e8174a3c733b7881583f3c8737f184713528e183bc827d5e1c589194116c9",
    "6d94946d81d19da2c0f985dcd7098228b76c3b472b817a79e665acd1f57ff453",
    "f1401e943b1996d01e5a58d2cb5150b783b52e6c651f844fd1c906cfd1f88acb",
    "4ef7ba1b8523ba5fdf4b4663b301e6442bbe36a8a2ee2081a15ab1581d0205fc",
    "6d7d9eec0796528a82ca634e0713ffd65be7ac779d7a3ca50097b84db61f9d74",
    "10d51cbf08958ac00287da747e5241cf516c6b61f2690d87aaa05fb80461a1bf",
    "364c505e150541c341f2624ef339593022fb0bd731d1255531b0105e0e832f30",
    "12293c5f21bc727a767018b1dd93679ad0956a468f35447dc41850d5791846f3",
    "6165b932db819244a7e0f51560bcd62254719d1c2b9aa8cb4d35bc4c62f42677",
    "9a3d6f59ebae02a7280e91d59e7c098e99318563fdbc9831dcf88affef836146",
    "14c3f18e6135d8c4df5b8fe593233d23e6adc875443496211c2a65320f888297",
    "05907d69c0642ace4a489438b42fa0131b1d972df45811248d751582aabf8763",
    "a86ca6347b509469d6949787dc0a5d8eb33dfe509fdec561a610f914e37c1702",
    "9839d00df973c9f0d4c1ae8e48e1a0ed02a5c499abc0a25d6702a14019dc0c0f",
    "704f2af87d0347b9abac156c29baf5aef41e15e76fbb80b0402c4f60d04945e0",
    "46867c55ae3925bff149ca19b9dcb691404142434445464748494a4b4c4d4e4f",
    "95aa22bdf267af62d1a3aa927e9072307e6e3a7768d650569c61a3e5d64f370f",
    "ad6c1f23eac8e93517cbd498ce0e51073808c35b1cc5635f7ca847abe49c7926",
);

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex fixture"))
        .collect()
}

#[test]
fn unlock_decrypts_a_sqlcipher_database() {
    let data = hex_bytes(SQLCIPHER_V4_HEX);
    let unlocked = unlock(&data, &UnlockRequest::new(b"s3cret-cipher".to_vec()))
        .expect("the SQLCipher database unlocks");
    assert_eq!(unlocked.kind, UnlockKind::Sqlite);
    assert!(
        unlocked.detail.contains("SQLCipher v4"),
        "{}",
        unlocked.detail
    );
    assert!(
        unlocked.data.starts_with(b"SQLite format 3"),
        "decrypted image keeps its header"
    );
    assert!(
        unlocked
            .data
            .windows(b"unlock-marker".len())
            .any(|w| w == b"unlock-marker"),
        "decrypted pages carry the row payload"
    );
    // Wrong password: the dispatcher tries SQLCipher, then the signature-less
    // VeraCrypt fallback. Narrow the fallback to one hash so the test does
    // not sweep every hash at full PIM-0 iterations in a debug build.
    let mut wrong_request = UnlockRequest::new(b"not the password".to_vec());
    wrong_request.options.veracrypt_hashes = vec![hexcraft::veracrypt::VeraCryptHash::Sha512];
    assert!(
        unlock(&data, &wrong_request).is_err(),
        "wrong password does not open the database"
    );
}

#[test]
fn unlock_signature_less_garbage_fails_fast_without_kdf() {
    // Zero-filled and sparse garbage carry no signature; the generic
    // dispatcher must refuse them before any PBKDF2 (SQLCipher or the
    // VeraCrypt hash sweep), not after minutes of derivation.
    let zeros = vec![0u8; 8192];
    assert!(matches!(
        unlock(&zeros, &UnlockRequest::new(b"x".to_vec())),
        Err(UnlockError::UnknownContainer)
    ));
    let mut sparse = vec![0u8; 8704];
    sparse[..11].copy_from_slice(&[0xab, 0x10, 0x8b, 0x0e, 0xff, 0xff, 0xff, 0xff, 1, 0, 0x10]);
    assert!(matches!(
        unlock(&sparse, &UnlockRequest::new(b"x".to_vec())),
        Err(UnlockError::UnknownContainer)
    ));
}

#[test]
fn unlock_routes_pst_magic_to_the_pst_unlocker() {
    let mut data = hexcraft::pst::MAGIC.to_vec();
    data.resize(1024, 0);
    match unlock(&data, &UnlockRequest::new(b"pw".to_vec())) {
        Err(UnlockError::Corrupt {
            container,
            reason: _,
        }) => {
            assert_eq!(container, UnlockKind::Pst);
        }
        other => panic!("expected PST Corrupt, got {:?}", other),
    }
}
