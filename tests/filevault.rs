//! Tests for FileVault unlocking.
//!
//! The CoreStorage tests build a synthetic physical volume from the layout
//! documented by libfvde (`documentation/FileVault Drive Encryption (FVDE)`)
//! and cross-checked against the Rust `filevault-forensic` reader: a 512-byte
//! physical-volume header, the plaintext metadata pointer block, an AES-XTS
//! encrypted metadata region holding the encryption-context plist, and an
//! AES-XTS encrypted logical-volume data area. All ciphertext is produced with
//! the crate's own AES-XTS and AES key wrap, so an unlock that succeeds proves
//! the key hierarchy and the sector mapping agree end to end.
//!
//! What these tests cannot prove: that a real macOS volume uses exactly these
//! field offsets. That needs a real FileVault image, which this environment
//! does not have. The offsets used here are the ones in libfvde's
//! `libfvde_encrypted_metadata.c` and `libfvde_metadata.c`, and the real plist
//! fixture is the volume-group plist printed in libfvde's documentation.

use hexcraft::apfs::object_checksum;
use hexcraft::encoding::base64_encode;
use hexcraft::filevault::{
    FileVault, FileVaultError, FileVaultKind, TripleDes, assemble_sparsebundle, parse_uuid,
    uuid_string,
};
use hexcraft::luks::{
    Aes, HashAlgorithm, aes_key_wrap, aes_xts_encrypt, hmac, pbkdf2, pbkdf2_hmac_sha256,
};
use hexcraft::plist::Plist;

#[path = "common/temp_dir_named.rs"]
mod temp_dir_named;
use temp_dir_named::temp_dir_named as temp_test_dir;

// ---------------------------------------------------------------------------
// Shared values
// ---------------------------------------------------------------------------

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
const PASSPHRASE: &[u8] = b"correct horse battery staple";
const FAMILY: &str = "1F01CA34-5F6C-4123-AC0C-B0A256889DB2";
const LV_UUID: &str = "420AF122-CF73-4A30-8B0A-A593A65FBEF5";

fn hex_bytes(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2), "odd number of hex digits");
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex digit")
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Synthetic CoreStorage image
// ---------------------------------------------------------------------------

struct Synthetic {
    image: Vec<u8>,
    plaintext_lv: Vec<u8>,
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

/// An encryption-context plist with two passphrase crypto users.
fn context_plist_two_users(first: &[u8], second: &[u8], vmk_struct: &[u8]) -> String {
    let first = base64_encode(first);
    let second = base64_encode(second);
    let xts = base64_encode(vmk_struct);
    format!(
        "<dict>\
         <key>com.apple.corestorage.lvf.encryption.context</key>\
         <dict>\
         <key>CryptoUsers</key><array>\
         <dict><key>PassphraseWrappedKEKStruct</key><data>{first}</data>\
         <key>KeyEncryptingKeyIdent</key><string>KEK-FIRST</string></dict>\
         <dict><key>PassphraseWrappedKEKStruct</key><data>{second}</data>\
         <key>KeyEncryptingKeyIdent</key><string>KEK-IDENT-1</string></dict>\
         </array>\
         <key>WrappedVolumeKeys</key><array>\
         <dict>\
         <key>BlockAlgorithm</key><string>AES-XTS</string>\
         <key>KEKWrappedVolumeKeyStruct</key><data>{xts}</data>\
         <key>KeyEncryptingKeyIdent</key><string>KEK-IDENT-1</string>\
         </dict>\
         </array>\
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

/// Seal a block with its checksum over bytes 8..size (size at offset 48).
fn seal_block(block: &mut [u8]) {
    let size = u32::from_le_bytes(block[48..52].try_into().unwrap()) as usize;
    let crc = cs_block_crc(&block[8..size]);
    block[0..4].copy_from_slice(&crc.to_le_bytes());
}

/// Build the image. `corrupt_vmk` flips a byte of the wrapped volume master
/// key while leaving the wrapped KEK (and therefore the passphrase step) valid.
fn build_image_with(corrupt_vmk: bool, context_override: Option<String>) -> Synthetic {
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

    // Plaintext metadata: a 0x0011 pointer block whose volume-group descriptor
    // points at the encrypted metadata.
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
    seal_block(&mut metadata[..UNIT]);

    // Keys of the synthetic hierarchy.
    let mut passphrase_key = [0u8; 16];
    pbkdf2_hmac_sha256(PASSPHRASE, &SALT, ITERATIONS, &mut passphrase_key).unwrap();
    let wrapped_kek = aes_key_wrap(&passphrase_key, &KEK).unwrap();
    let mut wrapped_vmk = aes_key_wrap(&KEK, &VMK).unwrap();
    if corrupt_vmk {
        let last = wrapped_vmk.len() - 1;
        wrapped_vmk[last] ^= 0xff;
    }

    // Encrypted metadata: 0x0019 (context plist), 0x001a (family UUID),
    // 0x0305 (segment map).
    let context = context_override.unwrap_or_else(|| {
        context_plist(
            &passphrase_struct(&wrapped_kek, ITERATIONS),
            &wrapped_key_struct(&wrapped_vmk),
        )
    });
    let family = family_plist();

    let mut units = vec![0u8; ENCRYPTED_METADATA_BLOCKS * BLOCK];
    {
        let block = &mut units[..UNIT];
        block_header(block, 0x0019, 1, 1);
        // Payload-relative field group (absolute 104..120), as libfvde
        // and the log-model builder write it; the size field at 48 stays
        // 8192 so the block checksum validates.
        let data_offset = 144usize;
        block[104..108].copy_from_slice(&(context.len() as u32).to_le_bytes());
        block[108..112].copy_from_slice(&(context.len() as u32).to_le_bytes());
        block[112..116].copy_from_slice(&(data_offset as u32).to_le_bytes());
        block[116..120].copy_from_slice(&(context.len() as u32).to_le_bytes());
        block[data_offset..data_offset + context.len()].copy_from_slice(context.as_bytes());
        seal_block(block);
    }
    {
        let block = &mut units[UNIT..2 * UNIT];
        block_header(block, 0x001a, 2, 1);
        let data_offset = 192usize;
        block[128..132].copy_from_slice(&(data_offset as u32).to_le_bytes());
        block[132..136].copy_from_slice(&(family.len() as u32).to_le_bytes());
        block[data_offset..data_offset + family.len()].copy_from_slice(family.as_bytes());
        seal_block(block);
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
        seal_block(block);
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

fn build_image() -> Synthetic {
    build_image_with(false, None)
}

// ---------------------------------------------------------------------------
// CoreStorage tests
// ---------------------------------------------------------------------------

#[test]
fn corestorage_unlocks_and_reads_round_trip() {
    let synthetic = build_image();
    let mut vault = FileVault::open(&synthetic.image).expect("open CoreStorage");
    assert_eq!(vault.kind(), FileVaultKind::CoreStorage);
    assert!(!vault.is_unlocked());
    assert!(matches!(
        vault.read_decrypted(0, 16),
        Err(FileVaultError::Locked)
    ));

    let metadata = vault.metadata().clone();
    assert_eq!(metadata.crypto_users, 1);
    assert_eq!(metadata.wrapped_volume_keys, 2);
    assert_eq!(metadata.pbkdf2_iterations, Some(ITERATIONS));
    assert_eq!(metadata.pbkdf2_salt.as_deref(), Some(SALT.as_slice()));
    assert_eq!(metadata.family_uuid.as_deref(), Some(FAMILY));
    assert_eq!(metadata.volume_name.as_deref(), Some("SyntheticLV"));
    assert_eq!(metadata.volume_uuid.as_deref(), Some(LV_UUID));
    assert_eq!(metadata.segments, 2);
    assert_eq!(metadata.data_size, Some(LV_BYTES as u64));
    assert_eq!(metadata.conversion_status.as_deref(), Some("Complete"));
    assert_eq!(
        metadata.physical_volume_uuid.as_deref(),
        Some(uuid_string(&PV_UUID).as_str())
    );
    assert_eq!(
        metadata.field("encrypted metadata volume index"),
        Some("4660")
    );
    assert_eq!(metadata.field("passphrase hint"), Some("synthetic hint"));
    assert_eq!(
        metadata.field("crypto user 0"),
        Some("type 268435457 PBKDF2 1000 iterations KEK KEK-IDENT-1")
    );
    assert_eq!(
        metadata.field("wrapped key 0"),
        Some("None 24 bytes KEK none")
    );
    assert_eq!(
        metadata.field("wrapped key 1"),
        Some("AES-XTS 24 bytes KEK KEK-IDENT-1")
    );

    vault.unlock(PASSPHRASE).expect("unlock");
    assert!(vault.is_unlocked());
    assert!(vault.describe().contains("unlocked"));

    assert_eq!(
        vault.read_decrypted(0, 512).unwrap().as_slice(),
        &synthetic.plaintext_lv[..512]
    );
    // Unaligned, spanning sectors and the segment boundary at 4 blocks.
    let crossing = 4 * BLOCK - 300;
    assert_eq!(
        vault.read_decrypted(crossing, 1000).unwrap().as_slice(),
        &synthetic.plaintext_lv[crossing..crossing + 1000]
    );
    assert_eq!(
        vault.read_decrypted(5000, 100).unwrap().as_slice(),
        &synthetic.plaintext_lv[5000..5100]
    );
    assert!(vault.read_decrypted(0, 0).unwrap().is_empty());
    assert!(matches!(
        vault.read_decrypted(LV_BYTES, 16),
        Err(FileVaultError::OffsetOutOfRange { .. })
    ));
}

#[test]
fn corestorage_wrong_passphrase() {
    let synthetic = build_image();
    let mut vault = FileVault::open(&synthetic.image).unwrap();
    assert!(matches!(
        vault.unlock(b"not the passphrase"),
        Err(FileVaultError::WrongPassphrase)
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn corestorage_tries_every_crypto_user() {
    let mut passphrase_key = [0u8; 16];
    pbkdf2_hmac_sha256(PASSPHRASE, &SALT, ITERATIONS, &mut passphrase_key).unwrap();
    // The first user's KEK unwraps but protects no volume key; the second does.
    let first_kek = aes_key_wrap(&passphrase_key, &[0xAA; 16]).unwrap();
    let second_kek = aes_key_wrap(&passphrase_key, &KEK).unwrap();
    let context = context_plist_two_users(
        &passphrase_struct(&first_kek, ITERATIONS),
        &passphrase_struct(&second_kek, ITERATIONS),
        &wrapped_key_struct(&aes_key_wrap(&KEK, &VMK).unwrap()),
    );
    let synthetic = build_image_with(false, Some(context));
    let mut vault = FileVault::open(&synthetic.image).unwrap();
    assert_eq!(vault.metadata().crypto_users, 2);
    vault
        .unlock(PASSPHRASE)
        .expect("the second crypto user opens the volume");
    assert!(vault.is_unlocked());
}

#[test]
fn corestorage_corrupt_wrapped_vmk_is_key_unwrap_error() {
    let synthetic = build_image_with(true, None);
    let mut vault = FileVault::open(&synthetic.image).unwrap();
    // The passphrase still unwraps the KEK, so this is not a wrong passphrase:
    // the second AES-KW integrity check fails.
    assert!(matches!(
        vault.unlock(PASSPHRASE),
        Err(FileVaultError::KeyUnwrap { .. })
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn corestorage_truncated_input_is_rejected() {
    let synthetic = build_image();
    for length in [512, 1024, 4096, 8192, 20_000, 40_000] {
        let result = FileVault::open(&synthetic.image[..length]);
        assert!(
            result.is_err(),
            "a {length}-byte prefix must not open as a complete volume"
        );
    }
    // A truncated LV data area leaves the metadata readable but the read fails
    // cleanly rather than panicking.
    let mut vault = FileVault::open(&synthetic.image).unwrap();
    vault.unlock(PASSPHRASE).unwrap();
    assert!(vault.read_decrypted(0, SECTOR).is_ok());
}

#[test]
fn corestorage_hostile_metadata_values_are_rejected() {
    let synthetic = build_image();
    let mut image = synthetic.image.clone();
    // Metadata block number far outside the image.
    image[104..112].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(FileVault::open(&image).is_err());

    let mut image = synthetic.image.clone();
    // Absurd metadata size.
    image[100..104].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(FileVault::open(&image).is_err());

    let mut image = synthetic.image.clone();
    // Zero block size.
    image[96..100].copy_from_slice(&0u32.to_le_bytes());
    assert!(FileVault::open(&image).is_err());
}

#[test]
fn corestorage_pv_header_need_not_start_at_zero() {
    let synthetic = build_image();
    let mut image = vec![0u8; 4096];
    image.extend_from_slice(&synthetic.image);
    let mut vault = FileVault::open(&image).expect("partition inside a disk image");
    assert_eq!(vault.kind(), FileVaultKind::CoreStorage);
    assert_eq!(
        vault.metadata().metadata_offset,
        Some((4096 + BLOCK) as u64)
    );
    // Segment block numbers are relative to the physical volume, so reads
    // must add the partition offset.
    vault.unlock(PASSPHRASE).unwrap();
    assert_eq!(
        vault.read_decrypted(0, 512).unwrap().as_slice(),
        &synthetic.plaintext_lv[..512]
    );
}

// ---------------------------------------------------------------------------
// Property list fixtures
// ---------------------------------------------------------------------------

/// The volume-group XML plist printed in libfvde's documentation (a real
/// CoreStorage label): a bare `<dict>` with UUID strings and an array.
#[test]
fn real_volume_group_plist_fixture() {
    let bytes = hex(
        "3c646963743e3c6b65793e636f6d2e6170706c652e636f726573746f726167652e6c6162656c2e73657175656e63653c2f6b65793e3c696e74656765722073697a653d223332223e3078313c2f696e74656765723e3c6b65793e636f6d2e6170706c652e636f726573746f726167652e6c76672e757569643c2f6b65793e3c737472696e673e41434335333435372d343044312d343137432d393538412d4443364130344346434242423c2f737472696e673e3c6b65793e636f6d2e6170706c652e636f726573746f726167652e6c76672e6e616d653c2f6b65793e3c737472696e673e546573744c56473c2f737472696e673e3c6b65793e636f6d2e6170706c652e636f726573746f726167652e70762e757569643c2f6b65793e3c737472696e673e696e7465726e616c206572726f723c2f737472696e673e3c6b65793e636f6d2e6170706c652e636f726573746f726167652e6c76672e706879736963616c566f6c756d65733c2f6b65793e3c61727261793e3c737472696e673e32324334443846322d324233412d344333372d383543422d4246314138423942344336453c2f737472696e673e3c2f61727261793e3c2f646963743e",
    );
    let plist = Plist::parse(&bytes).expect("real plist parses");
    let root = plist.value();
    let hexcraft::plist::Value::Dict(map) = root else {
        panic!("expected a dictionary");
    };
    assert_eq!(
        map.get("com.apple.corestorage.lvg.uuid")
            .and_then(|value| value.as_str()),
        Some("ACC53457-40D1-417C-958A-DC6A04CFCBBB")
    );
    assert_eq!(
        map.get("com.apple.corestorage.lvg.name")
            .and_then(|value| value.as_str()),
        Some("TestLVG")
    );
    assert_eq!(
        map.get("com.apple.corestorage.lvg.physicalVolumes"),
        Some(&hexcraft::plist::Value::Array(vec![
            hexcraft::plist::Value::String("22C4D8F2-2B3A-4C37-85CB-BF1A8B9B4C6E".to_string())
        ]))
    );
}

/// The `PassphraseWrappedKEKStruct` and `KEKWrappedVolumeKeyStruct` blobs
/// printed in libfvde's documentation are real key material. Parsing a volume
/// built from them checks the field offsets (salt 8, wrapped KEK 32,
/// iterations 168) against data we did not author.
#[test]
fn real_encryption_context_blobs_are_read_at_documented_offsets() {
    let passphrase = "AwAAABAAAAAhJ7cnW0kP7akL3+XPVv/dEAAAABgAAAB92Y6avvO2JVmeOlMPWt0yaiUX13HXSN0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAMAAAAKAAAA5WzYfJ6wBsZwAzRpF68AAAEAAAABAAAAAwAAAAoAAAB0TZG7mq/T2CYOGjrQvWzHVQDX8bjI4OqM6RjgHLHbsYsTc9qn3fhZ/N5oSdzyTH3KddNAL8VI9viqTQ/rZ84k5feUJCHCiSx3Gw2joJeESu90iynb2oU8o36VS20BRNE=";
    let volume_key = "AgAAABgAAACH2P5JK0cnneEO1tyc/QE548bziUUWHjAIAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAMAAAAKAAAA5WzYfJ6wBsZwAzRpVBN8bKAN1e/A5eZ1NzNRgU3IIklZRGgeb/MZlvBJdhWzwqPsfsd9DY95B7bvRxR2s1/16uoDnFUaLQ8JJZaM1mgPR63ih7kOGgOS+GlQlkQz/2SWAQAAAA==";
    let context = format!(
        "<dict>\
         <key>com.apple.corestorage.lvf.encryption.context</key><dict>\
         <key>CryptoUsers</key><array><dict>\
         <key>PassphraseWrappedKEKStruct</key><data>{passphrase}</data>\
         <key>KeyEncryptingKeyIdent</key><string>REAL-KEK</string>\
         </dict></array>\
         <key>WrappedVolumeKeys</key><array><dict>\
         <key>BlockAlgorithm</key><string>AES-XTS</string>\
         <key>KEKWrappedVolumeKeyStruct</key><data>{volume_key}</data>\
         <key>KeyEncryptingKeyIdent</key><string>REAL-KEK</string>\
         </dict></array></dict>\
         <key>com.apple.corestorage.lvf.uuid</key><string>{FAMILY}</string></dict>"
    );
    let synthetic = build_image_with(false, Some(context));
    let mut vault = FileVault::open(&synthetic.image).expect("real blobs open");
    let metadata = vault.metadata();
    assert_eq!(metadata.crypto_users, 1);
    assert_eq!(metadata.wrapped_volume_keys, 1);
    assert_eq!(metadata.pbkdf2_iterations, Some(44823));
    assert_eq!(
        metadata.pbkdf2_salt.as_deref(),
        Some(hex("2127b7275b490feda90bdfe5cf56ffdd").as_slice())
    );
    // No passphrase for this real protector is public.
    assert!(matches!(
        vault.unlock(b"unknown"),
        Err(FileVaultError::WrongPassphrase)
    ));
}

#[test]
fn uuid_helpers_round_trip() {
    let bytes = parse_uuid(FAMILY).unwrap();
    assert_eq!(uuid_string(&bytes), FAMILY);
    assert_eq!(parse_uuid("1f01ca345f6c4123ac0cb0a256889db2"), Some(bytes));
    assert_eq!(
        parse_uuid("{1F01CA34-5F6C-4123-AC0C-B0A256889DB2}"),
        Some(bytes)
    );
    assert_eq!(parse_uuid("not-a-uuid"), None);
    assert_eq!(parse_uuid("1F01CA34-5F6C-4123-AC0C-B0A256889DB"), None);
}

// ---------------------------------------------------------------------------
// APFS
// ---------------------------------------------------------------------------

fn apfs_object(mut block: Vec<u8>) -> Vec<u8> {
    let checksum = object_checksum(&block);
    block[..8].copy_from_slice(&checksum.to_le_bytes());
    block
}

#[test]
fn apfs_volume_is_metadata_only() {
    let mut block = vec![0u8; 4096];
    block[8..16].copy_from_slice(&7u64.to_le_bytes()); // oid
    block[16..24].copy_from_slice(&3u64.to_le_bytes()); // xid
    block[24..28].copy_from_slice(&0x8000_000Du32.to_le_bytes()); // FS object
    block[32..36].copy_from_slice(b"APSB");
    block[0x60..0x62].copy_from_slice(&1u16.to_le_bytes()); // crypto major
    block[0x62..0x64].copy_from_slice(&0u16.to_le_bytes()); // crypto minor
    block[0x64..0x68].copy_from_slice(&0u32.to_le_bytes()); // crypto flags
    block[0x68..0x6c].copy_from_slice(&4u32.to_le_bytes()); // persistent class
    block[0x70..0x72].copy_from_slice(&1u16.to_le_bytes()); // key revision
    block[0x72..0x74].copy_from_slice(&32u16.to_le_bytes()); // unused encryption-state padding
    // APFS_FS_UNENCRYPTED is clear: this volume is encrypted.
    block[0xF0..0x100].copy_from_slice(&[0xAB; 16]);
    block[0x2C0..0x2C9].copy_from_slice(b"TestVol\0\0");
    let block = apfs_object(block);

    let mut vault = FileVault::open(&block).expect("open APFS volume");
    assert_eq!(vault.kind(), FileVaultKind::Apfs);
    assert_eq!(vault.metadata().volume_name.as_deref(), Some("TestVol"));
    // The u16 at 0x72 is unused encryption-state padding, so it is
    // never reported as a key length.
    assert_eq!(
        vault
            .metadata()
            .fields
            .iter()
            .find(|(key, _)| key == "key length")
            .map(|(_, value)| value.as_str()),
        None
    );
    assert_eq!(
        vault
            .metadata()
            .fields
            .iter()
            .find(|(key, _)| key == "encrypted")
            .map(|(_, value)| value.as_str()),
        Some("yes (APFS_FS_UNENCRYPTED not set)")
    );
    assert!(matches!(
        vault.unlock(b"secret"),
        Err(FileVaultError::Unsupported { .. })
    ));
    assert!(matches!(
        vault.read_decrypted(0, 512),
        Err(FileVaultError::Locked)
    ));
}

#[test]
fn apfs_container_reports_keybag_location() {
    let mut block = vec![0u8; 4096];
    block[8..16].copy_from_slice(&2u64.to_le_bytes()); // oid
    block[24..28].copy_from_slice(&1u32.to_le_bytes()); // NX_SUPERBLOCK
    block[32..36].copy_from_slice(b"NXSB");
    block[36..40].copy_from_slice(&4096u32.to_le_bytes());
    block[40..48].copy_from_slice(&16u64.to_le_bytes());
    block[72..88].copy_from_slice(&[0xCD; 16]);
    block[0x510..0x518].copy_from_slice(&5u64.to_le_bytes());
    block[0x518..0x520].copy_from_slice(&2u64.to_le_bytes());
    let block = apfs_object(block);

    let vault = FileVault::open(&block).expect("open APFS container");
    assert_eq!(vault.kind(), FileVaultKind::Apfs);
    assert_eq!(vault.metadata().block_size, Some(4096));
    assert_eq!(vault.metadata().field("keybag block"), Some("5"));
    assert_eq!(vault.metadata().field("keybag blocks"), Some("2"));
    assert_eq!(vault.metadata().field("keybag size (bytes)"), Some("8192"));
}

// ---------------------------------------------------------------------------
// Legacy FileVault 1
// ---------------------------------------------------------------------------

fn legacy_plaintext(data_size: usize) -> Vec<u8> {
    (0..data_size).map(|index| (index % 251) as u8).collect()
}

fn encrypt_legacy_chunks(
    data: &mut [u8],
    chunk_size: usize,
    aes_key: &[u8; 16],
    hmac_key: &[u8; 20],
) {
    let cipher = Aes::new(aes_key).unwrap();
    for (chunk_number, chunk) in data.chunks_mut(chunk_size).enumerate() {
        let digest = hmac(
            HashAlgorithm::Sha1,
            hmac_key,
            &(chunk_number as u32).to_be_bytes(),
        );
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&digest[..16]);
        cipher.encrypt_cbc(&iv, chunk).unwrap();
    }
}

fn build_legacy_v2() -> (Vec<u8>, [u8; 16], [u8; 20], Vec<u8>) {
    let aes_key = [0x5A; 16];
    let hmac_key = [0xA5; 20];
    let chunk_size = 4096usize;
    let data_size = 8192usize;
    let data_offset = 832usize;
    let mut image = vec![0u8; data_offset + data_size];
    image[..8].copy_from_slice(b"encrcdsa");
    image[8..12].copy_from_slice(&2u32.to_be_bytes());
    image[12..16].copy_from_slice(&16u32.to_be_bytes());
    image[24..28].copy_from_slice(&128u32.to_be_bytes());
    image[52..56].copy_from_slice(&(chunk_size as u32).to_be_bytes());
    image[56..64].copy_from_slice(&(data_size as u64).to_be_bytes());
    image[64..72].copy_from_slice(&(data_offset as u64).to_be_bytes());
    image[688..692].copy_from_slice(&1000u32.to_be_bytes());
    image[692..696].copy_from_slice(&16u32.to_be_bytes());
    image[696..712].copy_from_slice(&[0x33; 16]);

    let plaintext = legacy_plaintext(data_size);
    image[data_offset..].copy_from_slice(&plaintext);
    encrypt_legacy_chunks(&mut image[data_offset..], chunk_size, &aes_key, &hmac_key);
    (image, aes_key, hmac_key, plaintext)
}

#[test]
fn legacy_v2_header_parses_and_reads_with_keys() {
    let (image, aes_key, hmac_key, plaintext) = build_legacy_v2();
    let mut vault = FileVault::open(&image).expect("open v2 image");
    assert_eq!(vault.kind(), FileVaultKind::FileVault1);
    assert_eq!(vault.metadata().block_size, Some(4096));
    assert_eq!(vault.metadata().data_size, Some(8192));
    assert_eq!(vault.metadata().data_offset, Some(832));
    assert_eq!(vault.metadata().pbkdf2_iterations, Some(1000));
    assert!(matches!(
        vault.unlock(b"anything"),
        Err(FileVaultError::Unsupported { .. })
    ));

    vault.unlock_with_keys(&aes_key, &hmac_key).unwrap();
    assert_eq!(
        vault.read_decrypted(0, 512).unwrap().as_slice(),
        &plaintext[..512]
    );
    assert_eq!(
        vault.read_decrypted(3000, 2000).unwrap().as_slice(),
        &plaintext[3000..5000]
    );
    assert!(matches!(
        vault.read_decrypted(8192, 16),
        Err(FileVaultError::OffsetOutOfRange { .. })
    ));
    assert!(matches!(
        vault.unlock_with_keys(&aes_key[..8], &hmac_key),
        Err(FileVaultError::InvalidStructure(_))
    ));
}

#[test]
fn legacy_v1_header_at_end_parses() {
    let aes_key = [0x5A; 16];
    let hmac_key = [0xA5; 20];
    let chunk_size = 4096usize;
    let data_size = 8192usize;
    let mut image = vec![0u8; data_size + 1276];
    image[..data_size].copy_from_slice(&legacy_plaintext(data_size));
    encrypt_legacy_chunks(&mut image[..data_size], chunk_size, &aes_key, &hmac_key);
    let header = data_size;
    image[header + 48..header + 52].copy_from_slice(&1000u32.to_be_bytes());
    image[header + 52..header + 56].copy_from_slice(&20u32.to_be_bytes());
    image[header + 56..header + 76].copy_from_slice(&[0x33; 20]);
    image[header + 136..header + 140].copy_from_slice(&40u32.to_be_bytes());
    image[header + 436..header + 440].copy_from_slice(&48u32.to_be_bytes());
    let magic_offset = image.len() - 8;
    image[magic_offset..].copy_from_slice(b"cdsaencr");

    let mut vault = FileVault::open(&image).expect("open v1 image");
    assert_eq!(vault.kind(), FileVaultKind::FileVault1);
    // The builder leaves the block-size field at offset 16 zero, so the
    // reader falls back to the 4096-byte v1 chunk size.
    assert_eq!(vault.metadata().block_size, Some(4096));
    assert_eq!(vault.metadata().data_size, Some(8192));
    assert!(vault.metadata().format.contains("v1"));
    vault.unlock_with_keys(&aes_key, &hmac_key).unwrap();
    assert_eq!(
        vault.read_decrypted(0, 1000).unwrap(),
        legacy_plaintext(data_size)[..1000]
    );
}

fn encrypt_legacy_chunks_any(data: &mut [u8], chunk_size: usize, aes_key: &[u8], hmac_key: &[u8]) {
    let cipher = Aes::new(aes_key).unwrap();
    for (chunk_number, chunk) in data.chunks_mut(chunk_size).enumerate() {
        let digest = hmac(
            HashAlgorithm::Sha1,
            hmac_key,
            &(chunk_number as u32).to_be_bytes(),
        );
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&digest[..16]);
        cipher.encrypt_cbc(&iv, chunk).unwrap();
    }
}

fn pkcs7_padded(data: &[u8], block: usize) -> Vec<u8> {
    let padding = block - data.len() % block;
    let mut out = data.to_vec();
    out.resize(data.len() + padding, padding as u8);
    out
}

const V2_PASSPHRASE: &[u8] = b"v2 test passphrase";
const V2_ITERATIONS: u64 = 4096;
const V2_WRAP_3DES: u32 = 0x11;
const V2_WRAP_AES: u32 = 0x8000_0001;

/// A spec-faithful `encrcdsa` v2 image whose passphrase protector sits at
/// the descriptor offset (96) with a 20-byte salt, a non-default iteration
/// count, and a CKIE-marked key blob wrapped as `wrap_algorithm` says.
fn build_legacy_v2_passphrase(
    wrap_algorithm: u32,
    aes_key_bits: u32,
    tamper_marker: bool,
) -> (Vec<u8>, Vec<u8>) {
    let aes_key: Vec<u8> = (0..(aes_key_bits / 8) as u8).map(|i| 0xA0 + i).collect();
    let hmac_key = [0xA5u8; 20];
    let chunk_size = 512usize;
    let data_size = 4096usize;
    let data_offset = 832usize;
    let salt = [0x33u8; 20];
    let wrap_iv: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let mut keydata = aes_key.clone();
    keydata.extend_from_slice(&hmac_key);
    keydata.extend_from_slice(if tamper_marker { b"CKIF\0" } else { b"CKIE\0" });
    let mut blob = pkcs7_padded(&keydata, if wrap_algorithm == V2_WRAP_AES { 16 } else { 8 });
    assert!(matches!(blob.len(), 48 | 64));
    let mut derived = [0u8; 32];
    pbkdf2(
        HashAlgorithm::Sha1,
        V2_PASSPHRASE,
        &salt,
        V2_ITERATIONS as u32,
        &mut derived,
    )
    .unwrap();
    if wrap_algorithm == V2_WRAP_AES {
        let mut iv = [0u8; 16];
        iv[..8].copy_from_slice(&wrap_iv);
        Aes::new(&derived[..24])
            .unwrap()
            .encrypt_cbc(&iv, &mut blob)
            .unwrap();
    } else {
        TripleDes::new(&derived[..24])
            .unwrap()
            .encrypt_cbc(&wrap_iv, &mut blob)
            .unwrap();
    }

    let mut image = vec![0u8; data_offset + data_size];
    image[..8].copy_from_slice(b"encrcdsa");
    image[8..12].copy_from_slice(&2u32.to_be_bytes());
    image[12..16].copy_from_slice(&16u32.to_be_bytes());
    image[16..20].copy_from_slice(&5u32.to_be_bytes());
    image[20..24].copy_from_slice(&0x8000_0001u32.to_be_bytes());
    image[24..28].copy_from_slice(&aes_key_bits.to_be_bytes());
    image[28..32].copy_from_slice(&0x5bu32.to_be_bytes());
    image[32..36].copy_from_slice(&160u32.to_be_bytes());
    image[52..56].copy_from_slice(&(chunk_size as u32).to_be_bytes());
    image[56..64].copy_from_slice(&(data_size as u64).to_be_bytes());
    image[64..72].copy_from_slice(&(data_offset as u64).to_be_bytes());
    image[72..76].copy_from_slice(&1u32.to_be_bytes());
    // One type-1 descriptor: protector at 96, 616 bytes.
    image[76..80].copy_from_slice(&1u32.to_be_bytes());
    image[80..88].copy_from_slice(&96u64.to_be_bytes());
    image[88..96].copy_from_slice(&616u64.to_be_bytes());
    let prot = 96;
    image[prot..prot + 4].copy_from_slice(&0x67u32.to_be_bytes());
    image[prot + 4..prot + 12].copy_from_slice(&V2_ITERATIONS.to_be_bytes());
    image[prot + 12..prot + 16].copy_from_slice(&20u32.to_be_bytes());
    image[prot + 16..prot + 36].copy_from_slice(&salt);
    image[prot + 48..prot + 52].copy_from_slice(&8u32.to_be_bytes());
    image[prot + 52..prot + 60].copy_from_slice(&wrap_iv);
    image[prot + 84..prot + 88].copy_from_slice(&192u32.to_be_bytes());
    image[prot + 88..prot + 92].copy_from_slice(&wrap_algorithm.to_be_bytes());
    image[prot + 92..prot + 96].copy_from_slice(&7u32.to_be_bytes());
    image[prot + 96..prot + 100].copy_from_slice(&6u32.to_be_bytes());
    image[prot + 100..prot + 104].copy_from_slice(&(blob.len() as u32).to_be_bytes());
    image[prot + 104..prot + 104 + blob.len()].copy_from_slice(&blob);

    let plaintext = legacy_plaintext(data_size);
    image[data_offset..].copy_from_slice(&plaintext);
    encrypt_legacy_chunks_any(&mut image[data_offset..], chunk_size, &aes_key, &hmac_key);
    (image, plaintext)
}

#[test]
fn legacy_v2_passphrase_unlocks_3des_wrap() {
    let (image, plaintext) = build_legacy_v2_passphrase(V2_WRAP_3DES, 128, false);
    let mut vault = FileVault::open(&image).expect("open v2 image");
    assert_eq!(vault.metadata().pbkdf2_iterations, Some(4096));
    assert_eq!(
        vault.metadata().pbkdf2_salt.as_deref(),
        Some(&[0x33u8; 20][..])
    );
    vault.unlock(V2_PASSPHRASE).expect("unlock with passphrase");
    assert_eq!(vault.read_decrypted(0, plaintext.len()).unwrap(), plaintext);
}

#[test]
fn legacy_v2_passphrase_unlocks_aes_wrap_aes256() {
    let (image, plaintext) = build_legacy_v2_passphrase(V2_WRAP_AES, 256, false);
    let mut vault = FileVault::open(&image).expect("open v2 image");
    assert_eq!(
        vault.metadata().encryption,
        "AES-256-CBC with HMAC-SHA1 IVs"
    );
    vault.unlock(V2_PASSPHRASE).expect("unlock with passphrase");
    assert_eq!(vault.read_decrypted(0, plaintext.len()).unwrap(), plaintext);
}

#[test]
fn legacy_v2_wrong_passphrase() {
    let (image, _) = build_legacy_v2_passphrase(V2_WRAP_AES, 128, false);
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"not the passphrase"),
        Err(FileVaultError::WrongPassphrase)
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn legacy_v2_tampered_marker_is_wrong_passphrase() {
    let (image, _) = build_legacy_v2_passphrase(V2_WRAP_3DES, 128, true);
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(V2_PASSPHRASE),
        Err(FileVaultError::WrongPassphrase)
    ));
}

/// Wrap one key the way `des3_ede_unwrap_key` unwraps it, with a chosen
/// four-byte signature in place of the usual zeros.
fn wrap_v1_key(key: &[u8], derived: &[u8; 24], signature: [u8; 4]) -> Vec<u8> {
    let cipher = TripleDes::new(derived).unwrap();
    let mut inner = signature.to_vec();
    inner.extend_from_slice(key);
    let mut inner = pkcs7_padded(&inner, 8);
    let iv = [9u8; 8];
    cipher.encrypt_cbc(&iv, &mut inner).unwrap();
    let mut reversed = iv.to_vec();
    reversed.extend_from_slice(&inner);
    reversed.reverse();
    let mut outer = pkcs7_padded(&reversed, 8);
    cipher
        .encrypt_cbc(
            &[0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05],
            &mut outer,
        )
        .unwrap();
    outer
}

fn build_legacy_v1_passphrase(block_size_field: u32, signature: [u8; 4]) -> (Vec<u8>, Vec<u8>) {
    let aes_key = [
        (0xA0u8),
        0xA1,
        0xA2,
        0xA3,
        0xA4,
        0xA5,
        0xA6,
        0xA7,
        0xA8,
        0xA9,
        0xAA,
        0xAB,
        0xAC,
        0xAD,
        0xAE,
        0xAF,
    ];
    let hmac_key = [0xB5u8; 20];
    let chunk_size = if block_size_field == 0 {
        4096
    } else {
        block_size_field as usize
    };
    let data_size = 8192usize;
    let salt = [0x33u8; 20];
    let mut derived = [0u8; 24];
    pbkdf2(
        HashAlgorithm::Sha1,
        b"v1 test passphrase",
        &salt,
        1000,
        &mut derived,
    )
    .unwrap();
    let wrapped_aes = wrap_v1_key(&aes_key, &derived, signature);
    let wrapped_hmac = wrap_v1_key(&hmac_key, &derived, signature);

    let mut image = vec![0u8; data_size + 1276];
    let plaintext = legacy_plaintext(data_size);
    image[..data_size].copy_from_slice(&plaintext);
    encrypt_legacy_chunks_any(&mut image[..data_size], chunk_size, &aes_key, &hmac_key);
    let header = data_size;
    image[header + 16..header + 20].copy_from_slice(&block_size_field.to_be_bytes());
    image[header + 48..header + 52].copy_from_slice(&1000u32.to_be_bytes());
    image[header + 52..header + 56].copy_from_slice(&20u32.to_be_bytes());
    image[header + 56..header + 76].copy_from_slice(&salt);
    image[header + 136..header + 140].copy_from_slice(&(wrapped_aes.len() as u32).to_be_bytes());
    image[header + 140..header + 140 + wrapped_aes.len()].copy_from_slice(&wrapped_aes);
    image[header + 436..header + 440].copy_from_slice(&(wrapped_hmac.len() as u32).to_be_bytes());
    image[header + 440..header + 440 + wrapped_hmac.len()].copy_from_slice(&wrapped_hmac);
    let magic_offset = image.len() - 8;
    image[magic_offset..].copy_from_slice(b"cdsaencr");
    (image, plaintext)
}

#[test]
fn legacy_v1_passphrase_unlocks_and_reads_block_size_field() {
    let (image, plaintext) = build_legacy_v1_passphrase(512, [0, 0, 0, 0]);
    let mut vault = FileVault::open(&image).expect("open v1 image");
    // The block-size field at offset 16 is honoured when nonzero.
    assert_eq!(vault.metadata().block_size, Some(512));
    vault.unlock(b"v1 test passphrase").expect("unlock");
    assert_eq!(vault.read_decrypted(0, plaintext.len()).unwrap(), plaintext);
}

#[test]
fn legacy_v1_wrong_passphrase_and_bad_signature() {
    let (image, _) = build_legacy_v1_passphrase(512, [0, 0, 0, 0]);
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"wrong"),
        Err(FileVaultError::WrongPassphrase)
    ));

    let (image, _) = build_legacy_v1_passphrase(512, [1, 0, 0, 0]);
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"v1 test passphrase"),
        Err(FileVaultError::WrongPassphrase)
    ));
}

fn sparsebundle_plist(band_size: usize, size: usize) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\
         <key>band-size</key><integer>{band_size}</integer>\n\
         <key>size</key><integer>{size}</integer>\n</dict>\n</plist>\n"
    )
}

#[test]
fn sparsebundle_assembly_clear_fills_missing_bands() {
    let dir = temp_test_dir("clear");
    std::fs::create_dir_all(dir.join("bands")).unwrap();
    std::fs::write(dir.join("Info.plist"), sparsebundle_plist(1024, 3072)).unwrap();
    std::fs::write(dir.join("bands/0"), vec![0xA1u8; 1024]).unwrap();
    std::fs::write(dir.join("bands/2"), vec![0xC3u8; 512]).unwrap();
    let assembled = assemble_sparsebundle(&dir).unwrap();
    assert_eq!(assembled.band_size, 1024);
    assert_eq!(assembled.bytes.len(), 3072);
    assert!(assembled.bytes[..1024].iter().all(|b| *b == 0xA1));
    assert!(assembled.bytes[1024..2048].iter().all(|b| *b == 0));
    assert!(assembled.bytes[2048..2560].iter().all(|b| *b == 0xC3));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sparsebundle_assembly_rejects_max_band_index_without_overflow() {
    // A band file whose hex name parses to u64::MAX must be a typed
    // error, not an overflow panic on `last + 1`.
    let dir = temp_test_dir("bandmax");
    std::fs::create_dir_all(dir.join("bands")).unwrap();
    std::fs::write(dir.join("bands/ffffffffffffffff"), vec![0xA1u8; 1024]).unwrap();
    assert!(assemble_sparsebundle(&dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sparsebundle_assembly_encrypted_reads_with_band_restart() {
    let (image, plaintext) = build_legacy_v2_passphrase(V2_WRAP_3DES, 128, false);
    let data_offset = 832usize;
    // Re-encrypt the data with chunk numbering restarted every 1024 bytes,
    // as an encrypted sparsebundle's bands are encrypted.
    let aes_key: Vec<u8> = (0..16u8).map(|i| 0xA0 + i).collect();
    let hmac_key = [0xA5u8; 20];
    let mut ciphertext = plaintext.clone();
    for band in ciphertext.chunks_mut(1024) {
        encrypt_legacy_chunks_any(band, 512, &aes_key, &hmac_key);
    }
    let mut token = image[..data_offset].to_vec();
    token[56..64].copy_from_slice(&0u64.to_be_bytes()); // a token records no data length
    let dir = temp_test_dir("encrypted");
    std::fs::create_dir_all(dir.join("bands")).unwrap();
    std::fs::write(
        dir.join("Info.plist"),
        sparsebundle_plist(1024, plaintext.len()),
    )
    .unwrap();
    std::fs::write(dir.join("token"), &token).unwrap();
    for (index, band) in ciphertext.chunks(1024).enumerate() {
        std::fs::write(dir.join(format!("bands/{index:x}")), band).unwrap();
    }
    let assembled = assemble_sparsebundle(&dir).unwrap();
    assert_eq!(assembled.band_size, 1024);
    let mut vault = FileVault::open_sparsebundle(&assembled.bytes, assembled.band_size).unwrap();
    vault
        .unlock(V2_PASSPHRASE)
        .expect("unlock assembled bundle");
    assert_eq!(vault.read_decrypted(0, plaintext.len()).unwrap(), plaintext);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Robustness and secrecy
// ---------------------------------------------------------------------------

#[test]
fn tiny_and_unknown_inputs() {
    assert!(matches!(
        FileVault::open(&[]),
        Err(FileVaultError::TooSmall { .. })
    ));
    assert!(matches!(
        FileVault::open(b"1234567"),
        Err(FileVaultError::TooSmall { .. })
    ));
    assert!(matches!(
        FileVault::open(&vec![0u8; 100_000]),
        Err(FileVaultError::NotFileVault)
    ));
}

#[test]
fn hostile_inputs_never_panic() {
    let valid = build_image().image;
    for length in [
        0usize, 1, 7, 8, 88, 511, 512, 513, 4096, 8192, 16384, 20_000, 40_000,
    ] {
        let slice = &valid[..length.min(valid.len())];
        if let Ok(mut vault) = FileVault::open(slice) {
            let _ = vault.unlock(b"x");
            let _ = vault.read_decrypted(0, 4096);
            let _ = vault.describe();
            let _ = format!("{vault:?}");
        }
    }

    // Single-byte mutations of the 512-byte header must stay panic-free.
    for offset in (0..512).step_by(8) {
        let mut image = valid.clone();
        image[offset] ^= 0xff;
        if let Ok(mut vault) = FileVault::open(&image) {
            let _ = vault.unlock(PASSPHRASE);
            let _ = vault.read_decrypted(0, 1024);
            let _ = format!("{vault:?}");
        }
    }

    // Pseudo-random data of several lengths.
    let mut state = 0x1234_5678u32;
    let mut random = vec![0u8; 65_536];
    for byte in &mut random {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        *byte = (state >> 16) as u8;
    }
    for length in [8, 512, 4096, 8192, 65_536] {
        let _ = FileVault::open(&random[..length]);
    }
}

#[test]
fn debug_output_redacts_key_material() {
    let synthetic = build_image();
    let mut vault = FileVault::open(&synthetic.image).unwrap();
    vault.unlock(PASSPHRASE).unwrap();
    let debug = format!("{vault:?}");
    // The VMK, the KEK and the metadata key data must not appear.
    for secret in [VMK, KEK, KEY_DATA] {
        assert!(
            !debug.contains(hex_bytes(&secret).as_str()),
            "Debug output leaked key material: {debug}"
        );
        assert!(
            !debug.contains(&format!("{secret:?}")),
            "Debug output leaked key material: {debug}"
        );
    }
    assert!(debug.contains("CoreStorage"));
    // Metadata is key-free by design.
    let metadata_debug = format!("{:?}", vault.metadata());
    assert!(!metadata_debug.contains(hex_bytes(&VMK).as_str()));
    assert!(!metadata_debug.contains(hex_bytes(&KEY_DATA).as_str()));
}

// ---------------------------------------------------------------------------
// APFS container with a keybag
// ---------------------------------------------------------------------------

const APFS_BLOCKS: usize = 16;
const APFS_OMAP: usize = 2;
const APFS_OMAP_TREE: usize = 3;
const APFS_CONTAINER_KEYBAG: usize = 4;
const APFS_VOLUME_KEYBAG: usize = 5;
const APFS_VOLUME: usize = 6;
const APFS_DATA: usize = 7;
const APFS_VOLUME_OMAP: usize = 8;
const APFS_VOLUME_OMAP_TREE: usize = 9;
const APFS_FS_TREE: usize = 10;
const APFS_FS_TREE_OID: u64 = 200;
const APFS_FS_TREE_LEAF: usize = 11;
const APFS_FS_TREE_LEAF_OID: u64 = 201;
const APFS_CONTAINER_UUID: [u8; 16] = [0x42; 16];
const APFS_VOLUME_UUID: [u8; 16] = [0x11; 16];
const APFS_KEK_USER_UUID: [u8; 16] = [0x77; 16];
const APFS_KEK: [u8; 32] = [0x44; 32];
const APFS_VEK: [u8; 32] = [0x55; 32];
const APFS_KEK_SALT: [u8; 16] = [0x66; 16];
const APFS_ITERATIONS: u32 = 1000;

fn put_u16(block: &mut [u8], offset: usize, value: u16) {
    block[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(block: &mut [u8], offset: usize, value: u32) {
    block[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(block: &mut [u8], offset: usize, value: u64) {
    block[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn ber(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(value);
    out
}

fn ber_u32(tag: u8, value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
    ber(tag, &bytes[first..])
}

/// A wrapped key record (`SEQUENCE { ..., [3] keyblob }`).
fn apfs_key_record(
    uuid: &[u8; 16],
    wrapped_key: &[u8],
    iterations: Option<u32>,
    salt: Option<&[u8]>,
) -> Vec<u8> {
    let mut keyblob = ber(0x80, &[0]);
    keyblob.extend_from_slice(&ber(0x81, uuid));
    keyblob.extend_from_slice(&ber(0x82, &[0u8; 8]));
    keyblob.extend_from_slice(&ber(0x83, wrapped_key));
    if let Some(iterations) = iterations {
        keyblob.extend_from_slice(&ber_u32(0x84, iterations));
    }
    if let Some(salt) = salt {
        keyblob.extend_from_slice(&ber(0x85, salt));
    }
    let mut sequence = ber(0x80, &[0]);
    sequence.extend_from_slice(&ber(0x81, &[0x11; 32]));
    sequence.extend_from_slice(&ber(0x82, &[0x22; 8]));
    sequence.extend_from_slice(&ber(0xA3, &keyblob));
    ber(0x30, &sequence)
}

fn apfs_keybag_object(object_type: u32, entries: &[([u8; 16], u16, Vec<u8>)]) -> Vec<u8> {
    let mut block = vec![0u8; BLOCK];
    put_u64(&mut block, 8, 1);
    put_u64(&mut block, 16, 1);
    put_u32(&mut block, 24, object_type);
    put_u16(&mut block, 32, 2);
    put_u16(&mut block, 34, entries.len() as u16);
    let mut offset = 48;
    for (uuid, tag, data) in entries {
        block[offset..offset + 16].copy_from_slice(uuid);
        put_u16(&mut block, offset + 16, *tag);
        put_u16(&mut block, offset + 18, data.len() as u16);
        block[offset + 24..offset + 24 + data.len()].copy_from_slice(data);
        offset += ((24 + data.len() + 15) & !15).max(16);
    }
    put_u32(&mut block, 36, (offset - 32) as u32);
    apfs_object(block)
}

fn apfs_encrypt_keybag(block: &mut [u8], uuid: &[u8; 16], block_index: usize) {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(uuid);
    key[16..].copy_from_slice(uuid);
    let first_sector = (block_index * BLOCK / SECTOR) as u64;
    for (index, sector) in block.chunks_mut(SECTOR).enumerate() {
        aes_xts_encrypt(&key, first_sector + index as u64, sector).unwrap();
    }
}

fn apfs_write_node(
    block: &mut [u8],
    oid: u64,
    xid: u64,
    entries: &[(Vec<u8>, Vec<u8>)],
    key_size: u32,
    val_size: u32,
) {
    put_u64(block, 8, oid);
    put_u64(block, 16, xid);
    put_u32(block, 24, 0x4000_0002); // B-tree root object, physical
    put_u16(block, 32, 0x1 | 0x2 | 0x4); // root, leaf, fixed key/value size
    put_u16(block, 34, 0);
    put_u32(block, 36, entries.len() as u32);
    put_u16(block, 40, 0);
    put_u16(block, 42, (entries.len() * 4) as u16);
    let keys_start = 56 + entries.len() * 4;
    let values_start = BLOCK - 40;
    let mut key_offset = 0usize;
    let mut value_offset = 0usize;
    for (index, (key, value)) in entries.iter().enumerate() {
        let key_pos = keys_start + key_offset;
        block[key_pos..key_pos + key.len()].copy_from_slice(key);
        value_offset += value.len();
        let value_pos = values_start - value_offset;
        block[value_pos..value_pos + value.len()].copy_from_slice(value);
        put_u16(block, 56 + index * 4, key_offset as u16);
        put_u16(block, 56 + index * 4 + 2, value_offset as u16);
        key_offset += key_size as usize;
    }
    let info = BLOCK - 40;
    put_u32(block, info, 0);
    put_u32(block, info + 4, BLOCK as u32);
    put_u32(block, info + 8, key_size);
    put_u32(block, info + 12, val_size);
    put_u64(block, info + 24, entries.len() as u64);
    put_u64(block, info + 32, 1);
}

/// Write a variable-size B-tree node (the fs-tree form) with an 8-byte
/// table of contents per entry. The object type, flags and level are
/// the caller's: type 2 for a root object, type 3 for a non-root node.
/// Only a root node carries the 40-byte footer at the block end, and
/// only its values grow down from that footer.
fn apfs_write_variable_node(
    block: &mut [u8],
    oid: u64,
    xid: u64,
    object_type: u32,
    flags: u16,
    level: u16,
    entries: &[(Vec<u8>, Vec<u8>)],
) {
    put_u64(block, 8, oid);
    put_u64(block, 16, xid);
    put_u32(block, 24, object_type);
    put_u16(block, 32, flags);
    put_u16(block, 34, level);
    put_u32(block, 36, entries.len() as u32);
    put_u16(block, 40, 0);
    put_u16(block, 42, (entries.len() * 8) as u16);
    let keys_start = 56 + entries.len() * 8;
    let values_start = if flags & 0x1 != 0 { BLOCK - 40 } else { BLOCK };
    let mut key_offset = 0usize;
    let mut value_offset = 0usize;
    for (index, (key, value)) in entries.iter().enumerate() {
        let key_pos = keys_start + key_offset;
        block[key_pos..key_pos + key.len()].copy_from_slice(key);
        value_offset += value.len();
        let value_pos = values_start - value_offset;
        block[value_pos..value_pos + value.len()].copy_from_slice(value);
        put_u16(block, 56 + index * 8, key_offset as u16);
        put_u16(block, 56 + index * 8 + 2, key.len() as u16);
        put_u16(block, 56 + index * 8 + 4, value_offset as u16);
        put_u16(block, 56 + index * 8 + 6, value.len() as u16);
        key_offset += key.len();
    }
    if flags & 0x1 != 0 {
        let info = BLOCK - 40;
        put_u32(block, info, 0);
        put_u32(block, info + 4, BLOCK as u32);
        put_u64(block, info + 24, entries.len() as u64);
        put_u64(block, info + 32, 1);
    }
}

/// A minimal APFS container: NXSB, checkpoint map, container object map and
/// volume superblock, plus the container and volume keybags and one data block
/// encrypted with the volume key.
fn build_apfs_container() -> (Vec<u8>, Vec<u8>) {
    build_apfs_container_with(|_| {})
}

/// Like [`build_apfs_container`], but `configure` can add to or replace the
/// volume keybag entries (each is a UUID, a tag and the entry data).
fn build_apfs_container_with(
    configure: impl FnOnce(&mut Vec<([u8; 16], u16, Vec<u8>)>),
) -> (Vec<u8>, Vec<u8>) {
    let mut image = vec![0u8; APFS_BLOCKS * BLOCK];

    {
        let block = &mut image[..BLOCK];
        put_u64(block, 8, 1);
        put_u64(block, 16, 1);
        put_u32(block, 24, 1); // NX superblock
        put_u32(block, 32, 0x4253_584E); // "NXSB"
        put_u32(block, 36, BLOCK as u32);
        put_u64(block, 40, APFS_BLOCKS as u64);
        block[72..88].copy_from_slice(&APFS_CONTAINER_UUID);
        put_u64(block, 88, 500);
        put_u64(block, 96, 2);
        put_u32(block, 104, 2); // checkpoint descriptor blocks
        put_u64(block, 112, 1); // checkpoint descriptor base
        put_u32(block, 136, 0); // descriptor index
        put_u32(block, 140, 2); // descriptor length
        put_u64(block, 152, 500); // spaceman
        put_u64(block, 160, APFS_OMAP as u64);
        put_u64(block, 168, 501); // reaper
        put_u32(block, 180, 1);
        put_u64(block, 184, 100); // volume oid
        put_u64(block, 0x510, APFS_CONTAINER_KEYBAG as u64);
        put_u64(block, 0x518, 1);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Checkpoint map: the container object map at block 2.
        let block = &mut image[BLOCK..2 * BLOCK];
        put_u64(block, 8, 2);
        put_u64(block, 16, 1);
        put_u32(block, 24, 0x8000_000C); // checkpoint map, ephemeral
        put_u32(block, 36, 1);
        put_u64(block, 40 + 24, APFS_OMAP as u64);
        put_u64(block, 40 + 32, APFS_OMAP as u64);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Container object map.
        let block = &mut image[APFS_OMAP * BLOCK..(APFS_OMAP + 1) * BLOCK];
        put_u64(block, 8, APFS_OMAP as u64);
        put_u64(block, 16, 1);
        put_u32(block, 24, 0x4000_000B); // object map, physical
        put_u32(block, 40, 0x4000_0002); // tree type: B-tree, physical
        put_u64(block, 48, APFS_OMAP_TREE as u64);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Object map B-tree: volume oid 100 at xid 1 maps to block 6.
        let block = &mut image[APFS_OMAP_TREE * BLOCK..(APFS_OMAP_TREE + 1) * BLOCK];
        let mut key = Vec::new();
        key.extend_from_slice(&100u64.to_le_bytes());
        key.extend_from_slice(&1u64.to_le_bytes());
        let mut value = vec![0u8; 16];
        put_u64(&mut value, 8, APFS_VOLUME as u64);
        apfs_write_node(block, APFS_OMAP_TREE as u64, 1, &[(key, value)], 16, 16);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Volume superblock: encrypted. Its fs-tree holds the extent
        // record that makes the data block volume-owned.
        let block = &mut image[APFS_VOLUME * BLOCK..(APFS_VOLUME + 1) * BLOCK];
        put_u64(block, 8, 100);
        put_u64(block, 16, 1);
        put_u32(block, 24, 0xD); // FS object
        put_u32(block, 32, 0x4253_5041); // "APSB"
        put_u16(block, 0x60, 5);
        put_u16(block, 0x62, 0);
        put_u32(block, 0x64, 1);
        put_u32(block, 0x68, 4);
        put_u32(block, 0x6C, 0x10);
        put_u16(block, 0x70, 1);
        put_u64(block, 128, APFS_VOLUME_OMAP as u64); // volume omap
        put_u64(block, 136, APFS_FS_TREE_OID); // fs-tree root
        block[240..256].copy_from_slice(&APFS_VOLUME_UUID);
        put_u64(block, 264, 0); // APFS_FS_UNENCRYPTED clear
        block[704..711].copy_from_slice(b"ApfsVol");
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Volume object map: its root tree maps the fs-tree root oid
        // and its leaf oid to blocks 10 and 11. The leaf holds one
        // file-extent record for the data block. The APSB names the
        // omap by its block, as writers do.
        let block = &mut image[APFS_VOLUME_OMAP * BLOCK..(APFS_VOLUME_OMAP + 1) * BLOCK];
        put_u64(block, 8, APFS_VOLUME_OMAP as u64);
        put_u64(block, 16, 1);
        put_u32(block, 24, 0x4000_000B); // object map, physical
        put_u32(block, 40, 0x4000_0002); // tree type: B-tree, physical
        put_u64(block, 48, APFS_VOLUME_OMAP_TREE as u64);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        let block = &mut image[APFS_VOLUME_OMAP_TREE * BLOCK..(APFS_VOLUME_OMAP_TREE + 1) * BLOCK];
        let mut entries = Vec::new();
        for (oid, paddr) in [
            (APFS_FS_TREE_OID, APFS_FS_TREE),
            (APFS_FS_TREE_LEAF_OID, APFS_FS_TREE_LEAF),
        ] {
            let mut key = Vec::new();
            key.extend_from_slice(&oid.to_le_bytes());
            key.extend_from_slice(&1u64.to_le_bytes());
            let mut value = vec![0u8; 16];
            put_u32(&mut value, 4, BLOCK as u32);
            put_u64(&mut value, 8, paddr as u64);
            entries.push((key, value));
        }
        apfs_write_node(block, APFS_VOLUME_OMAP_TREE as u64, 1, &entries, 16, 16);
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    {
        // Fs-tree, two levels as on a real volume: the root object
        // (type 2, level 1) points at the leaf oid, and the non-root
        // leaf node (type 3, level 0) holds one extent record
        // (inode 16, logical 0) covering the data block.
        let mut key = Vec::new();
        key.extend_from_slice(&(16u64 | (8u64 << 60)).to_le_bytes()); // inode 16, file extent
        key.extend_from_slice(&0u64.to_le_bytes()); // logical block 0
        let mut value = vec![0u8; 24];
        put_u64(&mut value, 0, BLOCK as u64); // length and flags
        put_u64(&mut value, 8, APFS_DATA as u64); // physical block

        let block = &mut image[APFS_FS_TREE * BLOCK..(APFS_FS_TREE + 1) * BLOCK];
        apfs_write_variable_node(
            block,
            APFS_FS_TREE_OID,
            1,
            0x2, // B-tree root object, virtual
            0x1, // root
            1,   // level: internal
            &[(key.clone(), APFS_FS_TREE_LEAF_OID.to_le_bytes().to_vec())],
        );
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);

        let block = &mut image[APFS_FS_TREE_LEAF * BLOCK..(APFS_FS_TREE_LEAF + 1) * BLOCK];
        apfs_write_variable_node(
            block,
            APFS_FS_TREE_LEAF_OID,
            1,
            0x3, // B-tree node, virtual
            0x2, // leaf
            0,   // level: leaf
            &[(key, value)],
        );
        let stamped = apfs_object(block.to_vec());
        block.copy_from_slice(&stamped);
    }

    let mut derived = [0u8; 32];
    pbkdf2_hmac_sha256(PASSPHRASE, &APFS_KEK_SALT, APFS_ITERATIONS, &mut derived).unwrap();
    let wrapped_kek = aes_key_wrap(&derived, &APFS_KEK).unwrap();
    let wrapped_vek = aes_key_wrap(&APFS_KEK, &APFS_VEK).unwrap();
    let vek_record = apfs_key_record(&APFS_VOLUME_UUID, &wrapped_vek, None, None);
    let kek_record = apfs_key_record(
        &APFS_KEK_USER_UUID,
        &wrapped_kek,
        Some(APFS_ITERATIONS),
        Some(&APFS_KEK_SALT),
    );
    let mut prange = Vec::new();
    prange.extend_from_slice(&(APFS_VOLUME_KEYBAG as u64).to_le_bytes());
    prange.extend_from_slice(&1u64.to_le_bytes());
    let mut container_keybag = apfs_keybag_object(
        0x6B65_7973, // 'keys'
        &[
            (APFS_VOLUME_UUID, 2, vek_record),
            (APFS_VOLUME_UUID, 3, prange),
        ],
    );
    let mut volume_entries = vec![(APFS_KEK_USER_UUID, 3, kek_record)];
    configure(&mut volume_entries);
    let mut volume_keybag = apfs_keybag_object(
        0x7265_6373, // 'recs'
        &volume_entries,
    );
    apfs_encrypt_keybag(
        &mut container_keybag,
        &APFS_CONTAINER_UUID,
        APFS_CONTAINER_KEYBAG,
    );
    apfs_encrypt_keybag(&mut volume_keybag, &APFS_VOLUME_UUID, APFS_VOLUME_KEYBAG);
    image[APFS_CONTAINER_KEYBAG * BLOCK..(APFS_CONTAINER_KEYBAG + 1) * BLOCK]
        .copy_from_slice(&container_keybag);
    image[APFS_VOLUME_KEYBAG * BLOCK..(APFS_VOLUME_KEYBAG + 1) * BLOCK]
        .copy_from_slice(&volume_keybag);

    let plaintext: Vec<u8> = (0..BLOCK).map(|index| (index % 251) as u8).collect();
    let mut ciphertext = plaintext.clone();
    let first_sector = (APFS_DATA * BLOCK / SECTOR) as u64;
    for (index, sector) in ciphertext.chunks_mut(SECTOR).enumerate() {
        aes_xts_encrypt(&APFS_VEK, first_sector + index as u64, sector).unwrap();
    }
    image[APFS_DATA * BLOCK..(APFS_DATA + 1) * BLOCK].copy_from_slice(&ciphertext);

    (image, plaintext)
}

#[test]
fn apfs_container_unlocks_with_passphrase_and_reads() {
    let (image, plaintext) = build_apfs_container();
    let mut vault = FileVault::open(&image).expect("open APFS container");
    assert_eq!(vault.kind(), FileVaultKind::Apfs);
    assert!(!vault.is_unlocked());
    assert!(matches!(
        vault.read_decrypted(0, 16),
        Err(FileVaultError::Locked)
    ));

    let metadata = vault.metadata().clone();
    assert_eq!(metadata.pbkdf2_iterations, Some(APFS_ITERATIONS));
    assert_eq!(
        metadata.pbkdf2_salt.as_deref(),
        Some(APFS_KEK_SALT.as_slice())
    );
    assert_eq!(metadata.volume_name.as_deref(), Some("ApfsVol"));
    assert_eq!(metadata.crypto_users, 1);
    assert_eq!(metadata.wrapped_volume_keys, 1);
    assert_eq!(metadata.field("keybag entries"), Some("2"));
    assert_eq!(
        metadata.volume_uuid.as_deref(),
        Some(uuid_string(&APFS_VOLUME_UUID).as_str())
    );
    assert_eq!(
        metadata.field("volume crypto"),
        Some("v5.0 flags 0x00000001 class 0x00000004 key OS 0x00000010 revision 1")
    );
    assert_eq!(metadata.field("encrypted"), Some("yes"));

    vault.unlock(PASSPHRASE).expect("unlock APFS");
    assert!(vault.is_unlocked());
    assert!(vault.describe().contains("unlocked"));
    let hierarchy = vault.key_hierarchy().expect("key hierarchy");
    assert_eq!(hierarchy.user_count(), 1);
    assert_eq!(hierarchy.unlocked_index(), Some(0));
    assert_eq!(hierarchy.vek_strength(), Some(256));
    let hierarchy_debug = format!("{hierarchy:?}");
    assert!(!hierarchy_debug.contains("[85, 85"), "{hierarchy_debug}");
    assert!(!hierarchy_debug.contains("[68, 68"), "{hierarchy_debug}");

    let offset = APFS_DATA * BLOCK;
    assert_eq!(
        vault.read_decrypted(offset, 512).unwrap().as_slice(),
        &plaintext[..512]
    );
    // Unaligned, spanning a sector boundary.
    assert_eq!(
        vault.read_decrypted(offset + 500, 100).unwrap().as_slice(),
        &plaintext[500..600]
    );
    assert!(vault.read_decrypted(offset, 0).unwrap().is_empty());
    assert!(matches!(
        vault.read_decrypted(APFS_BLOCKS * BLOCK, 16),
        Err(FileVaultError::OffsetOutOfRange { .. })
    ));
}

#[test]
fn apfs_container_wrong_passphrase() {
    let (image, _) = build_apfs_container();
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"not the passphrase"),
        Err(FileVaultError::WrongPassphrase)
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn apfs_secure_enclave_record_requires_sep() {
    let (image, _) = build_apfs_container_with(|entries| {
        entries.clear();
        // A valid wrapped KEK with no PBKDF2 parameters: only the SEP can
        // unwrap it, so a passphrase must not be reported as wrong.
        let wrapped = aes_key_wrap(&[0xAB; 32], &APFS_KEK).unwrap();
        entries.push((
            APFS_KEK_USER_UUID,
            3,
            apfs_key_record(&APFS_KEK_USER_UUID, &wrapped, None, None),
        ));
    });
    let mut vault = FileVault::open(&image).expect("open APFS container");
    assert_eq!(vault.metadata().field("Secure Enclave records"), Some("1"));
    assert!(matches!(
        vault.unlock(PASSPHRASE),
        Err(FileVaultError::SeKeyRequired)
    ));
    assert!(!vault.is_unlocked());
    assert!(vault.key_hierarchy().is_none());
}

#[test]
fn apfs_debug_output_redacts_keys() {
    let (image, _) = build_apfs_container();
    let mut vault = FileVault::open(&image).unwrap();
    vault.unlock(PASSPHRASE).unwrap();
    let debug = format!("{vault:?}");
    for secret in [APFS_VEK, APFS_KEK] {
        assert!(
            !debug.contains(hex_bytes(&secret).as_str()),
            "Debug output leaked key material: {debug}"
        );
    }
    assert!(debug.contains("APFS"));
}

// ---------------------------------------------------------------------------
// 3DES-EDE and FileVault 1 passphrase unlock
// ---------------------------------------------------------------------------

/// Fixed IV of the outer 3DES-CBC layer of the legacy key wrap (`vfdecrypt`).
const LEGACY_WRAP_IV: [u8; 8] = [0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05];

#[test]
fn triple_des_ede_matches_nist_vectors() {
    // NIST SP 800-67 Appendix B.1. The standard's plaintext has a typo
    // ("qufck"), so the hex is used instead of the ASCII.
    let key = hex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123");
    let cipher = TripleDes::new(&key).expect("24-byte key");
    let plaintext = hex("54686520717566636B2062726F776E20666F78206A756D70");
    let expected = hex("A826FD8CE53B855FCCE21C8112256FE668D5C05DD9B6B900");
    for (index, want) in expected.chunks_exact(8).enumerate() {
        let source = &plaintext[index * 8..index * 8 + 8];
        let mut block = [0u8; 8];
        block.copy_from_slice(source);
        cipher.encrypt_block(&mut block);
        assert_eq!(&block[..], want, "block {index}");
        cipher.decrypt_block(&mut block);
        assert_eq!(&block[..], source, "block {index} round trip");
    }
}

#[test]
fn triple_des_ede_two_key_is_three_key_with_repeated_k1() {
    let two_key = TripleDes::new(&hex("0123456789ABCDEF23456789ABCDEF01")).expect("16-byte key");
    let three_key = TripleDes::new(&hex("0123456789ABCDEF23456789ABCDEF010123456789ABCDEF"))
        .expect("24-byte key");
    let mut block = [0u8; 8];
    block.copy_from_slice(&hex("5468652071756963"));
    let mut other = block;
    two_key.encrypt_block(&mut block);
    three_key.encrypt_block(&mut other);
    assert_eq!(block, other);
    // OpenSSL des-ede with the same key and block.
    assert_eq!(block, [0x04, 0xA3, 0xAA, 0xA7, 0x95, 0x4D, 0xF2, 0x41]);
}

#[test]
fn triple_des_cbc_round_trips_and_rejects_partial_blocks() {
    let cipher = TripleDes::new(&[0x42; 24]).expect("24-byte key");
    let iv = [0x24; 8];
    let plaintext: Vec<u8> = (0..64).map(|index| index as u8).collect();
    let mut data = plaintext.clone();
    cipher.encrypt_cbc(&iv, &mut data).unwrap();
    assert_ne!(data, plaintext);
    cipher.decrypt_cbc(&iv, &mut data).unwrap();
    assert_eq!(data, plaintext);
    assert!(matches!(
        cipher.encrypt_cbc(&iv, &mut [0u8; 7]),
        Err(FileVaultError::InvalidStructure(_))
    ));
    assert!(matches!(
        cipher.decrypt_cbc(&iv, &mut [0u8; 9]),
        Err(FileVaultError::InvalidStructure(_))
    ));
    // Only 16- and 24-byte keys are EDE keys.
    assert!(TripleDes::new(&[0u8; 8]).is_none());
    assert!(TripleDes::new(&[0u8; 20]).is_none());
    assert!(TripleDes::new(&[0u8; 25]).is_none());
}

/// The inverse of the FileVault 1 key unwrap: pad, encrypt the inner layer,
/// reverse it with its IV in front, then encrypt the outer layer.
fn des3_wrap_key(derived: &[u8; 24], key: &[u8]) -> Vec<u8> {
    let cipher = TripleDes::new(derived).expect("24-byte key");
    let mut cekicv = vec![0u8; 4];
    cekicv.extend_from_slice(key);
    let padding = 8 - cekicv.len() % 8;
    cekicv.extend_from_slice(&vec![padding as u8; padding]);
    let iv = [0x11u8; 8];
    let mut inner = cekicv;
    cipher.encrypt_cbc(&iv, &mut inner).unwrap();
    let mut outer = iv.to_vec();
    outer.extend_from_slice(&inner);
    outer.reverse();
    let padding = 8 - outer.len() % 8;
    outer.extend_from_slice(&vec![padding as u8; padding]);
    cipher.encrypt_cbc(&LEGACY_WRAP_IV, &mut outer).unwrap();
    outer
}

/// A v1 (`cdsaencr`) image whose key blob is wrapped with 3DES-EDE for
/// [`PASSPHRASE`], plus the decrypted logical-volume plaintext.
fn build_legacy_v1_unlockable() -> (Vec<u8>, Vec<u8>) {
    let aes_key = [0x5A; 16];
    let hmac_key = [0xA5; 20];
    let salt = [0x33u8; 20];
    let iterations = 1000u32;
    let chunk_size = 4096usize;
    let data_size = 8192usize;
    let header_size = 1276usize;
    let mut image = vec![0u8; data_size + header_size];
    let plaintext = legacy_plaintext(data_size);
    image[..data_size].copy_from_slice(&plaintext);
    encrypt_legacy_chunks(&mut image[..data_size], chunk_size, &aes_key, &hmac_key);

    let header = data_size;
    image[header + 48..header + 52].copy_from_slice(&iterations.to_be_bytes());
    image[header + 52..header + 56].copy_from_slice(&(salt.len() as u32).to_be_bytes());
    image[header + 56..header + 76].copy_from_slice(&salt);
    let mut derived = [0u8; 24];
    pbkdf2(
        HashAlgorithm::Sha1,
        PASSPHRASE,
        &salt,
        iterations,
        &mut derived,
    )
    .unwrap();
    let wrapped_aes = des3_wrap_key(&derived, &aes_key);
    let wrapped_hmac = des3_wrap_key(&derived, &hmac_key);
    // 40 and 48 bytes, the sizes vfdecrypt expects.
    assert_eq!(wrapped_aes.len(), 40);
    assert_eq!(wrapped_hmac.len(), 48);
    image[header + 136..header + 140].copy_from_slice(&(wrapped_aes.len() as u32).to_be_bytes());
    image[header + 140..header + 140 + wrapped_aes.len()].copy_from_slice(&wrapped_aes);
    image[header + 436..header + 440].copy_from_slice(&(wrapped_hmac.len() as u32).to_be_bytes());
    image[header + 440..header + 440 + wrapped_hmac.len()].copy_from_slice(&wrapped_hmac);
    let magic = image.len() - 8;
    image[magic..].copy_from_slice(b"cdsaencr");
    (image, plaintext)
}

#[test]
fn legacy_v1_passphrase_unlock_round_trip() {
    let (image, plaintext) = build_legacy_v1_unlockable();
    let mut vault = FileVault::open(&image).expect("open v1 image");
    assert_eq!(vault.kind(), FileVaultKind::FileVault1);
    vault.unlock(PASSPHRASE).expect("unlock FileVault 1");
    assert!(vault.is_unlocked());
    assert_eq!(
        vault.read_decrypted(0, 1000).unwrap(),
        plaintext[..1000].to_vec()
    );
    assert_eq!(
        vault.read_decrypted(3000, 2000).unwrap(),
        plaintext[3000..5000].to_vec()
    );

    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"wrong passphrase"),
        Err(FileVaultError::WrongPassphrase)
    ));
    assert!(!vault.is_unlocked());
}

#[test]
fn legacy_v1_unlock_rejects_hostile_key_material() {
    let header_size = 1276usize;

    // A wrapped key length that is not a whole 3DES block.
    let (mut image, _) = build_legacy_v1_unlockable();
    let header = image.len() - header_size;
    image[header + 136..header + 140].copy_from_slice(&7u32.to_be_bytes());
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(PASSPHRASE),
        Err(FileVaultError::InvalidStructure(_))
    ));

    // An oversized wrapped key.
    let (mut image, _) = build_legacy_v1_unlockable();
    let header = image.len() - header_size;
    image[header + 136..header + 140].copy_from_slice(&512u32.to_be_bytes());
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(PASSPHRASE),
        Err(FileVaultError::InvalidStructure(_))
    ));

    // Zeroed wrapped key material must fail cleanly, never panic.
    let (mut image, _) = build_legacy_v1_unlockable();
    let header = image.len() - header_size;
    image[header + 140..header + 180].fill(0);
    let mut vault = FileVault::open(&image).unwrap();
    assert!(vault.unlock(PASSPHRASE).is_err());

    // An empty salt cannot derive a key.
    let (mut image, _) = build_legacy_v1_unlockable();
    let header = image.len() - header_size;
    image[header + 52..header + 56].copy_from_slice(&0u32.to_be_bytes());
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(PASSPHRASE),
        Err(FileVaultError::InvalidStructure(_))
    ));

    // The v2 header still has no passphrase path.
    let (image, ..) = build_legacy_v2();
    let mut vault = FileVault::open(&image).unwrap();
    assert!(matches!(
        vault.unlock(b"anything"),
        Err(FileVaultError::Unsupported { .. })
    ));
}
