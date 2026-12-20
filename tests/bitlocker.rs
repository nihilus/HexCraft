//! Tests for BitLocker decryption.
//!
//! The primitives are checked against independent vectors: AES-CCM against
//! RFC 3610 and against vectors generated with Python's `cryptography`
//! (12-byte nonce, 16-byte tag, as BitLocker uses), the chain hash against a
//! Python `hashlib` implementation of the same structure, and the Elephant
//! diffuser against dislocker's C implementation.
//!
//! No real BitLocker volume exists in this environment, so the volume tests
//! build synthetic FVE volumes (metadata v1 and v2, XTS and CBC+diffuser,
//! recovery, password, startup-key and clear-key protectors) and check that
//! unlock and sector decryption round-trip.

use hexcraft::bitlocker::{
    BitLocker, BitLockerError, EncryptionMethod, KeyProtectorKind, STRETCH_ITERATIONS,
    aes_ccm_decrypt, aes_ccm_encrypt, chain_hash, distill_recovery_password, elephant_decrypt,
    elephant_encrypt, stretch_key,
};
use hexcraft::luks::{Aes, HashAlgorithm, aes_xts_encrypt};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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
    out.extend_from_slice(&[0, 0]);
    out
}

const SECTOR_SIZE: usize = 512;
const METADATA_OFFSET: usize = 0x1000;
const DATA_OFFSET: usize = 0x4000;
const DATA_LEN: usize = 0x2000;
const VOLUME_LEN: usize = 0x8000;
const VOLUME_GUID: [u8; 16] = [
    0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01,
];

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| (index.wrapping_mul(37) ^ 0x5a) as u8)
        .collect()
}

// ---------------------------------------------------------------------------
// AES-CCM vectors
// ---------------------------------------------------------------------------

#[test]
fn aes_ccm_matches_rfc3610_packet_vector_1() {
    let key = hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF");
    let nonce = hex("00000003020100A0A1A2A3A4A5");
    let aad = hex("0001020304050607");
    let plaintext = hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E");
    let ciphertext = hex("588C979A61C663D2F066D0C2C0F989806D5F6B61DAC384");
    let tag = hex("17E8D12CFDF926E0");

    assert_eq!(
        aes_ccm_decrypt(&key, &nonce, &aad, &ciphertext, &tag).expect("decrypt"),
        plaintext
    );
    let (computed_ciphertext, computed_tag) =
        aes_ccm_encrypt(&key, &nonce, &aad, &plaintext, 8).expect("encrypt");
    assert_eq!(computed_ciphertext, ciphertext);
    assert_eq!(computed_tag, tag);

    let mut corrupted = tag.clone();
    corrupted[0] ^= 1;
    assert_eq!(
        aes_ccm_decrypt(&key, &nonce, &aad, &ciphertext, &corrupted),
        Err(BitLockerError::MacMismatch)
    );
}

#[test]
fn aes_ccm_matches_rfc3610_packet_vector_2() {
    let key = hex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF");
    let nonce = hex("00000004030201A0A1A2A3A4A5");
    let aad = hex("0001020304050607");
    let plaintext = hex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    let ciphertext = hex("72C91A36E135F8CF291CA894085C87E3CC15C439C9E43A3B");
    let tag = hex("A091D56E10400916");

    assert_eq!(
        aes_ccm_decrypt(&key, &nonce, &aad, &ciphertext, &tag).expect("decrypt"),
        plaintext
    );
    let (computed_ciphertext, computed_tag) =
        aes_ccm_encrypt(&key, &nonce, &aad, &plaintext, 8).expect("encrypt");
    assert_eq!(computed_ciphertext, ciphertext);
    assert_eq!(computed_tag, tag);
}

#[test]
fn aes_ccm_matches_bitlocker_style_nonce_and_tag() {
    // Generated with Python cryptography's AESCCM: 12-byte nonce (L = 3),
    // 16-byte tag, no associated data, exactly the parameters BitLocker uses.
    let key = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    let nonce = hex("101112131415161718191A1B");
    let plaintext = hex(
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F\
         202122232425262728292A2B",
    );
    let ciphertext = hex(
        "71B1F300624E666764FA97653052BE3E26E5B53EF111231E614C2C633CD77113\
         853403EDB99A20D5AD164EC7",
    );
    let tag = hex("64C8EF3D6637B9B2ED24C94C81483BF5");

    assert_eq!(
        aes_ccm_decrypt(&key, &nonce, &[], &ciphertext, &tag).expect("decrypt"),
        plaintext
    );
    let (computed_ciphertext, computed_tag) =
        aes_ccm_encrypt(&key, &nonce, &[], &plaintext, 16).expect("encrypt");
    assert_eq!(computed_ciphertext, ciphertext);
    assert_eq!(computed_tag, tag);

    // The same plaintext under a 128-bit key.
    let key128 = hex("000102030405060708090A0B0C0D0E0F");
    let ciphertext128 = hex(
        "23B4BBA346F12BB502A575CB7869D5896BA6C0A421521C3CEEF1BD4BCF38739B\
         7D328E49C7B9199432CD68D5",
    );
    let tag128 = hex("639B4DF92C79B098AF96673837156818");
    assert_eq!(
        aes_ccm_decrypt(&key128, &nonce, &[], &ciphertext128, &tag128).expect("decrypt"),
        plaintext
    );
}

// ---------------------------------------------------------------------------
// Chain hash
// ---------------------------------------------------------------------------

#[test]
fn chain_hash_matches_reference() {
    // Expected values generated with Python hashlib over the same 88-byte
    // structure: updated_hash(32) || password_hash(32) || salt(16) || count(u64 LE).
    let password_hash: [u8; 32] = core::array::from_fn(|index| index as u8);
    let salt: [u8; 16] = core::array::from_fn(|index| (index + 16) as u8);

    assert_eq!(
        chain_hash(&password_hash, &salt, 1),
        sha256(
            &[
                &[0u8; 32][..],
                &password_hash[..],
                &salt[..],
                &0u64.to_le_bytes()[..],
            ]
            .concat()
        )
    );
    assert_eq!(
        chain_hash(&password_hash, &salt, 4).to_vec(),
        hex("de67614299ee1cfed999685fefcdbfc093a4a4d27563e5820bf77c35a57e270e")
    );
    assert_eq!(
        chain_hash(&password_hash, &salt, 1000).to_vec(),
        hex("aba6af2cabe55e0804fe48fa4ed5ef1ba48c5cdba382787bd8d9bfe265b2a0cc")
    );
    // Deterministic, and sensitive to every input field.
    assert_eq!(
        chain_hash(&password_hash, &salt, 1000),
        chain_hash(&password_hash, &salt, 1000)
    );
    let mut other_salt = salt;
    other_salt[0] ^= 1;
    assert_ne!(
        chain_hash(&password_hash, &salt, 1000),
        chain_hash(&password_hash, &other_salt, 1000)
    );
    // Zero iterations leave the all-zero updated hash.
    assert_eq!(chain_hash(&password_hash, &salt, 0), [0u8; 32]);
    assert_eq!(STRETCH_ITERATIONS, 0x100000);
}

// ---------------------------------------------------------------------------
// Recovery password
// ---------------------------------------------------------------------------

#[test]
fn recovery_password_distills_known_password() {
    let key = distill_recovery_password("471207-278498-422125-177177-561902-537405-468006-693451")
        .expect("valid recovery password");
    assert_eq!(key.to_vec(), hex("55a7e662e795eb3e8ac7d7be32a641f6"));

    // Spaces around a block are tolerated.
    assert_eq!(
        distill_recovery_password(" 471207 -278498-422125-177177-561902-537405-468006-693451")
            .expect("valid recovery password"),
        key
    );
}

#[test]
fn recovery_password_rejects_invalid_blocks() {
    let cases = [
        // Too few blocks.
        "471207-278498-422125-177177-561902-537405-468006",
        // Not divisible by 11.
        "471208-278498-422125-177177-561902-537405-468006-693451",
        // Block is not below 720896 even though it passes the checksum.
        "720896-278498-422125-177177-561902-537405-468006-693451",
        // Non-digit characters.
        "47120A-278498-422125-177177-561902-537405-468006-693451",
        // Short block.
        "47120-278498-422125-177177-561902-537405-468006-693451",
        // Empty input.
        "",
    ];
    for case in cases {
        assert!(
            matches!(
                distill_recovery_password(case),
                Err(BitLockerError::InvalidRecoveryPassword(_))
            ),
            "expected {case:?} to be rejected"
        );
    }
}

// ---------------------------------------------------------------------------
// Elephant diffuser
// ---------------------------------------------------------------------------

/// 512 bytes `0..255` repeated, encrypted with dislocker's C diffuser
/// (`diffuserA_encrypt` then `diffuserB_encrypt`), generated from the
/// reference source.
const DIFFUSER_VECTOR: &str = "\
19b8c7f13897038fb5c4556fecf8a6401899e85be294fef48636d8afc85db37fb7bec30029bf27451f02d35d298eb417\
4ef93e19a679300b6299908789db681819922bd469c6f2e6ad77fdf15f58c132a3b79211265b3c206020e69bed8556df9\
0e521f5b22e2b792a7309e4477ee973bd5eb66474ddce0df9ed4f41008a0be627cadf25996dffa428ff434867306ac678\
7e4438d6fc33ad9bc0c426dac70cfd73f575d2ad01f42df8d36a5afbcba5d2fe80272aced81921703dbcac0496bc5154f\
053dec30e3073741c4a2d352d5a2ac82660c59357624b3ed4b1b97647b5daa5e963b9321187deffd088357e745eb7ad00\
d50902eb9a8ac66403afba8a4cbe1190f950586c2429b56493d31da17d979ed318a4b055e816776be992b76f2f0c18065\
bfcceea926b2fa1a6bd7826490713ac3d26c1a6c40b1b71b2c73bf300f58a40d4928d8654bf6587ffefdfdd6c38a36fc\
c4d4a04a82f4dc0c6f68a0c0eb03a078b7f99f5f79fff6366f23de0d6fbfed80871c7212d05f81f177d2825aea8f85242\
14fd4ff5470c16e64f17b494dcc56089ee45939521b63b0e9ac02022db2eb6d5ae68cdc608511360698007d3fd64f8b\
0df17c3c0bc1396e9e788ecc57a3c3e3e884b348eb3a4377d18e28639f6b2e8aac27060b840b8d2355aad8b387899ce\
ee0bd120217e063f0d9a799df9d6d6d391da925df0c30b0ead7622d2060e";

#[test]
fn elephant_diffuser_matches_reference() {
    let input: Vec<u8> = (0..512).map(|index| index as u8).collect();
    let expected = hex(DIFFUSER_VECTOR);
    assert_eq!(expected.len(), 512);

    let mut encrypted = input.clone();
    elephant_encrypt(&mut encrypted).expect("encrypt");
    assert_eq!(encrypted, expected);

    elephant_decrypt(&mut encrypted).expect("decrypt");
    assert_eq!(encrypted, input);

    // Odd sizes are refused instead of panicking.
    assert!(elephant_decrypt(&mut [0u8; 31]).is_err());
    assert!(elephant_decrypt(&mut [0u8; 33]).is_err());
    assert!(elephant_encrypt(&mut []).is_err());
}

// ---------------------------------------------------------------------------
// Synthetic FVE volume builder
// ---------------------------------------------------------------------------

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

fn ccm_payload(key: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let (ciphertext, tag) = aes_ccm_encrypt(key, nonce, &[], plaintext, 16).expect("ccm encrypt");
    let mut payload = Vec::with_capacity(12 + 16 + ciphertext.len());
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&tag);
    payload.extend_from_slice(&ciphertext);
    payload
}

fn ccm_entry(key: &[u8], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    metadata_entry(0, 0x0005, &ccm_payload(key, nonce, plaintext))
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

fn external_key_entry(key: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&VOLUME_GUID);
    payload.extend_from_slice(&[0u8; 8]); // modification time
    let mut key_payload = Vec::new();
    key_payload.extend_from_slice(&0x2000u32.to_le_bytes());
    key_payload.extend_from_slice(key);
    payload.extend_from_slice(&metadata_entry(0, 0x0001, &key_payload));
    metadata_entry(0x0006, 0x0009, &payload)
}

fn description_entry(text: &str) -> Vec<u8> {
    metadata_entry(0x0007, 0x0002, &utf16le(text))
}

/// What protects the VMK of a synthetic volume.
#[derive(Clone)]
enum Protector {
    Recovery { password: String, salt: [u8; 16] },
    Password { password: String, salt: [u8; 16] },
    StartupKey { key: Vec<u8> },
    ClearKey { key: Vec<u8> },
}

impl Protector {
    fn protection(&self) -> u16 {
        match self {
            Protector::Recovery { .. } => 0x0800,
            Protector::Password { .. } => 0x2000,
            Protector::StartupKey { .. } => 0x0200,
            Protector::ClearKey { .. } => 0x0000,
        }
    }
}

struct VolumeSpec {
    block_version: u16,
    method: u16,
    protectors: Vec<Protector>,
    vista_boot_sector: bool,
}

/// The VMK shared by every protector of a synthetic volume.
const TEST_VMK: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];

/// FVEK (and tweak key for the diffuser methods).
fn test_fvek(method: u16) -> Vec<u8> {
    // Diffuser datums always hold a 32-byte FVEK area followed by a 32-byte
    // tweak area (only the first 16 bytes of each are used at AES-128).
    let len = match method {
        0x8000 | 0x8001 => 64,
        0x8002 => 16,
        0x8003 => 32,
        0x8004 => 32,
        0x8005 => 64,
        other => panic!("unsupported test method 0x{other:04x}"),
    };
    (0..len)
        .map(|index| (index as u8).wrapping_mul(11).wrapping_add(3))
        .collect()
}

/// Encrypt one sector the way BitLocker does, for the synthetic volume.
fn encrypt_sector(method: u16, fvek: &[u8], sector: u64, data: &mut [u8]) {
    let byte_offset = sector * SECTOR_SIZE as u64;
    match method {
        0x8004 | 0x8005 => aes_xts_encrypt(fvek, sector, data).expect("xts encrypt"),
        0x8000..=0x8003 => {
            let key_len = if matches!(method, 0x8000 | 0x8002) {
                16
            } else {
                32
            };
            let key = Aes::new(&fvek[..key_len]).expect("fvek");
            if matches!(method, 0x8000 | 0x8001) {
                let tweak = Aes::new(&fvek[32..32 + key_len]).expect("tweak");
                let mut offset_block = [0u8; 16];
                offset_block[..8].copy_from_slice(&byte_offset.to_le_bytes());
                let mut sector_key = [0u8; 32];
                let mut first = offset_block;
                tweak.encrypt_block(&mut first);
                sector_key[..16].copy_from_slice(&first);
                offset_block[15] = 0x80;
                let mut second = offset_block;
                tweak.encrypt_block(&mut second);
                sector_key[16..].copy_from_slice(&second);
                for (index, byte) in data.iter_mut().enumerate() {
                    *byte ^= sector_key[index % 32];
                }
                elephant_encrypt(data).expect("diffuser");
            }
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&byte_offset.to_le_bytes());
            key.encrypt_block(&mut iv);
            key.encrypt_cbc(&iv, data).expect("cbc encrypt");
        }
        other => panic!("unsupported test method 0x{other:04x}"),
    }
}

fn build_volume(spec: &VolumeSpec) -> Vec<u8> {
    let mut volume = vec![0u8; VOLUME_LEN];

    // Boot sector.
    volume[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    volume[3..11].copy_from_slice(b"-FVE-FS-");
    volume[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    volume[13] = 8; // sectors per cluster
    volume[160..176].copy_from_slice(&VOLUME_GUID);
    if spec.vista_boot_sector {
        let cluster = (METADATA_OFFSET / (SECTOR_SIZE * 8)) as u64;
        volume[56..64].copy_from_slice(&cluster.to_le_bytes());
        volume[40..48].copy_from_slice(&((VOLUME_LEN / SECTOR_SIZE) as u64).to_le_bytes());
    } else {
        volume[176..184].copy_from_slice(&(METADATA_OFFSET as u64).to_le_bytes());
    }
    volume[510..512].copy_from_slice(&[0x55, 0xaa]);

    let fvek = test_fvek(spec.method);
    let plaintext = pattern(DATA_LEN);
    volume[DATA_OFFSET..DATA_OFFSET + DATA_LEN].copy_from_slice(&plaintext);
    for sector in 0..(DATA_LEN / SECTOR_SIZE) {
        let start = DATA_OFFSET + sector * SECTOR_SIZE;
        let absolute_sector = (start / SECTOR_SIZE) as u64;
        encrypt_sector(
            spec.method,
            &fvek,
            absolute_sector,
            &mut volume[start..start + SECTOR_SIZE],
        );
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
            Protector::Password { password, salt } => {
                let mut utf16 = Vec::new();
                for unit in password.encode_utf16() {
                    utf16.extend_from_slice(&unit.to_le_bytes());
                }
                let password_hash = sha256(&sha256(&utf16));
                let stretched = stretch_key(&password_hash, salt);
                let ccm = ccm_entry(&stretched, &nonce, &key_envelope(0x2000, &TEST_VMK));
                stretch_entry(salt, &ccm)
            }
            Protector::StartupKey { key } => {
                ccm_entry(key, &nonce, &key_envelope(0x2000, &TEST_VMK))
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
        if let Protector::StartupKey { key } = protector {
            entries.extend(external_key_entry(key));
        }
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
    block[10..12].copy_from_slice(&spec.block_version.to_le_bytes());
    block[12..14].copy_from_slice(&4u16.to_le_bytes());
    block[14..16].copy_from_slice(&4u16.to_le_bytes());
    if spec.block_version == 2 {
        block[16..24].copy_from_slice(&((VOLUME_LEN / SECTOR_SIZE) as u64).to_le_bytes());
        block[28..32].copy_from_slice(&16u32.to_le_bytes());
        block[32..40].copy_from_slice(&(METADATA_OFFSET as u64).to_le_bytes());
    } else {
        block[32..40].copy_from_slice(&(METADATA_OFFSET as u64).to_le_bytes());
    }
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

fn recovery_spec() -> VolumeSpec {
    VolumeSpec {
        block_version: 2,
        method: 0x8005,
        protectors: vec![
            Protector::Recovery {
                password: "471207-278498-422125-177177-561902-537405-468006-693451".to_string(),
                salt: [0x01; 16],
            },
            Protector::Password {
                password: "correct horse battery staple".to_string(),
                salt: [0x02; 16],
            },
        ],
        vista_boot_sector: false,
    }
}

// ---------------------------------------------------------------------------
// Synthetic volume tests
// ---------------------------------------------------------------------------

#[test]
fn synthetic_metadata_v2_xts_unlocks_with_recovery_password() {
    let spec = recovery_spec();
    let volume = build_volume(&spec);
    let mut parsed = BitLocker::open(&volume).expect("open");

    assert_eq!(parsed.metadata_version(), 2);
    assert_eq!(parsed.metadata().block_version, 2);
    assert_eq!(parsed.metadata().header_version, 1);
    assert_eq!(parsed.encryption_method(), EncryptionMethod::AesXts256);
    assert_eq!(parsed.metadata().volume_identifier, VOLUME_GUID);
    assert_eq!(
        parsed.metadata().volume_identifier_string(),
        "4967D63B-2E29-4AD8-8399-F6A339E3D001"
    );
    assert_eq!(parsed.metadata().creation_time, 132_000_000_000_000_000);
    assert!(parsed.metadata().size > 48);
    assert!(parsed.metadata().entry_count >= 3);
    assert_eq!(
        parsed.metadata().description.as_deref(),
        Some("Synthetic BitLocker volume")
    );
    assert_eq!(parsed.key_protectors().len(), 2);
    assert_eq!(
        parsed.key_protectors()[0].kind(),
        KeyProtectorKind::RecoveryPassword
    );
    assert_eq!(
        parsed.key_protectors()[1].kind(),
        KeyProtectorKind::Password
    );
    for protector in parsed.key_protectors() {
        assert_eq!(protector.identifier(), &VOLUME_GUID);
        assert_eq!(
            protector.identifier_string(),
            "4967D63B-2E29-4AD8-8399-F6A339E3D001"
        );
    }
    assert!(parsed.key_protectors()[0].can_unlock());
    assert!(!parsed.is_unlocked());
    assert_eq!(parsed.read_decrypted(0, 16), Err(BitLockerError::Locked));
    assert!(parsed.describe().contains("locked"));
    assert!(!format!("{parsed:?}").contains("1122"));

    parsed
        .unlock_with_recovery_password("471207-278498-422125-177177-561902-537405-468006-693451")
        .expect("unlock");
    assert!(parsed.is_unlocked());
    assert!(parsed.describe().contains("unlocked"));
    assert!(!format!("{parsed:?}").contains("1122"));

    let expected = pattern(DATA_LEN);
    let offset = DATA_OFFSET + 137;
    let len = 1777;
    assert_eq!(
        parsed.read_decrypted(offset, len).expect("read"),
        expected[137..137 + len]
    );
    assert_eq!(
        parsed
            .read_decrypted(DATA_OFFSET, DATA_LEN)
            .expect("read all"),
        expected
    );
    assert!(parsed.read_decrypted(VOLUME_LEN - 8, 16).is_err());
}

#[test]
fn synthetic_metadata_v2_rejects_wrong_password_and_corrupted_mac() {
    let spec = recovery_spec();
    let volume = build_volume(&spec);

    let mut wrong = BitLocker::open(&volume).expect("open");
    assert_eq!(
        wrong.unlock_with_password("not the password"),
        Err(BitLockerError::WrongPassword)
    );
    assert!(!wrong.is_unlocked());

    // Corrupt the tag of the recovery protector's AES-CCM datum. The
    // metadata holds 16 bytes of salt followed by the CCM entry header
    // (8), nonce (12) and tag (16), so the tag starts 36 bytes after the
    // salt.
    let salt_position = volume
        .windows(16)
        .position(|window| window == [0x01; 16])
        .expect("recovery salt in the volume");
    let mut corrupted = volume.clone();
    corrupted[salt_position + 36] ^= 0x80;
    let mut parsed = BitLocker::open(&corrupted).expect("open corrupted");
    assert_eq!(
        parsed.unlock_with_recovery_password(
            "471207-278498-422125-177177-561902-537405-468006-693451",
        ),
        Err(BitLockerError::WrongPassword)
    );
}

#[test]
fn synthetic_metadata_v1_cbc_diffuser_unlocks_with_password() {
    let spec = VolumeSpec {
        block_version: 1,
        method: 0x8001,
        protectors: vec![Protector::Password {
            password: "s3cret passphrase".to_string(),
            salt: [0x03; 16],
        }],
        vista_boot_sector: true,
    };
    let volume = build_volume(&spec);
    let mut parsed = BitLocker::open(&volume).expect("open");

    assert_eq!(parsed.metadata_version(), 1);
    assert_eq!(parsed.metadata().block_version, 1);
    assert_eq!(
        parsed.encryption_method(),
        EncryptionMethod::AesCbc256Diffuser
    );
    assert_eq!(parsed.key_protectors().len(), 1);

    assert_eq!(
        parsed.unlock_with_password("wrong"),
        Err(BitLockerError::WrongPassword)
    );
    parsed
        .unlock_with_password("s3cret passphrase")
        .expect("unlock");
    assert!(parsed.is_unlocked());

    let expected = pattern(DATA_LEN);
    let offset = DATA_OFFSET + 511;
    assert_eq!(
        parsed.read_decrypted(offset, 1025).expect("read"),
        expected[511..511 + 1025]
    );
}

#[test]
fn synthetic_startup_key_and_clear_key_unlock() {
    let startup_key = hex("5A5B5C5D5E5F606162636465666768696A6B6C6D6E6F70717273747576777879");
    let clear_key = hex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF");
    let spec = VolumeSpec {
        block_version: 2,
        method: 0x8004, // AES-128-XTS
        protectors: vec![
            Protector::StartupKey {
                key: startup_key.clone(),
            },
            Protector::ClearKey {
                key: clear_key.clone(),
            },
        ],
        vista_boot_sector: false,
    };
    let volume = build_volume(&spec);

    let mut by_key = BitLocker::open(&volume).expect("open");
    assert_eq!(
        by_key.key_protectors()[0].kind(),
        KeyProtectorKind::StartupKey
    );
    assert_eq!(
        by_key.unlock_with_key(&[0u8; 32]),
        Err(BitLockerError::WrongPassword)
    );
    assert_eq!(
        by_key.unlock_with_key(&[0u8; 15]),
        Err(BitLockerError::InvalidKeySize(15))
    );
    by_key.unlock_with_key(&startup_key).expect("unlock by key");
    assert!(by_key.is_unlocked());
    assert_eq!(
        by_key.read_decrypted(DATA_OFFSET, 700).expect("read"),
        pattern(DATA_LEN)[..700]
    );

    let mut by_clear = BitLocker::open(&volume).expect("open");
    assert!(
        by_clear
            .key_protectors()
            .iter()
            .any(|protector| protector.kind() == KeyProtectorKind::ClearKey)
    );
    by_clear.unlock_with_clear_key().expect("unlock clear key");
    assert!(by_clear.is_unlocked());
    assert_eq!(
        by_clear.read_decrypted(DATA_OFFSET, 700).expect("read"),
        pattern(DATA_LEN)[..700]
    );
}

#[test]
fn synthetic_all_sector_methods_round_trip() {
    // Every published volume method code, 0x8000..=0x8005: CBC with and
    // without the Elephant diffuser at both key sizes, and XTS at both.
    let clear_key = hex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF");
    let methods = [
        (0x8000u16, EncryptionMethod::AesCbc128Diffuser),
        (0x8001, EncryptionMethod::AesCbc256Diffuser),
        (0x8002, EncryptionMethod::AesCbc128),
        (0x8003, EncryptionMethod::AesCbc256),
        (0x8004, EncryptionMethod::AesXts128),
        (0x8005, EncryptionMethod::AesXts256),
    ];
    for (code, expected_method) in methods {
        let spec = VolumeSpec {
            block_version: 2,
            method: code,
            protectors: vec![Protector::ClearKey {
                key: clear_key.clone(),
            }],
            vista_boot_sector: false,
        };
        let volume = build_volume(&spec);
        let mut parsed = BitLocker::open(&volume).expect("open");
        assert_eq!(
            parsed.encryption_method(),
            expected_method,
            "method {code:#06x}"
        );
        assert_eq!(parsed.encryption_method().label(), expected_method.label());
        parsed.unlock_with_clear_key().expect("unlock");
        assert!(parsed.is_unlocked());
        let expected = pattern(DATA_LEN);
        assert_eq!(
            parsed
                .read_decrypted(DATA_OFFSET, DATA_LEN)
                .expect("read all"),
            expected,
            "method {code:#06x}"
        );
        // An unaligned range crossing sector boundaries reads identically.
        let offset = DATA_OFFSET + 511;
        assert_eq!(
            parsed.read_decrypted(offset, 1025).expect("read unaligned"),
            expected[511..511 + 1025],
            "method {code:#06x}"
        );
    }
}

#[test]
fn cbc_without_diffuser_rejects_wrong_password_and_corrupt_fvek() {
    let spec = VolumeSpec {
        block_version: 2,
        method: 0x8002, // AES-128-CBC without the Elephant diffuser
        protectors: vec![Protector::Password {
            password: "open sesame".to_string(),
            salt: [0x09; 16],
        }],
        vista_boot_sector: false,
    };
    let volume = build_volume(&spec);

    let mut wrong = BitLocker::open(&volume).expect("open");
    assert_eq!(
        wrong.unlock_with_password("not the password"),
        Err(BitLockerError::WrongPassword)
    );
    assert!(!wrong.is_unlocked());
    assert_eq!(
        wrong.read_decrypted(DATA_OFFSET, 16),
        Err(BitLockerError::Locked)
    );

    let mut parsed = BitLocker::open(&volume).expect("open");
    parsed.unlock_with_password("open sesame").expect("unlock");
    assert_eq!(
        parsed.read_decrypted(DATA_OFFSET, DATA_LEN).expect("read"),
        pattern(DATA_LEN)
    );

    // Corrupt the tag of the FVEK AES-CCM datum (its nonce is 12 x 0xAA,
    // with the 16-byte tag right after it): the VMK still opens, but the
    // FVEK cannot be authenticated.
    let nonce_position = volume
        .windows(12)
        .position(|window| window == [0xAA; 12])
        .expect("fvek nonce in the volume");
    let mut corrupted = volume.clone();
    corrupted[nonce_position + 12] ^= 0x80;
    let mut parsed = BitLocker::open(&corrupted).expect("open corrupted");
    assert!(matches!(
        parsed.unlock_with_password("open sesame"),
        Err(BitLockerError::InvalidMetadata(_))
    ));
    assert!(!parsed.is_unlocked());
}

#[test]
fn unknown_volume_method_is_typed_unsupported() {
    let clear_key = hex("A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF");
    let spec = VolumeSpec {
        block_version: 2,
        method: 0x8005,
        protectors: vec![Protector::ClearKey { key: clear_key }],
        vista_boot_sector: false,
    };
    let mut volume = build_volume(&spec);
    // The metadata header carries the volume encryption method at block
    // offset 100 (and a copy at 102); use a code with no sector method.
    let at = METADATA_OFFSET + 100;
    volume[at..at + 2].copy_from_slice(&0x1234u16.to_le_bytes());
    volume[at + 2..at + 4].copy_from_slice(&0x1234u16.to_le_bytes());

    let mut parsed = BitLocker::open(&volume).expect("open");
    assert_eq!(
        parsed.encryption_method(),
        EncryptionMethod::Unknown(0x1234)
    );
    assert_eq!(
        parsed.unlock_with_clear_key(),
        Err(BitLockerError::UnsupportedEncryptionMethod(0x1234))
    );
    assert!(!parsed.is_unlocked());
    assert_eq!(
        parsed.read_decrypted(DATA_OFFSET, 16),
        Err(BitLockerError::Locked)
    );
}

#[test]
fn startup_key_from_bek_file_unlocks() {
    let startup_key = hex("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20");
    let spec = VolumeSpec {
        block_version: 2,
        method: 0x8005,
        protectors: vec![Protector::StartupKey {
            key: startup_key.clone(),
        }],
        vista_boot_sector: false,
    };
    let volume = build_volume(&spec);

    // The BEK file: a 48-byte FVE metadata header followed by an external
    // key entry holding the unprotected key.
    let mut key_payload = Vec::new();
    key_payload.extend_from_slice(&0x2000u32.to_le_bytes());
    key_payload.extend_from_slice(&startup_key);
    let key_entry = metadata_entry(0, 0x0001, &key_payload);
    let mut external = Vec::new();
    external.extend_from_slice(&VOLUME_GUID);
    external.extend_from_slice(&[0u8; 8]);
    external.extend_from_slice(&key_entry);
    let entry = metadata_entry(0x0006, 0x0009, &external);
    let metadata_size = 48 + entry.len();
    let mut bek = vec![0u8; 48];
    bek[0..4].copy_from_slice(&(metadata_size as u32).to_le_bytes());
    bek[4..8].copy_from_slice(&1u32.to_le_bytes());
    bek[8..12].copy_from_slice(&48u32.to_le_bytes());
    bek[12..16].copy_from_slice(&(metadata_size as u32).to_le_bytes());
    bek[16..32].copy_from_slice(&VOLUME_GUID);
    bek[36..40].copy_from_slice(&0x2000u32.to_le_bytes());
    bek.extend_from_slice(&entry);

    let mut parsed = BitLocker::open(&volume).expect("open");
    parsed.unlock_with_key(&bek).expect("unlock with BEK");
    assert!(parsed.is_unlocked());
    assert_eq!(
        parsed.read_decrypted(DATA_OFFSET, 512).expect("read"),
        pattern(DATA_LEN)[..512]
    );
}

#[test]
fn boot_sector_errors_and_method_classification() {
    assert!(matches!(
        BitLocker::open(&[]),
        Err(BitLockerError::Truncated { .. })
    ));
    assert!(matches!(
        BitLocker::open(&[0u8; 512]),
        Err(BitLockerError::BadSignature)
    ));

    // A signed volume without any key protector: nothing can unlock it.
    let spec = VolumeSpec {
        block_version: 2,
        method: 0x8004, // AES-128-XTS
        protectors: Vec::new(),
        vista_boot_sector: false,
    };
    let volume = build_volume(&spec);
    let mut parsed = BitLocker::open(&volume).expect("open");
    assert_eq!(parsed.encryption_method(), EncryptionMethod::AesXts128);
    assert!(parsed.key_protectors().is_empty());
    assert_eq!(
        parsed.unlock_with_recovery_password(
            "471207-278498-422125-177177-561902-537405-468006-693451",
        ),
        Err(BitLockerError::NoKeyProtector)
    );
    assert_eq!(
        parsed.unlock_with_password("x"),
        Err(BitLockerError::NoKeyProtector)
    );
    assert_eq!(
        parsed.unlock_with_key(&[0u8; 32]),
        Err(BitLockerError::NoKeyProtector)
    );
    assert_eq!(
        parsed.unlock_with_clear_key(),
        Err(BitLockerError::NoKeyProtector)
    );
    assert_eq!(parsed.read_decrypted(0, 16), Err(BitLockerError::Locked));
    assert!(matches!(
        BitLocker::open(&volume[..100]),
        Err(BitLockerError::Truncated { .. })
    ));

    assert_eq!(
        EncryptionMethod::from_code(0x8005),
        EncryptionMethod::AesXts256
    );
    assert!(EncryptionMethod::from_code(0x8001).is_diffuser());
    assert!(EncryptionMethod::from_code(0x8004).is_xts());
    assert_eq!(
        EncryptionMethod::from_code(0x1234),
        EncryptionMethod::Unknown(0x1234)
    );
    assert_eq!(EncryptionMethod::from_code(0x8004).label(), "AES-128-XTS");
    // The published sector-method codes (libbde): 0x8000..=0x8005 only.
    // 0x1000/0x2000 are key-datum methods, and there is no 0x4000 sector
    // method, so those codes stay unknown as volume ciphers.
    assert_eq!(
        EncryptionMethod::from_code(0x8000),
        EncryptionMethod::AesCbc128Diffuser
    );
    assert_eq!(
        EncryptionMethod::from_code(0x8001),
        EncryptionMethod::AesCbc256Diffuser
    );
    assert_eq!(
        EncryptionMethod::from_code(0x8002),
        EncryptionMethod::AesCbc128
    );
    assert_eq!(
        EncryptionMethod::from_code(0x8003),
        EncryptionMethod::AesCbc256
    );
    assert!(!EncryptionMethod::from_code(0x8002).is_diffuser());
    assert!(!EncryptionMethod::from_code(0x8003).is_diffuser());
    assert_eq!(
        EncryptionMethod::from_code(0x1000),
        EncryptionMethod::StretchKey
    );
    assert_eq!(
        EncryptionMethod::from_code(0x2000),
        EncryptionMethod::AesCcmKey
    );
    assert_eq!(
        EncryptionMethod::from_code(0x4000),
        EncryptionMethod::Unknown(0x4000)
    );
}

#[test]
fn truncated_and_hostile_input_does_not_panic() {
    let volume = build_volume(&recovery_spec());

    // Every cut point of the boot sector and the metadata region, plus a
    // coarse sweep of the rest.
    let mut lengths: Vec<usize> = (0..600).collect();
    lengths.extend((600..METADATA_OFFSET + 4096).step_by(97));
    lengths.push(volume.len());
    for length in lengths {
        if length > volume.len() {
            continue;
        }
        if let Ok(parsed) = BitLocker::open(&volume[..length]) {
            let _ = parsed.metadata();
            let _ = parsed.key_protectors();
            let _ = parsed.describe();
            let _ = parsed.read_decrypted(0, 16);
        }
    }

    // Signature present, metadata offsets pointing everywhere: still no panic.
    for seed in 0..64u32 {
        let mut hostile = vec![0u8; 4096];
        hostile[3..11].copy_from_slice(b"-FVE-FS-");
        hostile[11..13].copy_from_slice(&512u16.to_le_bytes());
        hostile[13] = 8;
        for field in [56usize, 176, 184, 192] {
            let value = u64::from(seed)
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(field as u64);
            hostile[field..field + 8].copy_from_slice(&value.to_le_bytes());
        }
        let _ = BitLocker::open(&hostile);
    }

    // Random metadata with a valid signature at a valid offset.
    let mut rng = 0x1234_5678u32;
    for _ in 0..32 {
        let mut bytes = vec![0u8; 8192];
        for byte in bytes.iter_mut() {
            rng = rng.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            *byte = (rng >> 16) as u8;
        }
        bytes[3..11].copy_from_slice(b"-FVE-FS-");
        bytes[11..13].copy_from_slice(&512u16.to_le_bytes());
        bytes[176..184].copy_from_slice(&0x200u64.to_le_bytes());
        bytes[0x200..0x208].copy_from_slice(b"-FVE-FS-");
        if let Ok(parsed) = BitLocker::open(&bytes) {
            let _ = parsed.describe();
        }
    }
}
