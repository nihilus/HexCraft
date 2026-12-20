//! Tests for VeraCrypt/TrueCrypt header parsing and sector decryption.

use hexcraft::luks::aes_xts_encrypt_with_tweak;
use hexcraft::veracrypt::{
    Cascade, Cipher, DATA_UNIT_SIZE, HEADER_SIZE, HIDDEN_DATA_UNIT_BASE, HIDDEN_HEADER_OFFSET,
    ITERATIONS_TRUECRYPT, ITERATIONS_TRUECRYPT_SYSTEM, ITERATIONS_VERACRYPT,
    ITERATIONS_VERACRYPT_SYSTEM, MAGIC_TRUE, MAGIC_VERA, MASTER_KEY_OFFSET, MASTER_KEY_SIZE,
    SALT_SIZE, UnlockOptions, VeraCryptError, VeraCryptHash, VeraCryptVolume, backup_header_offset,
    blake2s_256, decrypt_header, decrypt_sector, decrypt_sector_with_cascade, derive_header_key,
    derive_header_key_material, encrypt_header_with_cascade, encrypt_sector_with_cascade,
    header_iterations, hidden_backup_header_offset, open_header, parse_decrypted_header,
    streebog256, streebog512, unlock_from_passwords, whirlpool,
};
use std::io::Cursor;

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII hex"), 16)
                .expect("a hex digit pair")
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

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

/// The 448-byte decrypted header region, laid out relative to the end of the
/// 64-byte salt (so the magic is at offset 0 here, 64 in the on-disk header).
fn make_header(
    magic: &[u8; 4],
    key_material: &[u8; MASTER_KEY_SIZE],
) -> [u8; HEADER_SIZE - SALT_SIZE] {
    let mut h = [0u8; HEADER_SIZE - SALT_SIZE];
    h[0..4].copy_from_slice(magic);
    put_u16_be(&mut h, 4, 5); // version
    put_u16_be(&mut h, 6, 0x10b); // min program version
    let crc = crc32_ieee(key_material);
    put_u32_be(&mut h, 8, crc);
    put_u64_be(&mut h, 36, 1024 * 1024); // volume size
    put_u64_be(&mut h, 44, 256 * 512); // encrypted area start
    put_u64_be(&mut h, 52, 1024 * 512); // encrypted area size
    put_u32_be(&mut h, 60, 0); // flags
    put_u32_be(&mut h, 64, 512); // sector size
    h[MASTER_KEY_OFFSET..MASTER_KEY_OFFSET + MASTER_KEY_SIZE].copy_from_slice(key_material);
    let header_crc = crc32_ieee(&h[..188]);
    put_u32_be(&mut h, 188, header_crc);
    h
}

#[test]
fn parse_decrypted_veracrypt_header() {
    let key_material = [0x42u8; MASTER_KEY_SIZE];
    let h = make_header(MAGIC_VERA, &key_material);
    let parsed = parse_decrypted_header(&h).unwrap();
    assert!(parsed.is_veracrypt());
    assert!(!parsed.is_truecrypt());
    assert_eq!(parsed.version, 5);
    assert_eq!(parsed.min_program_version, 0x10b);
    assert_eq!(parsed.volume_size, 1024 * 1024);
    assert_eq!(parsed.encrypted_area_start, 256 * 512);
    assert_eq!(parsed.sector_size, 512);
    assert_eq!(&parsed.master_key_material[..], &key_material[..]);
}

#[test]
fn parse_decrypted_truecrypt_header() {
    let key_material = [0x11u8; MASTER_KEY_SIZE];
    let h = make_header(MAGIC_TRUE, &key_material);
    let parsed = parse_decrypted_header(&h).unwrap();
    assert!(parsed.is_truecrypt());
    assert_eq!(parsed.magic, *MAGIC_TRUE);
}

#[test]
fn parse_rejects_bad_header_crc() {
    let mut h = make_header(MAGIC_VERA, &[1u8; MASTER_KEY_SIZE]);
    h[36] ^= 0xff; // corrupt a parsed field without fixing the CRC
    let err = parse_decrypted_header(&h).unwrap_err();
    assert!(matches!(err, VeraCryptError::BadHeaderChecksum { .. }));
}

#[test]
fn backup_header_offsets() {
    assert_eq!(backup_header_offset(10_000_000), 10_000_000 - 131_072);
    assert_eq!(hidden_backup_header_offset(10_000_000), 10_000_000 - 65_536);
}

#[test]
fn parse_rejects_bad_magic() {
    let mut h = make_header(MAGIC_VERA, &[0u8; MASTER_KEY_SIZE]);
    h[0..4].copy_from_slice(b"NOPE");
    let err = parse_decrypted_header(&h).unwrap_err();
    assert_eq!(err, VeraCryptError::BadMagic);
}

#[test]
fn parse_rejects_bad_crc() {
    let mut h = make_header(MAGIC_VERA, &[7u8; MASTER_KEY_SIZE]);
    h[8..12].copy_from_slice(&0xDEADBEEFu32.to_be_bytes());
    let header_crc = crc32_ieee(&h[..188]);
    put_u32_be(&mut h, 188, header_crc);
    let err = parse_decrypted_header(&h).unwrap_err();
    match err {
        VeraCryptError::BadChecksum { expected, actual } => {
            assert_eq!(expected, 0xDEADBEEF);
            assert_ne!(actual, expected);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn parse_rejects_short_input() {
    let err = parse_decrypted_header(&[0u8; 100]).unwrap_err();
    match err {
        VeraCryptError::TooShort { expected, actual } => {
            assert_eq!(expected, MASTER_KEY_OFFSET + MASTER_KEY_SIZE);
            assert_eq!(actual, 100);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn decrypt_header_round_trip() {
    // Build a known master key material and header key.
    let mut key_material = [0u8; MASTER_KEY_SIZE];
    for (i, b) in key_material.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    let plain = make_header(MAGIC_VERA, &key_material);

    let header_key = [0x5Au8; 64]; // AES-256-XTS header key
    let mut encrypted_block = plain.to_vec();
    let tweak = [0u8; 16]; // data unit 0
    aes_xts_encrypt_with_tweak(&header_key, &tweak, &mut encrypted_block).unwrap();

    let mut encrypted_header = vec![0xCCu8; SALT_SIZE]; // salt
    encrypted_header.extend_from_slice(&encrypted_block);

    let parsed = decrypt_header(&encrypted_header, &header_key).unwrap();
    assert!(parsed.is_veracrypt());
    assert_eq!(parsed.version, 5);
    assert_eq!(&parsed.master_key_material[..], &key_material[..]);
}

#[test]
fn decrypt_sector_round_trip() {
    let mut key_material = [0u8; MASTER_KEY_SIZE];
    for (i, b) in key_material.iter_mut().enumerate() {
        *b = i as u8;
    }
    let h = make_header(MAGIC_VERA, &key_material);
    let parsed = parse_decrypted_header(&h).unwrap();

    let mut sector = vec![0u8; 512];
    for (i, b) in sector.iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let original = sector.clone();

    // Encrypt with master key (AES-256-XTS = 64 bytes key)
    let master_key = parsed.xts_key(64).unwrap();
    let mut encrypted = sector.clone();
    hexcraft::luks::aes_xts_encrypt(master_key, 1, &mut encrypted).unwrap();
    assert_ne!(encrypted, original);

    decrypt_sector(&parsed, 64, 1, &mut encrypted).unwrap();
    assert_eq!(encrypted, original);
}

#[test]
fn decrypt_header_rejects_short() {
    let err = decrypt_header(&[0u8; 10], &[0u8; 64]).unwrap_err();
    matches!(err, VeraCryptError::TooShort { .. });
}

#[test]
fn decrypt_header_rejects_bad_key_size() {
    let buf = vec![0u8; SALT_SIZE + HEADER_SIZE];
    let err = decrypt_header(&buf, &[0u8; 16]).unwrap_err();
    assert_eq!(err, VeraCryptError::InvalidKeySize(16));
}

#[test]
fn header_iterations_follow_pim_and_mode() {
    assert_eq!(header_iterations(0, false, false), ITERATIONS_VERACRYPT);
    assert_eq!(
        header_iterations(0, true, false),
        ITERATIONS_VERACRYPT_SYSTEM
    );
    assert_eq!(header_iterations(0, false, true), ITERATIONS_TRUECRYPT);
    assert_eq!(
        header_iterations(0, true, true),
        ITERATIONS_TRUECRYPT_SYSTEM
    );
    assert_eq!(header_iterations(98, false, false), 15_000 + 98 * 1_000);
}

#[test]
fn open_header_with_password_round_trip() {
    let mut key_material = [0u8; MASTER_KEY_SIZE];
    for (i, b) in key_material.iter_mut().enumerate() {
        *b = (255 - i) as u8;
    }
    let plain = make_header(MAGIC_VERA, &key_material);
    let salt = [0x37u8; SALT_SIZE];
    let iterations = 1000;
    let key =
        derive_header_key(b"correct horse", &salt, VeraCryptHash::Sha512, iterations).unwrap();
    let mut encrypted_block = plain.to_vec();
    aes_xts_encrypt_with_tweak(&key, &[0u8; 16], &mut encrypted_block).unwrap();
    let mut encrypted_header = salt.to_vec();
    encrypted_header.extend_from_slice(&encrypted_block);

    let (parsed, hash) = open_header(
        &encrypted_header,
        b"correct horse",
        VeraCryptHash::Sha512,
        iterations,
        false,
    )
    .unwrap();
    assert_eq!(hash, VeraCryptHash::Sha512);
    assert_eq!(&parsed.master_key_material[..], &key_material[..]);

    let err = open_header(
        &encrypted_header,
        b"wrong",
        VeraCryptHash::Sha512,
        iterations,
        false,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VeraCryptError::BadMagic | VeraCryptError::BadChecksum { .. }
    ));

    // Trying every hash still finds SHA-512.
    let (_, hash) = open_header(
        &encrypted_header,
        b"correct horse",
        VeraCryptHash::Ripemd160,
        iterations,
        true,
    )
    .unwrap();
    assert_eq!(hash, VeraCryptHash::Sha512);
}

#[test]
fn ripemd160_pbkdf2_matches_manual_hmac() {
    let password = b"pw";
    let salt = [0x11u8; SALT_SIZE];
    let key = derive_header_key(password, &salt, VeraCryptHash::Ripemd160, 1).unwrap();
    fn hmac_ripemd160(key: &[u8], data: &[u8]) -> [u8; 20] {
        let mut block = [0u8; 64];
        block[..key.len()].copy_from_slice(key);
        let mut inner = Vec::new();
        inner.extend(block.iter().map(|b| b ^ 0x36));
        inner.extend_from_slice(data);
        let inner_digest = hexcraft::hashes::ripemd160(&inner);
        let mut outer = Vec::new();
        outer.extend(block.iter().map(|b| b ^ 0x5c));
        outer.extend_from_slice(&inner_digest);
        hexcraft::hashes::ripemd160(&outer)
    }
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let expected = hmac_ripemd160(password, &block);
    assert_eq!(&key[..20], &expected[..]);
}

#[test]
fn whirlpool_matches_published_vector() {
    assert_eq!(
        hex(&whirlpool(b"abc")),
        concat!(
            "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c",
            "7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5"
        )
    );
    assert_eq!(
        hex(&whirlpool(b"")),
        concat!(
            "19fa61d75522a4669b44e39c1d2e1726c530232130d407f89afee0964997f7a7",
            "3e83be698b288febcf88e3e03c4f0757ea8964e59b63d93708b138cc42a66eb3"
        )
    );
}

#[test]
fn blake2s_256_matches_published_vector() {
    assert_eq!(
        hex(&blake2s_256(b"abc")),
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
    assert_eq!(
        hex(&blake2s_256(b"")),
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"
    );
}

#[test]
fn streebog_matches_published_vectors() {
    assert_eq!(
        hex(&streebog256(b"abc")),
        "4e2919cf137ed41ec4fb6270c61826cc4fffb660341e0af3688cd0626d23b481"
    );
    assert_eq!(
        hex(&streebog512(b"abc")),
        concat!(
            "28156e28317da7c98f4fe2bed6b542d0dab85bb224445fcedaf75d46e26d7eb8",
            "d5997f3e0915dd6b7f0aab08d9c8beb0d8c64bae2ab8b3c8c6bc53b3bf0db728"
        )
    );
    assert_eq!(
        hex(&streebog256(b"")),
        "3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb"
    );
    assert_eq!(
        hex(&streebog512(b"")),
        concat!(
            "8e945da209aa869f0455928529bcae4679e9873ab707b55315f56ceb98bef0a7",
            "362f715528356ee83cda5f2aac4c6ad2ba3a715c1bcd81cb8e9f90bf4c1c1a8a"
        )
    );
}

#[test]
fn hashes_match_at_block_boundaries() {
    // 64 bytes fills exactly one block, 65 bytes needs the padding block.
    let full: Vec<u8> = b"0123456789abcdef".repeat(4);
    let mut plus_one = full.clone();
    plus_one.push(b'x');
    assert_eq!(
        hex(&whirlpool(&full)),
        concat!(
            "992b6292daf4655c0ab3c2e997cf16302b665ae1e76aa5020d3c63c4a30bcd84",
            "9074a11d5f096e63b20b45c5333821fdee378a0f2aa884d766f8e99713266e77"
        )
    );
    assert_eq!(
        hex(&whirlpool(&plus_one)),
        concat!(
            "f51121170ae490bb695f9396198fa1291d2557e45d6ebf59ddd9049b9ab47507",
            "289125ed85439d33ec9d7d479c51834fb77c6508073a6cb4ec750cdabeb1c129"
        )
    );
    assert_eq!(
        hex(&blake2s_256(&full)),
        "9e16580d17d19a4697d0dd222671c537c0b913d025d270871b58976c6d09743d"
    );
    assert_eq!(
        hex(&blake2s_256(&plus_one)),
        "29aedcd542393456e181af5b5da04d470be4213b0d33ddbc95f985f406e0c281"
    );
    assert_eq!(
        hex(&streebog256(&full)),
        "6ce1bbad95a866e2bb293afe5523769f24e767d72f1b65924073e78c30fe2ac9"
    );
    assert_eq!(
        hex(&streebog256(&plus_one)),
        "b615c74f7c1d813acdb434b76af90b820bcbd3fdb54723ec9e3afd3a11428c5b"
    );
    assert_eq!(
        hex(&streebog512(&full)),
        concat!(
            "0a9cf07362ad516c9fe90a4e4d41f411ef50285de1dcf4e9cd96f9d0013d0063",
            "caf3fdcd1229b1c65bc8def3f7eb3bc90bac4da6c5e9768c67861225fc348a7a"
        )
    );
    assert_eq!(
        hex(&streebog512(&plus_one)),
        concat!(
            "dad3816d9c089e6c10e882242acc90702ead3af04fba5fb715a9b3964d6187cc",
            "3a0713ac88c2f256fec83fd86e5a7424ca0785837a32cc137f695ba1232afa77"
        )
    );
}

#[test]
fn hashes_accept_every_length_without_panicking() {
    let data: Vec<u8> = (0..=130u8).collect();
    for len in 0..=data.len() {
        let slice = &data[..len];
        let _ = whirlpool(slice);
        let _ = blake2s_256(slice);
        let _ = streebog256(slice);
        let _ = streebog512(slice);
    }
}

fn open_header_round_trip(hash: VeraCryptHash) {
    let mut key_material = [0u8; MASTER_KEY_SIZE];
    for (index, byte) in key_material.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(11).wrapping_add(3);
    }
    let plain = make_header(MAGIC_VERA, &key_material);
    let salt = [0x5Au8; SALT_SIZE];
    let iterations = 2;
    let key = derive_header_key(b"round trip", &salt, hash, iterations).unwrap();
    let mut encrypted_block = plain.to_vec();
    aes_xts_encrypt_with_tweak(&key, &[0u8; 16], &mut encrypted_block).unwrap();
    let mut encrypted_header = salt.to_vec();
    encrypted_header.extend_from_slice(&encrypted_block);

    let (parsed, found) =
        open_header(&encrypted_header, b"round trip", hash, iterations, false).unwrap();
    assert_eq!(found, hash);
    assert_eq!(&parsed.master_key_material[..], &key_material[..]);

    assert!(open_header(&encrypted_header, b"wrong", hash, iterations, false).is_err());

    // The hash is also reached through the try-all-hashes path.
    let start = if hash == VeraCryptHash::Sha512 {
        VeraCryptHash::Ripemd160
    } else {
        VeraCryptHash::Sha512
    };
    let (_, found) =
        open_header(&encrypted_header, b"round trip", start, iterations, true).unwrap();
    assert_eq!(found, hash);
}

#[test]
fn whirlpool_password_round_trip() {
    open_header_round_trip(VeraCryptHash::Whirlpool);
}

#[test]
fn blake2s_password_round_trip() {
    open_header_round_trip(VeraCryptHash::Blake2s);
}

#[test]
fn streebog256_password_round_trip() {
    open_header_round_trip(VeraCryptHash::Streebog256);
}

#[test]
fn streebog512_password_round_trip() {
    open_header_round_trip(VeraCryptHash::Streebog512);
}

#[test]
fn serpent_matches_published_vector() {
    let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let mut block = [0u8; 16];
    block.copy_from_slice(&unhex("00112233445566778899aabbccddeeff"));
    Cipher::Serpent.encrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "2868b7a2d28ecd5e4fdefac3c4330074");
    Cipher::Serpent.decrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");

    // From Biham's Serpent test set, zero key.
    let key = [0u8; 32];
    let mut block = [0u8; 16];
    block.copy_from_slice(&unhex("d095576fcea3e3a7ed98d9f29073d78e"));
    Cipher::Serpent.encrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "b90ee5862de69168f2bdd5125b45472b");
}

#[test]
fn twofish_matches_published_vector() {
    let key = unhex("0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff");
    let mut block = [0u8; 16];
    Cipher::Twofish.encrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "37527be0052334b89f0cfccae87cfa20");
    Cipher::Twofish.decrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "00000000000000000000000000000000");

    // The Twofish paper's 128-bit zero-key vector.
    let key = [0u8; 16];
    let mut block = [0u8; 16];
    Cipher::Twofish.encrypt_block(&key, &mut block).unwrap();
    assert_eq!(hex(&block), "9f589f5cf6122c32b6bfec2f2ae8c35a");
}

#[test]
fn cipher_rejects_wrong_key_and_block_sizes() {
    let mut block = [0u8; 16];
    for cipher in Cipher::ALL {
        assert_eq!(
            cipher.encrypt_block(&[0u8; 15], &mut block).unwrap_err(),
            VeraCryptError::InvalidKeySize(15)
        );
        assert_eq!(cipher.block_size(), 16);
        assert_eq!(cipher.xts_key_size(), 64);
    }
}

fn cascade_header() -> hexcraft::veracrypt::VeraCryptHeader {
    let mut key_material = [0u8; MASTER_KEY_SIZE];
    for (index, byte) in key_material.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(7).wrapping_add(0x21);
    }
    parse_decrypted_header(&make_header(MAGIC_VERA, &key_material)).unwrap()
}

#[test]
fn cascade_names_parse() {
    assert_eq!(Cascade::AES_TWOFISH_SERPENT.name(), "AES-Twofish-Serpent");
    assert_eq!(Cascade::SERPENT_TWOFISH_AES.name(), "Serpent-Twofish-AES");
    assert_eq!(Cascade::TWOFISH_SERPENT.name(), "Twofish-Serpent");
    for cascade in Cascade::ALL {
        assert_eq!(Cascade::from_name(&cascade.name()), Some(cascade));
        assert!(cascade.key_material_size() <= MASTER_KEY_SIZE);
    }
    assert_eq!(
        Cascade::from_name("aes-twofish-serpent"),
        Some(Cascade::AES_TWOFISH_SERPENT)
    );
    assert_eq!(Cascade::from_name("nope"), None);
    assert_eq!(Cascade::from_name(""), None);
    assert_eq!(Cascade::from_ciphers(&[]), None);
    static TOO_MANY: [Cipher; 5] = [Cipher::Aes; 5];
    assert_eq!(Cascade::from_ciphers(&TOO_MANY), None);
}

#[test]
fn cascade_round_trips() {
    let header = cascade_header();
    let original: Vec<u8> = (0..512)
        .map(|index| (index as u8).wrapping_mul(13))
        .collect();
    for cascade in Cascade::ALL {
        let mut data = original.clone();
        encrypt_sector_with_cascade(&header, cascade, 7, &mut data).unwrap();
        assert_ne!(data, original, "{} left the data unchanged", cascade.name());
        decrypt_sector_with_cascade(&header, cascade, 7, &mut data).unwrap();
        assert_eq!(data, original, "{} round trip failed", cascade.name());
    }
}

#[test]
fn cascade_order_matters() {
    let header = cascade_header();
    let original: Vec<u8> = (0..64).map(|index| (index as u8) ^ 0x5a).collect();
    let mut data = original.clone();
    encrypt_sector_with_cascade(&header, Cascade::AES_TWOFISH_SERPENT, 3, &mut data).unwrap();
    decrypt_sector_with_cascade(&header, Cascade::SERPENT_TWOFISH_AES, 3, &mut data).unwrap();
    assert_ne!(data, original);

    // The same cascade in the right order does restore it.
    let mut data = original.clone();
    encrypt_sector_with_cascade(&header, Cascade::AES_TWOFISH_SERPENT, 3, &mut data).unwrap();
    decrypt_sector_with_cascade(&header, Cascade::AES_TWOFISH_SERPENT, 3, &mut data).unwrap();
    assert_eq!(data, original);
}

#[test]
fn aes_cascade_matches_sector_decryption() {
    let header = cascade_header();
    let original: Vec<u8> = (0..512)
        .map(|index| (index as u8).wrapping_mul(3))
        .collect();
    let mut encrypted = original.clone();
    hexcraft::luks::aes_xts_encrypt(header.xts_key(64).unwrap(), 5, &mut encrypted).unwrap();

    let mut via_cascade = encrypted.clone();
    decrypt_sector_with_cascade(&header, Cascade::AES, 5, &mut via_cascade).unwrap();
    assert_eq!(via_cascade, original);

    let mut via_sector = encrypted.clone();
    decrypt_sector(&header, 64, 5, &mut via_sector).unwrap();
    assert_eq!(via_sector, via_cascade);
}

#[test]
fn cascade_rejects_bad_lengths_without_panicking() {
    let header = cascade_header();
    let mut empty: [u8; 0] = [];
    assert!(decrypt_sector_with_cascade(&header, Cascade::AES, 0, &mut empty).is_err());
    let mut short = [0u8; 15];
    assert!(decrypt_sector_with_cascade(&header, Cascade::AES, 0, &mut short).is_err());
    let mut ragged = [0u8; 17];
    assert!(encrypt_sector_with_cascade(&header, Cascade::TWOFISH, 0, &mut ragged).is_err());
}

const TEST_PIM: u32 = 1;
const TEST_PASSWORD: &str = "second password";
const TEST_SALT: [u8; SALT_SIZE] = [0x24; SALT_SIZE];
const TEST_UNITS: usize = 8;

/// Like `make_header`, but with data-area geometry the caller controls.
fn make_header_with_area(
    magic: &[u8; 4],
    key_material: &[u8; MASTER_KEY_SIZE],
    area_start: u64,
    area_size: u64,
    sector_size: u32,
) -> [u8; HEADER_SIZE - SALT_SIZE] {
    let mut h = make_header(magic, key_material);
    put_u64_be(&mut h, 36, area_start.saturating_add(area_size)); // volume size
    put_u64_be(&mut h, 44, area_start);
    put_u64_be(&mut h, 52, area_size);
    put_u32_be(&mut h, 64, sector_size);
    let header_crc = crc32_ieee(&h[..188]);
    put_u32_be(&mut h, 188, header_crc);
    h
}

fn test_master_material() -> [u8; MASTER_KEY_SIZE] {
    let mut material = [0u8; MASTER_KEY_SIZE];
    for (index, byte) in material.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(5).wrapping_add(0x40);
    }
    material
}

fn test_plaintext(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| (index as u8).wrapping_mul(31).wrapping_add(7))
        .collect()
}

/// Build a complete volume image: an encrypted header plus an encrypted data
/// area, using the module's own encrypt path.
fn build_volume(cascade: Cascade, password: &str, plaintext: &[u8]) -> Vec<u8> {
    let master = test_master_material();
    let plain_header = make_header_with_area(
        MAGIC_VERA,
        &master,
        4 * DATA_UNIT_SIZE,
        plaintext.len() as u64,
        512,
    );
    let parsed = parse_decrypted_header(&plain_header).unwrap();
    let iterations = header_iterations(TEST_PIM, false, false);
    let mut material = vec![0u8; cascade.key_material_size()];
    derive_header_key_material(
        password.as_bytes(),
        &TEST_SALT,
        VeraCryptHash::Sha512,
        iterations,
        &mut material,
    )
    .unwrap();
    let encrypted_header =
        encrypt_header_with_cascade(&plain_header, &TEST_SALT, &material, cascade).unwrap();

    let total = (parsed.encrypted_area_start + parsed.encrypted_area_size) as usize;
    let mut volume = vec![0u8; total];
    volume[..HEADER_SIZE].copy_from_slice(&encrypted_header);
    for (unit, chunk) in plaintext.chunks(DATA_UNIT_SIZE as usize).enumerate() {
        let mut sector = chunk.to_vec();
        encrypt_sector_with_cascade(&parsed, cascade, unit as u64, &mut sector).unwrap();
        let start = parsed.encrypted_area_start as usize + unit * DATA_UNIT_SIZE as usize;
        volume[start..start + sector.len()].copy_from_slice(&sector);
    }
    volume
}

fn unlock_options(cascade: Cascade) -> UnlockOptions {
    UnlockOptions {
        pim: TEST_PIM,
        hashes: vec![VeraCryptHash::Sha512],
        cascades: vec![cascade],
        ..UnlockOptions::default()
    }
}

#[test]
fn volume_unlocks_with_password_list() {
    let cascade = Cascade::AES_TWOFISH_SERPENT;
    let plaintext = test_plaintext(TEST_UNITS * DATA_UNIT_SIZE as usize);
    let volume = build_volume(cascade, TEST_PASSWORD, &plaintext);
    let options = unlock_options(cascade);
    let passwords = vec!["wrong".to_string(), TEST_PASSWORD.to_string()];
    let mut opened =
        unlock_from_passwords(Cursor::new(volume.clone()), &passwords, &options).unwrap();
    assert_eq!(opened.hash(), VeraCryptHash::Sha512);
    assert_eq!(opened.cascade(), cascade);
    assert_eq!(opened.encrypted_area_start(), 4 * DATA_UNIT_SIZE);
    assert_eq!(opened.encrypted_area_size(), plaintext.len() as u64);
    assert_eq!(opened.sector_size(), 512);
    let mut first = vec![0u8; DATA_UNIT_SIZE as usize];
    opened.read_at(0, &mut first).unwrap();
    assert_eq!(first, plaintext[..DATA_UNIT_SIZE as usize]);

    let result = unlock_from_passwords(
        Cursor::new(volume.clone()),
        &["nope".to_string(), "also wrong".to_string()],
        &options,
    );
    assert!(matches!(result, Err(VeraCryptError::NoMatchingPassword)));

    let result = VeraCryptVolume::open(Cursor::new(volume), b"wrong", &options);
    assert!(matches!(
        result,
        Err(VeraCryptError::BadMagic | VeraCryptError::BadChecksum { .. })
    ));
}

#[test]
fn volume_reads_start_middle_and_end() {
    let cascade = Cascade::SERPENT_AES;
    let plaintext = test_plaintext(TEST_UNITS * DATA_UNIT_SIZE as usize);
    let volume = build_volume(cascade, TEST_PASSWORD, &plaintext);
    let mut opened = VeraCryptVolume::open(
        Cursor::new(volume),
        TEST_PASSWORD.as_bytes(),
        &unlock_options(cascade),
    )
    .unwrap();
    let unit = DATA_UNIT_SIZE as usize;

    let mut start = vec![0u8; unit];
    opened.read_at(0, &mut start).unwrap();
    assert_eq!(start, plaintext[..unit]);

    // An unaligned read crossing data-unit boundaries.
    let offset = 1234usize;
    let length = 777usize;
    let mut middle = vec![0u8; length];
    opened.read_at(offset as u64, &mut middle).unwrap();
    assert_eq!(middle, plaintext[offset..offset + length]);

    let last = plaintext.len() - unit;
    let mut end = vec![0u8; unit];
    opened.read_at(last as u64, &mut end).unwrap();
    assert_eq!(end, plaintext[last..]);

    let mut whole = vec![0u8; plaintext.len()];
    opened.read_at(0, &mut whole).unwrap();
    assert_eq!(whole, plaintext);

    // A source offset is translated to the data area with the header start.
    let mut from_source = vec![0u8; unit];
    opened
        .read_at_source(opened.encrypted_area_start(), &mut from_source)
        .unwrap();
    assert_eq!(from_source, plaintext[..unit]);
}

#[test]
fn volume_rejects_bad_reads() {
    let cascade = Cascade::AES;
    let plaintext = test_plaintext(TEST_UNITS * DATA_UNIT_SIZE as usize);
    let volume = build_volume(cascade, TEST_PASSWORD, &plaintext);
    let mut options = unlock_options(cascade);
    options.max_read = 1024;
    let mut opened =
        VeraCryptVolume::open(Cursor::new(volume), TEST_PASSWORD.as_bytes(), &options).unwrap();
    let size = plaintext.len() as u64;

    let mut too_big = vec![0u8; 2048];
    assert!(matches!(
        opened.read_at(0, &mut too_big),
        Err(VeraCryptError::ReadTooLarge { .. })
    ));

    let mut straddle = vec![0u8; 512];
    assert!(matches!(
        opened.read_at(size - 256, &mut straddle),
        Err(VeraCryptError::ReadPastEnd { .. })
    ));

    let mut one = [0u8; 1];
    assert!(matches!(
        opened.read_at(size, &mut one),
        Err(VeraCryptError::ReadPastEnd { .. })
    ));
    assert!(matches!(
        opened.read_at(u64::MAX, &mut one),
        Err(VeraCryptError::ReadPastEnd { .. })
    ));

    let mut empty: [u8; 0] = [];
    opened.read_at(size, &mut empty).unwrap();

    let mut before = [0u8; 16];
    assert!(matches!(
        opened.read_at_source(0, &mut before),
        Err(VeraCryptError::ReadPastEnd { .. })
    ));
}

#[test]
fn volume_rejects_hostile_headers() {
    let cascade = Cascade::AES;
    let options = unlock_options(cascade);
    let hostile = |bytes: Vec<u8>| {
        assert!(
            VeraCryptVolume::open(Cursor::new(bytes), TEST_PASSWORD.as_bytes(), &options).is_err()
        );
    };

    hostile(Vec::new());
    hostile(vec![0u8; 100]);
    hostile(vec![0u8; HEADER_SIZE]);
    hostile(vec![0xAA; HEADER_SIZE]);
    hostile(vec![0xAA; 2 * HEADER_SIZE]);

    // Bytes of a real header flipped one at a time.
    let plaintext = test_plaintext(TEST_UNITS * DATA_UNIT_SIZE as usize);
    let volume = build_volume(cascade, TEST_PASSWORD, &plaintext);
    for index in [0usize, 1, 63, 64, 100, 300, 511] {
        let mut mutated = volume.clone();
        mutated[index] ^= 0x01;
        hostile(mutated);
    }

    // Authentic headers with hostile geometry.
    let master = test_master_material();
    let iterations = header_iterations(TEST_PIM, false, false);
    let mut material = vec![0u8; cascade.key_material_size()];
    derive_header_key_material(
        TEST_PASSWORD.as_bytes(),
        &TEST_SALT,
        VeraCryptHash::Sha512,
        iterations,
        &mut material,
    )
    .unwrap();
    let area = TEST_UNITS as u64 * DATA_UNIT_SIZE;
    for (start, size, sector_size) in [
        (4 * DATA_UNIT_SIZE, area, 0u32),
        (4 * DATA_UNIT_SIZE, area, 513),
        (4 * DATA_UNIT_SIZE, area, 8192),
        (4 * DATA_UNIT_SIZE + 1, area, 512),
        (4 * DATA_UNIT_SIZE, area + 1, 512),
        (u64::MAX - 511, 1024, 512),
    ] {
        let plain = make_header_with_area(MAGIC_VERA, &master, start, size, sector_size);
        let encrypted =
            encrypt_header_with_cascade(&plain, &TEST_SALT, &material, cascade).unwrap();
        assert_eq!(encrypted.len(), HEADER_SIZE);
        hostile(encrypted);
    }

    // A valid header whose data area runs past the end of the source.
    let plain = make_header_with_area(MAGIC_VERA, &master, 4 * DATA_UNIT_SIZE, area, 512);
    let encrypted = encrypt_header_with_cascade(&plain, &TEST_SALT, &material, cascade).unwrap();
    hostile(encrypted);
}

const OUTER_PASSWORD: &str = "outer password";
const HIDDEN_PASSWORD: &str = "hidden password";
const HIDDEN_SALT: [u8; SALT_SIZE] = [0x51; SALT_SIZE];
const HIDDEN_BACKUP_SALT: [u8; SALT_SIZE] = [0x52; SALT_SIZE];
const HIDDEN_VOLUME_TOTAL: u64 = 512 * 1024;
const OUTER_AREA_START: u64 = 2 * 64 * 1024;
const OUTER_AREA_SIZE: u64 = HIDDEN_VOLUME_TOTAL - 4 * 64 * 1024;
const OUTER_AREA_END: u64 = OUTER_AREA_START + OUTER_AREA_SIZE;
const HIDDEN_AREA_SIZE: u64 = 64 * DATA_UNIT_SIZE;
const HIDDEN_AREA_START: u64 = OUTER_AREA_END - HIDDEN_AREA_SIZE;

/// A hidden header: `hidden_volume_size` is the declared hidden size and
/// `volume_size` its data-area size, as VeraCrypt writes them.
fn make_hidden_header(
    key_material: &[u8; MASTER_KEY_SIZE],
    area_start: u64,
    area_size: u64,
    hidden_size_field: u64,
) -> [u8; HEADER_SIZE - SALT_SIZE] {
    let mut h = make_header_with_area(MAGIC_VERA, key_material, area_start, area_size, 512);
    put_u64_be(&mut h, 28, hidden_size_field);
    put_u64_be(&mut h, 36, area_size);
    let header_crc = crc32_ieee(&h[..188]);
    put_u32_be(&mut h, 188, header_crc);
    h
}

fn test_hidden_material() -> [u8; MASTER_KEY_SIZE] {
    let mut material = [0u8; MASTER_KEY_SIZE];
    for (index, byte) in material.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(9).wrapping_add(0x77);
    }
    material
}

fn hidden_plaintext(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| (index as u8).wrapping_mul(17).wrapping_add(0xa0))
        .collect()
}

fn encrypt_header_for(
    plain: &[u8; HEADER_SIZE - SALT_SIZE],
    salt: &[u8; SALT_SIZE],
    password: &str,
    cascade: Cascade,
) -> Vec<u8> {
    let iterations = header_iterations(TEST_PIM, false, false);
    let mut material = vec![0u8; cascade.key_material_size()];
    derive_header_key_material(
        password.as_bytes(),
        salt,
        VeraCryptHash::Sha512,
        iterations,
        &mut material,
    )
    .unwrap();
    encrypt_header_with_cascade(plain, salt, &material, cascade).unwrap()
}

/// Build a volume with an outer area and a hidden area at its end, headers
/// at 0 (outer), 64 KiB (hidden primary) and the hidden backup offset.
/// Returns the volume image and the outer and hidden plaintexts.
fn build_hidden_volume(
    cascade: Cascade,
    hidden_start: u64,
    hidden_area_size: u64,
    hidden_size_field: u64,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let outer_plain = test_plaintext(OUTER_AREA_SIZE as usize);
    let hidden_plain = hidden_plaintext(hidden_area_size as usize);
    let outer_header = make_header_with_area(
        MAGIC_VERA,
        &test_master_material(),
        OUTER_AREA_START,
        OUTER_AREA_SIZE,
        512,
    );
    let hidden_header = make_hidden_header(
        &test_hidden_material(),
        hidden_start,
        hidden_area_size,
        hidden_size_field,
    );
    let outer_parsed = parse_decrypted_header(&outer_header).unwrap();
    let hidden_parsed = parse_decrypted_header(&hidden_header).unwrap();
    assert!(hidden_parsed.is_hidden());

    let mut volume = vec![0u8; HIDDEN_VOLUME_TOTAL as usize];
    let header = encrypt_header_for(&outer_header, &TEST_SALT, OUTER_PASSWORD, cascade);
    volume[..HEADER_SIZE].copy_from_slice(&header);
    let header = encrypt_header_for(&hidden_header, &HIDDEN_SALT, HIDDEN_PASSWORD, cascade);
    let at = HIDDEN_HEADER_OFFSET as usize;
    volume[at..at + HEADER_SIZE].copy_from_slice(&header);
    let header = encrypt_header_for(
        &hidden_header,
        &HIDDEN_BACKUP_SALT,
        HIDDEN_PASSWORD,
        cascade,
    );
    let at = hidden_backup_header_offset(HIDDEN_VOLUME_TOTAL) as usize;
    volume[at..at + HEADER_SIZE].copy_from_slice(&header);

    for (unit, chunk) in outer_plain.chunks(DATA_UNIT_SIZE as usize).enumerate() {
        let mut sector = chunk.to_vec();
        encrypt_sector_with_cascade(&outer_parsed, cascade, unit as u64, &mut sector).unwrap();
        let start = OUTER_AREA_START as usize + unit * DATA_UNIT_SIZE as usize;
        volume[start..start + sector.len()].copy_from_slice(&sector);
    }
    for (unit, chunk) in hidden_plain.chunks(DATA_UNIT_SIZE as usize).enumerate() {
        let mut sector = chunk.to_vec();
        encrypt_sector_with_cascade(
            &hidden_parsed,
            cascade,
            unit as u64 + HIDDEN_DATA_UNIT_BASE,
            &mut sector,
        )
        .unwrap();
        let start = hidden_start as usize + unit * DATA_UNIT_SIZE as usize;
        volume[start..start + sector.len()].copy_from_slice(&sector);
    }
    (volume, outer_plain, hidden_plain)
}

fn build_standard_hidden_volume(cascade: Cascade) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    build_hidden_volume(
        cascade,
        HIDDEN_AREA_START,
        HIDDEN_AREA_SIZE,
        HIDDEN_AREA_SIZE,
    )
}

#[test]
fn hidden_and_outer_passwords_open_their_own_volumes() {
    let cascade = Cascade::AES_TWOFISH_SERPENT;
    let (volume, outer_plain, hidden_plain) = build_standard_hidden_volume(cascade);
    let options = unlock_options(cascade);
    let unit = DATA_UNIT_SIZE as usize;

    let mut hidden = VeraCryptVolume::open(
        Cursor::new(volume.clone()),
        HIDDEN_PASSWORD.as_bytes(),
        &options,
    )
    .unwrap();
    assert!(hidden.is_hidden());
    assert_eq!(hidden.header().hidden_volume_size, HIDDEN_AREA_SIZE);
    assert_eq!(hidden.encrypted_area_start(), HIDDEN_AREA_START);
    assert_eq!(hidden.encrypted_area_size(), HIDDEN_AREA_SIZE);
    let mut first = vec![0u8; unit];
    hidden.read_at(0, &mut first).unwrap();
    assert_eq!(first, hidden_plain[..unit]);
    let mut middle = vec![0u8; 777];
    hidden.read_at(1234, &mut middle).unwrap();
    assert_eq!(middle, hidden_plain[1234..1234 + 777]);
    let mut whole = vec![0u8; hidden_plain.len()];
    hidden.read_at(0, &mut whole).unwrap();
    assert_eq!(whole, hidden_plain);

    let mut hidden_only = VeraCryptVolume::open_hidden(
        Cursor::new(volume.clone()),
        HIDDEN_PASSWORD.as_bytes(),
        &options,
    )
    .unwrap();
    let mut first = vec![0u8; unit];
    hidden_only.read_at(0, &mut first).unwrap();
    assert_eq!(first, hidden_plain[..unit]);

    let mut outer = VeraCryptVolume::open(
        Cursor::new(volume.clone()),
        OUTER_PASSWORD.as_bytes(),
        &options,
    )
    .unwrap();
    assert!(!outer.is_hidden());
    assert_eq!(outer.encrypted_area_start(), OUTER_AREA_START);
    assert_eq!(outer.encrypted_area_size(), OUTER_AREA_SIZE);
    let mut first = vec![0u8; unit];
    outer.read_at(0, &mut first).unwrap();
    assert_eq!(first, outer_plain[..unit]);
    // The outer unit just before the hidden area still reads as outer data.
    let before_hidden = (HIDDEN_AREA_START - OUTER_AREA_START - DATA_UNIT_SIZE) as usize;
    let mut before = vec![0u8; unit];
    outer.read_at(before_hidden as u64, &mut before).unwrap();
    assert_eq!(before, outer_plain[before_hidden..before_hidden + unit]);

    let mut listed = unlock_from_passwords(
        Cursor::new(volume.clone()),
        &["wrong".to_string(), HIDDEN_PASSWORD.to_string()],
        &options,
    )
    .unwrap();
    assert!(listed.is_hidden());
    let mut first = vec![0u8; unit];
    listed.read_at(0, &mut first).unwrap();
    assert_eq!(first, hidden_plain[..unit]);

    // The first password that opens either volume wins.
    let listed = unlock_from_passwords(
        Cursor::new(volume.clone()),
        &[HIDDEN_PASSWORD.to_string(), OUTER_PASSWORD.to_string()],
        &options,
    )
    .unwrap();
    assert!(listed.is_hidden());

    let mut listed = unlock_from_passwords(
        Cursor::new(volume),
        &["wrong".to_string(), OUTER_PASSWORD.to_string()],
        &options,
    )
    .unwrap();
    assert!(!listed.is_hidden());
    let mut first = vec![0u8; unit];
    listed.read_at(0, &mut first).unwrap();
    assert_eq!(first, outer_plain[..unit]);
}

#[test]
fn hidden_backup_header_opens_when_primary_is_destroyed() {
    let cascade = Cascade::AES;
    let (mut volume, _, hidden_plain) = build_standard_hidden_volume(cascade);
    let at = HIDDEN_HEADER_OFFSET as usize;
    volume[at..at + HEADER_SIZE].fill(0);
    let mut opened = VeraCryptVolume::open_hidden(
        Cursor::new(volume),
        HIDDEN_PASSWORD.as_bytes(),
        &unlock_options(cascade),
    )
    .unwrap();
    assert!(opened.is_hidden());
    let mut whole = vec![0u8; hidden_plain.len()];
    opened.read_at(0, &mut whole).unwrap();
    assert_eq!(whole, hidden_plain);
}

#[test]
fn wrong_password_opens_neither_hidden_nor_outer() {
    let cascade = Cascade::AES;
    let (volume, _, _) = build_standard_hidden_volume(cascade);
    let options = unlock_options(cascade);

    let result = VeraCryptVolume::open(Cursor::new(volume.clone()), b"wrong", &options);
    assert!(matches!(
        result,
        Err(VeraCryptError::BadMagic | VeraCryptError::BadChecksum { .. })
    ));

    let result = VeraCryptVolume::open_hidden(Cursor::new(volume.clone()), b"wrong", &options);
    assert!(matches!(
        result,
        Err(VeraCryptError::BadMagic | VeraCryptError::BadChecksum { .. })
    ));

    let result = unlock_from_passwords(
        Cursor::new(volume),
        &["wrong".to_string(), "also wrong".to_string()],
        &options,
    );
    assert!(matches!(result, Err(VeraCryptError::NoMatchingPassword)));

    let result = VeraCryptVolume::open_hidden(
        Cursor::new(vec![0u8; 1024]),
        HIDDEN_PASSWORD.as_bytes(),
        &options,
    );
    assert!(matches!(result, Err(VeraCryptError::TooShort { .. })));
}

#[test]
fn hidden_size_overflow_is_typed_error() {
    let cascade = Cascade::AES;
    let options = unlock_options(cascade);

    // The declared hidden size exceeds the hidden encrypted area.
    let (volume, _, _) = build_hidden_volume(
        cascade,
        HIDDEN_AREA_START,
        HIDDEN_AREA_SIZE,
        HIDDEN_AREA_SIZE + DATA_UNIT_SIZE,
    );
    let expected = VeraCryptError::HiddenVolumeOverflow {
        hidden_volume_size: HIDDEN_AREA_SIZE + DATA_UNIT_SIZE,
        available: HIDDEN_AREA_SIZE,
    };
    assert_eq!(
        VeraCryptVolume::open_hidden(
            Cursor::new(volume.clone()),
            HIDDEN_PASSWORD.as_bytes(),
            &options,
        )
        .unwrap_err(),
        expected
    );
    assert_eq!(
        VeraCryptVolume::open(Cursor::new(volume), HIDDEN_PASSWORD.as_bytes(), &options)
            .unwrap_err(),
        expected
    );

    // The hidden area starts at the outer area's end, so it lies outside the
    // outer encrypted area, which the outer password in the list exposes.
    let (volume, _, _) =
        build_hidden_volume(cascade, OUTER_AREA_END, HIDDEN_AREA_SIZE, HIDDEN_AREA_SIZE);
    let result = unlock_from_passwords(
        Cursor::new(volume),
        &[HIDDEN_PASSWORD.to_string(), OUTER_PASSWORD.to_string()],
        &options,
    );
    assert_eq!(
        result.unwrap_err(),
        VeraCryptError::HiddenVolumeOverflow {
            hidden_volume_size: HIDDEN_AREA_SIZE,
            available: OUTER_AREA_SIZE,
        }
    );
}
