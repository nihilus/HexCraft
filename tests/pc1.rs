use hexcraft::pc1::{
    self, Pc1Error, crypt_128, crypt_256, crypt_in_place, decode, decrypt, encode, encrypt,
};

fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// Vectors produced with the reference C implementation
/// (`pc1_128(key, data, len, 0)`), matching WinHex PC1.
#[test]
fn pc1_128_matches_reference() {
    let mut key = *b"0123456789abcdef";
    let mut data = b"PC1 test vector!".to_vec();
    crypt_128(&mut key, &mut data, false);
    assert_eq!(hex(&data), "CEB15E79DB6980B4F96A98673674A0A7");

    let mut key = *b"0123456789abcdef";
    crypt_128(&mut key, &mut data, true);
    assert_eq!(data, b"PC1 test vector!");
}

#[test]
fn pc1_128_short_key_zero_padded() {
    let mut key = [0u8; 16];
    key[..6].copy_from_slice(b"secret");
    let mut data = b"hello PC1".to_vec();
    crypt_128(&mut key, &mut data, false);
    assert_eq!(hex(&data), "4312DCA45F4D9DFE75");
}

#[test]
fn encrypt_decrypt_roundtrip_128() {
    let key = b"0123456789abcdef";
    let plain = b"The quick brown fox jumps over the lazy dog".to_vec();
    let cipher = encrypt(key, &plain).unwrap();
    assert_ne!(cipher, plain);
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn encrypt_decrypt_roundtrip_short_key() {
    let key = b"key";
    let plain = b"roundtrip with a short key".to_vec();
    let cipher = encrypt(key, &plain).unwrap();
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn encrypt_decrypt_roundtrip_single_byte_key() {
    let key = b"X";
    let plain = vec![0u8, 1, 2, 3, 4, 5, 255, 128, 0];
    let cipher = encrypt(key, &plain).unwrap();
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn empty_data_roundtrip() {
    let key = b"0123456789abcdef";
    let cipher = encrypt(key, b"").unwrap();
    assert!(cipher.is_empty());
    let recovered = decrypt(key, &cipher).unwrap();
    assert!(recovered.is_empty());
}

#[test]
fn empty_key_rejected() {
    let err = encrypt(b"", b"data").unwrap_err();
    assert_eq!(err, Pc1Error::EmptyKey);
    assert_eq!(err.to_string(), "the PC1 key is empty");
}

#[test]
fn overlong_key_rejected() {
    let key = vec![0u8; 33];
    let err = encrypt(&key, b"data").unwrap_err();
    assert_eq!(err, Pc1Error::KeyTooLong { len: 33, max: 32 });
}

#[test]
fn crypt_in_place_matches_encrypt() {
    let key = b"0123456789abcdef";
    let plain = b"in place test data".to_vec();
    let cipher = encrypt(key, &plain).unwrap();
    let mut buf = plain.clone();
    crypt_in_place(key, &mut buf, false).unwrap();
    assert_eq!(buf, cipher);
    crypt_in_place(key, &mut buf, true).unwrap();
    assert_eq!(buf, plain);
}

#[test]
fn encode_decode_aliases() {
    let key = b"alias";
    let plain = b"alias check";
    let cipher = encode(key, plain).unwrap();
    let recovered = decode(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn different_keys_produce_different_ciphertext() {
    let plain = b"same plaintext";
    let a = encrypt(b"key-one-16-byte!", plain).unwrap();
    let b = encrypt(b"key-two-16-byte!", plain).unwrap();
    assert_ne!(a, b);
}

#[test]
fn different_plaintexts_produce_different_ciphertext() {
    let key = b"0123456789abcdef";
    let a = encrypt(key, b"plaintext A").unwrap();
    let b = encrypt(key, b"plaintext B").unwrap();
    assert_ne!(a, b);
}

#[test]
fn key_is_not_consumed_across_calls() {
    let key = b"0123456789abcdef";
    let plain = b"repeatable";
    let a = encrypt(key, plain).unwrap();
    let b = encrypt(key, plain).unwrap();
    assert_eq!(a, b);
}

#[test]
fn ciphertext_is_same_length_as_plaintext() {
    let key = b"k";
    for len in [0, 1, 2, 15, 16, 17, 255, 256, 1024] {
        let plain = vec![0x41u8; len];
        let cipher = encrypt(key, &plain).unwrap();
        assert_eq!(cipher.len(), len);
    }
}

#[test]
fn roundtrip_all_byte_values() {
    let key = b"0123456789abcdef";
    let plain: Vec<u8> = (0u8..=255).collect();
    let cipher = encrypt(key, &plain).unwrap();
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn roundtrip_256_bit_key() {
    let key = b"0123456789abcdef0123456789abcdef"; // 32 bytes
    let plain = b"256-bit PC1 roundtrip test".to_vec();
    let cipher = encrypt(key, &plain).unwrap();
    assert_ne!(cipher, plain);
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn pc1_256_differs_from_128() {
    let plain = b"same text";
    let key128 = b"0123456789abcdef";
    let mut key256 = [0u8; 32];
    key256[..16].copy_from_slice(key128);
    let c128 = encrypt(key128, plain).unwrap();
    let c256 = encrypt(&key256, plain).unwrap();
    // A 32-byte key (even with trailing zeros) uses the 256-bit variant.
    assert_ne!(c128, c256);
}

#[test]
fn odd_length_key_17_to_31_uses_256_variant() {
    let key = b"0123456789abcdef0"; // 17 bytes
    let plain = b"odd key length";
    let cipher = encrypt(key, plain).unwrap();
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn decrypt_wrong_key_does_not_recover_plaintext() {
    let plain = b"secret message";
    let cipher = encrypt(b"right-key-16byte", plain).unwrap();
    let recovered = decrypt(b"wrong-key-16byte", &cipher).unwrap();
    assert_ne!(recovered, plain);
}

#[test]
fn single_byte_roundtrip() {
    let key = b"k";
    let plain = vec![0x5A];
    let cipher = encrypt(key, &plain).unwrap();
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn key_exactly_16_bytes_accepted() {
    let key = [0x42u8; 16];
    let plain = b"exactly 16";
    let out = encrypt(&key, plain).unwrap();
    assert_eq!(decrypt(&key, &out).unwrap(), plain);
}

#[test]
fn key_exactly_32_bytes_accepted() {
    let key = [0x42u8; 32];
    let plain = b"exactly 32";
    let out = encrypt(&key, plain).unwrap();
    assert_eq!(decrypt(&key, &out).unwrap(), plain);
}

#[test]
fn encrypt_twice_is_not_decrypt() {
    // PC1 is not involutive: encrypting twice with the same key does not
    // recover plaintext (the key stream depends on direction).
    let key = b"0123456789abcdef";
    let plain = b"not involutive!!";
    let once = encrypt(key, plain).unwrap();
    let twice = encrypt(key, &once).unwrap();
    assert_ne!(twice, plain.as_slice());
    let recovered = decrypt(key, &once).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn crypt_128_mutates_key_as_documented() {
    let mut key = *b"0123456789abcdef";
    let original = key;
    let mut data = b"mutate key".to_vec();
    crypt_128(&mut key, &mut data, false);
    assert_ne!(key, original, "key must be mixed during encryption");
}

#[test]
fn crypt_256_mutates_key_as_documented() {
    let mut key = [7u8; 32];
    let original = key;
    let mut data = b"mutate key".to_vec();
    crypt_256(&mut key, &mut data, false);
    assert_ne!(key, original, "key must be mixed during encryption");
}

#[test]
fn public_api_does_not_require_mutable_key() {
    let key = b"immutable key!!?"; // 16 bytes
    let plain = b"public api";
    let a = encrypt(key, plain).unwrap();
    let b = encrypt(key, plain).unwrap();
    assert_eq!(a, b);
    assert_eq!(decrypt(key, &a).unwrap(), plain);
}

#[test]
fn crypt_in_place_128_equivalent_to_crypt_128() {
    let key_bytes = b"0123456789abcdef";
    let plain = b"equivalence check for 128-bit path";

    let mut via_128 = plain.to_vec();
    let mut key128 = [0u8; 16];
    key128.copy_from_slice(key_bytes);
    crypt_128(&mut key128, &mut via_128, false);

    let via_api = encrypt(key_bytes, plain).unwrap();
    assert_eq!(via_128, via_api);
}

#[test]
fn short_key_padding_matches_explicit_zero_padding() {
    // A 6-byte key must behave exactly like that key zero-padded to 16 bytes.
    let short = b"secret";
    let mut padded = [0u8; 16];
    padded[..short.len()].copy_from_slice(short);

    let plain = b"padding matters";
    let from_short = encrypt(short, plain).unwrap();
    let mut from_padded = plain.to_vec();
    crypt_128(&mut padded, &mut from_padded, false);
    assert_eq!(from_short, from_padded);
}

#[test]
fn key_lengths_1_to_16_all_roundtrip() {
    let plain = b"length sweep";
    for len in 1..=16 {
        let key: Vec<u8> = (1u8..=len as u8).collect();
        let cipher = encrypt(&key, plain).unwrap();
        let recovered = decrypt(&key, &cipher).unwrap();
        assert_eq!(recovered, plain, "roundtrip failed for key length {len}");
    }
}

#[test]
fn key_lengths_17_to_31_roundtrip_and_use_256_path() {
    let plain = b"odd lengths 17..31";
    // 17..31 are padded to 32 bytes (256-bit variant) by the public API.
    for len in 17..=31 {
        let key: Vec<u8> = (0u8..len as u8).collect();
        let cipher = encrypt(&key, plain).unwrap();
        let recovered = decrypt(&key, &cipher).unwrap();
        assert_eq!(recovered, plain, "roundtrip failed for key length {len}");

        // Same as explicit zero-pad to 32 bytes.
        let mut padded = [0u8; 32];
        padded[..len].copy_from_slice(&key);
        let mut expected = plain.to_vec();
        crypt_256(&mut padded, &mut expected, false);
        assert_eq!(cipher, expected, "padding mismatch for key length {len}");
    }
}

#[test]
fn key_length_32_roundtrip() {
    let key: Vec<u8> = (0u8..32).collect();
    let plain = b"full 256-bit key";
    let cipher = encrypt(&key, plain).unwrap();
    let recovered = decrypt(&key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn key_length_33_rejected() {
    let key = vec![0u8; 33];
    let err = encrypt(&key, b"data").unwrap_err();
    assert_eq!(err, Pc1Error::KeyTooLong { len: 33, max: 32 });
}

#[test]
fn large_input_roundtrip() {
    let key = b"0123456789abcdef";
    let plain: Vec<u8> = (0u32..4096).map(|i| (i % 251) as u8).collect();
    let cipher = encrypt(key, &plain).unwrap();
    assert_eq!(cipher.len(), plain.len());
    assert_ne!(cipher, plain);
    let recovered = decrypt(key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn decrypt_in_place_on_ciphertext_recovers_plaintext() {
    let key = b"0123456789abcdef";
    let plain = b"decrypt in place";
    let mut buf = plain.to_vec();
    crypt_in_place(key, &mut buf, false).unwrap();
    assert_ne!(&buf[..], &plain[..]);
    crypt_in_place(key, &mut buf, true).unwrap();
    assert_eq!(&buf[..], &plain[..]);
}

#[test]
fn reference_vector_encrypt_then_decrypt_explicit() {
    // Reference C implementation (QuickBMS pc1_128, encrypt/decrypt direction).
    let key = *b"0123456789abcdef";
    let mut data = b"PC1 test vector!".to_vec();
    let mut k1 = key;
    crypt_128(&mut k1, &mut data, false);
    assert_eq!(
        hex(&data),
        "CEB15E79DB6980B4F96A98673674A0A7",
        "encrypt vector mismatch"
    );
    let mut k2 = key;
    crypt_128(&mut k2, &mut data, true);
    assert_eq!(&data, b"PC1 test vector!", "decrypt vector mismatch");
}

#[test]
fn reference_vector_short_key_explicit() {
    let mut key = [0u8; 16];
    key[..6].copy_from_slice(b"secret");
    let mut data = b"hello PC1".to_vec();
    crypt_128(&mut key, &mut data, false);
    assert_eq!(hex(&data), "4312DCA45F4D9DFE75");
}

#[test]
fn all_zero_key_roundtrip() {
    let key = [0u8; 16];
    let plain = b"all zero key";
    let cipher = encrypt(&key, plain).unwrap();
    let recovered = decrypt(&key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn all_ff_key_roundtrip() {
    let key = [0xFFu8; 16];
    let plain = b"all ff key";
    let cipher = encrypt(&key, plain).unwrap();
    let recovered = decrypt(&key, &cipher).unwrap();
    assert_eq!(recovered, plain);
}

#[test]
fn pschf_matches_reference_c_vectors() {
    // Vectors from Pukall's reference PSCHF C code with the WinHex fixed key.
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "B929DEF6F444AA3005D2094807537A0A5B37938CEF148384F7D38488458FE49F",
        ),
        (
            b"abc",
            "A78A7CB4D2928ACC50EEDC692999773322C5D6D0BF5D31717F6461BF97F775EE",
        ),
        (
            b"secret",
            "F6DC8A7FC284B5DBCEE792F760480960B89BD17A92ECC6B89C456FB5CC3526C8",
        ),
        (
            b"hello PC1",
            "035124BE0B869ECFDDC9FA4CB3F3A3AA9C3DB366758C9BD5A7C0D0958FD20660",
        ),
        (
            b"0123456789abcdef0123456789abcdef",
            "9E35E488225CF2997E6437B570C514751FC591AF5D087AED8C07BCD85C64BEC8",
        ),
        (
            b"0123456789abcdef0123456789abcdefX",
            "7A1493BEBED60192F51FB7DDA0FF2E1EC5142CC2550A00B62ADBF09CA8EC715B",
        ),
    ];
    for (data, expected) in cases {
        assert_eq!(
            hex(&pc1::pschf(data, &pc1::WINHEX_FIXED_KEY)),
            *expected,
            "{data:?}"
        );
    }
}

#[test]
fn winhex_key_derivation_vectors() {
    assert_eq!(
        hex(&pc1::winhex_key(b"secret").unwrap()),
        "4E475B055068736352A2FD42AC7D2FA8"
    );
    assert_eq!(
        hex(&pc1::winhex_key(b"0123456789abcdef").unwrap()),
        "914CD5B9F1F7B692278F3DF034EE64AF"
    );
    assert_eq!(
        hex(&pc1::winhex_key(b"hello PC1").unwrap()),
        "9F6C97D87E0A051A7A092AD93C21A5CA"
    );
    assert_eq!(pc1::winhex_key(b"").unwrap_err(), Pc1Error::EmptyKey);
    assert_eq!(
        pc1::winhex_key(&[b'x'; 17]).unwrap_err(),
        Pc1Error::KeyTooLong { len: 17, max: 16 }
    );
}

#[test]
fn winhex_encrypt_matches_winhex_vectors() {
    // Cross-checked against a port of the reference C PC1 + PSCHF derivation.
    let cipher = pc1::winhex_encrypt(b"0123456789abcdef", b"PC1 test vector!").unwrap();
    assert_eq!(hex(&cipher), "13BAB82426223FDE348E326F90C8C193");
    assert_eq!(
        pc1::winhex_decrypt(b"0123456789abcdef", &cipher).unwrap(),
        b"PC1 test vector!"
    );

    let cipher = pc1::winhex_encrypt(b"secret", b"hello PC1").unwrap();
    assert_eq!(hex(&cipher), "524DB1BA8392A6D05D");
    assert_eq!(
        pc1::winhex_decrypt(b"secret", &cipher).unwrap(),
        b"hello PC1"
    );

    // The WinHex form differs from raw PC1 under the literal key.
    assert_ne!(cipher, encrypt(b"secret", b"hello PC1").unwrap());
}

#[test]
fn winhex_salted_key_and_verification_vectors() {
    let random = [0x11u8; 16];
    assert_eq!(
        hex(&pc1::winhex_key_salted(b"secret", &random).unwrap()),
        "F42AAE14C5D3B38708E01A26E89CC525"
    );
    let cipher = pc1::winhex_encrypt_salted(b"secret", &random, b"hello PC1").unwrap();
    assert_eq!(
        pc1::winhex_decrypt_salted(b"secret", &random, &cipher).unwrap(),
        b"hello PC1"
    );
    assert_eq!(
        hex(&pc1::winhex_password_verification(b"secret", &random).unwrap()),
        "B5EE52361A6A7C1CDC9BF9BF91CFB7F7A031A66E435E2F354F09675D257579BE"
    );
}
