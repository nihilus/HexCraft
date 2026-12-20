//! Tests for DPAPI master-key and credential decryption.
//!
//! Real Windows data is used where it exists: a workgroup master key file
//! (AES-256/SHA-512) with its known password and SID, protected blobs
//! (AES-256/SHA-512), a Credential Manager file and an XP master key file
//! (both 3DES/SHA-1). The vectors come from dpapitk's, impacket's and
//! dpapick's test suites.
//!
//! No real credential file with an AES blob exists in this environment, so
//! the credential structure is also tested through a synthetic file built
//! from the documented layout (AES-256/SHA-1, sealed with the real master key
//! recovered above), alongside hostile and truncated inputs.

use hexcraft::dpapi::{Credential, DpapiBlob, DpapiError, MasterKey};
use hexcraft::filevault::TripleDes;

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

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A real Windows workgroup master key file (AES-256/SHA-512) from dpapitk's
/// tests. Password `abc@123`, SID `S-1-5-21-3461634040-4115545689-1944680405-500`.
const WORKGROUP_MASTER_KEY_FILE: &str = concat!(
    "020000000000000000000000650061003800300064003500340037002d0038003600380063002d003400660063003300",
    "2d0038003300630066002d003000370032003000330033003300300064003300620065000000e973f401000005000000",
    "b000000000000000900000000000000014000000000000000000000000000000020000004918b72a66521ddc035d19f5",
    "3310f624401f00000e80000010660000990fd5bd486feca8792e554c187183a6f976ef981272d86129ef7e681ff59646",
    "d8ec3194c64bc5b7e355f225260f5f5d5ad9ad6b05eceb06c504159e7e604ede5f20ce2bd4871041d0d0be5905b7fbd4",
    "cc0170f34f498718f45d3e4bf7c4f2d123973028db6d7306824f57db854d52c385ddfb4feca09c2e3cecad91b1cecfa8",
    "7453dadd04dc8e68f5e176743854046d020000006bd8d14cc9aa8eee24cbc0fc730334b9401f00000e80000010660000",
    "9ed4e154212a47cefb1f3c02aa3ba76ef70e12396dcd27571bf448ae64dc8b40bcbf6e5cdda27a8ab3eac1eb559f39da",
    "15375572a143bb031445bd9c042569c61df7af1e62966537a789b043b5b0f71f15463316d8489006cd01dca03c73a95d",
    "f0dbdcff597883b9e6f6e6f6914f140803000000cc9a3955c12ec844ba4c88dfb136c1f8",
);

/// The master key that `WORKGROUP_MASTER_KEY_FILE` holds, recovered with the
/// password and SID above.
const WORKGROUP_MASTER_KEY: &str = concat!(
    "44f5511b6c3d39167802b306763cb8bb3255572adbbfdde9339bcf402db602230ee50f8871865059baff3c412d636a38",
    "635e3e3261495c10bc640426a9dc5d05",
);

const WORKGROUP_PASSWORD: &str = "abc@123";
const WORKGROUP_SID: &str = "S-1-5-21-3461634040-4115545689-1944680405-500";

/// A real Windows XP master key file (3DES) from dpapick's tests.
const XP_MASTER_KEY_FILE: &str = concat!(
    "020000000000000000000000390066006200360034003400320066002d0036003200360061002d003400390038003000",
    "2d0039006300380035002d00640032003300380062006500390035003500620033006300000000000000000005000000",
    "880000000000000068000000000000001400000000000000000000000000000002000000a3e410b7f9a8f942e9a9b439",
    "157c35dea00f00000980000003660000b817f2201ab33dbc2199cd72694243cbeda34ce8ad2306dd23308ba537e7967b",
    "e2303701ab9f6a4f8d23fdd922f609efb276c47fcebc0321cf73ac50e8b6702d5b079d96bb09c605cd0fda93a1db4b41",
    "337c5b41d360da11f792540ace642265b600007173dbba9a02000000d43b01cc0590035e567e07b44b6ccead01000000",
    "098000000366000095bb351da2ee8c4463c5092a931feba5613f7bbf1570ecdefd887d5bae9dc18fa95724c1976c2201",
    "2fae9cdbf6f70c4aaab721b9a87e17d725d9dd110f9339777df1b807c90af31a030000008c0cc86717255245ba9544f8",
    "8914bc13",
);

/// The master key `XP_MASTER_KEY_FILE` holds, recovered with password
/// `tutu` and SID `S-1-5-21-583907252-1547161642-682003330-1001`.
const XP_MASTER_KEY: &str = concat!(
    "f1cd9c3915428d12c0e9bf5ac0c44dda647e6e387118c09eb00a294e485a3f6efe47f16686ad5f60fbd740164de877116",
    "eb70d35445b22ddebdb02b0d55ee613",
);

/// A real Windows protected blob (AES-256/SHA-512) from dpapitk's tests.
const BLOB_VECTOR: &str = concat!(
    "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000087a856215cf0a649936067af6dc3f6070000000002000000",
    "00001066000000010000200000007a889361e834dcc1943bc5cbe77d26a652032282f92245eead34cea5d47d07900000",
    "00000e800000000200002000000004bbb1910338d48cc4505640242ebf85a6df03a275f4a61391fa8a598bbfa6882000",
    "000087dd0562f097d76bbee915803862dba7c4b758bb0eadf2546d6bb3557cc0706c4000000090ef4b760f4d622763bd",
    "2530eb7f0c321e468db57e3d49f513a0e41bcc44dce2fed97ab24c58ebde4aa7bdd4e44a1881f85ef35d4513da524b28",
    "6a04fa5f5f91",
);

/// The master key of `BLOB_VECTOR`.
const BLOB_VECTOR_MASTER_KEY: &str = concat!(
    "681604a380685af5ff5e821ab29e67e679af0405b24f3acdf933eb3f8b7e99b57ab8e502ccddeef27914231ec5dc27de",
    "4f84f56917f6163eb5252f45bed6affd",
);

/// The plaintext of `BLOB_VECTOR`: `Hello DpapiTk` in UTF-16LE with a NUL.
const BLOB_VECTOR_PLAINTEXT: &str = "480065006c006c006f0020004400700061007000690054006b000000";

/// A real Credential Manager file (3DES) from impacket's tests.
const CREDENTIAL_FILE: &str = concat!(
    "010000006a0100000000000001000000d08c9ddf0115d1118c7a00c04fc297eb0100000071ac433ad152154b84cb01a5",
    "e7f06350000000203a00000045006e00740065007200700072006900730065002000430072006500640065006e007400",
    "690061006c00200044006100740061000d000a00000003660000c0000000100000005887dbebc037d8efb5a39f692323",
    "214c0000000004800000a00000001000000092be1f37a580e5110a73086c72ecf7fca800000092594ccd3443d8e75bd8",
    "447dac9a5f0adce7f29a72841f438719b9e8799c074c443ef3d39701b0faf26ea3d9555fd36ed480a513b92413e20297",
    "b02ad6cfa11e19f19cea2e7471f3b4892a4cd2d5913b4437bdf01e468213b9659b9a867730b2b7628fb609befb3e769f",
    "895310e3e70f7d3ad3dde3421863f7856ae4fb343d1e1897a12c2b69e58bdf6e38c53e9e7973516585fb0b01d820b281",
    "2a8ecd20af459f8ccb97899697dd14000000b7e525fd432a52f90d640b7ff047e943f3d3708c",
);

/// The master key `CREDENTIAL_FILE` was protected with, from impacket's tests.
const CREDENTIAL_MASTER_KEY: &str = concat!(
    "4c4a398169cc9ecc6eae0e1a70ba1dc58bfec785c4b35bd1afdf2aeb06753bca0ea3491989cb626990973f8370fd576a",
    "46c0ce2a85d995a01af6d727ff41969c",
);

/// A synthetic SHA-1/AES-256 master key file, made with an independent Python
/// implementation of the format. Password `correct horse`, SID
/// `S-1-5-21-111-222-333-1001`.
const SYNTHETIC_MASTER_KEY_FILE: &str = concat!(
    "020000000000000000000000300066003100650032006400330063002d0034006200350061002d003600390037003800",
    "2d0038003700390036002d00610035006200340063003300640032006500310066003000000000000000000000000000",
    "900000000000000000000000000000000000000000000000000000000000000002000000102132435465768798a9babb",
    "dcddedef0004000009800000106600003f845e3c8b22a6bd2cc6d1ae4af6a363fe28aa4f4f9614d5537dcce2ae3f7a98",
    "631059ca95177843cd37a005498a2303b99b6703351946942186a73b2464eda1e4fd2a1304c872c44d89c5968b15a1b5",
    "802b74973faec962d9513f057e0e18eef8e1d4e8fdeb3a138fa9a8782afe6cb8",
);

/// The master key `SYNTHETIC_MASTER_KEY_FILE` holds.
const SYNTHETIC_MASTER_KEY: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
    "303132333435363738393a3b3c3d3e3f",
);

/// A synthetic Credential Manager file (AES-256/SHA-1) sealed with
/// `WORKGROUP_MASTER_KEY`, made with an independent Python implementation.
const SYNTHETIC_CREDENTIAL_FILE: &str = concat!(
    "01000000880100000000000001000000d08c9ddf0115d1118c7a00c04fc297eb01000000112233445566778899aabbcc",
    "ddeeff00000000000000000010660000000100001000000000112233445566778899aabbccddeeff0000000004800000",
    "a0000000100000000f1e2d3c4b5a69788796a5b4c3d2e1f0000100006ae925e2d156ca1e7e61eac58d6ef65bd73b2d94",
    "e23a8104ea6931b24d12cdbca66f7d58b1e9fe8c1e8dbaeb18bc1be0971d26fd834f4a59ef0bd137b339df2b304fa039",
    "a64b23ed4da7fbb6336773bfdcb4e9068b9bf89fa2536d6a38738fa5764bf902e54f6658d01a0fbaad4687cd45f420ea",
    "21f7f575f40820f7433c0be38be0d3182787630fe84d67726a4aea106d4f383eb04ad2c3449ff9e74d19ca81980698b0",
    "9fd7d7a42550922496058ccc02fa82589cb16f70d45b87e5f3542dff2e1af5e4eb7a3d69e7a38ec2764d4c6e65f85a98",
    "7623d5ed442556f229a8d33be1a96d2a47d5649c21c82cbeb17c3041b2a22d5e23a86875151c5062032f8e2e14000000",
    "7e22e8603219b5ad29665124c27418afa7757bf8",
);

/// A synthetic SHA-1/3DES master key file, made with an independent Python
/// implementation of the format (hashlib/hmac plus TripleDES-CBC from
/// `cryptography`). Password `3des hunter`, SID `S-1-5-21-111-222-333-1002`.
const SYNTHETIC_3DES_MASTER_KEY_FILE: &str = concat!(
    "020000000000000000000000610031006200320063003300640034002d0065003500660036002d003400370038003900",
    "2d0039006100620063002d00640065006600300031003200330034003500360037003800000000000000000000000000",
    "880000000000000000000000000000000000000000000000000000000000000002000000202122232425262728292a2b",
    "2c2d2e2fe80300000480000003660000a9b528a9c7ad36dcc149a9769c18b45c84f75a5b6b11097b2e7b57e5f82ad52b",
    "17db3895481ff2b2741ea394a7883e7e6f7512c835cc3875f25c671a38fda254ac22d2cccb6b4e7ec2d2bd8dd646833f",
    "fb89c80ee5b03e778778c904b2fc9a52d5b4b3887a510e88",
);

/// The master key `SYNTHETIC_3DES_MASTER_KEY_FILE` holds.
const SYNTHETIC_3DES_MASTER_KEY: &str = concat!(
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f",
    "707172737475767778797a7b7c7d7e7f",
);

/// A synthetic SHA-256/3DES protected blob sealed with
/// `SYNTHETIC_3DES_MASTER_KEY`, made with the same Python implementation:
/// session key HMAC-SHA256(SHA1(master key), salt) truncated to the 24-byte
/// 3DES key, zero IV, PKCS#7 padding.
const SYNTHETIC_3DES_BLOB: &str = concat!(
    "01000000d08c9ddf0115d1118c7a00c04fc297eb01000000d4c3b2a1f6e589479abcdef012345678000000001e000000",
    "530079006e0074006800650074006900630020003300440045005300000003660000c000000010000000303132333435",
    "363738393a3b3c3d3e3f000000000c8000000001000020000000505152535455565758595a5b5c5d5e5f606162636465",
    "666768696a6b6c6d6e6f280000000c02a2dfa1e4ce4a943fb9907c79dd32c0422c590600167c07f6cf1ae3c9a6540b25",
    "c30480d40446200000005146ce363e46a730007025d778248a1a1e87c4efedc0980b878d3bb10fd269fb",
);

/// The plaintext of `SYNTHETIC_3DES_BLOB`.
const SYNTHETIC_3DES_BLOB_PLAINTEXT: &str = "synthetic-triple-des-blob-plaintext";

/// A crafted 3DES blob whose encrypted data (15 bytes) is not a whole
/// number of 8-byte blocks; parsing succeeds, decryption must not.
const BAD_BLOCK_3DES_BLOB: &str = concat!(
    "01000000d08c9ddf0115d1118c7a00c04fc297eb01000000d4c3b2a1f6e589479abcdef012345678000000001e000000",
    "530079006e0074006800650074006900630020003300440045005300000003660000c000000010000000303132333435",
    "363738393a3b3c3d3e3f000000000c8000000001000020000000505152535455565758595a5b5c5d5e5f606162636465",
    "666768696a6b6c6d6e6f0f00000000000000000000000000000000000020000000000000000000000000000000000000",
    "0000000000000000000000000000000000",
);

// ---------------------------------------------------------------------------
// DES primitive (the 3DES-EDE cipher DPAPI 3DES paths use)
// ---------------------------------------------------------------------------

#[test]
fn des_matches_the_fips_vector() {
    // Single DES as three-key EDE with the key repeated: FIPS 46-3 example,
    // key 0123456789ABCDEF, plaintext "Now is t" -> 3FA40E8A984D4815.
    let cipher = TripleDes::new(&hex("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"))
        .expect("24-byte key");
    let mut block = [0u8; 8];
    block.copy_from_slice(&hex("4E6F772069732074"));
    cipher.encrypt_block(&mut block);
    assert_eq!(&block[..], &hex("3FA40E8A984D4815")[..]);
    cipher.decrypt_block(&mut block);
    assert_eq!(&block[..], &hex("4E6F772069732074")[..]);
}

#[test]
fn triple_des_ede_matches_the_nist_vector() {
    // NIST SP 800-67 appendix B.1, three-key EDE (the standard's printed
    // plaintext has a typo, so the hex form is used).
    let cipher = TripleDes::new(&hex("0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123"))
        .expect("24-byte key");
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

// ---------------------------------------------------------------------------
// Master key files
// ---------------------------------------------------------------------------

#[test]
fn workgroup_master_key_file_decrypts_with_password() {
    let master_key = MasterKey::parse(&hex(WORKGROUP_MASTER_KEY_FILE)).expect("parse");
    assert_eq!(master_key.version, 2);
    assert_eq!(master_key.guid, "ea80d547-868c-4fc3-83cf-07203330d3be");

    let key = master_key
        .decrypt_with_password(WORKGROUP_PASSWORD, WORKGROUP_SID)
        .expect("decrypt");
    assert_eq!(key, hex(WORKGROUP_MASTER_KEY));
    assert_eq!(key.len(), 64);
}

#[test]
fn workgroup_master_key_file_rejects_wrong_password() {
    let master_key = MasterKey::parse(&hex(WORKGROUP_MASTER_KEY_FILE)).expect("parse");
    assert_eq!(
        master_key.decrypt_with_password("wrong password", WORKGROUP_SID),
        Err(DpapiError::WrongPassword)
    );
    assert_eq!(
        master_key.decrypt_with_password(WORKGROUP_PASSWORD, "S-1-5-18"),
        Err(DpapiError::WrongPassword)
    );
}

#[test]
fn synthetic_sha1_master_key_file_decrypts() {
    let master_key = MasterKey::parse(&hex(SYNTHETIC_MASTER_KEY_FILE)).expect("parse");
    assert_eq!(master_key.guid, "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
    assert_eq!(
        master_key
            .decrypt_with_password("correct horse", "S-1-5-21-111-222-333-1001")
            .expect("decrypt"),
        hex(SYNTHETIC_MASTER_KEY)
    );
}

#[test]
fn xp_master_key_file_decrypts_with_password() {
    let master_key = MasterKey::parse(&hex(XP_MASTER_KEY_FILE)).expect("parse");
    assert_eq!(master_key.version, 2);
    assert_eq!(master_key.guid, "9fb6442f-626a-4980-9c85-d238be955b3c");

    let key = master_key
        .decrypt_with_password("tutu", "S-1-5-21-583907252-1547161642-682003330-1001")
        .expect("decrypt");
    assert_eq!(key, hex(XP_MASTER_KEY));
    assert_eq!(key.len(), 64);
    assert_eq!(
        master_key.decrypt_with_password(
            "wrong password",
            "S-1-5-21-583907252-1547161642-682003330-1001"
        ),
        Err(DpapiError::WrongPassword)
    );
}

#[test]
fn synthetic_3des_master_key_file_decrypts() {
    let master_key = MasterKey::parse(&hex(SYNTHETIC_3DES_MASTER_KEY_FILE)).expect("parse");
    assert_eq!(master_key.guid, "a1b2c3d4-e5f6-4789-9abc-def012345678");
    let key = master_key
        .decrypt_with_password("3des hunter", "S-1-5-21-111-222-333-1002")
        .expect("decrypt");
    assert_eq!(key, hex(SYNTHETIC_3DES_MASTER_KEY));

    // The recovered key opens the synthetic 3DES blob sealed with it.
    let blob = DpapiBlob::parse(&hex(SYNTHETIC_3DES_BLOB)).expect("parse blob");
    assert_eq!(
        blob.master_key_guid(),
        "a1b2c3d4-e5f6-4789-9abc-def012345678"
    );
    assert_eq!(
        blob.decrypt(&key).expect("decrypt blob"),
        SYNTHETIC_3DES_BLOB_PLAINTEXT.as_bytes()
    );
}

#[test]
fn master_key_3des_rejects_partial_blocks_and_tampering() {
    // A master key block whose ciphertext is seven bytes: not whole blocks.
    let mut file = vec![0u8; 128];
    file[..4].copy_from_slice(&2u32.to_le_bytes());
    let block_len = 32 + 7;
    file[96..104].copy_from_slice(&(block_len as u64).to_le_bytes());
    let mut block = Vec::new();
    block.extend_from_slice(&2u32.to_le_bytes());
    block.extend_from_slice(&[0x11; 16]);
    block.extend_from_slice(&1000u32.to_le_bytes());
    block.extend_from_slice(&0x8004u32.to_le_bytes());
    block.extend_from_slice(&0x6603u32.to_le_bytes());
    block.extend_from_slice(&[0x22; 7]);
    file.extend_from_slice(&block);
    let master_key = MasterKey::parse(&file).expect("parse");
    assert!(matches!(
        master_key.decrypt_with_password("anything", "S-1-5-18"),
        Err(DpapiError::InvalidHeader(_))
    ));

    // A flipped ciphertext byte in the real XP file fails its HMAC check:
    // the user master key ciphertext starts after the 128-byte file header
    // and the 32-byte master key block header.
    let mut bytes = hex(XP_MASTER_KEY_FILE);
    bytes[170] ^= 1;
    let master_key = MasterKey::parse(&bytes).expect("parse");
    assert_eq!(
        master_key.decrypt_with_password("tutu", "S-1-5-21-583907252-1547161642-682003330-1001"),
        Err(DpapiError::WrongPassword)
    );
}

#[test]
fn master_key_file_without_a_user_key_reports_no_master_key() {
    let mut header = vec![0u8; 128];
    header[..4].copy_from_slice(&2u32.to_le_bytes());
    let master_key = MasterKey::parse(&header).expect("parse");
    assert_eq!(master_key.version, 2);
    assert_eq!(master_key.guid, "");
    assert_eq!(
        master_key.decrypt_with_password("anything", "S-1-5-18"),
        Err(DpapiError::NoMasterKey)
    );
}

#[test]
fn master_key_file_rejects_bad_version() {
    let mut header = vec![0u8; 128];
    header[..4].copy_from_slice(&9u32.to_le_bytes());
    assert_eq!(
        MasterKey::parse(&header),
        Err(DpapiError::UnsupportedVersion {
            what: "master key file",
            version: 9,
        })
    );
}

#[test]
fn master_key_file_rejects_truncated_header() {
    assert_eq!(
        MasterKey::parse(&hex(WORKGROUP_MASTER_KEY_FILE)[..100]),
        Err(DpapiError::Truncated {
            needed: 128,
            available: 100,
        })
    );
    assert!(matches!(
        MasterKey::parse(&[]),
        Err(DpapiError::Truncated { .. })
    ));
}

#[test]
fn master_key_file_rejects_oversized_block_length() {
    let mut file = hex(WORKGROUP_MASTER_KEY_FILE);
    file[96..104].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        MasterKey::parse(&file),
        Err(DpapiError::TooLarge {
            what: "master key",
            ..
        })
    ));
}

#[test]
fn master_key_decrypt_caps_the_round_count() {
    for rounds in [0u32, u32::MAX] {
        let mut file = hex(WORKGROUP_MASTER_KEY_FILE);
        file[148..152].copy_from_slice(&rounds.to_le_bytes());
        let master_key = MasterKey::parse(&file).expect("parse");
        assert_eq!(
            master_key.decrypt_with_password(WORKGROUP_PASSWORD, WORKGROUP_SID),
            Err(DpapiError::InvalidRoundCount(rounds))
        );
    }
}

// ---------------------------------------------------------------------------
// Protected blobs
// ---------------------------------------------------------------------------

#[test]
fn real_protected_blob_decrypts() {
    let blob = DpapiBlob::parse(&hex(BLOB_VECTOR)).expect("parse");
    assert_eq!(
        blob.master_key_guid(),
        "2156a887-f05c-49a6-9360-67af6dc3f607"
    );
    assert_eq!(
        blob.decrypt(&hex(BLOB_VECTOR_MASTER_KEY)).expect("decrypt"),
        hex(BLOB_VECTOR_PLAINTEXT)
    );
}

#[test]
fn protected_blob_rejects_a_tampered_field() {
    let mut bytes = hex(BLOB_VECTOR);
    // Inside the master key GUID, which the signature covers.
    bytes[30] ^= 1;
    let blob = DpapiBlob::parse(&bytes).expect("parse");
    assert_eq!(
        blob.decrypt(&hex(BLOB_VECTOR_MASTER_KEY)),
        Err(DpapiError::IntegrityMismatch)
    );
}

#[test]
fn protected_blob_rejects_a_wrong_master_key() {
    let blob = DpapiBlob::parse(&hex(BLOB_VECTOR)).expect("parse");
    assert_eq!(
        blob.decrypt(&[0x5a; 64]),
        Err(DpapiError::IntegrityMismatch)
    );
    assert_eq!(blob.decrypt(&[]), Err(DpapiError::InvalidKeySize(0)));
}

#[test]
fn protected_blob_rejects_truncation() {
    assert!(matches!(
        DpapiBlob::parse(&hex(BLOB_VECTOR)[..40]),
        Err(DpapiError::Truncated { .. })
    ));
    assert!(matches!(
        DpapiBlob::parse(&[]),
        Err(DpapiError::Truncated { .. })
    ));
}

#[test]
fn synthetic_3des_blob_rejects_tampering_truncation_and_bad_blocks() {
    let key = hex(SYNTHETIC_3DES_MASTER_KEY);

    let mut tampered = hex(SYNTHETIC_3DES_BLOB);
    // Inside the encrypted data, which the signature covers.
    let at = tampered.len() - 44;
    tampered[at] ^= 1;
    let blob = DpapiBlob::parse(&tampered).expect("parse");
    assert_eq!(blob.decrypt(&key), Err(DpapiError::IntegrityMismatch));
    assert_eq!(
        blob.decrypt(&[0x42; 64]),
        Err(DpapiError::IntegrityMismatch)
    );

    for cut in [0usize, 10, 40, 100] {
        assert!(
            matches!(
                DpapiBlob::parse(&hex(SYNTHETIC_3DES_BLOB)[..cut]),
                Err(DpapiError::Truncated { .. })
            ),
            "cut {cut}"
        );
    }

    let blob = DpapiBlob::parse(&hex(BAD_BLOCK_3DES_BLOB)).expect("parse");
    assert!(matches!(
        blob.decrypt(&key),
        Err(DpapiError::InvalidHeader(_))
    ));
}

#[test]
fn dpapi_ng_is_unsupported() {
    // DPAPI-NG blobs are CMS EnvelopedData, a DER SEQUENCE.
    assert_eq!(
        DpapiBlob::parse(&[0x30, 0x82, 0x01, 0x00]),
        Err(DpapiError::Unsupported {
            feature: "DPAPI-NG (CMS enveloped data)".to_string(),
        })
    );
}

// ---------------------------------------------------------------------------
// Credential Manager files
// ---------------------------------------------------------------------------

#[test]
fn real_credential_file_decrypts_to_fields() {
    let credential = Credential::parse(&hex(CREDENTIAL_FILE)).expect("parse");
    assert_eq!(
        credential.master_key_guid(),
        "3a43ac71-52d1-4b15-84cb-01a5e7f06350"
    );
    let decrypted = credential
        .decrypt(&hex(CREDENTIAL_MASTER_KEY))
        .expect("decrypt");
    assert_eq!(decrypted.target, "Domain:target=myfakeserver");
    assert_eq!(decrypted.username, "david.bowie");
    assert_eq!(decrypted.description, "");
    assert_eq!(decrypted.password_text().as_deref(), Some("missu"));
}

#[test]
fn synthetic_credential_decrypts_to_fields() {
    let credential = Credential::parse(&hex(SYNTHETIC_CREDENTIAL_FILE)).expect("parse");
    let decrypted = credential
        .decrypt(&hex(WORKGROUP_MASTER_KEY))
        .expect("decrypt");
    assert_eq!(decrypted.target, "Example Target");
    assert_eq!(decrypted.username, "DOMAIN\\alice");
    assert_eq!(decrypted.description, "Example description");
    assert_eq!(
        decrypted.password_text().as_deref(),
        Some("s3cret-pässwörd")
    );
    let expected: Vec<u8> = "s3cret-pässwörd"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(decrypted.password, expected);
}

#[test]
fn credential_rejects_a_wrong_master_key() {
    let credential = Credential::parse(&hex(SYNTHETIC_CREDENTIAL_FILE)).expect("parse");
    assert_eq!(
        credential.decrypt(&[0x42; 64]),
        Err(DpapiError::IntegrityMismatch)
    );
}

#[test]
fn credential_rejects_bad_headers_and_truncation() {
    assert!(matches!(
        Credential::parse(&hex(CREDENTIAL_FILE)[..20]),
        Err(DpapiError::Truncated { .. })
    ));
    assert!(matches!(
        Credential::parse(&[]),
        Err(DpapiError::Truncated { .. })
    ));

    let mut bytes = hex(CREDENTIAL_FILE);
    bytes[..4].copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        Credential::parse(&bytes),
        Err(DpapiError::UnsupportedVersion {
            what: "credential file",
            version: 7,
        })
    );

    let mut bytes = hex(CREDENTIAL_FILE);
    bytes[4..8].copy_from_slice(&1000u32.to_le_bytes());
    assert!(matches!(
        Credential::parse(&bytes),
        Err(DpapiError::Truncated { .. })
    ));

    let mut bytes = hex(CREDENTIAL_FILE);
    bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Credential::parse(&bytes),
        Err(DpapiError::TooLarge { .. })
    ));
}
