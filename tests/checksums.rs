//! Tests for checksums and hashes.

use hexcraft::checksums::{Algorithm, adler32, checksums, crc16};

#[test]
fn crc32_reference_vector() {
    assert_eq!(Algorithm::Crc32.compute(b"123456789"), "CBF43926");
    assert_eq!(Algorithm::Crc32.compute(b""), "00000000");
}

#[test]
fn crc16_reference_vector() {
    assert_eq!(crc16(b"123456789"), 0x31C3);
    assert_eq!(Algorithm::Crc16.compute(b"123456789"), "31C3");
}

#[test]
fn adler32_reference_vector() {
    assert_eq!(adler32(b"123456789"), 0x091E01DE);
    assert_eq!(adler32(b""), 1);
}

#[test]
fn md5_vectors() {
    assert_eq!(
        Algorithm::Md5.compute(b""),
        "D41D8CD98F00B204E9800998ECF8427E"
    );
    assert_eq!(
        Algorithm::Md5.compute(b"abc"),
        "900150983CD24FB0D6963F7D28E17F72"
    );
    assert_eq!(
        Algorithm::Md5.compute(b"The quick brown fox jumps over the lazy dog"),
        "9E107D9D372BB6826BD81D3542A419D6"
    );
}

#[test]
fn sha_vectors() {
    assert_eq!(
        Algorithm::Sha1.compute(b"abc"),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    assert_eq!(
        Algorithm::Sha256.compute(b"abc"),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        Algorithm::Sha512.compute(b"abc"),
        "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A\
         2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F"
            .replace(' ', "")
    );
}

#[test]
fn all_algorithms_have_distinct_labels_and_results() {
    let data = b"hexcraft";
    let results = checksums(data);
    assert_eq!(results.len(), Algorithm::ALL.len());
    let labels: std::collections::HashSet<_> = results.iter().map(|(a, _)| a.label()).collect();
    assert_eq!(labels.len(), results.len());
    let digests: std::collections::HashSet<_> = results.iter().map(|(_, d)| d).collect();
    assert_eq!(digests.len(), results.len());
    for (algorithm, digest) in results {
        assert!(!digest.is_empty(), "{} is empty", algorithm.label());
        assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

#[test]
fn streaming_checksummer_matches_one_shot() {
    use hexcraft::checksums::{Checksummer, hash_reader};

    for len in [0usize, 1, 55, 56, 63, 64, 65, 1000, 5552, 5553, 1_048_577] {
        let data: Vec<u8> = (0..len).map(|i| (i * 131 + 17) as u8).collect();
        let expected = checksums(&data);

        // Odd-sized chunks cross the block and Adler boundaries.
        let mut hasher = Checksummer::new();
        for chunk in data.chunks(7) {
            hasher.update(chunk);
        }
        assert_eq!(hasher.finish(), expected, "len {len}");

        let mut reader = data.as_slice();
        assert_eq!(hash_reader(&mut reader).unwrap(), expected, "len {len}");
    }
}

#[test]
fn reference_vectors_python_cross_check() {
    // Vectors computed with Python (binascii.crc32, zlib.adler32, hashlib).
    let bytes_0_255: Vec<u8> = (0u8..=255).collect();
    let a256 = vec![b'A'; 256];

    // CRC-16/XMODEM
    assert_eq!(Algorithm::Crc16.compute(b""), "0000");
    assert_eq!(Algorithm::Crc16.compute(b"abc"), "9DD6");
    assert_eq!(Algorithm::Crc16.compute(b"123456789"), "31C3");
    assert_eq!(Algorithm::Crc16.compute(&bytes_0_255), "7E55");
    assert_eq!(Algorithm::Crc16.compute(&a256), "ABE3");

    // CRC-32 (IEEE)
    assert_eq!(Algorithm::Crc32.compute(b""), "00000000");
    assert_eq!(Algorithm::Crc32.compute(b"abc"), "352441C2");
    assert_eq!(Algorithm::Crc32.compute(b"123456789"), "CBF43926");
    assert_eq!(Algorithm::Crc32.compute(&bytes_0_255), "29058C73");

    // Adler-32
    assert_eq!(Algorithm::Adler32.compute(b""), "00000001");
    assert_eq!(Algorithm::Adler32.compute(b"abc"), "024D0127");
    assert_eq!(Algorithm::Adler32.compute(b"123456789"), "091E01DE");
    assert_eq!(Algorithm::Adler32.compute(&bytes_0_255), "ADF67F81");

    // MD5
    assert_eq!(
        Algorithm::Md5.compute(b""),
        "D41D8CD98F00B204E9800998ECF8427E"
    );
    assert_eq!(
        Algorithm::Md5.compute(b"abc"),
        "900150983CD24FB0D6963F7D28E17F72"
    );
    assert_eq!(
        Algorithm::Md5.compute(b"123456789"),
        "25F9E794323B453885F5181F1B624D0B"
    );

    // SHA-1
    assert_eq!(
        Algorithm::Sha1.compute(b""),
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
    );
    assert_eq!(
        Algorithm::Sha1.compute(b"abc"),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    assert_eq!(
        Algorithm::Sha1.compute(b"123456789"),
        "F7C3BC1D808E04732ADF679965CCC34CA7AE3441"
    );

    // SHA-256
    assert_eq!(
        Algorithm::Sha256.compute(b""),
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
    assert_eq!(
        Algorithm::Sha256.compute(b"abc"),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(
        Algorithm::Sha256.compute(b"123456789"),
        "15E2B0D3C33891EBB0F1EF609EC419420C20E320CE94C65FBC8C3312448EB225"
    );

    // SHA-512
    assert_eq!(
        Algorithm::Sha512.compute(b""),
        "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E"
    );
    assert_eq!(
        Algorithm::Sha512.compute(b"abc"),
        "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F"
    );
    assert_eq!(
        Algorithm::Sha512.compute(b"123456789"),
        "D9E6762DD1C8EAF6D61B3C6192FC408D4D6D5F1176D0C29169BC24E71C3F274AD27FCD5811B313D681F7E55EC02D73D499C95455B6B5BB503ACF574FBA8FFE85"
    );
}

#[test]
fn sha3_vectors() {
    // FIPS 202 known answers, cross-checked with Python hashlib.sha3_256 /
    // hashlib.sha3_512.
    assert_eq!(
        Algorithm::Sha3_256.compute(b""),
        "A7FFC6F8BF1ED76651C14756A061D662F580FF4DE43B49FA82D80A4B80F8434A"
    );
    assert_eq!(
        Algorithm::Sha3_256.compute(b"abc"),
        "3A985DA74FE225B2045C172D6BD390BD855F086E3E9D525B46BFE24511431532"
    );
    assert_eq!(
        Algorithm::Sha3_256.compute(b"123456789"),
        "87CD084D190E436F147322B90E7384F6A8E0676C99D21EF519EA718E51D45F9C"
    );
    assert_eq!(
        Algorithm::Sha3_512.compute(b""),
        "A69F73CCA23A9AC5C8B567DC185A756E97C982164FE25859E0D1DCC1475C80A615B2123AF1F5F94C11E3E9402C3AC558F500199D95B6D3E301758586281DCD26"
    );
    assert_eq!(
        Algorithm::Sha3_512.compute(b"abc"),
        "B751850B1A57168A5693CD924B6B096E08F621827444F70D884F5D0240D2712E10E116E9192AF3C91A7EC57647E3934057340B4CF408D5A56592F8274EEC53F0"
    );
    assert_eq!(
        Algorithm::Sha3_512.compute(b"123456789"),
        "E1E44D20556E97A180B6DD3ED7AE5C465CAFD553FA8747DCA038FB95635B77A37318F7DDF7AEC1F6C3C14BB160BA2497007DECF38DD361CAB199E3B8C8FE1F5C"
    );
}

#[test]
fn blake2b512_vectors() {
    // RFC 7693 appendix vectors, cross-checked with Python
    // hashlib.blake2b(digest_size=64).
    assert_eq!(
        Algorithm::Blake2b512.compute(b""),
        "786A02F742015903C6C6FD852552D272912F4740E15847618A86E217F71F5419D25E1031AFEE585313896444934EB04B903A685B1448B755D56F701AFE9BE2CE"
    );
    assert_eq!(
        Algorithm::Blake2b512.compute(b"abc"),
        "BA80A53F981C4D0D6A2797B69F12F6E94C212F14685AC4B74B12BB6FDBFFA2D17D87C5392AAB792DC252D5DE4533CC9518D38AA8DBF1925AB92386EDD4009923"
    );
    assert_eq!(
        Algorithm::Blake2b512.compute(b"123456789"),
        "F5AB8BAFA6F2F72B431188AC38AE2DE7BB618FB3D38B6CBF639DEFCDD5E10A86B22FCCFF571DA37E42B23B80B657EE4D936478F582280A87D6DBB1DA73F5C47D"
    );
}

#[test]
fn ripemd160_vectors() {
    // ISO/IEC 10118-3 known answers, cross-checked with Python
    // hashlib.new("ripemd160", ...).
    assert_eq!(
        Algorithm::Ripemd160.compute(b""),
        "9C1185A5C5E9FC54612808977EE8F548B2258D31"
    );
    assert_eq!(
        Algorithm::Ripemd160.compute(b"abc"),
        "8EB208F7E05D987A9B044A8E98C6B087F15A0BFC"
    );
    assert_eq!(
        Algorithm::Ripemd160.compute(b"123456789"),
        "D3D0379126C1E5E0BA70AD6E5E53FF6AEAB9F4FA"
    );
    assert_eq!(
        Algorithm::Ripemd160.compute(b"The quick brown fox jumps over the lazy dog"),
        "37F332F68DB77BD9D7EDD4969571AD671CF9DD3B"
    );
}

#[test]
fn new_algorithms_python_cross_check() {
    // Vectors computed with Python hashlib over the same patterned inputs as
    // reference_vectors_python_cross_check.
    let bytes_0_255: Vec<u8> = (0u8..=255).collect();
    let a256 = vec![b'A'; 256];

    assert_eq!(
        Algorithm::Sha3_256.compute(&bytes_0_255),
        "9B04C091DA96B997AFB8F2585D608AEBE9C4A904F7D52C8F28C7E4D2DD9FBA5F"
    );
    assert_eq!(
        Algorithm::Sha3_256.compute(&a256),
        "81744F1546CDC1F0CBE924E7970B8AA261B05DDFC83F6CACB04EF8A16FD455A2"
    );
    assert_eq!(
        Algorithm::Sha3_512.compute(&bytes_0_255),
        "3A843AF1F872928F0BBBB513207A1A8E14E3D911269FFF521292D07DBD5E2E520D6C2634292801184FFA54FD5F1E992CCFDAFF8162F5C5F6D1EA79DBCAE97E1D"
    );
    assert_eq!(
        Algorithm::Sha3_512.compute(&a256),
        "6FA9B8F24541A9EB0B68AF57CA6FB332E231434217D6AC7324B2C2DF16C04EA5E4A5836999EE5C961BD4EED99BC73DFF2FEFE1626855F5D1D6E554D0A2146A79"
    );
    assert_eq!(
        Algorithm::Blake2b512.compute(&bytes_0_255),
        "1ECC896F34D3F9CAC484C73F75F6A5FB58EE6784BE41B35F46067B9C65C63A6794D3D744112C653F73DD7DEB6666204C5A9BFA5B46081FC10FDBE7884FA5CBF8"
    );
    assert_eq!(
        Algorithm::Blake2b512.compute(&a256),
        "2C2394EA35CFD209F7CFEBE7CE281548E393B0C3252AEDF522916E0AF366C75F66229BC6AEDB312437597570949BD3D8D85374F3CACD15BF2B5A68550C960D4F"
    );
    assert_eq!(
        Algorithm::Ripemd160.compute(&bytes_0_255),
        "9C4FA072DB2C871A5635E37F791E93AB45049676"
    );
    assert_eq!(
        Algorithm::Ripemd160.compute(&a256),
        "E1C3C7B17605FAD9E0CBFC9F3188B7028B855F56"
    );
}

#[test]
fn streaming_new_algorithms_match_one_shot_at_block_boundaries() {
    use hexcraft::checksums::Checksummer;

    let new_algorithms = [
        Algorithm::Sha3_256,
        Algorithm::Sha3_512,
        Algorithm::Blake2b512,
        Algorithm::Ripemd160,
    ];
    // Lengths around every block size involved: 64 (RIPEMD-160), 72
    // (SHA3-512 rate), 128 (BLAKE2b) and 136 (SHA3-256 rate), plus the
    // 55/56 padding edge of the 64-byte block.
    let lengths = [
        0usize, 1, 55, 56, 63, 64, 65, 71, 72, 73, 127, 128, 129, 135, 136, 137, 255, 256, 272,
        1000,
    ];
    for len in lengths {
        let data: Vec<u8> = (0..len).map(|i| (i * 131 + 17) as u8).collect();
        for chunk_size in [1usize, 7, 63, 127] {
            let mut hasher = Checksummer::new();
            for chunk in data.chunks(chunk_size) {
                hasher.update(chunk);
            }
            let streamed = hasher.finish();
            for algorithm in new_algorithms {
                let expected = algorithm.compute(&data);
                let actual = streamed
                    .iter()
                    .find(|(candidate, _)| *candidate == algorithm)
                    .map(|(_, digest)| digest.as_str());
                assert_eq!(
                    actual,
                    Some(expected.as_str()),
                    "{} len {len} chunk {chunk_size}",
                    algorithm.label()
                );
            }
        }
    }
}
