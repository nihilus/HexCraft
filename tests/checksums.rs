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
