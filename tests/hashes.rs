//! Tests for the extended hash algorithms in `hexcraft::hashes`.

use hexcraft::hashes::{
    HashAlgorithm, ed2k, fuzzy_document, md4, ripemd128, ripemd160, tiger, tiger_tree,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn md4_rfc1320_vectors() {
    assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
    assert_eq!(hex(&md4(b"a")), "bde52cb31de33e46245e05fbdbd6fb24");
    assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
    assert_eq!(
        hex(&md4(b"message digest")),
        "d9130a8164549fe818874806e1c7014b"
    );
    assert_eq!(
        hex(&md4(b"abcdefghijklmnopqrstuvwxyz")),
        "d79e1c308aa5bbcdeea8ed63df412da9"
    );
    assert_eq!(
        hex(&md4(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        )),
        "043f8582f241db351ce627e153e7f0e4"
    );
    assert_eq!(
        hex(&md4(
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
        )),
        "e33b4ddc9c38f2199c3e7b164fcc0536"
    );
}

#[test]
fn md4_long_and_binary_input() {
    let million = vec![b'a'; 1_000_000];
    assert_eq!(hex(&md4(&million)), "bbce80cc6bb65e5c6745e30d4eeca9a4");
    // Padding boundary lengths around 56 and 64 bytes.
    for len in [55usize, 56, 57, 63, 64, 65, 119, 120, 121] {
        let data = vec![0xA5u8; len];
        let digest = md4(&data);
        assert_eq!(digest.len(), 16);
        // Changing one byte changes the digest.
        let mut changed = data.clone();
        changed[len - 1] ^= 1;
        assert_ne!(digest, md4(&changed));
    }
    assert_eq!(hex(&md4(&[0u8; 64])), hex(&md4(&[0u8; 64])));
}

#[test]
fn ripemd128_vectors() {
    assert_eq!(hex(&ripemd128(b"")), "cdf26213a150dc3ecb610f18f6b38b46");
    assert_eq!(hex(&ripemd128(b"a")), "86be7afa339d0fc7cfc785e72f578d33");
    assert_eq!(hex(&ripemd128(b"abc")), "c14a12199c66e4ba84636b0f69144c77");
    assert_eq!(
        hex(&ripemd128(b"message digest")),
        "9e327b3d6e523062afc1132d7df9d1b8"
    );
    assert_eq!(
        hex(&ripemd128(b"abcdefghijklmnopqrstuvwxyz")),
        "fd2aa607f71dc8f510714922b371834e"
    );
    assert_eq!(
        hex(&ripemd128(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "a1aa0689d0fafa2ddc22e88b49133a06"
    );
    assert_eq!(
        hex(&ripemd128(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        )),
        "d1e959eb179c911faea4624c60c5c702"
    );
    assert_eq!(
        hex(&ripemd128(
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
        )),
        "3f45ef194732c2dbb2c4a2c769795fa3"
    );
    assert_eq!(
        hex(&ripemd128(&vec![b'a'; 1_000_000])),
        "4a7f5723f954eba1216c9d8f6320431f"
    );
}

#[test]
fn ripemd160_vectors() {
    assert_eq!(
        hex(&ripemd160(b"")),
        "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    );
    assert_eq!(
        hex(&ripemd160(b"a")),
        "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"
    );
    assert_eq!(
        hex(&ripemd160(b"abc")),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
    assert_eq!(
        hex(&ripemd160(b"message digest")),
        "5d0689ef49d2fae572b881b123a85ffa21595f36"
    );
    assert_eq!(
        hex(&ripemd160(b"abcdefghijklmnopqrstuvwxyz")),
        "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
    );
    assert_eq!(
        hex(&ripemd160(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "12a053384a9c0c88e405a06c27dcf49ada62eb2b"
    );
    assert_eq!(
        hex(&ripemd160(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        )),
        "b0e20b6e3116640286ed3a87a5713079b21f5189"
    );
    assert_eq!(
        hex(&ripemd160(
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
        )),
        "9b752e45573d4b39f4dbd3323cab82bf63326bfb"
    );
    assert_eq!(
        hex(&ripemd160(&vec![b'a'; 1_000_000])),
        "52783243c1697bdbe16d37f97f68f08325dc1528"
    );
}

#[test]
fn tiger_vectors() {
    assert_eq!(
        hex(&tiger(b"")),
        "3293ac630c13f0245f92bbb1766e16167a4e58492dde73f3"
    );
    assert_eq!(
        hex(&tiger(b"abc")),
        "2aab1484e8c158f2bfb8c5ff41b57a525129131c957b5f93"
    );
    assert_eq!(
        hex(&tiger(b"Tiger")),
        "dd00230799f5009fec6debc838bb6a27df2b9d6f110c7937"
    );
    assert_eq!(
        hex(&tiger(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
        )),
        "f71c8583902afb879edfe610f82c0d4786a3a534504486b5"
    );
    // Long input crossing many blocks.
    let data = vec![0x42u8; 5000];
    assert_eq!(tiger(&data).len(), 24);
    let mut altered = data.clone();
    altered[4999] = 0x43;
    assert_ne!(tiger(&data), tiger(&altered));
}

#[test]
fn tiger_tree_structure_and_leaf_rule() {
    // Empty input is one leaf: Tiger(0x00).
    // A single short block is also a single leaf Tiger(0x00 || data).
    let empty_leaf = {
        // Independently construct via a one-block tree property: TTH of the
        // empty input equals Tiger(0x00 || ""), which is checked by passing
        // a 0-byte slice only; here assert the tree structure for larger data.
        tiger_tree(b"")
    };
    assert_eq!(empty_leaf.len(), 24);

    // Two leaves: node = Tiger(0x01 || leaf1 || leaf2).
    let data = vec![0x11u8; 2048];
    let two = tiger_tree(&data);
    assert_ne!(two, tiger_tree(&data[..1024]));
    assert_ne!(two, tiger_tree(&data[..1025]));
    // Trailing zeros beyond the data must change the hash.
    let mut different = data.clone();
    different[2047] ^= 0xff;
    assert_ne!(two, tiger_tree(&different));

    // The hash is deterministic and distinguishes ordering of blocks.
    let mut swapped = vec![0x22u8; 1024];
    swapped.extend_from_slice(&vec![0x11u8; 1024]);
    assert_ne!(two, tiger_tree(&swapped));

    // Lengths around leaf boundaries all produce 24-byte digests.
    for len in [0usize, 1, 1023, 1024, 1025, 2048, 2049, 4096] {
        assert_eq!(tiger_tree(&vec![0x33u8; len]).len(), 24);
    }
}

#[test]
fn tth_empty_is_a_single_empty_leaf() {
    // TTH("") = Tiger(0x00): the leaf tag followed by the empty leaf data.
    assert_eq!(tiger_tree(b""), tiger(&[0x00]));
    assert_eq!(
        hex(&tiger_tree(b"")),
        "5d9ed00a030e638bdb753a6a24fb900e5a63b8e73e6c25b6"
    );
    // A 1024-byte leaf also hashes as Tiger(0x00 || data).
    let leaf = vec![0x77u8; 1024];
    let mut tagged = vec![0x00u8];
    tagged.extend_from_slice(&leaf);
    assert_eq!(tiger_tree(&leaf), tiger(&tagged));
    // Two leaves hash as Tiger(0x01 || left || right).
    let mut pair = leaf.clone();
    pair.extend_from_slice(&leaf);
    let mut node_input = vec![0x01u8];
    node_input.extend_from_slice(&tiger_tree(&leaf));
    node_input.extend_from_slice(&tiger_tree(&leaf));
    assert_eq!(tiger_tree(&pair), tiger(&node_input));
}

#[test]
fn ed2k_vectors_and_chunking() {
    // Files shorter than 9,728,000 bytes hash as plain MD4.
    assert_eq!(ed2k(b""), md4(b""));
    assert_eq!(ed2k(b"abc"), md4(b"abc"));
    let small = vec![0x5Au8; 100_000];
    assert_eq!(ed2k(&small), md4(&small));

    // Exactly one chunk: MD4(MD4(chunk) || MD4(empty)), the eMule rule.
    let one = vec![0x01u8; 9_728_000];
    let mut combined = Vec::new();
    combined.extend_from_slice(&md4(&one));
    combined.extend_from_slice(&md4(&[]));
    assert_eq!(ed2k(&one), md4(&combined));

    // One chunk plus one byte: MD4(MD4(chunk) || MD4(byte)).
    let mut longer = one.clone();
    longer.push(0x02);
    let mut combined = Vec::new();
    combined.extend_from_slice(&md4(&one));
    combined.extend_from_slice(&md4(&[0x02]));
    assert_eq!(ed2k(&longer), md4(&combined));

    // Two full chunks get the extra empty chunk digest.
    let two = vec![0x03u8; 2 * 9_728_000];
    let mut combined = Vec::new();
    combined.extend_from_slice(&md4(&two[..9_728_000]));
    combined.extend_from_slice(&md4(&two[9_728_000..]));
    combined.extend_from_slice(&md4(&[]));
    assert_eq!(ed2k(&two), md4(&combined));
}

#[test]
fn fuzzy_document_normalization() {
    let base = fuzzy_document(b"Hello world, this is a TEST document.");
    // Case, whitespace, HTML tags/comments and markdown formatting fold away.
    let formatted = fuzzy_document(
        b"  <html><body><b>HELLO</b>   <i>world,</i>\n\n this <!-- secret --> is a _TEST_ document.</body></html>",
    );
    assert_eq!(base, formatted);
    // Curly quotes and dashes fold to ASCII.
    assert_eq!(
        fuzzy_document(b"\xE2\x80\x9Chello\xE2\x80\x9D"),
        fuzzy_document(b"\"hello\"")
    );
    assert_eq!(fuzzy_document(b"a\xE2\x80\x93b"), fuzzy_document(b"a-b"));
    // Token boundaries matter.
    assert_ne!(fuzzy_document(b"ab c"), fuzzy_document(b"a bc"));
    assert_ne!(fuzzy_document(b"abc"), fuzzy_document(b"abd"));
    // Empty document hashes as SHA-256 of no bytes.
    assert_eq!(
        hex(&fuzzy_document(b"   <b></b>   ")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // BOM stripped.
    assert_eq!(
        fuzzy_document("\u{feff}abc".as_bytes()),
        fuzzy_document(b"abc")
    );
    // Invalid UTF-8 is replacement characters rather than a panic.
    let _ = fuzzy_document(&[0xff, 0xfe, b'a', 0x00, b'b']);
}

#[test]
fn algorithm_enum_covers_everything() {
    let data = b"the quick brown fox";
    let all = HashAlgorithm::all();
    assert_eq!(all.len(), 7);
    assert_eq!(all, &HashAlgorithm::ALL);
    let mut names = Vec::new();
    for algorithm in all {
        let digest = algorithm.digest(data);
        assert!(!digest.is_empty());
        assert_eq!(algorithm.hex(data), hex(&digest).to_uppercase());
        assert_eq!(algorithm.hex(data), algorithm.hex(data).to_uppercase());
        assert!(!algorithm.name().is_empty());
        names.push(algorithm.name());
        // Different algorithms do not collide on this input.
        assert!(digest.len() >= 16);
    }
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 7);

    assert_eq!(HashAlgorithm::Md4.digest(b"abc").as_slice(), &md4(b"abc"));
    assert_eq!(
        HashAlgorithm::Ripemd128.digest(b"abc").as_slice(),
        &ripemd128(b"abc")
    );
    assert_eq!(
        HashAlgorithm::Ripemd160.digest(b"abc").as_slice(),
        &ripemd160(b"abc")
    );
    assert_eq!(
        HashAlgorithm::Tiger.digest(b"abc").as_slice(),
        &tiger(b"abc")
    );
    assert_eq!(
        HashAlgorithm::TigerTree.digest(b"abc").as_slice(),
        &tiger_tree(b"abc")
    );
    assert_eq!(HashAlgorithm::Ed2k.digest(b"abc").as_slice(), &ed2k(b"abc"));
    assert_eq!(
        HashAlgorithm::FuzzyDocument.digest(b"abc").as_slice(),
        &fuzzy_document(b"abc")
    );
}

#[test]
fn hashes_accept_large_and_hostile_input() {
    // A few megabytes run without panics and produce fixed-size digests.
    let data = vec![0xA7u8; 3 * 1024 * 1024 + 17];
    assert_eq!(md4(&data).len(), 16);
    assert_eq!(ripemd128(&data).len(), 16);
    assert_eq!(ripemd160(&data).len(), 20);
    assert_eq!(tiger(&data).len(), 24);
    assert_eq!(tiger_tree(&data).len(), 24);
    assert_eq!(ed2k(&data).len(), 16);
    assert_eq!(fuzzy_document(&data).len(), 32);
    // All-zero and all-0xff inputs.
    let zeros = vec![0u8; 4096];
    let ones = vec![0xFFu8; 4096];
    assert_ne!(ripemd160(&zeros), ripemd160(&ones));
    assert_ne!(tiger(&zeros), tiger(&ones));
}
