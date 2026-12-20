//! Tests for the ssdeep/CTPH and FuzZyDoc-style document fuzzy hashes.
//!
//! The expected ssdeep hashes were produced by ssdeep 2.14.1's libfuzzy with
//! `FUZZY_FLAG_ELIMSEQ` (the form this module emits), and the expected
//! comparison scores by its `fuzzy_compare`.

use hexcraft::fuzzyhash::{
    DOCUMENT_SKETCH_SLOTS, DocumentHash, FuzzyHash, MAX_INPUT_LENGTH, SpamSum, Tlsh, TlshHasher,
    best_document_match, best_match, compare, document_similarity, document_text, fuzzy_document,
    is_valid, similarity, spamsum, ssdeep,
};

/// Deterministic pseudo-random bytes, reproduced by both sides of the tests.
fn xorshift(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x & 0xFF) as u8);
    }
    out
}

fn text(len: usize) -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

fn flip(data: &[u8], index: usize, mask: u8) -> Vec<u8> {
    let mut out = data.to_vec();
    out[index] ^= mask;
    out
}

// Reference hashes of xorshift data, one per length.
#[rustfmt::skip]
const XORSHIFT_VECTORS: &[(usize, &str)] = &[
    (50, "3:v+Qqz0Q1TDMjVl:v+Vz7Opl"),
    (191, "3:v+Qqz0Q1TDMjV8iJdMRo9W/ZI4ys0fOO90Eqtx2W3QEayyDYgUdbeLte3ZHN:v+Vz7Op8qiRoI/24Bmj07D2WP5yDYgUr"),
    (192, "3:v+Qqz0Q1TDMjV8iJdMRo9W/ZI4ys0fOO90Eqtx2W3QEayyDYgUdbeLte3ZH5n:v+Vz7Op8qiRoI/24Bmj07D2WP5yDYgU/"),
    (193, "6:v+Vz7Op8qiRoI/24Bmj07D2WP5yDYgUqepq:mFOOzo87DVP5yD2I"),
    (383, "6:v+Vz7Op8qiRoI/24Bmj07D2WP5yDYgUqepzb1CMLDK0wcFZWMozvU54nYF20CtR0:mFOOzo87DVP5yD2193KFcFR4ovs0ChZM"),
    (384, "6:v+Vz7Op8qiRoI/24Bmj07D2WP5yDYgUqepzb1CMLDK0wcFZWMozvU54nYF20CtRe:mFOOzo87DVP5yD2193KFcFR4ovs0ChZm"),
    (385, "12:mFOOzo87DVP5yD2193KFcFR4ovs0ChZb2:XOzHjyDlc/4ovs0e2"),
    (767, "12:mFOOzo87DVP5yD2193KFcFR4ovs0ChZb8XpLuLOutzWTdHdGYdDkoDdIDU:XOzHjyDlc/4ovs0eo4KDJHMYdgAiY"),
    (768, "12:mFOOzo87DVP5yD2193KFcFR4ovs0ChZb8XpLuLOutzWTdHdGYdDkoDdIDW:XOzHjyDlc/4ovs0eo4KDJHMYdgAii"),
    (769, "12:mFOOzo87DVP5yD2193KFcFR4ovs0ChZb8XpLuLOutzWTdHdGYdDkoDdID1:XOzHjyDlc/4ovs0eo4KDJHMYdgAiR"),
    (1535, "24:XOzHjyDlc/4ovs0eo4KDJHMYdgAiFmXRgOldUX7p/smKxHX+/41/OmR:iDyc/4ovs0JMVP+ap7pnKx3+/4dOA"),
    (1536, "24:XOzHjyDlc/4ovs0eo4KDJHMYdgAiFmXRgOldUX7p/smKxHX+/41/OmK:iDyc/4ovs0JMVP+ap7pnKx3+/4dOJ"),
    (1537, "24:XOzHjyDlc/4ovs0eo4KDJHMYdgAiFmXRgOldUX7p/smKxHX+/41/Omh:iDyc/4ovs0JMVP+ap7pnKx3+/4dO0"),
    (3071, "48:iDyc/4ovs0JMVP+ap7pnKx3+/4dO88cnM4tmzwoIbVxNkQ+xCjvwk0OeINq2nQem:KV/2fp9lpedOAM4tdbrNkM4k0HkQegpN"),
    (3072, "48:iDyc/4ovs0JMVP+ap7pnKx3+/4dO88cnM4tmzwoIbVxNkQ+xCjvwk0OeINq2nQe6:KV/2fp9lpedOAM4tdbrNkM4k0HkQegpf"),
    (3073, "48:iDyc/4ovs0JMVP+ap7pnKx3+/4dO88cnM4tmzwoIbVxNkQ+xCjvwk0OeINq2nQet:KV/2fp9lpedOAM4tdbrNkM4k0HkQegpu"),
    (4096, "96:KV/2fp9lpedOAM4tdbrNkM4k0HkQegpZwWehf/v66:KV/2BLpcRtlrNkM10EPR66"),
    (10000, "192:KV/2BLpcRtlrNkM10EPR6q6GUOH4ZteTQk6wk06PpXYe+yBRf3kyKbqy992pu:KVuRqGM10EPzbBH43eTr/6eo/PrK+s0U"),
    (100000, "3072:+vHxm7okKJtnBGJI84oSeNyxwe322BhkmkdD:SxmcVJtgJPhNyx33LBh72D"),
    (1000000, "24576:RJ5oPbu5TE+l4J5rLwLHLN7SuSlAiAkDKueE9tP:8bu5TiDeSuCAiVKPytP"),
];

#[test]
fn hashes_xorshift_data() {
    for &(len, expected) in XORSHIFT_VECTORS {
        assert_eq!(ssdeep(&xorshift(len)), expected, "xorshift({len})");
    }
}

#[test]
fn hashes_text() {
    assert_eq!(ssdeep(&text(50)), "3:FJKKIUKacnAu:FHIG8R");
    assert_eq!(
        ssdeep(&text(191)),
        "3:FJKKIUKacnAeKKIUKacnAeKKIUKacnAeKKIUKacnAk:FHIG8NIG8NIG8NIG8H"
    );
    assert_eq!(ssdeep(&text(10000)), "12:Fg666H:FL");
    assert_eq!(ssdeep(&text(100000)), "12:Fg666X:Fb");
}

#[test]
fn hashes_short_and_misc_input() {
    assert_eq!(ssdeep(b""), "3::");
    assert_eq!(ssdeep(b"\0"), "3::");
    assert_eq!(ssdeep(b"a"), "3:E:E");
    assert_eq!(ssdeep(b"abc"), "3:uG:uG");
    assert_eq!(ssdeep(b"Hello World!"), "3:aBn:aB");
    assert_eq!(ssdeep(b"abcdefg"), "3:u+n:u+n");
    assert_eq!(ssdeep(b"abcdefgh"), "3:u+N:u+N");
    assert_eq!(ssdeep(&[0u8; 1000]), "3::");
    assert_eq!(ssdeep(&[0xFFu8; 256]), "3:RRD:LD");
    let all_bytes: Vec<u8> = (0..=255u8).cycle().take(1024).collect();
    assert_eq!(
        ssdeep(&all_bytes),
        "24:X+OmvmLeO22LSeKufL6uS+iv+7ym2/eL+u2/m7muTL2fvmT+OmvmLeO22LSeKufj:XDfLTTLTDfLTTf7fTL377fTL3TDfLTTn"
    );
}

#[test]
fn block_size_boundaries() {
    // 192 bytes hashes at block size 3, one more byte moves it to 6.
    assert!(ssdeep(&xorshift(192)).starts_with("3:"));
    assert!(ssdeep(&xorshift(193)).starts_with("6:"));
    // 384 -> 385 moves from 6 to 12.
    assert!(ssdeep(&xorshift(384)).starts_with("6:"));
    assert!(ssdeep(&xorshift(385)).starts_with("12:"));
    // The digest length can keep a hash at the smaller block size.
    assert!(ssdeep(&xorshift(767)).starts_with("12:"));
    assert!(ssdeep(&xorshift(768)).starts_with("12:"));
    // 3072 is exactly 64 pieces of block size 48.
    assert!(ssdeep(&xorshift(3071)).starts_with("48:"));
    assert!(ssdeep(&xorshift(3072)).starts_with("48:"));
}

#[test]
fn eliminates_long_sequences() {
    // Raw ssdeep keeps the run; the eliminated form folds it to three.
    assert_eq!(ssdeep(&[b'A'; 1000]), "3:Wttkkk4:Y2");
    // '6' repeats far past three in the text hash.
    assert_eq!(ssdeep(&text(10000)), "12:Fg666H:FL");
}

#[test]
fn output_is_always_a_valid_signature() {
    for len in 0..=600 {
        let hash = ssdeep(&xorshift(len));
        assert!(is_valid(&hash), "{hash:?} for length {len}");
        let parsed = FuzzyHash::parse(&hash).unwrap();
        assert_eq!(parsed.to_string(), hash);
    }
}

#[test]
fn parses_signatures() {
    let hash = "192:KV/2BLpcRtlrNkM10EPR6q6GUOH4ZteTQk6wk06PpXYe+yBRf3kyKbqy992pu:KVuRqGM10EPzbBH43eTr/6eo/PrK+s0U";
    let parsed = FuzzyHash::parse(hash).unwrap();
    assert_eq!(parsed.block_size, 192);
    assert_eq!(
        parsed.hash1,
        "KV/2BLpcRtlrNkM10EPR6q6GUOH4ZteTQk6wk06PpXYe+yBRf3kyKbqy992pu"
    );
    assert_eq!(parsed.hash2, "KVuRqGM10EPzbBH43eTr/6eo/PrK+s0U");
    assert_eq!(parsed.to_string(), hash);
    assert_eq!(parsed.compare(&parsed), 100);
}

#[test]
fn valid_signatures() {
    for hash in [
        "3::",
        "3:E:E",
        "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C",
        "98304:8q5TianF6lIaY5GnxwMUjG7Tb7XqYEVuLLyfNxDqws01eFQCx:8wZEdOsVr7T3Xq7u/k3DM0cFzx",
        "3221225472:abc:def",
        "3:abc:",
    ] {
        assert!(is_valid(hash), "{hash:?}");
        assert!(FuzzyHash::parse(hash).is_some(), "{hash:?}");
    }
}

#[test]
fn invalid_signatures() {
    let long = "A".repeat(65);
    for hash in [
        "",
        "garbage",
        "3",
        "3:",
        "3:abc",
        "3:abc:def:ghi",
        "4:abc:def",
        "0:abc:def",
        "1:abc:def",
        "a:abc:def",
        "-3:abc:def",
        "+3:abc:def",
        "3:ab cd:def",
        "3:abc:de!",
        "3:abc:def,",
        "3:abc:def ",
        " 3:abc:def",
        "3:abc:def\n",
        long.as_str(),
    ] {
        assert!(!is_valid(hash), "{hash:?}");
        assert!(FuzzyHash::parse(hash).is_none(), "{hash:?}");
    }
}

#[test]
fn identical_hashes_score_100() {
    for &(_, hash) in XORSHIFT_VECTORS {
        assert_eq!(compare(hash, hash), 100, "{hash}");
    }
    assert_eq!(compare("3::", "3::"), 100);
    assert_eq!(
        compare(
            "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C",
            "3:AXGBicFlgVNhBGcL6wCrFQEv:AXGHsNhxLsr2C"
        ),
        100
    );
    // Long runs are eliminated before comparing.
    assert_eq!(
        compare(
            "3:Wttkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk4:Y2",
            "3:Wttkkk4:Y2"
        ),
        100
    );
}

#[test]
fn similar_input_scores_high() {
    let original = xorshift(10000);
    // One flipped byte changes two digest characters.
    let mutant = flip(&original, 5000, 0xFF);
    assert_eq!(compare(&ssdeep(&original), &ssdeep(&mutant)), 99);
    // One byte can even leave the signature unchanged.
    let mutant = flip(&xorshift(100000), 12345, 0x80);
    assert_eq!(compare(&ssdeep(&xorshift(100000)), &ssdeep(&mutant)), 100);
    // Neighbours that differ by one byte.
    assert_eq!(
        compare(&ssdeep(&xorshift(383)), &ssdeep(&xorshift(384))),
        99
    );
    assert_eq!(
        compare(&ssdeep(&xorshift(1535)), &ssdeep(&xorshift(1536))),
        99
    );
}

#[test]
fn different_input_scores_low() {
    assert_eq!(compare(&ssdeep(b""), &ssdeep(&xorshift(10000))), 0);
    assert_eq!(compare(&ssdeep(&[b'A'; 1000]), &ssdeep(&[0u8; 1000])), 0);
    assert_eq!(compare(&ssdeep(&xorshift(50)), &ssdeep(&xorshift(191))), 16);
    assert_eq!(
        compare(&ssdeep(&xorshift(10000)), &ssdeep(&xorshift(100000))),
        0
    );
    // Every tenth byte flipped destroys the similarity.
    let original = xorshift(10000);
    let mut mutant = original.clone();
    for i in (0..mutant.len()).step_by(10) {
        mutant[i] ^= 0x5A;
    }
    assert_eq!(compare(&ssdeep(&original), &ssdeep(&mutant)), 0);
}

#[test]
fn normalizes_neighbouring_block_sizes() {
    // 192 -> block size 3, 193 -> block size 6: ssdeep compares the shared part.
    let small = ssdeep(&xorshift(192));
    let large = ssdeep(&xorshift(193));
    assert!(small.starts_with("3:"));
    assert!(large.starts_with("6:"));
    assert_eq!(compare(&small, &large), 64);
    assert_eq!(compare(&large, &small), 64);
    assert_eq!(
        compare(&ssdeep(&xorshift(193)), &ssdeep(&xorshift(383))),
        69
    );
}

#[test]
fn comparison_is_symmetric_and_bounded() {
    let hashes: Vec<String> = XORSHIFT_VECTORS
        .iter()
        .map(|&(len, _)| ssdeep(&xorshift(len)))
        .collect();
    for a in &hashes {
        for b in &hashes {
            let score = compare(a, b);
            assert!((0..=100).contains(&score), "{score} for {a} vs {b}");
            assert_eq!(score, compare(b, a), "{a} vs {b}");
        }
    }
}

#[test]
fn compare_rejects_malformed_signatures() {
    assert_eq!(compare("", ""), -1);
    assert_eq!(compare("3:abc", "3:abc"), -1);
    assert_eq!(compare("3:abc:def", "garbage"), -1);
    assert_eq!(compare("4:abc:def", "4:abc:def"), -1);
}

#[test]
fn spamsum_is_the_ssdeep_block_hash() {
    for &(len, _) in XORSHIFT_VECTORS {
        let data = xorshift(len);
        assert_eq!(spamsum(&data), ssdeep(&data), "length {len}");
    }
    assert_eq!(spamsum(b""), "3::");
    assert_eq!(spamsum(b"Hello World!"), "3:aBn:aB");
    assert_eq!(spamsum(&[0xFFu8; 256]), ssdeep(&[0xFFu8; 256]));
}

#[test]
fn similarity_scores_are_bounded() {
    for &(_, a) in XORSHIFT_VECTORS {
        for &(_, b) in XORSHIFT_VECTORS {
            let expected = compare(a, b).clamp(0, 100) as u32;
            assert_eq!(similarity(a, b), Some(expected), "{a} vs {b}");
            assert_eq!(similarity(a, b), similarity(b, a), "{a} vs {b}");
            assert!(similarity(a, b).unwrap() <= 100);
        }
        let parsed = FuzzyHash::parse(a).unwrap();
        assert_eq!(parsed.similarity(&parsed), 100);
    }
    assert_eq!(similarity("3::", "3::"), Some(100));
    assert_eq!(similarity("", "3::"), None);
    assert_eq!(similarity("3::", "garbage"), None);
    assert_eq!(similarity("3:abc", "3:abc"), None);
    assert_eq!(similarity("4:abc:def", "4:abc:def"), None);
}

#[test]
fn best_match_picks_the_most_similar_candidate() {
    let original = xorshift(10000);
    let target = ssdeep(&original);
    let near = ssdeep(&flip(&original, 5000, 0xFF));
    let far = ssdeep(&xorshift(50));
    let near_score = compare(&target, &near) as u32;
    let far_score = compare(&target, &far) as u32;
    assert!(near_score > far_score);
    assert!(near_score < 100);

    assert_eq!(
        best_match(&target, [far.as_str(), near.as_str()], 0),
        Some((near.as_str(), near_score))
    );
    // Malformed candidates are skipped, the threshold filters the rest.
    assert_eq!(
        best_match(&target, ["garbage", far.as_str(), near.as_str()], 0),
        Some((near.as_str(), near_score))
    );
    assert_eq!(
        best_match(&target, [far.as_str(), near.as_str()], near_score + 1),
        None
    );
    assert_eq!(best_match(&target, std::iter::empty(), 0), None);
    assert_eq!(best_match("garbage", [target.as_str()], 0), None);
    // The exact signature wins at 100.
    assert_eq!(
        best_match(&target, [near.as_str(), target.as_str()], 0),
        Some((target.as_str(), 100))
    );
}

#[test]
fn incremental_hashing_matches_one_shot() {
    for len in [0, 1, 7, 50, 191, 192, 193, 1000, 10000, 100000] {
        let data = xorshift(len);
        let expected = ssdeep(&data);
        for chunk in [1, 3, 7, 64, 4096] {
            let mut hasher = SpamSum::new();
            assert!(hasher.set_total_input_length(len as u64));
            for piece in data.chunks(chunk) {
                hasher.update(piece);
            }
            assert_eq!(
                hasher.digest().as_deref(),
                Some(expected.as_str()),
                "length {len}, chunks of {chunk}"
            );
        }
        // Without a declared length the pieces still add up to the same digest.
        let mut one = SpamSum::new();
        one.update(&data);
        let mut many = SpamSum::new();
        for piece in data.chunks(13) {
            many.update(piece);
        }
        assert_eq!(one.digest(), many.digest(), "length {len}");
        assert!(is_valid(&one.digest().unwrap()));
    }
}

#[test]
fn declared_length_is_checked() {
    let data = xorshift(1000);
    let mut exact = SpamSum::new();
    assert!(exact.set_total_input_length(1000));
    exact.update(&data);
    assert_eq!(exact.digest().as_deref(), Some(ssdeep(&data).as_str()));

    let mut short = SpamSum::new();
    assert!(short.set_total_input_length(999));
    short.update(&data);
    assert_eq!(short.digest(), None);

    let mut long = SpamSum::new();
    assert!(long.set_total_input_length(1001));
    long.update(&data);
    assert_eq!(long.digest(), None);

    // A declared length with no data yet can still be satisfied later.
    let mut pending = SpamSum::new();
    assert!(pending.set_total_input_length(3));
    assert_eq!(pending.digest(), None);
    pending.update(b"abc");
    assert_eq!(pending.digest().as_deref(), Some("3:uG:uG"));
}

#[test]
fn input_length_limit() {
    // 3 * 2^30 * 64 bytes, about 192 GiB.
    assert_eq!(MAX_INPUT_LENGTH, 206_158_430_208);
    let mut at_limit = SpamSum::new();
    assert!(at_limit.set_total_input_length(MAX_INPUT_LENGTH));
    let mut over = SpamSum::new();
    assert!(!over.set_total_input_length(MAX_INPUT_LENGTH + 1));
    // A refused declaration leaves the hasher untouched.
    let mut plain = SpamSum::new();
    over.update(b"abc");
    plain.update(b"abc");
    assert_eq!(over.digest(), plain.digest());
}

#[test]
fn spamsum_clone_hashes_independently() {
    let mut first = SpamSum::new();
    first.update(b"Hello ");
    let mut second = first.clone();
    first.update(b"World!");
    second.update(b"World!");
    assert_eq!(first.digest(), second.digest());
    assert_eq!(first.digest().as_deref(), Some("3:aBn:aB"));
}

#[test]
fn every_prefix_of_a_signature_is_handled() {
    let hash = XORSHIFT_VECTORS[3].1;
    for end in 0..=hash.len() {
        let prefix = &hash[..end];
        if let Some(parsed) = FuzzyHash::parse(prefix) {
            assert_eq!(parsed.to_string(), prefix);
        }
        let score = compare(prefix, hash);
        assert!(score == -1 || (0..=100).contains(&score));
        assert!(similarity(prefix, hash).is_none_or(|s| s <= 100));
    }
}

// ---------------------------------------------------------------------------
// FuzZyDoc-style document fuzzy hash
// ---------------------------------------------------------------------------

/// Deterministic word text, so edits and unrelated documents are controlled.
fn prose(seed: u32, words: usize) -> String {
    let mut x = seed | 1;
    let mut out = String::new();
    for _ in 0..words {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push_str(&format!("w{x:08x} "));
    }
    out
}

/// `text` with its `index`-th word replaced.
fn edit_word(text: &str, index: usize, replacement: &str) -> String {
    let mut words: Vec<&str> = text.split_whitespace().collect();
    if let Some(word) = words.get_mut(index) {
        *word = replacement;
    }
    words.join(" ")
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A ZIP archive of stored entries, built by hand so the test needs no writer.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&20u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&crc.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes());
        directory.extend_from_slice(&0u32.to_le_bytes());
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let directory_offset = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn document_hash_hex_round_trips() {
    let hash = fuzzy_document(b"Hello World!");
    let hex = hash.to_hex();
    assert_eq!(hex.len(), DOCUMENT_SKETCH_SLOTS * 4);
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(hex, hex.to_lowercase());
    assert_eq!(DocumentHash::parse(&hex), Some(hash));
    assert_eq!(DocumentHash::parse(&hex.to_uppercase()), Some(hash));
    assert_eq!(hash.to_string(), hex);

    // Malformed sketches are rejected: wrong length or a non-hex digit.
    assert_eq!(DocumentHash::parse(""), None);
    assert_eq!(DocumentHash::parse("00"), None);
    assert_eq!(DocumentHash::parse(&hex[..hex.len() - 1]), None);
    assert_eq!(DocumentHash::parse(&format!("{hex}00")), None);
    assert_eq!(
        DocumentHash::parse(&"zz".repeat(DOCUMENT_SKETCH_SLOTS * 2)),
        None
    );

    // Every prefix is either invalid or parses back to itself.
    for end in 0..=hex.len() {
        if let Some(parsed) = DocumentHash::parse(&hex[..end]) {
            assert_eq!(parsed.to_hex(), hex[..end]);
        }
    }
}

#[test]
fn document_hash_normalizes_text() {
    let plain = fuzzy_document(b"the quick brown fox");
    for variant in [
        "The Quick Brown Fox",
        "the   quick\nbrown\tfox",
        "THE QUICK, BROWN -- FOX!",
        "  the quick brown fox  ",
    ] {
        assert_eq!(fuzzy_document(variant.as_bytes()), plain, "{variant:?}");
    }
    // Markup is dropped and its text kept.
    assert_eq!(
        fuzzy_document(b"<p>Hello <b>World</b></p>"),
        fuzzy_document(b"Hello World")
    );
    assert_eq!(
        fuzzy_document(b"<!-- ignored -->Hello"),
        fuzzy_document(b"Hello")
    );
    // Word order changes the n-gram set.
    assert_ne!(
        fuzzy_document(b"quick brown fox"),
        fuzzy_document(b"fox brown quick")
    );
}

#[test]
fn document_hash_of_empty_input_is_empty() {
    let empty = fuzzy_document(b"");
    assert_eq!(
        empty,
        DocumentHash::parse(&"0000".repeat(DOCUMENT_SKETCH_SLOTS)).unwrap()
    );
    assert_eq!(empty.similarity(&empty), 100);
    assert_eq!(fuzzy_document(b"   \n\t").similarity(&empty), 100);
    assert_eq!(empty.similarity(&fuzzy_document(b"some text")), 0);
}

#[test]
fn document_similarity_scores_near_duplicates_high() {
    let original = prose(7, 2000);
    let base = fuzzy_document(original.as_bytes());
    assert_eq!(base.similarity(&base), 100);

    let edited = fuzzy_document(edit_word(&original, 1000, "changed").as_bytes());
    let score = base.similarity(&edited);
    assert!(score >= 90, "one word changed: {score}");

    let inserted = fuzzy_document(format!("A new opening sentence. {original}").as_bytes());
    let score = base.similarity(&inserted);
    assert!(score >= 90, "text inserted: {score}");

    let unrelated = fuzzy_document(&text(18_000));
    let score = base.similarity(&unrelated);
    assert!(score <= 10, "unrelated: {score}");
}

#[test]
fn document_similarity_is_symmetric_and_bounded() {
    let documents = [
        prose(1, 50),
        prose(1, 51),
        prose(2, 50),
        String::new(),
        "Hello World".to_string(),
    ];
    let hashes: Vec<DocumentHash> = documents
        .iter()
        .map(|document| fuzzy_document(document.as_bytes()))
        .collect();
    for a in &hashes {
        for b in &hashes {
            let score = a.similarity(b);
            assert!(score <= 100);
            assert_eq!(score, b.similarity(a));
        }
    }
}

#[test]
fn document_similarity_hex_wrappers() {
    let a = fuzzy_document(prose(3, 100).as_bytes());
    let b = fuzzy_document(prose(3, 101).as_bytes());
    assert_eq!(
        document_similarity(&a.to_hex(), &b.to_hex()),
        Some(a.similarity(&b))
    );
    assert_eq!(document_similarity(&a.to_hex(), &a.to_hex()), Some(100));
    assert_eq!(document_similarity("", &b.to_hex()), None);
    assert_eq!(document_similarity(&a.to_hex(), "garbage"), None);
}

#[test]
fn document_best_match_picks_the_most_similar_candidate() {
    let target = fuzzy_document(prose(5, 500).as_bytes());
    let near = fuzzy_document(prose(5, 450).as_bytes());
    let far = fuzzy_document(prose(77, 500).as_bytes());
    let near_score = target.similarity(&near);
    let far_score = target.similarity(&far);
    assert!(near_score > far_score);
    assert!(near_score < 100);

    let target_hex = target.to_hex();
    let near_hex = near.to_hex();
    let far_hex = far.to_hex();
    assert_eq!(
        best_document_match(&target_hex, [far_hex.as_str(), near_hex.as_str()], 0),
        Some((near_hex.as_str(), near_score))
    );
    // Malformed candidates are skipped, the threshold filters the rest.
    assert_eq!(
        best_document_match(
            &target_hex,
            ["garbage", far_hex.as_str(), near_hex.as_str()],
            0
        ),
        Some((near_hex.as_str(), near_score))
    );
    assert_eq!(
        best_document_match(
            &target_hex,
            [far_hex.as_str(), near_hex.as_str()],
            near_score + 1
        ),
        None
    );
    assert_eq!(
        best_document_match(&target_hex, std::iter::empty(), 0),
        None
    );
    assert_eq!(
        best_document_match("garbage", [target_hex.as_str()], 0),
        None
    );
    // The exact sketch wins at 100.
    assert_eq!(
        best_document_match(&target_hex, [near_hex.as_str(), target_hex.as_str()], 0),
        Some((target_hex.as_str(), 100))
    );

    // The method over sketches behaves the same.
    assert_eq!(
        target.best_match([&far, &near], 0),
        Some((&near, near_score))
    );
    assert_eq!(target.best_match([&near, &target], 0), Some((&target, 100)));
    assert_eq!(target.best_match([&far, &near], near_score + 1), None);
}

#[test]
fn document_text_reads_plain_text() {
    assert_eq!(
        document_text(b"Hello World").as_deref(),
        Some("Hello World")
    );
    assert_eq!(document_text(b"").as_deref(), Some(""));
    // HTML is text; its markup disappears in the document hash.
    let html = b"<html><body><p>Hello <b>World</b></p></body></html>";
    let text = document_text(html).unwrap();
    assert_eq!(fuzzy_document(html), DocumentHash::from_text(&text));
    // A binary blob with no recognised container has no text.
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    assert_eq!(document_text(png), None);
}

#[test]
fn document_text_reads_zip_documents() {
    let document_xml: &[u8] = b"<?xml version=\"1.0\"?><w:document><w:body><w:p><w:r><w:t>Hello document</w:t></w:r></w:p></w:body></w:document>";
    let png: &[u8] = b"\x89PNG\r\n\x1a\n";
    let zip = stored_zip(&[
        ("word/document.xml", document_xml),
        ("word/media/image1.png", png),
    ]);
    let text = document_text(&zip).unwrap();
    assert!(text.contains("Hello document"));
    assert_eq!(
        DocumentHash::from_text(&text),
        fuzzy_document(b"Hello document")
    );

    // A ZIP without a text part has no document text.
    let binary_zip = stored_zip(&[("image.png", png)]);
    assert_eq!(document_text(&binary_zip), None);
}

#[test]
fn document_text_reads_email() {
    let eml = b"From: alice@example.com\nTo: bob@example.com\nSubject: Meeting\nMIME-Version: 1.0\nContent-Type: text/plain\n\nThe body text.\n";
    let text = document_text(eml).unwrap();
    assert!(text.contains("Meeting"), "{text}");
    assert!(text.contains("The body text."), "{text}");
    assert!(!text.contains("Content-Type"), "{text}");
    // Ordinary text is not mistaken for a message.
    let prose = "The quick brown fox jumps over the lazy dog.";
    assert_eq!(document_text(prose.as_bytes()).as_deref(), Some(prose));
}

#[test]
fn document_text_reads_binary_plists() {
    // One ASCII string object, "Hello": header, object, offset table, trailer.
    let mut plist = Vec::new();
    plist.extend_from_slice(b"bplist00");
    plist.push(0x55);
    plist.extend_from_slice(b"Hello");
    plist.push(8); // offset of object 0
    plist.extend_from_slice(&[0; 6]);
    plist.push(1); // offset size
    plist.push(1); // reference size
    plist.extend_from_slice(&1u64.to_be_bytes()); // object count
    plist.extend_from_slice(&0u64.to_be_bytes()); // top object
    plist.extend_from_slice(&14u64.to_be_bytes()); // offset table
    let text = document_text(&plist).unwrap();
    assert!(text.contains("Hello"), "{text}");
    assert_eq!(DocumentHash::from_text(&text), fuzzy_document(b"Hello"));
}

#[test]
fn document_hash_handles_arbitrary_input() {
    for len in [0, 1, 2, 3, 4, 5, 6, 7, 50, 191, 192, 1000, 10000] {
        let data = xorshift(len);
        let hash = fuzzy_document(&data);
        let hex = hash.to_hex();
        assert_eq!(DocumentHash::parse(&hex), Some(hash));
        assert_eq!(hash.similarity(&hash), 100);
        let _ = document_text(&data);
        let _ = document_similarity(&hex, &hex);
    }
    let all_bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    let _ = fuzzy_document(&all_bytes);
    let _ = document_text(&all_bytes);
    let _ = fuzzy_document(&[0xff, 0xfe, 0x80, 0x00]);
}

// ----- TLSH ---------------------------------------------------------------
//
// Reference values from the Trend Micro library: its current C++ source, and
// python3-tlsh 3.4.4, which agrees from 256 bytes on (it hashes nothing
// shorter and writes no `T1`).

/// The bytes the reference values were computed from.
fn noise(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as u8
        })
        .collect()
}

const SENTENCES: &str =
    "The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs. ";

fn edited() -> Vec<u8> {
    let base = noise(4, 70_000);
    let mut data = base[..30_000].to_vec();
    data.extend_from_slice(SENTENCES.repeat(20).as_bytes());
    data.extend_from_slice(&base[30_000..]);
    data
}

fn digest(data: &[u8]) -> Option<String> {
    Tlsh::of(data).map(|hash| hash.to_string())
}

#[test]
fn tlsh_matches_the_reference_digests() {
    let text = SENTENCES.as_bytes();
    for (data, expected) in [
        (
            text[..50].to_vec(),
            "T1F990024A622816A4A58A588C438DA4B2D3DCC610616114116470600218482619C98551",
        ),
        (
            text.to_vec(),
            "T152A012CE952802A554DE1848038E9871A3C8D1185322A6201074904328583B58CA41C0",
        ),
        (
            text.repeat(40),
            "T1516112CEA52803A555DE1848038E9871E3C8D5185322A6211074904328593B58CE41C0",
        ),
        (
            noise(1, 50),
            "T1009002052505D5014106EAA908EC718951100296E20C122194101553C5501188780046",
        ),
        (
            noise(6, 255),
            "T16AD0954B1061A13F54436D40C25454C70BB7746857CC027714337B2909A1A0C7556090",
        ),
        (
            noise(1, 256),
            "T13AD09766632DD9030700AB7831BA38084A0C02B3E8AC763A26701691C6A03E789B902F",
        ),
        (
            noise(2, 656),
            "T181F0C86C9C1C9478DD8790F32DCA0202DDEA41652F82692C06B12C006FDDB280047BE6",
        ),
        (
            noise(2, 657),
            "T1A701C86C9C1C9478DD8790F32DCA0202DDEA41652F82692C06B12C006FDDB280047BE6",
        ),
        (
            noise(3, 3199),
            "T16F617EA0DBB3EDCA7ED183831410318814B88B38C658B5E41CFC5979547CF056A8E3DD",
        ),
        (
            noise(3, 3200),
            "T1A4617EA0DBB3EDCA7ED183831410318814B88B38C658B6E41CFC5979547CF056A8E3DD",
        ),
        (
            noise(4, 70_000),
            "T19A630295009A5BC44325F3AA68743A3474CBBB2CE0D6132CBB587B32299E7DF48562B5",
        ),
        (
            noise(5, 1 << 20),
            "T14F2533C7C38FD60C7FDBD1084BE8B96E93079A1095ED30C0A86E556FA54B4AE09453AF",
        ),
        (
            edited(),
            "T12563F1CA106907C446D9A59C27A93D71B1CFFB2CE1A2132876687713289E3FB4CE52F4",
        ),
    ] {
        assert_eq!(
            digest(&data).as_deref(),
            Some(expected),
            "{} bytes",
            data.len()
        );
    }
}

#[test]
fn tlsh_distances_match_the_reference() {
    let text = SENTENCES.as_bytes().repeat(40);
    for (a, b, expected) in [
        (noise(4, 70_000), edited(), 80),
        (text, noise(1, 50), 337),
        (noise(1, 256), noise(2, 656), 284),
        (noise(4, 70_000), noise(5, 1 << 20), 554),
        (noise(1, 50), noise(1, 50), 0),
        (noise(1, 50), noise(5, 1 << 20), 1090),
        (noise(2, 656), noise(2, 657), 2),
    ] {
        let (a, b) = (Tlsh::of(&a).unwrap(), Tlsh::of(&b).unwrap());
        assert_eq!(a.distance(&b), expected, "{a} {b}");
        assert_eq!(b.distance(&a), expected, "{a} {b}");
    }
}

#[test]
fn tlsh_has_no_digest_for_short_or_uniform_input() {
    assert_eq!(digest(b""), None);
    assert_eq!(digest(&noise(1, 49)), None);
    assert_eq!(digest(&vec![0u8; 1000]), None);
    assert_eq!(digest(&b"ab".repeat(500)), None);
}

#[test]
fn tlsh_in_pieces_equals_tlsh_at_once() {
    let data = noise(4, 70_000);
    let mut hasher = TlshHasher::new();
    for (index, piece) in data.chunks(7).enumerate() {
        hasher.update(piece);
        if index % 3 == 0 {
            hasher.update(&[]);
        }
    }
    assert_eq!(hasher.digest(), Tlsh::of(&data));
}

#[test]
fn tlsh_digests_parse_back() {
    let hash = Tlsh::of(&edited()).unwrap();
    let text = hash.to_string();
    assert_eq!(Tlsh::parse(&text), Some(hash));
    assert_eq!(
        Tlsh::parse(&text.to_lowercase().replacen('t', "T", 1)),
        Some(hash)
    );
    assert_eq!(Tlsh::parse(&text[2..]), Some(hash));
    for bad in ["", "T1", &text[..71], &format!("{text}0"), &"é".repeat(36)] {
        assert_eq!(Tlsh::parse(bad), None, "{bad}");
    }
}
