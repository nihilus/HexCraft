//! Tests for block hashing, fragment matching and the block hash database.

use hexcraft::blockhash::{
    BlockHashDb, BlockHasher, DEFAULT_BLOCK_SIZE, HashCategory, MAX_BLOCKS, MIN_FRAGMENT_BLOCKS,
    fragment_matches, similarity,
};
use hexcraft::checksums::Algorithm;

/// Deterministic pseudo-random bytes.
fn xorshift(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x & 0xFF) as u8);
    }
    out
}

/// Repeating text, distinct from the xorshift streams.
fn text(len: usize) -> Vec<u8> {
    b"The quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(len)
        .collect()
}

/// Bytes that never form an all-zero block.
fn nonzero(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 255 + 1) as u8).collect()
}

#[test]
fn empty_and_short_inputs_never_panic() {
    let hasher = BlockHasher::default();
    assert!(hasher.blocks(&[]).is_empty());

    let one = hasher.blocks(&[0xAB]);
    assert_eq!(one.len(), 1);
    assert_eq!((one[0].offset, one[0].length), (0, 1));
    assert_eq!(
        one[0].strong.as_slice(),
        Algorithm::Sha256.raw(&[0xAB]).as_slice()
    );

    // A zero-length block size is treated as one byte per block.
    let bytes = BlockHasher::new(0).blocks(b"abc");
    assert_eq!(bytes.len(), 3);
    assert_eq!(bytes[2].offset, 2);

    // A block size larger than the input gives one block.
    assert_eq!(hasher.blocks(b"abc").len(), 1);

    assert!(fragment_matches(&[], &[], 4096).is_empty());
    assert_eq!(similarity(&[], &[], 4096), 1.0);
    assert_eq!(similarity(&[], b"abc", 4096), 0.0);

    let report = BlockHashDb::new().match_data(&[]);
    assert_eq!((report.matched_blocks, report.total_blocks), (0, 0));
    assert_eq!(report.matched_bytes, 0);
    assert_eq!(report.percentage, 0.0);
    assert!(report.ranges.is_empty());
}

#[test]
fn weak_hash_is_crc32_and_strong_is_sha256() {
    let blocks = BlockHasher::default().blocks(b"123456789");
    assert_eq!(blocks.len(), 1);
    // The standard CRC-32 check value.
    assert_eq!(blocks[0].weak, 0xCBF4_3926);
    assert_eq!(
        blocks[0].strong.as_slice(),
        Algorithm::Sha256.raw(b"123456789").as_slice()
    );
}

#[test]
fn block_offsets_and_lengths_at_512_and_4096() {
    for &size in &[512usize, 4096] {
        let data = nonzero(2 * size + 17);
        let blocks = BlockHasher::new(size).blocks(&data);
        assert_eq!(blocks.len(), 3, "block size {size}");
        let expected = [(0, size), (size, size), (2 * size, 17)];
        for (block, (offset, length)) in blocks.iter().zip(expected) {
            assert_eq!((block.offset, block.length), (offset, length));
            assert_eq!(block.range(), offset..offset + length);
        }
        // The tail is hashed as it is, not padded to a full block.
        assert_eq!(
            blocks[2].strong.as_slice(),
            Algorithm::Sha256.raw(&data[2 * size..]).as_slice()
        );
    }
    assert_eq!(BlockHasher::default().block_size(), DEFAULT_BLOCK_SIZE);
    assert_eq!(DEFAULT_BLOCK_SIZE, 4096);
}

#[test]
fn zero_blocks_are_skipped() {
    let hasher = BlockHasher::default();
    assert!(hasher.blocks(&[0u8; 10_000]).is_empty());

    let mut data = vec![0u8; 8192];
    data.extend_from_slice(&xorshift(0x1234_5678, 4096));
    data.extend_from_slice(&[0u8; 4096]);
    let blocks = hasher.blocks(&data);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].offset, 8192);
    assert_eq!(blocks[0].length, 4096);
    assert_eq!(blocks[0].range(), 8192..12288);

    // A sparse image leaves the database empty and stays small.
    let mut db = BlockHashDb::new();
    assert_eq!(db.insert_data(&[0u8; 1 << 20], HashCategory::KnownGood), 0);
    assert!(db.is_empty());

    // Both sides have no non-zero blocks, so they are fully similar.
    assert_eq!(similarity(&[0u8; 1000], &[0u8; 5000], 4096), 1.0);

    let report = db.match_data(&[0u8; 10_000]);
    assert_eq!(report.total_blocks, 0);
    assert_eq!(report.percentage, 0.0);
    assert!(report.ranges.is_empty());
}

#[test]
fn identical_buffers_are_fully_similar() {
    let data = xorshift(0x1234_5678, 10_000);
    assert_eq!(similarity(&data, &data, 4096), 1.0);

    let mut db = BlockHashDb::new();
    db.insert_data(&data, HashCategory::KnownGood);
    let report = db.match_data(&data);
    assert_eq!(report.total_blocks, 3);
    assert_eq!(report.matched_blocks, 3);
    assert_eq!(report.matched_bytes, data.len());
    assert_eq!(report.percentage, 100.0);
    assert_eq!(report.ranges, vec![0..data.len()]);
}

#[test]
fn one_changed_block_lowers_the_score() {
    let original = xorshift(0x1234_5678, 4096 * 4);
    let mut changed = original.clone();
    changed[4096 + 123] ^= 0xFF;

    // Jaccard over four blocks with one changed: 3 shared of 5.
    let score = similarity(&original, &changed, 4096);
    assert!((score - 0.6).abs() < 1e-12, "{score}");

    let mut db = BlockHashDb::new();
    db.insert_data(&original, HashCategory::KnownGood);
    let report = db.match_data(&changed);
    assert_eq!(report.total_blocks, 4);
    assert_eq!(report.matched_blocks, 3);
    assert_eq!(report.matched_bytes, 4096 * 3);
    assert_eq!(report.percentage, 75.0);
    assert_eq!(report.ranges, vec![0..4096, 8192..16384]);
}

#[test]
fn database_insert_contains_intersect_and_classify() {
    let a = xorshift(0xAAAA_0001, 4096 * 3);
    let b = xorshift(0xBBBB_0002, 4096 * 5);
    let mut db = BlockHashDb::new();
    assert!(db.is_empty());
    assert_eq!(db.insert_data(&a, HashCategory::KnownGood), 3);
    assert_eq!(db.len(), 3);

    let blocks = BlockHasher::default().blocks(&a);
    assert!(db.contains(&blocks[0].strong));
    assert_eq!(db.classify(&blocks[0]), Some(HashCategory::KnownGood));
    assert_eq!(
        db.find(blocks[0].weak, &blocks[0].strong),
        Some(HashCategory::KnownGood)
    );
    // The weak hash must agree too.
    assert_eq!(db.find(blocks[0].weak ^ 0xFFFF, &blocks[0].strong), None);
    let mut wrong = blocks[0].strong;
    wrong[0] ^= 0xFF;
    assert_eq!(db.find(blocks[0].weak, &wrong), None);
    assert!(!db.contains(&[0u8; 32]));

    let other_blocks = BlockHasher::default().blocks(&b);
    assert_eq!(db.classify(&other_blocks[0]), None);

    // Re-inserting an entry moves it to the new category.
    assert!(!db.insert(&blocks[0], HashCategory::Irrelevant));
    assert_eq!(db.classify(&blocks[0]), Some(HashCategory::Irrelevant));
    assert_eq!(db.len(), 3);

    let mut other = BlockHashDb::new();
    other.insert_data(&a[..4096], HashCategory::Notable);
    other.insert_data(&b, HashCategory::Notable);
    assert_eq!(db.intersect(&other), vec![blocks[0].strong]);
    assert!(db.intersect(&BlockHashDb::new()).is_empty());
}

#[test]
fn database_matches_at_512_byte_blocks() {
    let data = xorshift(0x5555_0003, 512 * 5 + 10);
    let mut db = BlockHashDb::with_block_size(512);
    assert_eq!(db.block_size(), 512);
    assert_eq!(db.insert_data(&data, HashCategory::Notable), 6);

    let report = db.match_data(&data);
    assert_eq!(report.total_blocks, 6);
    assert_eq!(report.matched_blocks, 6);
    assert_eq!(report.matched_bytes, data.len());
    assert_eq!(report.percentage, 100.0);
    assert_eq!(report.ranges, vec![0..data.len()]);
}

#[test]
fn fragment_offsets_are_shifted_by_a_prefix() {
    let needle = xorshift(0x1234_5678, 4096 * 4);
    let mut haystack = xorshift(0x9999_0004, 4096 * 3);
    haystack.extend_from_slice(&needle);
    assert_eq!(fragment_matches(&haystack, &needle, 4096), vec![3 * 4096]);
}

#[test]
fn fragment_matching_survives_inserted_data() {
    let needle = xorshift(0x1234_5678, 4096 * 8);
    let mut haystack = xorshift(0x7777_0005, 4096 * 2);
    haystack.extend_from_slice(&needle[..4096 * 2]);
    haystack.extend_from_slice(&xorshift(0x8888_0006, 4096)); // inserted block
    haystack.extend_from_slice(&needle[4096 * 2..]);
    haystack.extend_from_slice(&xorshift(0x9999_0007, 4096));

    // The first run is two blocks (below the minimum); the run after the
    // insertion is six blocks and starts at haystack block 5.
    assert_eq!(fragment_matches(&haystack, &needle, 4096), vec![5 * 4096]);
}

#[test]
fn fragment_matching_needs_consecutive_blocks() {
    assert_eq!(MIN_FRAGMENT_BLOCKS, 3);
    let needle = xorshift(0x1234_5678, 4096 * 6);

    // Only needle blocks 1..4 appear: three consecutive blocks are enough,
    // and the run starts at the second haystack block.
    let mut haystack = xorshift(0xAAAA_0008, 4096);
    haystack.extend_from_slice(&needle[4096..4096 * 4]);
    haystack.extend_from_slice(&xorshift(0xBBBB_0009, 4096));
    assert_eq!(fragment_matches(&haystack, &needle, 4096), vec![4096]);

    // Two blocks are below the minimum.
    let short = xorshift(0xCCCC_000A, 4096 * 2);
    let mut haystack = xorshift(0xDDDD_000B, 4096);
    haystack.extend_from_slice(&short);
    assert!(fragment_matches(&haystack, &short, 4096).is_empty());

    // A needle that is not in the haystack at all.
    assert!(fragment_matches(&text(4096 * 6), &needle, 4096).is_empty());
    // An all-zero needle has no blocks.
    assert!(fragment_matches(&xorshift(0xEEEE_000C, 4096 * 6), &[0u8; 4096 * 4], 4096).is_empty());
}

#[test]
fn block_count_is_capped() {
    let data = vec![0xAB; MAX_BLOCKS + 100];
    let blocks = BlockHasher::new(1).blocks(&data);
    assert_eq!(blocks.len(), MAX_BLOCKS);
    assert_eq!(blocks[MAX_BLOCKS - 1].offset, MAX_BLOCKS - 1);
    assert!(blocks.iter().all(|block| block.offset < data.len()));
}
