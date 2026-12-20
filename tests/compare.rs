//! Tests for the file comparison and near-duplicate detection.

use hexcraft::compare::{
    AlignOptions, ClusterConfig, ClusterItem, Comparison, DEFAULT_ALIGN_MIN_RUN,
    DEFAULT_ALIGN_WINDOW, DEFAULT_SHINGLE_SIZE, DEFAULT_SKETCH_WIDTH, DiffKind, MAX_ALIGN_WINDOW,
    MAX_LABEL_LENGTH, MAX_SHINGLE_SIZE, MAX_SKETCH_WIDTH, PREVIEW_BYTES, Sketch, SketchConfig,
    cluster, cluster_with, compare, compare_aligned, compare_readers, cosine, jaccard, minhash,
    similarity, similarity_with,
};

/// Deterministic pseudo-random bytes, so sketches and clusters are stable.
fn xorshift(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.max(1);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x & 0xFF) as u8);
    }
    out
}

#[test]
fn identical_buffers_have_no_blocks() {
    let comparison = compare(b"same", b"same");
    assert!(comparison.identical());
    assert_eq!(comparison.differing_bytes(), 0);
    assert_eq!(comparison.first_diff(), None);
}

#[test]
fn contiguous_differences_form_one_block() {
    let comparison = compare(b"abcdef", b"abXYef");
    assert_eq!(comparison.blocks.len(), 1);
    let block = &comparison.blocks[0];
    assert_eq!(block.offset, 2);
    assert_eq!(block.left, b"cd");
    assert_eq!(block.right, b"XY");
    assert_eq!(comparison.differing_bytes(), 2);
    assert_eq!(comparison.first_diff(), Some(2));
}

#[test]
fn separated_differences_form_several_blocks() {
    let comparison = compare(b"aXbYc", b"a1b2c");
    assert_eq!(comparison.blocks.len(), 2);
    assert_eq!(comparison.blocks[0].offset, 1);
    assert_eq!(comparison.blocks[1].offset, 3);
    assert_eq!(comparison.next_block(1).unwrap().offset, 3);
    assert_eq!(comparison.prev_block(3).unwrap().offset, 1);
    assert!(comparison.block_at(2).is_none());
    assert!(comparison.block_at(3).is_some());
}

#[test]
fn length_mismatch_reports_the_tail() {
    let comparison = compare(b"abc", b"abcde");
    assert_eq!(comparison.left_len, 3);
    assert_eq!(comparison.right_len, 5);
    assert_eq!(comparison.blocks.len(), 1);
    assert_eq!(comparison.blocks[0].offset, 3);
    assert!(comparison.blocks[0].left.is_empty());
    assert_eq!(comparison.blocks[0].right, b"de");
    assert_eq!(comparison.blocks[0].offset_len(), 2);

    let comparison = compare(b"abcdef", b"ab");
    assert_eq!(comparison.blocks[0].offset, 2);
    assert_eq!(comparison.blocks[0].left, b"cdef");
    assert!(comparison.blocks[0].right.is_empty());
}

#[test]
fn empty_buffers_compare_equal() {
    assert!(compare(b"", b"").identical());
    let comparison = compare(b"", b"x");
    assert_eq!(comparison.blocks.len(), 1);
    assert_eq!(comparison.blocks[0].offset, 0);
}

#[test]
fn identical_content_has_jaccard_one() {
    let data = xorshift(512, 7);
    let a = minhash(&data, 8, 128);
    let b = minhash(&data, 8, 128);
    assert_eq!(a, b);
    assert_eq!(jaccard(&a, &b), 1.0);
    assert_eq!(similarity(&data, &data), 1.0);
}

#[test]
fn disjoint_content_has_no_shared_shingles() {
    let a = minhash(&xorshift(512, 1), 8, 128);
    let b = minhash(&xorshift(512, 2), 8, 128);
    assert_eq!(jaccard(&a, &b), 0.0);
}

#[test]
fn a_changed_region_keeps_most_similarity() {
    let original = xorshift(2000, 3);
    let mut changed = original.clone();
    for byte in &mut changed[1000..1020] {
        *byte ^= 0xFF;
    }
    let score = jaccard(&minhash(&original, 8, 128), &minhash(&changed, 8, 128));
    assert!(score > 0.9, "{score}");
    assert!(score < 1.0, "{score}");
}

#[test]
fn half_shared_content_estimates_half() {
    let shared = xorshift(1000, 11);
    let mut a = shared.clone();
    a.extend_from_slice(&xorshift(500, 12));
    let mut b = shared;
    b.extend_from_slice(&xorshift(500, 13));
    let score = jaccard(&minhash(&a, 8, 256), &minhash(&b, 8, 256));
    assert!((score - 0.5).abs() < 0.1, "{score}");
}

#[test]
fn sketch_is_bounded_sorted_and_distinct() {
    let sketch = minhash(&xorshift(10_000, 5), 4, 16);
    assert_eq!(sketch.shingle_size(), 4);
    assert_eq!(sketch.width(), 16);
    assert_eq!(sketch.len(), 16);
    let values = sketch.values();
    assert!(values.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn sketch_settings_are_clamped() {
    let tiny = minhash(b"abcdefgh", 0, 0);
    assert_eq!(tiny.shingle_size(), 1);
    assert_eq!(tiny.width(), 1);
    let wide = minhash(&xorshift(1000, 9), usize::MAX, usize::MAX);
    assert_eq!(wide.shingle_size(), MAX_SHINGLE_SIZE);
    assert_eq!(wide.width(), MAX_SKETCH_WIDTH);
    assert!(wide.len() <= MAX_SKETCH_WIDTH);
    let config = SketchConfig::default();
    assert_eq!(config.shingle_size, DEFAULT_SHINGLE_SIZE);
    assert_eq!(config.width, DEFAULT_SKETCH_WIDTH);
}

#[test]
fn short_inputs_make_empty_sketches() {
    let sketch = minhash(b"abc", 8, 64);
    assert!(sketch.is_empty());
    // No shingles means nothing to compare, even for identical input; the
    // content similarity function falls back to the cosine instead.
    assert_eq!(jaccard(&sketch, &minhash(b"abc", 8, 64)), 0.0);
    assert_eq!(
        jaccard(&Sketch::default(), &minhash(b"abcdefgh", 8, 64)),
        0.0
    );
    assert_eq!(similarity(b"abc", b"abc"), 1.0);
}

#[test]
fn exact_sketches_give_exact_jaccard() {
    // One-byte shingles: the sets are the distinct bytes.
    let a = minhash(b"abcab", 1, 64);
    let b = minhash(b"abd", 1, 64);
    assert_eq!(jaccard(&a, &b), 0.5);
    assert_eq!(jaccard(&a, &a), 1.0);
}

#[test]
fn exact_sketches_of_different_widths_stay_exact() {
    // One-byte shingles over two overlapping byte ranges; the union is wider
    // than the narrower sketch.
    let a: Vec<u8> = (0..10).collect();
    let b: Vec<u8> = (5..14).collect();
    let a = minhash(&a, 1, 64);
    let b = minhash(&b, 1, 10);
    assert_eq!(jaccard(&a, &b), 5.0 / 14.0);
}

#[test]
fn different_shingle_sizes_are_not_comparable() {
    let data = xorshift(300, 21);
    assert_eq!(jaccard(&minhash(&data, 4, 64), &minhash(&data, 8, 64)), 0.0);
}

#[test]
fn different_widths_compare_over_the_narrower() {
    let a = xorshift(800, 31);
    let mut b = a.clone();
    b.extend_from_slice(&xorshift(100, 32));
    let score = jaccard(&minhash(&a, 8, 256), &minhash(&b, 8, 64));
    assert!(score > 0.5, "{score}");
    assert!(score <= 1.0, "{score}");
}

#[test]
fn cosine_measures_byte_frequencies() {
    assert_eq!(cosine(b"", b""), 1.0);
    assert_eq!(cosine(b"", b"a"), 0.0);
    assert_eq!(cosine(b"abcd", b"abcd"), 1.0);
    assert_eq!(cosine(b"aaaa", b"bbbb"), 0.0);
    // The byte multiset is all that counts, not the order.
    assert_eq!(cosine(b"abc", b"cba"), 1.0);
    let score = cosine(b"ab", b"a");
    assert!((score - 1.0 / 2.0f64.sqrt()).abs() < 1e-12, "{score}");
}

#[test]
fn similarity_falls_back_to_cosine_for_short_inputs() {
    assert_eq!(similarity(b"", b""), 1.0);
    assert_eq!(similarity(b"abc", b"xyz"), 0.0);
    let short = b"abc";
    let long = xorshift(200, 4);
    assert_eq!(similarity(short, &long), cosine(short, &long));
    assert_eq!(similarity_with(&long, &long, SketchConfig::new(0, 0)), 1.0);
}

#[test]
fn duplicates_cluster_together() {
    let a = xorshift(400, 1);
    let b = a.clone();
    let c = xorshift(400, 2);
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 0.9);
    assert_eq!(report.clusters.len(), 2);
    let first = &report.clusters[0];
    assert_eq!(first.representative, 0);
    assert_eq!(first.len(), 2);
    assert_eq!(first.members[0].similarity, 1.0);
    assert_eq!(first.members[1].index, 1);
    assert_eq!(first.members[1].similarity, 1.0);
    assert_eq!(report.clusters[1].representative, 2);
    assert_eq!(report.clusters[1].len(), 1);
    assert_eq!(report.items(), 3);
}

#[test]
fn threshold_one_keeps_distinct_items_apart() {
    let a = xorshift(300, 1);
    let b = a.clone();
    let c = xorshift(300, 2);
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 1.0);
    assert_eq!(report.clusters.len(), 2);
    assert_eq!(report.clusters[0].members.len(), 2);
}

#[test]
fn threshold_zero_groups_everything() {
    let a = xorshift(100, 1);
    let b = xorshift(100, 2);
    let c = b"short".to_vec();
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 0.0);
    assert_eq!(report.clusters.len(), 1);
    assert_eq!(report.clusters[0].len(), 3);
    assert_eq!(report.comparisons, 3);
}

#[test]
fn clusters_are_ordered_by_first_member() {
    let a = xorshift(200, 1);
    let b = xorshift(200, 2);
    let c = a.clone();
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 0.9);
    assert_eq!(report.clusters.len(), 2);
    assert_eq!(report.clusters[0].representative, 0);
    let indices: Vec<usize> = report.clusters[0]
        .members
        .iter()
        .map(|member| member.index)
        .collect();
    assert_eq!(indices, vec![0, 2]);
    assert_eq!(report.clusters[1].representative, 1);
}

#[test]
fn report_accessors_find_clusters() {
    let a = xorshift(200, 1);
    let b = xorshift(200, 2);
    let c = a.clone();
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 0.9);
    assert_eq!(report.cluster_of(2), Some(0));
    assert_eq!(report.representative(2), Some(0));
    assert_eq!(report.member(2).unwrap().label, "c");
    assert_eq!(report.cluster_of(99), None);
    assert_eq!(report.representative(99), None);
    assert!(report.member(99).is_none());
}

#[test]
fn item_cap_truncates_the_run() {
    let data: Vec<Vec<u8>> = (0..5).map(|seed| xorshift(100, seed)).collect();
    let labels: Vec<String> = (0..5).map(|index| format!("item {index}")).collect();
    let items: Vec<ClusterItem<'_>> = labels
        .iter()
        .zip(&data)
        .map(|(label, data)| ClusterItem::new(label, data))
        .collect();
    let config = ClusterConfig {
        max_items: 2,
        ..ClusterConfig::new(0.5)
    };
    let report = cluster_with(&items, config);
    assert!(report.truncated);
    assert_eq!(report.items(), 2);
    assert_eq!(report.comparisons, 1);
}

#[test]
fn comparison_cap_truncates_the_run() {
    let data: Vec<Vec<u8>> = (0..4).map(|seed| xorshift(100, seed)).collect();
    let labels: Vec<String> = (0..4).map(|index| format!("item {index}")).collect();
    let items: Vec<ClusterItem<'_>> = labels
        .iter()
        .zip(&data)
        .map(|(label, data)| ClusterItem::new(label, data))
        .collect();
    let config = ClusterConfig {
        max_comparisons: 1,
        ..ClusterConfig::new(0.5)
    };
    let report = cluster_with(&items, config);
    assert!(report.truncated);
    assert_eq!(report.comparisons, 1);
    assert_eq!(report.items(), 4);

    let config = ClusterConfig {
        max_comparisons: 0,
        ..ClusterConfig::new(0.5)
    };
    let report = cluster_with(&items, config);
    assert!(report.truncated);
    assert_eq!(report.comparisons, 0);
    assert_eq!(report.clusters.len(), 4);
}

#[test]
fn empty_input_makes_an_empty_report() {
    let report = cluster(&[], 0.5);
    assert!(report.is_empty());
    assert_eq!(report.items(), 0);
    assert!(!report.truncated);
    assert!(report.to_text().contains("0 cluster"));
}

#[test]
fn threshold_is_clamped() {
    let a = xorshift(100, 1);
    let b = xorshift(100, 2);
    let items = [ClusterItem::new("a", &a), ClusterItem::new("b", &b)];
    let low = cluster(&items, -5.0);
    assert_eq!(low.threshold, 0.0);
    assert_eq!(low.clusters.len(), 1);
    let high = cluster(&items, 5.0);
    assert_eq!(high.threshold, 1.0);
    assert_eq!(high.clusters.len(), 2);
    let nan = cluster(&items, f64::NAN);
    assert_eq!(nan.threshold, 1.0);
    assert_eq!(nan.clusters.len(), 2);
}

#[test]
fn report_text_lists_clusters_and_similarities() {
    let a = xorshift(300, 1);
    let b = a.clone();
    let c = xorshift(300, 2);
    let items = [
        ClusterItem::new("alpha", &a),
        ClusterItem::new("beta", &b),
        ClusterItem::new("gamma", &c),
    ];
    let report = cluster(&items, 0.9);
    let text = report.to_text();
    assert!(text.contains("2 cluster"), "{text}");
    assert!(text.contains("alpha"), "{text}");
    assert!(text.contains("beta"), "{text}");
    assert!(text.contains("gamma"), "{text}");
    assert!(text.contains("1.00"), "{text}");
    assert_eq!(text, format!("{report}"));
}

#[test]
fn report_text_keeps_labels_on_one_line() {
    let data = xorshift(100, 1);
    let items = [ClusterItem::new("a\"b\nc", &data)];
    let report = cluster(&items, 0.5);
    let text = report.to_text();
    assert!(text.lines().any(|line| line.contains("a'b'c")), "{text}");
}

#[test]
fn transitive_links_merge_clusters() {
    // Short inputs compare by cosine: a-b and b-c are close, a-c is not.
    let a = b"ab".to_vec();
    let b = b"abc".to_vec();
    let c = b"bc".to_vec();
    let items = [
        ClusterItem::new("a", &a),
        ClusterItem::new("b", &b),
        ClusterItem::new("c", &c),
    ];
    let report = cluster(&items, 0.7);
    assert_eq!(report.clusters.len(), 1);
    assert_eq!(report.clusters[0].len(), 3);
    // Similarity is measured to the representative, so a chained member can
    // sit below the threshold.
    assert!(report.member(2).unwrap().similarity < 0.7);
}

#[test]
fn short_items_cluster_by_cosine() {
    let a = b"the quick brown fox".to_vec();
    let b = b"the quick brown cat".to_vec();
    let c = vec![b'z'; 19];
    let items = [
        ClusterItem::new("fox", &a),
        ClusterItem::new("cat", &b),
        ClusterItem::new("zzz", &c),
    ];
    let report = cluster(&items, 0.7);
    assert_eq!(report.clusters.len(), 2);
    assert_eq!(report.clusters[0].len(), 2);
}

#[test]
fn long_labels_are_clipped() {
    let data = xorshift(100, 1);
    let label = "é".repeat(MAX_LABEL_LENGTH + 20);
    let items = [ClusterItem::new(&label, &data)];
    let report = cluster(&items, 0.5);
    let member = &report.clusters[0].members[0];
    assert_eq!(member.label.chars().count(), MAX_LABEL_LENGTH);
}

#[test]
fn comparing_streams_matches_comparing_buffers_across_chunks() {
    let left: Vec<u8> = (0..3 * 1024 * 1024 + 7).map(|i| (i % 253) as u8).collect();
    let mut right = left.clone();
    // One run straddling the 1 MiB chunk boundary, one at the start, and a
    // shorter right side.
    for byte in &mut right[1024 * 1024 - 3..1024 * 1024 + 3] {
        *byte ^= 0xFF;
    }
    right[0] ^= 1;
    right.truncate(left.len() - 100);

    let streamed = compare_readers(&mut left.as_slice(), &mut right.as_slice()).unwrap();
    assert_eq!(streamed, compare(&left, &right));
    assert_eq!(streamed.blocks.len(), 3);
    assert_eq!(streamed.blocks[1].offset, 1024 * 1024 - 3);
    assert_eq!(streamed.blocks[1].len, 6);
}

// ---------------------------------------------------------------------------
// Alignment-aware comparison
// ---------------------------------------------------------------------------

/// Assert that the blocks tile both inputs, that every preview is an honest
/// prefix, and that the difference count agrees with the kept blocks.
fn check_alignment(left: &[u8], right: &[u8], comparison: &Comparison) {
    assert_eq!(comparison.left_len, left.len());
    assert_eq!(comparison.right_len, right.len());
    let mut left_cursor = 0;
    let mut right_cursor = 0;
    for block in &comparison.blocks {
        assert!(block.len > 0, "empty block");
        assert_eq!(block.offset, left_cursor, "block starts at the left cursor");
        assert!(block.left.len() <= PREVIEW_BYTES);
        assert!(block.right.len() <= PREVIEW_BYTES);
        match block.kind {
            DiffKind::Same => {
                assert_eq!(block.left, block.right);
                assert_eq!(
                    block.left,
                    left[left_cursor..left_cursor + block.left.len()]
                );
                assert_eq!(
                    block.right,
                    right[right_cursor..right_cursor + block.right.len()]
                );
                left_cursor += block.len;
                right_cursor += block.len;
            }
            DiffKind::Modified => {
                assert_eq!(
                    block.left,
                    left[left_cursor..left_cursor + block.left.len()]
                );
                assert_eq!(
                    block.right,
                    right[right_cursor..right_cursor + block.right.len()]
                );
                left_cursor += block.len;
                right_cursor += block.len;
            }
            DiffKind::Deleted => {
                assert!(block.right.is_empty());
                assert_eq!(
                    block.left,
                    left[left_cursor..left_cursor + block.left.len()]
                );
                left_cursor += block.len;
            }
            DiffKind::Inserted => {
                assert!(block.left.is_empty());
                assert_eq!(
                    block.right,
                    right[right_cursor..right_cursor + block.right.len()]
                );
                right_cursor += block.len;
            }
        }
        if block.kind != DiffKind::Inserted {
            assert!(!block.left.is_empty());
        }
        if block.kind != DiffKind::Deleted {
            assert!(!block.right.is_empty());
        }
    }
    if comparison.truncated {
        assert!(comparison.blocks.len() <= hexcraft::compare::MAX_BLOCKS);
    } else {
        assert_eq!(left_cursor, left.len(), "left side is covered");
        assert_eq!(right_cursor, right.len(), "right side is covered");
        let counted: usize = comparison
            .blocks
            .iter()
            .filter(|block| block.kind.is_difference())
            .map(|block| block.len)
            .sum();
        assert_eq!(comparison.differing, counted);
    }
    assert_eq!(comparison.identical(), comparison.differing == 0);
}

/// The non-identical blocks as (kind, offset, length).
fn differences(comparison: &Comparison) -> Vec<(DiffKind, usize, usize)> {
    comparison
        .blocks
        .iter()
        .filter(|block| block.kind.is_difference())
        .map(|block| (block.kind, block.offset, block.len))
        .collect()
}

#[test]
fn a_single_inserted_byte_resynchronizes() {
    let left = xorshift(200, 1);
    let mut right = left.clone();
    right.insert(100, 0x42);
    let comparison = compare_aligned(&left, &right, &AlignOptions::default());
    check_alignment(&left, &right, &comparison);
    assert_eq!(differences(&comparison), vec![(DiffKind::Inserted, 100, 1)]);
    assert_eq!(comparison.first_diff(), Some(100));
    let inserted = &comparison.blocks[1];
    assert_eq!(inserted.right, b"\x42");
    assert!(inserted.left.is_empty());
}

#[test]
fn an_inserted_run_resynchronizes() {
    let left = xorshift(300, 2);
    let mut right = left.clone();
    right.splice(120..120, xorshift(16, 9));
    let comparison = compare_aligned(&left, &right, &AlignOptions::default());
    check_alignment(&left, &right, &comparison);
    assert_eq!(
        differences(&comparison),
        vec![(DiffKind::Inserted, 120, 16)]
    );
}

#[test]
fn a_deleted_run_resynchronizes() {
    let left = xorshift(300, 3);
    let mut right = left.clone();
    right.drain(120..136);
    let comparison = compare_aligned(&left, &right, &AlignOptions::default());
    check_alignment(&left, &right, &comparison);
    assert_eq!(differences(&comparison), vec![(DiffKind::Deleted, 120, 16)]);
}

#[test]
fn reordered_chunks_align_without_modified_cascades() {
    let a = xorshift(64, 11);
    let b = xorshift(64, 12);
    let c = xorshift(64, 13);
    let mut left = a.clone();
    left.extend_from_slice(&b);
    left.extend_from_slice(&c);
    let mut right = a;
    right.extend_from_slice(&c);
    right.extend_from_slice(&b);
    let comparison = compare_aligned(&left, &right, &AlignOptions::default());
    check_alignment(&left, &right, &comparison);
    assert!(
        comparison
            .blocks
            .iter()
            .all(|block| block.kind != DiffKind::Modified),
        "{:?}",
        differences(&comparison)
    );
    let total = |kind: DiffKind| -> usize {
        comparison
            .blocks
            .iter()
            .filter(|block| block.kind == kind)
            .map(|block| block.len)
            .sum()
    };
    assert_eq!(total(DiffKind::Inserted), 64);
    assert_eq!(total(DiffKind::Deleted), 64);
    assert_eq!(total(DiffKind::Same), 128);
}

#[test]
fn without_a_resync_the_offset_alignment_is_kept() {
    let left = xorshift(512, 21);
    let right = xorshift(512, 22);
    let options = AlignOptions {
        min_run: 16,
        ..AlignOptions::default()
    };
    let aligned = compare_aligned(&left, &right, &options);
    check_alignment(&left, &right, &aligned);
    let expected: Vec<(DiffKind, usize, usize)> = compare(&left, &right)
        .blocks
        .iter()
        .map(|block| (DiffKind::Modified, block.offset, block.len))
        .collect();
    assert_eq!(differences(&aligned), expected);
    assert!(
        aligned
            .blocks
            .iter()
            .any(|block| block.kind == DiffKind::Same)
    );
}

#[test]
fn identical_inputs_are_one_same_block() {
    let data = xorshift(1000, 3);
    let comparison = compare_aligned(&data, &data, &AlignOptions::default());
    check_alignment(&data, &data, &comparison);
    assert!(comparison.identical());
    assert_eq!(comparison.differing_bytes(), 0);
    assert_eq!(comparison.blocks.len(), 1);
    let block = &comparison.blocks[0];
    assert_eq!(block.kind, DiffKind::Same);
    assert_eq!(block.offset, 0);
    assert_eq!(block.len, data.len());
    assert_eq!(block.left, data[..PREVIEW_BYTES]);
    assert_eq!(block.right, data[..PREVIEW_BYTES]);
    assert_eq!(comparison.first_diff(), None);
    assert!(comparison.block_at(0).is_none());
    assert!(comparison.next_block(0).is_none());
    assert!(comparison.prev_block(0).is_none());
}

#[test]
fn empty_inputs_align() {
    let comparison = compare_aligned(b"", b"", &AlignOptions::default());
    assert!(comparison.identical());
    assert!(comparison.blocks.is_empty());
    assert_eq!(comparison.left_len, 0);
    assert_eq!(comparison.right_len, 0);

    let comparison = compare_aligned(b"", b"xyz", &AlignOptions::default());
    check_alignment(b"", b"xyz", &comparison);
    assert!(!comparison.identical());
    assert_eq!(comparison.blocks.len(), 1);
    assert_eq!(comparison.blocks[0].kind, DiffKind::Inserted);
    assert_eq!(comparison.blocks[0].right, b"xyz");

    let comparison = compare_aligned(b"xyz", b"", &AlignOptions::default());
    check_alignment(b"xyz", b"", &comparison);
    assert_eq!(comparison.blocks.len(), 1);
    assert_eq!(comparison.blocks[0].kind, DiffKind::Deleted);
    assert_eq!(comparison.blocks[0].left, b"xyz");
}

#[test]
fn the_matched_run_minimum_rejects_short_resyncs() {
    let left = b"abcdefghXXXXzz".to_vec();
    let right = b"abcdefghYYYYXXXXzz".to_vec();

    let short = compare_aligned(&left, &right, &AlignOptions::new(4096, 4));
    check_alignment(&left, &right, &short);
    assert!(
        short
            .blocks
            .iter()
            .any(|block| block.kind == DiffKind::Same && block.offset == 8 && block.len == 6)
    );

    let long = compare_aligned(&left, &right, &AlignOptions::new(4096, 8));
    check_alignment(&left, &right, &long);
    assert!(
        long.blocks
            .iter()
            .all(|block| !(block.kind == DiffKind::Same && block.offset == 8))
    );
    let modified = long.block_at(8).unwrap();
    assert_eq!(modified.kind, DiffKind::Modified);
    assert_eq!(modified.len, 6);
}

#[test]
fn the_lookahead_window_bounds_the_resync() {
    let left = xorshift(400, 5);
    let mut right = left.clone();
    right.splice(200..200, xorshift(100, 6));

    let narrow = compare_aligned(&left, &right, &AlignOptions::new(16, 8));
    check_alignment(&left, &right, &narrow);
    let inserted = narrow
        .blocks
        .iter()
        .find(|block| block.kind == DiffKind::Inserted)
        .unwrap();
    assert_eq!(inserted.offset, left.len());
    assert_eq!(inserted.len, 100);

    let wide = compare_aligned(&left, &right, &AlignOptions::new(4096, 8));
    check_alignment(&left, &right, &wide);
    let inserted = wide
        .blocks
        .iter()
        .find(|block| block.kind == DiffKind::Inserted)
        .unwrap();
    assert_eq!(inserted.offset, 200);
    assert_eq!(inserted.len, 100);
}

#[test]
fn the_block_cap_truncates_but_still_counts() {
    let left = xorshift(4096, 41);
    let right = xorshift(4096, 42);
    let options = AlignOptions {
        max_blocks: 4,
        min_run: 16,
        ..AlignOptions::default()
    };
    let comparison = compare_aligned(&left, &right, &options);
    assert!(comparison.truncated);
    assert_eq!(comparison.blocks.len(), 4);
    assert_eq!(comparison.differing, compare(&left, &right).differing);
    check_alignment(&left, &right, &comparison);
}

#[test]
fn align_options_are_clamped() {
    assert_eq!(DEFAULT_ALIGN_WINDOW, 4096);
    assert_eq!(DEFAULT_ALIGN_MIN_RUN, 8);
    let options = AlignOptions::default();
    assert_eq!(options.window, DEFAULT_ALIGN_WINDOW);
    assert_eq!(options.min_run, DEFAULT_ALIGN_MIN_RUN);

    let options = AlignOptions {
        window: usize::MAX,
        min_run: 0,
        max_blocks: usize::MAX,
    }
    .normalized();
    assert_eq!(options.window, MAX_ALIGN_WINDOW);
    assert_eq!(options.min_run, 1);
    assert_eq!(options.max_blocks, hexcraft::compare::MAX_BLOCKS);

    let options = AlignOptions::new(0, 0);
    assert_eq!(options.window, 0);
    assert_eq!(options.min_run, 1);
}

#[test]
fn hostile_inputs_keep_blocks_consistent() {
    let lengths = [0usize, 1, 7, 8, 9, 64, 257, 1024];
    let options = [
        AlignOptions::default(),
        AlignOptions::new(16, 1),
        AlignOptions::new(64, 4),
        AlignOptions::new(0, 8),
        AlignOptions {
            max_blocks: 16,
            ..AlignOptions::default()
        },
    ];
    for seed in 1..=3u32 {
        for &length in &lengths {
            let left = xorshift(length, seed);
            let right = xorshift(length + (seed as usize % 3), seed.wrapping_mul(7).max(1));
            let small_left: Vec<u8> = left.iter().map(|byte| byte % 3).collect();
            let small_right: Vec<u8> = right.iter().map(|byte| byte % 3).collect();
            for (a, b) in [(&left, &right), (&small_left, &small_right)] {
                for option in &options {
                    let comparison = compare_aligned(a, b, option);
                    check_alignment(a, b, &comparison);
                }
            }
        }
    }
}
