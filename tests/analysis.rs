//! Tests for the one-shot image analysis.

use hexcraft::analysis::{
    ByteClasses, ByteHistogram, Confidence, DigramTable, EntropyClass, EntropyConfig,
    EntropyProfile, FindingKind, MAX_ANALYSIS_BYTES, MAX_BARS_HEIGHT, MAX_BARS_WIDTH,
    MAX_DIGRAM_ROWS, MAX_ENTROPY_BYTES, MAX_ENTROPY_REGIONS, MAX_ENTROPY_WINDOW,
    MIN_ENTROPY_WINDOW, SampleOptions, analyze, classify_bytes, entropy_at, entropy_profile,
    entropy_regions, entropy_regions_with, entropy_summary, find_lost_partitions, sparkline,
};
use hexcraft::checksums::checksums;
use hexcraft::encryption::EncryptionKind;

/// Deterministic pseudo-random bytes, from an xorshift generator.
fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

fn mbr_image() -> Vec<u8> {
    let mut image = vec![0u8; 8 * 512];
    // Partition 1: Linux, starts at LBA 1, six sectors.
    let entry = 446;
    image[entry] = 0x00;
    image[entry + 4] = 0x83;
    image[entry + 8..entry + 12].copy_from_slice(&1u32.to_le_bytes());
    image[entry + 12..entry + 16].copy_from_slice(&6u32.to_le_bytes());
    image[510] = 0x55;
    image[511] = 0xAA;

    // LUKS1 header at the start of the partition.
    let luks = 512;
    image[luks..luks + 6].copy_from_slice(b"LUKS\xba\xbe");
    image[luks + 6..luks + 8].copy_from_slice(&1u16.to_be_bytes());
    image[luks + 8..luks + 11].copy_from_slice(b"aes");
    image[luks + 40..luks + 51].copy_from_slice(b"xts-plain64");
    image[luks + 72..luks + 78].copy_from_slice(b"sha256");
    image[luks + 104..luks + 108].copy_from_slice(&4096u32.to_be_bytes());
    image[luks + 108..luks + 112].copy_from_slice(&32u32.to_be_bytes());
    for (index, byte) in image[luks + 112..luks + 132].iter_mut().enumerate() {
        *byte = index as u8;
    }
    for (index, byte) in image[luks + 152..luks + 184].iter_mut().enumerate() {
        *byte = (index * 7) as u8;
    }
    image[luks + 184..luks + 188].copy_from_slice(&1000u32.to_be_bytes());
    image[luks + 188..luks + 196].copy_from_slice(b"01234567");

    // A PNG inside the partition, 1 KiB after its start.
    let png = luks + 1024;
    image[png..png + 8].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    image[png + 8..png + 16].copy_from_slice(b"IHDRdata");
    image[png + 16..png + 24].copy_from_slice(&[b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    image
}

#[test]
fn analyzes_partitions_encryption_and_carved_files() {
    let image = mbr_image();
    let analysis = analyze(&image, 512, true);
    assert_eq!(analysis.size, image.len());
    assert_eq!(analysis.sector_size, 512);
    assert_eq!(analysis.hashes, checksums(&image));

    let table = analysis.partition_table.as_ref().unwrap();
    assert!(table.is_valid(), "{:?}", table.errors);
    assert_eq!(table.partitions.len(), 1);

    assert_eq!(analysis.partitions.len(), 1);
    let part = &analysis.partitions[0];
    assert_eq!(part.index, 1);
    assert_eq!(part.start, 512);
    assert_eq!(part.len, 6 * 512);
    assert!(part.type_name.contains("Linux"), "{}", part.type_name);
    assert!(
        part.encryption
            .iter()
            .any(|info| info.kind == EncryptionKind::Luks1),
        "{:?}",
        part.encryption
    );
    assert!(
        part.carved
            .iter()
            .any(|file| file.offset == 512 + 1024 && file.extension == "png"),
        "{:?}",
        part.carved
    );
}

#[test]
fn carving_is_optional() {
    let image = mbr_image();
    let analysis = analyze(&image, 512, false);
    assert_eq!(analysis.partitions.len(), 1);
    assert!(analysis.partitions[0].carved.is_empty());
    assert!(
        analysis.partitions[0]
            .encryption
            .iter()
            .any(|info| info.kind == EncryptionKind::Luks1)
    );
}

#[test]
fn empty_and_garbage_images_do_not_panic() {
    let empty = analyze(&[], 512, true);
    assert_eq!(empty.size, 0);
    assert!(empty.partitions.is_empty());
    assert_eq!(empty.hashes, checksums(&[]));

    let garbage: Vec<u8> = (0..4096).map(|i| (i * 37 + 11) as u8).collect();
    let analysis = analyze(&garbage, 4096, true);
    assert_eq!(analysis.size, garbage.len());
    assert_eq!(analysis.hashes, checksums(&garbage));
    // No valid table: nothing must be claimed as a partition.
    assert!(analysis.partitions.is_empty());
}

#[test]
fn reports_are_readable_and_escaped() {
    let image = mbr_image();
    let analysis = analyze(&image, 512, true);
    let text = analysis.to_text();
    assert!(text.contains("Partition 1"), "{text}");
    assert!(text.contains("CRC-32 (IEEE)"), "{text}");
    assert!(text.contains("carved:"), "{text}");

    let html = analysis.to_html();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<table>"));
    assert!(html.contains(&analysis.hashes[0].1));
    assert!(!html.contains("<script>"));
}

fn fat16_boot() -> [u8; 512] {
    let mut boot = [0u8; 512];
    boot[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    boot[3..11].copy_from_slice(b"MSDOS5.0");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 4;
    boot[19..21].copy_from_slice(&2048u16.to_le_bytes());
    boot[54..57].copy_from_slice(b"FAT");
    boot[510] = 0x55;
    boot[511] = 0xAA;
    boot
}

fn put_ext_superblock(image: &mut [u8], offset: usize, blocks: u32, block_size_log: u32) {
    let sb = offset + 1024;
    image[sb + 4..sb + 8].copy_from_slice(&blocks.to_le_bytes());
    image[sb + 24..sb + 28].copy_from_slice(&block_size_log.to_le_bytes());
    image[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
}

#[test]
fn finds_lost_filesystems_outside_partitions() {
    let mut image = vec![0u8; 64 * 1024];
    image[8 * 512..8 * 512 + 512].copy_from_slice(&fat16_boot());
    put_ext_superblock(&mut image, 16 * 512, 16, 2);

    let found = find_lost_partitions(&image, 512, &[]);
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(found[0].kind, "FAT");
    assert_eq!(found[0].offset, 8 * 512);
    assert_eq!(found[0].confidence, Confidence::High);
    assert_eq!(found[0].size_hint, Some(2048 * 512));
    assert_eq!(found[1].kind, "ext2/3/4");
    assert_eq!(found[1].offset, 16 * 512);
    assert_eq!(found[1].size_hint, Some(16 * 4096));

    let found = find_lost_partitions(&image, 512, std::slice::from_ref(&(8 * 512..16 * 512)));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, "ext2/3/4");
}

#[test]
fn random_data_has_no_lost_filesystems() {
    let noise: Vec<u8> = (0..65536).map(|i| (i * 131 + 17) as u8).collect();
    assert!(find_lost_partitions(&noise, 512, &[]).is_empty());
}

#[test]
fn analyze_reports_lost_filesystems_beside_partitions() {
    let mut image = mbr_image();
    image.resize(128 * 1024, 0);
    put_ext_superblock(&mut image, 64 * 1024, 8, 2);
    let analysis = analyze(&image, 512, false);
    assert_eq!(analysis.partitions.len(), 1);
    assert!(
        analysis
            .lost
            .iter()
            .any(|lost| lost.kind == "ext2/3/4" && lost.offset == 64 * 1024),
        "{:?}",
        analysis.lost
    );
    assert!(analysis.to_text().contains("Lost filesystem"));
    assert!(analysis.to_html().contains("Lost filesystems"));
}

#[test]
fn a_real_ext4_image_is_recognised_at_an_offset() {
    use std::process::Command;
    if Command::new("mkfs.ext4").arg("-V").output().is_err() {
        eprintln!("mkfs.ext4 is not available, skipping");
        return;
    }
    let dir = std::env::temp_dir().join(format!("hexcraft-analysis-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fs_path = dir.join("ext4.img");
    std::fs::write(&fs_path, vec![0u8; 8 * 1024 * 1024]).unwrap();
    let status = Command::new("mkfs.ext4")
        .args(["-q", "-F"])
        .arg(&fs_path)
        .status()
        .expect("run mkfs.ext4");
    assert!(status.success());
    let ext4 = std::fs::read(&fs_path).unwrap();

    let mut image = vec![0u8; 1024 * 1024];
    image.extend_from_slice(&ext4);
    let found = find_lost_partitions(&image, 512, &[]);
    assert!(
        found.iter().any(|lost| lost.kind == "ext2/3/4"
            && lost.offset == 1024 * 1024
            && lost.confidence == Confidence::High),
        "{found:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn entropy_profile_reveals_high_entropy_regions() {
    let zeros = entropy_profile(&[0u8; 8192], 512);
    assert_eq!(zeros.block_size, 4096);
    assert_eq!(zeros.blocks.len(), 2);
    assert!(zeros.max() < 0.01);
    assert!(zeros.high_entropy_ranges(7.5).is_empty());

    let random: Vec<u8> = (0..8192)
        .map(|i| ((i as u64 * 2_654_435_761) >> 13) as u8)
        .collect();
    let profile = entropy_profile(&random, 512);
    assert!(profile.max() > 7.0, "max {}", profile.max());
    assert!(!profile.high_entropy_ranges(7.0).is_empty());
    assert_eq!(profile.sparkline(16).chars().count(), 16);

    // A small block budget raises the block size instead of doing millions of blocks.
    let big = vec![0u8; 1 << 20];
    let profile = entropy_profile(&big, 16);
    assert_eq!(profile.blocks.len(), 16);
    assert_eq!(profile.block_size, 1 << 16);

    assert_eq!(entropy_profile(&[], 16), EntropyProfile::default());
    assert_eq!(entropy_profile(&[1, 2], 0), EntropyProfile::default());
}

#[test]
fn entropy_regions_separate_random_from_text() {
    let mut bytes = vec![b'a'; 32 * 1024];
    bytes.extend_from_slice(&pseudo_random(32 * 1024));
    bytes.extend(vec![0u8; 32 * 1024]);
    let regions = entropy_regions(&bytes, 4096);
    assert!(regions.len() >= 3, "{regions:?}");
    assert_eq!(regions.first().unwrap().class, EntropyClass::Text);
    assert!(
        regions
            .iter()
            .any(|region| region.class == EntropyClass::Random),
        "{regions:?}"
    );
    assert_eq!(regions.last().unwrap().class, EntropyClass::Text);
    // The regions are ordered, in bounds and cover the whole input.
    let mut covered = 0;
    for region in &regions {
        assert!(region.range.start <= covered, "{region:?}");
        assert!(region.range.start < region.range.end, "{region:?}");
        assert!(region.range.end <= bytes.len(), "{region:?}");
        assert!((0.0..=8.0).contains(&region.entropy), "{region:?}");
        covered = covered.max(region.range.end);
    }
    assert_eq!(covered, bytes.len());
}

#[test]
fn entropy_regions_merge_windows_of_one_class() {
    let regions = entropy_regions(&[0u8; 64 * 1024], 4096);
    assert_eq!(regions.len(), 1);
    assert_eq!(regions[0].range, 0..64 * 1024);
    assert_eq!(regions[0].class, EntropyClass::Text);
    assert!(regions[0].entropy < 0.01);
    assert_eq!(regions[0].len(), 64 * 1024);
}

#[test]
fn entropy_config_is_clamped() {
    let tiny = EntropyConfig {
        window: 0,
        step: 0,
        max_regions: 0,
        max_bytes: 0,
    }
    .clamped();
    assert_eq!(tiny.window, MIN_ENTROPY_WINDOW);
    assert_eq!(tiny.step, 1);
    assert_eq!(tiny.max_regions, 1);
    assert_eq!(tiny.max_bytes, 1);

    let huge = EntropyConfig {
        window: usize::MAX,
        step: usize::MAX,
        max_regions: usize::MAX,
        max_bytes: usize::MAX,
    }
    .clamped();
    assert_eq!(huge.window, MAX_ENTROPY_WINDOW);
    assert_eq!(huge.step, MAX_ENTROPY_WINDOW);
    assert_eq!(huge.max_regions, MAX_ENTROPY_REGIONS);
    assert_eq!(huge.max_bytes, MAX_ENTROPY_BYTES);
}

#[test]
fn entropy_regions_respect_the_caps() {
    // Alternating text and random runs make the class change often.
    let mut bytes = Vec::new();
    for _ in 0..64 {
        bytes.extend(vec![0u8; 1024]);
        bytes.extend_from_slice(&pseudo_random(1024));
    }
    let config = EntropyConfig {
        window: 256,
        step: 128,
        max_regions: 4,
        max_bytes: 32 * 1024,
    };
    let regions = entropy_regions_with(&bytes, config);
    assert!(!regions.is_empty());
    assert!(regions.len() <= 4, "{} regions", regions.len());
    assert!(regions.iter().all(|region| region.range.end <= 32 * 1024));

    // A window larger than the input shrinks to the input.
    let short = entropy_regions(&[1u8; 100], 4096);
    assert_eq!(short.len(), 1);
    assert_eq!(short[0].range, 0..100);
}

#[test]
fn entropy_summary_reports_high_entropy_findings() {
    let summary = entropy_summary(&pseudo_random(32 * 1024), 4096);
    assert!(!summary.regions.is_empty());
    assert!(!summary.findings.is_empty());
    assert!(
        summary
            .findings
            .iter()
            .all(|finding| finding.kind == FindingKind::HighEntropyRegion),
        "{:?}",
        summary.findings
    );
    for finding in &summary.findings {
        assert!(finding.offset < 32 * 1024);
        assert!(finding.detail.contains("entropy"), "{}", finding.detail);
    }

    let text = entropy_summary(&[b'x'; 8192], 4096);
    assert_eq!(text.regions.len(), 1);
    assert!(text.findings.is_empty());
}

#[test]
fn entropy_regions_never_panic_on_hostile_input() {
    for len in [0usize, 1, 2, 3, 63, 64, 65, 127, 255, 256, 1000, 4097] {
        let bytes = pseudo_random(len);
        for window in [0usize, 1, 64, 512, 4096, usize::MAX] {
            let regions = entropy_regions(&bytes, window);
            assert!(regions.iter().all(|region| region.range.end <= len));
        }
    }
    // A step past the window and a region cap of one are clamped.
    let config = EntropyConfig {
        window: 128,
        step: usize::MAX,
        max_regions: 1,
        max_bytes: 512,
    };
    let regions = entropy_regions_with(&pseudo_random(1024), config);
    assert!(regions.len() <= 1);
}

#[test]
fn byte_histogram_counts_and_statistics() {
    let histogram = ByteHistogram::of(b"aab\x00");
    assert_eq!(histogram.total, 4);
    assert_eq!(histogram.counts[usize::from(b'a')], 2);
    assert_eq!(histogram.counts[usize::from(b'b')], 1);
    assert_eq!(histogram.max(), 2);
    assert_eq!(histogram.min(), 1);
    assert_eq!(histogram.zero_bytes(), 1);
    assert!((histogram.printable_ratio() - 0.75).abs() < 1e-9);
    // Ties are ordered by byte value.
    assert_eq!(histogram.most_common(3), vec![(b'a', 2), (0, 1), (b'b', 1)]);

    let uniform: Vec<u8> = (0..=255).collect();
    let histogram = ByteHistogram::of(&uniform);
    assert_eq!(histogram.max(), 1);
    assert_eq!(histogram.min(), 1);
    assert!((histogram.entropy() - 8.0).abs() < 1e-9);
    assert!((ByteHistogram::of(&[0u8; 128]).entropy()).abs() < 1e-9);

    let empty = ByteHistogram::of(&[]);
    assert_eq!(empty, ByteHistogram::default());
    assert_eq!(empty.min(), 0);
    assert_eq!(empty.max(), 0);
    assert_eq!(empty.printable_ratio(), 0.0);
}

#[test]
fn byte_histogram_bars_are_bounded_ascii() {
    let mut bytes = vec![0u8; 512];
    bytes.extend(vec![b'x'; 1024]);
    let histogram = ByteHistogram::of(&bytes);

    let bars = histogram.bars(32, 8);
    assert_eq!(bars.len(), 8);
    for row in &bars {
        assert_eq!(row.chars().count(), 32);
        assert!(row.chars().all(|c| c == '#' || c == ' '), "{row:?}");
    }
    assert!(bars[0].contains('#'));

    assert!(histogram.bars(0, 8).is_empty());
    assert!(histogram.bars(32, 0).is_empty());
    assert!(ByteHistogram::of(&[]).bars(32, 8).is_empty());

    // Monstrous dimensions are capped instead of allocated.
    let huge = histogram.bars(usize::MAX, usize::MAX);
    assert_eq!(huge.len(), MAX_BARS_HEIGHT);
    assert_eq!(huge[0].chars().count(), MAX_BARS_WIDTH);
}

#[test]
fn sampling_caps_processed_bytes() {
    let bytes: Vec<u8> = (0..1000).map(|i| i as u8).collect();
    assert_eq!(
        ByteHistogram::of_sampled(&bytes, SampleOptions::new(10)).total,
        10
    );
    assert_eq!(
        DigramTable::of_sampled(&bytes, SampleOptions::new(10)).total(),
        9
    );
    assert_eq!(
        ByteHistogram::of_sampled(&bytes, SampleOptions::new(0)).total,
        0
    );
    assert_eq!(
        ByteHistogram::of_sampled(&bytes, SampleOptions::new(usize::MAX)).total,
        bytes.len() as u64
    );
    assert_eq!(
        SampleOptions::new(usize::MAX).clamped().max_bytes,
        MAX_ANALYSIS_BYTES
    );
    assert_eq!(SampleOptions::default().max_bytes, MAX_ANALYSIS_BYTES);
}

#[test]
fn digram_table_counts_pairs() {
    let table = DigramTable::of(b"abab");
    assert_eq!(table.total(), 3);
    assert_eq!(table.counts[&0x6162], 2);
    assert_eq!(table.counts[&0x6261], 1);
    assert_eq!(table.top(1), vec![(0x6162, 2)]);
    assert_eq!(table.top(usize::MAX).len(), 2);

    let row = table.row(b'a');
    assert_eq!(row[usize::from(b'b')], 2);
    assert_eq!(row.iter().sum::<u64>(), 2);
    assert_eq!(table.row(0xFF).iter().sum::<u64>(), 0);

    assert_eq!(DigramTable::of(b"a").total(), 0);
    assert_eq!(DigramTable::of(&[]).entropy(), 0.0);
    assert!(DigramTable::of(b"aaaa").entropy() < 1e-9);
    assert!(DigramTable::of(&pseudo_random(4096)).entropy() > 10.0);

    let text = table.to_text(4);
    assert!(text.contains("entropy"), "{text}");
    assert_eq!(text.lines().count(), 1 + 2);
    assert_eq!(table.to_text(0).lines().count(), 1);

    let cycle: Vec<u8> = (0..=255u8).cycle().take(65536).collect();
    let big = DigramTable::of(&cycle);
    assert!(big.to_text(usize::MAX).lines().count() <= 1 + MAX_DIGRAM_ROWS);
}

#[test]
fn entropy_at_reads_a_window() {
    let zeros = [0u8; 4096];
    assert_eq!(entropy_at(&zeros, 0, 512), 0.0);
    assert_eq!(entropy_at(&zeros, 4096, 512), 0.0);
    assert_eq!(entropy_at(&zeros, usize::MAX, usize::MAX), 0.0);
    assert_eq!(entropy_at(&[], 0, 16), 0.0);

    let uniform: Vec<u8> = (0..=255).collect();
    assert!((entropy_at(&uniform, 0, uniform.len()) - 8.0).abs() < 1e-9);
    // A window past the end is clamped, not an error.
    assert!(entropy_at(&uniform, 100, usize::MAX) > 7.0);

    let mut mixed = vec![0u8; 256];
    mixed.extend((0..=255u8).rev());
    assert!(entropy_at(&mixed, 0, 256) < 0.01);
    assert!(entropy_at(&mixed, 256, 256) > 7.9);
}

#[test]
fn sparkline_renders_entropy_values() {
    assert_eq!(sparkline(&[0.0; 16], 8), "        ");
    assert_eq!(sparkline(&[8.0; 16], 8), "@@@@@@@@");
    assert_eq!(sparkline(&[], 8), "");
    assert_eq!(sparkline(&[8.0; 16], 0), "");
    assert_eq!(sparkline(&[8.0; 16], 32).chars().count(), 32);
    // Negative, NaN and huge values still map to a level.
    assert_eq!(sparkline(&[-1.0, f64::NAN, 1e9], 3).chars().count(), 3);

    let profile = EntropyProfile {
        block_size: 4096,
        blocks: vec![8.0; 16],
    };
    assert_eq!(profile.sparkline(8), sparkline(&profile.blocks, 8));
}

#[test]
fn classify_bytes_reports_percentages() {
    let text = classify_bytes(b"hello\n");
    assert_eq!(text.high, 0.0);
    assert_eq!(text.zero, 0.0);
    assert!((text.text - 100.0).abs() < 1e-9);
    assert!((text.ascii - 100.0).abs() < 1e-9);

    let mixed = classify_bytes(&[0x00, 0x01, 0x80, b'A']);
    assert!((mixed.zero - 25.0).abs() < 1e-9);
    assert!((mixed.control - 25.0).abs() < 1e-9);
    assert!((mixed.high - 25.0).abs() < 1e-9);
    assert!((mixed.text - 25.0).abs() < 1e-9);
    assert!((mixed.ascii - 75.0).abs() < 1e-9);

    assert_eq!(classify_bytes(&[]), ByteClasses::default());
    let all: Vec<u8> = (0..=255).collect();
    let classes = classify_bytes(&all);
    assert!((classes.text + classes.control + classes.high + classes.zero - 100.0).abs() < 1e-9);
    assert!((classes.ascii - (classes.text + classes.control + classes.zero)).abs() < 1e-9);
}

#[test]
fn visualisation_helpers_never_panic_on_hostile_input() {
    for len in [0usize, 1, 2, 3, 255, 256, 1000, 4097] {
        let bytes = pseudo_random(len);
        let histogram = ByteHistogram::of(&bytes);
        assert_eq!(histogram.total, len as u64);
        assert!(histogram.bars(1, 1).len() <= 1);
        let huge_bars = histogram.bars(usize::MAX, usize::MAX);
        if len == 0 {
            assert!(huge_bars.is_empty());
        } else {
            assert_eq!(huge_bars.len(), MAX_BARS_HEIGHT);
        }
        assert!(histogram.most_common(usize::MAX).len() <= 256);
        assert!((0.0..=1.0).contains(&histogram.printable_ratio()));

        let table = DigramTable::of(&bytes);
        assert_eq!(table.total(), len.saturating_sub(1) as u64);
        assert!(table.top(usize::MAX).len() <= 65536);
        assert!(table.row(0xFF).iter().sum::<u64>() <= table.total());
        assert!(!table.to_text(usize::MAX).is_empty());

        let classes = classify_bytes(&bytes);
        assert!(classes.text.is_finite() && classes.ascii <= 100.0);

        for window in [0usize, 1, 64, usize::MAX] {
            let value = entropy_at(&bytes, usize::MAX, window);
            assert!((0.0..=8.0).contains(&value), "{value}");
        }
    }
}
