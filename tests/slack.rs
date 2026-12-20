//! Tests for slack, free and unallocated space collection.

// Reversed ranges are inputs under test.
#![allow(clippy::reversed_empty_ranges)]

use hexcraft::encoding::TextEncoding;
use hexcraft::filesystem::FsEntry;
use hexcraft::slack::{
    AllocatedRange, SlackItem, SlackKind, allocated_from_entries, collect, deleted_entries,
    extract, summary, text_runs, unallocated,
};
use std::path::PathBuf;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-slack-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn allocation(range: std::ops::Range<usize>) -> AllocatedRange {
    AllocatedRange::new(range)
}

fn file_allocation(range: std::ops::Range<usize>, file_size: usize, owner: &str) -> AllocatedRange {
    AllocatedRange::file(range, file_size, owner)
}

fn item(kind: SlackKind, offset: usize, length: usize) -> SlackItem {
    SlackItem {
        kind,
        offset,
        length,
        owner: None,
    }
}

fn file_slack(offset: usize, length: usize, owner: &str) -> SlackItem {
    SlackItem {
        kind: SlackKind::FileSlack,
        offset,
        length,
        owner: Some(owner.to_string()),
    }
}

fn of_kind(items: &[SlackItem], kind: SlackKind) -> Vec<&SlackItem> {
    items.iter().filter(|item| item.kind == kind).collect()
}

#[test]
fn gaps_and_overlaps_are_merged() {
    let image = vec![0u8; 4096];
    let allocated = [
        allocation(100..200),
        allocation(150..250),
        // Adjacent to the previous range, so it merges too.
        allocation(250..300),
    ];
    let items = collect(&image, 0..4096, &allocated);
    assert_eq!(
        items,
        [
            item(SlackKind::FreeSpace, 0, 100),
            item(SlackKind::FreeSpace, 300, 3796)
        ]
    );
}

#[test]
fn boot_and_reserved_ranges_stay_allocated() {
    let image = vec![0u8; 4096];
    let allocated = [
        AllocatedRange {
            range: 0..512,
            file_size: None,
            owner: Some("boot".into()),
        },
        file_allocation(1024..2048, 1000, "a.txt"),
    ];
    let items = collect(&image, 0..4096, &allocated);
    assert_eq!(
        items,
        [
            item(SlackKind::FreeSpace, 512, 512),
            file_slack(2024, 24, "a.txt"),
            item(SlackKind::FreeSpace, 2048, 2048),
        ]
    );
}

#[test]
fn cluster_aligned_file_keeps_its_tail_slack() {
    let cluster = 4096;
    let image = vec![0u8; 4 * cluster];
    let allocated = [file_allocation(0..2 * cluster, 5000, "photo.bin")];
    let items = collect(&image, 0..4 * cluster, &allocated);
    assert_eq!(
        items,
        [
            file_slack(5000, 3192, "photo.bin"),
            item(SlackKind::FreeSpace, 2 * cluster, 2 * cluster),
        ]
    );
}

#[test]
fn fragmented_file_slack_sits_at_the_end_of_its_last_extent() {
    let image = vec![0u8; 8192];
    let allocated = [
        file_allocation(1000..2000, 1500, "a"),
        file_allocation(3000..4000, 1500, "a"),
    ];
    let items = collect(&image, 0..8192, &allocated);
    assert_eq!(
        of_kind(&items, SlackKind::FileSlack),
        [&file_slack(3500, 500, "a")]
    );
    // The gap between the two extents is free space, not file slack.
    assert_eq!(
        of_kind(&items, SlackKind::FreeSpace),
        [
            &item(SlackKind::FreeSpace, 0, 1000),
            &item(SlackKind::FreeSpace, 2000, 1000),
            &item(SlackKind::FreeSpace, 4000, 4192),
        ]
    );
}

#[test]
fn overlapping_extents_of_one_file_are_counted_once() {
    let image = vec![0u8; 8192];
    let allocated = [
        file_allocation(0..4096, 5000, "a"),
        file_allocation(2048..8192, 5000, "a"),
    ];
    let items = collect(&image, 0..8192, &allocated);
    assert_eq!(items, [file_slack(5000, 3192, "a")]);
}

#[test]
fn a_volume_range_with_a_hole_reports_only_its_gaps() {
    let image = vec![0u8; 2000];
    let items = collect(&image, 500..1500, &[allocation(700..900)]);
    assert_eq!(
        items,
        [
            item(SlackKind::FreeSpace, 500, 200),
            item(SlackKind::FreeSpace, 900, 600)
        ]
    );
}

#[test]
fn out_of_range_extents_are_clamped_or_dropped() {
    let image = vec![0u8; 1000];

    // End past the image: clamped to the volume.
    assert_eq!(
        collect(&image, 0..1000, &[allocation(900..1200)]),
        [item(SlackKind::FreeSpace, 0, 900)]
    );
    // Entirely outside the image: dropped.
    assert_eq!(
        collect(&image, 0..1000, &[allocation(2000..3000)]),
        [item(SlackKind::FreeSpace, 0, 1000)]
    );
    // Volume past the image, and a reversed volume.
    assert_eq!(
        collect(&image, 0..usize::MAX, &[]),
        [item(SlackKind::FreeSpace, 0, 1000)]
    );
    assert!(collect(&image, 800..200, &[]).is_empty());
    // A file size beyond its extent yields no slack and no panic.
    assert_eq!(
        collect(&image, 0..1000, &[file_allocation(0..100, 500, "x")]),
        [item(SlackKind::FreeSpace, 100, 900)]
    );
    // A range whose start is after its end is ignored.
    assert_eq!(
        collect(&image, 0..1000, &[allocation(500..100)]),
        [item(SlackKind::FreeSpace, 0, 1000)]
    );
    // A zero cluster size cannot divide, and yields no entry ranges.
    assert!(allocated_from_entries(&[], 0).is_empty());
}

#[test]
fn unallocated_space_is_the_rest_of_the_disk() {
    assert_eq!(
        unallocated(0..1000, &[100..400, 500..900]),
        [
            item(SlackKind::Unallocated, 0, 100),
            item(SlackKind::Unallocated, 400, 100),
            item(SlackKind::Unallocated, 900, 100),
        ]
    );
    // Overlapping and adjacent partitions merge; outside ones are dropped.
    assert_eq!(
        unallocated(0..1000, &[0..100, 50..200, 200..300, 2000..3000]),
        [item(SlackKind::Unallocated, 300, 700)]
    );
    assert!(unallocated(0..0, std::slice::from_ref(&(0..100))).is_empty());
    assert!(unallocated(200..100, &[]).is_empty());
}

#[test]
fn extraction_writes_regions_and_a_manifest() {
    let image: Vec<u8> = (0..64).collect();
    let items = [
        file_slack(8, 4, "a.txt"),
        item(SlackKind::FreeSpace, 0, 4),
        item(SlackKind::TextCapture, 16, 8),
    ];
    let dir = TempDir::new("extract");
    let out = dir.path("out");
    let files = extract(&image, &items, &out).unwrap();

    assert_eq!(files.len(), 3);
    assert_eq!(
        files[0].file_name().unwrap().to_string_lossy(),
        "file_slack_00000008_00000004.bin"
    );
    assert_eq!(std::fs::read(&files[0]).unwrap(), image[8..12]);
    assert_eq!(
        files[1].file_name().unwrap().to_string_lossy(),
        "free_space_00000000_00000004.bin"
    );
    assert_eq!(std::fs::read(&files[1]).unwrap(), image[0..4]);
    assert_eq!(
        files[2].file_name().unwrap().to_string_lossy(),
        "text_capture_00000010_00000008.bin"
    );
    assert_eq!(std::fs::read(&files[2]).unwrap(), image[16..24]);

    let manifest = std::fs::read_to_string(out.join("manifest.txt")).unwrap();
    assert!(
        manifest.starts_with("kind\toffset\tlength\towner\n"),
        "{manifest}"
    );
    assert!(manifest.contains("file_slack\t8\t4\ta.txt"), "{manifest}");
    assert!(manifest.contains("free_space\t0\t4\t-"), "{manifest}");
    assert!(manifest.contains("text_capture\t16\t8\t-"), "{manifest}");
}

#[test]
fn extraction_clamps_to_the_image() {
    let image = vec![1u8, 2, 3];
    let items = [item(SlackKind::Unallocated, 2, 100)];
    let dir = TempDir::new("extract-clamp");
    let files = extract(&image, &items, &dir.path("out")).unwrap();
    assert_eq!(std::fs::read(&files[0]).unwrap(), [3]);
}

#[test]
fn summary_counts_items_and_bytes_per_kind() {
    let items = [
        item(SlackKind::FileSlack, 0, 100),
        item(SlackKind::FileSlack, 200, 50),
        item(SlackKind::FreeSpace, 400, 1000),
        item(SlackKind::DeletedEntry, 0, 7),
        item(SlackKind::TextCapture, 800, 40),
    ];
    let text = summary(&items);
    assert!(text.contains("file_slack: 2 item(s), 150 bytes"), "{text}");
    assert!(text.contains("free_space: 1 item(s), 1000 bytes"), "{text}");
    assert!(text.contains("unallocated: 0 item(s), 0 bytes"), "{text}");
    assert!(text.contains("deleted_entry: 1 item(s), 7 bytes"), "{text}");
    assert!(text.contains("text_capture: 1 item(s), 40 bytes"), "{text}");
    assert!(text.contains("total: 5 item(s), 1197 bytes"), "{text}");
}

#[test]
fn empty_inputs_produce_nothing_or_the_whole_volume() {
    assert!(collect(&[], 0..0, &[]).is_empty());
    assert!(collect(&[], 0..100, &[]).is_empty());
    let image = [0u8; 16];
    assert_eq!(
        collect(&image, 0..16, &[]),
        [item(SlackKind::FreeSpace, 0, 16)]
    );

    let no_entries: &[FsEntry] = &[];
    assert!(allocated_from_entries(no_entries, 4096).is_empty());
    assert!(deleted_entries(no_entries, 4096).is_empty());

    assert_eq!(
        summary(&[]),
        "file_slack: 0 item(s), 0 bytes\n\
         free_space: 0 item(s), 0 bytes\n\
         unallocated: 0 item(s), 0 bytes\n\
         deleted_entry: 0 item(s), 0 bytes\n\
         text_capture: 0 item(s), 0 bytes\n\
         total: 0 item(s), 0 bytes\n"
    );
}

#[test]
fn text_runs_are_gathered_with_offsets() {
    let mut image = vec![0u8; 96];
    image[8..20].copy_from_slice(b"hello world!");
    image[40..45].copy_from_slice(b"short");
    image[64..67].copy_from_slice(b"abc"); // below the minimum
    let runs = text_runs(&image, 0..96);
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].text, "hello world!");
    assert_eq!(runs[0].encoding, TextEncoding::Utf8);
    assert_eq!(runs[0].item.kind, SlackKind::TextCapture);
    assert_eq!(runs[0].item.offset, 8);
    assert_eq!(runs[0].item.length, 12);
    assert_eq!(runs[1].text, "short");
    assert_eq!(runs[1].item.offset, 40);
    assert_eq!(runs[1].item.length, 5);
}

#[test]
fn text_runs_detect_utf16_in_both_byte_orders() {
    let text = "secret message";
    for encoding in [TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        let mut image = vec![0u8; 8];
        image.extend_from_slice(&encoding.encode(text));
        image.extend_from_slice(&[0u8; 8]);
        let runs = text_runs(&image, 0..image.len());
        assert_eq!(runs.len(), 1, "{encoding:?}");
        assert_eq!(runs[0].encoding, encoding);
        assert_eq!(runs[0].text, text);
        assert_eq!(runs[0].item.offset, 8);
        assert_eq!(runs[0].item.length, text.len() * 2);
    }
}

#[test]
fn text_runs_detect_utf32_in_both_byte_orders() {
    let text = "wide text";
    for encoding in [TextEncoding::Utf32Le, TextEncoding::Utf32Be] {
        let mut image = vec![0u8; 4];
        image.extend_from_slice(&encoding.encode(text));
        image.extend_from_slice(&[0u8; 4]);
        let runs = text_runs(&image, 0..image.len());
        assert_eq!(runs.len(), 1, "{encoding:?}");
        assert_eq!(runs[0].encoding, encoding);
        assert_eq!(runs[0].text, text);
        assert_eq!(runs[0].item.length, text.len() * 4);
    }
}

#[test]
fn text_runs_fall_back_to_latin1() {
    // High bytes that are not valid UTF-8, and are not wide text either.
    let image = [0xE9, 0xE8, 0xEA, 0xEB, 0x00, 0x00];
    let runs = text_runs(&image, 0..image.len());
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].encoding, TextEncoding::Latin1);
    assert_eq!(runs[0].text, "éèêë");
    assert_eq!(runs[0].item.offset, 0);
    assert_eq!(runs[0].item.length, 4);
}

#[test]
fn text_runs_clamp_to_the_image() {
    let mut image = vec![0u8; 32];
    image[0..8].copy_from_slice(b"boundary");
    let runs = text_runs(&image, 0..usize::MAX);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].text, "boundary");
    assert_eq!(runs[0].item.offset, 0);
    assert!(text_runs(&image, 100..200).is_empty());
    assert!(text_runs(&image, 20..10).is_empty());
    assert!(text_runs(&[], 0..10).is_empty());
}

#[test]
fn item_count_is_capped() {
    use hexcraft::slack::MAX_ITEMS;

    let count = MAX_ITEMS + 100;
    let image = vec![0u8; 2 * count + 10];
    // Alternating one-byte allocations leave one-byte gaps between them.
    let allocated: Vec<AllocatedRange> = (0..count)
        .map(|i| allocation(i * 2 + 1..i * 2 + 2))
        .collect();
    let items = collect(&image, 0..image.len(), &allocated);
    assert_eq!(items.len(), MAX_ITEMS);
    assert!(items.iter().all(|item| item.kind == SlackKind::FreeSpace));
}
