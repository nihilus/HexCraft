//! Tests for the byte-level document model.

use hexcraft::document::{
    BlockSelection, DEFAULT_PAGE_SIZE, Document, DocumentBacking, PageStats, Selection, ShortRows,
    UNDO_LIMIT,
};

fn doc(bytes: &[u8]) -> Document {
    Document::from_bytes(bytes.to_vec())
}

#[test]
fn selection_normalizes_and_counts() {
    let sel = Selection {
        anchor: 9,
        cursor: 4,
    };
    assert_eq!(sel.range(), (4, 9));
    assert_eq!(sel.span(), 4..10);
    assert_eq!(sel.len(), 6);
    assert!(sel.contains(4));
    assert!(sel.contains(9));
    assert!(!sel.contains(10));
}

#[test]
fn selection_at_the_address_space_limit_saturates() {
    let sel = Selection {
        anchor: 0,
        cursor: usize::MAX,
    };
    assert_eq!(sel.span(), 0..usize::MAX);
    assert_eq!(sel.len(), usize::MAX);
}

#[test]
fn overwrite_inside_and_undo_redo() {
    let mut d = doc(b"abcdef");
    assert!(d.overwrite(2, b"XY"));
    assert_eq!(d.bytes(), b"abXYef");
    assert!(d.is_dirty());
    assert_eq!(d.undo(), Some(2..4));
    assert_eq!(d.bytes(), b"abcdef");
    assert_eq!(d.redo(), Some(2..4));
    assert_eq!(d.bytes(), b"abXYef");
}

#[test]
fn overwrite_past_end_extends_and_undo_truncates() {
    let mut d = doc(b"abc");
    assert!(d.overwrite(2, b"XYZ"));
    assert_eq!(d.bytes(), b"abXYZ");
    d.undo();
    assert_eq!(d.bytes(), b"abc");
}

#[test]
fn insert_and_delete() {
    let mut d = doc(b"ac");
    assert!(d.insert(1, b"b"));
    assert_eq!(d.bytes(), b"abc");
    assert!(d.delete(1..2));
    assert_eq!(d.bytes(), b"ac");
    d.undo();
    assert_eq!(d.bytes(), b"abc");
    d.undo();
    assert_eq!(d.bytes(), b"ac");
}

#[test]
fn fill_repeats_pattern_and_clamps() {
    let mut d = doc(&[0u8; 8]);
    assert!(d.fill(0..8, &[1, 2, 3]));
    assert_eq!(d.bytes(), &[1, 2, 3, 1, 2, 3, 1, 2]);
    assert!(!d.fill(0..8, &[]));
    assert!(d.fill(4..100, &[9]));
    assert_eq!(d.len(), 8);
}

#[test]
fn replace_with_different_lengths_undoes() {
    let mut d = doc(b"hello world");
    assert!(d.replace(6..11, b"there!"));
    assert_eq!(d.bytes(), b"hello there!");
    d.undo();
    assert_eq!(d.bytes(), b"hello world");
    d.redo();
    assert_eq!(d.bytes(), b"hello there!");
}

#[test]
fn replace_many_is_sorted_and_reversible() {
    let mut d = doc(b"a1 b2 c3");
    assert!(d.replace_many(&[(6..8, b"ZZ".to_vec()), (0..2, b"QQ".to_vec())]));
    assert_eq!(d.bytes(), b"QQ b2 ZZ");
    d.undo();
    assert_eq!(d.bytes(), b"a1 b2 c3");
}

#[test]
fn typing_coalesces_into_one_undo_step() {
    let mut d = doc(&[0, 0, 0, 0]);
    d.overwrite(0, &[0x12]);
    d.overwrite(0, &[0x34]); // nibble edit at the same offset
    d.overwrite(1, &[0x56]);
    d.overwrite(2, &[0x78]);
    assert_eq!(d.bytes(), &[0x34, 0x56, 0x78, 0]);
    d.undo();
    assert_eq!(d.bytes(), &[0, 0, 0, 0]);
    assert!(!d.can_undo());
}

#[test]
fn no_op_write_returns_false() {
    let mut d = doc(b"abc");
    assert!(!d.overwrite(0, b"a"));
    assert!(!d.can_undo());
}

#[test]
fn read_only_blocks_edits() {
    let mut d = doc(b"abc");
    d.set_read_only(true);
    assert!(!d.overwrite(0, b"Z"));
    assert!(!d.insert(0, b"Z"));
    assert!(!d.delete(0..1));
    assert!(!d.fill(0..3, b"Z"));
    assert_eq!(d.bytes(), b"abc");
}

#[test]
fn undo_limit_drops_oldest() {
    let mut d = doc(&[0u8]);
    for i in 0..UNDO_LIMIT + 10 {
        d.overwrite(0, &[i as u8]);
        // Break coalescing with an edit at another offset.
        d.insert(1, &[0]);
        d.delete(1..2);
    }
    assert!(d.can_undo());
    for _ in 0..UNDO_LIMIT {
        d.undo();
    }
    assert!(!d.can_undo());
}

#[test]
fn save_and_revert_roundtrip() {
    let dir = std::env::temp_dir().join("hexcraft-doc-test");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("roundtrip.bin");
    let mut d = doc(b"abc");
    d.save_as(&path).unwrap();
    assert_eq!(d.path(), Some(path.as_path()));
    assert!(!d.is_dirty());

    d.overwrite(0, b"Z");
    assert!(d.is_dirty());
    d.revert().unwrap();
    assert_eq!(d.bytes(), b"abc");
    assert!(!d.is_dirty());

    let reopened = Document::open(&path).unwrap();
    assert_eq!(reopened.bytes(), b"abc");
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn file_name_handles_missing_path() {
    let d = Document::new();
    assert_eq!(d.file_name(), "untitled");
}

#[test]
fn modified_ranges_track_changes_since_save() {
    let mut d = doc(b"abcdef");
    assert!(d.modified_ranges().is_empty());

    d.overwrite(1, b"XY");
    assert_eq!(d.modified_ranges(), vec![1..3]);

    d.insert(4, b"ZZ");
    let ranges = d.modified_ranges();
    assert!(ranges.iter().any(|range| range.contains(&1)), "{ranges:?}");
    assert!(ranges.iter().any(|range| range.contains(&4)), "{ranges:?}");

    d.undo();
    d.undo();
    assert!(d.modified_ranges().is_empty(), "{:?}", d.modified_ranges());
    d.redo();
    assert!(!d.modified_ranges().is_empty());

    let path = std::env::temp_dir().join(format!("hexcraft-modified-{}.bin", std::process::id()));
    d.save_as(&path).unwrap();
    assert!(d.modified_ranges().is_empty());
    // A new edit that discards the redo branch is conservatively marked
    // dirty from the start of the history, but the new byte is included.
    d.overwrite(0, b"Q");
    assert!(d.modified_ranges().iter().any(|range| range.contains(&0)));

    // With no stale redo branch the range is exact.
    let mut clean = doc(b"abcdef");
    clean.overwrite(0, b"Q");
    clean.save_as(&path).unwrap();
    assert!(clean.modified_ranges().is_empty());
    // A non-adjacent edit does not coalesce with the saved undo entry.
    clean.overwrite(5, b"R");
    assert_eq!(clean.modified_ranges(), vec![5..6]);
    let _ = std::fs::remove_file(path);
}

#[test]
fn modified_ranges_merge_overlapping_edits() {
    let mut d = doc(&[0u8; 16]);
    d.overwrite(0, &[1, 2]);
    d.overwrite(1, &[3, 4]);
    assert_eq!(d.modified_ranges(), vec![0..3]);
    d.fill(8..12, &[9]);
    assert_eq!(d.modified_ranges(), vec![0..3, 8..12]);
}

#[test]
fn read_only_records_write_attempts() {
    let mut doc = hexcraft::document::Document::from_bytes(vec![1, 2, 3, 4]);
    doc.set_read_only(true);
    assert!(!doc.replace(1..3, &[9, 9]));
    assert_eq!(doc.bytes(), &[1, 2, 3, 4]);
    let attempts = doc.write_attempts();
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0].offset, 1);
    assert_eq!(attempts[0].length, 2);
    assert_eq!(attempts[0].action, "replace");
    doc.clear_write_attempts();
    assert!(doc.write_attempts().is_empty());
}

// --- Paged backing ---------------------------------------------------------

/// A unique path in the temp directory, removed on drop.
struct TempPath(std::path::PathBuf);

impl TempPath {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "hexcraft-paged-{}-{}-{}",
            std::process::id(),
            label,
            unique
        ));
        Self(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Write `len` patterned bytes to `path` and return them.
fn file_with(path: &std::path::Path, len: usize) -> Vec<u8> {
    let data = pattern(len);
    std::fs::write(path, &data).unwrap();
    data
}

fn open_paged(path: &std::path::Path, cache: usize, page: usize) -> Document {
    Document::open_paged_with_page_size(path, cache, page).unwrap()
}

fn content(doc: &Document) -> Vec<u8> {
    doc.read_range(0..doc.len()).unwrap()
}

#[test]
fn paged_open_does_not_load_the_file() {
    let temp = TempPath::new("lazy");
    let data = file_with(temp.path(), 64 * 1024);
    let doc = open_paged(temp.path(), 8 * 1024, 4096);

    assert_eq!(doc.len(), data.len());
    assert!(doc.is_paged());
    assert_eq!(doc.page_size(), Some(4096));
    assert_eq!(doc.resident_bytes(), 0, "opening reads no page");
    assert_eq!(doc.page_stats(), PageStats::default());
    match doc.backing() {
        DocumentBacking::Paged(paged) => {
            assert_eq!(paged.page_count(), 16);
            assert_eq!(paged.cache_capacity(), 8 * 1024);
            assert_eq!(paged.path(), temp.path());
            assert!(paged.is_writable());
        }
        other => panic!("expected a paged backing, got {other:?}"),
    }

    assert_eq!(doc.get(0), Some(data[0]));
    assert_eq!(doc.resident_bytes(), 4096);
    assert_eq!(doc.page_stats().misses, 1);
    assert_eq!(doc.page_stats().hits, 0);
    assert_eq!(doc.get(10), Some(data[10]));
    assert_eq!(doc.page_stats().hits, 1);
    assert!(doc.resident_bytes() <= 8 * 1024);
}

#[test]
fn paged_range_reads_across_pages() {
    let temp = TempPath::new("ranges");
    let data = file_with(temp.path(), 10 * 4096 + 123);
    let doc = open_paged(temp.path(), 3 * 4096, 4096);

    assert_eq!(
        doc.read_range(4090..4100).unwrap(),
        data[4090..4100].to_vec()
    );
    assert_eq!(doc.read_range(0..data.len()).unwrap(), data);
    assert_eq!(doc.read_range(0..usize::MAX).unwrap(), data);
    assert_eq!(doc.read_range(usize::MAX..usize::MAX).unwrap(), Vec::new());
    assert!(doc.page_stats().misses >= 11);
    assert!(doc.resident_bytes() <= 3 * 4096);

    // Byte-range reads are owned buffers: changing one cannot change the doc.
    let mut range = doc.read_range(0..4).unwrap();
    range[0] ^= 0xFF;
    assert_eq!(doc.read_range(0..1).unwrap(), vec![data[0]]);
}

#[test]
fn paged_overwrite_stays_cached_until_flush() {
    let temp = TempPath::new("flush");
    let data = file_with(temp.path(), 3 * 4096);
    let mut doc = open_paged(temp.path(), 4 * 4096, 4096);

    assert!(doc.replace(100..104, b"ABCD"));
    assert!(doc.is_dirty());
    assert_eq!(doc.read_range(100..104).unwrap(), b"ABCD".to_vec());
    assert_eq!(
        std::fs::read(temp.path()).unwrap(),
        data,
        "a cached edit is not on disk before flush"
    );

    doc.flush().unwrap();
    let mut expected = data.clone();
    expected[100..104].copy_from_slice(b"ABCD");
    let on_disk = std::fs::read(temp.path()).unwrap();
    assert_eq!(on_disk.len(), expected.len());
    assert_eq!(on_disk, expected);
}

#[test]
fn paged_cache_evicts_and_writes_back() {
    let temp = TempPath::new("evict");
    let data = file_with(temp.path(), 16 * 4096);
    let mut doc = open_paged(temp.path(), 2 * 4096, 4096);

    assert!(doc.replace(0..1, b"Z"));
    for offset in (0..data.len()).step_by(512) {
        assert!(doc.get(offset).is_some());
        assert!(
            doc.resident_bytes() <= 2 * 4096,
            "cache exceeded its cap: {}",
            doc.resident_bytes()
        );
    }
    doc.flush().unwrap();
    let on_disk = std::fs::read(temp.path()).unwrap();
    assert_eq!(on_disk.len(), data.len());
    assert_eq!(on_disk[0], b'Z');
    assert_eq!(&on_disk[1..], &data[1..]);
}

#[test]
fn paged_insert_delete_undo_redo() {
    let temp = TempPath::new("edit");
    let data = file_with(temp.path(), 3 * 4096 + 17);
    let mut doc = open_paged(temp.path(), 2 * 4096, 4096);
    let mut expected = data.clone();

    assert!(doc.insert(5000, b"hello"));
    expected.splice(5000..5000, b"hello".iter().copied());
    assert_eq!(doc.len(), expected.len());
    assert_eq!(content(&doc), expected);

    let after_insert = expected.clone();
    assert!(doc.delete(100..200));
    expected.drain(100..200);
    assert_eq!(content(&doc), expected);

    assert_eq!(doc.undo(), Some(100..200));
    assert_eq!(content(&doc), after_insert);
    assert_eq!(doc.redo(), Some(100..200));
    assert_eq!(content(&doc), expected);
    assert_eq!(doc.undo(), Some(100..200));
    assert_eq!(content(&doc), after_insert);

    doc.flush().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), after_insert);
}

#[test]
fn paged_undo_redo_overwrite_across_page_boundary() {
    let temp = TempPath::new("undo-overwrite");
    let data = file_with(temp.path(), 2 * 4096 + 10);
    let mut doc = open_paged(temp.path(), 3 * 4096, 4096);

    assert!(doc.replace(4090..4102, &[0xAA; 12]));
    assert_eq!(doc.read_range(4090..4102).unwrap(), vec![0xAA; 12]);
    assert_eq!(doc.undo(), Some(4090..4102));
    assert_eq!(content(&doc), data);
    assert_eq!(doc.redo(), Some(4090..4102));
    let mut expected = data.clone();
    expected[4090..4102].fill(0xAA);
    assert_eq!(content(&doc), expected);
}

#[test]
fn paged_replace_many_matches_memory() {
    let temp = TempPath::new("replace-many");
    let data = file_with(temp.path(), 8192);
    let mut memory = doc(&data);
    let mut paged = open_paged(temp.path(), 4096, 4096);

    let edits = vec![
        (6000..6010, b"0123456789".to_vec()),
        (10..12, b"QQ".to_vec()),
        (4096..4096, b"boundary".to_vec()),
    ];
    assert!(memory.replace_many(&edits));
    assert!(paged.replace_many(&edits));
    assert_eq!(content(&paged), memory.bytes().to_vec());
    assert_eq!(paged.undo(), memory.undo());
    assert_eq!(content(&paged), data);
}

#[test]
fn paged_save_as_leaves_source_and_reopens() {
    let source = TempPath::new("source");
    let target = TempPath::new("target");
    let data = file_with(source.path(), 8192);
    let mut doc = open_paged(source.path(), 4096, 4096);

    assert!(doc.replace(0..4, b"WXYZ"));
    doc.save_as(target.path()).unwrap();
    assert!(!doc.is_dirty());
    assert_eq!(doc.path(), Some(target.path()));

    let mut expected = data.clone();
    expected[..4].copy_from_slice(b"WXYZ");
    assert_eq!(std::fs::read(target.path()).unwrap(), expected);
    assert_eq!(
        std::fs::read(source.path()).unwrap(),
        data,
        "save as leaves the source file untouched"
    );
    assert_eq!(content(&doc), expected);

    // The document now edits the saved copy.
    assert!(doc.replace(4..6, b"AB"));
    doc.save().unwrap();
    assert_eq!(&std::fs::read(target.path()).unwrap()[4..6], b"AB");
}

#[test]
fn paged_save_and_revert() {
    let temp = TempPath::new("save");
    let data = file_with(temp.path(), 3 * 4096);
    let mut doc = open_paged(temp.path(), 2 * 4096, 4096);

    assert!(doc.replace(0..2, b"ZZ"));
    doc.save().unwrap();
    assert!(!doc.is_dirty());
    assert_eq!(&std::fs::read(temp.path()).unwrap()[..2], b"ZZ");

    assert!(doc.replace(0..2, b"YY"));
    doc.revert().unwrap();
    assert_eq!(doc.read_range(0..2).unwrap(), b"ZZ".to_vec());
    assert_eq!(doc.len(), data.len());
    assert!(!doc.is_dirty());
    assert!(!doc.can_undo());
}

#[test]
fn paged_bytes_materialises_and_follows_edits() {
    let temp = TempPath::new("bytes");
    let data = file_with(temp.path(), 4096 + 100);
    let mut doc = open_paged(temp.path(), 4096, 4096);

    assert_eq!(doc.bytes(), &data[..]);
    assert!(doc.replace(0..1, b"X"));
    assert_eq!(doc.bytes()[0], b'X');
    assert_eq!(doc.bytes().len(), data.len());
    doc.undo();
    assert_eq!(doc.bytes(), &data[..]);
}

#[test]
fn paged_truncated_file_reads_zeros() {
    let temp = TempPath::new("truncated");
    let data = file_with(temp.path(), 3 * 4096);
    let doc = open_paged(temp.path(), 2 * 4096, 4096);

    std::fs::OpenOptions::new()
        .write(true)
        .open(temp.path())
        .unwrap()
        .set_len(1000)
        .unwrap();

    assert_eq!(doc.len(), data.len());
    assert_eq!(doc.get(2000), Some(0));
    let range = doc.read_range(999..1005).unwrap();
    assert_eq!(&range[..1], &data[999..1000]);
    assert_eq!(&range[1..], &[0u8; 5]);
    assert_eq!(content(&doc).len(), data.len());
}

#[test]
fn paged_empty_file_supports_insert() {
    let temp = TempPath::new("empty");
    std::fs::write(temp.path(), b"").unwrap();
    let mut doc = open_paged(temp.path(), 4096, 4096);

    assert!(doc.is_empty());
    assert_eq!(doc.get(0), None);
    assert!(doc.read_range(0..10).unwrap().is_empty());
    assert!(doc.insert(0, b"abc"));
    assert_eq!(content(&doc), b"abc".to_vec());
    doc.flush().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), b"abc");
}

#[test]
fn paged_bounds_are_checked_and_clamped() {
    let temp = TempPath::new("bounds");
    let data = file_with(temp.path(), 5000);
    let mut doc = open_paged(temp.path(), 4096, 4096);

    assert_eq!(doc.get(5000), None);
    assert_eq!(doc.get(usize::MAX), None);
    assert_eq!(
        doc.read_range(4000..usize::MAX).unwrap(),
        data[4000..].to_vec()
    );

    // Like the memory backing, a range past the end extends the document.
    assert!(doc.replace(4998..6000, b"12345"));
    let mut expected = data[..4998].to_vec();
    expected.extend_from_slice(b"12345");
    assert_eq!(doc.len(), expected.len());
    assert_eq!(content(&doc), expected);

    assert!(doc.insert(usize::MAX, b"!"));
    expected.push(b'!');
    assert_eq!(content(&doc), expected);
}

#[test]
fn paged_cache_keeps_at_least_one_page() {
    let temp = TempPath::new("zero-cache");
    let data = file_with(temp.path(), 4096);
    let doc = open_paged(temp.path(), 0, 4096);

    assert_eq!(doc.get(0), Some(data[0]));
    assert_eq!(doc.resident_bytes(), 4096);
    match doc.backing() {
        DocumentBacking::Paged(paged) => assert_eq!(paged.cache_capacity(), 4096),
        other => panic!("expected a paged backing, got {other:?}"),
    }
}

#[test]
fn paged_rejects_zero_page_size() {
    let temp = TempPath::new("zero-page");
    std::fs::write(temp.path(), b"x").unwrap();
    let error = Document::open_paged_with_page_size(temp.path(), 4096, 0).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn paged_missing_file_reports_not_found() {
    let temp = TempPath::new("missing");
    let error = Document::open_paged(temp.path(), 4096).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn paged_uses_the_default_page_size() {
    let temp = TempPath::new("default-page");
    let data = file_with(temp.path(), 4096);
    let doc = Document::open_paged(temp.path(), 8 * DEFAULT_PAGE_SIZE).unwrap();

    assert_eq!(DEFAULT_PAGE_SIZE, 1024 * 1024);
    assert_eq!(doc.page_size(), Some(DEFAULT_PAGE_SIZE));
    assert_eq!(doc.get(0), Some(data[0]));
    assert_eq!(doc.resident_bytes(), data.len());
}

#[test]
fn paged_read_only_blocks_edits() {
    let temp = TempPath::new("read-only");
    let data = file_with(temp.path(), 100);
    let mut doc = open_paged(temp.path(), 4096, 4096);

    doc.set_read_only(true);
    assert!(!doc.replace(0..1, b"Z"));
    assert_eq!(doc.write_attempts().len(), 1);
    doc.flush().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), data);
}

#[test]
fn paged_page_stats_can_be_reset() {
    let temp = TempPath::new("stats");
    file_with(temp.path(), 2 * 4096);
    let mut doc = open_paged(temp.path(), 4096, 4096);

    doc.get(0);
    doc.get(0);
    doc.get(4096);
    let stats = doc.page_stats();
    assert_eq!((stats.hits, stats.misses), (1, 2));
    assert!(stats.hit_rate() > 0.3 && stats.hit_rate() < 0.34);

    doc.reset_page_stats();
    assert_eq!(doc.page_stats(), PageStats::default());
    assert_eq!(doc.page_stats().hit_rate(), 0.0);
}

#[test]
fn memory_document_has_no_pages() {
    let d = doc(b"abc");
    assert!(!d.is_paged());
    assert_eq!(d.page_size(), None);
    assert_eq!(d.page_stats(), PageStats::default());
    assert_eq!(d.resident_bytes(), 3);
    assert_eq!(d.read_range(0..2).unwrap(), b"ab".to_vec());
    match d.backing() {
        DocumentBacking::Memory(bytes) => assert_eq!(bytes.as_slice(), b"abc"),
        other => panic!("expected a memory backing, got {other:?}"),
    }
}

#[test]
fn backing_errors_convert_to_io_errors() {
    let error = hexcraft::document::BackingError::from(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "denied",
    ));
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        error.clone().into_io_error().kind(),
        std::io::ErrorKind::PermissionDenied
    );

    let bounds = hexcraft::document::BackingError::OutOfBounds { offset: 10, len: 4 };
    assert_eq!(bounds.kind(), std::io::ErrorKind::InvalidInput);
    assert!(bounds.to_string().contains("10"));
}

#[test]
fn paged_random_edits_match_the_memory_backing() {
    let temp = TempPath::new("random");
    let data = file_with(temp.path(), 50_000);
    let mut memory = doc(&data);
    let mut paged = open_paged(temp.path(), 3 * 4096, 4096);
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((state >> 33) as usize) % bound.max(1)
    };
    for step in 0..60 {
        let len = memory.len();
        let start = next(len + 1);
        let end = start + next((len - start).min(256) + 1);
        let new: Vec<u8> = (0..next(48))
            .map(|i| ((step * 31 + i) % 256) as u8)
            .collect();
        assert_eq!(
            memory.replace(start..end, &new),
            paged.replace(start..end, &new),
            "step {step}"
        );
        assert_eq!(paged.len(), memory.len(), "step {step}");
        assert_eq!(content(&paged), memory.bytes().to_vec(), "step {step}");
        if step % 7 == 3 {
            assert_eq!(paged.undo(), memory.undo(), "undo at step {step}");
            assert_eq!(
                content(&paged),
                memory.bytes().to_vec(),
                "undo at step {step}"
            );
            assert_eq!(paged.redo(), memory.redo(), "redo at step {step}");
            assert_eq!(
                content(&paged),
                memory.bytes().to_vec(),
                "redo at step {step}"
            );
        }
        if step % 10 == 9 {
            paged.flush().unwrap();
            assert_eq!(
                std::fs::read(temp.path()).unwrap(),
                memory.bytes().to_vec(),
                "flush at step {step}"
            );
        }
    }
    paged.flush().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), memory.bytes().to_vec());
    assert_eq!(paged.bytes(), memory.bytes());
}

/// Nothing reaches the file until it is saved: not on eviction, not for an
/// insert or delete, and not when the document is dropped.
#[test]
fn paged_edits_never_touch_the_file_before_saving() {
    let temp = TempPath::new("untouched");
    let data = file_with(temp.path(), 16 * 4096);
    let mut doc = open_paged(temp.path(), 2 * 4096, 4096);

    assert!(doc.replace(0..1, b"Z"));
    for offset in (0..data.len()).step_by(512) {
        assert!(doc.get(offset).is_some());
    }
    assert_eq!(std::fs::read(temp.path()).unwrap(), data, "eviction");

    assert!(doc.insert(100, b"inserted"));
    assert!(doc.delete(30_000..40_000));
    assert_eq!(std::fs::read(temp.path()).unwrap(), data, "length change");
    let mut expected = data.clone();
    expected[0] = b'Z';
    expected.splice(100..100, b"inserted".iter().copied());
    expected.drain(30_000..40_000);
    assert_eq!(content(&doc), expected);
    assert!(doc.resident_bytes() <= 2 * 4096);

    drop(doc);
    assert_eq!(std::fs::read(temp.path()).unwrap(), data, "drop");
}

#[test]
fn paged_save_after_length_changes_writes_the_whole_result() {
    let temp = TempPath::new("save-shifted");
    let data = file_with(temp.path(), 5 * 4096);
    let mut doc = open_paged(temp.path(), 2 * 4096, 4096);
    let mut expected = data.clone();

    assert!(doc.delete(0..10));
    expected.drain(0..10);
    assert!(doc.insert(9000, b"abc"));
    expected.splice(9000..9000, *b"abc");
    doc.save().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), expected);

    // The saved file is the new base for further edits and undo.
    assert_eq!(content(&doc), expected);
    assert!(doc.undo().is_some());
    expected.drain(9000..9003);
    assert_eq!(content(&doc), expected);
    doc.save().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), expected);
}

#[cfg(unix)]
#[test]
fn saving_replaces_the_file_only_when_the_write_succeeds() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempPath::new("readonly-save");
    std::fs::write(temp.path(), b"original").unwrap();
    let mut document = Document::open(temp.path()).unwrap();
    assert!(document.replace(0..1, b"X"));
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o400)).unwrap();
    // Root may write anyway; the point is that a refused save keeps the file.
    if std::fs::OpenOptions::new()
        .write(true)
        .open(temp.path())
        .is_err()
    {
        assert!(document.save().is_err());
        assert_eq!(std::fs::read(temp.path()).unwrap(), b"original");
        assert!(document.is_dirty());
    }
}

/// A change larger than one internal part is applied in bounded parts and
/// still undoes as one step, with exact contents.
#[test]
fn a_change_larger_than_one_part_is_applied_and_undone() {
    let temp = TempPath::new("large-edit");
    let size = 1536 * 1024 * 1024 + 4096; // 1.5 GiB plus a marked tail
    let tail = pattern(4096);
    {
        use std::io::{Seek, SeekFrom, Write};
        let Ok(file) = std::fs::File::create(temp.path()) else {
            return;
        };
        if file.set_len(size as u64).is_err() {
            return; // the filesystem cannot hold a sparse file this large
        }
        let mut file = file;
        file.seek(SeekFrom::Start((size - tail.len()) as u64))
            .unwrap();
        file.write_all(&tail).unwrap();
    }
    let mut doc = open_paged(temp.path(), 1 << 20, 4096);
    let cut = size - tail.len();
    assert_eq!(doc.len(), size);

    // Replace 1.5 GiB with four bytes: several bounded parts, one undo step.
    assert!(doc.replace(0..cut, b"HEAD"));
    assert_eq!(doc.len(), tail.len() + 4);
    let mut expected = b"HEAD".to_vec();
    expected.extend_from_slice(&tail);
    assert_eq!(content(&doc), expected);

    assert!(doc.undo().is_some());
    assert!(!doc.can_undo(), "one undo step, not one per part");
    assert_eq!(doc.len(), size);
    // Compare the restored 1.5 GiB exactly, chunk by chunk.
    let mut offset = 0;
    while offset < size {
        let end = (offset + 1024 * 1024).min(size);
        let bytes = doc.read_range(offset..end).unwrap();
        let expected = if end <= cut {
            vec![0u8; end - offset]
        } else if offset >= cut {
            tail[offset - cut..end - cut].to_vec()
        } else {
            let mut expected = vec![0u8; cut - offset];
            expected.extend_from_slice(&tail[..end - cut]);
            expected
        };
        assert_eq!(bytes, expected, "at {offset}");
        offset = end;
    }

    assert!(doc.redo().is_some());
    assert_eq!(content(&doc), expected);
}

/// An insertion larger than one internal part also lands as one undo step.
#[test]
fn a_large_insertion_is_one_undo_step() {
    let temp = TempPath::new("large-insert");
    std::fs::write(temp.path(), b"start-end").unwrap();
    let mut doc = open_paged(temp.path(), 1 << 20, 4096);
    let data = pattern(100 * 1024 * 1024); // two parts
    assert!(doc.insert(5, &data));
    assert_eq!(doc.len(), 9 + data.len());
    assert_eq!(doc.read_range(0..5).unwrap(), b"start");
    assert_eq!(doc.read_range(5..5 + data.len()).unwrap(), data);
    let tail_start = 5 + data.len();
    assert_eq!(doc.read_range(tail_start..doc.len()).unwrap(), b"-end");
    assert!(doc.undo().is_some());
    assert_eq!(content(&doc), b"start-end");
    assert!(doc.redo().is_some());
    assert_eq!(doc.len(), 9 + data.len());
}

// --- Block (column) editing ------------------------------------------------

fn block(start: usize, end: usize, columns: usize) -> BlockSelection {
    BlockSelection::new(start, end, columns)
}

#[test]
fn block_copy_and_bytes_take_a_rectangle() {
    let d = doc(b"0123456789abcdef");
    // Corners at (row 0, col 1) and (row 2, col 2): columns 1..=2 of rows 0..=2.
    let b = block(1, 11, 4);
    assert_eq!(
        d.block_copy(b),
        vec![b"12".to_vec(), b"56".to_vec(), b"9a".to_vec()]
    );
    assert_eq!(d.block_bytes(b), b"12569a");
    assert!(!d.is_dirty());
}

#[test]
fn block_replace_across_rows_is_one_undo_step() {
    let mut d = doc(b"0123456789abcdef");
    let b = block(1, 11, 4);
    assert!(d.block_replace(b, &[b"AB".to_vec(), b"CD".to_vec(), b"EF".to_vec()]));
    assert_eq!(d.bytes(), b"0AB34CD78EFbcdef");
    assert_eq!(d.undo(), Some(1..11));
    assert!(!d.can_undo());
    assert_eq!(d.bytes(), b"0123456789abcdef");
    assert_eq!(d.redo(), Some(1..11));
    assert_eq!(d.bytes(), b"0AB34CD78EFbcdef");
}

#[test]
fn block_insert_shifts_every_row() {
    let mut d = doc(b"0123456789ab");
    let b = block(2, 10, 4); // columns 1..=2 of rows 0..=2
    assert!(d.block_insert(b, b"XY"));
    assert_eq!(d.bytes(), b"0XY1234XY5678XY9ab");
    d.undo();
    assert_eq!(d.bytes(), b"0123456789ab");
}

#[test]
fn block_delete_removes_the_rectangle() {
    let mut d = doc(b"0123456789abcdef");
    let b = block(1, 11, 4);
    assert!(d.block_delete(b));
    assert_eq!(d.bytes(), b"03478bcdef");
    d.undo();
    assert_eq!(d.bytes(), b"0123456789abcdef");
}

#[test]
fn block_fill_repeats_the_pattern_per_row() {
    let mut d = doc(b"0123456789abcdef");
    let b = block(1, 11, 4);
    assert!(d.block_fill(b, &[0xAA, 0xBB]));
    assert_eq!(
        d.bytes(),
        &[
            b'0', 0xAA, 0xBB, b'3', b'4', 0xAA, 0xBB, b'7', b'8', 0xAA, 0xBB, b'b', b'c', b'd',
            b'e', b'f'
        ]
    );
    d.undo();
    assert_eq!(d.bytes(), b"0123456789abcdef");
}

#[test]
fn block_handles_a_ragged_last_row() {
    let d = doc(b"ABCDEFGHIJ"); // rows: ABCD EFGH IJ
    let b = block(2, 11, 4); // columns 1..=2 of rows 0..=2
    assert_eq!(
        d.block_copy(b),
        vec![b"BC".to_vec(), b"FG".to_vec(), b"J".to_vec()]
    );
    assert_eq!(
        d.block_copy_with(b, ShortRows::Pad(b'.')),
        vec![b"BC".to_vec(), b"FG".to_vec(), b"J.".to_vec()]
    );
    assert_eq!(d.block_bytes(b), b"BCFGJ");
    assert_eq!(d.block_bytes_with(b, ShortRows::Pad(b'.')), b"BCFGJ.");

    let mut d = d;
    assert!(d.block_delete(b));
    assert_eq!(d.bytes(), b"ADEHI");
    d.undo();
    assert!(d.block_fill(b, &[b'x']));
    assert_eq!(d.bytes(), b"AxxDExxHIx");
}

#[test]
fn block_is_clamped_to_the_document() {
    let mut d = doc(b"0123456789abcdef");
    let past = block(100, 200, 4);
    assert!(d.block_copy(past).is_empty());
    assert!(d.block_bytes(past).is_empty());
    assert!(!d.block_delete(past));
    assert!(!d.block_replace(past, &[b"X".to_vec()]));
    assert!(!d.block_insert(past, b"X"));
    assert!(!d.block_fill(past, b"X"));
    assert!(!d.can_undo());

    // The end is clamped while the start stays inside.
    assert_eq!(d.block_copy(block(13, 1000, 4)), vec![b"def".to_vec()]);
    // Reversed ends select nothing.
    assert!(d.block_copy(block(10, 2, 4)).is_empty());
}

#[test]
fn block_columns_are_hostile_safe() {
    let mut d = doc(b"0123456789");

    // Zero columns selects nothing instead of dividing by zero.
    let zero = block(0, 10, 0);
    assert!(d.block_copy(zero).is_empty());
    assert!(d.block_bytes(zero).is_empty());
    assert!(!d.block_delete(zero));
    assert!(!d.block_insert(zero, b"X"));
    assert!(!d.can_undo());

    // A row wider than the address space is a single row.
    assert_eq!(
        d.block_copy(block(2, 7, usize::MAX)),
        vec![b"23456".to_vec()]
    );
    assert_eq!(
        d.block_bytes(block(0, usize::MAX, usize::MAX)),
        b"0123456789"
    );

    // Offsets at the address space limit clamp to the end.
    assert!(d.block_copy(block(usize::MAX, usize::MAX, 4)).is_empty());
    assert!(
        d.block_copy(block(usize::MAX - 1, usize::MAX, usize::MAX))
            .is_empty()
    );

    // One byte per row: the block is the plain byte range.
    assert_eq!(d.block_bytes(block(2, 5, 1)), b"234");
}

#[test]
fn block_replace_skips_missing_rows_and_ignores_extra() {
    let mut d = doc(b"0123456789abcdef");
    let b = block(1, 11, 4);
    assert!(d.block_replace(b, &[b"AB".to_vec(), b"CD".to_vec()]));
    assert_eq!(d.bytes(), b"0AB34CD789abcdef");

    let b = block(0, 4, 4);
    assert!(d.block_replace(b, &[b"wxyz".to_vec(), b"ignored".to_vec()]));
    assert_eq!(d.bytes(), b"wxyz4CD789abcdef");
}

#[test]
fn unchanged_block_writes_do_nothing() {
    let mut d = doc(b"0123456789");
    let b = block(1, 5, 4); // offsets 0..2 and 4..6
    assert_eq!(d.block_bytes(b), b"0145");
    assert!(!d.block_replace(b, &[b"01".to_vec(), b"45".to_vec()]));
    assert!(!d.block_delete(block(0, 0, 4)));
    assert!(!d.block_fill(b, &[]));
    assert!(!d.block_insert(b, &[]));
    assert!(!d.can_undo());
}

#[test]
fn a_block_edit_stays_its_own_undo_step() {
    let mut d = doc(b"0123456789");
    assert!(d.overwrite(0, b"X"));
    // Same length as the overwrite and starting right after it: without a
    // step boundary these two would coalesce.
    assert!(d.block_replace(block(1, 3, 4), &[b"YZ".to_vec()]));
    assert_eq!(d.bytes(), b"XYZ3456789");
    assert_eq!(d.undo(), Some(1..3));
    assert_eq!(d.bytes(), b"X123456789");
    assert_eq!(d.undo(), Some(0..1));
    assert_eq!(d.bytes(), b"0123456789");
}

#[test]
fn block_operations_respect_read_only() {
    let mut d = doc(b"0123456789");
    d.set_read_only(true);
    let b = block(1, 5, 4);
    assert!(!d.block_replace(b, &[b"X".to_vec()]));
    assert!(!d.block_insert(b, b"X"));
    assert!(!d.block_delete(b));
    assert!(!d.block_fill(b, b"X"));
    assert_eq!(d.bytes(), b"0123456789");
    assert!(!d.write_attempts().is_empty());
}

#[test]
fn block_edit_on_a_paged_document() {
    let temp = TempPath::new("block-paged");
    let data = file_with(temp.path(), 3 * 4096 + 7);
    let mut paged = open_paged(temp.path(), 2 * 4096, 4096);
    let mut memory = doc(&data);

    // Rows are 16 bytes wide, so the block crosses the 4096-byte page boundary.
    let b = block(4085, 4110, 16);
    assert_eq!(paged.block_copy(b), memory.block_copy(b));
    let rows = [b"ABCDEFGHI".to_vec(), b"123456789".to_vec()];
    assert!(paged.block_replace(b, &rows));
    assert!(memory.block_replace(b, &rows));
    assert_eq!(content(&paged), memory.bytes().to_vec());
    assert_eq!(paged.undo(), memory.undo());
    assert_eq!(content(&paged), data);
    assert_eq!(paged.redo(), memory.redo());

    paged.flush().unwrap();
    assert_eq!(std::fs::read(temp.path()).unwrap(), memory.bytes().to_vec());
}
