//! Stress tests at realistic sizes: a deterministic ~4 MiB buffer run through
//! search, compare and document editing.

use hexcraft::compare::compare;
use hexcraft::document::Document;
use hexcraft::search::{Pattern, SearchOptions, find, find_all};

/// 4 MiB: large enough to exercise real indexing and buffer moves.
const SIZE: usize = 4 * 1024 * 1024;

const NEEDLE: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];

/// Inline xorshift64 PRNG: deterministic and dependency-free.
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = XorShift64(seed);
    let mut out = vec![0u8; len];
    rng.fill(&mut out);
    out
}

fn large_buffer() -> Vec<u8> {
    pseudo_random_bytes(SIZE, 0x9E37_79B9_7F4A_7C15)
}

fn needle() -> Pattern {
    Pattern::from_hex("DE AD BE EF CA FE BA BE").unwrap()
}

#[test]
fn search_finds_planted_needles_in_a_large_buffer() {
    let mut data = large_buffer();
    let pattern = needle();

    // The pseudo-random base must not contain the needle, so every hit below
    // is one we planted.
    assert!(find_all(&data, &pattern).is_empty());

    let planted = [
        SIZE / 4 + 3,
        SIZE / 2 + 1,
        0x30_0007,
        SIZE - 4096,
        SIZE - 64,
    ];
    for offset in planted {
        data[offset..offset + NEEDLE.len()].copy_from_slice(&NEEDLE);
    }

    let first = planted[0];
    assert_eq!(
        find(&data, &pattern, 0, SearchOptions::default()),
        Some(first..first + NEEDLE.len())
    );

    let hits = find_all(&data, &pattern);
    let starts: Vec<usize> = hits.iter().map(|hit| hit.start).collect();
    assert_eq!(starts, planted.to_vec());

    // Backward search from the end finds the last planted occurrence, and one
    // started just before it finds the previous one.
    let last = *planted.last().unwrap();
    assert_eq!(
        find(
            &data,
            &pattern,
            data.len(),
            SearchOptions {
                backward: true,
                wrap: false
            }
        ),
        Some(last..last + NEEDLE.len())
    );
    let previous = planted[planted.len() - 2];
    assert_eq!(
        find(
            &data,
            &pattern,
            last - 1,
            SearchOptions {
                backward: true,
                wrap: false
            }
        ),
        Some(previous..previous + NEEDLE.len())
    );
}

#[test]
fn compare_isolated_changes_in_a_large_buffer() {
    let left = large_buffer();
    let mut right = left.clone();

    // Isolated changes, far apart: a single byte, a run of four, a single byte
    // and two bytes near the end. Each is its own block.
    let changes: [(usize, usize); 4] = [
        (SIZE / 4 + 17, 1),
        (SIZE / 2 + 333, 4),
        (3 * SIZE / 4 + 5, 1),
        (SIZE - 10, 2),
    ];
    for &(offset, len) in &changes {
        for byte in &mut right[offset..offset + len] {
            *byte ^= 0xFF;
        }
    }

    let comparison = compare(&left, &right);
    assert_eq!(comparison.left_len, SIZE);
    assert_eq!(comparison.right_len, SIZE);
    let actual: Vec<(usize, usize)> = comparison
        .blocks
        .iter()
        .map(|block| (block.offset, block.offset_len()))
        .collect();
    assert_eq!(actual, changes.to_vec());
    for (block, &(offset, len)) in comparison.blocks.iter().zip(&changes) {
        assert_eq!(block.left, left[offset..offset + len]);
        assert_eq!(block.right, right[offset..offset + len]);
    }
    let expected_differing: usize = changes.iter().map(|&(_, len)| len).sum();
    assert_eq!(comparison.differing_bytes(), expected_differing);
    assert_eq!(comparison.first_diff(), Some(changes[0].0));
    assert!(comparison.block_at(changes[1].0 + 3).is_some());
    assert!(comparison.block_at(changes[1].0 + 4).is_none());
    assert!(!comparison.identical());
}

#[test]
fn document_edits_in_the_middle_and_near_the_end_undo_exactly() {
    let original = large_buffer();
    let mut doc = Document::from_bytes(original.clone());

    let mid = SIZE / 2;
    let end = SIZE - 4096;

    assert!(doc.overwrite(mid + 123, &[0xA5; 64]));
    assert_eq!(&doc.bytes()[mid + 123..mid + 123 + 64], &[0xA5; 64][..]);

    assert!(doc.insert(mid + 512, &[0x5A; 128]));
    assert_eq!(&doc.bytes()[mid + 512..mid + 512 + 128], &[0x5A; 128][..]);
    assert_eq!(doc.len(), SIZE + 128);

    assert!(doc.delete(mid - 256..mid - 128));
    assert_eq!(doc.len(), SIZE);

    assert!(doc.fill(end..end + 2048, &[0x11, 0x22, 0x33]));
    assert_eq!(
        &doc.bytes()[end..end + 6],
        &[0x11, 0x22, 0x33, 0x11, 0x22, 0x33]
    );

    // Near the end this overwrite runs past the buffer and extends it.
    assert!(doc.overwrite(SIZE - 16, &[0xEE; 32]));
    assert_eq!(doc.len(), SIZE + 16);

    let edited = doc.bytes().to_vec();
    let mut undone = 0;
    while doc.can_undo() {
        doc.undo();
        undone += 1;
    }
    assert_eq!(undone, 5);
    assert_eq!(doc.bytes(), original.as_slice());

    let mut redone = 0;
    while doc.can_redo() {
        doc.redo();
        redone += 1;
    }
    assert_eq!(redone, 5);
    assert_eq!(doc.bytes(), edited.as_slice());
}

#[test]
fn document_open_reads_a_large_file_and_undo_restores_it() {
    let original = large_buffer();
    let path = std::env::temp_dir().join(format!("hexcraft-large-{}.bin", std::process::id()));
    std::fs::write(&path, &original).unwrap();

    let mut doc = Document::open(&path).unwrap();
    assert_eq!(doc.path(), Some(path.as_path()));
    assert_eq!(doc.len(), SIZE);
    assert_eq!(doc.bytes(), original.as_slice());

    let mid = SIZE / 2;
    let end = SIZE - 512;
    assert!(doc.overwrite(mid, &[0xC3; 32]));
    assert!(doc.insert(mid + 64, &[0x3C; 16]));
    assert!(doc.fill(end - 256..end, &[0x7E]));
    assert!(doc.delete(end - 1024..end - 512));

    let mut undone = 0;
    while doc.can_undo() {
        doc.undo();
        undone += 1;
    }
    assert_eq!(undone, 4);
    assert_eq!(doc.bytes(), original.as_slice());

    std::fs::remove_file(&path).unwrap();
}
