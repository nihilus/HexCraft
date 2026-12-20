//! Deterministic property tests for the byte-editing document model.
//!
//! Every sequence drives a `Document` and a plain `Vec<u8>` model through the
//! same random operations. The model applies the clamping rules the document
//! documents (range ends clamped, an overwrite starting past the end extends,
//! insert offsets clamped) and must agree with the document after each step.
//!
//! Undo and redo are checked against the timeline of every state the model has
//! reached. The document coalesces adjacent overwrites into a single undo step,
//! so how far one undo goes back is an implementation detail; what must hold is
//! that undo lands on a state seen earlier, redo on one seen later, that
//! undoing everything restores the initial buffer and redoing everything
//! restores the newest one.

use std::ops::Range;

use hexcraft::document::Document;

const SEQUENCES: usize = 200;
const STEPS: usize = 40;
const MAX_INITIAL_LEN: usize = 24;

/// xorshift64: tiny, deterministic and dependency-free.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn bytes(&mut self, min_len: usize, max_len: usize) -> Vec<u8> {
        let len = min_len + self.below(max_len - min_len + 1);
        (0..len).map(|_| self.byte()).collect()
    }

    fn range(&mut self, max_end: usize) -> Range<usize> {
        let a = self.below(max_end + 1);
        let b = self.below(max_end + 1);
        a.min(b)..a.max(b)
    }
}

/// Mirrors `Document::replace`: both ends clamp to the current length and a
/// start past the end becomes an insertion at the end.
fn model_replace(model: &mut Vec<u8>, range: Range<usize>, data: &[u8]) -> bool {
    let start = range.start.min(model.len());
    let end = range.end.min(model.len()).max(start);
    if model[start..end] == data[..] {
        return false;
    }
    model.splice(start..end, data.iter().copied());
    true
}

fn model_overwrite(model: &mut Vec<u8>, offset: usize, data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let end = offset.saturating_add(data.len()).min(model.len());
    model_replace(model, offset..end, data)
}

fn model_fill(model: &mut Vec<u8>, range: Range<usize>, pattern: &[u8]) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let start = range.start.min(model.len());
    let end = range.end.min(model.len()).max(start);
    if start == end {
        return false;
    }
    let data: Vec<u8> = (start..end)
        .map(|i| pattern[(i - start) % pattern.len()])
        .collect();
    model_replace(model, start..end, &data)
}

fn model_replace_many(model: &mut Vec<u8>, edits: &[(Range<usize>, Vec<u8>)]) -> bool {
    let mut sorted: Vec<&(Range<usize>, Vec<u8>)> = edits.iter().collect();
    sorted.sort_by_key(|(range, _)| range.start);

    let mut changed = false;
    // Back to front, as documented, so earlier offsets stay valid.
    for (range, data) in sorted.iter().rev() {
        let start = range.start.min(model.len());
        let end = range.end.min(model.len()).max(start);
        if model[start..end] == data[..] {
            continue;
        }
        model.splice(start..end, data.iter().copied());
        changed = true;
    }
    changed
}

/// The current buffer plus every state it has reached, so undo and redo can be
/// checked without predicting how the document groups edits.
struct Model {
    bytes: Vec<u8>,
    timeline: Vec<Vec<u8>>,
    /// Index in `timeline` of the current state.
    pos: usize,
}

impl Model {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            timeline: vec![bytes.clone()],
            bytes,
            pos: 0,
        }
    }

    /// Keep the state after a forward edit, dropping any redo branch.
    fn record(&mut self) {
        self.timeline.truncate(self.pos + 1);
        self.timeline.push(self.bytes.clone());
        self.pos = self.timeline.len() - 1;
    }

    /// Move to the newest earlier timeline state equal to `bytes`.
    fn undo_to(&mut self, bytes: &[u8]) -> bool {
        match (0..self.pos).rev().find(|&i| self.timeline[i] == bytes) {
            Some(i) => {
                self.pos = i;
                self.bytes = bytes.to_vec();
                true
            }
            None => false,
        }
    }

    /// Move to the oldest later timeline state equal to `bytes`.
    fn redo_to(&mut self, bytes: &[u8]) -> bool {
        match (self.pos + 1..self.timeline.len()).find(|&i| self.timeline[i] == bytes) {
            Some(i) => {
                self.pos = i;
                self.bytes = bytes.to_vec();
                true
            }
            None => false,
        }
    }
}

#[derive(Debug)]
enum Op {
    Overwrite {
        offset: usize,
        data: Vec<u8>,
    },
    Insert {
        offset: usize,
        data: Vec<u8>,
    },
    Delete {
        range: Range<usize>,
    },
    Fill {
        range: Range<usize>,
        pattern: Vec<u8>,
    },
    Replace {
        range: Range<usize>,
        data: Vec<u8>,
    },
    ReplaceMany {
        edits: Vec<(Range<usize>, Vec<u8>)>,
    },
    Undo,
    Redo,
}

fn random_edits(rng: &mut Rng, len: usize) -> Vec<(Range<usize>, Vec<u8>)> {
    let count = 1 + rng.below(3);
    let mut ranges: Vec<Range<usize>> = (0..count)
        .map(|_| {
            let start = rng.below(len + 1);
            start..start + rng.below(6)
        })
        .collect();
    ranges.sort_by_key(|range| range.start);

    let mut edits = Vec::new();
    let mut prev_end = 0;
    for range in ranges {
        if range.start < prev_end {
            continue;
        }
        prev_end = range.end;
        edits.push((range, rng.bytes(0, 4)));
    }
    if edits.is_empty() {
        let start = rng.below(len + 1);
        edits.push((start..start + rng.below(6), rng.bytes(0, 4)));
    }
    edits
}

fn random_op(rng: &mut Rng, len: usize) -> Op {
    match rng.below(8) {
        0 => Op::Overwrite {
            offset: rng.below(len + 9),
            data: rng.bytes(1, 5),
        },
        1 => Op::Insert {
            offset: rng.below(len + 5),
            data: rng.bytes(1, 4),
        },
        2 => Op::Delete {
            range: rng.range(len + 4),
        },
        3 => Op::Fill {
            range: rng.range(len + 4),
            pattern: rng.bytes(1, 4),
        },
        4 => Op::Replace {
            range: rng.range(len + 4),
            data: rng.bytes(0, 4),
        },
        5 => Op::ReplaceMany {
            edits: random_edits(rng, len),
        },
        6 => Op::Undo,
        _ => Op::Redo,
    }
}

#[test]
fn random_sequences_match_the_model_and_roundtrip_through_history() {
    for seed in 0..SEQUENCES {
        let mut rng =
            Rng::new(0x9E37_79B9_7F4A_7C15 ^ (seed as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let initial = rng.bytes(0, MAX_INITIAL_LEN);
        let mut doc = Document::from_bytes(initial.clone());
        let mut model = Model::new(initial.clone());

        for step in 0..STEPS {
            let op = random_op(&mut rng, doc.len());
            let op_debug = format!("{op:?}");

            match &op {
                Op::Overwrite { offset, data } => {
                    let changed = doc.overwrite(*offset, data);
                    let changed_model = model_overwrite(&mut model.bytes, *offset, data);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: overwrite return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::Insert { offset, data } => {
                    let changed = doc.insert(*offset, data);
                    let changed_model = model_replace(&mut model.bytes, *offset..*offset, data);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: insert return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::Delete { range } => {
                    let changed = doc.delete(range.clone());
                    let changed_model = model_replace(&mut model.bytes, range.clone(), &[]);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: delete return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::Fill { range, pattern } => {
                    let changed = doc.fill(range.clone(), pattern);
                    let changed_model = model_fill(&mut model.bytes, range.clone(), pattern);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: fill return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::Replace { range, data } => {
                    let changed = doc.replace(range.clone(), data);
                    let changed_model = model_replace(&mut model.bytes, range.clone(), data);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: replace return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::ReplaceMany { edits } => {
                    let changed = doc.replace_many(edits);
                    let changed_model = model_replace_many(&mut model.bytes, edits);
                    assert_eq!(
                        changed, changed_model,
                        "seed {seed} step {step}: replace_many return value differs: {op_debug}"
                    );
                    if changed {
                        model.record();
                    }
                }
                Op::Undo => {
                    if doc.undo().is_some() {
                        assert!(
                            model.undo_to(doc.bytes()),
                            "seed {seed} step {step}: undo produced a state the model never saw: {op_debug}"
                        );
                    }
                }
                Op::Redo => {
                    if doc.redo().is_some() {
                        assert!(
                            model.redo_to(doc.bytes()),
                            "seed {seed} step {step}: redo produced a state the model never saw: {op_debug}"
                        );
                    }
                }
            }

            assert_eq!(
                doc.bytes(),
                model.bytes.as_slice(),
                "seed {seed} step {step}: document diverged from model after {op_debug}"
            );
        }

        // A sequence may stop after some undos, so first redo back to the
        // newest state: redoing everything can only reach that state.
        while doc.redo().is_some() {
            assert!(
                model.redo_to(doc.bytes()),
                "seed {seed}: redo produced a state the model never saw"
            );
        }
        assert_eq!(
            doc.bytes(),
            model.timeline.last().unwrap().as_slice(),
            "seed {seed}: redoing everything did not reach the newest state"
        );
        let newest = doc.bytes().to_vec();

        while doc.undo().is_some() {
            assert!(
                model.undo_to(doc.bytes()),
                "seed {seed}: undo produced a state the model never saw"
            );
        }
        assert_eq!(
            doc.bytes(),
            initial.as_slice(),
            "seed {seed}: undoing everything did not restore the initial buffer"
        );

        while doc.redo().is_some() {
            assert!(
                model.redo_to(doc.bytes()),
                "seed {seed}: redo produced a state the model never saw"
            );
        }
        assert_eq!(
            doc.bytes(),
            newest.as_slice(),
            "seed {seed}: redoing everything did not restore the final buffer"
        );
    }
}
