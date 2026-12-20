//! Deterministic property tests for search and replace.
//!
//! A tiny inline splitmix64 PRNG drives random haystacks and patterns; every
//! result is checked against an independent brute-force reference rather than
//! against the implementation's own algorithm.

use hexcraft::encoding::TextEncoding;
use hexcraft::search::{Pattern, SearchOptions, find, find_all, replace_all};
use std::ops::Range;

/// splitmix64: deterministic, dependency-free, and good enough to shuffle
/// small byte buffers.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        assert!(bound > 0, "below(0) has no value");
        (self.next_u64() % bound as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn random_haystack(rng: &mut Rng) -> Vec<u8> {
    let len = rng.below(49);
    if rng.below(2) == 0 {
        (0..len).map(|_| rng.byte()).collect()
    } else {
        // A tiny alphabet makes matches, and therefore replacements, common.
        let alphabet = [0x00u8, 0xA5, 0xDE, 0xAD];
        (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect()
    }
}

/// One hex pattern byte: `(value, mask)`, matching `byte & mask == value`.
type HexSpec = Vec<(u8, u8)>;

fn random_hex_spec(rng: &mut Rng) -> HexSpec {
    let len = 1 + rng.below(5);
    (0..len)
        .map(|_| {
            let hi_known = rng.below(4) != 0;
            let lo_known = rng.below(4) != 0;
            let hi = if hi_known { rng.byte() >> 4 } else { 0 };
            let lo = if lo_known { rng.byte() & 0x0F } else { 0 };
            let mask = (if hi_known { 0xF0 } else { 0 }) | (if lo_known { 0x0F } else { 0 });
            (hi << 4 | lo, mask)
        })
        .collect()
}

fn render_hex_spec(spec: &HexSpec) -> String {
    spec.iter()
        .map(|&(value, mask)| match mask {
            0x00 => "??".to_string(),
            0x0F => format!("?{:X}", value & 0x0F),
            0xF0 => format!("{:X}?", value >> 4),
            _ => format!("{value:02X}"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn spec_matches_at(spec: &HexSpec, haystack: &[u8], pos: usize) -> bool {
    pos + spec.len() <= haystack.len()
        && spec
            .iter()
            .zip(&haystack[pos..pos + spec.len()])
            .all(|(&(value, mask), &byte)| byte & mask == value)
}

fn byte_matches_at(haystack: &[u8], needle: &[u8], pos: usize) -> bool {
    !needle.is_empty()
        && pos + needle.len() <= haystack.len()
        && &haystack[pos..pos + needle.len()] == needle
}

fn folded_matches_at(haystack: &[u8], needle: &[u8], pos: usize) -> bool {
    !needle.is_empty()
        && pos + needle.len() <= haystack.len()
        && needle
            .iter()
            .zip(&haystack[pos..pos + needle.len()])
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Every start position where a pattern of `len` bytes matches.
fn match_starts(haystack: &[u8], len: usize, matches: impl Fn(usize) -> bool) -> Vec<usize> {
    if len == 0 || len > haystack.len() {
        return Vec::new();
    }
    (0..=haystack.len() - len)
        .filter(|&pos| matches(pos))
        .collect()
}

/// Non-overlapping, left-to-right hits derived from the full match list.
fn greedy_non_overlapping(starts: &[usize], len: usize) -> Vec<Range<usize>> {
    let mut hits = Vec::new();
    let mut index = 0;
    while index < starts.len() {
        let start = starts[index];
        hits.push(start..start + len);
        index += 1;
        while index < starts.len() && starts[index] < start + len {
            index += 1;
        }
    }
    hits
}

fn naive_find_all(haystack: &[u8], needle: &[u8]) -> Vec<Range<usize>> {
    if needle.is_empty() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut pos = 0;
    while pos + needle.len() <= haystack.len() {
        if &haystack[pos..pos + needle.len()] == needle {
            hits.push(pos..pos + needle.len());
            pos += needle.len();
        } else {
            pos += 1;
        }
    }
    hits
}

/// The documented `find` contract stated independently of the implementation:
/// the nearest match in the search direction, continuing from the other end
/// when `wrap` is set.
fn reference_find(
    starts: &[usize],
    len: usize,
    haystack_len: usize,
    from: usize,
    backward: bool,
    wrap: bool,
) -> Option<Range<usize>> {
    if starts.is_empty() {
        return None;
    }
    let last_start = haystack_len - len;
    let from = from.min(haystack_len);
    let hit = if backward {
        let limit = from.min(last_start);
        starts
            .iter()
            .copied()
            .filter(|&s| s <= limit)
            .max()
            .or_else(|| wrap.then(|| starts.iter().copied().max()).flatten())
    } else {
        starts
            .iter()
            .copied()
            .filter(|&s| s >= from)
            .min()
            .or_else(|| wrap.then(|| starts.iter().copied().min()).flatten())
    };
    hit.map(|start| start..start + len)
}

fn check_find(
    haystack: &[u8],
    pattern: &Pattern,
    starts: &[usize],
    len: usize,
    rng: &mut Rng,
    context: &str,
) {
    let mut froms = vec![
        0,
        1,
        haystack.len().saturating_sub(1),
        haystack.len(),
        haystack.len() + 3,
    ];
    for &start in starts {
        froms.push(start);
        froms.push(start + 1);
        froms.push(start + len);
        froms.push(start.saturating_sub(1));
    }
    for _ in 0..4 {
        froms.push(rng.below(haystack.len() + 4));
    }

    for &from in &froms {
        for (backward, wrap) in [(false, false), (false, true), (true, false), (true, true)] {
            let got = find(haystack, pattern, from, SearchOptions { backward, wrap });
            let want = reference_find(starts, len, haystack.len(), from, backward, wrap);
            assert_eq!(
                got, want,
                "{context}: find(from={from}, backward={backward}, wrap={wrap}) haystack={haystack:02X?}"
            );
            if let Some(hit) = &got {
                assert_eq!(hit.end - hit.start, len, "{context}: hit length");
                assert!(hit.end <= haystack.len(), "{context}: hit past the end");
                assert!(
                    starts.contains(&hit.start),
                    "{context}: find returned {hit:?}, which is not a match"
                );
                if !wrap && backward {
                    assert!(
                        hit.start <= from,
                        "{context}: backward find from {from} returned {hit:?}"
                    );
                }
                if !wrap && !backward {
                    assert!(
                        hit.start >= from,
                        "{context}: forward find from {from} returned {hit:?}"
                    );
                }
            }
            if wrap {
                assert_eq!(
                    got.is_some(),
                    !starts.is_empty(),
                    "{context}: wrap must return a hit exactly when one exists"
                );
            }
        }
    }
}

fn random_text(rng: &mut Rng, alphabet: &[char]) -> String {
    let len = rng.below(6);
    (0..len)
        .map(|_| alphabet[rng.below(alphabet.len())])
        .collect()
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect()
}

const TEXT_ALPHABET: [char; 12] = ['a', 'A', 'b', 'B', 'k', 'K', 's', 'S', '1', ' ', 'ü', '😀'];

#[test]
fn hex_search_matches_a_brute_force_reference() {
    let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);
    for case in 0..300 {
        let haystack = random_haystack(&mut rng);
        let spec = random_hex_spec(&mut rng);
        let rendered = render_hex_spec(&spec);
        let pattern = Pattern::from_hex(&rendered).expect("generated hex pattern parses");
        let starts = match_starts(&haystack, spec.len(), |pos| {
            spec_matches_at(&spec, &haystack, pos)
        });
        let hits = find_all(&haystack, &pattern);

        for hit in &hits {
            assert_eq!(hit.end - hit.start, spec.len(), "case {case}: hit length");
            assert!(hit.end <= haystack.len(), "case {case}: hit past the end");
            assert!(
                spec_matches_at(&spec, &haystack, hit.start),
                "case {case}: {hit:?} does not match the mask semantics of {rendered}"
            );
        }
        for pair in hits.windows(2) {
            assert!(
                pair[0].end <= pair[1].start,
                "case {case}: hits overlap or are unordered: {pair:?}"
            );
        }
        assert_eq!(
            hits,
            greedy_non_overlapping(&starts, spec.len()),
            "case {case}: find_all is not the greedy non-overlapping scan of {rendered}"
        );
        assert_eq!(
            find(&haystack, &pattern, 0, SearchOptions::default()),
            hits.first().cloned(),
            "case {case}: find from 0 is not the first find_all hit"
        );

        for hit in &hits {
            assert_eq!(
                find(&haystack, &pattern, hit.start, SearchOptions::default()).as_ref(),
                Some(hit),
                "case {case}: forward find from a hit start"
            );
            assert_eq!(
                find(
                    &haystack,
                    &pattern,
                    hit.start,
                    SearchOptions {
                        backward: true,
                        wrap: false
                    }
                )
                .as_ref(),
                Some(hit),
                "case {case}: backward find from a hit start"
            );
            if hit.len() > 1 {
                let from = hit.start + 1;
                if let Some(found) = find(&haystack, &pattern, from, SearchOptions::default()) {
                    assert!(
                        found.start >= from,
                        "case {case}: forward search from inside {hit:?} went backwards to {found:?}"
                    );
                }
                if let Some(found) = find(
                    &haystack,
                    &pattern,
                    from,
                    SearchOptions {
                        backward: true,
                        wrap: false,
                    },
                ) {
                    assert!(
                        hit.start <= found.start && found.start <= from,
                        "case {case}: backward search from inside {hit:?} returned {found:?}"
                    );
                }
            }
        }

        check_find(
            &haystack,
            &pattern,
            &starts,
            spec.len(),
            &mut rng,
            &format!("hex case {case} pattern={rendered}"),
        );
    }
}

#[test]
fn text_patterns_match_a_naive_byte_search() {
    let mut rng = Rng::new(0x0BAD_F00D_DEAD_BEEF);
    for case in 0..300 {
        let haystack = random_haystack(&mut rng);
        let text = random_text(&mut rng, &TEXT_ALPHABET);

        for (encoding, needle) in [
            (TextEncoding::Utf8, text.as_bytes().to_vec()),
            (TextEncoding::Utf16Le, utf16le(&text)),
        ] {
            let pattern = Pattern::from_text(text.as_str(), encoding, false);
            assert_eq!(
                find_all(&haystack, &pattern),
                naive_find_all(&haystack, &needle),
                "case {case}: encoding {encoding:?} text={text:?} haystack={haystack:02X?}"
            );
            let starts = match_starts(&haystack, needle.len(), |pos| {
                byte_matches_at(&haystack, &needle, pos)
            });
            check_find(
                &haystack,
                &pattern,
                &starts,
                needle.len(),
                &mut rng,
                &format!("text case {case} encoding {encoding:?} text={text:?}"),
            );
        }
    }
}

#[test]
fn ascii_folding_finds_at_least_the_exact_hits() {
    let mut rng = Rng::new(0xCAFE_BABE_0F0F_1234);
    for case in 0..300 {
        let haystack = random_haystack(&mut rng);
        let text = random_text(&mut rng, &TEXT_ALPHABET);

        for (encoding, needle) in [
            (TextEncoding::Utf8, text.as_bytes().to_vec()),
            (TextEncoding::Utf16Le, utf16le(&text)),
        ] {
            let exact = Pattern::from_text(text.as_str(), encoding, false);
            let folded = Pattern::from_text(text.as_str(), encoding, true);
            let exact_hits = find_all(&haystack, &exact);
            let folded_hits = find_all(&haystack, &folded);

            for hit in &folded_hits {
                assert!(
                    folded_matches_at(&haystack, &needle, hit.start),
                    "case {case}: folded hit {hit:?} does not ASCII-fold match"
                );
            }
            for hit in &exact_hits {
                assert!(
                    folded_hits
                        .iter()
                        .any(|f| f.start <= hit.start && hit.end <= f.end),
                    "case {case}: exact hit {hit:?} is neither found nor covered by \
                     the folded search {folded_hits:?} (text={text:?}, encoding {encoding:?})"
                );
                assert_eq!(
                    find(&haystack, &folded, hit.start, SearchOptions::default()).as_ref(),
                    Some(hit),
                    "case {case}: folded find from an exact hit start"
                );
            }
        }
    }
}

#[test]
fn replace_all_rebuilds_from_its_own_hits() {
    let mut rng = Rng::new(0xFEED_FACE_1234_5678);
    for case in 0..300 {
        let haystack = random_haystack(&mut rng);
        let (pattern, starts, len) = if rng.below(2) == 0 {
            let spec = random_hex_spec(&mut rng);
            let pattern = Pattern::from_hex(&render_hex_spec(&spec)).unwrap();
            let starts = match_starts(&haystack, spec.len(), |pos| {
                spec_matches_at(&spec, &haystack, pos)
            });
            (pattern, starts, spec.len())
        } else {
            let text = random_text(&mut rng, &TEXT_ALPHABET);
            let encoding = if rng.below(2) == 0 {
                TextEncoding::Utf8
            } else {
                TextEncoding::Utf16Le
            };
            let needle = match encoding {
                TextEncoding::Utf8 => text.as_bytes().to_vec(),
                _ => utf16le(&text),
            };
            let case_insensitive = rng.below(2) == 0;
            let pattern = Pattern::from_text(text, encoding, case_insensitive);
            let starts = match_starts(&haystack, needle.len(), |pos| {
                if case_insensitive {
                    folded_matches_at(&haystack, &needle, pos)
                } else {
                    byte_matches_at(&haystack, &needle, pos)
                }
            });
            (pattern, starts, needle.len())
        };
        let replacement: Vec<u8> = (0..rng.below(4)).map(|_| rng.byte()).collect();
        let (out, hits) = replace_all(&haystack, &pattern, &replacement);

        assert_eq!(
            hits,
            find_all(&haystack, &pattern),
            "case {case}: replace_all hit list"
        );
        assert_eq!(
            hits,
            greedy_non_overlapping(&starts, len),
            "case {case}: replace_all hit list is not the greedy scan"
        );
        for hit in &hits {
            assert!(hit.end <= haystack.len(), "case {case}: hit past the end");
            assert_eq!(hit.end - hit.start, len, "case {case}: hit length");
        }
        // Hits are on the original buffer, so they can be replayed as edits.
        assert_eq!(
            out,
            expand_by_scan(&haystack, &hits, &replacement),
            "case {case}: output is not the original with the hits replaced"
        );
        let removed: usize = hits.iter().map(|h| h.end - h.start).sum();
        assert_eq!(
            out.len(),
            haystack.len() - removed + hits.len() * replacement.len(),
            "case {case}: output length"
        );
    }
}

/// Rebuild the replaced buffer by walking the original once and emitting the
/// replacement at each hit start.
fn expand_by_scan(haystack: &[u8], hits: &[Range<usize>], replacement: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0;
    let mut next = 0;
    while pos < haystack.len() {
        if next < hits.len() && hits[next].start == pos {
            out.extend_from_slice(replacement);
            pos = hits[next].end;
            next += 1;
        } else {
            out.push(haystack[pos]);
            pos += 1;
        }
    }
    assert_eq!(next, hits.len(), "a hit was not reached by the scan");
    out
}

#[test]
fn empty_patterns_never_match() {
    let mut rng = Rng::new(0xE0E0_0000_0000_0001);
    for _ in 0..32 {
        let haystack = random_haystack(&mut rng);
        let patterns = [
            Pattern::Hex(Vec::new()),
            Pattern::from_text("", TextEncoding::Utf8, false),
            Pattern::from_text("", TextEncoding::Utf16Le, true),
        ];
        for pattern in &patterns {
            assert!(pattern.is_empty());
            assert_eq!(pattern.len(), None);
            for from in [0, 1, haystack.len(), haystack.len() + 2] {
                for backward in [false, true] {
                    for wrap in [false, true] {
                        assert_eq!(
                            find(&haystack, pattern, from, SearchOptions { backward, wrap }),
                            None,
                            "empty pattern matched at from={from}"
                        );
                    }
                }
            }
            assert_eq!(find_all(&haystack, pattern), Vec::<Range<usize>>::new());
            let (out, hits) = replace_all(&haystack, pattern, b"x");
            assert_eq!(out, haystack);
            assert!(hits.is_empty());
        }
    }
}
