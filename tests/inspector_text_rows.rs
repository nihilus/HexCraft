//! Text-preview rows of the data inspector: one row per TextEncoding label.

use hexcraft::encoding::TextEncoding;
use hexcraft::inspector::{InspectorRow, inspect};

fn all_labels() -> Vec<&'static str> {
    TextEncoding::ALL
        .iter()
        .map(|encoding| encoding.label())
        .collect()
}

fn encoding_rows(rows: &[InspectorRow]) -> Vec<&InspectorRow> {
    rows.iter()
        .filter(|row| TextEncoding::ALL.iter().any(|e| e.label() == row.label))
        .collect()
}

fn count_label(rows: &[InspectorRow], label: &str) -> usize {
    rows.iter().filter(|row| row.label == label).count()
}

fn value<'a>(rows: &'a [InspectorRow], label: &str) -> &'a str {
    rows.iter()
        .find(|row| row.label == label)
        .map(|row| row.value.as_str())
        .unwrap_or_else(|| panic!("no {label} row in {rows:?}"))
}

/// The text a `{:?}`-formatted preview stands for, with its escapes undone.
fn text_of(preview: &str) -> String {
    assert!(
        preview.starts_with('"') && preview.ends_with('"') && preview.len() >= 2,
        "not a quoted preview: {preview}"
    );
    let mut out = String::new();
    let mut chars = preview[1..preview.len() - 1].chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next().expect("dangling escape") {
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'u' => {
                assert_eq!(chars.next(), Some('{'), "malformed \\u escape in {preview}");
                let mut hex = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(digit) => hex.push(digit),
                        None => panic!("unterminated \\u escape in {preview}"),
                    }
                }
                let code = u32::from_str_radix(&hex, 16).expect("bad hex in \\u escape");
                out.push(char::from_u32(code).expect("invalid scalar in \\u escape"));
            }
            other => panic!("unexpected escape \\{other} in {preview}"),
        }
    }
    out
}

/// Deterministic bytes that mix printable ASCII, quotes, backslashes, NULs and
/// multi-byte starters.
fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
        .collect()
}

#[test]
fn one_text_row_per_encoding_label() {
    let expected = all_labels();
    for len in [1, 2, 3, 4, 8, 16] {
        let rows = inspect(&pattern_bytes(len));
        for label in &expected {
            assert_eq!(
                count_label(&rows, label),
                1,
                "length {len}, label {label}: {rows:?}"
            );
        }
        let mut seen: Vec<&str> = encoding_rows(&rows).iter().map(|row| row.label).collect();
        seen.sort_unstable();
        seen.dedup();
        let mut wanted = expected.clone();
        wanted.sort_unstable();
        assert_eq!(seen, wanted, "length {len}");
    }
}

#[test]
fn utf16_preview_follows_byte_order() {
    let rows = inspect(&[b'H', 0x00, b'i', 0x00]);
    assert!(value(&rows, "UTF-16 LE").contains("Hi"), "{rows:?}");
    assert!(!value(&rows, "UTF-16 BE").contains("Hi"), "{rows:?}");
}

#[test]
fn ebcdic_preview_decodes_cp037() {
    let rows = inspect(&[0xC8, 0xC5, 0xD3, 0xD3, 0xD6]);
    assert!(value(&rows, "EBCDIC (CP037)").contains("HELLO"), "{rows:?}");
}

#[test]
fn utf32_preview_follows_byte_order() {
    // U+65E5 (日) in little-endian UTF-32.
    let rows = inspect(&[0xE5, 0x65, 0x00, 0x00]);
    assert!(value(&rows, "UTF-32 LE").contains('日'), "{rows:?}");
    assert!(!value(&rows, "UTF-32 BE").contains('日'), "{rows:?}");
}

#[test]
fn previews_are_quoted_clean_and_at_most_32_characters() {
    for len in 0..=32 {
        for row in encoding_rows(&inspect(&pattern_bytes(len))) {
            let preview = &row.value;
            assert!(
                preview.starts_with('"') && preview.ends_with('"') && preview.len() >= 2,
                "{}: unquoted preview {preview}",
                row.label
            );
            for c in preview.chars() {
                assert!(
                    !c.is_control(),
                    "{}: raw control character {c:?} in {preview}",
                    row.label
                );
            }
            let text = text_of(preview);
            assert!(
                text.chars().count() <= 32,
                "{}: {} characters in {preview}",
                row.label,
                text.chars().count()
            );
        }
    }
}

#[test]
fn preview_truncates_to_the_first_32_characters() {
    let bytes: Vec<u8> = (0..40u8).map(|i| b'A' + i % 26).collect();
    let rows = inspect(&bytes);
    let expected: String = bytes[..32].iter().map(|&b| b as char).collect();
    assert_eq!(text_of(value(&rows, "Latin-1 (ISO-8859-1)")), expected);

    // 40 UTF-16LE code units are 40 characters before truncation.
    let utf16: Vec<u8> = (0..40).flat_map(|_| [b'x', 0x00]).collect();
    let rows = inspect(&utf16);
    assert_eq!(text_of(value(&rows, "UTF-16 LE")), "x".repeat(32));
}

#[test]
fn every_text_row_appears_for_any_nonempty_input() {
    let labels = all_labels();
    let tricky: &[&[u8]] = &[
        &[0xE6],             // lone 3-byte UTF-8 lead
        &[0xE6, 0x97],       // truncated UTF-8
        &[0xE6, 0x97, 0xA5], // 日 in UTF-8
        &[0xF0, 0x9F],       // truncated 4-byte UTF-8
        &[0xD8, 0x00],       // lone UTF-16 high surrogate, LE
        &[0x00, 0xD8],       // lone UTF-16 high surrogate, BE
        &[0xE5, 0x65],       // half a UTF-32 code unit
        &[0xE5, 0x65, 0x00], // three quarters of a UTF-32 code unit
        &[0xFF],
    ];
    for bytes in tricky {
        let rows = inspect(bytes);
        for label in &labels {
            assert_eq!(count_label(&rows, label), 1, "{bytes:02X?}, label {label}");
        }
    }
    for len in 1..=32 {
        let rows = inspect(&pattern_bytes(len));
        for label in &labels {
            assert_eq!(count_label(&rows, label), 1, "length {len}, label {label}");
        }
    }
}

#[test]
fn no_duplicate_labels_for_inputs_up_to_32_bytes() {
    for len in 0..=32 {
        let rows = inspect(&pattern_bytes(len));
        let mut labels: Vec<&str> = rows.iter().map(|row| row.label).collect();
        labels.sort_unstable();
        let mut unique = labels.clone();
        unique.dedup();
        assert_eq!(labels, unique, "length {len}: duplicate row label");
    }
}
