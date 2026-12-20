//! Tests for the conversion table built by `HexCraftApp::conversion_rows`
//! (the Conversions dialog): encode and decode rows, labels and malformed
//! input.

use hexcraft::app::{ConversionMode, HexCraftApp};
use hexcraft::encoding::TextEncoding;
use std::collections::HashSet;

fn app(mode: ConversionMode, input: &str) -> HexCraftApp {
    let mut app = HexCraftApp::default();
    app.conversion_mode = mode;
    app.conversion_input = input.to_string();
    app
}

fn rows(mode: ConversionMode, input: &str) -> Vec<(String, String)> {
    app(mode, input).conversion_rows()
}

fn value<'a>(rows: &'a [(String, String)], label: &str) -> &'a str {
    rows.iter()
        .find(|(row_label, _)| row_label == label)
        .map(|(_, value)| value.as_str())
        .unwrap_or_else(|| panic!("missing row {label:?}"))
}

#[test]
fn encode_text_lists_hex_base64_url_and_every_encoding() {
    let rows = rows(ConversionMode::Encode, "Hello");
    assert_eq!(rows.len(), 3 + TextEncoding::ALL.len());
    for encoding in TextEncoding::ALL {
        value(&rows, encoding.label());
    }
    assert_eq!(value(&rows, "Hex"), "48 65 6C 6C 6F");
    assert_eq!(value(&rows, "Base64"), "SGVsbG8=");
    assert_eq!(value(&rows, "URL"), "Hello");
    assert_eq!(
        value(&rows, TextEncoding::Utf16Le.label()),
        "48 00 65 00 6C 00 6C 00 6F 00"
    );
    assert!(
        value(&rows, TextEncoding::Utf32Be.label()).ends_with("00 00 00 6F"),
        "UTF-32BE ends with the last code point"
    );
    // EBCDIC is IBM code page 037: "Hello" is C8 85 93 93 96.
    assert_eq!(value(&rows, TextEncoding::Ebcdic.label()), "C8 85 93 93 96");
}

#[test]
fn encode_non_ascii_text_does_not_panic() {
    let rows = rows(ConversionMode::Encode, "é😀");
    assert_eq!(rows.len(), 3 + TextEncoding::ALL.len());
    for encoding in TextEncoding::ALL {
        value(&rows, encoding.label());
    }
    assert_eq!(value(&rows, "Hex"), "C3 A9 F0 9F 98 80");
    assert_eq!(
        value(&rows, TextEncoding::Utf8.label()),
        "C3 A9 F0 9F 98 80"
    );
}

#[test]
fn decode_ebcdic_bytes_shows_hello() {
    let rows = rows(ConversionMode::Decode, "C8 C5 D3 D3 D6");
    assert_eq!(rows.len(), TextEncoding::ALL.len() + 2);
    assert_eq!(value(&rows, TextEncoding::Ebcdic.label()), "HELLO");
    let utf8 = value(&rows, TextEncoding::Utf8.label());
    assert_ne!(utf8, "HELLO");
    assert!(
        utf8.contains(char::REPLACEMENT_CHARACTER),
        "invalid UTF-8 decodes lossily, got {utf8:?}"
    );
}

#[test]
fn decode_utf16le_bytes_shows_the_text() {
    let rows = rows(ConversionMode::Decode, "48 00 65 00 6C 00 6C 00 6F 00");
    assert_eq!(value(&rows, TextEncoding::Utf16Le.label()), "Hello");
}

#[test]
fn decode_invalid_hex_yields_a_single_error_row() {
    for input in ["ZZ", "ABC", "", "0x"] {
        let rows = rows(ConversionMode::Decode, input);
        assert_eq!(rows.len(), 1, "input {input:?}: {rows:?}");
        assert_eq!(rows[0].0, "Error", "input {input:?}");
    }
}

#[test]
fn row_labels_are_unique_in_every_mode() {
    let cases = [
        (ConversionMode::Encode, ""),
        (ConversionMode::Encode, "Hello"),
        (ConversionMode::Encode, "é😀"),
        (ConversionMode::Decode, ""),
        (ConversionMode::Decode, "C8 C5 D3 D3 D6"),
        (ConversionMode::Decode, "48 00 65 00 6C 00 6C 00 6F 00"),
        (ConversionMode::Decode, "ZZ"),
    ];
    for (mode, input) in cases {
        let rows = rows(mode, input);
        let mut labels = HashSet::new();
        for (label, _) in &rows {
            assert!(
                labels.insert(label.clone()),
                "duplicate label {label:?} for {mode:?} input {input:?}"
            );
        }
    }
}
