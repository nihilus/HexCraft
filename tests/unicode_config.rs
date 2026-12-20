//! Tests for the Unicode configuration surface: byte order marks, BOM-aware
//! text decoding, display grouping and the default view settings.

use hexcraft::app::{ViewSettings, group_indices};
use hexcraft::encoding::TextEncoding;

const UNICODE: [TextEncoding; 5] = [
    TextEncoding::Utf8,
    TextEncoding::Utf16Le,
    TextEncoding::Utf16Be,
    TextEncoding::Utf32Le,
    TextEncoding::Utf32Be,
];

const SINGLE_BYTE: [TextEncoding; 5] = [
    TextEncoding::Latin1,
    TextEncoding::Latin9,
    TextEncoding::Windows1252,
    TextEncoding::ExtendedAscii,
    TextEncoding::Ebcdic,
];

// ----- byte order marks ---------------------------------------------------

#[test]
fn bom_returns_the_standard_bytes() {
    let cases: [(TextEncoding, &[u8]); 5] = [
        (TextEncoding::Utf8, &[0xEF, 0xBB, 0xBF]),
        (TextEncoding::Utf16Le, &[0xFF, 0xFE]),
        (TextEncoding::Utf16Be, &[0xFE, 0xFF]),
        (TextEncoding::Utf32Le, &[0xFF, 0xFE, 0x00, 0x00]),
        (TextEncoding::Utf32Be, &[0x00, 0x00, 0xFE, 0xFF]),
    ];
    for (encoding, expected) in cases {
        assert_eq!(encoding.bom(), Some(expected), "{}", encoding.label());
    }
}

#[test]
fn single_byte_code_pages_have_no_bom() {
    for encoding in SINGLE_BYTE {
        assert_eq!(encoding.bom(), None, "{}", encoding.label());
    }
}

#[test]
fn decode_text_strips_its_own_bom_but_decode_keeps_it() {
    for encoding in UNICODE {
        let bom = encoding.bom().expect("a Unicode encoding has a BOM");
        let mut bytes = bom.to_vec();
        bytes.extend(encoding.encode("Hi"));

        let kept = encoding.decode(&bytes);
        assert!(
            kept.starts_with('\u{FEFF}'),
            "{}: decode keeps the BOM, got {kept:?}",
            encoding.label()
        );
        assert_eq!(
            kept,
            "\u{FEFF}Hi",
            "{}: the BOM is the only thing before the text",
            encoding.label()
        );
        assert_eq!(
            encoding.decode_text(&bytes),
            "Hi",
            "{}: decode_text strips the BOM",
            encoding.label()
        );
    }
}

#[test]
fn decode_text_does_not_strip_a_foreign_bom() {
    // U+FEFF in UTF-16 LE is FF FE, the UTF-16 LE BOM, not the UTF-16 BE one.
    let utf16le_bom = TextEncoding::Utf16Le.bom().unwrap();
    assert_eq!(utf16le_bom, &[0xFF, 0xFE][..]);
    assert_eq!(
        TextEncoding::Utf16Be.decode_text(utf16le_bom),
        "\u{FFFE}",
        "FF FE read as UTF-16 BE is U+FFFE, not a BOM to strip"
    );
    assert_eq!(
        TextEncoding::Utf16Le.decode_text(utf16le_bom),
        "",
        "the same bytes are UTF-16 LE's own BOM, so there they are stripped"
    );

    // FE FF is only stripped where it is the encoding's own BOM.
    let utf16be_bom = TextEncoding::Utf16Be.bom().unwrap();
    assert_eq!(utf16be_bom, &[0xFE, 0xFF][..]);
    assert_eq!(TextEncoding::Utf16Be.decode_text(utf16be_bom), "");
    assert_eq!(TextEncoding::Utf16Le.decode_text(utf16be_bom), "\u{FFFE}");

    // A foreign BOM before real text is decoded as text, not skipped.
    let mut bytes = utf16le_bom.to_vec();
    bytes.extend(TextEncoding::Utf16Be.encode("Hi"));
    assert_eq!(TextEncoding::Utf16Be.decode_text(&bytes), "\u{FFFE}Hi");
}

#[test]
fn utf32le_bom_read_as_utf16le_is_an_ambiguous_prefix_not_a_panic() {
    // The UTF-32 LE BOM (FF FE 00 00) starts with the UTF-16 LE BOM (FF FE),
    // so UTF-16 LE's prefix check matches and decode_text strips only those
    // two bytes, leaving one NUL code unit. decode, which never strips, reads
    // the same four bytes as U+FEFF followed by NUL.
    let utf32le_bom = TextEncoding::Utf32Le.bom().unwrap();
    assert_eq!(utf32le_bom, &[0xFF, 0xFE, 0x00, 0x00][..]);

    assert_eq!(TextEncoding::Utf16Le.decode(utf32le_bom), "\u{FEFF}\0");
    assert_eq!(TextEncoding::Utf16Le.decode_text(utf32le_bom), "\0");

    // Text after the BOM keeps decoding as UTF-16 LE pairs: the ASCII bytes of
    // UTF-32 LE "Hi" are 48 00 00 00 69 00 00 00, so they read as NUL, H, NUL,
    // i, NUL.
    let mut bytes = utf32le_bom.to_vec();
    bytes.extend(TextEncoding::Utf32Le.encode("Hi"));
    assert_eq!(TextEncoding::Utf16Le.decode_text(&bytes), "\0H\0i\0");
}

// ----- display grouping ---------------------------------------------------

fn assert_permutation(indices: &[usize], len: usize) {
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..len).collect::<Vec<_>>(), "not a permutation");
}

#[test]
fn group_indices_is_a_permutation_for_every_group_size() {
    for len in 1..=8 {
        for reversed in [false, true] {
            let indices = group_indices(len, reversed);
            assert_eq!(indices.len(), len);
            assert_permutation(&indices, len);
        }
    }
}

#[test]
fn reversed_group_indices_is_exactly_the_forward_order_reversed() {
    for len in 1..=8 {
        let forward = group_indices(len, false);
        let reversed = group_indices(len, true);
        assert_eq!(forward, (0..len).collect::<Vec<_>>(), "len {len}");
        assert_eq!(
            reversed,
            forward.iter().rev().copied().collect::<Vec<_>>(),
            "len {len}"
        );
    }
}

// ----- view settings ------------------------------------------------------

#[test]
fn view_settings_defaults() {
    let settings = ViewSettings::default();
    assert_eq!(settings.bytes_per_row, 16);
    assert_eq!(settings.group_size, 1);
    assert_eq!(settings.charset, TextEncoding::Utf8);
    assert!(settings.uppercase);
    assert!(settings.show_ascii);
    assert!(!settings.reverse_groups);
}
