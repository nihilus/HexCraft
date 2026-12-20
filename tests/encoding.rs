//! Tests for the byte and text encodings.

use hexcraft::encoding::{
    MAX_DETECT_BYTES, ParseError, TextEncoding, base64_decode, base64_encode,
    decode_with_detection, detect, format_hex, parse_hex, parse_hex_pattern, printable_ascii,
    url_decode, url_encode,
};

#[test]
fn hex_roundtrip_with_separators() {
    assert_eq!(parse_hex("DE AD BE EF").unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(parse_hex("deadbeef").unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(parse_hex("0xDE, 0xAD").unwrap(), [0xDE, 0xAD]);
    assert_eq!(format_hex(&[0xDE, 0xAD], true, " "), "DE AD");
    assert_eq!(format_hex(&[0xDE, 0xAD], false, ""), "dead");
}

#[test]
fn hex_errors() {
    assert_eq!(parse_hex(""), Err(ParseError::Empty));
    assert_eq!(parse_hex("   "), Err(ParseError::Empty));
    assert_eq!(parse_hex("ABC"), Err(ParseError::OddDigits(3)));
    assert_eq!(parse_hex("GG"), Err(ParseError::InvalidChar('G')));
}

#[test]
fn wildcard_pattern_masks() {
    let pat = parse_hex_pattern("DE ?? ?F 4?").unwrap();
    assert!(pat[0].matches(0xDE));
    assert!(!pat[0].matches(0xDF));
    assert!(pat[1].matches(0x00) && pat[1].matches(0xFF));
    assert!(pat[2].matches(0x1F) && pat[2].matches(0x2F) && !pat[2].matches(0x1E));
    assert!(pat[3].matches(0x4A) && !pat[3].matches(0x5A));
}

#[test]
fn text_encoding_roundtrips() {
    for encoding in TextEncoding::ALL {
        let text = "Hello, world!";
        assert_eq!(encoding.decode(&encoding.encode(text)), text);
    }
    assert_eq!(
        TextEncoding::Utf16Le.encode("A"),
        vec![b'A', 0],
        "UTF-16LE lays the low byte first"
    );
    assert_eq!(TextEncoding::Utf16Be.encode("A"), vec![0, b'A']);
    assert_eq!(TextEncoding::Latin1.decode(&[0xE9]), "é");
}

#[test]
fn single_byte_code_pages() {
    assert_eq!(
        TextEncoding::Ebcdic.decode(&[0xC8, 0xC5, 0xD3, 0xD3, 0xD6]),
        "HELLO"
    );
    assert_eq!(
        TextEncoding::Ebcdic.encode("HELLO"),
        vec![0xC8, 0xC5, 0xD3, 0xD3, 0xD6]
    );
    assert_eq!(TextEncoding::ExtendedAscii.decode(&[0x82, 0xDB]), "é█");
    assert_eq!(TextEncoding::ExtendedAscii.encode("é█"), vec![0x82, 0xDB]);
    assert_eq!(TextEncoding::Windows1252.decode(&[0x80, 0xE9]), "€é");
    assert_eq!(TextEncoding::Windows1252.encode("€é"), vec![0x80, 0xE9]);
    assert_eq!(TextEncoding::Ebcdic.display_byte(0xC1), 'A');
    assert_eq!(TextEncoding::ExtendedAscii.display_byte(0x01), '.');
}

#[test]
fn iso_8859_15_covers_nordic_letters_and_euro() {
    let bytes = [0xC5, 0xC4, 0xD6];
    assert_eq!(TextEncoding::Latin9.decode(&bytes), "ÅÄÖ");
    assert_eq!(TextEncoding::Latin9.encode("ÅÄÖ"), bytes);
    // Same positions as Latin-1 for the Nordic letters...
    assert_eq!(TextEncoding::Latin1.decode(&bytes), "ÅÄÖ");
    // ...but the euro sign replaces the currency sign at 0xA4.
    assert_eq!(TextEncoding::Latin9.decode(&[0xA4]), "€");
    assert_eq!(TextEncoding::Latin1.decode(&[0xA4]), "¤");
}

#[test]
fn utf16_surrogate_pairs_decode() {
    let bytes = TextEncoding::Utf16Le.encode("😀");
    assert_eq!(TextEncoding::Utf16Le.decode(&bytes), "😀");
}

#[test]
fn base64_known_vectors() {
    assert_eq!(base64_encode(b""), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
    assert_eq!(base64_decode("Zg==").unwrap(), b"f");
    assert!(base64_decode("Z").is_err());
    assert!(base64_decode("Z$==").is_err());
}

#[test]
fn base64_roundtrip_all_lengths() {
    let data: Vec<u8> = (0..=255).collect();
    for len in 0..data.len() {
        let encoded = base64_encode(&data[..len]);
        assert_eq!(base64_decode(&encoded).unwrap(), &data[..len]);
    }
}

#[test]
fn url_roundtrip() {
    let text = "a b+c/é";
    let encoded = url_encode(text);
    assert_eq!(encoded, "a%20b%2Bc%2F%C3%A9");
    assert_eq!(url_decode(&encoded).unwrap(), text.as_bytes());
    assert_eq!(url_decode("a+b").unwrap(), b"a b");
    assert!(url_decode("%zz").is_err());
    assert!(url_decode("%1").is_err());
}

#[test]
fn ascii_column() {
    assert_eq!(printable_ascii(b'A'), 'A');
    assert_eq!(printable_ascii(b' '), ' ');
    assert_eq!(printable_ascii(0), '.');
    assert_eq!(printable_ascii(0xFF), '.');
}

#[test]
fn unicode_in_every_endian_variant() {
    let text = "Aé日😀";
    for encoding in [
        TextEncoding::Utf8,
        TextEncoding::Utf16Le,
        TextEncoding::Utf16Be,
        TextEncoding::Utf32Le,
        TextEncoding::Utf32Be,
    ] {
        let bytes = encoding.encode(text);
        assert_eq!(encoding.decode(&bytes), text, "{}", encoding.label());
    }
    assert_eq!(TextEncoding::Utf32Le.encode("A"), vec![0x41, 0, 0, 0]);
    assert_eq!(TextEncoding::Utf32Be.encode("A"), vec![0, 0, 0, 0x41]);
    // A trailing partial code unit decodes as one replacement, never a panic.
    assert_eq!(TextEncoding::Utf32Le.decode(&[0x41, 0, 0]), "\u{FFFD}");
    assert_eq!(TextEncoding::Utf16Le.decode(&[0x41]), "\u{FFFD}");
}

#[test]
fn display_column_aligns_unicode_sequences() {
    let bytes = TextEncoding::Utf16Le.encode("A😀B");
    let column = TextEncoding::Utf16Le.display_column(&bytes);
    assert_eq!(column.len(), bytes.len());
    assert_eq!(column[0], 'A');
    assert_eq!(column[2], '😀');
    assert_eq!(column[4], '.');
    assert_eq!(column[6], 'B');

    let bytes = TextEncoding::Utf16Be.encode("A😀B");
    let column = TextEncoding::Utf16Be.display_column(&bytes);
    assert_eq!(column[0], 'A');
    assert_eq!(column[2], '😀');
    assert_eq!(column[6], 'B');

    let bytes = TextEncoding::Utf32Le.encode("A日");
    let column = TextEncoding::Utf32Le.display_column(&bytes);
    assert_eq!(column[0], 'A');
    assert_eq!(column[1], '.');
    assert_eq!(column[4], '日');
    let bytes = TextEncoding::Utf32Be.encode("A日");
    let column = TextEncoding::Utf32Be.display_column(&bytes);
    assert_eq!(column[0], 'A');
    assert_eq!(column[4], '日');

    // Every encoding and length: one display character per byte, no panic.
    for encoding in TextEncoding::ALL {
        for len in 0..=9 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(encoding.display_column(&bytes).len(), bytes.len());
        }
    }
}

#[test]
fn display_shows_a_dot_for_bytes_that_are_no_character() {
    let column = |encoding: TextEncoding, bytes: &[u8]| -> String {
        encoding.display_column(bytes).into_iter().collect()
    };
    // A stray byte, a lone continuation byte and a cut-off sequence.
    let utf8 = [0x41, 0xFF, 0x80, 0x42, 0xE2, 0x82];
    assert_eq!(column(TextEncoding::Utf8, &utf8), "A..B..");
    // Lone surrogates.
    assert_eq!(column(TextEncoding::Utf16Le, &[0x00, 0xD8]), "..");
    assert_eq!(column(TextEncoding::Utf16Be, &[0xDC, 0x00]), "..");
    // Beyond the last code point.
    assert_eq!(column(TextEncoding::Utf32Le, &[0xFF; 4]), "....");
    assert_eq!(column(TextEncoding::Utf32Be, &[0xFF; 4]), "....");

    let every_byte: Vec<u8> = (0..=u8::MAX).collect();
    for encoding in TextEncoding::ALL {
        let text = column(encoding, &every_byte);
        assert!(!text.contains(char::REPLACEMENT_CHARACTER), "{encoding:?}");
        for &byte in &every_byte {
            assert_ne!(encoding.display_byte(byte), '\u{FFFD}', "{encoding:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

#[test]
fn detect_empty_input() {
    let detection = detect(b"");
    assert_eq!(detection.encoding, TextEncoding::Utf8);
    assert_eq!(detection.confidence, 0.0);
    assert!(!detection.reasons.is_empty());
    let (text, detection) = decode_with_detection(b"");
    assert_eq!(text, "");
    assert_eq!(detection.confidence, 0.0);
}

#[test]
fn detect_plain_ascii() {
    let detection = detect(b"Hello, world!\nSecond line.\n");
    assert_eq!(detection.encoding, TextEncoding::Utf8);
    assert!(detection.confidence > 0.5, "{detection:?}");
}

#[test]
fn detect_valid_utf8_with_multibyte() {
    let text = "Grüße aus München – 日本語 😀";
    let detection = detect(text.as_bytes());
    assert_eq!(detection.encoding, TextEncoding::Utf8);
    assert!(detection.confidence >= 0.9, "{detection:?}");
    assert!(
        detection
            .reasons
            .iter()
            .any(|reason| reason.contains("UTF-8")),
        "{detection:?}"
    );
}

#[test]
fn detect_prefers_utf8_over_legacy() {
    // Valid UTF-8 wins even where a single-byte page would also decode it.
    let detection = detect("naïve façade – 20€".as_bytes());
    assert_eq!(detection.encoding, TextEncoding::Utf8, "{detection:?}");
}

#[test]
fn detect_byte_order_marks() {
    let cases: [(TextEncoding, &[u8]); 5] = [
        (TextEncoding::Utf8, &[0xEF, 0xBB, 0xBF]),
        (TextEncoding::Utf16Le, &[0xFF, 0xFE]),
        (TextEncoding::Utf16Be, &[0xFE, 0xFF]),
        (TextEncoding::Utf32Le, &[0xFF, 0xFE, 0x00, 0x00]),
        (TextEncoding::Utf32Be, &[0x00, 0x00, 0xFE, 0xFF]),
    ];
    for (encoding, bom) in cases {
        let mut bytes = bom.to_vec();
        bytes.extend_from_slice(&encoding.encode("Hello"));
        let detection = detect(&bytes);
        assert_eq!(detection.encoding, encoding, "{detection:?}");
        assert!(detection.confidence >= 0.9, "{detection:?}");
        assert!(
            detection
                .reasons
                .iter()
                .any(|reason| reason.contains("byte order mark")),
            "{detection:?}"
        );
    }
    // The UTF-32 LE mark starts with the UTF-16 LE mark but is not UTF-16.
    let detection = detect(&[0xFF, 0xFE, 0x00, 0x00, 0x41, 0x00, 0x00, 0x00]);
    assert_eq!(detection.encoding, TextEncoding::Utf32Le, "{detection:?}");
}

#[test]
fn detect_utf16_without_bom() {
    let text = "Hello, UTF-16 without a BOM!";
    for encoding in [TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        let bytes = encoding.encode(text);
        let detection = detect(&bytes);
        assert_eq!(detection.encoding, encoding, "{detection:?}");
        assert!(detection.confidence > 0.5, "{detection:?}");
        assert_eq!(encoding.decode(&bytes), text);
    }
    // A one-byte truncation still leaves recognizable UTF-16.
    let mut bytes = TextEncoding::Utf16Le.encode("Truncated UTF-16 text");
    bytes.pop();
    let detection = detect(&bytes);
    assert_eq!(detection.encoding, TextEncoding::Utf16Le, "{detection:?}");
}

#[test]
fn detect_truncated_utf8() {
    // A cut-off multi-byte sequence at the end is still UTF-8 text.
    let mut bytes = b"hello ".to_vec();
    bytes.extend_from_slice(&[0xE2, 0x82]); // first two bytes of the euro sign
    let detection = detect(&bytes);
    assert_eq!(detection.encoding, TextEncoding::Utf8, "{detection:?}");
    assert!(
        detection
            .reasons
            .iter()
            .any(|reason| reason.contains("truncated")),
        "{detection:?}"
    );

    // Short truncations never panic, whatever is decided.
    for len in 1..=3 {
        let _ = detect(&"😀".as_bytes()[..len]);
        let _ = decode_with_detection(&"日".as_bytes()[..len]);
    }
}

#[test]
fn detect_caps_long_input() {
    let mut bytes = vec![b'a'; MAX_DETECT_BYTES + 1024];
    bytes.extend_from_slice("é".as_bytes());
    let detection = detect(&bytes);
    assert_eq!(detection.encoding, TextEncoding::Utf8, "{detection:?}");
    assert!(
        detection
            .reasons
            .iter()
            .any(|reason| reason.contains("first")),
        "{detection:?}"
    );

    // The cap can cut a multi-byte sequence: that reads as a truncated tail.
    let mut bytes = vec![b'a'; MAX_DETECT_BYTES - 1];
    bytes.extend_from_slice(&[0xC3, 0xA9]);
    let detection = detect(&bytes);
    assert_eq!(detection.encoding, TextEncoding::Utf8, "{detection:?}");
    assert!(
        detection
            .reasons
            .iter()
            .any(|reason| reason.contains("truncated")),
        "{detection:?}"
    );
}

#[test]
fn detect_binary_data() {
    // Every byte value once: the control bytes alone exceed the limit.
    let bytes: Vec<u8> = (0..=255).collect();
    let detection = detect(&bytes);
    assert_eq!(detection.confidence, 0.0, "{detection:?}");
    assert!(
        detection
            .reasons
            .iter()
            .any(|reason| reason.contains("binary")),
        "{detection:?}"
    );

    // An ELF header with a binary payload.
    let mut elf = b"\x7FELF\x02\x01\x01\x00".to_vec();
    elf.extend_from_slice(&[0x00; 32]);
    elf.extend((0..=255u8).cycle().take(256));
    assert_eq!(detect(&elf).confidence, 0.0);

    // All-NUL input is binary, not UTF-16.
    assert_eq!(detect(&[0u8; 64]).confidence, 0.0);
}

#[test]
fn detect_windows1252_text() {
    let text = "“Café” costs 20€ – naïve façade";
    let bytes = TextEncoding::Windows1252.encode(text);
    let detection = detect(&bytes);
    assert_eq!(
        detection.encoding,
        TextEncoding::Windows1252,
        "{detection:?}"
    );
    assert!(detection.confidence > 0.5, "{detection:?}");
    assert!(!detection.reasons.is_empty());
    assert_eq!(TextEncoding::Windows1252.decode(&bytes), text);
}

#[test]
fn detect_latin1_text() {
    let text = "Café à la crème, très naïve";
    let bytes = TextEncoding::Latin1.encode(text);
    let detection = detect(&bytes);
    // Windows-1252 and Latin-1 agree on these bytes; either answer decodes right.
    assert!(
        matches!(
            detection.encoding,
            TextEncoding::Latin1 | TextEncoding::Windows1252
        ),
        "{detection:?}"
    );
    assert_eq!(detection.encoding.decode(&bytes), text);
    assert!(detection.confidence > 0.5, "{detection:?}");
}

#[test]
fn decode_with_detection_roundtrips() {
    let text = "Hello, UTF-16!";
    let bytes = TextEncoding::Utf16Le.encode(text);
    let (decoded, detection) = decode_with_detection(&bytes);
    assert_eq!(decoded, text);
    assert_eq!(detection.encoding, TextEncoding::Utf16Le);

    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice("héllo".as_bytes());
    let (decoded, detection) = decode_with_detection(&bytes);
    assert_eq!(decoded, "héllo", "the BOM is dropped from the text");
    assert_eq!(detection.encoding, TextEncoding::Utf8);

    // Binary input still decodes losslessly as the fallback page.
    let binary: Vec<u8> = (0..=255).collect();
    let (decoded, detection) = decode_with_detection(&binary);
    assert_eq!(detection.confidence, 0.0);
    assert_eq!(decoded.chars().count(), binary.len());
}

#[test]
fn detect_never_panics_on_arbitrary_bytes() {
    // Deterministic pseudo-random data, every length, plus structured patterns.
    let mut state = 0x1234_5678u32;
    for len in 0..=64 {
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect();
        let detection = detect(&bytes);
        assert!((0.0..=1.0).contains(&detection.confidence), "{detection:?}");
        assert!(!detection.reasons.is_empty());
        let _ = decode_with_detection(&bytes);
    }
    for bytes in [
        vec![0u8; 4096],
        vec![0xFFu8; 4096],
        (0..4096).map(|i| i as u8).collect::<Vec<u8>>(),
        vec![0xFF, 0xFE, 0x00],
        vec![0xEF, 0xBB],
    ] {
        let _ = detect(&bytes);
        let _ = decode_with_detection(&bytes);
    }
}

#[test]
fn try_encode_refuses_what_the_code_page_lacks() {
    assert_eq!(TextEncoding::Windows1252.try_encode("€"), Ok(vec![0x80]));
    assert_eq!(
        TextEncoding::Latin1.try_encode("a€"),
        Err(ParseError::Unencodable('€'))
    );
    assert_eq!(
        TextEncoding::Ebcdic.try_encode("€"),
        Err(ParseError::Unencodable('€'))
    );
    assert_eq!(TextEncoding::Utf16Le.try_encode("€"), Ok(vec![0xAC, 0x20]));
}
