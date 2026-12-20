//! Unicode matrix tests across every supported encoding and byte order:
//! exact roundtrips, single-byte code page coverage, byte-order swaps,
//! truncated prefixes and the ASCII display column.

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

/// Deterministic xorshift64 so the random-text case is reproducible.
struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// `count` Unicode scalar values drawn from a fixed seed. Surrogates and
/// values above U+10FFFF are skipped, never inserted.
fn random_scalar_text(count: usize) -> String {
    let mut rng = XorShift64(0x9E37_79B9_7F4A_7C15);
    let mut text = String::new();
    let mut scalars = 0;
    while scalars < count {
        let value = (rng.next() % 0x11_0000) as u32;
        if let Some(c) = char::from_u32(value) {
            text.push(c);
            scalars += 1;
        }
    }
    text
}

fn sample_texts() -> Vec<String> {
    [
        "",
        "A",
        "é",
        "日本語",
        "😀",
        "a😀b",
        "A\0B",
        "line\nbreak",
        "bom\u{FEFF}inside",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain([random_scalar_text(200)])
    .collect()
}

/// The characters a code page can represent, taken from its decoder alone.
fn page_characters(encoding: TextEncoding) -> Vec<char> {
    (0..=u8::MAX)
        .map(|byte| {
            encoding
                .decode(&[byte])
                .chars()
                .next()
                .expect("a single-byte encoding decodes one byte to one character")
        })
        .collect()
}

#[test]
fn encoding_groups_cover_every_supported_encoding() {
    for encoding in TextEncoding::ALL {
        assert!(
            UNICODE.contains(&encoding) || SINGLE_BYTE.contains(&encoding),
            "{} is missing from the matrix",
            encoding.label()
        );
    }
}

#[test]
fn random_text_is_deterministic_and_scalar_only() {
    let first = random_scalar_text(200);
    assert_eq!(first, random_scalar_text(200), "same seed, same text");
    assert_eq!(first.chars().count(), 200);
    assert!(
        first
            .chars()
            .all(|c| !(0xD800..=0xDFFF).contains(&(c as u32)))
    );
}

#[test]
fn unicode_encodings_roundtrip_exactly() {
    let texts = sample_texts();
    for encoding in UNICODE {
        for text in &texts {
            let encoded = encoding.encode(text);
            assert_eq!(
                encoding.decode(&encoded),
                *text,
                "{} on {text:?}",
                encoding.label()
            );
        }
    }
}

#[test]
fn single_byte_pages_roundtrip_known_characters_and_reject_the_rest() {
    let mut candidates: Vec<char> = (0..=0x2FFu32).filter_map(char::from_u32).collect();
    candidates.extend([
        '日',
        '語',
        '😀',
        '€',
        '█',
        'Ω',
        'ā',
        '\u{FEFF}',
        '\u{FFFD}',
        '\u{10FFFF}',
    ]);

    for encoding in SINGLE_BYTE {
        let page = page_characters(encoding);
        for &c in &candidates {
            let encoded = encoding.encode(&c.to_string());
            if page.contains(&c) {
                assert_eq!(
                    encoding.decode(&encoded),
                    c.to_string(),
                    "{} should roundtrip {c:?}",
                    encoding.label()
                );
            } else {
                assert_eq!(
                    encoded,
                    vec![b'?'],
                    "{} should encode {c:?} as '?'",
                    encoding.label()
                );
            }
        }

        let sample: String = "Aé €█Ω\n\0z日"
            .chars()
            .filter(|c| page.contains(c))
            .collect();
        assert_eq!(
            encoding.decode(&encoding.encode(&sample)),
            sample,
            "{} on a mixed sample",
            encoding.label()
        );
    }
}

#[test]
fn byte_order_swap_changes_non_ascii_text_without_panicking() {
    let text = "é日本語😀";
    for (le, be) in [
        (TextEncoding::Utf16Le, TextEncoding::Utf16Be),
        (TextEncoding::Utf32Le, TextEncoding::Utf32Be),
    ] {
        let read_le_as_be = be.decode(&le.encode(text));
        let read_be_as_le = le.decode(&be.encode(text));
        assert_ne!(
            read_le_as_be,
            text,
            "{} bytes read as {}",
            le.label(),
            be.label()
        );
        assert_ne!(
            read_be_as_le,
            text,
            "{} bytes read as {}",
            be.label(),
            le.label()
        );
    }
}

fn truncation_sample(encoding: TextEncoding) -> String {
    let base = "Aé日😀\u{FEFF}\0\nz";
    if encoding.is_single_byte() {
        let page = page_characters(encoding);
        base.chars().filter(|c| page.contains(c)).collect()
    } else {
        base.to_string()
    }
}

#[test]
fn every_truncated_prefix_decodes_without_panic() {
    for encoding in TextEncoding::ALL {
        let text = truncation_sample(encoding);
        let bytes = encoding.encode(&text);
        for len in 0..=bytes.len() {
            let decoded = encoding.decode(&bytes[..len]);
            let complete = decoded.trim_end_matches(char::REPLACEMENT_CHARACTER);
            assert!(
                text.starts_with(complete),
                "{}: {len}-byte prefix decoded to {decoded:?}, not a prefix of {text:?}",
                encoding.label()
            );
        }
    }
}

#[test]
fn display_column_has_one_entry_per_byte_for_every_prefix() {
    for encoding in TextEncoding::ALL {
        let mut data = encoding.encode("Aé日😀\u{FEFF}\0\n");
        data.extend(0..=u8::MAX);
        for len in 0..=data.len() {
            let column = encoding.display_column(&data[..len]);
            assert_eq!(column.len(), len, "{} at prefix {len}", encoding.label());
        }
    }
}
