//! Exhaustive tests over every byte for the single-byte code pages, plus
//! roundtrip and malformed-input tests for the multi-byte UTF encodings.

use hexcraft::encoding::TextEncoding;

const SINGLE_BYTE: [TextEncoding; 5] = [
    TextEncoding::Latin1,
    TextEncoding::Latin9,
    TextEncoding::Windows1252,
    TextEncoding::ExtendedAscii,
    TextEncoding::Ebcdic,
];

const MULTI_BYTE: [TextEncoding; 3] = [
    TextEncoding::Utf8,
    TextEncoding::Utf16Le,
    TextEncoding::Utf16Be,
];

/// Every byte decodes to exactly one character, and re-encoding that
/// character decodes back to it. Duplicate table entries (EBCDIC has many)
/// mean the byte itself need not come back, only the character.
#[test]
fn every_byte_is_one_character_and_reencodes_to_it() {
    for encoding in SINGLE_BYTE {
        assert!(
            encoding.is_single_byte(),
            "{encoding:?} should be single-byte"
        );
        for byte in 0..=u8::MAX {
            let text = encoding.decode(&[byte]);
            let mut chars = text.chars();
            let c = match chars.next() {
                Some(c) => c,
                None => panic!("{encoding:?} byte {byte:#04x} decoded to no character"),
            };
            assert!(
                chars.next().is_none(),
                "{encoding:?} byte {byte:#04x} decoded to more than one character: {text:?}"
            );

            let encoded = encoding.encode(&c.to_string());
            assert_eq!(
                encoded.len(),
                1,
                "{encoding:?} character {c:?} from byte {byte:#04x} encoded to {encoded:?}"
            );
            assert_eq!(
                encoding.decode(&encoded),
                text,
                "{encoding:?} byte {byte:#04x}: encode(decode(byte)) must decode to {c:?}"
            );
        }
    }
}

#[test]
fn known_anchors_per_code_page() {
    let cases: &[(TextEncoding, u8, char)] = &[
        (TextEncoding::Latin1, 0xE9, 'é'),
        (TextEncoding::Latin9, 0xA4, '€'),
        (TextEncoding::Latin9, 0xC5, 'Å'),
        (TextEncoding::Latin9, 0xC4, 'Ä'),
        (TextEncoding::Latin9, 0xD6, 'Ö'),
        (TextEncoding::Windows1252, 0x80, '€'),
        (TextEncoding::Windows1252, 0xE9, 'é'),
        (TextEncoding::Windows1252, 0x9F, 'Ÿ'),
        (TextEncoding::ExtendedAscii, 0x80, 'Ç'),
        (TextEncoding::ExtendedAscii, 0x82, 'é'),
        (TextEncoding::ExtendedAscii, 0xDB, '█'),
        (TextEncoding::Ebcdic, 0xC1, 'A'),
        (TextEncoding::Ebcdic, 0xF0, '0'),
        (TextEncoding::Ebcdic, 0x40, ' '),
    ];
    for &(encoding, byte, c) in cases {
        assert_eq!(
            encoding.decode(&[byte]),
            c.to_string(),
            "{encoding:?} byte {byte:#04x}"
        );
        assert_eq!(
            encoding.encode(&c.to_string()),
            vec![byte],
            "{encoding:?} character {c:?}"
        );
    }
}

#[test]
fn multi_byte_encodings_roundtrip_mixed_text() {
    // ASCII, accents, CJK and an emoji (a UTF-16 surrogate pair).
    let text = "Hello, café – 日本語 😀";
    for encoding in MULTI_BYTE {
        let encoded = encoding.encode(text);
        assert_eq!(encoding.decode(&encoded), text, "{encoding:?}");
    }
}

#[test]
fn utf16_truncated_and_unpaired_input_never_panics() {
    for encoding in [TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        let mut odd = encoding.encode("AB");
        assert_eq!(odd.len(), 4);
        odd.pop();
        assert_eq!(
            encoding.decode(&odd),
            "A\u{FFFD}",
            "{encoding:?} odd-length input keeps the complete unit and replaces the rest"
        );
        assert_eq!(encoding.decode(&[0xFF]), "\u{FFFD}", "{encoding:?}");

        let lone_surrogate = match encoding {
            TextEncoding::Utf16Le => [0x00, 0xD8],
            _ => [0xD8, 0x00],
        };
        assert_eq!(
            encoding.decode(&lone_surrogate),
            "\u{FFFD}",
            "{encoding:?} unpaired surrogate"
        );
    }
}

#[test]
fn display_byte_never_returns_a_control_character() {
    for encoding in TextEncoding::ALL {
        for byte in 0..=u8::MAX {
            let shown = encoding.display_byte(byte);
            assert!(
                !shown.is_control(),
                "{encoding:?} byte {byte:#04x} displayed as control character {shown:?}"
            );
        }
    }
}
