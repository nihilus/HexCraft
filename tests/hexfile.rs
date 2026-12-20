//! Tests for Intel HEX and Motorola S-record import and export.
//!
//! The reference text was written by srec_cat 1.64 and GNU objcopy 2.42 from
//! the bytes 0x00..0x27.

use hexcraft::hexfile::{HexFileError, HexImage, MAX_IMAGE_BYTES, RecordFormat, Segment};

fn pattern() -> Vec<u8> {
    (0..40).collect()
}

fn at(address: u32) -> Vec<Segment> {
    vec![Segment {
        address,
        data: pattern(),
    }]
}

/// `srec_cat pat.bin -binary -offset 0x0800FFF0 -execution-start-address=0x08010000 -intel`
const SREC_CAT_IHEX: &str = "\
:020000040800F2
:20FFF000000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F01
:020000040801F1
:080010002021222324252627CC
:0400000508010000EE
:00000001FF
";

/// The same with `-motorola`.
const SREC_CAT_SREC: &str = "\
S0220000687474703A2F2F737265636F72642E736F75726365666F7267652E6E65742F1D
S3250800FFF0000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1FF3
S30D080100102021222324252627BD
S5030002FA
S70508010000F1
";

/// `objcopy -I binary -O ihex --change-addresses=0x1FFF0`: segment records
/// and a CS:IP start address.
const OBJCOPY_SEGMENTED_IHEX: &str = "\
:020000021000EC\r
:10FFF000000102030405060708090A0B0C0D0E0F89\r
:020000022000DC\r
:10000000101112131415161718191A1B1C1D1E1F78\r
:080010002021222324252627CC\r
:040000031000FFF0FA\r
:00000001FF\r
";

/// `objcopy -I binary -O ihex --change-addresses=0x0800FFF0`, start record
/// left out.
const OBJCOPY_IHEX: &str = "\
:020000040800F2
:10FFF000000102030405060708090A0B0C0D0E0F89
:020000040801F1
:10000000101112131415161718191A1B1C1D1E1F78
:080010002021222324252627CC
:00000001FF
";

/// `objcopy -I binary -O srec --change-addresses=0x0800FFF0`, header left out.
const OBJCOPY_SREC: &str = "\
S3150800FFF0000102030405060708090A0B0C0D0E0F7B
S31508010000101112131415161718191A1B1C1D1E1F69
S30D080100102021222324252627BD
S7050800FFF003
";

#[test]
fn reads_intel_hex_with_linear_addresses() {
    let image = HexImage::parse(RecordFormat::IntelHex, SREC_CAT_IHEX.as_bytes()).unwrap();
    assert_eq!(image.segments, at(0x0800_FFF0));
    assert_eq!(image.start, Some(0x0801_0000));
}

#[test]
fn reads_intel_hex_with_segment_addresses() {
    let image = HexImage::parse(RecordFormat::IntelHex, OBJCOPY_SEGMENTED_IHEX.as_bytes()).unwrap();
    assert_eq!(image.segments, at(0x1_FFF0));
    assert_eq!(image.start, Some(0x1_FFF0));
}

#[test]
fn segment_relative_data_wraps_inside_its_segment() {
    let text = ":020000021000EC\n:02FFFF00AABB9B\n:00000001FF\n";
    let image = HexImage::parse(RecordFormat::IntelHex, text.as_bytes()).unwrap();
    assert_eq!(
        image.segments,
        vec![
            Segment {
                address: 0x1_0000,
                data: vec![0xBB]
            },
            Segment {
                address: 0x1_FFFF,
                data: vec![0xAA]
            },
        ]
    );
}

#[test]
fn reads_s_records() {
    let image = HexImage::parse(RecordFormat::SRecord, SREC_CAT_SREC.as_bytes()).unwrap();
    assert_eq!(image.segments, at(0x0800_FFF0));
    assert_eq!(image.start, Some(0x0801_0000));
}

#[test]
fn writes_intel_hex_as_objcopy_does() {
    let image = HexImage {
        segments: at(0x0800_FFF0),
        start: None,
    };
    assert_eq!(image.write(RecordFormat::IntelHex).unwrap(), OBJCOPY_IHEX);
    let started = HexImage {
        start: Some(0x0801_0000),
        ..image
    };
    assert!(
        started
            .write(RecordFormat::IntelHex)
            .unwrap()
            .ends_with(":0400000508010000EE\n:00000001FF\n")
    );
}

#[test]
fn writes_s_records_as_objcopy_does() {
    let image = HexImage {
        segments: at(0x0800_FFF0),
        start: Some(0x0800_FFF0),
    };
    assert_eq!(
        image.write(RecordFormat::SRecord).unwrap(),
        format!("S0030000FC\n{OBJCOPY_SREC}")
    );
}

#[test]
fn s_record_address_width_follows_the_highest_address() {
    for (address, data_type, end_type) in [
        (0x100, "S1", "S9"),
        (0x12_3400, "S2", "S8"),
        (0x0100_0000, "S3", "S7"),
    ] {
        let image = HexImage {
            segments: at(address),
            start: None,
        };
        let text = image.write(RecordFormat::SRecord).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[1].starts_with(data_type), "{text}");
        assert!(lines.last().unwrap().starts_with(end_type), "{text}");
        assert_eq!(
            HexImage::parse(RecordFormat::SRecord, text.as_bytes())
                .unwrap()
                .segments,
            at(address)
        );
    }
}

#[test]
fn detects_the_format_from_the_first_record() {
    assert_eq!(
        RecordFormat::detect(b"\r\n:00000001FF"),
        Some(RecordFormat::IntelHex)
    );
    assert_eq!(
        RecordFormat::detect(b"S0030000FC"),
        Some(RecordFormat::SRecord)
    );
    assert_eq!(RecordFormat::detect(b"plain text"), None);
}

#[test]
fn flatten_fills_the_gaps() {
    let image = HexImage {
        segments: vec![
            Segment {
                address: 0x10,
                data: vec![1, 2],
            },
            Segment {
                address: 0x14,
                data: vec![3],
            },
        ],
        start: None,
    };
    assert_eq!(
        image.flatten(0xFF).unwrap(),
        (0x10, vec![1, 2, 0xFF, 0xFF, 3])
    );
    let empty = HexImage {
        segments: Vec::new(),
        start: None,
    };
    assert_eq!(empty.flatten(0).unwrap(), (0, Vec::new()));
}

#[test]
fn flatten_refuses_a_span_beyond_the_limit() {
    let image = HexImage {
        segments: vec![
            Segment {
                address: 0,
                data: vec![1],
            },
            Segment {
                address: 0xFFFF_0000,
                data: vec![2],
            },
        ],
        start: None,
    };
    assert!(image.segments[1].address as usize > MAX_IMAGE_BYTES);
    assert_eq!(
        image.flatten(0),
        Err(HexFileError::TooLarge { span: 0xFFFF_0001 })
    );
}

#[test]
fn damaged_input_is_refused_with_its_line() {
    let cases: &[(RecordFormat, &str, usize)] = &[
        // Wrong checksum.
        (RecordFormat::IntelHex, ":0100000000FE\n:00000001FF\n", 1),
        // Shorter than its count says.
        (RecordFormat::IntelHex, ":0200000000FE\n", 1),
        (RecordFormat::IntelHex, "\n:01000000\u{e9}0FF\n", 2),
        (RecordFormat::IntelHex, "junk\n", 1),
        (RecordFormat::IntelHex, ":00000009F7\n", 1),
        (RecordFormat::SRecord, "S104000000FC\n", 1),
        (RecordFormat::SRecord, "S1\n", 1),
        (RecordFormat::SRecord, "S4030000FC\n", 1),
        // The count record disagrees with the records seen.
        (RecordFormat::SRecord, "S104000000FB\nS5030002FA\n", 2),
    ];
    for &(format, text, line) in cases {
        match HexImage::parse(format, text.as_bytes()) {
            Err(HexFileError::Record { line: found, .. }) => assert_eq!(found, line, "{text:?}"),
            other => panic!("{text:?}: {other:?}"),
        }
    }
}

#[test]
fn truncated_intel_hex_and_overlaps_are_refused() {
    assert_eq!(
        HexImage::parse(RecordFormat::IntelHex, b":0100000000FF\n"),
        Err(HexFileError::MissingEnd)
    );
    let twice = b":0100100000EF\n:0100100000EF\n:00000001FF\n";
    assert_eq!(
        HexImage::parse(RecordFormat::IntelHex, twice),
        Err(HexFileError::Overlap { address: 0x10 })
    );
    // A later record that runs into an earlier one.
    let into = b":0100110000EE\n:020010000000EE\n:00000001FF\n";
    assert_eq!(
        HexImage::parse(RecordFormat::IntelHex, into),
        Err(HexFileError::Overlap { address: 0x11 })
    );
}

#[test]
fn addresses_past_32_bits_are_refused() {
    let text = b":02000004FFFFFC\n:02FFFF00AABB9B\n:00000001FF\n";
    assert!(matches!(
        HexImage::parse(RecordFormat::IntelHex, text),
        Err(HexFileError::Record { line: 2, .. })
    ));
    let image = HexImage {
        segments: vec![Segment {
            address: u32::MAX,
            data: vec![1, 2],
        }],
        start: None,
    };
    assert!(image.write(RecordFormat::IntelHex).is_err());
}

#[test]
fn tolerant_parse_keeps_good_records_and_reports_damaged_ones() {
    use hexcraft::hexfile::{HexImage, RecordFormat};
    let image = HexImage::from_bytes(0, (0..64).collect());
    for format in [RecordFormat::IntelHex, RecordFormat::SRecord] {
        let text = image.write(format).expect("writes");
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.len() > 2, "{format:?} has several lines");
        // Damage the second line: the rest must still be recovered.
        let mut damaged = Vec::new();
        damaged.push(lines[0].to_string());
        damaged.push(":zz broken".to_string());
        damaged.extend(lines[1..].iter().map(|line| line.to_string()));
        let damaged = damaged.join("\n") + "\n";
        assert!(HexImage::parse(format, damaged.as_bytes()).is_err());
        let recovered = HexImage::parse_tolerant(format, damaged.as_bytes());
        assert_eq!(recovered.warnings.len(), 1, "{format:?}: {recovered:?}");
        assert_eq!(recovered.warnings[0].line, 2);
        assert_eq!(recovered.image.segments.len(), 1);
        assert_eq!(recovered.image.segments[0].data.len(), 64);
        assert!(recovered.has_end || format == RecordFormat::SRecord);

        // A clean file has no warnings.
        let clean = HexImage::parse_tolerant(format, text.as_bytes());
        assert!(clean.is_complete(), "{format:?}: {clean:?}");

        // Truncation never panics.
        for end in 0..damaged.len() {
            let _ = HexImage::parse_tolerant(format, &damaged.as_bytes()[..end]);
        }
    }
}

#[test]
fn s_records_empty_segment_does_not_panic() {
    let img = HexImage {
        segments: vec![Segment {
            address: 0,
            data: vec![],
        }],
        start: None,
    };
    // Must not panic; an empty segment carries no bytes.
    let text = img.write(RecordFormat::SRecord).unwrap();
    let parsed = HexImage::parse(RecordFormat::SRecord, text.as_bytes()).unwrap();
    // Round-trip is empty (or only empty segments).
    assert!(parsed.segments.iter().all(|s| s.data.is_empty()));
}

#[test]
fn parse_truncated_and_corrupted_hex_and_srecord_inputs() {
    // Truncated/garbage inputs must return errors, never panic.
    let cases: &[&[u8]] = &[
        b"",
        b":",
        b":00",
        b":00000001FF", // truncated end record
        b":01000000",   // missing type/checksum
        b":GG00000001",
        b"S",
        b"S1",
        b"S1130000",   // truncated
        b"S1130000ZZ", // bad hex
        b"S9060000FF", // short
        b":020000021200EB\xff",
        b"S1137AF00A0A0D000000000000000020000D6\nS5030004F8\n",
    ];
    for input in cases {
        let _ = HexImage::parse(RecordFormat::IntelHex, input);
        let _ = HexImage::parse(RecordFormat::SRecord, input);
        let _ = HexImage::parse_tolerant(RecordFormat::IntelHex, input);
        let _ = HexImage::parse_tolerant(RecordFormat::SRecord, input);
    }

    // A cut-off Intel HEX with no end record is a clean error.
    let cut = b":0100000001FE\n";
    let err = HexImage::parse(RecordFormat::IntelHex, cut).unwrap_err();
    assert!(matches!(err, HexFileError::MissingEnd));
}
