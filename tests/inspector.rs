//! Tests for the data inspector.

use hexcraft::inspector::{
    InspectorRow, Interpretation, InterpretationKind, format_unix_time, inspect, interpret_at,
    interpretations,
};

fn value<'a>(rows: &'a [InspectorRow], label: &str) -> &'a str {
    rows.iter()
        .find(|row| row.label == label)
        .map(|row| row.value.as_str())
        .unwrap_or_else(|| panic!("no {label} row in {rows:?}"))
}

fn interpretation<'a>(rows: &'a [Interpretation], label: &str) -> &'a Interpretation {
    rows.iter()
        .find(|row| row.label == label)
        .unwrap_or_else(|| panic!("no {label} row in {rows:?}"))
}

fn row_value<'a>(rows: &'a [Interpretation], label: &str) -> &'a str {
    interpretation(rows, label).value.as_str()
}

#[test]
fn empty_input_has_no_rows() {
    assert!(inspect(&[]).is_empty());
    assert!(interpretations(&[]).is_empty());
}

#[test]
fn single_byte_interpretations() {
    let rows = inspect(&[0xFF]);
    assert_eq!(value(&rows, "uint8"), "255");
    assert_eq!(value(&rows, "int8"), "-1");
    assert_eq!(value(&rows, "binary"), "11111111");

    let rows = interpretations(&[0x80]);
    assert_eq!(row_value(&rows, "uint8"), "128");
    assert_eq!(row_value(&rows, "int8"), "-128");
}

#[test]
fn endianness_of_16_and_32_bit_values() {
    let rows = inspect(&[0x01, 0x00, 0x00, 0x00]);
    assert_eq!(value(&rows, "uint16 LE"), "1");
    assert_eq!(value(&rows, "uint16 BE"), "256");
    assert_eq!(value(&rows, "uint32 LE"), "1");
    assert_eq!(value(&rows, "uint32 BE"), "16777216");
    assert_eq!(value(&rows, "int32 LE"), "1");
}

#[test]
fn every_integer_width_follows_endianness() {
    let rows = interpretations(&[0x01, 0x00, 0x00, 0x00]);
    assert_eq!(row_value(&rows, "uint16 LE"), "1");
    assert_eq!(row_value(&rows, "uint16 BE"), "256");
    assert_eq!(row_value(&rows, "uint32 LE"), "1");
    assert_eq!(row_value(&rows, "uint32 BE"), "16777216");
    assert_eq!(row_value(&rows, "int32 LE"), "1");

    let rows = interpretations(&[0xFF; 4]);
    assert_eq!(row_value(&rows, "int32 LE"), "-1");
    assert_eq!(row_value(&rows, "uint32 LE"), "4294967295");

    let rows = interpretations(&[0xFF; 8]);
    assert_eq!(row_value(&rows, "int64 LE"), "-1");
    assert_eq!(row_value(&rows, "uint64 LE"), "18446744073709551615");
    assert_eq!(row_value(&rows, "uint64 BE"), "18446744073709551615");
}

#[test]
fn float32_and_float64() {
    let rows = inspect(&[0x00, 0x00, 0x80, 0x3F]);
    assert_eq!(value(&rows, "float32 LE"), "1");
    assert_ne!(value(&rows, "float32 BE"), "1");
    let rows = inspect(&[0, 0, 0, 0, 0, 0, 0xF0, 0x3F]);
    assert_eq!(value(&rows, "float64 LE"), "1");
}

#[test]
fn interpretation_float_rows_match_bits() {
    let rows = interpretations(&1.0f32.to_le_bytes());
    assert_eq!(row_value(&rows, "float32 LE"), "1");
    assert_ne!(row_value(&rows, "float32 BE"), "1");
    let rows = interpretations(&(-2.5f64).to_le_bytes());
    assert_eq!(row_value(&rows, "float64 LE"), "-2.5");
}

#[test]
fn unix_time_formatting() {
    assert_eq!(format_unix_time(0), "1970-01-01 00:00:00 UTC");
    assert_eq!(format_unix_time(1_700_000_000), "2023-11-14 22:13:20 UTC");
    assert_eq!(format_unix_time(-86_400), "1969-12-31 00:00:00 UTC");
    assert!(format_unix_time(i64::MAX).starts_with("out of range"));
}

#[test]
fn windows_filetime() {
    // 2000-01-01 00:00:00 UTC as FILETIME.
    let filetime: u64 = (946_684_800 + 11_644_473_600) * 10_000_000;
    let rows = inspect(&filetime.to_le_bytes());
    assert_eq!(value(&rows, "Windows FILETIME"), "2000-01-01 00:00:00 UTC");
}

#[test]
fn interpretation_time_rows() {
    let rows = interpretations(&1_700_000_000u32.to_le_bytes());
    assert_eq!(
        row_value(&rows, "Unix time 32 LE"),
        "2023-11-14 22:13:20 UTC"
    );
    let rows = interpretations(&1_700_000_000u32.to_be_bytes());
    assert_eq!(
        row_value(&rows, "Unix time 32 BE"),
        "2023-11-14 22:13:20 UTC"
    );
    let seconds = 1_700_000_000i64;
    let rows = interpretations(&seconds.to_le_bytes());
    assert_eq!(
        row_value(&rows, "Unix time 64 LE"),
        "2023-11-14 22:13:20 UTC"
    );
    let rows = interpretations(&seconds.to_be_bytes());
    assert_eq!(
        row_value(&rows, "Unix time 64 BE"),
        "2023-11-14 22:13:20 UTC"
    );

    let filetime: u64 = (946_684_800 + 11_644_473_600) * 10_000_000;
    let rows = interpretations(&filetime.to_le_bytes());
    assert_eq!(row_value(&rows, "FILETIME"), "2000-01-01 00:00:00 UTC");
}

#[test]
fn dos_datetime() {
    // 2024-05-06 07:08:10: time = 07:08:10, date = 2024-05-06.
    let time: u16 = 7 << 11 | 8 << 5 | (10 / 2);
    let date: u16 = (44 << 9) | (5 << 5) | 6;
    let bytes = [time as u8, (time >> 8) as u8, date as u8, (date >> 8) as u8];
    let rows = inspect(&bytes);
    assert_eq!(value(&rows, "DOS date/time"), "2024-05-06 07:08:10");
}

#[test]
fn fat_time_and_date_rows() {
    let time: u16 = 7 << 11 | 8 << 5 | (10 / 2);
    let date: u16 = (44 << 9) | (5 << 5) | 6;
    let bytes = [time as u8, (time >> 8) as u8, date as u8, (date >> 8) as u8];
    let rows = interpretations(&bytes);
    assert_eq!(row_value(&rows, "FAT time"), "07:08:10");
    assert_eq!(row_value(&rows, "FAT date"), "2024-05-06");
    assert_eq!(row_value(&rows, "DOS date/time"), "2024-05-06 07:08:10");
}

#[test]
fn invalid_fat_fields_are_reported() {
    let time: u16 = 31 << 11;
    let date: u16 = 1;
    let bytes = [time as u8, (time >> 8) as u8, date as u8, (date >> 8) as u8];
    let rows = interpretations(&bytes);
    assert_eq!(row_value(&rows, "FAT time"), "invalid FAT time");
    assert_eq!(row_value(&rows, "FAT date"), "invalid FAT date");
}

#[test]
fn ole_dates_count_days_from_1899() {
    let ole = |days: f64| row_value(&interpretations(&days.to_le_bytes()), "OLE date").to_string();
    assert_eq!(ole(0.0), "1899-12-30 00:00:00 UTC");
    assert_eq!(ole(25_569.0), "1970-01-01 00:00:00 UTC");
    assert_eq!(ole(25_569.5), "1970-01-01 12:00:00 UTC");
    assert_eq!(
        ole(25_569.0 + 1.5 / 86_400.0),
        "1970-01-01 00:00:01.500 UTC"
    );
    assert_eq!(ole(2_958_465.0), "9999-12-31 00:00:00 UTC");
    assert_eq!(ole(f64::NAN), "invalid OLE date");
    assert_eq!(ole(f64::INFINITY), "invalid OLE date");
}

#[test]
fn ipv4_and_ipv6() {
    let rows = inspect(&[192, 168, 1, 1]);
    assert_eq!(value(&rows, "IPv4"), "192.168.1.1");

    let mut bytes = [0u8; 16];
    bytes[15] = 1;
    let rows = inspect(&bytes);
    assert_eq!(value(&rows, "IPv6"), "::1");

    let rows = interpretations(&bytes);
    assert_eq!(row_value(&rows, "IPv6"), "::1");
}

#[test]
fn guid_uses_windows_byte_order() {
    let bytes = [
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let rows = inspect(&bytes);
    assert_eq!(value(&rows, "GUID"), "78563412-BC9A-F0DE-1122-334455667788");
    let rows = interpretations(&bytes);
    assert_eq!(
        row_value(&rows, "GUID"),
        "78563412-BC9A-F0DE-1122-334455667788"
    );
}

#[test]
fn full_width_input_has_every_required_type() {
    let rows = interpretations(&[0x12; 16]);
    for label in [
        "uint8",
        "int8",
        "uint16 LE",
        "uint16 BE",
        "int16 LE",
        "int16 BE",
        "uint32 LE",
        "uint32 BE",
        "int32 LE",
        "int32 BE",
        "uint64 LE",
        "uint64 BE",
        "int64 LE",
        "int64 BE",
        "float32 LE",
        "float32 BE",
        "float64 LE",
        "float64 BE",
        "GUID",
        "DOS date/time",
        "FAT time",
        "FAT date",
        "OLE date",
        "Unix time 32 LE",
        "Unix time 32 BE",
        "Unix time 64 LE",
        "Unix time 64 BE",
        "FILETIME",
        "bit field",
        "bits",
        "ASCII",
        "UTF-8",
        "UTF-16 LE",
    ] {
        interpretation(&rows, label);
    }
    assert_eq!(
        interpretation(&rows, "uint32 LE").kind,
        InterpretationKind::Unsigned
    );
    assert_eq!(
        interpretation(&rows, "int32 BE").kind,
        InterpretationKind::Signed
    );
    assert_eq!(
        interpretation(&rows, "float64 BE").kind,
        InterpretationKind::Float
    );
    assert_eq!(
        interpretation(&rows, "GUID").kind,
        InterpretationKind::Identifier
    );
    assert_eq!(
        interpretation(&rows, "OLE date").kind,
        InterpretationKind::Date
    );
    assert_eq!(
        interpretation(&rows, "bit field").kind,
        InterpretationKind::BitField
    );
    assert_eq!(interpretation(&rows, "bits").kind, InterpretationKind::Bits);
    assert_eq!(
        interpretation(&rows, "UTF-8").kind,
        InterpretationKind::Text
    );
}

#[test]
fn rows_need_their_full_width() {
    let rows = interpretations(&[1, 2, 3]);
    assert!(rows.iter().any(|row| row.label == "uint16 LE"));
    assert!(rows.iter().any(|row| row.label == "FAT time"));
    assert!(rows.iter().any(|row| row.label == "bits"));
    assert!(rows.iter().all(|row| row.label != "uint32 LE"));
    assert!(rows.iter().all(|row| row.label != "FAT date"));
    assert!(rows.iter().all(|row| row.label != "GUID"));
    assert!(rows.iter().all(|row| row.label != "OLE date"));
}

#[test]
fn bits_and_bit_field_views() {
    let rows = interpretations(&[0x41]);
    assert_eq!(row_value(&rows, "bits"), "0100 0001");
    assert_eq!(row_value(&rows, "bit field"), "7..0: 0100 0001");

    let rows = interpretations(&[0x01, 0x02]);
    assert_eq!(row_value(&rows, "bits"), "0000 0001 0000 0010");
    assert_eq!(row_value(&rows, "bit field"), "15..0: 0000 0001 0000 0010");

    // Only the first bytes are shown.
    let rows = interpretations(&[0xAAu8; 32]);
    let bits = row_value(&rows, "bits");
    assert!(bits.ends_with("..."), "{bits}");
    assert_eq!(bits.matches("1010 1010").count(), 16);
    assert!(row_value(&rows, "bit field").starts_with("31..0: "));
}

#[test]
fn text_rows_decode_the_selection() {
    let rows = interpretations(b"Hi!");
    assert_eq!(row_value(&rows, "ASCII"), "\"Hi!\"");
    assert!(row_value(&rows, "UTF-8").contains("Hi!"));

    let utf16: Vec<u8> = "Hi".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let rows = interpretations(&utf16);
    assert!(row_value(&rows, "UTF-16 LE").contains("Hi"), "{rows:?}");

    let rows = interpretations(&[0x41, 0xFF, 0x00]);
    assert_eq!(row_value(&rows, "ASCII"), "\"A..\"");

    let rows = interpretations("héllo".as_bytes());
    assert!(row_value(&rows, "UTF-8").contains("héllo"), "{rows:?}");
}

#[test]
fn interpret_at_clamps_to_the_data() {
    let data = [1u8, 2, 3, 4];
    assert!(interpret_at(&data, 4, 10).is_empty());
    assert!(interpret_at(&data, 99, 10).is_empty());
    assert!(interpret_at(&data, usize::MAX, usize::MAX).is_empty());

    let rows = interpret_at(&data, 3, 100);
    assert!(rows.iter().any(|row| row.label == "uint8"));
    assert!(rows.iter().all(|row| row.label != "uint16 LE"));

    assert_eq!(
        interpret_at(&data, 1, usize::MAX),
        interpretations(&data[1..])
    );
}

#[test]
fn every_short_selection_is_bounds_checked() {
    for len in 0..=20 {
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
            .collect();
        let rows = interpretations(&bytes);
        if len == 0 {
            assert!(rows.is_empty());
            continue;
        }
        let mut labels: Vec<&str> = rows.iter().map(|row| row.label).collect();
        labels.sort_unstable();
        let mut unique = labels.clone();
        unique.dedup();
        assert_eq!(labels, unique, "duplicate label at len {len}");
        assert!(
            rows.iter().all(|row| !row.value.contains('\0')),
            "raw NUL at len {len}"
        );
        assert_eq!(rows, interpretations(&bytes), "unstable order at len {len}");
    }
}

fn value_of(bytes: &[u8], label: &str) -> String {
    inspect(bytes)
        .into_iter()
        .find(|row| row.label == label)
        .unwrap_or_else(|| panic!("no {label} row for {bytes:02X?}"))
        .value
}

/// The WinHex data interpreter types the panel used to lack.
#[test]
fn short_wide_and_variable_length_integers_are_shown() {
    assert_eq!(value_of(&[1, 2, 3], "uint24 LE"), "197121");
    assert_eq!(value_of(&[1, 2, 3], "uint24 BE"), "66051");
    assert_eq!(value_of(&[0xFE, 0xFF, 0xFF], "int24 LE"), "-2");
    assert_eq!(value_of(&[1, 0, 0, 0, 0, 1], "uint48 LE"), "1099511627777");
    assert_eq!(value_of(&[0xFF; 6], "int48 LE"), "-1");
    assert_eq!(value_of(&[0xE5, 0x8E, 0x26], "ULEB128"), "624485 (3 bytes)");
    assert_eq!(
        value_of(&[0xC0, 0xBB, 0x78], "SLEB128"),
        "-123456 (3 bytes)"
    );
    // A number that does not end within the buffer is not shown.
    assert!(
        inspect(&[0x80, 0x80])
            .iter()
            .all(|row| row.label != "ULEB128")
    );
}

#[test]
fn further_timestamp_formats_are_shown() {
    // 2001-09-09 01:46:40 UTC is Unix time 1 000 000 000.
    let expected = "2001-09-09 01:46:40 UTC";
    assert_eq!(
        value_of(
            &(1_000_000_000u32 + 2_082_844_800).to_be_bytes(),
            "HFS+ time BE"
        ),
        expected
    );
    assert_eq!(
        value_of(&1_000_000_000_000u64.to_be_bytes(), "Java time BE"),
        expected
    );
    assert_eq!(
        value_of(&1_000_000_000_000_000_000u64.to_le_bytes(), "APFS time LE"),
        expected
    );
    assert_eq!(
        value_of(
            &(1_000_000_000f64 - 978_307_200.0).to_le_bytes(),
            "Mac absolute time LE"
        ),
        expected
    );
    // 25569 is the OLE date of the Unix epoch.
    assert_eq!(
        value_of(&25_569.5f64.to_le_bytes(), "OLE date"),
        "1970-01-01 12:00:00 UTC"
    );
    let mut sql = 40_587i32.to_le_bytes().to_vec();
    sql.extend_from_slice(&36_000_000u32.to_le_bytes());
    assert_eq!(value_of(&sql, "ANSI SQL time"), "1970-01-01 01:00:00 UTC");
}
