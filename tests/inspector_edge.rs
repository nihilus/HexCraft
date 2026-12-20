//! Edge cases and invariants for the data inspector.

use std::collections::HashSet;

use hexcraft::inspector::{InspectorRow, format_unix_time, inspect};

/// Row label and the smallest input length that can produce it.
const ROW_REQUIREMENTS: &[(usize, &str)] = &[
    (1, "uint8"),
    (1, "int8"),
    (1, "binary"),
    (1, "char"),
    (1, "Latin-1 (ISO-8859-1)"),
    (1, "Latin-9 (ISO-8859-15)"),
    (1, "Windows-1252 (ANSI)"),
    (1, "Extended ASCII (CP437)"),
    (1, "EBCDIC (CP037)"),
    (1, "UTF-8"),
    (1, "UTF-16 LE"),
    (1, "UTF-16 BE"),
    (1, "UTF-32 LE"),
    (1, "UTF-32 BE"),
    (2, "uint16 LE"),
    (2, "uint16 BE"),
    (2, "int16 LE"),
    (2, "int16 BE"),
    (4, "uint32 LE"),
    (4, "uint32 BE"),
    (4, "int32 LE"),
    (4, "int32 BE"),
    (4, "float32 LE"),
    (4, "float32 BE"),
    (4, "IPv4"),
    (4, "Unix time 32 LE"),
    (4, "Unix time 32 BE"),
    (4, "DOS date/time"),
    (8, "uint64 LE"),
    (8, "uint64 BE"),
    (8, "int64 LE"),
    (8, "int64 BE"),
    (8, "float64 LE"),
    (8, "float64 BE"),
    (8, "Unix time 64 LE"),
    (8, "Windows FILETIME"),
    (8, "Windows FILETIME BE"),
    (16, "GUID"),
    (16, "IPv6"),
    (3, "uint24 LE"),
    (3, "uint24 BE"),
    (3, "int24 LE"),
    (3, "int24 BE"),
    (6, "uint48 LE"),
    (6, "uint48 BE"),
    (6, "int48 LE"),
    (6, "int48 BE"),
    (1, "ULEB128"),
    (1, "SLEB128"),
    (4, "HFS+ time BE"),
    (8, "OLE date"),
    (8, "Java time LE"),
    (8, "Java time BE"),
    (8, "APFS time LE"),
    (8, "Mac absolute time LE"),
    (8, "Mac absolute time BE"),
    (8, "ANSI SQL time"),
];

fn row(bytes: &[u8], label: &str) -> String {
    let rows: Vec<InspectorRow> = inspect(bytes);
    rows.iter()
        .find(|row| row.label == label)
        .map(|row| row.value.clone())
        .unwrap_or_else(|| panic!("no {label} row in {rows:?}"))
}

fn has_row(bytes: &[u8], label: &str) -> bool {
    inspect(bytes).iter().any(|row| row.label == label)
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            // xorshift64, deterministic and dependency-free.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

#[test]
fn every_length_up_to_32_keeps_the_row_contract() {
    for len in 0..=32 {
        let bytes = pseudo_random_bytes(len, 0x9E37_79B9_7F4A_7C15 ^ len as u64);
        let rows = inspect(&bytes);
        if len == 0 {
            assert!(rows.is_empty(), "empty input produced {rows:?}");
            continue;
        }

        let mut seen: HashSet<&str> = HashSet::new();
        for inspector_row in &rows {
            assert!(!inspector_row.label.is_empty(), "empty label at len {len}");
            assert!(
                !inspector_row.value.contains('\0'),
                "raw NUL in {} at len {len}: {:?}",
                inspector_row.label,
                inspector_row.value
            );
            let required = ROW_REQUIREMENTS
                .iter()
                .find(|(_, label)| *label == inspector_row.label)
                .unwrap_or_else(|| {
                    panic!("unexpected label {:?} at len {len}", inspector_row.label)
                })
                .0;
            assert!(
                len >= required,
                "{} needs {required} bytes but len is {len}",
                inspector_row.label
            );
            assert!(
                seen.insert(inspector_row.label),
                "duplicate {} row at len {len}",
                inspector_row.label
            );
        }
        for &(required, label) in ROW_REQUIREMENTS {
            // A variable-length number is only shown when it ends in the bytes.
            if len >= required && !label.ends_with("LEB128") {
                assert!(seen.contains(label), "missing {label} row at len {len}");
            }
        }
    }
}

#[test]
fn unix_time_extremes_and_leap_days() {
    for extreme in [i64::MIN, i64::MAX] {
        let formatted = format_unix_time(extreme);
        assert!(
            formatted.starts_with("out of range"),
            "{extreme} formatted as {formatted}"
        );
    }
    assert_eq!(format_unix_time(0), "1970-01-01 00:00:00 UTC");
    assert_eq!(format_unix_time(-1), "1969-12-31 23:59:59 UTC");
    // 2000 is a leap year: divisible by 400.
    assert_eq!(format_unix_time(951_782_400), "2000-02-29 00:00:00 UTC");
    // 2100 is not: divisible by 100 but not by 400.
    assert_eq!(format_unix_time(4_102_444_800), "2100-01-01 00:00:00 UTC");
    assert_eq!(format_unix_time(4_107_456_000), "2100-02-28 00:00:00 UTC");
    assert_eq!(format_unix_time(4_107_542_400), "2100-03-01 00:00:00 UTC");
}

fn ipv6(groups: [u16; 8]) -> String {
    let mut bytes = [0u8; 16];
    for (i, group) in groups.iter().enumerate() {
        bytes[2 * i..2 * i + 2].copy_from_slice(&group.to_be_bytes());
    }
    row(&bytes, "IPv6")
}

#[test]
fn ipv6_compression_rules() {
    assert_eq!(ipv6([0; 8]), "::");
    assert_eq!(ipv6([0, 0, 0, 0, 0, 0, 0, 1]), "::1");
    assert_eq!(ipv6([1, 0, 0, 0, 0, 0, 0, 0]), "1::");
    assert_eq!(
        ipv6([
            0x2001, 0x0DB8, 0x85A3, 0x08D3, 0x1319, 0x8A2E, 0x0370, 0x7348
        ]),
        "2001:db8:85a3:8d3:1319:8a2e:370:7348"
    );
    // Two runs of two zeros: the first one is compressed.
    assert_eq!(ipv6([1, 0, 0, 2, 0, 0, 3, 4]), "1::2:0:0:3:4");
    // A single zero group is written out, never as "::".
    assert_eq!(ipv6([1, 0, 2, 3, 4, 5, 6, 7]), "1:0:2:3:4:5:6:7");
    // A later, longer run wins over an earlier, shorter one.
    assert_eq!(ipv6([1, 0, 2, 0, 0, 0, 3, 4]), "1:0:2::3:4");
}

#[test]
fn guid_second_known_vector() {
    let bytes = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
        0x11,
    ];
    assert_eq!(row(&bytes, "GUID"), "EFBEADDE-0201-0403-0A0B-0C0D0E0F1011");
}

fn dos_datetime(time: u16, date: u16) -> String {
    let bytes = [time as u8, (time >> 8) as u8, date as u8, (date >> 8) as u8];
    row(&bytes, "DOS date/time")
}

#[test]
fn dos_datetime_rejects_invalid_fields_and_formats_the_maximum() {
    let time: u16 = 7 << 11 | 8 << 5 | (10 / 2);
    // Month 0 and day 0 are not real dates.
    assert_eq!(dos_datetime(time, 6), "invalid DOS date");
    assert_eq!(dos_datetime(time, 5 << 5), "invalid DOS date");
    // The largest fields the format can hold: 2099-12-31 23:59:58.
    let time: u16 = 23 << 11 | 59 << 5 | (59 / 2);
    let date: u16 = 119 << 9 | 12 << 5 | 31;
    assert_eq!(dos_datetime(time, date), "2099-12-31 23:59:58");
}

#[test]
fn float_rows_survive_special_values() {
    assert_eq!(row(&0x7FC0_0000u32.to_le_bytes(), "float32 LE"), "NaN");
    assert_eq!(row(&0x7F80_0000u32.to_le_bytes(), "float32 LE"), "inf");
    assert_eq!(row(&0xFF80_0000u32.to_le_bytes(), "float32 LE"), "-inf");
    // The shortest f32 representation must round-trip at f32 precision.
    let smallest32 = row(&1u32.to_le_bytes(), "float32 LE");
    assert_eq!(smallest32.parse::<f32>().unwrap(), f32::from_bits(1));

    assert_eq!(
        row(&0x7FF8_0000_0000_0000u64.to_le_bytes(), "float64 LE"),
        "NaN"
    );
    assert_eq!(
        row(&0x7FF0_0000_0000_0000u64.to_le_bytes(), "float64 LE"),
        "inf"
    );
    assert_eq!(
        row(&0xFFF0_0000_0000_0000u64.to_le_bytes(), "float64 LE"),
        "-inf"
    );
    let smallest64 = row(&1u64.to_le_bytes(), "float64 LE");
    let parsed = smallest64.parse::<f64>().unwrap();
    assert_eq!(parsed, f64::from_bits(1));
    assert!(parsed > 0.0 && parsed.is_finite());
}

#[test]
fn floats_outside_a_readable_range_use_scientific_notation() {
    let float64 = |value: f64| row(&value.to_le_bytes(), "float64 LE");
    assert_eq!(float64(f64::MAX), "1.7976931348623157e308");
    assert_eq!(float64(-1e300), "-1e300");
    assert_eq!(float64(1e16), "1e16");
    assert_eq!(float64(1e15), "1000000000000000");
    assert_eq!(float64(1e-5), "0.00001");
    assert_eq!(float64(-1.5e-6), "-1.5e-6");
    assert_eq!(float64(f64::from_bits(1)), "5e-324");
    assert_eq!(float64(0.0), "0");
    assert_eq!(float64(-0.0), "-0");
    assert_eq!(float64(-2.5), "-2.5");
    assert_eq!(row(&1e300f64.to_be_bytes(), "float64 BE"), "1e300");

    let float32 = |value: f32| row(&value.to_le_bytes(), "float32 LE");
    assert_eq!(float32(f32::MAX), "3.4028235e38");
    assert_eq!(float32(1e-10), "1e-10");
    assert_eq!(float32(248.39563), "248.39563");
    assert_eq!(row(&f32::MIN.to_be_bytes(), "float32 BE"), "-3.4028235e38");

    let typed = hexcraft::inspector::interpretations(&f64::MAX.to_le_bytes());
    let float = typed.iter().find(|entry| entry.label == "float64 LE");
    assert_eq!(float.unwrap().value, "1.7976931348623157e308");
}

#[test]
fn guid_and_ipv6_need_sixteen_bytes() {
    let sixteen = [0x5Au8; 16];
    assert!(has_row(&sixteen, "GUID"));
    assert!(has_row(&sixteen, "IPv6"));

    let eight = [0x5Au8; 8];
    assert!(has_row(&eight, "Windows FILETIME"));
    assert!(!has_row(&eight, "GUID"));
    assert!(!has_row(&eight, "IPv6"));
}
