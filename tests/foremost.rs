//! Tests for foremost-style configuration parsing, carving and extraction.

use hexcraft::encoding::BytePattern;
use hexcraft::forensics::{
    CarveOption, DEFAULT_FOREMOST_CONF, carve_with_rules, decode_foremost_pattern,
    extract_foremost, parse_foremost_conf,
};

fn byte(value: u8) -> BytePattern {
    BytePattern { value, mask: 0xFF }
}

#[test]
fn parses_the_foremost_config_format() {
    let text = "\
# a comment
jpg y 1000 \\xff\\xd8\\xff \\xff\\xd9
gif n 500 GIF8 NEXT
NONE y 64 FOREMOST
bad line
";
    let config = parse_foremost_conf(text);
    assert_eq!(config.errors.len(), 1, "{:?}", config.errors);
    assert_eq!(config.rules.len(), 3);

    let jpg = &config.rules[0];
    assert_eq!(jpg.extension.as_deref(), Some("jpg"));
    assert!(jpg.case_sensitive);
    assert_eq!(jpg.max_size, 1000);
    assert_eq!(jpg.header, vec![byte(0xFF), byte(0xD8), byte(0xFF)]);
    assert_eq!(jpg.footer, Some(vec![byte(0xFF), byte(0xD9)]));
    assert_eq!(jpg.option, CarveOption::Forward);

    let gif = &config.rules[1];
    assert!(!gif.case_sensitive);
    assert_eq!(gif.option, CarveOption::Next);

    assert_eq!(config.rules[2].extension, None);
    assert_eq!(config.rules[2].name(), "data");
}

#[test]
fn foremost_pattern_escapes() {
    assert_eq!(
        decode_foremost_pattern("\\x41\\102\\sZ", b'?').unwrap(),
        vec![byte(b'A'), byte(b'B'), byte(b' '), byte(b'Z')]
    );
    assert_eq!(
        decode_foremost_pattern("A?C", b'?').unwrap(),
        vec![byte(b'A'), BytePattern { value: 0, mask: 0 }, byte(b'C')]
    );
    assert_eq!(
        decode_foremost_pattern("\"\\xff\\x00\"", b'?').unwrap(),
        vec![byte(0xFF), byte(0)]
    );
    // A doubled backslash is a literal one.
    assert_eq!(
        decode_foremost_pattern("\\\\", b'?').unwrap(),
        vec![byte(b'\\')]
    );
    assert!(decode_foremost_pattern("\\", b'?').is_err());
    assert!(decode_foremost_pattern("\\x", b'?').is_err());
    assert!(decode_foremost_pattern("", b'?').is_err());
}

#[test]
fn foremost_style_carving() {
    let config = parse_foremost_conf(
        "jpg y 100 \\xff\\xd8 \\xff\\xd9\nbin y 4 HEAD\nnext y 100 H\\x00 N\\x00 NEXT\n",
    );
    assert!(config.errors.is_empty(), "{:?}", config.errors);

    let mut data = vec![0u8, 1];
    data.extend_from_slice(&[0xFF, 0xD8]);
    data.extend_from_slice(&[9, 9, 9]);
    data.extend_from_slice(&[0xFF, 0xD9]);
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(b"HEAD");
    data.extend_from_slice(&[1, 2, 3, 4]);
    data.extend_from_slice(b"H\0");
    data.extend_from_slice(&[7, 7]);
    data.extend_from_slice(b"N\0");

    let carved = carve_with_rules(&data, &config.rules);
    let by_rule = |name: &str| {
        let index = config
            .rules
            .iter()
            .position(|rule| rule.name() == name)
            .expect("rule exists");
        carved
            .iter()
            .find(|file| file.rule == index)
            .unwrap_or_else(|| panic!("{name} not carved: {carved:?}"))
    };
    let jpg = by_rule("jpg");
    assert_eq!((jpg.offset, jpg.len), (2, 7));
    // No footer: the maximum size bounds the file.
    let bin = by_rule("bin");
    assert_eq!((bin.offset, bin.len), (11, 4));
    // NEXT: the footer terminates but is not part of the output.
    let next = by_rule("next");
    assert_eq!((next.offset, next.len), (19, 4));
}

#[test]
fn reverse_rules_anchor_on_the_footer() {
    let config = parse_foremost_conf("rev y 100 \\xaa \\xbb REVERSE\n");
    assert!(config.errors.is_empty(), "{:?}", config.errors);
    let data = [0xAA, 0x11, 0x22, 0xBB, 0x00];
    let carved = carve_with_rules(&data, &config.rules);
    assert_eq!(carved.len(), 1, "{carved:?}");
    assert_eq!((carved[0].offset, carved[0].len), (0, 4));
}

#[test]
fn foremost_extraction_writes_type_directories_and_audit() {
    let dir = std::env::temp_dir().join(format!("hexcraft-foremost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let config = parse_foremost_conf("jpg y 100 \\xff\\xd8 \\xff\\xd9\nNONE y 10 DATA\n");
    let mut data = vec![0u8; 3];
    data.extend_from_slice(&[0xFF, 0xD8, 1, 2, 0xFF, 0xD9]);
    data.extend_from_slice(b"DATAXYZ");

    let output = extract_foremost(&data, &config.rules, &dir).unwrap();
    assert_eq!(output.files.len(), 2);
    assert_eq!(
        std::fs::read(dir.join("jpg/00000003.jpg")).unwrap(),
        [0xFF, 0xD8, 1, 2, 0xFF, 0xD9]
    );
    assert_eq!(
        std::fs::read(dir.join("data/00000009")).unwrap(),
        b"DATAXYZ"
    );
    assert!(output.audit.contains("jpg"), "{}", output.audit);
    assert!(
        output.audit.contains("2 file(s) carved"),
        "{}",
        output.audit
    );
    assert!(dir.join("audit.txt").is_file());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn default_foremost_config_parses() {
    let config = parse_foremost_conf(DEFAULT_FOREMOST_CONF);
    assert!(config.errors.is_empty(), "{:?}", config.errors);
    assert!(config.rules.len() >= 5);
}

#[test]
fn hostile_headers_never_match() {
    let config = parse_foremost_conf("x y 100 \\xff\\xff\\xff Tail\n");
    let data: Vec<u8> = (0..1000).map(|i| (i * 37 + 11) as u8).collect();
    let carved = carve_with_rules(&data, &config.rules);
    // The header may occur by chance, but carving must terminate and stay bounded.
    assert!(carved.len() <= 10, "{carved:?}");
    for file in carved {
        assert!(file.offset + file.len <= data.len());
        assert!(file.len <= 100);
    }
}

#[test]
fn data_shorter_than_a_pattern_carves_nothing_more() {
    let config = parse_foremost_conf("doc y 100 ab longfooter\npdf y 100 %PDF %%EOF REVERSE\n");
    assert_eq!(config.rules.len(), 2, "{:?}", config.errors);
    let carved = carve_with_rules(b"abc", &config.rules);
    assert_eq!(carved.len(), 1);
    assert_eq!((carved[0].offset, carved[0].len), (0, 3));
}

/// The footer is searched as far as the largest file reaches, not to the end.
#[test]
fn headers_without_footers_stay_quick() {
    let config = parse_foremost_conf("jpg y 100 \\xff\\xd8 \\xff\\xd9\n");
    let unit: Vec<u8> = [0xFF, 0xD8].into_iter().chain([0; 118]).collect();
    let data: Vec<u8> = unit.iter().copied().cycle().take(8 << 20).collect();
    let started = std::time::Instant::now();
    let carved = carve_with_rules(&data, &config.rules);
    assert_eq!(carved.len(), data.len().div_ceil(120));
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}
