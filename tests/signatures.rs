//! Tests for the file-signature database.

use hexcraft::signatures::{
    MAX_SCAN_MATCHES, MAX_SCAN_SIGNATURES, MAX_YARA_RULES, MAX_YARA_STRING_MATCHES,
    MAX_YARA_STRINGS, Signature, SignatureDb, SignatureDefinition, SignatureError, YaraErrorKind,
    YaraMetaValue, YaraRule, YaraRuleSet,
};

fn signature(name: &str, pattern: &str) -> Signature {
    Signature::parse(name, "bin", "test", pattern).unwrap()
}

fn db_with(signatures: impl IntoIterator<Item = Signature>) -> SignatureDb {
    let mut db = SignatureDb::new();
    for signature in signatures {
        db.add(signature);
    }
    db
}

fn find<'a>(db: &'a SignatureDb, name: &str) -> &'a Signature {
    db.signatures()
        .iter()
        .find(|signature| signature.name.as_str() == name)
        .unwrap_or_else(|| panic!("no built-in signature named {name:?}"))
}

/// The anchor offset and a minimal byte buffer that satisfies `signature`'s
/// pattern: wildcards become zero nibbles, the first alternative is chosen and
/// optional groups are included.
fn sample_for(signature: &Signature) -> (usize, Vec<u8>) {
    let pattern = signature.pattern.trim();
    let (offset, body) = match pattern.strip_prefix('@') {
        Some(rest) => {
            let end = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            let offset = rest[..end].parse().unwrap();
            (offset, &rest[end..])
        }
        None => (0, pattern),
    };
    let mut bytes = Vec::new();
    fill(body, &mut bytes);
    let mut sample = vec![0u8; offset];
    sample.extend_from_slice(&bytes);
    (offset, sample)
}

fn fill(text: &str, out: &mut Vec<u8>) {
    let chars: Vec<char> = text.chars().collect();
    let mut pos = 0;
    let mut nibbles = Vec::new();
    fill_sequence(&chars, &mut pos, &[], out, &mut nibbles);
    assert!(nibbles.is_empty(), "pattern ends in the middle of a byte");
}

fn fill_sequence(
    chars: &[char],
    pos: &mut usize,
    stop: &[char],
    out: &mut Vec<u8>,
    nibbles: &mut Vec<char>,
) {
    while *pos < chars.len() && !stop.contains(&chars[*pos]) {
        match chars[*pos] {
            '(' => {
                *pos += 1;
                fill_sequence(chars, pos, &['|', ')'], out, nibbles);
                // Skip the remaining alternatives.
                let mut depth = 1;
                while *pos < chars.len() {
                    match chars[*pos] {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            *pos += 1;
                            if depth == 0 {
                                break;
                            }
                            continue;
                        }
                        _ => {}
                    }
                    *pos += 1;
                }
            }
            '[' => {
                *pos += 1;
                fill_sequence(chars, pos, &[']'], out, nibbles);
                assert_eq!(chars[*pos], ']');
                *pos += 1;
            }
            ' ' | ',' => *pos += 1,
            c => {
                nibbles.push(c);
                *pos += 1;
                if nibbles.len() == 2 {
                    out.push(sample_byte(nibbles[0], nibbles[1]));
                    nibbles.clear();
                }
            }
        }
    }
}

fn sample_byte(high: char, low: char) -> u8 {
    let nibble = |c: char| c.to_digit(16).unwrap_or(0) as u8;
    nibble(high) << 4 | nibble(low)
}

/// Deterministic pseudo-random bytes (xorshift64), so the noise test is
/// reproducible.
fn noise(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

#[test]
fn parse_keeps_metadata() {
    let signature = Signature::parse("JPEG image", ".JPG", "Image", "FF D8 FF").unwrap();
    assert_eq!(signature.name, "JPEG image");
    assert_eq!(signature.extension, "jpg");
    assert_eq!(signature.category, "image");
    assert_eq!(signature.pattern, "FF D8 FF");
    assert_eq!(signature.min_len(), 3);
}

#[test]
fn parser_reads_alternatives() {
    let db = db_with([signature("either", "(4D 5A|5A 4D)")]);
    assert_eq!(db.matches_at(&[0x4D, 0x5A], 0).len(), 1);
    assert_eq!(db.matches_at(&[0x5A, 0x4D], 0).len(), 1);
    assert!(db.matches_at(&[0x4D, 0x4D], 0).is_empty());

    // Bytes may be written without separators.
    let compact = signature("compact", "4D5A");
    assert_eq!(compact.min_len(), 2);
}

#[test]
fn parser_reads_optional_groups() {
    let db = db_with([signature("dos", "@0 EB [3C] 90")]);
    assert_eq!(db.matches_at(&[0xEB, 0x90], 0).len(), 1);
    assert_eq!(db.matches_at(&[0xEB, 0x3C, 0x90], 0).len(), 1);
    assert!(db.matches_at(&[0xEB, 0x3C, 0x91], 0).is_empty());
    assert!(db.matches_at(&[0xEB], 0).is_empty());

    let nested = db_with([signature("nested", "[ (00|01) ] AA")]);
    assert_eq!(nested.matches_at(&[0xAA], 0).len(), 1);
    assert_eq!(nested.matches_at(&[0x00, 0xAA], 0).len(), 1);
    assert_eq!(nested.matches_at(&[0x01, 0xAA], 0).len(), 1);
    assert!(nested.matches_at(&[0x02, 0xAA], 0).is_empty());
}

#[test]
fn parser_reads_nibble_wildcards() {
    let db = db_with([signature("nibbles", "?F 4? ?? AA")]);
    assert_eq!(db.matches_at(&[0x1F, 0x4A, 0x00, 0xAA], 0).len(), 1);
    assert_eq!(db.matches_at(&[0xFF, 0x40, 0x99, 0xAA], 0).len(), 1);
    assert!(db.matches_at(&[0x1E, 0x4A, 0x00, 0xAA], 0).is_empty());
    assert!(db.matches_at(&[0x1F, 0x5A, 0x00, 0xAA], 0).is_empty());
}

#[test]
fn parser_reads_offset_constraints() {
    let fixed = db_with([signature("fixed", "@2 AA BB")]);
    assert_eq!(fixed.matches_at(&[0, 0, 0xAA, 0xBB], 2).len(), 1);
    assert!(fixed.matches_at(&[0, 0, 0xAA, 0xBB], 1).is_empty());

    let range = db_with([signature("range", "@1-3 AA")]);
    let bytes = [0x00, 0xAA, 0xAA, 0xAA, 0x00];
    let hits: Vec<usize> = (0..bytes.len())
        .filter(|&offset| !range.matches_at(&bytes, offset).is_empty())
        .collect();
    assert_eq!(hits, [1, 2, 3]);

    let anywhere = db_with([signature("anywhere", "AA")]);
    assert!(!anywhere.matches_at(&[0, 0xAA], 1).is_empty());
}

#[test]
fn parser_rejects_bad_patterns() {
    assert_eq!(
        Signature::parse("t", "bin", "test", "").unwrap_err(),
        SignatureError::EmptyPattern
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "   ").unwrap_err(),
        SignatureError::EmptyPattern
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "[ 00 ]").unwrap_err(),
        SignatureError::EmptyPattern
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "GG").unwrap_err(),
        SignatureError::InvalidHex('G')
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "4D 5").unwrap_err(),
        SignatureError::OddHexDigits(3)
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "(4D 5A").unwrap_err(),
        SignatureError::UnterminatedGroup(')')
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "4D 5A)").unwrap_err(),
        SignatureError::UnmatchedClose(')')
    );
    assert_eq!(
        Signature::parse("t", "bin", "test", "@0 @1 4D").unwrap_err(),
        SignatureError::UnexpectedToken('@')
    );
    assert!(matches!(
        Signature::parse("t", "bin", "test", "@x 4D"),
        Err(SignatureError::InvalidOffset(_))
    ));
    assert!(matches!(
        Signature::parse("t", "bin", "test", "@4-2 4D"),
        Err(SignatureError::InvalidOffset(_))
    ));
    assert_eq!(
        Signature::parse("", "bin", "test", "4D").unwrap_err(),
        SignatureError::EmptyName
    );
    assert_eq!(
        Signature::parse("t", ".", "test", "4D").unwrap_err(),
        SignatureError::EmptyExtension
    );
}

#[test]
fn parser_caps_expansion() {
    let pattern = "(00|01)(00|01)(00|01)(00|01)(00|01)(00|01)(00|01)(00|01)(00|01)";
    assert!(matches!(
        Signature::parse("t", "bin", "test", pattern),
        Err(SignatureError::TooManyVariants(_))
    ));
}

#[test]
fn every_builtin_signature_matches_its_sample() {
    let db = SignatureDb::builtin();
    assert!(db.signatures().len() >= 40);
    for signature in db.signatures() {
        let (offset, sample) = sample_for(signature);
        assert!(
            db.matches_at(&sample, offset)
                .iter()
                .any(|matched| matched.name.as_str() == signature.name),
            "{} ({}) did not match its own sample at offset {offset}",
            signature.name,
            signature.pattern
        );
    }
}

/// Pad `bytes` with zeros up to `offset`, to build a sample for a signature
/// anchored at a fixed offset.
fn at(offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut sample = vec![0u8; offset];
    sample.extend_from_slice(bytes);
    sample
}

#[test]
fn extended_builtin_signatures_match_real_headers() {
    let db = SignatureDb::builtin();
    // (signature name, anchor offset, bytes of a real header)
    let cases: &[(&str, usize, &[u8])] = &[
        ("UBI erase counter header", 0, b"UBI#\x01\x00\x00\x00"),
        ("UBI volume header", 0, b"UBI!\x01\x00\x00\x00"),
        ("UBIFS node", 0, b"\x31\x18\x10\x06"),
        ("JFFS2 filesystem", 0, b"\x85\x19\x02\xE0"),
        ("JFFS2 filesystem", 0, b"\x19\x85\xE0\x01"),
        ("CramFS filesystem", 16, b"Compressed ROMFS"),
        ("RomFS filesystem", 0, b"-rom1fs-"),
        ("UDF filesystem", 32768, b"\x00BEA01"),
        ("JFS filesystem", 32768, b"JFS1"),
        ("HPFS filesystem", 8192, b"\x49\xE8\x95\xF9\xC5\xE9\x53\xFA"),
        ("ReiserFS filesystem", 65588, b"ReIsEr2Fs"),
        ("UFS filesystem", 9564, b"\x19\x01\x54\x19"),
        ("UFS filesystem", 9564, b"\x54\x19\x01\x00"),
        ("HFS classic volume", 1024, b"BD"),
        ("QNX6 filesystem", 8192, b"\x22\x11\x19\x68"),
        ("QNX4 filesystem", 512, b"\x54\x19\x01\x00"),
        ("Minix filesystem", 1040, b"\x68\x24"),
        ("BeOS BFS filesystem", 544, b"BFS1"),
        ("uImage firmware image", 0, b"\x27\x05\x19\x56"),
        ("Device tree blob", 0, b"\xD0\x0D\xFE\xED"),
        ("Android boot image", 0, b"ANDROID!"),
        ("Android sparse image", 0, b"\x3A\xFF\x26\xED"),
        ("TRX firmware image", 0, b"HDR0"),
        ("CHK firmware image", 0, b"\x2A\x23\x24\x5E"),
        ("CFE bootloader", 28, b"CFE1CFE1"),
        ("CPIO newc archive", 0, b"070701"),
        ("CPIO newc archive", 0, b"070702"),
        ("Microsoft Cabinet archive", 0, b"MSCF\x00\x00\x00\x00"),
        ("ARJ archive", 0, b"\x60\xEA"),
        ("LZMA compressed data", 0, b"\x5D\x00\x00\x80\x00"),
        ("LZMA compressed data", 0, b"\x6D\x00\x00\x10\x00"),
        ("LZ4 legacy stream", 0, b"\x02\x21\x4C\x18"),
        ("Zstandard skippable frame", 0, b"\x5A\x2A\x4D\x18"),
        ("LZO compressed data", 0, b"\x89LZO\x00\x0D\x0A\x1A\x0A"),
        (
            "VirtualBox VDI disk image",
            0,
            b"<<< Oracle VM VirtualBox Disk Image >>>",
        ),
        ("VHDX disk image", 0, b"vhdxfile"),
        (
            "Apple UDIF disk image",
            0,
            b"koly\x00\x00\x00\x04\x00\x00\x02\x00",
        ),
        ("AFF forensic image", 0, b"AFF\x00"),
        (
            "Volume Shadow Copy store",
            0,
            b"\x6B\x87\x08\x38\x76\xC1\x48\x4E",
        ),
    ];
    for &(name, offset, bytes) in cases {
        let sample = at(offset, bytes);
        assert!(
            db.matches_at(&sample, offset)
                .iter()
                .any(|matched| matched.name == name),
            "{name} did not match {bytes:02X?} at offset {offset}"
        );
    }

    // The legacy compact-model bytes are not a real store signature.
    let legacy = at(0, b"vss\x01\x01\x00\x00\x00");
    assert!(
        db.matches_at(&legacy, 0)
            .iter()
            .all(|matched| matched.name != "Volume Shadow Copy store"),
        "legacy vss bytes must not identify as a Volume Shadow Copy store"
    );
}

#[test]
fn builtin_headers_identify_at_zero() {
    let db = SignatureDb::builtin();
    for signature in db.signatures() {
        let (offset, sample) = sample_for(signature);
        if offset != 0 {
            continue;
        }
        assert!(
            db.identify(&sample).is_some(),
            "{} was not identified",
            signature.name
        );
    }
}

#[test]
fn builtin_signatures_at_non_zero_offsets() {
    let db = SignatureDb::builtin();
    for (name, anchor) in [
        ("tar archive", 257usize),
        ("ISO9660 filesystem", 32769),
        ("ext2/3/4 filesystem", 1080),
        ("APFS container", 32),
        ("btrfs filesystem", 65600),
    ] {
        let signature = find(&db, name);
        let (offset, sample) = sample_for(signature);
        assert_eq!(offset, anchor, "{name}");
        assert!(
            db.matches_at(&sample, anchor)
                .iter()
                .any(|matched| matched.name.as_str() == name),
            "{name} does not match at {anchor}"
        );
        assert!(
            db.matches_at(&sample, 0).is_empty(),
            "{name} unexpectedly matches at 0"
        );
    }
}

#[test]
fn random_noise_matches_nothing() {
    let db = SignatureDb::builtin();
    let noise = noise(4096);
    assert!(db.identify(&noise).is_none());
    assert!(db.scan(&noise).is_empty());
    for offset in [0, 1, 512, 1080, 4096] {
        assert!(db.matches_at(&noise, offset).is_empty(), "offset {offset}");
    }
}

#[test]
fn short_input_never_panics() {
    let db = SignatureDb::builtin();
    assert!(db.matches_at(&[], 0).is_empty());
    assert!(db.matches_at(&[0u8; 4], 1080).is_empty());
    assert!(db.matches_at(&[0u8; 4], usize::MAX).is_empty());
    assert!(db.scan(&[]).is_empty());
    assert!(db.identify(&[]).is_none());
    for prefix in [&b""[..], &[0x89], &[0x50, 0x4B], &[0u8; 16]] {
        let _ = db.scan(prefix);
        let _ = db.identify(prefix);
    }
}

#[test]
fn scan_reports_offsets() {
    let db = db_with([signature("aa", "AA")]);
    let found = db.scan(&[0x00, 0xAA, 0x00, 0xAA]);
    let offsets: Vec<usize> = found.iter().map(|matched| matched.offset).collect();
    assert_eq!(offsets, [1, 3]);
}

#[test]
fn scan_takes_one_signature_per_offset() {
    let db = db_with([signature("short", "AA"), signature("long", "AA BB")]);
    let found = db.scan(&[0xAA, 0xBB]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].offset, 0);
    assert_eq!(found[0].signature.name.as_str(), "short");
}

#[test]
fn scan_caps_matches() {
    let db = db_with([signature("any byte", "??")]);
    let bytes = vec![0u8; MAX_SCAN_MATCHES + 16];
    let found = db.scan(&bytes);
    assert_eq!(found.len(), MAX_SCAN_MATCHES);
    assert_eq!(found.last().unwrap().offset, MAX_SCAN_MATCHES - 1);
}

#[test]
fn extension_and_category_lookup() {
    let db = SignatureDb::builtin();
    assert!(
        db.by_extension("jpg")
            .iter()
            .any(|signature| signature.name == "JPEG image")
    );
    assert!(
        db.by_extension(".JPG")
            .iter()
            .any(|signature| signature.name == "JPEG image")
    );
    assert_eq!(db.by_extension("tif").len(), 2);
    assert!(db.by_extension("nope").is_empty());

    let categories = db.categories();
    for expected in [
        "archive",
        "audio",
        "database",
        "disk image",
        "document",
        "email",
        "executable",
        "filesystem",
        "image",
        "log",
        "registry",
        "shortcut",
        "video",
    ] {
        assert!(
            categories.contains(&expected),
            "missing category {expected:?}"
        );
    }
    let mut sorted = categories.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, categories);
}

// ---------------------------------------------------------------------------
// Definitions, ranks, groups, import and export
// ---------------------------------------------------------------------------

fn definition(
    name: &str,
    extension: &str,
    group: &str,
    rank: i32,
    pattern: &str,
) -> SignatureDefinition {
    SignatureDefinition::new(name, extension, group, rank, pattern)
}

#[test]
fn definition_compiles_to_signature() {
    let definition = definition("JPEG image", ".JPG", "Image", 10, "FF D8 FF");
    let signature = definition.parse().unwrap();
    assert_eq!(signature.name, "JPEG image");
    assert_eq!(signature.extension, "jpg");
    assert_eq!(signature.category, "image");
    assert_eq!(signature.rank, 10);
    assert_eq!(signature.pattern, "FF D8 FF");
    assert_eq!(SignatureDefinition::from_signature(&signature), definition);

    // A plain parsed signature starts at rank 0.
    assert_eq!(
        Signature::parse("plain", "bin", "test", "AA").unwrap().rank,
        0
    );
}

#[test]
fn db_adds_looks_up_and_removes() {
    let mut db = SignatureDb::new();
    assert!(db.is_empty());
    db.add_definition(&definition("one", "bin", "test", 1, "AA"))
        .unwrap();
    db.add_definition(&definition("two", "bin", "test", 2, "BB"))
        .unwrap();
    assert_eq!(db.len(), 2);
    assert_eq!(db.get("two").unwrap().rank, 2);
    assert!(db.get("missing").is_none());
    assert_eq!(db.definitions().len(), 2);

    assert_eq!(db.remove("one"), 1);
    assert_eq!(db.remove("one"), 0);
    assert_eq!(db.len(), 1);
    let removed = db.remove_at(0).unwrap();
    assert_eq!(removed.name, "two");
    assert!(db.remove_at(0).is_none());
    assert!(db.is_empty());
}

#[test]
fn add_definition_rejects_bad_patterns() {
    let mut db = SignatureDb::new();
    assert_eq!(
        db.add_definition(&definition("bad", "bin", "test", 0, "GG"))
            .unwrap_err(),
        SignatureError::InvalidHex('G')
    );
    assert!(db.is_empty());
}

#[test]
fn signature_exposes_its_offset_bounds() {
    assert_eq!(signature("any", "AA").offset_bounds(), None);
    assert_eq!(signature("exact", "@4 AA").offset_bounds(), Some((4, 4)));
    assert_eq!(signature("range", "@2-8 AA").offset_bounds(), Some((2, 8)));
}

#[test]
fn scan_all_reports_every_signature_sorted_by_offset_and_rank() {
    let db = db_with([
        signature("low", "AA").with_rank(1),
        signature("other", "AA BB").with_rank(5),
        signature("high", "AA").with_rank(9),
    ]);
    let found = db.scan_all(&[0xAA, 0xBB, 0xAA]);
    let rows: Vec<(usize, &str, i32)> = found
        .iter()
        .map(|matched| {
            (
                matched.offset,
                matched.signature.name.as_str(),
                matched.rank,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (0, "high", 9),
            (0, "other", 5),
            (0, "low", 1),
            (2, "high", 9),
            (2, "low", 1),
        ]
    );
}

#[test]
fn scan_all_applies_offset_constraints_to_the_pattern() {
    let exact = db_with([signature("exact", "@2 AA")]);
    let found = exact.scan_all(&[0xAA, 0xAA, 0xAA]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].offset, 2);
    assert!(exact.scan_all(&[0xAA, 0xAA]).is_empty());

    let range = db_with([signature("range", "@1-2 AA")]);
    let offsets: Vec<usize> = range
        .scan_all(&[0xAA, 0xAA, 0xAA])
        .iter()
        .map(|matched| matched.offset)
        .collect();
    assert_eq!(offsets, [1, 2]);
}

#[test]
fn scan_all_caps_matches() {
    let db = db_with([signature("any byte", "??")]);
    let bytes = vec![0u8; MAX_SCAN_MATCHES + 16];
    let found = db.scan_all(&bytes);
    assert_eq!(found.len(), MAX_SCAN_MATCHES);
    assert_eq!(found.first().unwrap().offset, 0);
    assert_eq!(found.last().unwrap().offset, MAX_SCAN_MATCHES - 1);
}

#[test]
fn scan_all_caps_signatures() {
    let mut db = SignatureDb::new();
    for index in 0..MAX_SCAN_SIGNATURES {
        db.add(signature(&format!("filler {index}"), "@1000 ??").with_rank(1));
    }
    db.add(signature("high", "AB CD EF").with_rank(2));
    db.add(signature("low", "AB CD EF").with_rank(0));
    let found = db.scan_all(&[0xAB, 0xCD, 0xEF]);
    let names: Vec<&str> = found
        .iter()
        .map(|matched| matched.signature.name.as_str())
        .collect();
    assert_eq!(names, ["high"]);
}

#[test]
fn text_export_import_round_trips() {
    let db = SignatureDb::builtin();
    let exported = db.export_text();
    let mut imported = SignatureDb::new();
    let report = imported.import_text(&exported);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.added, db.len());
    assert_eq!(imported.signatures(), db.signatures());
    assert_eq!(imported.export_text(), exported);
}

#[test]
fn text_round_trips_ranks_and_groups() {
    let mut db = SignatureDb::new();
    db.add_definition(&definition("JPEG image", ".JPG", "Image", 10, "FF D8 FF"))
        .unwrap();
    db.add_definition(&definition(
        "PNG image",
        "png",
        "image",
        -3,
        "@4 89 50 ?? 47",
    ))
    .unwrap();
    let text = db.export_text();
    assert_eq!(
        text,
        "JPEG image\tjpg\timage\t10\tFF D8 FF\nPNG image\tpng\timage\t-3\t@4 89 50 ?? 47\n"
    );
    let mut imported = SignatureDb::new();
    let report = imported.import_text(&text);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(imported.signatures(), db.signatures());
    assert_eq!(imported.export_text(), text);
}

#[test]
fn text_import_reads_tabbed_and_spaced_lines() {
    let mut db = SignatureDb::new();
    let report = db.import_text("JPEG image\tjpg\timage\t10\tFF D8 FF\nPLAIN bin test 1 AA BB\n");
    assert!(report.is_clean(), "{report:?}");
    let jpeg = db.get("JPEG image").unwrap();
    assert_eq!(jpeg.pattern, "FF D8 FF");
    assert_eq!(jpeg.rank, 10);
    let plain = db.get("PLAIN").unwrap();
    assert_eq!(plain.pattern, "AA BB");
    assert_eq!(plain.rank, 1);
}

#[test]
fn text_import_skips_malformed_lines_with_warnings() {
    let text = "\
# comment

JPEG jpg image 10 FF D8 FF
missing fields
bad rank jpg image x AA
bad pattern jpg image 0 GG
PNG png image 5 89 50 4E 47
";
    let mut db = SignatureDb::new();
    let report = db.import_text(text);
    assert_eq!(report.added, 2);
    assert_eq!(report.skipped, 3);
    assert_eq!(report.warnings.len(), 3);
    assert!(report.warnings[0].starts_with("line 4:"), "{report:?}");
    assert!(report.warnings[1].starts_with("line 5:"), "{report:?}");
    assert!(report.warnings[2].starts_with("line 6:"), "{report:?}");
    assert!(db.get("JPEG").is_some());
    assert!(db.get("PNG").is_some());
}

#[test]
fn xml_import_reads_attributes_and_text() {
    let xml = r#"<?xml version="1.0"?>
<!-- a GREP database -->
<signatures>
  <signature name="JPEG image" extension="jpg" group="image" rank="&#49;0" pattern="FF D8 FF"/>
  <signature name="PNG &amp; image" ext="png" category="image" rank="20">
    89 50 4E 47 0D 0A 1A 0A
  </signature>
  <Signature name="ELF binary" ext="elf" group="executable">
    <pattern>7F 45 4C 46</pattern>
  </Signature>
</signatures>
"#;
    let mut db = SignatureDb::new();
    let report = db.import_xml(xml);
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.added, 3);
    assert_eq!(db.get("JPEG image").unwrap().rank, 10);
    let png = db.get("PNG & image").unwrap();
    assert_eq!(png.category, "image");
    assert_eq!(png.pattern, "89 50 4E 47 0D 0A 1A 0A");
    assert_eq!(db.get("ELF binary").unwrap().pattern, "7F 45 4C 46");
}

#[test]
fn xml_import_tolerates_malformed_documents() {
    let cases = [
        "<signature name=\"a\" pattern=\"AA\"",
        "<signature name=\"a\" pattern=\"AA\"></signature",
        "<signature name=\"a\" rank=\"nope\" pattern=\"AA\"/>",
        "<signature pattern=\"AA\"/>",
        "<signature name=\"a\"/>",
        "<signature name=\"a\" pattern=\"GG\"/>",
        "<signature name=\"a\" pattern=\"AA\">",
        "<!-- unclosed",
        "<?xml version=\"1.0\"",
    ];
    for xml in cases {
        let mut db = SignatureDb::new();
        let report = db.import_xml(xml);
        assert!(!report.is_clean(), "{xml:?} was accepted");
        assert!(db.is_empty(), "{xml:?} added a signature");
    }
}

#[test]
fn xml_import_keeps_the_signatures_it_read() {
    let xml = concat!(
        "<signature name=\"ok\" ext=\"bin\" pattern=\"AA\"/>",
        "<signature name=\"broken\" ext=\"bin\" pattern=\"GG\"/>",
        "<signature name=\"tail\" ext=\"bin\" pattern=\"BB\"",
    );
    let mut db = SignatureDb::new();
    let report = db.import_xml(xml);
    assert_eq!(report.added, 1);
    assert!(report.skipped >= 1);
    assert!(!report.warnings.is_empty());
    assert!(db.get("ok").is_some());
    assert!(db.get("broken").is_none());
    assert!(db.get("tail").is_none());
}

// ---------------------------------------------------------------------------
// YARA subset rules
// ---------------------------------------------------------------------------

fn yara_set(source: &str) -> YaraRuleSet {
    let mut set = YaraRuleSet::new();
    set.add_rule(source)
        .unwrap_or_else(|error| panic!("rule did not parse: {error}"));
    set
}

#[test]
fn yara_parses_header_meta_tags_and_strings() {
    let set = yara_set(
        r#"
        rule demo : tag1 tag2 {
            meta:
                author = "tester"
                score = 7
                negative = -2
                active = true
            strings:
                $a = "hello"
                $b = { 4D 5A }
                $c = /h.llo/
            condition:
                any of them
        }
        "#,
    );
    let rule = &set.rules()[0];
    assert_eq!(rule.name, "demo");
    assert_eq!(rule.tags, vec!["tag1".to_string(), "tag2".to_string()]);
    assert_eq!(
        rule.meta,
        vec![
            (
                "author".to_string(),
                YaraMetaValue::Text("tester".to_string())
            ),
            ("score".to_string(), YaraMetaValue::Integer(7)),
            ("negative".to_string(), YaraMetaValue::Integer(-2)),
            ("active".to_string(), YaraMetaValue::Boolean(true)),
        ]
    );
    assert_eq!(
        rule.string_ids().collect::<Vec<_>>(),
        vec!["$a", "$b", "$c"]
    );
}

#[test]
fn yara_text_strings_match_with_modifiers() {
    let set = yara_set(
        r#"rule text {
            strings:
                $plain = "Hi"
                $nocase = "HeLLo" nocase
                $wide = "Hi" wide
                $both = "Hi" wide ascii
            condition:
                any of them
        }"#,
    );
    // Without a modifier a text string is ascii; wide ascii matches both.
    let plain = set.scan(b"xHi");
    assert_eq!(
        plain[0].strings,
        vec![("$plain".to_string(), 1..3), ("$both".to_string(), 1..3)]
    );
    // nocase folds ASCII case.
    let folded = set.scan(b"say hello");
    assert_eq!(folded[0].strings, vec![("$nocase".to_string(), 4..9)]);
    // wide matches UTF-16LE, and wide plus ascii matches both forms.
    let wide = set.scan(b"H\x00i\x00");
    assert_eq!(
        wide[0].strings,
        vec![("$wide".to_string(), 0..4), ("$both".to_string(), 0..4),]
    );
    let ascii = set.scan(b"Hi");
    assert_eq!(
        ascii[0].strings,
        vec![("$plain".to_string(), 0..2), ("$both".to_string(), 0..2),]
    );
}

#[test]
fn yara_hex_strings_match_wildcards_and_jumps() {
    let set = yara_set(
        r#"rule hex {
            strings:
                $mz = { 4D 5A ?? 90 }
                $nibble = { ?F 5A }
                $jump = { 41 42 [1-3] 43 }
            condition:
                $mz and $nibble and $jump
        }"#,
    );
    let data = b"MZ\xff\x90\x4F\x5AABxxC";
    let matches = set.scan(data);
    assert_eq!(matches.len(), 1);
    let ids: Vec<&str> = matches[0]
        .strings
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    assert_eq!(ids, vec!["$mz", "$nibble", "$jump"]);
    assert_eq!(matches[0].strings[0].1, 0..4);
    assert_eq!(matches[0].strings[1].1, 4..6);
    assert_eq!(matches[0].strings[2].1, 6..11);
    // A byte that misses the wildcard fails the rule.
    assert!(set.scan(b"MZ\xff\x91\x4F\x5AABxxC").is_empty());
    // The jump range is exact: a `C` outside it does not match.
    assert!(set.scan(b"MZ\xff\x90\x4F\x5AABxxxxC").is_empty());
}

#[test]
fn yara_regex_strings_use_the_regex_engine() {
    let set = yara_set(
        r#"rule re {
            strings:
                $r = /ab+c/
                $flag = /xy/i
                $unused = /q+/
            condition:
                $r and $flag
        }"#,
    );
    let matches = set.scan(b"xxabbbcyyXY");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].strings[0], ("$r".to_string(), 2..7));
    assert_eq!(matches[0].strings[1], ("$flag".to_string(), 9..11));

    // An invalid regular expression is a positioned error.
    let error =
        YaraRule::parse(r#"rule bad { strings: $a = /(unclosed/ condition: $a }"#).unwrap_err();
    assert!(matches!(error.kind, YaraErrorKind::InvalidRegex(_)));
    assert!(error.position > 0);
}

#[test]
fn yara_conditions_combine_references_counts_and_filesize() {
    let set = yara_set(
        r#"rule cond {
            strings:
                $a = "aa"
                $b = "bb"
            condition:
                ($a or $b) and not ($a and $b) and #a >= 1 and filesize > 2
        }"#,
    );
    // $a matches twice in "aaa", $b not at all.
    let matches = set.scan(b"aaa");
    assert_eq!(matches.len(), 1);
    assert_eq!(
        matches[0].strings,
        vec![("$a".to_string(), 0..2), ("$a".to_string(), 1..3)]
    );
    // Both strings present: the exclusive or fails.
    assert!(set.scan(b"aabb").is_empty());
    // Too short for filesize > 2.
    assert!(set.scan(b"aa").is_empty());
}

#[test]
fn yara_string_counts_and_offsets() {
    let set = yara_set(
        r#"rule counts {
            strings:
                $x = "x"
            condition:
                #x == 3 and @x == 1
        }"#,
    );
    assert_eq!(set.scan(b"axxx").len(), 1);
    assert!(set.scan(b"xx").is_empty());
}

#[test]
fn yara_of_expressions() {
    let any = yara_set(r#"rule any { strings: $a = "a" $b = "b" condition: any of them }"#);
    assert_eq!(any.scan(b"zzb").len(), 1);
    assert!(any.scan(b"zzz").is_empty());

    let all = yara_set(r#"rule all { strings: $a = "a" $b = "b" condition: all of them }"#);
    assert_eq!(all.scan(b"ab").len(), 1);
    assert!(all.scan(b"a").is_empty());

    let two = yara_set(r#"rule two { strings: $a = "a" $b = "b" $c = "c" condition: 2 of them }"#);
    assert_eq!(two.scan(b"a").len(), 0);
    assert_eq!(two.scan(b"ab").len(), 1);
    assert_eq!(two.scan(b"abc").len(), 1);

    let listed =
        yara_set(r#"rule listed { strings: $a = "a" $b = "b" $c = "c" condition: 2 of ($a, $b) }"#);
    assert_eq!(listed.scan(b"ab").len(), 1);
    assert!(listed.scan(b"ac").is_empty());

    // An empty string set satisfies neither any nor all.
    let empty = yara_set("rule empty { condition: all of them }");
    assert!(empty.scan(b"anything").is_empty());
}

#[test]
fn yara_caps_rules_strings_and_matches() {
    let mut set = YaraRuleSet::new();
    for index in 0..MAX_YARA_RULES {
        set.add_rule(&format!("rule r{index} {{ condition: true }}"))
            .unwrap();
    }
    let error = set.add_rule("rule extra { condition: true }").unwrap_err();
    assert_eq!(error.kind, YaraErrorKind::TooManyRules(MAX_YARA_RULES));

    let mut strings = String::from("rule big { strings: ");
    for index in 0..=MAX_YARA_STRINGS {
        strings.push_str(&format!("$s{index} = \"x\" "));
    }
    strings.push_str("condition: any of them }");
    let error = YaraRule::parse(&strings).unwrap_err();
    assert_eq!(error.kind, YaraErrorKind::TooManyStrings(MAX_YARA_STRINGS));

    let many = yara_set(r#"rule many { strings: $a = "A" condition: true }"#);
    let data = vec![b'A'; MAX_YARA_STRING_MATCHES + 32];
    let matches = many.scan(&data);
    assert_eq!(matches[0].strings.len(), MAX_YARA_STRING_MATCHES);
}

#[test]
fn yara_reports_positioned_errors() {
    assert_eq!(
        YaraRule::parse("rule { condition: true }")
            .unwrap_err()
            .kind,
        YaraErrorKind::Expected("a rule name")
    );
    assert_eq!(
        YaraRule::parse("rule r { condition: }").unwrap_err().kind,
        YaraErrorKind::EmptyCondition
    );
    assert_eq!(
        YaraRule::parse("rule r { }").unwrap_err().kind,
        YaraErrorKind::MissingCondition
    );
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = \"abc condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::UnterminatedText
    ));
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = { 4D 5 } condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::InvalidHexByte(_)
    ));
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = { 41 [9-2] 42 } condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::InvalidJump(_)
    ));
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = \"x\" frobnicate condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::UnknownModifier(name) if name == "frobnicate"
    ));
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = /x/ wide condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::UnsupportedModifier(_)
    ));
    assert!(matches!(
        YaraRule::parse("rule r { strings: $a = \"x\" $a = \"y\" condition: $a }")
            .unwrap_err()
            .kind,
        YaraErrorKind::DuplicateString(_)
    ));
    assert!(matches!(
        YaraRule::parse("rule r { condition: $missing }")
            .unwrap_err()
            .kind,
        YaraErrorKind::UnknownString(id) if id == "$missing"
    ));
    assert!(matches!(
        YaraRule::parse("/* open").unwrap_err().kind,
        YaraErrorKind::UnterminatedComment
    ));

    // The position points at the offending token.
    let error = YaraRule::parse("rule r { condition: $missing }").unwrap_err();
    assert_eq!(error.position, "rule r { condition: ".len());
}

#[test]
fn yara_caps_condition_nesting() {
    let source = format!(
        "rule deep {{ condition: {}true{} }}",
        "(".repeat(200),
        ")".repeat(200)
    );
    assert!(matches!(
        YaraRule::parse(&source).unwrap_err().kind,
        YaraErrorKind::TooDeep(_)
    ));
}

#[test]
fn yara_hostile_rules_and_data_never_panic() {
    let set = yara_set(
        r#"rule hostile {
            strings:
                $h = { 41 [0-4096] 42 }
                $t = "AB"
                $w = "AB" wide nocase
                $r = /A+B?/
            condition:
                any of them
        }"#,
    );
    for len in [0, 1, 2, 3, 64, 4096] {
        let _ = set.scan(&noise(len));
    }
    for source in [
        "",
        "rule",
        "rule r",
        "rule r {",
        "rule r { strings:",
        "rule r { strings: $a =",
        "rule r { strings: $a = \"",
        "rule r { strings: $a = {",
        "rule r { condition:",
        "rule r { condition: (",
        "rule r { condition: 1 of }",
        "rule r {}",
        "$a = 1",
    ] {
        assert!(YaraRule::parse(source).is_err(), "{source:?} was accepted");
    }
}

// ---------------------------------------------------------------------------
// YARA modules, modifiers, attributes and namespaces
// ---------------------------------------------------------------------------

/// A minimal PE32 image with two sections and a CLR data directory.
fn sample_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x500];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    bytes[coff..coff + 2].copy_from_slice(&0x14Cu16.to_le_bytes());
    bytes[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    let optional_size = 0xE0u16;
    bytes[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());
    let optional = coff + 20;
    bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    bytes[optional + 16..optional + 20].copy_from_slice(&0x1010u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
    bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
    let directory = optional + 96 + 14 * 8;
    bytes[directory..directory + 4].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&0x48u32.to_le_bytes());
    let table = optional + optional_size as usize;
    bytes[table..table + 5].copy_from_slice(b".text");
    bytes[table + 8..table + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[table + 12..table + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[table + 16..table + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[table + 20..table + 24].copy_from_slice(&0x200u32.to_le_bytes());
    let data_section = table + 40;
    bytes[data_section..data_section + 5].copy_from_slice(b".data");
    bytes[data_section + 8..data_section + 12].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[data_section + 12..data_section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[data_section + 16..data_section + 20].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[data_section + 20..data_section + 24].copy_from_slice(&0x400u32.to_le_bytes());
    for (index, byte) in bytes[0x400..0x500].iter_mut().enumerate() {
        *byte = if index % 2 == 0 { 0x00 } else { 0xFF };
    }
    bytes
}

/// A minimal 64-bit little-endian ELF header.
fn sample_elf() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x100];
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[6] = 1;
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    bytes[60..62].copy_from_slice(&5u16.to_le_bytes());
    bytes
}

#[test]
fn yara_imports_and_the_pe_module() {
    let set = yara_set(
        r#"
        import "pe"
        rule pe_rule {
            condition:
                pe.is_pe == 1 and
                pe.number_of_sections == 2 and
                pe.machine == 0x14c and
                pe.entry_point == 0x210 and
                entrypoint == 0x210 and
                pe.sections[0].name == ".text" and
                pe.sections[0].raw_data_size == 0x200 and
                pe.sections[0].entropy == 0 and
                pe.sections[1].entropy == 1 and
                defined pe.sections[1].name and
                not defined pe.sections[9].name
        }
        "#,
    );
    assert_eq!(set.scan(&sample_pe()).len(), 1);
    assert!(set.scan(b"not a pe").is_empty());
}

#[test]
fn yara_dotnet_module_reads_the_clr_directory() {
    let set = yara_set(r#"import "dotnet" rule dotnet_rule { condition: dotnet.is_dotnet == 1 }"#);
    assert_eq!(set.scan(&sample_pe()).len(), 1);
    assert!(set.scan(b"MZ").is_empty());
}

#[test]
fn yara_elf_module_reads_the_header() {
    let set = yara_set(
        r#"
        import "elf"
        rule elf_rule {
            condition:
                elf.is_elf == 1 and
                elf.type == 3 and
                elf.machine == 0x3e and
                elf.entry_point == 0x401000 and
                elf.number_of_sections == 5 and
                entrypoint == 0x401000
        }
        "#,
    );
    assert_eq!(set.scan(&sample_elf()).len(), 1);
    assert!(set.scan(b"MZ").is_empty());
}

#[test]
fn yara_math_hash_and_console_modules() {
    let set = yara_set(
        r#"
        import "math"
        import "hash"
        import "console"
        rule modules {
            condition:
                math.entropy(0, filesize) > 1 and
                math.mean(0, filesize) == 98 and
                math.in_range(5, 1, 10) and
                not math.in_range(11, 1, 10) and
                math.min(3, 7) == 3 and
                math.max(3, 7) == 7 and
                math.to_number(true) == 1 and
                math.abs(-4) == 4 and
                hash.md5(0, filesize) == "900150983cd24fb0d6963f7d28e17f72" and
                hash.sha1(0, filesize) == "a9993e364706816aba3e25717850c26c9cd0d89d" and
                hash.sha256(0, filesize) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" and
                hash.md5("abc") == "900150983cd24fb0d6963f7d28e17f72" and
                console.log("three modules", filesize)
        }
        "#,
    );
    assert_eq!(set.scan(b"abc").len(), 1);
    assert!(set.scan(b"ab").is_empty());
}

#[test]
fn yara_xor_base64_fullword_and_private_modifiers() {
    let xored: Vec<u8> = b"abc".iter().map(|byte| byte ^ 0x42).collect();
    let hello_xor: Vec<u8> = b"hello".iter().map(|byte| byte ^ 0x01).collect();
    let set = yara_set(
        r#"rule mods {
            strings:
                $xor = "abc" xor(0x42)
                $any = "hello" xor
                $b64 = "abc" base64
                $b64w = "abc" base64wide
                $word = "cat" fullword
                $secret = "hidden" private
            condition:
                any of them
        }"#,
    );
    let mut data = Vec::new();
    data.extend_from_slice(&xored);
    data.extend_from_slice(&hello_xor);
    data.extend_from_slice(b" YWJj ");
    for byte in b"YWJj" {
        data.push(*byte);
        data.push(0);
    }
    data.extend_from_slice(b" cat hidden");
    let matches = set.scan(&data);
    assert_eq!(matches.len(), 1);
    let ids: Vec<&str> = matches[0]
        .strings
        .iter()
        .map(|(id, _)| id.as_str())
        .collect();
    for wanted in ["$xor", "$any", "$b64", "$b64w", "$word"] {
        assert!(ids.contains(&wanted), "{wanted} did not match: {ids:?}");
    }
    assert!(!ids.contains(&"$secret"), "a private string was reported");

    // A fullword match may not sit inside a longer word.
    let fullword = yara_set(r#"rule word { strings: $w = "cat" fullword condition: $w }"#);
    assert_eq!(fullword.scan(b"cat").len(), 1);
    assert_eq!(fullword.scan(b"cat.").len(), 1);
    assert!(fullword.scan(b"concatenate").is_empty());

    // base64 matches at every alignment.
    let encoded = yara_set(r#"rule b { strings: $b = "abc" base64 condition: $b }"#);
    assert_eq!(encoded.scan(b"xxYWJjyy").len(), 1);
}

#[test]
fn yara_string_sets_and_for_of_iteration() {
    let set = yara_set(
        r#"rule iteration {
            strings:
                $a1 = "a"
                $a2 = "b"
                $c = "c"
            condition:
                all of ($a*) and
                for all of ($a*) : ( $ and # >= 1 and @ >= 0 and ! == 1 ) and
                for any of them : ( $ == true )
        }"#,
    );
    assert_eq!(set.scan(b"ab").len(), 1);
    assert!(set.scan(b"a").is_empty());

    let none = yara_set(r#"rule none { strings: $a = "a" condition: none of them }"#);
    assert_eq!(none.scan(b"zzz").len(), 1);
    assert!(none.scan(b"a").is_empty());
}

#[test]
fn yara_namespaces_externals_and_rule_attributes() {
    let mut set = YaraRuleSet::new();
    set.define_external("limit", YaraMetaValue::Integer(3))
        .unwrap();
    set.add_source_in("ns1", r#"rule ext { condition: filesize >= limit }"#)
        .unwrap();
    set.add_source_in("ns1", "rule same { condition: true }")
        .unwrap();
    set.add_source_in("ns2", "rule same { condition: true }")
        .unwrap();
    set.add_source_in(
        "ns2",
        r#"
        private rule hidden { condition: true }
        global rule gate { condition: filesize > 2 }
        rule shown { condition: true }
        "#,
    )
    .unwrap();

    assert_eq!(set.namespaces(), vec!["ns1", "ns2"]);
    assert_eq!(set.rules_in("ns1").len(), 2);
    assert_eq!(set.rules_in("ns2").len(), 4);
    assert_eq!(set.len(), 6);

    let matches = set.scan(b"abc");
    let names: Vec<&str> = matches.iter().map(|found| found.rule.as_str()).collect();
    assert!(names.contains(&"ext"));
    assert!(names.contains(&"same"));
    assert!(names.contains(&"shown"));
    assert!(!names.contains(&"hidden"));
    assert!(!names.contains(&"gate"));
    let shown = matches.iter().find(|found| found.rule == "shown").unwrap();
    assert_eq!(shown.namespace, "ns2");

    // The global rule gates ns2 only.
    let short = set.scan(b"ab");
    assert!(!short.iter().any(|found| found.rule == "shown"));
    assert!(
        !short
            .iter()
            .any(|found| found.rule == "same" && found.namespace == "ns2")
    );
    assert!(
        short
            .iter()
            .any(|found| found.rule == "same" && found.namespace == "ns1")
    );

    // A duplicate name is only an error in the same namespace.
    let error = set
        .add_source_in("ns1", "rule same { condition: true }")
        .unwrap_err();
    assert!(matches!(error.kind, YaraErrorKind::DuplicateRule(name) if name == "same"));

    // Standalone parsing with an external map.
    let rule = YaraRule::parse_with_externals(
        "rule ext { condition: limit == 7 }",
        &[("limit".to_string(), YaraMetaValue::Integer(7))],
    )
    .unwrap();
    assert_eq!(rule.name, "ext");
}

#[test]
fn yara_include_reads_local_files_with_bounds() {
    let dir = std::env::temp_dir().join(format!("hexcraft-yara-include-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let grandchild = dir.join("grandchild.yar");
    let child = dir.join("child.yar");
    std::fs::write(&grandchild, "rule grandchild { condition: true }").unwrap();
    std::fs::write(
        &child,
        format!(
            "include \"{}\"\nrule child {{ condition: true }}",
            grandchild.display()
        ),
    )
    .unwrap();

    let source = format!(
        "rule parent {{ condition: true }}\ninclude \"{}\"",
        child.display()
    );
    let mut set = YaraRuleSet::new();
    set.add_source(&source).unwrap();
    assert_eq!(set.len(), 3);

    let top = dir.join("top.yar");
    std::fs::write(&top, &source).unwrap();
    let mut from_file = YaraRuleSet::new();
    from_file.add_file(&top).unwrap();
    assert_eq!(from_file.len(), 3);

    // A missing include is a positioned error.
    let error = set
        .add_source("include \"/nonexistent/hexcraft.yar\"")
        .unwrap_err();
    assert!(matches!(error.kind, YaraErrorKind::IncludeFailed(_)));

    // include is not a single-rule statement.
    assert_eq!(
        YaraRule::parse("include \"x.yar\"").unwrap_err().kind,
        YaraErrorKind::IncludeNotAllowed
    );

    // Include depth is bounded: a cycle of files ends in an error.
    let mut contents = "rule last { condition: true }".to_string();
    for index in (0..12).rev() {
        let path = dir.join(format!("chain{index}.yar"));
        std::fs::write(&path, &contents).unwrap();
        contents = format!("include \"{}\"", path.display());
    }
    let mut deep = YaraRuleSet::new();
    let error = deep.add_source(&contents).unwrap_err();
    assert!(matches!(error.kind, YaraErrorKind::IncludeFailed(_)));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn yara_condition_syntax_reads_data_and_arithmetic() {
    let set = yara_set(
        r#"rule syntax {
            strings:
                $mz = "MZ"
                $aa = "aa"
            condition:
                uint16(0) == 0x5A4D and
                uint16be(0) == 0x4D5A and
                int32be(4) == 258 and
                filesize == 12 and
                $mz at 0 and
                $aa at 9 and
                $aa in (8..11) and
                #aa == 1 and
                #aa in (9..9) == 1 and
                1 + 2 * 3 == 7 and
                (1 + 2) * 3 == 9 and
                10 / 3 == 3 and
                10 % 3 == 1 and
                1 << 4 == 16 and
                0xFF & 0x0F == 0x0F and
                0x0F | 0xF0 == 0xFF and
                0x0F ^ 0xFF == 0xF0 and
                ~0 & 0xFF == 0xFF and
                "abc" == "abc" and "abc" < "abd" and not ("abc" == "abd")
        }"#,
    );
    let mut data = b"MZ".to_vec();
    data.extend_from_slice(&[0, 0, 0, 0, 1, 2]);
    data.extend_from_slice(b"xaay");
    assert_eq!(data.len(), 12);
    assert_eq!(set.scan(&data).len(), 1);
    assert!(set.scan(b"MZ").is_empty());
}

#[test]
fn yara_hostile_module_rules_never_panic() {
    let set = yara_set(
        r#"
        import "pe"
        import "math"
        import "hash"
        rule hostile {
            strings:
                $x = "AB" xor(1-255) fullword
                $b = "AB" base64wide
                $w = { 41 [0-64] 42 }
            condition:
                for any of them : ( # > 0 or @ >= 0 or ! > 0 ) and
                pe.sections[0].entropy >= 0 and
                math.entropy(0, filesize) >= 0 and
                hash.md5(0, filesize) != "" and
                uint32(0) != 0
        }
        "#,
    );
    let _ = set.scan(&sample_pe());
    let _ = set.scan(&noise(4096));
    for source in [
        "import \"nope\" rule r { condition: true }",
        "rule r { condition: pe.is_pe }",
        "import \"pe\" rule r { condition: pe.nope }",
        "import \"math\" rule r { condition: math.nope(1) }",
        "import \"math\" rule r { condition: math.min(1) }",
        "rule r { condition: uint16( }",
        "rule r { strings: $a = \"x\" xor( } condition: $a }",
        "rule r { strings: $a = \"x\" xor(300) } condition: $a }",
        "rule r { condition: for any of them : ( }",
        "rule r { condition: $ in (0..1) }",
        "rule r { condition: any of ($nope) }",
        "rule r { condition: 1 of }",
    ] {
        assert!(YaraRule::parse(source).is_err(), "{source:?} was accepted");
    }
}

#[test]
fn yara_caps_string_variants() {
    let long = "A".repeat(64 * 1024);
    let source = format!("rule r {{ strings: $a = \"{long}\" xor condition: $a }}");
    let error = YaraRule::parse(&source).unwrap_err();
    assert!(matches!(error.kind, YaraErrorKind::TooManyVariants(_)));
}
