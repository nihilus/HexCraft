//! Tests for known-file hash sets.

use hexcraft::checksums::Algorithm;
use hexcraft::hashset::{
    FileHashes, HashCategory, HashSetError, KnownFiles, MAX_LINE_LENGTH, MAX_METADATA_LENGTH,
};

/// A small NSRL extract: BOM, quoted header and fields, CRLF, a doubled quote,
/// a comma inside a field, a duplicate row and two bad rows.
const NSRL: &str = concat!(
    "\u{feff}\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\",\"FileSize\",\"ProductCode\",\"OpSystemCode\",\"SpecialCode\"\r\n",
    "\"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709\",\"D41D8CD98F00B204E9800998ECF8427E\",\"0\",\"empty \"\"quoted\"\".dll\",\"0\",\"PROD-A\",\"Windows XP\",\"\"\r\n",
    "\"A9993E364706816ABA3E25717850C26C9CD0D89D\",\"900150983CD24FB0D6963F7D28E17F72\",\"352441C2\",\"abc.dll\",\"1234\",\"PROD-B, Inc\",\"Windows 7\",\"\"\r\n",
    "\"A9993E364706816ABA3E25717850C26C9CD0D89D\",\"900150983CD24FB0D6963F7D28E17F72\",\"352441C2\",\"abc-copy.dll\",\"1234\",\"PROD-B, Inc\",\"Windows 7\",\"\"\r\n",
    "\"not-a-hash\",\"also-not\",\"nope\",\"bad.dll\",\"oops\",\"PROD-C\",\"Linux\",\"\"\r\n",
    "\"\",\"\",\"\",\"blank.dll\",\"10\",\"PROD-D\",\"Linux\",\"\"\r\n",
);

#[test]
fn imports_nsrl_csv_and_looks_up_digests() {
    let mut set = KnownFiles::new();
    let report = set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    assert_eq!(report.rows, 5);
    assert_eq!(report.imported, 6);
    assert_eq!(report.duplicates, 3);
    assert_eq!(report.errors, 2);
    assert!(!report.truncated);
    assert_eq!(set.len(), 6);
    assert_eq!(set.entries().count(), 6);

    // SHA-1, MD5 and CRC32, in any case.
    assert!(set.contains(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"));
    assert!(set.contains(Algorithm::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    assert!(set.contains(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e"));
    assert!(set.contains(Algorithm::Crc32, "352441c2"));
    // NSRL writes CRC32 values without leading zeros.
    assert!(set.contains(Algorithm::Crc32, "0"));
    assert!(set.contains(Algorithm::Crc32, "00000000"));

    assert!(!set.contains(Algorithm::Sha1, "ffffffffffffffffffffffffffffffffffffffff"));
    assert!(!set.contains(Algorithm::Sha1, "not-hex"));
    // The same bytes under another algorithm are another digest.
    assert!(!set.contains(
        Algorithm::Sha256,
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
    ));

    let entry = set
        .find(Algorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d")
        .unwrap();
    assert_eq!(entry.algorithm, Algorithm::Sha1);
    assert_eq!(entry.name, "abc.dll"); // the duplicate row did not replace it
    assert_eq!(entry.size, 1234);
    assert_eq!(entry.source, "PROD-B, Inc");

    assert_eq!(
        set.find(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e")
            .unwrap()
            .name,
        "empty \"quoted\".dll"
    );

    // Importing the same set again only counts duplicates: three rows of
    // three digests each, including the row that duplicated another one.
    let report = set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    assert_eq!(report.imported, 0);
    assert_eq!(report.duplicates, 9);
    assert_eq!(report.errors, 2);
    assert_eq!(set.len(), 6);
}

#[test]
fn reports_statistics_and_summary() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let stats = set.stats();
    assert_eq!(stats.unique_digests, 6);
    assert_eq!(stats.count(Algorithm::Sha1), 2);
    assert_eq!(stats.count(Algorithm::Md5), 2);
    assert_eq!(stats.count(Algorithm::Crc32), 2);
    assert_eq!(stats.count(Algorithm::Sha256), 0);
    assert_eq!(stats.sources.len(), 2);
    assert!(stats.sources.contains("PROD-A"));
    assert!(stats.sources.contains("PROD-B, Inc"));
    // Three entries carry 1234 and three carry 0.
    assert_eq!(stats.total_size, 3702);

    let summary = set.summary();
    assert!(summary.contains("entries: 6"));
    assert!(summary.contains("sources: 2"));
    assert!(summary.contains("total size: 3702 bytes"));
    assert!(summary.contains("SHA-1: 2"));
    assert!(summary.contains("CRC-32 (IEEE): 2"));
    assert!(!summary.contains("SHA-256"));
}

#[test]
fn csv_export_round_trips_every_algorithm() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let mut extra = 0;
    for (name, algorithm) in [
        ("CRC16", Algorithm::Crc16),
        ("CRC32", Algorithm::Crc32),
        ("Adler32", Algorithm::Adler32),
        ("MD5", Algorithm::Md5),
        ("SHA-1", Algorithm::Sha1),
        ("SHA-256", Algorithm::Sha256),
        ("SHA-512", Algorithm::Sha512),
    ] {
        let digest = algorithm.compute(b"hexcraft");
        let text = format!("{name}:{digest} via {name}\n");
        let report = set.import_plain_text(&text, Algorithm::Sha1).unwrap();
        assert_eq!(report.imported, 1, "{name}");
        extra += 1;
    }

    let csv = set.to_csv();
    assert!(csv.starts_with("\"SHA-1\",\"MD5\",\"CRC32\",\"SHA-256\""));
    assert!(csv.contains("\"FileName\",\"FileSize\",\"ProductCode\""));
    assert_eq!(csv.lines().count(), 1 + 6 + extra);

    let mut again = KnownFiles::new();
    let report = again.import_nsrl_csv(&csv, usize::MAX).unwrap();
    assert_eq!(report.imported, 6 + extra);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 0);
    assert_eq!(again, set);
    assert_eq!(again.stats(), set.stats());
    assert_eq!(
        again
            .find(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
            .unwrap()
            .name,
        "empty \"quoted\".dll"
    );
}

#[test]
fn matches_columns_by_name() {
    let csv = "\"FileName\",\"ProductCode\",\"SHA-256\",\"FileSize\"\r\n\
               \"a.bin\",\"Prod X\",\"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855\",\"7\"\r\n";
    let mut set = KnownFiles::new();
    let report = set.import_nsrl_csv(csv, 10).unwrap();
    assert_eq!(report.rows, 1);
    assert_eq!(report.imported, 1);
    assert_eq!(report.errors, 0);
    let entry = set
        .find(
            Algorithm::Sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
    assert_eq!(entry.name, "a.bin");
    assert_eq!(entry.size, 7);
    assert_eq!(entry.source, "Prod X");
}

#[test]
fn imports_headerless_nsrl_rows() {
    let csv = "A9993E364706816ABA3E25717850C26C9CD0D89D,900150983CD24FB0D6963F7D28E17F72,352441C2,abc.dll,1234,PROD-B,Windows 7,\r\n";
    let mut set = KnownFiles::new();
    let report = set.import_nsrl_csv(csv, 10).unwrap();
    assert_eq!(report.rows, 1);
    assert_eq!(report.imported, 3);
    assert_eq!(report.errors, 0);
    assert!(set.contains(Algorithm::Sha1, "A9993E364706816ABA3E25717850C26C9CD0D89D"));
    assert!(set.contains(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72"));
    assert_eq!(
        set.find(Algorithm::Crc32, "352441C2").unwrap().name,
        "abc.dll"
    );
}

#[test]
fn row_cap_stops_the_import() {
    let mut set = KnownFiles::new();
    let report = set.import_nsrl_csv(NSRL, 2).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 6);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 0);
    assert!(report.truncated);
    assert_eq!(set.len(), 6);
}

#[test]
fn imports_plain_text() {
    let mut set = KnownFiles::new();
    let text = "\
# known files
SHA-1:DA39A3EE5E6B4B0D3255BFEF95601890AFD80709 empty file.dll
900150983CD24FB0D6963F7D28E17F72 bare md5
md5:d41d8cd98f00b204e9800998ecf8427e lower case algorithm
not hex at all
SHA-1:1234
";
    let report = set.import_plain_text(text, Algorithm::Md5).unwrap();
    assert_eq!(report.rows, 5);
    assert_eq!(report.imported, 3);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 2);
    assert_eq!(set.len(), 3);
    assert_eq!(
        set.find(Algorithm::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709")
            .unwrap()
            .name,
        "empty file.dll"
    );
    assert_eq!(
        set.find(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
            .unwrap()
            .name,
        "bare md5"
    );
    assert!(set.contains(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e"));
}

#[test]
fn empty_and_garbage_inputs_error() {
    let mut set = KnownFiles::new();
    assert_eq!(set.import_nsrl_csv("", 10), Err(HashSetError::Empty));
    assert_eq!(
        set.import_nsrl_csv(" \r\n\r\n", 10),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_nsrl_csv("hello world\r\nthis is not a hash set\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert_eq!(
        set.import_nsrl_csv("\"FileName\",\"FileSize\"\r\nx.bin,1\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert_eq!(
        set.import_plain_text("", Algorithm::Sha1),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_plain_text("# only a comment\n", Algorithm::Sha1),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_plain_text("zzzz\n", Algorithm::Sha1),
        Err(HashSetError::NoValidRows)
    );
    assert!(set.is_empty());
}

#[test]
fn header_only_csv_imports_nothing() {
    let mut set = KnownFiles::new();
    let report = set.import_nsrl_csv("\"SHA-1\",\"MD5\"\r\n", 10).unwrap();
    assert_eq!(report.rows, 0);
    assert_eq!(report.imported, 0);
    assert_eq!(report.errors, 0);
    assert!(!report.truncated);
    assert!(set.is_empty());
}

#[test]
fn filters_files_into_known_and_unknown() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let files = vec![
        FileHashes::new(
            "known-sha1.bin",
            10,
            vec![(
                Algorithm::Sha1,
                "da39a3ee5e6b4b0d3255bfef95601890afd80709".into(),
            )],
        ),
        FileHashes::new(
            "known-md5.bin",
            20,
            vec![(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e".into())],
        ),
        FileHashes::new(
            "mixed.bin",
            30,
            vec![
                (
                    Algorithm::Sha1,
                    "ffffffffffffffffffffffffffffffffffffffff".into(),
                ),
                (Algorithm::Crc32, "352441c2".into()),
            ],
        ),
        FileHashes::new(
            "unknown.bin",
            40,
            vec![(
                Algorithm::Sha1,
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
            )],
        ),
        FileHashes::new("no-hashes.bin", 50, vec![]),
    ];
    let filtered = set.filter(files);
    let known: Vec<&str> = filtered
        .known
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let unknown: Vec<&str> = filtered
        .unknown
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(known, ["known-sha1.bin", "known-md5.bin", "mixed.bin"]);
    assert_eq!(unknown, ["unknown.bin", "no-hashes.bin"]);
}

// ---------------------------------------------------------------------------
// EnCase hash sets
// ---------------------------------------------------------------------------

/// The EnCase CSV hash set text form, as NIST documents creating it by hand:
/// a header row and one line per file, with the MD5 in the `hash` column.
const ENCASE_HSH: &str = concat!(
    "\"file_id\",\"hashset_id\",\"file_name\",\"directory\",\"hash\",\"file_size\",\"date_modified\",\"comments\"\r\n",
    "1,1,\"ADR001.JPG\",,\"6399D93EC5AEA0B5301CC0BC012F3E73\",216775,03/03/2000,\"KNOWN\"\r\n",
    "2,1,\"ADR002.JPG\",,\"DAFFAF4DD6A7A16C235D56832FCADF59\",188032,03/03/2000,\"KNOWN\"\r\n",
    "3,1,\"bad.JPG\",,\"this is not a hash\",1,03/03/2000,\"\"\r\n",
);

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn md5_of(data: &[u8]) -> [u8; 16] {
    Algorithm::Md5.raw(data).try_into().expect("16 bytes")
}

/// A synthetic EnCase legacy binary hash set: the 16-byte header, the count,
/// the UTF-16LE name and category fields, then 18-byte MD5 records.
fn encase_binary(hashes: &[[u8; 16]], name: &str, category: &str) -> Vec<u8> {
    let mut data = vec![0u8; 0x480];
    data[0..8].copy_from_slice(b"HASH\r\n\xff\x00");
    data[8..16].copy_from_slice(&[2, 0, 0, 0, 1, 0, 0, 0]);
    data[0x10..0x14].copy_from_slice(&(hashes.len() as u32).to_le_bytes());
    let name = utf16le(name);
    data[0x408..0x408 + name.len()].copy_from_slice(&name);
    let category = utf16le(category);
    data[0x458..0x458 + category.len()].copy_from_slice(&category);
    for hash in hashes {
        data.extend_from_slice(hash);
        data.extend_from_slice(&[0, 0]);
    }
    data
}

#[test]
fn imports_encase_csv_text() {
    let mut set = KnownFiles::new();
    let report = set.import_encase_text(ENCASE_HSH, usize::MAX).unwrap();
    assert_eq!(report.rows, 3);
    assert_eq!(report.imported, 2);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 1);
    assert!(!report.truncated);
    assert_eq!(set.len(), 2);

    let entry = set
        .find(Algorithm::Md5, "6399d93ec5aea0b5301cc0bc012f3e73")
        .unwrap();
    assert_eq!(entry.name, "ADR001.JPG");
    assert_eq!(entry.size, 216775);
    assert_eq!(entry.source, "1");
    assert!(set.contains(Algorithm::Md5, "DAFFAF4DD6A7A16C235D56832FCADF59"));

    // Importing the same text again only counts duplicates.
    let report = set.import_encase_text(ENCASE_HSH, usize::MAX).unwrap();
    assert_eq!(report.imported, 0);
    assert_eq!(report.duplicates, 2);
    assert_eq!(report.errors, 1);
}

#[test]
fn imports_encase_loose_text() {
    // Headerless lines: digest tokens separated by spaces, tabs or commas,
    // an optional size and a `#` comment.
    let text = "\
# exported hashes
D41D8CD98F00B204E9800998ECF8427E DA39A3EE5E6B4B0D3255BFEF95601890AFD80709 0
900150983CD24FB0D6963F7D28E17F72
A9993E364706816ABA3E25717850C26C9CD0D89D, 1234
zzzz
";
    let mut set = KnownFiles::new();
    let report = set.import_encase_text(text, usize::MAX).unwrap();
    assert_eq!(report.rows, 4);
    assert_eq!(report.imported, 4);
    assert_eq!(report.errors, 1);
    assert!(set.contains(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e"));
    assert!(set.contains(Algorithm::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    assert!(set.contains(Algorithm::Md5, "900150983cd24fb0d6963f7d28e17f72"));
    assert!(set.contains(Algorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"));
}

#[test]
fn encase_hash_column_takes_any_digest_width() {
    let mut set = KnownFiles::new();
    let csv = "\"hash\",\"file_name\"\r\n\
               \"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709\",\"empty\"\r\n";
    let report = set.import_encase_text(csv, 10).unwrap();
    assert_eq!(report.imported, 1);
    let entry = set
        .find(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
        .unwrap();
    assert_eq!(entry.name, "empty");

    let csv = "\"MD5\",\"SHA-1\"\r\n\
               \"D41D8CD98F00B204E9800998ECF8427E\",\"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709\"\r\n";
    let mut both = KnownFiles::new();
    let report = both.import_encase_text(csv, 10).unwrap();
    assert_eq!(report.imported, 2);
    assert!(both.contains(Algorithm::Md5, "D41D8CD98F00B204E9800998ECF8427E"));
    assert!(both.contains(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"));
}

#[test]
fn imports_encase_binary_hash_set() {
    let abc = md5_of(b"abc");
    let empty = md5_of(b"");
    let data = encase_binary(&[abc, empty], "Test Set", "Known");
    let mut set = KnownFiles::new();
    let report = set.import_encase_binary(&data, usize::MAX).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 2);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 0);
    assert!(!report.truncated);

    let entry = set
        .find(Algorithm::Md5, &Algorithm::Md5.compute(b"abc"))
        .unwrap();
    assert_eq!(entry.name, "Test Set");
    assert_eq!(entry.source, "Known");
    assert_eq!(entry.size, 0);
    assert!(set.contains_digest(Algorithm::Md5, &empty));
}

#[test]
fn encase_binary_truncates_to_count_records_and_cap() {
    let abc = md5_of(b"abc");
    let data = encase_binary(&[abc, abc, md5_of(b"xyz")], "set", "");

    // Duplicates are counted, not replaced.
    let mut set = KnownFiles::new();
    let report = set.import_encase_binary(&data, usize::MAX).unwrap();
    assert_eq!(report.rows, 3);
    assert_eq!(report.imported, 2);
    assert_eq!(report.duplicates, 1);

    // The caller's entry cap stops the import.
    let mut set = KnownFiles::new();
    let report = set.import_encase_binary(&data, 1).unwrap();
    assert_eq!(report.rows, 1);
    assert_eq!(report.imported, 1);
    assert!(report.truncated);

    // A count larger than the records present is truncated, not trusted.
    let mut lying = data.clone();
    lying[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut set = KnownFiles::new();
    let report = set.import_encase_binary(&lying, usize::MAX).unwrap();
    assert_eq!(report.rows, 3);
    assert!(report.truncated);
    assert_eq!(set.len(), 2);
}

#[test]
fn encase_binary_rejects_malformed_input() {
    let mut set = KnownFiles::new();
    assert_eq!(
        set.import_encase_binary(&[], 10),
        Err(HashSetError::Malformed)
    );
    assert_eq!(
        set.import_encase_binary(b"HASH\r\n\xff\x00", 10),
        Err(HashSetError::Malformed)
    );
    // A full-size file with the wrong magic.
    assert_eq!(
        set.import_encase_binary(&[0u8; 0x480], 10),
        Err(HashSetError::Malformed)
    );

    // Correct header, no hashes declared.
    let mut header = vec![0u8; 0x480];
    header[..8].copy_from_slice(b"HASH\r\n\xff\x00");
    assert_eq!(
        set.import_encase_binary(&header, 10),
        Err(HashSetError::NoValidRows)
    );
    // Declared hashes but no records behind them.
    header[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        set.import_encase_binary(&header, 10),
        Err(HashSetError::NoValidRows)
    );
    // A cap of zero reads nothing.
    let data = encase_binary(&[md5_of(b"abc")], "set", "");
    assert_eq!(
        set.import_encase_binary(&data, 0),
        Err(HashSetError::NoValidRows)
    );
    assert!(set.is_empty());
}

#[test]
fn hostile_binary_hash_sets_never_panic() {
    let data = encase_binary(&[md5_of(b"a"), md5_of(b"b")], "set", "category");
    let mut set = KnownFiles::new();
    // Every prefix, including ones that end inside a record or a field.
    for end in 0..=data.len() {
        let _ = set.import_encase_binary(&data[..end], usize::MAX);
    }
    // Random-looking garbage with a valid header.
    let mut garbage = data.clone();
    for (index, byte) in garbage.iter_mut().enumerate().skip(0x14) {
        *byte = (index as u8).wrapping_mul(37);
    }
    garbage[..8].copy_from_slice(b"HASH\r\n\xff\x00");
    let _ = set.import_encase_binary(&garbage, usize::MAX);
    // A count that would overflow a naive offset computation.
    let mut lying = data.clone();
    lying[0x10..0x14].copy_from_slice(&u32::MAX.to_le_bytes());
    let report = set.import_encase_binary(&lying, usize::MAX).unwrap();
    assert_eq!(report.rows, 2);
    assert!(report.truncated);
}

#[test]
fn encase_text_empty_and_garbage_inputs_error() {
    let mut set = KnownFiles::new();
    assert_eq!(set.import_encase_text("", 10), Err(HashSetError::Empty));
    assert_eq!(
        set.import_encase_text("# only a comment\n\r\n", 10),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_encase_text("not a hash at all\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert_eq!(
        set.import_encase_text("\"file_name\"\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    // A header with a digest column but no rows imports nothing.
    let report = set
        .import_encase_text("\"hash\",\"file_name\"\r\n", 10)
        .unwrap();
    assert_eq!(report.rows, 0);
    assert_eq!(report.imported, 0);
    assert!(set.is_empty());
}

// ---------------------------------------------------------------------------
// Classification and bounds
// ---------------------------------------------------------------------------

#[test]
fn classifies_known_and_not_known() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let sha1 = |text: &str| (Algorithm::Sha1, text.to_string());
    assert_eq!(
        set.classify(&[sha1("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")]),
        HashCategory::Known
    );
    assert_eq!(
        set.classify(&[sha1("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")]),
        HashCategory::NotKnown
    );
    assert_eq!(set.classify(&[]), HashCategory::NotKnown);
    // One known digest among unknown ones decides.
    assert_eq!(
        set.classify(&[
            sha1("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            (Algorithm::Crc32, "352441C2".into()),
        ]),
        HashCategory::Known
    );

    let file = FileHashes::new(
        "abc.dll",
        1234,
        vec![(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72".into())],
    );
    assert_eq!(set.classify_file(&file), HashCategory::Known);
    let file = FileHashes::new(
        "other.bin",
        1,
        vec![sha1("0000000000000000000000000000000000000000")],
    );
    assert_eq!(set.classify_file(&file), HashCategory::NotKnown);

    assert!(HashCategory::Known.is_known());
    assert!(!HashCategory::NotKnown.is_known());
    assert_eq!(HashCategory::Known.label(), "known");
    assert_eq!(HashCategory::NotKnown.label(), "not known");
}

#[test]
fn raw_digest_membership_is_exact() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let digest = Algorithm::Md5.raw(b"abc");
    assert_eq!(digest.len(), 16);
    assert!(set.contains_digest(Algorithm::Md5, &digest));
    assert!(set.contains(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72"));
    // The algorithm is part of the identity.
    assert!(!set.contains_digest(Algorithm::Sha1, &digest));
    // A shortened digest is not left-padded here.
    assert!(!set.contains_digest(Algorithm::Md5, &digest[1..]));
}

#[test]
fn overlong_lines_are_counted_not_parsed() {
    let long = "a".repeat(MAX_LINE_LENGTH + 1);

    let mut set = KnownFiles::new();
    let text = format!(
        "D41D8CD98F00B204E9800998ECF8427E\r\n{long}\r\n900150983CD24FB0D6963F7D28E17F72\r\n"
    );
    let report = set.import_encase_text(&text, 10).unwrap();
    assert_eq!(report.rows, 3);
    assert_eq!(report.imported, 2);
    assert_eq!(report.errors, 1);
    assert_eq!(set.len(), 2);

    let mut set = KnownFiles::new();
    let csv = format!(
        "\"SHA-1\",\"MD5\"\r\n{long}\r\n\
         DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,D41D8CD98F00B204E9800998ECF8427E\r\n"
    );
    let report = set.import_nsrl_csv(&csv, 10).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 2);
    assert_eq!(report.errors, 1);

    // An overlong first line is not treated as a header.
    let mut set = KnownFiles::new();
    let csv = format!(
        "{long}\r\nDA39A3EE5E6B4B0D3255BFEF95601890AFD80709,D41D8CD98F00B204E9800998ECF8427E\r\n"
    );
    let report = set.import_nsrl_csv(&csv, 10).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 2);
    assert_eq!(report.errors, 1);

    let mut set = KnownFiles::new();
    let text = format!("{long}\r\nD41D8CD98F00B204E9800998ECF8427E\r\n");
    let report = set.import_plain_text(&text, Algorithm::Md5).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 1);
    assert_eq!(report.errors, 1);
}

#[test]
fn row_and_entry_caps_stop_imports() {
    let mut set = KnownFiles::new();
    let report = set.import_encase_text(ENCASE_HSH, 1).unwrap();
    assert_eq!(report.rows, 1);
    assert_eq!(report.imported, 1);
    assert!(report.truncated);

    let text: String = (0..10).map(|i| format!("{i:032X}\n")).collect();
    let mut set = KnownFiles::new();
    let report = set
        .import_plain_text_capped(&text, Algorithm::Md5, 4)
        .unwrap();
    assert_eq!(report.rows, 4);
    assert_eq!(report.imported, 4);
    assert!(report.truncated);
    assert_eq!(set.len(), 4);

    // A cap of zero reads nothing but reports the truncation.
    let mut set = KnownFiles::new();
    let report = set
        .import_plain_text_capped(&text, Algorithm::Md5, 0)
        .unwrap();
    assert_eq!(report.rows, 0);
    assert!(report.truncated);
    assert!(set.is_empty());

    // The default plain text import caps at the documented size.
    let mut set = KnownFiles::new();
    let report = set.import_plain_text(&text, Algorithm::Md5).unwrap();
    assert_eq!(report.imported, 10);
    assert!(!report.truncated);
}

#[test]
fn metadata_is_clipped_per_entry() {
    let name = "n".repeat(MAX_LINE_LENGTH / 2);
    let text = format!("D41D8CD98F00B204E9800998ECF8427E {name}\n");
    let mut set = KnownFiles::new();
    let report = set.import_plain_text(&text, Algorithm::Md5).unwrap();
    assert_eq!(report.imported, 1);
    let entry = set
        .find(Algorithm::Md5, "D41D8CD98F00B204E9800998ECF8427E")
        .unwrap();
    assert_eq!(entry.name, "n".repeat(MAX_METADATA_LENGTH));

    // Multi-byte text is cut on a character boundary, never mid-character.
    let name = "é".repeat(MAX_METADATA_LENGTH + 100);
    let text = format!("D41D8CD98F00B204E9800998ECF8427E {name}\n");
    let mut set = KnownFiles::new();
    set.import_plain_text(&text, Algorithm::Md5).unwrap();
    let entry = set
        .find(Algorithm::Md5, "D41D8CD98F00B204E9800998ECF8427E")
        .unwrap();
    assert_eq!(entry.name.chars().count(), MAX_METADATA_LENGTH);
    assert!(entry.name.chars().all(|c| c == 'é'));
}

#[test]
fn encase_text_prefixes_never_panic() {
    let mut set = KnownFiles::new();
    for end in 0..=ENCASE_HSH.len() {
        let _ = set.import_encase_text(&ENCASE_HSH[..end], 100);
    }
    for byte in [b'\0', b'"', b',', b'\r', b'\n', 0xC3, 0xA9] {
        let mut mutated = ENCASE_HSH.as_bytes().to_vec();
        mutated[0] = byte;
        let text = String::from_utf8_lossy(&mutated);
        let _ = set.import_encase_text(&text, 100);
    }
}
