//! Tests for known-file hash sets.

use hexcraft::checksums::Algorithm;
use hexcraft::hashset::{
    FileHashes, HashCategory, HashSetCategory, HashSetError, KnownFiles, MAX_LINE_LENGTH,
    MAX_METADATA_LENGTH,
};
use std::fs;
use std::path::PathBuf;

#[path = "common/temp_dir.rs"]
mod temp_dir_helper;
use temp_dir_helper::temp_dir;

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

// ---------------------------------------------------------------------------
// Categories
// ---------------------------------------------------------------------------

#[test]
fn categories_are_assigned_and_reported() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    // NSRL entries arrive categorized Irrelevant: the NSRL is a
    // known-good reference library.
    let stats = set.stats();
    assert_eq!(stats.category_count(HashSetCategory::Uncategorized), 0);
    assert_eq!(stats.category_count(HashSetCategory::Irrelevant), 6);
    assert_eq!(stats.category_count(HashSetCategory::Notable), 0);

    assert!(set.set_category(
        Algorithm::Sha1,
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
        HashSetCategory::Irrelevant,
    ));
    assert!(set.set_category(
        Algorithm::Md5,
        "900150983CD24FB0D6963F7D28E17F72",
        HashSetCategory::Notable,
    ));
    assert!(!set.set_category(
        Algorithm::Md5,
        "ffffffffffffffffffffffffffffffff",
        HashSetCategory::Notable,
    ));
    assert!(!set.set_category(Algorithm::Md5, "not hex", HashSetCategory::Notable,));
    assert_eq!(
        set.category_of(Algorithm::Sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        Some(HashSetCategory::Irrelevant)
    );
    assert_eq!(
        set.category_of(Algorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
        Some(HashSetCategory::Irrelevant)
    );
    assert_eq!(
        set.category_of(Algorithm::Sha1, "ffffffffffffffffffffffffffffffffffffffff"),
        None
    );

    let stats = set.stats();
    assert_eq!(stats.category_count(HashSetCategory::Irrelevant), 5);
    assert_eq!(stats.category_count(HashSetCategory::Notable), 1);
    assert_eq!(stats.category_count(HashSetCategory::Uncategorized), 0);
    let summary = set.summary();
    assert!(summary.contains("irrelevant: 5"));
    assert!(summary.contains("notable: 1"));
    assert!(!summary.contains("uncategorized"));
}

#[test]
fn digests_lists_every_entry_for_assignment() {
    assert!(KnownFiles::new().digests().is_empty());
    let mut set = KnownFiles::new();
    set.import_plain_text(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 empty\n\
         ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad abc\n",
        Algorithm::Sha256,
    )
    .unwrap();
    set.import_plain_text("900150983cd24fb0d6963f7d28e17f72 abc-md5\n", Algorithm::Md5)
        .unwrap();
    // Plain-text imports are uncategorized until a category is assigned.
    assert_eq!(
        set.category_of(
            Algorithm::Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ),
        Some(HashSetCategory::Uncategorized)
    );

    let digests = set.digests();
    assert_eq!(digests.len(), 3);
    // Digests come back as uppercase hex, sorted by algorithm tag (MD5
    // before SHA-256) then digest bytes.
    assert_eq!(
        digests[0],
        (
            Algorithm::Md5,
            "900150983CD24FB0D6963F7D28E17F72".to_string()
        )
    );
    assert_eq!(
        digests[1],
        (
            Algorithm::Sha256,
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD".to_string()
        )
    );
    assert_eq!(digests[2].0, Algorithm::Sha256);
    assert!(digests[1].1 < digests[2].1);

    // Every listed digest round-trips through set_category.
    for (algorithm, digest) in &digests {
        assert_eq!(
            set.category_of(*algorithm, digest),
            Some(HashSetCategory::Uncategorized)
        );
    }
    let (algorithm, digest) = &digests[0];
    assert!(set.set_category(*algorithm, digest, HashSetCategory::Notable));
    assert_eq!(
        set.category_of(*algorithm, digest),
        Some(HashSetCategory::Notable)
    );
}

#[test]
fn encase_binary_category_text_maps_to_categories() {
    for (text, expected) in [
        ("Notable", HashSetCategory::Notable),
        ("Known Bad", HashSetCategory::Notable),
        ("Irrelevant", HashSetCategory::Irrelevant),
        ("known good", HashSetCategory::Irrelevant),
        ("Blended", HashSetCategory::Uncategorized),
    ] {
        let mut set = KnownFiles::new();
        let data = encase_binary(&[md5_of(b"a")], "set", text);
        set.import_encase_binary(&data, usize::MAX).unwrap();
        assert_eq!(
            set.category_of(Algorithm::Md5, "0cc175b9c0f1b6a831c399e269772661"),
            Some(expected),
            "category text {text:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Persistent bucket database
// ---------------------------------------------------------------------------

fn remove_dir(dir: &PathBuf) {
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn persistent_buckets_round_trip_categories_and_algorithms() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    let text = "\
SHA-256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855 empty256
CRC32:DEADBEEF crc
";
    let report = set.import_plain_text(text, Algorithm::Md5).unwrap();
    assert_eq!(report.imported, 2);
    assert_eq!(set.len(), 8);

    assert!(set.set_category(
        Algorithm::Sha1,
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
        HashSetCategory::Irrelevant,
    ));
    assert!(set.set_category(
        Algorithm::Md5,
        "900150983CD24FB0D6963F7D28E17F72",
        HashSetCategory::Notable,
    ));

    let dir = temp_dir("roundtrip");
    set.save_to_dir(&dir).unwrap();
    for name in [
        "irrelevant-sha1.hxb",
        "irrelevant-md5.hxb",
        "irrelevant-crc32.hxb",
        "notable-md5.hxb",
        "uncategorized-crc32.hxb",
        "uncategorized-sha256.hxb",
    ] {
        assert!(dir.join(name).is_file(), "{name}");
    }
    // Buckets are written per bucket: no temporary files are left behind.
    let names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 6);

    let loaded = KnownFiles::load_from_dir(&dir).unwrap();
    assert_eq!(loaded, set);
    assert_eq!(
        loaded
            .find(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
            .unwrap()
            .category,
        HashSetCategory::Irrelevant
    );
    assert_eq!(
        loaded
            .find(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
            .unwrap()
            .name,
        "abc.dll"
    );
    assert_eq!(
        loaded.category_of(Algorithm::Crc32, "DEADBEEF"),
        Some(HashSetCategory::Uncategorized)
    );
    remove_dir(&dir);
}

#[test]
fn empty_persistent_database_round_trips() {
    let dir = temp_dir("empty");
    KnownFiles::new().save_to_dir(&dir).unwrap();
    assert!(KnownFiles::load_from_dir(&dir).unwrap().is_empty());

    // A directory holding no buckets at all loads as an empty set.
    let bare = temp_dir("emptybare");
    assert!(KnownFiles::load_from_dir(&bare).unwrap().is_empty());

    // A missing directory and a file in place of the directory are I/O errors.
    assert_eq!(
        KnownFiles::load_from_dir(&dir.join("missing")),
        Err(HashSetError::Io)
    );
    let file = dir.join("afile");
    fs::write(&file, b"x").unwrap();
    assert_eq!(KnownFiles::new().save_to_dir(&file), Err(HashSetError::Io));

    remove_dir(&dir);
    remove_dir(&bare);
}

#[test]
fn saving_again_replaces_stale_buckets() {
    let dir = temp_dir("stale");

    let mut first = KnownFiles::new();
    first
        .import_plain_text("D41D8CD98F00B204E9800998ECF8427E empty\n", Algorithm::Md5)
        .unwrap();
    assert!(first.set_category(
        Algorithm::Md5,
        "D41D8CD98F00B204E9800998ECF8427E",
        HashSetCategory::Notable,
    ));
    first.save_to_dir(&dir).unwrap();
    assert!(dir.join("notable-md5.hxb").is_file());

    let mut second = KnownFiles::new();
    second
        .import_plain_text(
            "SHA-256:E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855\n",
            Algorithm::Md5,
        )
        .unwrap();
    second.save_to_dir(&dir).unwrap();
    assert!(!dir.join("notable-md5.hxb").exists());
    assert_eq!(KnownFiles::load_from_dir(&dir).unwrap(), second);

    remove_dir(&dir);
}

#[test]
fn corrupt_and_truncated_buckets_error_without_panicking() {
    let mut set = KnownFiles::new();
    set.import_nsrl_csv(NSRL, usize::MAX).unwrap();
    assert!(set.set_category(
        Algorithm::Sha1,
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
        HashSetCategory::Irrelevant,
    ));
    let dir = temp_dir("corrupt");
    set.save_to_dir(&dir).unwrap();
    let bucket = dir.join("irrelevant-sha1.hxb");
    let original = fs::read(&bucket).unwrap();

    // Files that are not buckets are ignored.
    fs::write(dir.join("notes.txt"), b"hello").unwrap();
    assert_eq!(KnownFiles::load_from_dir(&dir).unwrap(), set);

    // Every proper prefix is a truncated bucket: a typed error, never a panic.
    for end in 0..original.len() {
        fs::write(&bucket, &original[..end]).unwrap();
        assert_eq!(
            KnownFiles::load_from_dir(&dir),
            Err(HashSetError::Malformed),
            "prefix of {end} bytes"
        );
    }

    // A flipped byte inside a record breaks the CRC-32 trailer.
    let mut corrupted = original.clone();
    corrupted[14] ^= 0xff;
    fs::write(&bucket, &corrupted).unwrap();
    assert_eq!(
        KnownFiles::load_from_dir(&dir),
        Err(HashSetError::Malformed)
    );

    // A flipped magic byte is rejected before anything trusts it.
    let mut corrupted = original.clone();
    corrupted[0] = b'X';
    fs::write(&bucket, &corrupted).unwrap();
    assert_eq!(
        KnownFiles::load_from_dir(&dir),
        Err(HashSetError::Malformed)
    );

    // A bucket filed under the wrong algorithm does not match its header.
    fs::write(&bucket, &original).unwrap();
    let renamed = dir.join("irrelevant-md5.hxb");
    fs::rename(&bucket, &renamed).unwrap();
    assert_eq!(
        KnownFiles::load_from_dir(&dir),
        Err(HashSetError::Malformed)
    );
    fs::rename(&renamed, &bucket).unwrap();

    // A `.hxb` file that is not a bucket is an error, not silently skipped.
    fs::write(dir.join("junk.hxb"), b"junk").unwrap();
    assert_eq!(
        KnownFiles::load_from_dir(&dir),
        Err(HashSetError::Malformed)
    );

    remove_dir(&dir);
}

// ---------------------------------------------------------------------------
// HashKeeper
// ---------------------------------------------------------------------------

/// A HashKeeper `.hsh` set: the header is the one hashdeep ships as a
/// sample, the rows use its columns.
const HASHKEEPER: &str = concat!(
    "\"file_id\",\"hashset_id\",\"file_name\",\"directory\",\"hash\",\"file_size\",\"date_modified\",\"time_modified\",\"time_zone\",\"comments\",\"date_accessed\",\"time_accessed\"\r\n",
    "4151044,671,\"acsetups.pdb\",,\"900150983CD24FB0D6963F7D28E17F72\",91136,,,,,,\r\n",
    "4151045,671,\"empty.dll\",,\"D41D8CD98F00B204E9800998ECF8427E\",0,,,,,,\r\n",
    "4151046,671,\"acsetups-copy.pdb\",,\"900150983CD24FB0D6963F7D28E17F72\",91136,,,,,,\r\n",
    "4151047,671,\"bad.dll\",,\"not-a-hash\",1,,,,,,\r\n",
    "\r\n",
);

#[test]
fn imports_hashkeeper_hsh() {
    let mut set = KnownFiles::new();
    let report = set.import_hashkeeper(HASHKEEPER, usize::MAX).unwrap();
    assert_eq!(report.rows, 4);
    assert_eq!(report.imported, 2);
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.errors, 1);
    assert!(!report.truncated);
    assert_eq!(set.len(), 2);

    let entry = set
        .find(Algorithm::Md5, "900150983cd24fb0d6963f7d28e17f72")
        .unwrap();
    assert_eq!(entry.algorithm, Algorithm::Md5);
    assert_eq!(entry.name, "acsetups.pdb"); // the duplicate row did not replace it
    assert_eq!(entry.size, 91136);
    assert_eq!(entry.source, "671");
    assert_eq!(entry.category, HashSetCategory::Uncategorized);
    assert!(set.contains(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e"));
    // HashKeeper hashes are MD5 only.
    assert!(!set.contains(Algorithm::Sha1, "900150983CD24FB0D6963F7D28E17F72"));

    // A header with the `hash` column but no rows imports nothing.
    let header =
        "\"file_id\",\"hashset_id\",\"file_name\",\"directory\",\"hash\",\"file_size\"\r\n";
    let mut header_only = KnownFiles::new();
    let report = header_only.import_hashkeeper(header, 10).unwrap();
    assert_eq!(report.rows, 0);
    assert_eq!(report.imported, 0);

    let mut rejected = KnownFiles::new();
    assert_eq!(rejected.import_hashkeeper("", 10), Err(HashSetError::Empty));
    assert_eq!(
        rejected.import_hashkeeper("\"file_id\",\"file_name\"\r\n1,x.dll\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert_eq!(
        rejected.import_hashkeeper("D41D8CD98F00B204E9800998ECF8427E\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert!(rejected.is_empty());
}

#[test]
fn hashkeeper_comments_are_free_text_not_a_category() {
    // The `.hsh` comments column is free text, so even rows whose comment
    // spells out a category word stay uncategorized: the per-set category
    // of a HashKeeper export is the companion `.hke` file's
    // `notable_flag`, which this importer never receives.
    let text = concat!(
        "\"file_id\",\"hashset_id\",\"file_name\",\"directory\",\"hash\",\"file_size\",\"date_modified\",\"time_modified\",\"time_zone\",\"comments\",\"date_accessed\",\"time_accessed\"\r\n",
        "1,671,\"a.jpg\",,\"900150983CD24FB0D6963F7D28E17F72\",1,,,,\"KNOWN CHILD PORN\",,\r\n",
        "2,671,\"b.jpg\",,\"D41D8CD98F00B204E9800998ECF8427E\",0,,,,\"known bad\",,\r\n",
        "3,671,\"c.jpg\",,\"0CC175B9C0F1B6A831C399E269772661\",1,,,,\"notable\",,\r\n",
        "4,671,\"d.jpg\",,\"11111111111111111111111111111111\",1,,,,\"known good\",,\r\n",
    );
    let mut set = KnownFiles::new();
    let report = set.import_hashkeeper(text, usize::MAX).unwrap();
    assert_eq!(report.imported, 4);
    assert_eq!(report.errors, 0);
    for digest in [
        "900150983CD24FB0D6963F7D28E17F72",
        "D41D8CD98F00B204E9800998ECF8427E",
        "0CC175B9C0F1B6A831C399E269772661",
        "11111111111111111111111111111111",
    ] {
        assert_eq!(
            set.category_of(Algorithm::Md5, digest),
            Some(HashSetCategory::Uncategorized),
            "{digest}"
        );
    }
    assert_eq!(
        set.stats().category_count(HashSetCategory::Uncategorized),
        4
    );
}

#[test]
fn hashkeeper_hke_assigns_per_set_category() {
    // Companion `.hke` header format from the NIST and Maresware HashKeeper
    // documentation: notable_flag 1 = notable, 0 = known/irrelevant, keyed by
    // hashset_id. The `.hsh` comments column stays free text.
    let hke = concat!(
        "\"hashset_id\",\"name\",\"vendor\",\"package\",\"version\",\"authenicated_flag\",\"notable_flag\",\"initials\",\"num_of_files\",\"description\",\"date_loaded\"\r\n",
        "671,\"ZZ001 bad\",,,,1,1,,0,\"Notable set\",\r\n",
        "672,\"known good\",,,,1,0,,0,\"Irrelevant set\",\r\n",
    );
    let hsh = concat!(
        "\"file_id\",\"hashset_id\",\"file_name\",\"directory\",\"hash\",\"file_size\",\"date_modified\",\"time_modified\",\"time_zone\",\"comments\",\"date_accessed\",\"time_accessed\"\r\n",
        "1,671,\"a.jpg\",,\"900150983CD24FB0D6963F7D28E17F72\",1,,,,\"notable\",,\r\n",
        "2,672,\"b.jpg\",,\"D41D8CD98F00B204E9800998ECF8427E\",0,,,,\"known good\",,\r\n",
        "3,673,\"c.jpg\",,\"0CC175B9C0F1B6A831C399E269772661\",1,,,,\"unlisted\",,\r\n",
    );
    let mut set = KnownFiles::new();
    let report = set
        .import_hashkeeper_with_hke(hsh, hke, usize::MAX)
        .unwrap();
    assert_eq!(report.rows, 3);
    assert_eq!(report.imported, 3);
    assert_eq!(report.errors, 0);
    assert_eq!(
        set.category_of(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72"),
        Some(HashSetCategory::Notable)
    );
    assert_eq!(
        set.category_of(Algorithm::Md5, "D41D8CD98F00B204E9800998ECF8427E"),
        Some(HashSetCategory::Irrelevant)
    );
    assert_eq!(
        set.category_of(Algorithm::Md5, "0CC175B9C0F1B6A831C399E269772661"),
        Some(HashSetCategory::Uncategorized)
    );
    let stats = set.stats();
    assert_eq!(stats.category_count(HashSetCategory::Notable), 1);
    assert_eq!(stats.category_count(HashSetCategory::Irrelevant), 1);
    assert_eq!(stats.category_count(HashSetCategory::Uncategorized), 1);
}

#[test]
fn hashkeeper_hke_rejects_bad_headers_and_bounds_rows() {
    let hsh = "\"hashset_id\",\"hash\"\r\n671,\"900150983CD24FB0D6963F7D28E17F72\"\r\n";
    let mut set = KnownFiles::new();
    assert_eq!(
        set.import_hashkeeper_with_hke(hsh, "", 10),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_hashkeeper_with_hke(hsh, "\"hashset_id\"\r\n671\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    let hke = concat!(
        "\"hashset_id\",\"notable_flag\"\r\n",
        "1,0\r\n",
        "2,1\r\n",
        "3,maybe\r\n",
    );
    let hsh_many = concat!(
        "\"hashset_id\",\"hash\"\r\n",
        "1,\"900150983CD24FB0D6963F7D28E17F72\"\r\n",
        "2,\"D41D8CD98F00B204E9800998ECF8427E\"\r\n",
        "3,\"0CC175B9C0F1B6A831C399E269772661\"\r\n",
    );
    let report = set.import_hashkeeper_with_hke(hsh_many, hke, 2).unwrap();
    assert!(report.truncated);
    assert_eq!(report.imported, 2);
    assert_eq!(
        set.category_of(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72"),
        Some(HashSetCategory::Irrelevant)
    );
    assert_eq!(
        set.category_of(Algorithm::Md5, "D41D8CD98F00B204E9800998ECF8427E"),
        Some(HashSetCategory::Notable)
    );
}

// ---------------------------------------------------------------------------
// ILook
// ---------------------------------------------------------------------------

/// An ILook v3 set with the header hashdeep recognises. The SHA-384 column
/// carries a well-formed value that must be skipped.
const ILOOK3: &str = concat!(
    "V3Hash,HashSHA1,FileName,FilePath,FileSize,HashSHA256,HashSHA384,HashSHA512\r\n",
    "D41D8CD98F00B204E9800998ECF8427E,DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,empty.bin,C:\\media,0,E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855,",
    "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
    ",CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E\r\n",
    "900150983CD24FB0D6963F7D28E17F72,A9993E364706816ABA3E25717850C26C9CD0D89D,abc.dll,C:\\media,1234,nope,, \r\n",
    "bad,bad,bad.bin,,32,bad,bad,bad\r\n",
);

/// An ILook v1 set: `V1Hash` is typed by the row's `HashType`.
const ILOOK1: &str = concat!(
    "V1Hash,HashType,SetDescription,FileName,FilePath,FileSize\r\n",
    "D41D8CD98F00B204E9800998ECF8427E,MD5,Set A,empty.dll,,0\r\n",
    "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,SHA1,Set A,empty2.dll,,0\r\n",
    "zzzz,MD5,Set A,bad.dll,,1\r\n",
);

#[test]
fn imports_ilook_v3_and_v1_headers() {
    let mut set = KnownFiles::new();
    let report = set.import_ilook(ILOOK3, usize::MAX).unwrap();
    assert_eq!(report.rows, 3);
    // Row 1 gives MD5, SHA-1, SHA-256 and SHA-512; row 2 gives MD5 and
    // SHA-1 (its SHA-256 is not hex and its SHA-512 field is blank); the
    // SHA-384 column is skipped throughout.
    assert_eq!(report.imported, 6);
    assert_eq!(report.duplicates, 0);
    assert_eq!(report.errors, 1);
    assert_eq!(set.len(), 6);

    let entry = set
        .find(
            Algorithm::Sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        .unwrap();
    assert_eq!(entry.name, "empty.bin");
    assert_eq!(entry.size, 0);
    let entry = set
        .find(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
        .unwrap();
    assert_eq!(entry.name, "abc.dll");
    assert_eq!(entry.size, 1234);
    assert!(set.contains(
        Algorithm::Sha512,
        "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E"
    ));

    let mut v1 = KnownFiles::new();
    let report = v1.import_ilook(ILOOK1, usize::MAX).unwrap();
    assert_eq!(report.rows, 3);
    assert_eq!(report.imported, 2);
    assert_eq!(report.errors, 1);
    let entry = v1
        .find(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e")
        .unwrap();
    assert_eq!(entry.name, "empty.dll");
    assert_eq!(entry.source, "Set A");
    let entry = v1
        .find(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
        .unwrap();
    assert_eq!(entry.algorithm, Algorithm::Sha1);
    assert_eq!(entry.name, "empty2.dll");

    let mut rejected = KnownFiles::new();
    assert_eq!(rejected.import_ilook("", 10), Err(HashSetError::Empty));
    assert_eq!(
        rejected.import_ilook("hello world\r\n", 10),
        Err(HashSetError::NoValidRows)
    );
    assert!(rejected.is_empty());
}

#[test]
fn ilook_descriptions_are_free_text_not_a_category() {
    // The v1 `SetDescription` is a free-text set label: it is kept as the
    // source but never parsed for a category, and v3/v4 have no
    // description column at all.
    let text = concat!(
        "V1Hash,HashType,SetDescription,FileName,FilePath,FileSize\r\n",
        "D41D8CD98F00B204E9800998ECF8427E,MD5,Notable,empty.dll,,0\r\n",
        "900150983CD24FB0D6963F7D28E17F72,MD5,Known Bad,abc.dll,,1234\r\n",
        "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709,SHA1,Irrelevant,empty2.dll,,0\r\n",
    );
    let mut set = KnownFiles::new();
    let report = set.import_ilook(text, usize::MAX).unwrap();
    assert_eq!(report.imported, 3);
    assert_eq!(report.errors, 0);
    let entry = set
        .find(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
        .unwrap();
    assert_eq!(entry.source, "Known Bad");
    assert_eq!(entry.category, HashSetCategory::Uncategorized);
    assert_eq!(
        set.category_of(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"),
        Some(HashSetCategory::Uncategorized)
    );

    let mut v3 = KnownFiles::new();
    v3.import_ilook(ILOOK3, usize::MAX).unwrap();
    assert_eq!(v3.stats().category_count(HashSetCategory::Uncategorized), 6);
    assert_eq!(v3.stats().category_count(HashSetCategory::Notable), 0);
    assert_eq!(v3.stats().category_count(HashSetCategory::Irrelevant), 0);
}

// ---------------------------------------------------------------------------
// Project VIC
// ---------------------------------------------------------------------------

/// Project VIC JSON/OData data: one row per media object. The nested Exifs
/// MD5 and the PhotoDNA value must not be imported, the bad row and the
/// non-object row are errors, and the last row duplicates the first MD5.
const PROJECT_VIC: &str = r#"{"@odata.context":"http://example.invalid/ProjectVic/DataModels/2.0.xml/Default/$metadata#Media","value":[{"MediaID":1,"Category":1,"MD5":"D41D8CD98F00B204E9800998ECF8427E","SHA1":"DA39A3EE5E6B4B0D3255BFEF95601890AFD80709","MediaSize":0,"DateUpdated":"2023-06-07T02:31:49.8300Z","IsPrecategorized":"false"},{"MediaID":2,"Category":0,"MD5":"900150983CD24FB0D6963F7D28E17F72","MediaSize":1234,"PhotoDNA":"AAAA","Exifs":[{"MD5":"900150983CD24FB0D6963F7D28E17F72","PropertyName":"Software","PropertyValue":"example"}]},{"MediaID":3,"MD5":"not-a-hash","MediaSize":5},42,{"MediaID":4,"Category":1,"MD5":"D41D8CD98F00B204E9800998ECF8427E"}]}"#;

#[test]
fn imports_project_vic_json() {
    let mut set = KnownFiles::new();
    let report = set
        .import_project_vic_json(PROJECT_VIC, usize::MAX)
        .unwrap();
    assert_eq!(report.rows, 5);
    assert_eq!(report.imported, 3);
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.errors, 2);
    assert!(!report.truncated);
    assert_eq!(set.len(), 3);

    let entry = set
        .find(Algorithm::Md5, "900150983CD24FB0D6963F7D28E17F72")
        .unwrap();
    assert_eq!(entry.size, 1234);
    assert_eq!(entry.source, "VIC category 0");
    assert_eq!(entry.name, "");
    // Project VIC entries arrive categorized Notable.
    assert_eq!(entry.category, HashSetCategory::Notable);

    let entry = set
        .find(Algorithm::Sha1, "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709")
        .unwrap();
    assert_eq!(entry.source, "VIC category 1");

    // The row cap stops the import and reports the truncation.
    let mut capped = KnownFiles::new();
    let report = capped.import_project_vic_json(PROJECT_VIC, 2).unwrap();
    assert_eq!(report.rows, 2);
    assert_eq!(report.imported, 3);
    assert!(report.truncated);

    // A bare array of media objects is read the same way.
    let mut bare = KnownFiles::new();
    let report = bare
        .import_project_vic_json(
            r#"[{"MD5":"D41D8CD98F00B204E9800998ECF8427E","FileName":"empty.bin"}]"#,
            10,
        )
        .unwrap();
    assert_eq!(report.imported, 1);
    assert_eq!(
        bare.find(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e")
            .unwrap()
            .name,
        "empty.bin"
    );
    assert_eq!(
        bare.find(Algorithm::Md5, "d41d8cd98f00b204e9800998ecf8427e")
            .unwrap()
            .source,
        "Project VIC"
    );

    // A well-formed document with no media imports nothing.
    let mut empty = KnownFiles::new();
    let report = empty
        .import_project_vic_json(r#"{"value":[]}"#, 10)
        .unwrap();
    assert_eq!(report.rows, 0);
    assert_eq!(report.imported, 0);
    assert!(empty.is_empty());
}

#[test]
fn project_vic_rejects_empty_and_broken_json() {
    let mut set = KnownFiles::new();
    assert_eq!(
        set.import_project_vic_json("", 10),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_project_vic_json("  \r\n", 10),
        Err(HashSetError::Empty)
    );
    assert_eq!(
        set.import_project_vic_json("not json", 10),
        Err(HashSetError::Malformed)
    );
    assert_eq!(
        set.import_project_vic_json(r#"{"other":[]}"#, 10),
        Err(HashSetError::Malformed)
    );
    assert_eq!(
        set.import_project_vic_json(
            r#"{"value":[{"MD5":"D41D8CD98F00B204E9800998ECF8427E"}"#,
            10,
        ),
        Err(HashSetError::Malformed)
    );
    assert_eq!(
        set.import_project_vic_json(r#"{"value":[{"MD5":"nope"}]}"#, 10),
        Err(HashSetError::NoValidRows)
    );
    // Every prefix of a valid document either parses under the row cap or
    // errors; it never panics.
    for end in 0..=PROJECT_VIC.len() {
        let _ = set.import_project_vic_json(&PROJECT_VIC[..end], 100);
    }
}
