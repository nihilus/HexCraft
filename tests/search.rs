//! Tests for searching and replacing.

use hexcraft::checksums::{Algorithm, adler32};
use hexcraft::encoding::{TextEncoding, base64_encode, case_fold};
use hexcraft::ole::{ENDOFCHAIN, FATSECT, FREESECT, NOSTREAM, SIGNATURE};
use hexcraft::pdf::{Pdf, PdfValue};
use hexcraft::regex::RegexOptions;
use hexcraft::search::{
    LogicalOptions, LogicalTarget, NumberType, Pattern, SearchIn, SearchOptions, find, find_all,
    find_all_windowed, find_windowed, logical_search, replace_all,
};
use hexcraft::zip::ZipArchive;
use std::ops::Range;

fn hex(pattern: &str) -> Pattern {
    Pattern::from_hex(pattern).unwrap()
}

#[test]
fn finds_hex_forward_backward_and_wraps() {
    let data = b"..\xDE\xAD..\xDE\xAD..";
    let pattern = hex("DE AD");
    assert_eq!(
        find(data, &pattern, 0, SearchOptions::default()),
        Some(2..4)
    );
    assert_eq!(
        find(data, &pattern, 3, SearchOptions::default()),
        Some(6..8)
    );
    assert_eq!(
        find(
            data,
            &pattern,
            2,
            SearchOptions {
                backward: true,
                wrap: false
            }
        ),
        Some(2..4)
    );
    assert_eq!(
        find(
            data,
            &pattern,
            5,
            SearchOptions {
                backward: true,
                wrap: false
            }
        ),
        Some(2..4)
    );
    // Wrap around from the end.
    assert_eq!(
        find(
            data,
            &pattern,
            9,
            SearchOptions {
                backward: false,
                wrap: true
            }
        ),
        Some(2..4)
    );
    assert_eq!(
        find(
            data,
            &pattern,
            0,
            SearchOptions {
                backward: true,
                wrap: true
            }
        ),
        Some(6..8)
    );
}

#[test]
fn wildcard_pattern_finds() {
    let data = [0x00, 0xDE, 0xAD, 0x00, 0xDE, 0x11];
    let pattern = hex("DE ??");
    assert_eq!(find_all(&data, &pattern), vec![1..3, 4..6]);
    let pattern = hex("DE ?1");
    assert_eq!(find_all(&data, &pattern), vec![4..6]);
}

#[test]
fn finds_text_utf8_case_insensitively() {
    let data = b"Hello hello HELLO";
    let pattern = Pattern::from_text("hello", TextEncoding::Utf8, true);
    assert_eq!(find_all(data, &pattern), vec![0..5, 6..11, 12..17]);
    let pattern = Pattern::from_text("hello", TextEncoding::Utf8, false);
    assert_eq!(find_all(data, &pattern), vec![6..11]);
}

#[test]
fn finds_text_in_utf16() {
    let data = TextEncoding::Utf16Le.encode("xxTargetyy");
    let pattern = Pattern::from_text("Target", TextEncoding::Utf16Le, false);
    let hit = find(&data, &pattern, 0, SearchOptions::default()).unwrap();
    assert_eq!(hit, 4..16);
}

#[test]
fn empty_pattern_and_oversized_pattern_find_nothing() {
    let pattern = Pattern::from_text("", TextEncoding::Utf8, false);
    assert_eq!(find_all(b"abc", &pattern), Vec::<Range<usize>>::new());
    let pattern = hex("AA BB CC DD");
    assert_eq!(find(b"ab", &pattern, 0, SearchOptions::default()), None);
}

#[test]
fn match_at_end_of_buffer() {
    let data = b"xyzAB";
    assert_eq!(
        find(data, &hex("41 42"), 0, SearchOptions::default()),
        Some(3..5)
    );
}

#[test]
fn replace_all_returns_hits_on_original() {
    let data = b"a-b-c";
    let pattern = Pattern::from_text("-", TextEncoding::Utf8, false);
    let (out, hits) = replace_all(data, &pattern, b"_");
    assert_eq!(out, b"a_b_c");
    assert_eq!(hits, vec![1..2, 3..4]);
}

#[test]
fn replace_all_with_no_hits_keeps_buffer() {
    let data = b"abc";
    let pattern = hex("FF");
    let (out, hits) = replace_all(data, &pattern, b"x");
    assert_eq!(out, data);
    assert!(hits.is_empty());
}

#[test]
fn regex_pattern_finds_and_replaces() {
    use hexcraft::regex::RegexOptions;
    let pattern = Pattern::from_regex("[0-9]+", RegexOptions::default()).unwrap();
    let data = b"a12 b345 c";
    assert_eq!(
        find(data, &pattern, 0, SearchOptions::default()),
        Some(1..3)
    );
    assert_eq!(find_all(data, &pattern), vec![1..3, 5..8]);
    let (out, hits) = replace_all(data, &pattern, b"#");
    assert_eq!(out, b"a# b# c");
    assert_eq!(hits, vec![1..3, 5..8]);
}

#[test]
fn regex_backward_wrap_and_options() {
    use hexcraft::regex::RegexOptions;
    let pattern = Pattern::from_regex("[0-9]+", RegexOptions::default()).unwrap();
    let data = b"a1 b22 c333";
    let backward = SearchOptions {
        backward: true,
        wrap: false,
    };
    // Matches are 1..2, 4..6 and 8..11; a match starting exactly at `from`
    // counts, as in the fixed-length search.
    assert_eq!(find(data, &pattern, 8, backward), Some(8..11));
    // No match at or before 0, so wrap takes the last match in the buffer.
    let backward_wrap = SearchOptions {
        backward: true,
        wrap: true,
    };
    assert_eq!(find(data, &pattern, 0, backward_wrap), Some(8..11));

    let forward = SearchOptions::default();
    // From 9 the match 8..11 has already started, so the next one is 9..11.
    assert_eq!(find(data, &pattern, 9, forward), Some(9..11));
    let forward_wrap = SearchOptions {
        backward: false,
        wrap: true,
    };
    assert_eq!(find(data, &pattern, 11, forward_wrap), Some(1..2));

    let folded = Pattern::from_regex(
        "abc",
        RegexOptions {
            case_insensitive: true,
            ..RegexOptions::default()
        },
    )
    .unwrap();
    assert_eq!(find(b"xxABCyy", &folded, 0, forward), Some(2..5));
}

#[test]
fn regex_rejects_bad_patterns_and_empty_ones() {
    use hexcraft::regex::RegexOptions;
    assert!(Pattern::from_regex("(", RegexOptions::default()).is_err());

    // The variant's fields are public, so an invalid pattern can be built
    // directly; it must never match and never panic.
    let invalid = Pattern::Regex {
        pattern: "(".to_string(),
        options: RegexOptions::default(),
    };
    assert_eq!(find(b"abc", &invalid, 0, SearchOptions::default()), None);
    assert!(find_all(b"abc", &invalid).is_empty());
    assert_eq!(
        replace_all(b"abc", &invalid, b"x"),
        (b"abc".to_vec(), Vec::new())
    );

    let empty = Pattern::from_regex("", RegexOptions::default()).unwrap();
    assert!(empty.is_empty());
    assert_eq!(find(b"abc", &empty, 0, SearchOptions::default()), None);
    assert_eq!(empty.len(), None);
}

// ---------------------------------------------------------------------------
// Logical search
// ---------------------------------------------------------------------------

fn text(pattern: &str) -> Pattern {
    Pattern::from_text(pattern, TextEncoding::Utf8, false)
}

fn rooted(root: &str) -> LogicalOptions {
    LogicalOptions {
        root_name: root.to_string(),
        ..LogicalOptions::default()
    }
}

fn crc32(data: &[u8]) -> u32 {
    let digest = Algorithm::Crc32.raw(data);
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// Uncompressed DEFLATE blocks, so a test can wrap data in gzip or zlib
/// without a compressor.
fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunks = data.chunks(0xffff).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
        return out;
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let length = chunk.len() as u16;
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&(!length).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn build_zlib(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn build_gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A ZIP of stored entries, enough for the reader to list and extract them.
fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let directory_offset = out.len() as u32;
    let directory_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&directory_size.to_le_bytes());
    out.extend_from_slice(&directory_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn put_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let text = format!("{value:0width$o}");
    let bytes = text.as_bytes();
    let start = bytes.len().saturating_sub(width);
    field[..width].copy_from_slice(&bytes[start..]);
    field[width] = 0;
}

/// A ustar archive of regular files.
fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut header = [0u8; 512];
        let name = name.as_bytes();
        let count = name.len().min(100);
        header[..count].copy_from_slice(&name[..count]);
        put_octal(&mut header[100..108], 0o644);
        put_octal(&mut header[108..116], 1000);
        put_octal(&mut header[116..124], 1000);
        put_octal(&mut header[124..136], data.len() as u64);
        put_octal(&mut header[136..148], 1_700_000_000);
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        let text = format!("{sum:06o}");
        header[148..154].copy_from_slice(text.as_bytes());
        header[154] = 0;
        header[155] = b' ';
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let padding = (512 - data.len() % 512) % 512;
        out.resize(out.len() + padding, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn write_dir_entry(
    file: &mut [u8],
    index: usize,
    name: &str,
    entry_type: u8,
    child: u32,
    start_sector: u32,
    size: u64,
) {
    let base = 1024 + index * 128;
    let units: Vec<u16> = name.encode_utf16().collect();
    for (i, unit) in units.iter().enumerate() {
        put_u16(file, base + i * 2, *unit);
    }
    put_u16(file, base + 0x40, ((units.len() + 1) * 2) as u16);
    file[base + 0x42] = entry_type;
    file[base + 0x43] = 1;
    put_u32(file, base + 0x44, NOSTREAM);
    put_u32(file, base + 0x48, NOSTREAM);
    put_u32(file, base + 0x4C, child);
    put_u32(file, base + 0x74, start_sector);
    put_u64(file, base + 0x78, size);
}

/// A version-3 compound file with one regular stream, in the style of
/// tests/ole.rs: the mini stream cutoff is zero, so no mini stream is needed.
fn build_ole(stream_name: &str, data: &[u8]) -> Vec<u8> {
    const SECTOR: usize = 512;
    let data_sectors = data.len().div_ceil(SECTOR).max(1);
    let total_sectors = 2 + data_sectors;
    let mut file = vec![0u8; SECTOR + total_sectors * SECTOR];

    file[..8].copy_from_slice(&SIGNATURE);
    put_u16(&mut file, 0x18, 0x3E);
    put_u16(&mut file, 0x1A, 3);
    put_u16(&mut file, 0x1C, 0xFFFE);
    put_u16(&mut file, 0x1E, 9);
    put_u16(&mut file, 0x20, 6);
    put_u32(&mut file, 0x28, 0);
    put_u32(&mut file, 0x2C, 1);
    put_u32(&mut file, 0x30, 1);
    put_u32(&mut file, 0x38, 0);
    put_u32(&mut file, 0x3C, ENDOFCHAIN);
    put_u32(&mut file, 0x40, 0);
    put_u32(&mut file, 0x44, ENDOFCHAIN);
    put_u32(&mut file, 0x48, 0);
    for i in 0..109 {
        put_u32(&mut file, 0x4C + i * 4, FREESECT);
    }
    put_u32(&mut file, 0x4C, 0);

    for i in 0..SECTOR / 4 {
        put_u32(&mut file, SECTOR + i * 4, FREESECT);
    }
    put_u32(&mut file, SECTOR, FATSECT);
    put_u32(&mut file, SECTOR + 4, ENDOFCHAIN);
    for sector in 0..data_sectors {
        let index = 2 + sector;
        let next = if sector + 1 < data_sectors {
            (index + 1) as u32
        } else {
            ENDOFCHAIN
        };
        put_u32(&mut file, SECTOR + index * 4, next);
    }

    write_dir_entry(&mut file, 0, "Root Entry", 5, 1, 0, 0);
    write_dir_entry(&mut file, 1, stream_name, 2, NOSTREAM, 2, data.len() as u64);
    let data_start = 3 * SECTOR;
    file[data_start..data_start + data.len()].copy_from_slice(data);
    file
}

/// A one-object PDF whose object is a stream with `dict_extra` and `data`.
fn build_pdf(dict_extra: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n".to_vec();
    let offset = out.len();
    out.extend_from_slice(
        format!(
            "1 0 obj\n<< /Length {}{dict_extra} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    let xref = out.len();
    out.extend_from_slice(
        format!(
            "xref\n0 2\n0000000000 65535 f \n{offset:010} 00000 n \ntrailer\n\
             << /Size 2 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    out
}

#[test]
fn logical_search_finds_zip_members() {
    let zip = build_zip(&[
        ("first.bin", b"nothing here"),
        ("inner.txt", b"hello needle world"),
        ("empty/", b""),
    ]);
    let hits = logical_search(&zip, &text("needle"), rooted("archive.zip"));
    assert_eq!(hits.len(), 1);
    let hit = &hits[0];
    assert_eq!(hit.path, "archive.zip/inner.txt");
    assert_eq!(hit.range, 6..12);
    assert_eq!(hit.bytes, b"needle");
    let archive = ZipArchive::parse(&zip).unwrap();
    let entry = &archive.entries()[1];
    assert_eq!(hit.member_offset as u64, entry.local_header_offset);
}

#[test]
fn logical_search_reports_ranges_inside_each_member() {
    let zip = build_zip(&[("a.txt", b"xx needle"), ("b.txt", b"needle yy")]);
    let hits = logical_search(&zip, &text("needle"), LogicalOptions::default());
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].path, "a.txt");
    assert_eq!(hits[0].range, 3..9);
    assert_eq!(hits[1].path, "b.txt");
    assert_eq!(hits[1].range, 0..6);
}

#[test]
fn logical_search_nests_containers_and_caps_depth() {
    let inner = build_zip(&[("deep.txt", b"nested needle")]);
    let outer = build_zip(&[("inner.zip", &inner)]);

    let shallow = logical_search(
        &outer,
        &text("needle"),
        LogicalOptions {
            max_depth: 1,
            root_name: "outer.zip".to_string(),
            ..LogicalOptions::default()
        },
    );
    // The inner archive is a decoded member but not opened at depth 1, so it
    // is searched as stored bytes and its own members get no path.
    assert!(!shallow.is_empty());
    assert!(shallow.iter().all(|hit| hit.path == "outer.zip/inner.zip"));

    let deep = logical_search(&outer, &text("needle"), rooted("outer.zip"));
    assert!(
        deep.iter()
            .any(|hit| hit.path == "outer.zip/inner.zip/deep.txt"),
        "hits: {deep:?}"
    );
}

#[test]
fn logical_search_finds_tar_members() {
    let tar = build_tar(&[("first.txt", b"nothing"), ("dir/a.txt", b"tar needle")]);
    let hits = logical_search(&tar, &text("needle"), rooted("bundle.tar"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "bundle.tar/dir/a.txt");
    assert_eq!(hits[0].range, 4..10);
    assert_eq!(hits[0].member_offset, 0);
}

#[test]
fn logical_search_finds_ole_streams() {
    let ole = build_ole("Payload", b"ole needle");
    let hits = logical_search(&ole, &text("needle"), rooted("document.msg"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "document.msg/Payload");
    assert_eq!(hits[0].range, 4..10);
}

#[test]
fn logical_search_finds_pdf_streams() {
    let plain = build_pdf("", b"pdf needle");
    let hits = logical_search(&plain, &text("needle"), rooted("doc.pdf"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "doc.pdf/object 1");
    assert_eq!(hits[0].range, 4..10);
    let pdf = Pdf::parse(&plain).unwrap();
    let data_offset = pdf
        .objects()
        .iter()
        .find_map(|object| match &object.value {
            PdfValue::Stream(stream) => Some(stream.data_offset),
            _ => None,
        })
        .unwrap();
    assert_eq!(hits[0].member_offset, data_offset);

    let compressed = build_pdf(" /Filter /FlateDecode", &build_zlib(b"flate needle"));
    let hits = logical_search(&compressed, &text("needle"), rooted("doc.pdf"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "doc.pdf/object 1");
    assert_eq!(hits[0].bytes, b"needle");
}

#[test]
fn logical_search_finds_email_parts_and_container_attachments() {
    let attachment = build_zip(&[("inside.txt", b"zip needle")]);
    let eml = format!(
        "From: alice@example.com\n\
         MIME-Version: 1.0\n\
         Content-Type: multipart/mixed; boundary=\"b\"\n\
         \n\
         --b\n\
         Content-Type: text/plain\n\
         \n\
         mail needle\n\
         --b\n\
         Content-Type: application/zip; name=\"payload.zip\"\n\
         Content-Disposition: attachment; filename=\"payload.zip\"\n\
         Content-Transfer-Encoding: base64\n\
         \n\
         {}\n\
         --b--\n",
        base64_encode(&attachment)
    );
    let hits = logical_search(eml.as_bytes(), &text("needle"), rooted("mail.eml"));
    assert!(
        hits.iter()
            .any(|hit| hit.path == "mail.eml/body" && hit.range == (5..11)),
        "hits: {hits:?}"
    );
    assert!(
        hits.iter()
            .any(|hit| hit.path == "mail.eml/attachment payload.zip/inside.txt"),
        "hits: {hits:?}"
    );
}

#[test]
fn logical_search_finds_gzip_and_zlib_content() {
    let gzip = build_gzip(b"gzip needle");
    let hits = logical_search(&gzip, &text("needle"), rooted("data.gz"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "data.gz/gzip");
    assert_eq!(hits[0].range, 5..11);

    let zlib = build_zlib(b"zlib needle");
    let hits = logical_search(&zlib, &text("needle"), rooted("data.zlib"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "data.zlib/zlib");
    assert_eq!(hits[0].range, 5..11);

    let inner = build_zip(&[("inner.txt", b"gzip zip needle")]);
    let gzip = build_gzip(&inner);
    let hits = logical_search(&gzip, &text("needle"), rooted("outer.gz"));
    assert!(
        hits.iter().any(|hit| hit.path == "outer.gz/gzip/inner.txt"),
        "hits: {hits:?}"
    );
}

#[test]
fn logical_search_respects_search_in() {
    let zip = build_zip(&[("inner.txt", b"needle")]);
    let tar_only = LogicalOptions {
        search_in: SearchIn::from_targets(&[LogicalTarget::Tar]),
        ..LogicalOptions::default()
    };
    assert!(logical_search(&zip, &text("needle"), tar_only).is_empty());

    let all = LogicalOptions {
        search_in: SearchIn::ALL,
        ..LogicalOptions::default()
    };
    assert_eq!(logical_search(&zip, &text("needle"), all).len(), 1);

    assert!(SearchIn::ALL.contains(LogicalTarget::Zip));
    assert!(!SearchIn::NONE.contains(LogicalTarget::Zip));
    let mut set = SearchIn::from_targets(&[LogicalTarget::Pdf]);
    set.insert(LogicalTarget::Zip);
    set.remove(LogicalTarget::Pdf);
    assert!(set.contains(LogicalTarget::Zip));
    assert!(!set.contains(LogicalTarget::Pdf));
}

#[test]
fn logical_search_caps_hits_bytes_members_and_sizes() {
    let zip = build_zip(&[("a.txt", b"aaaa")]);
    let hits = logical_search(
        &zip,
        &text("a"),
        LogicalOptions {
            max_hits: 2,
            ..LogicalOptions::default()
        },
    );
    assert_eq!(hits.len(), 2);

    let no_bytes = LogicalOptions {
        max_bytes: 2,
        ..LogicalOptions::default()
    };
    assert!(logical_search(&zip, &text("a"), no_bytes).is_empty());

    let small_members = LogicalOptions {
        max_member_bytes: 2,
        ..LogicalOptions::default()
    };
    assert!(logical_search(&zip, &text("a"), small_members).is_empty());

    let no_members = LogicalOptions {
        max_members: 0,
        ..LogicalOptions::default()
    };
    assert!(logical_search(&zip, &text("a"), no_members).is_empty());
}

#[test]
fn logical_search_skips_corrupt_containers_without_panicking() {
    let zip = build_zip(&[("a.txt", b"needle")]);
    let truncated = &zip[..zip.len() / 2];
    assert!(logical_search(truncated, &text("needle"), LogicalOptions::default()).is_empty());

    let mut fake_tar = vec![0u8; 1024];
    fake_tar[257..262].copy_from_slice(b"ustar");
    let ole = {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend_from_slice(&[0xff; 64]);
        bytes
    };
    let cases: [&[u8]; 6] = [
        b"PK\x03\x04 not really a zip",
        ole.as_slice(),
        b"%PDF-1.4 without a body",
        fake_tar.as_slice(),
        &[0x78, 0x01, 0xff, 0xff, 0xff, 0xff],
        &[0xd0, 0xcf, 0x11, 0xe0],
    ];
    for case in cases {
        let hits = logical_search(case, &text("needle"), LogicalOptions::default());
        assert!(hits.is_empty(), "unexpected hits: {hits:?}");
    }
}

#[test]
fn logical_search_handles_hex_and_regex_patterns() {
    let zip = build_zip(&[("data.bin", b"\x00\xDE\xAD\x00\xDE\x11")]);
    let hits = logical_search(&zip, &hex("DE ??"), LogicalOptions::default());
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].range, 1..3);
    assert_eq!(hits[0].bytes, vec![0xDE, 0xAD]);
    assert_eq!(hits[1].range, 4..6);

    let numbers = build_zip(&[("numbers.txt", b"a12 b345")]);
    let pattern = Pattern::from_regex("[0-9]+", RegexOptions::default()).unwrap();
    let hits = logical_search(&numbers, &pattern, LogicalOptions::default());
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].range, 1..3);
    assert_eq!(hits[1].range, 5..8);
}

fn ignoring_case(text: &str, encoding: TextEncoding) -> Pattern {
    Pattern::from_text(text, encoding, true)
}

#[test]
fn ignoring_case_works_on_characters_not_on_ascii_bytes() {
    let ebcdic = TextEncoding::Ebcdic;
    let data = ebcdic.encode("say HELLO. hello,");
    let hits = find_all(&data, &ignoring_case("Hello", ebcdic));
    assert_eq!(hits, vec![4..9, 11..16]);
    // '.' and ',' are 0x4B and 0x6B, the ASCII codes of 'K' and 'k'.
    assert!(find_all(&data, &ignoring_case("hello.", ebcdic)).len() == 1);

    let utf16 = TextEncoding::Utf16Le;
    // U+0451 is `51 04` and U+0471 is `71 04`: not a case pair.
    let data = utf16.encode("\u{471}\u{401}");
    assert_eq!(
        find_all(&data, &ignoring_case("\u{451}", utf16)),
        vec![2..4]
    );

    for encoding in [TextEncoding::Latin1, TextEncoding::Utf8] {
        let data = encoding.encode("ÄPFEL");
        assert_eq!(
            find_all(&data, &ignoring_case("äpfel", encoding)),
            vec![0..data.len()],
            "{encoding:?}"
        );
    }
}

#[test]
fn text_the_encoding_cannot_hold_matches_nothing() {
    for case_insensitive in [false, true] {
        let pattern = Pattern::from_text("€", TextEncoding::Latin1, case_insensitive);
        assert!(pattern.is_empty());
        assert_eq!(find_all(b"a?b", &pattern), vec![]);
        assert_eq!(find(b"a?b", &pattern, 0, SearchOptions::default()), None);
    }
}

#[test]
fn windowed_search_agrees_with_search_in_memory() {
    let data = b"abababab--needle--aaaa needle ab";
    let read = |range: std::ops::Range<usize>| Ok(data[range].to_vec());
    for needle in [
        "needle",
        "ab",
        "aa",
        "b",
        "zz",
        "a very long needle that is longer than the data",
    ] {
        let pattern = Pattern::from_text(needle, TextEncoding::Latin1, false);
        // Windows smaller and larger than the pattern and the data.
        for window in [1, 3, 8, 100] {
            assert_eq!(
                find_all_windowed(data.len(), window, read, &pattern, usize::MAX).unwrap(),
                find_all(data, &pattern),
                "{needle} window {window}"
            );
            for from in [0, 1, 7, 10, 29, data.len(), data.len() + 5] {
                for backward in [false, true] {
                    for wrap in [false, true] {
                        let options = SearchOptions { backward, wrap };
                        assert_eq!(
                            find_windowed(data.len(), window, read, &pattern, from, options)
                                .unwrap(),
                            find(data, &pattern, from, options),
                            "{needle} window {window} from {from} {options:?}"
                        );
                    }
                }
            }
        }
    }
    let many = Pattern::from_text("a", TextEncoding::Latin1, false);
    assert_eq!(
        find_all_windowed(data.len(), 4, read, &many, 3)
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn numbers_are_encoded_as_they_are_stored() {
    let le = |kind: NumberType, text| kind.encode(text, false).unwrap();
    assert_eq!(le(NumberType::Int8, "-1"), [0xFF]);
    assert_eq!(le(NumberType::Int8, "255"), [0xFF]);
    assert_eq!(le(NumberType::Int16, "0x1234"), [0x34, 0x12]);
    assert_eq!(le(NumberType::Int32, "-2"), [0xFE, 0xFF, 0xFF, 0xFF]);
    assert_eq!(le(NumberType::Int64, "1"), [1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(le(NumberType::Float32, "1.5"), 1.5f32.to_le_bytes());
    assert_eq!(le(NumberType::Float64, "-0.25"), (-0.25f64).to_le_bytes());
    assert_eq!(NumberType::Int32.encode("1", true).unwrap(), [0, 0, 0, 1]);
    for (kind, text) in [
        (NumberType::Int8, "256"),
        (NumberType::Int8, "-129"),
        (NumberType::Int16, "one"),
        (NumberType::Float32, ""),
    ] {
        assert!(kind.encode(text, false).is_err(), "{text} {}", kind.label());
    }
    assert_eq!(NumberType::parse("float64"), Some(NumberType::Float64));
    assert_eq!(
        find_all(
            &[0, 1, 0, 0, 0],
            &Pattern::from_bytes(&[1, 0, 0, 0]).unwrap()
        ),
        vec![1..5]
    );
}

// ---------------------------------------------------------------------------
// Multi-character case folding
// ---------------------------------------------------------------------------

/// A case-insensitive text pattern.
fn folded(text: &str, encoding: TextEncoding) -> Pattern {
    Pattern::from_text(text, encoding, true)
}

#[test]
fn case_fold_expands_multi_character_foldings() {
    assert_eq!(case_fold('ß').as_slice(), ['s', 's']);
    assert_eq!(case_fold('ẞ').as_slice(), ['s', 's']);
    assert_eq!(case_fold('ﬁ').as_slice(), ['f', 'i']);
    assert_eq!(case_fold('ﬃ').as_slice(), ['f', 'f', 'i']);
    assert_eq!(case_fold('İ').as_slice(), ['i', '\u{307}']);
    assert_eq!(case_fold('ŉ').as_slice(), ['ʼ', 'n']);
    assert_eq!(case_fold('ς').as_slice(), ['σ']);
    assert_eq!(case_fold('Σ').as_slice(), ['σ']);
    assert_eq!(case_fold('A').as_slice(), ['a']);
    assert_eq!(case_fold('1').as_slice(), ['1']);
}

#[test]
fn sharp_s_matches_double_s_in_both_directions() {
    let utf8 = TextEncoding::Utf8;
    assert_eq!(
        find_all("Straße".as_bytes(), &folded("strasse", utf8)),
        vec![0..7]
    );
    assert_eq!(
        find_all("STRASSE".as_bytes(), &folded("straße", utf8)),
        vec![0..7]
    );
    assert_eq!(find_all("ß".as_bytes(), &folded("ss", utf8)), vec![0..2]);
    assert_eq!(find_all("ss".as_bytes(), &folded("ß", utf8)), vec![0..2]);
    // Capital sharp S is three bytes and still matches the two of "ss".
    assert_eq!(find_all("ẞ".as_bytes(), &folded("ss", utf8)), vec![0..3]);
}

#[test]
fn ligatures_fold_to_their_letters() {
    let utf8 = TextEncoding::Utf8;
    assert_eq!(
        find_all("ﬁle".as_bytes(), &folded("file", utf8)),
        vec![0..5]
    );
    assert_eq!(
        find_all("file".as_bytes(), &folded("ﬁle", utf8)),
        vec![0..4]
    );
    assert_eq!(find_all("ﬃ".as_bytes(), &folded("FFI", utf8)), vec![0..3]);
}

#[test]
fn greek_final_sigma_matches_the_other_sigmas() {
    let utf8 = TextEncoding::Utf8;
    assert_eq!(find_all("ς".as_bytes(), &folded("σ", utf8)), vec![0..2]);
    assert_eq!(find_all("Σ".as_bytes(), &folded("ς", utf8)), vec![0..2]);
    assert_eq!(
        find_all("λόγος".as_bytes(), &folded("λόγοσ", utf8)),
        vec![0..10]
    );
}

#[test]
fn dotted_capital_i_and_apostrophe_n_fold() {
    let utf8 = TextEncoding::Utf8;
    assert_eq!(
        find_all("İ".as_bytes(), &folded("i\u{307}", utf8)),
        vec![0..2]
    );
    assert!(find_all("İ".as_bytes(), &folded("i", utf8)).is_empty());
    assert_eq!(
        find_all("i\u{307}".as_bytes(), &folded("İ", utf8)),
        vec![0..3]
    );
    assert_eq!(find_all("ŉ".as_bytes(), &folded("ʼn", utf8)), vec![0..2]);
}

#[test]
fn folded_matches_report_offsets_in_the_original_haystack() {
    let utf8 = TextEncoding::Utf8;
    // "αβ" is four bytes before the "ß" that matches "ss".
    assert_eq!(find_all("αβßγ".as_bytes(), &folded("ss", utf8)), vec![4..6]);
    // Multi-byte text before the match keeps its width in the reported range.
    assert_eq!(
        find_all("é Straße".as_bytes(), &folded("strasse", utf8)),
        vec![3..10]
    );
    // The match must end at a character boundary, not inside a fold.
    assert!(find_all("ẞ".as_bytes(), &folded("s", utf8)).is_empty());
}

#[test]
fn folded_search_mixes_ascii_and_non_ascii() {
    let utf8 = TextEncoding::Utf8;
    let haystack = "x Straße y STRASSE z".as_bytes();
    assert_eq!(
        find_all(haystack, &folded("straße", utf8)),
        vec![2..9, 12..19]
    );
}

#[test]
fn folded_search_needs_the_whole_fold() {
    let utf8 = TextEncoding::Utf8;
    // One s short of the fold of ß.
    assert!(find_all("Straße".as_bytes(), &folded("strase", utf8)).is_empty());
    // A single s never matches the two of ß.
    assert!(find_all("ß".as_bytes(), &folded("s", utf8)).is_empty());
    assert_eq!(
        find_all("ss".as_bytes(), &folded("s", utf8)),
        vec![0..1, 1..2]
    );
}

#[test]
fn folded_search_works_in_single_byte_encodings() {
    for encoding in [TextEncoding::Latin1, TextEncoding::Windows1252] {
        // ß is one byte there, so the whole match is six bytes long.
        let data = encoding.encode("Straße");
        assert_eq!(
            find_all(&data, &folded("STRASSE", encoding)),
            vec![0..6],
            "{encoding:?}"
        );
        let data = encoding.encode("ß");
        assert_eq!(
            find_all(&data, &folded("ss", encoding)),
            vec![0..1],
            "{encoding:?}"
        );
        let data = encoding.encode("ss");
        assert_eq!(
            find_all(&data, &folded("ß", encoding)),
            vec![0..2],
            "{encoding:?}"
        );
    }
}

#[test]
fn folded_search_reports_multibyte_encoding_offsets() {
    let encoding = TextEncoding::Utf16Le;
    let data = encoding.encode("aßb");
    // "a" and "ß" are two code units each and fold to "ass".
    assert_eq!(find_all(&data, &folded("ass", encoding)), vec![0..4]);
    let data = encoding.encode("Straße");
    assert_eq!(find_all(&data, &folded("strasse", encoding)), vec![0..12]);
    let encoding = TextEncoding::Utf16Be;
    let data = encoding.encode("Straße");
    assert_eq!(find_all(&data, &folded("strasse", encoding)), vec![0..12]);

    let encoding = TextEncoding::Utf32Le;
    let data = encoding.encode("ß");
    // Four bytes per character; the match is still the original "ß".
    assert_eq!(find_all(&data, &folded("ss", encoding)), vec![0..4]);
    let data = encoding.encode("Straße");
    assert_eq!(find_all(&data, &folded("strasse", encoding)), vec![0..24]);
}

#[test]
fn replace_all_uses_folded_hits() {
    let pattern = folded("strasse", TextEncoding::Utf8);
    let (out, hits) = replace_all("Straße! STRASSE?".as_bytes(), &pattern, b"road");
    assert_eq!(out, b"road! road?");
    assert_eq!(hits, vec![0..7, 9..16]);
}

#[test]
fn folded_patterns_have_no_fixed_length() {
    let pattern = folded("ss", TextEncoding::Utf8);
    assert_eq!(pattern.len(), None);
    assert!(!pattern.is_empty());
    let exact = Pattern::from_text("ss", TextEncoding::Utf8, false);
    assert_eq!(exact.len(), Some(2));
}

#[test]
fn folded_search_backward_and_wrap() {
    let pattern = folded("ss", TextEncoding::Utf8);
    // "ß" at both ends, in two bytes each.
    let data = "ß xx ß".as_bytes();
    assert_eq!(
        find(data, &pattern, 3, SearchOptions::default()),
        Some(6..8)
    );
    let backward = SearchOptions {
        backward: true,
        wrap: false,
    };
    assert_eq!(find(data, &pattern, 8, backward), Some(6..8));
    assert_eq!(find(data, &pattern, 5, backward), Some(0..2));

    // No match starts at 0, so wrapping takes the one after it.
    let data = "x ß".as_bytes();
    let wrap = SearchOptions {
        backward: true,
        wrap: true,
    };
    assert_eq!(find(data, &pattern, 0, wrap), Some(2..4));
}

#[test]
fn windowed_search_agrees_for_folded_patterns() {
    let data = "xx Straße yy STRASSE zz ß".as_bytes();
    let read = |range: Range<usize>| Ok(data[range].to_vec());
    let pattern = folded("strasse", TextEncoding::Utf8);
    for window in [1, 2, 3, 5, 12, 100] {
        assert_eq!(
            find_all_windowed(data.len(), window, read, &pattern, usize::MAX).unwrap(),
            find_all(data, &pattern),
            "window {window}"
        );
        for from in [0, 2, 5, 10, data.len()] {
            for backward in [false, true] {
                for wrap in [false, true] {
                    let options = SearchOptions { backward, wrap };
                    assert_eq!(
                        find_windowed(data.len(), window, read, &pattern, from, options).unwrap(),
                        find(data, &pattern, from, options),
                        "window {window} from {from} {options:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn folded_search_survives_hostile_input() {
    let utf8 = TextEncoding::Utf8;
    let junk: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    for needle in ["ss", "ß", "ẞ", "ﬁ", "İ", "ς", "strasse", "\u{FFFD}", "s\0"] {
        for case_insensitive in [false, true] {
            let pattern = Pattern::from_text(needle, utf8, case_insensitive);
            let hits = find_all(&junk, &pattern);
            assert!(
                hits.iter()
                    .all(|hit| hit.start < hit.end && hit.end <= junk.len()),
                "{needle:?}: {hits:?}"
            );
        }
    }
    // A long folded pattern over a near match must terminate.
    let pattern = folded(&"ß".repeat(1000), utf8);
    assert!(find_all("s".repeat(1999).as_bytes(), &pattern).is_empty());
    // Lone surrogates and a dangling byte decode as replacement characters.
    let utf16 = [0x00, 0xD8, 0x41, 0x00, 0x00];
    assert_eq!(
        find_all(&utf16, &folded("a", TextEncoding::Utf16Le)),
        vec![2..4]
    );
}
