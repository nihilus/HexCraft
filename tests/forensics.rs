//! Tests for the forensic helpers: acquisition, carving and reports.

use hexcraft::checksums::{Algorithm, checksums};
use hexcraft::ewf::{Ewf, EwfError, EwfFormat, EwfMetadata};
use hexcraft::forensics::{
    CancelToken, CarveOptions, CloneGeometry, CloneOptions, CloneProgress, CloneProgressFn, Error,
    EwfAcquisitionOptions, ForemostLimits, ForemostRuleSet, ForensicReport, GrepRule,
    LogicalContent, LogicalOptions, LogicalStatus, LogicalSymlinks, ManifestFormat,
    PARSE_IMAGE_LIMIT, PARSE_IMAGE_UNLIMITED, SkeletonRegionKind, acquire, acquire_as_named,
    acquire_cleansed, acquire_cleansed_with_limit, acquire_ewf, acquire_ewf_from,
    acquire_ewf_reader, acquire_ewf_reader_with, acquire_from, acquire_logical, acquire_skeleton,
    acquire_skeleton_with_limit, acquire_snippet, acquire_with, carve, carve_grep, carve_grep_deep,
    carve_grep_with, carve_recursive, carve_with, clone_disk, clone_reader, default_acquire_limit,
    escape_html, extract, extract_embedded, extract_to_dir, parse_foremost_pattern,
    parse_foremost_rule_set, rescue_with, resolve_clone_geometry,
};
use std::path::{Path, PathBuf};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcraft-forensics-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 37 + 11) as u8).collect()
}

#[test]
fn acquisition_copies_and_verifies() {
    let dir = TempDir::new("acquire");
    let data = sample(100_000);
    let source = dir.path("source.bin");
    let image = dir.path("image.dd");
    std::fs::write(&source, &data).unwrap();

    let report = acquire(&source, &image, None).unwrap();
    assert_eq!(report.bytes, data.len() as u64);
    assert!(report.verified);
    assert_eq!(report.hashes, checksums(&data));
    assert_eq!(report.verified_hashes, report.hashes);
    assert_eq!(std::fs::read(&image).unwrap(), data);
}

#[test]
fn acquisition_honours_the_size_limit() {
    let dir = TempDir::new("acquire-limit");
    let data = sample(10_000);
    let source = dir.path("source.bin");
    let image = dir.path("image.dd");
    std::fs::write(&source, &data).unwrap();

    let report = acquire(&source, &image, Some(1234)).unwrap();
    assert_eq!(report.bytes, 1234);
    assert!(report.verified);
    assert_eq!(report.hashes, checksums(&data[..1234]));
    assert_eq!(std::fs::read(&image).unwrap(), data[..1234]);
}

#[test]
fn acquisition_rejects_the_source_as_image() {
    let dir = TempDir::new("acquire-self");
    let source = dir.path("source.bin");
    std::fs::write(&source, b"data").unwrap();
    assert!(acquire(&source, &source, None).is_err());
}

#[test]
fn acquisition_rejects_a_directory_image() {
    let dir = TempDir::new("acquire-dir");
    let source = dir.path("source.bin");
    std::fs::write(&source, b"data").unwrap();
    assert!(acquire(&source, &dir.0, None).is_err());
    assert!(acquire(&dir.path("missing"), &dir.path("image"), None).is_err());
}

#[test]
fn snippet_acquisition_equals_a_manual_slice() {
    let dir = TempDir::new("snippet-slice");
    let data = sample(10_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();
    let range = 1234u64..5678;
    let slice = &data[range.start as usize..range.end as usize];

    let image = dir.path("snippet.dd");
    let report = acquire_snippet(&source, &image, range.clone(), &CloneOptions::default()).unwrap();
    assert_eq!(report.bytes, slice.len() as u64);
    assert!(report.verified);
    assert_eq!(report.hashes, checksums(slice));
    assert_eq!(report.verified_hashes, report.hashes);
    assert_eq!(std::fs::read(&image).unwrap(), slice);

    // The range's end is not max_bytes: the option bounds the length.
    let options = CloneOptions {
        max_bytes: Some(100),
        ..CloneOptions::default()
    };
    let capped = dir.path("capped.dd");
    let report = acquire_snippet(&source, &capped, 1000u64..5000, &options).unwrap();
    assert_eq!(report.bytes, 100);
    assert_eq!(report.hashes, checksums(&data[1000..1100]));
    assert_eq!(std::fs::read(&capped).unwrap(), &data[1000..1100]);
}

#[test]
fn a_start_of_zero_is_unchanged() {
    let dir = TempDir::new("start-zero");
    let data = sample(4096);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let whole = acquire(&source, &dir.path("whole.dd"), None).unwrap();
    let ranged = acquire_from(&source, &dir.path("ranged.dd"), 0, None).unwrap();
    assert_eq!(ranged.bytes, whole.bytes);
    assert_eq!(ranged.hashes, whole.hashes);
    assert_eq!(ranged.verified_hashes, whole.verified_hashes);
    assert_eq!(
        std::fs::read(dir.path("ranged.dd")).unwrap(),
        std::fs::read(dir.path("whole.dd")).unwrap()
    );

    let snippet = acquire_snippet(
        &source,
        &dir.path("snippet.dd"),
        0..data.len() as u64,
        &CloneOptions::default(),
    )
    .unwrap();
    assert_eq!(snippet.hashes, whole.hashes);
    assert_eq!(std::fs::read(dir.path("snippet.dd")).unwrap(), data);

    let options = CloneOptions {
        start: 0,
        ..CloneOptions::default()
    };
    let report = clone_disk(&source, &dir.path("clone.dd"), &options).unwrap();
    assert_eq!(report.start, 0);
    assert_eq!(report.range(), 0..data.len() as u64);
    assert!(report.verified);
    assert_eq!(std::fs::read(dir.path("clone.dd")).unwrap(), data);
}

#[test]
fn a_start_past_eof_is_rejected_or_copied_short() {
    let dir = TempDir::new("start-past-eof");
    let data = sample(1000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();
    let end = data.len() as u64;

    // Exactly at EOF: an empty image, not an error.
    let report = acquire_from(&source, &dir.path("at-eof.dd"), end, None).unwrap();
    assert_eq!(report.bytes, 0);
    assert!(std::fs::read(dir.path("at-eof.dd")).unwrap().is_empty());

    // Past EOF: rejected, for raw, EWF and snippet acquisition.
    let past = end + 1;
    let error = acquire_from(&source, &dir.path("past.dd"), past, None).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let error = acquire_ewf_from(
        &source,
        &dir.path("out"),
        "past",
        past,
        None,
        &EwfAcquisitionOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    let error = acquire_snippet(
        &source,
        &dir.path("past-snippet.dd"),
        past..past + 10,
        &CloneOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // A clone at EOF copies nothing and says where it was.
    let options = CloneOptions {
        start: end,
        ..CloneOptions::default()
    };
    let report = clone_disk(&source, &dir.path("clone-eof.dd"), &options).unwrap();
    assert_eq!(report.start, end);
    assert_eq!(report.bytes_copied, 0);
    assert_eq!(report.range(), end..end);

    // Past EOF the clone is rejected too, before the target is touched.
    let target = dir.path("clone-past.dd");
    std::fs::write(&target, b"keep").unwrap();
    let options = CloneOptions {
        start: past,
        ..CloneOptions::default()
    };
    let error = clone_disk(&source, &target, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");

    // A range that only ends past EOF is copied short.
    let report = acquire_snippet(
        &source,
        &dir.path("short.dd"),
        900..2000,
        &CloneOptions::default(),
    )
    .unwrap();
    assert_eq!(report.bytes, 100);
    assert_eq!(std::fs::read(dir.path("short.dd")).unwrap(), &data[900..]);
}

fn png_bytes() -> Vec<u8> {
    let mut bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bytes.extend_from_slice(b"IHDR-payload");
    bytes.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]);
    bytes
}

fn jpeg_bytes() -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0];
    bytes.extend_from_slice(b"jpeg-payload");
    bytes.extend_from_slice(&[0xFF, 0xD9]);
    bytes
}

fn pdf_bytes() -> Vec<u8> {
    let mut bytes = b"%PDF-1.7 ".to_vec();
    bytes.extend_from_slice(b"pdf-payload");
    bytes.extend_from_slice(b"%%EOF");
    bytes
}

fn zip_bytes() -> Vec<u8> {
    let mut bytes = vec![b'P', b'K', 0x03, 0x04];
    bytes.extend_from_slice(b"zip-payload");
    // A minimal end-of-central-directory record: signature + 18 fields.
    bytes.extend_from_slice(&[b'P', b'K', 0x05, 0x06]);
    bytes.extend_from_slice(&[0u8; 18]);
    bytes
}

/// Noise that contains no carving signature.
fn noise(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 16) as u8).collect()
}

#[test]
fn carves_known_files_at_exact_offsets() {
    let mut data = noise(13);
    let mut expected = Vec::new();
    for part in [png_bytes(), jpeg_bytes(), pdf_bytes(), zip_bytes()] {
        let offset = data.len();
        data.extend_from_slice(&part);
        expected.push((offset, part.len()));
        data.extend_from_slice(&noise(7));
    }

    let carved = carve(&data);
    assert_eq!(carved.len(), expected.len(), "{carved:?}");
    for (file, (offset, len)) in carved.iter().zip(&expected) {
        assert_eq!(file.offset, *offset, "{file:?}");
        assert_eq!(file.len, *len, "{file:?}");
        assert_eq!(extract(&data, file).len(), *len);
    }
    assert_eq!(carved[0].extension, "png");
    assert_eq!(carved[1].extension, "jpg");
    assert_eq!(carved[2].extension, "pdf");
    assert_eq!(carved[3].extension, "zip");
}

#[test]
fn a_footerless_signature_ends_at_the_next_signature() {
    let mut data = noise(3);
    let gz_start = data.len();
    // gzip header (10 bytes) plus payload, no footer signature of its own.
    data.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03]);
    data.extend_from_slice(&[0xAA; 8]);
    let next_start = data.len();
    data.extend_from_slice(&png_bytes());

    let carved = carve(&data);
    let gz = carved
        .iter()
        .find(|file| file.extension == "gz")
        .expect("gzip carved");
    assert_eq!(gz.offset, gz_start);
    assert_eq!(gz.end(), next_start);
    assert!(carved.iter().any(|file| file.extension == "png"));
}

#[test]
fn extraction_writes_the_files() {
    let mut data = noise(5);
    data.extend_from_slice(&png_bytes());
    data.extend_from_slice(&noise(5));
    data.extend_from_slice(&jpeg_bytes());
    let carved = carve(&data);
    assert_eq!(carved.len(), 2);

    let dir = TempDir::new("extract");
    let files = extract_to_dir(&data, &carved, &dir.path("out")).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(std::fs::read(&files[0]).unwrap(), png_bytes());
    assert_eq!(std::fs::read(&files[1]).unwrap(), jpeg_bytes());
    assert!(
        files[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("00000005_")
    );
}

#[test]
fn empty_and_noise_buffers_carve_nothing() {
    assert!(carve(b"").is_empty());
    assert!(carve(&noise(4096)).is_empty());
}

#[test]
fn report_escapes_and_lists_everything() {
    let mut data = noise(2);
    data.extend_from_slice(&png_bytes());
    let carved = carve(&data);
    let report = ForensicReport {
        title: "Case <script>alert(1)</script>".into(),
        source: "/tmp/a & b.bin".into(),
        size: data.len() as u64,
        hashes: checksums(&data),
        carved,
        notes: vec!["note with <b>markup</b>".into()],
    };

    let html = report.to_html();
    assert!(html.contains("Case &lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(html.contains("0x00000002"));
    assert!(html.contains(&report.hashes[0].1));

    let text = report.to_text();
    assert!(text.contains("Source: /tmp/a & b.bin"));
    assert!(text.contains("PNG image"));
    assert!(text.contains(&report.hashes[0].1));
}

#[test]
fn html_escaping_covers_all_specials() {
    assert_eq!(
        escape_html("<a href=\"x\">&'"),
        "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
    );
    assert_eq!(escape_html("plain"), "plain");
}

#[test]
fn signatures_are_well_formed() {
    assert_eq!(hexcraft::forensics::SIGNATURES.len(), 34);
    for signature in hexcraft::forensics::SIGNATURES {
        assert!(!signature.magic.is_empty(), "{signature:?}");
        assert!(signature.min_len > 0, "{signature:?}");
        assert!(signature.min_len <= signature.max_len, "{signature:?}");
        assert!(
            signature.magic_offset + signature.magic.len() <= signature.min_len,
            "{signature:?}"
        );
        assert!(!signature.extension.is_empty(), "{signature:?}");
        assert_eq!(Path::new(signature.extension).components().count(), 1);
    }
}

fn riff_bytes(kind: &[u8; 4], payload_len: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RIFF");
    bytes.extend_from_slice(&((12 + payload_len - 8) as u32).to_le_bytes());
    bytes.extend_from_slice(kind);
    bytes.extend_from_slice(&[0xAA; 64][..payload_len]);
    bytes
}

fn bmp_bytes() -> Vec<u8> {
    let mut bytes = vec![0xAA; 64];
    bytes[0..2].copy_from_slice(b"BM");
    let len = bytes.len() as u32;
    bytes[2..6].copy_from_slice(&len.to_le_bytes());
    bytes
}

fn mp4_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&32u32.to_be_bytes());
    bytes.extend_from_slice(b"ftypisom\0\0\0\0isom");
    bytes.extend_from_slice(&[0xAA; 12]);
    bytes
}

fn fixed_bytes(magic: &[u8], total: usize) -> Vec<u8> {
    let mut bytes = vec![0xAA; total];
    bytes[..magic.len()].copy_from_slice(magic);
    bytes
}

/// A GNU-variant TAR: `tar_with` with the `ustar ` magic and a fixed checksum.
fn gnu_tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar_with(entries);
    tar[262] = b' ';
    let mut header = [0u8; 512];
    header.copy_from_slice(&tar[..512]);
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar
}

#[test]
fn carves_new_signatures_at_exact_offsets() {
    let parts: Vec<(Vec<u8>, &str, &str)> = vec![
        (
            fixed_bytes(&[0x49, 0x49, 0x2A, 0x00], 32),
            "TIFF image",
            "tif",
        ),
        (
            fixed_bytes(&[0x4D, 0x4D, 0x00, 0x2A], 32),
            "TIFF image",
            "tif",
        ),
        (
            fixed_bytes(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00], 32),
            "XZ stream",
            "xz",
        ),
        (
            fixed_bytes(&[0x28, 0xB5, 0x2F, 0xFD], 32),
            "Zstandard stream",
            "zst",
        ),
        (fixed_bytes(b"BZh9", 32), "bzip2 stream", "bz2"),
        (
            fixed_bytes(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 0], 32),
            "Java class",
            "class",
        ),
        (
            fixed_bytes(&[0xCF, 0xFA, 0xED, 0xFE], 32),
            "Mach-O binary",
            "macho",
        ),
        (
            fixed_bytes(&[0xCA, 0xFE, 0xBA, 0xBF], 32),
            "Mach-O binary",
            "macho",
        ),
        (fixed_bytes(b"ElfFile\0", 128), "EVTX event log", "evtx"),
        (
            fixed_bytes(&[0x45, 0x56, 0x46, 0x09, 0x0D, 0x0A, 0xFF, 0x00], 32),
            "EWF disk image",
            "e01",
        ),
        (
            fixed_bytes(&[b'I', b'D', b'3', 3, 0, 0, 0, 0, 0, 0], 34),
            "MP3 audio",
            "mp3",
        ),
        (mp4_bytes(), "MP4 media", "mp4"),
        (riff_bytes(b"WEBP", 20), "WebP image", "webp"),
        (riff_bytes(b"WAVE", 32), "WAV audio", "wav"),
        (riff_bytes(b"AVI ", 20), "AVI video", "avi"),
        (bmp_bytes(), "BMP image", "bmp"),
        (
            tar_with(&[("file.txt", b"tar-payload")]),
            "TAR archive",
            "tar",
        ),
    ];

    let mut data = noise(9);
    let mut expected: Vec<(usize, Vec<u8>, &str, &str)> = Vec::new();
    for (part, name, extension) in &parts {
        expected.push((data.len(), part.clone(), name, extension));
        data.extend_from_slice(part);
    }
    // A footer-delimited sentinel ends the last footerless carving before it.
    let png = png_bytes();
    let png_offset = data.len();
    data.extend_from_slice(&png);

    let carved = carve(&data);
    assert_eq!(carved.len(), expected.len() + 1, "{carved:?}");
    for (file, (offset, part, name, extension)) in carved.iter().zip(&expected) {
        assert_eq!(file.offset, *offset, "{file:?}");
        assert_eq!(file.signature, *name, "{file:?}");
        assert_eq!(file.extension, *extension, "{file:?}");
        assert_eq!(extract(&data, file), part.as_slice(), "{file:?}");
    }
    let sentinel = carved.last().expect("PNG sentinel");
    assert_eq!((sentinel.offset, sentinel.len), (png_offset, png.len()));
    assert_eq!(sentinel.extension, "png");
}

#[test]
fn structural_new_signatures_end_at_their_declared_length_despite_junk() {
    let tar = tar_with(&[("file.txt", b"tar-payload")]);
    let gnu_tar = gnu_tar_with(&[("gnu.txt", b"gnu-payload")]);
    let wav = riff_bytes(b"WAVE", 32);
    let webp = riff_bytes(b"WEBP", 20);
    let bmp = bmp_bytes();
    let parts: Vec<(&Vec<u8>, &str)> = vec![
        (&tar, "tar"),
        (&gnu_tar, "tar"),
        (&wav, "wav"),
        (&webp, "webp"),
        (&bmp, "bmp"),
    ];

    let mut data = noise(5);
    let mut expected: Vec<(usize, Vec<u8>, &str)> = Vec::new();
    for (part, extension) in &parts {
        expected.push((data.len(), (*part).clone(), extension));
        data.extend_from_slice(part);
        data.extend_from_slice(&noise(9));
    }

    let carved = carve(&data);
    assert_eq!(carved.len(), expected.len(), "{carved:?}");
    for (file, (offset, part, extension)) in carved.iter().zip(&expected) {
        assert_eq!(file.offset, *offset, "{file:?}");
        assert_eq!(file.extension, *extension, "{file:?}");
        assert_eq!(extract(&data, file), part.as_slice(), "{file:?}");
    }
}

#[test]
fn truncated_new_magics_carve_nothing() {
    for data in [
        b"BM".to_vec(),
        vec![0x49, 0x49, 0x2A],
        b"RIFF\0\0\0\0WEB".to_vec(),
        b"\0\0\0\0fty".to_vec(),
        b"ID3".to_vec(),
        b"BZh9".to_vec(),
        vec![0x28, 0xB5, 0x2F, 0xFD],
    ] {
        assert!(carve(&data).is_empty(), "{data:?}");
    }

    // `ustar` complete at 257 but the block is cut short of one TAR block.
    let mut short_tar = vec![0xAA; 300];
    short_tar[257..264].copy_from_slice(b"ustar\0\0");
    assert!(carve(&short_tar).is_empty());

    // Only part of the magic fits before the end of the buffer.
    let mut cut_tar = vec![0xAA; 260];
    cut_tar[257..260].copy_from_slice(b"ust");
    assert!(carve(&cut_tar).is_empty());
}

#[test]
fn a_footerless_new_signature_without_a_following_one_runs_to_the_buffer_end() {
    let xz = fixed_bytes(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00], 32);
    let mut data = noise(3);
    data.extend_from_slice(&xz);
    data.extend_from_slice(&noise(7));

    let carved = carve(&data);
    assert_eq!(carved.len(), 1, "{carved:?}");
    assert_eq!(carved[0].offset, 3);
    assert_eq!(carved[0].extension, "xz");
    assert_eq!(carved[0].len, data.len() - 3);
}

// ---------------------------------------------------------------------------
// Recursive carving
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let raw = hexcraft::checksums::Algorithm::Crc32.raw(data);
    u32::from_be_bytes(raw.try_into().unwrap())
}

/// A ZIP with stored entries, written by hand so the tests need no compressor.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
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
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in entries {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn write_dir_entry(raw: &mut [u8], name: &str, entry_type: u8, child: u32, start: u32, size: u64) {
    let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    for (index, unit) in units.iter().enumerate().take(32) {
        raw[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
    raw[0x40..0x42].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
    raw[0x42] = entry_type;
    raw[0x43] = 1;
    raw[0x44..0x48].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    raw[0x48..0x4C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    raw[0x4C..0x50].copy_from_slice(&child.to_le_bytes());
    raw[0x74..0x78].copy_from_slice(&start.to_le_bytes());
    raw[0x78..0x80].copy_from_slice(&size.to_le_bytes());
}

/// A minimal compound file (version 3, 512-byte sectors) holding one stream.
/// The mini-stream cutoff is zero, so the stream lives in regular sectors.
fn ole_with_stream(name: &str, stream: &[u8]) -> Vec<u8> {
    const SECTOR: usize = 512;
    let stream_sectors = stream.len().div_ceil(SECTOR).max(1);
    let total_sectors = 2 + stream_sectors;
    let mut out = vec![0u8; (1 + total_sectors) * SECTOR];

    out[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    out[0x18..0x1A].copy_from_slice(&0x003Eu16.to_le_bytes());
    out[0x1A..0x1C].copy_from_slice(&3u16.to_le_bytes());
    out[0x1C..0x1E].copy_from_slice(&0xFFFEu16.to_le_bytes());
    out[0x1E..0x20].copy_from_slice(&9u16.to_le_bytes());
    out[0x20..0x22].copy_from_slice(&6u16.to_le_bytes());
    out[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes());
    out[0x30..0x34].copy_from_slice(&1u32.to_le_bytes());
    out[0x3C..0x40].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    out[0x44..0x48].copy_from_slice(&0xFFFF_FFFEu32.to_le_bytes());
    for slot in 0..109 {
        let value = if slot == 0 { 0u32 } else { 0xFFFF_FFFF };
        let at = 0x4C + slot * 4;
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    let mut set_fat = |index: usize, value: u32| {
        let at = SECTOR + index * 4;
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    set_fat(0, 0xFFFF_FFFD);
    set_fat(1, 0xFFFF_FFFE);
    for index in 0..stream_sectors {
        let sector = 2 + index;
        let next = if index + 1 == stream_sectors {
            0xFFFF_FFFE
        } else {
            (sector + 1) as u32
        };
        set_fat(sector, next);
    }

    let directory = 2 * SECTOR;
    write_dir_entry(
        &mut out[directory..directory + 128],
        "Root Entry",
        5,
        1,
        0xFFFF_FFFE,
        0,
    );
    write_dir_entry(
        &mut out[directory + 128..directory + 256],
        name,
        2,
        0xFFFF_FFFF,
        2,
        stream.len() as u64,
    );
    out[3 * SECTOR..3 * SECTOR + stream.len()].copy_from_slice(stream);
    out
}

/// One uncompressed DEFLATE block (BTYPE 00), the body of the gzip and zlib
/// streams the tests build without a compressor.
fn stored_deflate(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x01];
    let len = data.len() as u16;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0x03];
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&stored_deflate(data));
    out.extend_from_slice(&hexcraft::checksums::adler32(data).to_be_bytes());
    out
}

fn pdf_with_embedded(name: &str, data: &[u8]) -> Vec<u8> {
    let stream = zlib_bytes(data);
    let mut pdf = b"%PDF-1.7\n".to_vec();
    pdf.extend_from_slice(
        b"1 0 obj\n<< /Type /Catalog /Names << /EmbeddedFiles << /Names [(secret.txt) 2 0 R] >> >> >>\nendobj\n",
    );
    pdf.extend_from_slice(
        format!(
            "2 0 obj\n<< /Type /Filespec /F ({name}) /UF ({name}) /EF << /F 3 0 R >> >>\nendobj\n"
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /EmbeddedFile /Length {} /Filter /FlateDecode >>\nstream\n",
            stream.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&stream);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    pdf
}

#[test]
fn recursive_carving_unpacks_a_zip_into_a_png() {
    let png = png_bytes();
    let zip = stored_zip(&[("image.png", png.as_slice())]);
    let mut data = noise(17);
    data.extend_from_slice(&zip);

    let result = carve_recursive(&data, &CarveOptions::default());
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    assert!(!result.truncated);
    let zip_index = result
        .files
        .iter()
        .position(|file| file.extension == "zip")
        .expect("ZIP carved");
    let zip_file = &result.files[zip_index];
    assert_eq!(zip_file.offset, 17);
    assert_eq!(zip_file.depth, 1);
    assert_eq!(zip_file.parent, None);
    assert_eq!(zip_file.data, zip);

    let png_file = result
        .files
        .iter()
        .find(|file| file.extension == "png")
        .expect("PNG member carved");
    assert_eq!(png_file.kind, "PNG image");
    assert_eq!(png_file.depth, 2);
    assert_eq!(png_file.parent, Some(zip_index));
    assert_eq!(png_file.offset, zip_file.offset + 2);
    assert_eq!(png_file.data, png);
}

#[test]
fn recursive_carving_unpacks_a_tar_into_a_jpeg() {
    let jpeg = jpeg_bytes();
    let tar = tar_with(&[("photo.jpg", jpeg.as_slice())]);
    let mut data = noise(5);
    data.extend_from_slice(&tar);

    let result = carve_recursive(&data, &CarveOptions::default());
    let tar_index = result
        .files
        .iter()
        .position(|file| file.extension == "tar")
        .expect("TAR carved");
    assert_eq!(result.files[tar_index].offset, 5);

    let jpeg_file = result
        .files
        .iter()
        .find(|file| file.extension == "jpg")
        .expect("JPEG member carved");
    assert_eq!(jpeg_file.depth, 2);
    assert_eq!(jpeg_file.parent, Some(tar_index));
    assert_eq!(jpeg_file.data, jpeg);
}

#[test]
fn recursive_carving_reads_ole_streams() {
    let text = b"the stream payload, long enough to be kept".repeat(4);
    let ole = ole_with_stream("Secret.txt", &text);
    let mut data = noise(9);
    data.extend_from_slice(&ole);

    let result = carve_recursive(&data, &CarveOptions::default());
    let doc_index = result
        .files
        .iter()
        .position(|file| file.extension == "doc")
        .expect("OLE carved");
    assert_eq!(result.files[doc_index].offset, 9);

    let stream = result
        .files
        .iter()
        .find(|file| file.extension == "txt")
        .expect("stream carved");
    assert_eq!(stream.data, text);
    assert_eq!(stream.depth, 2);
    assert_eq!(stream.parent, Some(doc_index));
    assert!(stream.kind.contains("OLE"), "{stream:?}");
}

#[test]
fn recursive_carving_descends_nested_archives() {
    let png = png_bytes();
    let inner = stored_zip(&[("image.png", png.as_slice())]);
    let outer = stored_zip(&[("inner.zip", inner.as_slice())]);
    let mut data = noise(3);
    data.extend_from_slice(&outer);

    let options = CarveOptions {
        max_depth: 3,
        ..CarveOptions::default()
    };
    let result = carve_recursive(&data, &options);
    let outer_index = result
        .files
        .iter()
        .position(|file| file.extension == "zip" && file.depth == 1)
        .expect("outer ZIP");
    let inner_index = result
        .files
        .iter()
        .position(|file| file.extension == "zip" && file.depth == 2)
        .expect("inner ZIP");
    assert_eq!(result.files[inner_index].parent, Some(outer_index));
    assert_eq!(result.files[inner_index].data, inner);

    let png_file = result
        .files
        .iter()
        .find(|file| file.extension == "png")
        .expect("PNG in the inner ZIP");
    assert_eq!(png_file.depth, 3);
    assert_eq!(png_file.parent, Some(inner_index));
    assert_eq!(png_file.data, png);
}

#[test]
fn recursive_carving_skips_members_below_min_size() {
    let big = png_bytes();
    let small = b"tiny".to_vec();
    let zip = stored_zip(&[
        ("small.txt", small.as_slice()),
        ("image.png", big.as_slice()),
    ]);
    let options = CarveOptions {
        min_size: 16,
        ..CarveOptions::default()
    };

    let result = carve_recursive(&zip, &options);
    assert!(result.files.iter().any(|file| file.data == big));
    assert!(!result.files.iter().any(|file| file.data == small));
}

#[test]
fn recursive_carving_honours_max_depth() {
    let png = png_bytes();
    let zip = stored_zip(&[("image.png", png.as_slice())]);

    let shallow = carve_recursive(
        &zip,
        &CarveOptions {
            max_depth: 1,
            ..CarveOptions::default()
        },
    );
    assert_eq!(shallow.files.len(), 1);
    assert_eq!(shallow.files[0].extension, "zip");

    let deep = carve_recursive(
        &zip,
        &CarveOptions {
            max_depth: 2,
            ..CarveOptions::default()
        },
    );
    assert!(deep.files.iter().any(|file| file.extension == "png"));
    assert_eq!(CarveOptions::default().max_depth, 2);
}

#[test]
fn recursive_carving_honours_the_caps() {
    let png = png_bytes();
    let jpeg = jpeg_bytes();
    let zip = stored_zip(&[("a.png", png.as_slice()), ("b.jpg", jpeg.as_slice())]);

    let by_count = carve_recursive(
        &zip,
        &CarveOptions {
            max_files: 2,
            ..CarveOptions::default()
        },
    );
    assert_eq!(by_count.files.len(), 2);
    assert!(by_count.truncated);

    let limit = zip.len() + png.len() + 1;
    let by_bytes = carve_recursive(
        &zip,
        &CarveOptions {
            max_total_bytes: limit,
            ..CarveOptions::default()
        },
    );
    assert_eq!(by_bytes.files.len(), 2);
    assert!(by_bytes.truncated);
    assert!(by_bytes.files.iter().any(|file| file.extension == "png"));
    assert!(!by_bytes.files.iter().any(|file| file.extension == "jpg"));
}

#[test]
fn recursive_carving_warns_about_a_corrupt_member() {
    let png = png_bytes();
    let broken = b"this member is corrupted".to_vec();
    let mut zip = stored_zip(&[
        ("good.png", png.as_slice()),
        ("broken.bin", broken.as_slice()),
    ]);
    let name = b"broken.bin";
    let at = zip
        .windows(name.len())
        .position(|window| window == name)
        .expect("local header name");
    zip[at + name.len()] ^= 0xFF;

    let result = carve_recursive(&zip, &CarveOptions::default());
    assert!(
        result.files.iter().any(|file| file.data == png),
        "the good member is still carved"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.contains("broken.bin")),
        "{:?}",
        result.warnings
    );
}

#[test]
fn recursive_carving_reports_no_duplicates() {
    let png = png_bytes();
    let inner = stored_zip(&[("image.png", png.as_slice())]);
    let outer = stored_zip(&[("inner.zip", inner.as_slice())]);
    let options = CarveOptions {
        max_depth: 3,
        ..CarveOptions::default()
    };

    let result = carve_recursive(&outer, &options);
    assert_eq!(
        result
            .files
            .iter()
            .filter(|file| file.extension == "zip")
            .count(),
        2
    );
    assert_eq!(
        result
            .files
            .iter()
            .filter(|file| file.extension == "png")
            .count(),
        1
    );
    let mut seen = std::collections::HashSet::new();
    for file in &result.files {
        assert!(
            seen.insert((file.offset, file.len, file.kind.clone())),
            "duplicate {file:?}"
        );
    }
}

#[test]
fn recursive_carving_unpacks_compressed_streams() {
    let payload = b"a payload that survives a round trip".to_vec();
    let gz = gzip_bytes(&payload);
    let mut data = noise(7);
    data.extend_from_slice(&gz);
    let result = carve_recursive(&data, &CarveOptions::default());
    assert!(result.files.iter().any(|file| file.extension == "gz"));
    assert!(
        result.files.iter().any(|file| file.data == payload),
        "{:?}",
        result.warnings
    );

    let zip = stored_zip(&[("stream.zlib", zlib_bytes(&payload).as_slice())]);
    let options = CarveOptions {
        max_depth: 3,
        ..CarveOptions::default()
    };
    let result = carve_recursive(&zip, &options);
    assert!(
        result.files.iter().any(|file| file.data == payload),
        "{:?}",
        result.warnings
    );
}

#[test]
fn recursive_carving_extracts_pdf_embedded_files() {
    let payload = b"the embedded payload";
    let pdf = pdf_with_embedded("secret.txt", payload);

    let result = carve_recursive(&pdf, &CarveOptions::default());
    let embedded = result
        .files
        .iter()
        .find(|file| file.extension == "txt")
        .expect("embedded file carved");
    assert_eq!(embedded.data, payload);
    assert_eq!(embedded.depth, 2);
}

#[test]
fn clone_disk_copies_and_verifies() {
    let dir = TempDir::new("clone-disk");
    let source = dir.path("source.bin");
    let target = dir.path("target.bin");
    let bytes: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
    std::fs::write(&source, &bytes).unwrap();

    let report = clone_disk(&source, &target, &CloneOptions::default()).unwrap();
    assert_eq!(report.bytes_copied, 8192);
    assert!(report.verified);
    assert!(report.bad_sectors.is_empty());
    assert!(report.refused_writes.is_empty());
    assert_eq!(std::fs::read(&target).unwrap(), bytes);
}

#[test]
fn clone_disk_honours_max_bytes() {
    let dir = TempDir::new("clone-limit");
    let source = dir.path("source.bin");
    let target = dir.path("target.bin");
    std::fs::write(&source, b"0123456789abcdef").unwrap();

    let options = CloneOptions {
        max_bytes: Some(6),
        ..CloneOptions::default()
    };
    let report = clone_disk(&source, &target, &options).unwrap();
    assert_eq!(report.bytes_copied, 6);
    assert_eq!(std::fs::read(&target).unwrap(), b"012345");
}

#[test]
fn clone_disk_refuses_to_overwrite_source() {
    let dir = TempDir::new("clone-same");
    let path = dir.path("same.bin");
    std::fs::write(&path, b"x").unwrap();
    let error = clone_disk(&path, &path, &CloneOptions::default()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn clone_reader_skips_bad_sectors_and_zero_fills() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    struct Flaky {
        inner: Cursor<Vec<u8>>,
        fail_at: u64,
        fail_len: u64,
        failed: bool,
    }
    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            if !self.failed && pos >= self.fail_at && pos < self.fail_at + self.fail_len {
                self.failed = true;
                return Err(io::Error::other("bad sector"));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let data: Vec<u8> = (0u8..64).collect();
    let mut source = Flaky {
        inner: Cursor::new(data.clone()),
        fail_at: 16,
        fail_len: 16,
        failed: false,
    };
    let mut target = Cursor::new(vec![0xAAu8; 64]);
    let options = CloneOptions {
        max_bytes: Some(64),
        sector_size: 16,
        skip_bad_sectors: true,
        verify: true,
        allow_device: false,
        ..CloneOptions::default()
    };
    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert_eq!(report.bytes_copied, 64);
    assert!(report.verified);
    assert_eq!(report.bad_sectors.len(), 1);
    assert_eq!(report.bad_sectors[0].offset, 16);
    assert_eq!(report.bad_sectors[0].length, 16);
    let out = target.into_inner();
    assert_eq!(&out[..16], &data[..16]);
    assert_eq!(&out[16..32], &[0u8; 16]);
    assert_eq!(&out[32..64], &data[32..64]);
}

#[test]
fn a_clone_snippet_skips_a_bad_sector_inside_it() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    struct Flaky {
        inner: Cursor<Vec<u8>>,
        fail_at: u64,
        fail_len: u64,
        failed: bool,
    }
    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            if !self.failed && pos >= self.fail_at && pos < self.fail_at + self.fail_len {
                self.failed = true;
                return Err(io::Error::other("bad sector"));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let data: Vec<u8> = (0u8..64).collect();
    let mut source = Flaky {
        inner: Cursor::new(data.clone()),
        fail_at: 24,
        fail_len: 8,
        failed: false,
    };
    let mut target = Cursor::new(vec![0xAAu8; 32]);
    let options = CloneOptions {
        start: 8,
        max_bytes: Some(32),
        sector_size: 8,
        skip_bad_sectors: true,
        ..CloneOptions::default()
    };
    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert_eq!(report.start, 8);
    assert_eq!(report.range(), 8..40);
    assert_eq!(report.bytes_copied, 32);
    assert!(report.verified);
    assert_eq!(report.bad_sectors.len(), 1);
    // Bad ranges stay relative to the snippet, not to the source.
    assert_eq!(report.bad_sectors[0].offset, 16);
    assert_eq!(report.bad_sectors[0].length, 8);

    let out = target.into_inner();
    assert_eq!(&out[..8], &data[8..16]);
    assert_eq!(&out[8..16], &data[16..24]);
    // The skipped sector is zero-filled at its snippet-relative offset.
    assert_eq!(&out[16..24], &[0u8; 8]);
    assert_eq!(&out[24..32], &data[32..40]);
}

#[test]
fn clone_reader_without_skip_returns_error() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    struct Flaky(Cursor<Vec<u8>>);
    impl Read for Flaky {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            if self.0.position() >= 8 {
                return Err(io::Error::other("bad"));
            }
            self.0.read(_buf)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }

    let mut source = Flaky(Cursor::new(vec![1u8; 32]));
    let mut target = Cursor::new(vec![0u8; 32]);
    let options = CloneOptions {
        max_bytes: Some(32),
        sector_size: 8,
        skip_bad_sectors: false,
        verify: false,
        allow_device: false,
        ..CloneOptions::default()
    };
    let err = clone_reader(&mut source, &mut target, &options).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Other);
}

#[test]
fn clone_geometry_uses_the_device_sector_size_by_default() {
    // A regular file keeps its length; with no device the default is 512.
    assert_eq!(
        resolve_clone_geometry(Some(1234), None, 0),
        CloneGeometry {
            size: Some(1234),
            sector_size: 512
        }
    );
    // A device's probed logical sector size becomes the default...
    assert_eq!(
        resolve_clone_geometry(Some(8 * 1024 * 1024), Some(4096), 0),
        CloneGeometry {
            size: Some(8 * 1024 * 1024),
            sector_size: 4096
        }
    );
    // ...unless the caller set one.
    assert_eq!(
        resolve_clone_geometry(None, Some(4096), 512),
        CloneGeometry {
            size: None,
            sector_size: 512
        }
    );
    // An unknown device size stays unknown for reads to discover.
    assert_eq!(
        resolve_clone_geometry(None, None, 0),
        CloneGeometry {
            size: None,
            sector_size: 512
        }
    );
}

#[test]
fn clone_reader_reads_a_disk_source() {
    let dir = TempDir::new("clone-disk-source");
    let image = dir.path("image.bin");
    let bytes = sample(4096);
    std::fs::write(&image, &bytes).unwrap();

    let mut source = hexcraft::disk::DiskSource::open(&image).unwrap();
    let mut target = std::io::Cursor::new(Vec::new());
    let report = clone_reader(&mut source, &mut target, &CloneOptions::default()).unwrap();
    assert_eq!(report.bytes_copied, bytes.len() as u64);
    assert!(report.verified);
    assert!(!report.aborted);
    assert_eq!(target.into_inner(), bytes);
}

#[test]
fn clone_map_marks_skipped_bad_sectors() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    struct Flaky {
        inner: Cursor<Vec<u8>>,
        fail_at: u64,
        fail_len: u64,
        failed: bool,
    }
    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            if !self.failed && pos >= self.fail_at && pos < self.fail_at + self.fail_len {
                self.failed = true;
                return Err(io::Error::other("bad sector"));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let dir = TempDir::new("clone-map");
    let map_path = dir.path("clone.map");
    let data: Vec<u8> = (0u8..64).collect();
    let mut source = Flaky {
        inner: Cursor::new(data),
        fail_at: 16,
        fail_len: 16,
        failed: false,
    };
    let mut target = Cursor::new(vec![0xAAu8; 64]);
    let options = CloneOptions {
        max_bytes: Some(64),
        sector_size: 16,
        skip_bad_sectors: true,
        map_path: Some(map_path.clone()),
        ..CloneOptions::default()
    };
    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert_eq!(report.bad_sectors.len(), 1);
    assert!(report.verified);

    let map = std::fs::read_to_string(&map_path).unwrap();
    assert!(map.contains("00000000 00000010 +"), "{map}");
    assert!(map.contains("00000010 00000010 -"), "{map}");
    assert!(map.contains("00000020 00000020 +"), "{map}");
    assert!(!map.lines().any(|line| line.ends_with(" ?")), "{map}");
}

#[test]
fn clone_progress_reports_and_aborts() {
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    let dir = TempDir::new("clone-abort");
    let map_path = dir.path("clone.map");
    let data = sample(4096);
    let mut source = Cursor::new(data.clone());
    let mut target = Cursor::new(Vec::new());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_by_callback = Arc::clone(&seen);
    let options = CloneOptions {
        max_bytes: Some(data.len() as u64),
        sector_size: 512,
        map_path: Some(map_path),
        progress: Some(CloneProgressFn::new(move |progress| {
            seen_by_callback.lock().unwrap().push(*progress);
            progress.copied < 2048
        })),
        ..CloneOptions::default()
    };

    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert!(report.aborted);
    assert!(!report.verified);
    assert_eq!(report.bytes_copied, 2048);
    assert_eq!(target.into_inner(), data[..2048]);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 4);
    assert_eq!(
        seen[0],
        CloneProgress {
            copied: 512,
            total: Some(4096)
        }
    );
    assert_eq!(seen.last().unwrap().copied, 2048);

    let map = std::fs::read_to_string(dir.path("clone.map")).unwrap();
    assert!(map.contains("00000000 00000800 +"), "{map}");
    assert!(map.contains("00000800 00000800 ?"), "{map}");
}

#[test]
fn clone_disk_writes_a_sparse_target() {
    let dir = TempDir::new("clone-sparse");
    let source = dir.path("source.bin");
    let target = dir.path("target.bin");
    let mut data = vec![0u8; 1024 * 1024];
    data[..16].copy_from_slice(b"head marker data");
    let tail = data.len() - 16;
    data[tail..].copy_from_slice(b"tail marker data");
    std::fs::write(&source, &data).unwrap();

    let report = clone_disk(&source, &target, &CloneOptions::default()).unwrap();
    assert_eq!(report.bytes_copied, data.len() as u64);
    assert!(report.verified);
    assert!(report.refused_writes.is_empty());
    assert_eq!(std::fs::read(&target).unwrap(), data);

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(&target).unwrap();
        assert_eq!(metadata.len(), data.len() as u64);
        // Mostly holes: only the two markers and the sector tails are written.
        assert!(
            metadata.blocks() * 512 < data.len() as u64,
            "target is not sparse: {} blocks",
            metadata.blocks()
        );
    }
}

#[test]
fn clone_disk_reuses_a_longer_target_without_stale_bytes() {
    let dir = TempDir::new("clone-stale");
    let source = dir.path("source.bin");
    let target = dir.path("target.bin");
    let mut data = vec![0u8; 8192];
    data[..8].copy_from_slice(b"fresh-01");
    std::fs::write(&source, &data).unwrap();
    std::fs::write(&target, vec![0xAAu8; 16384]).unwrap();

    let report = clone_disk(&source, &target, &CloneOptions::default()).unwrap();
    assert!(report.verified);
    assert_eq!(std::fs::read(&target).unwrap(), data);
}

#[test]
fn embedded_extraction_lists_a_manifest() {
    let png = png_bytes();
    let zip = stored_zip(&[("image.png", png.as_slice())]);
    let mut data = noise(11);
    data.extend_from_slice(&zip);

    let result = extract_embedded(&data, &CarveOptions::default());
    let item = result
        .manifest
        .iter()
        .find(|item| item.name == "image.png")
        .expect("manifest item");
    assert_eq!(item.container, "zip");
    assert_eq!(item.size, png.len());
    assert_eq!(item.depth, 2);
    assert_eq!(item.offset, 11);
    let sha256 = hexcraft::checksums::to_hex(&hexcraft::checksums::Algorithm::Sha256.raw(&png));
    assert_eq!(item.sha256, sha256);

    // Without the manifest option nothing is recorded.
    let plain = carve_recursive(&data, &CarveOptions::default());
    assert!(plain.manifest.is_empty());
}

#[test]
fn grep_rules_carve_custom_types() {
    let mut data = noise(5);
    data.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    data.extend_from_slice(b"payload-one");
    let second = data.len();
    data.extend_from_slice(&[0xCA, 0xFE]);
    data.extend_from_slice(b"payload-two");

    let rules = [
        GrepRule::new("Dead beef", "beef", "DE AD BE EF"),
        GrepRule::new("Cafe", "cafe", "CA FE"),
    ];
    let carved = carve_grep(&data, &rules).unwrap();
    assert_eq!(carved.len(), 2);
    assert_eq!(carved[0].offset, 5);
    assert_eq!(carved[0].len, second - 5);
    assert_eq!(carved[0].extension, "beef");
    assert_eq!(carved[0].rule, 0);
    assert_eq!(carved[0].depth, 1);
    assert_eq!(carved[1].offset, second);
    assert_eq!(carved[1].len, data.len() - second);
    assert_eq!(carved[1].extension, "cafe");

    // An invalid pattern is reported, not panicked on.
    assert!(carve_grep(&data, &[GrepRule::new("Bad", "bad", "ZZ")]).is_err());
}

#[test]
fn grep_rules_honour_size_bounds() {
    let mut data = vec![0x11, 0x22, 0x33];
    data.extend_from_slice(&[0u8; 100]);
    data.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);

    let mut rule = GrepRule::new("Triple", "tri", "11 22 33");
    rule.max_size = 4;
    let carved = carve_grep(&data, &[rule.clone()]).unwrap();
    assert_eq!(carved.len(), 2);
    assert!(carved.iter().all(|file| file.len == 4));

    rule.min_size = 5;
    assert!(carve_grep(&data, &[rule]).unwrap().is_empty());
}

#[test]
fn grep_rules_carve_inside_a_container() {
    let secret = b"SECRET-PAYLOAD-1234";
    let mut member = vec![0x42, 0x42, 0x42, 0x42];
    member.extend_from_slice(secret);
    let zip = stored_zip(&[("inner.bin", member.as_slice())]);
    let rules = [GrepRule::new("Magic", "magic", "42 42 42 42")];

    let deep = carve_grep_deep(&zip, &rules, &CarveOptions::default()).unwrap();
    let found = deep
        .iter()
        .find(|file| file.depth == 2)
        .expect("member carved from inside the ZIP");
    assert!(found.data.starts_with(&[0x42; 4]));
    assert!(
        found
            .data
            .windows(secret.len())
            .any(|window| window == secret)
    );
}

#[test]
fn an_ntfs_volume_extent_is_not_cut_by_embedded_signatures() {
    let mut volume = vec![0u8; 4096];
    volume[3..11].copy_from_slice(b"NTFS    ");
    volume[11..13].copy_from_slice(&512u16.to_le_bytes());
    volume[13] = 8;
    // A signature inside the volume's file data.
    let png = png_bytes();
    volume[1024..1024 + png.len()].copy_from_slice(&png);

    let result = carve_recursive(&volume, &CarveOptions::default());
    let ntfs = result
        .files
        .iter()
        .find(|file| file.offset == 0)
        .expect("volume carved");
    assert_eq!(ntfs.len, volume.len());
}

#[test]
fn rar_and_ntfs_containers_fail_softly() {
    // A RAR signature with no usable headers must not panic.
    let mut rar = b"Rar!\x1A\x07\x00".to_vec();
    rar.extend_from_slice(&[0u8; 64]);
    let result = extract_embedded(&rar, &CarveOptions::default());
    assert!(result.files.iter().all(|file| file.depth == 1));

    // An NTFS boot sector without a usable MFT is reported as a warning.
    let mut ntfs = vec![0u8; 512];
    ntfs[3..11].copy_from_slice(b"NTFS    ");
    ntfs[11..13].copy_from_slice(&512u16.to_le_bytes());
    ntfs[13] = 8;
    let result = extract_embedded(&ntfs, &CarveOptions::default());
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.contains("NTFS")),
        "{:?}",
        result.warnings
    );
    assert!(result.files.iter().all(|file| file.depth == 1));
}

// ---------------------------------------------------------------------------
// EWF acquisition
// ---------------------------------------------------------------------------

fn ewf_options() -> EwfAcquisitionOptions {
    EwfAcquisitionOptions {
        metadata: EwfMetadata {
            examiner: Some("A. Examiner".into()),
            ..EwfMetadata::default()
        },
        ..EwfAcquisitionOptions::default()
    }
}

fn read_ewf_set(paths: &[PathBuf]) -> Vec<u8> {
    let mut ewf = Ewf::open(paths).expect("the written set should open");
    ewf.read_all(u64::MAX).expect("read back")
}

#[test]
fn ewf_acquisition_writes_a_verified_e01() {
    let dir = TempDir::new("ewf-acquire-e01");
    let data = sample(100_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let report = acquire_ewf(&source, &dir.path("out"), "disk", None, &ewf_options()).unwrap();
    assert_eq!(report.format, EwfFormat::V1);
    assert_eq!(report.bytes, data.len() as u64);
    assert!(report.verified);
    assert!(report.bad_sectors.is_empty());
    assert_eq!(report.bad_bytes(), 0);
    assert_eq!(report.source_hashes, checksums(&data));
    assert_eq!(report.image_hashes, report.source_hashes);
    assert_eq!(report.segments.len(), 1);
    assert!(report.segments[0].ends_with("disk.E01"));
    assert!(report.segments[0].starts_with(dir.path("out")));

    let mut ewf = Ewf::open(&report.segments).expect("open");
    assert_eq!(ewf.metadata().examiner.as_deref(), Some("A. Examiner"));
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn ewf_acquisition_writes_a_verified_ex01() {
    let dir = TempDir::new("ewf-acquire-ex01");
    let data = sample(100_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let options = EwfAcquisitionOptions {
        format: EwfFormat::V2,
        ..ewf_options()
    };
    let report = acquire_ewf(&source, &dir.path("out"), "disk", None, &options).unwrap();
    assert_eq!(report.format, EwfFormat::V2);
    assert!(report.verified);
    assert_eq!(report.image_hashes, report.source_hashes);
    assert_eq!(report.segments.len(), 1);
    assert!(report.segments[0].ends_with("disk.Ex01"));

    let mut ewf = Ewf::open(&report.segments).expect("open");
    assert!(ewf.is_v2());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn ewf_acquisition_writes_multi_segment_sets() {
    let dir = TempDir::new("ewf-acquire-segments");
    let data = sample(5 * 32 * 1024 + 77);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let options = EwfAcquisitionOptions {
        segment_size: 33 * 1024,
        ..ewf_options()
    };
    let report = acquire_ewf(&source, &dir.path("out"), "multi", None, &options).unwrap();
    assert!(report.segments.len() > 1, "{:?}", report.segments);
    assert!(report.segments[0].ends_with("multi.E01"));
    assert!(report.segments[1].ends_with("multi.E02"));
    assert!(report.verified);
    assert_eq!(read_ewf_set(&report.segments), data);
}

#[test]
fn ewf_acquisition_encrypts_an_e01_that_opens_with_its_password() {
    let dir = TempDir::new("ewf-acquire-encrypted");
    let data = sample(70_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();
    let password: &[u8] = b"acquisition password";
    let options = EwfAcquisitionOptions {
        password: Some(password.to_vec()),
        ..ewf_options()
    };
    assert!(!format!("{options:?}").contains("acquisition password"));

    let report = acquire_ewf(&source, &dir.path("out"), "secret", None, &options).unwrap();
    assert!(report.verified);
    assert_eq!(report.image_hashes, report.source_hashes);

    assert!(matches!(
        Ewf::open(&report.segments),
        Err(EwfError::PasswordRequired)
    ));
    assert!(Ewf::open_with_password(&report.segments, b"wrong").is_err());
    let mut ewf = Ewf::open_with_password(&report.segments, password).expect("open");
    assert!(ewf.is_encrypted());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);
}

#[test]
fn ewf_acquisition_honours_max_bytes() {
    let dir = TempDir::new("ewf-acquire-limit");
    let data = sample(10_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let report = acquire_ewf(
        &source,
        &dir.path("out"),
        "part",
        Some(1234),
        &ewf_options(),
    )
    .unwrap();
    assert_eq!(report.bytes, 1234);
    assert!(report.verified);
    assert_eq!(report.source_hashes, checksums(&data[..1234]));
    assert_eq!(read_ewf_set(&report.segments), data[..1234]);
}

#[test]
fn ewf_snippet_round_trips() {
    let dir = TempDir::new("ewf-snippet");
    let data = sample(50_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let range = 4096u64..20_000;
    let slice = &data[range.start as usize..range.end as usize];
    let report = acquire_snippet(
        &source,
        &dir.path("part.E01"),
        range.clone(),
        &CloneOptions::default(),
    )
    .unwrap();
    assert_eq!(report.bytes, slice.len() as u64);
    assert!(report.verified);
    assert_eq!(report.hashes, checksums(slice));
    assert_eq!(report.verified_hashes, report.hashes);
    assert!(report.image.ends_with("part.E01"));

    let mut ewf = Ewf::open(std::slice::from_ref(&report.image)).expect("open the snippet set");
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), slice);

    // max_bytes bounds the snippet's length on the EWF path too.
    let options = CloneOptions {
        max_bytes: Some(1234),
        ..CloneOptions::default()
    };
    let capped = acquire_snippet(&source, &dir.path("cap.Ex01"), 1000..9000, &options).unwrap();
    assert_eq!(capped.bytes, 1234);
    assert!(capped.verified);
    assert_eq!(capped.hashes, checksums(&data[1000..2234]));
    let mut ewf = Ewf::open(std::slice::from_ref(&capped.image)).expect("open the capped set");
    assert!(ewf.is_v2());
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), &data[1000..2234]);
}

#[test]
fn ewf_acquisition_skips_bad_sectors() {
    use std::io::{self, Cursor, Read, Seek, SeekFrom};

    struct Flaky {
        inner: Cursor<Vec<u8>>,
        fail_at: u64,
        fail_len: u64,
        failed: bool,
    }
    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.inner.position();
            if !self.failed && pos >= self.fail_at && pos < self.fail_at + self.fail_len {
                self.failed = true;
                return Err(io::Error::other("bad sector"));
            }
            self.inner.read(buf)
        }
    }
    impl Seek for Flaky {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let dir = TempDir::new("ewf-acquire-bad");
    let data: Vec<u8> = (0u8..64).collect();
    let options = EwfAcquisitionOptions {
        skip_bad_sectors: true,
        sector_size: 16,
        ..EwfAcquisitionOptions::default()
    };
    let mut source = Flaky {
        inner: Cursor::new(data.clone()),
        fail_at: 16,
        fail_len: 16,
        failed: false,
    };
    let report =
        acquire_ewf_reader(&mut source, &dir.path("out"), "bad", Some(64), &options).unwrap();
    assert_eq!(report.bytes, 64);
    assert!(report.verified);
    assert_eq!(report.bad_sectors.len(), 1);
    assert_eq!(report.bad_sectors[0].offset, 16);
    assert_eq!(report.bad_sectors[0].length, 16);
    assert_eq!(report.bad_bytes(), 16);

    let mut expected = data.clone();
    expected[16..32].fill(0);
    assert_eq!(report.source_hashes, checksums(&expected));
    assert_eq!(read_ewf_set(&report.segments), expected);

    // Without the tolerance the read error is returned.
    let mut source = Flaky {
        inner: Cursor::new(data),
        fail_at: 16,
        fail_len: 16,
        failed: false,
    };
    let strict = EwfAcquisitionOptions {
        sector_size: 16,
        ..EwfAcquisitionOptions::default()
    };
    let error =
        acquire_ewf_reader(&mut source, &dir.path("out"), "strict", Some(64), &strict).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
}

#[test]
fn ewf_acquisition_refuses_invalid_inputs() {
    let dir = TempDir::new("ewf-acquire-refuse");
    let source = dir.path("source.bin");
    std::fs::write(&source, b"data").unwrap();
    let options = EwfAcquisitionOptions::default();

    // A directory is not a source.
    let error = acquire_ewf(&dir.0, &dir.path("out"), "disk", None, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // The first segment must not overwrite the source.
    let occupied = dir.path("evidence.E01");
    std::fs::write(&occupied, b"data").unwrap();
    let error = acquire_ewf(&occupied, &dir.0, "evidence", None, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // A device needs a size limit.
    #[cfg(unix)]
    {
        let error = acquire_ewf(
            Path::new("/dev/null"),
            &dir.path("out"),
            "null",
            None,
            &options,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    // A missing source is an I/O error.
    let error = acquire_ewf(
        &dir.path("missing"),
        &dir.path("out"),
        "disk",
        None,
        &options,
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);

    // The base name must be a plain name.
    let error = acquire_ewf(&source, &dir.path("out"), "..", None, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // The output must be a directory.
    let not_a_directory = dir.path("file");
    std::fs::write(&not_a_directory, b"x").unwrap();
    let error = acquire_ewf(&source, &not_a_directory, "disk", None, &options).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn foremost_rule_set_parses_conf_syntax() {
    let text = "\
# a comment
jpg y 200 \\xff\\xd8[0-9a-f]? \\xff\\xd9
gif n 100 GIF8
pdf y 500 %PDF %%EOF
NONE n 64 DATA NEXT
wildcard #
bin y 8 \\x00# TAIL NEXT
bad line
";
    let set = ForemostRuleSet::parse(text);
    assert_eq!(set.errors.len(), 1, "{:?}", set.errors);
    assert_eq!(set.errors[0].0, 8);
    assert_eq!(set.rules.len(), 5);

    let jpg = &set.rules[0];
    assert_eq!(jpg.extension.as_deref(), Some("jpg"));
    assert!(jpg.case_sensitive);
    assert_eq!(jpg.max_size, 200);
    assert_eq!(jpg.header.len(), 4);
    assert_eq!(jpg.footer.as_ref().map(|footer| footer.len()), Some(2));

    assert!(!set.rules[1].case_sensitive);
    assert_eq!(
        set.rules[2].footer.as_ref().map(|footer| footer.len()),
        Some(5)
    );

    let none = &set.rules[3];
    assert_eq!(none.extension, None);
    assert_eq!(none.name(), "data");
    assert_eq!(none.option, hexcraft::forensics::CarveOption::Next);

    // `wildcard #` makes the `#` in the next header match any byte.
    let bin = &set.rules[4];
    assert_eq!(bin.header.len(), 2);
    assert!(bin.header.matches(&[0x00, 0x42], 0, true));
    assert!(bin.header.matches(&[0x00, 0x00], 0, true));
    let literal = parse_foremost_pattern("#", b'?', 4).unwrap();
    assert!(literal.matches(b"#", 0, true));
    assert!(!literal.matches(b"A", 0, true));

    assert_eq!(
        ForemostRuleSet::parse("x y 10 \\x01"),
        parse_foremost_rule_set("x y 10 \\x01")
    );

    // Classes, escapes and the wildcard in one pattern.
    let pattern = parse_foremost_pattern("[a-c\\x41][!0-9]?", b'?', 16).unwrap();
    assert_eq!(pattern.len(), 3);
    assert!(pattern.matches(b"bZ_", 0, true));
    assert!(pattern.matches(b"aA_", 0, true));
    assert!(!pattern.matches(b"dZ_", 0, true));
    assert!(!pattern.matches(b"a5_", 0, true));
    assert!(pattern.matches(b"BZ_", 0, false));
    assert!(!pattern.matches(b"BZ_", 0, true));
    assert!(parse_foremost_pattern("[a]", b'?', 0).is_err());
}

#[test]
fn foremost_rule_set_accepts_name_and_extension() {
    let set = ForemostRuleSet::parse("jpeg jpg y 300 \\xff\\xd8\nNONE y 10 DATA\n");
    assert!(set.errors.is_empty(), "{:?}", set.errors);
    assert_eq!(set.rules[0].extension.as_deref(), Some("jpg"));
    assert_eq!(set.rules[0].name(), "jpg");
    assert_eq!(set.rules[1].extension, None);
    assert_eq!(set.rules[1].name(), "data");
}

#[test]
fn foremost_rule_set_caps_rules_and_patterns() {
    let limits = ForemostLimits {
        max_rules: 2,
        max_pattern: 3,
        ..ForemostLimits::default()
    };
    let set = ForemostRuleSet::parse_with_limits(
        "a y 10 \\x01\\x02\\x03\nb y 10 [abc]?\nc y 10 \\x01\n",
        &limits,
    );
    assert_eq!(set.rules.len(), 2);
    assert!(set.truncated);
    assert!(
        set.errors
            .iter()
            .any(|(_, error)| error.contains("rule limit"))
    );

    let set = ForemostRuleSet::parse_with_limits("x y 10 \\x01\\x02\\x03\\x04\n", &limits);
    assert!(set.rules.is_empty());
    assert!(set.errors[0].1.contains("pattern"));

    let long = format!("x y 10 {}", "[a]".repeat(limits.max_pattern + 1));
    let set = ForemostRuleSet::parse_with_limits(&long, &limits);
    assert!(set.rules.is_empty());

    // Hostile or malformed lines are reported, never panic.
    for line in [
        "x y 10 \\",
        "x y 10 \\x",
        "x y 10 [abc",
        "x y 10 [z-a]",
        "x y 10 \"\"",
        "x y 0 \\x01",
        "x y 10",
        "x q 10 \\x01",
        "x y 999999999999999999999999999 \\x01",
        "x y 10 \\x01 TOO MANY",
        "bad/name y 10 \\x01",
    ] {
        let set = ForemostRuleSet::parse(line);
        assert!(set.rules.is_empty(), "{line}: {:?}", set.rules);
        assert!(!set.errors.is_empty(), "{line} was accepted");
    }

    // The largest size parses and saturates at carve time.
    let set = ForemostRuleSet::parse("x y 18446744073709551615 \\x01");
    assert_eq!(set.rules.len(), 1);
}

#[test]
fn foremost_rule_set_carves_sorted_bounded_files() {
    let set = ForemostRuleSet::parse("jpg y 100 \\xff\\xd8 \\xff\\xd9\npdf y 6 %PDF END\n");
    assert!(set.errors.is_empty(), "{:?}", set.errors);
    let mut data = vec![0u8; 3];
    data.extend_from_slice(&[0xFF, 0xD8, 1, 2, 0xFF, 0xD9]);
    data.extend_from_slice(&[0u8; 4]);
    data.extend_from_slice(b"%PDF-");
    data.extend_from_slice(&[7, 7]);
    data.extend_from_slice(b"END");

    let files = set.carve(&data);
    assert_eq!(files.len(), 2, "{files:?}");
    assert_eq!((files[0].offset, files[0].length), (3, 6));
    assert_eq!(files[0].extension.as_deref(), Some("jpg"));
    assert_eq!(files[0].rule, 0);
    assert_eq!(files[0].data(&data), &[0xFF, 0xD8, 1, 2, 0xFF, 0xD9]);
    // The PDF footer lies past its maximum size, so the file is cut there.
    assert_eq!((files[1].offset, files[1].length), (13, 6));
    assert_eq!(files[1].extension.as_deref(), Some("pdf"));
}

#[test]
fn foremost_rule_set_skips_overlaps_and_respects_caps() {
    let set = ForemostRuleSet::parse("a y 100 AB Z\nb y 100 CD Z\n");
    let data = b"AB__CD____Z";
    let files = set.carve(data);
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(files[0].rule, 0);
    assert_eq!((files[0].offset, files[0].length), (0, 11));

    let set = ForemostRuleSet::parse("a y 100 AB Z\n");
    let data = b"AB_ZAB_Z";
    let limits = ForemostLimits {
        max_per_rule: 1,
        ..ForemostLimits::default()
    };
    let result = set.carve_with_limits(data, &limits);
    assert_eq!(result.files.len(), 1);
    assert!(result.truncated);

    let limits = ForemostLimits {
        max_files: 1,
        ..ForemostLimits::default()
    };
    let result = set.carve_with_limits(data, &limits);
    assert_eq!(result.files.len(), 1);
    assert!(result.truncated);

    let limits = ForemostLimits {
        max_bytes: 5,
        ..ForemostLimits::default()
    };
    let result = set.carve_with_limits(data, &limits);
    assert_eq!(result.files.len(), 1);
    assert!(result.truncated);

    let limits = ForemostLimits {
        max_bytes: 8,
        ..ForemostLimits::default()
    };
    let result = set.carve_with_limits(data, &limits);
    assert_eq!(result.files.len(), 2);
    assert!(!result.truncated);
}

#[test]
fn foremost_rule_set_handles_reverse_and_next() {
    let set = ForemostRuleSet::parse("rev y 100 \\xaa \\xbb REVERSE\nnx y 100 HEAD TAIL NEXT\n");
    assert!(set.errors.is_empty(), "{:?}", set.errors);
    let mut data = vec![0xAA, 1, 2, 0xBB, 0];
    data.extend_from_slice(b"HEAD77TAIL");
    data.push(8);
    let files = set.carve(&data);

    assert_eq!(files.len(), 2, "{files:?}");
    assert_eq!((files[0].offset, files[0].length), (0, 4));
    assert_eq!(files[0].rule, 0);
    // NEXT ends before the footer.
    assert_eq!((files[1].offset, files[1].length), (5, 6));
    assert_eq!(files[1].rule, 1);
    assert_eq!(files[1].data(&data), b"HEAD77");
}

#[test]
fn foremost_rule_set_matches_case_and_classes() {
    let set = ForemostRuleSet::parse("g n 100 GIF8 X\nh y 100 [A-F][0-9]!\n");
    assert!(set.errors.is_empty(), "{:?}", set.errors);
    let data = b"gif8X__b7!__B7!";
    let files = set.carve(data);
    assert_eq!(files.len(), 2, "{files:?}");
    assert_eq!((files[0].offset, files[0].length), (0, 5));
    assert_eq!((files[1].offset, files[1].length), (12, 3));
}

#[test]
fn foremost_rule_set_never_panics_on_hostile_data() {
    let set = ForemostRuleSet::parse("x y 4 \\xff \\x00\nlong y 1000000 \\x01\\x02[abc]? \\x03\n");
    assert!(set.errors.is_empty(), "{:?}", set.errors);

    // A header at the end of the buffer has no room for its footer.
    let files = set.carve(&[0xFF]);
    assert_eq!(files.len(), 1);
    assert_eq!((files[0].offset, files[0].length), (0, 1));

    // No footer in range: the maximum size bounds the file.
    let files = set.carve(&[0x01, 0x02, b'a', 7]);
    assert_eq!(files.len(), 1);
    assert_eq!((files[0].offset, files[0].length), (0, 4));

    assert!(set.carve(&[]).is_empty());

    // A footer before the header cannot pair with it.
    let set = ForemostRuleSet::parse("r y 10 H F REVERSE\n");
    assert!(set.carve(b"F...H").is_empty());

    // A huge maximum size saturates instead of overflowing.
    let set = ForemostRuleSet::parse("h y 18446744073709551615 \\x01\n");
    let files = set.carve(&[0x01, 0x02, 0x03]);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].length, 3);

    // Dense wildcard headers terminate, stay inside the buffer and do not
    // overlap; a tiny match cap truncates them.
    let set = ForemostRuleSet::parse("w y 5 ?\n");
    let data = vec![7u8; 2000];
    let files = set.carve(&data);
    assert!(!files.is_empty());
    let mut last = 0;
    for file in &files {
        assert!(file.offset >= last);
        assert!(file.end() <= data.len());
        assert!(file.length <= 5);
        last = file.end();
    }
    let limits = ForemostLimits {
        max_matches: 3,
        ..ForemostLimits::default()
    };
    let result = set.carve_with_limits(&data, &limits);
    assert!(result.truncated);
    assert!(result.files.len() <= 3);
}

/// Every way of naming the source as the target must be refused before the
/// target is opened, or the evidence is truncated.
#[cfg(unix)]
#[test]
fn acquisition_never_destroys_the_source_through_an_alias() {
    let dir = TempDir::new("alias");
    let data = sample(5000);
    let source = dir.path("evidence.bin");
    std::fs::write(&source, &data).unwrap();
    std::fs::create_dir(dir.path("sub")).unwrap();
    let symlink = dir.path("symlink");
    std::os::unix::fs::symlink(&source, &symlink).unwrap();
    let hardlink = dir.path("hardlink");
    std::fs::hard_link(&source, &hardlink).unwrap();
    let dotted = dir.path("sub/../evidence.bin");

    for alias in [&symlink, &hardlink, &dotted] {
        assert!(acquire(&source, alias, None).is_err(), "{alias:?}");
        assert!(
            clone_disk(&source, alias, &CloneOptions::default()).is_err(),
            "{alias:?}"
        );
        assert!(
            hexcraft::forensics::rescue(&source, alias, None, None).is_err(),
            "{alias:?}"
        );
        assert_eq!(std::fs::read(&source).unwrap(), data, "{alias:?}");
    }

    let segment = dir.path("disk.E01");
    std::os::unix::fs::symlink(&source, &segment).unwrap();
    assert!(acquire_ewf(&source, &dir.0, "disk", None, &ewf_options()).is_err());
    assert_eq!(std::fs::read(&source).unwrap(), data);
}

/// A map file is written after the copy, so naming the source (or the image)
/// there would replace it with the map.
#[test]
fn a_map_file_never_replaces_the_source_or_the_image() {
    let dir = TempDir::new("map-alias");
    let data = sample(5000);
    let source = dir.path("evidence.bin");
    let image = dir.path("image.dd");
    std::fs::write(&source, &data).unwrap();

    for map in [&source, &image] {
        assert!(hexcraft::forensics::rescue(&source, &image, None, Some(map)).is_err());
        let options = CloneOptions {
            map_path: Some(map.clone()),
            ..CloneOptions::default()
        };
        assert!(clone_disk(&source, &image, &options).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), data);
    }
}

#[test]
fn the_image_name_chooses_between_raw_and_e01() {
    let dir = TempDir::new("acquire-format");
    let data = sample(200_000);
    let source = dir.path("source.bin");
    std::fs::write(&source, &data).unwrap();

    let report = acquire_as_named(&source, &dir.path("case.E01"), None).unwrap();
    assert!(report.verified);
    assert_eq!(report.image, dir.path("case.E01"));
    assert_eq!(report.hashes, checksums(&data));
    let mut ewf = Ewf::open(std::slice::from_ref(&report.image)).unwrap();
    assert_eq!(ewf.read_all(u64::MAX).unwrap(), data);

    let report = acquire_as_named(&source, &dir.path("case.dd"), Some(1000)).unwrap();
    assert_eq!(std::fs::read(&report.image).unwrap(), data[..1000]);
}

#[cfg(target_os = "linux")]
#[test]
fn only_sources_that_may_never_end_get_a_default_limit() {
    let dir = TempDir::new("limit");
    let file = dir.path("source.bin");
    std::fs::write(&file, b"abc").unwrap();
    assert_eq!(default_acquire_limit(&file, 100), None);
    for endless in ["/dev/zero", "/proc/self/maps"] {
        assert_eq!(default_acquire_limit(Path::new(endless), 100), Some(100));
    }
}

// ---------------------------------------------------------------------------
// Logical acquisition
// ---------------------------------------------------------------------------

#[test]
fn logical_acquisition_copies_a_tree_and_writes_its_manifest() {
    let dir = TempDir::new("logical");
    let source = dir.path("source");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::create_dir_all(source.join("empty")).unwrap();
    std::fs::write(source.join("alpha.txt"), b"alpha").unwrap();
    std::fs::write(source.join("sub/beta.bin"), [0u8, 1, 2, 3, 4]).unwrap();

    let options = LogicalOptions {
        content: LogicalContent::IncludeEmptyDirs,
        ..LogicalOptions::default()
    };
    let report = acquire_logical(&source, &dir.path("target"), &options).unwrap();
    assert_eq!(report.files_copied, 2);
    assert_eq!(report.bytes_copied, 10);
    assert_eq!(report.directories, 2);
    assert_eq!(report.symlinks, 0);
    assert!(!report.truncated);
    assert_eq!(
        std::fs::read(dir.path("target/alpha.txt")).unwrap(),
        b"alpha"
    );
    assert_eq!(
        std::fs::read(dir.path("target/sub/beta.bin")).unwrap(),
        [0, 1, 2, 3, 4]
    );
    assert!(dir.path("target/empty").is_dir());

    let manifest = std::fs::read_to_string(&report.manifest).unwrap();
    assert_eq!(
        manifest.lines().next().unwrap(),
        "path,kind,status,size,modified,link_target,md5,sha1,sha256"
    );
    for algorithm in [Algorithm::Md5, Algorithm::Sha1, Algorithm::Sha256] {
        assert!(
            manifest.contains(&algorithm.compute(b"alpha")),
            "{algorithm:?} missing from {manifest}"
        );
    }
    assert!(manifest.contains("sub/beta.bin,file,copied,5,"));

    let summary = std::fs::read_to_string(&report.summary).unwrap();
    assert!(summary.contains("Files copied: 2"));
    assert!(summary.contains("empty"));
}

#[test]
fn logical_acquisition_honours_file_and_depth_limits() {
    let dir = TempDir::new("logical-limits");
    let source = dir.path("source");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("a.txt"), b"a").unwrap();
    std::fs::write(source.join("b.txt"), b"b").unwrap();
    std::fs::write(source.join("sub/c.txt"), b"c").unwrap();

    let options = LogicalOptions {
        max_files: 1,
        ..LogicalOptions::default()
    };
    let report = acquire_logical(&source, &dir.path("target"), &options).unwrap();
    assert!(report.truncated);
    assert_eq!(report.files_copied, 1);
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.status == LogicalStatus::SkippedFileLimit)
    );
    assert!(!dir.path("target/b.txt").exists());

    let options = LogicalOptions {
        max_depth: 0,
        ..LogicalOptions::default()
    };
    let report = acquire_logical(&source, &dir.path("shallow"), &options).unwrap();
    assert!(
        report
            .entries
            .iter()
            .any(|entry| entry.path == "sub" && entry.status == LogicalStatus::SkippedDepth)
    );
    assert!(!dir.path("shallow/sub/c.txt").exists());
}

#[test]
fn logical_acquisition_refuses_a_target_inside_the_source() {
    let dir = TempDir::new("logical-inside");
    let source = dir.path("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("a.txt"), b"a").unwrap();
    let error =
        acquire_logical(&source, &source.join("target"), &LogicalOptions::default()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    // A target reached through a symlink is still inside the source.
    #[cfg(unix)]
    {
        let link = dir.path("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        let error =
            acquire_logical(&source, &link.join("target"), &LogicalOptions::default()).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[cfg(unix)]
#[test]
fn logical_acquisition_records_symlinks_without_following_them() {
    let dir = TempDir::new("logical-links");
    let source = dir.path("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("real.txt"), b"real").unwrap();
    std::os::unix::fs::symlink("real.txt", source.join("link.txt")).unwrap();
    std::os::unix::fs::symlink(&source, source.join("loop")).unwrap();

    let options = LogicalOptions {
        symlinks: LogicalSymlinks::Record,
        manifest: ManifestFormat::Jsonl,
        hashes: vec![Algorithm::Sha256],
        ..LogicalOptions::default()
    };
    let report = acquire_logical(&source, &dir.path("target"), &options).unwrap();
    assert_eq!(report.symlinks, 2);
    assert_eq!(report.files_copied, 1);
    assert!(report.manifest.ends_with("manifest.jsonl"));
    assert!(!dir.path("target/link.txt").exists());
    assert!(!dir.path("target/loop").exists());

    let link = report
        .entries
        .iter()
        .find(|entry| entry.path == "link.txt")
        .unwrap();
    assert_eq!(link.status, LogicalStatus::Symlink);
    assert_eq!(link.link_target.as_deref(), Some("real.txt"));
    let manifest = std::fs::read_to_string(&report.manifest).unwrap();
    assert!(manifest.contains("\"hashes\":{\"sha256\":\""));
    assert!(manifest.contains("\"link_target\":\"real.txt\""));
    assert!(report.entries.iter().any(|entry| entry.path == "loop"));
}

// ---------------------------------------------------------------------------
// Skeleton and cleansed images
// ---------------------------------------------------------------------------

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// A FAT16 volume (4085 data clusters, 512-byte sectors, two FATs) holding one
/// 12-byte file in cluster 2; every other cluster is free.
fn fat16_image() -> Vec<u8> {
    fat16_image_with(1)
}

/// Where the data of [`fat16_image_with`] starts.
const FAT16_DATA: usize = 34 * 512;

fn fat16_image_with(sectors_per_cluster: usize) -> Vec<u8> {
    let bytes_per_sector = 512usize;
    let fat_sectors = 16usize;
    let total_sectors = 34 + 4085 * sectors_per_cluster;
    let mut image = vec![0u8; total_sectors * bytes_per_sector];

    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSWIN4.1");
    put_u16(&mut image, 11, bytes_per_sector as u16);
    image[13] = sectors_per_cluster as u8;
    put_u16(&mut image, 14, 1);
    image[16] = 2;
    put_u16(&mut image, 17, 16);
    image[21] = 0xF8;
    put_u16(&mut image, 22, fat_sectors as u16);
    put_u16(&mut image, 24, 32);
    put_u16(&mut image, 26, 64);
    put_u32(&mut image, 32, total_sectors as u32);
    image[36] = 0x80;
    image[38] = 0x29;
    put_u32(&mut image, 39, 0x1234_ABCD);
    image[43..54].copy_from_slice(b"TESTVOL    ");
    image[54..62].copy_from_slice(b"FAT16   ");
    image[510] = 0x55;
    image[511] = 0xAA;

    for copy in 0..2usize {
        let base = bytes_per_sector + copy * fat_sectors * bytes_per_sector;
        put_u16(&mut image, base, 0xFFF8);
        put_u16(&mut image, base + 2, 0xFFFF);
        put_u16(&mut image, base + 4, 0xFFFF);
    }

    let root = (1 + 2 * fat_sectors) * bytes_per_sector;
    image[root..root + 11].copy_from_slice(b"HELLO   TXT");
    image[root + 11] = 0x20;
    put_u16(&mut image, root + 26, 2);
    put_u32(&mut image, root + 28, 12);

    let data = root + bytes_per_sector;
    image[data..data + 12].copy_from_slice(b"hello world\n");
    image
}

fn sample_image(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 37 + 11) as u8).collect()
}

#[test]
fn skeleton_of_a_fat_image_keeps_metadata_only() {
    let dir = TempDir::new("skeleton-fat");
    let source = dir.path("fat.img");
    let image = fat16_image();
    std::fs::write(&source, &image).unwrap();
    assert!(acquire_skeleton(&source, &source, &CloneOptions::default()).is_err());

    let report =
        acquire_skeleton(&source, &dir.path("skeleton.img"), &CloneOptions::default()).unwrap();
    assert_eq!(report.filesystem.as_deref(), Some("FAT16"));
    assert_eq!(report.image_bytes, image.len() as u64);
    assert!(report.verified, "{report:?}");
    assert!(!report.aborted);
    assert!(!report.truncated);
    assert!(
        report
            .regions
            .iter()
            .any(|region| region.kind == SkeletonRegionKind::Boot)
    );
    assert!(
        report
            .regions
            .iter()
            .any(|region| region.kind == SkeletonRegionKind::Fat)
    );
    assert!(
        report
            .regions
            .iter()
            .any(|region| region.kind == SkeletonRegionKind::RootDirectory)
    );

    let target = std::fs::read(dir.path("skeleton.img")).unwrap();
    assert_eq!(target.len(), image.len());
    assert_eq!(&target[..512], &image[..512]);
    assert_eq!(&target[512..512 + 16 * 512], &image[512..512 + 16 * 512]);
    assert_eq!(
        &target[512 + 16 * 512..512 + 32 * 512],
        &image[512 + 16 * 512..512 + 32 * 512]
    );
    assert_eq!(&target[16896..17408], &image[16896..17408]);
    // The file's data cluster and a free cluster are not metadata.
    assert!(target[17408..17920].iter().all(|&byte| byte == 0));
    assert!(target[21504..22016].iter().all(|&byte| byte == 0));
}

#[test]
fn skeleton_without_a_filesystem_keeps_the_edges() {
    let dir = TempDir::new("skeleton-raw");
    let source = dir.path("noise.bin");
    let data = sample_image(3 * 1024 * 1024);
    std::fs::write(&source, &data).unwrap();

    let report =
        acquire_skeleton(&source, &dir.path("skeleton.img"), &CloneOptions::default()).unwrap();
    assert_eq!(report.filesystem, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("no recognized filesystem"))
    );
    let kinds: Vec<SkeletonRegionKind> = report.regions.iter().map(|region| region.kind).collect();
    assert_eq!(
        kinds,
        vec![SkeletonRegionKind::FirstMiB, SkeletonRegionKind::LastMiB]
    );

    let target = std::fs::read(dir.path("skeleton.img")).unwrap();
    assert_eq!(target.len(), data.len());
    assert_eq!(&target[..1024 * 1024], &data[..1024 * 1024]);
    assert!(
        target[1024 * 1024..2 * 1024 * 1024]
            .iter()
            .all(|&byte| byte == 0)
    );
    assert_eq!(&target[2 * 1024 * 1024..], &data[2 * 1024 * 1024..]);
}

#[test]
fn cleansed_fat_image_keeps_allocated_data_only() {
    let dir = TempDir::new("cleansed-fat");
    let source = dir.path("fat.img");
    let image = fat16_image();
    std::fs::write(&source, &image).unwrap();

    let report =
        acquire_cleansed(&source, &dir.path("cleansed.img"), &CloneOptions::default()).unwrap();
    assert_eq!(report.filesystem.as_deref(), Some("FAT16"));
    assert!(!report.full_copy);
    assert!(report.verified, "{report:?}");
    assert!(report.omitted_bytes > 0);
    assert_eq!(
        report.copied_bytes + report.omitted_bytes,
        report.image_bytes
    );

    let target = std::fs::read(dir.path("cleansed.img")).unwrap();
    assert_eq!(target.len(), image.len());
    // Metadata is kept.
    assert_eq!(&target[..512], &image[..512]);
    // The live file is kept without its slack.
    assert_eq!(&target[17408..17420], b"hello world\n");
    assert!(target[17420..17920].iter().all(|&byte| byte == 0));
    // A free cluster stays a hole.
    assert!(target[21504..22016].iter().all(|&byte| byte == 0));
}

#[test]
fn cleansed_unknown_image_is_copied_whole() {
    let dir = TempDir::new("cleansed-raw");
    let source = dir.path("noise.bin");
    let data = sample_image(100_000);
    std::fs::write(&source, &data).unwrap();

    let report =
        acquire_cleansed(&source, &dir.path("cleansed.img"), &CloneOptions::default()).unwrap();
    assert!(report.full_copy);
    assert_eq!(report.filesystem, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("no recognized filesystem"))
    );
    assert_eq!(report.omitted_bytes, 0);
    assert_eq!(std::fs::read(dir.path("cleansed.img")).unwrap(), data);
}

const EXT_UUID: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
];

fn put_dir_entry(
    image: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    name: &[u8],
    file_type: u8,
) {
    put_u32(image, offset, inode);
    put_u16(image, offset + 4, rec_len);
    image[offset + 6] = name.len() as u8;
    image[offset + 7] = file_type;
    image[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

/// Write an inode whose `i_block` is a one-entry extent tree.
fn put_extent_inode(
    image: &mut [u8],
    offset: usize,
    mode: u16,
    size: u32,
    links: u16,
    logical_block: u32,
    data_block: u32,
) {
    put_u16(image, offset, mode);
    put_u32(image, offset + 4, size);
    put_u32(image, offset + 8, 1_700_000_000);
    put_u32(image, offset + 12, 1_700_000_001);
    put_u32(image, offset + 16, 1_700_000_002);
    put_u16(image, offset + 26, links);
    put_u32(image, offset + 32, 0x0008_0000);
    put_u16(image, offset + 128, 32);
    put_u32(image, offset + 144, 1_699_000_000);

    let tree = offset + 40;
    put_u16(image, tree, 0xF30A);
    put_u16(image, tree + 2, 1);
    put_u16(image, tree + 4, 4);
    put_u16(image, tree + 6, 0);
    put_u32(image, tree + 12, logical_block);
    put_u16(image, tree + 16, 1);
    put_u32(image, tree + 20, data_block);
}

/// A 64-block ext4 volume with 1 KiB blocks: a root directory, a file with one
/// extent and a sparse file.
fn ext4_image() -> Vec<u8> {
    let block_size = 1024usize;
    let blocks = 64usize;
    let mut image = vec![0u8; blocks * block_size];
    let sb = 1024;

    put_u32(&mut image, sb, 16);
    put_u32(&mut image, sb + 4, blocks as u32);
    put_u32(&mut image, sb + 12, 50);
    put_u32(&mut image, sb + 16, 12);
    put_u32(&mut image, sb + 20, 1);
    put_u32(&mut image, sb + 24, 0);
    put_u32(&mut image, sb + 32, 8192);
    put_u32(&mut image, sb + 40, 16);
    put_u32(&mut image, sb + 44, 1_600_000_000);
    put_u32(&mut image, sb + 48, 1_700_000_000);
    put_u16(&mut image, sb + 52, 3);
    put_u16(&mut image, sb + 56, 0xEF53);
    put_u16(&mut image, sb + 58, 1);
    put_u32(&mut image, sb + 76, 1);
    put_u32(&mut image, sb + 84, 11);
    put_u16(&mut image, sb + 88, 256);
    put_u32(&mut image, sb + 96, 0x42);
    image[sb + 104..sb + 120].copy_from_slice(&EXT_UUID);
    image[sb + 120..sb + 128].copy_from_slice(b"TESTEXT4");
    put_u32(&mut image, sb + 224, 8);

    let group = 2 * block_size;
    put_u32(&mut image, group, 3);
    put_u32(&mut image, group + 4, 4);
    put_u32(&mut image, group + 8, 5);
    put_u16(&mut image, group + 12, 50);
    put_u16(&mut image, group + 14, 12);
    put_u16(&mut image, group + 16, 1);

    let table = 5 * block_size;
    put_extent_inode(&mut image, table + 256, 0x41ED, 1024, 2, 0, 9);
    put_extent_inode(&mut image, table + 512, 0x81A4, 11, 1, 0, 10);
    // Logical block 2 only: blocks 0 and 1 are holes.
    put_extent_inode(&mut image, table + 1024, 0x81A4, 3 * 1024, 1, 2, 11);

    let dir = 9 * block_size;
    put_dir_entry(&mut image, dir, 2, 12, b".", 2);
    put_dir_entry(&mut image, dir + 12, 2, 12, b"..", 2);
    put_dir_entry(&mut image, dir + 24, 3, 16, b"FILE.TXT", 1);
    put_dir_entry(&mut image, dir + 40, 5, 972, b"SPARSE.TXT", 1);

    image[10 * block_size..10 * block_size + 11].copy_from_slice(b"hello ext4\n");
    image[11 * block_size..12 * block_size].fill(b'Z');
    image
}

#[test]
fn skeleton_of_an_ext4_image_keeps_the_tables() {
    let dir = TempDir::new("skeleton-ext");
    let source = dir.path("ext4.img");
    let image = ext4_image();
    std::fs::write(&source, &image).unwrap();

    let report =
        acquire_skeleton(&source, &dir.path("skeleton.img"), &CloneOptions::default()).unwrap();
    assert_eq!(report.filesystem.as_deref(), Some("ext4"));
    for kind in [
        SkeletonRegionKind::Boot,
        SkeletonRegionKind::Superblock,
        SkeletonRegionKind::GroupDescriptors,
        SkeletonRegionKind::Bitmap,
        SkeletonRegionKind::InodeTable,
    ] {
        assert!(
            report.regions.iter().any(|region| region.kind == kind),
            "{kind:?} missing from {:?}",
            report.regions
        );
    }

    let target = std::fs::read(dir.path("skeleton.img")).unwrap();
    assert_eq!(target.len(), image.len());
    assert_eq!(&target[1024..2048], &image[1024..2048]);
    assert_eq!(&target[2048..3072], &image[2048..3072]);
    assert_eq!(&target[3072..4096], &image[3072..4096]);
    assert_eq!(&target[4096..5120], &image[4096..5120]);
    assert_eq!(&target[5120..9216], &image[5120..9216]);
    // File data is not metadata.
    assert!(target[10240..11264].iter().all(|&byte| byte == 0));
}

#[test]
fn cleansed_ext4_image_keeps_file_data_without_slack() {
    let dir = TempDir::new("cleansed-ext");
    let source = dir.path("ext4.img");
    let image = ext4_image();
    std::fs::write(&source, &image).unwrap();

    let report =
        acquire_cleansed(&source, &dir.path("cleansed.img"), &CloneOptions::default()).unwrap();
    assert_eq!(report.filesystem.as_deref(), Some("ext4"));
    assert!(!report.full_copy);
    assert!(report.omitted_bytes > 0);

    let target = std::fs::read(dir.path("cleansed.img")).unwrap();
    assert_eq!(target.len(), image.len());
    // The 11-byte file keeps its bytes and loses the rest of its block.
    assert_eq!(&target[10240..10251], b"hello ext4\n");
    assert!(target[10251..11264].iter().all(|&byte| byte == 0));
    // The sparse file's one allocated block is kept whole.
    assert_eq!(&target[11264..12288], &[b'Z'; 1024]);
    // A block no live file allocates stays a hole.
    assert!(target[13 * 1024..14 * 1024].iter().all(|&byte| byte == 0));
}

/// A 16 MiB volume whose only directory, and the file in it, lie far behind the
/// start of the volume.
#[test]
fn cleansed_image_keeps_files_described_late_in_the_volume() {
    const DIRECTORY_CLUSTER: usize = 3000;
    const FILE_CLUSTER: usize = 3500;
    let dir = TempDir::new("cleansed-late");
    let mut image = fat16_image_with(8);
    let cluster_at = |cluster: usize| FAT16_DATA + (cluster - 2) * 8 * 512;
    for copy in 0..2 {
        for cluster in [DIRECTORY_CLUSTER, FILE_CLUSTER] {
            put_u16(&mut image, 512 + copy * 16 * 512 + cluster * 2, 0xFFFF);
        }
    }
    let root = FAT16_DATA - 512;
    let entries = [
        (root + 32, b"SUB        ", 0x10, DIRECTORY_CLUSTER, 0),
        (
            cluster_at(DIRECTORY_CLUSTER),
            b"DEEP    TXT",
            0x20,
            FILE_CLUSTER,
            5,
        ),
    ];
    for (at, name, attributes, cluster, size) in entries {
        image[at..at + 11].copy_from_slice(name);
        image[at + 11] = attributes;
        put_u16(&mut image, at + 26, cluster as u16);
        put_u32(&mut image, at + 28, size);
    }
    let file = cluster_at(FILE_CLUSTER);
    image[file..file + 5].copy_from_slice(b"deep\n");
    let source = dir.path("late.img");
    std::fs::write(&source, &image).unwrap();

    let options = CloneOptions::default();
    let report = acquire_cleansed(&source, &dir.path("cleansed.img"), &options).unwrap();
    assert!(!report.full_copy, "{report:?}");
    let target = std::fs::read(dir.path("cleansed.img")).unwrap();
    assert_eq!(&target[file..file + 5], b"deep\n");
}

#[test]
fn a_volume_beyond_the_parse_limit_is_reported_as_cut() {
    let dir = TempDir::new("skeleton-large");
    let source = dir.path("large.img");
    std::fs::write(&source, fat16_image()).unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&source)
        .unwrap();
    file.set_len(PARSE_IMAGE_LIMIT + 512).unwrap();

    let options = CloneOptions::default();
    let report = acquire_skeleton(&source, &dir.path("skeleton.img"), &options).unwrap();
    assert_eq!(report.filesystem.as_deref(), Some("FAT16"));
    assert!(report.truncated);
}

#[test]
fn the_parse_limit_is_a_setting_including_unlimited() {
    let dir = TempDir::new("skeleton-parse-setting");
    let source = dir.path("volume.img");
    std::fs::write(&source, fat16_image()).unwrap();
    let options = CloneOptions::default();

    // A tiny limit leaves no recognizable filesystem.
    let cut = acquire_skeleton_with_limit(&source, &dir.path("cut.img"), &options, 16).unwrap();
    assert_eq!(cut.filesystem, None);

    // Unlimited parses the whole source.
    let whole = acquire_skeleton_with_limit(
        &source,
        &dir.path("whole.img"),
        &options,
        PARSE_IMAGE_UNLIMITED,
    )
    .unwrap();
    assert_eq!(whole.filesystem.as_deref(), Some("FAT16"));
    assert!(!whole.truncated);

    let cleansed = acquire_cleansed_with_limit(
        &source,
        &dir.path("cleansed.img"),
        &options,
        PARSE_IMAGE_UNLIMITED,
    )
    .unwrap();
    assert_eq!(cleansed.filesystem.as_deref(), Some("FAT16"));
}

#[test]
fn logical_acquisition_reports_never_replace_acquired_files() {
    let dir = TempDir::new("logical-names");
    let source = dir.path("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("manifest.csv"), b"evidence 1").unwrap();
    std::fs::write(source.join("summary.txt"), b"evidence 2").unwrap();

    let target = dir.path("target");
    let report = acquire_logical(&source, &target, &LogicalOptions::default()).unwrap();
    assert_eq!(report.files_copied, 2);
    assert_eq!(
        std::fs::read(target.join("manifest.csv")).unwrap(),
        b"evidence 1"
    );
    assert_eq!(
        std::fs::read(target.join("summary.txt")).unwrap(),
        b"evidence 2"
    );
    assert!(report.manifest.ends_with("1-manifest.csv"));
    assert!(report.summary.ends_with("1-summary.txt"));
}

// ---------------------------------------------------------------------------
// Cancellation
// ---------------------------------------------------------------------------

#[test]
fn cancel_token_is_shared_and_reports_its_error() {
    let token = CancelToken::new();
    assert!(!token.is_cancelled());
    assert!(token.check().is_ok());
    let clone = token.clone();
    token.cancel();
    assert!(clone.is_cancelled());
    let error = clone.check().unwrap_err();
    assert!(matches!(error, Error::OperationCancelled));
    assert_eq!(error.to_string(), "the operation was cancelled");
    assert!(!CancelToken::default().is_cancelled());
}

#[test]
fn a_cancelled_clone_keeps_the_written_prefix() {
    use std::io::Cursor;

    let data = sample(4096);
    let token = CancelToken::new();
    let cancelling = token.clone();
    let options = CloneOptions {
        max_bytes: Some(data.len() as u64),
        sector_size: 512,
        cancel: Some(token),
        progress: Some(CloneProgressFn::new(move |progress| {
            if progress.copied >= 2048 {
                cancelling.cancel();
            }
            true
        })),
        ..CloneOptions::default()
    };
    let mut source = Cursor::new(data.clone());
    let mut target = Cursor::new(Vec::new());
    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert!(report.cancelled);
    assert!(!report.aborted);
    assert!(!report.verified);
    assert_eq!(report.bytes_copied, 2048);
    assert_eq!(report.range(), 0..2048);
    assert_eq!(report.source_hashes, checksums(&data[..2048]));
    assert!(report.target_hashes.is_empty());
    assert_eq!(target.into_inner(), data[..2048]);
}

#[test]
fn an_uncancelled_token_changes_nothing() {
    use std::io::Cursor;

    let data = sample(4096);
    let mut plain_source = Cursor::new(data.clone());
    let mut plain_target = Cursor::new(Vec::new());
    let plain = clone_reader(
        &mut plain_source,
        &mut plain_target,
        &CloneOptions::default(),
    )
    .unwrap();

    let options = CloneOptions {
        cancel: Some(CancelToken::new()),
        ..CloneOptions::default()
    };
    let mut source = Cursor::new(data.clone());
    let mut target = Cursor::new(Vec::new());
    let with_token = clone_reader(&mut source, &mut target, &options).unwrap();
    assert_eq!(plain, with_token);
    assert!(!with_token.cancelled);
    assert!(with_token.verified);
    assert_eq!(target.into_inner(), data);
}

#[test]
fn an_already_cancelled_token_writes_nothing() {
    use std::io::Cursor;

    let data = sample(4096);
    let token = CancelToken::new();
    token.cancel();

    let options = CloneOptions {
        cancel: Some(token.clone()),
        ..CloneOptions::default()
    };
    let mut source = Cursor::new(data.clone());
    let mut target = Cursor::new(Vec::new());
    let report = clone_reader(&mut source, &mut target, &options).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.bytes_copied, 0);
    assert!(target.into_inner().is_empty());

    // clone_disk neither truncates nor creates the target.
    let dir = TempDir::new("cancel-nothing");
    let source_path = dir.path("source.bin");
    std::fs::write(&source_path, &data).unwrap();
    let target_path = dir.path("target.bin");
    std::fs::write(&target_path, b"keep").unwrap();
    let report = clone_disk(&source_path, &target_path, &options).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.bytes_copied, 0);
    assert_eq!(std::fs::read(&target_path).unwrap(), b"keep");

    // A raw acquisition creates no image.
    let image = dir.path("image.dd");
    let report = acquire_with(&source_path, &image, None, Some(&token)).unwrap();
    assert!(report.cancelled);
    assert_eq!(report.bytes, 0);
    assert!(!image.exists());

    // An EWF acquisition writes no segments.
    let mut source = Cursor::new(data);
    let report = acquire_ewf_reader_with(
        &mut source,
        &dir.path("out"),
        "none",
        None,
        &EwfAcquisitionOptions::default(),
        Some(&token),
    )
    .unwrap();
    assert!(report.cancelled);
    assert!(report.segments.is_empty());
    assert_eq!(report.bytes, 0);
}

#[test]
fn a_cancelled_acquisition_keeps_the_written_prefix() {
    let dir = TempDir::new("cancel-acquire");
    let data = sample(32 * 1024 * 1024);
    let source = dir.path("source.bin");
    let image = dir.path("image.dd");
    std::fs::write(&source, &data).unwrap();

    let token = CancelToken::new();
    let cancelling = token.clone();
    let watched = image.clone();
    let watcher = std::thread::spawn(move || {
        loop {
            if std::fs::metadata(&watched).is_ok_and(|metadata| metadata.len() >= 1024 * 1024) {
                cancelling.cancel();
                return;
            }
            std::thread::yield_now();
        }
    });
    let report = acquire_with(&source, &image, None, Some(&token)).unwrap();
    watcher.join().unwrap();

    assert!(report.cancelled);
    assert!(report.bytes >= 1024 * 1024, "{}", report.bytes);
    assert!(report.bytes < data.len() as u64, "{}", report.bytes);
    let written = std::fs::read(&image).unwrap();
    assert_eq!(written.len() as u64, report.bytes);
    assert_eq!(written, data[..report.bytes as usize]);
    assert_eq!(report.hashes, checksums(&data[..report.bytes as usize]));
    assert!(report.verified_hashes.is_empty());
    assert!(!report.verified);
}

#[test]
fn a_cancelled_ewf_acquisition_writes_a_readable_prefix() {
    use std::io::{Cursor, Read, Seek, SeekFrom};

    struct CancellingSource {
        inner: Cursor<Vec<u8>>,
        token: CancelToken,
        reads_left: usize,
    }
    impl Read for CancellingSource {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.reads_left = self.reads_left.saturating_sub(1);
            if self.reads_left == 0 {
                self.token.cancel();
            }
            Ok(read)
        }
    }
    impl Seek for CancellingSource {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    let dir = TempDir::new("cancel-ewf");
    let data = sample(64 * 1024);
    let token = CancelToken::new();
    let mut source = CancellingSource {
        inner: Cursor::new(data.clone()),
        token: token.clone(),
        reads_left: 4,
    };
    let options = EwfAcquisitionOptions {
        sector_size: 512,
        ..EwfAcquisitionOptions::default()
    };
    let report = acquire_ewf_reader_with(
        &mut source,
        &dir.path("out"),
        "cancelled",
        Some(data.len() as u64),
        &options,
        Some(&token),
    )
    .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.bytes, 4 * 512);
    assert!(!report.segments.is_empty());
    assert_eq!(report.source_hashes, checksums(&data[..4 * 512]));
    assert!(report.image_hashes.is_empty());
    assert!(!report.verified);
    assert_eq!(read_ewf_set(&report.segments), data[..4 * 512]);
}

#[test]
fn a_cancelled_carve_returns_the_files_found_so_far() {
    let mut data = noise(13);
    data.extend_from_slice(&png_bytes());
    data.extend_from_slice(&noise(7));
    data.extend_from_slice(&jpeg_bytes());

    let full = carve(&data);
    assert!(!full.is_empty());
    // An uncancelled token changes nothing.
    assert_eq!(carve_with(&data, Some(&CancelToken::new())), full);

    // A cancelled token returns nothing.
    let token = CancelToken::new();
    token.cancel();
    assert!(carve_with(&data, Some(&token)).is_empty());

    // A token cancelled while scanning yields a prefix of the full result.
    let token = CancelToken::new();
    let cancelling = token.clone();
    let scanning = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(1));
        cancelling.cancel();
    });
    let partial = carve_with(&data, Some(&token));
    scanning.join().unwrap();
    assert_eq!(partial, full[..partial.len()].to_vec());
}

#[test]
fn a_cancelled_recursive_carve_and_grep_stop_early() {
    let png = png_bytes();
    let zip = stored_zip(&[("image.png", png.as_slice())]);
    let token = CancelToken::new();
    token.cancel();

    let options = CarveOptions {
        cancel: Some(token.clone()),
        ..CarveOptions::default()
    };
    let result = carve_recursive(&zip, &options);
    assert!(result.cancelled);
    assert!(result.files.is_empty());

    let embedded = extract_embedded(&zip, &options);
    assert!(embedded.cancelled);
    assert!(embedded.files.is_empty());

    let rules = [GrepRule::new("Anything", "any", "50 4B")];
    assert!(
        carve_grep_with(&zip, &rules, Some(&token))
            .unwrap()
            .is_empty()
    );

    // Without a token the same data still carves.
    let plain = carve_recursive(&zip, &CarveOptions::default());
    assert!(!plain.cancelled);
    assert!(plain.files.iter().any(|file| file.extension == "png"));
}

#[test]
fn a_cancelled_logical_acquisition_keeps_the_partial_file() {
    let dir = TempDir::new("cancel-logical");
    let source = dir.path("source");
    std::fs::create_dir_all(&source).unwrap();
    let big = sample(8 * 1024 * 1024);
    std::fs::write(source.join("big.bin"), &big).unwrap();
    std::fs::write(source.join("z-after.txt"), b"after").unwrap();

    let target = dir.path("target");
    let token = CancelToken::new();
    let cancelling = token.clone();
    let watched = target.join("big.bin");
    let watcher = std::thread::spawn(move || {
        loop {
            if std::fs::metadata(&watched).is_ok_and(|metadata| metadata.len() >= 128 * 1024) {
                cancelling.cancel();
                return;
            }
            std::thread::yield_now();
        }
    });
    let options = LogicalOptions {
        cancel: Some(token),
        hashes: vec![Algorithm::Sha256],
        ..LogicalOptions::default()
    };
    let report = acquire_logical(&source, &target, &options).unwrap();
    watcher.join().unwrap();

    assert!(report.cancelled);
    assert!(report.bytes_copied >= 128 * 1024, "{}", report.bytes_copied);
    assert!(report.bytes_copied < big.len() as u64);
    let partial = std::fs::read(target.join("big.bin")).unwrap();
    assert_eq!(partial.len() as u64, report.bytes_copied);
    assert_eq!(partial, big[..partial.len()]);
    let entry = report
        .entries
        .iter()
        .find(|entry| entry.path == "big.bin")
        .unwrap();
    assert_eq!(entry.status, LogicalStatus::Cancelled);
    assert_eq!(entry.size, report.bytes_copied);
    assert_eq!(
        entry.hashes,
        vec![(Algorithm::Sha256, Algorithm::Sha256.compute(&partial))]
    );
    assert!(!target.join("z-after.txt").exists());
    let summary = std::fs::read_to_string(&report.summary).unwrap();
    assert!(summary.contains("Cancelled: yes"), "{summary}");
}

#[test]
fn a_cancelled_rescue_keeps_the_written_prefix_and_marks_the_map() {
    let dir = TempDir::new("cancel-rescue");
    let data = sample(8 * 1024 * 1024);
    let source = dir.path("source.bin");
    let image = dir.path("image.dd");
    let map = dir.path("rescue.map");
    std::fs::write(&source, &data).unwrap();

    let token = CancelToken::new();
    let cancelling = token.clone();
    let watched = image.clone();
    let watcher = std::thread::spawn(move || {
        loop {
            if std::fs::metadata(&watched).is_ok_and(|metadata| metadata.len() >= 1024 * 1024) {
                cancelling.cancel();
                return;
            }
            std::thread::yield_now();
        }
    });
    let report = rescue_with(&source, &image, None, Some(&map), Some(&token)).unwrap();
    watcher.join().unwrap();

    assert!(report.cancelled);
    assert!(report.bytes >= 1024 * 1024, "{}", report.bytes);
    assert!(report.bytes < data.len() as u64);
    let written = std::fs::read(&image).unwrap();
    assert_eq!(written.len() as u64, report.bytes);
    assert_eq!(written, data[..report.bytes as usize]);
    assert_eq!(report.source_hashes, checksums(&written));
    let text = std::fs::read_to_string(&map).unwrap();
    assert!(text.lines().any(|line| line.ends_with(" ?")), "{text}");
}
