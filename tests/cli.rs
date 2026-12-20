//! Tests for the `hexcraft-cli` binary.
//!
//! The binary is included as a module, so these tests call [`cli::run`]
//! directly: no process is spawned and stdout is captured as data.

#[allow(dead_code)]
#[path = "../src/bin/hexcraft-cli.rs"]
mod cli;

use hexcraft::case::Case;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A file in its own temporary directory, removed on drop.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hexcraft-cli-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write temp file");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Path of another file next to this one, for `--output`.
    fn sibling(&self, name: &str) -> PathBuf {
        self.path.with_file_name(name)
    }

    fn read(&self) -> Vec<u8> {
        std::fs::read(&self.path).expect("read temp file")
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temp path is UTF-8")
}

/// Run the CLI in-process: the exit code and stdout, or the exit code and
/// error message.
fn run(args: &[&str]) -> Result<(u8, Vec<u8>), (u8, String)> {
    let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    cli::run(&owned)
        .map(|output| (output.code, output.stdout))
        .map_err(|error| (error.code, error.message))
}

fn run_ok(args: &[&str]) -> (u8, String) {
    let (code, bytes) = run(args).expect("command succeeds");
    (code, String::from_utf8_lossy(&bytes).into_owned())
}

fn run_err(args: &[&str]) -> (u8, String) {
    run(args).expect_err("command fails")
}

// ---------------------------------------------------------------------------
// info, dump
// ---------------------------------------------------------------------------

#[test]
fn info_reports_size_first_bytes_and_encoding() {
    let file = TempFile::new("info.bin", b"Hello HexCraft!\n");
    let (code, out) = run_ok(&["info", path_arg(file.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("size: 16 bytes"), "{out}");
    assert!(out.contains("first bytes: 48 65 6C 6C 6F"), "{out}");
    assert!(out.contains("detected encoding: UTF-8"), "{out}");
    assert!(out.contains("\"Hello HexCraft!"), "{out}");
}

#[test]
fn dump_honours_offset_length_and_width() {
    let data: Vec<u8> = (0..64).collect();
    let file = TempFile::new("dump.bin", &data);
    let (_, out) = run_ok(&[
        "dump",
        path_arg(file.path()),
        "--offset",
        "0x10",
        "--length",
        "8",
        "--width",
        "4",
    ]);
    assert_eq!(
        out,
        "00000010  10 11 12 13  |....|\n00000014  14 15 16 17  |....|\n"
    );
}

#[test]
fn dump_shows_the_ascii_column() {
    let file = TempFile::new("dump.txt", b"ABCDEFGH");
    let (_, out) = run_ok(&["dump", path_arg(file.path()), "--width", "4"]);
    assert_eq!(
        out,
        "00000000  41 42 43 44  |ABCD|\n00000004  45 46 47 48  |EFGH|\n"
    );
}

#[test]
fn dump_accepts_inline_values_and_rejects_bad_widths() {
    let file = TempFile::new("inline.bin", b"abcdef");
    let (_, out) = run_ok(&[
        "dump",
        path_arg(file.path()),
        "--offset=2",
        "--length=2",
        "--width=2",
    ]);
    assert_eq!(out, "00000002  63 64  |cd|\n");
    for width in ["0", "257"] {
        let (code, message) = run_err(&["dump", path_arg(file.path()), "--width", width]);
        assert_eq!(code, 2);
        assert!(message.contains("--width"), "{message}");
    }
}

// ---------------------------------------------------------------------------
// find, replace
// ---------------------------------------------------------------------------

#[test]
fn find_hex_with_wildcards_lists_all_offsets() {
    let data = [0x00, 0xDE, 0xAD, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let file = TempFile::new("find.bin", &data);
    let (_, out) = run_ok(&["find", path_arg(file.path()), "DE AD ??", "--all"]);
    assert_eq!(out, "0x00000001\n0x00000005\n");
}

#[test]
fn find_missing_pattern_exits_1() {
    let file = TempFile::new("find.bin", b"abc");
    let (code, bytes) = run(&["find", path_arg(file.path()), "FF"]).expect("no match is a result");
    assert_eq!(code, 1);
    assert!(bytes.is_empty());
}

#[test]
fn find_text_ignores_case() {
    let file = TempFile::new("find.txt", b"Hello hello HELLO");
    let (_, out) = run_ok(&[
        "find",
        path_arg(file.path()),
        "hello",
        "--text",
        "--ignore-case",
        "--all",
    ]);
    assert_eq!(out, "0x00000000\n0x00000006\n0x0000000C\n");
}

#[test]
fn find_text_in_utf16() {
    let data: Vec<u8> = "Hi"
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    let file = TempFile::new("find16.bin", &data);
    let (_, out) = run_ok(&[
        "find",
        path_arg(file.path()),
        "Hi",
        "--text",
        "--encoding",
        "UTF-16LE",
    ]);
    assert_eq!(out, "0x00000000\n");
}

#[test]
fn find_regex_matches_with_options() {
    let file = TempFile::new("regex.bin", b"abc 123 DEF 456");
    let (_, out) = run_ok(&["find", path_arg(file.path()), "\\d+", "--regex", "--all"]);
    assert_eq!(out, "0x00000004\n0x0000000C\n");
    let (_, out) = run_ok(&[
        "find",
        path_arg(file.path()),
        "def",
        "--regex",
        "--ignore-case",
    ]);
    assert_eq!(out, "0x00000008\n");
    let (_, out) = run_ok(&["search", path_arg(file.path()), "123", "--regex"]);
    assert_eq!(out, "0x00000004\n");
}

#[test]
fn find_rejects_a_bad_regex_and_conflicting_modes() {
    let file = TempFile::new("regex.bin", b"abc");
    let (code, message) = run_err(&["find", path_arg(file.path()), "(", "--regex"]);
    assert_eq!(code, 3);
    assert!(message.contains("bad regex"), "{message}");
    let (code, message) = run_err(&["find", path_arg(file.path()), "a", "--text", "--regex"]);
    assert_eq!(code, 2);
    assert!(message.contains("exclude each other"), "{message}");
}

#[test]
fn replace_dry_run_leaves_the_file_untouched() {
    let file = TempFile::new("replace.bin", &[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    let (_, out) = run_ok(&["replace", path_arg(file.path()), "CA FE", "DE AD"]);
    assert!(out.starts_with("would replace 1"), "{out}");
    assert_eq!(file.read(), [0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
}

#[test]
fn replace_all_in_place() {
    let file = TempFile::new("replace.bin", &[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    let (_, out) = run_ok(&[
        "replace",
        path_arg(file.path()),
        "CA FE",
        "DE AD",
        "--all",
        "--in-place",
    ]);
    assert!(out.starts_with("replaced 2"), "{out}");
    assert_eq!(file.read(), [0xDE, 0xAD, 0x00, 0xDE, 0xAD]);
}

#[test]
fn replace_first_match_to_output_file() {
    let file = TempFile::new("replace.bin", &[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    let target = file.sibling("out.bin");
    let (_, out) = run_ok(&[
        "replace",
        path_arg(file.path()),
        "CA FE",
        "DE AD",
        "--output",
        path_arg(&target),
    ]);
    assert!(out.contains("wrote"), "{out}");
    assert_eq!(
        std::fs::read(&target).expect("output file"),
        [0xDE, 0xAD, 0x00, 0xCA, 0xFE]
    );
    assert_eq!(file.read(), [0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
}

#[test]
fn replace_rejects_wildcards_and_conflicting_outputs() {
    let file = TempFile::new("replace.bin", &[0xCA, 0xFE]);
    let (code, message) = run_err(&["replace", path_arg(file.path()), "CA", "DE ??"]);
    assert_eq!(code, 3);
    assert!(message.contains("wildcards"), "{message}");
    let (code, message) = run_err(&[
        "replace",
        path_arg(file.path()),
        "CA",
        "DE",
        "--in-place",
        "--output",
        path_arg(&file.sibling("out.bin")),
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("exclude each other"), "{message}");
}

// ---------------------------------------------------------------------------
// hash, compare, convert
// ---------------------------------------------------------------------------

#[test]
fn hash_prints_every_algorithm_or_one() {
    let file = TempFile::new("hash.bin", b"abc");
    let (_, out) = run_ok(&["hash", path_arg(file.path())]);
    assert!(
        out.contains("MD5: 900150983CD24FB0D6963F7D28E17F72"),
        "{out}"
    );
    assert!(
        out.contains("SHA-256: BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"),
        "{out}"
    );
    let (_, out) = run_ok(&["hash", path_arg(file.path()), "--algorithm", "md5"]);
    assert_eq!(out, "MD5: 900150983CD24FB0D6963F7D28E17F72\n");
    let (code, message) = run_err(&["hash", path_arg(file.path()), "--algorithm", "crc"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown algorithm"), "{message}");
}

#[test]
fn compare_exits_0_when_identical_and_1_when_different() {
    let left = TempFile::new("left.bin", &[1, 2, 3, 4]);
    let same = TempFile::new("same.bin", &[1, 2, 3, 4]);
    let other = TempFile::new("other.bin", &[1, 9, 3, 4]);
    let (code, out) = run_ok(&["compare", path_arg(left.path()), path_arg(same.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("identical (4 bytes)"), "{out}");
    let (code, out) = run_ok(&["compare", path_arg(left.path()), path_arg(other.path())]);
    assert_eq!(code, 1);
    assert!(out.contains("0x00000001"), "{out}");
    assert!(out.contains("left   02"), "{out}");
    assert!(out.contains("right  09"), "{out}");
}

#[test]
fn convert_between_text_encodings_and_base64() {
    let file = TempFile::new("convert.txt", "Hi\n".as_bytes());
    let (_, bytes) = run(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "UTF-8",
        "--to",
        "UTF-16LE",
    ])
    .expect("convert succeeds");
    assert_eq!(bytes, [0x48, 0x00, 0x69, 0x00, 0x0A, 0x00]);
    let (_, out) = run_ok(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "UTF-8",
        "--to",
        "base64",
    ]);
    assert_eq!(out, "SGkK");
}

#[test]
fn convert_from_hex_pseudo_encoding() {
    let file = TempFile::new("hex.txt", b"48 69 0A");
    let (_, out) = run_ok(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "hex",
        "--to",
        "base64",
    ]);
    assert_eq!(out, "SGkK");
}

#[test]
fn convert_to_an_output_file_and_rejects_unknown_codecs() {
    let file = TempFile::new("convert.txt", b"Hi\n");
    let target = file.sibling("out.txt");
    let (_, out) = run_ok(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "UTF-8",
        "--to",
        "UTF-16LE",
        "--output",
        path_arg(&target),
    ]);
    assert!(out.contains("(6 bytes)"), "{out}");
    assert_eq!(
        std::fs::read(&target).unwrap(),
        [0x48, 0x00, 0x69, 0x00, 0x0A, 0x00]
    );
    let (code, message) = run_err(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "nope",
        "--to",
        "UTF-8",
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown encoding"), "{message}");
}

// ---------------------------------------------------------------------------
// carve, acquire, clone, analyze, rescue
// ---------------------------------------------------------------------------

#[test]
fn carve_lists_and_extracts_embedded_files() {
    let mut data = vec![0u8; 4];
    data.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 0xFF, 0xD9]);
    data.extend_from_slice(&[0u8; 4]);
    let file = TempFile::new("carve.bin", &data);
    let (_, out) = run_ok(&["carve", path_arg(file.path())]);
    assert!(out.contains("0x00000004"), "{out}");
    assert!(out.contains("JPEG image (.jpg)"), "{out}");
    let directory = file.sibling("carved");
    let (_, out) = run_ok(&[
        "carve",
        path_arg(file.path()),
        "--output",
        path_arg(&directory),
    ]);
    assert!(out.contains("extracted 1 file(s)"), "{out}");
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
}

#[test]
fn carve_reports_when_nothing_matches() {
    let file = TempFile::new("plain.bin", b"nothing to carve");
    let (_, out) = run_ok(&["carve", path_arg(file.path())]);
    assert!(out.contains("no files carved"), "{out}");
}

#[test]
fn acquire_copies_and_verifies_an_image() {
    let source = TempFile::new("source.bin", &(0..=255u8).collect::<Vec<_>>());
    let image = source.sibling("image.dd");
    let (code, out) = run_ok(&["acquire", path_arg(source.path()), path_arg(&image)]);
    assert_eq!(code, 0);
    assert!(out.contains("256 bytes ->"), "{out}");
    assert!(
        out.contains("verified: image hashes match the source"),
        "{out}"
    );
    assert_eq!(std::fs::read(&image).unwrap(), source.read());
}

#[test]
fn clone_copies_verifies_and_honours_max() {
    let source = TempFile::new("source.bin", b"0123456789abcdef");
    let target = source.sibling("target.img");
    let (code, out) = run_ok(&["clone", path_arg(source.path()), path_arg(&target)]);
    assert_eq!(code, 0);
    assert!(out.contains("16 bytes ->"), "{out}");
    assert!(
        out.contains("verified: target hashes match the source"),
        "{out}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"0123456789abcdef");

    let limited = source.sibling("limited.img");
    let (code, out) = run_ok(&[
        "clone",
        path_arg(source.path()),
        path_arg(&limited),
        "--max",
        "4",
        "--no-verify",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("4 bytes ->"), "{out}");
    assert!(out.contains("not verified"), "{out}");
    assert_eq!(std::fs::read(&limited).unwrap(), b"0123");
}

#[test]
fn clone_refuses_to_overwrite_its_source() {
    let source = TempFile::new("source.bin", b"same");
    let (code, message) = run_err(&["clone", path_arg(source.path()), path_arg(source.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("clone failed"), "{message}");
}

#[test]
fn analyze_reports_partitions_and_hashes() {
    let mut image = vec![0u8; 4 * 512];
    let entry = 446;
    image[entry + 4] = 0x83;
    image[entry + 8..entry + 12].copy_from_slice(&1u32.to_le_bytes());
    image[entry + 12..entry + 16].copy_from_slice(&2u32.to_le_bytes());
    image[510] = 0x55;
    image[511] = 0xAA;
    let file = TempFile::new("image.bin", &image);
    let report = file.sibling("report.html");
    let (_, out) = run_ok(&[
        "analyze",
        path_arg(file.path()),
        "--output",
        path_arg(&report),
    ]);
    assert!(
        out.contains("Image analysis (2048 bytes, 512-byte sectors)"),
        "{out}"
    );
    assert!(out.contains("Partition table: MBR"), "{out}");
    let html = std::fs::read_to_string(&report).unwrap();
    assert!(html.contains("<h1>Image analysis</h1>"), "{html}");
}

#[test]
fn rescue_copies_a_readable_source() {
    let source = TempFile::new("source.bin", b"rescue me");
    let image = source.sibling("image.dd");
    let map = source.sibling("rescue.map");
    let (code, out) = run_ok(&[
        "rescue",
        path_arg(source.path()),
        path_arg(&image),
        "--map",
        path_arg(&map),
    ]);
    assert_eq!(code, 0);
    assert!(
        out.contains("verified: the source was fully readable"),
        "{out}"
    );
    assert_eq!(std::fs::read(&image).unwrap(), b"rescue me");
    assert!(map.is_file());
}

// ---------------------------------------------------------------------------
// fs, slack
// ---------------------------------------------------------------------------

#[test]
fn fs_lists_extracts_and_collects_slack_from_an_ext4_image() {
    if std::process::Command::new("mkfs.ext4")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("mkfs.ext4 is not available, skipping");
        return;
    }
    let image = TempFile::new("ext4.img", &vec![0u8; 8 * 1024 * 1024]);
    let source = image.sibling("source");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("hello.txt"), b"hello ext4\n").unwrap();
    std::fs::write(source.join("sub/data.bin"), [0u8, 1, 2, 255]).unwrap();
    let status = std::process::Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d"])
        .arg(&source)
        .arg(image.path())
        .status()
        .expect("run mkfs.ext4");
    assert!(status.success(), "mkfs.ext4 failed");

    let (_, out) = run_ok(&["fs", path_arg(image.path())]);
    assert!(out.contains("filesystem: ext4"), "{out}");
    assert!(out.contains("hello.txt"), "{out}");
    assert!(out.contains("sub/data.bin"), "{out}");

    let directory = image.sibling("out");
    let (_, out) = run_ok(&[
        "fs",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
    ]);
    assert!(out.contains("extracted"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("hello.txt")).unwrap(),
        b"hello ext4\n"
    );
    assert_eq!(
        std::fs::read(directory.join("sub/data.bin")).unwrap(),
        [0u8, 1, 2, 255]
    );

    // One file that cannot be written does not cost the others.
    let blocked = image.sibling("blocked");
    std::fs::create_dir_all(blocked.join("hello.txt")).unwrap();
    let (_, out) = run_ok(&[
        "fs",
        path_arg(image.path()),
        "--extract",
        path_arg(&blocked),
    ]);
    assert!(out.contains("cannot extract \"hello.txt\""), "{out}");
    assert!(blocked.join("sub/data.bin").is_file());

    let (_, out) = run_ok(&["slack", path_arg(image.path())]);
    assert!(out.contains("total:"), "{out}");
    let slack_dir = image.sibling("slack");
    let (_, out) = run_ok(&[
        "slack",
        path_arg(image.path()),
        "--extract",
        path_arg(&slack_dir),
    ]);
    assert!(out.contains("extracted"), "{out}");
    assert!(slack_dir.join("manifest.txt").is_file());
}

// ---------------------------------------------------------------------------
// foremost, template, archive
// ---------------------------------------------------------------------------

#[test]
fn foremost_carves_with_a_configuration() {
    let mut data = vec![0u8; 4];
    data.extend_from_slice(&[0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9]);
    data.extend_from_slice(&[0u8; 4]);
    data.extend_from_slice(b"PK\x03\x04payload");
    let image = TempFile::new("carve.bin", &data);
    let config = TempFile::new(
        "foremost.conf",
        b"jpg y 1000 \\xff\\xd8 \\xff\\xd9\nzip y 1000 \\x50\\x4b\\x03\\x04\n",
    );

    let (_, out) = run_ok(&[
        "foremost",
        path_arg(image.path()),
        "--config",
        path_arg(config.path()),
    ]);
    assert!(out.contains("0x00000004"), "{out}");
    assert!(out.contains("jpg"), "{out}");
    assert!(out.contains("zip"), "{out}");

    let carved = image.sibling("carved");
    let (_, out) = run_ok(&[
        "foremost",
        path_arg(image.path()),
        "--config",
        path_arg(config.path()),
        "--output",
        path_arg(&carved),
    ]);
    assert!(out.contains("file(s) carved"), "{out}");
    let jpgs: Vec<_> = std::fs::read_dir(carved.join("jpg")).unwrap().collect();
    assert_eq!(jpgs.len(), 1);
    assert!(carved.join("audit.txt").is_file());
    let extracted = jpgs[0].as_ref().unwrap().path();
    assert_eq!(
        std::fs::read(extracted).unwrap(),
        [0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9]
    );
}

#[test]
fn template_renders_fields_and_writes_the_output() {
    let file = TempFile::new(
        "header.bin",
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13],
    );
    let source = TempFile::new("png.tpl", b"@0 hex[8] signature\n@8 u32be length\n");
    let (_, out) = run_ok(&[
        "template",
        path_arg(file.path()),
        "--source",
        path_arg(source.path()),
    ]);
    assert!(out.contains("signature"), "{out}");
    assert!(out.contains("89 50 4E 47"), "{out}");
    assert!(out.contains("13 (0xD)"), "{out}");

    let target = file.sibling("fields.txt");
    let (_, _) = run_ok(&[
        "template",
        path_arg(file.path()),
        "--source",
        path_arg(source.path()),
        "--output",
        path_arg(&target),
    ]);
    let written = std::fs::read_to_string(&target).unwrap();
    assert!(written.contains("signature"), "{written}");
    assert!(!written.ends_with('\n'), "the file holds joined lines");
}

fn pad4(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// One CPIO newc entry; `mode` is the full Unix mode, e.g. 0o100644.
fn cpio_newc_entry(out: &mut Vec<u8>, name: &str, mode: u32, data: &[u8], ino: u32) {
    out.extend_from_slice(b"070701");
    let fields = [
        ino,
        mode,
        0,
        0,
        1,
        0,
        data.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        0,
    ];
    for field in fields {
        out.extend_from_slice(format!("{field:08X}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    pad4(out);
    out.extend_from_slice(data);
    pad4(out);
}

#[test]
fn archive_lists_and_extracts_cpio_entries() {
    let mut archive = Vec::new();
    cpio_newc_entry(&mut archive, "hello.txt", 0o100644, b"hello", 1);
    cpio_newc_entry(&mut archive, "sub", 0o040755, b"", 2);
    cpio_newc_entry(&mut archive, "sub/nested.txt", 0o100644, b"nested", 3);
    cpio_newc_entry(&mut archive, "TRAILER!!!", 0, b"", 0);
    let file = TempFile::new("rootfs.cpio", &archive);
    let (_, out) = run_ok(&["archive", path_arg(file.path())]);
    assert!(out.contains("CPIO archive"), "{out}");
    assert!(out.contains("hello.txt"), "{out}");
    assert!(out.contains("sub/nested.txt"), "{out}");

    let directory = file.sibling("unpacked");
    let (_, out) = run_ok(&[
        "archive",
        path_arg(file.path()),
        "--extract",
        path_arg(&directory),
    ]);
    assert!(out.contains("extracted"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("hello.txt")).unwrap(),
        b"hello"
    );
    assert_eq!(
        std::fs::read(directory.join("sub/nested.txt")).unwrap(),
        b"nested"
    );
}

#[test]
fn a_zip_member_that_cannot_be_written_does_not_stop_the_others() {
    // `a` cannot be a file and a directory at once.
    let archive = stored_zip(&[("a", b"file"), ("a/b", b"below"), ("c", b"last")]);
    let file = TempFile::new("conflict.zip", &archive);
    let directory = file.sibling("unpacked");
    let (code, out) = run_ok(&[
        "archive",
        path_arg(file.path()),
        "--extract",
        path_arg(&directory),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("cannot extract \"a/b\""), "{out}");
    assert!(out.contains("extracted 2 file(s)"), "{out}");
    assert_eq!(std::fs::read(directory.join("c")).unwrap(), b"last");
}

// ---------------------------------------------------------------------------
// file, steg, esedb
// ---------------------------------------------------------------------------

#[test]
fn file_identifies_a_png() {
    let file = TempFile::new(
        "image.png",
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0],
    );
    let (_, out) = run_ok(&["file", path_arg(file.path())]);
    assert!(out.contains("PNG"), "{out}");
    assert!(out.contains("mime: image/png"), "{out}");
}

#[test]
fn steg_reports_no_indicators_for_plain_text() {
    let file = TempFile::new("plain.txt", b"just some plain text\n");
    let (_, out) = run_ok(&["steg", path_arg(file.path())]);
    assert!(out.contains("no steganography indicators"), "{out}");
}

#[test]
fn esedb_rejects_a_non_database() {
    let file = TempFile::new("fake.dat", b"not an ese database");
    let (code, message) = run_err(&["esedb", path_arg(file.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("not an ESE database"), "{message}");
    let (code, _) = run_err(&["esedb"]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// case, xwf
// ---------------------------------------------------------------------------

#[test]
fn case_archive_and_report_round_trip() {
    let case_file = TempFile::new("case.txt", b"");
    let case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    case.save(case_file.path()).unwrap();
    let archive = case_file.sibling("case.jsonl");
    let (code, out) = run_ok(&[
        "case",
        "archive",
        path_arg(case_file.path()),
        "--output",
        path_arg(&archive),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("archived case \"Investigation\""), "{out}");
    let archive_text = std::fs::read_to_string(&archive).unwrap();
    assert!(
        archive_text.starts_with("{\"record\":\"header\""),
        "{archive_text}"
    );

    let (_, out) = run_ok(&["case", "report", path_arg(&archive)]);
    assert!(out.contains("Case: Investigation"), "{out}");
    let (_, html) = run_ok(&["case", "report", path_arg(case_file.path()), "--html"]);
    assert!(html.contains("<html>"), "{html}");
}

#[test]
fn xwf_lists_and_runs_extensions() {
    let (_, out) = run_ok(&["xwf", "list"]);
    assert!(out.contains("ascii-strings"), "{out}");
    assert!(out.contains("signatures"), "{out}");
    assert!(out.contains("carve-artifacts"), "{out}");
    assert!(out.contains("read-evidence"), "{out}");

    let evidence = TempFile::new("mem.bin", b"hello\x00world!!\x00ab");
    let (_, out) = run_ok(&["xwf", "run", "ascii-strings", path_arg(evidence.path())]);
    assert!(out.contains("findings: 2"), "{out}");
    assert!(out.contains("hello"), "{out}");
    assert!(out.contains("world!!"), "{out}");

    let (code, message) = run_err(&["xwf", "run", "nope", path_arg(evidence.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown XWF extension"), "{message}");
}

#[test]
fn xwf_writes_carved_artifacts() {
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04payload");
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&[0u8; 18]);
    let evidence = TempFile::new("evidence.bin", &zip);
    let directory = evidence.sibling("artifacts");
    let (_, out) = run_ok(&[
        "xwf",
        "run",
        "carve-artifacts",
        path_arg(evidence.path()),
        "--output",
        path_arg(&directory),
    ]);
    assert!(out.contains("wrote 1 artifact(s)"), "{out}");
    let written: Vec<PathBuf> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(written.len(), 1);
    assert_eq!(std::fs::read(&written[0]).unwrap(), zip);
}

// ---------------------------------------------------------------------------
// evt
// ---------------------------------------------------------------------------

fn push_u16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn push_utf16z(v: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        push_u16(v, unit);
    }
    push_u16(v, 0);
}

/// A minimal legacy EVT log with one record per tuple: source, computer,
/// strings, event id and event type.
fn make_evt(records: &[(&str, &str, &[&str], u32, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    push_u32(&mut out, 48); // size
    push_u32(&mut out, 0x654c_664c); // signature
    push_u32(&mut out, 1); // major
    push_u32(&mut out, 1); // minor
    push_u32(&mut out, 48); // start_offset
    push_u32(&mut out, 0); // end_offset placeholder
    push_u32(&mut out, records.len() as u32 + 1); // current record number
    push_u32(&mut out, 1); // oldest
    push_u32(&mut out, 0x1000); // max size
    push_u32(&mut out, 0); // flags
    push_u32(&mut out, 0); // retention
    push_u32(&mut out, 48); // end header size
    assert_eq!(out.len(), 48);

    for (rec_num, (source, computer, strings, event_id, event_type)) in (1u32..).zip(records) {
        let mut rec = Vec::new();
        push_u32(&mut rec, 0); // length placeholder
        push_u32(&mut rec, 0x654c_664c); // signature
        push_u32(&mut rec, rec_num);
        push_u32(&mut rec, 1_700_000_000); // time_generated
        push_u32(&mut rec, 1_700_000_100); // time_written
        push_u32(&mut rec, *event_id);
        push_u16(&mut rec, *event_type);
        push_u16(&mut rec, strings.len() as u16);
        push_u16(&mut rec, 0); // category
        push_u16(&mut rec, 0); // reserved flags
        push_u32(&mut rec, 0); // closing record number
        push_u32(&mut rec, 0); // string_offset placeholder (36)
        push_u32(&mut rec, 0); // sid length
        push_u32(&mut rec, 0); // sid offset
        push_u32(&mut rec, 0); // data length
        push_u32(&mut rec, 0); // data offset
        push_utf16z(&mut rec, source);
        push_utf16z(&mut rec, computer);
        let string_offset = rec.len() as u32;
        rec[36..40].copy_from_slice(&string_offset.to_le_bytes());
        for text in *strings {
            push_utf16z(&mut rec, text);
        }
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        let len = (rec.len() + 4) as u32;
        rec[0..4].copy_from_slice(&len.to_le_bytes());
        push_u32(&mut rec, len); // trailing length
        out.extend_from_slice(&rec);
    }
    // EOF record
    let eof_offset = out.len() as u32;
    let mut eof = Vec::new();
    push_u32(&mut eof, 40);
    push_u32(&mut eof, 0x1111_1111);
    push_u32(&mut eof, 0x2222_2222);
    push_u32(&mut eof, 0x3333_3333);
    push_u32(&mut eof, 0x4444_4444);
    push_u32(&mut eof, 48); // first record offset
    push_u32(&mut eof, eof_offset); // end of file record offset
    push_u32(&mut eof, records.len() as u32 + 1); // next record number
    push_u32(&mut eof, 1); // oldest record number
    push_u32(&mut eof, 40);
    out.extend_from_slice(&eof);
    out[20..24].copy_from_slice(&eof_offset.to_le_bytes());
    out
}

#[test]
fn evt_lists_records_and_builds_a_timeline() {
    let data = make_evt(&[
        (
            "Service Control Manager",
            "HOST1",
            &["started", "ok"],
            7036,
            4,
        ),
        ("App", "HOST1", &["hello"], 1000, 1),
    ]);
    let file = TempFile::new("system.evt", &data);
    let (_, out) = run_ok(&["evt", path_arg(file.path())]);
    assert!(
        out.contains("EVT event log: 2 record(s), version 1.1"),
        "{out}"
    );
    assert!(out.contains("7036"), "{out}");
    assert!(out.contains("Service Control Manager"), "{out}");
    assert!(out.contains("started | ok"), "{out}");

    let (_, out) = run_ok(&["evt", path_arg(file.path()), "--limit", "1"]);
    assert!(out.contains("record 1"), "{out}");
    assert!(!out.contains("record 2"), "{out}");

    let (_, out) = run_ok(&["evt", path_arg(file.path()), "--timeline"]);
    assert!(out.contains("Event timeline: 2 events"), "{out}");
    let (_, out) = run_ok(&["evt", path_arg(file.path()), "--timeline", "--csv"]);
    assert!(
        out.starts_with("timestamp,source,kind,subject,detail\n"),
        "{out}"
    );
}

#[test]
fn evt_rejects_unknown_formats_and_bad_combinations() {
    let file = TempFile::new("plain.bin", b"plain bytes");
    let (code, message) = run_err(&["evt", path_arg(file.path())]);
    assert_eq!(code, 4);
    assert!(
        message.contains("not an EVT or EVTX event log"),
        "{message}"
    );
    let (code, message) = run_err(&["evt", path_arg(file.path()), "--csv"]);
    assert_eq!(code, 2);
    assert!(
        message.contains("--csv is only used with --timeline"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// help, errors, file safety
// ---------------------------------------------------------------------------

#[test]
fn help_lists_commands_and_per_command_options() {
    let (code, out) = run_ok(&[]);
    assert_eq!(code, 0);
    for command in [
        "info",
        "dump",
        "find",
        "replace",
        "hash",
        "compare",
        "convert",
        "carve",
        "acquire",
        "clone",
        "analyze",
        "rescue",
        "fs",
        "slack",
        "foremost",
        "template",
        "archive",
        "case",
        "file",
        "steg",
        "esedb",
        "xwf",
        "evt",
        "decrypt",
        "remote",
        "mem",
        "journal",
        "macos-log",
        "pcap",
        "sigma",
        "ocr",
        "video",
    ] {
        assert!(out.contains(command), "{command} missing from help");
    }
    let (_, out) = run_ok(&["dump", "--help"]);
    assert!(out.contains("--width"), "{out}");
    let (_, out) = run_ok(&["find", "--help"]);
    assert!(out.contains("--regex"), "{out}");
    assert!(out.contains("--logical"), "{out}");
    let (_, out) = run_ok(&["acquire", "--help"]);
    assert!(out.contains("--skeleton"), "{out}");
    assert!(out.contains("--cleansed"), "{out}");
    let (_, out) = run_ok(&["fs", "--help"]);
    assert!(out.contains("recover"), "{out}");
    let (_, out) = run_ok(&["mem", "--help"]);
    assert!(out.contains("kcore"), "{out}");
    let (_, out) = run_ok(&["video", "--help"]);
    assert!(out.contains("frames"), "{out}");
    let (_, out) = run_ok(&["help", "search"]);
    assert!(out.contains("--regex"), "{out}");
    let (_, out) = run_ok(&["case", "--help"]);
    assert!(out.contains("archive"), "{out}");
    let (_, out) = run_ok(&["case", "archive", "--help"]);
    assert!(out.contains("--passphrase"), "{out}");
    let (_, out) = run_ok(&["xwf", "run", "--help"]);
    assert!(out.contains("--output"), "{out}");
}

#[test]
fn unknown_options_and_commands_are_usage_errors() {
    let (code, message) = run_err(&["dump", "--bogus"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown option"), "{message}");
    let (code, message) = run_err(&["nonsense"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown command"), "{message}");
    let (code, message) = run_err(&["help", "nonsense"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown command"), "{message}");
}

#[test]
fn missing_arguments_are_usage_errors() {
    let cases: &[&[&str]] = &[
        &["dump"],
        &["find", "only-a-file"],
        &["clone", "one-path"],
        &["case"],
        &["xwf"],
        &["evt"],
        &["decrypt"],
        &["remote"],
        &["mem"],
        &["video"],
        &["journal"],
        &["macos-log"],
        &["pcap"],
        &["sigma"],
        &["ocr"],
        &["fs", "recover"],
    ];
    for args in cases {
        let (code, _) = run_err(args);
        assert_eq!(code, 2, "{args:?}");
    }
}

#[cfg(unix)]
#[test]
fn reads_special_files_but_refuses_to_write_them() {
    let (_, out) = run_ok(&["info", "/dev/null"]);
    assert!(out.contains("size: 0 bytes"), "{out}");
    let file = TempFile::new("write.bin", b"abc");
    let (code, message) = run_err(&[
        "replace",
        path_arg(file.path()),
        "61",
        "62",
        "--output",
        "/dev/null",
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("refusing to write"), "{message}");
}

#[test]
fn obj_lists_sections_symbols_and_code() {
    let file = TempFile::new("mips.ecoff", include_bytes!("data/coff/mips.exe.ecoff"));
    let (code, out) = run_ok(&["obj", path_arg(file.path())]);
    assert_eq!(code, 0);
    assert!(
        out.contains("format: MIPS ECOFF 32-bit MSB executable"),
        "{out}"
    );
    assert!(out.contains("entry: 0x4000f0"), "{out}");
    let text = out
        .lines()
        .find(|line| line.contains(".text"))
        .expect(".text");
    for field in ["0x4000f0", "0x40", "0x10f0"] {
        assert!(text.contains(field), "{field}: {text}");
    }
    assert!(!out.contains("counter"), "symbols only on request: {out}");

    let (_, out) = run_ok(&["obj", "--symbols", "--disasm", path_arg(file.path())]);
    assert!(out.contains("counter"), "{out}");
    assert!(out.contains("addiu $sp, $sp, -0x18"), "{out}");
}

#[test]
fn obj_reads_mach_o_and_libraries() {
    let file = TempFile::new("libext.dylib", include_bytes!("data/macho/libext.dylib"));
    let (code, out) = run_ok(&["obj", "--symbols", "--disasm", path_arg(file.path())]);
    assert_eq!(code, 0);
    for expected in [
        "format: Mach-O 64-bit ARM64",
        "__TEXT,__text",
        "exports: 2",
        "_call",
        "bindings: 3",
        "_shared_value from flat-namespace",
        "disassembly of __TEXT,__text:",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }

    let library = TempFile::new("fat.a", include_bytes!("data/macho/fat.a"));
    let (_, out) = run_ok(&["obj", "--symbols", path_arg(library.path())]);
    for expected in [
        "universal file, 2 slices",
        "format: static library (ar)",
        "lib-arm64.o",
        "Mach-O 64-bit x86_64",
        "_counter",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }
}

#[test]
fn obj_and_unpack_read_kernelcaches() {
    let file = TempFile::new(
        "kernelcache.im4p",
        include_bytes!("data/macho/kernelcache.im4p"),
    );
    let (code, out) = run_ok(&["obj", path_arg(file.path())]);
    assert_eq!(code, 0);
    for expected in [
        "format: IM4P krnl",
        "compression: LZFSE",
        "Mach-O 64-bit ARM64",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }
    let output = TempFile::new("unpacked.dylib", b"");
    std::fs::remove_file(output.path()).unwrap();
    let (code, _) = run_ok(&[
        "unpack",
        path_arg(file.path()),
        "--output",
        path_arg(output.path()),
    ]);
    assert_eq!(code, 0);
    assert_eq!(
        std::fs::read(output.path()).unwrap(),
        include_bytes!("data/macho/libadd.dylib")
    );

    let cache = TempFile::new(
        "dyld_shared_cache_arm64e",
        include_bytes!("data/macho/dyld_shared_cache_arm64e"),
    );
    let (_, out) = run_ok(&["obj", path_arg(cache.path())]);
    assert!(out.contains("/usr/lib/libadd.dylib"), "{out}");
}

#[test]
fn obj_stops_at_a_slice_that_holds_itself() {
    // One slice covering the whole file, header included.
    let header = [0xCAFE_BABE_u32, 1, 12, 0, 0, 28, 0];
    let bytes: Vec<u8> = header.iter().flat_map(|word| word.to_be_bytes()).collect();
    let file = TempFile::new("loop.bin", &bytes);
    let (code, message) = run_err(&["obj", path_arg(file.path())]);
    assert_ne!(code, 0);
    assert!(message.contains("nested too deeply"), "{message}");
}

#[test]
fn obj_rejects_other_files() {
    let file = TempFile::new("plain.txt", b"just some text, not an object file\n");
    let (code, message) = run_err(&["obj", path_arg(file.path())]);
    assert_ne!(code, 0);
    assert!(message.contains("COFF"), "{message}");
}

#[test]
fn unpack_restores_a_upx_packed_program() {
    let file = TempFile::new("packed", include_bytes!("data/upx/x86_64.upx"));
    let target = file.sibling("unpacked");
    let (code, out) = run_ok(&[
        "unpack",
        path_arg(file.path()),
        "--output",
        path_arg(&target),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("24032 bytes"), "{out}");
    let original: &[u8] = include_bytes!("data/upx/x86_64.elf");
    assert!(std::fs::read(&target).unwrap() == original);

    let (code, message) = run_err(&["unpack", path_arg(&target), "--output", path_arg(&target)]);
    assert_eq!(code, 3);
    assert!(message.contains("not UPX packed"), "{message}");
}

#[test]
fn convert_and_find_refuse_what_the_target_encoding_cannot_hold() {
    let file = TempFile::new("unencodable.txt", "5€".as_bytes());
    let output = run(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "utf-8",
        "--to",
        "latin1",
    ]);
    assert!(output.is_err(), "{output:?}");
    let binary = TempFile::new("notutf8.bin", &[0x41, 0xFF]);
    assert!(
        run(&[
            "convert",
            path_arg(binary.path()),
            "--from",
            "utf-8",
            "--to",
            "latin1"
        ])
        .is_err()
    );
    assert!(
        run(&[
            "find",
            path_arg(file.path()),
            "€",
            "--text",
            "--encoding",
            "latin1"
        ])
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_capped_device_is_never_copied_as_if_it_were_whole() {
    let file = TempFile::new("unused", b"");
    let output = file.sibling("out.bin");
    for args in [
        ["replace", "/dev/zero", "00", "11", "--output"],
        [
            "convert",
            "/dev/zero",
            "--from=latin1",
            "--to=latin1",
            "--output",
        ],
    ] {
        let mut args = args.to_vec();
        args.push(path_arg(&output));
        let (_, message) = run_err(&args);
        assert!(message.contains("larger than"), "{message}");
        assert!(!output.exists());
    }
}

#[test]
fn find_locates_a_stored_number() {
    let mut data = vec![0u8; 16];
    data[4..8].copy_from_slice(&(-2i32).to_le_bytes());
    data[10..12].copy_from_slice(&0x1234u16.to_be_bytes());
    let file = TempFile::new("numbers.bin", &data);
    let path = path_arg(file.path());
    let (_, out) = run_ok(&["find", path, "-2", "--number", "int32"]);
    assert_eq!(out, "0x00000004\n");
    let (_, out) = run_ok(&["find", path, "0x1234", "--number", "int16", "--big-endian"]);
    assert_eq!(out, "0x0000000A\n");
}

/// A ZIP of stored members.
fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for &(name, data) in entries {
        let offset = out.len() as u32;
        let crc = data.iter().fold(!0u32, |crc, &byte| {
            (0..8).fold(crc ^ u32::from(byte), |crc, _| {
                (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg())
            })
        });
        // Version, flags, method, time, date; then CRC and both sizes.
        let mut common = Vec::new();
        for field in [20u16, 0, 0, 0, 0] {
            common.extend_from_slice(&field.to_le_bytes());
        }
        for field in [!crc, data.len() as u32, data.len() as u32] {
            common.extend_from_slice(&field.to_le_bytes());
        }
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&[0, 0]);

        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        directory.extend_from_slice(b"PK\x01\x02\x14\x00");
        directory.extend_from_slice(&common);
        // Comment length, disk, internal and external attributes.
        directory.extend_from_slice(&[0; 10]);
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name.as_bytes());
    }
    let start = out.len() as u32;
    out.extend_from_slice(&directory);
    out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00");
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend_from_slice(&start.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

#[test]
fn archive_lists_and_extracts_zip_without_leaving_the_directory() {
    let zip = stored_zip(&[("docs/a.txt", b"alpha"), ("../escape.txt", b"no")]);
    let file = TempFile::new("bundle.zip", &zip);
    let target = file.path().with_extension("out");
    let (_, out) = run_ok(&[
        "archive",
        path_arg(file.path()),
        "--extract",
        path_arg(&target),
    ]);
    assert!(out.contains("ZIP archive, 2 entries"), "{out}");
    assert!(out.contains("skipping unsafe path"), "{out}");
    assert_eq!(std::fs::read(target.join("docs/a.txt")).unwrap(), b"alpha");
    assert!(!target.with_file_name("escape.txt").exists());
    std::fs::remove_dir_all(target).unwrap();
}

// ---------------------------------------------------------------------------
// search --logical, acquire modes
// ---------------------------------------------------------------------------

#[test]
fn search_logical_finds_text_inside_a_zip() {
    let zip = stored_zip(&[("inner.txt", b"hello logical world")]);
    let file = TempFile::new("bundle.zip", &zip);
    let (code, out) = run_ok(&[
        "search",
        path_arg(file.path()),
        "logical",
        "--text",
        "--logical",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("inner.txt"), "{out}");
    assert!(out.contains("0x00000006"), "{out}");

    let (code, bytes) = run(&[
        "search",
        path_arg(file.path()),
        "absent",
        "--text",
        "--logical",
    ])
    .expect("no logical hit is a result");
    assert_eq!(code, 1);
    assert!(bytes.is_empty());

    let (code, _) = run(&[
        "search",
        path_arg(file.path()),
        "logical",
        "--text",
        "--logical",
        "--in",
        "pdf",
    ])
    .expect("a PDF-only search is a result");
    assert_eq!(code, 1, "the ZIP member must not be searched");

    let (code, message) = run_err(&["search", path_arg(file.path()), "x", "--in", "zip"]);
    assert_eq!(code, 2);
    assert!(
        message.contains("--in is only used with --logical"),
        "{message}"
    );
    let (code, message) = run_err(&[
        "search",
        path_arg(file.path()),
        "x",
        "--logical",
        "--in",
        "nope",
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown container"), "{message}");
}

#[test]
fn acquire_logical_copies_a_tree_with_a_manifest() {
    let anchor = TempFile::new("anchor.txt", b"");
    let source = anchor.sibling("source");
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("hello.txt"), b"hello").unwrap();
    std::fs::write(source.join("sub/data.bin"), [0u8, 1, 2]).unwrap();
    let target = anchor.sibling("target");
    let (code, out) = run_ok(&["acquire", "--logical", path_arg(&source), path_arg(&target)]);
    assert_eq!(code, 0);
    assert!(out.contains("files: 2"), "{out}");
    assert!(out.contains("manifest:"), "{out}");
    assert_eq!(std::fs::read(target.join("hello.txt")).unwrap(), b"hello");
    assert_eq!(
        std::fs::read(target.join("sub/data.bin")).unwrap(),
        [0, 1, 2]
    );
    assert!(target.join("manifest.csv").is_file());
    assert!(target.join("summary.txt").is_file());

    let limited = anchor.sibling("limited");
    let (_, out) = run_ok(&[
        "acquire",
        "--logical",
        path_arg(&source),
        path_arg(&limited),
        "--max-files",
        "1",
    ]);
    assert!(out.contains("truncated"), "{out}");

    let (code, message) = run_err(&[
        "acquire",
        "--logical",
        "--sector",
        "512",
        path_arg(&source),
        path_arg(&target),
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("not used with --logical"), "{message}");
}

#[test]
fn acquire_skeleton_and_cleansed_write_sparse_images() {
    let source = TempFile::new("source.bin", &vec![0xA5u8; 3 * 1024 * 1024]);
    let skeleton = source.sibling("skeleton.img");
    let (code, out) = run_ok(&[
        "acquire",
        "--skeleton",
        path_arg(source.path()),
        path_arg(&skeleton),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("image: 3145728 bytes"), "{out}");
    assert!(out.contains("no recognized filesystem"), "{out}");
    assert!(out.contains("regions: 2"), "{out}");
    assert!(out.contains("verified"), "{out}");
    assert_eq!(std::fs::metadata(&skeleton).unwrap().len(), 3 * 1024 * 1024);

    let cleansed = source.sibling("cleansed.img");
    let (code, out) = run_ok(&[
        "acquire",
        "--cleansed",
        path_arg(source.path()),
        path_arg(&cleansed),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("full copy"), "{out}");
    assert_eq!(std::fs::read(&cleansed).unwrap(), source.read());

    let (code, message) = run_err(&[
        "acquire",
        "--skeleton",
        "--cleansed",
        path_arg(source.path()),
        path_arg(&skeleton),
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("exclude each other"), "{message}");
}

// ---------------------------------------------------------------------------
// fs extensions: recover, ZFS/F2FS/Minix
// ---------------------------------------------------------------------------

#[test]
fn fs_lists_a_minix_image() {
    if std::process::Command::new("mkfs.minix")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("mkfs.minix is not available, skipping");
        return;
    }
    let image = TempFile::new("minix.img", &vec![0u8; 1024 * 1024]);
    let status = std::process::Command::new("mkfs.minix")
        .arg("-2")
        .arg(image.path())
        .stdout(std::process::Stdio::null())
        .status()
        .expect("run mkfs.minix");
    assert!(status.success(), "mkfs.minix failed");
    let (_, out) = run_ok(&["fs", path_arg(image.path())]);
    assert!(out.contains("filesystem: Minix"), "{out}");
}

#[test]
fn fs_names_a_damaged_f2fs_image() {
    let mut image = vec![0u8; 4096];
    image[1024..1028].copy_from_slice(&hexcraft::f2fs::F2FS_MAGIC.to_le_bytes());
    let file = TempFile::new("f2fs.img", &image);
    let (code, message) = run_err(&["fs", path_arg(file.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("F2FS"), "{message}");
}

#[test]
fn fs_leaves_random_data_unsupported() {
    let file = TempFile::new("random.img", &vec![0x5Au8; 300 * 1024]);
    let (code, message) = run_err(&["fs", path_arg(file.path())]);
    assert_eq!(code, 4);
    assert!(message.contains("not a supported filesystem"), "{message}");
}

#[test]
fn fs_recover_reads_an_ntfs_image() {
    if std::process::Command::new("mkfs.ntfs")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("mkfs.ntfs is not available, skipping");
        return;
    }
    let image = TempFile::new("ntfs.img", &vec![0u8; 8 * 1024 * 1024]);
    let status = std::process::Command::new("mkfs.ntfs")
        .args(["-F", "-Q"])
        .arg(image.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run mkfs.ntfs");
    assert!(status.success(), "mkfs.ntfs failed");
    let (code, out) = run_ok(&["fs", "recover", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("deleted record(s)"), "{out}");

    let plain = TempFile::new("plain.bin", b"not a filesystem at all");
    let (code, message) = run_err(&["fs", "recover", path_arg(plain.path())]);
    assert_eq!(code, 4);
    assert!(message.contains("not an NTFS volume"), "{message}");
}

// ---------------------------------------------------------------------------
// decrypt
// ---------------------------------------------------------------------------

/// The file content of [`ZIPCRYPTO_ARCHIVE`].
const ENCRYPTED_PLAIN: &[u8] = b"hexcraft zipcrypto fixture payload\n";

/// A real Info-ZIP archive of [`ENCRYPTED_PLAIN`], encrypted with the
/// password "hunter2" and written with a data descriptor.
const ZIPCRYPTO_ARCHIVE: &[u8] = &[
    0x50, 0x4b, 0x03, 0x04, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c, 0x98, 0x96, 0x5d, 0x2f, 0xfa,
    0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x1c, 0x00, 0x73, 0x65,
    0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x09, 0x00, 0x03, 0x8c, 0xbb, 0x2a,
    0x6b, 0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04,
    0xe8, 0x03, 0x00, 0x00, 0x98, 0xd9, 0xc2, 0xa8, 0xf9, 0x67, 0xa4, 0xa3, 0x97, 0x1e, 0x7f, 0xd1,
    0xa1, 0x58, 0x63, 0x76, 0x89, 0x05, 0x32, 0x00, 0xfd, 0xf5, 0xb8, 0x9a, 0x71, 0xf8, 0xe5, 0x46,
    0x8d, 0x0b, 0x18, 0xe1, 0x7c, 0x86, 0x2e, 0x37, 0x89, 0xf9, 0x09, 0x60, 0x20, 0xc4, 0x28, 0x63,
    0x07, 0xbc, 0xce, 0x50, 0x4b, 0x07, 0x08, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23,
    0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x1e, 0x03, 0x0a, 0x00, 0x09, 0x00, 0x00, 0x00, 0x7c,
    0x98, 0x96, 0x5d, 0x2f, 0xfa, 0x0f, 0x07, 0x2f, 0x00, 0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x0a,
    0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb4, 0x81, 0x00, 0x00, 0x00,
    0x00, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x55, 0x54, 0x05, 0x00, 0x03,
    0x8c, 0xbb, 0x2a, 0x6b, 0x75, 0x78, 0x0b, 0x00, 0x01, 0x04, 0xe8, 0x03, 0x00, 0x00, 0x04, 0xe8,
    0x03, 0x00, 0x00, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x50,
    0x00, 0x00, 0x00, 0x83, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Hex digits to bytes, ignoring the whitespace of the wrapped literal.
fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("hex pair"), 16).expect("hex")
        })
        .collect()
}

/// qpdf 11.9.0 output for a sample document, user password `user`, owner
/// password `owner` (RC4-40).
const ENCRYPTED_RC4_40: &str = "
    255044462d312e360a25bff7a2fe0a312030206f626a0a3c3c202f4d65746164617461203320302052202f4e616d6573
    203c3c202f456d62656464656446696c6573203420302052203e3e202f5061676573203520302052202f54797065202f
    436174616c6f67203e3e0a656e646f626a0a322030206f626a0a3c3c202f417574686f72203c66616338396665313032
    3e202f5469746c65203c6538633139356630303238356436396363633231336636623e203e3e0a656e646f626a0a3320
    30206f626a0a3c3c202f46696c746572202f466c6174654465636f6465202f53756274797065202f584d4c202f547970
    65202f4d65746164617461202f4c656e67746820313630203e3e0a73747265616d0a78e0ea6bef3505b5135255e9349c
    bd38c7afe255c654a2237c1b48cd5b8b4fd71957ce5991432322a584e36d90dc410301fd622faa76d05ece118b2257ab
    c51d1ac64ce790f48fd4affe19eb2281438624399186e72cb8672fa7b2e49ff75ee29f703255ce6240476aad16d7d0d1
    942771f04ae0fd3ca8ad2607cdc3bde0f1fdab596716a1b74116971c39e7642b8693e8a88ef6fc953a0ad6a024540ecc
    659d656e6473747265616d0a656e646f626a0a342030206f626a0a3c3c202f4e616d6573205b203c3461363737643261
    6663353034316266373339643e203620302052205d203e3e0a656e646f626a0a352030206f626a0a3c3c202f436f756e
    742031202f4b696473205b203720302052205d202f54797065202f5061676573203e3e0a656e646f626a0a362030206f
    626a0a3c3c202f4546203c3c202f46203820302052203e3e202f46203c36653334303238316430386338366438663231
    323e202f54797065202f46696c6573706563202f5546203c36653334303238316430386338366438663231323e203e3e
    0a656e646f626a0a372030206f626a0a3c3c202f436f6e74656e7473203920302052202f506172656e74203520302052
    202f54797065202f50616765203e3e0a656e646f626a0a382030206f626a0a3c3c202f46696c746572202f466c617465
    4465636f6465202f53756274797065202f74657874233266706c61696e202f54797065202f456d62656464656446696c
    65202f4c656e677468203237203e3e0a73747265616d0a2591fceffad9e072ef076314242ed966bb04cc7c8712bd4801
    1dda656e6473747265616d0a656e646f626a0a392030206f626a0a3c3c202f46696c746572202f466c6174654465636f
    6465202f4c656e677468203530203e3e0a73747265616d0ab3c24f651f66d534ce3334a07b822cd956b2858219bc0a25
    ba4ce07d8531634feb5ef8288537ac74fd9976ed344c856eb3d3656e6473747265616d0a656e646f626a0a3130203020
    6f626a0a3c3c202f46696c746572202f5374616e64617264202f4c656e677468203430202f4f203c3934653830393434
    313936363261373734343432666230373265336439663139653964313330656330396134643030363165373866653932
    30663761623632663e202f50202d34202f522032202f55203c6231663632353638396263613133353664313235343533
    63343363666137353063303239366235633237316330336631636333353966613635386134666132313e202f56203120
    3e3e0a656e646f626a0a787265660a302031310a303030303030303030302036353533352066200a3030303030303030
    3135203030303030206e200a30303030303030313134203030303030206e200a30303030303030313930203030303030
    206e200a30303030303030343531203030303030206e200a30303030303030353132203030303030206e200a30303030
    303030353731203030303030206e200a30303030303030363830203030303030206e200a303030303030303734332030
    30303030206e200a30303030303030383833203030303030206e200a30303030303031303033203030303030206e200a
    747261696c6572203c3c202f496e666f203220302052202f526f6f74203120302052202f53697a65203131202f494420
    5b3c30303131323233333434353536363737383839396161626263636464656566663e3c343133626364353239386638
    33356639323761383430666331633566343362383e5d202f456e637279707420313020302052203e3e0a737461727478
    7265660a313231300a2525454f460a
";

/// CRC-32 (IEEE) of `data`.
fn crc32(data: &[u8]) -> u32 {
    let crc = data.iter().fold(!0u32, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg())
        })
    });
    !crc
}

/// One RAR4 header: CRC, type, flags, size and body.
fn rar4_header(head_type: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let head_size = 7 + body.len();
    let mut header = Vec::new();
    header.extend_from_slice(&[0, 0]);
    header.push(head_type);
    header.extend_from_slice(&flags.to_le_bytes());
    header.extend_from_slice(&(head_size as u16).to_le_bytes());
    header.extend_from_slice(body);
    let crc = (crc32(&header[2..]) & 0xFFFF) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
    header
}

/// A RAR4 archive with one stored member.
fn stored_rar4(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    out.extend_from_slice(&rar4_header(0x73, 0, &[0; 6]));
    let mut body = Vec::new();
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.push(3); // host OS: Unix
    body.extend_from_slice(&crc32(data).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // DOS time
    body.push(20); // version needed to extract
    body.push(0x30); // stored
    body.extend_from_slice(&(name.len() as u16).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // attributes
    body.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&rar4_header(0x74, 0x8000, &body));
    out.extend_from_slice(data);
    out.extend_from_slice(&rar4_header(0x7B, 0, &[]));
    out
}

#[test]
fn decrypt_zip_extracts_a_pkzip_encrypted_member() {
    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let directory = file.sibling("zip-out");
    let (code, out) = run_ok(&[
        "decrypt",
        "zip",
        path_arg(file.path()),
        "--password",
        "hunter2",
        "--extract",
        path_arg(&directory),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("secret.txt"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("secret.txt")).unwrap(),
        ENCRYPTED_PLAIN
    );

    let wrong = file.sibling("zip-wrong");
    let (code, out) = run_ok(&[
        "decrypt",
        "zip",
        path_arg(file.path()),
        "--password",
        "wrong",
        "--extract",
        path_arg(&wrong),
    ]);
    assert_eq!(code, 1);
    assert!(out.contains("cannot decrypt"), "{out}");

    let (code, message) = run_err(&["decrypt", "zip", path_arg(file.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("--password"), "{message}");
}

#[test]
fn decrypt_pdf_opens_an_rc4_document() {
    let bytes = unhex(ENCRYPTED_RC4_40);
    let file = TempFile::new("locked.pdf", &bytes);
    let (code, out) = run_ok(&[
        "decrypt",
        "pdf",
        path_arg(file.path()),
        "--password",
        "user",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("decrypted PDF 1.6: 1 page(s)"), "{out}");
    assert!(out.contains("/V1 /R2, 40-bit key"), "{out}");

    let (code, message) = run_err(&[
        "decrypt",
        "pdf",
        path_arg(file.path()),
        "--password",
        "wrong",
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot decrypt"), "{message}");
}

#[test]
fn decrypt_rar_extracts_a_stored_member() {
    let archive = stored_rar4("hello.txt", b"rar payload");
    let file = TempFile::new("plain.rar", &archive);
    let directory = file.sibling("rar-out");
    let (code, out) = run_ok(&[
        "decrypt",
        "rar",
        path_arg(file.path()),
        "--password",
        "x",
        "--extract",
        path_arg(&directory),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("hello.txt"), "{out}");
    assert_eq!(
        std::fs::read(directory.join("hello.txt")).unwrap(),
        b"rar payload"
    );
}

#[test]
fn decrypt_office_rejects_a_non_compound_file() {
    let file = TempFile::new("plain.bin", b"not a compound file");
    let (code, message) = run_err(&[
        "decrypt",
        "office",
        path_arg(file.path()),
        "--password",
        "x",
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot decrypt"), "{message}");
    let (code, message) = run_err(&["decrypt", "nope", path_arg(file.path()), "--password", "x"]);
    assert_eq!(code, 2);
    assert!(message.contains("unknown decrypt kind"), "{message}");
    let (code, _) = run_err(&["decrypt"]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// journal, macos-log
// ---------------------------------------------------------------------------

/// A real macOS unified log header chunk (224 bytes), from Mandiant's
/// published `macos-unifiedlogs` test data.
const MACOS_HEADER_CHUNK: &[u8] = &[
    0, 16, 0, 0, 17, 0, 0, 0, 208, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 15, 105, 217, 162,
    204, 126, 0, 0, 48, 215, 18, 98, 0, 0, 0, 0, 203, 138, 9, 0, 44, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    0, 0, 97, 0, 0, 8, 0, 0, 0, 6, 112, 124, 198, 169, 153, 1, 0, 1, 97, 0, 0, 56, 0, 0, 0, 7, 0,
    0, 0, 8, 0, 0, 0, 50, 49, 65, 53, 53, 57, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 77, 97, 99, 66, 111,
    111, 107, 80, 114, 111, 49, 54, 44, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    2, 97, 0, 0, 24, 0, 0, 0, 195, 32, 184, 206, 151, 250, 77, 165, 159, 49, 125, 57, 46, 56, 156,
    234, 85, 0, 0, 0, 0, 0, 0, 0, 3, 97, 0, 0, 48, 0, 0, 0, 47, 118, 97, 114, 47, 100, 98, 47, 116,
    105, 109, 101, 122, 111, 110, 101, 47, 122, 111, 110, 101, 105, 110, 102, 111, 47, 65, 109,
    101, 114, 105, 99, 97, 47, 78, 101, 119, 95, 89, 111, 114, 107, 0, 0, 0, 0, 0, 0,
];

/// A minimal journal file with one entry, `MESSAGE=hello`.
fn minimal_journal() -> Vec<u8> {
    use hexcraft::journald::{HEADER_SIZE_CURRENT, MAGIC, ObjectType, jenkins_hash64};

    fn append_object(
        bytes: &mut Vec<u8>,
        kind: hexcraft::journald::ObjectType,
        body: &[u8],
    ) -> u64 {
        let offset = bytes.len() as u64;
        bytes.push(kind.as_u8().expect("known object type"));
        bytes.push(0);
        bytes.extend_from_slice(&[0u8; 6]);
        bytes.extend_from_slice(&((16 + body.len()) as u64).to_le_bytes());
        bytes.extend_from_slice(body);
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        offset
    }

    let mut bytes = vec![0u8; HEADER_SIZE_CURRENT];
    let payload = b"MESSAGE=hello";
    let mut body = Vec::new();
    body.extend_from_slice(&jenkins_hash64(payload).to_le_bytes());
    body.extend_from_slice(&[0u8; 40]); // next hash, field, entry, array, count
    body.extend_from_slice(payload);
    let data = append_object(&mut bytes, ObjectType::Data, &body);

    let mut body = Vec::new();
    body.extend_from_slice(&jenkins_hash64(b"MESSAGE").to_le_bytes());
    body.extend_from_slice(&[0u8; 16]); // next hash, head data
    body.extend_from_slice(b"MESSAGE");
    append_object(&mut bytes, ObjectType::Field, &body);

    let mut body = Vec::new();
    body.extend_from_slice(&1u64.to_le_bytes()); // seqnum
    body.extend_from_slice(&1_700_000_000_000_000u64.to_le_bytes()); // realtime
    body.extend_from_slice(&1000u64.to_le_bytes()); // monotonic
    body.extend_from_slice(&[0x42; 16]); // boot id
    body.extend_from_slice(&0u64.to_le_bytes()); // xor hash
    body.extend_from_slice(&data.to_le_bytes());
    body.extend_from_slice(&jenkins_hash64(payload).to_le_bytes());
    let entry = append_object(&mut bytes, ObjectType::Entry, &body);

    let mut body = Vec::new();
    body.extend_from_slice(&0u64.to_le_bytes()); // next entry array
    body.extend_from_slice(&entry.to_le_bytes());
    let array = append_object(&mut bytes, ObjectType::EntryArray, &body);

    let len = bytes.len() as u64;
    bytes[..8].copy_from_slice(&MAGIC);
    bytes[16] = 1; // archived
    bytes[24..40].copy_from_slice(&[0x11; 16]); // file id
    bytes[72..88].copy_from_slice(&[0x22; 16]); // seqnum id
    bytes[88..96].copy_from_slice(&(HEADER_SIZE_CURRENT as u64).to_le_bytes());
    bytes[96..104].copy_from_slice(&(len - HEADER_SIZE_CURRENT as u64).to_le_bytes());
    bytes[136..144].copy_from_slice(&array.to_le_bytes()); // tail object
    bytes[144..152].copy_from_slice(&4u64.to_le_bytes()); // objects
    bytes[152..160].copy_from_slice(&1u64.to_le_bytes()); // entries
    bytes[160..168].copy_from_slice(&1u64.to_le_bytes()); // tail seqnum
    bytes[168..176].copy_from_slice(&1u64.to_le_bytes()); // head seqnum
    bytes[176..184].copy_from_slice(&array.to_le_bytes()); // entry array
    bytes[184..192].copy_from_slice(&1_700_000_000_000_000u64.to_le_bytes());
    bytes[192..200].copy_from_slice(&1_700_000_000_000_000u64.to_le_bytes());
    bytes[200..208].copy_from_slice(&1000u64.to_le_bytes());
    bytes[208..216].copy_from_slice(&1u64.to_le_bytes()); // data objects
    bytes[216..224].copy_from_slice(&1u64.to_le_bytes()); // field objects
    bytes
}

#[test]
fn journal_reads_a_minimal_journal() {
    let file = TempFile::new("system.journal", &minimal_journal());
    let (code, out) = run_ok(&["journal", path_arg(file.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("journal:"), "{out}");
    assert!(out.contains("hello"), "{out}");
    let (_, out) = run_ok(&["journal", path_arg(file.path()), "--json"]);
    assert!(out.contains("\"MESSAGE\""), "{out}");
    let (_, out) = run_ok(&["journal", path_arg(file.path()), "--newest-first"]);
    assert!(out.contains("hello"), "{out}");

    let bad = TempFile::new("bad.journal", b"not a journal");
    let (code, message) = run_err(&["journal", path_arg(bad.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot read journal"), "{message}");
}

#[test]
fn macos_log_reads_a_header_chunk() {
    let file = TempFile::new("system.tracev3", MACOS_HEADER_CHUNK);
    let (code, out) = run_ok(&["macos-log", path_arg(file.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("unified log: 0 entries"), "{out}");
    assert!(out.contains("build: 21A559"), "{out}");
    assert!(out.contains("timezone: New_York"), "{out}");
    let (_, out) = run_ok(&["macos-log", path_arg(file.path()), "--json"]);
    let value = parse_json(&out).expect("json mode is one document");
    assert_eq!(
        value.get("entries_count").and_then(JsonValue::as_u64),
        Some(0)
    );

    let bad = TempFile::new("bad.tracev3", b"not a tracev3 file");
    let (code, message) = run_err(&["macos-log", path_arg(bad.path())]);
    assert_eq!(code, 3);
    assert!(
        message.contains("cannot parse the unified log"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// pcap, sigma
// ---------------------------------------------------------------------------

/// A little-endian classic pcap with one Ethernet/IPv4/UDP packet.
fn pcap_with_one_udp_packet() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&1u32.to_le_bytes()); // Ethernet
    let payload = b"hello pcap";
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x02]); // destination
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0, 0x01]); // source
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let udp_len = 8 + payload.len();
    frame.push(0x45); // IPv4, 20-byte header
    frame.push(0);
    frame.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // id
    frame.extend_from_slice(&[0x40, 0]); // flags: don't fragment
    frame.push(64); // TTL
    frame.push(17); // UDP
    frame.extend_from_slice(&[0, 0]); // checksum
    frame.extend_from_slice(&[10, 0, 0, 1]);
    frame.extend_from_slice(&[10, 0, 0, 2]);
    frame.extend_from_slice(&1234u16.to_be_bytes());
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(payload);
    out.extend_from_slice(&1_700_000_000u32.to_le_bytes()); // timestamp
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(&frame);
    out
}

#[test]
fn pcap_summarizes_flows_and_packets() {
    let file = TempFile::new("capture.pcap", &pcap_with_one_udp_packet());
    let (_, out) = run_ok(&["pcap", path_arg(file.path())]);
    assert!(out.contains("pcap:"), "{out}");
    assert!(out.contains("interfaces: 1"), "{out}");
    let (_, out) = run_ok(&["pcap", path_arg(file.path()), "--flows", "--packets"]);
    assert!(out.contains("flows: 1"), "{out}");
    assert!(out.contains("10.0.0.1 -> 10.0.0.2 UDP"), "{out}");
    assert!(out.contains("packets: 1"), "{out}");
    assert!(out.contains("#0"), "{out}");

    let payloads = file.sibling("payloads");
    let (_, out) = run_ok(&[
        "pcap",
        path_arg(file.path()),
        "--extract",
        path_arg(&payloads),
    ]);
    assert!(out.contains("extracted 1 payload(s)"), "{out}");

    let bad = TempFile::new("bad.pcap", b"not a capture");
    let (code, message) = run_err(&["pcap", path_arg(bad.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("cannot parse the capture"), "{message}");
}

/// A valid EVTX header that declares no chunks.
fn empty_evtx() -> Vec<u8> {
    let mut bytes = vec![0u8; 4096];
    bytes[..8].copy_from_slice(b"ElfFile\0");
    bytes[0x18..0x20].copy_from_slice(&1u64.to_le_bytes()); // next record id
    bytes[0x20..0x24].copy_from_slice(&128u32.to_le_bytes()); // header size
    bytes[0x24..0x26].copy_from_slice(&1u16.to_le_bytes()); // minor version
    bytes[0x26..0x28].copy_from_slice(&3u16.to_le_bytes()); // major version
    bytes[0x28..0x2A].copy_from_slice(&4096u16.to_le_bytes()); // header block
    bytes
}

#[test]
fn sigma_hunts_an_evtx_with_rules() {
    let rule = TempFile::new(
        "logon.yml",
        b"title: Logon\nid: 11111111-2222-3333-4444-555555555555\nstatus: test\nlevel: high\n\
          logsource:\n  product: windows\n\
          detection:\n  selection:\n    EventID: 4624\n  condition: selection\n",
    );
    let log = TempFile::new("empty.evtx", &empty_evtx());
    let (code, out) = run_ok(&["sigma", path_arg(rule.path()), path_arg(log.path())]);
    assert_eq!(code, 0);
    assert!(out.contains("hunt: 0 match(es) in 0 event(s)"), "{out}");

    let (code, message) = run_err(&["sigma", path_arg(log.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("rule file"), "{message}");

    let bad = TempFile::new("bad.yml", b"title: [unclosed\n");
    let (code, message) = run_err(&["sigma", path_arg(bad.path()), path_arg(log.path())]);
    assert_eq!(code, 3);
    assert!(message.contains("no valid Sigma rule"), "{message}");
}

// ---------------------------------------------------------------------------
// ocr, video
// ---------------------------------------------------------------------------

/// A 1x1 PNG header, enough for the image magic check.
fn one_pixel_png() -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&[8, 6, 0, 0, 0]);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    // A child shell writes the script: a descriptor open for writing here
    // would be inherited by the commands other tests start, and running the
    // script would then fail with "Text file busy".
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", r#"printf '%s' "$1" > "$0" && chmod 755 "$0""#])
        .arg(path)
        .arg(body)
        .status()
        .expect("write script");
    assert!(status.success(), "write script: {status}");
}

#[cfg(unix)]
#[test]
fn ocr_parses_a_fake_tesseract() {
    let anchor = TempFile::new("anchor", b"");
    let script = anchor.sibling("tesseract");
    write_executable(
        &script,
        "#!/bin/sh\ncat <<'TSV'\n\
         level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
         5\t1\t1\t1\t1\t1\t10\t5\t40\t12\t96.5\tHello\n\
         5\t1\t1\t1\t1\t2\t55\t5\t35\t12\t90\tworld\n\
         TSV\n",
    );
    let image = TempFile::new("page.png", &one_pixel_png());
    let (code, out) = run_ok(&[
        "ocr",
        path_arg(image.path()),
        "--tesseract",
        path_arg(&script),
        "--lang",
        "eng",
        "--psm",
        "6",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Hello world"), "{out}");
    assert!(out.contains("1 line(s), 1 page(s)"), "{out}");

    let plain = TempFile::new("plain.txt", b"not an image");
    let (code, message) = run_err(&[
        "ocr",
        path_arg(plain.path()),
        "--tesseract",
        path_arg(&script),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("OCR failed"), "{message}");

    let (code, message) = run_err(&["ocr", path_arg(image.path()), "--psm", "14"]);
    assert_eq!(code, 2);
    assert!(message.contains("--psm"), "{message}");
}

#[test]
fn video_frames_extracts_a_frame() {
    if std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
        .is_err()
    {
        eprintln!("ffmpeg is not available, skipping");
        return;
    }
    let video = TempFile::new("clip.avi", b"");
    let status = std::process::Command::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=c=red:s=64x64:d=1",
            "-c:v",
            "mpeg4",
            "-y",
        ])
        .arg(video.path())
        .status()
        .expect("run ffmpeg");
    assert!(status.success(), "ffmpeg failed");

    let frame = video.sibling("frame.png");
    let (code, out) = run_ok(&[
        "video",
        "frames",
        path_arg(video.path()),
        "--at",
        "0.5",
        "--width",
        "32",
        "--output",
        path_arg(&frame),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("wrote"), "{out}");
    assert!(std::fs::read(&frame).unwrap().starts_with(b"\x89PNG"));

    let (code, bytes) = run(&[
        "video",
        "frames",
        path_arg(video.path()),
        "--at",
        "0.5",
        "--width",
        "16",
    ])
    .expect("frame to stdout");
    assert_eq!(code, 0);
    assert!(bytes.starts_with(b"\x89PNG"));

    let (code, _) = run_err(&["video", "frames", path_arg(video.path())]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// mem
// ---------------------------------------------------------------------------

/// An ELF64 core image with one PT_LOAD segment holding `KERNEL!!`.
#[cfg(target_os = "linux")]
fn elf_core() -> Vec<u8> {
    let mut out = vec![0u8; 0x200];
    out[..4].copy_from_slice(b"\x7FELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&4u16.to_le_bytes()); // ET_CORE
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let ph = 64;
    out[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out[ph + 4..ph + 8].copy_from_slice(&4u32.to_le_bytes()); // R
    out[ph + 8..ph + 16].copy_from_slice(&0x200u64.to_le_bytes()); // offset
    out[ph + 16..ph + 24].copy_from_slice(&0x400000u64.to_le_bytes()); // vaddr
    out[ph + 24..ph + 32].copy_from_slice(&0x400000u64.to_le_bytes()); // paddr
    out[ph + 32..ph + 40].copy_from_slice(&8u64.to_le_bytes()); // filesz
    out[ph + 40..ph + 48].copy_from_slice(&8u64.to_le_bytes()); // memsz
    out[ph + 48..ph + 56].copy_from_slice(&1u64.to_le_bytes()); // align
    out.extend_from_slice(b"KERNEL!!");
    out
}

#[cfg(target_os = "linux")]
#[test]
fn mem_reads_its_own_process_memory() {
    let buffer = [0x41u8, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
    let address = buffer.as_ptr() as u64;
    let pid = std::process::id().to_string();
    let offset = format!("0x{address:X}");
    let (code, out) = run_ok(&[
        "mem",
        "proc",
        "--pid",
        pid.as_str(),
        "--offset",
        offset.as_str(),
        "--length",
        "8",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("41 42 43 44 45 46 47 48"), "{out}");
    assert_eq!(buffer[0], 0x41, "the buffer stays alive while it is read");
}

#[cfg(target_os = "linux")]
#[test]
fn mem_kcore_reads_a_synthetic_core_image() {
    let file = TempFile::new("kcore.elf", &elf_core());
    let (_, out) = run_ok(&["mem", "kcore", "--path", path_arg(file.path())]);
    assert!(out.contains("Kernel memory: 1 segments"), "{out}");
    assert!(out.contains("0x0000000000400000"), "{out}");
    let (_, out) = run_ok(&[
        "mem",
        "kcore",
        "--path",
        path_arg(file.path()),
        "--address",
        "0x400000",
        "--length",
        "8",
    ]);
    assert!(out.contains("4B 45 52 4E 45 4C 21 21"), "{out}");
    let (code, _) = run_err(&[
        "mem",
        "kcore",
        "--path",
        path_arg(file.path()),
        "--address",
        "0x400000",
    ]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// remote (NBD)
// ---------------------------------------------------------------------------

/// A minimal NBD server on `listener`, serving `image` as one read-only export.
#[cfg(unix)]
fn serve_nbd(listener: std::net::TcpListener, image: Vec<u8>) {
    use std::io::{Read, Write};
    fn option_reply(stream: &mut std::net::TcpStream, option: u32, reply: u32, payload: &[u8]) {
        use std::io::Write;
        stream
            .write_all(&0x0003_e889_0455_65a9u64.to_be_bytes())
            .unwrap();
        stream.write_all(&option.to_be_bytes()).unwrap();
        stream.write_all(&reply.to_be_bytes()).unwrap();
        stream
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(payload).unwrap();
    }

    let (mut stream, _) = listener.accept().unwrap();
    // A protocol mistake must fail the test, not hang it.
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut greeting = Vec::new();
    greeting.extend_from_slice(&0x4e42_444d_4147_4943u64.to_be_bytes());
    greeting.extend_from_slice(&0x4948_4156_454f_5054u64.to_be_bytes());
    greeting.extend_from_slice(&3u16.to_be_bytes()); // fixed newstyle, no zeroes
    stream.write_all(&greeting).unwrap();
    let mut flags = [0u8; 4];
    stream.read_exact(&mut flags).unwrap();
    loop {
        let mut header = [0u8; 16];
        if stream.read_exact(&mut header).is_err() {
            return;
        }
        let magic = u64::from_be_bytes(header[0..8].try_into().unwrap());
        if magic != 0x4948_4156_454f_5054 {
            return;
        }
        let option = u32::from_be_bytes(header[8..12].try_into().unwrap());
        let length = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload).unwrap();
        match option {
            // Refuse structured replies, so reads are answered simply.
            8 => option_reply(&mut stream, option, 0x8000_0001, &[]),
            7 => {
                let mut info = Vec::new();
                info.extend_from_slice(&0u16.to_be_bytes()); // NBD_INFO_EXPORT
                info.extend_from_slice(&(image.len() as u64).to_be_bytes());
                info.extend_from_slice(&2u16.to_be_bytes()); // read-only
                option_reply(&mut stream, option, 3, &info); // NBD_REP_INFO
                option_reply(&mut stream, option, 1, &[]); // NBD_REP_ACK
                loop {
                    let mut request = [0u8; 28];
                    if stream.read_exact(&mut request).is_err() {
                        return;
                    }
                    let kind = u16::from_be_bytes(request[6..8].try_into().unwrap());
                    let handle = u64::from_be_bytes(request[8..16].try_into().unwrap());
                    let offset = u64::from_be_bytes(request[16..24].try_into().unwrap()) as usize;
                    let count = u32::from_be_bytes(request[24..28].try_into().unwrap()) as usize;
                    if kind == 2 {
                        return; // NBD_CMD_DISC
                    }
                    let start = offset.min(image.len());
                    let end = start.saturating_add(count).min(image.len());
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&0x6744_6698u32.to_be_bytes());
                    reply.extend_from_slice(&0u32.to_be_bytes());
                    reply.extend_from_slice(&handle.to_be_bytes());
                    reply.extend_from_slice(&image[start..end]);
                    stream.write_all(&reply).unwrap();
                }
            }
            _ => option_reply(&mut stream, option, 0x8000_0001, &[]),
        }
    }
}

#[cfg(unix)]
#[test]
fn remote_reads_an_nbd_export() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock server");
    let address = listener.local_addr().unwrap();
    let image: Vec<u8> = (0..1024u32).map(|index| (index % 251) as u8).collect();
    let expected = image.clone();
    let server = std::thread::spawn(move || serve_nbd(listener, image));

    let anchor = TempFile::new("unused", b"");
    let output = anchor.sibling("export.img");
    let server_address = address.to_string();
    let (code, out) = run_ok(&[
        "remote",
        "--server",
        &server_address,
        "--export",
        "evidence",
        "--length",
        "64",
        "--output",
        path_arg(&output),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("export \"evidence\": 1024 bytes"), "{out}");
    assert_eq!(std::fs::read(&output).unwrap(), &expected[..64]);
    server.join().unwrap();

    let (code, message) = run_err(&["remote", "--server", "no-port"]);
    assert_eq!(code, 2);
    assert!(message.contains("HOST:PORT"), "{message}");
}

// ---------------------------------------------------------------------------
// machine-readable output, schema, stdin and exit codes
// ---------------------------------------------------------------------------

use hexcraft::symbols::{JsonValue, parse_json};

/// Run the CLI and parse its stdout as one JSON document.
fn run_json(args: &[&str]) -> (u8, JsonValue) {
    let (code, text) = run_ok(args);
    let value = parse_json(&text)
        .unwrap_or_else(|error| panic!("stdout is not one JSON document: {error}\n{text}"));
    (code, value)
}

fn field<'a>(value: &'a JsonValue, name: &str) -> &'a JsonValue {
    value
        .get(name)
        .unwrap_or_else(|| panic!("missing field {name:?} in {value:?}"))
}

fn string_field(value: &JsonValue, name: &str) -> String {
    field(value, name)
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string in {value:?}"))
        .to_string()
}

fn array_field<'a>(value: &'a JsonValue, name: &str) -> &'a [JsonValue] {
    field(value, name)
        .as_array()
        .unwrap_or_else(|| panic!("{name} is not an array in {value:?}"))
}

/// Run the real binary with `stdin` piped in: exit code, stdout and stderr.
fn run_process(args: &[&str], stdin: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_hexcraft-cli"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hexcraft-cli");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(stdin)
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait for hexcraft-cli");
    (
        output.status.code().unwrap_or(-1),
        output.stdout,
        output.stderr,
    )
}

#[test]
fn json_output_of_subcommands_parses_as_typed_documents() {
    // info
    let file = TempFile::new("info.bin", b"Hello HexCraft!\n");
    let (code, value) = run_json(&["info", path_arg(file.path()), "--json"]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "command"), "info");
    assert_eq!(field(&value, "size").as_u64(), Some(16));
    assert_eq!(string_field(&value, "encoding"), "UTF-8");

    // dump
    let data: Vec<u8> = (0..32).collect();
    let file = TempFile::new("dump.bin", &data);
    let (_, value) = run_json(&["dump", path_arg(file.path()), "--width", "8", "--json"]);
    let rows = array_field(&value, "rows");
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0].get("offset").and_then(JsonValue::as_u64), Some(0));
    assert_eq!(
        rows[0].get("hex").and_then(JsonValue::as_str),
        Some("00 01 02 03 04 05 06 07")
    );

    // find: a hit, then no match as exit 1 with an empty array
    let file = TempFile::new("find.bin", &[0x00, 0xDE, 0xAD, 0x01, 0xDE, 0xAD]);
    let (code, value) = run_json(&["find", path_arg(file.path()), "DE AD", "--all", "--json"]);
    assert_eq!(code, 0);
    let matches = array_field(&value, "matches");
    assert_eq!(matches.len(), 2);
    assert_eq!(
        matches[0].get("offset").and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(matches[0].get("path"), Some(&JsonValue::Null));
    let (code, value) = run_json(&["find", path_arg(file.path()), "FF", "--json"]);
    assert_eq!(code, 1);
    assert!(array_field(&value, "matches").is_empty());

    // replace
    let file = TempFile::new("replace.bin", &[0xCA, 0xFE, 0x00, 0xCA, 0xFE]);
    let (_, value) = run_json(&["replace", path_arg(file.path()), "CA FE", "DE AD", "--json"]);
    assert_eq!(string_field(&value, "mode"), "dry-run");
    assert_eq!(field(&value, "replacements").as_u64(), Some(1));

    // hash
    let file = TempFile::new("hash.bin", b"abc");
    let (_, value) = run_json(&[
        "hash",
        path_arg(file.path()),
        "--algorithm",
        "md5",
        "--json",
    ]);
    let hashes = field(&value, "hashes")
        .as_object()
        .expect("hashes is an object");
    assert_eq!(
        hashes.get("MD5").and_then(JsonValue::as_str),
        Some("900150983CD24FB0D6963F7D28E17F72")
    );

    // compare
    let left = TempFile::new("left.bin", &[1, 2, 3, 4]);
    let right = TempFile::new("right.bin", &[1, 9, 3, 4]);
    let (code, value) = run_json(&[
        "compare",
        path_arg(left.path()),
        path_arg(right.path()),
        "--json",
    ]);
    assert_eq!(code, 1);
    assert_eq!(field(&value, "identical").as_bool(), Some(false));
    assert_eq!(array_field(&value, "blocks").len(), 1);

    // convert
    let file = TempFile::new("convert.txt", b"Hi\n");
    let (_, value) = run_json(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "UTF-8",
        "--to",
        "base64",
        "--json",
    ]);
    assert_eq!(string_field(&value, "text"), "SGkK");

    // file
    let file = TempFile::new(
        "image.png",
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0],
    );
    let (_, value) = run_json(&["file", path_arg(file.path()), "--json"]);
    assert_eq!(string_field(&value, "mime"), "image/png");
    assert!(field(&value, "details").as_array().is_some());

    // journal
    let file = TempFile::new("system.journal", &minimal_journal());
    let (_, value) = run_json(&["journal", path_arg(file.path()), "--json"]);
    assert!(string_field(&value, "summary").contains("journal:"));
    let entries = array_field(&value, "entries");
    assert_eq!(entries.len(), 1);
    assert!(entries[0].get("MESSAGE").is_some(), "{:?}", entries[0]);

    // pcap
    let file = TempFile::new("capture.pcap", &pcap_with_one_udp_packet());
    let (_, value) = run_json(&[
        "pcap",
        path_arg(file.path()),
        "--flows",
        "--packets",
        "--json",
    ]);
    assert_eq!(array_field(&value, "flows").len(), 1);
    assert_eq!(array_field(&value, "packets").len(), 1);

    // evt
    let data = make_evt(&[("App", "HOST1", &["hello"], 1000, 1)]);
    let file = TempFile::new("system.evt", &data);
    let (_, value) = run_json(&["evt", path_arg(file.path()), "--json"]);
    assert_eq!(string_field(&value, "format"), "EVT");
    let entries = array_field(&value, "entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(string_field(&entries[0], "source"), "App");

    // archive
    let mut archive = Vec::new();
    cpio_newc_entry(&mut archive, "hello.txt", 0o100644, b"hello", 1);
    cpio_newc_entry(&mut archive, "TRAILER!!!", 0, b"", 0);
    let file = TempFile::new("rootfs.cpio", &archive);
    let (_, value) = run_json(&["archive", path_arg(file.path()), "--json"]);
    assert_eq!(string_field(&value, "kind"), "CPIO");
    assert!(
        array_field(&value, "entries")
            .iter()
            .any(|entry| { entry.get("path").and_then(JsonValue::as_str) == Some("hello.txt") })
    );

    // template
    let file = TempFile::new(
        "header.bin",
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13],
    );
    let source = TempFile::new("png.tpl", b"@0 hex[8] signature\n@8 u32be length\n");
    let (_, value) = run_json(&[
        "template",
        path_arg(file.path()),
        "--source",
        path_arg(source.path()),
        "--json",
    ]);
    let fields = array_field(&value, "fields");
    assert_eq!(fields.len(), 2);
    assert_eq!(string_field(&fields[1], "name"), "length");
    assert_eq!(string_field(&fields[1], "value"), "13 (0xD)");
}

#[test]
fn json_output_of_disk_commands() {
    // carve
    let mut data = vec![0u8; 4];
    data.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 0xFF, 0xD9]);
    let file = TempFile::new("carve.bin", &data);
    let (_, value) = run_json(&["carve", path_arg(file.path()), "--json"]);
    let files = array_field(&value, "files");
    assert_eq!(files.len(), 1);
    assert_eq!(string_field(&files[0], "extension"), "jpg");

    // acquire
    let source = TempFile::new("source.bin", &(0..=255u8).collect::<Vec<_>>());
    let image = source.sibling("image.dd");
    let (code, value) = run_json(&[
        "acquire",
        path_arg(source.path()),
        path_arg(&image),
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(string_field(&value, "mode"), "raw");
    assert_eq!(field(&value, "verified").as_bool(), Some(true));
    assert_eq!(field(&value, "bytes").as_u64(), Some(256));

    // analyze
    let mut disk = vec![0u8; 4 * 512];
    disk[446 + 4] = 0x83;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&2u32.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;
    let file = TempFile::new("image.bin", &disk);
    let (_, value) = run_json(&["analyze", path_arg(file.path()), "--json"]);
    assert_eq!(
        field(&value, "partition_table")
            .get("scheme")
            .and_then(JsonValue::as_str),
        Some("MBR")
    );
    assert_eq!(array_field(&value, "partitions").len(), 1);
    assert!(
        !field(&value, "hashes")
            .as_object()
            .expect("hashes")
            .is_empty()
    );
}

#[test]
fn json_output_of_fs_and_slack_on_an_ext4_image() {
    if std::process::Command::new("mkfs.ext4")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("mkfs.ext4 is not available, skipping");
        return;
    }
    let image = TempFile::new("ext4.img", &vec![0u8; 8 * 1024 * 1024]);
    let source = image.sibling("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("hello.txt"), b"hello ext4\n").unwrap();
    let status = std::process::Command::new("mkfs.ext4")
        .args(["-q", "-F", "-d"])
        .arg(&source)
        .arg(image.path())
        .status()
        .expect("run mkfs.ext4");
    assert!(status.success(), "mkfs.ext4 failed");

    let (_, value) = run_json(&["fs", path_arg(image.path()), "--json"]);
    let filesystems = array_field(&value, "filesystems");
    assert_eq!(filesystems.len(), 1);
    assert_eq!(string_field(&filesystems[0], "kind"), "ext4");
    let entries = array_field(&filesystems[0], "entries");
    assert!(entries.iter().any(|entry| {
        entry
            .get("path")
            .and_then(JsonValue::as_str)
            .is_some_and(|path| path.ends_with("hello.txt"))
    }));
    assert_eq!(field(&value, "recover").as_bool(), Some(false));

    let (_, value) = run_json(&["slack", path_arg(image.path()), "--json"]);
    assert!(string_field(&value, "summary").contains("total:"));
    assert!(!array_field(&value, "items").is_empty());
}

#[test]
fn json_output_of_decrypts() {
    // zip
    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let (_, value) = run_json(&[
        "decrypt",
        "zip",
        path_arg(file.path()),
        "--password",
        "hunter2",
        "--json",
    ]);
    let entries = array_field(&value, "entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(field(&entries[0], "encrypted").as_bool(), Some(true));

    // pdf
    let bytes = unhex(ENCRYPTED_RC4_40);
    let file = TempFile::new("locked.pdf", &bytes);
    let (_, value) = run_json(&[
        "decrypt",
        "pdf",
        path_arg(file.path()),
        "--password",
        "user",
        "--json",
    ]);
    assert_eq!(field(&value, "pages").as_u64(), Some(1));
    assert_eq!(
        field(&value, "encryption")
            .get("key_bits")
            .and_then(JsonValue::as_u64),
        Some(40)
    );
}

#[test]
fn json_output_of_sigma_and_mem() {
    // sigma over an empty EVTX log with one rule
    let rule = TempFile::new(
        "logon.yml",
        b"title: Logon\nid: 11111111-2222-3333-4444-555555555555\nstatus: test\nlevel: high\n\
          logsource:\n  product: windows\n\
          detection:\n  selection:\n    EventID: 4624\n  condition: selection\n",
    );
    let log = TempFile::new("empty.evtx", &empty_evtx());
    let (_, value) = run_json(&[
        "sigma",
        path_arg(rule.path()),
        path_arg(log.path()),
        "--json",
    ]);
    assert_eq!(field(&value, "rules").as_u64(), Some(1));
    assert_eq!(field(&value, "events").as_u64(), Some(0));
    assert!(array_field(&value, "matches").is_empty());

    // mem kcore reads a synthetic core image
    #[cfg(target_os = "linux")]
    {
        let file = TempFile::new("kcore.elf", &elf_core());
        let (_, value) = run_json(&[
            "mem",
            "kcore",
            "--path",
            path_arg(file.path()),
            "--address",
            "0x400000",
            "--length",
            "8",
            "--json",
        ]);
        assert_eq!(field(&value, "bytes").as_u64(), Some(8));
        let rows = array_field(&value, "rows");
        assert_eq!(
            rows[0].get("hex").and_then(JsonValue::as_str),
            Some("4B 45 52 4E 45 4C 21 21")
        );
    }
}

#[test]
fn schema_lists_every_command_with_options_and_output_shapes() {
    let (code, text) = run_ok(&["schema"]);
    assert_eq!(code, 0);
    let value = parse_json(&text).expect("the schema is one JSON document");
    let commands = array_field(&value, "commands");
    let names: Vec<&str> = commands
        .iter()
        .filter_map(|command| command.get("name").and_then(JsonValue::as_str))
        .collect();
    for expected in [
        "info",
        "dump",
        "find",
        "replace",
        "hash",
        "compare",
        "convert",
        "carve",
        "acquire",
        "analyze",
        "fs",
        "foremost",
        "template",
        "archive",
        "slack",
        "esedb",
        "evt",
        "file",
        "parse",
        "decrypt",
        "remote",
        "journal",
        "macos-log",
        "pcap",
        "sigma",
        "ocr",
        "video",
        "mem",
        "ioc",
        "blockhash",
        "wipe",
        "schema",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} missing from the schema"
        );
    }
    // The main help lists every schema command.
    let (_, help) = run_ok(&["help"]);
    for command in commands {
        let name = string_field(command, "name");
        assert!(help.contains(&name), "{name} missing from the main help");
    }
    for command in commands {
        let name = string_field(command, "name");
        assert!(!string_field(command, "summary").is_empty(), "{name}");
        let options = array_field(command, "options");
        assert!(
            options
                .iter()
                .any(|option| option.get("name").and_then(JsonValue::as_str) == Some("--json")),
            "{name} has no --json option"
        );
        for option in options {
            assert!(
                option.get("type").and_then(JsonValue::as_str).is_some(),
                "{name}: an option has no type"
            );
            assert!(
                option.get("default").is_some(),
                "{name}: an option has no default"
            );
        }
        assert!(
            field(command, "output").as_object().is_some(),
            "{name}: the output shape is not an object"
        );
    }
    let codes: Vec<u64> = array_field(&value, "exit_codes")
        .iter()
        .filter_map(|entry| entry.get("code").and_then(JsonValue::as_u64))
        .collect();
    assert_eq!(codes, [0, 1, 2, 3, 4]);

    // `help --json` is the same document, and one command can be asked for.
    let (_, help) = run_ok(&["help", "--json"]);
    assert_eq!(help, text);
    let (_, one) = run_ok(&["schema", "dump"]);
    let one = parse_json(&one).expect("one command schema");
    assert_eq!(one.get("name").and_then(JsonValue::as_str), Some("dump"));
}

#[test]
fn dash_reads_stdin_for_streaming_commands() {
    let data = b"Hello stdin!\n";
    let (code, out, err) = run_process(&["info", "-"], data);
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("size: 13 bytes"));
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));

    let (code, out, err) = run_process(&["dump", "-", "--width", "4"], data);
    assert_eq!(code, 0);
    assert!(
        String::from_utf8_lossy(&out).starts_with("00000000  48 65 6C 6C  |Hell|"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert!(err.is_empty());

    let (code, out, _) = run_process(&["find", "-", "73 74 64"], data);
    assert_eq!(code, 0);
    assert_eq!(String::from_utf8_lossy(&out), "0x00000006\n");

    let (code, out, _) = run_process(&["hash", "-", "--algorithm", "md5"], data);
    assert_eq!(code, 0);
    assert!(
        String::from_utf8_lossy(&out).starts_with("MD5: "),
        "{}",
        String::from_utf8_lossy(&out)
    );

    let (code, out, _) = run_process(&["file", "-"], b"\x89PNG\r\n\x1a\n");
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("PNG"));
}

#[test]
fn exit_codes_are_stable_per_class() {
    let file = TempFile::new("codes.bin", b"abc");
    // 0: success
    assert_eq!(run(&["hash", path_arg(file.path())]).expect("ok").0, 0);
    // 1: no match
    let (code, _) = run(&["find", path_arg(file.path()), "FF"]).expect("no match");
    assert_eq!(code, 1);
    // 2: usage
    assert_eq!(run_err(&["dump", "--bogus"]).0, 2);
    assert_eq!(run_err(&["nonsense"]).0, 2);
    // 3: I/O, then a parse error
    assert_eq!(run_err(&["hash", "/nonexistent/hexcraft-input"]).0, 3);
    assert_eq!(run_err(&["esedb", path_arg(file.path())]).0, 3);
    // 4: unsupported input
    let random = TempFile::new("random.img", &vec![0x5Au8; 300 * 1024]);
    assert_eq!(run_err(&["fs", path_arg(random.path())]).0, 4);
}

#[test]
fn successful_runs_leave_stderr_empty() {
    let file = TempFile::new("quiet.bin", &[1, 2, 3, 4]);
    let cases: &[&[&str]] = &[
        &["info", path_arg(file.path())],
        &["hash", path_arg(file.path())],
        &["dump", path_arg(file.path())],
        &["find", path_arg(file.path()), "01"],
        &["file", path_arg(file.path())],
    ];
    for args in cases {
        let (code, _, err) = run_process(args, b"");
        assert_eq!(code, 0, "{args:?}");
        assert!(
            err.is_empty(),
            "{args:?} wrote to stderr: {}",
            String::from_utf8_lossy(&err)
        );
    }
}

#[test]
fn json_output_is_deterministic() {
    let file = TempFile::new("det.bin", b"abc");
    let (_, first) = run_ok(&["hash", path_arg(file.path()), "--json"]);
    let (_, second) = run_ok(&["hash", path_arg(file.path()), "--json"]);
    assert_eq!(first, second);
    // The switch is global: before the command works like after it.
    let (_, leading) = run_ok(&["--json", "hash", path_arg(file.path())]);
    assert_eq!(leading, first);
    let value = parse_json(&first).expect("hash JSON");
    let names: Vec<String> = field(&value, "hashes")
        .as_object()
        .expect("hashes")
        .keys()
        .cloned()
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted, "hash names are sorted");
}

#[test]
fn convert_tolerant_keeps_good_records() {
    // A base-address record, one data record, a damaged line and the end.
    let text = ":020000040000FA\n:0400000001020304F2\n:zz broken\n:00000001FF\n";
    let file = TempFile::new("damaged.hex", text.as_bytes());
    // Strict mode reports the damaged line as a parse error (exit 3).
    let (code, _) = run_err(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "ihex",
        "--to",
        "ihex",
    ]);
    assert_eq!(code, 3);
    // Tolerant mode keeps the records that parse.
    let (code, out) = run_ok(&[
        "convert",
        path_arg(file.path()),
        "--from",
        "ihex",
        "--to",
        "ihex",
        "--tolerant",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains(":0400000001020304"), "{out}");
}

// ---------------------------------------------------------------------------
// unlock
// ---------------------------------------------------------------------------

#[test]
fn unlock_help_and_schema_name_the_command() {
    let (_, out) = run_ok(&["unlock", "--help"]);
    for expected in [
        "--password",
        "--password-file",
        "--password-list",
        "--case",
        "--pim",
        "LUKS",
        "BitLocker",
        "VeraCrypt",
        "EWF",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }
    let (_, help) = run_ok(&["help"]);
    assert!(help.contains("unlock"), "{help}");
    let (_, value) = run_json(&["schema", "unlock"]);
    assert_eq!(string_field(&value, "name"), "unlock");
    let options = array_field(&value, "options");
    for expected in [
        "--password",
        "--password-file",
        "--password-list",
        "--output",
    ] {
        assert!(
            options
                .iter()
                .any(|option| option.get("name").and_then(JsonValue::as_str) == Some(expected)),
            "{expected} missing from the unlock schema"
        );
    }
}

#[test]
fn unlock_zip_to_output_stdout_and_json() {
    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let target = file.sibling("unlocked.txt");
    let (code, out) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--password",
        "hunter2",
        "--output",
        path_arg(&target),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("kind: zip"), "{out}");
    assert!(out.contains("secret.txt"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), ENCRYPTED_PLAIN);

    let (_, bytes) = run(&["unlock", path_arg(file.path()), "--password", "hunter2"])
        .expect("unlock to stdout succeeds");
    assert_eq!(bytes, ENCRYPTED_PLAIN);

    let (_, value) = run_json(&[
        "unlock",
        path_arg(file.path()),
        "--password",
        "hunter2",
        "--json",
    ]);
    assert_eq!(string_field(&value, "kind"), "zip");
    assert!(string_field(&value, "detail").contains("secret.txt"));
    assert_eq!(
        field(&value, "bytes").as_u64(),
        Some(ENCRYPTED_PLAIN.len() as u64)
    );
    let decoded = hexcraft::encoding::base64_decode(&string_field(&value, "data_base64"))
        .expect("data_base64 decodes");
    assert_eq!(decoded, ENCRYPTED_PLAIN);
}

#[test]
fn unlock_wrong_password_writes_no_output() {
    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let target = file.sibling("unlocked.txt");
    let (code, message) = run_err(&[
        "unlock",
        path_arg(file.path()),
        "--password",
        "wrong",
        "--output",
        path_arg(&target),
    ]);
    assert_eq!(code, 3);
    assert!(message.contains("no password opened"), "{message}");
    assert!(!target.exists(), "a failed unlock must not write output");
}

#[test]
fn unlock_tries_password_file_and_list_in_order() {
    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let password_file = TempFile::new("password.txt", b"hunter2\n");
    let target = file.sibling("from-file.txt");
    let (_, _) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--password-file",
        path_arg(password_file.path()),
        "--output",
        path_arg(&target),
    ]);
    assert_eq!(std::fs::read(&target).unwrap(), ENCRYPTED_PLAIN);

    // The wrong --password is tried first, then the list in order; the
    // duplicate "wrong" is not tried twice.
    let list = TempFile::new("passwords.txt", b"wrong\nhunter2\n");
    let listed = file.sibling("from-list.txt");
    let (_, _) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--password",
        "wrong",
        "--password-list",
        path_arg(list.path()),
        "--output",
        path_arg(&listed),
    ]);
    assert_eq!(std::fs::read(&listed).unwrap(), ENCRYPTED_PLAIN);
}

#[test]
fn unlock_pdf_with_a_password_file() {
    let bytes = unhex(ENCRYPTED_RC4_40);
    let file = TempFile::new("locked.pdf", &bytes);
    let password_file = TempFile::new("password.txt", b"user\n");
    let target = file.sibling("unlocked.pdf");
    let (_, out) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--password-file",
        path_arg(password_file.path()),
        "--output",
        path_arg(&target),
    ]);
    assert!(out.contains("kind: pdf"), "{out}");
    let unlocked = std::fs::read(&target).unwrap();
    assert!(
        unlocked
            .windows(b"Hello encrypted world".len())
            .any(|window| window == b"Hello encrypted world"),
        "the decrypted PDF text is missing"
    );
}

#[test]
fn unlock_ewf_set_with_the_password() {
    use hexcraft::ewf::{EwfMetadata, EwfWriter};

    let data: Vec<u8> = (0..4096u32)
        .map(|index| index.wrapping_mul(7) as u8)
        .collect();
    let mut writer = EwfWriter::new(EwfMetadata::default())
        .with_password(b"evidence-password")
        .expect("encryption accepted");
    writer.write(&data);
    let segments = writer.finish();
    let file = TempFile::new("evidence.e01", &segments[0]);
    let target = file.sibling("evidence.raw");
    let (_, out) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--password",
        "evidence-password",
        "--output",
        path_arg(&target),
    ]);
    assert!(out.contains("kind: ewf"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), data);
}

#[test]
fn unlock_exit_codes_for_missing_and_unknown_inputs() {
    let plain = TempFile::new("plain.txt", b"not an encrypted container");
    let (code, message) = run_err(&["unlock", path_arg(plain.path()), "--password", "x"]);
    assert_eq!(code, 4);
    assert!(message.contains("no supported container"), "{message}");

    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let (code, message) = run_err(&["unlock", path_arg(file.path())]);
    assert_eq!(code, 2);
    assert!(message.contains("no password"), "{message}");

    let (code, _) = run_err(&["unlock"]);
    assert_eq!(code, 2);

    let empty = TempFile::new("empty.txt", b"");
    let (code, message) = run_err(&[
        "unlock",
        path_arg(file.path()),
        "--password-file",
        path_arg(empty.path()),
    ]);
    assert_eq!(code, 2);
    assert!(message.contains("is empty"), "{message}");

    let (code, message) = run_err(&["unlock", path_arg(file.path()), "--case-passphrase", "x"]);
    assert_eq!(code, 2);
    assert!(message.contains("--case"), "{message}");
}

#[test]
fn unlock_tries_a_case_password_store() {
    let mut case = Case::new("Investigation", "A. Examiner", 1_700_000_000);
    assert!(case.add_password(hexcraft::case::PasswordEntry::new(
        "P-1", "laptop", "alice", "hunter2", "browser",
    )));
    let case_file = TempFile::new("case.txt", b"");
    case.save(case_file.path()).unwrap();

    let file = TempFile::new("secret.zip", ZIPCRYPTO_ARCHIVE);
    let target = file.sibling("unlocked.txt");
    let (_, out) = run_ok(&[
        "unlock",
        path_arg(file.path()),
        "--case",
        path_arg(case_file.path()),
        "--output",
        path_arg(&target),
    ]);
    assert!(out.contains("kind: zip"), "{out}");
    assert_eq!(std::fs::read(&target).unwrap(), ENCRYPTED_PLAIN);
}

// ---------------------------------------------------------------------------
// fs recover on FAT12 (the builder mirrors tests/volume.rs)
// ---------------------------------------------------------------------------

/// A FAT12 volume with a live file `A.TXT` and a deleted one (`gone!`).
fn recover_fat12_image() -> Vec<u8> {
    const SECTOR: usize = 512;
    let mut image = vec![0u8; 2880 * SECTOR];
    image[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    image[3..11].copy_from_slice(b"MSDOS5.0");
    image[11..13].copy_from_slice(&512u16.to_le_bytes());
    image[13] = 1;
    image[14] = 1;
    image[16] = 2;
    image[17..19].copy_from_slice(&224u16.to_le_bytes());
    image[19..21].copy_from_slice(&2880u16.to_le_bytes());
    image[21] = 0xF0;
    image[22] = 9;
    image[54..62].copy_from_slice(b"FAT12   ");
    image[510] = 0x55;
    image[511] = 0xAA;
    for copy in 0..2 {
        let base = (1 + copy * 9) * SECTOR;
        image[base..base + 5].copy_from_slice(&[0xF0, 0xFF, 0xFF, 0xFF, 0x0F]);
    }
    let root = 19 * SECTOR;
    let data = root + 14 * SECTOR;
    for (slot, name, cluster, content) in [
        (0, b"A       TXT", 2u16, &b"fat12"[..]),
        (1, b"\xE5LD     TXT", 3, b"gone!"),
    ] {
        let entry = root + slot * 32;
        image[entry..entry + 11].copy_from_slice(name);
        image[entry + 11] = 0x20;
        image[entry + 26..entry + 28].copy_from_slice(&cluster.to_le_bytes());
        image[entry + 28..entry + 32].copy_from_slice(&(content.len() as u32).to_le_bytes());
        let start = data + usize::from(cluster - 2) * SECTOR;
        image[start..start + content.len()].copy_from_slice(content);
    }
    image
}

#[test]
fn fs_recover_lists_and_extracts_a_deleted_fat12_file() {
    let image = TempFile::new("fat12.img", &recover_fat12_image());
    let (code, out) = run_ok(&["fs", "recover", path_arg(image.path())]);
    assert_eq!(code, 0);
    assert!(
        out.contains("FAT12 at offset 0: 1 deleted record(s)"),
        "{out}"
    );
    assert!(out.contains("LD.TXT"), "{out}");
    assert!(out.contains("recovered 5 bytes"), "{out}");
    assert!(!out.contains("A.TXT"), "live file listed as deleted: {out}");

    let directory = image.sibling("out");
    let (_, out) = run_ok(&[
        "fs",
        "recover",
        path_arg(image.path()),
        "--extract",
        path_arg(&directory),
    ]);
    assert!(out.contains("recovered 1 file(s)"), "{out}");
    assert_eq!(std::fs::read(directory.join("?LD.TXT")).unwrap(), b"gone!");
    assert!(!directory.join("A.TXT").exists());
}

#[test]
fn fs_recover_json_reports_a_deleted_fat12_file() {
    let image = TempFile::new("fat12.img", &recover_fat12_image());
    let (_, value) = run_json(&["fs", "recover", path_arg(image.path()), "--json"]);
    assert_eq!(field(&value, "recover").as_bool(), Some(true));
    let records = array_field(&value, "deleted_records");
    assert_eq!(records.len(), 1, "{value:?}");
    let record = &records[0];
    assert_eq!(field(record, "volume_offset").as_u64(), Some(0));
    assert_eq!(string_field(record, "kind"), "FAT12");
    assert_eq!(field(record, "mft_index"), &JsonValue::Null, "{record:?}");
    assert_eq!(field(record, "inode"), &JsonValue::Null, "{record:?}");
    assert_eq!(field(record, "size").as_u64(), Some(5));
    assert_eq!(field(record, "recovered").as_bool(), Some(true));
    assert_eq!(field(record, "is_dir").as_bool(), Some(false));
    assert!(
        string_field(record, "path").ends_with("LD.TXT"),
        "{record:?}"
    );
    assert_eq!(field(&value, "extracted_files").as_u64(), Some(0));
}

#[test]
fn template_script_runs_and_apply_writes_edited_bytes() {
    let source = r#"
template "search"
begin
    find "CD"
    block 2 6
    message "start=" blockstart() " end=" blockend() " size=" blocklength()
    replace "CD" "XY"
    message "replaced " _replaced " found " _found
end
"#;
    let data_file = TempFile::new("script-data.bin", b"ABCDCDEF");
    let tpl = TempFile::new("script.tpl", source.as_bytes());
    let (code, out) = run_ok(&[
        "template",
        path_arg(data_file.path()),
        "--source",
        path_arg(tpl.path()),
        "--winhex",
        "--script",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("message: start=2 end=6 size=4"), "{out}");
    assert!(out.contains("message: replaced 2 found 1"), "{out}");
    assert!(out.contains("edit:"), "{out}");
    // Input untouched without --apply.
    assert_eq!(data_file.read(), b"ABCDCDEF");

    let applied_path = data_file.sibling("script-out.bin");
    let (_, out) = run_ok(&[
        "template",
        path_arg(data_file.path()),
        "--source",
        path_arg(tpl.path()),
        "--winhex",
        "--script",
        "--apply",
        "--output",
        path_arg(&applied_path),
    ]);
    assert_eq!(std::fs::read(&applied_path).unwrap(), b"ABXYXYEF", "{out}");
    assert_eq!(data_file.read(), b"ABCDCDEF");

    // --apply without --script is a usage error.
    let (code, _) = run_err(&[
        "template",
        path_arg(data_file.path()),
        "--source",
        path_arg(tpl.path()),
        "--winhex",
        "--apply",
        "--output",
        path_arg(&applied_path),
    ]);
    assert_eq!(code, 2);
}
